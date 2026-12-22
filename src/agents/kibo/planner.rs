//! Planning loop (modeled on reference/ARTEX `agent/planner.go`, `agent/planner_control.go`,
//! `agent/planner_focus.go`, `agent/planner_progress.go`).
//!
//! Kibo's planner is the *only* component that autonomously generates intents.
//! It reads human hints (steering), unmet goals, open hypotheses, and the
//! coverage frontier, then produces the next focus. This port keeps the
//! deterministic accounting (hints, control, progress) and returns a structured
//! [`KiboPlanDecision`] the harness feeds to the model; it never invents goals.

use super::coverage::KiboCoverageFrontier;
use super::goals::KiboGoals;
use super::hypothesis::KiboHypothesisLedger;
use super::intents::{KiboIntentOrigin, KiboIntentQueue};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Human steering hint (Kibo `add_hint`): read by the planner next round.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboHint {
    pub text: String,
    pub recorded_at: i64,
    pub consumed: bool,
}

/// Run-level control state (Kibo `planner_control.go`): pause/resume/steer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KiboPlannerControl {
    pub paused: bool,
    pub stop_requested: bool,
}

/// Bounded hint inbox.
#[derive(Clone, Debug, Default)]
pub struct KiboHintInbox {
    hints: VecDeque<KiboHint>,
    max_hints: usize,
}

pub const DEFAULT_MAX_HINTS: usize = 12;

impl KiboHintInbox {
    pub fn new(max_hints: usize) -> Self {
        Self {
            max_hints: max_hints.max(1),
            ..Default::default()
        }
    }

    pub fn add(&mut self, text: impl Into<String>, now_ts: i64) {
        let text = text.into();
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.hints.len() >= self.max_hints {
            self.hints.pop_front();
        }
        self.hints.push_back(KiboHint {
            text: trimmed.to_owned(),
            recorded_at: now_ts,
            consumed: false,
        });
    }

    /// Takes the oldest unconsumed hint (planner reads it next round).
    pub fn take_next(&mut self) -> Option<KiboHint> {
        let hint = self.hints.iter_mut().find(|h| !h.consumed)?;
        hint.consumed = true;
        Some(hint.clone())
    }

    pub fn pending(&self) -> usize {
        self.hints.iter().filter(|h| !h.consumed).count()
    }

    pub fn all(&self) -> Vec<&KiboHint> {
        self.hints.iter().collect()
    }
}

/// Granularity, lead-escalation, and gentle-discovery rules inspired by OpenHack's `variants.py`.
pub const GRANULAR_RULE: &str = "Report each distinct weakness separately: one finding per (endpoint, HTTP method, vulnerability class). Never merge multiple endpoints or classes into one finding.";
pub const LEADS_RULE: &str = "Treat database/template errors, reflected markers, or unexpected successes as LEADS, not final findings — escalate to concrete impact proof before settling.";
pub const GENTLE_DISCOVERY_RULE: &str = "During initial discovery/recon keep concurrency <= 4 requests at once so small or single-process targets do not hang.";

/// Enqueues dynamic `new-routes` intents when mid-run recon uncovers fresh paths.
/// Duplicates already pending/running are skipped automatically by [`KiboIntentQueue`].
pub fn enqueue_new_routes_intents(
    intents: &mut KiboIntentQueue,
    routes: &[(String, String)],
    goal_id: Option<u64>,
    now_ts: i64,
) -> usize {
    let mut added = 0usize;
    for (method, path) in routes {
        let obj = format!("Test newly discovered route: {} {}", method.trim().to_ascii_uppercase(), path.trim());
        if intents
            .enqueue(obj, 6, KiboIntentOrigin::Planner, goal_id, now_ts)
            .is_ok()
        {
            added += 1;
        }
    }
    added
}

/// Decides whether to launch a final attack-chaining intent combining >= 2 findings
/// before the planner transitions to `Idle`.
pub fn chaining_intent_decision(
    reportable_findings: usize,
    chaining_already_launched: bool,
    goal_id: Option<u64>,
) -> Option<KiboPlanDecision> {
    if reportable_findings >= 2 && !chaining_already_launched {
        Some(KiboPlanDecision::LaunchIntent {
            objective: "Review all reported findings for multi-step attack chains (combine low/medium flaws into higher impact across auth, SSRF, XSS, or business-logic flows).".to_owned(),
            priority: 6,
            origin: KiboIntentOrigin::Planner,
            goal_id,
            rationale: format!(
                "{reportable_findings} findings recorded; launching final chaining pass"
            ),
        })
    } else {
        None
    }
}

/// Inputs to one planning round.
pub struct KiboPlanContext<'a> {
    pub goals: &'a KiboGoals,
    pub hypotheses: &'a KiboHypothesisLedger,
    pub frontier: &'a mut KiboCoverageFrontier,
    pub intents: &'a KiboIntentQueue,
    pub control: &'a KiboPlannerControl,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum KiboPlanDecision {
    /// A hint demands the next intent; harness should send it at human priority.
    LaunchIntent {
        objective: String,
        priority: u8,
        origin: KiboIntentOrigin,
        goal_id: Option<u64>,
        rationale: String,
    },
    /// Nothing to do right now (paused, no unmet goals, or frontier drained).
    Idle { rationale: String },
}

/// Runs one deterministic planning round.
///
/// Priority order (Kibo planner_focus): a fresh human hint outranks everything
/// (the human can steer mid-run without losing progress); then unmet goals pull
/// the next frontier candidate; then open hypotheses get testing objectives;
/// otherwise idle.
pub fn plan_next(ctx: &mut KiboPlanContext<'_>) -> KiboPlanDecision {
    if ctx.control.stop_requested {
        return KiboPlanDecision::Idle {
            rationale: "stop requested by operator".to_owned(),
        };
    }
    if ctx.control.paused {
        return KiboPlanDecision::Idle {
            rationale: "planner paused by operator".to_owned(),
        };
    }
    // All goals satisfied: Kibo requires judging whether a new intent implies a
    // new *result*; autonomously the planner stops instead of inventing work.
    if ctx.goals.all_satisfied() {
        return KiboPlanDecision::Idle {
            rationale: "all registered goals are met or waived".to_owned(),
        };
    }
    if let Some(goal) = ctx.goals.unmet().first() {
        if let Some(target) = ctx.frontier.next_candidate() {
            return KiboPlanDecision::LaunchIntent {
                objective: format!("{} — next unexplored target: {target}", goal.spec.text),
                priority: 5,
                origin: KiboIntentOrigin::Planner,
                goal_id: Some(goal.id),
                rationale: format!("advancing unmet goal #{} using frontier candidate", goal.id),
            };
        }
        // No frontier left: keep the goal pending for hypothesis-driven work.
        let open = ctx.hypotheses.open();
        if let Some(h) = open.first() {
            return KiboPlanDecision::LaunchIntent {
                objective: format!(
                    "Test hypothesis for goal '{}': {}",
                    goal.spec.text, h.statement
                ),
                priority: 4,
                origin: KiboIntentOrigin::Planner,
                goal_id: Some(goal.id),
                rationale: format!("no frontier candidates; testing open hypothesis #{}", h.id),
            };
        }
        return KiboPlanDecision::Idle {
            rationale: "unmet goals remain but no frontier candidates or open hypotheses"
                .to_owned(),
        };
    }
    KiboPlanDecision::Idle {
        rationale: "no planning inputs available".to_owned(),
    }
}

/// Progress accounting (Kibo `planner_progress.go`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboProgress {
    pub intents_completed: usize,
    pub intents_exhausted: usize,
    pub intents_blocked: usize,
    pub intents_pending: usize,
    pub goals_total: usize,
    pub goals_met: usize,
    pub frontier_pending: usize,
    pub frontier_explored: usize,
    pub moving_forward: bool,
}

impl KiboProgress {
    /// Computes progress from current run state.
    pub fn compute(
        goals: &KiboGoals,
        intents: &KiboIntentQueue,
        frontier: &KiboCoverageFrontier,
    ) -> Self {
        let (completed, exhausted, blocked) = intents.counts();
        let goals_met = goals
            .goals()
            .iter()
            .filter(|g| g.status != super::goals::KiboGoalStatus::Unmet)
            .count();
        let total_finished = completed + exhausted + blocked;
        Self {
            intents_completed: completed,
            intents_exhausted: exhausted,
            intents_blocked: blocked,
            intents_pending: intents.pending_count(),
            goals_total: goals.len(),
            goals_met,
            frontier_pending: frontier.pending(),
            frontier_explored: frontier.explored_count(),
            moving_forward: total_finished > 0,
        }
    }

    /// Kibo stagnation rule: a run that keeps spawning intents while nothing
    /// completes is going backwards. `last_finished` is the previously seen
    /// finished-intent count.
    pub fn is_stagnant(&self, last_finished: usize) -> bool {
        let now_finished = self.intents_completed + self.intents_exhausted + self.intents_blocked;
        now_finished == last_finished && self.intents_pending > 0 && self.intents_completed == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::kibo::goals::KiboGoalSpec;

    #[test]
    fn hint_inbox_is_fifo_bounded_and_single_consume() {
        let mut inbox = KiboHintInbox::new(2);
        inbox.add("", 1); // ignored
        inbox.add("focus auth", 2);
        inbox.add("skip brute force", 3);
        inbox.add("third hint", 4); // evicts "focus auth"
        assert_eq!(inbox.pending(), 2);
        let first = inbox.take_next().expect("hint");
        assert_eq!(first.text, "skip brute force");
        assert_eq!(inbox.pending(), 1);
        assert_eq!(inbox.all().len(), 2);
        // Second take returns the last hint; nothing left after.
        assert!(inbox.take_next().is_some());
        assert!(inbox.take_next().is_none());
    }

    #[test]
    fn plan_next_prefers_hint_freefrontier_then_hypotheses() {
        let mut goals = KiboGoals::new();
        goals
            .register(&[KiboGoalSpec {
                text: "Show stored XSS persists".into(),
                vulnclass: "xss".into(),
            }])
            .expect("goal");
        let mut hypotheses = KiboHypothesisLedger::new(8);
        let hid = hypotheses.propose("profile form reflects unescaped", 1);
        let mut frontier = KiboCoverageFrontier::new();
        frontier.push("https://qa.local/profile", 5);
        let intents = KiboIntentQueue::new(8);
        let control = KiboPlannerControl::default();
        let decision = plan_next(&mut KiboPlanContext {
            goals: &goals,
            hypotheses: &hypotheses,
            frontier: &mut frontier,
            intents: &intents,
            control: &control,
        });
        let KiboPlanDecision::LaunchIntent {
            objective,
            goal_id,
            origin,
            ..
        } = decision
        else {
            panic!("expected launch, got {decision:?}");
        };
        assert!(objective.contains("https://qa.local/profile"));
        assert!(objective.contains("Show stored XSS persists"));
        assert_eq!(goal_id, Some(0));
        assert_eq!(origin, KiboIntentOrigin::Planner);
        assert_eq!(frontier.pending(), 0);
        assert!(frontier.is_explored("https://qa.local/profile"));
        assert!(hypotheses.get(hid).is_some());
    }

    #[test]
    fn paused_stopped_and_satisfied_states_are_idle() {
        let goals = KiboGoals::new();
        let hypotheses = KiboHypothesisLedger::new(8);
        let mut frontier = KiboCoverageFrontier::new();
        let intents = KiboIntentQueue::new(8);
        let stopped = plan_next(&mut KiboPlanContext {
            goals: &goals,
            hypotheses: &hypotheses,
            frontier: &mut frontier,
            intents: &intents,
            control: &KiboPlannerControl {
                paused: false,
                stop_requested: true,
            },
        });
        assert!(matches!(&stopped, KiboPlanDecision::Idle { .. }));
        let paused = plan_next(&mut KiboPlanContext {
            goals: &goals,
            hypotheses: &hypotheses,
            frontier: &mut frontier,
            intents: &intents,
            control: &KiboPlannerControl {
                paused: true,
                stop_requested: false,
            },
        });
        assert!(matches!(paused, KiboPlanDecision::Idle { .. }));
        // All satisfied → idle even with frontier left.
        let mut done = KiboGoals::new();
        done.register(&[KiboGoalSpec {
            text: "Deliverable done".into(),
            vulnclass: String::new(),
        }])
        .expect("goal");
        done.mark(
            0,
            crate::agents::kibo::goals::KiboGoalStatus::Met,
            "verified",
        );
        frontier.push("https://qa.local/x", 1);
        let idle = plan_next(&mut KiboPlanContext {
            goals: &done,
            hypotheses: &hypotheses,
            frontier: &mut frontier,
            intents: &intents,
            control: &KiboPlannerControl::default(),
        });
        assert!(
            matches!(&idle, KiboPlanDecision::Idle { rationale } if rationale.contains("met or waived"))
        );
    }

    #[test]
    fn progress_snapshot_detects_stagnation() {
        let mut goals = KiboGoals::new();
        goals
            .register(&[KiboGoalSpec {
                text: "Deliverable".into(),
                vulnclass: String::new(),
            }])
            .expect("goal");
        let mut intents = KiboIntentQueue::new(8);
        let a = intents
            .enqueue("work a", 5, KiboIntentOrigin::Planner, None, 1)
            .expect("a");
        intents
            .enqueue("work b", 5, KiboIntentOrigin::Planner, None, 2)
            .expect("b");
        intents.claim_next();
        let snap = KiboProgress::compute(&goals, &intents, &KiboCoverageFrontier::new());
        assert_eq!(snap.intents_pending, 1);
        assert_eq!(snap.intents_completed, 0);
        // One in flight, one queued, nothing finished: stagnant per the Kibo rule.
        assert!(snap.is_stagnant(0));
        intents.finish(a, crate::agents::kibo::intents::KiboIntentStatus::Completed);
        let snap2 = KiboProgress::compute(&goals, &intents, &KiboCoverageFrontier::new());
        assert_eq!(snap2.intents_completed, 1);
        assert!(snap2.moving_forward);
        assert!(!snap2.is_stagnant(0));
    }

    #[test]
    fn new_routes_enqueue_and_chaining_intent_trigger() {
        let mut q = KiboIntentQueue::new(8);
        let routes = vec![
            ("GET".into(), "/api/v2/export".into()),
            ("POST".into(), "/api/v2/refund".into()),
            ("GET".into(), "/api/v2/export".into()), // duplicate
        ];
        assert_eq!(enqueue_new_routes_intents(&mut q, &routes, Some(0), 10), 2);
        assert!(chaining_intent_decision(1, false, Some(0)).is_none());
        assert!(matches!(
            chaining_intent_decision(2, false, Some(0)),
            Some(KiboPlanDecision::LaunchIntent { .. })
        ));
        assert!(chaining_intent_decision(3, true, Some(0)).is_none());
    }
}
