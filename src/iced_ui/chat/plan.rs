//! Per-conversation objectives and their checklists.
use chrono::Local;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) enum Phase {
    Pending,
    Running,
    Paused,
    Blocked,
    Failed,
    Cancelled,
    Completed,
}

pub(super) const DIRECTIVE: &str = "Read the goal, decisions and available chat excerpts. Plan subgoals with sources and acceptance criteria. Draft, verify and revise each in order. Continue until all pass. Report missing information instead of guessing.";

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Brief {
    pub read: String,
    pub accept: String,
    pub draft: Option<usize>,
    pub evidence: String,
    pub revision: String,
    pub previous_reviews: Vec<String>,
}
impl Brief {
    pub fn manual(title: &str) -> Self {
        Self {
            read: "Goal, decisions and relevant messages in this chat".into(),
            accept: format!("Provide the requested text for {title}"),
            ..Self::default()
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Goal {
    pub title: String,
    pub phase: Phase,
    pub tasks: Vec<(String, bool)>,
    #[serde(default)]
    pub briefs: Vec<Brief>,
    #[serde(default)]
    pub decisions: Vec<String>,
    pub reason: String,
    pub seconds: i64,
    pub since: i64,
    #[serde(skip)]
    last_input: Option<String>,
    repeats: u8,
}
#[derive(Default, Clone, Serialize, Deserialize)]
pub(super) struct Plan {
    pub goals: Vec<Goal>,
}

impl Goal {
    pub fn align_briefs(&mut self) {
        self.briefs.truncate(self.tasks.len());
        for (name, _) in self.tasks.iter().skip(self.briefs.len()) {
            self.briefs.push(Brief::manual(name));
        }
    }
    pub fn elapsed(&self) -> i64 {
        let now = Local::now().timestamp();
        self.seconds
            .saturating_add(if self.phase == Phase::Running {
                now.saturating_sub(self.since).max(0)
            } else {
                0
            })
    }
    pub fn done(&self) -> usize {
        self.tasks.iter().filter(|t| t.1).count()
    }
    pub fn first_pending_index(&self) -> Option<usize> {
        self.tasks.iter().position(|(_, done)| !*done)
    }
    pub fn phase_str(&self) -> &'static str {
        match self.phase {
            Phase::Pending => "pending",
            Phase::Running => "running",
            Phase::Paused => "paused",
            Phase::Blocked => "blocked",
            Phase::Failed => "failed",
            Phase::Cancelled => "cancelled",
            Phase::Completed => "completed",
        }
    }
    pub fn clear_stall(&mut self) {
        self.repeats = 0;
        self.last_input = None;
    }
    pub fn ended(&self) -> bool {
        matches!(
            self.phase,
            Phase::Failed | Phase::Cancelled | Phase::Completed
        )
    }
    pub fn transition(&mut self, phase: Phase, reason: &str) {
        self.seconds = self.elapsed();
        self.since = Local::now().timestamp();
        self.phase = phase;
        self.reason = reason.to_owned();
    }
    pub fn observe_input(&mut self, text: &str) {
        if self.phase != Phase::Running {
            return;
        }
        if self.last_input.as_deref() == Some(text) {
            self.repeats = self.repeats.saturating_add(1);
        } else {
            self.repeats = 0;
            self.last_input = Some(text.to_owned());
        }
        if self.repeats >= 2 {
            self.transition(
                Phase::Blocked,
                "Repeated message without checklist progress",
            );
        }
    }

    pub(super) fn new_running(
        title: String,
        tasks: Vec<(String, bool)>,
        briefs: Vec<Brief>,
        decisions: Vec<String>,
        reason: &str,
    ) -> Self {
        let mut goal = Self {
            title,
            phase: Phase::Pending,
            tasks,
            briefs,
            decisions,
            reason: String::new(),
            seconds: 0,
            since: 0,
            last_input: None,
            repeats: 0,
        };
        goal.transition(Phase::Running, reason);
        goal
    }
}

impl Plan {
    pub fn active(&self) -> Option<&Goal> {
        self.goals.last().filter(|g| g.phase == Phase::Running)
    }

    pub fn current(&self) -> Option<&Goal> {
        self.goals.last().filter(|g| !g.ended())
    }

    pub fn current_mut(&mut self) -> Option<&mut Goal> {
        self.goals.last_mut().filter(|g| !g.ended())
    }

    /// Auto-renews the plan for a new goal: any unfinished goal (running,
    /// paused, or blocked) is cancelled with `reason` so the new goal starts
    /// without a manual cancellation step. Results already saved to target
    /// memory stay untouched.
    pub fn auto_cancel_active(&mut self, reason: &str) {
        if let Some(goal) = self.goals.last_mut().filter(|g| !g.ended()) {
            goal.transition(Phase::Cancelled, reason);
        }
    }

    pub fn command(&mut self, args: &str) -> Result<(), &'static str> {
        let (verb, rest) = args.trim().split_once(' ').unwrap_or((args.trim(), ""));
        let rest = rest.trim();
        if matches!(verb, "" | "status" | "history") {
            return Ok(());
        }
        if !matches!(
            verb,
            "add"
                | "decision"
                | "done"
                | "undo"
                | "pause"
                | "resume"
                | "cancel"
                | "block"
                | "complete"
                | "fail"
        ) {
            self.auto_cancel_active("Superseded by a new goal (auto-renew).");
            let title = if verb == "start" { rest } else { args };
            if title.is_empty() {
                return Err("Enter an objective.");
            }
            let goal = Goal::new_running(title.to_owned(), vec![], vec![], vec![], "");
            self.goals.push(goal);
            return Ok(());
        }
        let g = self
            .goals
            .last_mut()
            .filter(|g| !g.ended())
            .ok_or("Start a goal first.")?;
        match verb {
            "add" if !rest.is_empty() => {
                g.align_briefs();
                g.tasks.push((rest.to_owned(), false));
                g.briefs.push(Brief::manual(rest));
            }
            "decision" if !rest.is_empty() => g.decisions.push(rest.to_owned()),
            "done" | "undo" => {
                let task = rest
                    .parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|i| g.tasks.get_mut(i))
                    .ok_or("Choose an existing task number.")?;
                if task.1 != (verb == "done") {
                    if let Some(brief) = rest
                        .parse::<usize>()
                        .ok()
                        .and_then(|i| i.checked_sub(1))
                        .and_then(|i| g.briefs.get_mut(i))
                    {
                        brief.draft = None;
                        brief.revision.clear();
                        brief.previous_reviews.clear();
                        brief.evidence = if verb == "done" {
                            "Checked by user".into()
                        } else {
                            String::new()
                        };
                    }
                    g.repeats = 0;
                    g.last_input = None;
                }
                task.1 = verb == "done";
            }
            "pause" if g.phase == Phase::Running => g.transition(Phase::Paused, ""),
            "resume" if matches!(g.phase, Phase::Paused | Phase::Blocked) => {
                g.repeats = 0;
                g.transition(Phase::Running, "");
            }
            "cancel" => g.transition(Phase::Cancelled, rest),
            "block" => g.transition(Phase::Blocked, rest),
            "fail" => g.transition(Phase::Failed, rest),
            "complete" if g.done() == g.tasks.len() && !rest.is_empty() => {
                g.transition(Phase::Completed, rest)
            }
            "complete" => return Err("Check all tasks and provide a completion report."),
            _ => return Err("Invalid goal command or state."),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn goals_require_verified_items_and_explicit_report() {
        let mut plan = Plan::default();
        for line in ["Write guide", "add Proofread", "pause", "resume"] {
            plan.command(line).unwrap()
        }
        assert!(plan.command("complete Ready").is_err());
        plan.command("done 1").unwrap();
        assert!(plan.command("complete").is_err());
        plan.command("complete Ready").unwrap();
        assert_eq!(plan.goals[0].phase, Phase::Completed);
    }
    #[test]
    fn running_goals_survive_elapsed_time_and_detect_stalled_work() {
        let mut plan = Plan::default();
        plan.command("Write guide").unwrap();
        let g = plan.goals.last_mut().unwrap();
        g.since -= 60 * 60 * 24 * 365;
        g.observe_input("First draft");
        assert_eq!(g.phase, Phase::Running);
        for _ in 0..3 {
            g.observe_input("same instruction")
        }
        assert_eq!(g.phase, Phase::Blocked);
        plan.command("resume").unwrap();
        assert_eq!(plan.goals[0].phase, Phase::Running);
    }
}
