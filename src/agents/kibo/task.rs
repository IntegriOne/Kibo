//! Task representation (modeled on reference/ARTEX `agent/task_brief.go`, `agent/taskclock.go`,
//! `agent/runinfo.go`, `agent/cancelcause.go`).
//!
//! A [`KiboBrief`] is the operator's contract for one engagement: the goal text,
//! free-text description, and explicitly registered constraints. A [`KiboClock`]
//! allocates the wall-clock budget across the Kibo run phases (explore, verify,
//! wrap-up) so a run always leaves time to settle before the deadline. [`KiboRunInfo`]
//! tags every activity with its task/exploration identity, and [`KiboCancelCause`]
//! carries a named cancellation reason the way Kibo's `context.WithCancelCause`
//! does, so interrupted runs can report *why* they stopped.

use serde::{Deserialize, Serialize};

/// Operator contract for one engagement (Kibo `task_brief.go`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboBrief {
    pub task_id: u64,
    pub goal: String,
    #[serde(default)]
    pub description: String,
    /// Constraints explicitly stated in the goal/description (never invented).
    #[serde(default)]
    pub constraints: Vec<String>,
    #[serde(default)]
    pub created_at: i64,
}

impl KiboBrief {
    pub fn new(task_id: u64, goal: impl Into<String>) -> Self {
        Self {
            task_id,
            goal: goal.into(),
            description: String::new(),
            constraints: Vec::new(),
            created_at: chrono::Local::now().timestamp(),
        }
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// Registers an operator-stated constraint. Deictic phrases ("current target")
    /// are rejected the way Kibo's goal decomposer demands concrete values.
    pub fn add_constraint(&mut self, text: impl Into<String>) -> Result<(), &'static str> {
        let text = text.into();
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err("constraint text must not be empty");
        }
        let lower = trimmed.to_ascii_lowercase();
        for deictic in [
            "current target",
            "current port",
            "current ip",
            "current domain",
            "this site",
        ] {
            if lower.contains(deictic) {
                return Err("constraint must name concrete targets, not deictic phrases");
            }
        }
        self.constraints.push(trimmed.to_owned());
        Ok(())
    }
}

/// Run phase of a task, ordered as Kibo executes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KiboPhase {
    Explore,
    Verify,
    Wrapup,
}

/// Wall-clock allocator across run phases (Kibo `taskclock.go`).
///
/// The wrap-up phase is always reserved so a budget-capped run can still write
/// back facts and produce a settlement summary instead of dying silently.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboClock {
    pub started_at: i64,
    pub total_secs: i64,
    wrapup_secs: i64,
}

impl KiboClock {
    /// Minimum reserved wrap-up budget; Kibo reserves settlement time explicitly.
    pub const MIN_WRAPUP_SECS: i64 = 30;

    /// `wrapup_ratio` is clamped to `[0.05, 0.25]`. The reserved slice is at
    /// least [`Self::MIN_WRAPUP_SECS`] but never more than half the budget, so
    /// short runs still reserve a proportional settle window.
    pub fn new(started_at: i64, total_secs: i64, wrapup_ratio: f64) -> Self {
        let total_secs = total_secs.max(20);
        let ratio = wrapup_ratio.clamp(0.05, 0.25);
        let ratio_secs = ((total_secs as f64) * ratio) as i64;
        let reserved = Self::MIN_WRAPUP_SECS.min(total_secs / 2);
        let wrapup = ratio_secs.max(reserved).min(total_secs / 2).max(1);
        Self {
            started_at,
            total_secs,
            wrapup_secs: wrapup,
        }
    }

    pub fn wrapup_secs(&self) -> i64 {
        self.wrapup_secs
    }

    pub fn elapsed_secs(&self, now_ts: i64) -> i64 {
        (now_ts - self.started_at).max(0)
    }

    pub fn deadline(&self) -> i64 {
        self.started_at + self.total_secs
    }

    pub fn wrapup_start(&self) -> i64 {
        self.deadline() - self.wrapup_secs
    }

    pub fn deadline_exceeded(&self, now_ts: i64) -> bool {
        now_ts >= self.deadline()
    }

    /// Current phase at `now_ts`. The wrap-up phase starts at the reserved slice.
    pub fn phase(&self, now_ts: i64) -> KiboPhase {
        if now_ts >= self.wrapup_start() {
            KiboPhase::Wrapup
        } else if now_ts >= self.started_at + self.total_secs / 2 {
            KiboPhase::Verify
        } else {
            KiboPhase::Explore
        }
    }
}

/// Identity tag attached to every activity (Kibo `runinfo.go`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboRunInfo {
    pub task_id: u64,
    /// Exploration/session identity, e.g. `exp7-main-s2`.
    pub session_id: String,
    /// Component emitting the activity: `mainagent`, `planner`, `worker`, `goals`.
    pub worker: String,
}

impl KiboRunInfo {
    pub fn new(task_id: u64, session_id: impl Into<String>, worker: impl Into<String>) -> Self {
        Self {
            task_id,
            session_id: session_id.into(),
            worker: worker.into(),
        }
    }
}

/// Named cancellation cause (Kibo `cancelcause.go`).
///
/// Kibo preserves the cancelling side's named cause via
/// `context.WithCancelCause`; the equivalent here is a typed enum carried on the
/// worker outcome so the terminal summary can state *why* a run was interrupted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KiboCancelCause {
    OperatorHandoff(String),
    BudgetExhausted,
    DeadlineExceeded,
    OutOfScopeTarget(String),
    PolicyGate(String),
    OperatorCancel(String),
    FailLoop,
    ProviderError(String),
}

impl KiboCancelCause {
    /// Short machine code, mirroring Kibo's `AbortReason` codes.
    pub fn code(&self) -> &'static str {
        match self {
            Self::OperatorHandoff(_) => "operator_handoff",
            Self::BudgetExhausted => "budget_exhausted",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::OutOfScopeTarget(_) => "out_of_scope_target",
            Self::PolicyGate(_) => "policy_gate",
            Self::OperatorCancel(_) => "operator_cancel",
            Self::FailLoop => "fail_loop",
            Self::ProviderError(_) => "provider_error",
        }
    }

    pub fn detail(&self) -> &str {
        match self {
            Self::OperatorHandoff(s)
            | Self::OutOfScopeTarget(s)
            | Self::PolicyGate(s)
            | Self::OperatorCancel(s)
            | Self::ProviderError(s) => s,
            Self::BudgetExhausted | Self::DeadlineExceeded | Self::FailLoop => "",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brief_rejects_empty_and_deictic_constraints() {
        let mut brief = KiboBrief::new(1, "Assess https://qa.local");
        assert!(brief.add_constraint("   ").is_err());
        assert!(
            brief
                .add_constraint("only test the current target")
                .is_err()
        );
        assert!(
            brief
                .add_constraint("only test qa.local, no brute forcing")
                .is_ok()
        );
        assert_eq!(brief.constraints.len(), 1);
    }

    #[test]
    fn clock_reserves_wrapup_and_advances_phases() {
        let clock = KiboClock::new(1000, 600, 0.10);
        assert_eq!(clock.wrapup_secs(), 60);
        assert_eq!(clock.deadline(), 1600);
        assert_eq!(clock.wrapup_start(), 1540);
        assert_eq!(clock.phase(1000), KiboPhase::Explore);
        assert_eq!(clock.phase(1300), KiboPhase::Verify);
        assert_eq!(clock.phase(1550), KiboPhase::Wrapup);
        assert!(!clock.deadline_exceeded(1599));
        assert!(clock.deadline_exceeded(1600));
        // Ratio clamped and small budgets still reserve the minimum slice.
        let tight = KiboClock::new(0, 60, 0.9);
        assert_eq!(tight.wrapup_secs(), 30);
        let tiny = KiboClock::new(0, 20, 0.1);
        assert_eq!(tiny.wrapup_secs(), 10);
    }

    #[test]
    fn cancel_cause_exposes_codes_and_details() {
        let cause = KiboCancelCause::OutOfScopeTarget("https://evil.example".into());
        assert_eq!(cause.code(), "out_of_scope_target");
        assert_eq!(cause.detail(), "https://evil.example");
        assert_eq!(KiboCancelCause::FailLoop.code(), "fail_loop");
        assert_eq!(KiboCancelCause::FailLoop.detail(), "");
    }
}
