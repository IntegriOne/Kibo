//! Repeated-failure circuit breaker (modeled on reference/ARTEX `agent/failloop.go`).
//!
//! When the worker keeps making the *same failing call* with identical
//! arguments, continuing is waste. The breaker tracks a short window of call
//! signatures; `IDENTICAL_FAIL_LIMIT` identical consecutive failures trip it,
//! and only a success or a different call resets the streak. Progress-reset
//! operations (state mutations that legitimately change the world) clear the
//! window the way Kibo clears fail counters after state-changing tools.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;

/// Identical consecutive failures tolerated before tripping.
pub const IDENTICAL_FAIL_LIMIT: usize = 3;
/// Ring size for the recent-call window.
const WINDOW: usize = 16;

fn signature(tool: &str, args_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tool.as_bytes());
    hasher.update([0]);
    hasher.update(args_key.as_bytes());
    hex::encode(&hasher.finalize()[..10])
}

#[derive(Clone, Debug, Default)]
pub struct FailLoop {
    history: VecDeque<(String, bool)>,
    tripped: bool,
    trip_reason: String,
    consecutive_failures: usize,
    last_signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailLoopVerdict {
    /// Continue.
    Ok,
    /// Near the limit — warn the model before the next identical attempt.
    Warn,
    /// Hard stop this run (Kibo: the run settles and the intent is marked).
    Trip(String),
}

impl FailLoop {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped
    }

    pub fn trip_reason(&self) -> &str {
        &self.trip_reason
    }

    /// Records a completed call and returns the verdict for the *next* attempt.
    /// `args_key` should be the canonical JSON of the arguments.
    pub fn record(&mut self, tool: &str, args_key: &str, ok: bool) -> FailLoopVerdict {
        let sig = signature(tool, args_key);
        if ok {
            self.consecutive_failures = 0;
            self.last_signature.clear();
            if self.tripped {
                // A success after a trip means conditions changed; allow a retry cycle.
                self.tripped = false;
                self.trip_reason.clear();
            }
        } else if sig == self.last_signature {
            self.consecutive_failures += 1;
        } else {
            self.consecutive_failures = 1;
            self.last_signature = sig.clone();
        }
        self.history.push_back((sig, ok));
        while self.history.len() > WINDOW {
            self.history.pop_front();
        }
        if self.consecutive_failures >= IDENTICAL_FAIL_LIMIT {
            self.tripped = true;
            self.trip_reason = format!(
                "failloop: `{tool}` failed {0} consecutive times with identical arguments",
                self.consecutive_failures
            );
        }
        if self.tripped {
            FailLoopVerdict::Trip(self.trip_reason.clone())
        } else if self.consecutive_failures == IDENTICAL_FAIL_LIMIT - 1 {
            FailLoopVerdict::Warn
        } else {
            FailLoopVerdict::Ok
        }
    }

    /// Clears the window when a progress-reset tool ran (state actually changed).
    pub fn reset_for(&mut self, tool: &str) -> bool {
        const PROGRESS_RESET_TOOLS: [&str; 20] = [
            "add_scope_rule",
            "remove_scope_rule",
            "toggle_scope_rule",
            "start_scan",
            "create_repeater",
            "create_repeater_tab",
            "update_repeater_tab",
            "set_intruder",
            "start_intruder",
            "create_issue",
            "update_issue",
            "workflow_update",
            "create_goal",
            "update_goal",
            "finish_goal",
            "delete_goal",
            "create_sub_goals",
            "update_sub_goal",
            "finish_sub_goal",
            "delete_sub_goal",
        ];
        if PROGRESS_RESET_TOOLS.contains(&tool) {
            self.consecutive_failures = 0;
            self.last_signature.clear();
            if self.tripped {
                self.tripped = false;
                self.trip_reason.clear();
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_failures_trip_then_success_untrips() {
        let mut fl = FailLoop::new();
        assert_eq!(
            fl.record("get_http_request", "{\"id\":99}", false),
            FailLoopVerdict::Ok
        );
        assert_eq!(
            fl.record("get_http_request", "{\"id\":99}", false),
            FailLoopVerdict::Warn
        );
        let verdict = fl.record("get_http_request", "{\"id\":99}", false);
        assert!(
            matches!(verdict, FailLoopVerdict::Trip(reason) if reason.contains("3 consecutive"))
        );
        assert!(fl.is_tripped());

        // A different call while tripped keeps the trip.
        assert!(matches!(
            fl.record("comparer_diff", "{\"left\":\"a\"}", false),
            FailLoopVerdict::Trip(_)
        ));
        // Success clears the trip.
        assert_eq!(fl.record("get_scope", "{}", true), FailLoopVerdict::Ok);
        assert!(!fl.is_tripped());
        // Streak restarts cleanly.
        assert_eq!(fl.record("get_scope", "{}", false), FailLoopVerdict::Ok);
    }

    #[test]
    fn differing_args_restart_streak_and_progress_reset_tools_untrip() {
        let mut fl = FailLoop::new();
        for i in 0..IDENTICAL_FAIL_LIMIT {
            let verdict = fl.record("search_http_history", &format!("{{\"page\":{i}}}"), false);
            assert!(matches!(verdict, FailLoopVerdict::Ok));
        }
        // Each new page is a different signature, so the streak restarts each time.
        assert!(!fl.is_tripped());

        let mut stuck = FailLoop::new();
        stuck.record("get_http_traffics", "{\"limit\":25}", false);
        stuck.record("get_http_traffics", "{\"limit\":25}", false);
        assert!(matches!(
            stuck.record("get_http_traffics", "{\"limit\":25}", false),
            FailLoopVerdict::Trip(reason) if reason.contains("3 consecutive")
        ));
        assert!(stuck.reset_for("create_repeater"));
        assert!(!stuck.is_tripped());
        assert!(!stuck.reset_for("get_scope"));
    }
}
