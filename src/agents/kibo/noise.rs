//! Activity shaping (modeled on reference/ARTEX `agent/noise_profile.go`,
//! `agent/antipoll.go`, `agent/passive_signals.go`).
//!
//! [`KiboNoiseProfile`] limits how many operations the worker may emit per minute
//! against one host so autonomous runs stay polite. [`KiboAntiPoll`] suppresses
//! repeated polling of unchanged state: Kibo bounds "read the same status
//! every round" loops by advising the model to wait instead of poll.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Per-minute operation ceiling per host (Kibo noise profile).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboNoiseProfile {
    pub max_ops_per_minute: usize,
    /// Hard ceiling: when total ops exceed this, the host is cooling down
    /// regardless of window math.
    pub cool_down_after_total: usize,
    per_host: BTreeMap<String, Vec<i64>>,
    totals: BTreeMap<String, usize>,
}

pub const DEFAULT_MAX_OPS_PER_MINUTE: usize = 30;

impl KiboNoiseProfile {
    pub fn new(max_ops_per_minute: usize) -> Self {
        Self {
            max_ops_per_minute: max_ops_per_minute.max(1),
            cool_down_after_total: max_ops_per_minute.saturating_mul(10),
            per_host: Default::default(),
            totals: Default::default(),
        }
    }

    /// Returns `Err(advice)` when the host is rate-limited right now.
    pub fn admit(&mut self, host: &str, now_ts: i64) -> Result<(), String> {
        let host = host.trim().to_ascii_lowercase();
        if host.is_empty() {
            return Ok(());
        }
        let total = self.totals.get(&host).copied().unwrap_or(0);
        if total >= self.cool_down_after_total {
            return Err(format!(
                "noise profile: '{host}' is cooling down after {total} total ops; switch target or wrap up"
            ));
        }
        let window_start = now_ts.saturating_sub(60);
        {
            let stamps = self.per_host.entry(host.clone()).or_default();
            stamps.retain(|&t| t > window_start);
            if stamps.len() >= self.max_ops_per_minute {
                return Err(format!(
                    "noise profile: '{host}' reached {} ops/min; wait before the next operation",
                    self.max_ops_per_minute
                ));
            }
            stamps.push(now_ts);
        }
        *self.totals.entry(host).or_insert(0) += 1;
        Ok(())
    }

    pub fn ops_last_minute(&self, host: &str, now_ts: i64) -> usize {
        let window_start = now_ts.saturating_sub(60);
        self.per_host
            .get(&host.trim().to_ascii_lowercase())
            .map(|stamps| stamps.iter().filter(|&&t| t > window_start).count())
            .unwrap_or(0)
    }
}

/// Poll suppression (Kibo `antipoll.go`): repeated reads of the same state
/// return a bounded advice instead of another identical result.
#[derive(Clone, Debug, Default)]
pub struct KiboAntiPoll {
    polls: BTreeMap<String, usize>,
    max_polls: usize,
}

pub const DEFAULT_MAX_POLLS: usize = 4;

impl KiboAntiPoll {
    pub fn new(max_polls: usize) -> Self {
        Self {
            polls: Default::default(),
            max_polls: max_polls.max(1),
        }
    }

    /// Records a poll of `state_key` and returns `Some(advice)` once the same
    /// state has been read too many times without change.
    pub fn observe(&mut self, state_key: &str, state_digest: &str) -> Option<String> {
        let key = format!("{state_key}:{state_digest}");
        let count = self.polls.entry(key).or_insert(0);
        *count += 1;
        if *count > self.max_polls {
            return Some(format!(
                "antipoll: '{state_key}' returned the same state {0} times; wait for a state change or work on another intent instead of polling again",
                count
            ));
        }
        None
    }

    /// A changed digest resets that key's counter.
    pub fn notify_changed(&mut self, state_key: &str) {
        let prefix = format!("{state_key}:");
        self.polls.retain(|k, _| !k.starts_with(&prefix));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_profile_limits_window_and_cooldown() {
        let mut np = KiboNoiseProfile::new(3);
        for i in 0..3 {
            assert!(np.admit("qa.local", 100 + i).is_ok(), "op {i}");
        }
        assert!(np.admit("qa.local", 103).is_err());
        assert!(np.admit("qa.local", 161).is_ok()); // first op aged out
        assert_eq!(np.ops_last_minute("qa.local", 161), 2);
        assert!(np.admit("", 200).is_ok()); // blank host unmanaged

        let mut exhausted = KiboNoiseProfile::new(1);
        assert!(exhausted.admit("h.test", 1).is_ok());
        exhausted.cool_down_after_total = 1;
        assert!(exhausted.admit("h.test", 61).is_err());
    }

    #[test]
    fn antipoll_advises_after_repeated_identical_state() {
        let mut ap = KiboAntiPoll::new(2);
        assert!(ap.observe("scan:1", "running").is_none());
        assert!(ap.observe("scan:1", "running").is_none());
        let advice = ap.observe("scan:1", "running").expect("advice");
        assert!(advice.contains("same state 3 times"));
        ap.notify_changed("scan:1");
        assert!(ap.observe("scan:1", "running").is_none());
        // Different digests are separate keys.
        assert!(ap.observe("scan:1", "finished").is_none());
    }
}
