//! Egress denial ledger (modeled on reference/ARTEX `agent/egress_denials.go`,
//! `agent/egress_denials_lines_test.go`).
//!
//! Every blocked outbound connection (out-of-scope host, destructive route,
//! egress policy) is recorded with the tool that tried it. The planner reads
//! the ledger to stop re-targeting denied hosts, and the wrap-up surfaces the
//! lines so the operator sees what the agent attempted.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboEgressDenial {
    pub host: String,
    pub tool: String,
    pub reason: String,
    pub denied_at: i64,
}

/// Bounded ledger of egress denials with per-host aggregation.
#[derive(Clone, Debug, Default)]
pub struct KiboEgressLog {
    denials: Vec<KiboEgressDenial>,
    counts: BTreeMap<String, usize>,
    max_entries: usize,
}

pub const DEFAULT_MAX_DENIALS: usize = 128;

impl KiboEgressLog {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ..Default::default()
        }
    }

    pub fn record(&mut self, host: &str, tool: &str, reason: &str, denied_at: i64) {
        let host = host.trim().to_ascii_lowercase();
        if host.is_empty() {
            return;
        }
        *self.counts.entry(host.clone()).or_insert(0) += 1;
        if self.denials.len() >= self.max_entries {
            self.denials.remove(0);
        }
        self.denials.push(KiboEgressDenial {
            host,
            tool: tool.to_owned(),
            reason: reason.to_owned(),
            denied_at,
        });
    }

    pub fn denials(&self) -> &[KiboEgressDenial] {
        &self.denials
    }

    /// Hosts the agent should avoid: denied more than `threshold` times.
    pub fn denied_hosts(&self, threshold: usize) -> Vec<&str> {
        self.counts
            .iter()
            .filter(|(_, c)| **c > threshold)
            .map(|(h, _)| h.as_str())
            .collect()
    }

    pub fn total(&self) -> usize {
        self.denials.len()
    }

    /// Operator-facing lines (Kibo renders denial lines in the run summary).
    pub fn summary_lines(&self, max_lines: usize) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        for d in self.denials.iter().rev().take(max_lines).rev() {
            let _ = writeln!(out, "- denied `{}` via {} — {}", d.host, d.tool, d.reason);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_records_dedups_hosts_and_bounds_entries() {
        let mut log = KiboEgressLog::new(3);
        log.record("evil.example", "send_http1_request", "first attempt", 10);
        log.record("EVIL.example", "send_http1_request", "second attempt", 11);
        log.record("", "ignored", "blank host", 12);
        log.record("bad.test", "start_scan", "not authorized", 13);
        assert_eq!(log.total(), 3);
        assert_eq!(log.denied_hosts(1), ["evil.example"]);
        assert!(log.denied_hosts(2).is_empty());
        let lines = log.summary_lines(2);
        assert!(lines.contains("bad.test"));
        assert!(lines.contains("second attempt"));
        assert!(!lines.contains("first attempt")); // oldest line dropped by bound
    }
}
