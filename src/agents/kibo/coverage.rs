//! Coverage tracking (modeled on reference/ARTEX `agent/coverage_ledger.go`,
//! `agent/coverage_frontier.go`, `agent/coverage_input.go`).
//!
//! The ledger records what has actually been observed (hosts, paths, method
//! pairs); the frontier keeps the *unexplored* candidates ranked so the planner
//! can pick the next target instead of wandering. Explored entries never
//! re-enter the frontier.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// One observed host's coverage summary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboHostCoverage {
    pub host: String,
    /// Distinct `METHOD path` pairs observed.
    pub routes: BTreeSet<String>,
    pub findings_count: usize,
}

#[derive(Clone, Debug, Default)]
pub struct KiboCoverageLedger {
    hosts: BTreeMap<String, KiboHostCoverage>,
}

impl KiboCoverageLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one observed request shape. Returns `true` when this is the first
    /// sighting (useful for "new host" triggers, cf. blueprint triggers).
    pub fn observe(&mut self, host: &str, method: &str, path: &str) -> bool {
        let host = host.trim().to_ascii_lowercase();
        if host.is_empty() {
            return false;
        }
        let route = format!("{} {}", method.trim().to_ascii_uppercase(), path.trim());
        let entry = self
            .hosts
            .entry(host.clone())
            .or_insert_with(|| KiboHostCoverage {
                host,
                routes: Default::default(),
                findings_count: 0,
            });
        entry.routes.insert(route)
    }

    pub fn record_finding(&mut self, host: &str) {
        if let Some(entry) = self.hosts.get_mut(&host.trim().to_ascii_lowercase()) {
            entry.findings_count += 1;
        }
    }

    pub fn host(&self, host: &str) -> Option<&KiboHostCoverage> {
        self.hosts.get(&host.trim().to_ascii_lowercase())
    }

    pub fn hosts(&self) -> impl Iterator<Item = &KiboHostCoverage> {
        self.hosts.values()
    }

    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    pub fn total_routes(&self) -> usize {
        self.hosts.values().map(|h| h.routes.len()).sum()
    }

    /// Compact graph summary (Kibo `coldgraph.go`): hosts with route counts and
    /// finding hotspots, bounded for prompt injection.
    pub fn graph_digest(&self, max_hosts: usize) -> String {
        use std::fmt::Write;
        let mut hosts: Vec<&KiboHostCoverage> = self.hosts.values().collect();
        hosts.sort_by(|a, b| {
            b.findings_count
                .cmp(&a.findings_count)
                .then(b.routes.len().cmp(&a.routes.len()))
        });
        let mut out = format!(
            "Coverage graph ({} hosts, {} routes):\n",
            self.hosts.len(),
            self.total_routes()
        );
        for h in hosts.iter().take(max_hosts) {
            let _ = writeln!(
                out,
                "- {} : {} route(s), {} finding(s)",
                h.host,
                h.routes.len(),
                h.findings_count
            );
        }
        out
    }
}

/// Ranked unexplored candidates (Kibo `coverage_frontier.go`).
#[derive(Clone, Debug, Default)]
pub struct KiboCoverageFrontier {
    /// candidate → priority (higher first, then insertion order).
    candidates: Vec<(String, i32)>,
    explored: BTreeSet<String>,
}

impl KiboCoverageFrontier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a candidate unless already explored or already queued. `priority`
    /// ranks candidates within the same score band (Kibo: verification targets
    /// outrank raw discovery).
    pub fn push(&mut self, target: impl Into<String>, priority: i32) -> bool {
        let target = target.into();
        let trimmed = target.trim().to_owned();
        if trimmed.is_empty() || self.explored.contains(&trimmed) {
            return false;
        }
        if self.candidates.iter().any(|(t, _)| *t == trimmed) {
            return false;
        }
        self.candidates.push((trimmed, priority));
        true
    }

    /// Marks explored and removes it from the frontier.
    pub fn mark_explored(&mut self, target: &str) {
        let t = target.trim();
        self.explored.insert(t.to_owned());
        self.candidates.retain(|(cand, _)| cand != t);
    }

    pub fn is_explored(&self, target: &str) -> bool {
        self.explored.contains(target.trim())
    }

    /// Pops the highest-priority unexplored candidate.
    pub fn next_candidate(&mut self) -> Option<String> {
        if self.candidates.is_empty() {
            return None;
        }
        let best = self
            .candidates
            .iter()
            .enumerate()
            .max_by_key(|(_, (_, prio))| *prio)
            .map(|(i, _)| i)?;
        let (target, _) = self.candidates.remove(best);
        self.explored.insert(target.clone());
        Some(target)
    }

    /// Peeks without consuming.
    pub fn peek_candidates(&self, n: usize) -> Vec<&str> {
        let mut idx: Vec<usize> = (0..self.candidates.len()).collect();
        idx.sort_by_key(|&i| std::cmp::Reverse(self.candidates[i].1));
        idx.into_iter()
            .take(n)
            .filter_map(|i| self.candidates.get(i).map(|(t, _)| t.as_str()))
            .collect()
    }

    pub fn pending(&self) -> usize {
        self.candidates.len()
    }

    pub fn explored_count(&self) -> usize {
        self.explored.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_tracks_new_routes_and_hotspots() {
        let mut ledger = KiboCoverageLedger::new();
        assert!(ledger.observe("qa.local", "GET", "/login"));
        assert!(!ledger.observe("qa.local", "get", "/login")); // same route
        assert!(ledger.observe("qa.local", "POST", "/login"));
        ledger.record_finding("qa.local");
        ledger.record_finding("qa.local");
        assert_eq!(ledger.total_routes(), 2);
        assert_eq!(ledger.host("qa.local").expect("host").findings_count, 2);
        let digest = ledger.graph_digest(5);
        assert!(digest.starts_with("Coverage graph (1 hosts, 2 routes)"));
        assert!(digest.contains("2 finding(s)"));
        assert!(!ledger.observe("", "GET", "/"));
    }

    #[test]
    fn frontier_ranks_consumes_and_never_requeues_explored() {
        let mut f = KiboCoverageFrontier::new();
        assert!(f.push("https://a.test/admin", 5));
        assert!(f.push("https://a.test/api", 8));
        assert!(!f.push("https://a.test/api", 9)); // already queued
        assert_eq!(
            f.peek_candidates(2),
            ["https://a.test/api", "https://a.test/admin"]
        );

        let top = f.next_candidate().expect("candidate");
        assert_eq!(top, "https://a.test/api");
        assert!(f.is_explored("https://a.test/api"));
        assert!(!f.push("https://a.test/api", 10)); // explored, rejected
        assert_eq!(f.pending(), 1);

        f.mark_explored("https://a.test/admin");
        assert_eq!(f.pending(), 0);
        assert!(f.next_candidate().is_none());
        assert_eq!(f.explored_count(), 2);
    }
}
