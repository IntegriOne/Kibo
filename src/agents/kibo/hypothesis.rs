//! KiboHypothesis ledger (modeled on reference/ARTEX `agent/hypothesis.go`,
//! `agent/hypothesis_ledger_test.go`).
//!
//! The planner records *testable claims* ("endpoint X is IDOR-prone because it
//! accepts foreign IDs without authz checks") and the worker resolves them with
//! evidence: Supported or Refuted. Open hypotheses steer the planner away from
//! re-testing resolved claims and keep the run honest about what is belief vs
//! verified fact.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KiboHypothesisStatus {
    Open,
    Supported,
    Refuted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboHypothesis {
    pub id: u64,
    pub statement: String,
    pub status: KiboHypothesisStatus,
    /// Evidence references (finding ids, fact ids, tool summaries) backing the resolution.
    pub evidence_refs: Vec<String>,
    pub created_at: i64,
    pub resolved_at: Option<i64>,
}

/// Bounded ledger of testable claims.
#[derive(Clone, Debug, Default)]
pub struct KiboHypothesisLedger {
    hypotheses: Vec<KiboHypothesis>,
    next_id: u64,
    max_entries: usize,
}

pub const DEFAULT_MAX_HYPOTHESES: usize = 64;

impl KiboHypothesisLedger {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ..Default::default()
        }
    }

    /// Records an open hypothesis. Near-duplicate statements (same normalized
    /// prefix) reuse the existing entry so the planner does not multiply beliefs.
    pub fn propose(&mut self, statement: impl Into<String>, now_ts: i64) -> u64 {
        let statement = statement.into();
        let statement = statement.trim();
        if statement.is_empty() {
            return self.last_id_or_zero();
        }
        let normalized = normalize_statement(statement);
        if let Some(existing) = self
            .hypotheses
            .iter()
            .find(|h| normalize_statement(&h.statement) == normalized)
        {
            return existing.id;
        }
        if self.hypotheses.len() >= self.max_entries {
            self.hypotheses.remove(0);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.hypotheses.push(KiboHypothesis {
            id,
            statement: statement.to_owned(),
            status: KiboHypothesisStatus::Open,
            evidence_refs: Vec::new(),
            created_at: now_ts,
            resolved_at: None,
        });
        id
    }

    fn last_id_or_zero(&self) -> u64 {
        self.hypotheses.last().map(|h| h.id).unwrap_or(0)
    }

    pub fn get(&self, id: u64) -> Option<&KiboHypothesis> {
        self.hypotheses.iter().find(|h| h.id == id)
    }

    pub fn open(&self) -> Vec<&KiboHypothesis> {
        self.hypotheses
            .iter()
            .filter(|h| h.status == KiboHypothesisStatus::Open)
            .collect()
    }

    /// Resolves a hypothesis with evidence; idempotent per status change.
    pub fn resolve(
        &mut self,
        id: u64,
        status: KiboHypothesisStatus,
        evidence_ref: impl Into<String>,
        now_ts: i64,
    ) -> bool {
        if let Some(h) = self.hypotheses.iter_mut().find(|h| h.id == id) {
            h.status = status;
            h.resolved_at = Some(now_ts);
            h.evidence_refs.push(evidence_ref.into());
            true
        } else {
            false
        }
    }

    /// Bounded prompt digest listing open claims first.
    pub fn prompt_digest(&self, max_entries: usize) -> String {
        use std::fmt::Write;
        let open = self.open();
        let mut out = format!(
            "Hypotheses ({} open of {} tracked):\n",
            open.len(),
            self.hypotheses.len()
        );
        for h in open.iter().take(max_entries) {
            let _ = writeln!(out, "- OPEN #{}: {}", h.id, h.statement);
        }
        let resolved: Vec<&KiboHypothesis> = self
            .hypotheses
            .iter()
            .filter(|h| h.status != KiboHypothesisStatus::Open)
            .collect();
        for h in resolved
            .iter()
            .rev()
            .take(max_entries.saturating_sub(open.len().min(max_entries)))
            .rev()
        {
            let _ = writeln!(
                out,
                "- {} #{}: {} (evidence: {})",
                if h.status == KiboHypothesisStatus::Supported {
                    "SUPPORTED"
                } else {
                    "REFUTED"
                },
                h.id,
                h.statement,
                h.evidence_refs.join(", "),
            );
        }
        out
    }

    pub fn len(&self) -> usize {
        self.hypotheses.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hypotheses.is_empty()
    }
}

fn normalize_statement(s: &str) -> String {
    s.to_ascii_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn propose_dedups_normalized_statements_and_bounded_eviction() {
        let mut ledger = KiboHypothesisLedger::new(2);
        let a = ledger.propose("  /api/invoice accepts   foreign IDs  ", 10);
        let b = ledger.propose("/api/invoice accepts foreign IDs", 11);
        assert_eq!(a, b);
        assert_eq!(ledger.len(), 1);
        ledger.propose("second claim", 12);
        let c = ledger.propose("third claim", 13); // evicts oldest
        assert_eq!(ledger.len(), 2);
        assert!(ledger.get(a).is_none());
        assert!(ledger.get(c).is_some());
        assert_eq!(ledger.propose("", 14), c); // empty maps to last id
    }

    #[test]
    fn resolve_records_evidence_and_digest_prioritizes_open() {
        let mut ledger = KiboHypothesisLedger::new(8);
        let h1 = ledger.propose("login form reflects username unescaped", 10);
        let h2 = ledger.propose("admin panel reachable without session", 11);
        assert!(ledger.resolve(h1, KiboHypothesisStatus::Supported, "finding:0", 20));
        assert!(ledger.resolve(h2, KiboHypothesisStatus::Refuted, "fact:3", 21));
        assert!(!ledger.resolve(99, KiboHypothesisStatus::Supported, "x", 22));
        let h3 = ledger.propose("new open claim", 30);
        let digest = ledger.prompt_digest(3);
        assert!(digest.contains("1 open of 3 tracked"));
        assert!(digest.contains(&format!("OPEN #{h3}")));
        assert!(digest.contains("SUPPORTED"));
        assert!(digest.contains("REFUTED"));
        assert!(digest.contains("finding:0"));
    }
}
