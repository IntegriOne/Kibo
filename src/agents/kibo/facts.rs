//! KiboFact records (modeled on reference/ARTEX `agent/fact_input.go`, `agent/fact_scope.go`,
//! `agent/fact_assets.go`, `agent/fact_provenance_*`).
//!
//! Facts are *observations*, not conclusions: every record carries provenance
//! (which worker, which tool, which intent observed it) and a scope key so a
//! fact can only be attributed to the task that produced it. Shared or proxy
//! captures cannot establish the source of a fact, so provenance is mandatory.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KiboFactKind {
    Asset,
    Endpoint,
    Header,
    Technology,
    Parameter,
    CredentialHint,
    Observation,
}

impl KiboFactKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Asset => "asset",
            Self::Endpoint => "endpoint",
            Self::Header => "header",
            Self::Technology => "technology",
            Self::Parameter => "parameter",
            Self::CredentialHint => "credential_hint",
            Self::Observation => "observation",
        }
    }
}

/// Where a fact came from (Kibo provenance ledger requirements).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboProvenance {
    /// Component that recorded the fact: `worker`, `planner`, `mainagent`.
    pub worker: String,
    /// Tool call that observed it (e.g. `send_repeater`), if any.
    pub tool: Option<String>,
    /// KiboIntent that was executing when the fact was observed, if any.
    pub intent_id: Option<u64>,
    pub recorded_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboFact {
    pub id: u64,
    pub kind: KiboFactKind,
    /// Subject the fact is about (host, URL, header name…).
    pub subject: String,
    /// Observation value (never instructions; see [`super::untrusted`]).
    pub value: String,
    pub provenance: KiboProvenance,
    /// Scope key binding the fact to the task that produced it.
    pub scope_key: String,
}

/// In-memory fact store with provenance, scope binding, and dedup.
///
/// Kibo persists facts in PostgreSQL; this port keeps the same record shape
/// with dedup on `(kind, subject, value)` so repeated observations do not
/// multiply, and echoes provenance in every rendered digest.
#[derive(Clone, Debug, Default)]
pub struct KiboFactStore {
    facts: Vec<KiboFact>,
    seen: BTreeSet<(KiboFactKind, String, String)>,
    next_id: u64,
    max_facts: usize,
}

pub const DEFAULT_MAX_FACTS: usize = 512;

impl KiboFactStore {
    pub fn new(max_facts: usize) -> Self {
        Self {
            max_facts: max_facts.max(1),
            ..Default::default()
        }
    }

    /// Records a fact; returns `Ok(fact_id)` or `Err(reason)` when the record is
    /// rejected (empty value, or already known).
    pub fn record(
        &mut self,
        kind: KiboFactKind,
        subject: impl Into<String>,
        value: impl Into<String>,
        provenance: KiboProvenance,
        scope_key: impl Into<String>,
    ) -> Result<u64, String> {
        let subject = subject.into();
        let value = value.into();
        if value.trim().is_empty() || subject.trim().is_empty() {
            return Err("fact subject and value must not be empty".to_owned());
        }
        let key = (kind, subject.clone(), value.clone());
        if self.seen.contains(&key) {
            return Err("duplicate fact".to_owned());
        }
        if self.facts.len() >= self.max_facts {
            return Err("fact store capacity exhausted".to_owned());
        }
        let id = self.next_id;
        self.next_id += 1;
        self.seen.insert(key);
        self.facts.push(KiboFact {
            id,
            kind,
            subject,
            value,
            provenance,
            scope_key: scope_key.into(),
        });
        Ok(id)
    }

    pub fn len(&self) -> usize {
        self.facts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.facts.is_empty()
    }

    pub fn facts(&self) -> &[KiboFact] {
        &self.facts
    }

    /// Facts visible to one scope key (Kibo `fact_scope.go`: a task only sees
    /// its own facts; `scope_key` "shared" entries are readable by every task).
    pub fn for_scope(&self, scope_key: &str) -> Vec<&KiboFact> {
        self.facts
            .iter()
            .filter(|f| f.scope_key == scope_key || f.scope_key == "shared")
            .collect()
    }

    /// Facts for one subject (host/URL), newest last.
    pub fn for_subject(&self, subject: &str) -> Vec<&KiboFact> {
        self.facts.iter().filter(|f| f.subject == subject).collect()
    }

    /// Bounded prompt digest with provenance echo (Kibo echoes the source of
    /// each fact so the model cannot misattribute an observation).
    pub fn prompt_digest(&self, scope_key: &str, max_entries: usize) -> String {
        use std::fmt::Write;
        let facts = self.for_scope(scope_key);
        let mut out = format!(
            "Facts recorded ({} of {}):\n",
            facts.len().min(max_entries),
            facts.len()
        );
        for f in facts.iter().rev().take(max_entries).rev() {
            let _ = writeln!(
                out,
                "- [{}] {} = {} (via {}{})",
                f.kind.label(),
                f.subject,
                f.value,
                f.provenance.worker,
                f.provenance
                    .tool
                    .as_ref()
                    .map(|t| format!("::{t}"))
                    .unwrap_or_default(),
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prov(worker: &str, tool: &str, intent: Option<u64>) -> KiboProvenance {
        KiboProvenance {
            worker: worker.to_owned(),
            tool: Some(tool.to_owned()),
            intent_id: intent,
            recorded_at: 100,
        }
    }

    #[test]
    fn records_dedup_and_reject_empty_or_unknown_shapes() {
        let mut store = KiboFactStore::new(8);
        let id = store
            .record(
                KiboFactKind::Endpoint,
                "qa.local",
                "/api/login exists",
                prov("worker", "send_repeater", Some(1)),
                "task-1",
            )
            .expect("recorded");
        assert_eq!(id, 0);
        assert!(
            store
                .record(
                    KiboFactKind::Endpoint,
                    "qa.local",
                    "/api/login exists",
                    prov("worker", "send_repeater", Some(2)),
                    "task-1"
                )
                .is_err()
        );
        assert!(
            store
                .record(
                    KiboFactKind::Header,
                    "qa.local",
                    "  ",
                    prov("worker", "t", None),
                    "task-1"
                )
                .is_err()
        );
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn scope_filtering_and_capacity_bound() {
        let mut store = KiboFactStore::new(3);
        store
            .record(
                KiboFactKind::Asset,
                "h1",
                "host up",
                prov("worker", "t", None),
                "task-1",
            )
            .unwrap();
        store
            .record(
                KiboFactKind::Asset,
                "h2",
                "host up",
                prov("worker", "t", None),
                "task-2",
            )
            .unwrap();
        store
            .record(
                KiboFactKind::Asset,
                "h3",
                "shared note",
                prov("planner", "hint", None),
                "shared",
            )
            .unwrap();
        assert_eq!(store.for_scope("task-1").len(), 2); // own + shared
        assert_eq!(store.for_scope("task-2").len(), 2);
        assert!(
            store
                .record(
                    KiboFactKind::Asset,
                    "h4",
                    "over capacity",
                    prov("worker", "t", None),
                    "task-1"
                )
                .is_err()
        );
    }

    #[test]
    fn digest_echoes_provenance_and_is_bounded() {
        let mut store = KiboFactStore::new(16);
        store
            .record(
                KiboFactKind::Technology,
                "qa.local",
                "nginx/1.25",
                prov("worker", "get_site_map", None),
                "task-1",
            )
            .unwrap();
        store
            .record(
                KiboFactKind::Observation,
                "qa.local",
                "permissive CORS",
                prov("worker", "send_repeater", Some(3)),
                "task-1",
            )
            .unwrap();
        let digest = store.prompt_digest("task-1", 1);
        assert!(digest.contains("worker::send_repeater"));
        assert!(digest.contains("observation"));
        assert!(digest.contains("1 of 2"));
    }
}
