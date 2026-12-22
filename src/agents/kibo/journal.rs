//! Tamper-evident agent run journal (Kibo-native, beyond ARTEX `activity`).
//!
//! ARTEX records human-readable `activity` rows for the panel. This journal is
//! the machine-checkable counterpart: every run event (round, tool call, gate
//! decision, fact, finding, settlement) is appended to a SHA-256 hash chain
//! keyed by a fixed genesis. Any edit, reorder, or deleted entry breaks
//! [`KiboRunJournal::verify`] at the first bad sequence number.
//!
//! Two properties make it safe to persist and share:
//!
//! - **Digest-only payloads.** Tool inputs/outputs are stored as SHA-256
//!   digests and byte counts, never raw bytes, so the journal can leave the
//!   machine without leaking traffic or credentials.
//! - **Deterministic canonical form.** Hashing serializes a fixed struct
//!   (seq, timestamp, previous hash, event) with `serde_json`; replaying the
//!   same events at the same timestamps reproduces the same head hash. That
//!   lets two runs be compared (`diff`) and a run be replayed against a fresh
//!   journal in tests or an evaluation harness.
//!
//! The journal records *decisions*, not LLM text. It complements
//! [`super::terminal::KiboRunTrace`] (in-memory) by giving a durable,
//! cross-process audit trail for the advanced-agent pillars in
//! `docs/agent-advantage.md`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum events retained in one journal. Appends past this fail closed
/// instead of silently dropping or growing without bound.
pub const MAX_JOURNAL_ENTRIES: usize = 4096;
/// Maximum serialized event size (bytes) accepted by [`KiboRunJournal::append`].
pub const MAX_EVENT_BYTES: usize = 4096;
/// Maximum characters kept per free-form label (tool name, reason, model, …).
pub const MAX_LABEL_CHARS: usize = 160;

const GENESIS_DOMAIN: &[u8] = b"kibo-agent-journal-v1";

/// One recorded agent event. Free-form strings are labels, never raw tool I/O;
/// digests are lowercase hex SHA-256.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum KiboJournalEvent {
    RunStarted {
        task_id: u64,
        intent_id: u64,
        model: String,
        total_secs: i64,
    },
    RoundOpened {
        round: u32,
        phase: String,
        wrapup_notice: bool,
    },
    ToolCall {
        round: u32,
        call_id: String,
        tool: String,
        input_digest: String,
        risky: bool,
    },
    ToolResult {
        call_id: String,
        ok: bool,
        output_digest: String,
        output_bytes: u64,
    },
    GateDecision {
        call_id: String,
        gate: String,
        decision: String,
        reason: String,
    },
    FactRecorded {
        fact_id: String,
        kind: String,
        provenance_digest: String,
    },
    FindingRecorded {
        finding_id: String,
        severity: String,
        fingerprint: String,
    },
    RunSettled {
        reason: String,
        disposition: String,
        turns: u32,
        tokens: u64,
    },
}

impl KiboJournalEvent {
    /// Normalizes free-form strings so an event stays bounded and deterministic.
    fn sanitize(mut self) -> Self {
        match &mut self {
            Self::RunStarted { model, .. } => *model = clean_label(model),
            Self::RoundOpened { phase, .. } => *phase = clean_label(phase),
            Self::ToolCall { call_id, tool, input_digest, .. } => {
                *call_id = clean_label(call_id);
                *tool = clean_label(tool);
                *input_digest = clean_label(input_digest);
            }
            Self::ToolResult { call_id, output_digest, .. } => {
                *call_id = clean_label(call_id);
                *output_digest = clean_label(output_digest);
            }
            Self::GateDecision { call_id, gate, decision, reason } => {
                *call_id = clean_label(call_id);
                *gate = clean_label(gate);
                *decision = clean_label(decision);
                *reason = clean_label(reason);
            }
            Self::FactRecorded { fact_id, kind, provenance_digest } => {
                *fact_id = clean_label(fact_id);
                *kind = clean_label(kind);
                *provenance_digest = clean_label(provenance_digest);
            }
            Self::FindingRecorded { finding_id, severity, fingerprint } => {
                *finding_id = clean_label(finding_id);
                *severity = clean_label(severity);
                *fingerprint = clean_label(fingerprint);
            }
            Self::RunSettled { reason, disposition, .. } => {
                *reason = clean_label(reason);
                *disposition = clean_label(disposition);
            }
        }
        self
    }
}

/// Collapse control characters and cap a free-form label at [`MAX_LABEL_CHARS`].
pub fn clean_label(raw: &str) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let mut last_space = false;
    for ch in raw.chars() {
        if count >= MAX_LABEL_CHARS {
            break;
        }
        if ch.is_control() || ch.is_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                count += 1;
                last_space = true;
            }
        } else {
            out.push(ch);
            count += 1;
            last_space = false;
        }
    }
    out.trim_end().to_owned()
}

/// Hex-encode a SHA-256 digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Fixed genesis hash: the `prev` value of entry zero.
pub fn genesis_hash() -> String {
    sha256_hex(GENESIS_DOMAIN)
}

/// One link in the chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboJournalEntry {
    pub seq: u64,
    pub at: i64,
    pub prev: String,
    pub event: KiboJournalEvent,
    pub hash: String,
}

#[derive(Serialize)]
struct EntryBody<'a> {
    seq: u64,
    at: i64,
    prev: &'a str,
    event: &'a KiboJournalEvent,
}

fn entry_hash(seq: u64, at: i64, prev: &str, event: &KiboJournalEvent) -> String {
    let body = EntryBody { seq, at, prev, event };
    // Struct field order is fixed, so serde_json produces one canonical byte
    // sequence for identical values across processes and platforms.
    let canonical = serde_json::to_vec(&body).expect("journal event serializes");
    sha256_hex(&canonical)
}

/// Reason a journal failed verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KiboJournalError {
    pub seq: u64,
    pub reason: String,
}

impl std::fmt::Display for KiboJournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "journal entry {}: {}", self.seq, self.reason)
    }
}

impl std::error::Error for KiboJournalError {}

/// Hash-chained run journal with deterministic replay and diff.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KiboRunJournal {
    entries: Vec<KiboJournalEntry>,
}

impl KiboRunJournal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[KiboJournalEntry] {
        &self.entries
    }

    /// Hash of the last entry, or the genesis hash when empty.
    pub fn head(&self) -> String {
        self.entries
            .last()
            .map_or_else(genesis_hash, |entry| entry.hash.clone())
    }

    /// Append one event at timestamp `at`, returning its entry hash.
    ///
    /// Free-form labels are normalized and oversize events are rejected so a
    /// model cannot inflate or smuggle raw output into the journal.
    pub fn append(&mut self, event: KiboJournalEvent, at: i64) -> Result<String, String> {
        if self.entries.len() >= MAX_JOURNAL_ENTRIES {
            return Err(format!(
                "JOURNAL_FULL: journal is capped at {MAX_JOURNAL_ENTRIES} entries"
            ));
        }
        let event = event.sanitize();
        let encoded_len = serde_json::to_vec(&event)
            .map_err(|_| "JOURNAL_SERIALIZE_FAILED".to_owned())?
            .len();
        if encoded_len > MAX_EVENT_BYTES {
            return Err(format!(
                "JOURNAL_EVENT_TOO_LARGE: {encoded_len} bytes exceeds {MAX_EVENT_BYTES}"
            ));
        }
        let seq = self.entries.len() as u64;
        let prev = self.head();
        let hash = entry_hash(seq, at, &prev, &event);
        self.entries.push(KiboJournalEntry { seq, at, prev, event, hash: hash.clone() });
        Ok(hash)
    }

    /// Recompute every link; the first broken entry is reported.
    pub fn verify(&self) -> Result<(), KiboJournalError> {
        let mut prev = genesis_hash();
        for (index, entry) in self.entries.iter().enumerate() {
            let expected_seq = index as u64;
            let fail = |reason: String| KiboJournalError { seq: expected_seq, reason };
            if entry.seq != expected_seq {
                return Err(fail(format!(
                    "sequence mismatch: found {} expected {expected_seq}",
                    entry.seq
                )));
            }
            if entry.prev != prev {
                return Err(fail("previous hash does not match the prior entry".into()));
            }
            let expected = entry_hash(entry.seq, entry.at, &entry.prev, &entry.event);
            if entry.hash != expected {
                return Err(fail("entry hash does not match its contents".into()));
            }
            prev = entry.hash.clone();
        }
        Ok(())
    }

    /// Deterministic replay: the recorded events in sequence order.
    pub fn replay(&self) -> Vec<&KiboJournalEvent> {
        self.entries.iter().map(|entry| &entry.event).collect()
    }

    /// Compare two journals by their hash chains.
    pub fn diff(&self, other: &KiboRunJournal) -> KiboJournalDiff {
        let common = self
            .entries
            .iter()
            .zip(other.entries.iter())
            .take_while(|(left, right)| left.hash == right.hash)
            .count();
        KiboJournalDiff {
            common_prefix: common,
            self_only: self.entries[common..].iter().map(|e| e.event.clone()).collect(),
            other_only: other.entries[common..].iter().map(|e| e.event.clone()).collect(),
            diverged: common < self.entries.len().max(other.entries.len()),
        }
    }
}

/// Result of comparing two journals from the start of their chains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KiboJournalDiff {
    /// Number of leading entries whose hashes are identical.
    pub common_prefix: usize,
    /// Events after the common prefix in the left journal.
    pub self_only: Vec<KiboJournalEvent>,
    /// Events after the common prefix in the right journal.
    pub other_only: Vec<KiboJournalEvent>,
    /// True when the journals differ in length or any event.
    pub diverged: bool,
}

impl KiboJournalDiff {
    pub fn is_identical(&self) -> bool {
        !self.diverged && self.self_only.is_empty() && self.other_only.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(text: &str) -> String {
        sha256_hex(text.as_bytes())
    }

    fn sample_events() -> Vec<(KiboJournalEvent, i64)> {
        vec![
            (
                KiboJournalEvent::RunStarted {
                    task_id: 7,
                    intent_id: 3,
                    model: "local-small".into(),
                    total_secs: 900,
                },
                1_000,
            ),
            (
                KiboJournalEvent::RoundOpened {
                    round: 1,
                    phase: "explore".into(),
                    wrapup_notice: false,
                },
                1_010,
            ),
            (
                KiboJournalEvent::ToolCall {
                    round: 1,
                    call_id: "c1".into(),
                    tool: "send_repeater".into(),
                    input_digest: digest("GET /profile HTTP/1.1"),
                    risky: true,
                },
                1_020,
            ),
            (
                KiboJournalEvent::GateDecision {
                    call_id: "c1".into(),
                    gate: "target".into(),
                    decision: "allow".into(),
                    reason: "in scope".into(),
                },
                1_021,
            ),
            (
                KiboJournalEvent::ToolResult {
                    call_id: "c1".into(),
                    ok: true,
                    output_digest: digest("200 OK body"),
                    output_bytes: 11,
                },
                1_030,
            ),
            (
                KiboJournalEvent::FactRecorded {
                    fact_id: "f1".into(),
                    kind: "endpoint".into(),
                    provenance_digest: digest("repeater:trace-9"),
                },
                1_031,
            ),
            (
                KiboJournalEvent::FindingRecorded {
                    finding_id: "fi1".into(),
                    severity: "high".into(),
                    fingerprint: digest("stored-xss:/profile"),
                },
                1_040,
            ),
            (
                KiboJournalEvent::RunSettled {
                    reason: "completed".into(),
                    disposition: "exhausted".into(),
                    turns: 4,
                    tokens: 1234,
                },
                1_050,
            ),
        ]
    }

    fn filled() -> KiboRunJournal {
        let mut journal = KiboRunJournal::new();
        for (event, at) in sample_events() {
            journal.append(event, at).expect("append");
        }
        journal
    }

    #[test]
    fn chain_is_deterministic_and_verifies() {
        let left = filled();
        let mut right = KiboRunJournal::new();
        for (event, at) in sample_events() {
            right.append(event, at).expect("append");
        }
        assert_eq!(left.len(), sample_events().len());
        assert_eq!(left.head(), right.head());
        assert_eq!(
            serde_json::to_string(&left).unwrap(),
            serde_json::to_string(&right).unwrap()
        );
        left.verify().expect("untampered chain verifies");
        assert!(left.diff(&right).is_identical());
    }

    #[test]
    fn tampering_breaks_verify_at_first_bad_entry() {
        let journal = filled();
        journal.verify().expect("baseline");

        let mut edited = journal.clone();
        if let KiboJournalEvent::ToolCall { tool, .. } = &mut edited.entries[2].event {
            *tool = "other_tool".into();
        } else {
            panic!("fixture entry 2 is a tool call");
        }
        let err = edited.verify().expect_err("edited event must fail");
        assert_eq!(err.seq, 2);
        assert!(err.reason.contains("hash does not match"));
        let mut rehashed = edited.clone();

        let mut reordered = journal.clone();
        reordered.entries.swap(1, 2);
        assert!(reordered.verify().is_err());

        let mut shortened = journal.clone();
        shortened.entries.remove(1);
        let err = shortened.verify().expect_err("gap must fail");
        assert_eq!(err.seq, 1);
        assert!(err.reason.contains("sequence mismatch"));

        // A later entry cannot repair an earlier link: even after re-hashing
        // the edited entry, the next entry's `prev` still points at the old hash.
        rehashed.entries[2].hash = entry_hash(
            rehashed.entries[2].seq,
            rehashed.entries[2].at,
            &rehashed.entries[2].prev,
            &rehashed.entries[2].event,
        );
        let err = rehashed
            .verify()
            .expect_err("re-hashing one entry breaks the next link");
        assert_eq!(err.seq, 3);
        assert!(err.reason.contains("previous hash"));
    }

    #[test]
    fn replay_preserves_event_order() {
        let journal = filled();
        let replayed = journal.replay();
        assert_eq!(replayed.len(), sample_events().len());
        assert!(matches!(
            replayed.first(),
            Some(KiboJournalEvent::RunStarted { task_id: 7, intent_id: 3, .. })
        ));
        assert!(matches!(
            replayed.last(),
            Some(KiboJournalEvent::RunSettled { turns: 4, tokens: 1234, .. })
        ));
        for (index, (_, at)) in sample_events().iter().enumerate() {
            assert_eq!(journal.entries()[index].at, *at);
            assert_eq!(journal.entries()[index].seq, index as u64);
        }
    }

    #[test]
    fn diff_locates_first_divergence() {
        let base = filled();
        let mut altered = KiboRunJournal::new();
        for (index, (event, at)) in sample_events().into_iter().enumerate() {
            let event = if index == 2 {
                KiboJournalEvent::ToolCall {
                    round: 1,
                    call_id: "c1".into(),
                    tool: "different_tool".into(),
                    input_digest: digest("other"),
                    risky: false,
                }
            } else {
                event
            };
            altered.append(event, at).expect("append");
        }
        let diff = base.diff(&altered);
        assert_eq!(diff.common_prefix, 2);
        assert!(diff.diverged);
        assert!(!diff.is_identical());
        assert_eq!(diff.self_only.len(), base.len() - 2);
        assert_eq!(diff.other_only.len(), altered.len() - 2);
    }

    #[test]
    fn journal_is_digest_only_and_bounded() {
        let secret = "Authorization: Bearer super-secret-token";
        let mut journal = KiboRunJournal::new();
        journal
            .append(
                KiboJournalEvent::ToolCall {
                    round: 1,
                    call_id: "c1".into(),
                    tool: "send_http1_request".into(),
                    input_digest: digest(secret),
                    risky: true,
                },
                10,
            )
            .expect("append");
        let serialized = serde_json::to_string(&journal).unwrap();
        assert!(!serialized.contains("super-secret-token"));
        assert!(!serialized.contains("Authorization"));

        // Labels are normalized and capped.
        let long = format!("line1\n{}", "x".repeat(2_000));
        journal
            .append(
                KiboJournalEvent::RunStarted {
                    task_id: 1,
                    intent_id: 1,
                    model: long,
                    total_secs: 60,
                },
                20,
            )
            .expect("append");
        let serialized = serde_json::to_string(&journal).unwrap();
        assert!(!serialized.contains("line1\n"));
        assert!(serialized.len() < 1_500);

        // Journal size cap fails closed.
        let mut small = KiboRunJournal::new();
        for i in 0..MAX_JOURNAL_ENTRIES {
            small
                .append(
                    KiboJournalEvent::RoundOpened {
                        round: i as u32,
                        phase: "explore".into(),
                        wrapup_notice: false,
                    },
                    i as i64,
                )
                .expect("append under cap");
        }
        let err = small
            .append(
                KiboJournalEvent::RoundOpened {
                    round: 0,
                    phase: "explore".into(),
                    wrapup_notice: false,
                },
                0,
            )
            .unwrap_err();
        assert!(err.starts_with("JOURNAL_FULL"));
        small.verify().expect("full chain still verifies");
    }
}
