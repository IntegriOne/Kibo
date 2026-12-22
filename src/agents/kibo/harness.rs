//! Kibo loop harness: the single command path that drives the Kibo run state
//! (worker budget, gates, ledgers, journal) from the chat loop.
//!
//! [`KiboLoopHarness`] is a thin borrow-based orchestrator over the session's
//! existing `Option<KiboAgent>` and `Option<KiboWorker>` slots. It never owns
//! state, has no UI or provider dependencies, and every command is a pure
//! state transition plus at most one journal append. Journal payloads stay
//! digest-only ([`sha256_hex`] + byte counts) and label-bounded
//! ([`super::journal::clean_label`]); append failures are returned to the
//! caller (fail-closed), never swallowed.

use super::journal::{KiboJournalEvent, sha256_hex};
use super::{
    KiboAgent,
    facts::{KiboFactKind, KiboProvenance},
    findings::{KiboSeverity, KiboRecordOutcome},
    gates::KiboTargetGate,
    intents::KiboIntentStatus,
    task::{KiboCancelCause, KiboPhase},
    terminal::{KiboDisposition, KiboTerminalReason},
    worker::{KiboRoundBlock, KiboRoundGrant, KiboWorker, KiboWorkerOutcome},
};

/// Receipt from [`KiboLoopHarness::begin_run`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KiboRunStart {
    pub task_id: u64,
    pub intent_id: u64,
    pub total_secs: i64,
}

/// Result of asking the worker to admit another round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KiboRoundAdmission {
    Granted(KiboRoundGrant),
    /// Refused admission: settle with [`KiboRoundBlock::terminal`].
    Blocked(KiboRoundBlock),
}

/// Result of pre-flight tool admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KiboAdmission {
    Admitted { risky: bool },
    Denied { gate: String, reason: String },
}

/// Result of recording a fact: rejected duplicates/capacity are reported as
/// [`Self::Skipped`], while journal failures surface as `Err` (fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KiboFactOutcome {
    Recorded(u64),
    Skipped(String),
}

/// Worker outcome plus the rendered settlement brief for the model.
pub struct KiboRunSettlement {
    pub outcome: KiboWorkerOutcome,
    pub brief: String,
}

/// Thin command orchestrator over borrowed session slots.
pub struct KiboLoopHarness<'a> {
    agent: Option<&'a mut KiboAgent>,
    worker: Option<&'a mut KiboWorker>,
}

impl<'a> KiboLoopHarness<'a> {
    pub fn new(
        agent: Option<&'a mut KiboAgent>,
        worker: Option<&'a mut KiboWorker>,
    ) -> Self {
        Self { agent, worker }
    }

    fn agent(&mut self) -> Result<&mut KiboAgent, String> {
        self.agent
            .as_deref_mut()
            .ok_or_else(|| "kibo harness: no run agent".to_owned())
    }

    fn parts(&mut self) -> Result<(&mut KiboAgent, &mut KiboWorker), String> {
        match (self.agent.as_deref_mut(), self.worker.as_deref_mut()) {
            (Some(agent), Some(worker)) => Ok((agent, worker)),
            (None, _) => Err("kibo harness: no run agent".to_owned()),
            (_, None) => Err("kibo harness: no worker run".to_owned()),
        }
    }

    /// Starts the run journal record for the worker's claimed intent.
    pub fn begin_run(&mut self, model: &str, now: i64) -> Result<KiboRunStart, String> {
        let (agent, worker) = self.parts()?;
        let intent_id = worker
            .intent_id()
            .ok_or_else(|| "kibo harness: begin_run requires a claimed intent".to_owned())?;
        let start = KiboRunStart {
            task_id: worker.run_info.task_id,
            intent_id,
            total_secs: worker.clock.total_secs,
        };
        agent.journal.append(
            KiboJournalEvent::RunStarted {
                task_id: start.task_id,
                intent_id,
                model: model.to_owned(),
                total_secs: start.total_secs,
            },
            now,
        )?;
        Ok(start)
    }

    /// Admits one worker round (budget/clock) and journals `RoundOpened`.
    /// A refused admission is returned as [`KiboRoundAdmission::Blocked`] so
    /// the caller can settle with [`KiboRoundBlock::terminal`].
    pub fn open_round(&mut self, now: i64) -> Result<KiboRoundAdmission, String> {
        let (agent, worker) = self.parts()?;
        match worker.begin_round(now) {
            Ok(grant) => {
                agent.journal.append(
                    KiboJournalEvent::RoundOpened {
                        round: grant.round as u32,
                        phase: phase_label(grant.phase).to_owned(),
                        wrapup_notice: grant.wrapup_notice,
                    },
                    now,
                )?;
                Ok(KiboRoundAdmission::Granted(grant))
            }
            Err(block) => Ok(KiboRoundAdmission::Blocked(block)),
        }
    }

    /// Pre-flight admission for one tool call: fail-loop circuit, target gate
    /// (network-active calls), and noise profile. A denial journals a
    /// `GateDecision` and records egress for network-active targets; an admit
    /// journals `ToolCall` with only an input digest.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_tool(
        &mut self,
        call_id: &str,
        tool: &str,
        args: &str,
        target_host: Option<&str>,
        now: i64,
        network_active: bool,
        target_gate: Option<&KiboTargetGate>,
    ) -> Result<KiboAdmission, String> {
        let (agent, worker) = self.parts()?;
        let round = worker.rounds() as u32;
        match worker.admit_tool(
            call_id,
            tool,
            args,
            target_host,
            now,
            network_active,
            target_gate,
        ) {
            Ok(()) => {
                agent.journal.append(
                    KiboJournalEvent::ToolCall {
                        round,
                        call_id: call_id.to_owned(),
                        tool: tool.to_owned(),
                        input_digest: sha256_hex(args.as_bytes()),
                        risky: network_active,
                    },
                    now,
                )?;
                Ok(KiboAdmission::Admitted {
                    risky: network_active,
                })
            }
            Err(reason) => {
                let gate = classify_denial(&reason).to_owned();
                if network_active
                    && let Some(host) = target_host.map(str::trim).filter(|h| !h.is_empty())
                {
                    worker.note_egress_denial(&mut agent.egress, host, tool, &reason, now);
                }
                agent.journal.append(
                    KiboJournalEvent::GateDecision {
                        call_id: call_id.to_owned(),
                        gate: gate.clone(),
                        decision: "deny".to_owned(),
                        reason: reason.clone(),
                    },
                    now,
                )?;
                Ok(KiboAdmission::Denied { gate, reason })
            }
        }
    }

    /// Journals a gate decision made outside the worker admission path
    /// (hardline safety denials, guardrail steer skips, operator approvals).
    pub fn gate_decision(
        &mut self,
        call_id: &str,
        gate: &str,
        decision: &str,
        reason: &str,
        at: i64,
    ) -> Result<(), String> {
        let agent = self.agent()?;
        agent.journal.append(
            KiboJournalEvent::GateDecision {
                call_id: call_id.to_owned(),
                gate: gate.to_owned(),
                decision: decision.to_owned(),
                reason: reason.to_owned(),
            },
            at,
        )?;
        Ok(())
    }

    /// Accounts a finished tool call into the worker budget/trace/fail-loop
    /// and journals `ToolResult` with only an output digest and byte count.
    pub fn complete_tool(
        &mut self,
        call_id: &str,
        ok: bool,
        tokens_used: u64,
        output: &str,
        now: i64,
    ) -> Result<(), String> {
        let (agent, worker) = self.parts()?;
        worker.complete_tool(call_id, ok, tokens_used, now);
        agent.journal.append(
            KiboJournalEvent::ToolResult {
                call_id: call_id.to_owned(),
                ok,
                output_digest: sha256_hex(output.as_bytes()),
                output_bytes: output.len() as u64,
            },
            now,
        )?;
        Ok(())
    }

    /// Records a fact with provenance derived from the active worker and
    /// journals `FactRecorded` with a provenance digest.
    pub fn record_fact(
        &mut self,
        kind: KiboFactKind,
        subject: &str,
        value: &str,
        tool: Option<&str>,
        scope_key: &str,
        now: i64,
    ) -> Result<KiboFactOutcome, String> {
        let agent = self.agent.as_deref_mut().ok_or_else(|| "kibo harness: no run agent".to_owned())?;
        let (worker_name, intent_id) = match self.worker.as_deref() {
            Some(worker) => (worker.run_info.worker.clone(), worker.intent_id()),
            None => ("worker".to_owned(), None),
        };
        let provenance = KiboProvenance {
            worker: worker_name,
            tool: tool.map(str::to_owned),
            intent_id,
            recorded_at: now,
        };
        let provenance_digest = provenance_digest(&provenance);
        match agent
            .facts
            .record(kind, subject, value, provenance, scope_key)
        {
            Ok(id) => {
                agent.journal.append(
                    KiboJournalEvent::FactRecorded {
                        fact_id: id.to_string(),
                        kind: kind.label().to_owned(),
                        provenance_digest,
                    },
                    now,
                )?;
                Ok(KiboFactOutcome::Recorded(id))
            }
            Err(reason) => Ok(KiboFactOutcome::Skipped(reason)),
        }
    }

    /// Records a finding through the fingerprint-dedup workflow, optionally
    /// verifying it when newly created, and journals `FindingRecorded`.
    pub fn record_finding(
        &mut self,
        title: &str,
        severity: KiboSeverity,
        host: &str,
        path: &str,
        evidence: &str,
        verify: bool,
        now: i64,
    ) -> Result<KiboRecordOutcome, String> {
        let agent = self.agent()?;
        let outcome = agent
            .findings
            .record(title, severity, host, path, evidence, now);
        let id = match &outcome {
            KiboRecordOutcome::Created(id)
            | KiboRecordOutcome::Duplicate(id)
            | KiboRecordOutcome::Excluded(id) => *id,
        };
        let fingerprint = agent
            .findings
            .get(id)
            .map(|finding| finding.fingerprint.clone())
            .unwrap_or_default();
        if verify && matches!(outcome, KiboRecordOutcome::Created(_)) {
            agent.findings.verify(id);
        }
        agent.journal.append(
            KiboJournalEvent::FindingRecorded {
                finding_id: id.to_string(),
                severity: severity.label().to_owned(),
                fingerprint,
            },
            now,
        )?;
        Ok(outcome)
    }

    /// Settles the worker run, applies the intent disposition to the queue,
    /// renders the settlement brief, and journals `RunSettled`.
    pub fn settle(
        &mut self,
        reason: KiboTerminalReason,
        cancel_cause: Option<KiboCancelCause>,
        now: i64,
    ) -> Result<KiboRunSettlement, String> {
        let (agent, worker) = self.parts()?;
        let turns = worker.rounds();
        let outcome = worker.finish(reason, cancel_cause);
        if outcome.intent_status == KiboIntentStatus::Pending {
            agent.intents.release_running(outcome.intent_id);
        } else {
            agent
                .intents
                .finish(outcome.intent_id, outcome.intent_status);
        }
        let brief = agent.settlement_brief(now, reason.label());
        agent.journal.append(
            KiboJournalEvent::RunSettled {
                reason: reason.label().to_owned(),
                disposition: disposition_label(outcome.disposition).to_owned(),
                turns: turns as u32,
                tokens: outcome.usage.total(),
            },
            now,
        )?;
        Ok(KiboRunSettlement { outcome, brief })
    }
}

fn phase_label(phase: KiboPhase) -> &'static str {
    match phase {
        KiboPhase::Explore => "explore",
        KiboPhase::Verify => "verify",
        KiboPhase::Wrapup => "wrapup",
    }
}

fn disposition_label(disposition: KiboDisposition) -> &'static str {
    match disposition {
        KiboDisposition::Completed => "completed",
        KiboDisposition::Exhausted => "exhausted",
        KiboDisposition::Blocked => "blocked",
        KiboDisposition::Interrupted => "interrupted",
    }
}

/// Maps a worker admission denial reason to a bounded gate label.
fn classify_denial(reason: &str) -> &'static str {
    if reason.starts_with("target gate:") {
        "target_gate"
    } else if reason.starts_with("noise profile:") {
        "noise_profile"
    } else if reason.starts_with("failloop:") {
        "fail_loop"
    } else {
        "worker"
    }
}

fn provenance_digest(provenance: &KiboProvenance) -> String {
    let bytes = serde_json::to_vec(provenance).expect("kibo provenance serializes");
    sha256_hex(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::kibo::budget::KiboBudget;
    use crate::agents::kibo::intents::KiboIntentOrigin;
    use crate::agents::kibo::journal::{
        KiboJournalEvent, MAX_JOURNAL_ENTRIES, MAX_LABEL_CHARS, genesis_hash,
    };
    use crate::agents::kibo::noise::KiboNoiseProfile;
    use crate::agents::kibo::task::{KiboBrief, KiboClock, KiboRunInfo};

    const STARTED: i64 = 1_000;

    fn fixture(max_turns: usize, total_secs: i64) -> (KiboAgent, KiboWorker) {
        let mut agent = KiboAgent::new(
            KiboBrief::new(7, "Assess qa.local"),
            STARTED,
            total_secs,
            0.15,
        );
        agent
            .intents
            .enqueue(
                "verify xss on /profile",
                5,
                KiboIntentOrigin::Planner,
                Some(0),
                STARTED,
            )
            .expect("intent queued");
        let budget = KiboBudget::new(STARTED).with_limits(max_turns, 8, total_secs);
        let clock = KiboClock::new(STARTED, total_secs, 0.15);
        let mut worker = KiboWorker::new(
            KiboRunInfo::new(7, "kibo-7", "worker"),
            budget,
            clock,
            KiboNoiseProfile::new(60),
        );
        let id = worker.begin_intent(&mut agent.intents).expect("claimed");
        assert_eq!(id, 0);
        (agent, worker)
    }

    fn run_script(model: &str, output: &str) -> KiboAgent {
        let (mut agent, mut worker) = fixture(4, 900);
        {
            let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
            harness.begin_run(model, 1_000).expect("begin");
            assert!(matches!(
                harness.open_round(1_000).expect("open"),
                KiboRoundAdmission::Granted(_)
            ));
            let args = r#"{"url":"https://qa.local/profile","payload":"<script>x</script>"}"#;
            assert!(matches!(
                harness
                    .admit_tool(
                        "c1",
                        "send_repeater",
                        args,
                        Some("qa.local"),
                        1_001,
                        true,
                        Some(&KiboTargetGate::from_hosts(&["qa.local"]))
                    )
                    .expect("admit"),
                KiboAdmission::Admitted { risky: true }
            ));
            harness
                .complete_tool("c1", true, 42, output, 1_002)
                .expect("complete");
            let fact = harness
                .record_fact(
                    KiboFactKind::Observation,
                    "qa.local",
                    "verified via send_repeater",
                    Some("send_repeater"),
                    "shared",
                    1_003,
                )
                .expect("fact");
            assert_eq!(fact, KiboFactOutcome::Recorded(0));
            let finding = harness
                .record_finding(
                    "Stored XSS on /profile",
                    KiboSeverity::High,
                    "qa.local",
                    "/profile",
                    "payload persisted in response",
                    true,
                    1_004,
                )
                .expect("finding");
            assert!(matches!(finding, KiboRecordOutcome::Created(0)));
            harness
                .gate_decision("c1", "operator", "approve", "approved send_repeater", 1_004)
                .expect("gate");
            harness
                .settle(
                    KiboTerminalReason::MaxTurns,
                    Some(KiboCancelCause::BudgetExhausted),
                    1_005,
                )
                .expect("settle");
        }
        agent
    }

    #[test]
    fn full_lifecycle_journals_digest_only_events_and_settles_exhausted() {
        let output = "HTTP/1.1 200 OK\r\n\r\n<script>alert(document.cookie)</script>";
        let agent = run_script("local-small", output);
        agent.journal.verify().expect("journal verifies");

        let kinds: Vec<&'static str> = agent
            .journal
            .entries()
            .iter()
            .map(|entry| match &entry.event {
                KiboJournalEvent::RunStarted { .. } => "run_started",
                KiboJournalEvent::RoundOpened { round: 1, phase, wrapup_notice: false } => {
                    assert_eq!(phase, "explore");
                    "round_opened"
                }
                KiboJournalEvent::ToolCall { round: 1, risky: true, input_digest, .. } => {
                    assert_eq!(input_digest.len(), 64);
                    "tool_call"
                }
                KiboJournalEvent::ToolResult { ok: true, output_digest, output_bytes, .. } => {
                    assert_eq!(output_digest.len(), 64);
                    assert_eq!(*output_bytes, output.len() as u64);
                    "tool_result"
                }
                KiboJournalEvent::FactRecorded { fact_id, kind, .. } => {
                    assert_eq!(fact_id, "0");
                    assert_eq!(kind, "observation");
                    "fact_recorded"
                }
                KiboJournalEvent::FindingRecorded { severity, fingerprint, .. } => {
                    assert_eq!(severity, "High");
                    assert_eq!(fingerprint.len(), 24);
                    "finding_recorded"
                }
                KiboJournalEvent::GateDecision { gate, decision, .. } => {
                    assert_eq!(gate, "operator");
                    assert_eq!(decision, "approve");
                    "gate_decision"
                }
                KiboJournalEvent::RunSettled { reason, disposition, turns, tokens } => {
                    assert_eq!(reason, "max_turns");
                    assert_eq!(disposition, "exhausted");
                    assert_eq!(*turns, 1);
                    assert_eq!(*tokens, 42);
                    "run_settled"
                }
                other => panic!("unexpected journal event: {other:?}"),
            })
            .collect();
        assert_eq!(
            kinds,
            vec![
                "run_started",
                "round_opened",
                "tool_call",
                "tool_result",
                "fact_recorded",
                "finding_recorded",
                "gate_decision",
                "run_settled",
            ]
        );

        // Digest-only: raw tool arguments, output bytes, and finding evidence
        // never enter the serialized journal.
        let raw = serde_json::to_string(agent.journal.entries()).expect("serialize");
        assert!(!raw.contains("<script>"));
        assert!(!raw.contains("payload persisted"));
        assert!(!raw.contains("HTTP/1.1 200 OK"));
        assert_eq!(agent.journal.head(), agent.journal.entries().last().unwrap().hash);
        assert_eq!(
            agent.journal.entries()[0].prev,
            genesis_hash(),
            "chain starts at genesis"
        );
        // Intent was exhausted and marked accordingly in the queue.
        let intent = agent.intents.get(0).expect("intent");
        assert_eq!(intent.status, KiboIntentStatus::Exhausted);
    }

    #[test]
    fn deterministic_replay_and_diff_compare_hash_chains() {
        let a = run_script("local-small", "same-response");
        let b = run_script("local-small", "same-response");
        let diff = a.journal.diff(&b.journal);
        assert!(diff.is_identical());
        assert_eq!(a.journal.head(), b.journal.head());
        assert_eq!(a.journal.replay(), b.journal.replay());

        let c = run_script("local-small", "different-response");
        let diff = a.journal.diff(&c.journal);
        assert!(diff.diverged);
        assert_eq!(diff.common_prefix, 3, "diverges at ToolResult");
        assert!(a.journal.verify().is_ok());
        assert!(c.journal.verify().is_ok());
    }

    #[test]
    fn open_round_reports_wrapup_notice_and_each_block_maps_to_terminal() {
        // Near wrap-up (3 of 4 turns used) flips the round grant notice.
        let (mut agent, mut worker) = fixture(4, 900);
        {
            let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
            harness.begin_run("m", STARTED).expect("begin");
            let mut last = None;
            for offset in 0..4 {
                match harness.open_round(STARTED + offset).expect("open") {
                    KiboRoundAdmission::Granted(grant) => {
                        assert_eq!(grant.round, offset as usize + 1);
                        last = Some(grant);
                    }
                    KiboRoundAdmission::Blocked(block) => {
                        assert_eq!(block.terminal(), (
                            KiboTerminalReason::MaxTurns,
                            KiboCancelCause::BudgetExhausted,
                        ));
                        let settled = harness
                            .settle(
                                block.terminal().0,
                                Some(block.terminal().1),
                                STARTED + 10,
                            )
                            .expect("settle");
                        assert!(settled.brief.contains("max_turns"));
                        assert!(settled.outcome.wrapup_needed);
                    }
                }
            }
            let last = last.expect("granted");
            assert!(last.wrapup_notice, "4th of 4 turns is at the wrap-up threshold");
        }

        // Deadline block → Timeout + DeadlineExceeded.
        let (mut agent, mut worker) = fixture(4, 20);
        {
            let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
            harness.begin_run("m", STARTED).expect("begin");
            match harness.open_round(STARTED + 20).expect("open") {
                KiboRoundAdmission::Blocked(block) => {
                    assert_eq!(
                        block.terminal(),
                        (KiboTerminalReason::Timeout, KiboCancelCause::DeadlineExceeded)
                    );
                    let settled = harness
                        .settle(
                            KiboTerminalReason::Timeout,
                            Some(KiboCancelCause::DeadlineExceeded),
                            STARTED + 20,
                        )
                        .expect("settle");
                    assert_eq!(settled.outcome.intent_status, KiboIntentStatus::Exhausted);
                }
                KiboRoundAdmission::Granted(_) => panic!("expected deadline block"),
            }
        }

        // Direct mapping table for the remaining variants.
        for (block, expected) in [
            (
                KiboRoundBlock::KiboBudget(crate::agents::kibo::budget::KiboBudgetBlock::Turns),
                (KiboTerminalReason::MaxTurns, KiboCancelCause::BudgetExhausted),
            ),
            (
                KiboRoundBlock::KiboBudget(crate::agents::kibo::budget::KiboBudgetBlock::Deadline),
                (KiboTerminalReason::Timeout, KiboCancelCause::DeadlineExceeded),
            ),
            (
                KiboRoundBlock::KiboBudget(crate::agents::kibo::budget::KiboBudgetBlock::ToolCalls),
                (KiboTerminalReason::BlockingLimit, KiboCancelCause::BudgetExhausted),
            ),
            (
                KiboRoundBlock::KiboBudget(crate::agents::kibo::budget::KiboBudgetBlock::Tokens),
                (KiboTerminalReason::BlockingLimit, KiboCancelCause::BudgetExhausted),
            ),
            (
                KiboRoundBlock::CircuitOpen("circuit tripped".into()),
                (
                    KiboTerminalReason::HookStopped,
                    KiboCancelCause::PolicyGate("circuit tripped".into()),
                ),
            ),
        ] {
            assert_eq!(block.terminal(), expected);
        }

        // Tool-call budget block through the worker.
        let (mut agent, mut worker) = fixture(4, 900);
        worker.budget.tool_calls_used = worker.budget.max_tool_calls;
        {
            let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
            harness.begin_run("m", STARTED).expect("begin");
            match harness.open_round(STARTED).expect("open") {
                KiboRoundAdmission::Blocked(KiboRoundBlock::KiboBudget(
                    crate::agents::kibo::budget::KiboBudgetBlock::ToolCalls,
                )) => {}
                other => panic!("expected tool-call block, got {other:?}"),
            }
        }
    }

    #[test]
    fn target_gate_and_fail_loop_denials_journal_gate_decisions() {
        let (mut agent, mut worker) = fixture(2, 900);
        {
            let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
            harness.begin_run("m", STARTED).expect("begin");
            harness.open_round(STARTED).expect("open");
            let gate = KiboTargetGate::from_hosts(&["qa.local"]);

            // Out-of-scope network target is denied, recorded in egress, and journaled.
            match harness
                .admit_tool(
                    "c1",
                    "send_http1_request",
                    r#"{"url":"https://evil.example/"}"#,
                    Some("evil.example"),
                    STARTED + 1,
                    true,
                    Some(&gate),
                )
                .expect("admit")
            {
                KiboAdmission::Denied { gate, reason } => {
                    assert_eq!(gate, "target_gate");
                    assert!(reason.contains("outside the authorized scope"));
                }
                KiboAdmission::Admitted { .. } => panic!("expected target gate denial"),
            }
        }
        // Harness recorded egress on the agent's ledger.
        assert_eq!(agent.egress.total(), 1);
        match agent.journal.entries().last().expect("entry").event.clone() {
            KiboJournalEvent::GateDecision { call_id, gate, decision, .. } => {
                assert_eq!(call_id, "c1");
                assert_eq!(gate, "target_gate");
                assert_eq!(decision, "deny");
            }
            other => panic!("expected gate decision, got {other:?}"),
        }

        // In-scope target is admitted and journaled with a digest.
        {
            let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
            let gate = KiboTargetGate::from_hosts(&["qa.local"]);
            assert!(matches!(
                harness
                    .admit_tool(
                        "c2",
                        "send_http1_request",
                        r#"{"url":"https://qa.local/a"}"#,
                        Some("qa.local"),
                        STARTED + 2,
                        true,
                        Some(&gate),
                    )
                    .expect("admit"),
                KiboAdmission::Admitted { risky: true }
            ));
            harness
                .complete_tool("c2", false, 0, "connection reset", STARTED + 2)
                .expect("complete");
        }

        // Three identical consecutive failures trip the fail-loop circuit;
        // the fourth admission is denied with gate label `fail_loop`.
        {
            let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
            for i in 0..2 {
                let id = format!("c3-{i}");
                match harness
                    .admit_tool(&id, "get_http_request", r#"{"id":9}"#, None, STARTED + 3, false, None)
                    .expect("admit")
                {
                    KiboAdmission::Admitted { risky: false } => {}
                    other => panic!("expected admit, got {other:?}"),
                }
                harness
                    .complete_tool(&id, false, 0, "500", STARTED + 3)
                    .expect("complete");
            }
            // c2 was already one failure with different signature; three
            // identical get_http_request failures trip the circuit on the 3rd.
            match harness
                .admit_tool("c3-2", "get_http_request", r#"{"id":9}"#, None, STARTED + 3, false, None)
                .expect("admit")
            {
                KiboAdmission::Admitted { .. } => {
                    harness
                        .complete_tool("c3-2", false, 0, "500", STARTED + 3)
                        .expect("complete");
                }
                other => panic!("expected third identical call admitted, got {other:?}"),
            }
            let denied = match harness
                .admit_tool("c3-3", "get_http_request", r#"{"id":9}"#, None, STARTED + 3, false, None)
                .expect("admit")
            {
                KiboAdmission::Denied { gate, reason } => {
                    assert_eq!(gate, "fail_loop");
                    assert!(reason.contains("failloop:"));
                    reason
                }
                other => panic!("expected fail-loop denial, got {other:?}"),
            };
            assert!(!denied.is_empty());
        }
        assert!(agent.journal.verify().is_ok());
    }

    #[test]
    fn journal_labels_are_capped_and_full_journal_fails_closed() {
        let (mut agent, mut worker) = fixture(4, 900);
        let model = "m".repeat(MAX_LABEL_CHARS + 100);
        {
            let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
            harness.begin_run(&model, STARTED).expect("begin");
        }
        match &agent.journal.entries()[0].event {
            KiboJournalEvent::RunStarted { model, .. } => {
                assert_eq!(model.chars().count(), MAX_LABEL_CHARS);
            }
            other => panic!("unexpected event {other:?}"),
        }

        // Fill the journal to the cap: appends beyond it fail closed with
        // JOURNAL_FULL and never silently drop events.
        while agent.journal.len() < MAX_JOURNAL_ENTRIES {
            agent
                .journal
                .append(
                    KiboJournalEvent::GateDecision {
                        call_id: "fill".into(),
                        gate: "test".into(),
                        decision: "allow".into(),
                        reason: String::new(),
                    },
                    STARTED,
                )
                .expect("fill");
        }
        let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
        let err = harness
            .gate_decision("overflow", "test", "deny", "too many", STARTED)
            .expect_err("journal full must fail closed");
        assert!(err.contains("JOURNAL_FULL"));
    }

    #[test]
    fn settle_applies_completed_blocked_and_interrupted_dispositions() {
        // Completed → intent Completed.
        let (mut agent, mut worker) = fixture(2, 900);
        {
            let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
            harness.begin_run("m", STARTED).expect("begin");
            harness.open_round(STARTED).expect("open");
            let settled = harness
                .settle(KiboTerminalReason::Completed, None, STARTED + 1)
                .expect("settle");
            assert_eq!(settled.outcome.disposition, KiboDisposition::Completed);
            assert_eq!(settled.outcome.intent_status, KiboIntentStatus::Completed);
        }
        assert_eq!(
            agent.intents.get(0).expect("intent").status,
            KiboIntentStatus::Completed
        );

        // Blocked (policy gate) → intent Blocked.
        let (mut agent, mut worker) = fixture(2, 900);
        {
            let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
            harness.begin_run("m", STARTED).expect("begin");
            harness.open_round(STARTED).expect("open");
            let settled = harness
                .settle(
                    KiboTerminalReason::HookStopped,
                    Some(KiboCancelCause::PolicyGate("blocked by gate".into())),
                    STARTED + 1,
                )
                .expect("settle");
            assert_eq!(settled.outcome.disposition, KiboDisposition::Blocked);
            assert_eq!(settled.outcome.intent_status, KiboIntentStatus::Blocked);
            assert!(settled.brief.contains("[Kibo settlement"));
        }
        assert_eq!(
            agent.intents.get(0).expect("intent").status,
            KiboIntentStatus::Blocked
        );

        // Interrupted (aborted) → intent released back to Pending and re-claimable.
        let (mut agent, mut worker) = fixture(2, 900);
        {
            let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
            harness.begin_run("m", STARTED).expect("begin");
            harness.open_round(STARTED).expect("open");
            let settled = harness
                .settle(
                    KiboTerminalReason::ContextCanceled,
                    Some(KiboCancelCause::OperatorCancel("stop pressed".into())),
                    STARTED + 1,
                )
                .expect("settle");
            assert_eq!(settled.outcome.disposition, KiboDisposition::Interrupted);
            assert_eq!(settled.outcome.intent_status, KiboIntentStatus::Pending);
        }
        assert_eq!(
            agent.intents.get(0).expect("intent").status,
            KiboIntentStatus::Pending
        );
        assert_eq!(agent.intents.claim_next(), Some(0));
    }

    #[test]
    fn fact_duplicate_is_skipped_and_finding_duplicate_collapses() {
        let (mut agent, mut worker) = fixture(4, 900);
        {
            let mut harness = KiboLoopHarness::new(Some(&mut agent), Some(&mut worker));
            harness.begin_run("m", STARTED).expect("begin");
            harness.open_round(STARTED).expect("open");
            assert_eq!(
                harness
                    .record_fact(
                        KiboFactKind::Endpoint,
                        "qa.local",
                        "/profile accepts html",
                        Some("send_repeater"),
                        "shared",
                        STARTED + 1,
                    )
                    .expect("fact"),
                KiboFactOutcome::Recorded(0)
            );
            assert!(matches!(
                harness
                    .record_fact(
                        KiboFactKind::Endpoint,
                        "qa.local",
                        "/profile accepts html",
                        Some("send_repeater"),
                        "shared",
                        STARTED + 1,
                    )
                    .expect("dup fact"),
                KiboFactOutcome::Skipped(_)
            ));
            assert!(matches!(
                harness
                    .record_finding(
                        "Reflected XSS",
                        KiboSeverity::Medium,
                        "qa.local",
                        "/search",
                        "param reflected",
                        false,
                        STARTED + 2,
                    )
                    .expect("finding"),
                KiboRecordOutcome::Created(0)
            ));
            assert!(matches!(
                harness
                    .record_finding(
                        "Reflected XSS",
                        KiboSeverity::Medium,
                        "qa.local",
                        "/search",
                        "param reflected again",
                        false,
                        STARTED + 3,
                    )
                    .expect("dup finding"),
                KiboRecordOutcome::Duplicate(0)
            ));
            // Verify only applies to newly created findings.
            let settled = harness
                .settle(KiboTerminalReason::Completed, None, STARTED + 4)
                .expect("settle");
            assert_eq!(settled.outcome.intent_status, KiboIntentStatus::Completed);
        }
        assert_eq!(agent.facts.len(), 1);
        assert_eq!(agent.findings.findings().len(), 1);
        assert_eq!(agent.findings.findings()[0].observations, 2);
        assert_eq!(
            agent.findings.findings()[0].status,
            crate::agents::kibo::findings::KiboFindingStatus::Proposed,
            "duplicate record must not mark the finding verified"
        );
        assert!(agent.journal.verify().is_ok());
        // Entry order: RunStarted, RoundOpened, FactRecorded, FindingRecorded,
        // FindingRecorded, RunSettled = 6 (skipped fact writes no entry).
        assert!(agent.journal.verify().is_ok());
        // Entry order: RunStarted, RoundOpened, FactRecorded, FindingRecorded,
        // FindingRecorded, RunSettled = 6 (skipped fact writes no entry).
        assert_eq!(agent.journal.len(), 6);
    }
}
