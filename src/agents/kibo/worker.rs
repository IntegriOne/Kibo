//! KiboWorker run state machine (modeled on reference/ARTEX `agent/worker.go`,
//! `agent/worker_projection.go`, `agent/sandbox.go` role level).
//!
//! One worker run claims one intent and executes it round by round. Every
//! round passes the budget/clock admission, every tool call is traced
//! ([`KiboRunTrace`]) and fed to the fail-loop breaker, network operations pass the
//! target gate and noise profile, and the run ends in a [`KiboTerminalReason`]
//! whose disposition settles the intent and triggers the wrap-up settlement.

use super::budget::{KiboBudget, KiboBudgetBlock};
use super::egress::KiboEgressLog;
use super::failloop::FailLoop;
use super::gates::{KiboGateDecision, KiboTargetGate};
use super::intents::{KiboIntentQueue, KiboIntentStatus};
use super::noise::KiboNoiseProfile;
use super::task::{KiboCancelCause, KiboClock, KiboRunInfo};
use super::terminal::{
    KiboDisposition, KiboRunTrace, KiboTerminalReason, KiboTerminalSummary, Usage,
    terminal_markdown,
};
use serde::{Deserialize, Serialize};

/// Per-round state exposed to the harness before it asks the model for actions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboRoundGrant {
    pub intent_id: u64,
    pub round: usize,
    /// True when the harness should inject the wrap-up notice this round.
    pub wrapup_notice: bool,
    pub phase: super::task::KiboPhase,
}

/// Why a round admission failed (maps directly to a terminal state).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KiboRoundBlock {
    KiboBudget(KiboBudgetBlock),
    CircuitOpen(String),
}

impl KiboRoundBlock {
    /// Maps a refused round admission to the terminal reason and cancellation
    /// cause the run settles with.
    pub fn terminal(&self) -> (KiboTerminalReason, KiboCancelCause) {
        match self {
            Self::KiboBudget(b) => match b {
                KiboBudgetBlock::Turns => (
                    KiboTerminalReason::MaxTurns,
                    KiboCancelCause::BudgetExhausted,
                ),
                KiboBudgetBlock::Deadline => (
                    KiboTerminalReason::Timeout,
                    KiboCancelCause::DeadlineExceeded,
                ),
                KiboBudgetBlock::ToolCalls | KiboBudgetBlock::Tokens | KiboBudgetBlock::Spend => (
                    KiboTerminalReason::BlockingLimit,
                    KiboCancelCause::BudgetExhausted,
                ),
            },
            Self::CircuitOpen(reason) => (
                KiboTerminalReason::HookStopped,
                KiboCancelCause::PolicyGate(reason.clone()),
            ),
        }
    }
}

/// Outcome of a finished worker run.
pub struct KiboWorkerOutcome {
    pub intent_id: u64,
    pub reason: KiboTerminalReason,
    pub cancel_cause: Option<KiboCancelCause>,
    pub disposition: KiboDisposition,
    pub intent_status: KiboIntentStatus,
    pub usage: Usage,
    pub summary_line: String,
    pub markdown: String,
    pub wrapup_needed: bool,
}

/// State machine for one worker run over one intent.
pub struct KiboWorker {
    pub run_info: KiboRunInfo,
    pub budget: KiboBudget,
    pub clock: KiboClock,
    pub trace: KiboRunTrace,
    pub failloop: FailLoop,
    pub noise: KiboNoiseProfile,
    pub usage: Usage,
    rounds: usize,
    intent_id: Option<u64>,
    objective: String,
    finished: bool,
}

impl KiboWorker {
    pub fn new(
        run_info: KiboRunInfo,
        budget: KiboBudget,
        clock: KiboClock,
        noise: KiboNoiseProfile,
    ) -> Self {
        Self {
            run_info,
            budget,
            clock,
            trace: KiboRunTrace::default(),
            failloop: FailLoop::new(),
            noise,
            usage: Usage::default(),
            rounds: 0,
            intent_id: None,
            objective: String::new(),
            finished: false,
        }
    }

    /// Claims an intent for this run. Fails when the run already has one or the
    /// queue has no claimable intent.
    pub fn begin_intent(&mut self, intents: &mut KiboIntentQueue) -> Result<u64, String> {
        if self.intent_id.is_some() {
            return Err("worker already holds an intent".to_owned());
        }
        let id = intents.claim_next().ok_or("no pending intent to claim")?;
        self.intent_id = Some(id);
        self.objective = intents
            .get(id)
            .map(|i| i.objective.clone())
            .unwrap_or_default();
        Ok(id)
    }

    pub fn intent_id(&self) -> Option<u64> {
        self.intent_id
    }

    pub fn objective(&self) -> &str {
        &self.objective
    }

    pub fn rounds(&self) -> usize {
        self.rounds
    }

    /// Admits one more round. On failure the run should finish with the mapped
    /// terminal reason.
    pub fn begin_round(&mut self, now_ts: i64) -> Result<KiboRoundGrant, KiboRoundBlock> {
        if self.finished {
            return Err(KiboRoundBlock::CircuitOpen(
                "run already finished".to_owned(),
            ));
        }
        let Some(id) = self.intent_id else {
            return Err(KiboRoundBlock::CircuitOpen("no intent claimed".to_owned()));
        };
        self.budget
            .admit(now_ts)
            .map_err(KiboRoundBlock::KiboBudget)?;
        if self.clock.deadline_exceeded(now_ts) {
            return Err(KiboRoundBlock::KiboBudget(KiboBudgetBlock::Deadline));
        }
        self.rounds += 1;
        self.budget.consume_turn();
        Ok(KiboRoundGrant {
            intent_id: id,
            round: self.rounds,
            wrapup_notice: self.budget.near_wrapup(now_ts)
                || self.clock.phase(now_ts) == super::task::KiboPhase::Wrapup,
            phase: self.clock.phase(now_ts),
        })
    }

    /// Pre-flight check for one tool call: fail-loop circuit, target gate for
    /// network-active calls, and noise profile admission per host. Outcome
    /// accounting happens in [`Self::complete_tool`].
    pub fn admit_tool(
        &mut self,
        call_id: &str,
        tool: &str,
        args_key: &str,
        target_host: Option<&str>,
        now_ts: i64,
        network_active: bool,
        target_gate: Option<&KiboTargetGate>,
    ) -> Result<(), String> {
        if self.finished {
            return Err("run already finished".to_owned());
        }
        if self.failloop.is_tripped() {
            return Err(self.failloop.trip_reason().to_owned());
        }
        if network_active {
            if let Some(host) = target_host {
                if let Some(gate) = target_gate {
                    if let KiboGateDecision::Deny(reason) = gate.check(host) {
                        return Err(reason);
                    }
                }
                self.noise.admit(host, now_ts)?;
            }
        }
        self.trace.start(call_id, tool, args_key, now_ts);
        Ok(())
    }

    /// Records a completed tool call (success or failure) into budget/trace/failloop.
    pub fn complete_tool(&mut self, call_id: &str, ok: bool, tokens_used: u64, now_ts: i64) {
        let tool = self.trace.name.clone();
        let args = self.trace.input.clone();
        self.trace.done(call_id);
        self.budget.consume_tool_calls(1);
        self.usage.output_tokens = self.usage.output_tokens.saturating_add(tokens_used);
        self.failloop.record(&tool, &args, ok);
        if ok {
            self.failloop.reset_for(&tool);
        }
        let _ = now_ts;
    }

    /// Re-enqueues a denied network target into the egress ledger (harness calls
    /// this when a gate denies an outbound attempt).
    pub fn note_egress_denial(
        &self,
        egress: &mut KiboEgressLog,
        host: &str,
        tool: &str,
        reason: &str,
        now_ts: i64,
    ) {
        egress.record(host, tool, reason, now_ts);
    }

    /// Settles the run with an explicit terminal reason and returns the outcome.
    /// Takes `&mut self` so the harness can settle through a borrow while the
    /// session keeps ownership of the worker slot.
    pub fn finish(
        &mut self,
        reason: KiboTerminalReason,
        cancel_cause: Option<KiboCancelCause>,
    ) -> KiboWorkerOutcome {
        self.finished = true;
        let disposition = reason.intent_disposition();
        let intent_status = match disposition {
            KiboDisposition::Completed => KiboIntentStatus::Completed,
            KiboDisposition::Exhausted => KiboIntentStatus::Exhausted,
            KiboDisposition::Blocked => KiboIntentStatus::Blocked,
            // Interrupted runs release the intent back to the queue unfinished.
            KiboDisposition::Interrupted => KiboIntentStatus::Pending,
        };
        let (summary_line, markdown) = terminal_markdown(&KiboTerminalSummary {
            reason,
            cancel_cause: cancel_cause.as_ref(),
            stop_reason: None,
            refusal_stop_reasons: &[],
            text: "",
            err: None,
            turns: self.rounds,
            run_started_at: self.clock.started_at,
            now_ts: self.clock.started_at + self.budget.max_duration_secs,
            trace: &self.trace,
            usage: self.usage,
        });
        KiboWorkerOutcome {
            intent_id: self.intent_id.unwrap_or_default(),
            reason,
            cancel_cause,
            disposition,
            intent_status,
            usage: self.usage,
            summary_line,
            markdown,
            wrapup_needed: matches!(
                reason,
                KiboTerminalReason::MaxTurns | KiboTerminalReason::Timeout
            ),
        }
    }

    /// Convenience: finishes the run from a blocked round admission.
    pub fn finish_blocked(&mut self, block: KiboRoundBlock, _now_ts: i64) -> KiboWorkerOutcome {
        let (reason, cause) = block.terminal();
        self.finish(reason, Some(cause))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::kibo::intents::KiboIntentOrigin;

    fn worker(started: i64) -> KiboWorker {
        KiboWorker::new(
            KiboRunInfo::new(1, "exp1-w0", "worker"),
            KiboBudget::new(started).with_limits(3, 8, 120),
            KiboClock::new(started, 120, 0.1),
            KiboNoiseProfile::new(10),
        )
    }

    fn queue() -> KiboIntentQueue {
        let mut q = KiboIntentQueue::new(8);
        q.enqueue(
            "verify xss on /profile",
            5,
            KiboIntentOrigin::Planner,
            None,
            1,
        )
        .expect("intent");
        q
    }

    #[test]
    fn run_rounds_until_turn_budget_then_settles_exhausted() {
        let mut q = queue();
        let mut w = worker(1000);
        let id = w.begin_intent(&mut q).expect("claimed");
        for round in 1usize..=3 {
            let grant = w.begin_round(1000 + round as i64).expect("round");
            assert_eq!(grant.round, round);
        }
        // Turn budget exhausted → MaxTurns + exhausted intent + wrap-up.
        let block = w.begin_round(1004).expect_err("blocked");
        let outcome = w.finish_blocked(block, 1004);
        assert_eq!(outcome.reason, KiboTerminalReason::MaxTurns);
        assert_eq!(outcome.intent_status, KiboIntentStatus::Exhausted);
        assert!(outcome.wrapup_needed);
        assert!(outcome.summary_line.contains("budget cap"));
        // The harness applies the outcome's disposition to the queue.
        assert!(q.finish(id, outcome.intent_status));
        assert_eq!(
            q.get(id).expect("intent").status,
            KiboIntentStatus::Exhausted
        );
    }

    #[test]
    fn deadline_maps_to_timeout_and_budget_cap_notice_in_wrapup_phase() {
        let mut q = queue();
        let mut w = worker(1000);
        w.begin_intent(&mut q).expect("claimed");
        let grant = w.begin_round(1005).expect("round");
        assert!(!grant.wrapup_notice);
        let block = w.begin_round(1121).expect_err("deadline passed");
        let outcome = w.finish_blocked(block, 1121);
        assert_eq!(outcome.reason, KiboTerminalReason::Timeout);
        assert_eq!(
            outcome.cancel_cause.map(|c| c.code()),
            Some("deadline_exceeded")
        );

        // The wrap-up notice flips on once the turn budget crosses 80%.
        let mut w2 = worker(1000);
        w2.begin_intent(&mut queue()).expect("claimed");
        assert!(!w2.begin_round(1001).expect("round").wrapup_notice);
        assert!(!w2.begin_round(1002).expect("round").wrapup_notice);
        assert!(w2.begin_round(1003).expect("round").wrapup_notice);
    }

    #[test]
    fn target_gate_denial_records_egress_and_noise_limits_host() {
        let mut q = queue();
        let mut w = worker(1000);
        w.begin_intent(&mut q).expect("claimed");
        w.begin_round(1001).expect("round");
        let gate = KiboTargetGate::from_hosts(&["qa.local"]);
        let mut egress = KiboEgressLog::new(8);

        // Out-of-scope host: denied, recorded in egress.
        let denied = w.admit_tool(
            "c1",
            "send_http1_request",
            "{}",
            Some("evil.example"),
            1001,
            true,
            Some(&gate),
        );
        assert!(denied.is_err());
        w.note_egress_denial(
            &mut egress,
            "evil.example",
            "send_http1_request",
            "outside scope",
            1001,
        );
        assert_eq!(egress.total(), 1);

        // In-scope host admitted and traced.
        assert!(
            w.admit_tool(
                "c2",
                "send_http1_request",
                "{}",
                Some("qa.local"),
                1002,
                true,
                Some(&gate)
            )
            .is_ok()
        );
        w.complete_tool("c2", true, 50, 1002);
        assert_eq!(w.trace.name, "send_http1_request");
        assert!(!w.trace.pending);
        assert_eq!(w.usage.output_tokens, 50);
    }

    #[test]
    fn failloop_trips_repeated_identical_failures_inside_run() {
        let mut q = queue();
        let mut w = worker(1000);
        w.begin_intent(&mut q).expect("claimed");
        w.begin_round(1000).expect("round");
        assert!(
            w.admit_tool(
                "c1",
                "get_http_request",
                "{\"id\":9}",
                None,
                1000,
                false,
                None
            )
            .is_ok()
        );
        w.complete_tool("c1", false, 1, 1000);
        assert!(
            w.admit_tool(
                "c2",
                "get_http_request",
                "{\"id\":9}",
                None,
                1000,
                false,
                None
            )
            .is_ok()
        );
        w.complete_tool("c2", false, 1, 1000);
        assert!(
            w.admit_tool(
                "c3",
                "get_http_request",
                "{\"id\":9}",
                None,
                1000,
                false,
                None
            )
            .is_ok()
        );
        w.complete_tool("c3", false, 1, 1000);
        // Fourth identical failing attempt is refused by the circuit.
        let verdict = w.admit_tool(
            "c4",
            "get_http_request",
            "{\"id\":9}",
            None,
            1000,
            false,
            None,
        );
        assert!(matches!(verdict, Err(reason) if reason.contains("consecutive")));
    }

    #[test]
    fn double_begin_is_rejected_and_cancel_reports_cause() {
        let mut q = queue();
        let mut w = worker(1000);
        let id = w.begin_intent(&mut q).expect("claimed");
        assert!(w.begin_intent(&mut q).is_err());
        assert_eq!(w.rounds(), 0);
        let outcome = w.finish(
            KiboTerminalReason::ContextCanceled,
            Some(KiboCancelCause::OperatorCancel(
                "operator pressed stop".into(),
            )),
        );
        assert_eq!(outcome.intent_id, id);
        assert!(outcome.summary_line.contains("operator pressed stop"));
        assert!(outcome.summary_line.contains("run interrupted"));
        // Interrupted runs release the intent back to the queue unfinished.
        assert_eq!(outcome.intent_status, KiboIntentStatus::Pending);
        assert!(q.release_running(id));
        assert_eq!(q.get(id).expect("intent").status, KiboIntentStatus::Pending);
        assert_eq!(q.claim_next(), Some(id)); // re-claimable
    }

    #[test]
    fn failing_progress_reset_tool_still_trips_failloop() {
        let mut q = queue();
        let mut w = worker(1000);
        w.begin_intent(&mut q).expect("claimed");
        for i in 1..=3 {
            let cid = format!("scan-{i}");
            assert!(
                w.admit_tool(&cid, "start_scan", "{\"url\":\"x\"}", None, 1000, false, None)
                    .is_ok()
            );
            w.complete_tool(&cid, false, 1, 1000);
        }
        assert!(w.failloop.is_tripped());
        let blocked = w.admit_tool(
            "scan-4",
            "start_scan",
            "{\"url\":\"x\"}",
            None,
            1000,
            false,
            None,
        );
        assert!(matches!(blocked, Err(r) if r.contains("failloop")));
    }
}
