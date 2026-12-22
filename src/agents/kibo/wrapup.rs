//! Run settlement (modeled on reference/ARTEX `agent/wrapup.go`).
//!
//! When a run hits its budget (or the task clock enters the wrap-up phase), the
//! worker produces a one-screen settlement from the state it already has: what
//! completed, what was verified, what stays open, and why the run ended. The
//! settlement is written back before the intent is marked, so a capped run
//! still hands the planner everything it learned.

use super::coverage::{KiboCoverageFrontier, KiboCoverageLedger};
use super::egress::KiboEgressLog;
use super::facts::KiboFactStore;
use super::findings::KiboFindingWorkflow;
use super::goals::KiboGoals;
use super::hypothesis::KiboHypothesisLedger;
use super::intents::{KiboIntentQueue, KiboIntentStatus};
use super::planner::KiboProgress;
use super::task::KiboCancelCause;
use super::terminal::{
    KiboRunTrace, KiboTerminalReason, KiboTerminalSummary, Usage, terminal_markdown,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

/// Honest run completion state distinguishing full finish from partial or
/// interrupted work so open goals/intents never look fully completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KiboCompletionStatus {
    Complete,
    Partial,
    Incomplete,
}

impl KiboCompletionStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Incomplete => "incomplete",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboWrapupReport {
    pub reason: KiboTerminalReason,
    pub completion_status: KiboCompletionStatus,
    pub cancel_cause_code: Option<String>,
    pub objective: String,
    pub turns: usize,
    pub summary_line: String,
    pub markdown: String,
    pub reportable_findings: usize,
    pub facts_recorded: usize,
    pub open_hypotheses: usize,
    pub frontier_pending: usize,
    pub goals_unmet: usize,
}

/// Builds the settlement summary for a finished worker run.
#[allow(clippy::too_many_arguments)]
pub fn build_wrapup(
    reason: KiboTerminalReason,
    cancel_cause: Option<&KiboCancelCause>,
    objective: &str,
    turns: usize,
    run_started_at: i64,
    now_ts: i64,
    trace: &KiboRunTrace,
    usage: Usage,
    refusal_stop_reasons: &[&str],
    stop_reason: Option<&str>,
    partial_text: &str,
    goals: &KiboGoals,
    findings: &KiboFindingWorkflow,
    facts: &KiboFactStore,
    hypotheses: &KiboHypothesisLedger,
    ledger: &KiboCoverageLedger,
    frontier: &KiboCoverageFrontier,
    intents: &KiboIntentQueue,
    egress: &KiboEgressLog,
    scope_key: &str,
) -> KiboWrapupReport {
    let (mut summary_line, mut markdown) = terminal_markdown(&KiboTerminalSummary {
        reason,
        cancel_cause,
        stop_reason,
        refusal_stop_reasons,
        text: partial_text,
        err: None,
        turns,
        run_started_at,
        now_ts,
        trace,
        usage,
    });

    let progress = KiboProgress::compute(goals, intents, frontier);
    let open_hypotheses = hypotheses.open().len();
    let frontier_pending = frontier.pending();
    let goals_unmet = goals.unmet().len();
    let completion_status = if reason != KiboTerminalReason::Completed {
        KiboCompletionStatus::Incomplete
    } else if goals_unmet > 0 || frontier_pending > 0 || open_hypotheses > 0 {
        KiboCompletionStatus::Partial
    } else {
        KiboCompletionStatus::Complete
    };
    if completion_status == KiboCompletionStatus::Partial {
        summary_line.push_str(" [partial: open work remains]");
    }
    let _ = writeln!(
        markdown,
        "\n### Settlement\n\nStatus: {}\n{}",
        completion_status.label(),
        settlement_body(
            goals, findings, facts, hypotheses, ledger, frontier, egress, &progress, scope_key
        )
    );
    let markdown = crate::agents::automation::redact_secrets_unbounded(&markdown, "");

    KiboWrapupReport {
        reason,
        completion_status,
        cancel_cause_code: cancel_cause.map(|c| c.code().to_owned()),
        objective: objective.to_owned(),
        turns,
        summary_line,
        markdown,
        reportable_findings: findings.reportable().len(),
        facts_recorded: facts.len(),
        open_hypotheses,
        frontier_pending,
        goals_unmet,
    }
}

fn settlement_body(
    goals: &KiboGoals,
    findings: &KiboFindingWorkflow,
    facts: &KiboFactStore,
    hypotheses: &KiboHypothesisLedger,
    ledger: &KiboCoverageLedger,
    frontier: &KiboCoverageFrontier,
    egress: &KiboEgressLog,
    progress: &KiboProgress,
    scope_key: &str,
) -> String {
    let mut body = String::new();
    let _ = writeln!(
        body,
        "Progress: {} completed / {} exhausted / {} blocked intent(s); {} of {} goal(s) satisfied.",
        progress.intents_completed,
        progress.intents_exhausted,
        progress.intents_blocked,
        progress.goals_met,
        progress.goals_total,
    );
    let _ = writeln!(
        body,
        "Evidence: {} reportable finding(s), {} fact(s), {} open hypothesis/ies.",
        findings.reportable().len(),
        facts.len(),
        hypotheses.open().len(),
    );
    let _ = writeln!(
        body,
        "Coverage: {} host(s), {} route(s) observed; {} frontier candidate(s) left unexplored.",
        ledger.hosts().count(),
        ledger.total_routes(),
        frontier.pending(),
    );
    let unmet: Vec<String> = goals
        .unmet()
        .iter()
        .map(|g| format!("#{} {}", g.id, g.spec.text))
        .collect();
    if !unmet.is_empty() {
        let _ = writeln!(body, "Unmet goals: {}.", unmet.join("; "));
    }
    if egress.total() > 0 {
        let _ = write!(
            body,
            "Egress denials: {} recorded.\n{}",
            egress.total(),
            egress.summary_lines(5)
        );
    }
    let digest = facts.prompt_digest(scope_key, 8);
    let _ = write!(body, "\n{digest}");
    let _ = write!(body, "\n{}", findings.prompt_digest());
    let _ = write!(body, "\n{}", hypotheses.prompt_digest(6));
    let _ = write!(body, "\n{}", ledger.graph_digest(8));
    body
}

/// Follow-up status Kibo assigns to the claimed intent for a terminal reason.
pub fn intent_status_for(reason: KiboTerminalReason) -> KiboIntentStatus {
    match reason.intent_disposition() {
        super::terminal::KiboDisposition::Completed => KiboIntentStatus::Completed,
        super::terminal::KiboDisposition::Exhausted => KiboIntentStatus::Exhausted,
        super::terminal::KiboDisposition::Blocked => KiboIntentStatus::Blocked,
        super::terminal::KiboDisposition::Interrupted => KiboIntentStatus::Pending,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::kibo::coverage::KiboCoverageLedger;
    use crate::agents::kibo::egress::KiboEgressLog;
    use crate::agents::kibo::facts::{KiboFactKind, KiboProvenance};
    use crate::agents::kibo::findings::KiboSeverity;
    use crate::agents::kibo::goals::KiboGoalSpec;
    use crate::agents::kibo::intents::KiboIntentOrigin;
    use crate::agents::kibo::task::KiboCancelCause;

    fn fixture() -> (
        KiboGoals,
        KiboFindingWorkflow,
        KiboFactStore,
        KiboHypothesisLedger,
        KiboCoverageLedger,
        KiboCoverageFrontier,
        KiboIntentQueue,
        KiboEgressLog,
    ) {
        let mut goals = KiboGoals::new();
        goals
            .register(&[KiboGoalSpec {
                text: "Show stored XSS persists".into(),
                vulnclass: "xss".into(),
            }])
            .expect("goal");
        let mut findings = KiboFindingWorkflow::new();
        findings.record(
            "Stored XSS on profile",
            KiboSeverity::High,
            "qa.local",
            "/profile",
            "payload persisted",
            10,
        );
        findings.verify(0);
        let mut facts = KiboFactStore::new(16);
        facts
            .record(
                KiboFactKind::Endpoint,
                "qa.local",
                "/profile accepts html",
                KiboProvenance {
                    worker: "worker".to_owned(),
                    tool: Some("send_repeater".into()),
                    intent_id: Some(0),
                    recorded_at: 11,
                },
                "task-1",
            )
            .expect("fact");
        let mut hypotheses = KiboHypothesisLedger::new(8);
        hypotheses.propose("profile reflects unescaped", 5);
        let mut ledger = KiboCoverageLedger::new();
        ledger.observe("qa.local", "GET", "/profile");
        let mut frontier = KiboCoverageFrontier::new();
        frontier.push("https://qa.local/admin", 5);
        let mut intents = KiboIntentQueue::new(8);
        intents
            .enqueue("verify xss", 5, KiboIntentOrigin::Planner, Some(0), 1)
            .expect("intent");
        let mut egress = KiboEgressLog::new(8);
        egress.record("evil.example", "send_http1_request", "outside scope", 20);
        (
            goals, findings, facts, hypotheses, ledger, frontier, intents, egress,
        )
    }

    #[test]
    fn settlement_includes_all_ledgers_and_disposition() {
        let (goals, findings, facts, hypotheses, ledger, frontier, intents, egress) = fixture();
        let mut trace = KiboRunTrace::default();
        trace.start("c1", "send_repeater", r#"{"index":0}"#, 100);
        let cause = KiboCancelCause::BudgetExhausted;
        let report = build_wrapup(
            KiboTerminalReason::Timeout,
            Some(&cause),
            "verify xss",
            9,
            100,
            160,
            &trace,
            Usage {
                input_tokens: 1200,
                output_tokens: 300,
                ..Default::default()
            },
            &["refusal"],
            None,
            "",
            &goals,
            &findings,
            &facts,
            &hypotheses,
            &ledger,
            &frontier,
            &intents,
            &egress,
            "task-1",
        );
        assert_eq!(report.reason, KiboTerminalReason::Timeout);
        assert_eq!(report.completion_status, KiboCompletionStatus::Incomplete);
        assert_eq!(
            report.cancel_cause_code.as_deref(),
            Some("budget_exhausted")
        );
        assert_eq!(
            intent_status_for(report.reason),
            KiboIntentStatus::Exhausted
        );
        assert!(report.summary_line.contains("budget cap"));
        assert!(report.markdown.contains("### Settlement"));
        assert!(report.markdown.contains("1 reportable finding(s)"));
        assert!(report.markdown.contains("Unmet goals: #0"));
        assert!(report.markdown.contains("Egress denials: 1 recorded"));
        assert!(report.markdown.contains("worker::send_repeater"));
        assert!(report.markdown.contains("1 host(s)"));
        assert_eq!(report.reportable_findings, 1);
        assert_eq!(report.goals_unmet, 1);
    }

    #[test]
    fn completed_runs_settle_without_cancel_cause() {
        let (goals, findings, facts, hypotheses, ledger, frontier, intents, egress) = fixture();
        let trace = KiboRunTrace::default();
        let report = build_wrapup(
            KiboTerminalReason::Completed,
            None,
            "verify xss",
            4,
            0,
            50,
            &trace,
            Usage::default(),
            &[],
            None,
            "XSS persisted; issue recorded.",
            &goals,
            &findings,
            &facts,
            &hypotheses,
            &ledger,
            &frontier,
            &intents,
            &egress,
            "task-1",
        );
        assert_eq!(
            intent_status_for(report.reason),
            KiboIntentStatus::Completed
        );
        assert_eq!(report.completion_status, KiboCompletionStatus::Partial);
        assert!(report.summary_line.contains("[partial: open work remains]"));
        assert!(report.markdown.contains("Status: partial"));
        assert!(report.cancel_cause_code.is_none());
        assert!(report.summary_line.contains("terminal state completed"));
    }
}
