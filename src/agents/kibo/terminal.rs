//! Terminal-state classification (modeled on reference/ARTEX `agent/terminalreason.go`).
//!
//! Every worker run ends in a [`KiboTerminalReason`]. The reason decides how the
//! planner treats the intent afterwards: `MaxTurns`/`Timeout` mean the intent is
//! *exhausted* (the planner should continue in another direction, not treat it
//! as failed), while transport failures mean *blocked* (barely explored; check
//! the trace before redispatching). [`KiboRunTrace`] retains the latest tool call so
//! an interrupted run can name the operation that was still in flight, and
//! [`terminal_markdown`] renders the same compact summary + Markdown detail
//! block Kibo writes for runs that ended with no text summary.

use super::task::KiboCancelCause;
use serde::{Deserialize, Serialize};
use std::fmt::Write;

/// Why a run ended (Kibo `harness.KiboTerminalReason` set).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KiboTerminalReason {
    /// Model ended the turn normally but produced no text summary.
    #[default]
    Completed,
    /// Reached the turn cap; wrap-up ran and the intent is exhausted.
    MaxTurns,
    /// Reached the wall-clock budget; in-flight tool interrupted, intent exhausted.
    Timeout,
    /// Provider/network failure after retries; intent blocked.
    ModelError,
    /// Context length hard cap intercepted the request.
    BlockingLimit,
    /// Prompt too long and compaction retries exhausted.
    PromptTooLong,
    /// Model does not support this turn's multimodal content.
    ImageError,
    /// A stop gate prevented the turn from ending and the run could not continue.
    StopHookPrevented,
    /// A tool or policy gate actively stopped execution (out-of-scope target, banned command).
    HookStopped,
    /// Cancelled while the model was streaming output.
    AbortedStreaming,
    /// Cancelled during tool execution.
    AbortedTools,
    /// Context cancelled with no terminal event underneath.
    ContextCanceled,
}

impl KiboTerminalReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::MaxTurns => "max_turns",
            Self::Timeout => "timeout",
            Self::ModelError => "model_error",
            Self::BlockingLimit => "blocking_limit",
            Self::PromptTooLong => "prompt_too_long",
            Self::ImageError => "image_error",
            Self::StopHookPrevented => "stop_hook_prevented",
            Self::HookStopped => "hook_stopped",
            Self::AbortedStreaming => "aborted_streaming",
            Self::AbortedTools => "aborted_tools",
            Self::ContextCanceled => "context_canceled",
        }
    }

    /// Operator-facing explanation, mirroring Kibo's `reasonHint` table.
    pub fn hint(self) -> &'static str {
        match self {
            Self::Completed => {
                "the model ended this turn normally but left no text summary; facts and assets are as recorded by this turn's tool calls"
            }
            Self::MaxTurns => {
                "reached the turn cap: wrap-up ran and wrote back facts; the intent is marked exhausted so the planner can continue in a different direction, rather than being treated as failed"
            }
            Self::Timeout => {
                "reached this run's wall-clock budget: the in-flight tool was interrupted and the run settled in place, writing back identified facts; the intent is marked exhausted"
            }
            Self::ModelError => {
                "the model or API call failed and retries were exhausted, so the intent is marked blocked — a transport failure means this intent was barely explored; check its trace before redispatching or switching tactics"
            }
            Self::BlockingLimit => {
                "context length hit the hard cap and the request was intercepted before being sent; narrow the intent's granularity or compress tool output"
            }
            Self::PromptTooLong => {
                "the prompt was too long and context-compaction retries were exhausted; cannot continue"
            }
            Self::ImageError => {
                "the current model does not support this turn's multimodal content; switch to a vision-capable model or avoid returning images from tools"
            }
            Self::StopHookPrevented => {
                "a stop gate prevented this turn from ending and the run could not continue afterwards; check whether the policy gates are too strict"
            }
            Self::HookStopped => {
                "a tool or policy gate actively stopped execution, e.g. an out-of-scope target or a banned command; check the interception note on the last tool result"
            }
            Self::AbortedStreaming => {
                "the run was cancelled while the model was streaming its output"
            }
            Self::AbortedTools => "the run was cancelled during tool execution",
            Self::ContextCanceled => {
                "the run's context was cancelled, but no terminal event was produced underneath"
            }
        }
    }

    /// True for the two interruption reasons; they carry a [`KiboCancelCause`].
    pub fn is_aborted(self) -> bool {
        matches!(
            self,
            Self::AbortedStreaming | Self::AbortedTools | Self::ContextCanceled
        )
    }

    /// Kibo maps budget reasons to "exhausted" and transport failures to
    /// "blocked"; cancellations leave the intent unfinished (re-claimable).
    pub fn intent_disposition(self) -> KiboDisposition {
        match self {
            Self::MaxTurns | Self::Timeout => KiboDisposition::Exhausted,
            Self::ModelError | Self::BlockingLimit | Self::PromptTooLong | Self::ImageError => {
                KiboDisposition::Blocked
            }
            Self::HookStopped => KiboDisposition::Blocked,
            Self::AbortedStreaming | Self::AbortedTools | Self::ContextCanceled => {
                KiboDisposition::Interrupted
            }
            _ => KiboDisposition::Completed,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KiboDisposition {
    Completed,
    Exhausted,
    Blocked,
    /// Interrupted mid-work: the intent returns to the queue unfinished.
    Interrupted,
}

/// Kibo `progressSuffix`: turns/duration note appended to budget summaries.
fn progress_suffix(term: &KiboTerminalSummary<'_>) -> String {
    let mut parts = Vec::new();
    if term.turns > 0 {
        parts.push(format!("{} turns", term.turns));
    }
    if term.run_started_at > 0 {
        parts.push(round_dur(term.now_ts - term.run_started_at));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(", ran for {}", parts.join(" / "))
    }
}

/// Latest tool call of a run, kept so an interrupted run can identify the
/// operation that was still in flight (Kibo `runTrace`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboRunTrace {
    pub started_at: i64,
    pub call_id: String,
    pub name: String,
    pub input: String,
    pub called_at: i64,
    pub pending: bool,
}

impl KiboRunTrace {
    pub fn start(
        &mut self,
        call_id: impl Into<String>,
        name: impl Into<String>,
        input: impl Into<String>,
        now_ts: i64,
    ) {
        self.call_id = call_id.into();
        self.name = name.into();
        self.input = input.into();
        self.called_at = now_ts;
        self.pending = true;
        if self.started_at == 0 {
            self.started_at = now_ts;
        }
    }

    pub fn done(&mut self, call_id: &str) {
        if call_id == self.call_id {
            self.pending = false;
        }
    }
}

/// Inputs to [`terminal_markdown`]: terminal event plus run accounting.
pub struct KiboTerminalSummary<'a> {
    pub reason: KiboTerminalReason,
    pub cancel_cause: Option<&'a KiboCancelCause>,
    pub stop_reason: Option<&'a str>,
    /// Provider stop reason that indicates a refusal (e.g. `refusal`, `content_filter`).
    pub refusal_stop_reasons: &'a [&'a str],
    pub text: &'a str,
    pub err: Option<&'a str>,
    pub turns: usize,
    pub run_started_at: i64,
    pub now_ts: i64,
    pub trace: &'a KiboRunTrace,
    pub usage: Usage,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
}

impl Usage {
    pub fn total(self) -> u64 {
        self.input_tokens + self.output_tokens + self.cache_read_tokens + self.cache_write_tokens
    }
}

/// Renders a terminal event with no final text into a compact one-line summary
/// and a Markdown detail block, mirroring Kibo `terminalText`.
pub fn terminal_markdown(term: &KiboTerminalSummary<'_>) -> (String, String) {
    let reason = term.reason;
    let aborted = reason.is_aborted();
    // A provider refusal has no text and no tool calls, so the harness would end
    // it as Completed; only the recorded stop reason tells the two apart.
    let refused = reason == KiboTerminalReason::Completed
        && term
            .stop_reason
            .is_some_and(|s| term.refusal_stop_reasons.contains(&s));

    let progress = progress_suffix(term);
    let sum;
    if aborted {
        let short = term
            .cancel_cause
            .map(|c| {
                if c.detail().is_empty() {
                    c.code()
                } else {
                    c.detail()
                }
            })
            .unwrap_or("cancellation reason unavailable");
        let stage = match reason {
            KiboTerminalReason::AbortedStreaming => "the model output stage",
            KiboTerminalReason::AbortedTools => "the tool execution stage",
            _ => "mid-execution",
        };
        if term
            .cancel_cause
            .is_some_and(|c| c.code() == "operator_handoff")
        {
            sum = format!("(paused for operator input: {short}; waiting for operator reply)");
        } else {
            sum =
                format!("(run interrupted: {short}; stopped during {stage}{progress}, unfinished)");
        }
    } else if matches!(
        reason,
        KiboTerminalReason::MaxTurns | KiboTerminalReason::Timeout
    ) {
        sum = format!(
            "(run budget cap reached ({}); wrap-up wrote back facts{progress}; no text summary this run)",
            reason.label()
        );
    } else if refused {
        sum = format!(
            "(no text summary; provider refusal (stop_reason {}): {})",
            term.stop_reason.unwrap_or("unknown"),
            first_line(refusal_hint(), 80),
        );
    } else {
        sum = format!(
            "(no text summary; terminal state {}: {})",
            reason.label(),
            first_line(reason.hint(), 80),
        );
    }

    let mut b = String::new();
    let _ = writeln!(b, "{sum}\n");
    if refused {
        let _ = writeln!(
            b,
            "- **Terminal state**: `{}`, but the last model call ended with stop_reason `{}` - {}",
            reason.label(),
            term.stop_reason.unwrap_or("unknown"),
            refusal_hint(),
        );
    } else {
        let _ = writeln!(
            b,
            "- **Terminal state**: `{}` - {}",
            reason.label(),
            reason.hint()
        );
    }
    if aborted {
        if let Some(cause) = term.cancel_cause {
            let _ = writeln!(
                b,
                "- **Interruption cause** (`{}`): {}",
                cause.code(),
                cause.detail()
            );
        } else {
            b.push_str("- **Interruption cause**: unavailable; the cancelling side did not attach a named cause\n");
        }
    }
    if let Some(err) = term.err {
        let _ = writeln!(b, "- **Underlying error**: `{err}`");
    }
    if aborted && !term.text.trim().is_empty() {
        b.push_str("- **Partial output generated before cancellation**:\n\n");
        b.push_str(term.text);
        b.push_str("\n\n");
    }
    if term.turns > 0 {
        let _ = writeln!(b, "- **Executed**: {} model turns", term.turns);
    }
    if term.run_started_at > 0 {
        let _ = writeln!(
            b,
            "- **Run duration**: {}",
            round_dur(term.now_ts - term.run_started_at)
        );
    }
    if term.usage.total() > 0 {
        let _ = writeln!(
            b,
            "- **Total tokens**: input {} / output {} / cache read {} / cache write {}",
            term.usage.input_tokens,
            term.usage.output_tokens,
            term.usage.cache_read_tokens,
            term.usage.cache_write_tokens,
        );
    }
    if term.trace.name.is_empty() {
        b.push_str("- **Tool calls**: the run ended before any tool call was made\n");
    } else if term.trace.pending {
        let _ = writeln!(
            b,
            "- **Tool in flight at interruption**: `{}` (ran for {}, **no result returned**)\n\n  ```json\n  {}\n  ```\n",
            term.trace.name,
            round_dur(term.now_ts.saturating_sub(term.trace.called_at)),
            first_line(&term.trace.input, 300),
        );
    } else {
        let _ = writeln!(
            b,
            "- **Last tool before interruption**: `{}` (returned normally)",
            term.trace.name,
        );
    }
    (sum, b)
}

fn refusal_hint() -> &'static str {
    "the provider's safety system declined this request, so the model produced no output; \
     resending the same request unchanged is expected to be refused again"
}

fn first_line(text: &str, max_chars: usize) -> String {
    let line = text.lines().next().unwrap_or("").trim();
    if line.chars().count() <= max_chars {
        return line.to_owned();
    }
    let cut: String = line.chars().take(max_chars).collect();
    format!("{cut}…")
}

fn round_dur(secs: i64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m", (s / 60).max(1)),
        s => format!("{}m", s / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace() -> KiboRunTrace {
        let mut t = KiboRunTrace::default();
        t.start("c1", "send_repeater", r#"{"index":0}"#, 1000);
        t
    }

    #[test]
    fn disposition_maps_budget_and_transport_reasons() {
        assert_eq!(
            KiboTerminalReason::MaxTurns.intent_disposition(),
            KiboDisposition::Exhausted
        );
        assert_eq!(
            KiboTerminalReason::Timeout.intent_disposition(),
            KiboDisposition::Exhausted
        );
        assert_eq!(
            KiboTerminalReason::ModelError.intent_disposition(),
            KiboDisposition::Blocked
        );
        assert_eq!(
            KiboTerminalReason::HookStopped.intent_disposition(),
            KiboDisposition::Blocked
        );
        assert_eq!(
            KiboTerminalReason::Completed.intent_disposition(),
            KiboDisposition::Completed
        );
        assert_eq!(
            KiboTerminalReason::ContextCanceled.intent_disposition(),
            KiboDisposition::Interrupted
        );
        assert_eq!(
            KiboTerminalReason::AbortedTools.intent_disposition(),
            KiboDisposition::Interrupted
        );
    }

    #[test]
    fn aborted_summary_names_cancel_cause_and_in_flight_tool() {
        let tr = trace();
        let cause = KiboCancelCause::OperatorCancel("user pressed stop".into());
        let (sum, md) = terminal_markdown(&KiboTerminalSummary {
            reason: KiboTerminalReason::AbortedTools,
            cancel_cause: Some(&cause),
            stop_reason: None,
            refusal_stop_reasons: &[],
            text: "partial text before cancel",
            err: None,
            turns: 3,
            run_started_at: 1000,
            now_ts: 1090,
            trace: &tr,
            usage: Usage {
                input_tokens: 10,
                output_tokens: 5,
                ..Default::default()
            },
        });
        assert!(sum.contains("paused") == false);
        assert!(sum.contains("user pressed stop"));
        assert!(md.contains("`operator_cancel`"));
        assert!(md.contains("send_repeater"));
        assert!(md.contains("no result returned"));
        assert!(md.contains("Partial output"));
        assert!(md.contains("3 model turns"));
    }

    #[test]
    fn refusal_is_detected_from_stop_reason_and_budget_cap_mentions_wrapup() {
        let mut tr = trace();
        let (sum, md) = terminal_markdown(&KiboTerminalSummary {
            reason: KiboTerminalReason::Completed,
            cancel_cause: None,
            stop_reason: Some("refusal"),
            refusal_stop_reasons: &["refusal", "content_filter"],
            text: "",
            err: None,
            turns: 1,
            run_started_at: 0,
            now_ts: 0,
            trace: &tr,
            usage: Usage::default(),
        });
        assert!(sum.contains("provider refusal"));
        assert!(md.contains("stop_reason `refusal`"));

        tr.done("c1");
        let (sum2, md2) = terminal_markdown(&KiboTerminalSummary {
            reason: KiboTerminalReason::Timeout,
            cancel_cause: None,
            stop_reason: None,
            refusal_stop_reasons: &[],
            text: "",
            err: None,
            turns: 12,
            run_started_at: 1000,
            now_ts: 1300,
            trace: &tr,
            usage: Usage::default(),
        });
        assert!(sum2.contains("budget cap"));
        assert!(md2.contains("returned normally"));
    }

    #[test]
    fn no_tool_calls_and_long_inputs_are_bounded() {
        let empty = KiboRunTrace::default();
        let (sum, md) = terminal_markdown(&KiboTerminalSummary {
            reason: KiboTerminalReason::Completed,
            cancel_cause: None,
            stop_reason: None,
            refusal_stop_reasons: &[],
            text: "",
            err: Some("boom"),
            turns: 0,
            run_started_at: 1000,
            now_ts: 1061,
            trace: &empty,
            usage: Usage::default(),
        });
        assert!(sum.contains("terminal state completed"));
        assert!(md.contains("ended before any tool call"));
        assert!(md.contains("`boom`"));

        let mut big = KiboRunTrace::default();
        let long = "x".repeat(1000);
        big.start("c2", "t", &long, 0);
        let (_, md_big) = terminal_markdown(&KiboTerminalSummary {
            reason: KiboTerminalReason::AbortedTools,
            cancel_cause: None,
            stop_reason: None,
            refusal_stop_reasons: &[],
            text: "",
            err: None,
            turns: 0,
            run_started_at: 0,
            now_ts: 5,
            trace: &big,
            usage: Usage::default(),
        });
        assert!(md_big.contains('…'));
        assert!(md_big.len() < 2000);
    }
}
