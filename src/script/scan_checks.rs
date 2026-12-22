//! Explicit, offline history review from script.ScanChecks.
//! No subscriptions to proxy traffic or automatic execution on project open.
use super::{
    api::{
        http_request::HttpRequest, http_request_response::HttpRequestResponse,
        http_response::HttpResponse, issue::Issue as Finding, utilities::Utilities,
    },
    body_decoder,
    enabled_scripts::EnabledScripts,
    samples::SCAN_CHECKS,
    script_compiler::ScriptCompiler,
    script_library::ScriptLibrary,
    script_runner::{MAX_ABANDONED, Outcome, ScriptRunner},
};
use crate::core::{
    http_message::HttpMessage,
    http_service::HttpService,
    issue::{Issue, IssueDetails},
    log_entry::LogEntry,
};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_BODY: usize = 2 * 1024 * 1024;
const MAX_ISSUES: usize = 10;
const FAILURES_IN_A_ROW: usize = 5;

#[derive(Clone, Default, Debug)]
pub struct Status {
    pub switched_off: bool,
    pub off_reason: String,
    pub off_at_ms: i64,
    pub last_run_ms: i64,
    pub last_scope: String,
    pub checked: usize,
    pub findings: usize,
    pub failed: usize,
    pub last_error: String,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Run {
    pub checked: usize,
    pub findings: usize,
    pub failed: usize,
    pub stopped: bool,
}

pub struct History<'a> {
    pub entries: &'a [LogEntry],
    pub in_scope: &'a dyn Fn(&HttpService, &str) -> bool,
    /// Includes cancellation, window close and project replacement.
    pub stopped: &'a dyn Fn() -> bool,
}

pub struct ScanChecks {
    compiler: Arc<ScriptCompiler>,
    runner: ScriptRunner,
    states: HashMap<String, Status>,
    findings: Vec<Issue>,
    skipped: usize,
}

impl ScanChecks {
    pub fn new(compiler: Arc<ScriptCompiler>, runner: ScriptRunner) -> Self {
        Self {
            compiler,
            runner,
            states: HashMap::new(),
            findings: Vec::new(),
            skipped: 0,
        }
    }

    pub fn paused(&self) -> bool {
        self.runner.abandoned() >= MAX_ABANDONED
    }
    pub fn skipped(&self) -> usize {
        self.skipped
    }
    pub fn status(&self, name: &str) -> Status {
        self.states.get(name).cloned().unwrap_or_default()
    }
    pub fn findings(&self) -> &[Issue] {
        &self.findings
    }
    pub fn finding_count(&self, name: &str) -> usize {
        self.findings
            .iter()
            .filter(|i| i.details().check.as_deref() == Some(name))
            .count()
    }
    pub fn remove_findings(&mut self, name: &str) -> usize {
        let before = self.findings.len();
        self.findings
            .retain(|i| i.details().check.as_deref() != Some(name));
        before - self.findings.len()
    }
    pub fn library_changed(&mut self, name: &str) {
        if let Some(status) = self.states.get_mut(name) {
            status.switched_off = false;
        }
    }

    pub fn generation_changed(&mut self) {
        self.findings.clear();
        self.states.clear();
        self.skipped = 0;
    }

    fn failed_start(&mut self, name: &str, message: String) -> Run {
        let status = self.states.entry(name.to_owned()).or_default();
        status.last_error = message;
        status.failed = 1;
        status.checked = 0;
        status.findings = 0;
        status.last_run_ms = now_ms();
        status.last_scope = "history".into();
        Run {
            failed: 1,
            ..Run::default()
        }
    }

    pub fn run_on_history(
        &mut self,
        name: &str,
        library: &ScriptLibrary,
        enabled: &mut EnabledScripts<'_>,
        history: History<'_>,
    ) -> Run {
        if (history.stopped)() {
            return Run {
                stopped: true,
                ..Run::default()
            };
        }
        let Some(source) = library.scripts().remove(name) else {
            return self.failed_start(name, "the script was not found".into());
        };
        let check = match self.compiler.compile_check(&source).result {
            Ok(check) => check,
            Err(errors) => return self.failed_start(name, errors.join("; ")),
        };
        let was_enabled = enabled.is_enabled(name, &source);
        // Keep the message containing a possible key out of the finding even
        // if the editor changes how it labels the redacted evidence.
        let normalized_source = source.replace("\r\n", "\n").replace('\r', "\n");
        let redact = SCAN_CHECKS.iter().any(|(_, body, _)| {
            body.replace("\r\n", "\n")
                .replace('\r', "\n")
                .lines()
                .eq(normalized_source.lines())
        });
        let previous = self.status(name);
        let mut state = Status {
            switched_off: !was_enabled && previous.switched_off,
            off_at_ms: previous.off_at_ms,
            off_reason: previous.off_reason,
            last_scope: "history".into(),
            ..Status::default()
        };
        let mut stopped = false;
        let mut failures = 0usize;
        for entry in history.entries {
            if (history.stopped)() {
                stopped = true;
                break;
            }
            if !matches!(entry.meta.tool.as_str(), "proxy" | "crawl") {
                continue;
            }
            if self.paused() {
                state.last_error =
                    "Earlier callbacks are still running. History review stopped.".into();
                state.failed += 1;
                stopped = true;
                break;
            }
            let (request, response) = match (entry.request(), entry.response_for_review()) {
                (Ok(Some(request)), Ok(Some(response))) => (request, response),
                (Err(e), _) | (_, Err(e)) => {
                    state.failed += 1;
                    state.last_error = format!("Could not read a saved message: {e}");
                    continue;
                }
                _ => continue,
            };
            if response.status_code() == 101
                || !(history.in_scope)(&entry.meta.service, &request.path())
            {
                continue;
            }
            let decoded = body_decoder::decode(&response, MAX_BODY);
            if decoded.too_large {
                self.skipped += 1;
                continue;
            }
            let exchange = HttpRequestResponse::new(
                HttpRequest::of(Some(&entry.meta.service), Some(&request)),
                Some(HttpResponse::of(Some(decoded.message.as_ref()))),
            );
            let callback = Arc::clone(&check);
            state.checked += 1;
            let ran = self.runner.call(
                move |cancel| {
                    let tools = Utilities::new(|_| {}).with_cancellation(cancel);
                    let mut rows = callback.check(&exchange, &tools)?;
                    rows.truncate(MAX_ISSUES);
                    Ok(rows)
                },
                history.stopped,
            );
            if (history.stopped)() || ran.outcome == Outcome::Stopped {
                stopped = true;
                break;
            }
            let result = if ran.outcome == Outcome::Timeout {
                Err(format!(
                    "Timed out after {} s on {}",
                    self.runner.timeout_seconds(),
                    request.path()
                ))
            } else {
                ran.result
                    .unwrap_or_else(|| Err("The callback returned no result".into()))
            };
            match result {
                Ok(rows) => {
                    if (history.stopped)() {
                        stopped = true;
                        break;
                    }
                    failures = 0;
                    state.last_error.clear();
                    for row in rows {
                        self.findings.push(map_finding(
                            &row,
                            name,
                            redact,
                            &entry.meta.service,
                            &request,
                            decoded.message.as_ref(),
                        ));
                        state.findings += 1;
                    }
                }
                Err(message) => {
                    failures += 1;
                    state.failed += 1;
                    state.last_error = message;
                    if was_enabled && (ran.abandoned || failures >= FAILURES_IN_A_ROW) {
                        state.switched_off = true;
                        state.off_at_ms = now_ms();
                        state.off_reason = if ran.abandoned {
                            format!("Callback could not be stopped. {}", state.last_error)
                        } else {
                            format!("{failures} consecutive failures. {}", state.last_error)
                        };
                        if !enabled.is_enabled(name, &source) {
                            state
                                .off_reason
                                .push_str(" The saved selection changed during review.");
                        } else if let Err(error) = enabled.disable(name) {
                            let msg = format!("Could not save disabled state: {error}");
                            state.off_reason.push(' ');
                            state.off_reason.push_str(&msg);
                            state.last_error = format!("{} ({msg})", state.last_error);
                        }
                        stopped = true;
                        break;
                    }
                }
            }
            if ran.abandoned {
                stopped = true;
                break;
            }
        }
        state.last_run_ms = now_ms();
        let result = Run {
            checked: state.checked,
            findings: state.findings,
            failed: state.failed,
            stopped,
        };
        if !(history.stopped)() {
            self.states.insert(name.to_owned(), state);
        }
        result
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

/// The original implementation uses UTF-16 lengths. Stop on a scalar boundary if the last character
/// would otherwise leave a lone surrogate in the UI.
fn clamp(text: &str, mut remaining: usize) -> String {
    for (offset, ch) in text.char_indices() {
        if ch.len_utf16() > remaining {
            return text[..offset].to_owned();
        }
        remaining -= ch.len_utf16();
    }
    text.to_owned()
}

fn map_finding(
    finding: &Finding,
    check: &str,
    redacted: bool,
    service: &HttpService,
    request: &HttpMessage,
    response: &HttpMessage,
) -> Issue {
    let mut issue = IssueDetails {
        title: clamp(finding.title(), 200),
        severity: finding.severity(),
        confidence: finding.confidence(),
        dedupe: finding.dedupe(),
        service: Some(service.clone()),
        path: request.path(),
        param: finding.param().map(str::to_owned),
        detail: clamp(finding.detail(), 4096),
        remediation: clamp(finding.remediation(), 4096),
        evidence: clamp(finding.evidence(), 2048),
        check: Some(check.to_owned()),
        request: (!redacted).then(|| request.clone()),
        response: (!redacted).then(|| response.clone()),
        ..IssueDetails::default()
    }
    .build();
    issue.set_source(&format!("Custom check: {check}"));
    issue
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_checks_clamps_long_text_and_tracks_finding_lifecycle() {
        assert_eq!(clamp("hello", 10), "hello");
        assert_eq!(clamp("abcdef", 3), "abc");

        let compiler = Arc::new(ScriptCompiler::default());
        let runner = ScriptRunner::new(std::time::Duration::from_secs(1));
        let mut checks = ScanChecks::new(compiler, runner);
        assert!(!checks.paused());
        assert_eq!(checks.findings().len(), 0);
        assert_eq!(checks.remove_findings("missing"), 0);
    }
}
