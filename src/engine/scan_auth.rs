//! Session status review for an explicitly supplied set of saved exchanges.
//! There is no token collection, session replay or transport here.
use crate::core::{
    http_message::HttpMessage,
    http_service::HttpService,
    log_entry::{LogEntry, Retention},
};
use std::io;
pub const TIMES: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    In,
    Out,
    Unknown,
}

pub struct Verdict {
    pub state: State,
    pub status: u16,
    pub explanation: String,
}

pub fn quoted(text: &str) -> String {
    let line = text.replace(['\n', '\r'], " ");
    let line = line.trim();
    if line.encode_utf16().take(61).count() <= 60 {
        return format!("\"{line}\"");
    }
    let mut prefix = String::new();
    let mut units = 0;
    for ch in line.chars() {
        units += ch.len_utf16();
        if units > 57 {
            break;
        }
        prefix.push(ch);
    }
    format!("\"{prefix}...\"")
}

pub fn is_auth_header(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    if matches!(
        n.as_str(),
        "cookie"
            | "cookie2"
            | "set-cookie"
            | "set-cookie2"
            | "authorization"
            | "proxy-authorization"
    ) {
        return true;
    }
    if n.starts_with("proxy-")
        || n.starts_with("sec-")
        || n.starts_with("accept")
        || n.starts_with("content-")
        || matches!(n.as_str(), "www-authenticate" | "origin" | "referer")
    {
        return false;
    }
    [
        "token", "api-key", "apikey", "api_key", "auth", "session", "csrf", "xsrf",
    ]
    .iter()
    .any(|part| n.contains(*part))
}

/// Display a copy, dropping sensitive headers and their continuation lines.
/// The source log entry is never modified.
pub fn shown(message: &HttpMessage) -> String {
    let mut display = message.start_line();
    display.push('\n');
    let mut hidden = false;
    for line in message.header_lines() {
        if !line.starts_with([' ', '\t']) {
            hidden = line
                .split_once(':')
                .is_some_and(|(name, _)| is_auth_header(name));
        }
        if !hidden {
            display.push_str(&line);
            display.push('\n');
        }
    }
    display.push('\n');
    display.push_str(&message.body_text().replace("\r\n", "\n"));
    display
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub sent: String,
    pub status: u16,
    pub shown: String,
    pub error: Option<String>,
}
impl Answer {
    pub fn from_entry(entry: &LogEntry) -> io::Result<Self> {
        let archived_error =
            (!entry.meta.error.trim().is_empty()).then(|| entry.meta.error.clone());
        let request = match entry.request() {
            Ok(req) => req,
            Err(_) if archived_error.is_some() => None,
            Err(err) => return Err(err),
        };
        let response = match entry.response() {
            Ok(resp) => resp,
            Err(_) if archived_error.is_some() => None,
            Err(err) => return Err(err),
        };
        let status = response.as_ref().map_or(0, |m| m.status_code());
        let error = if let Some(msg) = archived_error {
            Some(msg)
        } else if request.is_none() {
            Some("Missing saved request.".into())
        } else if response.is_none() || status == 0 {
            Some("No recorded HTTP response.".into())
        } else if !matches!(entry.meta.retention, Retention::Complete) {
            Some("The saved response is incomplete.".into())
        } else {
            None
        };
        Ok(Self {
            sent: request.as_deref().map(shown).unwrap_or_default(),
            status,
            shown: response.as_deref().map(shown).unwrap_or_default(),
            error,
        })
    }
    pub fn judge(&self, text: &str) -> Verdict {
        let status = self.status;
        let needle = text.replace("\r\n", "\n");
        let (state, explanation) = if let Some(error) = &self.error {
            (State::Unknown, error.clone())
        } else if needle.trim().is_empty() {
            (State::Unknown, "No logged-in text is set.".into())
        } else if self.shown.contains(&needle) {
            (
                State::In,
                format!("Returned {status} containing {}.", quoted(text)),
            )
        } else if status >= 500 || matches!(status, 408 | 429 | 0) {
            (
                State::Unknown,
                format!("The recorded status {status} is inconclusive."),
            )
        } else {
            (
                State::Out,
                format!("Returned {status} without {}.", quoted(text)),
            )
        };
        Verdict {
            state,
            status,
            explanation,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub service: HttpService,
    pub method: String,
    pub target: String,
    pub with_session: Vec<Answer>,
    pub without_session: Answer,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub usable: bool,
    pub misleading: bool,
    pub measured: String,
    pub sample: usize,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub service: HttpService,
    pub method: String,
    pub target: String,
    pub text: String,
    pub measured: String,
}
impl Check {
    pub fn label(&self) -> String {
        format!(
            "{} {}{} containing {}",
            self.method,
            self.service,
            self.target,
            quoted(&self.text)
        )
    }
}

fn same_archived_exchange(a: &LogEntry, b: &LogEntry) -> bool {
    if a.meta.number != 0 && b.meta.number != 0 {
        return a.meta.number == b.meta.number;
    }
    if a.meta.service != b.meta.service
        || a.meta.time != b.meta.time
        || a.meta.error != b.meta.error
        || a.meta.retention != b.meta.retention
    {
        return false;
    }
    let same_msg =
        |x: io::Result<Option<std::sync::Arc<HttpMessage>>>,
         y: io::Result<Option<std::sync::Arc<HttpMessage>>>| match (x, y) {
            (Ok(Some(mx)), Ok(Some(my))) => mx.raw() == my.raw(),
            (Ok(None), Ok(None)) => true,
            _ => false,
        };
    same_msg(a.request(), b.request()) && same_msg(a.response(), b.response())
}

impl Candidate {
    /// Only compare samples for the same stored service, method and request target.
    pub fn from_entries(with: &[LogEntry], without: &LogEntry) -> io::Result<Self> {
        let service = &without.meta.service;
        let info = without.request_info();
        let mut answers = Vec::new();
        let mut seen_numbers = std::collections::HashSet::new();
        for entry in with.iter().take(TIMES) {
            let other = entry.request_info();
            if entry.meta.service != *service
                || info.method != other.method
                || info.target != other.target
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Saved requests refer to different resources.",
                ));
            }
            let mut answer = Answer::from_entry(entry)?;
            let duplicate_of_without = same_archived_exchange(entry, without);
            let duplicate_in_with =
                entry.meta.number != 0 && !seen_numbers.insert(entry.meta.number);
            if answer.error.is_none() && duplicate_of_without {
                answer.error = Some(
                    "The session sample repeats the unauthenticated comparison record.".into(),
                );
            } else if answer.error.is_none() && duplicate_in_with {
                answer.error = Some(
                    "Duplicate saved session sample; three distinct requests are required.".into(),
                );
            }
            answers.push(answer);
        }
        Ok(Self {
            service: service.clone(),
            method: info.method.clone(),
            target: info.target.clone(),
            with_session: answers,
            without_session: Answer::from_entry(without)?,
        })
    }
    pub fn label(&self) -> String {
        format!("{}  {}{}", self.method, self.service, self.target)
    }
    pub fn prove(&self, text: &str) -> Proof {
        let failed = |sample, measured| Proof {
            usable: false,
            misleading: false,
            measured,
            sample,
        };
        if text.trim().is_empty() {
            return failed(0, "Select logged-in text first.".into());
        }
        for sample in 0..TIMES {
            let Some(record) = self.with_session.get(sample) else {
                return failed(
                    sample.saturating_sub(1),
                    format!("Only {sample} of {TIMES} session responses were supplied."),
                );
            };
            let verdict = record.judge(text);
            if verdict.state != State::In {
                return failed(
                    sample,
                    format!(
                        "Session response {} of {TIMES}. {}",
                        sample + 1,
                        verdict.explanation
                    ),
                );
            }
        }
        let sample = TIMES - 1;
        let without = self.without_session.judge(text);
        match without.state {
            State::Unknown => failed(
                sample,
                format!(
                    "The comparison response is inconclusive. {}",
                    without.explanation
                ),
            ),
            State::In => Proof {
                usable: false,
                misleading: true,
                sample,
                measured: "The same text also appears without the session.".into(),
            },
            State::Out => Proof {
                usable: true,
                misleading: false,
                sample,
                measured: format!(
                    "Matched all {TIMES} saved session responses and no match in the comparison response."
                ),
            },
        }
    }
    pub fn review(&self, text: &str) -> Result<Check, Proof> {
        let proof = self.prove(text);
        if !proof.usable {
            return Err(proof);
        }
        Ok(Check {
            service: self.service.clone(),
            method: self.method.clone(),
            target: self.target.clone(),
            text: text.to_owned(),
            measured: proof.measured,
        })
    }
}

/// Redact ranges in the original input so one replacement cannot hide another
/// field name or cause a later pass to expand an inserted marker.
pub fn redact_secrets(input: &str, known_secrets: &[&str]) -> String {
    use regex::Regex;
    use std::sync::LazyLock;

    static HEADER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\b([a-z0-9_-]+)[ \t]*:[ \t]*").expect("header pattern"));
    static INLINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?ix)
            (?:\b(?:bearer|basic)[\t\x20]+|(?:password|passwd|token|secret|api[_-]?key)[\t\x20]*=[\t\x20]*)
            ("[^"\r\n]*"|'[^'\r\n]*'|[^\s&;,"']+)
        "#).expect("credential pattern")
    });

    let mut spans = Vec::new();
    for secret in known_secrets.iter().copied().filter(|s| !s.is_empty()) {
        for (start, _) in input.match_indices(secret) {
            spans.push((start, start + secret.len()));
        }
    }
    let mut folded = false;
    let mut offset = 0;
    for line in input.split_inclusive('\n') {
        let end = line.trim_end_matches(['\r', '\n']).len();
        if folded && line.starts_with([' ', '\t']) {
            spans.push((offset, offset + end));
        } else {
            let header = HEADER
                .captures_iter(line)
                .find(|c| is_auth_header(&c[1]))
                .and_then(|c| c.get(0));
            folded = header.is_some();
            if let Some(c) = header {
                spans.push((offset + c.end(), offset + end));
            }
        }
        offset += line.len();
    }
    for value in INLINE.captures_iter(input).filter_map(|c| c.get(1)) {
        spans.push((value.start(), value.end()));
    }

    spans.sort_unstable();
    let mut clean = String::with_capacity(input.len());
    let mut cursor = 0;
    for (start, end) in spans {
        if start >= cursor {
            clean.push_str(&input[cursor..start]);
            clean.push_str("[REDACTED]");
        }
        cursor = cursor.max(end);
    }
    clean.push_str(&input[cursor..]);
    clean
}

/// Offline simulated session-check outcome, kept separate from reusable profile records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionCheckOutcome {
    pub state: State,
    pub status_code: u16,
    pub checked_at: String,
    pub explanation: String,
    pub error: Option<String>,
}

/// Evaluates an offline/simulated response fixture without performing network I/O or
/// executing any script content, distinguishing empty inputs, success, expiry, and errors.
pub fn evaluate_simulated_check(
    logged_in_text: &str,
    status_code: u16,
    response_raw: &str,
    checked_at: &str,
    known_secrets: &[&str],
) -> SessionCheckOutcome {
    let clean_time = redact_secrets(checked_at.trim(), known_secrets);
    if response_raw.trim().is_empty() && (status_code == 0 || (200..300).contains(&status_code)) {
        return SessionCheckOutcome {
            state: State::Unknown,
            status_code,
            checked_at: clean_time,
            explanation: "No recorded session check response supplied.".into(),
            error: None,
        };
    }
    let normalized = response_raw.replace("\r\n", "\n");
    let response = normalized
        .starts_with("HTTP/")
        .then(|| HttpMessage::new(normalized.as_bytes().to_vec()));
    if !(100..500).contains(&status_code)
        || matches!(status_code, 408 | 429)
        || response
            .as_ref()
            .is_some_and(|msg| msg.status_code() != status_code)
    {
        let err_msg = format!("The recorded status {status_code} is inconclusive.");
        return SessionCheckOutcome {
            state: State::Unknown,
            status_code,
            checked_at: clean_time,
            explanation: err_msg.clone(),
            error: Some(err_msg),
        };
    }
    if logged_in_text.trim().is_empty() {
        return SessionCheckOutcome {
            state: State::Unknown,
            status_code,
            checked_at: clean_time,
            explanation: "No logged-in text is set.".into(),
            error: None,
        };
    }
    // Match only the visible fixture. Sensitive headers and the replacement
    // marker itself must never be evidence of a successful check.
    let visible = response.as_ref().map(shown).unwrap_or(normalized);
    let matched = visible.contains(&logged_in_text.replace("\r\n", "\n"));
    let result = if matched { "with" } else { "without" };
    SessionCheckOutcome {
        state: if matched { State::In } else { State::Out },
        status_code,
        checked_at: clean_time,
        explanation: format!("Returned {status_code} {result} the logged-in text."),
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_auth_redacts_auth_headers_and_quotes_long_text() {
        assert!(is_auth_header("Authorization"));
        assert!(is_auth_header("X-CSRF-Token"));
        assert!(!is_auth_header("Content-Type"));
        assert!(!is_auth_header("WWW-Authenticate"));

        let msg = HttpMessage::new(
            b"GET /me HTTP/1.1\r\nHost: app.test\r\nCookie: sid=secret\r\nX-Api-Key: hidden\r\nAccept: */*\r\n\r\n"
                .to_vec(),
        );
        let preview = shown(&msg);
        assert!(!preview.contains("secret"));
        assert!(!preview.contains("hidden"));
        assert!(preview.contains("Accept: */*"));

        let long = "a".repeat(80);
        let q = quoted(&long);
        assert!(q.ends_with("...\""));
    }

    #[test]
    fn redaction_covers_all_occurrences_and_folded_headers() {
        let text = concat!(
            "status: Cookie: sid=CANARY\r\n\tCANARY\r\n",
            "Set-Cookie: sid=CANARY\nX-Api-Key: CANARY\n",
            "AUTHORIZATION: basic CANARY\n",
            "Bearer CANARY, bEaReR CANARY; Basic CANARY\n",
            "/?token=CANARY&token=CANARY&password=CANARY&api_key=CANARY\n",
            "ok password=\"two CANARY\" passwd='two CANARY' plain-secret"
        );
        let clean = redact_secrets(text, &["password", "plain-secret"]);
        assert!(!clean.contains("CANARY"));
        assert!(!clean.contains("plain-secret"));
        assert!(clean.contains("ok "));
        assert_eq!(redact_secrets(&clean, &[]), clean);
        assert_eq!(redact_secrets("A??B", &["A??", "??B"]), "[REDACTED]");
    }

    #[test]
    fn fixture_never_uses_a_hidden_header_or_conflicting_status_as_proof() {
        let raw = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=CANARY\r\n\r\nGuest";
        let check = |status, body| evaluate_simulated_check("CANARY", status, body, "", &[]);
        let result = check(200, raw);
        assert_eq!(result.state, State::Out);
        assert!(!result.explanation.contains("CANARY"));
        assert_eq!(check(200, "").state, State::Unknown);
        assert_eq!(check(42, "CANARY").state, State::Unknown);
        assert_eq!(
            check(200, "HTTP/1.1 500 Error\r\n\r\nCANARY").state,
            State::Unknown
        );
        assert_eq!(check(200, "Welcome CANARY").state, State::In);
    }
}
