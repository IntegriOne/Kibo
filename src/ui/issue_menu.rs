//! Shared finding actions and evidence/badge helpers from ui.IssueMenu,
//! ui.MessageEditor.loose, and ui.Ui.issueBadge.
use crate::{
    core::issue::{Confidence, Issue, Severity},
    reports::Issue as ReportIssue,
};
use regex::{Regex, RegexBuilder};
use std::{collections::HashSet, ops::Range, sync::Arc};

const MAX_MARK_LEN: usize = 4000;
const MAX_SPANS_PER_TERM: usize = 200;

/// Marks for the already recorded exchange. An empty string clears a previous highlight.
pub struct Marks<'a> {
    pub request: &'a str,
    pub response: &'a str,
}

pub fn mark_evidence(issue: &Issue) -> Marks<'_> {
    let text = issue.details().evidence.as_str();
    Marks {
        request: if issue.attack.trim().is_empty() {
            text
        } else {
            &issue.attack
        },
        response: text,
    }
}

/// Request and response evidence mark terms for a `reports::Issue`.
pub fn mark_report_evidence(issue: &ReportIssue) -> Marks<'_> {
    let text = issue.evidence.as_str();
    Marks {
        request: if issue.attack.trim().is_empty() {
            text
        } else {
            &issue.attack
        },
        response: text,
    }
}

/// Character badge for any issue list or heading: `?` for tentative findings
/// (confidence decides before severity), `i` for informational/false-positive,
/// and `!` for confirmed/firm findings.
pub fn issue_glyph_enum(severity: Severity, confidence: Confidence) -> &'static str {
    if confidence == Confidence::Tentative {
        "?"
    } else if severity == Severity::Information {
        "i"
    } else {
        "!"
    }
}

/// String-label variant of [`issue_glyph_enum`] for report/UI models.
pub fn issue_glyph(severity: &str, confidence: &str) -> &'static str {
    if confidence.trim().eq_ignore_ascii_case("tentative") {
        return "?";
    }
    let sev = severity.trim();
    if sev.eq_ignore_ascii_case("high")
        || sev.eq_ignore_ascii_case("critical")
        || sev.eq_ignore_ascii_case("medium")
        || sev.eq_ignore_ascii_case("low")
    {
        "!"
    } else {
        "i"
    }
}

/// Builds a loose regex matching `mark` both verbatim and after HTML/pretty formatting
/// where whitespace may change or appear around tag boundaries.
pub fn loose_regex(mark: &str) -> Option<Regex> {
    if mark.trim().is_empty() || mark.len() > MAX_MARK_LEN {
        return None;
    }
    let mut pattern = String::with_capacity(mark.len().saturating_mul(2));
    let mut gap = false;
    let mut buf = [0u8; 4];
    for (byte_idx, ch) in mark.char_indices() {
        if ch.is_whitespace() {
            if !gap {
                pattern.push_str(r"\s*");
                gap = true;
            }
            continue;
        }
        if ch == '<' && !gap && byte_idx > 0 {
            pattern.push_str(r"\s*");
        }
        pattern.push_str(&regex::escape(ch.encode_utf8(&mut buf)));
        gap = false;
        if ch == '>' && byte_idx + ch.len_utf8() < mark.len() {
            pattern.push_str(r"\s*");
            gap = true;
        }
    }
    if pattern.is_empty() {
        return None;
    }
    RegexBuilder::new(&pattern).size_limit(1 << 20).build().ok()
}

/// Computes merged, sorted UTF-8 byte ranges for up to `200` matches per unique mark term.
pub fn mark_spans(text: &str, terms: &[&str]) -> Vec<Range<usize>> {
    if text.is_empty() || terms.is_empty() {
        return Vec::new();
    }
    let mut seen_terms = HashSet::with_capacity(terms.len());
    let mut raw = Vec::new();
    for &term in terms {
        let trimmed = term.trim();
        if trimmed.is_empty() || !seen_terms.insert(trimmed) {
            continue;
        }
        let Some(re) = loose_regex(trimmed) else {
            continue;
        };
        for m in re
            .find_iter(text)
            .filter(|m| m.end() > m.start())
            .take(MAX_SPANS_PER_TERM)
        {
            raw.push(m.range());
        }
    }
    if raw.is_empty() {
        return raw;
    }
    raw.sort_unstable_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(raw.len());
    for range in raw {
        if let Some(last) = merged.last_mut()
            && range.start <= last.end
        {
            last.end = last.end.max(range.end);
        } else {
            merged.push(range);
        }
    }
    merged
}

pub enum Action {
    Report(Vec<Arc<Issue>>),
    SetFalsePositive {
        chosen: Vec<Arc<Issue>>,
        value: bool,
    },
    Delete(Vec<Arc<Issue>>),
}

/// Right clicking outside the selection replaces it. Repeated view rows
/// for one finding are collapsed by identity, preserving their display order.
pub fn chosen<'a>(rows: impl IntoIterator<Item = &'a Arc<Issue>>) -> Vec<Arc<Issue>> {
    let mut seen = HashSet::new();
    rows.into_iter()
        .filter(|row| seen.insert(Arc::as_ptr(row)))
        .cloned()
        .collect()
}
