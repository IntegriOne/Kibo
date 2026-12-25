//! Payload positions editor & marker management (from `intruder.PositionsPanel`).

use crate::core::param::ParamType;
use crate::core::{bytes::latin1, http_message::HttpMessage, http_service::HttpService};
use crate::intruder::attack_type::AttackType;
use serde::{Deserialize, Serialize};

/// Payload position delimiter character (`§`).
pub const MARK: char = '§';

pub const DEFAULT_REQUEST: &str = "POST /example?p1=§p1val§&p2=§p2val§ HTTP/1.0\r\n\
Cookie: c=§cval§\r\n\
Content-Length: 17\r\n\
\r\n\
p3=§p3val§&p4=§p4val§";

/// Request template editor with `§...§` payload marker helpers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PositionsPanel {
    pub attack_type: AttackType,
    pub text: String,
    pub search_query: String,
    pub append_mode: bool,
}

impl Default for PositionsPanel {
    fn default() -> Self {
        Self {
            attack_type: AttackType::Sniper,
            text: DEFAULT_REQUEST.to_string(),
            search_query: String::new(),
            append_mode: false,
        }
    }
}

impl PositionsPanel {
    /// Counts paired `§...§` payload positions in `self.text`.
    pub fn position_count(&self) -> usize {
        self.text.chars().filter(|&c| c == MARK).count() / 2
    }

    /// Extracts base values inside each `§...§` pair.
    pub fn base_values(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = self.text.as_str();
        while let Some(start) = rest.find(MARK) {
            let after = &rest[start + MARK.len_utf8()..];
            let Some(end) = after.find(MARK) else {
                break;
            };
            out.push(after[..end].to_string());
            rest = &after[end + MARK.len_utf8()..];
        }
        out
    }

    /// Removes all `§` markers from the request template.
    pub fn clear_markers(&mut self) {
        self.text.retain(|c| c != MARK);
    }

    /// Remove all payload markers, keeping the request text.
    pub fn strip_markers(s: &str) -> String {
        s.chars().filter(|&c| c != MARK).collect()
    }

    /// Load a request, replacing the text and auto-placing markers.
    pub fn set_request(&mut self, raw: &[u8], append: bool) {
        self.text = latin1(raw);
        self.auto_place(append);
    }

    /// Replace the marked request text directly, keeping the user's `§` markers.
    pub fn set_marked_text(&mut self, s: impl Into<String>) {
        self.text = s.into();
    }

    /// The original text between each marker pair, for transforming payloads.
    pub fn original_values(&self) -> Vec<String> {
        Self::originals_of(&self.text)
    }

    pub fn originals_of(marked: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = marked;
        while let Some(start) = rest.find(MARK) {
            let after = &rest[start + MARK.len_utf8()..];
            let Some(end) = after.find(MARK) else {
                break;
            };
            out.push(after[..end].to_string());
            rest = &after[end + MARK.len_utf8()..];
        }
        out
    }

    /// Wrap each parameter value (URL, body, cookie, JSON, XML, multipart) in markers.
    pub fn auto_place(&mut self, append: bool) {
        let text = Self::strip_markers(&self.text);
        let char_offsets: Vec<usize> = text
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(text.len()))
            .collect();
        let message = HttpMessage::new(crate::core::bytes::bytes(&text));
        let mut ranges: Vec<(usize, usize)> = message
            .parameters()
            .into_iter()
            .filter(|p| p.kind != ParamType::Header)
            .filter_map(|p| {
                let vs = *char_offsets.get(p.value_range.start)?;
                let ve = *char_offsets.get(p.value_range.end)?;
                (vs <= ve).then_some((vs, ve))
            })
            .collect();
        // Insert from the end so earlier offsets stay valid.
        ranges.sort_by(|a, b| b.0.cmp(&a.0));
        let mut out = text;
        for (vs, ve) in ranges {
            out.insert(ve, MARK);
            out.insert(if append { ve } else { vs }, MARK);
        }
        self.text = out;
    }

    /// Wrap the byte range `[start..end]`, or insert an empty position at `at`.
    pub fn add_marker(&mut self, selection: Option<(usize, usize)>) {
        let at = match selection {
            Some((a, b)) if b > a => {
                self.add_marker_range(a, b);
                return;
            }
            Some((at, _)) => at,
            None => self.text.len(),
        };
        if self.text.is_char_boundary(at) {
            self.text.insert(at, MARK);
            self.text.insert(at, MARK);
        }
    }

    /// Wraps a byte range `[start..end]` with `§...§` markers.
    pub fn add_marker_range(&mut self, start: usize, end: usize) {
        if start > end || end > self.text.len() {
            return;
        }
        if !self.text.is_char_boundary(start) || !self.text.is_char_boundary(end) {
            return;
        }
        let selected = self.text[start..end].to_string();
        let replacement = format!("{MARK}{selected}{MARK}");
        self.text.replace_range(start..end, &replacement);
    }
}

/// Rewrite the request's Host header so it names the target, which is what
/// "Update Host header to match target" asks for. A request with no Host
/// header gains one after the start line.
pub fn with_host(marked: &str, svc: &HttpService) -> String {
    let host = if svc.is_default_port() {
        svc.host().to_owned()
    } else {
        format!("{}:{}", svc.host(), svc.port())
    };
    let mut lines: Vec<String> = marked.split("\r\n").map(str::to_owned).collect();
    // The marked text may hold bare newline line ends; treat them the same.
    if lines.len() == 1 {
        lines = marked.split('\n').map(str::to_owned).collect();
        if lines.len() > 1 {
            return finish(lines, &host, "\n");
        }
    }
    finish(lines, &host, "\r\n")
}

fn finish(lines: Vec<String>, host: &str, eol: &str) -> String {
    for (i, line) in lines.iter().enumerate().skip(1) {
        if line.is_empty() {
            break; // end of the headers
        }
        if line.as_bytes().get(..5).is_some_and(|p| p.eq_ignore_ascii_case(b"Host:")) {
            let mut out = lines.clone();
            out[i] = format!("Host: {host}");
            return out.join(eol);
        }
    }
    if lines.len() < 2 {
        return lines.join(eol);
    }
    let mut out = Vec::with_capacity(lines.len() + 1);
    out.push(lines[0].clone());
    out.push(format!("Host: {host}"));
    out.extend(lines[1..].iter().cloned());
    out.join(eol)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_pairs_and_skips_an_unmatched_trailing_marker() {
        let mut p = PositionsPanel::default();
        assert_eq!(p.position_count(), 5);
        p.set_marked_text("a§b§c§d");
        assert_eq!(p.position_count(), 1);
        assert_eq!(p.base_values(), vec!["b".to_owned()]);
    }

    #[test]
    fn auto_place_wraps_each_parameter_value() {
        let mut p = PositionsPanel::default();
        p.set_marked_text("GET /a?x=1&y=two HTTP/1.0\r\nCookie: k=three\r\n\r\nbody=four");
        p.auto_place(false);
        assert_eq!(
            p.base_values(),
            vec!["1", "two", "three", "four"]
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn auto_place_can_append_after_the_value() {
        let mut p = PositionsPanel::default();
        p.set_marked_text("GET /a?x=1 HTTP/1.0\r\n\r\n");
        p.auto_place(true);
        assert_eq!(p.text, "GET /a?x=1§§ HTTP/1.0\r\n\r\n");
        p.auto_place(true);
        assert_eq!(p.text, "GET /a?x=1§§ HTTP/1.0\r\n\r\n");
    }

    #[test]
    fn with_host_replaces_the_header_and_can_add_one() {
        let svc = HttpService::new("example.com", 8080, false);
        assert_eq!(
            with_host("GET / HTTP/1.0\r\nHost: old\r\n\r\n", &svc),
            "GET / HTTP/1.0\r\nHost: example.com:8080\r\n\r\n"
        );
        assert_eq!(
            with_host("GET / HTTP/1.0\r\n\r\n", &svc),
            "GET / HTTP/1.0\r\nHost: example.com:8080\r\n\r\n"
        );
        let plain = HttpService::new("example.com", 80, false);
        assert_eq!(
            with_host("GET / HTTP/1.0\r\nhost: old\r\n\r\n", &plain),
            "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n"
        );
    }
}
