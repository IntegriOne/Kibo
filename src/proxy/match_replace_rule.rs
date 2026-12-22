//! HTTP and WebSocket match-and-replace rules from proxy.MatchReplaceRule.
//!
//! Includes a pure-Rust literal and header-line replacer for the built-in
//! default patterns and simple `^...$` expressions; full regex replacement
//! (`replaceAll` with capture groups) can be plugged in via [`ReplacerFn`].

pub mod archive;

use crate::core::{bytes, http_message::HttpMessage};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
};

pub const REQ_HEADER: &str = "request header";
pub const REQ_BODY: &str = "request body";
pub const RESP_HEADER: &str = "response header";
pub const RESP_BODY: &str = "response body";
pub const REQ_FIRST_LINE: &str = "request first line";
pub const TYPES: &[&str] = &[REQ_HEADER, REQ_BODY, RESP_HEADER, RESP_BODY, REQ_FIRST_LINE];

pub const WS_TO_SERVER: &str = "to server";
pub const WS_TO_CLIENT: &str = "to client";
pub const WS_BOTH: &str = "both directions";
pub const WS_TYPES: &[&str] = &[WS_BOTH, WS_TO_SERVER, WS_TO_CLIENT];

/// Project-owned rule lists shared by Proxy and Settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MatchRules {
    pub http: Vec<MatchReplaceRule>,
    pub websocket: Vec<MatchReplaceRule>,
    pub http_in_scope: bool,
    pub websocket_in_scope: bool,
}

impl Default for MatchRules {
    fn default() -> Self {
        Self {
            http: MatchReplaceRule::defaults(),
            websocket: Vec::new(),
            http_in_scope: false,
            websocket_in_scope: false,
        }
    }
}

const MAX_CACHED_RULE_REGEX: usize = 1024;
const RULE_REGEX_SIZE_LIMIT: usize = 1 << 20;

static REGEX_CACHE: LazyLock<Mutex<HashMap<(String, bool), Option<regex::Regex>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Full regex replacer backed by a bounded, cached `regex` engine
/// (case-insensitive, optional multiline) so live HTTP/WS traffic avoids
/// recompiling rules on every message or frame.
pub fn regex_replacer(input: &str, pattern: &str, replacement: &str, multiline: bool) -> String {
    let cached = {
        let mut guard = REGEX_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let key = (pattern.to_owned(), multiline);
        if let Some(entry) = guard.get(&key) {
            entry.clone()
        } else {
            let compiled = regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .multi_line(multiline)
                .size_limit(RULE_REGEX_SIZE_LIMIT)
                .dfa_size_limit(RULE_REGEX_SIZE_LIMIT)
                .build()
                .ok();
            if guard.len() >= MAX_CACHED_RULE_REGEX {
                guard.clear();
            }
            guard.insert(key, compiled.clone());
            compiled
        }
    };
    let Some(re) = cached else {
        return input.replace(pattern, replacement);
    };
    re.replace_all(input, replacement).into_owned()
}

impl MatchRules {
    /// Apply enabled HTTP match-and-replace rules to a live request or response.
    /// Returns `true` when the raw message bytes changed.
    pub fn apply_http(
        &self,
        message: &mut HttpMessage,
        is_request: bool,
        url: &url::Url,
        scope: &crate::core::scope::Scope,
    ) -> bool {
        if self.http_in_scope && !scope.contains(url) {
            return false;
        }
        if !self
            .http
            .iter()
            .any(|r| r.enabled && r.applies_to_request() == is_request)
        {
            return false;
        }
        let before_body_len = message.body().len();
        let mut changed = MatchReplaceRule::apply_all_changed(
            &self.http,
            message,
            is_request,
            Some(regex_replacer),
        );
        if message.body().len() != before_body_len && !message.has_header("Transfer-Encoding") {
            message.update_content_length();
            changed = true;
        }
        changed
    }

    /// Apply enabled WebSocket match-and-replace rules to a live UTF-8 text payload.
    /// Returns `Some(rewritten)` only if the payload actually changed.
    pub fn apply_ws(
        &self,
        text: &str,
        to_server: bool,
        url: &url::Url,
        scope: &crate::core::scope::Scope,
    ) -> Option<String> {
        if self.websocket_in_scope && !scope.contains(url) {
            return None;
        }
        if !self.websocket.iter().any(|r| r.enabled) {
            return None;
        }
        let out =
            MatchReplaceRule::apply_all_ws(&self.websocket, text, to_server, Some(regex_replacer));
        (out != text).then_some(out)
    }

    /// Serialize rules into `opensuite-proxy-rules.properties` format (`version = 1`).
    pub fn to_properties(&self) -> String {
        let mut out = String::from("#Kibo Proxy rules\nopensuite.rules.version=1\n");
        write_properties_section(
            &mut out,
            "opensuite.rules.http.",
            &self.http,
            self.http_in_scope,
        );
        write_properties_section(
            &mut out,
            "opensuite.rules.websocket.",
            &self.websocket,
            self.websocket_in_scope,
        );
        out
    }

    /// Parse HTTP and WebSocket rules from a `opensuite-proxy-rules.properties` file.
    pub fn from_properties(text: &str) -> Result<Self, String> {
        let props = parse_properties(text)?;
        let version = props
            .get("opensuite.rules.version")
            .ok_or_else(|| "Missing opensuite.rules.version property.".to_string())?;
        if version.trim() != "1" {
            return Err(format!("Unsupported proxy rules version: {version}"));
        }
        let (http, http_in_scope) =
            read_properties_section(&props, "opensuite.rules.http.", TYPES, "HTTP")?;
        let (websocket, websocket_in_scope) =
            read_properties_section(&props, "opensuite.rules.websocket.", WS_TYPES, "WebSocket")?;
        Ok(Self {
            http,
            websocket,
            http_in_scope,
            websocket_in_scope,
        })
    }
}

fn write_properties_section(
    out: &mut String,
    prefix: &str,
    rules: &[MatchReplaceRule],
    in_scope: bool,
) {
    out.push_str(&format!("{prefix}inScope={in_scope}\n"));
    out.push_str(&format!("{prefix}count={}\n", rules.len()));
    for (i, rule) in rules.iter().enumerate() {
        let key = format!("{prefix}{i}.");
        out.push_str(&format!(
            "{key}type={}\n",
            escape_prop_value(&rule.rule_type)
        ));
        out.push_str(&format!("{key}enabled={}\n", rule.enabled));
        out.push_str(&format!("{key}literal={}\n", rule.literal));
        out.push_str(&format!("{key}name={}\n", escape_prop_value(&rule.name)));
        out.push_str(&format!(
            "{key}match={}\n",
            escape_prop_value(&rule.match_expr)
        ));
        out.push_str(&format!(
            "{key}replace={}\n",
            escape_prop_value(&rule.replace)
        ));
        out.push_str(&format!(
            "{key}comment={}\n",
            escape_prop_value(&rule.comment)
        ));
    }
}

fn escape_prop_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for (idx, ch) in value.chars().enumerate() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            ' ' if idx == 0 => out.push_str("\\ "),
            '=' | ':' | '#' | '!' => {
                out.push('\\');
                out.push(ch);
            }
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    out.push_str(&format!("\\u{unit:04X}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

fn unescape_prop(input: &str) -> Result<String, String> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(esc) = chars.next() else {
            break;
        };
        match esc {
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            'f' => out.push('\u{000C}'),
            'u' => {
                let mut hex_buf = String::with_capacity(4);
                for _ in 0..4 {
                    hex_buf.push(chars.next().ok_or_else(|| {
                        "Incomplete \\uXXXX escape in properties file.".to_string()
                    })?);
                }
                let code = u32::from_str_radix(&hex_buf, 16)
                    .map_err(|_| format!("Invalid \\u{hex_buf} escape in properties file."))?;
                let decoded = char::from_u32(code).ok_or_else(|| {
                    format!("Unsupported code point \\u{hex_buf} in properties file.")
                })?;
                out.push(decoded);
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

fn parse_properties(text: &str) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let mut line = lines[i].trim_start_matches([' ', '\t', '\u{000C}']);
        i += 1;
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        let mut logical = String::new();
        loop {
            let backslashes = line.chars().rev().take_while(|&c| c == '\\').count();
            if backslashes % 2 == 1 && i < lines.len() {
                logical.push_str(&line[..line.len() - 1]);
                line = lines[i].trim_start_matches([' ', '\t', '\u{000C}']);
                i += 1;
            } else {
                logical.push_str(line);
                break;
            }
        }
        let mut sep = None;
        let mut escaped = false;
        for (idx, ch) in logical.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if matches!(ch, '=' | ':' | ' ' | '\t') {
                sep = Some((idx, ch));
                break;
            }
        }
        let (raw_key, raw_val) = match sep {
            Some((idx, first_sep)) => {
                let key_part = &logical[..idx];
                let mut rest =
                    logical[idx + first_sep.len_utf8()..].trim_start_matches([' ', '\t']);
                if matches!(first_sep, ' ' | '\t')
                    && let Some(stripped) =
                        rest.strip_prefix('=').or_else(|| rest.strip_prefix(':'))
                {
                    rest = stripped.trim_start_matches([' ', '\t']);
                }
                (key_part, rest)
            }
            None => (logical.as_str(), ""),
        };
        let key = unescape_prop(raw_key)?;
        let val = unescape_prop(raw_val)?;
        map.insert(key, val);
    }
    Ok(map)
}

fn read_properties_section(
    props: &HashMap<String, String>,
    prefix: &str,
    valid_types: &[&str],
    label: &str,
) -> Result<(Vec<MatchReplaceRule>, bool), String> {
    let in_scope = match props.get(&format!("{prefix}inScope")) {
        Some(v) => v.trim().eq_ignore_ascii_case("true"),
        None => false,
    };
    let count_raw = props
        .get(&format!("{prefix}count"))
        .ok_or_else(|| format!("Missing {prefix}count property."))?;
    let count: usize = count_raw
        .trim()
        .parse()
        .map_err(|_| format!("Invalid {prefix}count value: {count_raw}"))?;
    if count > 4096 {
        return Err(format!("{label} rule count exceeds maximum limit (4096)."));
    }
    let mut rules = Vec::with_capacity(count);
    for idx in 0..count {
        let key = format!("{prefix}{idx}.");
        let rule_type = props
            .get(&format!("{key}type"))
            .cloned()
            .ok_or_else(|| format!("Missing {key}type property."))?;
        if !valid_types.contains(&rule_type.as_str()) {
            return Err(format!(
                "{label} rule {} has unknown type '{rule_type}'.",
                idx + 1
            ));
        }
        let enabled = props
            .get(&format!("{key}enabled"))
            .is_none_or(|v| v.trim().eq_ignore_ascii_case("true"));
        let literal = props
            .get(&format!("{key}literal"))
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        let name = props
            .get(&format!("{key}name"))
            .cloned()
            .unwrap_or_default();
        let match_expr = props
            .get(&format!("{key}match"))
            .cloned()
            .unwrap_or_default();
        let replace = props
            .get(&format!("{key}replace"))
            .cloned()
            .unwrap_or_default();
        let comment = props
            .get(&format!("{key}comment"))
            .cloned()
            .unwrap_or_default();
        let rule = MatchReplaceRule {
            enabled,
            rule_type,
            name,
            match_expr,
            replace,
            comment,
            literal,
        };
        if !rule.literal && !rule.match_expr.trim().is_empty() {
            archive::pattern(&rule).map_err(|e| format!("{label} rule {}. {e}", idx + 1))?;
        }
        rules.push(rule);
    }
    Ok((rules, in_scope))
}

pub type ReplacerFn = fn(input: &str, pattern: &str, replacement: &str, multiline: bool) -> String;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct MatchReplaceRule {
    pub enabled: bool,
    pub rule_type: String,
    pub name: String,
    pub match_expr: String,
    pub replace: String,
    pub comment: String,
    pub literal: bool,
}

impl Default for MatchReplaceRule {
    fn default() -> Self {
        Self {
            enabled: true,
            rule_type: REQ_HEADER.to_string(),
            name: String::new(),
            match_expr: String::new(),
            replace: String::new(),
            comment: String::new(),
            literal: false,
        }
    }
}

impl MatchReplaceRule {
    pub fn new(
        enabled: bool,
        rule_type: impl Into<String>,
        match_expr: impl Into<String>,
        replace: impl Into<String>,
        comment: impl Into<String>,
    ) -> Self {
        Self {
            enabled,
            rule_type: rule_type.into(),
            name: String::new(),
            match_expr: match_expr.into(),
            replace: replace.into(),
            comment: comment.into(),
            literal: false,
        }
    }

    pub fn shown(rule_type: &str) -> String {
        if rule_type.is_empty() {
            return String::new();
        }
        if rule_type == WS_TO_SERVER {
            return "Client to server".to_string();
        }
        if rule_type == WS_TO_CLIENT {
            return "Server to client".to_string();
        }
        let mut chars = rule_type.chars();
        match chars.next() {
            Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
            None => String::new(),
        }
    }

    pub fn applies_to_request(&self) -> bool {
        self.rule_type.starts_with("request")
    }

    pub fn is_header_rule(&self) -> bool {
        self.rule_type.ends_with("header")
    }

    pub fn defaults() -> Vec<Self> {
        vec![
            Self::new(
                false,
                REQ_HEADER,
                "^User-Agent.*$",
                "User-Agent: Mozilla/4.0 (compatible; MSIE 9.0; Windows NT 6.1; Win64; x64; Trident/5.0)",
                "Emulate IE",
            ),
            Self::new(
                false,
                REQ_HEADER,
                "^User-Agent.*$",
                "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 14_0_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.0 Mobile/15E148 Safari/604.1",
                "Emulate iOS",
            ),
            Self::new(
                false,
                REQ_HEADER,
                "^User-Agent.*$",
                "User-Agent: Mozilla/5.0 (Linux; Android 10; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36",
                "Emulate Android",
            ),
            Self::new(
                false,
                REQ_HEADER,
                "^If-Modified-Since.*$",
                "",
                "Require non-cached response",
            ),
            Self::new(
                false,
                REQ_HEADER,
                "^If-None-Match.*$",
                "",
                "Require non-cached response",
            ),
            Self::new(false, REQ_HEADER, "^Referer.*$", "", "Hide Referer header"),
            Self::new(
                false,
                REQ_HEADER,
                "^Accept-Encoding.*$",
                "",
                "Require non-compressed responses",
            ),
            Self::new(false, RESP_HEADER, "^Set-Cookie.*$", "", "Ignore cookies"),
            Self::new(
                false,
                REQ_HEADER,
                "^Host: foo.example.org$",
                "Host: bar.example.org",
                "Rewrite Host header",
            ),
            Self::new(
                false,
                REQ_HEADER,
                "",
                "Origin: foo.example.org",
                "Add spoofed CORS origin",
            ),
            Self::new(
                false,
                RESP_HEADER,
                "^Strict\\-Transport\\-Security.*$",
                "",
                "Remove HSTS headers",
            ),
            Self::new(
                false,
                RESP_HEADER,
                "",
                "X-XSS-Protection: 0",
                "Disable browser XSS protection",
            ),
        ]
    }

    pub fn apply_all(
        rules: &[Self],
        message: &mut HttpMessage,
        is_request: bool,
        custom_replacer: Option<ReplacerFn>,
    ) {
        let _ = Self::apply_all_changed(rules, message, is_request, custom_replacer);
    }

    pub fn apply_all_changed(
        rules: &[Self],
        message: &mut HttpMessage,
        is_request: bool,
        custom_replacer: Option<ReplacerFn>,
    ) -> bool {
        let mut changed = false;
        for rule in rules {
            if !rule.enabled || rule.applies_to_request() != is_request {
                continue;
            }
            changed |= rule.apply_changed(message, custom_replacer);
        }
        changed
    }

    pub fn apply_all_ws(
        rules: &[Self],
        text: &str,
        to_server: bool,
        custom_replacer: Option<ReplacerFn>,
    ) -> String {
        let mut out = text.to_string();
        for rule in rules {
            if !rule.enabled || rule.match_expr.trim().is_empty() {
                continue;
            }
            if rule.rule_type == WS_TO_SERVER && !to_server {
                continue;
            }
            if rule.rule_type == WS_TO_CLIENT && to_server {
                continue;
            }
            out = replace_text(
                &out,
                &rule.match_expr,
                &rule.replace,
                rule.literal,
                false,
                custom_replacer,
            );
        }
        out
    }

    pub fn apply(&self, message: &mut HttpMessage, custom_replacer: Option<ReplacerFn>) {
        let _ = self.apply_changed(message, custom_replacer);
    }

    pub fn apply_changed(
        &self,
        message: &mut HttpMessage,
        custom_replacer: Option<ReplacerFn>,
    ) -> bool {
        if self.rule_type == REQ_FIRST_LINE {
            if self.match_expr.trim().is_empty() {
                return false;
            }
            let raw = message.raw();
            let Some(nl) = bytes::index_of(raw, bytes::CRLF) else {
                return false;
            };
            let first = bytes::latin1(&raw[..nl]);
            let out = replace_text(
                &first,
                &self.match_expr,
                &self.replace,
                self.literal,
                false,
                custom_replacer,
            );
            if out != first {
                let mut rebuilt = bytes::bytes(&out);
                rebuilt.extend_from_slice(&raw[nl..]);
                message.set_raw(rebuilt);
                return true;
            }
            return false;
        }

        if self.is_header_rule() {
            let headers = message.header_text();
            let trimmed = headers
                .strip_suffix("\r\n\r\n")
                .map_or(headers.as_str(), |_| &headers[..headers.len() - 2]);
            if self.match_expr.trim().is_empty() {
                if !self.replace.trim().is_empty() {
                    let ins = if self.replace.ends_with("\r\n") {
                        self.replace.clone()
                    } else {
                        format!("{}\r\n", self.replace)
                    };
                    let base = trimmed.strip_suffix("\r\n").unwrap_or(trimmed);
                    let next_headers = format!("{base}\r\n{ins}\r\n");
                    let mut raw = bytes::bytes(&next_headers);
                    raw.extend_from_slice(message.body());
                    message.set_raw(raw);
                    return true;
                }
                return false;
            }
            let replaced = replace_text(
                trimmed,
                &self.match_expr,
                &self.replace,
                self.literal,
                true,
                custom_replacer,
            );
            let mut normalized = compact_blank_header_lines(&replaced);
            if !normalized.ends_with("\r\n\r\n") {
                if normalized.ends_with("\r\n") {
                    normalized.push_str("\r\n");
                } else {
                    normalized.push_str("\r\n\r\n");
                }
            }
            let next_head = bytes::bytes(&normalized);
            if next_head == message.raw()[..message.body_offset()] {
                return false;
            }
            let mut raw = next_head;
            raw.extend_from_slice(message.body());
            message.set_raw(raw);
            true
        } else {
            if self.match_expr.trim().is_empty() {
                return false;
            }
            let body = message.body_text();
            let out = replace_text(
                &body,
                &self.match_expr,
                &self.replace,
                self.literal,
                false,
                custom_replacer,
            );
            let next_body = bytes::bytes(&out);
            if next_body == message.body() {
                return false;
            }
            message.set_body(&next_body);
            true
        }
    }
}

fn replace_text(
    input: &str,
    expr: &str,
    replacement: &str,
    literal: bool,
    multiline: bool,
    custom_replacer: Option<ReplacerFn>,
) -> String {
    if !literal {
        if let Some(replacer) = custom_replacer {
            return replacer(input, expr, replacement, multiline);
        }
    }
    if literal || (!expr.contains(['^', '$', '.', '*', '+', '?', '[', ']', '(', ')', '|', '\\'])) {
        return case_insensitive_replace(input, expr, replacement);
    }
    if multiline {
        // Handle common anchored line patterns (`^Prefix.*$` or `^Exact$`).
        let unescaped = expr.replace("\\-", "-");
        if let Some(body) = unescaped
            .strip_prefix('^')
            .and_then(|s| s.strip_suffix('$'))
        {
            let line_ending = if input.contains("\r\n") { "\r\n" } else { "\n" };
            let lines: Vec<String> = input
                .split(line_ending)
                .map(|line| {
                    let clean_line = line.trim_end_matches('\r');
                    let hit = if let Some(prefix) = body.strip_suffix(".*") {
                        clean_line
                            .to_ascii_lowercase()
                            .starts_with(&prefix.to_ascii_lowercase())
                    } else {
                        clean_line.eq_ignore_ascii_case(body)
                    };
                    if hit {
                        replacement.to_string()
                    } else {
                        line.to_string()
                    }
                })
                .collect();
            return lines.join(line_ending);
        }
    }
    case_insensitive_replace(input, expr, replacement)
}

fn compact_blank_header_lines(input: &str) -> String {
    let lines: Vec<&str> = input.split("\r\n").collect();
    let tail_empty = lines.iter().rev().take_while(|l| l.is_empty()).count();
    let keep_prefix = lines.len().saturating_sub(tail_empty);
    let mut compacted: Vec<&str> = lines[..keep_prefix]
        .iter()
        .copied()
        .filter(|l| !l.is_empty())
        .collect();
    for _ in 0..tail_empty.min(2) {
        compacted.push("");
    }
    compacted.join("\r\n")
}

fn case_insensitive_replace(input: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return input.to_string();
    }
    let lower_in = input.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = lower_in[pos..].find(&lower_needle) {
        let hit = pos + rel;
        out.push_str(&input[pos..hit]);
        out.push_str(replacement);
        pos = hit + needle.len();
    }
    out.push_str(&input[pos..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn properties_roundtrip_preserves_rust_escaping_and_scope() {
        let rules = MatchRules {
            http_in_scope: true,
            websocket_in_scope: true,
            http: vec![MatchReplaceRule {
                enabled: true,
                rule_type: REQ_HEADER.into(),
                name: "Auth: Token".into(),
                match_expr: "^Authorization\\: Bearer .*$".into(),
                replace: "Authorization: Bearer next\nX-Extra=1".into(),
                comment: "C:\\rules\\test #note!".into(),
                literal: false,
            }],
            websocket: vec![MatchReplaceRule {
                enabled: false,
                rule_type: WS_BOTH.into(),
                name: String::new(),
                match_expr: "hello world".into(),
                replace: "hi\\there".into(),
                comment: "WS literal = ok".into(),
                literal: true,
            }],
        };

        let exported = rules.to_properties();
        assert!(exported.contains("opensuite.rules.version=1"));
        assert!(exported.contains("opensuite.rules.http.inScope=true"));
        assert!(exported.contains("opensuite.rules.websocket.inScope=true"));

        let imported = MatchRules::from_properties(&exported).expect("parse properties");
        assert_eq!(imported, rules);
    }

    #[test]
    fn properties_import_reads_rust_properties_format_and_rejects_bad_rules() {
        let rust_sample = concat!(
            "#Kibo Proxy rules\n",
            "#Sun Dec 14 00:00:00 UTC 2026\n",
            "opensuite.rules.version=1\n",
            "opensuite.rules.http.inScope=false\n",
            "opensuite.rules.http.count=1\n",
            "opensuite.rules.http.0.type=request body\n",
            "opensuite.rules.http.0.enabled=true\n",
            "opensuite.rules.http.0.literal=true\n",
            "opensuite.rules.http.0.name=Body\\=Swap\n",
            "opensuite.rules.http.0.match=foo\\:bar\n",
            "opensuite.rules.http.0.replace=baz\\u0020qux\n",
            "opensuite.rules.http.0.comment=line1\\\n",
            "  \\nline2\n",
            "opensuite.rules.websocket.inScope=true\n",
            "opensuite.rules.websocket.count=1\n",
            "opensuite.rules.websocket.0.type=to server\n",
            "opensuite.rules.websocket.0.enabled=false\n",
            "opensuite.rules.websocket.0.literal=false\n",
            "opensuite.rules.websocket.0.name=\n",
            "opensuite.rules.websocket.0.match=ping\n",
            "opensuite.rules.websocket.0.replace=pong\n",
            "opensuite.rules.websocket.0.comment=test\n",
        );

        let parsed = MatchRules::from_properties(rust_sample).expect("parse properties");
        assert!(!parsed.http_in_scope);
        assert!(parsed.websocket_in_scope);
        assert_eq!(parsed.http.len(), 1);
        assert_eq!(parsed.http[0].name, "Body=Swap");
        assert_eq!(parsed.http[0].match_expr, "foo:bar");
        assert_eq!(parsed.http[0].replace, "baz qux");
        assert_eq!(parsed.http[0].comment, "line1\nline2");
        assert_eq!(parsed.websocket.len(), 1);
        assert_eq!(parsed.websocket[0].rule_type, WS_TO_SERVER);

        let bad_version =
            rust_sample.replace("opensuite.rules.version=1", "opensuite.rules.version=99");
        assert!(MatchRules::from_properties(&bad_version).is_err());

        let bad_type = rust_sample.replace(
            "opensuite.rules.http.0.type=request body",
            "opensuite.rules.http.0.type=bogus",
        );
        assert!(MatchRules::from_properties(&bad_type).is_err());

        let bad_regex = rust_sample.replace(
            "opensuite.rules.websocket.0.match=ping",
            "opensuite.rules.websocket.0.match=[unclosed",
        );
        assert!(MatchRules::from_properties(&bad_regex).is_err());
    }

    #[test]
    fn websocket_match_replace_cases_match_rust_contract() {
        // Port of WsMatchReplaceTest
        let both = vec![MatchReplaceRule::new(
            true,
            WS_BOTH,
            "role=user",
            "role=admin",
            "",
        )];
        assert_eq!(
            MatchReplaceRule::apply_all_ws(&both, "{role=user}", true, Some(regex_replacer)),
            "{role=admin}"
        );
        assert_eq!(
            MatchReplaceRule::apply_all_ws(&both, "{role=user}", false, Some(regex_replacer)),
            "{role=admin}"
        );

        let dir = vec![MatchReplaceRule::new(
            true,
            WS_TO_SERVER,
            "ping",
            "pong",
            "",
        )];
        assert_eq!(
            MatchReplaceRule::apply_all_ws(&dir, "ping", true, Some(regex_replacer)),
            "pong"
        );
        assert_eq!(
            MatchReplaceRule::apply_all_ws(&dir, "ping", false, Some(regex_replacer)),
            "ping"
        );

        let skipped = vec![
            MatchReplaceRule::new(false, WS_BOTH, "a", "b", ""),
            MatchReplaceRule::new(true, WS_BOTH, "", "b", ""),
        ];
        assert_eq!(
            MatchReplaceRule::apply_all_ws(&skipped, "a", true, Some(regex_replacer)),
            "a"
        );

        // Chained ordering + bad regex fallback to literal match ("(" -> "[")
        let chained = vec![
            MatchReplaceRule::new(true, WS_BOTH, "one", "two", ""),
            MatchReplaceRule::new(true, WS_BOTH, "two", "three", ""),
            MatchReplaceRule::new(true, WS_BOTH, "(", "[", ""),
        ];
        assert_eq!(
            MatchReplaceRule::apply_all_ws(&chained, "one(", true, Some(regex_replacer)),
            "three["
        );

        // Non-recursive regex engine completes without stack overflow on large payloads
        let large_rule = vec![MatchReplaceRule::new(true, WS_BOTH, "(.|\\n)*", "x", "")];
        let big = "a".repeat(200_000);
        let out = MatchReplaceRule::apply_all_ws(&large_rule, &big, true, Some(regex_replacer));
        assert_eq!(out, "x");
    }

    #[test]
    fn separating_http_and_ws_demo_rules_preserves_order_scope_and_protocol_behaviour() {
        let mut scope = crate::core::scope::Scope::default();
        scope
            .add("https://in-scope.invalid/", false, false)
            .unwrap();

        let mut http_demo =
            MatchReplaceRule::new(true, REQ_HEADER, "^X-Demo:.*$", "X-Demo: http", "Demo");
        http_demo.name = "Demo".into();
        let ws_demo = MatchReplaceRule {
            enabled: true,
            rule_type: WS_BOTH.into(),
            name: "Demo".into(),
            match_expr: "demo".into(),
            replace: "ws-rewritten".into(),
            comment: "Demo".into(),
            literal: true,
        };

        let mut rules = MatchRules {
            http: vec![
                http_demo,
                MatchReplaceRule::new(true, REQ_FIRST_LINE, "/v1", "/v2", "First line"),
                MatchReplaceRule::new(true, REQ_BODY, "old", "new-body", "Body"),
            ],
            websocket: vec![
                ws_demo,
                MatchReplaceRule::new(true, WS_TO_CLIENT, "ws-rewritten", "ws-final", "Second"),
            ],
            http_in_scope: true,
            websocket_in_scope: false,
        };

        // Disabling HTTP Demo leaves WebSocket Demo enabled and preserves both lists' order.
        rules.http[0].enabled = false;
        assert!(rules.websocket[0].enabled);

        let url = url::Url::parse("https://in-scope.invalid/v1").unwrap();
        let mut req = HttpMessage::new(
            b"GET /v1 HTTP/1.1\r\nHost: in-scope.invalid\r\nX-Demo: orig\r\nContent-Length: 3\r\n\r\nold"
                .to_vec(),
        );
        assert!(rules.apply_http(&mut req, true, &url, &scope));
        let text = String::from_utf8_lossy(req.raw());
        assert!(text.contains("GET /v2 HTTP/1.1"));
        assert!(text.contains("X-Demo: orig"));
        assert!(text.contains("Content-Length: 8"));
        assert!(text.ends_with("new-body"));

        // WebSocket uses its own scope flag and still runs enabled Demo -> Second in order.
        let out_url = url::Url::parse("https://outside.invalid/ws").unwrap();
        assert_eq!(
            rules.apply_ws("demo", false, &out_url, &scope).as_deref(),
            Some("ws-final")
        );
    }

    #[test]
    fn regex_cache_and_apply_all_changed_avoid_noop_writes() {
        let first = regex_replacer("abc 123 def", r"\d+", "NUM", false);
        let second = regex_replacer("xyz 456", r"\d+", "NUM", false);
        assert_eq!(first, "abc NUM def");
        assert_eq!(second, "xyz NUM");

        let rules = MatchRules {
            http: vec![MatchReplaceRule::new(
                true,
                REQ_BODY,
                "missing-needle",
                "replaced",
                "No-op rule",
            )],
            websocket: Vec::new(),
            http_in_scope: false,
            websocket_in_scope: false,
        };
        let url = url::Url::parse("https://example.invalid/").unwrap();
        let mut msg = HttpMessage::new(
            b"POST / HTTP/1.1\r\nHost: example.invalid\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
        );
        assert!(!rules.apply_http(&mut msg, true, &url, &crate::core::scope::Scope::default()));
    }
}
