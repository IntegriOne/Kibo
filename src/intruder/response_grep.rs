//! Response grep-match, grep-extract, and grep-payloads analyzer (from `intruder.ResponseGrep`).

use crate::core::{bytes::latin1, http_message::HttpMessage};
use crate::intruder::attack_file::{Cell, ColumnType};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const PAYLOAD_COLUMN: &str = "Payload grep";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MatchRule {
    pub expressions: Vec<String>,
    pub regex: bool,
    pub case_sensitive: bool,
    pub exclude_headers: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtractRule {
    pub name: String,
    pub start_after: String,
    pub end_at: String,
    pub regex: String,
    pub case_sensitive: bool,
    pub exclude_headers: bool,
    pub max_length: usize,
}

impl ExtractRule {
    pub fn caption(&self) -> String {
        if !self.name.trim().is_empty() {
            self.name.trim().to_string()
        } else if !self.regex.is_empty() {
            self.regex.clone()
        } else {
            self.start_after.clone()
        }
    }

    pub fn uses_regex(&self) -> bool {
        !self.regex.is_empty()
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct PayloadGrepRule {
    pub enabled: bool,
    pub case_sensitive: bool,
    pub exclude_headers: bool,
    pub pre_encoded: bool,
}

/// Serializable configuration snapshot for rebuilding [`ResponseGrep`] inside a worker subprocess.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResponseGrepSpec {
    pub match_rule: MatchRule,
    pub extracts: Vec<ExtractRule>,
    pub payloads: PayloadGrepRule,
    pub originals: HashMap<String, String>,
}

/// Evaluates grep-match, grep-extract, and reflected-payload rules on each attack response.
#[derive(Debug, Clone)]
pub struct ResponseGrep {
    match_rule: MatchRule,
    extracts: Vec<ExtractRule>,
    payloads: PayloadGrepRule,
    match_patterns: Vec<Option<Regex>>,
    extract_patterns: Vec<Option<Regex>>,
    originals: HashMap<String, String>,
}

impl Default for ResponseGrep {
    fn default() -> Self {
        Self::none()
    }
}

impl ResponseGrep {
    pub fn none() -> Self {
        Self::new(MatchRule::default(), Vec::new(), PayloadGrepRule::default())
    }

    pub fn new(
        match_rule: MatchRule,
        extracts: Vec<ExtractRule>,
        payloads: PayloadGrepRule,
    ) -> Self {
        let match_patterns = match_rule
            .expressions
            .iter()
            .map(|expr| {
                let pat = if match_rule.regex {
                    expr.clone()
                } else {
                    regex::escape(expr)
                };
                compile(&pat, match_rule.case_sensitive)
            })
            .collect();

        let extract_patterns = extracts
            .iter()
            .map(|rule| {
                if rule.uses_regex() {
                    compile(&rule.regex, rule.case_sensitive)
                } else {
                    None
                }
            })
            .collect();

        Self {
            match_rule,
            extracts,
            payloads,
            match_patterns,
            extract_patterns,
            originals: HashMap::new(),
        }
    }

    pub fn set_originals(&mut self, originals: HashMap<String, String>) {
        self.originals = originals;
    }

    pub fn to_spec(&self) -> ResponseGrepSpec {
        ResponseGrepSpec {
            match_rule: self.match_rule.clone(),
            extracts: self.extracts.clone(),
            payloads: self.payloads,
            originals: self.originals.clone(),
        }
    }

    pub fn from_spec(spec: ResponseGrepSpec) -> Self {
        let mut grep = Self::new(spec.match_rule, spec.extracts, spec.payloads);
        grep.set_originals(spec.originals);
        grep
    }

    pub fn column_count(&self) -> usize {
        self.match_rule.expressions.len() + self.extracts.len() + usize::from(self.payloads.enabled)
    }

    pub fn column_names(&self) -> Vec<String> {
        let mut names = Vec::with_capacity(self.column_count());
        names.extend(self.match_rule.expressions.iter().cloned());
        for ex in &self.extracts {
            names.push(ex.caption());
        }
        if self.payloads.enabled {
            names.push(PAYLOAD_COLUMN.to_string());
        }
        names
    }

    pub fn column_types(&self) -> Vec<ColumnType> {
        let mut types = Vec::with_capacity(self.column_count());
        types.resize(self.match_rule.expressions.len(), ColumnType::Boolean);
        types.resize(
            self.match_rule.expressions.len() + self.extracts.len(),
            ColumnType::String,
        );
        if self.payloads.enabled {
            types.push(ColumnType::Integer);
        }
        types
    }

    pub fn evaluate(&self, resp: Option<&HttpMessage>, sent: &[Option<String>]) -> Vec<Cell> {
        let mut out = Vec::with_capacity(self.column_count());
        let needs_whole = (!self.match_patterns.is_empty() && !self.match_rule.exclude_headers)
            || self.extracts.iter().any(|r| !r.exclude_headers)
            || (self.payloads.enabled && !self.payloads.exclude_headers);
        let needs_body = (!self.match_patterns.is_empty() && self.match_rule.exclude_headers)
            || self.extracts.iter().any(|r| r.exclude_headers)
            || (self.payloads.enabled && self.payloads.exclude_headers);
        let whole = if needs_whole {
            resp.map(|m| latin1(m.raw()))
        } else {
            None
        };
        let body = if needs_body {
            resp.map(|m| latin1(m.body()))
        } else {
            None
        };

        for pat_opt in &self.match_patterns {
            let text = if self.match_rule.exclude_headers {
                body.as_deref()
            } else {
                whole.as_deref()
            };
            let matched = match (text, pat_opt) {
                (Some(t), Some(re)) => re.is_match(t),
                _ => false,
            };
            out.push(Cell::Flag(matched));
        }

        for (idx, rule) in self.extracts.iter().enumerate() {
            let text = if rule.exclude_headers {
                body.as_deref()
            } else {
                whole.as_deref()
            };
            let extracted = match text {
                Some(t) => extract_value(rule, self.extract_patterns[idx].as_ref(), t),
                None => String::new(),
            };
            out.push(Cell::Text(extracted));
        }

        if self.payloads.enabled {
            let text = if self.payloads.exclude_headers {
                body.as_deref()
            } else {
                whole.as_deref()
            };
            let count = match text {
                Some(t) => self.count_payloads(t, sent),
                None => 0,
            };
            out.push(Cell::Number(count as i64));
        }

        out
    }

    fn count_payloads(&self, text: &str, sent: &[Option<String>]) -> usize {
        let mut seen = HashSet::new();
        let mut total = 0usize;
        for maybe_p in sent {
            let Some(p) = maybe_p.as_deref().filter(|s| !s.is_empty()) else {
                continue;
            };
            if !seen.insert(p) {
                continue;
            }
            let needle = if self.payloads.pre_encoded {
                self.originals.get(p).map(String::as_str).unwrap_or(p)
            } else {
                p
            };
            if !needle.is_empty() {
                total = total.saturating_add(count_occurrences(
                    text,
                    needle,
                    self.payloads.case_sensitive,
                ));
            }
        }
        total
    }
}

fn compile(pattern: &str, case_sensitive: bool) -> Option<Regex> {
    crate::intruder::cached_regex(pattern, case_sensitive, true)
}

fn extract_value(rule: &ExtractRule, regex: Option<&Regex>, text: &str) -> String {
    let found = if rule.uses_regex() {
        let Some(re) = regex else {
            return String::new();
        };
        let Some(caps) = re.captures(text) else {
            return String::new();
        };
        caps.get(1)
            .or_else(|| caps.get(0))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default()
    } else {
        let from = if rule.start_after.is_empty() {
            0
        } else {
            let Some((_, end)) = find_substr(text, &rule.start_after, 0, rule.case_sensitive)
            else {
                return String::new();
            };
            end
        };
        let to = if rule.end_at.is_empty() {
            line_end(text, from)
        } else {
            find_substr(text, &rule.end_at, from, rule.case_sensitive)
                .map_or(text.len(), |(start, _)| start)
        };
        text.get(from..to).unwrap_or("").to_string()
    };

    if rule.max_length > 0 && found.chars().count() > rule.max_length {
        found.chars().take(rule.max_length).collect()
    } else {
        found
    }
}

fn line_end(text: &str, from: usize) -> usize {
    text.get(from..)
        .and_then(|s| s.find(['\r', '\n']).map(|rel| from + rel))
        .unwrap_or(text.len())
}

/// Returns `(start, end)` byte offsets in `text` for the first match at or after `from`.
fn find_substr(
    text: &str,
    needle: &str,
    from: usize,
    case_sensitive: bool,
) -> Option<(usize, usize)> {
    let hay = text.get(from..)?;
    if needle.is_empty() {
        return Some((from, from));
    }
    if case_sensitive {
        return hay
            .find(needle)
            .map(|rel| (from + rel, from + rel + needle.len()));
    }
    if hay.is_ascii() && needle.is_ascii() {
        let h = hay.as_bytes();
        let n = needle.as_bytes();
        return h
            .windows(n.len())
            .position(|w| w.eq_ignore_ascii_case(n))
            .map(|rel| (from + rel, from + rel + n.len()));
    }
    let re = crate::intruder::cached_regex(&regex::escape(needle), false, false)?;
    re.find(hay).map(|m| (from + m.start(), from + m.end()))
}

fn count_occurrences(text: &str, needle: &str, case_sensitive: bool) -> usize {
    if needle.is_empty() {
        return 0;
    }
    if !case_sensitive && !(text.is_ascii() && needle.is_ascii()) {
        return crate::intruder::cached_regex(&regex::escape(needle), false, false)
            .map_or(0, |re| re.find_iter(text).count());
    }
    let mut count = 0usize;
    let mut at = 0usize;
    while let Some((start, end)) = find_substr(text, needle, at, case_sensitive) {
        count = count.saturating_add(1);
        at = end.max(start.saturating_add(1));
    }
    count
}
