//! Payload processing rule chain & URL-character encoding (from `intruder.PayloadProcessor`).

use crate::intruder::payload_rules;
use crate::oast::collaborator::Collaborator;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::sync::Arc;

pub const CASE_OPTIONS: &[&str] = &[
    "do not modify",
    "to lower case",
    "to upper case",
    "to Propername",
    "to ProperName",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleKind {
    Prefix,
    Suffix,
    MatchReplace,
    Substring,
    ReverseSubstring,
    Case,
    Encode,
    Decode,
    Hash,
    Raw,
    Skip,
    Base,
    Collaborator,
}

impl RuleKind {
    /// Every rule type, in the order the reference lists them.
    pub const ALL: [RuleKind; 13] = [
        Self::Prefix,
        Self::Suffix,
        Self::MatchReplace,
        Self::Substring,
        Self::ReverseSubstring,
        Self::Case,
        Self::Encode,
        Self::Decode,
        Self::Hash,
        Self::Raw,
        Self::Skip,
        Self::Base,
        Self::Collaborator,
    ];
}

impl RuleKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Prefix => "Add prefix",
            Self::Suffix => "Add suffix",
            Self::MatchReplace => "Match/replace",
            Self::Substring => "Substring",
            Self::ReverseSubstring => "Reverse substring",
            Self::Case => "Modify case",
            Self::Encode => "Encode",
            Self::Decode => "Decode",
            Self::Hash => "Hash",
            Self::Raw => "Add raw payload",
            Self::Skip => "Skip if matches regex",
            Self::Base => "Replace placeholder with base value",
            Self::Collaborator => "Replace placeholder with collaborator payload",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessingRule {
    pub enabled: bool,
    pub kind: RuleKind,
    pub a: String,
    pub b: String,
    pub from: usize,
    pub length: usize,
    pub location: bool,
}

impl ProcessingRule {
    pub fn new(kind: RuleKind) -> Self {
        Self {
            enabled: true,
            kind,
            a: String::new(),
            b: String::new(),
            from: 0,
            length: 0,
            location: true,
        }
    }

    pub fn describe(&self) -> String {
        match self.kind {
            RuleKind::Prefix => format!("Add prefix: {}", self.a),
            RuleKind::Suffix => format!("Add suffix: {}", self.a),
            RuleKind::MatchReplace => format!("Match [{}] replace with [{}]", self.a, self.b),
            RuleKind::Substring => format!("Substring: from {}, length {}", self.from, self.length),
            RuleKind::ReverseSubstring => {
                format!(
                    "Reverse substring: from {}, length {}",
                    self.from, self.length
                )
            }
            RuleKind::Case => format!("Modify case: {}", self.a),
            RuleKind::Encode | RuleKind::Decode | RuleKind::Raw => self.a.clone(),
            RuleKind::Hash => format!("Hash: {}", self.a),
            RuleKind::Skip => format!("Skip if matches: {}", self.a),
            RuleKind::Base => format!("Replace placeholder [{}] with base value", self.a),
            RuleKind::Collaborator => {
                format!("Replace placeholder [{}] with collaborator payload", self.a)
            }
        }
    }
}

/// Ordered list of payload processing rules plus final URL-character encoding.
#[derive(Clone, Serialize, Deserialize)]
pub struct PayloadProcessor {
    pub rules: Vec<ProcessingRule>,
    pub encode_enabled: bool,
    pub url_chars: String,
    /// Where a collaborator payload comes from; absent, the rule leaves the payload alone.
    #[serde(skip)]
    pub collaborator: Option<Arc<Collaborator>>,
}

impl Default for PayloadProcessor {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            encode_enabled: true,
            url_chars: ".\\=<>?+&*;:\"{}|^`#".to_string(),
            collaborator: None,
        }
    }
}

impl std::fmt::Debug for PayloadProcessor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PayloadProcessor")
            .field("rules_len", &self.rules.len())
            .field("encode_enabled", &self.encode_enabled)
            .field("url_chars", &self.url_chars)
            .finish()
    }
}

impl PayloadProcessor {
    /// Runs `payload` through all enabled rules and optional URL-encoding; `None` drops the payload.
    pub fn process(&self, payload: &str, base: &str) -> Option<String> {
        let plain = self.process_plain(payload, base)?;
        if self.encode_enabled {
            Some(url_encode_chars(&plain, &self.url_chars))
        } else {
            Some(plain)
        }
    }

    /// Runs `payload` through all enabled rules without applying the final URL-encoding pass.
    pub fn process_plain(&self, payload: &str, base: &str) -> Option<String> {
        let mut current = payload.to_string();
        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            current = self.apply_rule(rule, &current, payload, base)?;
        }
        Some(current)
    }

    pub fn uses_base(&self) -> bool {
        self.rules
            .iter()
            .any(|r| r.enabled && r.kind == RuleKind::Base)
    }

    fn apply_rule(&self, rule: &ProcessingRule, s: &str, raw: &str, base: &str) -> Option<String> {
        let out = match rule.kind {
            RuleKind::Prefix => format!("{}{s}", rule.a),
            RuleKind::Suffix => format!("{s}{}", rule.a),
            RuleKind::MatchReplace => payload_rules::match_replace(s, &rule.a, &rule.b),
            RuleKind::Substring => payload_rules::substring(s, rule.from, rule.length),
            RuleKind::ReverseSubstring => {
                payload_rules::reverse_substring(s, rule.from, rule.length)
            }
            RuleKind::Case => payload_rules::modify_case(s, &rule.a),
            RuleKind::Encode => payload_rules::encode(s, &rule.a),
            RuleKind::Decode => payload_rules::decode(s, &rule.a),
            RuleKind::Hash => payload_rules::hash(s, &rule.a),
            RuleKind::Raw => {
                if rule.a.starts_with("Prepend") {
                    format!("{raw}{s}")
                } else {
                    format!("{s}{raw}")
                }
            }
            RuleKind::Skip => {
                if skips(s, &rule.a) {
                    return None;
                }
                s.to_string()
            }
            RuleKind::Base => {
                if rule.a.is_empty() {
                    s.to_string()
                } else {
                    s.replace(&rule.a, base)
                }
            }
            RuleKind::Collaborator => {
                payload_rules::replace_each(s, &rule.a, || self.collaborator_payload(rule.location))
            }
        };
        Some(out)
    }

    fn collaborator_payload(&self, with_location: bool) -> Option<String> {
        let collab = self.collaborator.as_ref()?;
        let host = collab.payload_host(None)?;
        if with_location {
            Some(host)
        } else {
            Some(host.split('.').next().unwrap_or(&host).to_string())
        }
    }
}

pub fn url_encode_chars(s: &str, chars: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut utf8 = [0u8; 4];
    for ch in s.chars() {
        if chars.contains(ch) {
            if let Ok(b) = u8::try_from(ch as u32) {
                let _ = write!(out, "%{b:02X}");
            } else {
                for &b in ch.encode_utf8(&mut utf8).as_bytes() {
                    let _ = write!(out, "%{b:02X}");
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn skips(payload: &str, pattern: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    crate::intruder::cached_regex(pattern, true, false).is_some_and(|re| re.is_match(payload))
}

pub fn apply_case(s: &str, mode: usize) -> String {
    match mode {
        1 => s.to_lowercase(),
        2 => s.to_uppercase(),
        3 => proper_name(s),
        4 => proper_case(s),
        _ => s.to_string(),
    }
}

fn proper_name(s: &str) -> String {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out: String = first.to_uppercase().collect();
    out.push_str(&chars.as_str().to_lowercase());
    out
}

fn proper_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut start_of_word = true;
    for ch in s.chars() {
        if ch.is_alphabetic() {
            if start_of_word {
                out.extend(ch.to_uppercase());
            } else {
                out.extend(ch.to_lowercase());
            }
            start_of_word = false;
        } else {
            out.push(ch);
            start_of_word = true;
        }
    }
    out
}
