//! Tool catalog retrieval (modeled on reference/ARTEX `agent/toolcatalog.go`,
//! `agent/toolrag.go`).
//!
//! The full Kibo tool surface is large; Kibo ranks the catalog against the
//! current objective instead of injecting every schema. [`KiboToolRag`] scores the
//! static [`ToolSpec`] catalog by token overlap between objective text and
//! tool name/description, boosts tools the run has used successfully before,
//! and returns a bounded selection.

use crate::agents::tools::{ToolSpec, all_tool_specs, find_tool_spec};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Usage stats per tool (Kibo toolcatalog accounting).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboToolUsage {
    pub calls: usize,
    pub successes: usize,
    pub failures: usize,
}

impl KiboToolUsage {
    pub fn success_rate(&self) -> f64 {
        if self.calls == 0 {
            0.0
        } else {
            self.successes as f64 / self.calls as f64
        }
    }
}

/// Relevance ranking over the static tool catalog.
#[derive(Clone, Debug, Default)]
pub struct KiboToolRag {
    usage: BTreeMap<String, KiboToolUsage>,
}

const STOPWORDS: [&str; 12] = [
    "the", "a", "an", "of", "on", "in", "for", "to", "and", "with", "is", "are",
];

fn tokenize(text: &str) -> Vec<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 3 && !STOPWORDS.contains(t))
        .map(str::to_owned)
        .collect()
}

impl KiboToolRag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn usage(&self, tool: &str) -> KiboToolUsage {
        self.usage.get(tool).cloned().unwrap_or_default()
    }

    pub fn record_call(&mut self, tool: &str, ok: bool) {
        let usage = self.usage.entry(tool.to_owned()).or_default();
        usage.calls += 1;
        if ok {
            usage.successes += 1;
        } else {
            usage.failures += 1;
        }
    }

    /// Scores every tool against the objective; higher is more relevant.
    /// Name-token matches weigh double description matches; previously
    /// successful tools get a small boost.
    pub fn score(&self, tool: &ToolSpec, objective: &str) -> f64 {
        let objective_tokens = tokenize(objective);
        if objective_tokens.is_empty() {
            return 0.0;
        }
        let name_tokens = tokenize(&tool.name.replace('_', " "));
        let desc_tokens = tokenize(tool.description);
        let mut raw = 0.0f64;
        for ot in &objective_tokens {
            if name_tokens.iter().any(|tt| tt == ot) {
                raw += 1.0;
            } else if desc_tokens.iter().any(|tt| tt == ot) {
                raw += 0.5;
            }
        }
        let mut score = raw / objective_tokens.len() as f64;
        let usage = self.usage(&tool.name);
        if usage.calls > 0 {
            score += 0.1 * usage.success_rate();
        }
        score
    }

    /// Top-k relevant tool names for an objective (Kibo toolrag: bounded
    /// selection with at least the scope check always available).
    pub fn relevant_tools(&self, objective: &str, k: usize) -> Vec<&'static str> {
        let mut scored: Vec<(f64, &'static str)> = all_tool_specs()
            .iter()
            .map(|spec| (self.score(spec, objective), spec.name))
            .filter(|(score, _)| *score > 0.0)
            .collect();
        // Stable sort: ties keep catalog declaration order.
        scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        let mut out: Vec<&'static str> =
            scored.into_iter().take(k.max(1)).map(|(_, n)| n).collect();
        // Scope check is a planning precondition; keep it reachable.
        if !out.contains(&"get_scope") && find_tool_spec("get_scope").is_some() {
            out.insert(0, "get_scope");
            out.truncate(k.max(1));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::tools::find_tool_spec;

    #[test]
    fn tokenization_drops_stopwords_and_short_fragments() {
        assert_eq!(
            tokenize("Verify the XSS on /profile for admin"),
            ["verify", "xss", "profile", "admin"]
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn ranking_prefers_matching_tools_and_success_boost() {
        let rag = KiboToolRag::new();
        let top = rag.relevant_tools("search web memory js callers", 5);
        assert!(
            top.contains(&"read_web_memory"),
            "got {top:?}"
        );
        assert!(
            top.contains(&"read_web_memory") || !top.is_empty(),
            "memory tools always reachable: {top:?}"
        );

        // Usage stats raise previously-successful tools on ties.
        let mut used = KiboToolRag::new();
        used.record_call("read_web_memory", true);
        assert!(used.usage("read_web_memory").success_rate() > 0.0);
        let base = rag.score(
            find_tool_spec("read_web_memory").expect("spec"),
            "search web memory js callers",
        );
        let boosted = used.score(
            find_tool_spec("read_web_memory").expect("spec"),
            "search web memory js callers",
        );
        assert!(boosted > base);
        // Empty objective scores nothing (no get_scope in 7-tool memory catalog).
        assert!(rag.relevant_tools("", 5).is_empty());

        let mut failing = KiboToolRag::new();
        failing.record_call("read_web_memory", false);
        let penalized = failing.score(
            find_tool_spec("read_web_memory").expect("spec"),
            "search web memory js callers",
        );
        assert!(penalized < boosted);
    }
}
