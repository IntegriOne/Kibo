//! Classify local HTTP summaries and saved history without changing the stored messages.
use super::{HttpMessage, HttpService, ProxyRule, RuleFacts, ValueMatches, combine};
use crate::{
    Entry,
    core::{bytes, scope::Scope},
};
use regex::{Regex, RegexBuilder};
use std::{borrow::Cow, collections::BTreeMap, ops::ControlFlow};

pub struct ReviewRules {
    chains: [Vec<(ProxyRule, Option<Regex>)>; 2],
    fix_newlines: bool,
    update_length: [bool; 2],
}

fn matches_pattern(condition: &str, pattern: Option<&Regex>, text: &str) -> bool {
    if condition.trim().is_empty() {
        return true;
    }
    match pattern {
        Some(rx) => rx.is_match(text),
        None => text.to_lowercase().contains(&condition.to_lowercase()),
    }
}

impl ReviewRules {
    /// Compile enabled patterns once for a batch of imported or recorded rows.
    pub fn new(
        rules: &[Vec<ProxyRule>; 2],
        enabled: [bool; 2],
        fix_newlines: bool,
        update_length: [bool; 2],
    ) -> Self {
        let chains = std::array::from_fn(|side| {
            rules[side]
                .iter()
                .filter(|r| enabled[side] && r.enabled)
                .map(|r| {
                    let pattern = RegexBuilder::new(&r.condition)
                        .case_insensitive(true)
                        .build()
                        .ok();
                    (r.clone(), pattern)
                })
                .collect()
        });
        Self {
            chains,
            fix_newlines,
            update_length,
        }
    }

    /// The response chain sees whether this entry's request matched the request chain.
    pub fn classify(&self, entry: &Entry, scope: &Scope) -> [bool; 2] {
        self.classify_with_request(entry, scope, None, RuleFacts::default())
    }

    pub fn fix_newlines(&self) -> bool {
        self.fix_newlines
    }

    pub fn update_length(&self, response: bool) -> bool {
        self.update_length[usize::from(response)]
    }

    /// Compare live text without retaining the input for the next decision.
    pub(in crate::proxy) fn match_text<T: AsRef<str>>(
        &self,
        item: &str,
        response: bool,
        text: impl FnOnce() -> Option<T>,
    ) -> ValueMatches {
        let mut conditions = self.chains[usize::from(response)..]
            .iter()
            .flatten()
            .filter(|(rule, _)| {
                rule.match_item == item
                    && !rule.uses_target_scope()
                    && rule.uses_response_text() == response
            })
            .peekable();
        if conditions.peek().is_none() {
            return ValueMatches::new();
        }
        let Some(text) = text() else {
            return ValueMatches::new();
        };
        let text = text.as_ref();
        let mut matches = ValueMatches::new();
        for (rule, pattern) in conditions {
            matches
                .entry(rule.condition.clone())
                .or_insert_with(|| matches_pattern(&rule.condition, pattern.as_ref(), text));
        }
        matches
    }

    /// Compare while the request is available. The reply needs only match results.
    pub(in crate::proxy) fn match_parameter_values(
        &self,
        visit_values: impl FnOnce(&mut dyn FnMut(&[u8]) -> ControlFlow<()>),
    ) -> ValueMatches {
        let mut results: BTreeMap<_, _> = self
            .chains
            .iter()
            .flatten()
            .filter(|(rule, _)| rule.match_item == "param value")
            .map(|(rule, pattern)| (rule.condition.as_str(), (pattern.as_ref(), false)))
            .collect();
        if results.is_empty() {
            return ValueMatches::new();
        }
        visit_values(&mut |value| {
            let value = std::str::from_utf8(value)
                .ok()
                .filter(|text| text.is_ascii())
                .map(Cow::Borrowed)
                .unwrap_or_else(|| Cow::Owned(bytes::latin1(value)));
            for (condition, (pattern, found)) in &mut results {
                *found = *found || matches_pattern(condition, *pattern, &value);
            }
            if results.values().all(|(_, found)| *found) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        results
            .into_iter()
            .map(|(condition, (_, found))| (condition.to_owned(), found))
            .collect()
    }

    /// Live rules can use facts that are absent from saved summaries.
    pub(in crate::proxy) fn classify_with_request(
        &self,
        entry: &Entry,
        scope: &Scope,
        request_held: Option<bool>,
        facts: RuleFacts<'_>,
    ) -> [bool; 2] {
        if self.chains.iter().all(Vec::is_empty) {
            return [false; 2];
        }
        let service = HttpService::new(
            entry.url.host_str().unwrap_or_default(),
            entry.url.port_or_known_default().unwrap_or(80),
            matches!(entry.url.scheme(), "https" | "wss"),
        );
        let ip = entry.server_ip.map(|ip| ip.to_string());
        let mut data = entry.request.clone();
        if self.fix_newlines && !data.contains("\r\n\r\n") && !data.contains("\n\n") {
            data.truncate(data.trim_end_matches(['\n', '\r']).len());
            data.push_str("\r\n\r\n");
        }
        let mut request = HttpMessage::new(data.into_bytes());
        if self.update_length[0] {
            request.update_content_length();
        }
        let matches = |side: usize, response: Option<&HttpMessage>, request_matched: bool| {
            let mut result = None;
            for (rule, pattern) in &self.chains[side] {
                let comparisons = match rule.match_item.as_str() {
                    "param value" => facts.request_value_matches,
                    "URL" if !rule.uses_target_scope() => facts.request_target_matches,
                    "body" if rule.uses_response_text() => facts.response_body_matches,
                    "body" => facts.request_body_matches,
                    "cookie" if rule.uses_response_text() => facts.response_cookie_matches,
                    "cookie" => facts.request_cookie_matches,
                    "page title" => facts.response_title_matches,
                    _ => None,
                };
                let matched = if let Some(values) = comparisons {
                    // A condition without evidence cannot match by negation.
                    values
                        .get(&rule.condition)
                        .is_some_and(|found| *found ^ rule.negates())
                } else {
                    let request_modified = entry.original_request.is_some()
                        || (entry.edited == Some(true) && entry.original_response.is_none());
                    rule.evaluate(
                        Some(&service),
                        Some(&request),
                        response,
                        ip.as_deref(),
                        request_matched,
                        request_modified,
                        facts,
                        || scope.contains(&entry.url),
                        |text| matches_pattern(&rule.condition, pattern.as_ref(), text),
                    ) ^ rule.negates()
                };
                result = Some(combine(result, rule, matched));
            }
            result.unwrap_or(false)
        };
        let request_matched =
            request_held.unwrap_or_else(|| !entry.request.is_empty() && matches(0, None, false));
        let response_matched =
            if !self.chains[1].is_empty() && entry.status != 0 && !entry.response.is_empty() {
                let mut response = HttpMessage::new(entry.response.as_bytes().to_vec());
                if self.update_length[1] {
                    response.update_content_length();
                }
                matches(1, Some(&response), request_matched)
            } else {
                false
            };
        [request_matched, response_matched]
    }
}
