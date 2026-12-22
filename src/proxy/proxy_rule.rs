//! Request and response interception rule chain from proxy.ProxyRule.

use crate::{
    core::{http_message::HttpMessage, http_service::HttpService, scope_rules::Scope},
    mcp::mcp_search::SearchFilter,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod review;
pub use review::ReviewRules;

/// Project-level options shared by the HTTP and WebSocket review queues.
/// Listener endpoints, certificate material and startup state are machine-local.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterceptionSettings {
    pub rules: [Vec<ProxyRule>; 2],
    pub enabled: [bool; 2],
    pub fix_newlines: bool,
    pub update_length: bool,
    pub update_response_length: bool,
    pub websocket_review: super::local_listener::WebSocketReview,
}

impl Default for InterceptionSettings {
    fn default() -> Self {
        Self {
            rules: super::proxy_server::default_rule_sets(),
            enabled: [true, false],
            fix_newlines: false,
            update_length: true,
            update_response_length: true,
            websocket_review: Default::default(),
        }
    }
}

impl InterceptionSettings {
    pub fn replace_sections(&mut self, incoming: Self, [request, response, ws]: [bool; 3]) {
        let [requests, responses] = incoming.rules;
        if request {
            self.rules[0] = requests;
            self.enabled[0] = incoming.enabled[0];
            self.fix_newlines = incoming.fix_newlines;
            self.update_length = incoming.update_length;
        }
        if response {
            self.rules[1] = responses;
            self.enabled[1] = incoming.enabled[1];
            self.update_response_length = incoming.update_response_length;
        }
        if ws {
            self.websocket_review = incoming.websocket_review;
        }
    }

    pub fn validate(&self) -> crate::Result<()> {
        for (side, rules) in self.rules.iter().enumerate() {
            Self::validate_rules(rules, side == 1)?;
        }
        Ok(())
    }

    pub fn validate_rules(rules: &[ProxyRule], response: bool) -> Result<(), String> {
        let items = if response {
            RESPONSE_ITEMS
        } else {
            REQUEST_ITEMS
        };
        for (i, rule) in rules.iter().enumerate() {
            if !matches!(rule.boolean_op.as_str(), "and" | "or")
                || !items.contains(&rule.match_item.as_str())
                || !ProxyRule::relationships_for(&rule.match_item, response)
                    .contains(&rule.relationship.as_str())
            {
                return Err(format!("Unsupported settings in rule {}.", i + 1));
            }
            if rule.relationship.contains("match") {
                regex::RegexBuilder::new(&rule.condition)
                    .size_limit(1 << 20)
                    .dfa_size_limit(1 << 20)
                    .build()
                    .map_err(|error| format!("Invalid expression in rule {}. {error}", i + 1))?;
            }
        }
        Ok(())
    }
}

pub(super) type ValueMatches = BTreeMap<String, bool>;

#[derive(Clone, Copy, Default)]
pub(super) struct RuleFacts<'a> {
    pub request_has_parameters: Option<bool>,
    pub request_parameter_names: Option<&'a [String]>,
    pub request_value_matches: Option<&'a ValueMatches>,
    pub request_target_matches: Option<&'a ValueMatches>,
    pub request_body_matches: Option<&'a ValueMatches>,
    pub response_body_matches: Option<&'a ValueMatches>,
    pub request_cookie_matches: Option<&'a ValueMatches>,
    pub response_cookie_matches: Option<&'a ValueMatches>,
    pub request_header_lines: Option<&'a str>,
    pub response_header_lines: Option<&'a str>,
    pub response_title_matches: Option<&'a ValueMatches>,
}

pub const REQUEST_ITEMS: &[&str] = &[
    "domain name",
    "ip address",
    "protocol",
    "HTTP method",
    "URL",
    "file extension",
    "request",
    "cookie",
    "any header",
    "body",
    "param name",
    "param value",
];

pub const RESPONSE_ITEMS: &[&str] = &[
    "domain name",
    "ip address",
    "protocol",
    "HTTP method",
    "URL",
    "file extension",
    "request",
    "cookie",
    "any header",
    "body",
    "param name",
    "param value",
    "response code",
    "content type",
    "page title",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProxyRule {
    pub enabled: bool,
    pub boolean_op: String,
    pub match_item: String,
    pub relationship: String,
    pub condition: String,
}

impl Default for ProxyRule {
    fn default() -> Self {
        Self {
            enabled: true,
            boolean_op: "or".to_string(),
            match_item: "URL".to_string(),
            relationship: "matches".to_string(),
            condition: String::new(),
        }
    }
}

impl ProxyRule {
    pub fn new(
        enabled: bool,
        boolean_op: impl Into<String>,
        match_item: impl Into<String>,
        relationship: impl Into<String>,
        condition: impl Into<String>,
    ) -> Self {
        Self {
            enabled,
            boolean_op: boolean_op.into(),
            match_item: match_item.into(),
            relationship: relationship.into(),
            condition: condition.into(),
        }
    }

    pub fn relationships_for(item: &str, response: bool) -> &'static [&'static str] {
        match item {
            "ip address" => &["is in range", "is not in range"],
            "protocol" => &["is http", "is https"],
            "URL" => &["matches", "does not match", "is in target scope"],
            "request" => {
                if response {
                    &[
                        "contains parameters",
                        "does not contain parameters",
                        "was intercepted",
                        "was not intercepted",
                        "was modified",
                        "was not modified",
                    ]
                } else {
                    &["contains parameters", "does not contain parameters"]
                }
            }
            "cookie" | "any header" => {
                if response {
                    &[
                        "in request matches",
                        "in request does not match",
                        "in response matches",
                        "in response does not match",
                    ]
                } else {
                    &["matches", "does not match"]
                }
            }
            "body" => {
                if response {
                    &[
                        "of request matches",
                        "of request does not match",
                        "of response matches",
                        "of response does not match",
                    ]
                } else {
                    &["matches", "does not match"]
                }
            }
            _ => &["matches", "does not match"],
        }
    }

    pub fn takes_condition(item: &str) -> bool {
        item != "protocol" && item != "request"
    }

    fn negates(&self) -> bool {
        self.relationship.contains("does not")
            || self.relationship.starts_with("is not")
            || self.relationship.starts_with("was not")
    }

    fn uses_target_scope(&self) -> bool {
        self.match_item == "URL" && self.relationship == "is in target scope"
    }

    fn uses_response_text(&self) -> bool {
        match self.match_item.as_str() {
            "page title" => true,
            "body" => self.relationship.starts_with("of response"),
            _ => self.relationship.starts_with("in response"),
        }
    }

    pub fn test(
        &self,
        service: Option<&HttpService>,
        request: Option<&HttpMessage>,
        response: Option<&HttpMessage>,
        remote_ip: Option<&str>,
        was_intercepted: bool,
        was_modified: bool,
        scope: Option<&Scope>,
    ) -> bool {
        let matched = self.evaluate(
            service,
            request,
            response,
            remote_ip,
            was_intercepted,
            was_modified,
            RuleFacts::default(),
            || match (scope, service, request) {
                (Some(sc), Some(svc), Some(req)) => sc.contains(svc, &req.path()),
                _ => false,
            },
            |value| self.rx(value),
        );
        self.negates() ^ matched
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate(
        &self,
        service: Option<&HttpService>,
        request: Option<&HttpMessage>,
        response: Option<&HttpMessage>,
        remote_ip: Option<&str>,
        was_intercepted: bool,
        was_modified: bool,
        facts: RuleFacts<'_>,
        in_scope: impl Fn() -> bool,
        rx: impl Fn(&str) -> bool,
    ) -> bool {
        match self.match_item.as_str() {
            "domain name" => rx(service.map_or("", HttpService::host)),
            "ip address" => ip_in_range(remote_ip.unwrap_or_default(), &self.condition),
            "protocol" => {
                service.is_some_and(|svc| svc.is_secure() == self.relationship.ends_with("https"))
            }
            "HTTP method" => {
                let method = request.map(HttpMessage::method).unwrap_or_default();
                rx(&method)
            }
            "URL" => {
                if self.uses_target_scope() {
                    return in_scope();
                }
                let target = request.map(HttpMessage::request_target).unwrap_or_default();
                rx(&target)
            }
            "file extension" => {
                let ext = request.map(HttpMessage::file_extension).unwrap_or_default();
                rx(&ext)
            }
            "request" => {
                if self.relationship.starts_with("was intercepted")
                    || self.relationship.starts_with("was not intercepted")
                {
                    was_intercepted
                } else if self.relationship.starts_with("was modified")
                    || self.relationship.starts_with("was not modified")
                {
                    was_modified
                } else {
                    facts
                        .request_has_parameters
                        .unwrap_or_else(|| request.is_some_and(HttpMessage::has_parameters))
                }
            }
            "cookie" => {
                let in_response = self.uses_response_text();
                let msg = if in_response { response } else { request };
                let Some(m) = msg else {
                    return false;
                };
                let value = if in_response {
                    join_headers(m, "set-cookie")
                } else {
                    m.header("Cookie").unwrap_or_default()
                };
                rx(&value)
            }
            "any header" => {
                let (msg, live_headers) = if self.uses_response_text() {
                    (response, facts.response_header_lines)
                } else {
                    (request, facts.request_header_lines)
                };
                msg.is_some_and(|m| match live_headers {
                    Some(lines) => rx(lines),
                    None => rx(&m.header_lines().join("\n")),
                })
            }
            "body" => {
                let msg = if self.uses_response_text() {
                    response
                } else {
                    request
                };
                msg.is_some_and(|m| rx(&m.body_text()))
            }
            "param name" => {
                if let Some(names) = facts.request_parameter_names {
                    return names.iter().any(|name| rx(name));
                }
                let Some(req) = request else {
                    return false;
                };
                req.parameters().into_iter().any(|p| rx(&p.name))
            }
            "param value" => {
                let Some(req) = request else {
                    return false;
                };
                req.parameters().into_iter().any(|p| rx(&p.value))
            }
            "response code" => response.is_some_and(|resp| rx(&resp.status_code().to_string())),
            "content type" => response.is_some_and(|resp| rx(&resp.content_type())),
            "page title" => response.is_some_and(|resp| rx(&resp.html_title())),
            _ => false,
        }
    }

    fn rx(&self, value: &str) -> bool {
        if self.condition.trim().is_empty() {
            return true;
        }
        if let Ok(filter) = SearchFilter::compile(&self.condition, true) {
            if let Ok(matched) = filter.matches(value) {
                return matched;
            }
        }
        value
            .to_ascii_lowercase()
            .contains(&self.condition.to_ascii_lowercase())
    }
}

fn combine(previous: Option<bool>, rule: &ProxyRule, value: bool) -> bool {
    match previous {
        None => value,
        Some(prev) if rule.boolean_op.eq_ignore_ascii_case("and") => prev && value,
        Some(prev) => prev || value,
    }
}

pub fn evaluate_chain(
    rules: &[ProxyRule],
    service: Option<&HttpService>,
    request: Option<&HttpMessage>,
    response: Option<&HttpMessage>,
    remote_ip: Option<&str>,
    was_intercepted: bool,
    was_modified: bool,
    scope: Option<&Scope>,
) -> bool {
    let mut acc: Option<bool> = None;
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        let val = rule.test(
            service,
            request,
            response,
            remote_ip,
            was_intercepted,
            was_modified,
            scope,
        );
        acc = Some(combine(acc, rule, val));
    }
    acc.unwrap_or(false)
}

fn join_headers(message: &HttpMessage, lower_prefix: &str) -> String {
    message
        .header_lines()
        .into_iter()
        .filter(|line| line.to_ascii_lowercase().starts_with(lower_prefix))
        .collect::<Vec<_>>()
        .join("\n")
}

fn ip_in_range(ip: &str, range: &str) -> bool {
    let ip = ip.trim();
    let range = range.trim();
    if ip.is_empty() || range.is_empty() {
        return false;
    }
    if let Some((lo, hi)) = range.split_once('-') {
        return cmp_ip(ip, lo.trim()) >= 0 && cmp_ip(ip, hi.trim()) <= 0;
    }
    ip.starts_with(range)
}

fn cmp_ip(a: &str, b: &str) -> i32 {
    for (x, y) in a.split('.').zip(b.split('.')) {
        let Ok(nx) = x.parse::<i32>() else {
            return 0;
        };
        let Ok(ny) = y.parse::<i32>() else {
            return 0;
        };
        if nx != ny {
            return nx.cmp(&ny) as i32;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get_req(path: &str) -> HttpMessage {
        HttpMessage::new(format!("GET {path} HTTP/1.1\r\nHost: app.test\r\n\r\n").into_bytes())
    }

    #[test]
    fn chain_respects_enabled_order_and_and_or_operators() {
        // Arrange
        let svc = HttpService::new("app.test", 80, false);
        let req_admin = get_req("/admin/home");
        let req_public = get_req("/public/home");
        let a = ProxyRule::new(false, "or", "URL", "matches", "^/public/");
        let b = ProxyRule::new(true, "and", "URL", "matches", "^/admin/");

        // Act: first enabled rule ignores its "and" operator, disabled rule A is skipped
        let chain = [b, a];

        // Assert
        assert!(evaluate_chain(
            &chain,
            Some(&svc),
            Some(&req_admin),
            None,
            None,
            false,
            false,
            None
        ));
        assert!(!evaluate_chain(
            &chain,
            Some(&svc),
            Some(&req_public),
            None,
            None,
            false,
            false,
            None
        ));
    }

    #[test]
    fn validate_rules_rejects_unsupported_operator_or_invalid_regex() {
        let bad_op = [ProxyRule::new(true, "xor", "URL", "matches", "^/$")];
        let bad_rx = [ProxyRule::new(true, "and", "URL", "matches", "[")];
        let ok = [ProxyRule::new(true, "and", "URL", "is in target scope", "")];

        assert!(InterceptionSettings::validate_rules(&bad_op, false).is_err());
        assert!(InterceptionSettings::validate_rules(&bad_rx, false).is_err());
        assert!(InterceptionSettings::validate_rules(&ok, false).is_ok());
    }

    #[test]
    fn request_was_modified_distinguishes_request_edits_from_response_only_modifications() {
        let mut response_only_entry = crate::Entry {
            transaction_id: None,
            tool: None,
            method: "GET".into(),
            url: url::Url::parse("https://app.test/index").unwrap(),
            status: 200,
            edited: Some(true),
            request: "GET /index HTTP/1.1\r\nHost: app.test\r\n\r\n".into(),
            response: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>Dash</title>"
                .into(),
            original_request: None,
            original_response: Some(
                "HTTP/1.1 200 OK\r\nX-Frame-Options: DENY\r\nContent-Type: text/html\r\n\r\n<title>Dash</title>"
                    .into(),
            ),
            original_http_encoding: None,
            http_encoding: Default::default(),
            response_bytes: None,
            server_ip: None,
            listener_port: None,
            time: String::new(),
            duration_ms: None,
            annotation: None,
            highlight: None,
            frames: Vec::new(),
        };
        let rules = ReviewRules::new(
            &[
                vec![],
                vec![
                    ProxyRule::new(true, "or", "request", "was modified", ""),
                    ProxyRule::new(true, "and", "page title", "matches", "Dash"),
                ],
            ],
            [false, true],
            false,
            [true, true],
        );

        let review_scope = crate::core::scope::Scope::default();
        assert_eq!(
            rules.classify(&response_only_entry, &review_scope),
            [false, false]
        );

        response_only_entry.original_request =
            Some("GET /orig HTTP/1.1\r\nHost: app.test\r\n\r\n".into());
        assert_eq!(
            rules.classify(&response_only_entry, &review_scope),
            [false, true]
        );
    }
}
