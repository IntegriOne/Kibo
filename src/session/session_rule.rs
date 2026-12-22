//! Rule matching on saved exchanges from session.SessionRule.
use crate::core::{http_message::HttpMessage, http_service::HttpService};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Trigger {
    None,
    Status,
    Contains,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SessionRule {
    pub name: String,
    pub enabled: bool,
    pub host_pattern: String,
    tools: Vec<String>,
    pub use_cookie_jar: bool,
    pub macro_name: String,
    pub trigger: Trigger,
    pub trigger_value: String,
}

impl Default for SessionRule {
    fn default() -> Self {
        Self {
            name: "rule".into(),
            enabled: true,
            host_pattern: String::new(),
            tools: vec![],
            use_cookie_jar: true,
            macro_name: String::new(),
            trigger: Trigger::Status,
            trigger_value: "401,403".into(),
        }
    }
}

impl SessionRule {
    pub fn tools(&self) -> &[String] {
        &self.tools
    }

    pub fn set_tools(&mut self, tools: impl IntoIterator<Item = String>) {
        self.tools.clear();
        for tool in tools {
            if !self.tools.contains(&tool) {
                self.tools.push(tool);
            }
        }
    }

    pub fn applies_to(&self, tool: Option<&str>, service: Option<&HttpService>) -> bool {
        let Some(service) = service else { return false };
        if !self.enabled
            || (!self.tools.is_empty()
                && !self.tools.iter().any(|name| Some(name.as_str()) == tool))
        {
            return false;
        }
        let pattern = self.host_pattern.trim();
        pattern.is_empty() || host_glob(&pattern.to_lowercase(), &service.host().to_lowercase())
    }

    /// Evaluate the saved condition without invoking the named macro.
    pub fn triggered(&self, response: Option<&HttpMessage>) -> bool {
        let Some(message) = response else {
            return false;
        };
        if self.macro_name.trim().is_empty() {
            return false;
        }
        match self.trigger {
            Trigger::None => false,
            Trigger::Status => {
                let status = i32::from(message.status_code());
                self.trigger_value
                    .split(',')
                    .any(|code| code.trim().parse::<i32>() == Ok(status))
            }
            Trigger::Contains => {
                !self.trigger_value.is_empty() && message.body_text().contains(&self.trigger_value)
            }
        }
    }
}

fn host_glob(pattern: &str, host: &str) -> bool {
    if let Some(base) = pattern.strip_prefix("*.") {
        return host == base
            || host
                .strip_suffix(base)
                .is_some_and(|prefix| prefix.ends_with('.'));
    }
    if !pattern.contains('*') {
        return host.contains(pattern);
    }

    // The legacy builder inserts wildcards only after the first non-empty literal.
    // Match the two anchored ends first, leaving the middle pieces in order.
    let pattern = pattern.trim_start_matches('*');
    let Some((first, tail)) = pattern.split_once('*') else {
        return host == pattern;
    };
    let Some(rest) = host.strip_prefix(first) else {
        return false;
    };
    let mut parts = tail.split('*');
    let last = parts.next_back().unwrap_or_default();
    let Some(mut middle) = rest.strip_suffix(last) else {
        return false;
    };
    for part in parts.filter(|s| !s.is_empty()) {
        let Some((_, remaining)) = middle.split_once(part) else {
            return false;
        };
        middle = remaining;
    }
    true
}

impl fmt::Display for SessionRule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.name)
    }
}
