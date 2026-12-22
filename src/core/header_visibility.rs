//! Header selection for the Pretty view. Never rewrites the stored message.
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const REQUEST: &str = "accept accept-encoding accept-language if-modified-since if-none-match
    priority sec-ch-ua sec-ch-ua-mobile sec-ch-ua-platform sec-fetch-dest sec-fetch-mode
    sec-fetch-site sec-fetch-user upgrade-insecure-requests";
const RESPONSE: &str =
    "accept-ranges alt-svc cache-control cf-ray connection content-security-policy
    cross-origin-embedder-policy cross-origin-opener-policy cross-origin-resource-policy date
    etag expires last-modified nel report-to server strict-transport-security vary via
    x-content-type-options x-frame-options x-xss-protection";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderVisibility {
    pub enabled: bool,
    pub names: Vec<String>,
}

impl HeaderVisibility {
    pub fn defaults(response: bool) -> Self {
        let list = if response { RESPONSE } else { REQUEST };
        Self {
            enabled: false,
            names: list.split_ascii_whitespace().map(str::to_owned).collect(),
        }
    }

    pub fn valid_name(name: &str) -> bool {
        !name.is_empty()
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
    }

    pub fn add(&mut self, name: &str) -> bool {
        let name = name.trim();
        if !Self::valid_name(name) || self.names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
            return false;
        }
        self.names.push(name.to_owned());
        true
    }

    /// Return the number of fields and their physical line indices, including
    /// continuation lines. The start line and everything after the separator stay.
    pub fn hidden_lines(&self, head: &str) -> (usize, Vec<usize>) {
        if !self.enabled || self.names.is_empty() {
            return (0, vec![]);
        }
        let mut lines = head.lines().enumerate();
        let Some((_, first)) = lines.next() else {
            return (0, vec![]);
        };
        if !first.starts_with("HTTP/") && !first.contains(" HTTP/") {
            return (0, vec![]);
        }
        let names: HashSet<_> = self.names.iter().map(|s| s.to_ascii_lowercase()).collect();
        let mut count = 0;
        let mut skipped = Vec::new();
        let mut hide = false;
        for (i, line) in lines {
            if line.is_empty() {
                break;
            }
            if !line.starts_with([' ', '\t']) {
                hide = line
                    .split_once(':')
                    .is_some_and(|(name, _)| names.contains(&name.trim_end().to_ascii_lowercase()));
                count += usize::from(hide);
            }
            if hide {
                skipped.push(i);
            }
        }
        (count, skipped)
    }
}
