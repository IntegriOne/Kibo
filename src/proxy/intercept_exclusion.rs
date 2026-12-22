//! Quick interception-exclusion rule builders from proxy.InterceptExclusion.

use super::proxy_rule::ProxyRule;
use crate::core::{http_message::HttpMessage, http_service::HttpService};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Host,
    Extension,
    Directory,
}

impl Kind {
    pub const ALL: [Self; 3] = [Self::Host, Self::Extension, Self::Directory];
}

pub fn label(kind: Kind, service: Option<&HttpService>, request: Option<&HttpMessage>) -> String {
    match kind {
        Kind::Host => format!("For this host: {}", service.map_or("", HttpService::host)),
        Kind::Extension => {
            let ext = request.map(HttpMessage::file_extension).unwrap_or_default();
            if ext.is_empty() {
                "For this file extension".to_string()
            } else {
                format!("For this file extension: .{ext}")
            }
        }
        Kind::Directory => format!("For this directory: {}", directory(request)),
    }
}

pub fn applies(kind: Kind, request: Option<&HttpMessage>) -> bool {
    match kind {
        Kind::Extension => request.is_some_and(|r| !r.file_extension().is_empty()),
        Kind::Host | Kind::Directory => true,
    }
}

pub fn rule(
    kind: Kind,
    service: Option<&HttpService>,
    request: Option<&HttpMessage>,
) -> Option<ProxyRule> {
    match kind {
        Kind::Host => {
            let host = service.map(HttpService::host)?;
            Some(ProxyRule::new(
                true,
                "and",
                "domain name",
                "does not match",
                format!("^{}$", escape_regex(host)),
            ))
        }
        Kind::Extension => {
            let ext = request.map(HttpMessage::file_extension).unwrap_or_default();
            if ext.is_empty() {
                return None;
            }
            Some(ProxyRule::new(
                true,
                "and",
                "file extension",
                "does not match",
                format!("^{}$", escape_regex(&ext)),
            ))
        }
        Kind::Directory => Some(ProxyRule::new(
            true,
            "and",
            "URL",
            "does not match",
            format!("^{}", escape_regex(&directory(request))),
        )),
    }
}

pub fn add(
    chain: &mut Vec<ProxyRule>,
    kind: Kind,
    service: Option<&HttpService>,
    request: Option<&HttpMessage>,
) -> bool {
    let Some(new_rule) = rule(kind, service, request) else {
        return false;
    };
    if chain.iter().any(|existing| {
        existing.match_item == new_rule.match_item
            && existing.condition == new_rule.condition
            && existing.relationship == new_rule.relationship
    }) {
        return false;
    }
    chain.push(new_rule);
    true
}

pub fn directory(request: Option<&HttpMessage>) -> String {
    let path = request.map(HttpMessage::path).unwrap_or_default();
    if path.is_empty() {
        return "/".to_string();
    }
    match path.rfind('/') {
        Some(slash) => path[..=slash].to_string(),
        None => "/".to_string(),
    }
}

fn escape_regex(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len() + 8);
    for ch in literal.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc() -> HttpService {
        HttpService::new("shop.test", 443, true)
    }

    fn req(target: &str) -> HttpMessage {
        HttpMessage::new(format!("GET {target} HTTP/1.1\r\nHost: shop.test\r\n\r\n").into_bytes())
    }

    #[test]
    fn host_rule_excludes_only_that_host_and_is_added_as_and_clause() {
        // Arrange
        let s = svc();
        let m = req("/a");

        // Act
        let r = rule(Kind::Host, Some(&s), Some(&m)).unwrap();

        // Assert
        assert_eq!(r.match_item, "domain name");
        assert_eq!(r.boolean_op, "and");
        assert_eq!(r.relationship, "does not match");
        assert!(!r.test(Some(&s), Some(&m), None, None, false, false, None));
        assert!(r.test(
            Some(&HttpService::new("other.test", 443, true)),
            Some(&m),
            None,
            None,
            false,
            false,
            None
        ));
    }

    #[test]
    fn extension_rule_matches_exact_extension_and_only_when_present() {
        // Arrange
        let s = svc();
        let without_ext = req("/page");
        let with_js = req("/app.js");
        let with_json = req("/x.json");

        // Act & Assert
        assert!(!applies(Kind::Extension, Some(&without_ext)));
        assert!(rule(Kind::Extension, Some(&s), Some(&without_ext)).is_none());

        let r = rule(Kind::Extension, Some(&s), Some(&with_js)).unwrap();
        assert!(!r.test(
            Some(&s),
            Some(&req("/x.js")),
            None,
            None,
            false,
            false,
            None
        ));
        assert!(r.test(Some(&s), Some(&with_json), None, None, false, false, None));
    }

    #[test]
    fn directory_rule_covers_folder_and_below_but_not_sibling() {
        // Arrange
        let s = svc();
        let target = req("/admin/users?id=1");

        // Act
        let dir = directory(Some(&target));
        let r = rule(Kind::Directory, Some(&s), Some(&target)).unwrap();

        // Assert
        assert_eq!(dir, "/admin/");
        assert!(!r.test(
            Some(&s),
            Some(&req("/admin/roles")),
            None,
            None,
            false,
            false,
            None
        ));
        assert!(r.test(
            Some(&s),
            Some(&req("/administrator")),
            None,
            None,
            false,
            false,
            None
        ));
    }

    #[test]
    fn adding_to_chain_skips_duplicate_rule() {
        // Arrange
        let s = svc();
        let mut chain = Vec::new();

        // Act & Assert
        assert!(add(&mut chain, Kind::Host, Some(&s), Some(&req("/a"))));
        assert!(!add(&mut chain, Kind::Host, Some(&s), Some(&req("/b"))));
        assert_eq!(chain.len(), 1);
    }
}
