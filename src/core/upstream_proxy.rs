//! Single upstream proxy rule from core.UpstreamProxy.
use super::http_service::HttpService;
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProxyType {
    #[default]
    Http,
    Socks,
}

impl fmt::Display for ProxyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Http => "HTTP",
            Self::Socks => "SOCKS",
        })
    }
}

impl FromStr for ProxyType {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_uppercase().as_str() {
            "HTTP" => Ok(Self::Http),
            "SOCKS" => Ok(Self::Socks),
            _ => Err(()),
        }
    }
}

/// Outbound routing rule matching destination hosts by wildcard glob or substring.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UpstreamProxy {
    pub enabled: bool,
    pub kind: ProxyType,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
    /// Destination host glob pattern; empty matches all destinations.
    pub host_pattern: String,
}

impl Default for UpstreamProxy {
    fn default() -> Self {
        Self {
            enabled: true,
            kind: ProxyType::Http,
            host: String::new(),
            port: 8080,
            user: String::new(),
            pass: String::new(),
            host_pattern: String::new(),
        }
    }
}

impl UpstreamProxy {
    pub fn matches(&self, service: &HttpService) -> bool {
        if !self.enabled || self.host.trim().is_empty() || self.port == 0 {
            return false;
        }
        let pattern = self.host_pattern.trim();
        if pattern.is_empty() {
            return true;
        }
        host_glob(
            &pattern.to_ascii_lowercase(),
            &service.host().to_ascii_lowercase(),
        )
    }

    /// Validates that the rule specifies a non-empty host (without whitespace) and non-zero port.
    pub fn validate(&self) -> std::result::Result<(), &'static str> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err("Enter the upstream proxy host.");
        }
        if host.chars().any(char::is_whitespace) {
            return Err("Upstream proxy host cannot contain spaces.");
        }
        if self.port == 0 {
            return Err("Enter a valid upstream proxy port (1 to 65535).");
        }
        Ok(())
    }

    /// Returns a diagnostic representation without username or password secrets.
    pub fn diagnostic_summary(&self) -> String {
        let mut summary = self.to_string();
        if !self.user.is_empty() || !self.pass.is_empty() {
            summary.push_str(" [auth]");
        }
        summary
    }
}

/// Selects the highest-priority enabled rule matching `service`.
pub fn select_first<'a>(
    proxies: &'a [UpstreamProxy],
    service: &HttpService,
) -> Option<&'a UpstreamProxy> {
    proxies.iter().find(|rule| rule.matches(service))
}

impl fmt::Debug for UpstreamProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamProxy")
            .field("enabled", &self.enabled)
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "has_credentials",
                &(!self.user.is_empty() || !self.pass.is_empty()),
            )
            .field(
                "pass",
                &if self.pass.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("host_pattern", &self.host_pattern)
            .finish()
    }
}

/// Matches glob wildcards (`*`), leading `*.` subdomains, or literal substring matches.
pub(crate) fn host_glob(pattern: &str, host: &str) -> bool {
    if let Some(base) = pattern.strip_prefix("*.") {
        return host == base
            || host
                .strip_suffix(base)
                .is_some_and(|prefix| prefix.ends_with('.'));
    }
    if pattern.contains('*') {
        return wildcard_match(pattern, host);
    }
    host.contains(pattern)
}

pub(crate) fn wildcard_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let Some(mut rest) = text.strip_prefix(parts[0]) else {
        return false;
    };
    for &part in &parts[1..parts.len() - 1] {
        if part.is_empty() {
            continue;
        }
        let Some(pos) = rest.find(part) else {
            return false;
        };
        rest = &rest[pos + part.len()..];
    }
    rest.ends_with(parts[parts.len() - 1])
}

impl fmt::Display for UpstreamProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.enabled {
            f.write_str("(off) ")?;
        }
        write!(f, "{} {}:{}", self.kind, self.host, self.port)?;
        if self.host_pattern.trim().is_empty() {
            f.write_str(" [all]")
        } else {
            write!(f, " [{}]", self.host_pattern)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_proxy_redacts_secrets_in_debug_and_diagnostics() {
        let proxy = UpstreamProxy {
            enabled: true,
            kind: ProxyType::Socks,
            host: "127.0.0.1".into(),
            port: 1080,
            user: "alice-secret-user".into(),
            pass: "hunter2-secret-pass".into(),
            host_pattern: "*.internal.test".into(),
        };
        assert!(proxy.validate().is_ok());

        let dbg = format!("{proxy:?}");
        assert!(!dbg.contains("alice-secret-user"));
        assert!(!dbg.contains("hunter2-secret-pass"));
        assert!(dbg.contains("[REDACTED]"));

        let diag = proxy.diagnostic_summary();
        assert!(diag.contains("SOCKS 127.0.0.1:1080 [*.internal.test]"));
        assert!(!diag.contains("alice-secret-user"));
        assert!(!diag.contains("hunter2-secret-pass"));
    }

    #[test]
    fn upstream_proxy_validation_rejects_blank_host_or_zero_port() {
        let no_host = UpstreamProxy {
            host: "  ".into(),
            port: 8080,
            ..Default::default()
        };
        assert!(no_host.validate().is_err());

        let zero_port = UpstreamProxy {
            host: "127.0.0.1".into(),
            port: 0,
            ..Default::default()
        };
        assert!(zero_port.validate().is_err());
        assert!(!zero_port.matches(&HttpService::new("example.com", 443, true)));
    }

    #[test]
    fn matches_globs_honours_enabled_and_skips_disabled_high_priority_rules() {
        let p = UpstreamProxy {
            enabled: true,
            host: "127.0.0.1".into(),
            port: 8080,
            host_pattern: "*.example.com".into(),
            ..Default::default()
        };
        assert!(p.matches(&HttpService::new("api.example.com", 443, true)));
        assert!(!p.matches(&HttpService::new("example.org", 443, true)));

        let disabled = UpstreamProxy {
            enabled: false,
            host: "127.0.0.1".into(),
            port: 8081,
            host_pattern: "*".into(),
            ..Default::default()
        };
        assert!(!disabled.matches(&HttpService::new("api.example.com", 443, true)));

        for (pat, host) in [
            ("*", "example.com"),
            ("*", "api.example.com"),
            ("**", "example.com"),
            ("*example.com", "www.example.com"),
        ] {
            let rule = UpstreamProxy {
                enabled: true,
                host: "127.0.0.1".into(),
                port: 8080,
                host_pattern: pat.into(),
                ..Default::default()
            };
            assert!(
                rule.matches(&HttpService::new(host, 443, true)),
                "{pat} -> {host}"
            );
        }

        // Disabled rule moved ahead of active rule never wins route selection.
        let rules = vec![disabled, p];
        let picked = select_first(&rules, &HttpService::new("api.example.com", 443, true)).unwrap();
        assert_eq!(picked.port, 8080);
    }
}
