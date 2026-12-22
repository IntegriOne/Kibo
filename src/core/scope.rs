//! Project scope for filtering recorded traffic. No network decisions.

use super::{
    Result,
    scope_rules::{self, Decision, Pattern},
};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(try_from = "Vec<Rule>")]
pub struct Scope(Vec<Rule>);

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(flatten)]
    target: Target,
    pub exclude: bool,
    pub subdomains: bool,
    #[serde(default = "enabled", skip_serializing_if = "is_enabled")]
    pub enabled: bool,
}
fn enabled() -> bool {
    true
}
fn is_enabled(v: &bool) -> bool {
    *v
}

// Prefixes retain the original {"url": ..., "exclude": ..., "subdomains": ...} layout.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Target {
    Url(Url),
    Advanced {
        protocol: String,
        host: Pattern,
        port: Pattern,
        file: Pattern,
    },
}

impl TryFrom<Vec<Rule>> for Scope {
    type Error = String;
    fn try_from(rules: Vec<Rule>) -> std::result::Result<Self, String> {
        for rule in &rules {
            rule.validate().map_err(|e| e.to_string())?;
        }
        Ok(Self(rules))
    }
}

impl Scope {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Disabled and exclusion-only lists are stored, but cannot include traffic.
    pub fn has_enabled_include(&self) -> bool {
        self.0.iter().any(|r| r.enabled && !r.exclude)
    }
    pub fn rules(&self) -> &[Rule] {
        &self.0
    }
    pub fn add(&mut self, text: &str, exclude: bool, subdomains: bool) -> Result<bool> {
        self.put(None, Rule::from_prefix(text, exclude, subdomains)?)
    }
    /// Validate first so a failed edit cannot discard the original row.
    pub fn put(&mut self, index: Option<usize>, rule: Rule) -> Result<bool> {
        rule.validate()?;
        if let Some(i) = index {
            let old = self.0.get(i).ok_or("Select an existing rule.")?;
            if old == &rule {
                return Ok(false);
            }
            if self
                .0
                .iter()
                .enumerate()
                .any(|(j, r)| i != j && r.same_target(&rule))
            {
                return Err("That rule already exists.".into());
            }
            self.0[i] = rule;
        } else if let Some(old) = self.0.iter_mut().find(|r| r.same_target(&rule)) {
            if !old.enabled && rule.enabled {
                old.enabled = true;
            } else {
                return Ok(false);
            }
        } else {
            self.0.push(rule);
        }
        Ok(true)
    }
    /// The site map uses the origin and path, without a query, fragment or credentials.
    pub fn set_url(&mut self, url: &Url, include: bool) -> Result<bool> {
        if self.contains(url) == include {
            return Ok(false);
        }
        let mut clean = url.clone();
        if let Some(scheme) = match clean.scheme() {
            "ws" => Some("http"),
            "wss" => Some("https"),
            _ => None,
        } {
            clean.set_scheme(scheme).map_err(|_| "Invalid URL scheme")?;
        }
        let path = format!("{}{}", clean.origin().ascii_serialization(), clean.path());
        let rule = Rule::from_prefix(&path, !include, false)?;
        // An exact menu change takes precedence over the opposite prefix at this path.
        let before = self.0.len();
        self.0.retain(|r| {
            !(r.exclude == include && r.patterns().is_none() && r.prefix() == rule.prefix())
        });
        let removed = before != self.0.len();
        if self.contains(url) == include {
            return Ok(removed);
        }
        Ok(self.put(None, rule)? || removed)
    }

    pub fn remove(&mut self, index: usize) {
        self.0.remove(index);
    }
    pub fn contains(&self, url: &Url) -> bool {
        self.decision(url).in_scope()
    }
    pub fn decision(&self, url: &Url) -> Decision<&Rule> {
        let matching = |exclude| {
            self.0
                .iter()
                .filter(move |rule| rule.exclude == exclude && rule.enabled && rule.matches(url))
        };
        Decision::resolve(matching(false), matching(true))
    }
}

impl std::fmt::Display for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_filter().fmt(f)?;
        if self.subdomains {
            f.write_str(" (and subdomains)")?;
        }
        Ok(())
    }
}

impl Rule {
    pub fn from_prefix(text: &str, exclude: bool, subdomains: bool) -> Result<Self> {
        let text = text.trim();
        let Some((_, rest)) = text.split_once("://") else {
            return Err("Use an absolute HTTP(S) URL prefix".into());
        };
        if rest.is_empty()
            || rest.starts_with('/')
            || text.contains('\\')
            || text.contains(char::is_whitespace)
        {
            return Err("Use an absolute HTTP(S) URL prefix without whitespace".into());
        }
        let url = Url::parse(text).map_err(|_| "Invalid scope URL prefix")?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host().is_none()
            || rest
                .split('/')
                .next()
                .is_some_and(|authority| authority.contains('@'))
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("Use an HTTP(S) URL prefix without credentials, query or fragment".into());
        }
        if subdomains && !matches!(url.host(), Some(Host::Domain(_))) {
            return Err("Subdomain matching requires a domain name".into());
        }
        Ok(Self {
            target: Target::Url(url),
            exclude,
            subdomains,
            enabled: true,
        })
    }
    pub fn advanced(
        protocol: &str,
        host: &str,
        port: &str,
        file: &str,
        exclude: bool,
    ) -> Result<Self> {
        let result = Self {
            target: Target::Advanced {
                protocol: protocol.into(),
                host: Pattern::new(host),
                port: Pattern::new(port),
                file: Pattern::new(file),
            },
            exclude,
            subdomains: false,
            enabled: true,
        };
        result.validate()?;
        Ok(result)
    }
    fn validate(&self) -> Result<()> {
        match &self.target {
            Target::Url(url) => {
                Self::from_prefix(url.as_str(), self.exclude, self.subdomains)?;
            }
            Target::Advanced {
                protocol,
                host,
                port,
                file,
            } => {
                if self.subdomains || !matches!(protocol.as_str(), "any" | "http" | "https") {
                    return Err("Invalid advanced scope rule.".into());
                }
                for (label, p) in [("host", host), ("port", port), ("file", file)] {
                    if !p.valid() {
                        return Err(format!("Invalid {label} regular expression.").into());
                    }
                }
            }
        }
        Ok(())
    }
    pub fn same_target(&self, other: &Self) -> bool {
        self.exclude == other.exclude
            && self.subdomains == other.subdomains
            && self.target == other.target
    }
    pub fn prefix(&self) -> &str {
        match &self.target {
            Target::Url(url) => url.as_str(),
            Target::Advanced { host, .. } => host.source(),
        }
    }
    pub fn patterns(&self) -> Option<[&str; 4]> {
        match &self.target {
            Target::Url(_) => None,
            Target::Advanced {
                protocol,
                host,
                port,
                file,
            } => Some([protocol, host.source(), port.source(), file.source()]),
        }
    }
    pub fn as_filter(&self) -> scope_rules::Rule {
        use scope_rules::Match;
        let condition = match &self.target {
            Target::Url(url) => Match::Prefix {
                url: url.clone(),
                subdomains: self.subdomains,
            },
            Target::Advanced {
                protocol,
                host,
                port,
                file,
            } => Match::Advanced {
                protocol: protocol.clone(),
                host: host.clone(),
                port: port.clone(),
                file: file.clone(),
            },
        };
        scope_rules::Rule {
            condition,
            enabled: self.enabled,
        }
    }
    fn matches(&self, url: &Url) -> bool {
        let scheme = match url.scheme() {
            "ws" | "http" => "http",
            "wss" | "https" => "https",
            _ => return false,
        };
        let prefix = match &self.target {
            Target::Url(prefix) => prefix,
            Target::Advanced {
                protocol,
                host,
                port,
                file,
            } => {
                return (protocol == "any" || protocol == scheme)
                    && url.host_str().is_some_and(|name| host.matches(name))
                    && url
                        .port_or_known_default()
                        .is_some_and(|n| port.matches(&n.to_string()))
                    && file.matches(url.path());
            }
        };
        if scheme != prefix.scheme()
            || url.port_or_known_default() != prefix.port_or_known_default()
        {
            return false;
        }
        let (Some(host), Some(base)) = (url.host_str(), prefix.host_str()) else {
            return false;
        };
        let host_matches = host == base
            || (self.subdomains
                && matches!(url.host(), Some(Host::Domain(_)))
                && matches!(prefix.host(), Some(Host::Domain(_)))
                && host
                    .strip_suffix(base)
                    .is_some_and(|prefix| prefix.ends_with('.')));
        // The original simple rules use a plain path prefix: /app also matches /application.
        host_matches && url.path().starts_with(prefix.path())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::http_service::HttpService;

    #[test]
    fn project_and_service_explain_the_same_enabled_rule_in_either_order() {
        let service = HttpService::new("demo.invalid", 443, true);
        for reverse in [false, true] {
            let mut rules = [
                Rule::from_prefix("https://demo.invalid/app", false, false).unwrap(),
                Rule::advanced(
                    "https",
                    r"^\Qdemo.invalid\E$",
                    "^443$",
                    "^/app/private",
                    true,
                )
                .unwrap(),
            ];
            if reverse {
                rules.reverse();
            }
            let mut project = Scope::default();
            let mut service_scope = scope_rules::Scope::default();
            for rule in rules {
                if rule.exclude {
                    service_scope.exclude.push(rule.as_filter());
                } else {
                    service_scope.include.push(rule.as_filter());
                }
                project.put(None, rule).unwrap();
            }
            for (path, expected, reason) in [
                (
                    "/application",
                    true,
                    "In scope: included by https://demo.invalid/app",
                ),
                (
                    "/app/private/log",
                    false,
                    "Out of scope: excluded by https host matches demo.invalid; port 443; file matches /app/private",
                ),
                ("/other", false, "Out of scope: no matching include rule"),
            ] {
                let url = Url::parse(&format!("wss://demo.invalid{path}?q=1")).unwrap();
                assert_eq!(project.contains(&url), expected);
                assert_eq!(service_scope.contains(&service, path), expected);
                assert_eq!(project.decision(&url).to_string(), reason);
                assert_eq!(service_scope.decision(&service, path).to_string(), reason);
            }
        }
    }
}
