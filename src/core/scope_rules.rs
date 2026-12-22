//! Include and exclude rules for captured exchanges from core.Scope.
//! The desktop project format uses these same pattern fields.
use super::{http_service::HttpService, log_entry::LogEntry};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    sync::OnceLock,
    time::{Duration, Instant},
};
use url::Url;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Pattern {
    source: String,
    #[serde(skip)]
    compiled: OnceLock<Option<Regex>>,
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}
impl Pattern {
    pub fn new(source: impl Into<String>) -> Self {
        Self {
            source: source.into(),
            compiled: OnceLock::new(),
        }
    }
    pub fn source(&self) -> &str {
        &self.source
    }
    fn compiled(&self) -> Option<&Regex> {
        self.compiled
            .get_or_init(|| {
                // The original quoted literal sections occur in older automatically created rules.
                let mut source = String::new();
                let mut rest = self.source.as_str();
                while let Some((head, quoted)) = rest.split_once(r"\Q") {
                    source.push_str(head);
                    let (literal, tail) = quoted.split_once(r"\E").unwrap_or((quoted, ""));
                    source.push_str(&regex::escape(literal));
                    rest = tail;
                }
                source.push_str(rest);
                RegexBuilder::new(&source)
                    .case_insensitive(true)
                    .build()
                    .ok()
            })
            .as_ref()
    }
    pub(super) fn valid(&self) -> bool {
        self.source.trim().is_empty() || self.compiled().is_some()
    }
    pub(super) fn matches(&self, text: &str) -> bool {
        if self.source.trim().is_empty() {
            return true;
        }
        let Some(re) = self.compiled() else {
            return text.to_lowercase().contains(&self.source.to_lowercase());
        };
        let start = Instant::now();
        re.is_match(text) && start.elapsed() <= Duration::from_millis(100)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub enum Match {
    Prefix {
        url: Url,
        subdomains: bool,
    },
    Advanced {
        protocol: String,
        host: Pattern,
        port: Pattern,
        file: Pattern,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Rule {
    pub enabled: bool,
    pub condition: Match,
}

fn parse_prefix(text: &str) -> Option<Url> {
    let input = text.trim();
    if input.is_empty() || input.contains(char::is_whitespace) || input.contains('\\') {
        return None;
    }
    let full = if input.contains("://") {
        input.to_owned()
    } else {
        format!("https://{input}")
    };
    if full.split_once("://")?.1.starts_with('/') {
        return None;
    }
    let mut url = Url::parse(&full).ok()?;
    url.host_str()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    url.set_query(None);
    url.set_fragment(None);
    if url.port() == Some(0) {
        url.set_port(None).ok()?;
    }
    Some(url)
}

fn prefix_text(url: &Url) -> &str {
    if url.path() == "/" {
        url.as_str().trim_end_matches('/')
    } else {
        url.as_str()
    }
}
pub fn normalise_prefix(text: &str) -> Option<String> {
    Some(prefix_text(&parse_prefix(text)?).into())
}

fn unanchored(pattern: &str) -> &str {
    let s = pattern.strip_prefix('^').unwrap_or(pattern);
    if s.ends_with(r"\$") {
        s
    } else {
        s.strip_suffix('$').unwrap_or(s)
    }
}
pub fn display(pattern: &str) -> String {
    let s = pattern.strip_prefix('^').unwrap_or(pattern);
    s.strip_suffix('$')
        .unwrap_or(s)
        .replace(r"\Q", "")
        .replace(r"\E", "")
}

// The URL expression is exported for legacy legacy readers. Local matching uses
// the individual fields, so no look-around support is required in Rust.
fn quoted(value: &str) -> String {
    format!(r"\Q{}\E", value.replace(r"\E", r"\E\\E\Q"))
}

impl Default for Rule {
    fn default() -> Self {
        Self::advanced("any", "", "", "")
    }
}
impl Rule {
    pub fn prefix(text: &str, subdomains: bool) -> Option<Self> {
        Some(Self {
            enabled: true,
            condition: Match::Prefix {
                url: parse_prefix(text)?,
                subdomains,
            },
        })
    }
    pub fn advanced(protocol: &str, host: &str, port: &str, file: &str) -> Self {
        Self {
            enabled: true,
            condition: Match::Advanced {
                protocol: protocol.into(),
                host: Pattern::new(host),
                port: Pattern::new(port),
                file: Pattern::new(file),
            },
        }
    }
    pub fn prefix_text(&self) -> Option<&str> {
        match &self.condition {
            Match::Prefix { url, .. } => Some(prefix_text(url)),
            _ => None,
        }
    }
    pub fn matches(&self, service: &HttpService, path: &str) -> bool {
        if !self.enabled {
            return false;
        }
        match &self.condition {
            Match::Prefix { url, subdomains } => {
                let Some(base) = url.host_str() else {
                    return false;
                };
                if url.scheme() != service.protocol()
                    || url.port_or_known_default() != Some(service.port())
                {
                    return false;
                }
                let host = service.host().to_ascii_lowercase();
                let matches = host == base
                    || (*subdomains
                        && host
                            .strip_suffix(base)
                            .is_some_and(|prefix| prefix.ends_with('.')));
                matches && (url.path() == "/" || path.starts_with(url.path()))
            }
            Match::Advanced {
                protocol,
                host,
                port,
                file,
            } => {
                (protocol.eq_ignore_ascii_case("any")
                    || protocol.eq_ignore_ascii_case(service.protocol()))
                    && host.matches(service.host())
                    && port.matches(&service.port().to_string())
                    && file.matches(path)
            }
        }
    }

    pub fn url_regex(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        match &self.condition {
            Match::Prefix { url, subdomains } => {
                let scheme = quoted(url.scheme());
                let host = quoted(url.host_str()?);
                let sub = if *subdomains { r"(?:[^/:]+\.)?" } else { "" };
                let port = url.port_or_known_default()?;
                let optional = if url.port().is_none() { "?" } else { "" };
                let path = if url.path() == "/" {
                    "(?:/.*)?".into()
                } else {
                    quoted(url.path()) + ".*"
                };
                Some(format!(
                    "(?i)^{scheme}://{sub}{host}(?::{port}){optional}{path}$"
                ))
            }
            Match::Advanced {
                protocol,
                host,
                port,
                file,
            } => {
                let any = protocol.eq_ignore_ascii_case("any");
                let scheme = if any {
                    "https?".to_owned()
                } else {
                    protocol.to_ascii_lowercase()
                };
                let field = |s: &str, wild: &str| {
                    let head = if s.starts_with('^') { "" } else { wild };
                    let tail = if s.ends_with('$') && !s.ends_with(r"\$") {
                        ""
                    } else {
                        wild
                    };
                    format!("{head}(?:{}){tail}", unanchored(s))
                };
                let host = if host.source.trim().is_empty() {
                    "[^/:]+".into()
                } else {
                    field(&host.source, "[^/:]*")
                };
                let port = if port.source.trim().is_empty() {
                    r"(?::\d+)?".into()
                } else {
                    let default = if any {
                        port.matches("80") || port.matches("443")
                    } else {
                        port.matches(if scheme == "https" { "443" } else { "80" })
                    };
                    format!(
                        r"(?::\d*(?:{})\d*){}",
                        unanchored(&port.source),
                        if default { "?" } else { "" }
                    )
                };
                let path = if file.source.trim().is_empty() {
                    "(?:/.*)?".into()
                } else {
                    format!("(?=/){}", field(&file.source, ".*"))
                };
                Some(format!("(?i)^{scheme}://{host}{port}{path}$"))
            }
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.condition {
            Match::Prefix { url, .. } => f.write_str(prefix_text(url)),
            Match::Advanced {
                protocol,
                host,
                port,
                file,
            } => {
                let mut parts = Vec::new();
                for (label, p) in [
                    ("host matches", host),
                    ("port", port),
                    ("file matches", file),
                ] {
                    if !p.source.trim().is_empty() {
                        parts.push(format!("{label} {}", display(&p.source)));
                    }
                }
                if !protocol.eq_ignore_ascii_case("any") {
                    if parts.is_empty() {
                        return f.write_str(protocol);
                    }
                    write!(f, "{protocol} ")?;
                } else if parts.is_empty() {
                    return f.write_str("any URL");
                }
                f.write_str(&parts.join("; "))
            }
        }
    }
}

/// A decision borrows its winning rule, so filtering never formats or copies it.
#[derive(Clone, Copy)]
pub enum Decision<R> {
    Included(R),
    Excluded(R),
    NoInclude,
}

impl<R> Decision<R> {
    pub(super) fn resolve(
        mut includes: impl Iterator<Item = R>,
        mut excludes: impl Iterator<Item = R>,
    ) -> Self {
        let Some(included) = includes.next() else {
            return Self::NoInclude;
        };
        match excludes.next() {
            Some(excluded) => Self::Excluded(excluded),
            None => Self::Included(included),
        }
    }

    pub fn in_scope(&self) -> bool {
        matches!(self, Self::Included(_))
    }
}

impl<R: fmt::Display> fmt::Display for Decision<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Included(rule) => write!(f, "In scope: included by {rule}"),
            Self::Excluded(rule) => write!(f, "Out of scope: excluded by {rule}"),
            Self::NoInclude => f.write_str("Out of scope: no matching include rule"),
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Scope {
    pub include: Vec<Rule>,
    pub exclude: Vec<Rule>,
}

pub fn prefix_for(service: &HttpService, path: &str, whole_host: bool) -> Option<String> {
    let path = if whole_host { "" } else { path };
    normalise_prefix(&format!("{service}{path}"))
}
pub fn site_prefixes(service: &HttpService) -> Vec<String> {
    let mut prefixes: Vec<_> = prefix_for(service, "", true).into_iter().collect();
    if service.is_default_port() {
        let other = HttpService::new(
            service.host(),
            if service.is_secure() { 80 } else { 443 },
            !service.is_secure(),
        );
        if let Some(prefix) = prefix_for(&other, "", true) {
            prefixes.push(prefix);
        }
    }
    prefixes
}
fn ensure(rules: &mut Vec<Rule>, prefix: &str) {
    if let Some(existing) = rules.iter_mut().find(|r| r.prefix_text() == Some(prefix)) {
        existing.enabled = true;
    } else if let Some(rule) = Rule::prefix(prefix, false) {
        rules.push(rule);
    }
}

impl Scope {
    pub fn is_empty(&self) -> bool {
        self.include.is_empty()
    }
    pub fn contains(&self, service: &HttpService, path: &str) -> bool {
        self.decision(service, path).in_scope()
    }
    pub fn decision(&self, service: &HttpService, path: &str) -> Decision<&Rule> {
        Decision::resolve(
            self.include.iter().filter(|r| r.matches(service, path)),
            self.exclude.iter().filter(|r| r.matches(service, path)),
        )
    }
    pub fn contains_entry(&self, entry: &LogEntry) -> bool {
        self.contains(
            &entry.meta.service,
            if entry.has_request() {
                &entry.request_info().path
            } else {
                "/"
            },
        )
    }
    pub fn include_url(&mut self, service: &HttpService, path: &str, whole: bool) {
        if let Some(prefix) = prefix_for(service, path, whole) {
            ensure(&mut self.include, &prefix);
        }
    }
    pub fn include_site(&mut self, service: &HttpService) {
        for prefix in site_prefixes(service) {
            ensure(&mut self.include, &prefix);
        }
    }
    pub fn exclude_url(&mut self, service: &HttpService, path: &str, whole: bool) {
        if let Some(prefix) = prefix_for(service, path, whole) {
            ensure(&mut self.exclude, &prefix);
        }
    }
    pub fn remove_url(&mut self, service: &HttpService, path: &str, whole: bool) {
        let Some(prefix) = prefix_for(service, path, whole) else {
            return;
        };
        let count = self.include.len();
        self.include
            .retain(|rule| rule.prefix_text() != Some(prefix.as_str()));
        if count == self.include.len() && self.contains(service, if whole { "/" } else { path }) {
            ensure(&mut self.exclude, &prefix);
        }
    }
    pub fn remove_include_for(&mut self, service: &HttpService, path: &str) {
        self.include.retain(|r| !r.matches(service, path));
    }
}
