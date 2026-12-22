//! Endpoint identity and display from core.HttpService.
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    fmt,
    hash::{Hash, Hasher},
    str::FromStr,
};
use url::{ParseError, Url};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpService {
    host: String,
    port: u16,
    secure: bool,
}

impl HttpService {
    pub fn new(host: impl Into<String>, port: u16, secure: bool) -> Self {
        Self {
            host: host.into(),
            port,
            secure,
        }
    }
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn is_secure(&self) -> bool {
        self.secure
    }
    pub fn protocol(&self) -> &'static str {
        if self.secure { "https" } else { "http" }
    }
    pub fn is_default_port(&self) -> bool {
        self.port == if self.secure { 443 } else { 80 }
    }
    pub fn url(&self) -> String {
        self.to_string()
    }
    fn key(&self) -> (String, u16, bool) {
        (self.host.to_lowercase(), self.port, self.secure)
    }
}

impl FromStr for HttpService {
    type Err = ParseError;
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let input = input.trim();
        let (_, rest) = input
            .split_once("://")
            .ok_or(ParseError::RelativeUrlWithoutBase)?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() || input.chars().any(|c| c.is_ascii_whitespace() || c == '\\') {
            return Err(ParseError::InvalidDomainCharacter);
        }
        let parsed = Url::parse(input)?;
        parsed.host_str().ok_or(ParseError::EmptyHost)?;
        let secure = parsed.scheme() == "https";
        // Preserve the case of the displayed host and explicit ports, even for
        // schemes whose default port would be discarded by the URL parser.
        let server = authority.rsplit('@').next().unwrap_or_default();
        let (host, port) = match server.rsplit_once(':') {
            Some((host, p)) if !server.ends_with(']') && !p.is_empty() => (
                host,
                Some(p.parse::<u16>().map_err(|_| ParseError::InvalidPort)?),
            ),
            _ => (server.trim_end_matches(':'), None),
        };
        Ok(Self::new(
            host,
            port.unwrap_or(if secure { 443 } else { 80 }),
            secure,
        ))
    }
}

impl fmt::Display for HttpService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.protocol(), self.host)?;
        if !self.is_default_port() {
            write!(f, ":{}", self.port)?;
        }
        Ok(())
    }
}

impl PartialEq for HttpService {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for HttpService {}
impl Hash for HttpService {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}
impl Ord for HttpService {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}
impl PartialOrd for HttpService {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
