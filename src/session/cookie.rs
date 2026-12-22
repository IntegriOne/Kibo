//! Cookie identity and applicability for the local session store.
use crate::core::http_service::HttpService;
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub host_only: bool,
    pub path: String,
    pub secure: bool,
    /// Epoch milliseconds. Zero denotes a session cookie.
    pub expires: i64,
}
impl Default for Cookie {
    fn default() -> Self {
        Self::new("", "", "", "/", false, 0)
    }
}
impl Cookie {
    pub fn new(
        name: &str,
        value: &str,
        domain: &str,
        path: &str,
        secure: bool,
        expires: i64,
    ) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            domain: domain.into(),
            host_only: false,
            path: if path.is_empty() { "/" } else { path }.into(),
            secure,
            expires,
        }
    }
    pub fn matches(&self, service: &HttpService, request_path: &str) -> bool {
        self.matches_at(service, request_path, now_ms())
    }
    pub fn matches_at(&self, service: &HttpService, request_path: &str, now: i64) -> bool {
        (!self.secure || service.is_secure())
            && (self.expires == 0 || self.expires >= now)
            && self.domain_matches(service.host())
            && self.path_matches(request_path)
    }
    fn domain_matches(&self, host: &str) -> bool {
        if self.domain.is_empty() {
            return !self.host_only;
        }
        let domain = self
            .domain
            .strip_prefix('.')
            .unwrap_or(&self.domain)
            .to_lowercase();
        let host = host.to_lowercase();
        host == domain
            || (!self.host_only && host.strip_suffix(&domain).is_some_and(|s| s.ends_with('.')))
    }
    fn path_matches(&self, path: &str) -> bool {
        let path = if path.is_empty() { "/" } else { path };
        if self.path == "/" || self.path.is_empty() {
            return true;
        }
        path.strip_prefix(&self.path).is_some_and(|rest| {
            rest.is_empty() || self.path.ends_with('/') || rest.starts_with('/')
        })
    }
    pub fn key(&self) -> String {
        format!(
            "{}\0{}\0{}",
            self.name,
            self.domain.to_lowercase(),
            self.path
        )
    }
}
impl fmt::Display for Cookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.name, self.value)
    }
}
