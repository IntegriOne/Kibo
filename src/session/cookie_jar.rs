//! Ordered local cookie state for HTTP message editors. No transport or persistent storage.
use super::cookie::{Cookie, now_ms};
use crate::core::{http_message::HttpMessage, http_service::HttpService};
use chrono::DateTime;
use indexmap::IndexMap;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

type Cookies = IndexMap<String, Cookie>;
#[derive(Default)]
pub struct CookieJar {
    cookies: RwLock<Cookies>,
}
impl CookieJar {
    fn read(&self) -> RwLockReadGuard<'_, Cookies> {
        self.cookies.read().unwrap_or_else(|e| e.into_inner())
    }
    fn write(&self) -> RwLockWriteGuard<'_, Cookies> {
        self.cookies.write().unwrap_or_else(|e| e.into_inner())
    }
    pub fn set(&self, cookie: Cookie) {
        if valid(&cookie) {
            self.write().insert(cookie.key(), cookie);
        }
    }
    pub fn remove(&self, cookie: &Cookie) {
        self.write().shift_remove(&cookie.key());
    }
    pub fn clear(&self) {
        self.write().clear();
    }
    pub fn all(&self) -> Vec<Cookie> {
        self.read().values().cloned().collect()
    }
    pub fn len(&self) -> usize {
        self.read().len()
    }
    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }
    pub fn update_from(&self, service: &HttpService, response: &HttpMessage) {
        let now = now_ms();
        let mut pending = Vec::new();
        for field in response.headers("Set-Cookie") {
            if let Some(cookie) = parse_set_cookie(&field, service.host(), now) {
                pending.push(cookie);
            }
        }
        if pending.is_empty() {
            return;
        }
        let mut jar = self.write();
        for cookie in pending {
            jar.insert(cookie.key(), cookie);
        }
    }
    /// Build a preview without modifying the captured message. Later values
    /// replace earlier values without changing the order of the names.
    pub fn header_for(
        &self,
        service: &HttpService,
        request: Option<&HttpMessage>,
        existing: Option<&str>,
    ) -> Option<String> {
        let mut fields = IndexMap::<String, String>::new();
        if let Some(header) = existing {
            if header.contains(['\0', '\n', '\r']) {
                return None;
            }
            for item in header
                .split(';')
                .map(str::trim)
                .filter(|item| !item.is_empty())
            {
                let (name, value) = item.split_once('=').unwrap_or((item, ""));
                fields.insert(name.trim().into(), value.trim().into());
            }
        }
        let path = request.map(HttpMessage::path).unwrap_or_else(|| "/".into());
        let now = now_ms();
        for cookie in self.read().values() {
            if cookie.matches_at(service, &path, now) {
                fields.insert(cookie.name.clone(), cookie.value.clone());
            }
        }
        if fields.is_empty() && existing.is_none() {
            return None;
        }
        Some(
            fields
                .into_iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }
}

fn valid(cookie: &Cookie) -> bool {
    !cookie.name.is_empty()
        && !cookie.name.contains(['=', ';', '\0', '\r', '\n'])
        && !cookie.value.contains([';', '\0', '\r', '\n'])
        && !cookie.domain.contains('\0')
        && !cookie.path.contains('\0')
}

pub fn may_scope_to(host: &str, domain: &str) -> bool {
    let host = host.to_lowercase();
    let domain = domain.to_lowercase();
    if domain.is_empty() || host.is_empty() {
        return false;
    }
    if host == domain {
        return true;
    }
    if !domain.contains('.')
        || host.contains(':')
        || host.bytes().all(|c| c.is_ascii_digit() || c == b'.')
    {
        return false;
    }
    host.strip_suffix(&domain)
        .is_some_and(|parent| parent.ends_with('.'))
}

pub fn parse_set_cookie(field: &str, host: &str, now: i64) -> Option<Cookie> {
    if host.trim().is_empty() || field.contains(['\0', '\n', '\r']) {
        return None;
    }
    let mut parts = field.split(';');
    let (name, value) = parts.next()?.split_once('=')?;
    let mut cookie = Cookie::new(name.trim(), value.trim(), host, "/", false, 0);
    cookie.host_only = true;
    let mut max_age = None;
    for attribute in parts.map(str::trim) {
        if attribute.eq_ignore_ascii_case("secure") {
            cookie.secure = true;
            continue;
        }
        let Some((key, value)) = attribute.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "domain" => {
                let domain = value.strip_prefix('.').unwrap_or(value);
                if domain.is_empty() {
                    continue;
                }
                if !may_scope_to(host, domain) {
                    return None;
                }
                cookie.domain = domain.into();
                cookie.host_only = false;
            }
            "path" if !value.is_empty() => cookie.path = value.into(),
            "max-age" => {
                if let Ok(seconds) = value.parse::<i64>() {
                    max_age = Some(seconds);
                }
            }
            "expires" => {
                if let Ok(date) = DateTime::parse_from_rfc2822(value) {
                    // Zero is reserved for session-scoped cookies.
                    cookie.expires = date.timestamp_millis().max(1);
                }
            }
            _ => {}
        }
    }
    if let Some(seconds) = max_age {
        cookie.expires = if seconds <= 0 {
            1
        } else {
            now.saturating_add(seconds.saturating_mul(1000))
        };
    }
    valid(&cookie).then_some(cookie)
}
