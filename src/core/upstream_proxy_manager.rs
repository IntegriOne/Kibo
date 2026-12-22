//! Persistent upstream-proxy rule lookup from core.UpstreamProxyManager.
use super::{
    Result,
    http_service::HttpService,
    settings::Settings,
    upstream_proxy::{ProxyType, UpstreamProxy, select_first},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{
    fmt::Write as _,
    sync::{Arc, Mutex},
};

const KEY: &str = "upstream.proxies";

/// Resolves outbound upstream proxy configuration for a destination endpoint.
pub trait ProxyProvider: Send + Sync {
    fn proxy_for(&self, service: &HttpService) -> Option<UpstreamProxy>;
}

fn lock<T: ?Sized>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Manages ordered upstream proxy rules stored in project settings.
pub struct UpstreamProxyManager {
    settings: Arc<Settings>,
    rules: Mutex<Vec<UpstreamProxy>>,
}

impl UpstreamProxyManager {
    pub fn new(settings: Arc<Settings>) -> Self {
        let manager = Self {
            settings,
            rules: Mutex::default(),
        };
        manager.load();
        manager
    }

    pub fn rules(&self) -> Vec<UpstreamProxy> {
        lock(&self.rules).clone()
    }

    pub fn set_rules(&self, next: Vec<UpstreamProxy>) {
        *lock(&self.rules) = next;
    }

    /// Reorders rule priority one slot up or down while preserving enabled status.
    pub fn move_rule(&self, index: usize, up: bool) -> bool {
        let mut rules = lock(&self.rules);
        let target = if up {
            index.saturating_sub(1)
        } else {
            index + 1
        };
        if index < rules.len() && target < rules.len() && index != target {
            rules.swap(index, target);
            true
        } else {
            false
        }
    }

    /// Toggles whether rule at `index` participates in route selection.
    pub fn set_enabled(&self, index: usize, enabled: bool) -> bool {
        let mut rules = lock(&self.rules);
        if let Some(rule) = rules.get_mut(index) {
            rule.enabled = enabled;
            true
        } else {
            false
        }
    }

    /// Returns ordered non-secret rule summaries (credentials omitted).
    pub fn diagnostic_summaries(&self) -> Vec<String> {
        lock(&self.rules)
            .iter()
            .map(UpstreamProxy::diagnostic_summary)
            .collect()
    }

    pub fn load(&self) {
        let raw = self.settings.get(KEY, "");
        let mut parsed = Vec::new();
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() < 7 {
                continue;
            }
            let Ok(kind) = fields[1].parse::<ProxyType>() else {
                continue;
            };
            let Ok(port) = fields[3].trim().parse::<u16>() else {
                continue;
            };
            let rule = UpstreamProxy {
                enabled: fields[0].trim().eq_ignore_ascii_case("true"),
                kind,
                host: fields[2].trim().to_owned(),
                port,
                user: decode_cred(fields[4]),
                pass: decode_cred(fields[5]),
                host_pattern: fields[6].trim().to_owned(),
            };
            if rule.validate().is_ok() {
                parsed.push(rule);
            }
        }
        *lock(&self.rules) = parsed;
    }

    pub fn save(&self) -> Result<()> {
        let rules = self.rules();
        let mut out = String::new();
        for rule in &rules {
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                rule.enabled,
                rule.kind,
                clean_field(&rule.host),
                rule.port,
                encode_cred(&rule.user),
                encode_cred(&rule.pass),
                clean_field(&rule.host_pattern),
            );
        }
        self.settings.set(KEY, &out)
    }
}

impl ProxyProvider for UpstreamProxyManager {
    fn proxy_for(&self, service: &HttpService) -> Option<UpstreamProxy> {
        let rules = lock(&self.rules);
        select_first(&rules, service).cloned()
    }
}

fn clean_field(value: &str) -> String {
    value.replace(['\t', '\r', '\n'], " ")
}

fn encode_cred(value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        STANDARD.encode(value.as_bytes())
    }
}

fn decode_cred(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    STANDARD
        .decode(value.trim())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn move_disabled_rule_above_active_and_reload_keeps_effective_route_a() {
        let settings = Arc::new(Settings::default());
        let mgr = UpstreamProxyManager::new(settings.clone());
        let a = UpstreamProxy {
            enabled: true,
            kind: ProxyType::Http,
            host: "127.0.0.1".into(),
            port: 8081,
            user: "alice-hidden".into(),
            pass: "secret-a".into(),
            host_pattern: "*".into(),
        };
        let b = UpstreamProxy {
            enabled: false,
            kind: ProxyType::Socks,
            host: "127.0.0.1".into(),
            port: 1080,
            user: "bob-hidden".into(),
            pass: "secret-b".into(),
            host_pattern: "*".into(),
        };
        mgr.set_rules(vec![a, b]);
        assert!(mgr.move_rule(1, true));
        mgr.save().unwrap();

        let restored = UpstreamProxyManager::new(settings);
        let loaded = restored.rules();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].port, 1080);
        assert!(!loaded[0].enabled);
        assert_eq!(loaded[1].port, 8081);
        assert!(loaded[1].enabled);

        let effective = restored
            .proxy_for(&HttpService::new("example.invalid", 443, true))
            .unwrap();
        assert_eq!(effective.port, 8081);
        assert_eq!(effective.kind, ProxyType::Http);

        for summary in restored.diagnostic_summaries() {
            assert!(!summary.contains("alice-hidden"));
            assert!(!summary.contains("secret-a"));
            assert!(!summary.contains("bob-hidden"));
            assert!(!summary.contains("secret-b"));
        }
    }

    #[test]
    fn load_discards_zero_port_or_blank_host_entries() {
        let settings = Arc::new(Settings::default());
        settings
            .set(
                KEY,
                "true\tHTTP\tproxy.local\t0\t\t\t*\ntrue\tSOCKS\t   \t1080\t\t\t*\ntrue\tHTTP\tvalid.local\t8080\t\t\t*\n",
            )
            .unwrap();
        let mgr = UpstreamProxyManager::new(settings);
        let rules = mgr.rules();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].host, "valid.local");
    }
}
