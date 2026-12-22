//! Settings > Network policies, redirects, overrides, and SOCKS matching from core.NetworkConfig.
//! Active socket, DNS lookup, PKCS#12 keystore, and TLS handshake APIs are omitted in offline drafts
//! and rely on pluggable probes during transport integration.

use super::{
    Result, bytes,
    http_message::HttpMessage,
    http_mode::HttpMode,
    http_service::HttpService,
    platform_auth,
    settings::Settings,
    upstream_proxy::{ProxyType, UpstreamProxy, wildcard_match},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use regex::{Regex, RegexBuilder};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    net::IpAddr,
    sync::{Arc, Mutex, OnceLock},
};

/// DNS settings saved with the project. Lookups use the same address preference
/// as NetworkConfig. Literal IPs never pass through the hostname override table.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ProjectDns {
    pub mode: String,
    pub overrides: std::collections::BTreeMap<String, IpAddr>,
}

impl ProjectDns {
    pub fn is_empty(&self) -> bool {
        self.overrides.is_empty() && self.mode.is_empty()
    }

    pub fn address(&self, host: &str) -> Option<IpAddr> {
        host.trim_matches(['[', ']'])
            .parse()
            .ok()
            .or_else(|| self.overrides.get(&host.to_ascii_lowercase()).copied())
    }

    pub fn set_override(&mut self, host: &str, address: &str) -> Result<()> {
        let host = host.trim().to_ascii_lowercase();
        if host.len() > 253
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            || !matches!(url::Host::parse(&host), Ok(url::Host::Domain(_)))
        {
            return Err("Enter a DNS host name without a scheme or port.".into());
        }
        let ip = address
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| "Enter an IPv4 or IPv6 address.")?;
        self.overrides.insert(host, ip);
        Ok(())
    }
}

pub const DNS_MODE: &str = "dns.mode";
pub const DNS_OVERRIDES: &str = "dns.overrides";
pub const DNS_TIMEOUT: &str = "timeout.dns";
pub const DNS_FAILED: &str = "timeout.dnsFailed";

pub const SOCKS_ON: &str = "socks.enabled";
pub const SOCKS_HOST: &str = "socks.host";
pub const SOCKS_PORT: &str = "socks.port";
pub const SOCKS_USER: &str = "socks.user";
pub const SOCKS_PASSWORD: &str = "socks.password";
pub const SOCKS_DNS: &str = "socks.dns";
pub const SOCKS_BYPASS: &str = "socks.bypass";

pub const TLS_VERIFY: &str = "tls.verifyUpstream";
pub const TLS_PROTOCOLS: &str = "tls.protocols";
pub const TLS_CUSTOM_PROTOCOLS: &str = "tls.custom.protocols";
pub const TLS_CUSTOM_CIPHERS: &str = "tls.custom.ciphers";
pub const TLS_NO_RESUME: &str = "tls.noSessionResume";
pub const TLS_RENEGOTIATION: &str = "tls.unsafeRenegotiation";
pub const TLS_CLIENT: &str = "tls.client.rows";
pub const TLS_SERVER: &str = "tls.server.rows";
pub const TLS_CA: &str = "tls.ca.rows";
pub const TLS_UNBLOCK: &str = "tls.java.unblockAlgorithms";
pub const TLS_NO_SNI: &str = "tls.java.disableSni";

pub const HTTP2_DEFAULT: &str = "http.http2";

pub const TIMEOUT_PARSE_ERROR: &str =
    "Enter a non-negative whole number of seconds in each field, or leave it blank.";

/// Five network timeout preference inputs validated as one unit before writing settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkTimeoutDraft<'a> {
    pub connect: &'a str,
    pub normal: &'a str,
    pub open_ended: &'a str,
    pub dns: &'a str,
    pub dns_failed: &'a str,
}

/// Validated non-negative network timeouts in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedTimeouts {
    pub connect: u32,
    pub read: u32,
    pub open_ended: u32,
    pub dns: u32,
    pub dns_failed: u32,
}

/// Candidate SOCKS proxy profile validated atomically before mutating active settings.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SocksDraft<'a> {
    pub enabled: bool,
    pub host: &'a str,
    pub port: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    pub dns: bool,
}

impl fmt::Debug for SocksDraft<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocksDraft")
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "has_credentials",
                &(!self.user.is_empty() || !self.password.is_empty()),
            )
            .field("dns", &self.dns)
            .finish()
    }
}

/// Non-secret client certificate metadata safe for UI/diagnostics (omits file path and passphrase).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientCertDiagnostic {
    pub enabled: bool,
    pub host: String,
    pub kind: String,
    pub alias: String,
    pub subject: String,
    pub issuer: String,
}

/// Sanitized network policy summary excluding usernames, passwords, passphrases, and keystore paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkDiagnosticSummary {
    pub dns_mode: String,
    pub dns_override_count: usize,
    pub socks_enabled: bool,
    pub socks_endpoint: Option<String>,
    pub socks_dns: bool,
    pub socks_has_credentials: bool,
    pub socks_bypass_count: usize,
    pub tls_verify: bool,
    pub tls_protocols: String,
    pub http2_default: bool,
    pub client_certs: Vec<ClientCertDiagnostic>,
    pub platform_auth_hosts: Vec<String>,
}

impl fmt::Display for NetworkDiagnosticSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "DNS: mode={} overrides={}",
            self.dns_mode, self.dns_override_count
        )?;
        match &self.socks_endpoint {
            Some(ep) => writeln!(
                f,
                "SOCKS: enabled={} endpoint={} dns={} credentials={} bypass={}",
                self.socks_enabled,
                ep,
                self.socks_dns,
                if self.socks_has_credentials {
                    "configured"
                } else {
                    "none"
                },
                self.socks_bypass_count
            )?,
            None => writeln!(
                f,
                "SOCKS: enabled={} endpoint=none dns={} bypass={}",
                self.socks_enabled, self.socks_dns, self.socks_bypass_count
            )?,
        }
        writeln!(
            f,
            "TLS: verify={} protocols={} client_certs={}",
            self.tls_verify,
            self.tls_protocols,
            self.client_certs.len()
        )?;
        writeln!(f, "HTTP/2 default: {}", self.http2_default)?;
        write!(f, "Platform auth rules: {}", self.platform_auth_hosts.len())
    }
}

pub type SocksWatcher = Arc<dyn Fn() + Send + Sync>;
pub type Http2Probe = Arc<dyn Fn(&HttpService) -> bool + Send + Sync>;
pub type StreamTest = Arc<dyn Fn(&HttpService, &str) -> bool + Send + Sync>;

fn lock<T: ?Sized>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Settings-backed network policy store (offline config, matching, redirect inspection, and probes).
#[derive(Default)]
pub struct NetworkConfig {
    settings: Mutex<Option<Arc<Settings>>>,
    socks_watchers: Mutex<Vec<SocksWatcher>>,
    http2_known: Mutex<HashMap<String, bool>>,
    http2_probe: Mutex<Option<Http2Probe>>,
    stream_test: Mutex<Option<StreamTest>>,
    seen_certs: Mutex<HashSet<String>>,
}

impl NetworkConfig {
    pub fn new(settings: Arc<Settings>) -> Arc<Self> {
        let cfg = Arc::new(Self::default());
        cfg.bind(settings);
        cfg
    }

    pub fn bind(self: &Arc<Self>, settings: Arc<Settings>) {
        *lock(&self.settings) = Some(settings.clone());
        lock(&self.http2_known).clear();

        let weak = Arc::downgrade(self);
        settings.add_listener(Arc::new(move |key| {
            let Some(cfg) = weak.upgrade() else {
                return;
            };
            if key.is_empty() || key.starts_with("socks.") {
                let watchers = lock(&cfg.socks_watchers).clone();
                for watcher in watchers {
                    watcher();
                }
            }
        }));
    }

    fn settings(&self) -> Option<Arc<Settings>> {
        lock(&self.settings).clone()
    }

    pub fn watch_socks(&self, watcher: SocksWatcher) {
        lock(&self.socks_watchers).push(watcher);
    }

    /// Returns the overridden IP address for `host` when configured under `dns.overrides`.
    pub fn overridden_ip(&self, host: &str) -> Option<IpAddr> {
        let settings = self.settings()?;
        override_ip(&settings.get(DNS_OVERRIDES, ""), host)
    }

    pub fn is_overridden(&self, host: &str) -> bool {
        self.overridden_ip(host).is_some()
    }

    pub fn preferred_address(&self, addresses: &[IpAddr]) -> Option<IpAddr> {
        let mode = self
            .settings()
            .map(|s| s.get(DNS_MODE, "system"))
            .unwrap_or_else(|| "system".to_owned());
        prefer_address(addresses, &mode)
    }

    pub fn socks_proxy(&self) -> Option<UpstreamProxy> {
        let settings = self.settings()?;
        if !settings.get_bool(SOCKS_ON, false) {
            return None;
        }
        let host = settings.get(SOCKS_HOST, "");
        let host = host.trim();
        if host.is_empty() {
            return None;
        }
        let port = u16::try_from(settings.get_int(SOCKS_PORT, 1080).clamp(1, u16::MAX as i32))
            .unwrap_or(1080);
        Some(UpstreamProxy {
            enabled: true,
            kind: ProxyType::Socks,
            host: host.to_owned(),
            port,
            user: settings.get(SOCKS_USER, ""),
            pass: settings.get(SOCKS_PASSWORD, ""),
            host_pattern: String::new(),
        })
    }

    pub fn socks_for(&self, host: &str) -> Option<UpstreamProxy> {
        let proxy = self.socks_proxy()?;
        if let Some(settings) = self.settings() {
            for line in settings.get(SOCKS_BYPASS, "").lines() {
                let pattern = line.split('\t').next().unwrap_or_default().trim();
                if !pattern.is_empty() && host_matches(pattern, host) {
                    return None;
                }
            }
        }
        Some(proxy)
    }

    pub fn socks_resolves(&self) -> bool {
        self.settings().is_none_or(|s| s.get_bool(SOCKS_DNS, true))
    }

    pub fn socks_login(&self, proxy_host: Option<&str>) -> Option<(String, String)> {
        let settings = self.settings()?;
        if !settings.get_bool(SOCKS_ON, false) {
            return None;
        }
        let user = settings.get(SOCKS_USER, "");
        if user.is_empty() {
            return None;
        }
        let configured_host = settings.get(SOCKS_HOST, "");
        if let Some(host) = proxy_host
            && !host.eq_ignore_ascii_case(configured_host.trim())
        {
            return None;
        }
        Some((user, settings.get(SOCKS_PASSWORD, "")))
    }

    pub fn set_http2_probe(&self, probe: Option<Http2Probe>) {
        *lock(&self.http2_probe) = probe;
        lock(&self.http2_known).clear();
    }

    /// Queries the cached ALPN HTTP/2 probe (returns `false` unless an integration probe is installed).
    pub fn speaks_http2(&self, service: &HttpService) -> bool {
        if !service.is_secure() {
            return false;
        }
        let key = format!("{}:{}", service.host().to_ascii_lowercase(), service.port());
        if let Some(&known) = lock(&self.http2_known).get(&key) {
            return known;
        }
        let probe = lock(&self.http2_probe).clone();
        let result = probe.is_some_and(|p| p(service));
        lock(&self.http2_known).insert(key, result);
        result
    }

    pub fn default_mode(&self, service: &HttpService) -> HttpMode {
        let enabled = self
            .settings()
            .is_none_or(|s| s.get_bool(HTTP2_DEFAULT, true));
        if !enabled || !service.is_secure() {
            return HttpMode::Http1;
        }
        default_mode_for(true, true, self.speaks_http2(service))
    }

    pub fn set_stream_test(&self, test: Option<StreamTest>) {
        *lock(&self.stream_test) = test;
    }

    pub fn streams(&self, service: &HttpService, path: &str) -> bool {
        if self.settings().is_none() {
            return false;
        }
        let test = lock(&self.stream_test).clone();
        test.is_some_and(|f| f(service, path))
    }

    pub fn event_streams_stream(&self) -> bool {
        self.settings()
            .is_none_or(|s| s.get_bool("http.streaming.eventStream", true))
    }

    pub fn strips_chunked(&self) -> bool {
        self.settings()
            .is_none_or(|s| s.get_bool("http.streaming.stripChunked", true))
    }

    pub fn stores_streams(&self) -> bool {
        self.settings()
            .is_none_or(|s| s.get_bool("http.streaming.store", true))
    }

    pub fn understands_100(&self) -> bool {
        self.settings()
            .is_none_or(|s| s.get_bool("http.100.understand", true))
    }

    pub fn removes_100(&self) -> bool {
        self.settings()
            .is_some_and(|s| s.get_bool("http.100.remove", false))
    }

    pub fn open_ended_ms(&self) -> u32 {
        let Some(settings) = self.settings() else {
            return 0;
        };
        let seconds = settings.get_int("timeout.openEnded", 10);
        if seconds <= 0 {
            0
        } else {
            (seconds as u64).saturating_mul(1000).min(u32::MAX as u64) as u32
        }
    }

    /// Inspects headers and the first 64 KiB of HTML body for allowed redirect targets.
    pub fn redirect_target(&self, response: &HttpMessage) -> Option<String> {
        let settings = self.settings();
        let allow_3xx = settings
            .as_ref()
            .is_none_or(|s| s.get_bool("http.redirect.3xx", true));
        let allow_any_location = settings
            .as_ref()
            .is_some_and(|s| s.get_bool("http.redirect.anyLocation", false));
        let allow_refresh = settings
            .as_ref()
            .is_none_or(|s| s.get_bool("http.redirect.refreshHeader", true));
        let allow_meta = settings
            .as_ref()
            .is_none_or(|s| s.get_bool("http.redirect.metaRefresh", true));
        let allow_script = settings
            .as_ref()
            .is_some_and(|s| s.get_bool("http.redirect.javascript", false));

        let status = response.status_code();
        if let Some(location) = response.header("Location") {
            let trimmed = location.trim();
            if !trimmed.is_empty()
                && (allow_any_location || (allow_3xx && (300..=399).contains(&status)))
            {
                return Some(trimmed.to_owned());
            }
        }
        if allow_refresh
            && let Some(refresh) = response.header("Refresh")
            && let Some(target) = extract_refresh_url(&refresh)
        {
            return Some(target);
        }
        if !allow_meta && !allow_script {
            return None;
        }
        if let Some(content_type) = response.header("Content-Type")
            && !content_type.to_ascii_lowercase().contains("html")
        {
            return None;
        }
        let body = response.body();
        if body.is_empty() {
            return None;
        }
        let head = &body[..body.len().min(64 * 1024)];
        let text = bytes::latin1(head);
        if allow_meta && let Some(target) = extract_meta_refresh(&text) {
            return Some(target);
        }
        if allow_script && let Some(target) = extract_script_redirect(&text) {
            return Some(target);
        }
        None
    }

    pub fn verifies(&self) -> bool {
        self.settings()
            .is_some_and(|s| s.get_bool(TLS_VERIFY, false))
    }

    pub fn special_tls(&self, host: &str) -> bool {
        let Some(settings) = self.settings() else {
            return false;
        };
        self.verifies() || client_row(&settings.get(TLS_CLIENT, ""), host).is_some()
    }

    /// Records a DER-encoded peer certificate under `tls.server.rows`, retaining the newest 500 entries.
    pub fn remember_server_cert(
        &self,
        host: &str,
        subject_dn: &str,
        issuer_dn: &str,
        der_cert: &[u8],
    ) -> Result<()> {
        let Some(settings) = self.settings() else {
            return Ok(());
        };
        let encoded = STANDARD.encode(der_cert);
        let cache_key = format!("{host}|{encoded}");
        let mut seen = lock(&self.seen_certs);
        if !seen.insert(cache_key) {
            return Ok(());
        }
        let rows = settings.get(TLS_SERVER, "");
        let needle = format!("\t{encoded}");
        if rows.contains(&needle) {
            return Ok(());
        }
        let existing: Vec<&str> = if rows.is_empty() {
            Vec::new()
        } else {
            rows.lines().collect()
        };
        let start = existing.len().saturating_sub(499);
        let mut updated = String::new();
        for line in &existing[start..] {
            updated.push_str(line);
            updated.push('\n');
        }
        updated.push_str(&clean_cell(host));
        updated.push('\t');
        updated.push_str(&clean_cell(&common_name(subject_dn)));
        updated.push('\t');
        updated.push_str(&clean_cell(&common_name(issuer_dn)));
        updated.push('\t');
        updated.push_str(&encoded);
        updated.push('\n');
        settings.set(TLS_SERVER, &updated)
    }

    /// Validates every network timeout input atomically before updating active settings.
    pub fn apply_timeouts(&self, draft: NetworkTimeoutDraft<'_>) -> Result<ValidatedTimeouts> {
        let validated = ValidatedTimeouts {
            connect: parse_timeout_seconds(draft.connect)?,
            read: parse_timeout_seconds(draft.normal)?,
            open_ended: parse_timeout_seconds(draft.open_ended)?,
            dns: parse_timeout_seconds(draft.dns)?,
            dns_failed: parse_timeout_seconds(draft.dns_failed)?,
        };
        let settings = self.settings().ok_or("No active settings store bound.")?;
        settings.set_int(
            "timeout.connect",
            validated.connect.min(i32::MAX as u32) as i32,
        )?;
        settings.set_int("timeout.read", validated.read.min(i32::MAX as u32) as i32)?;
        settings.set_int(
            "timeout.openEnded",
            validated.open_ended.min(i32::MAX as u32) as i32,
        )?;
        settings.set_int(DNS_TIMEOUT, validated.dns.min(i32::MAX as u32) as i32)?;
        settings.set_int(DNS_FAILED, validated.dns_failed.min(i32::MAX as u32) as i32)?;
        Ok(validated)
    }

    /// Validates a SOCKS profile draft atomically before replacing active SOCKS settings.
    pub fn apply_socks(&self, draft: SocksDraft<'_>) -> Result<u16> {
        let port = validate_socks(&draft)?;
        let settings = self.settings().ok_or("No active settings store bound.")?;
        settings.set_bool(SOCKS_ON, draft.enabled)?;
        settings.set(SOCKS_HOST, draft.host.trim())?;
        settings.set(SOCKS_PORT, &port.to_string())?;
        settings.set(SOCKS_USER, draft.user.trim())?;
        settings.set(SOCKS_PASSWORD, draft.password)?;
        settings.set_bool(SOCKS_DNS, draft.dns)?;
        Ok(port)
    }

    /// Builds a diagnostic summary containing only non-secret network configuration metadata.
    pub fn diagnostic_summary(&self) -> NetworkDiagnosticSummary {
        let Some(settings) = self.settings() else {
            return NetworkDiagnosticSummary {
                dns_mode: "system".into(),
                dns_override_count: 0,
                socks_enabled: false,
                socks_endpoint: None,
                socks_dns: true,
                socks_has_credentials: false,
                socks_bypass_count: 0,
                tls_verify: false,
                tls_protocols: "default".into(),
                http2_default: true,
                client_certs: Vec::new(),
                platform_auth_hosts: Vec::new(),
            };
        };

        let dns_mode = settings.get(DNS_MODE, "system");
        let dns_override_count = settings
            .get(DNS_OVERRIDES, "")
            .lines()
            .filter(|line| {
                let mut cols = line.split('\t');
                cols.next().unwrap_or("") != "false" && !cols.next().unwrap_or("").trim().is_empty()
            })
            .count();

        let socks_enabled = settings.get_bool(SOCKS_ON, false);
        let socks_host = settings.get(SOCKS_HOST, "").trim().to_owned();
        let socks_port = settings.get_int(SOCKS_PORT, 1080);
        let socks_endpoint = (!socks_host.is_empty()).then(|| format!("{socks_host}:{socks_port}"));
        let socks_dns = self.socks_resolves();
        let socks_has_credentials = !settings.get(SOCKS_USER, "").trim().is_empty()
            || !settings.get(SOCKS_PASSWORD, "").is_empty();
        let socks_bypass_count = settings
            .get(SOCKS_BYPASS, "")
            .lines()
            .filter(|line| !line.split('\t').next().unwrap_or("").trim().is_empty())
            .count();

        let tls_verify = self.verifies();
        let tls_protocols = settings.get(TLS_PROTOCOLS, "default");
        let http2_default = settings.get_bool(HTTP2_DEFAULT, true);

        let client_certs = settings
            .get(TLS_CLIENT, "")
            .lines()
            .filter_map(|line| {
                let cols: Vec<&str> = line.split('\t').collect();
                if cols.len() < 6 {
                    return None;
                }
                Some(ClientCertDiagnostic {
                    enabled: cols[0] != "false",
                    host: cols[1].to_owned(),
                    kind: cols[2].to_owned(),
                    alias: cols[3].to_owned(),
                    subject: cols[4].to_owned(),
                    issuer: cols[5].to_owned(),
                })
            })
            .collect();

        let platform_auth_hosts = platform_auth::profiles(&settings.get(platform_auth::ROWS, ""))
            .into_iter()
            .map(|profile| profile.preview())
            .collect();

        NetworkDiagnosticSummary {
            dns_mode,
            dns_override_count,
            socks_enabled,
            socks_endpoint,
            socks_dns,
            socks_has_credentials,
            socks_bypass_count,
            tls_verify,
            tls_protocols,
            http2_default,
            client_certs,
            platform_auth_hosts,
        }
    }
}

impl fmt::Debug for NetworkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkConfig")
            .field("summary", &self.diagnostic_summary())
            .finish()
    }
}

/// Parses a single timeout input string in seconds; blank disables (`0`), negative/non-integer fails.
pub fn parse_timeout_seconds(raw: &str) -> std::result::Result<u32, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    trimmed.parse::<u32>().map_err(|_| TIMEOUT_PARSE_ERROR)
}

/// Validates connect, normal, and open-ended timeout strings atomically.
pub fn parse_three_timeouts(raw: [&str; 3]) -> std::result::Result<[u32; 3], &'static str> {
    let connect = parse_timeout_seconds(raw[0])?;
    let normal = parse_timeout_seconds(raw[1])?;
    let open_ended = parse_timeout_seconds(raw[2])?;
    Ok([connect, normal, open_ended])
}

/// Validates a SOCKS configuration draft before applying any preferences.
pub fn validate_socks(draft: &SocksDraft<'_>) -> std::result::Result<u16, &'static str> {
    let host = draft.host.trim();
    if draft.enabled && host.is_empty() {
        return Err("Enter a SOCKS proxy host.");
    }
    let port_raw = draft.port.trim();
    let port = if port_raw.is_empty() && !draft.enabled && host.is_empty() {
        1080
    } else {
        port_raw
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or("Enter a valid SOCKS proxy port (1 to 65535).")?
    };
    Ok(port)
}

pub const fn default_mode_for(setting: bool, secure: bool, server_speaks_http2: bool) -> HttpMode {
    if setting && secure && server_speaks_http2 {
        HttpMode::Http2
    } else {
        HttpMode::Http1
    }
}

/// Resolves a literal IP override (`enabled\thost\tip`) so it never triggers recursive DNS lookups.
pub fn override_ip(rows: &str, host: &str) -> Option<IpAddr> {
    for line in rows.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 3 || cols[0] == "false" || cols[2].trim().is_empty() {
            continue;
        }
        if cols[1].trim().eq_ignore_ascii_case(host)
            && let Ok(ip) = cols[2].trim().parse::<IpAddr>()
        {
            return Some(ip);
        }
    }
    None
}

pub fn prefer_address(addresses: &[IpAddr], mode: &str) -> Option<IpAddr> {
    if addresses.is_empty() {
        return None;
    }
    for &addr in addresses {
        if mode == "ipv4" && addr.is_ipv4() {
            return Some(addr);
        }
        if mode == "ipv6" && addr.is_ipv6() {
            return Some(addr);
        }
    }
    Some(addresses[0])
}

/// Matches `host` against exact names or `*` wildcards (case-insensitive).
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let h = host.to_ascii_lowercase();
    if p.is_empty() || p == "*" {
        return true;
    }
    if !p.contains('*') {
        return p == h;
    }
    wildcard_match(&p, &h)
}

pub fn client_row(rows: &str, host: &str) -> Option<Vec<String>> {
    for line in rows.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 10 || cols[0] == "false" || cols[8].trim().is_empty() {
            continue;
        }
        if host_matches(cols[1], host) {
            return Some(cols.into_iter().map(str::to_owned).collect());
        }
    }
    None
}

/// Filters protocol or cipher lists, excluding `SSLv2Hello` and `*_SCSV` signalling values.
pub fn usable_names(supported: &[&str], chosen: Option<&str>) -> Vec<String> {
    let want: Option<HashSet<&str>> = chosen.filter(|s| !s.trim().is_empty()).map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .collect()
    });
    supported
        .iter()
        .copied()
        .filter(|name| *name != "SSLv2Hello" && !name.contains("_SCSV"))
        .filter(|name| match (&want, chosen) {
            (Some(set), _) => set.contains(name),
            (None, Some(_)) => false,
            (None, None) => true,
        })
        .map(str::to_owned)
        .collect()
}

/// Extracts the `CN=` component from a distinguished name, or returns the full input if absent.
pub fn common_name(dn: &str) -> String {
    let mut current = String::new();
    let mut escaped = false;
    let mut parts = Vec::new();
    for ch in dn.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ',' {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    parts.push(current);

    for part in parts {
        if let Some((key, value)) = part.trim().split_once('=')
            && key.trim().eq_ignore_ascii_case("cn")
        {
            return value.trim().to_owned();
        }
    }
    dn.to_owned()
}

fn clean_cell(value: &str) -> String {
    value.replace(['\t', '\n', '\r'], " ")
}

fn refresh_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(r#"^\s*\d+\s*[;,]\s*(?:url\s*=\s*)?["']?([^"'>\s][^"'>]*)"#)
            .case_insensitive(true)
            .build()
            .expect("valid refresh regex")
    })
}

fn meta_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(
            r#"<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*(?:"([^"]+)"|'([^']+)')"#,
        )
        .case_insensitive(true)
        .build()
        .expect("valid meta refresh regex")
    })
}

fn meta_reversed_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(
            r#"<meta[^>]+content\s*=\s*(?:"([^"]+)"|'([^']+)')[^>]*http-equiv\s*=\s*["']?refresh"#,
        )
        .case_insensitive(true)
        .build()
        .expect("valid meta reversed regex")
    })
}

fn script_redirect_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']|location\.(?:replace|assign)\(\s*["']([^"']+)["']\s*\)"#,
        )
        .expect("valid script redirect regex")
    })
}

fn extract_refresh_url(header: &str) -> Option<String> {
    let caps = refresh_regex().captures(header)?;
    Some(caps.get(1)?.as_str().trim().to_owned())
}

fn extract_meta_refresh(html: &str) -> Option<String> {
    for re in [meta_regex(), meta_reversed_regex()] {
        if let Some(caps) = re.captures(html)
            && let Some(content) = caps.get(1).or_else(|| caps.get(2))
        {
            let decoded = content.as_str().replace("&amp;", "&");
            if let Some(target) = extract_refresh_url(&decoded) {
                return Some(target);
            }
        }
    }
    None
}

fn extract_script_redirect(html: &str) -> Option<String> {
    let caps = script_redirect_regex().captures(html)?;
    let target = caps.get(1).or_else(|| caps.get(2))?;
    Some(target.as_str().trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::settings::Preferences;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn static_dns_override_matches_hosts_and_skips_disabled_rows() {
        let rows = "false\tapi.example\t127.0.0.1\ntrue\tapi.example\t10.0.0.5\ntrue\tbad.example\tnot-an-ip\n";
        assert_eq!(
            override_ip(rows, "API.EXAMPLE"),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)))
        );
        assert_eq!(override_ip(rows, "bad.example"), None);
        assert_eq!(override_ip(rows, "other.example"), None);
    }

    #[test]
    fn address_family_preference_selects_requested_ip_version() {
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let both = [v6, v4];
        assert_eq!(prefer_address(&both, "ipv4"), Some(v4));
        assert_eq!(prefer_address(&both, "ipv6"), Some(v6));
        assert_eq!(prefer_address(&both, "system"), Some(v6));
        assert_eq!(prefer_address(&[v6], "ipv4"), Some(v6));
    }

    #[test]
    fn socks_policy_respects_toggle_bypass_patterns_and_credentials() {
        let settings = Arc::new(Settings::new(Preferences::default()));
        let cfg = NetworkConfig::new(settings.clone());

        assert!(cfg.socks_for("api.example.com").is_none());

        cfg.apply_socks(SocksDraft {
            enabled: true,
            host: "127.0.0.1",
            port: "1080",
            user: "alice",
            password: "secret",
            dns: true,
        })
        .unwrap();
        settings
            .set(SOCKS_BYPASS, "localhost\n*.internal\n10.0.*\n")
            .unwrap();

        let p = cfg.socks_for("api.example.com").unwrap();
        assert_eq!(p.kind, ProxyType::Socks);
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 1080);
        assert!(cfg.socks_for("localhost").is_none());
        assert!(cfg.socks_for("db.internal").is_none());
        assert!(cfg.socks_for("10.0.1.5").is_none());
        assert_eq!(
            cfg.socks_login(Some("127.0.0.1")),
            Some(("alice".to_owned(), "secret".to_owned()))
        );
        assert_eq!(cfg.socks_login(Some("other.proxy")), None);
    }

    #[test]
    fn usable_tls_names_and_client_cert_row_match_rust_contract() {
        let protocols = ["SSLv2Hello", "TLSv1.3", "TLSv1.2"];
        assert_eq!(
            usable_names(&protocols, None),
            vec!["TLSv1.3".to_owned(), "TLSv1.2".to_owned()]
        );
        assert_eq!(
            usable_names(&protocols, Some("TLSv1.2")),
            vec!["TLSv1.2".to_owned()]
        );
        assert!(usable_names(&["TLSv1.3", "TLSv1.2"], Some("")).is_empty());

        let ciphers = [
            "TLS_AES_128_GCM_SHA256",
            "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
        ];
        assert_eq!(
            usable_names(&ciphers, None),
            vec!["TLS_AES_128_GCM_SHA256".to_owned()]
        );

        let rows = "false\t*.example\tPKCS#12\ta\tCN=a\tCN=ca\t\tRSA\t/a.p12\tpw\n\
                    true\t*.example\tPKCS#12\tb\tCN=b\tCN=ca\t\tRSA\t\tpw\n\
                    true\t*.example\tPKCS#12\tc\tCN=c\tCN=ca\t\tRSA\t/c.p12\tpw\n";
        let picked = client_row(rows, "api.example").unwrap();
        assert_eq!(picked[3], "c");
        assert!(client_row(rows, "other.test").is_none());
    }

    #[test]
    fn redirects_and_http_policy_match_network_config_tests() {
        let settings = Arc::new(Settings::new(Preferences::default()));
        let cfg = NetworkConfig::new(settings.clone());

        let r302 = HttpMessage::new(b"HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\n".to_vec());
        assert_eq!(cfg.redirect_target(&r302).as_deref(), Some("/next"));
        settings.set_bool("http.redirect.3xx", false).unwrap();
        assert_eq!(cfg.redirect_target(&r302), None);

        let r200 = HttpMessage::new(b"HTTP/1.1 200 OK\r\nLocation: /unexpected\r\n\r\n".to_vec());
        assert_eq!(cfg.redirect_target(&r200), None);
        settings
            .set_bool("http.redirect.anyLocation", true)
            .unwrap();
        assert_eq!(cfg.redirect_target(&r200).as_deref(), Some("/unexpected"));

        let refresh =
            HttpMessage::new(b"HTTP/1.1 200 OK\r\nRefresh: 5; url=/refreshed\r\n\r\n".to_vec());
        assert_eq!(cfg.redirect_target(&refresh).as_deref(), Some("/refreshed"));

        let meta = HttpMessage::new(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<meta http-equiv=\"refresh\" content=\"0; URL='/m?a=1&amp;b=2'\">"
                .to_vec(),
        );
        assert_eq!(cfg.redirect_target(&meta).as_deref(), Some("/m?a=1&b=2"));

        let script = HttpMessage::new(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script>window.location = '/js';</script>"
                .to_vec(),
        );
        assert_eq!(cfg.redirect_target(&script), None);
        settings.set_bool("http.redirect.javascript", true).unwrap();
        assert_eq!(cfg.redirect_target(&script).as_deref(), Some("/js"));

        assert!(!cfg.verifies());
        settings.set_bool(TLS_VERIFY, true).unwrap();
        assert!(cfg.verifies());
        settings.set_bool(TLS_VERIFY, false).unwrap();
        assert!(!cfg.verifies());

        assert!(cfg.understands_100());
        assert!(cfg.strips_chunked());
        settings
            .set_bool("http.streaming.stripChunked", false)
            .unwrap();
        assert!(!cfg.strips_chunked());

        settings.set_int("timeout.openEnded", 10).unwrap();
        assert_eq!(cfg.open_ended_ms(), 10_000);
        settings.set_int("timeout.openEnded", 0).unwrap();
        assert_eq!(cfg.open_ended_ms(), 0);
    }

    #[test]
    fn http2_default_mode_and_cached_probe_behave_consistently() {
        let settings = Arc::new(Settings::new(Preferences::default()));
        let cfg = NetworkConfig::new(settings.clone());

        assert_eq!(default_mode_for(true, true, true), HttpMode::Http2);
        assert_eq!(default_mode_for(false, true, true), HttpMode::Http1);
        assert_eq!(default_mode_for(true, false, true), HttpMode::Http1);
        assert_eq!(default_mode_for(true, true, false), HttpMode::Http1);

        let probes = Arc::new(AtomicUsize::new(0));
        let probes_cloned = Arc::clone(&probes);
        cfg.set_http2_probe(Some(Arc::new(move |_| {
            probes_cloned.fetch_add(1, Ordering::Relaxed);
            true
        })));
        let https = HttpService::new("h2.example", 443, true);
        assert_eq!(cfg.default_mode(&https), HttpMode::Http2);
        assert_eq!(cfg.default_mode(&https), HttpMode::Http2);
        assert_eq!(probes.load(Ordering::Relaxed), 1);

        settings.set_bool(HTTP2_DEFAULT, false).unwrap();
        assert_eq!(cfg.default_mode(&https), HttpMode::Http1);
    }

    #[test]
    fn invalid_negative_timeout_preserves_entire_active_timeout_profile() {
        let settings = Arc::new(Settings::new(Preferences::default()));
        let cfg = NetworkConfig::new(settings.clone());
        cfg.apply_timeouts(NetworkTimeoutDraft {
            connect: "30",
            normal: "45",
            open_ended: "10",
            dns: "300",
            dns_failed: "60",
        })
        .unwrap();

        // One negative field anywhere must reject the whole batch before mutating any key.
        let err = cfg
            .apply_timeouts(NetworkTimeoutDraft {
                connect: "99",
                normal: "-5",
                open_ended: "20",
                dns: "120",
                dns_failed: "15",
            })
            .unwrap_err();
        assert!(err.to_string().contains("non-negative"));

        assert_eq!(settings.get_int("timeout.connect", 0), 30);
        assert_eq!(settings.get_int("timeout.read", 0), 45);
        assert_eq!(settings.get_int("timeout.openEnded", 0), 10);
        assert_eq!(settings.get_int(DNS_TIMEOUT, 0), 300);
        assert_eq!(settings.get_int(DNS_FAILED, 0), 60);
    }

    #[test]
    fn invalid_socks_draft_never_partially_overwrites_active_socks_policy() {
        let settings = Arc::new(Settings::new(Preferences::default()));
        let cfg = NetworkConfig::new(settings.clone());
        cfg.apply_socks(SocksDraft {
            enabled: true,
            host: "10.0.0.2",
            port: "1080",
            user: "valid-user",
            password: "valid-password",
            dns: true,
        })
        .unwrap();

        assert!(
            cfg.apply_socks(SocksDraft {
                enabled: true,
                host: "192.168.1.99",
                port: "-1",
                user: "other",
                password: "other-password",
                dns: false,
            })
            .is_err()
        );
        assert_eq!(settings.get(SOCKS_HOST, ""), "10.0.0.2");
        assert_eq!(settings.get(SOCKS_PORT, ""), "1080");
        assert_eq!(settings.get(SOCKS_USER, ""), "valid-user");
        assert_eq!(settings.get(SOCKS_PASSWORD, ""), "valid-password");
        assert!(settings.get_bool(SOCKS_DNS, false));
    }

    #[test]
    fn network_diagnostics_and_debug_omit_all_secret_credentials_and_keystore_paths() {
        let settings = Arc::new(Settings::new(Preferences::default()));
        let cfg = NetworkConfig::new(settings.clone());
        cfg.apply_socks(SocksDraft {
            enabled: true,
            host: "proxy.corp.local",
            port: "1080",
            user: "socks-secret-user",
            password: "socks-secret-password",
            dns: true,
        })
        .unwrap();
        settings
            .set(
                TLS_CLIENT,
                "true\t*.corp.local\tPKCS#12\tmy-alias\tCN=client\tCN=ca\t\tRSA\tC:/secret/client.p12\tpkcs12-secret-pass\n",
            )
            .unwrap();
        settings
            .set(
                platform_auth::ROWS,
                "true\t*.corp.local\tNTLMv2\tdomain-secret-user\tdomain-secret-pass\tCORP\tWS01\n",
            )
            .unwrap();

        let summary = cfg.diagnostic_summary();
        let display_text = summary.to_string();
        let debug_text = format!("{cfg:?}");

        assert_eq!(
            summary.socks_endpoint.as_deref(),
            Some("proxy.corp.local:1080")
        );
        assert!(summary.socks_has_credentials);
        assert_eq!(summary.client_certs.len(), 1);
        assert_eq!(summary.client_certs[0].alias, "my-alias");
        assert_eq!(
            summary.platform_auth_hosts,
            vec!["*.corp.local (NTLMv2), domain, workstation"]
        );

        for leaked in [
            "socks-secret-user",
            "socks-secret-password",
            "C:/secret/client.p12",
            "pkcs12-secret-pass",
            "domain-secret-user",
            "domain-secret-pass",
            "CORP",
            "WS01",
        ] {
            assert!(!display_text.contains(leaked), "leaked {leaked} in display");
            assert!(!debug_text.contains(leaked), "leaked {leaked} in debug");
        }
    }
}
