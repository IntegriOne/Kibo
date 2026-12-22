//! Full HTTP/1.1, HTTP/2, HTTPS (`CONNECT` TLS MITM & pass-through), and WebSocket
//! intercepting proxy engine with live Match & Replace, Response Modifications,
//! direct request/response/frame editing, and upstream proxy chaining.
mod custom;
pub use custom::CustomCertificate;
mod encoding;
mod history;
mod intercept;
pub use intercept::{
    CaptureOutcome, Decision, Held, InterceptOutcome, InterceptWait, ResponseCapture,
    WebSocketFrameKind, WebSocketReview,
};
mod http2;
mod identity;
mod measured;
mod modifiers;
pub mod rust_settings;
pub use modifiers::{LiveConfig, ResponseModifiers};
mod upstream;
pub(crate) use upstream::connect_https_tunnel;
mod websocket;
pub use websocket::{
    LiveProxyFrame, LiveProxySocketHandle, LiveProxySocketInfo, ProxyWsEvent, find_live_websocket,
    live_websockets,
};

use super::{
    proxy_listener::{Bind, Cert, DEFAULT_PORT, ProxyListener, ServiceTls},
    tls_pass_through,
};
use crate::core::{bytes as raw_bytes, http_message::HttpMessage, upstream_proxy::UpstreamProxy};
use history::{History, PolicyCounters};
pub use history::{HistorySkips, ListenerActivity, MAX_LOCAL_ROWS, PolicySkips};
use http_body_util::{BodyExt, Either, Full};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Version,
    body::{Body, Bytes, Incoming},
    header::{self, HeaderName, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
pub(crate) use identity::issuer_from_ca_der;
pub use identity::{Identity, ServiceCa, default_ca_dir, inspect_ca, spki_fingerprint_der};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener},
    path::Path,
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Notify, mpsc, oneshot, watch},
    task::JoinSet,
    time::{Instant, timeout_at},
};
use tokio_rustls::TlsAcceptor;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Reply = Response<Either<Full<Bytes>, upstream::Events>>;

#[derive(Clone, Copy)]
struct ServiceStart(std::time::Instant);

#[derive(Clone, Copy)]
struct ResponseWait(Duration);

#[derive(Clone)]
struct FinalEntry(crate::Entry);

const MAX_HEAD: usize = 1024 * 1024;
const REQUEST_LIMIT: u64 = crate::proxy::memory_guard::MAX_BODY_LIMIT;
const RESPONSE_LIMIT: u64 = crate::proxy::memory_guard::MAX_BODY_LIMIT;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ACTIVE_CLIENTS: usize = 4096;
const MAX_AUTO_PASSTHROUGH: usize = 2048;
const MAX_STAGED_SHOWS: usize = 64;

#[derive(Clone)]
struct StagedShow {
    real_url: Option<String>,
    response: Vec<u8>,
}

#[derive(Default)]
struct StagedShows {
    by_token: HashMap<String, StagedShow>,
    order: VecDeque<String>,
    pending_by_url: HashMap<String, Vec<u8>>,
}

static SHOW_FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);

fn normalize_show_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(mut parsed) = url::Url::parse(trimmed) {
        parsed.set_fragment(None);
        return parsed.to_string();
    }
    trimmed.to_string()
}

fn next_show_token() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_ok() {
        hex::encode(bytes)
    } else {
        let seq = SHOW_FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("{seq:032x}")
    }
}

impl StagedShows {
    fn stage(&mut self, real_url: Option<String>, response: Vec<u8>) -> String {
        let token = next_show_token();
        let real_url = real_url
            .map(|u| normalize_show_url(&u))
            .filter(|u| !u.is_empty());
        self.by_token
            .insert(token.clone(), StagedShow { real_url, response });
        self.order.push_back(token.clone());
        while self.order.len() > MAX_STAGED_SHOWS {
            if let Some(evicted) = self.order.pop_front() {
                self.by_token.remove(&evicted);
            }
        }
        format!("http://opensuite/show/{token}")
    }

    fn arm(&mut self, token: &str) -> Option<StagedShow> {
        let staged = self.by_token.get(token)?.clone();
        if let Some(url) = &staged.real_url {
            self.pending_by_url
                .insert(url.clone(), staged.response.clone());
        }
        Some(staged)
    }

    fn take_pending(&mut self, url: &str) -> Option<Vec<u8>> {
        let key = normalize_show_url(url);
        self.pending_by_url.remove(&key)
    }
}

#[cfg(test)]
mod tests;

pub const IPV4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
pub const IPV6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

pub fn local_host(cfg: &ProxyListener) -> String {
    let bind = cfg.bind_host();
    let v6 = bind == "::1" || bind == "::" || bind.contains(':');
    if cfg.force_tls {
        if cfg.cert == Cert::SpecificHostname && !cfg.cert_hostname.trim().is_empty() {
            let h = cfg.cert_hostname.trim();
            return if h.contains(':') && !h.starts_with('[') {
                format!("[{h}]")
            } else {
                h.to_string()
            };
        }
        if cfg.cert == Cert::Custom && cfg.custom.as_ref().is_some_and(|c| c.use_dns(v6)) {
            return "localhost".to_string();
        }
    }
    match cfg.bind {
        Bind::Loopback => "127.0.0.1".to_string(),
        Bind::All => "127.0.0.1".to_string(),
        Bind::Specific => {
            if bind == "0.0.0.0" {
                "127.0.0.1".to_string()
            } else if bind.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_unspecified()) {
                "[::1]".to_string()
            } else if v6 && !bind.starts_with('[') {
                format!("[{bind}]")
            } else {
                bind.to_string()
            }
        }
    }
}

pub fn validate(listeners: &[ProxyListener]) -> Result<()> {
    for (i, c) in listeners.iter().enumerate() {
        if c.port == 0 {
            return Err("Choose a port from 1 to 65535".into());
        }
        let bind_host = c.bind_host();
        if bind_host.parse::<IpAddr>().is_err() {
            return Err("Choose a valid IPv4 or IPv6 bind address.".into());
        }
        if listeners[..i].iter().any(|l| l.port == c.port) {
            return Err(format!("Port {} is already in the list", c.port).into());
        }
        if c.redirect_port == 0 && c.service_tls != ServiceTls::Off {
            return Err("Enter a service port to use TLS.".into());
        }
        if c.redirect_port != 0 {
            let host = c.redirect_host.trim();
            if host.is_empty() {
                return Err("Enter a redirect host for the target service.".into());
            }
            let is_loopback_redirect = matches!(host, "127.0.0.1" | "::1" | "[::1]")
                || host.eq_ignore_ascii_case("localhost");
            if is_loopback_redirect && listeners.iter().any(|l| l.port == c.redirect_port) {
                return Err("Choose a service port outside the listener list".into());
            }
        }
        if c.cert == Cert::SpecificHostname && c.cert_hostname.trim().is_empty() {
            return Err("Enter a hostname or IP address for the certificate name.".into());
        }
        if c.force_tls
            && c.cert == Cert::Custom
            && let Some(custom) = &c.custom
            && !custom.covers(bind_host == "::1")
        {
            return Err("The custom certificate is invalid for this listener.".into());
        }
        identity::parse_tls_protocols(&c.tls_protocols)?;
    }
    Ok(())
}

/// Service timeouts in seconds. Zero uses no application deadline
/// for connect/read and falls back to normal read timing for open-ended bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Timeouts {
    pub connect: u32,
    pub normal: u32,
    pub open_ended: u32,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: 120,
            normal: 120,
            open_ended: 10,
        }
    }
}

async fn timed<T>(
    seconds: u32,
    operation: impl Future<Output = T>,
) -> std::result::Result<T, tokio::time::error::Elapsed> {
    if seconds == 0 {
        Ok(operation.await)
    } else {
        tokio::time::timeout(Duration::from_secs(seconds.into()), operation).await
    }
}

/// Project-specific HTTP behavior. WebSocket upgrades always use HTTP/1.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct HttpOptions {
    pub timeouts: Timeouts,
    pub http10_requests: bool,
    pub http10_responses: bool,
    pub close_requests: bool,
    pub keep_alive: bool,
    pub stream_events: bool,
    pub strip_ws_extensions: bool,
    pub strip_proxy_headers: bool,
    pub close_responses: bool,
    pub disable_web_interface: bool,
    pub suppress_errors: bool,
    pub log_parameter_names: bool,
    pub filter_accept_encoding: bool,
    pub unpack_requests: bool,
    pub unpack_responses: bool,
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            timeouts: Timeouts::default(),
            http10_requests: false,
            http10_responses: false,
            close_requests: false,
            keep_alive: false,
            stream_events: true,
            strip_ws_extensions: true,
            strip_proxy_headers: true,
            close_responses: false,
            disable_web_interface: false,
            suppress_errors: false,
            log_parameter_names: false,
            filter_accept_encoding: true,
            unpack_requests: false,
            unpack_responses: true,
        }
    }
}

/// Session events describe the bound socket, including automatic port changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenerEvent {
    Started { requested: u16, address: SocketAddr },
    Updated(SocketAddr),
    Stopped(SocketAddr),
    Failed(u16),
}

/// Owns the proxy listener sockets for one application session. The configured port is
/// the stable key, even when a busy default port forced a fallback.
pub struct Listeners {
    gate: intercept::Gate,
    live: Arc<RwLock<LiveConfig>>,
    staged: Arc<Mutex<StagedShows>>,
    auto_passthrough: Arc<Mutex<Vec<String>>>,
    http: HttpOptions,
    servers: BTreeMap<u16, Server>,
    runtime: Option<Arc<tokio::runtime::Runtime>>,
    failures: BTreeMap<u16, String>,
    events: VecDeque<ListenerEvent>,
    identity: Option<Identity>,
    ca_dir: Option<std::path::PathBuf>,
    history: History,
    recorded: usize,
    recorded_frames: usize,
    local_socket_rows: Vec<usize>,
    skipped: HistorySkips,
    policy: Arc<PolicyCounters>,
    #[cfg(test)]
    row_limit: Option<usize>,
}

impl Default for Listeners {
    fn default() -> Self {
        Self {
            gate: intercept::Gate::default(),
            live: Arc::new(RwLock::new(LiveConfig::default())),
            staged: Arc::new(Mutex::new(StagedShows::default())),
            auto_passthrough: Arc::new(Mutex::new(Vec::new())),
            http: HttpOptions::default(),
            servers: BTreeMap::new(),
            runtime: None,
            failures: BTreeMap::new(),
            events: VecDeque::new(),
            identity: None,
            ca_dir: None,
            history: History::default(),
            recorded: 0,
            recorded_frames: 0,
            local_socket_rows: Vec::new(),
            skipped: HistorySkips::default(),
            policy: Arc::default(),
            #[cfg(test)]
            row_limit: None,
        }
    }
}

impl Listeners {
    /// Enable persistent CA storage (`ca.p12`) in `dir` (typically `~/.kibo/ca`).
    pub fn use_persistent_ca(&mut self, dir: &Path) -> Result<()> {
        if self.identity.is_none() {
            // A failed first load must not silently switch to an ephemeral CA.
            self.ca_dir = Some(dir.to_path_buf());
        }
        let identity = Identity::open_or_generate(dir)?;
        self.ca_dir = Some(dir.to_path_buf());
        self.identity = Some(identity);
        Ok(())
    }

    /// Import a CA certificate and private key from PKCS#12 and apply it to running listeners.
    pub fn import_ca_pkcs12(
        &mut self,
        bytes: &[u8],
        password: &str,
        listeners: &[ProxyListener],
    ) -> Result<()> {
        let identity = Identity::from_pkcs12(bytes, password)?;
        self.apply_identity(identity, listeners)
    }

    pub fn export_ca_pkcs12(&mut self, password: &str) -> Result<Vec<u8>> {
        self.identity()?.export_pkcs12(password)
    }

    /// Export the active CA private key in PKCS#8 DER format with owner-only permissions.
    pub fn export_ca_key_der(&mut self, path: &Path) -> Result<()> {
        self.identity()?.export_ca_key_der(path)
    }

    /// Import a CA certificate (DER/PEM) and private key (DER/PEM) and apply to running listeners.
    pub fn import_ca_files(
        &mut self,
        cert_bytes: &[u8],
        key_bytes: &[u8],
        listeners: &[ProxyListener],
    ) -> Result<()> {
        let identity = Identity::from_cert_and_key_bytes(cert_bytes, key_bytes)?;
        self.apply_identity(identity, listeners)
    }

    /// Park a captured HTTP response under a one-shot sentinel URL (`http://opensuite/show/<token>`).
    /// Opening the sentinel through the proxy redirects to `real_url` (when present) and serves the
    /// captured bytes for that one hit so the browser shows the genuine origin URL.
    pub fn stage_show(&self, real_url: Option<String>, response_raw: Vec<u8>) -> String {
        self.staged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stage(real_url, response_raw)
    }

    pub fn spki_fingerprint(&mut self) -> Result<String> {
        Ok(self.identity()?.spki_fingerprint())
    }

    pub fn set_http_options(&mut self, options: HttpOptions) {
        if self.http == options {
            return;
        }
        self.http = options;
        self.live
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .strip_proxy_headers = options.strip_proxy_headers;
        for server in self.servers.values() {
            server.route.send_modify(|current| {
                current.0.http = options;
                current.0.pool = upstream::Pool::default();
            });
        }
    }

    fn project_config(&self, project: &crate::Project) -> LiveConfig {
        LiveConfig {
            match_rules: project.match_rules.clone(),
            scope: project.scope.clone(),
            response_modifiers: project.response_modifiers,
            tls_passthrough: project.tls_passthrough.clone(),
            tls_passthrough_auto_add: project.tls_passthrough_auto_add,
            upstream_proxies: project.upstream_proxies.clone(),
            strip_proxy_headers: project.proxy_http.strip_proxy_headers,
        }
    }

    /// Synchronize settings for the current project without replacing its queue.
    pub fn sync_project_proxy(&mut self, project: &crate::Project) {
        self.set_http_options(project.proxy_http);
        self.set_live_config(self.project_config(project));
    }

    pub fn set_live_config(&self, config: LiveConfig) {
        *self.live.write().unwrap_or_else(|e| e.into_inner()) = config;
    }

    pub fn set_match_rules(&self, rules: crate::proxy::match_replace_rule::MatchRules) {
        self.live
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .match_rules = rules;
    }

    pub fn set_response_modifiers(&self, modifiers: ResponseModifiers) {
        self.live
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .response_modifiers = modifiers;
    }

    pub fn set_tls_passthrough(&self, entries: Vec<String>, auto_add: bool) {
        let mut live = self.live.write().unwrap_or_else(|e| e.into_inner());
        live.tls_passthrough = entries;
        live.tls_passthrough_auto_add = auto_add;
    }

    pub fn set_upstream_proxies(&self, proxies: Vec<UpstreamProxy>) {
        self.live
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .upstream_proxies = proxies;
    }

    pub fn drain_auto_passthrough(&self) -> Vec<String> {
        std::mem::take(
            &mut *self
                .auto_passthrough
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        )
    }

    pub fn stats(&self) -> ListenerStats {
        let mut total = ListenerStats {
            history_missed: self.history.missed_count(),
            ..ListenerStats::default()
        };
        for server in self.servers.values() {
            let s = server.stats();
            total.accept_errors = total.accept_errors.saturating_add(s.accept_errors);
            total.tls_errors = total.tls_errors.saturating_add(s.tls_errors);
            total.tls_timeouts = total.tls_timeouts.saturating_add(s.tls_timeouts);
            total.auto_passthrough_added = total
                .auto_passthrough_added
                .saturating_add(s.auto_passthrough_added);
            total.auto_passthrough_dropped = total
                .auto_passthrough_dropped
                .saturating_add(s.auto_passthrough_dropped);
        }
        total
    }

    pub fn active(&self) -> &std::collections::BTreeMap<u16, Server> {
        &self.servers
    }

    /// Prefer the default listener by its configured key, but always expose
    /// the port the OS actually bound, including after a fallback.
    pub fn running_ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.servers
            .get(&DEFAULT_PORT)
            .into_iter()
            .chain(
                self.servers
                    .iter()
                    .filter_map(|(&key, server)| (key != DEFAULT_PORT).then_some(server)),
            )
            .map(Server::port)
    }

    /// Preview a binding for the settings dialog. Saving still binds again.
    pub fn find_free_port(
        &self,
        ip: IpAddr,
        listeners: &[ProxyListener],
        redirect: Option<u16>,
    ) -> Result<u16> {
        let socket = bind_available(ip, DEFAULT_PORT, listeners, redirect, self.fallback_port())?;
        Ok(socket.local_addr()?.port())
    }

    fn record(&mut self, event: ListenerEvent) {
        if self.events.len() == 200 {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    pub fn drain_events(&mut self) -> impl Iterator<Item = ListenerEvent> + '_ {
        self.events.drain(..)
    }

    pub fn failure(&self, port: u16) -> Option<&str> {
        self.failures.get(&port).map(String::as_str)
    }

    pub fn current_identity(&self) -> Option<&Identity> {
        self.identity.as_ref()
    }

    /// Restore the listener choices saved in the user's profile. Keep disabled
    /// definitions in the reservation list so fallback cannot take their ports.
    pub fn start_enabled(&mut self, listeners: &[ProxyListener]) -> Result<()> {
        self.start_matching(listeners, |cfg, _| cfg.running)
    }

    pub fn start(&mut self, cfg: &ProxyListener, listeners: &[ProxyListener]) -> Result<()> {
        self.validate_listeners(listeners)?;
        self.try_bind(cfg, listeners, true)
    }

    /// A rejected draft must not mark a working listener as failed or leave
    /// a pending retry for an address that was never saved.
    pub fn apply_edit(&mut self, cfg: &ProxyListener, listeners: &[ProxyListener]) -> Result<()> {
        self.validate_listeners(listeners)?;
        self.try_bind(cfg, listeners, false)
    }

    pub fn retry_failed(&mut self, listeners: &[ProxyListener]) -> Result<()> {
        self.start_matching(listeners, |cfg, state| {
            state.failures.contains_key(&cfg.port)
        })
    }

    pub fn start_all(&mut self, listeners: &[ProxyListener]) -> Result<()> {
        self.start_matching(listeners, |_, _| true)
    }

    fn start_matching(
        &mut self,
        listeners: &[ProxyListener],
        selected: impl Fn(&ProxyListener, &Self) -> bool,
    ) -> Result<()> {
        self.validate_listeners(listeners)?;
        let mut errors = Vec::new();
        for cfg in listeners {
            // Starting a second listener must not invalidate established streams.
            if !selected(cfg, self) || self.servers.contains_key(&cfg.port) {
                continue;
            }
            if let Err(error) = self.try_bind(cfg, listeners, true) {
                errors.push(format!("{}: {error}", cfg.interface_label()));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n").into())
        }
    }

    pub fn stop(&mut self, configured_port: u16) {
        self.failures.remove(&configured_port);
        if let Some(server) = self.servers.remove(&configured_port) {
            self.record(ListenerEvent::Stopped(server.address()));
        }
    }

    pub fn stop_all(&mut self) {
        self.failures.clear();
        for (_, server) in std::mem::take(&mut self.servers) {
            self.record(ListenerEvent::Stopped(server.address()));
        }
    }

    pub fn clear_failures(&mut self) {
        self.failures.clear();
    }

    fn try_bind(
        &mut self,
        cfg: &ProxyListener,
        listeners: &[ProxyListener],
        saved: bool,
    ) -> Result<()> {
        let previous = self.servers.get(&cfg.port).map(Server::address);
        if let Err(error) = self.bind(cfg, listeners) {
            if saved && previous.is_none() {
                self.failures.insert(cfg.port, error.to_string());
            }
            self.record(ListenerEvent::Failed(cfg.port));
            return Err(error);
        }
        self.failures.remove(&cfg.port);
        let address = self.servers[&cfg.port].address();
        if previous == Some(address) {
            self.record(ListenerEvent::Updated(address));
        } else {
            if let Some(old) = previous {
                self.record(ListenerEvent::Stopped(old));
            }
            self.record(ListenerEvent::Started {
                requested: cfg.port,
                address,
            });
        }
        Ok(())
    }

    pub fn identity(&mut self) -> Result<&Identity> {
        if self.identity.is_none() {
            self.identity = Some(match &self.ca_dir {
                Some(dir) => Identity::open_or_generate(dir)?,
                None => Identity::generate()?,
            });
        }
        Ok(self.identity.as_ref().unwrap())
    }

    pub fn fallback_port(&self) -> Option<u16> {
        self.servers
            .get(&DEFAULT_PORT)
            .map(Server::port)
            .filter(|&p| p != DEFAULT_PORT)
    }

    pub fn validate_listeners(&self, listeners: &[ProxyListener]) -> Result<()> {
        validate(listeners)?;
        if let Some(port) = self.fallback_port()
            && listeners
                .iter()
                .any(|c| c.port == port || c.redirect_port == port)
        {
            return Err(format!("Port {port} is already in use by the default listener.").into());
        }
        Ok(())
    }

    fn wire_route(&self, route: &mut Route) {
        route.gate = self.gate.clone();
        route.live = Arc::clone(&self.live);
        route.staged = Arc::clone(&self.staged);
        route.auto_passthrough = Arc::clone(&self.auto_passthrough);
        route.http = self.http;
    }

    fn shared_runtime(&mut self) -> Result<Arc<tokio::runtime::Runtime>> {
        if let Some(rt) = &self.runtime {
            return Ok(Arc::clone(rt));
        }
        // Share one Tokio runtime across all proxy listeners in this session.
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(crate::core::resource_pool::min_worker_threads())
                .max_blocking_threads(crate::core::resource_pool::max_worker_threads())
                .thread_name("kibo-proxy-io")
                .enable_all()
                .build()?,
        );
        self.runtime = Some(Arc::clone(&rt));
        Ok(rt)
    }

    fn bind(&mut self, cfg: &ProxyListener, listeners: &[ProxyListener]) -> Result<()> {
        let identity = self.identity()?.clone();
        let mut route = Route::new(cfg, &identity)?;
        self.wire_route(&mut route);
        if let Some(server) = self.servers.get(&cfg.port)
            && server.address().ip() == route.ip
            && (!cfg.explicit_port || server.port() == cfg.port)
        {
            server.update(route)?;
        } else {
            let runtime = self.shared_runtime()?;
            let server = Server::bind(route, listeners, self.history.clone(), runtime)?;
            self.servers.insert(cfg.port, server);
        }
        Ok(())
    }

    pub fn rotate(&mut self, listeners: &[ProxyListener]) -> Result<()> {
        let identity = match &self.identity {
            Some(current) => current.rotate_ca()?,
            None => Identity::generate()?,
        };
        self.apply_identity(identity, listeners)
    }

    fn apply_identity(&mut self, identity: Identity, listeners: &[ProxyListener]) -> Result<()> {
        self.validate_listeners(listeners)?;
        for cfg in listeners {
            if let Some(server) = self.servers.get(&cfg.port)
                && server.address().ip() != cfg.bind_host().parse::<IpAddr>()?
            {
                return Err("Apply the listener address before rotating certificates.".into());
            }
        }
        let routes = listeners
            .iter()
            .filter(|c| {
                self.servers.contains_key(&c.port)
                    && !(c.force_tls && matches!(c.cert, Cert::SelfSigned | Cert::Custom))
            })
            .map(|c| Ok((c.port, Route::new(c, &identity)?)))
            .collect::<Result<Vec<_>>>()?;
        // Import and regeneration use the same store, including a rotation
        // immediately after importing a bundle. Validate every route first.
        if let Some(dir) = &self.ca_dir {
            identity.persist_to(dir)?;
        }
        for (port, mut route) in routes {
            self.wire_route(&mut route);
            self.servers[&port].update(route)?;
        }
        self.identity = Some(identity);
        Ok(())
    }
}

enum UpgradeAction {
    WebSocket(websocket::Upgrade),
    PassThrough(tokio::net::TcpStream),
    TlsMitm {
        host: String,
        port: u16,
        server_cfg: Arc<tokio_rustls::rustls::ServerConfig>,
    },
}

/// Prepends already-buffered bytes (e.g. a pipelined TLS ClientHello) ahead of an AsyncRead/Write stream.
struct PrependIo<T> {
    prefix: Bytes,
    inner: T,
}

impl<T: AsyncRead + Unpin> AsyncRead for PrependIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..n]);
            let _ = self.prefix.split_to(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PrependIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

const PROXY_CHECK_URL: &str = "http://opensuite.proxy/";

/// Non-sensitive operational counters emitted by a proxy listener.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListenerStats {
    pub accept_errors: u64,
    pub tls_errors: u64,
    pub tls_timeouts: u64,
    pub auto_passthrough_added: u64,
    pub auto_passthrough_dropped: u64,
    pub history_missed: usize,
}

#[derive(Default)]
struct ListenerLifetime {
    last_proxy_check: Mutex<Option<(&'static str, chrono::DateTime<chrono::Utc>)>>,
    accept_errors: AtomicU64,
    tls_errors: AtomicU64,
    tls_timeouts: AtomicU64,
    auto_passthrough_added: AtomicU64,
    auto_passthrough_dropped: AtomicU64,
}

impl ListenerLifetime {
    fn snapshot(&self, history_missed: usize) -> ListenerStats {
        ListenerStats {
            accept_errors: self.accept_errors.load(Ordering::Relaxed),
            tls_errors: self.tls_errors.load(Ordering::Relaxed),
            tls_timeouts: self.tls_timeouts.load(Ordering::Relaxed),
            auto_passthrough_added: self.auto_passthrough_added.load(Ordering::Relaxed),
            auto_passthrough_dropped: self.auto_passthrough_dropped.load(Ordering::Relaxed),
            history_missed,
        }
    }
}

#[derive(Clone)]
pub struct Route {
    gate: intercept::Gate,
    live: Arc<RwLock<LiveConfig>>,
    staged: Arc<Mutex<StagedShows>>,
    auto_passthrough: Arc<Mutex<Vec<String>>>,
    // Shared by snapshots of one active listener. A new project or a
    // replacement route gets a distinct lifetime, even at the same address.
    lifetime: Arc<ListenerLifetime>,
    http: HttpOptions,
    port: u16,
    ip: IpAddr,
    listener_cfg: ProxyListener,
    identity: Identity,
    upstream_override: Option<upstream::Target>,
    tunnel_target: Option<upstream::Target>,
    service_tls: Option<upstream::Tls>,
    pool: upstream::Pool,
    tls: Option<TlsAcceptor>,
    host: String,
    public_der: Bytes,
    download: Cert,
}

impl Route {
    pub fn new(cfg: &ProxyListener, identity: &Identity) -> Result<Self> {
        validate(std::slice::from_ref(cfg))?;
        let download = if cfg.force_tls {
            cfg.cert
        } else {
            Cert::PerHost
        };
        let public_der = if download == Cert::Custom {
            Bytes::copy_from_slice(
                cfg.custom
                    .as_ref()
                    .ok_or("Load the PKCS#12 file for this session under Edit → Certificate.")?
                    .der(),
            )
        } else if download == Cert::SelfSigned {
            let cert = identity.server_certificate(cfg.cert, &cfg.cert_hostname)?;
            Bytes::copy_from_slice(cert.der().as_ref())
        } else {
            Bytes::copy_from_slice(identity.der())
        };
        let upstream_override = if cfg.redirect_port != 0 && !cfg.redirect_host.trim().is_empty() {
            Some(upstream::Target {
                host: cfg.redirect_host.trim().to_string(),
                port: cfg.redirect_port,
                secure: cfg.service_tls != ServiceTls::Off,
            })
        } else {
            None
        };
        Ok(Self {
            gate: intercept::Gate::default(),
            live: Arc::new(RwLock::new(LiveConfig::default())),
            staged: Arc::new(Mutex::new(StagedShows::default())),
            auto_passthrough: Arc::new(Mutex::new(Vec::new())),
            lifetime: Arc::default(),
            http: HttpOptions::default(),
            port: cfg.port,
            ip: cfg.bind_host().parse()?,
            listener_cfg: cfg.clone(),
            identity: identity.clone(),
            service_tls: upstream::Tls::from_listener(cfg)?,
            upstream_override,
            tunnel_target: None,
            pool: upstream::Pool::default(),
            tls: if cfg.force_tls {
                Some(identity.tls(cfg)?.into())
            } else {
                None
            },
            host: local_host(cfg),
            public_der,
            download,
        })
    }

    pub fn allow_port_fallback(&self) -> bool {
        self.port == DEFAULT_PORT && !self.listener_cfg.explicit_port
    }

    pub fn stage_show(&self, real_url: Option<String>, response_raw: Vec<u8>) -> String {
        self.staged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stage(real_url, response_raw)
    }

    fn with_tunnel(&self, target: upstream::Target) -> Self {
        let mut next = self.clone();
        next.tunnel_target = Some(target);
        next
    }

    fn record_tls_failure(&self, host: &str) {
        let norm = tls_pass_through::normalise(host);
        if norm.is_empty() {
            return;
        }
        let added = {
            let mut live = self.live.write().unwrap_or_else(|e| e.into_inner());
            if !live.tls_passthrough_auto_add
                || live
                    .tls_passthrough
                    .iter()
                    .any(|e| tls_pass_through::same_entry(e, &norm))
            {
                false
            } else {
                live.tls_passthrough.push(norm.clone());
                true
            }
        };
        if added {
            let mut queue = self
                .auto_passthrough
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if queue.len() < MAX_AUTO_PASSTHROUGH {
                queue.push(norm);
                self.lifetime
                    .auto_passthrough_added
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.lifetime
                    .auto_passthrough_dropped
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn is_interface_alias(host: &str) -> bool {
        host.eq_ignore_ascii_case("opensuite") || host.eq_ignore_ascii_case("opensuite.proxy")
    }

    fn web_origin(&self) -> String {
        let scheme = if self.tls.is_some() { "https" } else { "http" };
        format!("{scheme}://{}:{}", self.host, self.port)
    }

    fn interface_tunnel(&self) -> Option<&upstream::Target> {
        self.tunnel_target.as_ref().filter(|target| {
            self.upstream_override.is_none() && Self::is_interface_alias(&target.host)
        })
    }

    fn proxy_check_protocol(&self, req: &Request<Incoming>) -> Option<&'static str> {
        if req.method() != Method::GET || req.uri().path() != "/" || req.uri().query().is_some() {
            return None;
        }
        if let Some(tunnel) = self.interface_tunnel() {
            let host = req.uri().host().or_else(|| {
                req.headers()
                    .get(header::HOST)?
                    .to_str()
                    .ok()?
                    .split(':')
                    .next()
            })?;
            return (tunnel.port == 443
                && tunnel.host.eq_ignore_ascii_case("opensuite.proxy")
                && host.eq_ignore_ascii_case(&tunnel.host))
            .then_some("HTTPS");
        }
        (req.uri() == PROXY_CHECK_URL).then_some("HTTP")
    }

    fn is_local_status_target(&self, host: &str, port: Option<u16>) -> bool {
        let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
        if Self::is_interface_alias(clean) {
            return true;
        }
        let is_loopback = clean.eq_ignore_ascii_case("localhost")
            || clean == "127.0.0.1"
            || clean == "::1"
            || clean == self.ip.to_string();
        is_loopback && port.is_none_or(|p| p == self.port)
    }

    const CERT_PATHS: [&'static str; 3] = ["/cert", "/cert/der", "/cert/download"];

    // Called only after resolve_target has selected the listener itself.
    // The original implementation serves its web interface before consulting either Intercept queue.
    // A bare loopback Host without a port is also used for local review.
    fn is_interface_page(&self, req: &Request<Incoming>) -> bool {
        if !matches!(*req.method(), Method::GET | Method::HEAD) {
            return false;
        }
        let path = req.uri().path();
        if Self::CERT_PATHS.contains(&path) || path.starts_with("/show/") {
            return true;
        }
        if path != "/" {
            return false;
        }
        if req.uri().authority().is_some() {
            return true;
        }
        let Some(host) = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let (host, port) = parse_host_header(host);
        let default_port = if self.tls.is_some() { 443 } else { 80 };
        port.unwrap_or(default_port) == self.port || Self::is_interface_alias(&host)
    }

    fn resolve_target(&self, req: &Request<Incoming>) -> Result<Option<upstream::Target>> {
        if let Some(ov) = &self.upstream_override {
            return Ok(Some(ov.clone()));
        }
        // HTTPS-only browsers may upgrade the built-in status URL to CONNECT.
        // Keep the entire alias tunnel local, including its certificate links.
        if self.interface_tunnel().is_some() {
            return Ok(None);
        }
        if let Some(tunnel) = &self.tunnel_target {
            return Ok(Some(tunnel.clone()));
        }
        let uri_auth = req.uri().authority();
        if let Some(auth) = uri_auth {
            let secure = req
                .uri()
                .scheme_str()
                .map(|s| s.eq_ignore_ascii_case("https"))
                .unwrap_or(self.tls.is_some());
            let host = auth.host().to_string();
            let port = auth.port_u16().unwrap_or(if secure { 443 } else { 80 });
            if self.is_local_status_target(&host, Some(port)) {
                return Ok(None);
            }
            return Ok(Some(upstream::Target { host, port, secure }));
        }
        let Some(host_val) = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
        else {
            return Err("Missing Host header in request".into());
        };
        let (host, explicit_port) = parse_host_header(host_val);
        if host.is_empty() {
            return Err("Invalid Host header".into());
        }
        if self.is_local_status_target(&host, explicit_port) {
            return Ok(None);
        }
        let secure = self.tls.is_some();
        let port = explicit_port.unwrap_or(if secure { 443 } else { 80 });
        Ok(Some(upstream::Target { host, port, secure }))
    }

    fn build_url(&self, target: Option<&upstream::Target>, uri: &hyper::Uri) -> url::Url {
        let origin = match (target, &self.tunnel_target) {
            // A service redirect changes the destination socket, while the
            // browser still requested the HTTPS origin named by CONNECT.
            (Some(_), Some(tunnel)) => tunnel.origin(),
            (None, Some(tunnel)) if self.interface_tunnel().is_some() => tunnel.origin(),
            (Some(t), _) if self.upstream_override.is_none() => t.origin(),
            _ => self.web_origin(),
        };
        let mut url = url::Url::parse(&format!("{origin}/")).unwrap_or_else(|_| {
            url::Url::parse(&format!("http://{}:{}/", self.host, self.port)).expect("fallback URL")
        });
        let path = uri.path();
        url.set_path(if path.len() > 4096 {
            "/[long-path]"
        } else {
            path
        });
        if target.is_some() {
            url.set_query(uri.query());
        } else if self.http.log_parameter_names
            && let Some(query) = uri.query()
            && let Some(names) = history::parameter_names(query.as_bytes())
        {
            url.set_query(Some(&names));
        }
        url
    }

    fn base_entry(
        &self,
        req: &Request<Incoming>,
        target: Option<&upstream::Target>,
        request_text: String,
    ) -> crate::Entry {
        let time = chrono::Local::now().to_rfc3339();
        let url = self.build_url(target, req.uri());
        let server_ip = target
            .and_then(|t| {
                t.host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                    .ok()
            })
            .or_else(|| {
                if self.upstream_override.is_none() && target.is_none() {
                    Some(self.ip)
                } else {
                    None
                }
            });
        crate::Entry {
            transaction_id: None,
            tool: Some("Proxy".into()),
            response_bytes: None,
            server_ip,
            listener_port: Some(self.port),
            edited: Some(false),
            time,
            duration_ms: None,
            request: request_text,
            response: String::new(),
            original_request: None,
            original_response: None,
            original_http_encoding: None,
            http_encoding: Default::default(),
            method: req.method().to_string(),
            url,
            status: 0,
            annotation: None,
            highlight: None,
            frames: Vec::new(),
        }
    }

    fn summary(&self, req: &Request<Incoming>) -> crate::Entry {
        let method = req.method().to_string();
        let version = req.version();
        let url = self.build_url(None, req.uri());
        let target = &url[url::Position::BeforePath..];
        let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
        let request = format!("{method} {target} {version:?}\r\nHost: {authority}\r\n\r\n");
        self.base_entry(req, None, request)
    }

    fn snapshot(
        &self,
        req: &Request<Incoming>,
        tx_id: Option<history::TransactionId>,
    ) -> impl FnOnce(&Reply) -> history::Capture + use<> {
        let start = std::time::Instant::now();
        let fallback = self.summary(req);
        move |reply| {
            let start = reply
                .extensions()
                .get::<ServiceStart>()
                .map_or(start, |s| s.0);
            let streamed = matches!(reply.body(), Either::Right(_));
            let wait = reply
                .extensions()
                .get::<ResponseWait>()
                .map_or(Duration::ZERO, |w| w.0);
            let mut entry = reply
                .extensions()
                .get::<FinalEntry>()
                .map(|f| f.0.clone())
                .unwrap_or(fallback);
            if entry.transaction_id.is_none() {
                entry.transaction_id = tx_id.map(|id| format!("proxy:{}", id.0));
            }
            if entry.tool.is_none() {
                entry.tool = Some("Proxy".into());
            }
            entry.duration_ms =
                (!streamed).then(|| start.elapsed().saturating_sub(wait).as_secs_f64() * 1000.);
            if entry.response.is_empty() {
                Self::describe_reply(&mut entry, reply, reply.version());
            }
            if let Some(review) = reply.extensions().get::<intercept::Review>() {
                review.apply(&mut entry);
            }
            history::Capture {
                tx_id,
                entry,
                stream_start: streamed.then(|| start + wait),
            }
        }
    }

    fn describe_reply(entry: &mut crate::Entry, reply: &Reply, version: Version) {
        let status = reply.status();
        let mut head = format!("{version:?} {status}\r\n");
        for (name, value) in reply.headers() {
            if let Ok(val) = value.to_str() {
                head.push_str(name.as_str());
                head.push_str(": ");
                head.push_str(val);
                head.push_str("\r\n");
            }
        }
        head.push_str("\r\n");
        entry.status = status.as_u16();
        entry.response = head;
    }

    async fn respond(
        &self,
        req: Request<Incoming>,
        deadline: Instant,
        upgrade: &std::sync::OnceLock<UpgradeAction>,
        streaming: &Arc<AtomicBool>,
    ) -> Reply {
        let version = req.version();
        let is_connect = req.method() == Method::CONNECT;
        let mut reply = self.handle(req, deadline, upgrade).await;
        if let Either::Right(events) = reply.body_mut() {
            streaming.store(true, Ordering::Relaxed);
            events.active = Some(streaming.clone());
        }
        if !is_connect && reply.status() != StatusCode::SWITCHING_PROTOCOLS {
            if self.http.http10_responses || version == Version::HTTP_10 {
                *reply.version_mut() = Version::HTTP_10;
            }
            if self.http.close_responses || self.http.http10_responses {
                reply
                    .headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
        }
        reply
    }

    async fn handle_connect(
        &self,
        req: Request<Incoming>,
        upgrade: &std::sync::OnceLock<UpgradeAction>,
        error: &impl Fn(StatusCode, &'static str) -> Reply,
    ) -> Reply {
        let Some(authority) = req.uri().authority() else {
            return error(StatusCode::BAD_REQUEST, "Missing CONNECT target authority");
        };
        let host = authority.host().to_string();
        let port = authority.port_u16().unwrap_or(443);
        let passthrough = !(self.upstream_override.is_none() && Self::is_interface_alias(&host))
            && {
                let live = self.live.read().unwrap_or_else(|e| e.into_inner());
                tls_pass_through::matches_any(&live.tls_passthrough, &host, port)
            };
        if passthrough {
            let target = upstream::Target {
                host,
                port,
                secure: true,
            };
            let timeout_s = self.http.timeouts.connect;
            let connected = timed(timeout_s, self.connect_raw_tunnel(&target)).await;
            match connected {
                Ok(Ok((upstream_tcp, _))) => {
                    if upgrade
                        .set(UpgradeAction::PassThrough(upstream_tcp))
                        .is_err()
                    {
                        return error(StatusCode::BAD_GATEWAY, "Duplicate tunnel upgrade");
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Either::Left(Full::default()))
                        .expect("200 CONNECT response")
                }
                Ok(Err(_)) => error(StatusCode::BAD_GATEWAY, "Upstream tunnel connection failed"),
                Err(_) => error(StatusCode::GATEWAY_TIMEOUT, "Upstream tunnel timed out"),
            }
        } else {
            let server_cfg = match self.identity.tls_for_host(&host, &self.listener_cfg) {
                Ok(cfg) => cfg,
                Err(_) => return error(StatusCode::BAD_GATEWAY, "Could not mint TLS certificate"),
            };
            if upgrade
                .set(UpgradeAction::TlsMitm {
                    host,
                    port,
                    server_cfg,
                })
                .is_err()
            {
                return error(StatusCode::BAD_GATEWAY, "Duplicate tunnel upgrade");
            }
            Response::builder()
                .status(StatusCode::OK)
                .body(Either::Left(Full::default()))
                .expect("200 CONNECT response")
        }
    }

    async fn handle(
        &self,
        req: Request<Incoming>,
        deadline: Instant,
        upgrade: &std::sync::OnceLock<UpgradeAction>,
    ) -> Reply {
        let error = |status, reason: &'static str| {
            let reason = if self.http.suppress_errors {
                ""
            } else {
                reason
            };
            let mut reply = Reply::new(Either::Left(Full::new(Bytes::from_static(
                reason.as_bytes(),
            ))));
            *reply.status_mut() = status;
            if matches!(
                status.as_u16(),
                400 | 403 | 408 | 413 | 431 | 502 | 503 | 504
            ) {
                reply
                    .headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
            reply
        };

        if req.method() == Method::CONNECT {
            return self.handle_connect(req, upgrade, &error).await;
        }

        let target = match self.resolve_target(&req) {
            Ok(target) => target,
            Err(_) => return error(StatusCode::BAD_REQUEST, "Could not determine target host"),
        };

        if target.is_none() && self.http.disable_web_interface {
            let mut reply = error(StatusCode::NOT_FOUND, "");
            reply
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            return reply;
        }

        let version = req.version();
        let is_ws = req.headers().contains_key(header::UPGRADE);
        if is_ws && target.is_none() {
            return error(StatusCode::BAD_REQUEST, "Select a target WebSocket service");
        }

        if request_head_bytes(&req) > MAX_HEAD {
            return error(
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "Request header exceeds 1 MiB",
            );
        }

        let too_large = || error(StatusCode::PAYLOAD_TOO_LARGE, "Request body exceeds 10 GiB");
        if req.body().size_hint().lower() > REQUEST_LIMIT {
            return too_large();
        }

        let denied = |status, review: &intercept::Review, entry: &crate::Entry| {
            let mut reply = error(status, "Operation declined or expired");
            let mut recorded = entry.clone();
            Self::describe_reply(&mut recorded, &reply, reply.version());
            reply.extensions_mut().insert(FinalEntry(recorded));
            reply.extensions_mut().insert(review.clone());
            reply
        };

        let rep_version = if version == Version::HTTP_2 {
            version
        } else if self.http.http10_responses || version == Version::HTTP_10 {
            Version::HTTP_10
        } else {
            Version::HTTP_11
        };

        if target.is_none() {
            // Opening the listener's own page must still work with Intercept
            // enabled. Keep the normal response formatting and history path.
            if self.is_interface_page(&req) {
                return self.local_page(&req, error);
            }
            let mut entry = self.summary(&req);
            let mut review = intercept::Review::new(&req, false);
            let mut parameter_names = Vec::new();
            if let Some(template) = req
                .uri()
                .query()
                .and_then(|query| history::parameter_names(query.as_bytes()))
            {
                parameter_names
                    .extend(history::template_parameter_names(&template).map(str::to_owned));
            }
            intercept::collect_cookie_names(req.headers(), &mut parameter_names);
            let length = req.body().size_hint().exact();
            let request_matches = self.gate.match_request_content(
                req.uri(),
                req.headers(),
                (length == Some(0)).then_some(&[]),
            );
            let request_headers = intercept::request_header_lines(req.headers(), req.uri());
            let pause_response = match self
                .gate
                .check(
                    &entry,
                    &mut review,
                    &parameter_names,
                    &request_matches,
                    &request_headers,
                    intercept::HttpReview::Request(length),
                    None,
                )
                .await
            {
                Ok((decision, _)) => decision == Decision::ForwardAndPauseResponse,
                Err(status) => return denied(status, &review, &entry),
            };
            let start = ServiceStart(std::time::Instant::now());
            let mut reply = self.local_page(&req, error);
            let cookies = self.gate.match_response_cookies(reply.headers());
            reply.extensions_mut().insert(cookies);
            reply.extensions_mut().insert(start);

            if pause_response || self.gate.active() {
                Self::describe_reply(&mut entry, &reply, rep_version);
                let response = review.response(&mut reply, pause_response);
                let waiting = std::time::Instant::now();
                if let Err(status) = self
                    .gate
                    .check(
                        &entry,
                        &mut review,
                        &parameter_names,
                        &request_matches,
                        &request_headers,
                        response,
                        None,
                    )
                    .await
                {
                    let mut declined = denied(status, &review, &entry);
                    if let Some(start) = reply.extensions_mut().remove::<ServiceStart>() {
                        declined.extensions_mut().insert(start);
                    }
                    declined
                        .extensions_mut()
                        .insert(ResponseWait(waiting.elapsed()));
                    return declined;
                }
                reply
                    .extensions_mut()
                    .insert(ResponseWait(waiting.elapsed()));
            }
            Self::describe_reply(&mut entry, &reply, rep_version);
            reply.extensions_mut().insert(FinalEntry(entry));
            reply.extensions_mut().insert(review);
            return reply;
        }

        // ---- WebSocket upgrade (dynamic ws:// or wss://) ----
        let mut target = target.expect("checked above");
        if is_ws {
            let full_req_msg = serialize_http_request(
                req.method(),
                request_target(req.uri()),
                version,
                req.headers(),
                &target,
                &[],
            );
            let mut entry =
                self.base_entry(&req, Some(&target), raw_bytes::latin1(full_req_msg.raw()));
            entry.http_encoding[0] = raw_bytes::PayloadEncoding::Latin1;
            let Some(opening) = websocket::prepare(&req, &target, self, entry.clone()) else {
                return error(StatusCode::BAD_REQUEST, "");
            };
            let mut review = intercept::Review::new(&req, true);
            let mut parameter_names = Vec::new();
            if let Some(template) = req
                .uri()
                .query()
                .and_then(|query| history::parameter_names(query.as_bytes()))
            {
                parameter_names
                    .extend(history::template_parameter_names(&template).map(str::to_owned));
            }
            intercept::collect_cookie_names(req.headers(), &mut parameter_names);
            let request_matches =
                self.gate
                    .match_request_content(req.uri(), req.headers(), Some(&[]));
            let request_headers = intercept::request_header_lines(req.headers(), req.uri());
            let pause_response = match self
                .gate
                .check(
                    &entry,
                    &mut review,
                    &parameter_names,
                    &request_matches,
                    &request_headers,
                    intercept::HttpReview::Request(Some(0)),
                    Some(full_req_msg.raw()),
                )
                .await
            {
                Ok((decision, _)) => decision == Decision::ForwardAndPauseResponse,
                Err(status) => return denied(status, &review, &entry),
            };
            let start = ServiceStart(std::time::Instant::now());
            let result = websocket::open(opening, self).await;
            let service_failed = result.is_err();
            let mut pending_upgrade = None;
            let mut reply = match result {
                Ok((reply, socket)) => {
                    pending_upgrade = socket;
                    reply
                }
                Err(e) if e.is::<tokio::time::error::Elapsed>() => {
                    error(StatusCode::GATEWAY_TIMEOUT, "WebSocket handshake timed out")
                }
                Err(e) if upstream::certificate_error(e.as_ref()) => error(
                    StatusCode::BAD_GATEWAY,
                    "Upstream TLS certificate verification failed",
                ),
                Err(_) => error(StatusCode::BAD_GATEWAY, "WebSocket handshake failed"),
            };
            reply.extensions_mut().insert(start);

            if pause_response && service_failed {
                review.finish_capture(if reply.status() == StatusCode::GATEWAY_TIMEOUT {
                    CaptureOutcome::TimedOut
                } else {
                    CaptureOutcome::Unavailable
                });
            }
            if !service_failed && (pause_response || self.gate.active()) {
                Self::describe_reply(&mut entry, &reply, version);
                let response = review.response(&mut reply, pause_response);
                let waiting = std::time::Instant::now();
                if let Err(status) = self
                    .gate
                    .check(
                        &entry,
                        &mut review,
                        &parameter_names,
                        &request_matches,
                        &request_headers,
                        response,
                        None,
                    )
                    .await
                {
                    let mut declined = denied(status, &review, &entry);
                    if let Some(start) = reply.extensions_mut().remove::<ServiceStart>() {
                        declined.extensions_mut().insert(start);
                    }
                    declined
                        .extensions_mut()
                        .insert(ResponseWait(waiting.elapsed()));
                    return declined;
                }
                reply
                    .extensions_mut()
                    .insert(ResponseWait(waiting.elapsed()));
            }
            if let Some(socket) = pending_upgrade
                && upgrade.set(UpgradeAction::WebSocket(socket)).is_err()
            {
                return error(StatusCode::BAD_GATEWAY, "Duplicate HTTP upgrade");
            }
            Self::describe_reply(&mut entry, &reply, version);
            reply.extensions_mut().insert(FinalEntry(entry));
            reply.extensions_mut().insert(review);
            return reply;
        }

        // ---- Full HTTP/HTTPS proxy exchange (forward, invisible, redirect, or CONNECT MITM) ----
        let mut review = intercept::Review::new(&req, false);
        let mut parameter_names = Vec::new();
        if let Some(template) = req
            .uri()
            .query()
            .and_then(|query| history::parameter_names(query.as_bytes()))
        {
            parameter_names.extend(history::template_parameter_names(&template).map(str::to_owned));
        }
        intercept::collect_cookie_names(req.headers(), &mut parameter_names);

        let base_url = self.build_url(Some(&target), req.uri());
        if let Some(staged_raw) = self
            .staged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take_pending(base_url.as_str())
        {
            return staged_reply(&staged_raw);
        }
        let (mut parts, body) = req.into_parts();
        let req_capture_limit =
            crate::proxy::memory_guard::effective_body_capture_limit(REQUEST_LIMIT);
        let declared_req_len = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let read_req = async {
            let mut body = body;
            let mut buf = Vec::new();
            let mut seen: u64 = 0;
            let mut truncated = false;
            while let Some(frame) = body.frame().await {
                let frame = frame?;
                if let Ok(chunk) = frame.into_data() {
                    seen = seen.saturating_add(chunk.len() as u64);
                    if seen > REQUEST_LIMIT {
                        return Ok::<_, hyper::Error>((buf, true, true));
                    }
                    let room = req_capture_limit.saturating_sub(buf.len());
                    if chunk.len() > room {
                        buf.extend_from_slice(&chunk[..room]);
                        truncated = true;
                        break;
                    }
                    buf.extend_from_slice(&chunk);
                }
            }
            Ok((buf, truncated, false))
        };
        let (mut req_buf, req_truncated, req_too_large) = match timeout_at(deadline, read_req).await
        {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => return error(StatusCode::BAD_REQUEST, "Invalid request body"),
            Err(_) => return error(StatusCode::REQUEST_TIMEOUT, "Request body timed out"),
        };
        if req_too_large {
            return too_large();
        }
        if req_truncated {
            crate::proxy::memory_guard::append_truncation_marker(
                &mut req_buf,
                req_capture_limit as u64,
                declared_req_len,
            );
        }
        let data = Bytes::from(req_buf);
        let data = if self.http.unpack_requests && !req_truncated {
            encoding::unpack(&mut parts.headers, data, req_capture_limit).await
        } else {
            data
        };
        if self.http.filter_accept_encoding {
            encoding::filter_accept(&mut parts.headers);
        }
        if self.http.strip_proxy_headers {
            strip_proxy_request_headers(&mut parts.headers);
        }

        let form = history::FormNames::read(&parts.headers, &data);
        review.include_body_parameters(
            &parts.headers,
            &data,
            form.is_none().then_some(&mut parameter_names),
        );
        if let Some(form) = &form {
            parameter_names.extend(form.names().map(str::to_owned));
        }

        let mut req_msg = serialize_http_request(
            &parts.method,
            request_target(&parts.uri),
            version,
            &parts.headers,
            &target,
            &data,
        );
        let has_req_rules = {
            let live = self.live.read().unwrap_or_else(|e| e.into_inner());
            live.match_rules.http.iter().any(|r| r.enabled)
        };
        let original_request_bytes = if has_req_rules || self.gate.active() {
            req_msg.raw().to_vec()
        } else {
            Vec::new()
        };

        // 1. Live HTTP request Match & Replace
        let mut req_modified = if has_req_rules {
            let live = self.live.read().unwrap_or_else(|e| e.into_inner());
            live.match_rules
                .apply_http(&mut req_msg, true, &base_url, &live.scope)
        } else {
            false
        };
        if req_modified {
            if let Some((m, uri_str, h, b)) = parse_http_request(req_msg.raw()) {
                parts.method = m;
                if let Ok(parsed_uri) = uri_str.parse() {
                    parts.uri = parsed_uri;
                }
                parts.headers = h;
                req_msg = serialize_http_request(
                    &parts.method,
                    request_target(&parts.uri),
                    version,
                    &parts.headers,
                    &target,
                    &b,
                );
            }
        }

        let mut entry = crate::Entry {
            transaction_id: None,
            tool: Some("Proxy".into()),
            response_bytes: None,
            server_ip: target
                .host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .ok(),
            listener_port: Some(self.port),
            edited: Some(req_modified),
            time: chrono::Local::now().to_rfc3339(),
            duration_ms: None,
            request: raw_bytes::latin1(req_msg.raw()),
            response: String::new(),
            original_request: req_modified.then(|| raw_bytes::latin1(&original_request_bytes)),
            original_response: None,
            original_http_encoding: None,
            // The editor stores one character per byte, independent of the
            // Content-Type charset. Preserve that mapping in saved history.
            http_encoding: [
                raw_bytes::PayloadEncoding::Latin1,
                raw_bytes::PayloadEncoding::Utf8,
            ],
            method: parts.method.to_string(),
            url: self.build_url(Some(&target), &parts.uri),
            status: 0,
            annotation: None,
            highlight: None,
            frames: Vec::new(),
        };

        let current_body = Bytes::copy_from_slice(req_msg.body());
        let request_matches =
            self.gate
                .match_request_content(&parts.uri, &parts.headers, Some(&current_body));
        let request_headers = intercept::request_header_lines(&parts.headers, &parts.uri);

        // 2. Live HTTP Request Intercept (with direct payload editing!)
        let pause_response = match self
            .gate
            .check(
                &entry,
                &mut review,
                &parameter_names,
                &request_matches,
                &request_headers,
                intercept::HttpReview::Request(Some(current_body.len() as u64)),
                Some(req_msg.raw()),
            )
            .await
        {
            Ok((decision, edited)) => {
                if let Some(edited_raw) = edited {
                    let (fix_newlines, update_len) = self.gate.edit_flags();
                    let finalized =
                        finalize_live_edit(edited_raw, false, fix_newlines, update_len[0]);
                    if finalized != req_msg.raw() {
                        req_msg = HttpMessage::new(finalized);
                        req_modified = true;
                        if let Some((m, uri_str, h, b)) = parse_http_request(req_msg.raw()) {
                            parts.method = m;
                            if let Ok(parsed_uri) = uri_str.parse() {
                                parts.uri = parsed_uri;
                            }
                            parts.headers = h;
                            // If not locked to a fixed redirect or tunnel, allow Host edits to retarget.
                            if self.upstream_override.is_none()
                                && self.tunnel_target.is_none()
                                && let Some(h_val) = parts
                                    .headers
                                    .get(header::HOST)
                                    .and_then(|v| v.to_str().ok())
                            {
                                let (new_host, new_port) = parse_host_header(h_val);
                                if !new_host.is_empty() {
                                    target.host = new_host;
                                    target.port =
                                        new_port.unwrap_or(if target.secure { 443 } else { 80 });
                                }
                            }
                            entry.method = parts.method.to_string();
                            entry.url = self.build_url(Some(&target), &parts.uri);
                            entry.request = raw_bytes::latin1(req_msg.raw());
                            entry.original_request =
                                Some(raw_bytes::latin1(&original_request_bytes));
                            entry.edited = Some(true);
                            let _ = b;
                        }
                    }
                }
                decision == Decision::ForwardAndPauseResponse
            }
            Err(status) => return denied(status, &review, &entry),
        };

        let send_body = Bytes::copy_from_slice(req_msg.body());
        let start = ServiceStart(std::time::Instant::now());
        let forward_res = forward(parts, send_body, &target, self).await;
        if pause_response && let Err(error) = &forward_res {
            review.finish_capture(if error.is::<http_body_util::LengthLimitError>() {
                CaptureOutcome::TooLarge
            } else if error.is::<tokio::time::error::Elapsed>() {
                CaptureOutcome::TimedOut
            } else {
                CaptureOutcome::Unavailable
            });
        }
        let service_failed = forward_res.is_err();
        let (mut reply, remote_ip, mut resp_modified, original_response_text) = match forward_res {
            Ok(out) => out,
            Err(e) if e.is::<http_body_util::LengthLimitError>() => (
                error(StatusCode::BAD_GATEWAY, "HTTP response exceeds 16 MiB"),
                None,
                false,
                None,
            ),
            Err(e) if e.is::<tokio::time::error::Elapsed>() => (
                error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "Upstream HTTP service timed out",
                ),
                None,
                false,
                None,
            ),
            Err(e) if upstream::certificate_error(e.as_ref()) => (
                error(
                    StatusCode::BAD_GATEWAY,
                    "Upstream TLS certificate verification failed",
                ),
                None,
                false,
                None,
            ),
            Err(_) => (
                error(StatusCode::BAD_GATEWAY, "Upstream HTTP service unavailable"),
                None,
                false,
                None,
            ),
        };
        if let Some(ip) = remote_ip {
            entry.server_ip = Some(ip);
        }
        if resp_modified && entry.original_response.is_none() {
            entry.original_response = original_response_text;
            entry.edited = Some(true);
        }
        reply.extensions_mut().insert(start);

        let reply_version = if version == Version::HTTP_2 {
            version
        } else if self.http.http10_responses || version == Version::HTTP_10 {
            Version::HTTP_10
        } else {
            reply.version()
        };

        // Populate full response into entry before response intercept
        let response_message = if let Either::Left(full_body) = reply.body() {
            let body_bytes = full_body.clone().into_inner().unwrap_or_default();
            let resp_msg = serialize_http_response(
                reply_version,
                reply.status(),
                reply.headers(),
                &body_bytes,
            );
            entry.status = reply.status().as_u16();
            entry.response = raw_bytes::latin1(resp_msg.raw());
            entry.http_encoding[1] = raw_bytes::PayloadEncoding::Latin1;
            Some(resp_msg)
        } else {
            Self::describe_reply(&mut entry, &reply, reply_version);
            None
        };

        // 3. Live HTTP Response Intercept (with direct payload editing!)
        if !service_failed && (pause_response || self.gate.active()) {
            let response = review.response(&mut reply, pause_response);
            let resp_raw_for_intercept = response_message.as_ref().map(HttpMessage::raw);
            let waiting = std::time::Instant::now();
            match self
                .gate
                .check(
                    &entry,
                    &mut review,
                    &parameter_names,
                    &request_matches,
                    &request_headers,
                    response,
                    resp_raw_for_intercept,
                )
                .await
            {
                Ok((_, edited)) => {
                    if let Some(edited_raw) = edited {
                        let (_, update_len) = self.gate.edit_flags();
                        let finalized = finalize_live_edit(edited_raw, true, false, update_len[1]);
                        if resp_raw_for_intercept.unwrap_or(entry.response.as_bytes())
                            != finalized.as_slice()
                            && let Some((new_status, new_headers, new_body)) =
                                parse_http_response(&finalized)
                        {
                            if !resp_modified {
                                entry.original_response = Some(entry.response.clone());
                                resp_modified = true;
                            }
                            let mut rebuilt = Response::builder().status(new_status);
                            for (k, v) in &new_headers {
                                rebuilt = rebuilt.header(k, v);
                            }
                            if let Ok(mut next_reply) =
                                rebuilt.body(Either::Left(Full::new(new_body)))
                            {
                                *next_reply.version_mut() = reply.version();
                                next_reply.extensions_mut().insert(start);
                                reply = next_reply;
                                entry.status = new_status.as_u16();
                                entry.response = raw_bytes::latin1(&finalized);
                                entry.http_encoding[1] = raw_bytes::PayloadEncoding::Latin1;
                                entry.edited = Some(true);
                            }
                        }
                    }
                    reply
                        .extensions_mut()
                        .insert(ResponseWait(waiting.elapsed()));
                }
                Err(status) => {
                    let mut declined = denied(status, &review, &entry);
                    if let Some(start) = reply.extensions_mut().remove::<ServiceStart>() {
                        declined.extensions_mut().insert(start);
                    }
                    declined
                        .extensions_mut()
                        .insert(ResponseWait(waiting.elapsed()));
                    return declined;
                }
            }
        }

        let _ = (req_modified, resp_modified);
        reply.extensions_mut().insert(FinalEntry(entry));
        reply.extensions_mut().insert(review);
        reply
    }

    fn local_page(
        &self,
        req: &Request<Incoming>,
        error: impl Fn(StatusCode, &'static str) -> Reply,
    ) -> Reply {
        if !matches!(*req.method(), Method::GET | Method::HEAD) {
            return error(StatusCode::METHOD_NOT_ALLOWED, "Use GET or HEAD");
        }
        if Self::CERT_PATHS.contains(&req.uri().path()) {
            let mut reply = Reply::new(Either::Left(Full::new(self.public_der.clone())));
            reply.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(
                    if matches!(self.download, Cert::SelfSigned | Cert::Custom) {
                        "application/pkix-cert"
                    } else {
                        "application/x-x509-ca-cert"
                    },
                ),
            );
            reply.headers_mut().insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static(if self.download == Cert::Custom {
                    "attachment; filename=opensuite-server.der"
                } else if self.download == Cert::SelfSigned {
                    "attachment; filename=opensuite-self-signed.der"
                } else {
                    "attachment; filename=opensuite-ca.der"
                }),
            );
            reply
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return reply;
        }
        if let Some(rest) = req.uri().path().strip_prefix("/show/") {
            let token = rest.split('/').next().unwrap_or("");
            let staged = self
                .staged
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .arm(token);
            return match staged {
                None => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header(header::CONNECTION, "close")
                    .body(Either::Left(Full::new(Bytes::from_static(
                        b"<html><body><h2>Kibo</h2><p>This response is no longer staged for viewing.</p></body></html>",
                    ))))
                    .expect("staged 404 response"),
                Some(StagedShow { real_url: Some(url), .. }) => {
                    match HeaderValue::from_str(&url) {
                        Ok(loc) => Response::builder()
                            .status(StatusCode::FOUND)
                            .header(header::LOCATION, loc)
                            .header(header::CACHE_CONTROL, "no-store")
                            .header(header::CONNECTION, "close")
                            .body(Either::Left(Full::default()))
                            .expect("staged 302 response"),
                        Err(_) => error(StatusCode::BAD_REQUEST, "Invalid staged redirect URL"),
                    }
                }
                Some(StagedShow { real_url: None, response }) => staged_reply(&response),
            };
        }
        if req.uri().path() != "/" {
            return error(StatusCode::NOT_FOUND, "Unknown path");
        }
        // A direct visit to the socket does not prove the browser uses a proxy.
        let protocol = self.proxy_check_protocol(req);
        if let Some(protocol) = protocol {
            *self
                .lifetime
                .last_proxy_check
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some((protocol, chrono::Utc::now()));
        }
        let page = super::start_page::listener_html(
            &self.web_origin(),
            self.download,
            &identity::fingerprint(&self.public_der),
            protocol,
        );
        Response::builder()
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::REFERRER_POLICY, "no-referrer")
            .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'")
            .body(Either::Left(Full::new(Bytes::from(page))))
            .expect("static start page headers")
    }
}

fn request_head_bytes<B>(req: &Request<B>) -> usize {
    // Method + SP + target + SP + "HTTP/1.1" + CRLF + headers + CRLF
    let mut total = req.method().as_str().len() + 1 + req.uri().to_string().len() + 1 + 8 + 4;
    for (name, value) in req.headers() {
        total = total.saturating_add(name.as_str().len() + 2 + value.as_bytes().len() + 2);
    }
    total
}

fn request_target(uri: &hyper::Uri) -> &str {
    uri.path_and_query().map_or("/", |target| target.as_str())
}

fn parse_host_header(raw: &str) -> (String, Option<u16>) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.trim().parse::<u16>().ok());
            return (format!("[{host}]"), port);
        }
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.is_empty()
        && let Ok(port) = port_str.trim().parse::<u16>()
    {
        return (host.to_string(), Some(port));
    }
    (trimmed.to_string(), None)
}

fn staged_reply(raw: &[u8]) -> Reply {
    if let Some((status, headers, body)) = parse_http_response(raw) {
        let mut builder = Response::builder().status(status);
        for (name, value) in &headers {
            if is_hop_by_hop_response_header(name) || *name == header::CONTENT_LENGTH {
                continue;
            }
            builder = builder.header(name, value);
        }
        builder = builder.header(header::CONNECTION, "close");
        if let Ok(reply) = builder.body(Either::Left(Full::new(body))) {
            return reply;
        }
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONNECTION, "close")
        .body(Either::Left(Full::new(Bytes::copy_from_slice(raw))))
        .expect("fallback staged response")
}

fn strip_proxy_request_headers(headers: &mut HeaderMap) {
    let keep_alive = headers
        .get("proxy-connection")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("keep-alive"));
    let proxy_keys: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with("proxy-"))
        .cloned()
        .collect();
    for key in proxy_keys {
        headers.remove(&key);
    }
    if keep_alive && !headers.contains_key(header::CONNECTION) {
        headers.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
    }
}

fn format_version(v: Version) -> &'static str {
    match v {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2.0",
        _ => "HTTP/1.1",
    }
}

fn serialize_http_request(
    method: &Method,
    target: &str,
    version: Version,
    headers: &HeaderMap,
    endpoint: &upstream::Target,
    body: &[u8],
) -> HttpMessage {
    let mut raw = Vec::with_capacity(256 + body.len());
    raw.extend_from_slice(method.as_str().as_bytes());
    raw.push(b' ');
    raw.extend_from_slice(target.as_bytes());
    raw.push(b' ');
    raw.extend_from_slice(format_version(version).as_bytes());
    raw.extend_from_slice(b"\r\n");
    if !headers.contains_key(header::HOST) {
        raw.extend_from_slice(b"Host: ");
        raw.extend_from_slice(endpoint.authority().as_bytes());
        raw.extend_from_slice(b"\r\n");
    }
    for (name, value) in headers {
        raw.extend_from_slice(name.as_str().as_bytes());
        raw.extend_from_slice(b": ");
        raw.extend_from_slice(value.as_bytes());
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(body);
    HttpMessage::new(raw)
}

fn serialize_http_response(
    version: Version,
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
) -> HttpMessage {
    let mut raw = Vec::with_capacity(256 + body.len());
    raw.extend_from_slice(format_version(version).as_bytes());
    raw.push(b' ');
    raw.extend_from_slice(status.as_str().as_bytes());
    if let Some(reason) = status.canonical_reason() {
        raw.push(b' ');
        raw.extend_from_slice(reason.as_bytes());
    }
    raw.extend_from_slice(b"\r\n");
    for (name, value) in headers {
        raw.extend_from_slice(name.as_str().as_bytes());
        raw.extend_from_slice(b": ");
        raw.extend_from_slice(value.as_bytes());
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(body);
    HttpMessage::new(raw)
}

fn split_head_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, &[])
    }
}

fn parse_headers_from_lines<'a>(lines: impl Iterator<Item = &'a [u8]>) -> HeaderMap {
    let mut map = HeaderMap::new();
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name_bytes = &line[..colon];
        let mut val_bytes = &line[colon + 1..];
        while let Some((&first, rest)) = val_bytes.split_first() {
            if first == b' ' || first == b'\t' {
                val_bytes = rest;
            } else {
                break;
            }
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(name_bytes),
            HeaderValue::from_bytes(val_bytes),
        ) {
            map.append(name, val);
        }
    }
    map
}

fn parse_http_request(raw: &[u8]) -> Option<(Method, String, HeaderMap, Bytes)> {
    let (head, body) = split_head_body(raw);
    let mut lines = head.split(|&b| b == b'\n');
    let first = lines.next()?;
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    let first_str = std::str::from_utf8(first).ok()?;
    let mut parts = first_str.split_ascii_whitespace();
    let method = Method::from_bytes(parts.next()?.as_bytes()).ok()?;
    let target = parts.next()?.to_string();
    let headers = parse_headers_from_lines(lines);
    Some((method, target, headers, Bytes::copy_from_slice(body)))
}

fn parse_http_response(raw: &[u8]) -> Option<(StatusCode, HeaderMap, Bytes)> {
    let (head, body) = split_head_body(raw);
    let mut lines = head.split(|&b| b == b'\n');
    let first = lines.next()?;
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    let first_str = std::str::from_utf8(first).ok()?;
    let status_code: u16 = first_str.split_ascii_whitespace().nth(1)?.parse().ok()?;
    let status = StatusCode::from_u16(status_code).ok()?;
    let headers = parse_headers_from_lines(lines);
    Some((status, headers, Bytes::copy_from_slice(body)))
}

fn finalize_live_edit(
    mut raw: Vec<u8>,
    response: bool,
    fix_newlines: bool,
    update_length: bool,
) -> Vec<u8> {
    if !fix_newlines && !update_length {
        return raw;
    }
    let mut msg = HttpMessage::new(raw.clone());
    if msg.has_header("Transfer-Encoding") {
        return raw;
    }
    if !response && fix_newlines && !msg.has_header("Content-Encoding") {
        let offset = msg.body_offset();
        if offset < raw.len() {
            while raw.len() > offset && matches!(raw.last(), Some(b'\r' | b'\n')) {
                raw.pop();
            }
            msg.set_raw(raw.clone());
        }
    }
    if update_length {
        if response && matches!(msg.status_code(), 0 | 100..=199 | 204 | 304) {
            return msg.raw().to_vec();
        }
        msg.update_content_length();
    }
    msg.raw().to_vec()
}

fn is_hop_by_hop_response_header(name: &HeaderName) -> bool {
    matches!(
        *name,
        header::TRANSFER_ENCODING | header::CONNECTION | header::UPGRADE
    ) || name.as_str().eq_ignore_ascii_case("keep-alive")
        || name.as_str().eq_ignore_ascii_case("proxy-connection")
}

async fn forward(
    parts: hyper::http::request::Parts,
    data: Bytes,
    target: &upstream::Target,
    route: &Route,
) -> Result<(Reply, Option<IpAddr>, bool, Option<String>)> {
    let options = route.http;
    let head = parts.method == Method::HEAD;
    let mut request = Request::builder()
        .method(parts.method)
        .uri(request_target(&parts.uri));

    if options.http10_requests {
        request = request.version(Version::HTTP_10);
    }

    let host_override = route.upstream_override.is_some();
    if host_override {
        request = request.header(header::HOST, route.service_authority());
    } else if !parts.headers.contains_key(header::HOST) {
        request = request.header(header::HOST, target.authority());
    }

    for (key, value) in &parts.headers {
        if (host_override && *key == header::HOST)
            || *key == header::TRANSFER_ENCODING
            || *key == header::CONTENT_LENGTH
            || *key == header::CONNECTION
            || key.as_str().eq_ignore_ascii_case("keep-alive")
            || (options.strip_proxy_headers && key.as_str().starts_with("proxy-"))
        {
            continue;
        }
        request = request.header(key, value);
    }
    if options.close_requests {
        request = request.header(header::CONNECTION, "close");
    }

    let reuse = options.keep_alive && !options.close_requests && !options.http10_requests;
    let (mut resp_parts, content, remote_ip, truncated) = route
        .pool
        .exchange(route, target, request.body(Full::new(data))?, reuse)
        .await?;

    let target_url = route.build_url(Some(target), &parts.uri);

    match content {
        Either::Right(events) => {
            let mut reply = Response::builder().status(resp_parts.status);
            for (key, value) in &resp_parts.headers {
                if is_hop_by_hop_response_header(key) {
                    continue;
                }
                reply = reply.header(key, value);
            }
            let mut reply = reply.body(Either::Right(events))?;
            let cookies = route.gate.match_response_cookies(&resp_parts.headers);
            reply.extensions_mut().insert(cookies);
            Ok((reply, remote_ip, false, None))
        }
        Either::Left(bytes) => {
            let bytes = if options.unpack_responses
                && !head
                && !truncated
                && resp_parts.status != StatusCode::PARTIAL_CONTENT
            {
                let unpack_limit =
                    crate::proxy::memory_guard::effective_body_capture_limit(RESPONSE_LIMIT);
                encoding::unpack(&mut resp_parts.headers, bytes, unpack_limit).await
            } else {
                bytes
            };

            let mut filtered_headers = HeaderMap::new();
            for (key, value) in &resp_parts.headers {
                if is_hop_by_hop_response_header(key) {
                    continue;
                }
                if !head
                    && resp_parts.status != StatusCode::NOT_MODIFIED
                    && *key == header::CONTENT_LENGTH
                {
                    continue;
                }
                filtered_headers.append(key.clone(), value.clone());
            }

            let mut resp_msg = serialize_http_response(
                resp_parts.version,
                resp_parts.status,
                &filtered_headers,
                &bytes,
            );
            let original_bytes = resp_msg.raw().to_vec();

            // Live response Match & Replace + Response Modifications
            let mut modified = {
                let live = route.live.read().unwrap_or_else(|e| e.into_inner());
                let mr =
                    live.match_rules
                        .apply_http(&mut resp_msg, false, &target_url, &live.scope);
                let rm = live.response_modifiers.apply(&mut resp_msg);
                mr || rm
            };

            let (final_status, final_headers, final_body) = if modified {
                if let Some(parsed) = parse_http_response(resp_msg.raw()) {
                    parsed
                } else {
                    modified = false;
                    (resp_parts.status, filtered_headers, bytes)
                }
            } else {
                (resp_parts.status, filtered_headers, bytes)
            };

            let mut reply = Response::builder().status(final_status);
            for (key, value) in &final_headers {
                if !head
                    && final_status != StatusCode::NOT_MODIFIED
                    && *key == header::CONTENT_LENGTH
                {
                    continue;
                }
                reply = reply.header(key, value);
            }
            let cookies = route.gate.match_response_cookies(&final_headers);
            let mut reply = reply.body(Either::Left(Full::new(final_body)))?;
            reply.extensions_mut().insert(cookies);
            let original_text = modified.then(|| raw_bytes::latin1(&original_bytes));
            Ok((reply, remote_ip, modified, original_text))
        }
    }
}

async fn serve(
    io: Box<dyn upstream::Stream>,
    route: Route,
    history: History,
    mut config: watch::Receiver<(Route, History)>,
) {
    let progress = Notify::new();
    let handling = AtomicBool::new(false);
    let streaming = Arc::new(AtomicBool::new(false));
    // Backpressure keeps a pipelined reply from overtaking an unflushed one.
    let (completed, responses) = mpsc::channel(1);
    let mut io = measured::Measured {
        io,
        bytes: 0,
        history: &history,
        progress: &progress,
        streaming: &streaming,
        responses,
        log: None,
    };
    let upgrade = std::sync::OnceLock::new();
    let service = service_fn(|req: Request<Incoming>| {
        handling.store(true, Ordering::Relaxed);
        progress.notify_one();
        let deadline = Instant::now() + CONNECTION_TIMEOUT;
        let is_connect = req.method() == Method::CONNECT;
        let route = &route;
        let history = &history;
        let completed = &completed;
        let upgrade = &upgrade;
        let streaming = &streaming;
        let handling = &handling;
        let progress = &progress;
        let respond = move |req| async move {
            let reply = route.respond(req, deadline, upgrade, streaming).await;
            handling.store(false, Ordering::Relaxed);
            progress.notify_one();
            reply
        };
        Box::pin(async move {
            if is_connect {
                return Ok::<_, Infallible>(respond(req).await);
            }
            let Some(tx_id) = history.begin_transaction() else {
                return Ok::<_, Infallible>(respond(req).await);
            };
            let snapshot = route.snapshot(&req, Some(tx_id));
            let reply = respond(req).await;
            let _ = completed.send(snapshot(&reply)).await;
            Ok::<_, Infallible>(reply)
        })
    });
    let mut http = http1::Builder::new()
        .max_buf_size(MAX_HEAD + 1)
        .keep_alive(true)
        .pipeline_flush(false)
        .serve_connection(TokioIo::new(&mut io), service);
    let mut retiring = false;
    let mut head_too_large = false;
    loop {
        let idle = if !retiring && streaming.load(Ordering::Relaxed) {
            route.http.timeouts.normal
        } else {
            CONNECTION_TIMEOUT.as_secs() as u32
        };
        tokio::select! {
            biased;
            _ = config.changed(), if !retiring => {
                if streaming.load(Ordering::Relaxed) {return;}
                retiring = true;
                std::pin::Pin::new(&mut http).graceful_shutdown();
            }
            result = std::future::poll_fn(|cx| http.poll_without_shutdown(cx)) => {
                match result {
                    Ok(()) => break,
                    Err(err) if err.is_parse_too_large() => {
                        head_too_large = true;
                        break;
                    }
                    Err(_) => return,
                }
            }
            _ = progress.notified() => {
                if retiring && streaming.load(Ordering::Relaxed) {return;}
            }
            _ = tokio::time::sleep(Duration::from_secs(idle.into())),
                if idle != 0 && (retiring || !handling.load(Ordering::Relaxed)) => return,
        }
    }
    let parts = http.into_parts();
    let buffered = parts.read_buf;
    let measured::Measured { mut io, log, .. } = io;
    if head_too_large {
        let raw = "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = io.write_all(raw.as_bytes()).await;
        let _ = io.flush().await;
        let _ = io.shutdown().await;
        if let Some(tx_id) = history.begin_transaction() {
            let entry = crate::Entry {
                transaction_id: Some(format!("proxy:{}", tx_id.0)),
                tool: Some("Proxy".into()),
                response_bytes: Some(raw.len()),
                server_ip: Some(route.ip),
                listener_port: Some(route.port),
                edited: Some(false),
                time: chrono::Local::now().to_rfc3339(),
                duration_ms: Some(0.0),
                request: raw_bytes::latin1(&buffered),
                response: raw.to_string(),
                original_request: None,
                original_response: None,
                original_http_encoding: None,
                http_encoding: [
                    raw_bytes::PayloadEncoding::Latin1,
                    raw_bytes::PayloadEncoding::Latin1,
                ],
                method: "BAD".into(),
                url: url::Url::parse(&format!("{}/", route.web_origin())).unwrap_or_else(|_| {
                    url::Url::parse("http://127.0.0.1/").expect("fallback url")
                }),
                status: 431,
                annotation: None,
                highlight: None,
                frames: Vec::new(),
            };
            let _ = history.finish_transaction(tx_id, entry);
        }
        return;
    }
    if let Some(action) = upgrade.into_inner() {
        match action {
            UpgradeAction::WebSocket(socket) => {
                drop(history);
                let lifetime = route.lifetime.clone();
                let gate = route.gate.clone();
                drop(route);
                tokio::select! {
                    biased;
                    _ = config.wait_for(|(next, _)| !Arc::ptr_eq(&lifetime, &next.lifetime)) => {}
                    _ = socket.run(&mut io, buffered, log, &gate) => {}
                }
            }
            UpgradeAction::PassThrough(mut upstream_tcp) => {
                drop(history);
                let lifetime = route.lifetime.clone();
                drop(route);
                if !buffered.is_empty() && upstream_tcp.write_all(&buffered).await.is_err() {
                    let _ = io.shutdown().await;
                    return;
                }
                tokio::select! {
                    biased;
                    _ = config.wait_for(|(next, _)| !Arc::ptr_eq(&lifetime, &next.lifetime)) => {}
                    _ = tokio::io::copy_bidirectional(&mut io, &mut upstream_tcp) => {}
                }
                let _ = upstream_tcp.shutdown().await;
            }
            UpgradeAction::TlsMitm {
                host,
                port,
                server_cfg,
            } => {
                let acceptor = TlsAcceptor::from(server_cfg);
                let prepended = PrependIo {
                    prefix: buffered,
                    inner: io,
                };
                match timeout_at(
                    Instant::now() + CONNECTION_TIMEOUT,
                    acceptor.accept(prepended),
                )
                .await
                {
                    Ok(Ok(tls_stream)) => {
                        let tunnel_route = route.with_tunnel(upstream::Target {
                            host,
                            port,
                            secure: true,
                        });
                        if tls_stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                            http2::serve(tls_stream, tunnel_route, history, config).await;
                        } else {
                            Box::pin(serve(Box::new(tls_stream), tunnel_route, history, config))
                                .await;
                        }
                        return;
                    }
                    _ => {
                        if !Route::is_interface_alias(&host) {
                            route.record_tls_failure(&host);
                        }
                        return;
                    }
                }
            }
        }
    }
    let _ = io.shutdown().await;
}

pub struct Server {
    route: watch::Sender<(Route, History)>,
    worker: Option<(oneshot::Sender<()>, thread::JoinHandle<()>)>,
}

// Hold the chosen socket through startup to avoid a race with another program.
fn bind_available(
    ip: IpAddr,
    start: u16,
    listeners: &[ProxyListener],
    redirect: Option<u16>,
    fallback: Option<u16>,
) -> Result<TcpListener> {
    for port in start..=u16::MAX {
        if redirect == Some(port)
            || fallback == Some(port)
            || listeners
                .iter()
                .any(|c| c.port == port || c.redirect_port == port)
        {
            continue;
        }
        match TcpListener::bind((ip, port)) {
            Ok(socket) => return Ok(socket),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(format!("No free listener port from {start} to 65535.").into())
}

impl Server {
    pub fn start(route: Route) -> Result<Self> {
        Self::start_configured(route, &[])
    }

    /// Keep the socket from the successful bind. Only the default listener may
    /// move, and it must not take a configured listener or local service port.
    pub fn start_configured(route: Route, listeners: &[ProxyListener]) -> Result<Self> {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(crate::core::resource_pool::min_worker_threads())
                .max_blocking_threads(crate::core::resource_pool::max_worker_threads())
                .thread_name("kibo-proxy-io")
                .enable_all()
                .build()?,
        );
        Self::bind(route, listeners, History::default(), runtime)
    }

    fn bind(
        mut route: Route,
        listeners: &[ProxyListener],
        history: History,
        runtime: Arc<tokio::runtime::Runtime>,
    ) -> Result<Self> {
        let address = SocketAddr::new(route.ip, route.port);
        let socket = match TcpListener::bind(address) {
            Ok(socket) => socket,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && route.allow_port_fallback() => {
                bind_available(
                    route.ip,
                    DEFAULT_PORT + 1,
                    listeners,
                    route.upstream_override.as_ref().map(|t| t.port),
                    None,
                )?
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("{address} is in use. Choose Edit → Binding → Find free port."),
                )
                .into());
            }
            Err(e) => return Err(e.into()),
        };
        route.port = socket.local_addr()?.port();
        route.lifetime = Arc::default();
        socket.set_nonblocking(true)?;
        let listener = {
            let _guard = runtime.enter();
            tokio::net::TcpListener::from_std(socket)?
        };
        let (tx, mut stop) = oneshot::channel();
        let (route, current) = watch::channel((route, history));
        let handle = thread::Builder::new()
            .name("Kibo proxy listener".into())
            .spawn(move || {
                runtime.block_on(async move {
                    let mut clients = JoinSet::new();
                    loop {
                        // Leave new connections in the OS backlog while the desktop
                        // catches up. Existing clients and shutdown remain responsive.
                        let congested = current.borrow().1.congested();
                        tokio::select! {
                            biased;
                            _ = &mut stop => break,
                            Some(_) = clients.join_next(), if !clients.is_empty() => {},
                            _ = tokio::time::sleep(Duration::from_millis(16)), if congested => {},
                            next = listener.accept(), if !congested && clients.len() < MAX_ACTIVE_CLIENTS => {
                                let (stream, _) = match next {
                                    Ok(pair) => pair,
                                    Err(_) => {
                                        current
                                            .borrow()
                                            .0
                                            .lifetime
                                            .accept_errors
                                            .fetch_add(1, Ordering::Relaxed);
                                        tokio::time::sleep(Duration::from_millis(50)).await;
                                        continue;
                                    }
                                };
                                // Best-effort low-latency option for interactive HTTP/WS frames.
                                let _ = stream.set_nodelay(true);
                                let mut changes = current.clone();
                                let (config, history) = changes.borrow_and_update().clone();
                                let deadline = Instant::now() + CONNECTION_TIMEOUT;
                                clients.spawn(async move {
                                    if let Some(tls) = &config.tls {
                                        match timeout_at(deadline, tls.accept(stream)).await {
                                            Ok(Ok(stream)) => {
                                                if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                                                    http2::serve(stream, config, history, changes).await;
                                                } else {
                                                    serve(Box::new(stream), config, history, changes).await;
                                                }
                                            }
                                            Ok(Err(_)) => {
                                                config
                                                    .lifetime
                                                    .tls_errors
                                                    .fetch_add(1, Ordering::Relaxed);
                                            }
                                            Err(_) => {
                                                config
                                                    .lifetime
                                                    .tls_timeouts
                                                    .fetch_add(1, Ordering::Relaxed);
                                            }
                                        }
                                    } else {
                                        serve(Box::new(stream), config, history, changes).await;
                                    }
                                });
                            }
                        }
                    }
                });
            })?;
        Ok(Self {
            route,
            worker: Some((tx, handle)),
        })
    }

    pub fn address(&self) -> SocketAddr {
        let current = self.route.borrow();
        SocketAddr::new(current.0.ip, current.0.port)
    }

    pub fn port(&self) -> u16 {
        self.route.borrow().0.port
    }

    pub fn stats(&self) -> ListenerStats {
        let current = self.route.borrow();
        current.0.lifetime.snapshot(current.1.missed_count())
    }

    pub fn last_proxy_check(&self) -> Option<(&'static str, chrono::DateTime<chrono::Utc>)> {
        let current = self.route.borrow();
        *current
            .0
            .lifetime
            .last_proxy_check
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// The browser must use the active port, including a fallback after a bind
    /// conflict. A fixed redirect serves its own application on this address.
    pub fn web_interface_url(&self) -> std::result::Result<String, &'static str> {
        let current = self.route.borrow();
        let route = &current.0;
        if route.http.disable_web_interface {
            return Err(
                "The local status page and certificate download are disabled in HTTP settings.",
            );
        }
        if route.upstream_override.is_some() {
            return Err(
                "This listener redirects requests to a service and has no local status page.",
            );
        }
        let host = &route.host;
        if !route.is_local_status_target(host, Some(route.port)) {
            return Err("The configured hostname does not address the local status page.");
        }
        Ok(route.web_origin())
    }

    pub fn update(&self, mut route: Route) -> Result<()> {
        if route.ip != self.address().ip() {
            return Err("Bind a new socket to change the listener address.".into());
        }
        // Updating TLS or the upstream does not rebind the listening socket.
        route.port = self.port();
        self.route.send_modify(|current| current.0 = route);
        Ok(())
    }

    pub fn next_entry(&mut self) -> Option<crate::Entry> {
        self.route.borrow().1.pop()
    }

    pub fn reset_history(&mut self, enabled: bool) {
        self.route.send_modify(|current| {
            current.0.pool = upstream::Pool::default();
            current.1 = History::new(enabled);
        });
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        // Stop every listener worker first so they release their Arc<Runtime> clones.
        self.servers.clear();
        if let Some(rt) = self.runtime.take()
            && let Ok(rt) = Arc::try_unwrap(rt)
        {
            if tokio::runtime::Handle::try_current().is_ok() {
                // Dropping a multi-thread Runtime inside an async context panics;
                // shut it down in the background instead.
                rt.shutdown_background();
            } else {
                drop(rt);
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some((stop, worker)) = self.worker.take() {
            let _ = stop.send(()); // ignore: worker may already have exited
            let _ = worker.join(); // ignore: drop must not panic
        }
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn listeners_share_one_runtime_and_bound_auto_passthrough_with_stats() {
        let mut listeners = Listeners::default();
        let rt1 = listeners.shared_runtime().expect("runtime 1");
        let rt2 = listeners.shared_runtime().expect("runtime 2");
        assert!(Arc::ptr_eq(&rt1, &rt2));

        let mut cfg = ProxyListener::default();
        cfg.port = 18080;
        cfg.explicit_port = true;
        let id = Identity::generate().expect("ca");
        let mut route = Route::new(&cfg, &id).expect("route");
        listeners.wire_route(&mut route);
        listeners.set_tls_passthrough(Vec::new(), true);
        let lifetime = Arc::clone(&route.lifetime);
        for i in 0..(MAX_AUTO_PASSTHROUGH + 5) {
            route.record_tls_failure(&format!("host{i}.example:443"));
        }
        let drained = listeners.drain_auto_passthrough();
        assert_eq!(drained.len(), MAX_AUTO_PASSTHROUGH);
        let stats = lifetime.snapshot(0);
        assert_eq!(stats.auto_passthrough_added, MAX_AUTO_PASSTHROUGH as u64);
        assert_eq!(stats.auto_passthrough_dropped, 5);
    }
}
