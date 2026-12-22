//! Proxy configuration state, default chains, staging and listener control from proxy.ProxyServer.
//!
//! Live socket accept/relay loops are decoupled behind [`ProxyTransportBackend`]
//! so proxy listener management, interception toggles, rule chains, HTML/header
//! response modifiers, and bounded show-in-browser token staging work locally
//! without opening active intercepting sockets in draft mode.

use super::{
    certificate_authority::CertificateAuthority, intercept_queue::InterceptQueue,
    match_replace_rule::MatchReplaceRule, proxy_listener::ProxyListener, proxy_rule::ProxyRule,
    web_socket_connection::WsInterceptSettings,
};
use crate::core::{
    http_service::HttpService, message_store::Entry, settings::Settings,
    suite_context::SuiteContext,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{TcpListener, ToSocketAddrs},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TransactionId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionState {
    Completed,
    Cancelled,
    Failed,
}

#[derive(Clone)]
pub struct RecordedTransaction {
    pub id: TransactionId,
    pub state: TransactionState,
    pub status: u16,
    pub duration_ms: f64,
    pub error: Option<String>,
    pub entry: Entry,
}

struct InFlightTransaction {
    started: Instant,
    entry: Entry,
}

#[derive(Default)]
struct TransactionLedger {
    in_flight: HashMap<u64, InFlightTransaction>,
    recorded: Vec<RecordedTransaction>,
}

pub const MAX_CONNECTIONS: usize = 16_384;
const MAX_STAGED: usize = 64;

#[derive(Clone, Debug)]
pub struct StagedResponse {
    pub real_url: Option<String>,
    pub raw_bytes: Vec<u8>,
}

pub trait ProxyTransportBackend: Send + Sync {
    fn start_listener(&self, cfg: &ProxyListener) -> Result<(), String>;
    fn stop_listener(&self, port: u16);
    fn is_running(&self, port: u16) -> bool;
}

#[derive(Default)]
pub struct OfflineProxyTransport {
    running_ports: Mutex<HashSet<u16>>,
}

impl ProxyTransportBackend for OfflineProxyTransport {
    fn start_listener(&self, cfg: &ProxyListener) -> Result<(), String> {
        // Verify local address syntax/availability only when requested by desktop host.
        let addr = format!("{}:{}", cfg.bind_host(), cfg.port);
        if addr.to_socket_addrs().is_err() {
            return Err(format!("invalid listener bind address {addr}"));
        }
        self.running_ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(cfg.port);
        Ok(())
    }

    fn stop_listener(&self, port: u16) {
        self.running_ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&port);
    }

    fn is_running(&self, port: u16) -> bool {
        self.running_ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&port)
    }
}

/// Live socket transport backed by [`super::local_listener::Listeners`].
#[derive(Default)]
pub struct LiveProxyTransport {
    listeners: Mutex<super::local_listener::Listeners>,
    configured: Mutex<Vec<ProxyListener>>,
}

impl LiveProxyTransport {
    pub fn with_listeners(&self, f: impl FnOnce(&mut super::local_listener::Listeners)) {
        let mut guard = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard);
    }
}

impl ProxyTransportBackend for LiveProxyTransport {
    fn start_listener(&self, cfg: &ProxyListener) -> Result<(), String> {
        let mut list = self.configured.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = list.iter_mut().find(|l| l.port == cfg.port) {
            *existing = cfg.clone();
        } else {
            list.push(cfg.clone());
        }
        let snapshot = list.clone();
        drop(list);
        self.listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .start(cfg, &snapshot)
            .map_err(|e| e.to_string())
    }

    fn stop_listener(&self, port: u16) {
        self.listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stop(port);
    }

    fn is_running(&self, port: u16) -> bool {
        self.listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active()
            .contains_key(&port)
    }
}

pub trait ProxyObserver: Send + Sync {
    fn exchange_logged(&self, entry: &Entry);
    fn status_changed(&self, status: &str);
}

#[derive(Default)]
pub struct ProxyOptions {
    pub intercept_requests: bool,
    pub intercept_responses: bool,
    pub intercepting_enabled: bool,
    pub fix_request_newlines: bool,
    pub update_content_length_requests: bool,
    pub update_content_length_responses: bool,
    pub unpack_gzip: bool,
    pub http10: bool,
    pub log_out_of_scope: bool,
    pub strip_proxy_headers: bool,
    pub http10_responses: bool,
    pub close_responses: bool,
    pub close_requests: bool,
    pub remove_unsupported_encodings: bool,
    pub strip_ws_extensions: bool,
    pub unpack_requests: bool,
    pub disable_web_interface: bool,
    pub suppress_errors: bool,
    pub dont_log: bool,
    pub highlight_unhidden: bool,
    pub https_links_to_http: bool,
    pub remove_secure_flag: bool,
    pub unhide_hidden_fields: bool,
    pub enable_disabled_fields: bool,
    pub remove_length_limits: bool,
    pub remove_js_validation: bool,
    pub remove_all_java_script: bool,
    pub remove_object_tags: bool,
    pub strip_security_headers: bool,
    pub match_replace_in_scope_only: bool,
    pub ws_match_replace_in_scope_only: bool,
}

impl ProxyOptions {
    pub fn standard() -> Self {
        Self {
            intercept_requests: true,
            update_content_length_requests: true,
            update_content_length_responses: true,
            unpack_gzip: true,
            log_out_of_scope: true,
            strip_proxy_headers: true,
            remove_unsupported_encodings: true,
            strip_ws_extensions: true,
            ..Self::default()
        }
    }
}

pub struct ProxyServer {
    pub ctx: Arc<SuiteContext>,
    ca: Arc<CertificateAuthority>,
    transport: Arc<dyn ProxyTransportBackend>,
    intercept: Arc<InterceptQueue>,
    pub ws_settings: Arc<WsInterceptSettings>,
    pub options: Mutex<ProxyOptions>,
    pub listeners: Mutex<Vec<ProxyListener>>,
    pub request_rules: Mutex<Vec<ProxyRule>>,
    pub response_rules: Mutex<Vec<ProxyRule>>,
    pub match_replace: Mutex<Vec<MatchReplaceRule>>,
    pub ws_match_replace: Mutex<Vec<MatchReplaceRule>>,
    observers: RwLock<Vec<Arc<dyn ProxyObserver>>>,
    listener_callbacks: RwLock<Vec<Arc<dyn Fn() + Send + Sync>>>,
    staged_tokens: Mutex<(VecDeque<String>, HashMap<String, StagedResponse>)>,
    stage_seq: AtomicU64,
    next_tx_id: AtomicU64,
    transactions: Mutex<TransactionLedger>,
    started_once: AtomicBool,
}

pub fn default_rule_sets() -> [Vec<ProxyRule>; 2] {
    let request_rules = vec![
        ProxyRule::new(
            true,
            "or",
            "file extension",
            "does not match",
            "(^gif$|^jpg$|^png$|^css$|^js$|^ico$|^svg$|^eot$|^woff$|^woff2$|^ttf$)",
        ),
        ProxyRule::new(false, "or", "request", "contains parameters", ""),
        ProxyRule::new(false, "or", "HTTP method", "does not match", "(get|post)"),
        ProxyRule::new(false, "and", "URL", "is in target scope", ""),
    ];
    let response_rules = vec![
        ProxyRule::new(true, "or", "content type", "matches", "text"),
        ProxyRule::new(false, "or", "request", "was modified", ""),
        ProxyRule::new(false, "or", "request", "was intercepted", ""),
        ProxyRule::new(false, "and", "response code", "does not match", "^304$"),
        ProxyRule::new(false, "and", "URL", "is in target scope", ""),
    ];

    [request_rules, response_rules]
}

impl ProxyServer {
    pub fn new(
        ctx: Arc<SuiteContext>,
        ca: Arc<CertificateAuthority>,
        transport: Arc<dyn ProxyTransportBackend>,
    ) -> Arc<Self> {
        if let Some(aside) = ca.set_aside() {
            ctx.alert(
                Some("proxy"),
                &format!(
                    "The CA store could not be read, so a new CA certificate was generated. Install the new certificate in any browser or tool that trusted the old one. The unreadable store was kept as {}",
                    aside.display()
                ),
            );
        }

        let [request_rules, response_rules] = default_rule_sets();

        Arc::new(Self {
            ctx,
            ca,
            transport,
            intercept: Arc::new(InterceptQueue::default()),
            ws_settings: Arc::new(WsInterceptSettings::new()),
            options: Mutex::new(ProxyOptions::standard()),
            listeners: Mutex::new(vec![default_startup_listener()]),
            request_rules: Mutex::new(request_rules),
            response_rules: Mutex::new(response_rules),
            match_replace: Mutex::new(MatchReplaceRule::defaults()),
            ws_match_replace: Mutex::new(Vec::new()),
            observers: RwLock::new(Vec::new()),
            listener_callbacks: RwLock::new(Vec::new()),
            staged_tokens: Mutex::new((VecDeque::new(), HashMap::new())),
            stage_seq: AtomicU64::new(1),
            next_tx_id: AtomicU64::new(1),
            transactions: Mutex::new(TransactionLedger::default()),
            started_once: AtomicBool::new(false),
        })
    }

    pub fn settings(&self) -> &Arc<Settings> {
        &self.ctx.settings
    }

    pub fn ca(&self) -> &Arc<CertificateAuthority> {
        &self.ca
    }

    pub fn intercept_queue(&self) -> &Arc<InterceptQueue> {
        &self.intercept
    }

    pub fn add_observer(&self, observer: Arc<dyn ProxyObserver>) {
        if let Ok(mut guard) = self.observers.write() {
            guard.push(observer);
        }
    }

    pub fn notify_exchange_logged(&self, entry: &Entry) {
        if let Ok(guard) = self.observers.read() {
            for obs in &*guard {
                obs.exchange_logged(entry);
            }
        }
    }

    pub fn begin_transaction(&self, initial: Entry) -> TransactionId {
        let id = TransactionId(self.next_tx_id.fetch_add(1, Ordering::Relaxed));
        let mut ledger = self.transactions.lock().unwrap_or_else(|e| e.into_inner());
        ledger.in_flight.insert(
            id.0,
            InFlightTransaction {
                started: Instant::now(),
                entry: initial,
            },
        );
        id
    }

    pub fn finalize_transaction(
        &self,
        id: TransactionId,
        state: TransactionState,
        status: Option<u16>,
        duration_ms: Option<f64>,
        response_raw: Option<&[u8]>,
        error: Option<&str>,
    ) -> Option<RecordedTransaction> {
        let record = {
            let mut ledger = self.transactions.lock().unwrap_or_else(|e| e.into_inner());
            let active = ledger.in_flight.remove(&id.0)?;
            let elapsed_ms =
                duration_ms.unwrap_or_else(|| active.started.elapsed().as_secs_f64() * 1000.0);
            let default_status = match state {
                TransactionState::Completed => 0,
                TransactionState::Cancelled => 499,
                TransactionState::Failed => 502,
            };
            let final_status = match crate::core::log_entry::lock(&active.entry) {
                Ok(mut guard) => {
                    guard.meta.duration_millis = elapsed_ms.round() as i64;
                    if let Some(raw) = response_raw {
                        guard.set_response(Some(crate::core::http_message::HttpMessage::new(
                            raw.to_vec(),
                        )));
                    }
                    if let Some(msg) = error {
                        guard.meta.error = msg.to_string();
                    }
                    status.unwrap_or(match state {
                        TransactionState::Completed => guard.response_info().status,
                        TransactionState::Cancelled | TransactionState::Failed => default_status,
                    })
                }
                Err(_) => status.unwrap_or(default_status),
            };
            let rec = RecordedTransaction {
                id,
                state,
                status: final_status,
                duration_ms: elapsed_ms,
                error: error.map(str::to_string),
                entry: active.entry,
            };
            ledger.recorded.push(rec.clone());
            rec
        };
        self.notify_exchange_logged(&record.entry);
        Some(record)
    }

    pub fn recorded_transactions(&self) -> Vec<RecordedTransaction> {
        self.transactions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recorded
            .clone()
    }

    pub fn notify_status(&self, msg: &str) {
        if let Ok(guard) = self.observers.read() {
            for obs in &*guard {
                obs.status_changed(msg);
            }
        }
    }

    pub fn on_listeners_changed(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut guard) = self.listener_callbacks.write() {
            guard.push(cb);
        }
    }

    fn fire_listeners_changed(&self) {
        if let Ok(guard) = self.listener_callbacks.read() {
            for cb in &*guard {
                cb();
            }
        }
    }

    pub fn start_all(&self) {
        self.started_once.store(true, Ordering::Release);
        let mut list = self
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for idx in 0..list.len() {
            if !list[idx].running {
                continue;
            }
            if !self.transport.is_running(list[idx].port) && !port_free(&list[idx]) {
                let wanted = list[idx].port;
                if let Some(next) = find_next_free_port(&list[idx], &list) {
                    list[idx].port = next;
                    self.ctx.alert(
                        Some("proxy"),
                        &format!(
                            "port {wanted} is in use by another service, so the proxy listener moved to port {next}"
                        ),
                    );
                }
            }
            let mut cfg_snapshot = list[idx].clone();
            let _started = self.start_listener(&mut cfg_snapshot);
            list[idx] = cfg_snapshot;
        }
        *self.listeners.lock().unwrap_or_else(|e| e.into_inner()) = list;
        self.fire_listeners_changed();
    }

    pub fn start_listener(&self, cfg: &mut ProxyListener) -> bool {
        if self.transport.is_running(cfg.port) {
            cfg.running = true;
            return true;
        }
        match self.transport.start_listener(cfg) {
            Ok(()) => {
                cfg.running = true;
                self.ctx.alert(
                    Some("proxy"),
                    &format!("proxy service started on port {}", cfg.port),
                );
                self.fire_listeners_changed();
                true
            }
            Err(_) => {
                cfg.running = false;
                self.ctx.alert(
                    Some("proxy"),
                    &format!(
                        "failed to start proxy service on port {}. Check whether another service is already using this port.",
                        cfg.port
                    ),
                );
                self.fire_listeners_changed();
                false
            }
        }
    }

    pub fn stop_listener(&self, port: u16) {
        self.transport.stop_listener(port);
        if let Ok(mut guard) = self.listeners.lock() {
            for cfg in &mut *guard {
                if cfg.port == port {
                    cfg.running = false;
                }
            }
        }
        self.fire_listeners_changed();
    }

    pub fn stop_all(&self) {
        let ports: Vec<u16> = self
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|l| l.port)
            .collect();
        for port in ports {
            self.transport.stop_listener(port);
        }
        self.intercept.release_all();
        self.fire_listeners_changed();
    }

    pub fn any_running(&self) -> bool {
        self.listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|l| l.running)
    }

    pub fn first_running_port(&self) -> Option<u16> {
        self.listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|l| l.running)
            .map(|l| l.port)
    }

    pub fn stage_show(&self, real_url: Option<String>, response_bytes: Vec<u8>) -> String {
        let seq = self.stage_seq.fetch_add(1, Ordering::Relaxed);
        let token = format!("show{seq:016x}");
        let mut guard = self.staged_tokens.lock().unwrap_or_else(|e| e.into_inner());
        let (order, map) = &mut *guard;
        order.push_back(token.clone());
        map.insert(
            token.clone(),
            StagedResponse {
                real_url,
                raw_bytes: response_bytes,
            },
        );
        while order.len() > MAX_STAGED {
            if let Some(evicted) = order.pop_front() {
                map.remove(&evicted);
            }
        }
        format!("http://opensuite/show/{token}")
    }

    pub fn take_staged(&self, token: &str) -> Option<StagedResponse> {
        let mut guard = self.staged_tokens.lock().unwrap_or_else(|e| e.into_inner());
        let (order, map) = &mut *guard;
        order.retain(|t| t != token);
        map.remove(token)
    }

    pub fn rules_apply(&self, in_scope_only: bool, service: &HttpService, path: &str) -> bool {
        if !in_scope_only {
            return true;
        }
        self.ctx.scope().contains(service, path)
    }
}

pub fn default_port() -> u16 {
    env_port().unwrap_or(super::proxy_listener::DEFAULT_PORT)
}

fn parse_port_override(raw: Option<&str>) -> Option<u16> {
    raw.and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p >= 1)
}

fn env_port() -> Option<u16> {
    parse_port_override(std::env::var("OPENSUITE_PORT").ok().as_deref())
}

fn default_startup_listener() -> ProxyListener {
    match env_port() {
        Some(port) => ProxyListener::with_port(port),
        None => ProxyListener::default(),
    }
}

pub fn supported_encodings(accept_encoding: &str) -> String {
    accept_encoding
        .split(',')
        .map(str::trim)
        .filter(|part| {
            let name = part
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            matches!(name.as_str(), "gzip" | "deflate" | "identity" | "x-gzip")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn port_free(cfg: &ProxyListener) -> bool {
    let bind_addr = format!("{}:{}", cfg.bind_host(), cfg.port);
    TcpListener::bind(bind_addr).is_ok()
}

fn find_next_free_port(cfg: &ProxyListener, existing: &[ProxyListener]) -> Option<u16> {
    let max_port = cfg.port.saturating_add(50);
    for p in (cfg.port + 1)..=max_port {
        if existing.iter().any(|other| other.port == p) {
            continue;
        }
        let mut candidate = cfg.clone();
        candidate.port = p;
        if port_free(&candidate) {
            return Some(p);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_port_override_accepts_valid_ports_and_falls_back_on_invalid() {
        assert_eq!(parse_port_override(None), None);
        assert_eq!(parse_port_override(Some("9090")), Some(9090));
        assert_eq!(parse_port_override(Some("not-a-port")), None);
        assert_eq!(parse_port_override(Some("0")), None);
    }

    #[test]
    fn transaction_finalization_records_completed_and_cancelled_once_per_id() {
        use super::super::certificate_authority::NoopCaBackend;
        use crate::core::{http_message::HttpMessage, log_entry::LogEntry};
        use std::sync::atomic::AtomicUsize;

        struct CountObserver(AtomicUsize);
        impl ProxyObserver for CountObserver {
            fn exchange_logged(&self, _entry: &Entry) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn status_changed(&self, _status: &str) {}
        }

        let dir = tempfile::tempdir().unwrap();
        let ctx = Arc::new(SuiteContext::new(Arc::new(Settings::default())).unwrap());
        let ca = Arc::new(CertificateAuthority::offline(
            dir.path(),
            Arc::new(NoopCaBackend),
        ));
        let server = ProxyServer::new(ctx, ca, Arc::new(OfflineProxyTransport::default()));
        let observer = Arc::new(CountObserver(AtomicUsize::new(0)));
        server.add_observer(observer.clone());

        let svc = HttpService::new("example.test", 80, false);
        let mk_entry = |path: &str| {
            let raw = format!("GET {path} HTTP/1.1\r\nHost: example.test\r\n\r\n");
            Arc::new(Mutex::new(LogEntry::new(
                "proxy",
                svc.clone(),
                Some(HttpMessage::new(raw.into_bytes())),
            )))
        };

        let tx1 = server.begin_transaction(mk_entry("/ok"));
        let tx2 = server.begin_transaction(mk_entry("/cancelled"));

        let first = server.finalize_transaction(
            tx1,
            TransactionState::Completed,
            Some(200),
            Some(12.5),
            Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
            None,
        );
        assert!(first.is_some());

        let cancelled = server.finalize_transaction(
            tx2,
            TransactionState::Cancelled,
            None,
            Some(3.0),
            None,
            Some("cancelled by client"),
        );
        assert!(cancelled.is_some());

        // Duplicate final notification for tx1 must be ignored.
        let duplicate = server.finalize_transaction(
            tx1,
            TransactionState::Failed,
            Some(500),
            Some(99.0),
            None,
            Some("duplicate completion"),
        );
        assert!(duplicate.is_none());

        let recorded = server.recorded_transactions();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].id, tx1);
        assert_eq!(recorded[0].state, TransactionState::Completed);
        assert_eq!(recorded[0].status, 200);
        assert_eq!(recorded[1].id, tx2);
        assert_eq!(recorded[1].state, TransactionState::Cancelled);
        assert_eq!(recorded[1].status, 499);
        assert_eq!(recorded[1].error.as_deref(), Some("cancelled by client"));
        assert_eq!(observer.0.load(Ordering::SeqCst), 2);
    }
}
