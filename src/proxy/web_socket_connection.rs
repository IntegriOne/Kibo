//! Per-connection WebSocket relay, rule transformation and frame injection from proxy.WebSocketConnection.

use super::{
    match_replace_rule::{MatchReplaceRule, ReplacerFn},
    web_socket_frame::WebSocketFrame,
    ws_interceptor::{Decision, WsInterceptor},
};
use crate::core::{
    http_message::HttpMessage,
    http_service::HttpService,
    suite_context::SuiteContext,
    web_socket_message::{Direction, Op, WebSocketMessage},
};
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicI32, AtomicU16, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

const SEEN_LIMIT: usize = 2000;
static NEXT_CONNECTION_ID: AtomicI32 = AtomicI32::new(1);

pub fn next_connection_id() -> i32 {
    NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Default)]
pub struct WsInterceptSettings {
    pub intercepting: Arc<AtomicBool>,
    pub client_to_server: Arc<AtomicBool>,
    pub server_to_client: Arc<AtomicBool>,
    pub in_scope_only: Arc<AtomicBool>,
    pub in_scope: Arc<RwLock<Option<Arc<dyn Fn(&str) -> bool + Send + Sync>>>>,
    pub interceptor: Arc<RwLock<Option<Arc<dyn WsInterceptor>>>>,
}

impl WsInterceptSettings {
    pub fn new() -> Self {
        Self {
            intercepting: Arc::new(AtomicBool::new(false)),
            client_to_server: Arc::new(AtomicBool::new(true)),
            server_to_client: Arc::new(AtomicBool::new(true)),
            in_scope_only: Arc::new(AtomicBool::new(false)),
            in_scope: Arc::new(RwLock::new(None)),
            interceptor: Arc::new(RwLock::new(None)),
        }
    }

    pub fn holds(&self, client_to_server: bool, host: &str) -> bool {
        let dir_enabled = if client_to_server {
            self.client_to_server.load(Ordering::Acquire)
        } else {
            self.server_to_client.load(Ordering::Acquire)
        };
        if !dir_enabled {
            return false;
        }
        if !self.in_scope_only.load(Ordering::Acquire) {
            return true;
        }
        self.in_scope
            .read()
            .ok()
            .and_then(|g| g.clone())
            .is_none_or(|pred| pred(host))
    }
}

#[derive(Default)]
pub struct WebSocketRegistry {
    live: Mutex<Vec<Arc<WebSocketConnection>>>,
    seen: Mutex<VecDeque<Arc<WebSocketConnection>>>,
    listeners: RwLock<Vec<Arc<dyn Fn() + Send + Sync>>>,
}

impl WebSocketRegistry {
    pub fn record_live(&self, conn: &Arc<WebSocketConnection>) {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::clone(conn));
        {
            let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
            seen.push_back(Arc::clone(conn));
            while seen.len() > SEEN_LIMIT {
                seen.pop_front();
            }
        }
        self.notify();
    }

    pub fn remove_live(&self, id: i32) {
        self.live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|c| c.id != id);
        self.notify();
    }

    pub fn live(&self) -> Vec<Arc<WebSocketConnection>> {
        self.live.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn seen(&self) -> Vec<Arc<WebSocketConnection>> {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn add_listener(&self, listener: Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut guard) = self.listeners.write() {
            guard.push(listener);
        }
    }

    pub fn remove_listener(&self, listener: &Arc<dyn Fn() + Send + Sync>) {
        if let Ok(mut guard) = self.listeners.write() {
            guard.retain(|existing| !Arc::ptr_eq(existing, listener));
        }
    }

    fn notify(&self) {
        let callbacks = self
            .listeners
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        for cb in callbacks {
            cb();
        }
    }
}

pub struct WebSocketConnection {
    pub id: i32,
    pub created_ms: i64,
    pub service: Option<HttpService>,
    ctx: Arc<SuiteContext>,
    handshake: Mutex<Option<HttpMessage>>,
    listener_port: AtomicU16,
    open: AtomicBool,
    rules: Vec<MatchReplaceRule>,
    custom_replacer: Option<ReplacerFn>,
    settings: Arc<WsInterceptSettings>,
}

impl WebSocketConnection {
    pub fn new(
        ctx: Arc<SuiteContext>,
        service: Option<HttpService>,
        rules: Vec<MatchReplaceRule>,
        settings: Arc<WsInterceptSettings>,
    ) -> Arc<Self> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(i64::MAX as u128) as i64;
        Arc::new(Self {
            id: next_connection_id(),
            created_ms: now,
            service,
            ctx,
            handshake: Mutex::new(None),
            listener_port: AtomicU16::new(0),
            open: AtomicBool::new(true),
            rules,
            custom_replacer: None,
            settings,
        })
    }

    pub fn set_listener_port(&self, port: u16) {
        self.listener_port.store(port, Ordering::Release);
    }

    pub fn listener_port(&self) -> u16 {
        self.listener_port.load(Ordering::Acquire)
    }

    pub fn set_handshake_request(&self, req: HttpMessage) {
        *self.handshake.lock().unwrap_or_else(|e| e.into_inner()) = Some(req);
    }

    pub fn handshake_request(&self) -> Option<HttpMessage> {
        self.handshake
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.open.store(false, Ordering::Release);
    }

    pub fn history_url(&self) -> String {
        self.format_url(false, true)
    }

    pub fn full_url(&self) -> String {
        self.format_url(false, false)
    }

    pub fn web_socket_url(&self) -> String {
        self.format_url(true, false)
    }

    fn format_url(&self, ws_scheme: bool, strip_query: bool) -> String {
        let secure = self.service.as_ref().is_some_and(HttpService::is_secure);
        let scheme = match (ws_scheme, secure) {
            (true, true) => "wss",
            (true, false) => "ws",
            (false, true) => "https",
            (false, false) => "http",
        };
        let host = self.service.as_ref().map_or("", HttpService::host);
        let port = self.service.as_ref().map_or(80, HttpService::port);
        let default_port = if secure { 443 } else { 80 };
        let mut target = self
            .handshake
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(HttpMessage::request_target)
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| "/".to_string());
        if strip_query {
            if let Some((path_part, _)) = target.split_once('?') {
                target = path_part.to_string();
            }
        }
        if port == default_port {
            format!("{scheme}://{host}{target}")
        } else {
            format!("{scheme}://{host}:{port}{target}")
        }
    }

    /// Processes frames from `input` toward `output` until EOF, Close, or error.
    pub fn pump_stream(
        &self,
        mut input: impl Read,
        mut output: impl Write,
        dir: Direction,
    ) -> io::Result<()> {
        let host = self
            .service
            .as_ref()
            .map_or_else(String::new, |s| s.host().to_string());
        let secure = self.service.as_ref().is_some_and(HttpService::is_secure);
        let port = self.listener_port();
        let url = self.history_url();

        while self.is_open() {
            let Some(frame) = WebSocketFrame::read(&mut input)? else {
                break;
            };
            let op = Op::from(frame.opcode);
            let mut payload = frame.payload;
            let mut edited = false;

            if frame.fin && op == Op::Text && !self.rules.is_empty() {
                if let Ok(text) = std::str::from_utf8(&payload) {
                    let replaced = MatchReplaceRule::apply_all_ws(
                        &self.rules,
                        text,
                        dir == Direction::C2S,
                        self.custom_replacer,
                    );
                    if replaced != text {
                        payload = replaced.into_bytes();
                        edited = true;
                    }
                }
            }

            if self.settings.intercepting.load(Ordering::Acquire)
                && matches!(op, Op::Text | Op::Binary)
                && self.settings.holds(dir == Direction::C2S, &host)
            {
                if let Ok(guard) = self.settings.interceptor.read() {
                    if let Some(ref interceptor) = *guard {
                        let probe =
                            WebSocketMessage::new(self.id, &host, dir, op, payload.clone(), false)
                                .with_connection(&url, secure, port);
                        match interceptor.intercept(&probe) {
                            Decision::Drop => continue,
                            Decision::Edit(next) if next != payload => {
                                payload = next;
                                edited = true;
                            }
                            Decision::Forward | Decision::Edit(_) => {}
                        }
                    }
                }
            }

            let stored = WebSocketMessage::new(self.id, &host, dir, op, payload.clone(), edited)
                .with_connection(&url, secure, port);
            drop(
                self.ctx
                    .ws_store
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .add(stored),
            );

            let wire =
                WebSocketFrame::encode(frame.fin, frame.opcode, &payload, dir == Direction::C2S);
            output.write_all(&wire)?;
            output.flush()?;

            if op == Op::Close {
                break;
            }
        }
        self.close();
        Ok(())
    }

    pub fn inject_frame(
        &self,
        mut target: impl Write,
        dir: Direction,
        opcode: u8,
        payload: &[u8],
        fin: bool,
    ) -> io::Result<()> {
        if !self.is_open() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the connection is not open",
            ));
        }
        let wire = WebSocketFrame::encode(fin, opcode, payload, dir == Direction::C2S);
        target.write_all(&wire)?;
        target.flush()?;
        let op = Op::from(opcode);
        if matches!(op, Op::Text | Op::Binary) {
            let host = self
                .service
                .as_ref()
                .map_or_else(String::new, |s| s.host().to_string());
            let secure = self.service.as_ref().is_some_and(HttpService::is_secure);
            let stored = WebSocketMessage::new(self.id, &host, dir, op, payload.to_vec(), true)
                .with_connection(self.history_url(), secure, self.listener_port());
            drop(
                self.ctx
                    .ws_store
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .add(stored),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::settings::{Preferences, Settings};
    use std::io::Cursor;
    use std::sync::atomic::AtomicUsize;

    fn ctx() -> Arc<SuiteContext> {
        Arc::new(SuiteContext::new(Arc::new(Settings::new(Preferences::default()))).unwrap())
    }

    #[test]
    fn registry_tracks_live_limits_seen_to_200_and_detaches_removed_listeners() {
        let registry = WebSocketRegistry::default();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_cb = Arc::clone(&hits);
        let listener: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            hits_cb.fetch_add(1, Ordering::Relaxed);
        });
        registry.add_listener(Arc::clone(&listener));

        let c = ctx();
        let settings = Arc::new(WsInterceptSettings::new());
        for _ in 0..(SEEN_LIMIT + 5) {
            let conn = WebSocketConnection::new(
                Arc::clone(&c),
                Some(HttpService::new("example.invalid", 443, true)),
                Vec::new(),
                Arc::clone(&settings),
            );
            registry.record_live(&conn);
            registry.remove_live(conn.id);
        }
        assert!(registry.live().is_empty());
        assert_eq!(registry.seen().len(), SEEN_LIMIT);
        let count_before_detach = hits.load(Ordering::Relaxed);
        assert_eq!(count_before_detach, (SEEN_LIMIT + 5) * 2);

        // Removing listener stops notifications when panel/view closes.
        registry.remove_listener(&listener);
        let extra = WebSocketConnection::new(c, None, Vec::new(), settings);
        registry.record_live(&extra);
        assert_eq!(registry.live().len(), 1);
        assert_eq!(hits.load(Ordering::Relaxed), count_before_detach);
    }

    #[test]
    fn inject_and_eof_close_follow_websocket_inject_and_relay_close_contracts() {
        let c = ctx();
        let settings = Arc::new(WsInterceptSettings::new());
        let conn = WebSocketConnection::new(
            Arc::clone(&c),
            Some(HttpService::new("h", 80, false)),
            Vec::new(),
            settings,
        );
        conn.set_listener_port(8080);

        // Inject C2S (masked), S2C (unmasked), and binary into store.
        let mut to_server = Vec::new();
        let mut to_client = Vec::new();
        conn.inject_frame(&mut to_server, Direction::C2S, 1, b"hi", true)
            .unwrap();
        assert_ne!(to_server[1] & 0x80, 0);
        let sf = WebSocketFrame::read(&mut Cursor::new(&to_server))
            .unwrap()
            .unwrap();
        assert_eq!((sf.opcode, sf.payload), (1, b"hi".to_vec()));

        conn.inject_frame(&mut to_client, Direction::S2C, 1, b"back", true)
            .unwrap();
        assert_eq!(to_client[1] & 0x80, 0);
        let cf = WebSocketFrame::read(&mut Cursor::new(&to_client))
            .unwrap()
            .unwrap();
        assert_eq!((cf.opcode, cf.payload), (1, b"back".to_vec()));

        conn.inject_frame(&mut to_server, Direction::C2S, 2, &[0, 1, 2, 255], true)
            .unwrap();
        assert_eq!(c.ws_store.lock().unwrap().all().len(), 3);

        // Server EOF without a Close frame closes the connection cleanly.
        let wire = WebSocketFrame::encode(true, 1, b"hi", false);
        let mut relayed = Vec::new();
        conn.pump_stream(Cursor::new(wire), &mut relayed, Direction::S2C)
            .unwrap();
        assert!(!conn.is_open());
        assert_eq!(c.ws_store.lock().unwrap().all().len(), 4);
    }
}
