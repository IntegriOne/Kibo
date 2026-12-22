//! Minimal Chrome DevTools Protocol (CDP) client (from `spider.Cdp`).

use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::Duration;

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Monotonic identity for a browser/CDP session so late callbacks from closed sessions are ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BrowserSessionId(u64);

impl BrowserSessionId {
    /// Allocates a fresh unique browser session identifier.
    pub fn next() -> Self {
        Self(NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed))
    }

    /// Wraps an explicit raw session identifier.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw numeric session identifier.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for BrowserSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Connection lifecycle state reported for a browser CDP session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    Connected,
    Closed,
}

impl fmt::Display for ConnectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connected => "Connected",
            Self::Closed => "Closed",
        })
    }
}

/// Result of a CDP command invocation.
pub type CdpResult = Result<Value, String>;

/// Callback invoked for asynchronous CDP events `(method, params_json)`.
pub type CdpEventListener = Arc<dyn Fn(&str, &Value) + Send + Sync>;

/// Session-tagged callback invoked for asynchronous CDP events `(session_id, method, params_json)`.
pub type CdpSessionEventListener = Arc<dyn Fn(BrowserSessionId, &str, &Value) + Send + Sync>;

#[derive(Clone)]
enum EventSink {
    Legacy(CdpEventListener),
    Tagged(CdpSessionEventListener),
}

/// Transport abstraction for sending/receiving CDP WebSocket text frames.
pub trait CdpTransport: Send + Sync {
    fn send_text(&self, frame: &str) -> Result<(), String>;
    fn close(&self);
}

/// Offline no-op transport placeholder used when a browser process is tracked without a CDP socket.
#[derive(Default)]
pub struct NoopCdpTransport;

impl CdpTransport for NoopCdpTransport {
    fn send_text(&self, _frame: &str) -> Result<(), String> {
        Err("CDP transport is not attached to an active WebSocket".to_string())
    }

    fn close(&self) {}
}

/// CDP JSON-RPC command dispatcher over a pluggable WebSocket transport.
pub struct Cdp {
    session_id: BrowserSessionId,
    transport: Arc<dyn CdpTransport>,
    next_id: AtomicU64,
    closed: AtomicBool,
    pending: Arc<Mutex<HashMap<u64, std::sync::mpsc::Sender<CdpResult>>>>,
    event_listener: Mutex<Option<EventSink>>,
}

impl fmt::Debug for Cdp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cdp")
            .field("session_id", &self.session_id)
            .field("state", &self.state())
            .field("next_id", &self.next_id.load(Ordering::Relaxed))
            .field("has_listener", &self.has_listener())
            .finish()
    }
}

impl Cdp {
    /// Creates a new CDP client bound to `transport` with a unique browser session identity.
    pub fn new(transport: Arc<dyn CdpTransport>) -> Self {
        Self::with_session_id(BrowserSessionId::next(), transport)
    }

    /// Creates a new CDP client with an explicit [`BrowserSessionId`].
    pub fn with_session_id(session_id: BrowserSessionId, transport: Arc<dyn CdpTransport>) -> Self {
        Self {
            session_id,
            transport,
            next_id: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            pending: Arc::new(Mutex::new(HashMap::new())),
            event_listener: Mutex::new(None),
        }
    }

    /// Returns the immutable browser session identity associated with this client.
    pub fn session_id(&self) -> BrowserSessionId {
        self.session_id
    }

    /// Returns whether this CDP session is connected or closed.
    pub fn state(&self) -> ConnectionState {
        if self.closed.load(Ordering::Acquire) {
            ConnectionState::Closed
        } else {
            ConnectionState::Connected
        }
    }

    /// Returns `true` after [`Cdp::close`] has terminated this session.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Returns `true` when an event callback is currently attached to this open session.
    pub fn has_listener(&self) -> bool {
        !self.is_closed()
            && self
                .event_listener
                .lock()
                .ok()
                .is_some_and(|guard| guard.is_some())
    }

    /// Registers an optional listener for incoming CDP events while the session is open.
    pub fn on_event(&self, listener: CdpEventListener) {
        self.install_sink(EventSink::Legacy(listener));
    }

    /// Registers a callback tagged with this session's [`BrowserSessionId`].
    /// Returns `None` without retaining the callback if the session is already closed.
    pub fn on_session_event(&self, listener: CdpSessionEventListener) -> Option<BrowserSessionId> {
        self.install_sink(EventSink::Tagged(listener))
            .then_some(self.session_id)
    }

    fn install_sink(&self, sink: EventSink) -> bool {
        if self.is_closed() {
            return false;
        }
        let installed = if let Ok(mut guard) = self.event_listener.lock() {
            if self.is_closed() {
                false
            } else {
                *guard = Some(sink);
                true
            }
        } else {
            false
        };
        if self.is_closed() {
            self.release_listener();
            return false;
        }
        installed
    }

    /// Detaches and drops any active event subscription callback.
    pub fn release_listener(&self) {
        let taken = self
            .event_listener
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        drop(taken);
    }

    /// Dispatches an incoming JSON text frame from the WebSocket transport.
    pub fn handle_frame(&self, raw_frame: &str) {
        if self.is_closed() {
            return;
        }
        let Ok(root) = serde_json::from_str::<Value>(raw_frame) else {
            return;
        };

        if let Some(id) = root.get("id").and_then(Value::as_u64) {
            if self.is_closed() {
                return;
            }
            let sender = self.pending.lock().ok().and_then(|mut map| map.remove(&id));
            if let Some(tx) = sender {
                if let Some(err) = root.get("error") {
                    let _res = tx.send(Err(format!("CDP error: {err}")));
                } else {
                    let result = root
                        .get("result")
                        .cloned()
                        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
                    let _res = tx.send(Ok(result));
                }
            }
            return;
        }

        if let Some(method) = root.get("method").and_then(Value::as_str) {
            let sink = if self.is_closed() {
                None
            } else {
                self.event_listener.lock().ok().and_then(|g| g.clone())
            };
            if self.is_closed() {
                return;
            }
            if let Some(cb) = sink {
                let params = root
                    .get("params")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
                match cb {
                    EventSink::Legacy(f) => f(method, &params),
                    EventSink::Tagged(f) => f(self.session_id, method, &params),
                }
            }
        }
    }

    /// Sends a CDP command and waits up to `timeout` for its response.
    pub fn send_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: std::time::Duration,
    ) -> CdpResult {
        if self.is_closed() {
            return Err("cdp closed".to_string());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = serde_json::json!({
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();

        let (tx, rx) = std::sync::mpsc::channel();
        {
            let mut map = self
                .pending
                .lock()
                .map_err(|_| "cdp pending lock poisoned".to_string())?;
            if self.is_closed() {
                return Err("cdp closed".to_string());
            }
            map.insert(id, tx);
        }

        if let Err(err) = self.transport.send_text(&frame) {
            if let Ok(mut map) = self.pending.lock() {
                map.remove(&id);
            }
            return Err(format!("failed to send CDP command {method}: {err}"));
        }

        match rx.recv_timeout(timeout) {
            Ok(result) => result,
            Err(_) => {
                if let Ok(mut map) = self.pending.lock() {
                    map.remove(&id);
                }
                Err(format!("CDP command {method} failed/timed out"))
            }
        }
    }

    /// Sends a CDP command with the default 30-second timeout.
    pub fn send(&self, method: &str, params: Value) -> CdpResult {
        self.send_with_timeout(method, params, std::time::Duration::from_secs(30))
    }

    /// Fails all in-flight commands with `reason`.
    pub fn fail_all(&self, reason: &str) {
        let senders: Vec<_> = self
            .pending
            .lock()
            .map(|mut map| map.drain().map(|(_, tx)| tx).collect())
            .unwrap_or_default();
        for tx in senders {
            let _res = tx.send(Err(reason.to_string()));
        }
    }

    /// Closes the underlying transport, releases all event subscriptions, and fails pending commands.
    pub fn close(&self) {
        let first_close = !self.closed.swap(true, Ordering::SeqCst);
        self.release_listener();
        if first_close {
            self.transport.close();
        }
        self.fail_all("cdp closed");
    }
}

/// Session-correlated notification routed to a browser window tracker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserNotification {
    pub session_id: BrowserSessionId,
    pub method: String,
    pub params: Value,
}

/// Tracks the currently open browser CDP session and filters out late events from closed sessions.
#[derive(Default, Debug)]
pub struct BrowserWindowTracker {
    active: Option<Arc<Cdp>>,
    last_closed: Option<BrowserSessionId>,
    notifications: Vec<BrowserNotification>,
}

impl BrowserWindowTracker {
    /// Opens a fresh session and closes any previous active session so prior callbacks are released.
    pub fn open_session(
        &mut self,
        transport: Arc<dyn CdpTransport>,
        listener: Option<CdpSessionEventListener>,
    ) -> Arc<Cdp> {
        let _ = self.close_session();
        self.notifications.clear();
        let client = Arc::new(Cdp::new(transport));
        if let Some(cb) = listener {
            let _ = client.on_session_event(cb);
        }
        self.active = Some(Arc::clone(&client));
        client
    }

    /// Closes the currently open browser session, releasing its listener and marking it closed.
    pub fn close_session(&mut self) -> Option<BrowserSessionId> {
        let client = self.active.take()?;
        let id = client.session_id();
        client.close();
        self.last_closed = Some(id);
        Some(id)
    }

    /// Returns the connection status of the tracked browser window.
    pub fn connection_state(&self) -> ConnectionState {
        self.active
            .as_ref()
            .filter(|cdp| !cdp.is_closed())
            .map_or(ConnectionState::Closed, |_| ConnectionState::Connected)
    }

    /// Returns the active [`BrowserSessionId`] if a session is currently open.
    pub fn active_session_id(&self) -> Option<BrowserSessionId> {
        self.active
            .as_ref()
            .filter(|cdp| !cdp.is_closed())
            .map(|cdp| cdp.session_id())
    }

    /// Accepts a notification only if it matches the currently open session.
    pub fn handle_notification(
        &mut self,
        session_id: BrowserSessionId,
        method: &str,
        params: Value,
    ) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        if active.is_closed() || active.session_id() != session_id {
            return false;
        }
        self.notifications.push(BrowserNotification {
            session_id,
            method: method.to_owned(),
            params,
        });
        true
    }

    /// Returns notifications recorded for the current open browser window.
    pub fn notifications(&self) -> &[BrowserNotification] {
        &self.notifications
    }
}

/// Returns `true` if `ws_url` points to a local DevTools WebSocket (`ws://127.0.0.1|localhost|[::1]:port/...`).
pub fn is_loopback_ws_url(ws_url: &str) -> bool {
    let Ok(url) = url::Url::parse(ws_url.trim()) else {
        return false;
    };
    if url.scheme() != "ws" || url.port().is_none_or(|p| p == 0) {
        return false;
    }
    matches!(
        url.host_str(),
        Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
    )
}

/// Fetches `/json/list` from a local DevTools debugging port on `127.0.0.1`.
pub fn fetch_devtools_targets(port: u16, timeout: Duration) -> Result<String, String> {
    if port == 0 {
        return Err("DevTools port must be non-zero".to_owned());
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("DevTools connect on 127.0.0.1:{port} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!(
        "GET /json/list HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("DevTools write failed: {e}"))?;
    // Chromium can keep the socket open after the complete JSON response.
    // Bound the wire bytes as well as the decoded payload (including trailers).
    let reader = BufReader::new(stream.take((MAX_DISCOVERY_BYTES + 65536) as u64));
    let body = read_discovery_response(reader).map_err(|e| format!("DevTools response: {e}"))?;
    String::from_utf8(body).map_err(|e| format!("DevTools /json/list is not UTF-8: {e}"))
}

const MAX_DISCOVERY_BYTES: usize = 4 << 20;

fn read_discovery_response(mut reader: impl BufRead) -> std::io::Result<Vec<u8>> {
    use std::io::{Error, ErrorKind::InvalidData};
    let invalid = |text| Error::new(InvalidData, text);
    let mut line = String::new();
    let read_line = |reader: &mut dyn BufRead, line: &mut String| -> std::io::Result<()> {
        line.clear();
        reader.read_line(line)?;
        if !line.ends_with("\r\n") || line.len() > 16 * 1024 {
            return Err(invalid("Invalid or incomplete header"));
        }
        line.truncate(line.len() - 2);
        Ok(())
    };
    read_line(&mut reader, &mut line)?;
    if line.split_whitespace().nth(1) != Some("200") {
        return Err(invalid("Expected HTTP 200 from DevTools"));
    }
    let mut length = None;
    let mut chunked = false;
    loop {
        read_line(&mut reader, &mut line)?;
        if line.is_empty() {
            break;
        }
        let (key, value) = line
            .split_once(':')
            .ok_or_else(|| invalid("Malformed HTTP header"))?;
        if key.eq_ignore_ascii_case("content-length") {
            let size = value
                .trim()
                .parse::<usize>()
                .map_err(|_| invalid("Invalid Content-Length"))?;
            if length.replace(size).is_some() || chunked || size > MAX_DISCOVERY_BYTES {
                return Err(invalid("Ambiguous or excessive Content-Length"));
            }
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            if length.is_some() || chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(invalid("Invalid Transfer-Encoding"));
            }
            chunked = true;
        }
    }
    let mut body = Vec::new();
    if let Some(length) = length {
        body.resize(length, 0);
        reader.read_exact(&mut body)?;
    } else if chunked {
        loop {
            read_line(&mut reader, &mut line)?;
            let hex = line.split(';').next().unwrap_or_default().trim();
            let size = usize::from_str_radix(hex, 16).map_err(|_| invalid("Invalid chunk size"))?;
            if size == 0 {
                loop {
                    read_line(&mut reader, &mut line)?;
                    if line.is_empty() {
                        break;
                    }
                }
                break;
            }
            let offset = body.len();
            if size > MAX_DISCOVERY_BYTES - offset {
                return Err(invalid("Excessive chunk size"));
            }
            body.resize(offset + size, 0);
            reader.read_exact(&mut body[offset..])?;
            let mut delimiter = [0; 2];
            reader.read_exact(&mut delimiter)?;
            if delimiter != *b"\r\n" {
                return Err(invalid("Missing chunk delimiter"));
            }
        }
    } else {
        reader.read_to_end(&mut body)?;
        if body.len() > MAX_DISCOVERY_BYTES {
            return Err(invalid("DevTools response exceeds 4 MiB"));
        }
    }
    Ok(body)
}

/// Real RFC 6455 WebSocket transport wrapping `crate::repeater::ws_client::WsSession`
/// for connecting [`Cdp`] to a local DevTools WebSocket debugger endpoint.
pub struct WsCdpTransport {
    session: crate::repeater::ws_client::WsSession,
}

impl CdpTransport for WsCdpTransport {
    fn send_text(&self, frame: &str) -> Result<(), String> {
        self.session.send_frame(
            crate::repeater::ws_client::WsDirection::ToServer,
            1,
            frame.as_bytes().to_vec(),
        )
    }

    fn close(&self) {
        self.session.disconnect();
    }
}

impl Cdp {
    /// Connects a real [`Cdp`] client to a local DevTools `ws://127.0.0.1:<port>/devtools/...` socket.
    pub fn connect(ws_url: &str, timeout: Duration) -> Result<Arc<Self>, String> {
        use crate::repeater::ws_client::{WsClientConfig, WsEvent, WsSession};

        if !is_loopback_ws_url(ws_url) {
            return Err("Refusing non-loopback DevTools WebSocket URL".to_owned());
        }
        let target_slot: Arc<OnceLock<Arc<Cdp>>> = Arc::new(OnceLock::new());
        let slot_cb = Arc::clone(&target_slot);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
        let ready_sent = Arc::new(AtomicBool::new(false));
        let ready_flag = Arc::clone(&ready_sent);

        let on_event = Arc::new(move |ev: WsEvent| match ev {
            WsEvent::Connected { .. } => {
                if !ready_flag.swap(true, Ordering::AcqRel) {
                    let _ = ready_tx.send(Ok(()));
                }
            }
            WsEvent::Frame(frame) => {
                if frame.direction == "←"
                    && matches!(frame.opcode, 1 | 2)
                    && let Some(client) = slot_cb.get()
                {
                    let text = String::from_utf8_lossy(&frame.payload);
                    client.handle_frame(&text);
                }
            }
            WsEvent::Closed(reason) | WsEvent::Error(reason) => {
                if !ready_flag.swap(true, Ordering::AcqRel) {
                    let _ = ready_tx.send(Err(reason.clone()));
                }
                if let Some(client) = slot_cb.get() {
                    client.fail_all(&reason);
                    client.close();
                }
            }
        });

        let session = WsSession::connect_direct(
            WsClientConfig {
                url: ws_url.trim().to_owned(),
                extra_headers: Vec::new(),
                subprotocols: String::new(),
            },
            on_event,
        )?;
        let client = Arc::new(Cdp::new(Arc::new(WsCdpTransport { session })));
        let _ = target_slot.set(Arc::clone(&client));

        match ready_rx.recv_timeout(timeout) {
            Ok(Ok(())) => Ok(client),
            Ok(Err(err)) => {
                client.close();
                Err(err)
            }
            Err(_) => {
                client.close();
                Err(format!(
                    "Timed out connecting to DevTools WebSocket after {} ms",
                    timeout.as_millis()
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct RecordingTransport {
        sent: Mutex<Vec<String>>,
        closed_count: AtomicUsize,
    }

    impl CdpTransport for RecordingTransport {
        fn send_text(&self, frame: &str) -> Result<(), String> {
            self.sent
                .lock()
                .map_err(|_| "poisoned".to_string())?
                .push(frame.to_owned());
            Ok(())
        }

        fn close(&self) {
            self.closed_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn closing_session_a_releases_callbacks_and_late_notifications_never_reach_session_b() {
        let mut tracker = BrowserWindowTracker::default();
        let transport_a = Arc::new(RecordingTransport::default());
        let received_a = Arc::new(Mutex::new(Vec::new()));
        let guard_a = Arc::clone(&received_a);
        let session_a = tracker.open_session(
            transport_a.clone(),
            Some(Arc::new(move |sid, method, params| {
                guard_a
                    .lock()
                    .unwrap()
                    .push((sid, method.to_owned(), params.clone()));
            })),
        );
        let id_a = session_a.session_id();
        assert_eq!(tracker.connection_state(), ConnectionState::Connected);
        assert!(session_a.has_listener());
        assert_eq!(Arc::strong_count(&received_a), 2);

        // Close Session A and verify connection state and immediate callback release.
        assert_eq!(tracker.close_session(), Some(id_a));
        assert_eq!(tracker.connection_state(), ConnectionState::Closed);
        assert!(session_a.is_closed());
        assert!(!session_a.has_listener());
        assert_eq!(Arc::strong_count(&received_a), 1);
        assert_eq!(transport_a.closed_count.load(Ordering::Relaxed), 1);

        // Open Session B on a fresh transport and attach its own callback.
        let transport_b = Arc::new(RecordingTransport::default());
        let received_b = Arc::new(Mutex::new(Vec::new()));
        let guard_b = Arc::clone(&received_b);
        let session_b = tracker.open_session(
            transport_b,
            Some(Arc::new(move |sid, method, params| {
                guard_b
                    .lock()
                    .unwrap()
                    .push((sid, method.to_owned(), params.clone()));
            })),
        );
        let id_b = session_b.session_id();
        assert_ne!(id_a, id_b);
        assert_eq!(tracker.connection_state(), ConnectionState::Connected);

        // Late frame + simulated window notification targeted at closed Session A.
        session_a.handle_frame(r#"{"method":"Page.loadEventFired","params":{"timestamp":1}}"#);
        let accepted =
            tracker.handle_notification(id_a, "Page.loadEventFired", json!({ "timestamp": 1 }));
        assert!(!accepted);
        assert!(received_a.lock().unwrap().is_empty());
        assert!(received_b.lock().unwrap().is_empty());
        assert!(tracker.notifications().is_empty());

        // Current Session B still receives its own tagged events cleanly.
        session_b
            .handle_frame(r#"{"method":"Page.frameNavigated","params":{"url":"https://b.test"}}"#);
        assert_eq!(received_b.lock().unwrap().len(), 1);
        assert_eq!(received_b.lock().unwrap()[0].0, id_b);
        assert!(tracker.handle_notification(
            id_b,
            "Page.frameNavigated",
            json!({ "url": "https://b.test" })
        ));
        assert_eq!(tracker.notifications().len(), 1);
    }

    #[test]
    fn closed_session_rejects_late_subscriptions_and_commands_and_fails_in_flight() {
        let transport = Arc::new(RecordingTransport::default());
        let cdp = Arc::new(Cdp::new(transport.clone()));
        let cdp_wait = Arc::clone(&cdp);
        let handle = std::thread::spawn(move || {
            cdp_wait.send_with_timeout(
                "Runtime.evaluate",
                json!({ "expression": "1+1" }),
                std::time::Duration::from_secs(5),
            )
        });

        // Wait briefly until send_text has enqueued the pending request, then close.
        for _ in 0..50 {
            if !transport.sent.lock().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        cdp.close();
        assert_eq!(cdp.state(), ConnectionState::Closed);

        let inflight = handle.join().unwrap();
        assert_eq!(inflight, Err("cdp closed".to_string()));

        // Re-subscribing or sending after close must drop the callback and reject sends.
        let token = Arc::new(AtomicUsize::new(0));
        let token_ref = Arc::clone(&token);
        assert_eq!(
            cdp.on_session_event(Arc::new(move |_, _, _| {
                token_ref.fetch_add(1, Ordering::Relaxed);
            })),
            None
        );
        assert!(!cdp.has_listener());
        assert_eq!(Arc::strong_count(&token), 1);
        assert_eq!(
            cdp.send("Page.reload", json!({})),
            Err("cdp closed".to_string())
        );
    }

    #[test]
    fn discovery_consumes_one_response_without_waiting_for_eof() {
        for encoded in [
            "Content-Length: 2\r\n\r\n[]",
            "Transfer-Encoding: chunked\r\n\r\n1;ext=1\r\n[\r\n1\r\n]\r\n0\r\nX-End: ok\r\n\r\n",
        ] {
            let input = format!("HTTP/1.1 200 OK\r\n{encoded}NEXT");
            let mut reader = input.as_bytes();
            assert_eq!(read_discovery_response(&mut reader).unwrap(), b"[]");
            assert_eq!(reader, b"NEXT");
        }
        for invalid in [
            "Content-Length: 3\r\n\r\n[]",
            "Content-Length: 999999999\r\n\r\n",
            "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n[]",
            "Transfer-Encoding: chunked\r\n\r\n2\r\n[]\r\n",
            "Transfer-Encoding: chunked\r\n\r\n2\r\n[]XX0\r\n\r\n",
        ] {
            let input = format!("HTTP/1.1 200 OK\r\n{invalid}");
            assert!(read_discovery_response(input.as_bytes()).is_err());
        }
    }

    #[test]
    fn loopback_cdp_connect_fetches_targets_and_roundtrips_commands() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        use sha1::{Digest, Sha1};
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        assert!(is_loopback_ws_url("ws://127.0.0.1:9222/devtools/page/1"));
        assert!(!is_loopback_ws_url("ws://example.com:9222/devtools/page/1"));
        assert!(!is_loopback_ws_url("wss://127.0.0.1:9222/devtools/page/1"));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let srv = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).is_err() {
                        return;
                    }
                    let mut ws_key = String::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("sec-websocket-key")
                        {
                            ws_key = v.trim().to_owned();
                        }
                    }
                    if req_line.starts_with("GET /json/list") {
                        let body = format!(
                            r#"[{{"id":"p1","type":"page","url":"http://shop.test/","title":"Shop","webSocketDebuggerUrl":"ws://127.0.0.1:{port}/devtools/page/p1"}}]"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        return;
                    }
                    let mut h = Sha1::new();
                    h.update(ws_key.as_bytes());
                    h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                    let accept = BASE64.encode(h.finalize());
                    let hs = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    if stream.write_all(hs.as_bytes()).is_err() {
                        return;
                    }
                    let mut head = [0u8; 2];
                    if reader.read_exact(&mut head).is_err() {
                        return;
                    }
                    let masked = head[1] & 0x80 != 0;
                    let mut len = usize::from(head[1] & 0x7f);
                    if len == 126 {
                        let mut ext = [0u8; 2];
                        let _ = reader.read_exact(&mut ext);
                        len = usize::from(u16::from_be_bytes(ext));
                    }
                    let mut mask = [0u8; 4];
                    if masked {
                        let _ = reader.read_exact(&mut mask);
                    }
                    let mut payload = vec![0u8; len];
                    if reader.read_exact(&mut payload).is_err() {
                        return;
                    }
                    if masked {
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b ^= mask[i % 4];
                        }
                    }
                    let cmd: Value = serde_json::from_slice(&payload).unwrap();
                    let id = cmd["id"].as_u64().unwrap();
                    let png_b64 = BASE64.encode(include_bytes!("../../assets/kibo_16.png"));
                    let reply = json!({"id": id, "result": {"data": png_b64}}).to_string();
                    let bytes = reply.as_bytes();
                    let mut frame = vec![0x81u8];
                    if bytes.len() < 126 {
                        frame.push(bytes.len() as u8);
                    } else {
                        frame.push(126);
                        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                    }
                    frame.extend_from_slice(bytes);
                    let _ = stream.write_all(&frame);
                });
            }
        });

        let targets = fetch_devtools_targets(port, Duration::from_secs(2)).unwrap();
        assert!(targets.contains("\"id\":\"p1\""));
        let ws_url = format!("ws://127.0.0.1:{port}/devtools/page/p1");
        let cdp = Cdp::connect(&ws_url, Duration::from_secs(2)).unwrap();
        let res = cdp
            .send_with_timeout(
                "Page.captureScreenshot",
                json!({"format": "png"}),
                Duration::from_secs(2),
            )
            .unwrap();
        let decoded = BASE64.decode(res["data"].as_str().unwrap()).unwrap();
        assert_eq!(decoded, include_bytes!("../../assets/kibo_16.png"));
        cdp.close();
        stop.store(true, Ordering::Release);
        drop(srv.join());
    }
}
