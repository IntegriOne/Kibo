//! Full HTTP/1.1 WebSocket proxy relay supporting dynamic `ws://` and `wss://` targets,
//! complete handshake headers, live WebSocket match-and-replace, live frame payload
//! interception/editing, and full frame payload history logging.
mod negotiation;
use super::{
    Reply, Result, Route, WebSocketFrameKind,
    history::SocketLog,
    intercept::{FrameDecision, Gate},
    modifiers::LiveConfig,
    upstream::{Stream, Target},
};
use base64::{Engine, prelude::BASE64_STANDARD};
use http_body_util::Full;
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Version,
    body::{Body, Bytes, Incoming},
    header,
};
use hyper_util::rt::TokioIo;
use negotiation::Offers;
use sha1::{Digest, Sha1};
use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc, Mutex, OnceLock, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{broadcast, mpsc},
    time::timeout,
};

const MAX_SEEN_SOCKETS: usize = 2048;

/// Snapshot of a seen/live proxied WebSocket connection (for Repeater's `Select WebSocket` dialog).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveProxySocketInfo {
    pub id: u64,
    pub url: String,
    pub source: String,
    pub created_ms: i64,
    pub connected: bool,
    pub extra_headers: Vec<(String, String)>,
    pub subprotocols: String,
}

/// One live frame observed or injected on a proxied WebSocket relay.
#[derive(Clone, Debug)]
pub struct LiveProxyFrame {
    pub connection_id: u64,
    pub outgoing: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
    pub time_ms: i64,
    pub manual: bool,
}

/// Event emitted to Repeater tabs attached to a live proxied WebSocket connection.
#[derive(Clone, Debug)]
pub enum ProxyWsEvent {
    Frame(LiveProxyFrame),
    Closed,
}

/// Control handle for attaching Repeater to a live proxied WebSocket connection
/// and injecting frames `To server` or `To client`.
#[derive(Clone)]
pub struct LiveProxySocketHandle {
    pub info: LiveProxySocketInfo,
    scope: Weak<SocketScope>,
    status: Arc<SocketStatus>,
    to_server: mpsc::Sender<(u8, Vec<u8>)>,
    to_client: mpsc::Sender<(u8, Vec<u8>)>,
}

struct SocketStatus {
    connected: AtomicBool,
    events: broadcast::Sender<ProxyWsEvent>,
}

impl SocketStatus {
    fn close(&self) {
        if self.connected.swap(false, Ordering::AcqRel) {
            let _ = self.events.send(ProxyWsEvent::Closed);
        }
    }
}

// The listener can cancel Upgrade::run while either transfer is pending.
struct Registration {
    id: u64,
    status: Arc<SocketStatus>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.status.close();
    }
}

impl LiveProxySocketHandle {
    pub fn is_connected(&self) -> bool {
        self.status.connected.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> LiveProxySocketInfo {
        let mut info = self.info.clone();
        info.connected = self.is_connected();
        info
    }

    pub fn send_to_server(&self, opcode: u8, payload: Vec<u8>) -> std::result::Result<(), String> {
        if !self.is_connected() {
            return Err("WebSocket connection is closed.".to_owned());
        }
        self.to_server
            .try_send((opcode, payload))
            .map_err(|_| "Proxy WebSocket server channel is closed or full.".to_owned())
    }

    pub fn send_to_client(&self, opcode: u8, payload: Vec<u8>) -> std::result::Result<(), String> {
        if !self.is_connected() {
            return Err("WebSocket connection is closed.".to_owned());
        }
        self.to_client
            .try_send((opcode, payload))
            .map_err(|_| "Proxy WebSocket client channel is closed or full.".to_owned())
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ProxyWsEvent> {
        self.status.events.subscribe()
    }
}

/// Shared by the listener routes of one project. Retain closed connections
/// for that project's picker only until the project is replaced.
#[derive(Default)]
pub(super) struct SocketScope {
    retired: AtomicBool,
}

impl SocketScope {
    fn owns(&self, handle: &LiveProxySocketHandle) -> bool {
        std::ptr::eq(handle.scope.as_ptr(), self)
    }

    pub(super) fn retire(&self) {
        if self.retired.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(reg) = LIVE_SOCKETS.get() {
            let mut sockets = reg.sockets.lock().unwrap_or_else(|e| e.into_inner());
            sockets.retain(|handle| {
                if self.owns(handle) {
                    handle.status.close();
                    return false;
                }
                true
            });
        }
    }
}

impl Drop for SocketScope {
    fn drop(&mut self) {
        self.retire();
    }
}

impl super::Listeners {
    pub fn project_websockets(&self) -> Vec<LiveProxySocketInfo> {
        let sockets = registry().sockets.lock().unwrap_or_else(|e| e.into_inner());
        sockets
            .iter()
            .filter(|handle| self.gate.sockets.owns(handle))
            .map(LiveProxySocketHandle::snapshot)
            .collect()
    }

    pub fn project_websocket(&self, id: u64) -> Option<LiveProxySocketInfo> {
        find_live_websocket(id)
            .filter(|handle| self.gate.sockets.owns(handle))
            .map(|handle| handle.snapshot())
    }
}

#[derive(Default)]
struct LiveSocketRegistry {
    next_id: AtomicU64,
    sockets: Mutex<VecDeque<LiveProxySocketHandle>>,
}

static LIVE_SOCKETS: OnceLock<LiveSocketRegistry> = OnceLock::new();

fn registry() -> &'static LiveSocketRegistry {
    LIVE_SOCKETS.get_or_init(LiveSocketRegistry::default)
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

fn register_live_socket(
    scope: &Arc<SocketScope>,
    url: String,
    extra_headers: Vec<(String, String)>,
    subprotocols: String,
) -> Option<(
    Registration,
    mpsc::Receiver<(u8, Vec<u8>)>,
    mpsc::Receiver<(u8, Vec<u8>)>,
)> {
    let reg = registry();
    let id = reg.next_id.fetch_add(1, Ordering::Relaxed) + 1;
    let (to_server_tx, to_server_rx) = mpsc::channel(512);
    let (to_client_tx, to_client_rx) = mpsc::channel(512);
    let status = Arc::new(SocketStatus {
        connected: AtomicBool::new(true),
        events: broadcast::channel(1024).0,
    });
    let handle = LiveProxySocketHandle {
        info: LiveProxySocketInfo {
            id,
            url,
            source: "Proxy".to_owned(),
            created_ms: now_millis(),
            connected: true,
            extra_headers,
            subprotocols,
        },
        scope: Arc::downgrade(scope),
        status: Arc::clone(&status),
        to_server: to_server_tx,
        to_client: to_client_tx,
    };
    let mut guard = reg.sockets.lock().unwrap_or_else(|e| e.into_inner());
    if scope.retired.load(Ordering::Acquire) {
        return None;
    }
    guard.push_front(handle);
    while guard.len() > MAX_SEEN_SOCKETS {
        guard.pop_back();
    }
    Some((Registration { id, status }, to_server_rx, to_client_rx))
}

/// Lists live and recently seen proxied WebSocket connections (newest first).
pub fn live_websockets() -> Vec<LiveProxySocketInfo> {
    let reg = registry();
    let guard = reg.sockets.lock().unwrap_or_else(|e| e.into_inner());
    guard.iter().map(LiveProxySocketHandle::snapshot).collect()
}

/// Looks up a live or recently seen proxied WebSocket handle by its connection ID.
pub fn find_live_websocket(id: u64) -> Option<LiveProxySocketHandle> {
    let reg = registry();
    let guard = reg.sockets.lock().unwrap_or_else(|e| e.into_inner());
    guard.iter().find(|h| h.info.id == id).cloned()
}

fn ws_display_url(url: &url::Url) -> String {
    let mut cloned = url.clone();
    match cloned.scheme() {
        "http" => {
            let _ = cloned.set_scheme("ws");
        }
        "https" => {
            let _ = cloned.set_scheme("wss");
        }
        _ => {}
    }
    cloned.to_string()
}

pub(super) struct Upgrade {
    stream: Box<dyn Stream>,
    buffered: Bytes,
    deflate: bool,
    summary: crate::Entry,
    live: Arc<RwLock<LiveConfig>>,
    extra_headers: Vec<(String, String)>,
    subprotocols: String,
}

fn upgrade_headers(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
}

pub(super) struct Opening<'a> {
    pub(super) outbound: Request<Full<Bytes>>,
    pub(super) target: Target,
    expected: String,
    offers: Offers<'a>,
    summary: crate::Entry,
    extra_headers: Vec<(String, String)>,
    subprotocols: String,
}

// Reject malformed handshakes before they can consume an approval slot.
pub(super) fn prepare<'a>(
    request: &'a Request<Incoming>,
    target: &Target,
    route: &Route,
    summary: crate::Entry,
) -> Option<Opening<'a>> {
    let options = route.http;
    let headers = request.headers();
    let key = headers.get(header::SEC_WEBSOCKET_KEY);
    let offers = Offers::read(headers, options.strip_ws_extensions);
    if request.method() != Method::GET
        || request.version() != Version::HTTP_11
        || request.body().size_hint().exact() != Some(0)
        || !upgrade_headers(headers)
        || offers.is_none()
        || headers.get_all(header::SEC_WEBSOCKET_KEY).iter().count() != 1
        || headers
            .get_all(header::SEC_WEBSOCKET_VERSION)
            .iter()
            .count()
            != 1
        || headers
            .get(header::SEC_WEBSOCKET_VERSION)
            .is_none_or(|v| v != "13")
        || !key.is_some_and(|v| {
            v.as_bytes().len() == 24
                && BASE64_STANDARD
                    .decode(v.as_bytes())
                    .is_ok_and(|key| key.len() == 16)
        })
    {
        return None;
    }
    let Some(key) = key else {
        return None;
    };
    let expected = BASE64_STANDARD.encode(
        Sha1::new()
            .chain_update(key.as_bytes())
            .chain_update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
            .finalize(),
    );
    let host_value = if route.upstream_override.is_some() {
        route.service_authority()
    } else {
        target.authority()
    };
    let mut builder = Request::builder()
        .uri(super::request_target(request.uri()))
        .header(header::HOST, host_value)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, key);

    let Some(offers) = offers else {
        return None;
    };
    let mut extra_headers = Vec::new();
    let mut subprotocols = String::new();
    for (name, value) in headers {
        if matches!(
            *name,
            header::HOST
                | header::CONNECTION
                | header::UPGRADE
                | header::SEC_WEBSOCKET_VERSION
                | header::SEC_WEBSOCKET_KEY
                | header::SEC_WEBSOCKET_EXTENSIONS
                | header::PROXY_AUTHORIZATION
        ) || name.as_str().eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        if *name == header::SEC_WEBSOCKET_PROTOCOL {
            if let Ok(v) = value.to_str() {
                if !subprotocols.is_empty() {
                    subprotocols.push_str(", ");
                }
                subprotocols.push_str(v.trim());
            }
        } else if let Ok(v) = value.to_str() {
            extra_headers.push((name.as_str().to_owned(), v.to_owned()));
        }
        builder = builder.header(name, value);
    }
    if let Some(extensions) = offers.extensions() {
        builder = builder.header(header::SEC_WEBSOCKET_EXTENSIONS, extensions);
    }
    let outbound = builder.body(Full::<Bytes>::default()).ok()?;
    Some(Opening {
        outbound,
        target: target.clone(),
        expected,
        offers,
        summary,
        extra_headers,
        subprotocols,
    })
}

pub(super) async fn open(opening: Opening<'_>, route: &Route) -> Result<(Reply, Option<Upgrade>)> {
    let Opening {
        outbound,
        target,
        expected,
        offers,
        mut summary,
        extra_headers,
        subprotocols,
    } = opening;
    let timeouts = route.http.timeouts;
    let (socket, remote_ip, _) =
        super::timed(timeouts.connect, route.connect_target(&target)).await??;
    if let Some(ip) = remote_ip {
        summary.server_ip = Some(ip);
    }
    super::timed(
        timeouts.normal,
        handshake(
            socket,
            outbound,
            &expected,
            offers,
            summary,
            extra_headers,
            subprotocols,
            &route.gate,
            Arc::clone(&route.live),
        ),
    )
    .await?
}

#[allow(clippy::too_many_arguments)]
async fn handshake(
    socket: Box<dyn Stream>,
    outbound: Request<Full<Bytes>>,
    expected: &str,
    offers: Offers<'_>,
    summary: crate::Entry,
    extra_headers: Vec<(String, String)>,
    subprotocols: String,
    gate: &Gate,
    live: Arc<RwLock<LiveConfig>>,
) -> Result<(Reply, Option<Upgrade>)> {
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
    // A declined upgrade may carry a long response body on a persistent
    // connection. Return its status without waiting for the socket to close.
    let response = tx.send_request(outbound);
    let connection = conn.without_shutdown();
    tokio::pin!(response, connection);
    let (reply, ready) = tokio::select! {
        reply = &mut response => (reply?, None),
        parts = &mut connection => (response.await?, Some(parts?)),
    };
    if reply.status() != StatusCode::SWITCHING_PROTOCOLS {
        let mut answer = Response::builder()
            .status(reply.status())
            .header(header::CONNECTION, "close");
        for (name, value) in reply.headers() {
            if !matches!(*name, header::CONNECTION | header::TRANSFER_ENCODING) {
                answer = answer.header(name, value);
            }
        }
        let mut answer = answer.body(http_body_util::Either::Left(Full::default()))?;
        answer
            .extensions_mut()
            .insert(gate.match_response_cookies(reply.headers()));
        return Ok((answer, None));
    }
    let h = reply.headers();
    if !upgrade_headers(h)
        || !offers.accepts(h)
        || h.get_all(header::SEC_WEBSOCKET_ACCEPT).iter().count() != 1
        || h.get(header::SEC_WEBSOCKET_ACCEPT)
            .is_none_or(|v| v.as_bytes() != expected.as_bytes())
    {
        return Err("Invalid WebSocket handshake".into());
    }
    let parts = match ready {
        Some(parts) => parts,
        None => connection.await?,
    };
    let upgrade = Upgrade {
        stream: parts.io.into_inner(),
        buffered: parts.read_buf,
        deflate: h.contains_key(header::SEC_WEBSOCKET_EXTENSIONS),
        summary,
        live,
        extra_headers,
        subprotocols,
    };
    let mut answer = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_ACCEPT, expected);
    for (name, value) in h {
        if matches!(
            *name,
            header::CONNECTION | header::UPGRADE | header::SEC_WEBSOCKET_ACCEPT
        ) {
            continue;
        }
        answer = answer.header(name, value);
    }
    let mut answer = answer.body(http_body_util::Either::Left(Full::default()))?;
    answer
        .extensions_mut()
        .insert(gate.match_response_cookies(h));
    Ok((answer, Some(upgrade)))
}

impl Upgrade {
    pub(super) async fn run(
        self,
        client: &mut (impl AsyncRead + AsyncWrite + Unpin),
        buffered: Bytes,
        log: Option<SocketLog>,
        gate: &Gate,
    ) {
        let ws_url = ws_display_url(&self.summary.url);
        let Some((registration, to_server_rx, to_client_rx)) =
            register_live_socket(&gate.sockets, ws_url, self.extra_headers, self.subprotocols)
        else {
            return;
        };
        let conn_id = registration.id;
        let events = &registration.status.events;

        // Hyper can read past the end of either HTTP head into the first frame.
        let (cr, cw) = tokio::io::split(client);
        let (sr, sw) = tokio::io::split(self.stream);
        let review = (gate, &self.summary, &self.live);
        let send = transfer(
            buffered.chain(cr),
            sw,
            true,
            self.deflate,
            log.as_ref(),
            review,
            conn_id,
            to_server_rx,
            events,
        );
        let receive = transfer(
            self.buffered.chain(sr),
            cw,
            false,
            self.deflate,
            log.as_ref(),
            review,
            conn_id,
            to_client_rx,
            events,
        );
        tokio::pin!(send, receive);
        let closing = Duration::from_secs(2);
        tokio::select! {
            result = &mut send => if result.is_ok() { let _ = timeout(closing, receive).await; },
            result = &mut receive => if result.is_ok() { let _ = timeout(closing, send).await; },
        }
    }
}

fn generate_mask_key() -> [u8; 4] {
    let mut key = [0u8; 4];
    if getrandom::fill(&mut key).is_err() {
        key = [0x37, 0xfa, 0x21, 0x3d];
    }
    key
}

fn xor_mask(data: &mut [u8], key: [u8; 4]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i & 3];
    }
}

async fn write_ws_frame(
    write: &mut (impl AsyncWrite + Unpin),
    first_byte: u8,
    masked: bool,
    preserved_mask: Option<[u8; 4]>,
    payload: &[u8],
) -> io::Result<()> {
    let len = payload.len() as u64;
    let mask_bit = if masked { 0x80 } else { 0x00 };
    let mut header = Vec::with_capacity(14);
    header.push(first_byte);
    if len < 126 {
        header.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as u64 {
        header.push(mask_bit | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(mask_bit | 127);
        header.extend_from_slice(&len.to_be_bytes());
    }
    if masked {
        let key = preserved_mask.unwrap_or_else(generate_mask_key);
        header.extend_from_slice(&key);
        write.write_all(&header).await?;
        let mut masked_payload = payload.to_vec();
        xor_mask(&mut masked_payload, key);
        write.write_all(&masked_payload).await?;
    } else {
        write.write_all(&header).await?;
        write.write_all(payload).await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn transfer(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
    outgoing: bool,
    deflate: bool,
    log: Option<&SocketLog>,
    (gate, summary, live): (&Gate, &crate::Entry, &Arc<RwLock<LiveConfig>>),
    conn_id: u64,
    mut inject_rx: mpsc::Receiver<(u8, Vec<u8>)>,
    events: &broadcast::Sender<ProxyWsEvent>,
) -> io::Result<()> {
    let mut header = [0; 14];
    let mut fragments_forward = None;
    loop {
        // Wait for either the first byte of the next peer frame (1-byte read is cancel-safe)
        // or a Repeater-injected frame (only between fragmented messages so streams stay valid).
        let first_byte = tokio::select! {
            biased;
            injected = inject_rx.recv(), if fragments_forward.is_none() => {
                if let Some((op, data)) = injected {
                    let op = op & 0x0f;
                    let first = 0x80 | op;
                    write_ws_frame(&mut write, first, outgoing, None, &data).await?;
                    write.flush().await?;
                    if let Some(log) = log.filter(|l| l.accepts_frame()) {
                        let text = if op == 1 {
                            String::from_utf8_lossy(&data).into_owned()
                        } else if op == 2 {
                            BASE64_STANDARD.encode(&data)
                        } else {
                            String::new()
                        };
                        log.frame(outgoing, op, data.len() as u64, text, true, Some(conn_id), None);
                    }
                    let _ = events.send(ProxyWsEvent::Frame(LiveProxyFrame {
                        connection_id: conn_id,
                        outgoing,
                        opcode: op,
                        payload: data,
                        time_ms: now_millis(),
                        manual: true,
                    }));
                    continue;
                }
                read.read_u8().await?
            }
            byte = read.read_u8() => byte?,
        };
        header[0] = first_byte;
        read.read_exact(&mut header[1..2]).await?;
        let opcode = first_byte & 15;
        let masked = header[1] & 128 != 0;
        let code = header[1] & 127;
        let ext = match code {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let mask_offset = 2 + ext;
        let end = mask_offset + if masked { 4 } else { 0 };
        read.read_exact(&mut header[2..end]).await?;
        let len = match code {
            126 => u16::from_be_bytes([header[2], header[3]]) as u64,
            127 => u64::from_be_bytes([
                header[2], header[3], header[4], header[5], header[6], header[7], header[8],
                header[9],
            ]),
            n => u64::from(n),
        };
        let last = first_byte & 128 != 0;
        let compressed = first_byte & 0x40 != 0;
        if masked != outgoing
            || first_byte & 0x30 != 0
            || (compressed && !(deflate && matches!(opcode, 1 | 2)))
            || (matches!(opcode, 1 | 2) && fragments_forward.is_some())
            || (opcode == 8 && len == 1)
            || !matches!(opcode, 0..=2 | 8..=10)
            || (opcode >= 8 && (len > 125 || !last))
            || (code == 126 && len < 126)
            || (code == 127 && len <= 65535)
            || len > crate::proxy::web_socket_frame::MAX_PAYLOAD as u64
        {
            return Err(io::ErrorKind::InvalidData.into());
        }

        let mut payload = vec![0u8; len as usize];
        if !payload.is_empty() {
            read.read_exact(&mut payload).await?;
        }
        let orig_mask = if masked {
            let mask_key: [u8; 4] = [
                header[mask_offset],
                header[mask_offset + 1],
                header[mask_offset + 2],
                header[mask_offset + 3],
            ];
            xor_mask(&mut payload, mask_key);
            Some(mask_key)
        } else {
            None
        };

        let mut edited = false;

        // Live WebSocket Match & Replace on uncompressed UTF-8 text frames.
        if opcode == 1 && !compressed {
            if let Ok(text) = std::str::from_utf8(&payload) {
                let rewritten = {
                    let cfg = live.read().unwrap_or_else(|e| e.into_inner());
                    cfg.match_rules
                        .apply_ws(text, outgoing, &summary.url, &cfg.scope)
                };
                if let Some(next) = rewritten {
                    payload = next.into_bytes();
                    edited = true;
                }
            }
        }

        let mut annotation = None;
        let forward = match opcode {
            0 => fragments_forward.ok_or(io::ErrorKind::InvalidData)?,
            1 | 2 if !compressed => {
                let kind = if opcode == 1 {
                    WebSocketFrameKind::Text
                } else {
                    WebSocketFrameKind::Binary
                };
                match gate
                    .check_frame(summary, outgoing, kind, &payload)
                    .await
                    .map_err(|status| io::Error::other(status.to_string()))?
                {
                    FrameDecision::Drop => false,
                    FrameDecision::Forward {
                        edited: replacement,
                        annotation: review,
                    } => {
                        annotation = review;
                        if let Some(replacement) = replacement
                            && replacement != payload
                        {
                            payload = replacement;
                            edited = true;
                        }
                        true
                    }
                }
            }
            // Control frames and compressed messages bypass review so deflate state stays valid.
            _ => true,
        };

        // Never leave the peer with just part of a dropped message.
        if opcode < 8 {
            fragments_forward = (!last).then_some(forward);
        }
        // Decide scope before either peer can observe this frame.
        let frame_log = log.filter(|log| forward && log.accepts_frame());
        if !forward {
            continue;
        }

        let out_mask = if edited { None } else { orig_mask };
        write_ws_frame(&mut write, first_byte, outgoing, out_mask, &payload).await?;
        write.flush().await?;

        if let Some(log) = frame_log {
            let data = if compressed {
                String::new()
            } else if opcode == 1 {
                String::from_utf8_lossy(&payload).into_owned()
            } else if opcode == 2 {
                BASE64_STANDARD.encode(&payload)
            } else {
                String::new()
            };
            log.frame(
                outgoing,
                opcode,
                payload.len() as u64,
                data,
                edited,
                Some(conn_id),
                annotation,
            );
        }
        if !compressed && matches!(opcode, 1 | 2 | 8 | 9 | 10) {
            let _ = events.send(ProxyWsEvent::Frame(LiveProxyFrame {
                connection_id: conn_id,
                outgoing,
                opcode,
                payload,
                time_ms: now_millis(),
                manual: false,
            }));
        }
        if opcode == 8 {
            return Ok(());
        }
    }
}
