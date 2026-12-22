//! Live RFC 6455 WebSocket client and Proxy WebSocket attach/inject session
//! for Repeater WebSocket tabs (migrated from `WebSocketTab`).

use crate::core::PermissiveTlsVerifier;
use crate::core::http_service::HttpService;
use crate::core::upstream_proxy::{UpstreamProxy, select_first};
use crate::proxy::local_listener::{LiveProxySocketHandle, ProxyWsEvent, find_live_websocket};
use crate::repeater::http_engine::{CancelToken, dial_via_upstream_for_ws};
use crate::repeater::web_socket_tab::{FrameState, web_socket_uri};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use sha1::{Digest, Sha1};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, pki_types::ServerName},
};

/// Maximum reassembled WebSocket message size (16 MiB, matching `MAX_MESSAGE`).
pub const MAX_WS_MESSAGE: usize = 16 << 20;
/// Bounded command queue capacity preventing unbounded memory growth under burst sends.
const COMMAND_QUEUE_CAP: usize = 256;
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

static NEXT_DIRECT_ID: AtomicU64 = AtomicU64::new(1000);

/// Send direction for a WebSocket Repeater tab.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WsDirection {
    #[default]
    ToServer,
    ToClient,
}

impl WsDirection {
    pub fn label(self) -> &'static str {
        match self {
            Self::ToServer => "To server",
            Self::ToClient => "To client",
        }
    }
}

/// Configuration for opening a direct RFC 6455 WebSocket connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WsClientConfig {
    pub url: String,
    pub extra_headers: Vec<(String, String)>,
    pub subprotocols: String,
}

/// Event delivered asynchronously from a live WebSocket session to the UI/caller.
#[derive(Clone, Debug)]
pub enum WsEvent {
    Connected {
        connection_id: u64,
        url: String,
        can_send_to_client: bool,
    },
    Frame(FrameState),
    Closed(String),
    Error(String),
}

enum SessionCommand {
    Send {
        direction: WsDirection,
        opcode: u8,
        payload: Vec<u8>,
    },
    Close,
}

/// Active WebSocket Repeater session — either a direct `ws://`/`wss://` connection
/// or attached to a live proxied WebSocket relay.
#[derive(Clone)]
pub struct WsSession {
    tx: mpsc::Sender<SessionCommand>,
    connected: Arc<AtomicBool>,
    disconnected: Arc<AtomicBool>,
    connection_id: Arc<AtomicU64>,
    can_send_to_client: bool,
}

impl WsSession {
    /// Opens a direct RFC 6455 `ws://` or `wss://` connection in the background.
    pub fn connect_direct(
        config: WsClientConfig,
        on_event: Arc<dyn Fn(WsEvent) + Send + Sync>,
    ) -> Result<Self, String> {
        Self::connect_direct_with_proxy(config, Vec::new(), on_event)
    }

    /// Opens a direct RFC 6455 `ws://` or `wss://` connection, honoring `upstream_proxies`.
    pub fn connect_direct_with_proxy(
        config: WsClientConfig,
        upstream_proxies: Vec<UpstreamProxy>,
        on_event: Arc<dyn Fn(WsEvent) + Send + Sync>,
    ) -> Result<Self, String> {
        let uri = web_socket_uri(&config.url)
            .ok_or_else(|| "Enter a valid ws:// or wss:// URL.".to_owned())?;
        let (tx, rx) = mpsc::channel(COMMAND_QUEUE_CAP);
        let connected = Arc::new(AtomicBool::new(false));
        let disconnected = Arc::new(AtomicBool::new(false));
        let conn_id_num = NEXT_DIRECT_ID.fetch_add(1, Ordering::Relaxed) + 1;
        let connection_id = Arc::new(AtomicU64::new(conn_id_num));

        let connected_bg = Arc::clone(&connected);
        let disconnected_bg = Arc::clone(&disconnected);
        let fut = run_direct_client(
            uri,
            config,
            upstream_proxies,
            conn_id_num,
            connected_bg,
            disconnected_bg,
            rx,
            on_event,
        );
        spawn_async(fut);

        Ok(Self {
            tx,
            connected,
            disconnected,
            connection_id,
            can_send_to_client: false,
        })
    }

    /// Attaches to a live proxied WebSocket connection by ID, mirroring live relay frames
    /// and allowing `To server` and `To client` injection without closing the peer's connection.
    pub fn attach_proxy(
        conn_id: u64,
        on_event: Arc<dyn Fn(WsEvent) + Send + Sync>,
    ) -> Result<Self, String> {
        let handle = find_live_websocket(conn_id)
            .ok_or_else(|| format!("WebSocket connection #{conn_id} was not found."))?;
        if !handle.is_connected() {
            return Err(format!(
                "WebSocket connection #{conn_id} is already closed."
            ));
        }
        let (tx, rx) = mpsc::channel(COMMAND_QUEUE_CAP);
        let connected = Arc::new(AtomicBool::new(true));
        let disconnected = Arc::new(AtomicBool::new(false));
        let connection_id = Arc::new(AtomicU64::new(conn_id));

        let connected_bg = Arc::clone(&connected);
        let disconnected_bg = Arc::clone(&disconnected);
        let fut = run_proxy_attach(handle, connected_bg, disconnected_bg, rx, on_event);
        spawn_async(fut);

        Ok(Self {
            tx,
            connected,
            disconnected,
            connection_id,
            can_send_to_client: true,
        })
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    pub fn connection_id(&self) -> u64 {
        self.connection_id.load(Ordering::Relaxed)
    }

    pub fn can_send_to_client(&self) -> bool {
        self.can_send_to_client
    }

    pub fn send_frame(
        &self,
        direction: WsDirection,
        opcode: u8,
        payload: Vec<u8>,
    ) -> Result<(), String> {
        if direction == WsDirection::ToClient && !self.can_send_to_client {
            return Err(
                "Sending to client requires attaching to a live proxied WebSocket.".to_owned(),
            );
        }
        self.tx
            .try_send(SessionCommand::Send {
                direction,
                opcode,
                payload,
            })
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => {
                    "WebSocket send queue is full; wait for pending frames to flush.".to_owned()
                }
                mpsc::error::TrySendError::Closed(_) => {
                    "WebSocket session is not connected.".to_owned()
                }
            })
    }

    pub fn disconnect(&self) {
        self.disconnected.store(true, Ordering::Release);
        self.connected.store(false, Ordering::Release);
        // ignore: session task may already be closed
        let _ = self.tx.try_send(SessionCommand::Close);
    }
}

/// Parses `Name: Value` extra handshake headers (one per line), matching `WebSocketTab.parseHeaders`.
pub fn parse_extra_headers(raw: &str) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if !name.is_empty() && !is_restricted_handshake_header(name) {
                headers.push((name.to_owned(), value.to_owned()));
            }
        }
    }
    headers
}

/// Formats `(name, value)` extra headers for display/editing in the New/Clone WebSocket dialog.
pub fn format_extra_headers(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_restricted_handshake_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("sec-websocket-key")
        || name.eq_ignore_ascii_case("sec-websocket-version")
        || name.eq_ignore_ascii_case("sec-websocket-accept")
        || name.eq_ignore_ascii_case("sec-websocket-extensions")
        || name.eq_ignore_ascii_case("content-length")
}

fn spawn_async<F>(fut: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(fut);
    } else {
        std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(fut);
            }
        });
    }
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

async fn run_proxy_attach(
    handle: LiveProxySocketHandle,
    connected: Arc<AtomicBool>,
    disconnected: Arc<AtomicBool>,
    mut cmd_rx: mpsc::Receiver<SessionCommand>,
    on_event: Arc<dyn Fn(WsEvent) + Send + Sync>,
) {
    let conn_id = handle.info.id;
    let mut sub = handle.subscribe();
    if disconnected.load(Ordering::Acquire) {
        return;
    }
    // The listener may have stopped between attachment and subscription.
    if !handle.is_connected() {
        connected.store(false, Ordering::Release);
        on_event(WsEvent::Closed("Proxy WebSocket closed".to_owned()));
        return;
    }
    on_event(WsEvent::Connected {
        connection_id: conn_id,
        url: handle.info.url.clone(),
        can_send_to_client: true,
    });
    loop {
        tokio::select! {
            biased;
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SessionCommand::Send { direction, opcode, payload }) => {
                        if disconnected.load(Ordering::Acquire) {
                            return;
                        }
                        let res = match direction {
                            WsDirection::ToServer => handle.send_to_server(opcode, payload),
                            WsDirection::ToClient => handle.send_to_client(opcode, payload),
                        };
                        if let Err(err) = res && !disconnected.load(Ordering::Acquire) {
                            on_event(WsEvent::Error(err));
                        }
                    }
                    Some(SessionCommand::Close) | None => {
                        connected.store(false, Ordering::Release);
                        on_event(WsEvent::Closed("Detached from proxy WebSocket".to_owned()));
                        return;
                    }
                }
            }
            ev = sub.recv() => {
                if disconnected.load(Ordering::Acquire) {
                    return;
                }
                match ev {
                    Ok(ProxyWsEvent::Frame(f)) => {
                        on_event(WsEvent::Frame(FrameState {
                            direction: if f.outgoing { "→" } else { "←" }.to_owned(),
                            opcode: i32::from(f.opcode),
                            time: f.time_ms,
                            payload: f.payload,
                            manually_generated: f.manual,
                            connection_id: f.connection_id.min(i32::MAX as u64) as i32,
                        }));
                    }
                    Ok(ProxyWsEvent::Closed) | Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        connected.store(false, Ordering::Release);
                        on_event(WsEvent::Closed("Proxy WebSocket closed".to_owned()));
                        return;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        on_event(WsEvent::Error(format!(
                            "Dropped {skipped} proxied WebSocket frame(s) because the consumer lagged."
                        )));
                    }
                }
            }
        }
    }
}

trait WsStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> WsStream for T {}

async fn open_direct_stream(
    uri: &url::Url,
    upstream_proxies: &[UpstreamProxy],
    disconnected: &Arc<AtomicBool>,
) -> Result<Box<dyn WsStream>, String> {
    if disconnected.load(Ordering::Acquire) {
        return Err("Disconnected".to_owned());
    }
    let secure = uri.scheme() == "wss";
    let host = uri
        .host_str()
        .ok_or_else(|| "Missing WebSocket host".to_owned())?;
    let port = uri
        .port_or_known_default()
        .unwrap_or(if secure { 443 } else { 80 });
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    let service = HttpService::new(clean_host, port, secure);
    let proxy = select_first(upstream_proxies, &service).cloned();
    let tcp = if let Some(proxy) = proxy {
        let cancel = CancelToken::new();
        let raw = tokio::task::spawn_blocking(move || {
            dial_via_upstream_for_ws(
                &service,
                &proxy,
                Duration::from_secs(15),
                Duration::from_secs(15),
                &cancel,
            )
        })
        .await
        .map_err(|e| format!("Upstream dial task failed: {e}"))??;
        raw.set_nonblocking(true)
            .map_err(|e| format!("Failed to configure nonblocking upstream socket: {e}"))?;
        TcpStream::from_std(raw).map_err(|e| format!("Failed to adopt upstream socket: {e}"))?
    } else {
        let addr = if clean_host.contains(':') {
            format!("[{clean_host}]:{port}")
        } else {
            format!("{clean_host}:{port}")
        };
        tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("Timed out connecting to {addr}"))?
            .map_err(|e| format!("Failed to connect to {addr}: {e}"))?
    };
    let _ = tcp.set_nodelay(true); // ignore: best-effort TCP_NODELAY
    if disconnected.load(Ordering::Acquire) {
        return Err("Disconnected".to_owned());
    }
    if !secure {
        return Ok(Box::new(tcp));
    }
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PermissiveTlsVerifier))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_name = if let Ok(ip) = clean_host.parse::<std::net::IpAddr>() {
        ServerName::from(ip)
    } else {
        ServerName::try_from(clean_host.to_owned())
            .map_err(|e| format!("Invalid TLS server name: {e}"))?
    };
    let connector = TlsConnector::from(Arc::new(cfg));
    let tls = tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "TLS handshake timed out".to_owned())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    Ok(Box::new(tls))
}

fn generate_ws_key() -> Result<(String, String), String> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|e| format!("System CSPRNG failed for WebSocket key: {e}"))?;
    let key = BASE64.encode(nonce);
    let accept = BASE64.encode(
        Sha1::new()
            .chain_update(key.as_bytes())
            .chain_update(WS_GUID)
            .finalize(),
    );
    Ok((key, accept))
}

fn generate_mask_key() -> io::Result<[u8; 4]> {
    let mut key = [0u8; 4];
    getrandom::fill(&mut key)
        .map_err(|e| io::Error::other(format!("System CSPRNG failed for mask key: {e}")))?;
    Ok(key)
}

fn xor_mask(data: &mut [u8], key: [u8; 4]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i & 3];
    }
}

async fn write_client_frame(
    write: &mut (impl AsyncWrite + Unpin),
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let len = payload.len() as u64;
    let mut header = Vec::with_capacity(14);
    header.push(0x80 | (opcode & 0x0f));
    if len < 126 {
        header.push(0x80 | (len as u8));
    } else if len <= u16::MAX as u64 {
        header.push(0x80 | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(0x80 | 127);
        header.extend_from_slice(&len.to_be_bytes());
    }
    let mask = generate_mask_key()?;
    header.extend_from_slice(&mask);
    write.write_all(&header).await?;
    let mut masked = payload.to_vec();
    xor_mask(&mut masked, mask);
    write.write_all(&masked).await?;
    write.flush().await
}

struct BufferedReader<R> {
    prefix: Vec<u8>,
    offset: usize,
    inner: R,
}

impl<R: AsyncRead + Unpin> BufferedReader<R> {
    fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }

    async fn read_u8(&mut self) -> io::Result<u8> {
        if self.offset < self.prefix.len() {
            let b = self.prefix[self.offset];
            self.offset += 1;
            return Ok(b);
        }
        self.inner.read_u8().await
    }

    async fn read_exact(&mut self, mut buf: &mut [u8]) -> io::Result<()> {
        if self.offset < self.prefix.len() {
            let avail = self.prefix.len() - self.offset;
            let take = avail.min(buf.len());
            buf[..take].copy_from_slice(&self.prefix[self.offset..self.offset + take]);
            self.offset += take;
            buf = &mut buf[take..];
        }
        if !buf.is_empty() {
            self.inner.read_exact(buf).await?;
        }
        Ok(())
    }
}

async fn perform_handshake(
    stream: &mut Box<dyn WsStream>,
    uri: &url::Url,
    config: &WsClientConfig,
) -> Result<Vec<u8>, String> {
    let secure = uri.scheme() == "wss";
    let host = uri
        .host_str()
        .ok_or_else(|| "Missing WebSocket host".to_owned())?;
    let default_port = if secure { 443 } else { 80 };
    let port = uri.port().unwrap_or(default_port);
    let host_hdr = if port == default_port {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let mut path = uri.path().to_owned();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(q) = uri.query() {
        path.push('?');
        path.push_str(q);
    }
    let (key, expected_accept) = generate_ws_key()?;
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    let sub = config.subprotocols.trim();
    if !sub.is_empty() {
        req.push_str(&format!("Sec-WebSocket-Protocol: {sub}\r\n"));
    }
    for (name, value) in &config.extra_headers {
        let name = name.trim();
        let value = value.trim();
        if !name.is_empty()
            && !is_restricted_handshake_header(name)
            && !name.contains(['\r', '\n'])
            && !value.contains(['\r', '\n'])
        {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("Handshake write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("Handshake flush failed: {e}"))?;

    let mut head = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if head.len() > 65_536 {
            return Err("WebSocket handshake response headers exceed 64 KiB".to_owned());
        }
        let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut chunk))
            .await
            .map_err(|_| "WebSocket handshake response timed out".to_owned())?
            .map_err(|e| format!("Handshake read failed: {e}"))?;
        if n == 0 {
            return Err("Server closed connection during WebSocket handshake".to_owned());
        }
        head.extend_from_slice(&chunk[..n]);
    };

    let head_str = String::from_utf8_lossy(&head[..header_end]);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 101 {
        return Err(format!("WebSocket upgrade rejected ({status_line})"));
    }
    let mut got_accept = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("sec-websocket-accept") {
                got_accept = Some(val.trim().to_owned());
            }
        }
    }
    if got_accept.as_deref() != Some(expected_accept.as_str()) {
        return Err("Server returned an invalid Sec-WebSocket-Accept header".to_owned());
    }
    Ok(head[header_end..].to_vec())
}

#[allow(clippy::too_many_arguments)]
async fn run_direct_client(
    uri: url::Url,
    config: WsClientConfig,
    upstream_proxies: Vec<UpstreamProxy>,
    conn_id: u64,
    connected: Arc<AtomicBool>,
    disconnected: Arc<AtomicBool>,
    mut cmd_rx: mpsc::Receiver<SessionCommand>,
    on_event: Arc<dyn Fn(WsEvent) + Send + Sync>,
) {
    let mut stream = match open_direct_stream(&uri, &upstream_proxies, &disconnected).await {
        Ok(s) => s,
        Err(err) => {
            if !disconnected.load(Ordering::Acquire) {
                on_event(WsEvent::Error(err));
            }
            return;
        }
    };
    if disconnected.load(Ordering::Acquire) {
        let _ = stream.shutdown().await;
        return;
    }
    let leftover = match perform_handshake(&mut stream, &uri, &config).await {
        Ok(buf) => buf,
        Err(err) => {
            if !disconnected.load(Ordering::Acquire) {
                on_event(WsEvent::Error(err));
            }
            return;
        }
    };
    if disconnected.load(Ordering::Acquire) {
        let _ = stream.shutdown().await;
        return;
    }

    connected.store(true, Ordering::Release);
    on_event(WsEvent::Connected {
        connection_id: conn_id,
        url: uri.to_string(),
        can_send_to_client: false,
    });

    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufferedReader::new(leftover, read_half);
    let mut frag_opcode: Option<u8> = None;
    let mut frag_buf: Vec<u8> = Vec::new();
    let conn_i32 = conn_id.min(i32::MAX as u64) as i32;

    let close_reason = loop {
        let first_byte = tokio::select! {
            biased;
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(SessionCommand::Send { opcode, payload, .. }) => {
                        if disconnected.load(Ordering::Acquire) {
                            break "Disconnected".to_owned();
                        }
                        let op = opcode & 0x0f;
                        if let Err(err) = write_client_frame(&mut write_half, op, &payload).await {
                            break format!("Send failed: {err}");
                        }
                        if !disconnected.load(Ordering::Acquire) {
                            on_event(WsEvent::Frame(FrameState {
                                direction: "→".to_owned(),
                                opcode: i32::from(op),
                                time: now_millis(),
                                payload,
                                manually_generated: true,
                                connection_id: conn_i32,
                            }));
                        }
                        continue;
                    }
                    Some(SessionCommand::Close) | None => {
                        let _ = write_client_frame(&mut write_half, 8, &1000u16.to_be_bytes()).await;
                        let _ = write_half.shutdown().await;
                        break "Disconnected".to_owned();
                    }
                }
            }
            byte = reader.read_u8() => {
                match byte {
                    Ok(b) => b,
                    Err(_) => break "Connection closed by server".to_owned(),
                }
            }
        };

        if disconnected.load(Ordering::Acquire) {
            break "Disconnected".to_owned();
        }

        let second_byte = match reader.read_u8().await {
            Ok(b) => b,
            Err(_) => break "Connection closed mid-frame".to_owned(),
        };
        let fin = (first_byte & 0x80) != 0;
        let opcode = first_byte & 0x0f;
        let masked = (second_byte & 0x80) != 0;
        let len_code = second_byte & 0x7f;
        let payload_len: u64 = match len_code {
            126 => {
                let mut ext = [0u8; 2];
                if reader.read_exact(&mut ext).await.is_err() {
                    break "Connection closed reading length".to_owned();
                }
                u64::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                if reader.read_exact(&mut ext).await.is_err() {
                    break "Connection closed reading 64-bit length".to_owned();
                }
                u64::from_be_bytes(ext)
            }
            n => u64::from(n),
        };
        let mask_key = if masked {
            let mut m = [0u8; 4];
            if reader.read_exact(&mut m).await.is_err() {
                break "Connection closed reading mask".to_owned();
            }
            Some(m)
        } else {
            None
        };
        if payload_len > MAX_WS_MESSAGE as u64 {
            // ignore: best-effort close frame on oversized message
            let _ = write_client_frame(&mut write_half, 8, &1009u16.to_be_bytes()).await;
            break "Message exceeded 16 MiB limit (1009)".to_owned();
        }
        let Ok(payload_usize) = usize::try_from(payload_len) else {
            break "Message length exceeds platform address space".to_owned();
        };
        let mut payload = vec![0u8; payload_usize];
        if !payload.is_empty() && reader.read_exact(&mut payload).await.is_err() {
            break "Connection closed reading payload".to_owned();
        }
        if let Some(m) = mask_key {
            xor_mask(&mut payload, m);
        }

        match opcode {
            // Ping -> auto Pong
            9 => {
                let _ = write_client_frame(&mut write_half, 10, &payload).await;
                on_event(WsEvent::Frame(FrameState {
                    direction: "←".to_owned(),
                    opcode: 9,
                    time: now_millis(),
                    payload,
                    manually_generated: false,
                    connection_id: conn_i32,
                }));
            }
            // Pong
            10 => {
                on_event(WsEvent::Frame(FrameState {
                    direction: "←".to_owned(),
                    opcode: 10,
                    time: now_millis(),
                    payload,
                    manually_generated: false,
                    connection_id: conn_i32,
                }));
            }
            // Close
            8 => {
                let reason = if payload.len() >= 2 {
                    let code = u16::from_be_bytes([payload[0], payload[1]]);
                    let msg = String::from_utf8_lossy(&payload[2..]);
                    if msg.is_empty() {
                        format!("Closed ({code})")
                    } else {
                        format!("Closed ({code}: {msg})")
                    }
                } else {
                    "Closed by server".to_owned()
                };
                let _ = write_client_frame(&mut write_half, 8, &1000u16.to_be_bytes()).await;
                on_event(WsEvent::Frame(FrameState {
                    direction: "←".to_owned(),
                    opcode: 8,
                    time: now_millis(),
                    payload,
                    manually_generated: false,
                    connection_id: conn_i32,
                }));
                break reason;
            }
            // Text or Binary
            1 | 2 => {
                if fin {
                    frag_opcode = None;
                    frag_buf.clear();
                    on_event(WsEvent::Frame(FrameState {
                        direction: "←".to_owned(),
                        opcode: i32::from(opcode),
                        time: now_millis(),
                        payload,
                        manually_generated: false,
                        connection_id: conn_i32,
                    }));
                } else {
                    frag_opcode = Some(opcode);
                    frag_buf = payload;
                }
            }
            // Continuation
            0 => {
                if let Some(op) = frag_opcode {
                    if frag_buf.len().saturating_add(payload.len()) > MAX_WS_MESSAGE {
                        let _ =
                            write_client_frame(&mut write_half, 8, &1009u16.to_be_bytes()).await;
                        break "Fragmented message exceeded 16 MiB limit (1009)".to_owned();
                    }
                    frag_buf.extend_from_slice(&payload);
                    if fin {
                        let full = std::mem::take(&mut frag_buf);
                        frag_opcode = None;
                        on_event(WsEvent::Frame(FrameState {
                            direction: "←".to_owned(),
                            opcode: i32::from(op),
                            time: now_millis(),
                            payload: full,
                            manually_generated: false,
                            connection_id: conn_i32,
                        }));
                    }
                }
            }
            other => {
                on_event(WsEvent::Frame(FrameState {
                    direction: "←".to_owned(),
                    opcode: i32::from(other),
                    time: now_millis(),
                    payload,
                    manually_generated: false,
                    connection_id: conn_i32,
                }));
            }
        }
    };

    connected.store(false, Ordering::Release);
    on_event(WsEvent::Closed(close_reason));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    async fn accept_ws_handshake(stream: &mut TcpStream) {
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut buf).await.expect("read hs");
            req.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8_lossy(&req);
        let key = text
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_owned())
            })
            .expect("key header");
        let accept = BASE64.encode(
            Sha1::new()
                .chain_update(key.as_bytes())
                .chain_update(WS_GUID)
                .finalize(),
        );
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).await.expect("write 101");
    }

    async fn read_masked_client_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
        let b0 = stream.read_u8().await.expect("b0");
        let b1 = stream.read_u8().await.expect("b1");
        assert!(b1 & 0x80 != 0, "client frames must be masked");
        let len = (b1 & 0x7f) as usize;
        let mut mask = [0u8; 4];
        stream.read_exact(&mut mask).await.expect("mask");
        let mut data = vec![0u8; len];
        stream.read_exact(&mut data).await.expect("payload");
        xor_mask(&mut data, mask);
        (b0 & 0x0f, data)
    }

    #[tokio::test]
    async fn direct_ws_client_roundtrip_fragments_and_auto_pong() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.expect("accept");
            accept_ws_handshake(&mut s).await;
            // Read client text frame
            let (op, data) = read_masked_client_frame(&mut s).await;
            assert_eq!(op, 1);
            assert_eq!(data, b"hello-ws");
            // Send a server Ping (opcode 9)
            s.write_all(&[0x89, 0x04, b'p', b'i', b'n', b'g'])
                .await
                .expect("write ping");
            let (pong_op, pong_data) = read_masked_client_frame(&mut s).await;
            assert_eq!(pong_op, 10);
            assert_eq!(pong_data, b"ping");
            // Send a 2-fragment text message: "hel" + "lo!"
            s.write_all(&[0x01, 0x03, b'h', b'e', b'l'])
                .await
                .expect("frag 1");
            s.write_all(&[0x80, 0x03, b'l', b'o', b'!'])
                .await
                .expect("frag 2");
            // Wait for close frame from client
            let (close_op, _) = read_masked_client_frame(&mut s).await;
            assert_eq!(close_op, 8);
        });

        let events: Arc<Mutex<Vec<WsEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let session = WsSession::connect_direct(
            WsClientConfig {
                url: format!("ws://127.0.0.1:{port}/chat"),
                extra_headers: parse_extra_headers("X-Test: 1\nCookie: a=b"),
                subprotocols: "chat".to_owned(),
            },
            Arc::new(move |ev| {
                if let Ok(mut g) = events_cb.lock() {
                    g.push(ev);
                }
            }),
        )
        .expect("connect");

        // Wait until connected
        for _ in 0..40 {
            if session.is_connected() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(session.is_connected());

        session
            .send_frame(WsDirection::ToServer, 1, b"hello-ws".to_vec())
            .expect("send");

        // Wait for reassembled "hello!"
        for _ in 0..40 {
            let got = events.lock().expect("lock").iter().any(
                |e| matches!(e, WsEvent::Frame(f) if f.direction == "←" && f.payload == b"hello!"),
            );
            if got {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        session.disconnect();
        srv.await.expect("server join");

        let list = events.lock().expect("lock");
        assert!(list.iter().any(|e| matches!(e, WsEvent::Connected { .. })));
        assert!(
            list.iter()
                .any(|e| matches!(e, WsEvent::Frame(f) if f.direction == "→" && f.payload == b"hello-ws" && f.manually_generated))
        );
        assert!(list.iter().any(
            |e| matches!(e, WsEvent::Frame(f) if f.direction == "←" && f.payload == b"hello!")
        ));
    }
}
