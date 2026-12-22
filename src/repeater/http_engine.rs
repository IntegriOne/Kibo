//! Live HTTP/1.1 & HTTP/2 Repeater runtime engine, keep-alive pool, redirect follower,
//! upstream proxy dialer, cancellation handle, group-send runners, and history export
//! (migrated from `RepeaterTool`, `GroupSend`, `HttpClient`, `Http2Client`).

use crate::core::{
    PermissiveTlsVerifier,
    bytes::bytes as latin1_bytes,
    http_client::{self, Limits, ReadOptions, read_response},
    http_message::HttpMessage,
    http_mode::HttpMode,
    http_service::HttpService,
    network_config::NetworkConfig,
    scope::Scope,
    upstream_proxy::{ProxyType, UpstreamProxy, select_first},
};
use crate::proxy::memory_guard;
use crate::race::{
    h2::h2_race::{self, TcpWire, Wire},
    hold::RequestWriter,
    outcome::CapturedResult,
    race_request::{HttpMode as RaceHttpMode, RaceSendOptions},
    sender::Sender,
    single_packet_h2::{H2WireOpener, SinglePacketH2},
};
use crate::repeater::{
    group_send::{GroupSend, GroupTabSink, PreparedTab},
    settings::{FollowRedirects, RepeaterSettings},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use indexmap::IndexMap;
use std::{
    io::{self, Read, Write},
    net::{IpAddr, Shutdown, TcpStream, ToSocketAddrs},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio_rustls::rustls::{ClientConfig, ClientConnection, StreamOwned, pki_types::ServerName};

/// Maximum redirects followed for a single Repeater send.
pub const MAX_REDIRECTS: usize = 10;
/// Maximum response bytes retained per Repeater exchange (up to 10 GiB, RAM-budget aware).
pub const MAX_RESPONSE_BYTES: u64 = memory_guard::MAX_BODY_LIMIT;
/// Maximum decompressed response bytes (64 MiB).
pub const MAX_UNPACK_BYTES: usize = 64 << 20;
/// Default connect timeout (ms).
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 15_000;
/// Default read timeout (ms).
pub const DEFAULT_READ_TIMEOUT_MS: u64 = 60_000;
/// Maximum pooled hosts and idle TTL for keep-alive HTTP/1.1 connections.
const MAX_POOLED_HOSTS: usize = 512;
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Exact legacy separator for `"Save entire history"`.
pub const HISTORY_SEPARATOR: &str = "\n\n======================================================\n";

/// Cooperative + immediate multi-socket-shutdown cancellation token for in-flight
/// Repeater requests and parallel group sends.
#[derive(Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
    active_sockets: Arc<Mutex<Vec<(u64, TcpStream)>>>,
    next_socket_id: Arc<AtomicU64>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(crate) fn cancelled_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    /// Cancels the operation and shuts down every registered active TCP socket immediately.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let sockets = self
            .active_sockets
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();
        for (_, stream) in sockets {
            // ignore: socket may already be closed by peer
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    fn bind_socket(&self, stream: &TcpStream) -> Option<u64> {
        let cloned = stream.try_clone().ok()?;
        let id = self.next_socket_id.fetch_add(1, Ordering::Relaxed) + 1;
        if let Ok(mut guard) = self.active_sockets.lock() {
            guard.push((id, cloned));
        }
        if self.is_cancelled() {
            // ignore: immediate shutdown after cancel race
            let _ = stream.shutdown(Shutdown::Both);
        }
        Some(id)
    }

    fn clear_socket(&self, id: Option<u64>) {
        if let Some(target) = id
            && let Ok(mut guard) = self.active_sockets.lock()
        {
            guard.retain(|(entry_id, _)| *entry_id != target);
        }
    }
}

/// Prepared request parameters ready for network dispatch.
#[derive(Clone)]
pub struct PreparedRequest {
    pub service: HttpService,
    pub request: HttpMessage,
    pub settings: RepeaterSettings,
    pub http_mode: HttpMode,
    pub override_sni: bool,
    pub scope: Option<Arc<Scope>>,
    pub upstream_proxies: Vec<UpstreamProxy>,
    pub connect_timeout_ms: u64,
    pub read_timeout_ms: u64,
}

/// Result of a live Repeater HTTP exchange.
/// Explicit TLS & transport summary exposed for Repeater exchanges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsPeerSummary {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub used_http2: bool,
}

#[derive(Clone, Debug)]
pub struct RepeaterResponse {
    pub response: HttpMessage,
    pub final_service: HttpService,
    pub final_request: HttpMessage,
    pub used_http2: bool,
    pub redirects_followed: usize,
    pub remote_ip: String,
    pub elapsed_ms: u64,
    pub first_byte_ms: i64,
    pub note: String,
}

impl RepeaterResponse {
    /// Summarize transport protocol and peer endpoint for this exchange.
    pub fn tls_summary(&self) -> TlsPeerSummary {
        TlsPeerSummary {
            tls: self.final_service.is_secure(),
            host: self.final_service.host().to_owned(),
            port: self.final_service.port(),
            used_http2: self.used_http2,
        }
    }
}

/// One saved exchange in a Repeater tab's back/forward history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepeaterSnapshot {
    pub service_url: String,
    pub request: String,
    pub request_encoding: crate::core::bytes::PayloadEncoding,
    pub response: String,
    pub response_encoding: crate::core::bytes::PayloadEncoding,
    pub status: String,
    pub size_timing: String,
    pub used_http2: bool,
    pub summary: String,
}

impl RepeaterSnapshot {
    pub fn from_exchange(
        service: &HttpService,
        request: &str,
        response: &str,
        status: String,
        size_timing: String,
        used_http2: bool,
    ) -> Self {
        let summary = request_summary(request);
        Self {
            service_url: service.url(),
            request: request.to_owned(),
            request_encoding: Default::default(),
            response: response.to_owned(),
            response_encoding: Default::default(),
            status,
            size_timing,
            used_http2,
            summary,
        }
    }
}

/// Short `"METHOD /path"` label used in the Repeater history Back/Forward dropdowns.
pub fn request_summary(raw: &str) -> String {
    let first = raw.lines().next().unwrap_or("").trim();
    let mut parts = first.split_whitespace();
    match (parts.next(), parts.next()) {
        (Some(m), Some(p)) => {
            let line = format!("{m} {p}");
            if line.chars().count() > 64 {
                format!("{}…", line.chars().take(63).collect::<String>())
            } else {
                line
            }
        }
        _ if !first.is_empty() => first.chars().take(64).collect(),
        _ => "(empty request)".to_owned(),
    }
}

/// Formats bytes and timing matching `RepeaterTool.formatSizeAndTiming`.
pub fn format_size_and_timing(bytes: usize, elapsed_ms: u64) -> String {
    format!(
        "{} bytes | {} millis",
        format_with_commas(bytes),
        elapsed_ms
    )
}

fn format_with_commas(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().enumerate() {
        let rem = s.len() - idx;
        if idx > 0 && rem % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Export a tab's full send history using the original separator (`RepeaterTool.saveHistory`).
pub fn write_history(path: &Path, snapshots: &[RepeaterSnapshot]) -> crate::Result<()> {
    let mut out = Vec::new();
    for (i, item) in snapshots.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(HISTORY_SEPARATOR.as_bytes());
        }
        out.extend_from_slice(&item.request_encoding.bytes(&item.request));
        if !item.response.is_empty() {
            out.extend_from_slice(b"\r\n\r\n");
            out.extend_from_slice(&item.response_encoding.bytes(&item.response));
        }
    }
    crate::core::save_local(path, &out)
}

/// Normalises HTTP/1 header line endings (`\r`, `\n`, `\r\n` -> `\r\n`) while preserving raw body bytes.
pub fn normalise_http1_head_crlf(raw: &[u8]) -> Vec<u8> {
    let (head, body, had_sep) = split_head_body_any(raw);
    let mut out = Vec::with_capacity(raw.len() + 32);
    let mut i = 0;
    while i < head.len() {
        match head[i] {
            b'\r' => {
                out.extend_from_slice(b"\r\n");
                if i + 1 < head.len() && head[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'\n' => {
                out.extend_from_slice(b"\r\n");
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    if had_sep {
        out.extend_from_slice(b"\r\n\r\n");
        out.extend_from_slice(body);
    } else if !out.ends_with(b"\r\n\r\n") {
        if out.ends_with(b"\r\n") {
            out.extend_from_slice(b"\r\n");
        } else {
            out.extend_from_slice(b"\r\n\r\n");
        }
    }
    out
}

fn split_head_body_any(raw: &[u8]) -> (&[u8], &[u8], bool) {
    for i in 0..raw.len() {
        if raw[i..].starts_with(b"\r\n\r\n") {
            return (&raw[..i], &raw[i + 4..], true);
        }
        if raw[i..].starts_with(b"\n\n") {
            return (&raw[..i], &raw[i + 2..], true);
        }
        if raw[i..].starts_with(b"\r\r") {
            return (&raw[..i], &raw[i + 2..], true);
        }
    }
    (raw, &[], false)
}

/// Prepare a Repeater request applying line-ending normalisation, Content-Length updates,
/// and ALPN override resolution (matching `RepeaterTab.prepare`).
#[allow(clippy::too_many_arguments)]
pub fn prepare_request(
    raw: &[u8],
    service: HttpService,
    mode: HttpMode,
    override_sni: bool,
    settings: RepeaterSettings,
    scope: Option<Arc<Scope>>,
    upstream_proxies: Vec<UpstreamProxy>,
) -> PreparedRequest {
    let effective_mode = if settings.alpn_override && mode == HttpMode::Http2 {
        HttpMode::Http2IgnoreAlpn
    } else {
        mode
    };
    let wire_bytes = if settings.normalise_line_endings && effective_mode == HttpMode::Http1 {
        normalise_http1_head_crlf(raw)
    } else {
        raw.to_vec()
    };
    let mut message = HttpMessage::new(wire_bytes);
    if settings.update_content_length
        && !message.has_header("Transfer-Encoding")
        && (!message.body().is_empty() || message.has_header("Content-Length"))
    {
        message.update_content_length();
    }
    PreparedRequest {
        service,
        request: message,
        settings,
        http_mode: effective_mode,
        override_sni,
        scope,
        upstream_proxies,
        connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
        read_timeout_ms: DEFAULT_READ_TIMEOUT_MS,
    }
}

/// Extract SNI hostname from `Host` header when `override_sni` is enabled.
fn resolve_sni_host(service: &HttpService, request: &HttpMessage, override_sni: bool) -> String {
    if override_sni {
        if let Some(host_hdr) = request.header("Host") {
            let trimmed = host_hdr.trim();
            if let Some(bracketed) = trimmed.strip_prefix('[') {
                if let Some((ip, _)) = bracketed.split_once(']') {
                    if !ip.is_empty() {
                        return ip.to_owned();
                    }
                }
            } else if let Some((h, port)) = trimmed.rsplit_once(':') {
                if !h.is_empty() && port.trim().parse::<u16>().is_ok() {
                    return h.trim().to_owned();
                }
            }
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    service
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned()
}

enum PooledIo {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl PooledIo {
    fn tcp_ref(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Tls(tls) => &tls.sock,
        }
    }

    fn set_timeouts(&mut self, timeout: Duration) -> io::Result<()> {
        let s = self.tcp_ref();
        s.set_read_timeout(Some(timeout))?;
        s.set_write_timeout(Some(timeout))
    }

    fn remote_ip(&self) -> String {
        self.tcp_ref()
            .peer_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_default()
    }
}

impl Read for PooledIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for PooledIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(tls) => tls.flush(),
        }
    }
}

type PoolKey = (HttpService, String);

/// Reusable HTTP/1.1 connection pool for `h1_reuse` and `SequenceSingle`,
/// bounded by `MAX_POOLED_HOSTS` (FIFO eviction) and `POOL_IDLE_TIMEOUT`.
#[derive(Default)]
pub struct H1ConnectionPool {
    idle: Mutex<IndexMap<PoolKey, Vec<(PooledIo, Instant)>>>,
}

impl H1ConnectionPool {
    pub fn new() -> Self {
        Self::default()
    }

    fn take(&self, key: &PoolKey) -> Option<PooledIo> {
        let mut map = self.idle.lock().ok()?;
        let now = Instant::now();
        let bucket = map.get_mut(key)?;
        while let Some((io, parked_at)) = bucket.pop() {
            if now.saturating_duration_since(parked_at) < POOL_IDLE_TIMEOUT {
                return Some(io);
            }
        }
        None
    }

    fn put(&self, key: PoolKey, io: PooledIo) {
        if let Ok(mut map) = self.idle.lock() {
            let now = Instant::now();
            map.retain(|_, entries| {
                entries.retain(|(_, ts)| now.saturating_duration_since(*ts) < POOL_IDLE_TIMEOUT);
                !entries.is_empty()
            });
            if map.len() >= MAX_POOLED_HOSTS && !map.contains_key(&key) {
                let _ = map.shift_remove_index(0);
            }
            let bucket = map.entry(key).or_default();
            if bucket.len() < 4 {
                bucket.push((io, now));
            }
        }
    }

    pub fn clear(&self) {
        if let Ok(mut map) = self.idle.lock() {
            map.clear();
        }
    }
}

/// Reusable HTTP/2 session pool for `h2_reuse` and `SequenceSingle`,
/// bounded by `MAX_POOLED_HOSTS` (FIFO eviction) and `POOL_IDLE_TIMEOUT`.
#[derive(Default)]
pub struct H2ConnectionPool {
    idle: Mutex<IndexMap<PoolKey, (h2_race::H2Session, Instant)>>,
}

impl H2ConnectionPool {
    pub fn new() -> Self {
        Self::default()
    }

    fn take(&self, key: &PoolKey) -> Option<h2_race::H2Session> {
        let mut map = self.idle.lock().ok()?;
        let (session, parked_at) = map.shift_remove(key)?;
        if session.is_alive() && parked_at.elapsed() < POOL_IDLE_TIMEOUT {
            Some(session)
        } else {
            None
        }
    }

    fn put(&self, key: PoolKey, session: h2_race::H2Session) {
        if !session.is_alive() {
            return;
        }
        if let Ok(mut map) = self.idle.lock() {
            let now = Instant::now();
            map.retain(|_, (s, ts)| s.is_alive() && now.saturating_duration_since(*ts) < POOL_IDLE_TIMEOUT);
            if map.len() >= MAX_POOLED_HOSTS && !map.contains_key(&key) {
                let _ = map.shift_remove_index(0);
            }
            map.insert(key, (session, now));
        }
    }

    pub fn clear(&self) {
        if let Ok(mut map) = self.idle.lock() {
            map.clear();
        }
    }
}

pub(crate) fn dial_via_upstream_for_ws(
    service: &HttpService,
    proxy: &UpstreamProxy,
    connect_timeout: Duration,
    read_timeout: Duration,
    cancel: &CancelToken,
) -> Result<TcpStream, String> {
    dial_via_upstream(service, proxy, true, connect_timeout, read_timeout, cancel)
}

fn connect_tcp(
    host: &str,
    port: u16,
    connect_timeout: Duration,
    read_timeout: Duration,
    cancel: &CancelToken,
) -> Result<TcpStream, String> {
    if cancel.is_cancelled() {
        return Err("Cancelled".to_owned());
    }
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    let addr_str = if clean_host.contains(':') {
        format!("[{clean_host}]:{port}")
    } else {
        format!("{clean_host}:{port}")
    };
    let addr = addr_str
        .to_socket_addrs()
        .map_err(|err| format!("DNS resolution failed for {addr_str}: {err}"))?
        .next()
        .ok_or_else(|| format!("No address resolved for {addr_str}"))?;
    let stream = TcpStream::connect_timeout(&addr, connect_timeout)
        .map_err(|err| format!("Connect failed to {addr_str}: {err}"))?;
    let _ = stream.set_nodelay(true); // ignore: best-effort TCP_NODELAY
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|err| format!("Failed to set read timeout: {err}"))?;
    stream
        .set_write_timeout(Some(read_timeout))
        .map_err(|err| format!("Failed to set write timeout: {err}"))?;
    if cancel.is_cancelled() {
        return Err("Cancelled".to_owned());
    }
    Ok(stream)
}

fn dial_via_upstream(
    service: &HttpService,
    proxy: &UpstreamProxy,
    tunnel: bool,
    connect_timeout: Duration,
    read_timeout: Duration,
    cancel: &CancelToken,
) -> Result<TcpStream, String> {
    let mut stream = connect_tcp(
        &proxy.host,
        proxy.port,
        connect_timeout,
        read_timeout,
        cancel,
    )?;
    match proxy.kind {
        ProxyType::Http => {
            if !tunnel {
                return Ok(stream);
            }
            let host = service.host();
            let authority = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{}", service.port())
            } else {
                format!("{host}:{}", service.port())
            };
            let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
            if !proxy.user.is_empty() {
                let token = BASE64.encode(format!("{}:{}", proxy.user, proxy.pass).as_bytes());
                req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
            }
            req.push_str("\r\n");
            stream
                .write_all(req.as_bytes())
                .and_then(|()| stream.flush())
                .map_err(|e| format!("Upstream CONNECT write failed: {e}"))?;
            let mut head = Vec::with_capacity(256);
            let mut byte = [0u8; 1];
            while head.len() < 16_384 {
                let n = stream
                    .read(&mut byte)
                    .map_err(|e| format!("Upstream CONNECT read failed: {e}"))?;
                if n == 0 {
                    return Err("Upstream proxy closed connection during CONNECT".to_owned());
                }
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let status_line = String::from_utf8_lossy(&head);
            let first_line = status_line.lines().next().unwrap_or("");
            let code = first_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            if !(200..300).contains(&code) {
                return Err(format!("Upstream proxy CONNECT rejected: {first_line}"));
            }
            Ok(stream)
        }
        ProxyType::Socks => {
            let has_auth = !proxy.user.is_empty();
            let greeting: &[u8] = if has_auth {
                &[0x05, 0x02, 0x00, 0x02]
            } else {
                &[0x05, 0x01, 0x00]
            };
            stream
                .write_all(greeting)
                .map_err(|e| format!("SOCKS5 greeting failed: {e}"))?;
            let mut resp = [0u8; 2];
            stream
                .read_exact(&mut resp)
                .map_err(|e| format!("SOCKS5 greeting reply failed: {e}"))?;
            if resp[0] != 0x05 {
                return Err("Upstream proxy did not speak SOCKS5".to_owned());
            }
            if resp[1] == 0x02 {
                let u = proxy.user.as_bytes();
                let p = proxy.pass.as_bytes();
                if u.len() > 255 || p.len() > 255 {
                    return Err("SOCKS5 credentials exceed 255 bytes".to_owned());
                }
                let mut auth = Vec::with_capacity(3 + u.len() + p.len());
                auth.push(0x01);
                auth.push(u.len() as u8);
                auth.extend_from_slice(u);
                auth.push(p.len() as u8);
                auth.extend_from_slice(p);
                stream
                    .write_all(&auth)
                    .map_err(|e| format!("SOCKS5 auth write failed: {e}"))?;
                let mut auth_resp = [0u8; 2];
                stream
                    .read_exact(&mut auth_resp)
                    .map_err(|e| format!("SOCKS5 auth reply failed: {e}"))?;
                if auth_resp[1] != 0x00 {
                    return Err("SOCKS5 authentication failed".to_owned());
                }
            } else if resp[1] != 0x00 {
                return Err(format!("SOCKS5 auth method unsupported: {}", resp[1]));
            }

            let clean = service.host().trim_start_matches('[').trim_end_matches(']');
            let mut req = Vec::with_capacity(6 + clean.len());
            req.extend_from_slice(&[0x05, 0x01, 0x00]);
            if let Ok(v4) = clean.parse::<std::net::Ipv4Addr>() {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            } else if let Ok(v6) = clean.parse::<std::net::Ipv6Addr>() {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            } else {
                let host_bytes = clean.as_bytes();
                if host_bytes.len() > 255 {
                    return Err("Target host exceeds SOCKS5 domain limit".to_owned());
                }
                req.push(0x03);
                req.push(host_bytes.len() as u8);
                req.extend_from_slice(host_bytes);
            }
            req.extend_from_slice(&service.port().to_be_bytes());
            stream
                .write_all(&req)
                .map_err(|e| format!("SOCKS5 CONNECT write failed: {e}"))?;
            let mut reply_head = [0u8; 4];
            stream
                .read_exact(&mut reply_head)
                .map_err(|e| format!("SOCKS5 CONNECT reply failed: {e}"))?;
            if reply_head[1] != 0x00 {
                return Err(format!("SOCKS5 CONNECT rejected (code {})", reply_head[1]));
            }
            let skip = match reply_head[3] {
                0x01 => 4 + 2,
                0x04 => 16 + 2,
                0x03 => {
                    let mut len = [0u8; 1];
                    stream
                        .read_exact(&mut len)
                        .map_err(|e| format!("SOCKS5 reply domain len failed: {e}"))?;
                    usize::from(len[0]) + 2
                }
                other => return Err(format!("SOCKS5 unknown ATYP {other}")),
            };
            let mut discard = vec![0u8; skip];
            stream
                .read_exact(&mut discard)
                .map_err(|e| format!("SOCKS5 reply tail failed: {e}"))?;
            Ok(stream)
        }
    }
}

fn build_tls_client(
    stream: TcpStream,
    sni_host: &str,
    alpn: Vec<Vec<u8>>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PermissiveTlsVerifier))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    let clean = sni_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let server_name = if let Ok(ip) = clean.parse::<IpAddr>() {
        ServerName::from(ip)
    } else {
        ServerName::try_from(clean.to_owned())
            .map_err(|e| format!("Invalid TLS server name '{sni_host}': {e}"))?
    };
    let conn = ClientConnection::new(Arc::new(cfg), server_name)
        .map_err(|e| format!("TLS init failed: {e}"))?;
    let mut tls = StreamOwned::new(conn, stream);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
    }
    Ok(tls)
}

struct OwnedRustlsWire {
    tls: StreamOwned<ClientConnection, TcpStream>,
    remote: String,
}

impl Wire for OwnedRustlsWire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tls.read(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.tls.write_all(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tls.flush()
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.tls.sock.set_read_timeout(timeout)
    }

    fn remote_ip(&self) -> String {
        self.remote.clone()
    }

    fn close(&mut self) {
        self.tls.conn.send_close_notify();
        let _ = self.tls.flush();
        let _ = self.tls.sock.shutdown(Shutdown::Both);
    }
}

/// Rewrite origin-form request line into absolute-form for non-tunneled cleartext HTTP proxies.
fn rewrite_for_http_proxy(
    service: &HttpService,
    request: &HttpMessage,
    proxy: &UpstreamProxy,
) -> HttpMessage {
    let mut msg = request.clone();
    if !proxy.user.is_empty() && !msg.has_header("Proxy-Authorization") {
        let token = BASE64.encode(format!("{}:{}", proxy.user, proxy.pass).as_bytes());
        msg.set_header("Proxy-Authorization", &format!("Basic {token}"));
    }
    let raw = msg.raw();
    if let Some(eol) = raw.windows(2).position(|w| w == b"\r\n") {
        let first = String::from_utf8_lossy(&raw[..eol]);
        let mut parts = first.split_whitespace();
        if let (Some(method), Some(target), Some(ver)) = (parts.next(), parts.next(), parts.next())
        {
            if target.starts_with('/') {
                let abs = format!("{method} {}{target} {ver}", service.url());
                let mut rebuilt = Vec::with_capacity(abs.len() + raw.len());
                rebuilt.extend_from_slice(abs.as_bytes());
                rebuilt.extend_from_slice(&raw[eol..]);
                return HttpMessage::new(rebuilt);
            }
        }
    }
    msg
}

struct FramedRead {
    raw: Vec<u8>,
    first_byte_ms: i64,
    reusable: bool,
    note: String,
}

fn is_graceful_eof(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

/// Reads one HTTP/1.x response respecting framing (`Content-Length`, `Transfer-Encoding: chunked`,
/// status 1xx/204/304, `HEAD`, or streaming timeout) so keep-alive connections do not stall.
fn read_http1_framed(
    stream: &mut PooledIo,
    method: &str,
    started: Instant,
    read_timeout: Duration,
    stream_timeout_secs: u32,
    cancel: &CancelToken,
) -> Result<FramedRead, String> {
    let poll_slice = Duration::from_millis(100).min(read_timeout);
    // ignore: short poll slice keeps CancelToken responsive
    let _ = stream.tcp_ref().set_read_timeout(Some(poll_slice));
    let capture_limit = memory_guard::effective_body_capture_limit(MAX_RESPONSE_BYTES);
    let mut last_activity = Instant::now();
    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 8192];
    let mut first_byte_ms: i64 = -1;
    let mut header_scan = HeaderScanState::default();

    // 1. Read response headers (handling any leading 100/102/103 interim status blocks).
    let header_end = loop {
        if cancel.is_cancelled() {
            return Err("Cancelled".to_owned());
        }
        if let Some(pos) = header_scan.advance(&raw) {
            break pos;
        }
        match stream.read(&mut buf) {
            Ok(0) => {
                if cancel.is_cancelled() {
                    return Err("Cancelled".to_owned());
                }
                if raw.is_empty() {
                    return Err("Connection closed without a response".to_owned());
                }
                return Ok(FramedRead {
                    raw,
                    first_byte_ms,
                    reusable: false,
                    note: String::new(),
                });
            }
            Ok(n) => {
                last_activity = Instant::now();
                if first_byte_ms < 0 {
                    first_byte_ms = started.elapsed().as_millis().min(i64::MAX as u128) as i64;
                }
                let take = n.min(capture_limit.saturating_sub(raw.len()));
                raw.extend_from_slice(&buf[..take]);
                if raw.len() >= capture_limit {
                    memory_guard::append_truncation_marker(&mut raw, capture_limit as u64, None);
                    return Ok(FramedRead {
                        raw,
                        first_byte_ms,
                        reusable: false,
                        note: format!(
                            "Response truncated at {} limit.",
                            memory_guard::format_bytes(capture_limit as u64)
                        ),
                    });
                }
            }
            Err(err) => {
                if cancel.is_cancelled() {
                    return Err("Cancelled".to_owned());
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if is_graceful_eof(&err) && !raw.is_empty() {
                    return Ok(FramedRead {
                        raw,
                        first_byte_ms,
                        reusable: false,
                        note: String::new(),
                    });
                }
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) {
                    if last_activity.elapsed() < read_timeout {
                        continue;
                    }
                    if !raw.is_empty() {
                        return Ok(FramedRead {
                            raw,
                            first_byte_ms,
                            reusable: false,
                            note: "Timed out while reading headers.".to_owned(),
                        });
                    }
                    return Err("Read timed out".to_owned());
                }
                return Err(format!("Read failed: {err}"));
            }
        }
    };

    let head_msg = HttpMessage::new(raw[..header_end].to_vec());
    let status = head_msg.status_code();
    let conn_close = head_msg
        .header("Connection")
        .is_some_and(|v| v.to_ascii_lowercase().contains("close"));
    let is_http10 = head_msg.raw().starts_with(b"HTTP/1.0");
    let conn_keep = head_msg
        .header("Connection")
        .is_some_and(|v| v.to_ascii_lowercase().contains("keep-alive"));
    let can_keep = !conn_close && (!is_http10 || conn_keep);

    // No body for HEAD, 1xx, 204, 304.
    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        raw.truncate(header_end);
        return Ok(FramedRead {
            raw,
            first_byte_ms,
            reusable: can_keep,
            note: String::new(),
        });
    }

    let is_chunked = head_msg
        .header("Transfer-Encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let is_sse = head_msg
        .header("Content-Type")
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"));
    let content_length = if is_chunked {
        None
    } else {
        head_msg
            .header("Content-Length")
            .and_then(|v| v.trim().parse::<u64>().ok())
    };

    if let Some(cl) = content_length {
        let target_len = (header_end as u64)
            .saturating_add(cl)
            .min(capture_limit as u64) as usize;
        while raw.len() < target_len {
            if cancel.is_cancelled() {
                return Err("Cancelled".to_owned());
            }
            match stream.read(&mut buf) {
                Ok(0) => {
                    if cancel.is_cancelled() {
                        return Err("Cancelled".to_owned());
                    }
                    return Ok(FramedRead {
                        raw,
                        first_byte_ms,
                        reusable: false,
                        note: String::new(),
                    });
                }
                Ok(n) => {
                    last_activity = Instant::now();
                    let take = n.min(target_len.saturating_sub(raw.len()));
                    raw.extend_from_slice(&buf[..take]);
                }
                Err(err) => {
                    if cancel.is_cancelled() {
                        return Err("Cancelled".to_owned());
                    }
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if is_graceful_eof(&err) {
                        return Ok(FramedRead {
                            raw,
                            first_byte_ms,
                            reusable: false,
                            note: String::new(),
                        });
                    }
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) {
                        if last_activity.elapsed() < read_timeout {
                            continue;
                        }
                        return Ok(FramedRead {
                            raw,
                            first_byte_ms,
                            reusable: false,
                            note: "Response timed out before Content-Length completed.".to_owned(),
                        });
                    }
                    return Err(format!("Read failed: {err}"));
                }
            }
        }
        let full_len = (header_end as u64).saturating_add(cl);
        let truncated = full_len > capture_limit as u64;
        if truncated {
            memory_guard::append_truncation_marker(&mut raw, capture_limit as u64, Some(cl));
        }
        return Ok(FramedRead {
            raw,
            first_byte_ms,
            reusable: can_keep && !truncated,
            note: if truncated {
                format!(
                    "Response truncated at {} limit.",
                    memory_guard::format_bytes(capture_limit as u64)
                )
            } else {
                String::new()
            },
        });
    }

    if is_chunked {
        let idle_limit = if is_sse {
            (stream_timeout_secs > 0).then(|| Duration::from_secs(u64::from(stream_timeout_secs)))
        } else {
            Some(read_timeout)
        };
        let mut chunk_scan = ChunkScanState::default();
        loop {
            if let Some(complete_end) = chunk_scan.advance(&raw[header_end..]) {
                raw.truncate(header_end + complete_end);
                return Ok(FramedRead {
                    raw,
                    first_byte_ms,
                    reusable: can_keep,
                    note: String::new(),
                });
            }
            if cancel.is_cancelled() {
                return Err("Cancelled".to_owned());
            }
            if idle_limit.is_some_and(|lim| last_activity.elapsed() >= lim) {
                return Ok(FramedRead {
                    raw,
                    first_byte_ms,
                    reusable: false,
                    note: if is_sse {
                        format!("Closed streaming response after {stream_timeout_secs}s.")
                    } else {
                        "Chunked response timed out.".to_owned()
                    },
                });
            }
            match stream.read(&mut buf) {
                Ok(0) => {
                    if cancel.is_cancelled() {
                        return Err("Cancelled".to_owned());
                    }
                    return Ok(FramedRead {
                        raw,
                        first_byte_ms,
                        reusable: false,
                        note: String::new(),
                    });
                }
                Ok(n) => {
                    last_activity = Instant::now();
                    let take = n.min(capture_limit.saturating_sub(raw.len()));
                    raw.extend_from_slice(&buf[..take]);
                    if raw.len() >= capture_limit {
                        memory_guard::append_truncation_marker(&mut raw, capture_limit as u64, None);
                        return Ok(FramedRead {
                            raw,
                            first_byte_ms,
                            reusable: false,
                            note: format!(
                                "Response truncated at {} limit.",
                                memory_guard::format_bytes(capture_limit as u64)
                            ),
                        });
                    }
                }
                Err(err) => {
                    if cancel.is_cancelled() {
                        return Err("Cancelled".to_owned());
                    }
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if is_graceful_eof(&err) {
                        return Ok(FramedRead {
                            raw,
                            first_byte_ms,
                            reusable: false,
                            note: String::new(),
                        });
                    }
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) {
                        continue;
                    }
                    return Err(format!("Read failed: {err}"));
                }
            }
        }
    }

    // Close-delimited or streaming body without Content-Length: read until EOF or idle timeout.
    let idle_limit = if is_sse {
        (stream_timeout_secs > 0).then(|| Duration::from_secs(u64::from(stream_timeout_secs)))
    } else if stream_timeout_secs > 0 {
        Some(Duration::from_secs(u64::from(stream_timeout_secs)).min(read_timeout))
    } else {
        Some(read_timeout)
    };
    loop {
        if cancel.is_cancelled() {
            return Err("Cancelled".to_owned());
        }
        if idle_limit.is_some_and(|lim| last_activity.elapsed() >= lim) {
            return Ok(FramedRead {
                raw,
                first_byte_ms,
                reusable: false,
                note: if is_sse {
                    format!("Closed streaming response after {stream_timeout_secs}s.")
                } else {
                    String::new()
                },
            });
        }
        match stream.read(&mut buf) {
            Ok(0) => {
                if cancel.is_cancelled() {
                    return Err("Cancelled".to_owned());
                }
                break;
            }
            Ok(n) => {
                last_activity = Instant::now();
                let take = n.min(capture_limit.saturating_sub(raw.len()));
                raw.extend_from_slice(&buf[..take]);
                if raw.len() >= capture_limit {
                    memory_guard::append_truncation_marker(&mut raw, capture_limit as u64, None);
                    return Ok(FramedRead {
                        raw,
                        first_byte_ms,
                        reusable: false,
                        note: format!(
                            "Response truncated at {} limit.",
                            memory_guard::format_bytes(capture_limit as u64)
                        ),
                    });
                }
            }
            Err(err) => {
                if cancel.is_cancelled() {
                    return Err("Cancelled".to_owned());
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if is_graceful_eof(&err) {
                    break;
                }
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) {
                    continue;
                }
                return Err(format!("Read failed: {err}"));
            }
        }
    }
    Ok(FramedRead {
        raw,
        first_byte_ms,
        reusable: false,
        note: String::new(),
    })
}

/// Incremental `O(n)` scanner locating the end of the final (non-1xx) response head.
#[derive(Default)]
struct HeaderScanState {
    block_start: usize,
    scan_pos: usize,
}

impl HeaderScanState {
    fn advance(&mut self, buf: &[u8]) -> Option<usize> {
        loop {
            let search_start = self.scan_pos.saturating_sub(3).max(self.block_start);
            let Some(rel) = buf
                .get(search_start..)?
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
            else {
                self.scan_pos = buf.len();
                return None;
            };
            let end = search_start + rel + 4;
            let line_end = buf
                .get(self.block_start..end)
                .and_then(|s| s.windows(2).position(|w| w == b"\r\n"))
                .unwrap_or(end.saturating_sub(self.block_start));
            let status_line = buf
                .get(self.block_start..self.block_start + line_end)
                .and_then(|s| std::str::from_utf8(s).ok())
                .unwrap_or("");
            let code = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            self.scan_pos = end;
            if matches!(code, 100 | 102 | 103) {
                self.block_start = end;
                continue;
            }
            return Some(end);
        }
    }
}

/// Incremental `O(n)` HTTP/1.1 chunked body terminator scanner.
#[derive(Default)]
struct ChunkScanState {
    pos: usize,
    in_trailers: bool,
}

impl ChunkScanState {
    fn advance(&mut self, body: &[u8]) -> Option<usize> {
        loop {
            if self.in_trailers {
                let tail = body.get(self.pos..)?;
                if tail.starts_with(b"\r\n") {
                    return Some(self.pos + 2);
                }
                let end = tail.windows(4).position(|w| w == b"\r\n\r\n")?;
                return Some(self.pos + end + 4);
            }
            let rel = body.get(self.pos..)?.windows(2).position(|w| w == b"\r\n")?;
            let size_line = std::str::from_utf8(&body[self.pos..self.pos + rel]).ok()?;
            let hex_part = size_line.split(';').next()?.trim();
            let size = usize::from_str_radix(hex_part, 16).ok()?;
            let data_start = self.pos + rel + 2;
            if size == 0 {
                self.pos = data_start;
                self.in_trailers = true;
                continue;
            }
            let next = data_start.checked_add(size)?.checked_add(2)?;
            if body.len() < next {
                return None;
            }
            self.pos = next;
        }
    }
}

fn send_once_http1(
    service: &HttpService,
    request: &HttpMessage,
    prepared: &PreparedRequest,
    cancel: &CancelToken,
    pool: Option<&H1ConnectionPool>,
    keep_alive: bool,
    custom_writer: Option<&RequestWriter>,
) -> Result<(HttpMessage, String, i64, bool, String), String> {
    let connect_timeout = Duration::from_millis(prepared.connect_timeout_ms.max(200));
    let read_timeout = Duration::from_millis(prepared.read_timeout_ms.max(200));
    let sni_host = resolve_sni_host(service, request, prepared.override_sni);
    let proxy = select_first(&prepared.upstream_proxies, service).cloned();
    let non_tunnel_http_proxy = proxy
        .as_ref()
        .is_some_and(|p| p.kind == ProxyType::Http && !service.is_secure());

    let mut outbound = if let Some(p) = proxy.as_ref().filter(|_| non_tunnel_http_proxy) {
        rewrite_for_http_proxy(service, request, p)
    } else {
        request.clone()
    };
    if !outbound.has_header("Connection") {
        outbound.set_header(
            "Connection",
            if keep_alive && custom_writer.is_none() {
                "keep-alive"
            } else {
                "close"
            },
        );
    }
    let wire = outbound.raw();
    let method = outbound.method();
    let pool_key = (service.clone(), sni_host.clone());

    let max_attempts = if keep_alive && pool.is_some() && custom_writer.is_none() {
        2
    } else {
        1
    };

    for attempt in 0..max_attempts {
        let mut from_pool = false;
        let mut io = if attempt == 0 && keep_alive && custom_writer.is_none() {
            if let Some(cached) = pool.and_then(|p| p.take(&pool_key)) {
                from_pool = true;
                cached
            } else {
                open_h1_io(
                    service,
                    &sni_host,
                    proxy.as_ref(),
                    connect_timeout,
                    read_timeout,
                    cancel,
                )?
            }
        } else {
            open_h1_io(
                service,
                &sni_host,
                proxy.as_ref(),
                connect_timeout,
                read_timeout,
                cancel,
            )?
        };

        let _ = io.set_timeouts(read_timeout); // ignore: best-effort socket timeout
        let sock_id = cancel.bind_socket(io.tcp_ref());
        let remote_ip = io.remote_ip();
        let started = Instant::now();

        let write_res = if let Some(writer) = custom_writer {
            writer(&mut io, wire)
        } else {
            io.write_all(wire).and_then(|()| io.flush())
        };
        if let Err(err) = write_res {
            cancel.clear_socket(sock_id);
            if from_pool && attempt + 1 < max_attempts && !cancel.is_cancelled() {
                continue;
            }
            return Err(if cancel.is_cancelled() {
                "Cancelled".to_owned()
            } else {
                format!("Write failed: {err}")
            });
        }

        let framed = match read_http1_framed(
            &mut io,
            &method,
            started,
            read_timeout,
            prepared.settings.stream_timeout_secs,
            cancel,
        ) {
            Ok(f) => f,
            Err(err) => {
                cancel.clear_socket(sock_id);
                if from_pool && attempt + 1 < max_attempts && !cancel.is_cancelled() {
                    continue;
                }
                return Err(err);
            }
        };
        cancel.clear_socket(sock_id);

        if keep_alive && framed.reusable && custom_writer.is_none() {
            if let Some(p) = pool {
                p.put(pool_key, io);
            }
        }

        let mut note = framed.note;
        let opts = ReadOptions::from_config(
            &NetworkConfig::default(),
            Limits::for_budget(128 << 20),
            prepared.settings.unpack,
        );
        let parsed = read_response(&framed.raw, &method, opts)
            .map(|r| r.message)
            .unwrap_or_else(|_| {
                let mut m = HttpMessage::new(framed.raw);
                if prepared.settings.unpack {
                    append_unpack_note(&mut m, &mut note);
                }
                m
            });
        return Ok((parsed, remote_ip, framed.first_byte_ms, false, note));
    }

    Err("HTTP/1 exchange failed".to_owned())
}

fn open_h1_io(
    service: &HttpService,
    sni_host: &str,
    proxy: Option<&UpstreamProxy>,
    connect_timeout: Duration,
    read_timeout: Duration,
    cancel: &CancelToken,
) -> Result<PooledIo, String> {
    let tcp = if let Some(p) = proxy {
        dial_via_upstream(
            service,
            p,
            service.is_secure(),
            connect_timeout,
            read_timeout,
            cancel,
        )?
    } else {
        connect_tcp(
            service.host(),
            service.port(),
            connect_timeout,
            read_timeout,
            cancel,
        )?
    };
    if service.is_secure() {
        let tls = build_tls_client(tcp, sni_host, vec![b"http/1.1".to_vec()])?;
        Ok(PooledIo::Tls(Box::new(tls)))
    } else {
        Ok(PooledIo::Plain(tcp))
    }
}

fn append_unpack_note(msg: &mut HttpMessage, note: &mut String) {
    if let Err(err) = http_client::unpack(msg, MAX_UNPACK_BYTES) {
        let detail = format!("Could not unpack response: {err:?}");
        if note.is_empty() {
            note.push_str(&detail);
        } else {
            note.push(' ');
            note.push_str(&detail);
        }
    }
}

fn send_once_http2_pooled(
    service: &HttpService,
    request: &HttpMessage,
    prepared: &PreparedRequest,
    cancel: &CancelToken,
    require_alpn: bool,
    h2_pool: Option<&H2ConnectionPool>,
) -> Result<(HttpMessage, String, i64, bool, String), String> {
    let connect_timeout = Duration::from_millis(prepared.connect_timeout_ms.max(200));
    let read_timeout = Duration::from_millis(prepared.read_timeout_ms.max(200));
    let sni_host = resolve_sni_host(service, request, prepared.override_sni);
    let pool_key = (service.clone(), sni_host.clone());
    let answer_ms = prepared.read_timeout_ms.max(1000);

    let mut h2_req = request.clone();
    if prepared.settings.strip_connection {
        h2_req.remove_header("Connection");
    }

    if prepared.settings.h2_reuse
        && let Some(pool) = h2_pool
        && let Some(mut session) = pool.take(&pool_key)
    {
        match session.send_one(service, &h2_req, answer_ms, Some(&cancel.cancelled)) {
            Ok(first) => {
                if first.error.is_empty()
                    && let Some(captured) = first.result
                    && let Some(mut resp) = captured.response
                {
                    let mut note = captured.note;
                    if prepared.settings.unpack {
                        append_unpack_note(&mut resp, &mut note);
                    }
                    pool.put(pool_key, session);
                    return Ok((resp, captured.remote_ip, captured.first_byte_millis, true, note));
                }
                if cancel.is_cancelled() {
                    return Err("Cancelled".to_owned());
                }
                if !first.error.is_empty() {
                    return handle_h2_refused(
                        service,
                        request,
                        prepared,
                        cancel,
                        None,
                        false,
                        None,
                        first.error,
                    );
                }
            }
            Err(_) if !cancel.is_cancelled() => {
                // Stale pooled H2 session — fall through and open a fresh one.
            }
            Err(err) => return Err(format!("HTTP/2 send failed: {err:?}")),
        }
    }

    let proxy = select_first(&prepared.upstream_proxies, service).cloned();
    let tcp = if let Some(ref p) = proxy {
        dial_via_upstream(service, p, true, connect_timeout, read_timeout, cancel)?
    } else {
        connect_tcp(
            service.host(),
            service.port(),
            connect_timeout,
            read_timeout,
            cancel,
        )?
    };
    let sock_id = cancel.bind_socket(&tcp);
    let remote_ip = tcp
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default();

    let wire: Box<dyn Wire> = if service.is_secure() {
        let tls = match build_tls_client(tcp, &sni_host, vec![b"h2".to_vec()]) {
            Ok(tls) => tls,
            Err(err) => {
                cancel.clear_socket(sock_id);
                return Err(err);
            }
        };
        if require_alpn && tls.conn.alpn_protocol() != Some(b"h2") {
            cancel.clear_socket(sock_id);
            return Err("Server did not negotiate HTTP/2 via ALPN".to_owned());
        }
        Box::new(OwnedRustlsWire {
            tls,
            remote: remote_ip.clone(),
        })
    } else {
        Box::new(TcpWire::new(tcp))
    };

    if prepared.settings.h2_reuse
        && let Some(pool) = h2_pool
    {
        let mut session = match h2_race::H2Session::open(wire, answer_ms, Some(&cancel.cancelled)) {
            Ok(s) => s,
            Err(err) => {
                cancel.clear_socket(sock_id);
                return Err(format!("HTTP/2 handshake failed: {err:?}"));
            }
        };
        let sent = session.send_one(service, &h2_req, answer_ms, Some(&cancel.cancelled));
        cancel.clear_socket(sock_id);
        if cancel.is_cancelled() {
            return Err("Cancelled".to_owned());
        }
        let first = sent.map_err(|err| format!("HTTP/2 send failed: {err:?}"))?;
        if !first.error.is_empty() {
            return handle_h2_refused(
                service,
                request,
                prepared,
                cancel,
                None,
                false,
                None,
                first.error,
            );
        }
        let captured = first
            .result
            .ok_or_else(|| "HTTP/2 stream returned no result".to_owned())?;
        let mut resp = captured
            .response
            .ok_or_else(|| "HTTP/2 stream returned no response".to_owned())?;
        let mut note = captured.note;
        if prepared.settings.unpack {
            append_unpack_note(&mut resp, &mut note);
        }
        pool.put(pool_key, session);
        return Ok((
            resp,
            if captured.remote_ip.is_empty() {
                remote_ip
            } else {
                captured.remote_ip
            },
            captured.first_byte_millis,
            true,
            note,
        ));
    }

    let mut wire = wire;
    let batch = h2_race::send_all_cancellable(
        wire.as_mut(),
        service,
        std::slice::from_ref(&h2_req),
        None,
        0,
        answer_ms,
        Some(&cancel.cancelled),
    );
    wire.close();
    cancel.clear_socket(sock_id);

    if cancel.is_cancelled() {
        return Err("Cancelled".to_owned());
    }

    match batch {
        Ok(b) => {
            let first = b
                .sent
                .into_iter()
                .next()
                .ok_or_else(|| "Empty HTTP/2 response".to_owned())?;
            if !first.error.is_empty() {
                return handle_h2_refused(
                    service,
                    request,
                    prepared,
                    cancel,
                    None,
                    false,
                    None,
                    first.error,
                );
            }
            let captured = first
                .result
                .ok_or_else(|| "HTTP/2 stream returned no result".to_owned())?;
            let mut resp = captured
                .response
                .ok_or_else(|| "HTTP/2 stream returned no response".to_owned())?;
            let mut note = captured.note;
            if prepared.settings.unpack {
                append_unpack_note(&mut resp, &mut note);
            }
            Ok((
                resp,
                if captured.remote_ip.is_empty() {
                    remote_ip
                } else {
                    captured.remote_ip
                },
                captured.first_byte_millis,
                true,
                note,
            ))
        }
        Err(err) => Err(format!("HTTP/2 send failed: {err:?}")),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_h2_refused(
    service: &HttpService,
    request: &HttpMessage,
    prepared: &PreparedRequest,
    cancel: &CancelToken,
    pool: Option<&H1ConnectionPool>,
    keep_alive: bool,
    custom_writer: Option<&RequestWriter>,
    error: String,
) -> Result<(HttpMessage, String, i64, bool, String), String> {
    if http_client::refused_header(&error).is_none() {
        return Err(error);
    }
    let refused = http_client::SendOutcome {
        error,
        ..Default::default()
    };
    let mut http1_result: Option<(HttpMessage, String, i64, bool, String)> = None;
    let mut http1_err = None;
    let outcome = http_client::over_http1_if_refused(service, request, refused, |svc, req| {
        match send_once_http1(svc, req, prepared, cancel, pool, keep_alive, custom_writer) {
            Ok(ok) => {
                let outcome = http_client::SendOutcome {
                    response: Some(ok.0.clone()),
                    remote_ip: ok.1.clone(),
                    first_byte_millis: ok.2,
                    ..Default::default()
                };
                http1_result = Some(ok);
                outcome
            }
            Err(err) => {
                http1_err = Some(err.clone());
                http_client::SendOutcome {
                    error: err,
                    ..Default::default()
                }
            }
        }
    });
    if let Some((resp, ip, fb, used_h2, _)) = http1_result {
        return Ok((resp, ip, fb, used_h2, outcome.note));
    }
    if let Some(err) = http1_err {
        return Err(format!("{} (HTTP/1 fallback failed: {err})", outcome.error));
    }
    Err(outcome.error)
}

fn send_once_auto(
    service: &HttpService,
    request: &HttpMessage,
    prepared: &PreparedRequest,
    cancel: &CancelToken,
    pool: Option<&H1ConnectionPool>,
    keep_alive: bool,
    custom_writer: Option<&RequestWriter>,
) -> Result<(HttpMessage, String, i64, bool, String), String> {
    if !service.is_secure() || custom_writer.is_some() {
        return send_once_http1(
            service,
            request,
            prepared,
            cancel,
            pool,
            keep_alive,
            custom_writer,
        );
    }
    let connect_timeout = Duration::from_millis(prepared.connect_timeout_ms.max(200));
    let read_timeout = Duration::from_millis(prepared.read_timeout_ms.max(200));
    let sni_host = resolve_sni_host(service, request, prepared.override_sni);
    let proxy = select_first(&prepared.upstream_proxies, service).cloned();
    let tcp = if let Some(ref p) = proxy {
        dial_via_upstream(service, p, true, connect_timeout, read_timeout, cancel)?
    } else {
        connect_tcp(
            service.host(),
            service.port(),
            connect_timeout,
            read_timeout,
            cancel,
        )?
    };
    let sock_id = cancel.bind_socket(&tcp);
    let remote_ip = tcp
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default();
    let tls = match build_tls_client(tcp, &sni_host, vec![b"h2".to_vec(), b"http/1.1".to_vec()]) {
        Ok(tls) => tls,
        Err(err) => {
            cancel.clear_socket(sock_id);
            return Err(err);
        }
    };
    if tls.conn.alpn_protocol() == Some(b"h2") {
        let mut wire = OwnedRustlsWire {
            tls,
            remote: remote_ip.clone(),
        };
        let mut h2_req = request.clone();
        if prepared.settings.strip_connection {
            h2_req.remove_header("Connection");
        }
        let batch = h2_race::send_all_cancellable(
            &mut wire,
            service,
            std::slice::from_ref(&h2_req),
            None,
            0,
            prepared.read_timeout_ms.max(1000),
            Some(&cancel.cancelled),
        );
        wire.close();
        cancel.clear_socket(sock_id);
        if cancel.is_cancelled() {
            return Err("Cancelled".to_owned());
        }
        let b = batch.map_err(|e| format!("HTTP/2 send failed: {e:?}"))?;
        let first = b
            .sent
            .into_iter()
            .next()
            .ok_or_else(|| "Empty HTTP/2 response".to_owned())?;
        if !first.error.is_empty() {
            return handle_h2_refused(
                service,
                request,
                prepared,
                cancel,
                pool,
                keep_alive,
                custom_writer,
                first.error,
            );
        }
        let captured = first
            .result
            .ok_or_else(|| "HTTP/2 stream returned no result".to_owned())?;
        let mut resp = captured
            .response
            .ok_or_else(|| "HTTP/2 stream returned no response".to_owned())?;
        let mut note = captured.note;
        if prepared.settings.unpack {
            append_unpack_note(&mut resp, &mut note);
        }
        return Ok((
            resp,
            remote_ip,
            captured.first_byte_millis,
            true,
            note,
        ));
    }

    // Negotiated HTTP/1.1 on the already-open TLS stream.
    let mut io = PooledIo::Tls(Box::new(tls));
    let mut outbound = request.clone();
    if !outbound.has_header("Connection") {
        outbound.set_header(
            "Connection",
            if keep_alive { "keep-alive" } else { "close" },
        );
    }
    let started = Instant::now();
    if let Err(e) = io.write_all(outbound.raw()).and_then(|()| io.flush()) {
        cancel.clear_socket(sock_id);
        return Err(if cancel.is_cancelled() {
            "Cancelled".to_owned()
        } else {
            format!("Write failed: {e}")
        });
    }
    let framed = match read_http1_framed(
        &mut io,
        &outbound.method(),
        started,
        read_timeout,
        prepared.settings.stream_timeout_secs,
        cancel,
    ) {
        Ok(f) => f,
        Err(err) => {
            cancel.clear_socket(sock_id);
            return Err(err);
        }
    };
    cancel.clear_socket(sock_id);
    if keep_alive && framed.reusable {
        if let Some(p) = pool {
            p.put((service.clone(), sni_host), io);
        }
    }
    let mut note = framed.note;
    let opts = ReadOptions::from_config(
        &NetworkConfig::default(),
        Limits::for_budget(128 << 20),
        prepared.settings.unpack,
    );
    let parsed = read_response(&framed.raw, &outbound.method(), opts)
        .map(|r| r.message)
        .unwrap_or_else(|_| {
            let mut m = HttpMessage::new(framed.raw);
            if prepared.settings.unpack {
                append_unpack_note(&mut m, &mut note);
            }
            m
        });
    Ok((parsed, remote_ip, framed.first_byte_ms, false, note))
}

fn send_single_hop(
    service: &HttpService,
    request: &HttpMessage,
    prepared: &PreparedRequest,
    cancel: &CancelToken,
    pool: Option<&H1ConnectionPool>,
    h2_pool: Option<&H2ConnectionPool>,
    keep_alive: bool,
    custom_writer: Option<&RequestWriter>,
) -> Result<(HttpMessage, String, i64, bool, String), String> {
    match prepared.http_mode {
        HttpMode::Http1 => send_once_http1(
            service,
            request,
            prepared,
            cancel,
            pool,
            keep_alive,
            custom_writer,
        ),
        HttpMode::Http2 => send_once_http2_pooled(service, request, prepared, cancel, true, h2_pool),
        HttpMode::Http2IgnoreAlpn => {
            send_once_http2_pooled(service, request, prepared, cancel, false, h2_pool)
        }
        HttpMode::Auto => send_once_auto(
            service,
            request,
            prepared,
            cancel,
            pool,
            keep_alive,
            custom_writer,
        ),
    }
}

/// Execute a live Repeater request with full settings support (HTTP/1.1, HTTP/2, Auto,
/// redirects, cookies-in-redirects, protocol-change control, keep-alive reuse, SNI override,
/// upstream proxy, streaming timeout, and cancellation).
pub fn send_request(
    prepared: &PreparedRequest,
    cancel: &CancelToken,
    pool: Option<&H1ConnectionPool>,
    keep_alive: bool,
) -> Result<RepeaterResponse, String> {
    send_request_with_pools(prepared, cancel, pool, None, keep_alive, None)
}

fn send_request_with_writer(
    prepared: &PreparedRequest,
    cancel: &CancelToken,
    pool: Option<&H1ConnectionPool>,
    keep_alive: bool,
    custom_writer: Option<&RequestWriter>,
) -> Result<RepeaterResponse, String> {
    send_request_with_pools(prepared, cancel, pool, None, keep_alive, custom_writer)
}

/// Execute a live Repeater request with both HTTP/1.1 and HTTP/2 connection pools.
pub fn send_request_with_pools(
    prepared: &PreparedRequest,
    cancel: &CancelToken,
    pool: Option<&H1ConnectionPool>,
    h2_pool: Option<&H2ConnectionPool>,
    keep_alive: bool,
    custom_writer: Option<&RequestWriter>,
) -> Result<RepeaterResponse, String> {
    let started = Instant::now();
    let mut cur_service = prepared.service.clone();
    let mut cur_request = prepared.request.clone();
    let mut hops = 0usize;

    loop {
        if cancel.is_cancelled() {
            return Err("Cancelled".to_owned());
        }
        let writer = if hops == 0 { custom_writer } else { None };
        let (resp, remote_ip, first_byte_ms, used_http2, mut note) = send_single_hop(
            &cur_service,
            &cur_request,
            prepared,
            cancel,
            pool,
            h2_pool,
            keep_alive || prepared.settings.h1_reuse,
            writer,
        )?;
        let code = resp.status_code();
        let should_follow = prepared.settings.follow_redirects != FollowRedirects::Never
            && matches!(code, 301 | 302 | 303 | 307 | 308);
        if !should_follow {
            return Ok(RepeaterResponse {
                response: resp,
                final_service: cur_service,
                final_request: cur_request,
                used_http2,
                redirects_followed: hops,
                remote_ip,
                elapsed_ms: started.elapsed().as_millis() as u64,
                first_byte_ms,
                note,
            });
        }
        if hops >= MAX_REDIRECTS {
            if note.is_empty() {
                note = format!("Stopped after {MAX_REDIRECTS} redirects.");
            }
            return Ok(RepeaterResponse {
                response: resp,
                final_service: cur_service,
                final_request: cur_request,
                used_http2,
                redirects_followed: hops,
                remote_ip,
                elapsed_ms: started.elapsed().as_millis() as u64,
                first_byte_ms,
                note,
            });
        }
        let Some(location) = resp.header("Location") else {
            return Ok(RepeaterResponse {
                response: resp,
                final_service: cur_service,
                final_request: cur_request,
                used_http2,
                redirects_followed: hops,
                remote_ip,
                elapsed_ms: started.elapsed().as_millis() as u64,
                first_byte_ms,
                note,
            });
        };
        let base_url = format!("{}{}", cur_service.url(), cur_request.request_target());
        let Ok(resolved) = url::Url::parse(&base_url).and_then(|b| b.join(location.trim())) else {
            return Ok(RepeaterResponse {
                response: resp,
                final_service: cur_service,
                final_request: cur_request,
                used_http2,
                redirects_followed: hops,
                remote_ip,
                elapsed_ms: started.elapsed().as_millis() as u64,
                first_byte_ms,
                note,
            });
        };
        let scheme = resolved.scheme();
        if !matches!(scheme, "http" | "https") {
            return Ok(RepeaterResponse {
                response: resp,
                final_service: cur_service,
                final_request: cur_request,
                used_http2,
                redirects_followed: hops,
                remote_ip,
                elapsed_ms: started.elapsed().as_millis() as u64,
                first_byte_ms,
                note,
            });
        }
        let Some(host) = resolved.host_str() else {
            return Ok(RepeaterResponse {
                response: resp,
                final_service: cur_service,
                final_request: cur_request,
                used_http2,
                redirects_followed: hops,
                remote_ip,
                elapsed_ms: started.elapsed().as_millis() as u64,
                first_byte_ms,
                note,
            });
        };
        let next_secure = scheme.eq_ignore_ascii_case("https");
        if !prepared.settings.redirect_protocol && next_secure != cur_service.is_secure() {
            return Ok(RepeaterResponse {
                response: resp,
                final_service: cur_service,
                final_request: cur_request,
                used_http2,
                redirects_followed: hops,
                remote_ip,
                elapsed_ms: started.elapsed().as_millis() as u64,
                first_byte_ms,
                note,
            });
        }
        let port = resolved
            .port_or_known_default()
            .unwrap_or(if next_secure { 443 } else { 80 });
        let next_service = HttpService::new(host, port, next_secure);

        let allowed = match prepared.settings.follow_redirects {
            FollowRedirects::Never => false,
            FollowRedirects::OnSite => {
                next_service
                    .host()
                    .eq_ignore_ascii_case(prepared.service.host())
                    && next_service.port() == prepared.service.port()
            }
            FollowRedirects::InScope => match prepared.scope.as_deref() {
                Some(scope) => scope.contains(&resolved),
                None => next_service
                    .host()
                    .eq_ignore_ascii_case(prepared.service.host()),
            },
            FollowRedirects::Always => true,
        };
        if !allowed {
            return Ok(RepeaterResponse {
                response: resp,
                final_service: cur_service,
                final_request: cur_request,
                used_http2,
                redirects_followed: hops,
                remote_ip,
                elapsed_ms: started.elapsed().as_millis() as u64,
                first_byte_ms,
                note,
            });
        }

        let target = match resolved.query() {
            Some(q) => format!("{}?{q}", resolved.path()),
            None => resolved.path().to_owned(),
        };
        let next_method = if matches!(code, 307 | 308) {
            cur_request.method()
        } else {
            "GET".to_owned()
        };
        let host_hdr = if next_service.is_default_port() {
            next_service.host().to_owned()
        } else {
            format!("{}:{}", next_service.host(), next_service.port())
        };
        let same_origin = next_service.is_secure() == cur_service.is_secure()
            && next_service
                .host()
                .eq_ignore_ascii_case(cur_service.host())
            && next_service.port() == cur_service.port();
        let mut next_raw = format!("{next_method} {target} HTTP/1.1\r\nHost: {host_hdr}\r\n");
        if matches!(code, 307 | 308) {
            for hdr in ["Content-Type", "Content-Encoding", "Accept", "User-Agent"] {
                if let Some(val) = cur_request.header(hdr)
                    && !val.contains(['\r', '\n'])
                {
                    next_raw.push_str(&format!("{hdr}: {val}\r\n"));
                }
            }
            if same_origin
                && let Some(auth) = cur_request.header("Authorization")
                && !auth.contains(['\r', '\n'])
            {
                next_raw.push_str(&format!("Authorization: {auth}\r\n"));
            }
        }
        if prepared.settings.redirect_cookies {
            let mut pairs: Vec<(String, bool)> = Vec::new();
            for existing in cur_request.headers("Cookie") {
                for part in existing
                    .split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.contains(['\r', '\n']))
                {
                    pairs.push((part.to_owned(), false));
                }
            }
            for sc in resp.headers("Set-Cookie") {
                if sc.contains(['\r', '\n']) {
                    continue;
                }
                let mut parts = sc.split(';').map(str::trim);
                let Some(pair) = parts.next().filter(|s| !s.is_empty()) else {
                    continue;
                };
                let mut secure_attr = false;
                let mut deleted = false;
                let mut domain_ok = true;
                for attr in parts {
                    if attr.eq_ignore_ascii_case("secure") {
                        secure_attr = true;
                    } else if let Some((k, v)) = attr.split_once('=') {
                        if k.trim().eq_ignore_ascii_case("max-age")
                            && v.trim().parse::<i64>().is_ok_and(|age| age <= 0)
                        {
                            deleted = true;
                        } else if k.trim().eq_ignore_ascii_case("domain") {
                            let dom = v.trim().trim_start_matches('.').to_ascii_lowercase();
                            let target_host = next_service.host().to_ascii_lowercase();
                            domain_ok = dom.is_empty()
                                || target_host == dom
                                || target_host.ends_with(&format!(".{dom}"));
                        }
                    }
                }
                if !domain_ok {
                    continue;
                }
                if let Some((name, _)) = pair.split_once('=') {
                    let name = name.trim();
                    pairs.retain(|(p, _)| {
                        p.split_once('=')
                            .is_none_or(|(k, _)| !k.trim().eq_ignore_ascii_case(name))
                    });
                }
                if !deleted {
                    pairs.push((pair.to_owned(), secure_attr));
                }
            }
            let cookie_vals: Vec<&str> = pairs
                .iter()
                .filter(|(_, sec)| !*sec || next_service.is_secure())
                .map(|(p, _)| p.as_str())
                .collect();
            if !cookie_vals.is_empty() {
                next_raw.push_str(&format!("Cookie: {}\r\n", cookie_vals.join("; ")));
            }
        }
        next_raw.push_str("\r\n");
        let mut next_req = HttpMessage::new(latin1_bytes(&next_raw));
        if matches!(code, 307 | 308) && !cur_request.body().is_empty() {
            next_req.set_body(cur_request.body());
            if prepared.settings.update_content_length {
                next_req.update_content_length();
            }
        }
        cur_service = next_service;
        cur_request = next_req;
        hops += 1;
    }
}

/// Converts `core::http_mode::HttpMode` to `race::race_request::HttpMode`.
pub fn to_race_mode(mode: HttpMode) -> RaceHttpMode {
    match mode {
        HttpMode::Http1 => RaceHttpMode::Http1,
        HttpMode::Http2 => RaceHttpMode::Http2,
        HttpMode::Http2IgnoreAlpn => RaceHttpMode::Http2IgnoreAlpn,
        HttpMode::Auto => RaceHttpMode::Auto,
    }
}

/// Converts `race::race_request::HttpMode` back to `core::http_mode::HttpMode`.
pub fn from_race_mode(mode: RaceHttpMode) -> HttpMode {
    match mode {
        RaceHttpMode::Http1 => HttpMode::Http1,
        RaceHttpMode::Http2 => HttpMode::Http2,
        RaceHttpMode::Http2IgnoreAlpn => HttpMode::Http2IgnoreAlpn,
        RaceHttpMode::Auto => HttpMode::Auto,
    }
}

/// Live `race::sender::Sender` backed by `Repeater` HTTP engine (supports `LastByteRelease`,
/// `StartTogether`, redirects, SNI override, unpack, upstream proxies, and cancellation).
pub struct RepeaterRaceSender {
    pub settings: RepeaterSettings,
    pub override_sni: bool,
    pub scope: Option<Arc<Scope>>,
    pub upstream_proxies: Vec<UpstreamProxy>,
    pub cancel: CancelToken,
}

impl Sender for RepeaterRaceSender {
    fn send(
        &self,
        service: &HttpService,
        request: &HttpMessage,
        options: &RaceSendOptions,
    ) -> CapturedResult {
        if let Some(ref gate) = options.gate {
            if let Err(err) = gate() {
                return CapturedResult {
                    error: err,
                    ..Default::default()
                };
            }
        }
        let sent_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(i64::MAX as u128) as i64;
        let prepared = PreparedRequest {
            service: service.clone(),
            request: request.clone(),
            settings: self.settings,
            http_mode: from_race_mode(options.mode),
            override_sni: self.override_sni,
            scope: self.scope.clone(),
            upstream_proxies: self.upstream_proxies.clone(),
            connect_timeout_ms: options.connect_timeout_ms.max(200),
            read_timeout_ms: options.read_timeout_ms.max(200),
        };
        match send_request_with_writer(
            &prepared,
            &self.cancel,
            None,
            false,
            options.writer.as_ref(),
        ) {
            Ok(res) => CapturedResult {
                response: Some(res.response),
                remote_ip: res.remote_ip,
                millis: res.elapsed_ms.min(i64::MAX as u64) as i64,
                sent_at,
                first_byte_millis: res.first_byte_ms,
                error: String::new(),
                note: res.note,
                redirects_followed: res.redirects_followed as i32,
                interim: None,
                final_service: Some(res.final_service),
                final_request: Some(res.final_request),
            },
            Err(error) => CapturedResult {
                error,
                sent_at,
                ..Default::default()
            },
        }
    }
}

struct RepeaterH2WireOpener {
    sni_override: Option<String>,
    upstream_proxies: Vec<UpstreamProxy>,
    cancel: CancelToken,
}

impl H2WireOpener for RepeaterH2WireOpener {
    fn open(
        &self,
        service: &HttpService,
        connect_timeout_ms: u64,
        read_timeout_ms: u64,
        require_alpn_h2: bool,
    ) -> Result<Box<dyn Wire>, String> {
        let connect_timeout = Duration::from_millis(connect_timeout_ms.max(200));
        let read_timeout = Duration::from_millis(read_timeout_ms.max(200));
        let proxy = select_first(&self.upstream_proxies, service).cloned();
        let tcp = if let Some(ref p) = proxy {
            dial_via_upstream(
                service,
                p,
                true,
                connect_timeout,
                read_timeout,
                &self.cancel,
            )?
        } else {
            connect_tcp(
                service.host(),
                service.port(),
                connect_timeout,
                read_timeout,
                &self.cancel,
            )?
        };
        let _ = self.cancel.bind_socket(&tcp);
        let remote = tcp
            .peer_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        if !service.is_secure() {
            return Ok(Box::new(TcpWire::new(tcp)));
        }
        let sni_host = self
            .sni_override
            .as_deref()
            .unwrap_or_else(|| service.host());
        let tls = build_tls_client(tcp, sni_host, vec![b"h2".to_vec()])?;
        if require_alpn_h2 && tls.conn.alpn_protocol() != Some(b"h2") {
            return Err("Server did not negotiate HTTP/2 via ALPN".to_owned());
        }
        Ok(Box::new(OwnedRustlsWire { tls, remote }))
    }
}

/// Build a live `GroupSend` backed by `RepeaterRaceSender` and `SinglePacketH2`.
pub fn build_group_send(
    settings: RepeaterSettings,
    override_sni: bool,
    scope: Option<Arc<Scope>>,
    upstream_proxies: Vec<UpstreamProxy>,
    cancel: CancelToken,
) -> Arc<GroupSend> {
    build_group_send_with_sni(settings, override_sni, None, scope, upstream_proxies, cancel)
}

/// Same as [`build_group_send`], allowing callers to pass the resolved SNI host
/// override for `SinglePacketH2`.
pub fn build_group_send_with_sni(
    settings: RepeaterSettings,
    override_sni: bool,
    sni_host: Option<String>,
    scope: Option<Arc<Scope>>,
    upstream_proxies: Vec<UpstreamProxy>,
    cancel: CancelToken,
) -> Arc<GroupSend> {
    let sender = Arc::new(RepeaterRaceSender {
        settings,
        override_sni,
        scope,
        upstream_proxies: upstream_proxies.clone(),
        cancel: cancel.clone(),
    });
    let cancel_flag = cancel.cancelled_flag();
    let opener: Arc<dyn H2WireOpener> = Arc::new(RepeaterH2WireOpener {
        sni_override: override_sni.then_some(sni_host).flatten(),
        upstream_proxies,
        cancel,
    });
    let unpack = settings.unpack;
    Arc::new(GroupSend::new(
        sender,
        Arc::new(move || {
            Box::new(
                SinglePacketH2::new(Arc::clone(&opener))
                    .with_cancel(Arc::clone(&cancel_flag))
                    .with_upstream_support(true)
                    .with_unpack(unpack, MAX_UNPACK_BYTES),
            )
        }),
    ))
}

/// Build a `PreparedTab` for `GroupSend::send` from a tab index and `PreparedRequest`.
pub fn to_prepared_tab(index: usize, prepared: &PreparedRequest) -> PreparedTab {
    let has_upstream = select_first(&prepared.upstream_proxies, &prepared.service).is_some();
    PreparedTab {
        index,
        service: prepared.service.clone(),
        request: prepared.request.clone(),
        options: RaceSendOptions {
            mode: to_race_mode(prepared.http_mode),
            connect_timeout_ms: prepared.connect_timeout_ms,
            read_timeout_ms: prepared.read_timeout_ms,
            has_upstream_override: has_upstream,
            ..Default::default()
        },
    }
}

/// Sends a list of `(tab_index, PreparedRequest)` sequentially on a background thread,
/// optionally sharing a single HTTP/1.1 and HTTP/2 connection pool (`single_connection = true`).
pub fn spawn_sequence_send(
    tabs: Vec<(usize, PreparedRequest)>,
    single_connection: bool,
    cancel: CancelToken,
    sink: Arc<dyn GroupTabSink>,
) {
    std::thread::spawn(move || {
        let pool = single_connection.then(H1ConnectionPool::new);
        let h2_pool = single_connection.then(H2ConnectionPool::new);
        let all_indices: Vec<usize> = tabs.iter().map(|(i, _)| *i).collect();
        for (idx, prepared) in tabs {
            if cancel.is_cancelled() {
                sink.show_failure(idx, "Cancelled");
                continue;
            }
            sink.mark_sending(idx);
            match send_request_with_pools(
                &prepared,
                &cancel,
                pool.as_ref(),
                h2_pool.as_ref(),
                single_connection,
                None,
            ) {
                Ok(res) => {
                    let captured = CapturedResult {
                        response: Some(res.response),
                        remote_ip: res.remote_ip,
                        millis: res.elapsed_ms.min(i64::MAX as u64) as i64,
                        sent_at: 0,
                        first_byte_millis: res.first_byte_ms,
                        error: String::new(),
                        note: res.note,
                        redirects_followed: res.redirects_followed as i32,
                        interim: None,
                        final_service: Some(res.final_service),
                        final_request: Some(res.final_request),
                    };
                    sink.show_result(idx, &captured, captured.millis);
                }
                Err(err) => sink.show_failure(idx, &err),
            }
        }
        for idx in all_indices {
            sink.stop_waiting(idx);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn prepare_request_normalises_crlf_and_updates_content_length() {
        let raw = b"POST /login HTTP/1.1\nHost: example.com\nContent-Length: 1\n\nhello=world";
        let svc = HttpService::new("example.com", 80, false);
        let prep = prepare_request(
            raw,
            svc,
            HttpMode::Http1,
            false,
            RepeaterSettings::default(),
            None,
            Vec::new(),
        );
        let text = String::from_utf8_lossy(prep.request.raw());
        assert!(text.starts_with("POST /login HTTP/1.1\r\nHost: example.com\r\n"));
        assert_eq!(prep.request.header("Content-Length").as_deref(), Some("11"));
        assert_eq!(prep.request.body(), b"hello=world");
    }

    #[test]
    fn send_request_unpacks_gzip_and_follows_redirects_with_cookies() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut conn, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /r1 ") {
                    let _ = conn.write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: /r2\r\nSet-Cookie: tok=abc; Path=/\r\nContent-Length: 0\r\n\r\n",
                    );
                } else if req.starts_with("GET /r2 ") && req.contains("Cookie: tok=abc") {
                    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                    enc.write_all(b"secret-body").expect("gz write");
                    let gz = enc.finish().expect("gz finish");
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                        gz.len()
                    );
                    let _ = conn.write_all(head.as_bytes());
                    let _ = conn.write_all(&gz);
                }
            }
        });

        let mut settings = RepeaterSettings::default();
        settings.follow_redirects = FollowRedirects::OnSite;
        settings.redirect_cookies = true;
        settings.unpack = true;
        let svc = HttpService::new("127.0.0.1", port, false);
        let prep = prepare_request(
            b"GET /r1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            svc,
            HttpMode::Http1,
            false,
            settings,
            None,
            Vec::new(),
        );
        let cancel = CancelToken::new();
        let res = send_request(&prep, &cancel, None, false).expect("send ok");
        assert_eq!(res.response.status_code(), 200);
        assert_eq!(res.response.body(), b"secret-body");
        assert_eq!(res.redirects_followed, 1);
        assert!(!res.used_http2);
        let _ = server.join();
    }

    #[test]
    fn keep_alive_pool_reuses_single_tcp_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept 1");
            accepts_srv.fetch_add(1, Ordering::Relaxed);
            for idx in 1..=2 {
                let mut buf = [0u8; 2048];
                let _ = conn.read(&mut buf);
                let body = format!("reply-{idx}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(resp.as_bytes());
                let _ = conn.flush();
            }
        });

        let pool = H1ConnectionPool::new();
        let mut settings = RepeaterSettings::default();
        settings.h1_reuse = true;
        let svc = HttpService::new("127.0.0.1", port, false);
        let cancel = CancelToken::new();

        for idx in 1..=2 {
            let prep = prepare_request(
                b"GET /ka HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                svc.clone(),
                HttpMode::Http1,
                false,
                settings,
                None,
                Vec::new(),
            );
            let res = send_request(&prep, &cancel, Some(&pool), true).expect("ka send");
            assert_eq!(res.response.body(), format!("reply-{idx}").as_bytes());
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        let _ = server.join();
    }

    #[test]
    fn cancel_token_aborts_in_flight_request_immediately() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let _server = std::thread::spawn(move || {
            if let Ok((_conn, _)) = listener.accept() {
                std::thread::sleep(Duration::from_secs(5));
            }
        });

        let svc = HttpService::new("127.0.0.1", port, false);
        let prep = prepare_request(
            b"GET /hang HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            svc,
            HttpMode::Http1,
            false,
            RepeaterSettings::default(),
            None,
            Vec::new(),
        );
        let cancel = CancelToken::new();
        let cancel_bg = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            cancel_bg.cancel();
        });
        let t0 = Instant::now();
        let err = send_request(&prep, &cancel, None, false).expect_err("should cancel");
        assert!(err.contains("Cancelled"), "got: {err}");
        assert!(t0.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn write_history_uses_exact_rust_separator() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("repeater-history.txt");
        let snaps = vec![
            RepeaterSnapshot {
                service_url: "http://example.com".into(),
                request: "GET /1 HTTP/1.1\r\nHost: example.com\r\n\r\n".into(),
                request_encoding: Default::default(),
                response: "HTTP/1.1 200 OK\r\n\r\none".into(),
                response_encoding: Default::default(),
                status: "Done".into(),
                size_timing: "22 bytes | 5 millis".into(),
                used_http2: false,
                summary: "GET /1".into(),
            },
            RepeaterSnapshot {
                service_url: "http://example.com".into(),
                request: "GET /2 HTTP/1.1\r\nHost: example.com\r\n\r\n".into(),
                request_encoding: Default::default(),
                response: "HTTP/1.1 200 OK\r\n\r\ntwo".into(),
                response_encoding: Default::default(),
                status: "Done".into(),
                size_timing: "22 bytes | 6 millis".into(),
                used_http2: false,
                summary: "GET /2".into(),
            },
        ];
        write_history(&path, &snaps).expect("write");
        let saved = std::fs::read_to_string(&path).expect("read");
        assert!(saved.contains(HISTORY_SEPARATOR));
        assert!(saved.contains("one"));
        assert!(saved.contains("two"));
    }

    #[test]
    fn redirect_307_preserves_content_type_and_respects_cookie_attrs() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_srv = Arc::clone(&captured);
        let server = std::thread::spawn(move || {
            for i in 0..2 {
                let (mut conn, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if i == 0 {
                    let _ = conn.write_all(
                        b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /step2\r\nSet-Cookie: old=; Max-Age=0\r\nSet-Cookie: sec=secret; Secure\r\nSet-Cookie: ok=yes\r\nContent-Length: 0\r\n\r\n",
                    );
                } else {
                    *captured_srv.lock().unwrap() = req.into_owned();
                    let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            }
        });

        let mut settings = RepeaterSettings::default();
        settings.follow_redirects = FollowRedirects::OnSite;
        settings.redirect_cookies = true;
        let svc = HttpService::new("127.0.0.1", port, false);
        let prep = prepare_request(
            b"POST /step1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nCookie: old=1\r\nContent-Length: 7\r\n\r\n{\"a\":1}",
            svc,
            HttpMode::Http1,
            false,
            settings,
            None,
            Vec::new(),
        );
        let cancel = CancelToken::new();
        let res = send_request(&prep, &cancel, None, false).expect("redirect ok");
        assert_eq!(res.response.status_code(), 200);
        let step2 = captured.lock().unwrap();
        assert!(step2.contains("Content-Type: application/json"), "{step2}");
        assert!(step2.contains("Cookie: ok=yes"), "{step2}");
        assert!(!step2.contains("old=1"), "deleted cookie leaked: {step2}");
        assert!(!step2.contains("sec=secret"), "Secure cookie leaked over http: {step2}");
        let _ = server.join();
    }

    #[test]
    fn cancel_token_shuts_down_all_bound_sockets() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let _server = std::thread::spawn(move || {
            let mut conns = Vec::new();
            for _ in 0..2 {
                if let Ok((c, _)) = listener.accept() {
                    conns.push(c);
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        });

        let s1 = TcpStream::connect(addr).expect("c1");
        let s2 = TcpStream::connect(addr).expect("c2");
        let _ = s1.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = s2.set_read_timeout(Some(Duration::from_millis(500)));

        let cancel = CancelToken::new();
        let id1 = cancel.bind_socket(&s1);
        let id2 = cancel.bind_socket(&s2);
        assert!(id1.is_some() && id2.is_some() && id1 != id2);
        cancel.cancel();

        let mut buf = [0u8; 8];
        let mut r1 = &s1;
        let mut r2 = &s2;
        assert!(matches!(r1.read(&mut buf), Ok(0) | Err(_)));
        assert!(matches!(r2.read(&mut buf), Ok(0) | Err(_)));
    }

    #[test]
    fn h2_connection_pool_reuses_single_h2c_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);

        let write_frame = |s: &mut TcpStream, kind: u8, flags: u8, sid: u32, payload: &[u8]| {
            let len = payload.len();
            let mut out = Vec::with_capacity(9 + len);
            out.push(((len >> 16) & 0xff) as u8);
            out.push(((len >> 8) & 0xff) as u8);
            out.push((len & 0xff) as u8);
            out.push(kind);
            out.push(flags);
            out.extend_from_slice(&(sid & 0x7fff_ffff).to_be_bytes());
            out.extend_from_slice(payload);
            let _ = s.write_all(&out);
            let _ = s.flush();
        };

        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            accepts_srv.fetch_add(1, Ordering::Relaxed);
            let mut preface = [0u8; 24];
            conn.read_exact(&mut preface).expect("preface");
            write_frame(&mut conn, 4, 0, 0, &[]);
            let mut replied = 0usize;
            while replied < 2 {
                let mut head = [0u8; 9];
                if conn.read_exact(&mut head).is_err() {
                    break;
                }
                let len = ((head[0] as usize) << 16) | ((head[1] as usize) << 8) | head[2] as usize;
                let mut payload = vec![0u8; len];
                if len > 0 {
                    conn.read_exact(&mut payload).expect("payload");
                }
                let kind = head[3];
                let flags = head[4];
                let sid = u32::from_be_bytes([head[5] & 0x7f, head[6], head[7], head[8]]);
                if kind == 4 && (flags & 0x1) == 0 {
                    write_frame(&mut conn, 4, 1, 0, &[]);
                } else if (kind == 1 || kind == 0) && (flags & 0x1) != 0 {
                    write_frame(&mut conn, 1, 0x5, sid, &[0x88]);
                    replied += 1;
                }
            }
        });

        let pool = H2ConnectionPool::new();
        let mut settings = RepeaterSettings::default();
        settings.h2_reuse = true;
        let svc = HttpService::new("127.0.0.1", port, false);
        let cancel = CancelToken::new();

        for _ in 0..2 {
            let prep = prepare_request(
                b"GET /h2 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                svc.clone(),
                HttpMode::Http2IgnoreAlpn,
                false,
                settings,
                None,
                Vec::new(),
            );
            let res = send_request_with_pools(&prep, &cancel, None, Some(&pool), false, None)
                .expect("h2 pooled send");
            assert_eq!(res.response.status_code(), 200);
            assert!(res.used_http2);
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        drop(pool);
        let _ = server.join();
    }
}
