//! Dynamic outbound HTTP/1.1, HTTPS, WebSocket, and raw CONNECT tunnel transport
//! with platform trust for dynamic targets and a separate CA for fixed services.
use super::{
    Body, Bytes, Either, Full, Incoming, Method, ProxyListener, RESPONSE_LIMIT, Request, Result,
    Route, ServiceTls, StatusCode, TokioIo, header, timed,
};
use crate::core::{
    http_service::HttpService,
    upstream_proxy::{ProxyType, UpstreamProxy, select_first},
};
use crate::proxy::memory_guard;
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use hyper::{body::Frame, client::conn::http1, http::response::Parts};
use indexmap::IndexMap;
use rustls_platform_verifier::BuilderVerifierExt;
use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    task::JoinHandle,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, Error as TlsError, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName,
    },
};

pub(super) trait Stream: AsyncRead + AsyncWrite + Send + Sync + Unpin {}
impl<S: AsyncRead + AsyncWrite + Send + Sync + Unpin> Stream for S {}

/// Resolved upstream target for an exchange, tunnel, or WebSocket upgrade.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Target {
    pub host: String,
    pub port: u16,
    pub secure: bool,
}

impl Target {
    pub(super) fn authority(&self) -> String {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.secure { 443 } else { 80 };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    pub(super) fn host_port(&self) -> String {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{host}:{}", self.port)
    }

    pub(super) fn origin(&self) -> String {
        let scheme = if self.secure { "https" } else { "http" };
        format!("{scheme}://{}", self.authority())
    }

    pub(super) fn as_http_service(&self) -> HttpService {
        HttpService::new(
            self.host.trim_start_matches('[').trim_end_matches(']'),
            self.port,
            self.secure,
        )
    }
}

// The proxy's own signing CA is never added to the upstream trust store.
// A platform verifier initialization failure must not enable unverified TLS.
static DYNAMIC_TLS_CONNECTOR: LazyLock<std::result::Result<TlsConnector, TlsError>> =
    LazyLock::new(|| {
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_platform_verifier()?
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsConnector::from(Arc::new(cfg)))
    });

pub(super) fn certificate_error(error: &(dyn std::error::Error + 'static)) -> bool {
    let tls = error.downcast_ref::<TlsError>().or_else(|| {
        error
            .downcast_ref::<std::io::Error>()?
            .get_ref()?
            .downcast_ref::<TlsError>()
    });
    matches!(
        tls,
        Some(TlsError::InvalidCertificate(_) | TlsError::NoCertificatesPresented)
    )
}

fn is_tls_unexpected_eof(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if let Some(io_err) = error.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::UnexpectedEof
        {
            return true;
        }
        match error.source() {
            Some(next) => error = next,
            None => return false,
        }
    }
}

#[derive(Clone)]
pub(super) struct Tls {
    connector: TlsConnector,
    name: ServerName<'static>,
}

impl Tls {
    pub(super) fn from_listener(cfg: &ProxyListener) -> Result<Option<Self>> {
        let name = match cfg.service_tls {
            ServiceTls::Off => return Ok(None),
            ServiceTls::Localhost => ServerName::try_from("localhost")?,
            ServiceTls::Address => {
                let raw = cfg
                    .redirect_host
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']');
                if let Ok(ip) = raw.parse::<IpAddr>() {
                    ServerName::from(ip)
                } else {
                    ServerName::try_from(raw.to_string())?
                }
            }
        };
        let ca = cfg
            .service_ca
            .as_ref()
            .ok_or("Choose the local service CA under Request handling.")?;
        let mut roots = RootCertStore::empty();
        roots.add(ca.0.clone().into())?;
        let mut client =
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Some(Self {
            connector: TlsConnector::from(Arc::new(client)),
            name,
        }))
    }
}

fn server_name_for(host: &str) -> Result<ServerName<'static>> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        Ok(ServerName::from(ip))
    } else {
        Ok(ServerName::try_from(clean.to_string())?)
    }
}

pub(super) fn matching_upstream_proxy(
    proxies: &[UpstreamProxy],
    target: &Target,
) -> Option<UpstreamProxy> {
    let svc = target.as_http_service();
    select_first(proxies, &svc).cloned()
}

fn proxy_auth_header(proxy: &UpstreamProxy) -> Option<String> {
    if proxy.user.is_empty() && proxy.pass.is_empty() {
        return None;
    }
    let creds = format!("{}:{}", proxy.user, proxy.pass);
    Some(format!("Basic {}", STANDARD.encode(creds.as_bytes())))
}

async fn connect_tcp_host(host: &str, port: u16) -> Result<(TcpStream, Option<IpAddr>)> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    let socket = if let Ok(ip) = clean.parse::<IpAddr>() {
        TcpStream::connect(SocketAddr::new(ip, port)).await?
    } else {
        TcpStream::connect((clean, port)).await?
    };
    let peer = socket.peer_addr().ok().map(|addr| addr.ip());
    Ok((socket, peer))
}

/// Shared TCP tunnel for HTTPS clients that perform their own TLS verification.
pub(crate) async fn connect_https_tunnel(
    proxy: &UpstreamProxy,
    service: &HttpService,
) -> Result<TcpStream> {
    let target = Target {
        host: service.host().to_owned(),
        port: service.port(),
        secure: true,
    };
    let (socket, _) = match proxy.kind {
        ProxyType::Http => connect_via_http_tunnel(proxy, &target).await?,
        ProxyType::Socks => connect_via_socks5(proxy, &target).await?,
    };
    Ok(socket)
}

async fn connect_via_http_tunnel(
    proxy: &UpstreamProxy,
    target: &Target,
) -> Result<(TcpStream, Option<IpAddr>)> {
    let (mut socket, peer) = connect_tcp_host(&proxy.host, proxy.port).await?;
    let authority = target.host_port();
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = proxy_auth_header(proxy) {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    socket.write_all(req.as_bytes()).await?;
    socket.flush().await?;

    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while head.len() < 16 * 1024 {
        let n = socket.read(&mut byte).await?;
        if n == 0 {
            return Err("Upstream proxy closed connection during CONNECT".into());
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let first_line = std::str::from_utf8(&head)
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or_default();
    let status: u16 = first_line
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(format!("Upstream proxy CONNECT failed: {first_line}").into());
    }
    Ok((socket, peer))
}

async fn connect_via_socks5(
    proxy: &UpstreamProxy,
    target: &Target,
) -> Result<(TcpStream, Option<IpAddr>)> {
    let (mut socket, peer) = connect_tcp_host(&proxy.host, proxy.port).await?;
    let use_auth = !proxy.user.is_empty() || !proxy.pass.is_empty();
    if use_auth {
        socket.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        socket.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    socket.flush().await?;

    let mut greeting = [0u8; 2];
    socket.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        return Err("Invalid SOCKS5 proxy response".into());
    }
    match greeting[1] {
        0x00 => {}
        0x02 if use_auth => {
            let user = proxy.user.as_bytes();
            let pass = proxy.pass.as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err("SOCKS5 credentials exceed 255 bytes".into());
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(0x01);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
            socket.write_all(&auth).await?;
            socket.flush().await?;
            let mut resp = [0u8; 2];
            socket.read_exact(&mut resp).await?;
            if resp[1] != 0x00 {
                return Err("SOCKS5 authentication failed".into());
            }
        }
        _ => return Err("SOCKS5 proxy rejected authentication method".into()),
    }

    let clean = target
        .host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let mut req = vec![0x05, 0x01, 0x00];
    match clean.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let bytes = clean.as_bytes();
            if bytes.len() > 255 {
                return Err("Target hostname exceeds SOCKS5 limit".into());
            }
            req.push(0x03);
            req.push(bytes.len() as u8);
            req.extend_from_slice(bytes);
        }
    }
    req.extend_from_slice(&target.port.to_be_bytes());
    socket.write_all(&req).await?;
    socket.flush().await?;

    let mut hdr = [0u8; 4];
    socket.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!("SOCKS5 connect rejected (code {})", hdr[1]).into());
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            socket.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            socket.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            socket.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            socket.read_exact(&mut skip).await?;
        }
        _ => return Err("Unsupported SOCKS5 reply address type".into()),
    }
    Ok((socket, peer))
}

impl Route {
    pub(super) fn service_authority(&self) -> String {
        if let Some(override_target) = &self.upstream_override {
            if self
                .service_tls
                .as_ref()
                .is_some_and(|tls| matches!(tls.name, ServerName::DnsName(_)))
            {
                format!("localhost:{}", override_target.port)
            } else {
                override_target.host_port()
            }
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Open a raw TCP tunnel to `target` (used for TLS pass-through and WebSockets),
    /// respecting configured upstream HTTP/SOCKS proxies.
    pub(super) async fn connect_raw_tunnel(
        &self,
        target: &Target,
    ) -> Result<(TcpStream, Option<IpAddr>)> {
        let proxy = {
            let live = self.live.read().unwrap_or_else(|e| e.into_inner());
            matching_upstream_proxy(&live.upstream_proxies, target)
        };
        match proxy {
            Some(p) if p.kind == ProxyType::Http => connect_via_http_tunnel(&p, target).await,
            Some(p) if p.kind == ProxyType::Socks => connect_via_socks5(&p, target).await,
            _ => connect_tcp_host(&target.host, target.port).await,
        }
    }

    /// Connect to `target` over TCP + optional TLS (strict local service CA if configured
    /// on a fixed redirect, or permissive SNI TLS for dynamic third-party HTTPS/WSS targets).
    pub(super) async fn connect_target(
        &self,
        target: &Target,
    ) -> Result<(Box<dyn Stream>, Option<IpAddr>, Option<UpstreamProxy>)> {
        let proxy = {
            let live = self.live.read().unwrap_or_else(|e| e.into_inner());
            matching_upstream_proxy(&live.upstream_proxies, target)
        };
        let (socket, peer) = if let Some(p) = &proxy
            && !target.secure
            && p.kind == ProxyType::Http
        {
            connect_tcp_host(&p.host, p.port).await?
        } else {
            match &proxy {
                Some(p) if p.kind == ProxyType::Http => connect_via_http_tunnel(p, target).await?,
                Some(p) if p.kind == ProxyType::Socks => connect_via_socks5(p, target).await?,
                _ => connect_tcp_host(&target.host, target.port).await?,
            }
        };

        let is_fixed_override = self
            .upstream_override
            .as_ref()
            .is_some_and(|ov| ov.host == target.host && ov.port == target.port);
        if is_fixed_override {
            if let Some(tls) = &self.service_tls {
                let stream = tls.connector.connect(tls.name.clone(), socket).await?;
                return Ok((Box::new(stream), peer, proxy));
            }
        }
        if target.secure {
            let name = server_name_for(&target.host)?;
            let connector = DYNAMIC_TLS_CONNECTOR.as_ref().map_err(Clone::clone)?;
            let stream = connector.connect(name, socket).await?;
            Ok((Box::new(stream), peer, proxy))
        } else {
            Ok((Box::new(socket), peer, proxy))
        }
    }
}

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_POOLED_HOSTS: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolKey {
    host: String,
    port: u16,
    secure: bool,
    proxy: Option<(ProxyType, String, u16)>,
}

impl PoolKey {
    fn new(target: &Target, proxy: Option<&UpstreamProxy>) -> Self {
        Self {
            host: target.host.to_ascii_lowercase(),
            port: target.port,
            secure: target.secure,
            proxy: proxy.map(|p| (p.kind, p.host.to_ascii_lowercase(), p.port)),
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Pool(Arc<Mutex<IndexMap<PoolKey, Client>>>);

struct Client {
    sender: http1::SendRequest<Full<Bytes>>,
    driver: JoinHandle<hyper::Result<()>>,
    expiry: Option<JoinHandle<()>>,
    remote_ip: Option<IpAddr>,
}

impl Client {
    async fn connect(route: &Route, target: &Target) -> Result<(Self, Option<UpstreamProxy>)> {
        let (stream, remote_ip, proxy) = route.connect_target(target).await?;
        let (sender, driver) = http1::handshake(TokioIo::new(stream)).await?;
        Ok((
            Self {
                sender,
                driver: crate::core::resource_pool::spawn_async_managed(driver),
                expiry: None,
                remote_ip,
            },
            proxy,
        ))
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Some(expiry) = self.expiry.take() {
            expiry.abort();
        }
        // Also cancel in-flight I/O on a deadline or an oversized response.
        self.driver.abort();
    }
}

// Pull events only as fast as the downstream socket accepts them. Dropping
// the response also stops the upstream driver, including on disconnect.
pub(super) struct Events {
    _client: Client,
    body: Incoming,
    pub active: Option<Arc<AtomicBool>>,
}

impl Body for Events {
    type Data = Bytes;
    type Error = hyper::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<hyper::Result<Frame<Bytes>>>> {
        match Pin::new(&mut self.body).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) if frame.is_trailers() => Poll::Ready(None),
            other => other,
        }
    }
}
impl Drop for Events {
    fn drop(&mut self) {
        if let Some(active) = &self.active {
            active.store(false, Ordering::Relaxed);
        }
    }
}

impl Pool {
    fn take(&self, key: &PoolKey) -> Option<Client> {
        let mut client = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shift_remove(key)?;
        if let Some(expiry) = client.expiry.take() {
            expiry.abort();
        }
        (!client.driver.is_finished() && !client.sender.is_closed()).then_some(client)
    }

    fn park(&self, key: PoolKey, mut client: Client) {
        let driver = client.driver.abort_handle();
        let map = Arc::downgrade(&self.0);
        let expiry_key = key.clone();
        client.expiry = Some(crate::core::resource_pool::spawn_async_managed(async move {
            tokio::time::sleep(IDLE_TIMEOUT).await;
            driver.abort();
            if let Some(map) = map.upgrade() {
                map.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .shift_remove(&expiry_key);
            }
        }));
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_POOLED_HOSTS && !guard.contains_key(&key) {
            // IndexMap preserves insertion order, so index 0 is the oldest idle host.
            let _ = guard.shift_remove_index(0);
        }
        guard.insert(key, client);
    }

    pub(super) async fn exchange(
        &self,
        route: &Route,
        target: &Target,
        mut request: Request<Full<Bytes>>,
        reuse: bool,
    ) -> Result<(Parts, Either<Bytes, Events>, Option<IpAddr>, bool)> {
        let options = route.http;
        let timeouts = options.timeouts;
        let head = request.method() == Method::HEAD;
        let can_stream = options.stream_events && !head;

        let active_proxy = {
            let live = route.live.read().unwrap_or_else(|e| e.into_inner());
            matching_upstream_proxy(&live.upstream_proxies, target)
        };
        if !target.secure
            && let Some(proxy) = &active_proxy
            && proxy.kind == ProxyType::Http
        {
            // Plain HTTP over an upstream HTTP proxy requires absolute-form request-target.
            let path_and_query = request
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/");
            let abs = format!("http://{}{path_and_query}", target.authority());
            if let Ok(uri) = abs.parse() {
                *request.uri_mut() = uri;
            }
            if let Some(auth) = proxy_auth_header(proxy)
                && let Ok(val) = auth.parse()
            {
                request
                    .headers_mut()
                    .insert(header::PROXY_AUTHORIZATION, val);
            }
        }

        let pool_key = PoolKey::new(target, active_proxy.as_ref());
        let mut idle = if reuse { self.take(&pool_key) } else { None };
        let (client, reply) = loop {
            let Some(mut client) = idle.take() else {
                let (mut fresh, _) =
                    timed(timeouts.connect, Client::connect(route, target)).await??;
                let reply = timed(timeouts.normal, fresh.sender.send_request(request)).await??;
                break (fresh, reply);
            };
            if timed(timeouts.normal, client.sender.ready())
                .await?
                .is_err()
            {
                continue;
            }
            match timed(timeouts.normal, client.sender.try_send_request(request)).await? {
                Ok(reply) => break (client, reply),
                // Hyper returns the request only if it was never dispatched.
                // Never repeat a request the service might already have seen.
                Err(mut error) => match error.take_message() {
                    Some(unsent) => request = unsent,
                    None => return Err(error.into_error().into()),
                },
            }
        };
        let remote_ip = client.remote_ip;
        let (parts, body) = reply.into_parts();
        if can_stream
            && parts.status == StatusCode::OK
            && parts
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(';')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .eq_ignore_ascii_case("text/event-stream")
                })
        {
            return Ok((
                parts,
                Either::Right(Events {
                    _client: client,
                    body,
                    active: None,
                }),
                remote_ip,
                false,
            ));
        }
        let open_ended = !head
            && !body.is_end_stream()
            && !parts.headers.contains_key(header::CONTENT_LENGTH)
            && !parts.headers.contains_key(header::TRANSFER_ENCODING);
        let quiet = if open_ended && timeouts.open_ended != 0 {
            timeouts.open_ended
        } else {
            timeouts.normal
        };
        let capture_limit = memory_guard::effective_body_capture_limit(RESPONSE_LIMIT);
        let declared_len = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let mut body = body;
        let mut bytes = Vec::new();
        let mut truncated = false;
        let mut seen: u64 = 0;
        // Restart the idle budget after each frame. Only an unframed response
        // can finish on silence. Never reuse that socket for another request.
        loop {
            match timed(quiet, body.frame()).await {
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        seen = seen.saturating_add(data.len() as u64);
                        let room = capture_limit.saturating_sub(bytes.len());
                        if data.len() > room {
                            bytes.extend_from_slice(&data[..room]);
                            truncated = true;
                            break;
                        }
                        bytes.extend_from_slice(&data);
                    }
                }
                Ok(Some(Err(err))) if open_ended && is_tls_unexpected_eof(&err) => {
                    // Peer closed TLS socket without close_notify on a close-delimited body.
                    break;
                }
                Ok(Some(Err(err))) => return Err(err.into()),
                Ok(None) => break,
                Err(_) if open_ended => break,
                Err(elapsed) => return Err(elapsed.into()),
            }
        }
        if truncated {
            let actual = declared_len.filter(|&len| len >= seen);
            memory_guard::append_truncation_marker(&mut bytes, capture_limit as u64, actual);
        }
        if reuse
            && !open_ended
            && !truncated
            && parts.version == hyper::Version::HTTP_11
            && !client.sender.is_closed()
        {
            self.park(pool_key, client);
        }
        Ok((parts, Either::Left(bytes.into()), remote_ip, truncated))
    }
}
