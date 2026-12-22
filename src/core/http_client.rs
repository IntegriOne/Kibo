//! HTTP/1 response framing and representation decoding from HttpClient.
//! The input is a byte slice from an existing capture. No socket is opened.
//!
//! Consolidation note (`script::body_decoder`): `decode_body`/`unpack` here share the same
//! right-to-left `Content-Encoding` pipeline (`gzip`/`x-gzip`, `deflate` with zlib/raw fallback,
//! `br`), per-layer byte limit, and unchanged-body behavior on error/unknown encoding as
//! `crate::script::body_decoder::{unpack, decode}`. Unlike `body_decoder`, this module retains
//! `DecodeError::{TooLarge, Invalid}`, skips chunked bodies with `Transfer-Encoding`, and uses
//! `saturating_add` on `usize` limits; at integration `body_decoder` can delegate directly to
//! `decode_body`.
use super::{
    http_message::HttpMessage, http_service::HttpService, network_config::NetworkConfig,
    request_writer::RequestWriter, start_gate::StartGate,
};
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use std::{
    io::{self, Read},
    net::{IpAddr, Shutdown, TcpStream, ToSocketAddrs},
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const CHUNK_LINE_LIMIT: usize = 8192;
pub const HEADER_LIMIT: usize = 512 * 1024;
pub const CREDENTIAL_HEADERS: [&str; 3] = ["Authorization", "Proxy-Authorization", "Cookie"];

pub fn same_origin(a: &HttpService, b: &HttpService) -> bool {
    a.host().eq_ignore_ascii_case(b.host())
        && a.port() == b.port()
        && a.is_secure() == b.is_secure()
}

/// Ownership handle binding cancellation directly to one in-flight HTTP transaction.
#[derive(Clone, Default)]
pub struct CancelHandle {
    cancelled: Arc<AtomicBool>,
    socket: Arc<Mutex<Option<TcpStream>>>,
}

impl CancelHandle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Cancel the owning transaction and close its active socket immediately.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let sock = self.socket.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(stream) = sock {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    fn bind(&self, stream: &TcpStream) {
        if let Ok(cloned) = stream.try_clone() {
            *self.socket.lock().unwrap_or_else(|e| e.into_inner()) = Some(cloned);
            if self.is_cancelled() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }

    fn clear(&self) {
        *self.socket.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Structured HTTP exchange outcome carrying response bytes, timing, notes, and errors.
#[derive(Clone, Debug, Default)]
pub struct SendOutcome {
    pub response: Option<HttpMessage>,
    pub remote_ip: String,
    pub millis: i64,
    pub sent_at: i64,
    pub first_byte_millis: i64,
    pub error: String,
    pub note: String,
}

impl SendOutcome {
    pub fn ok(&self) -> bool {
        self.error.is_empty() && self.response.is_some()
    }
}

/// Extract the prohibited header name reported by an HTTP/2 client error, if any.
pub fn refused_header(error: &str) -> Option<&str> {
    let prefix = "Prohibited header name '";
    let start = error.find(prefix)? + prefix.len();
    let end = error[start..].find('\'')?;
    Some(&error[start..start + end])
}

/// Only safe, idempotent methods may automatically retry over HTTP/1.1 when HTTP/2 refuses a header.
pub fn safe_to_repeat(request: &HttpMessage) -> bool {
    let method = request.method();
    method.is_empty()
        || method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS")
        || method.eq_ignore_ascii_case("TRACE")
}

/// Retry idempotent requests once over HTTP/1.1 when an HTTP/2 answer carried a prohibited header;
/// non-idempotent requests are never sent twice and report why.
pub fn over_http1_if_refused<F>(
    service: &HttpService,
    request: &HttpMessage,
    mut refused: SendOutcome,
    retry_http1: F,
) -> SendOutcome
where
    F: FnOnce(&HttpService, &HttpMessage) -> SendOutcome,
{
    let Some(header) = refused_header(&refused.error).map(str::to_owned) else {
        return refused;
    };
    if safe_to_repeat(request) {
        let mut again = retry_http1(service, request);
        if again.ok() {
            again.note = format!(
                "The server answered over HTTP/2 with a '{header}' header, which HTTP/2 does not allow and the HTTP/2 client refuses. The request was sent again over HTTP/1.1, and that answer is shown."
            );
            return again;
        }
        return refused;
    }
    let method = request.method();
    refused.response = None;
    refused.error = format!(
        "The server answered over HTTP/2 with a '{header}' header, which HTTP/2 does not allow, and the HTTP/2 client refused the answer. The request did reach the server; it was not sent again because a {method} request may change something. To see the answer, send it over HTTP/1.1."
    );
    refused
}

/// Send an HTTP/1.x request with optional [`RequestWriter`], [`StartGate`], and [`CancelHandle`].
pub fn send_http1_with_hooks(
    service: &HttpService,
    request: &HttpMessage,
    connect_timeout: Duration,
    read_timeout: Duration,
    writer: Option<&dyn RequestWriter>,
    gate: Option<&dyn StartGate>,
    cancel: Option<&CancelHandle>,
) -> SendOutcome {
    if cancel.is_some_and(CancelHandle::is_cancelled) {
        return SendOutcome {
            first_byte_millis: -1,
            error: "Cancelled before it was sent".into(),
            ..Default::default()
        };
    }
    if let Some(gate) = gate
        && !gate.await_start()
    {
        return SendOutcome {
            first_byte_millis: -1,
            error: "Cancelled before it was sent".into(),
            ..Default::default()
        };
    }
    if cancel.is_some_and(CancelHandle::is_cancelled) {
        return SendOutcome {
            first_byte_millis: -1,
            error: "Cancelled before it was sent".into(),
            ..Default::default()
        };
    }

    let started = Instant::now();
    let sent_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64;

    let stream = match connect_tcp_any(service.host(), service.port(), connect_timeout) {
        Ok(s) => s,
        Err(error) => {
            return SendOutcome {
                first_byte_millis: -1,
                sent_at,
                millis: started.elapsed().as_millis().min(i64::MAX as u128) as i64,
                error,
                ..Default::default()
            };
        }
    };
    if let Some(c) = cancel {
        c.bind(&stream);
        if c.is_cancelled() {
            c.clear();
            return SendOutcome {
                first_byte_millis: -1,
                sent_at,
                millis: started.elapsed().as_millis().min(i64::MAX as u128) as i64,
                error: "Cancelled".into(),
                ..Default::default()
            };
        }
    }
    drop(stream.set_nodelay(true));
    if let Err(err) = stream
        .set_read_timeout(Some(read_timeout))
        .and_then(|()| stream.set_write_timeout(Some(read_timeout)))
    {
        if let Some(c) = cancel {
            c.clear();
        }
        return SendOutcome {
            first_byte_millis: -1,
            sent_at,
            millis: started.elapsed().as_millis().min(i64::MAX as u128) as i64,
            error: format!("failed to configure socket timeouts: {err}"),
            ..Default::default()
        };
    }

    let remote_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default();
    let mut outbound = request.clone();
    if outbound.header("Connection").is_none() {
        outbound.set_header("Connection", "close");
    }
    let method = request.method();

    let exchange = if service.is_secure() {
        match open_tls_stream(stream, service.host()) {
            Ok(mut tls) => {
                exchange_with_hooks_io(&mut tls, outbound.raw(), &method, writer, cancel, started)
            }
            Err(err) => Err((-1, err)),
        }
    } else {
        let mut plain = stream;
        exchange_with_hooks_io(&mut plain, outbound.raw(), &method, writer, cancel, started)
    };
    if let Some(c) = cancel {
        c.clear();
    }
    let (parsed, first_byte_ms) = match exchange {
        Ok(ok) => ok,
        Err((first_byte_ms, error)) => {
            return SendOutcome {
                remote_ip,
                sent_at,
                first_byte_millis: first_byte_ms,
                millis: started.elapsed().as_millis().min(i64::MAX as u128) as i64,
                error,
                ..Default::default()
            };
        }
    };
    SendOutcome {
        response: Some(parsed),
        remote_ip,
        sent_at,
        first_byte_millis: first_byte_ms,
        millis: started.elapsed().as_millis().min(i64::MAX as u128) as i64,
        error: String::new(),
        note: String::new(),
    }
}

pub fn normalise_line_endings(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut offset = 0;
    for line in raw.split_inclusive(|&b| b == b'\n') {
        let Some(text) = line.strip_suffix(b"\n") else {
            out.extend_from_slice(line);
            break;
        };
        let text = text.strip_suffix(b"\r").unwrap_or(text);
        out.extend_from_slice(text);
        out.extend_from_slice(b"\r\n");
        offset += line.len();
        if text.is_empty() {
            out.extend_from_slice(&raw[offset..]);
            break;
        }
    }
    out
}

pub fn closes(message: &HttpMessage) -> bool {
    let connection = message.headers("Connection").join(",");
    let has = |value: &str| {
        connection
            .split(',')
            .any(|v| v.trim().eq_ignore_ascii_case(value))
    };
    has("close") || (message.start_line().contains("HTTP/1.0") && !has("keep-alive"))
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub body: usize,
    pub unpack: usize,
}
impl Limits {
    /// Pass the application's memory budget in place of the JVM heap ceiling.
    pub fn for_budget(bytes: usize) -> Self {
        Self {
            body: (bytes / 16).clamp(4 << 20, 256 << 20),
            unpack: (bytes / 8).clamp(16 << 20, 512 << 20),
        }
    }
}

#[derive(Clone, Copy)]
pub struct ReadOptions {
    pub limits: Limits,
    pub stream_url: bool,
    pub stream_events: bool,
    pub strip_chunked: bool,
    pub store_streams: bool,
    pub understand_continue: bool,
    pub remove_continue: bool,
    pub unpack: bool,
}
impl ReadOptions {
    pub fn from_config(config: &NetworkConfig, limits: Limits, stream_url: bool) -> Self {
        Self {
            limits,
            stream_url,
            stream_events: config.event_streams_stream(),
            strip_chunked: config.strips_chunked(),
            store_streams: config.stores_streams(),
            understand_continue: config.understands_100(),
            remove_continue: config.removes_100(),
            unpack: true,
        }
    }
}

#[derive(Debug)]
pub enum DecodeError {
    TooLarge,
    Invalid(io::Error),
}
impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("The decoded body is over the limit."),
            Self::Invalid(error) => write!(f, "Cannot decode response body ({error})"),
        }
    }
}
impl std::error::Error for DecodeError {}

fn limited(mut input: impl Read, max: usize) -> Result<Vec<u8>, DecodeError> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let room = max - data.len();
        let read_len = buffer.len().min(room.saturating_add(1));
        match input.read(&mut buffer[..read_len]) {
            Ok(0) => return Ok(data),
            Ok(n) if n > room => return Err(DecodeError::TooLarge),
            Ok(n) => data.extend_from_slice(&buffer[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DecodeError::Invalid(e)),
        }
    }
}

/// Undo Content-Encoding layers from right to left. Apply the limit to every
/// intermediate buffer. An unknown encoding leaves the whole representation alone.
pub fn decode_body(
    encoding: &str,
    body: &[u8],
    max: usize,
) -> Result<Option<Vec<u8>>, DecodeError> {
    let mut decoded: Option<Vec<u8>> = None;
    for name in encoding.rsplit(',') {
        let input = decoded.as_deref().unwrap_or(body);
        let next = match name.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => continue,
            "gzip" | "x-gzip" => limited(MultiGzDecoder::new(input), max)?,
            "deflate" => match limited(ZlibDecoder::new(input), max) {
                Err(DecodeError::Invalid(_)) => limited(DeflateDecoder::new(input), max)?,
                result => result?,
            },
            "br" => limited(brotli::Decompressor::new(input, 8192), max)?,
            _ => return Ok(None),
        };
        decoded = Some(next);
    }
    Ok(decoded)
}

pub fn unpack(message: &mut HttpMessage, max: usize) -> Result<bool, DecodeError> {
    if message.body().is_empty() || message.has_header("Transfer-Encoding") {
        return Ok(false);
    }
    let encoding = message.headers("Content-Encoding").join(",");
    let Some(plain) = decode_body(&encoding, message.body(), max)? else {
        return Ok(false);
    };
    let mut head = HttpMessage::new(message.raw()[..message.body_offset()].to_vec());
    head.remove_header("Content-Encoding");
    head.set_header("Content-Length", &plain.len().to_string());
    head.set_body(&plain);
    *message = head;
    Ok(true)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyState {
    Complete,
    Incomplete,
    LimitReached,
    OmittedStream,
}
pub struct Response {
    pub message: HttpMessage,
    pub interim: Option<HttpMessage>,
    /// Offset of the next message within the original input when framed.
    pub consumed: usize,
    pub framed: bool,
    pub endless: bool,
    pub state: BodyState,
    pub decode_error: Option<DecodeError>,
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn read_head(input: &mut &[u8]) -> io::Result<HttpMessage> {
    let mut size = 0;
    for line in input[..input.len().min(HEADER_LIMIT)].split_inclusive(|&b| b == b'\n') {
        size += line.len();
        if line == b"\r\n" || line == b"\n" {
            let (header, rest) = input.split_at(size);
            let message = HttpMessage::new(normalise_line_endings(header));
            if message.status_code() == 0 || !message.start_line().starts_with("HTTP/") {
                return Err(invalid("Missing HTTP status line."));
            }
            *input = rest;
            return Ok(message);
        }
    }
    if input.len() >= HEADER_LIMIT {
        return Err(invalid("HTTP headers exceed 512 KiB."));
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "Missing end of HTTP headers.",
    ))
}

fn content_length(message: &HttpMessage) -> io::Result<Option<usize>> {
    let mut length = None;
    for field in message.headers("Content-Length") {
        for value in field.split(',').map(str::trim) {
            if !value.bytes().all(|ch| ch.is_ascii_digit()) {
                return Err(invalid("Invalid Content-Length."));
            }
            let n = value
                .parse::<usize>()
                .map_err(|_| invalid("Invalid Content-Length."))?;
            if length.is_some_and(|old| old != n) {
                return Err(invalid("Conflicting Content-Length fields."));
            }
            length = Some(n);
        }
    }
    Ok(length)
}

pub fn read_chunk_line<'a>(input: &mut &'a [u8]) -> io::Result<Option<&'a [u8]>> {
    let Some(end) = input
        .iter()
        .take(CHUNK_LINE_LIMIT + 1)
        .position(|&b| b == b'\n')
    else {
        if input.len() > CHUNK_LINE_LIMIT {
            return Err(invalid("Chunk line exceeds 8192 bytes."));
        }
        return Ok(None);
    };
    let (line, rest) = input.split_at(end);
    *input = &rest[1..];
    Ok(Some(line.strip_suffix(b"\r").unwrap_or(line)))
}

struct Body {
    data: Vec<u8>,
    limit: usize,
}
impl Body {
    fn push(&mut self, bytes: &[u8]) -> bool {
        let n = bytes.len().min(self.limit - self.data.len());
        self.data.extend_from_slice(&bytes[..n]);
        n == bytes.len()
    }
    fn line(&mut self, bytes: &[u8]) -> bool {
        self.push(bytes) && self.push(b"\r\n")
    }
    fn read(&mut self, input: &mut &[u8], length: usize) -> BodyState {
        let n = length.min(input.len());
        let (data, rest) = input.split_at(n);
        *input = rest;
        if !self.push(data) {
            BodyState::LimitReached
        } else if n != length {
            BodyState::Incomplete
        } else {
            BodyState::Complete
        }
    }
    fn chunks(&mut self, input: &mut &[u8], keep: bool) -> io::Result<BodyState> {
        loop {
            let Some(line) = read_chunk_line(input)? else {
                return Ok(BodyState::Incomplete);
            };
            let digits = line
                .split(|&b| b == b';')
                .next()
                .unwrap_or_default()
                .trim_ascii();
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
                return Err(invalid("Invalid chunk size."));
            }
            let size = std::str::from_utf8(digits)
                .ok()
                .and_then(|s| usize::from_str_radix(s, 16).ok())
                .ok_or_else(|| invalid("Invalid chunk size."))?;
            if keep && !self.line(line) {
                return Ok(BodyState::LimitReached);
            }
            if size == 0 {
                let before = input.len();
                loop {
                    let Some(trailer) = read_chunk_line(input)? else {
                        return Ok(BodyState::Incomplete);
                    };
                    if before - input.len() > HEADER_LIMIT {
                        return Err(invalid("HTTP trailers exceed 512 KiB."));
                    }
                    if keep && !self.line(trailer) {
                        return Ok(BodyState::LimitReached);
                    }
                    if trailer.is_empty() {
                        return Ok(BodyState::Complete);
                    }
                }
            }
            let state = self.read(input, size);
            if state != BodyState::Complete {
                return Ok(state);
            }
            match read_chunk_line(input)? {
                Some(b"") => {}
                None => return Ok(BodyState::Incomplete),
                _ => return Err(invalid("Missing line break after HTTP chunk.")),
            }
            if keep && !self.push(b"\r\n") {
                return Ok(BodyState::LimitReached);
            }
        }
    }
}

/// Read one response and up to five preceding 100 Continue messages.
/// A saved open-ended body runs to the end of the supplied slice.
pub fn read_response(
    raw: &[u8],
    request_method: &str,
    options: ReadOptions,
) -> io::Result<Response> {
    let mut input = raw;
    let mut interim = None;
    let mut message = read_head(&mut input)?;
    if options.understand_continue {
        for _ in 0..5 {
            if message.status_code() != 100 {
                break;
            }
            if !options.remove_continue {
                interim = Some(message);
            }
            message = read_head(&mut input)?;
        }
    }
    if request_method.eq_ignore_ascii_case("HEAD")
        || matches!(message.status_code(), 100..=199 | 204 | 304)
    {
        return Ok(Response {
            message,
            interim,
            consumed: raw.len() - input.len(),
            framed: true,
            endless: false,
            state: BodyState::Complete,
            decode_error: None,
        });
    }
    let encoding = message.headers("Transfer-Encoding").join(",");
    let chunked = encoding.trim().eq_ignore_ascii_case("chunked");
    if !encoding.is_empty() && !chunked {
        return Err(invalid("Unsupported transfer coding."));
    }
    let length = content_length(&message)?;
    if chunked && length.is_some() {
        return Err(invalid("Ambiguous HTTP response framing."));
    }
    let endless = options.stream_url
        || (options.stream_events && message.content_type() == "text/event-stream");
    let keep = chunked && endless && !options.strip_chunked;
    let mut body = Body {
        data: Vec::new(),
        limit: options.limits.body,
    };
    let mut state = if chunked {
        body.chunks(&mut input, keep)?
    } else {
        let bytes = length.unwrap_or(input.len());
        body.read(&mut input, bytes)
    };
    if chunked && !keep {
        message.remove_header("Transfer-Encoding");
        message.remove_header("Trailer");
        message.set_header("Content-Length", &body.data.len().to_string());
    }
    let framed = !endless && (chunked || length.is_some()) && state == BodyState::Complete;
    if endless && !options.store_streams {
        if !body.data.is_empty() {
            state = BodyState::OmittedStream;
        }
    } else {
        message.set_body(&body.data);
    }
    drop(body);
    let decode_error = if options.unpack && state == BodyState::Complete && !keep {
        unpack(&mut message, options.limits.unpack).err()
    } else {
        None
    };
    Ok(Response {
        message,
        interim,
        consumed: raw.len() - input.len(),
        framed,
        endless,
        state,
        decode_error,
    })
}

pub fn limit_reached_note(body_limit: usize) -> String {
    if body_limit >= (1 << 20) {
        let mb = body_limit >> 20;
        format!("The response body was larger than {mb} MB; only the first {mb} MB were kept.")
    } else {
        format!(
            "The response body was larger than {body_limit} bytes; only the first {body_limit} bytes were kept."
        )
    }
}

#[derive(Debug)]
struct PermissiveHttp1Verifier;

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for PermissiveHttp1Verifier {
    fn verify_server_cert(
        &self,
        _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error>
    {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

static PERMISSIVE_TLS_CONFIG: LazyLock<Result<Arc<tokio_rustls::rustls::ClientConfig>, String>> =
    LazyLock::new(|| {
        use tokio_rustls::rustls::{self, ClientConfig};
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol config failed: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PermissiveHttp1Verifier))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(cfg))
    });

fn connect_tcp_any(host: &str, port: u16, connect_timeout: Duration) -> Result<TcpStream, String> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    let addr_str = if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    };
    let addrs: Vec<std::net::SocketAddr> = addr_str
        .to_socket_addrs()
        .map_err(|err| format!("DNS resolution failed for {addr_str}: {err}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no address resolved for {addr_str}"));
    }
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, connect_timeout) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    let err = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "no reachable address".to_owned());
    Err(format!("connect failed to {addr_str}: {err}"))
}

fn open_tls_stream(
    stream: TcpStream,
    host: &str,
) -> Result<
    tokio_rustls::rustls::StreamOwned<tokio_rustls::rustls::ClientConnection, TcpStream>,
    String,
> {
    use tokio_rustls::rustls::{ClientConnection, StreamOwned, pki_types::ServerName};

    let cfg = PERMISSIVE_TLS_CONFIG.as_ref().map_err(Clone::clone)?;
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    let server_name = if let Ok(ip) = clean.parse::<IpAddr>() {
        ServerName::from(ip)
    } else {
        ServerName::try_from(clean.to_owned())
            .map_err(|e| format!("invalid TLS server name '{clean}': {e}"))?
    };
    let conn = ClientConnection::new(Arc::clone(cfg), server_name)
        .map_err(|e| format!("TLS init failed: {e}"))?;
    let mut tls = StreamOwned::new(conn, stream);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("TLS handshake failed for '{clean}': {e}"))?;
    }
    Ok(tls)
}

/// Returns true for TLS/TCP end-of-stream errors that occur when a peer closes a
/// connection after delivering HTTP response bytes without sending TLS `close_notify`.
fn is_graceful_read_eof(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

fn find_final_header_end(raw: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    for _ in 0..6 {
        let slice = &raw[offset..];
        let crlf = slice.windows(4).position(|w| w == b"\r\n\r\n");
        let lf = slice.windows(2).position(|w| w == b"\n\n");
        let (rel, sep_len) = match (crlf, lf) {
            (Some(a), Some(b)) => {
                if a <= b {
                    (a, 4)
                } else {
                    (b, 2)
                }
            }
            (Some(a), None) => (a, 4),
            (None, Some(b)) => (b, 2),
            (None, None) => return None,
        };
        let end = offset + rel + sep_len;
        let head_line_end = slice.iter().position(|&b| b == b'\n').unwrap_or(rel);
        let status_code = std::str::from_utf8(&slice[..head_line_end])
            .ok()
            .and_then(|line| {
                let mut parts = line.split_ascii_whitespace();
                let proto = parts.next()?;
                if !proto.starts_with("HTTP/") {
                    return None;
                }
                parts.next()?.parse::<u16>().ok()
            })
            .unwrap_or(0);
        if matches!(status_code, 100 | 102 | 103) {
            offset = end;
            continue;
        }
        return Some(end);
    }
    None
}

fn chunked_body_complete(mut input: &[u8]) -> bool {
    loop {
        let Ok(Some(line)) = read_chunk_line(&mut input) else {
            return false;
        };
        let digits = line
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
            return false;
        }
        let Ok(size_str) = std::str::from_utf8(digits) else {
            return false;
        };
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            return false;
        };
        if size == 0 {
            loop {
                match read_chunk_line(&mut input) {
                    Ok(Some(b"")) => return true,
                    Ok(Some(_)) => continue,
                    _ => return false,
                }
            }
        }
        if input.len() < size {
            return false;
        }
        input = &input[size..];
        if !matches!(read_chunk_line(&mut input), Ok(Some(b""))) {
            return false;
        }
    }
}

fn http1_response_complete(raw: &[u8], method: &str) -> bool {
    let Some(header_end) = find_final_header_end(raw) else {
        return false;
    };
    let head = HttpMessage::new(normalise_line_endings(&raw[..header_end]));
    let status = head.status_code();
    if method.eq_ignore_ascii_case("HEAD") || matches!(status, 100..=199 | 204 | 304) {
        return true;
    }
    let te = head.headers("Transfer-Encoding").join(",");
    if te.to_ascii_lowercase().contains("chunked") {
        return chunked_body_complete(&raw[header_end..]);
    }
    if let Ok(Some(len)) = content_length(&head) {
        return raw.len() >= header_end.saturating_add(len);
    }
    false
}

fn read_http1_stream<S: Read>(
    stream: &mut S,
    method: &str,
    started: Instant,
    cancel: Option<&CancelHandle>,
) -> Result<(Vec<u8>, i64), (i64, String)> {
    let mut raw_resp = Vec::new();
    let mut buf = [0u8; 8192];
    let mut first_byte_ms: i64 = -1;
    let limit: usize = 16 << 20;
    loop {
        if cancel.is_some_and(CancelHandle::is_cancelled) {
            return Err((first_byte_ms, "Cancelled".into()));
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if first_byte_ms < 0 {
                    first_byte_ms = started.elapsed().as_millis().min(i64::MAX as u128) as i64;
                }
                let take = n.min(limit.saturating_sub(raw_resp.len()));
                raw_resp.extend_from_slice(&buf[..take]);
                if raw_resp.len() >= limit || http1_response_complete(&raw_resp, method) {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && !raw_resp.is_empty() =>
            {
                break;
            }
            Err(err) if is_graceful_read_eof(&err) && !raw_resp.is_empty() => {
                break;
            }
            Err(err) => {
                let cancelled = cancel.is_some_and(CancelHandle::is_cancelled);
                return Err((
                    first_byte_ms,
                    if cancelled {
                        "Cancelled".into()
                    } else {
                        format!("read failed: {err}")
                    },
                ));
            }
        }
    }
    if raw_resp.is_empty() {
        return Err((first_byte_ms, "Connection closed without a response".into()));
    }
    Ok((raw_resp, first_byte_ms))
}

fn exchange_with_hooks_io<S: Read + io::Write>(
    stream: &mut S,
    wire: &[u8],
    method: &str,
    writer: Option<&dyn RequestWriter>,
    cancel: Option<&CancelHandle>,
    started: Instant,
) -> Result<(HttpMessage, i64), (i64, String)> {
    let write_res = if let Some(custom) = writer {
        custom.write(stream, wire).and_then(|()| stream.flush())
    } else {
        stream.write_all(wire).and_then(|()| stream.flush())
    };
    if let Err(err) = write_res {
        let cancelled = cancel.is_some_and(CancelHandle::is_cancelled);
        return Err((
            -1,
            if cancelled {
                "Cancelled".into()
            } else {
                format!("write failed: {err}")
            },
        ));
    }
    let (raw_resp, first_byte_ms) = read_http1_stream(stream, method, started, cancel)?;
    let opts = ReadOptions::from_config(
        &NetworkConfig::default(),
        Limits::for_budget(128 << 20),
        false,
    );
    let parsed = read_response(&raw_resp, method, opts)
        .map(|r| r.message)
        .unwrap_or_else(|_| HttpMessage::new(raw_resp));
    Ok((parsed, first_byte_ms))
}

fn exchange_over_io<S: Read + io::Write>(
    stream: &mut S,
    wire: &[u8],
    method: &str,
    custom_writer: Option<&crate::race::hold::RequestWriter>,
) -> Result<(HttpMessage, i64), String> {
    let started = Instant::now();
    if let Some(writer) = custom_writer {
        writer(stream, wire).map_err(|err| format!("write failed: {err}"))?;
    } else {
        stream
            .write_all(wire)
            .and_then(|()| stream.flush())
            .map_err(|err| format!("write failed: {err}"))?;
    }

    let (raw_resp, first_byte_ms) =
        read_http1_stream(stream, method, started, None).map_err(|(_, e)| e)?;

    let opts = ReadOptions::from_config(
        &NetworkConfig::default(),
        Limits::for_budget(128 << 20),
        false,
    );
    let parsed = read_response(&raw_resp, method, opts)
        .map(|r| r.message)
        .unwrap_or_else(|_| HttpMessage::new(raw_resp));
    Ok((parsed, first_byte_ms))
}

/// Sends an HTTP/1.x request over plain TCP or TLS (when `service.is_secure()` is true)
/// and parses the response using `read_response`.
pub fn send_http1_tcp(
    service: &HttpService,
    request: &HttpMessage,
    connect_timeout: std::time::Duration,
    read_timeout: std::time::Duration,
    custom_writer: Option<&crate::race::hold::RequestWriter>,
) -> Result<(HttpMessage, String, i64), String> {
    let mut stream = connect_tcp_any(service.host(), service.port(), connect_timeout)?;
    drop(stream.set_nodelay(true));
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|err| format!("failed to set read timeout: {err}"))?;
    stream
        .set_write_timeout(Some(read_timeout))
        .map_err(|err| format!("failed to set write timeout: {err}"))?;

    let remote_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_default();

    let mut outbound = request.clone();
    if outbound.header("Connection").is_none() {
        outbound.set_header("Connection", "close");
    }
    let wire = outbound.raw();
    let method = request.method();

    if service.is_secure() {
        let mut tls = open_tls_stream(stream, service.host())?;
        let (parsed, first_byte_ms) = exchange_over_io(&mut tls, wire, &method, custom_writer)?;
        Ok((parsed, remote_ip, first_byte_ms))
    } else {
        let (parsed, first_byte_ms) = exchange_over_io(&mut stream, wire, &method, custom_writer)?;
        Ok((parsed, remote_ip, first_byte_ms))
    }
}

/// Sends an HTTP/1.x request to pre-validated `SocketAddr`s (avoiding DNS rebinding
/// TOCTOU) with an explicit raw/body byte ceiling and returns the full [`Response`]
/// including `BodyState` without silent truncation or automatic decompression.
pub fn send_http1_pinned_bounded(
    addrs: &[std::net::SocketAddr],
    service: &HttpService,
    request: &HttpMessage,
    max_body_bytes: usize,
    connect_timeout: std::time::Duration,
    read_timeout: std::time::Duration,
) -> Result<Response, String> {
    if addrs.is_empty() {
        return Err("no pre-validated address supplied".into());
    }
    let mut last_err = None;
    let mut stream = None;
    for &addr in addrs {
        match TcpStream::connect_timeout(&addr, connect_timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        let err = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no reachable address".to_owned());
        format!("connect failed: {err}")
    })?;
    drop(stream.set_nodelay(true));
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|err| format!("failed to set read timeout: {err}"))?;
    stream
        .set_write_timeout(Some(read_timeout))
        .map_err(|err| format!("failed to set write timeout: {err}"))?;

    let mut outbound = request.clone();
    if outbound.header("Connection").is_none() {
        outbound.set_header("Connection", "close");
    }
    let wire = outbound.raw();
    let method = request.method();

    let raw_limit = max_body_bytes.saturating_add(64 * 1024).saturating_add(1);
    let raw_resp = if service.is_secure() {
        let mut tls = open_tls_stream(stream, service.host())?;
        read_bounded_io(&mut tls, wire, &method, raw_limit)?
    } else {
        read_bounded_io(&mut stream, wire, &method, raw_limit)?
    };

    let opts = ReadOptions {
        limits: Limits {
            body: max_body_bytes,
            unpack: max_body_bytes,
        },
        stream_url: false,
        stream_events: false,
        strip_chunked: true,
        store_streams: true,
        understand_continue: true,
        remove_continue: true,
        unpack: false,
    };
    read_response(&raw_resp, &method, opts).map_err(|err| format!("parse response failed: {err}"))
}

fn read_bounded_io<S: Read + io::Write>(
    stream: &mut S,
    wire: &[u8],
    method: &str,
    raw_limit: usize,
) -> Result<Vec<u8>, String> {
    stream
        .write_all(wire)
        .and_then(|()| stream.flush())
        .map_err(|err| format!("write failed: {err}"))?;
    let mut raw_resp = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw_resp.extend_from_slice(&buf[..n]);
                if raw_resp.len() >= raw_limit {
                    return Err("oversize: response exceeds max body limit".into());
                }
                if http1_response_complete(&raw_resp, method) {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if is_graceful_read_eof(&err) && !raw_resp.is_empty() => break,
            Err(err) => return Err(format!("read failed: {err}")),
        }
    }
    if raw_resp.is_empty() {
        return Err("Connection closed without a response".into());
    }
    Ok(raw_resp)
}

/// Sends an HTTP/1.x request following up to `max_hops` redirects (`301`/`302`/`303`/`307`/`308`).
pub fn send_http1_with_redirects(
    service: &HttpService,
    request: &HttpMessage,
    connect_timeout: std::time::Duration,
    read_timeout: std::time::Duration,
    policy: &str,
    cookies_in_redirects: bool,
    max_hops: usize,
) -> Result<(HttpMessage, String, i64), String> {
    send_http1_with_redirects_in_scope(
        service,
        request,
        connect_timeout,
        read_timeout,
        policy,
        cookies_in_redirects,
        max_hops,
        None,
    )
}

/// Sends an HTTP/1.x request following redirects according to `policy` (`never`, `onsite`/`on-site`/`same-host`,
/// `inscope`/`in-scope`, `always`), checking `scope` for `inscope` policies.
#[allow(clippy::too_many_arguments)]
pub fn send_http1_with_redirects_in_scope(
    service: &HttpService,
    request: &HttpMessage,
    connect_timeout: std::time::Duration,
    read_timeout: std::time::Duration,
    policy: &str,
    cookies_in_redirects: bool,
    max_hops: usize,
    scope: Option<&crate::core::scope::Scope>,
) -> Result<(HttpMessage, String, i64), String> {
    send_with_redirects_inner(
        service,
        request,
        policy,
        cookies_in_redirects,
        max_hops,
        scope,
        |svc, req| send_http1_tcp(svc, req, connect_timeout, read_timeout, None),
    )
}

fn send_with_redirects_inner<F>(
    service: &HttpService,
    request: &HttpMessage,
    policy: &str,
    cookies_in_redirects: bool,
    max_hops: usize,
    scope: Option<&crate::core::scope::Scope>,
    mut send_once: F,
) -> Result<(HttpMessage, String, i64), String>
where
    F: FnMut(&HttpService, &HttpMessage) -> Result<(HttpMessage, String, i64), String>,
{
    let mut cur_service = service.clone();
    let mut cur_request = request.clone();
    let follow_onsite = policy.eq_ignore_ascii_case("onsite")
        || policy.eq_ignore_ascii_case("on-site")
        || policy.eq_ignore_ascii_case("same-host");
    let follow_inscope =
        policy.eq_ignore_ascii_case("inscope") || policy.eq_ignore_ascii_case("in-scope");
    let follow_always = policy.eq_ignore_ascii_case("always");

    let mut hop = 0usize;
    loop {
        let (resp, ip, fb) = send_once(&cur_service, &cur_request)?;
        let code = resp.status_code();
        if !(follow_onsite || follow_inscope || follow_always)
            || hop >= max_hops
            || !matches!(code, 301 | 302 | 303 | 307 | 308)
        {
            return Ok((resp, ip, fb));
        }
        let Some(location) = resp.header("Location") else {
            return Ok((resp, ip, fb));
        };
        let base_url = format!("{}{}", cur_service.url(), cur_request.request_target());
        let Ok(resolved) = url::Url::parse(&base_url).and_then(|b| b.join(location.trim())) else {
            return Ok((resp, ip, fb));
        };
        let Some(host) = resolved.host_str() else {
            return Ok((resp, ip, fb));
        };
        let secure = resolved.scheme().eq_ignore_ascii_case("https");
        let port = resolved
            .port_or_known_default()
            .unwrap_or(if secure { 443 } else { 80 });
        let next_service = HttpService::new(host, port, secure);
        if follow_onsite
            && (!next_service.host().eq_ignore_ascii_case(service.host())
                || next_service.port() != service.port())
        {
            return Ok((resp, ip, fb));
        }
        if follow_inscope {
            let allowed = match scope {
                Some(s) => s.contains(&resolved),
                None => next_service.host().eq_ignore_ascii_case(service.host()),
            };
            if !allowed {
                return Ok((resp, ip, fb));
            }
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
        let mut next_raw =
            format!("{next_method} {target} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n");
        if cookies_in_redirects {
            let mut pairs = Vec::new();
            for existing in cur_request.headers("Cookie") {
                for part in existing.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                    pairs.push(part.to_owned());
                }
            }
            for sc in resp.headers("Set-Cookie") {
                if let Some(pair) = sc
                    .split(';')
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if let Some((name, _)) = pair.split_once('=') {
                        let name = name.trim();
                        pairs.retain(|p| {
                            p.split_once('=')
                                .is_none_or(|(k, _)| !k.trim().eq_ignore_ascii_case(name))
                        });
                    }
                    pairs.push(pair.to_owned());
                }
            }
            if !pairs.is_empty() {
                next_raw.push_str(&format!("Cookie: {}\r\n", pairs.join("; ")));
            }
        }
        next_raw.push_str("\r\n");
        let mut next_req = HttpMessage::new(crate::core::bytes::bytes(&next_raw));
        if matches!(code, 307 | 308) && !cur_request.body().is_empty() {
            next_req.set_body(cur_request.body());
        }
        cur_service = next_service;
        cur_request = next_req;
        hop += 1;
    }
}

/// Sends an HTTP/1.x request through an optional `SessionHook` (`before_send`, send,
/// `after_response`, and a single retry when `after_response` signals session refresh).
pub fn send_http1_with_session(
    tool: &str,
    service: &HttpService,
    request: &HttpMessage,
    connect_timeout: std::time::Duration,
    read_timeout: std::time::Duration,
    session: Option<&dyn crate::core::session_hook::SessionHook>,
) -> Result<(HttpMessage, String, i64), String> {
    for attempt in 0..2 {
        let mut outbound = request.clone();
        if let Some(hook) = session {
            hook.before_send(tool, service, &mut outbound);
        }
        let (resp, ip, fb) =
            send_http1_tcp(service, &outbound, connect_timeout, read_timeout, None)?;
        let retry = attempt == 0
            && session.is_some_and(|hook| hook.after_response(tool, service, &outbound, &resp));
        if !retry {
            return Ok((resp, ip, fb));
        }
    }
    Err("session retry loop terminated unexpectedly".to_owned())
}

/// Concrete HTTP/1.x transport for `AttackEngine`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Http1AttackTransport;

/// Scope-aware HTTP/1.x transport for `AttackEngine` (supports `inscope` redirections).
#[derive(Clone, Default)]
pub struct ScopedHttp1AttackTransport {
    pub scope: Option<std::sync::Arc<crate::core::scope::Scope>>,
}

impl ScopedHttp1AttackTransport {
    pub fn new(scope: Option<std::sync::Arc<crate::core::scope::Scope>>) -> Self {
        Self { scope }
    }
}

fn send_http1_attack(
    service: &HttpService,
    request: &HttpMessage,
    opts: &crate::intruder::attack_engine::AttackOptions,
    scope: Option<&crate::core::scope::Scope>,
) -> crate::intruder::attack_engine::AttackHttpResult {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let sent_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64;
    let res = if opts.redirects.eq_ignore_ascii_case("never") || opts.redirects.is_empty() {
        send_http1_tcp(
            service,
            request,
            Duration::from_secs(10),
            Duration::from_secs(30),
            None,
        )
    } else {
        send_http1_with_redirects_in_scope(
            service,
            request,
            Duration::from_secs(10),
            Duration::from_secs(30),
            &opts.redirects,
            opts.cookies_in_redirects,
            10,
            scope,
        )
    };
    match res {
        Ok((response, remote_ip, first_byte_millis)) => {
            crate::intruder::attack_engine::AttackHttpResult {
                response: Some(response),
                error: String::new(),
                remote_ip,
                sent_at,
                first_byte_millis,
            }
        }
        Err(error) => crate::intruder::attack_engine::AttackHttpResult {
            response: None,
            error,
            remote_ip: String::new(),
            sent_at,
            first_byte_millis: -1,
        },
    }
}

impl crate::intruder::attack_engine::AttackTransport for Http1AttackTransport {
    fn send(
        &self,
        service: &HttpService,
        request: &HttpMessage,
        opts: &crate::intruder::attack_engine::AttackOptions,
    ) -> crate::intruder::attack_engine::AttackHttpResult {
        send_http1_attack(service, request, opts, None)
    }
}

impl crate::intruder::attack_engine::AttackTransport for ScopedHttp1AttackTransport {
    fn send(
        &self,
        service: &HttpService,
        request: &HttpMessage,
        opts: &crate::intruder::attack_engine::AttackOptions,
    ) -> crate::intruder::attack_engine::AttackHttpResult {
        send_http1_attack(service, request, opts, self.scope.as_deref())
    }
}

/// Concrete HTTP/1.x transport for `ContentDiscovery`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Http1DiscoveryTransport;

impl crate::discovery::content_discovery::DiscoveryTransport for Http1DiscoveryTransport {
    fn probe(
        &self,
        service: &HttpService,
        path: &str,
    ) -> Result<crate::discovery::content_discovery::DiscoveryResponse, String> {
        let req_raw = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            service.host()
        );
        let req = HttpMessage::new(req_raw.into_bytes());
        let (resp, _, _) = send_http1_tcp(
            service,
            &req,
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(15),
            None,
        )?;
        Ok(crate::discovery::content_discovery::DiscoveryResponse {
            status_code: resp.status_code(),
            body_len: resp.body().len(),
            body_preview: resp.body().iter().copied().take(512).collect(),
        })
    }
}

/// Concrete HTTP/1.x sender for `RaceRunner` & `GroupSend`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Http1RaceSender;

impl crate::race::sender::Sender for Http1RaceSender {
    fn send(
        &self,
        service: &HttpService,
        request: &HttpMessage,
        options: &crate::race::race_request::RaceSendOptions,
    ) -> crate::race::outcome::CapturedResult {
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
        if let Some(ref gate) = options.gate {
            if let Err(err) = gate() {
                return crate::race::outcome::CapturedResult {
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
        let t0 = Instant::now();
        match send_http1_tcp(
            service,
            request,
            Duration::from_millis(options.connect_timeout_ms.max(100)),
            Duration::from_millis(options.read_timeout_ms.max(100)),
            options.writer.as_ref(),
        ) {
            Ok((response, remote_ip, first_byte_millis)) => crate::race::outcome::CapturedResult {
                response: Some(response),
                remote_ip,
                millis: t0.elapsed().as_millis().min(i64::MAX as u128) as i64,
                sent_at,
                first_byte_millis,
                error: String::new(),
                note: String::new(),
                redirects_followed: 0,
                interim: None,
                final_service: Some(service.clone()),
                final_request: Some(request.clone()),
            },
            Err(error) => crate::race::outcome::CapturedResult {
                error,
                millis: t0.elapsed().as_millis().min(i64::MAX as u128) as i64,
                sent_at,
                ..Default::default()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn http1_tcp_roundtrip_works() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _n = conn.read(&mut buf);
                let _w = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });

        let svc = HttpService::new("127.0.0.1", port, false);
        let req = HttpMessage::new(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec());
        let (resp, _ip, _fb) = send_http1_tcp(
            &svc,
            &req,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(2),
            None,
        )
        .expect("http1 roundtrip");
        assert_eq!(resp.status_code(), 200);
        assert_eq!(resp.body(), b"ok");
        assert!(handle.join().is_ok());
    }

    #[test]
    fn http1_follows_redirects_and_forwards_cookies() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut conn, _)) = listener.accept() {
                    let mut buf = [0u8; 2048];
                    let n = conn.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("GET /start ") {
                        let _ = conn.write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: /done\r\nSet-Cookie: sid=xyz; Path=/\r\nContent-Length: 0\r\n\r\n",
                        );
                    } else if req.starts_with("GET /done ") && req.contains("Cookie: sid=xyz") {
                        let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone");
                    } else {
                        let _ = conn
                            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                    }
                }
            }
        });

        let svc = HttpService::new("127.0.0.1", port, false);
        let req = HttpMessage::new(b"GET /start HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec());
        let (resp, _, _) = send_http1_with_redirects(
            &svc,
            &req,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(2),
            "same-host",
            true,
            5,
        )
        .expect("redirect flow");
        assert_eq!(resp.status_code(), 200);
        assert_eq!(resp.body(), b"done");
        assert!(handle.join().is_ok());
    }

    #[test]
    fn refused_header_parses_prohibited_names_and_guards_non_idempotent_retries() {
        // 1) Parsing matches Http2RefusedHeaderTest
        assert_eq!(
            refused_header("malformed response: Prohibited header name 'keep-alive'"),
            Some("keep-alive")
        );
        assert_eq!(
            refused_header("Prohibited header name 'transfer-encoding'"),
            Some("transfer-encoding")
        );
        assert_eq!(refused_header("Connection refused"), None);

        // 2) POST is never re-sent; explains why and what to do
        let never = TcpListener::bind("127.0.0.1:0").unwrap();
        let svc = HttpService::new("127.0.0.1", never.local_addr().unwrap().port(), false);
        let post = HttpMessage::new(
            b"POST /pay HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\na".to_vec(),
        );
        let refused = SendOutcome {
            error: "malformed response: Prohibited header name 'keep-alive'".into(),
            ..Default::default()
        };
        let mut called = false;
        let out_post = over_http1_if_refused(&svc, &post, refused, |_, _| {
            called = true;
            SendOutcome::default()
        });
        assert!(!called);
        assert!(!out_post.ok());
        assert!(out_post.error.contains("'keep-alive'"));
        assert!(out_post.error.contains("did reach the server"));
        assert!(out_post.error.contains("HTTP/1.1"));

        // 3) GET retries over HTTP/1.1 and attaches an explanatory note
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut c, _) = server.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = c.read(&mut buf);
            let _ =
                c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });
        let get_svc = HttpService::new("127.0.0.1", port, false);
        let get_req = HttpMessage::new(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec());
        let get_refused = SendOutcome {
            error: "malformed response: Prohibited header name 'keep-alive'".into(),
            ..Default::default()
        };
        let out_get = over_http1_if_refused(&get_svc, &get_req, get_refused, |s, r| {
            send_http1_with_hooks(
                s,
                r,
                Duration::from_secs(2),
                Duration::from_secs(2),
                None,
                None,
                None,
            )
        });
        let _ = srv.join();
        assert!(out_get.ok(), "{}", out_get.error);
        assert_eq!(out_get.response.unwrap().body(), b"ok");
        assert!(out_get.note.contains("'keep-alive'"));
        assert!(out_get.note.contains("HTTP/1.1"));
    }

    #[test]
    fn hooks_split_request_writes_and_await_gate_before_connecting() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut c, _) = server.accept().unwrap();
            let mut got = Vec::new();
            let mut b = [0u8; 1];
            while c.read(&mut b).unwrap_or(0) > 0 {
                got.push(b[0]);
                if got.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let _ =
                c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            got
        });

        let gate_ran = Arc::new(AtomicBool::new(false));
        let gate_flag = Arc::clone(&gate_ran);
        let gate = move || {
            gate_flag.store(true, Ordering::Release);
            true
        };
        let wrote_chunks = Arc::new(Mutex::new(Vec::<usize>::new()));
        let chunks_ref = Arc::clone(&wrote_chunks);
        let writer = move |out: &mut dyn Write, bytes: &[u8]| -> io::Result<()> {
            let split = bytes.len() - 1;
            out.write_all(&bytes[..split])?;
            out.flush()?;
            out.write_all(&bytes[split..])?;
            chunks_ref.lock().unwrap().extend([split, 1]);
            Ok(())
        };

        let svc = HttpService::new("127.0.0.1", port, false);
        let req = HttpMessage::new(
            b"GET /split HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".to_vec(),
        );
        let outcome = send_http1_with_hooks(
            &svc,
            &req,
            Duration::from_secs(2),
            Duration::from_secs(2),
            Some(&writer),
            Some(&gate),
            None,
        );
        let received = srv.join().unwrap();
        assert!(outcome.ok(), "{}", outcome.error);
        assert!(gate_ran.load(Ordering::Acquire));
        assert_eq!(
            wrote_chunks.lock().unwrap().as_slice(),
            &[req.raw().len() - 1, 1]
        );
        assert_eq!(received, req.raw());
    }
}

/// Concrete HTTP/2 transport for `AttackEngine` (TLS+ALPN `h2`, or fallback to HTTP/1.1).
#[derive(Debug, Default, Clone, Copy)]
pub struct H2AttackTransport;

/// Scope-aware HTTP/2 transport for `AttackEngine` supporting redirect policies and HTTP/1.1 fallback.
#[derive(Clone, Default)]
pub struct ScopedH2AttackTransport {
    pub scope: Option<std::sync::Arc<crate::core::scope::Scope>>,
}

impl ScopedH2AttackTransport {
    pub fn new(scope: Option<std::sync::Arc<crate::core::scope::Scope>>) -> Self {
        Self { scope }
    }
}

fn send_h2_attack(
    service: &HttpService,
    request: &HttpMessage,
    opts: &crate::intruder::attack_engine::AttackOptions,
    scope: Option<&crate::core::scope::Scope>,
) -> crate::intruder::attack_engine::AttackHttpResult {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let sent_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64;
    let send_one = |svc: &HttpService,
                    req: &HttpMessage|
     -> Result<(HttpMessage, String, i64), String> {
        if svc.is_secure()
            && let Ok(resp) = crate::core::http2_client::send_http2(svc, req, 10_000, 30_000, true)
        {
            return Ok((resp, String::new(), -1));
        }
        send_http1_tcp(
            svc,
            req,
            Duration::from_secs(10),
            Duration::from_secs(30),
            None,
        )
    };
    let res = if opts.redirects.eq_ignore_ascii_case("never") || opts.redirects.is_empty() {
        send_one(service, request)
    } else {
        send_with_redirects_inner(
            service,
            request,
            &opts.redirects,
            opts.cookies_in_redirects,
            10,
            scope,
            send_one,
        )
    };
    match res {
        Ok((response, remote_ip, first_byte_millis)) => {
            crate::intruder::attack_engine::AttackHttpResult {
                response: Some(response),
                error: String::new(),
                remote_ip,
                sent_at,
                first_byte_millis,
            }
        }
        Err(error) => crate::intruder::attack_engine::AttackHttpResult {
            response: None,
            error,
            remote_ip: String::new(),
            sent_at,
            first_byte_millis: -1,
        },
    }
}

impl crate::intruder::attack_engine::AttackTransport for H2AttackTransport {
    fn send(
        &self,
        service: &HttpService,
        request: &HttpMessage,
        opts: &crate::intruder::attack_engine::AttackOptions,
    ) -> crate::intruder::attack_engine::AttackHttpResult {
        send_h2_attack(service, request, opts, None)
    }
}

impl crate::intruder::attack_engine::AttackTransport for ScopedH2AttackTransport {
    fn send(
        &self,
        service: &HttpService,
        request: &HttpMessage,
        opts: &crate::intruder::attack_engine::AttackOptions,
    ) -> crate::intruder::attack_engine::AttackHttpResult {
        send_h2_attack(service, request, opts, self.scope.as_deref())
    }
}

#[cfg(test)]
mod tls_close_notify_tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use tokio_rustls::rustls::{
        ServerConfig, ServerConnection, StreamOwned,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };

    fn test_tls_server_config() -> Arc<ServerConfig> {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Arc::new(
            ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                )
                .unwrap(),
        )
    }

    fn spawn_no_close_notify_tls_server(
        responses: Vec<Vec<u8>>,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let cfg = test_tls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for payload in responses {
                let (tcp, _) = listener.accept().unwrap();
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let conn = ServerConnection::new(Arc::clone(&cfg)).unwrap();
                let mut tls = StreamOwned::new(conn, tcp);
                let mut req_buf = [0u8; 2048];
                let _ = tls.read(&mut req_buf);
                if !payload.is_empty() {
                    let _ = tls.write_all(&payload);
                    let _ = tls.flush();
                }
                // Deliberately drop socket WITHOUT calling `tls.conn.send_close_notify()`.
                let _ = tls.sock.shutdown(Shutdown::Both);
                drop(tls);
            }
        });
        (port, handle)
    }

    #[test]
    fn send_http1_tcp_errors_on_clean_eof_without_response() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let srv = std::thread::spawn(move || {
            let (conn, _) = listener.accept().expect("accept");
            let _ = conn.shutdown(std::net::Shutdown::Both);
            drop(conn);
        });
        let svc = HttpService::new("127.0.0.1", port, false);
        let req = HttpMessage::new(
            format!("GET /empty HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes(),
        );
        let timeout = Duration::from_secs(5);
        let err = send_http1_tcp(&svc, &req, timeout, timeout, None).unwrap_err();
        srv.join().expect("srv join");
        assert!(
            err.contains("Connection closed without a response") || err.contains("read failed") || err.contains("write failed"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn send_http1_tcp_and_hooks_survive_tls_close_without_close_notify() {
        let responses = vec![
            // 1. Content-Length framed response dropped without close_notify.
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello-fixed"
                .to_vec(),
            // 2. Close-delimited (unframed) response dropped without close_notify.
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nclose-delimited-body"
                .to_vec(),
            // 3. Chunked response dropped without close_notify.
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n7\r\nchunked\r\n0\r\n\r\n"
                .to_vec(),
            // 4. send_http1_with_hooks over HTTPS without close_notify.
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhooks-https-ok".to_vec(),
            // 5. Empty premature close before any HTTP bytes must still error.
            Vec::new(),
        ];
        let (port, srv) = spawn_no_close_notify_tls_server(responses);
        let svc = HttpService::new("127.0.0.1", port, true);
        let req = HttpMessage::new(
            format!("GET /probe HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes(),
        );
        let timeout = Duration::from_secs(5);

        let (r1, _, _) = send_http1_tcp(&svc, &req, timeout, timeout, None)
            .expect("fixed Content-Length TLS response without close_notify");
        assert_eq!(r1.status_code(), 200);
        assert_eq!(r1.body(), b"hello-fixed");

        let (r2, _, _) = send_http1_tcp(&svc, &req, timeout, timeout, None)
            .expect("close-delimited TLS response without close_notify");
        assert_eq!(r2.status_code(), 200);
        assert_eq!(r2.body(), b"close-delimited-body");

        let (r3, _, _) = send_http1_tcp(&svc, &req, timeout, timeout, None)
            .expect("chunked TLS response without close_notify");
        assert_eq!(r3.status_code(), 200);
        assert_eq!(r3.body(), b"chunked");

        let out4 = send_http1_with_hooks(&svc, &req, timeout, timeout, None, None, None);
        assert!(out4.error.is_empty(), "unexpected error: {}", out4.error);
        let r4 = out4.response.expect("hooks HTTPS response");
        assert_eq!(r4.status_code(), 200);
        assert_eq!(r4.body(), b"hooks-https-ok");

        let err5 = send_http1_tcp(&svc, &req, timeout, timeout, None);
        assert!(
            err5.is_err(),
            "zero-byte premature TLS close must still return an error"
        );

        srv.join().unwrap();
    }
}
