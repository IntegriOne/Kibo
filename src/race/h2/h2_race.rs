//! Single-packet HTTP/2 race frame client (from `race.h2.H2Race`).

use crate::core::{http_message::HttpMessage, http_service::HttpService};
use crate::race::{
    h2::hpack::{Decoder as HpackDecoder, Encoder as HpackEncoder},
    outcome::CapturedResult,
};
use crate::proxy::memory_guard;
use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0;
const FRAME_HEADERS: u8 = 1;
const FRAME_RST_STREAM: u8 = 3;
const FRAME_SETTINGS: u8 = 4;
const FRAME_PUSH_PROMISE: u8 = 5;
const FRAME_PING: u8 = 6;
const FRAME_GOAWAY: u8 = 7;
const FRAME_WINDOW_UPDATE: u8 = 8;
const FRAME_CONTINUATION: u8 = 9;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

const CONNECTION_WINDOW: usize = 65_535;
const MAX_HEADER_BYTES: usize = 1 << 20;
const DEFAULT_MAX_FRAME: usize = 16_384;
const DEFAULT_WINDOW: usize = 65_535;
const DEFAULT_TABLE: usize = 4_096;
const MAX_RELEASE_MTU_BYTES: usize = 1_400;

/// Bidirectional stream transport used by `H2Race`.
pub trait Wire: Send {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()>;
    fn flush(&mut self) -> io::Result<()>;
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;
    fn remote_ip(&self) -> String;
    fn close(&mut self);
}

/// Plain TCP `Wire` implementation wrapping a `TcpStream`.
pub struct TcpWire {
    stream: TcpStream,
}

impl TcpWire {
    pub fn new(stream: TcpStream) -> Self {
        Self { stream }
    }
}

impl Wire for TcpWire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        io::Read::read(&mut self.stream, buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        io::Write::write_all(&mut self.stream, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        io::Write::flush(&mut self.stream)
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    fn remote_ip(&self) -> String {
        self.stream
            .peer_addr()
            .map(|addr| addr.ip().to_string())
            .unwrap_or_default()
    }

    fn close(&mut self) {
        drop(self.stream.shutdown(std::net::Shutdown::Both));
    }
}

/// Outcome of a single request within an HTTP/2 race batch.
#[derive(Clone)]
pub struct Sent {
    pub result: Option<CapturedResult>,
    pub error: String,
    pub millis: i64,
    pub ended_nanos: u128,
}

/// Complete batch result from `send_all`.
#[derive(Clone)]
pub struct Batch {
    pub sent: Vec<Sent>,
    pub spread_nanos: i64,
}

/// Failure category distinguishing pre-flight refusals from mid-stream errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum H2RaceError {
    NothingSent(String),
    Refused(String),
    Io(String),
}

impl std::fmt::Display for H2RaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NothingSent(msg) | Self::Refused(msg) | Self::Io(msg) => f.write_str(msg),
        }
    }
}

/// Hook allowing callers to rewrite requests right before frame encoding.
pub type Preparer<'a> = &'a dyn Fn(&[HttpMessage]) -> Result<Vec<HttpMessage>, String>;

/// Sends every request in `requests` over one HTTP/2 connection, holding back the final
/// DATA frame of each stream until `settle_millis` elapses, then flushing all final frames together.
pub fn send_all(
    wire: &mut dyn Wire,
    service: &HttpService,
    requests: &[HttpMessage],
    preparer: Option<Preparer<'_>>,
    settle_millis: u64,
    answer_millis: u64,
) -> Result<Batch, H2RaceError> {
    send_all_cancellable(
        wire,
        service,
        requests,
        preparer,
        settle_millis,
        answer_millis,
        None,
    )
}

/// Same as [`send_all`], but polls `cancel` between handshake, release, and frame reads
/// so in-flight HTTP/2 requests and single-packet batches abort promptly.
pub fn send_all_cancellable(
    wire: &mut dyn Wire,
    service: &HttpService,
    requests: &[HttpMessage],
    preparer: Option<Preparer<'_>>,
    settle_millis: u64,
    answer_millis: u64,
    cancel: Option<&AtomicBool>,
) -> Result<Batch, H2RaceError> {
    if requests.is_empty() {
        return Err(H2RaceError::Refused("no requests".to_string()));
    }
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(H2RaceError::Io("Cancelled".to_string()));
    }

    let origin = Instant::now();
    wire.write_all(PREFACE)
        .and_then(|()| wire.write_all(&frame(FRAME_SETTINGS, 0, 0, &settings_payload())))
        .and_then(|()| wire.flush())
        .map_err(|err| {
            H2RaceError::NothingSent(format!(
                "the HTTP/2 connection failed before the requests were sent: {err}"
            ))
        })?;

    let initial_timeout = Duration::from_millis(answer_millis.clamp(1_000, 10_000));
    wire.set_read_timeout(Some(initial_timeout))
        .map_err(|err| H2RaceError::NothingSent(err.to_string()))?;

    let settings = read_settings(wire)?;
    wire.write_all(&frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]))
        .and_then(|()| wire.flush())
        .map_err(|err| H2RaceError::NothingSent(err.to_string()))?;

    let n = requests.len();
    if settings.max_concurrent_streams < n {
        return Err(H2RaceError::Refused(format!(
            "the server allows only {} concurrent streams",
            settings.max_concurrent_streams
        )));
    }
    if settings.max_frame_size < 16_384 || settings.max_frame_size > 16_777_215 {
        return Err(H2RaceError::Refused(format!(
            "the server asked for an invalid maximum frame size ({})",
            settings.max_frame_size
        )));
    }

    check_windows(&settings, requests)?;
    let owned_on_wire: Vec<HttpMessage>;
    let on_wire: &[HttpMessage] = if let Some(prep) = preparer {
        owned_on_wire = prep(requests).map_err(H2RaceError::Refused)?;
        if owned_on_wire.len() != n {
            return Err(H2RaceError::Refused(
                "the prepared group is not the same size as the one offered".to_string(),
            ));
        }
        check_windows(&settings, &owned_on_wire)?;
        &owned_on_wire
    } else {
        requests
    };

    let encoder = HpackEncoder::new(settings.header_table_size);
    let mut prepared = Vec::with_capacity(n);
    for (i, req) in on_wire.iter().enumerate() {
        let stream_id = (i as u32) * 2 + 1;
        prepared.push(prepare_stream(
            req,
            service,
            stream_id,
            settings.max_frame_size,
            &encoder,
        )?);
    }

    let mut before = Vec::new();
    let mut release = Vec::new();
    release.extend_from_slice(&frame(FRAME_PING, 0, 0, &[0u8; 8]));
    for p in &prepared {
        if p.frames.is_empty() {
            continue;
        }
        let last_idx = p.frames.len() - 1;
        for f in &p.frames[..last_idx] {
            before.extend_from_slice(f);
        }
        release.extend_from_slice(&p.frames[last_idx]);
    }

    wire.write_all(&before)
        .and_then(|()| wire.flush())
        .map_err(|err| H2RaceError::Io(err.to_string()))?;

    if settle_millis > 0 {
        let mut waited = 0u64;
        while waited < settle_millis {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(H2RaceError::Io("Cancelled".to_string()));
            }
            let step = (settle_millis - waited).min(20);
            std::thread::sleep(Duration::from_millis(step));
            waited += step;
        }
    }
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(H2RaceError::Io("Cancelled".to_string()));
    }

    let mtu_exceeded = release.len() > MAX_RELEASE_MTU_BYTES;
    let sent_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64;
    let released_nanos = origin.elapsed().as_nanos();

    wire.write_all(&release)
        .and_then(|()| wire.flush())
        .map_err(|err| H2RaceError::Io(err.to_string()))?;

    read_answers(
        wire,
        service,
        &prepared,
        answer_millis,
        origin,
        sent_at,
        released_nanos,
        cancel,
        mtu_exceeded,
    )
}

#[derive(Debug, Clone)]
struct Settings {
    header_table_size: usize,
    max_concurrent_streams: usize,
    initial_window_size: usize,
    max_frame_size: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            header_table_size: DEFAULT_TABLE,
            max_concurrent_streams: usize::MAX,
            initial_window_size: DEFAULT_WINDOW,
            max_frame_size: DEFAULT_MAX_FRAME,
        }
    }
}

struct PreparedStream<'a> {
    frames: Vec<Vec<u8>>,
    stream_id: u32,
    request: &'a HttpMessage,
}

struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

struct StreamState {
    stream_id: u32,
    header_block: Vec<u8>,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
    trailers: Vec<(String, String)>,
    continuing: bool,
    end_stream_after_headers: bool,
    complete: bool,
    cut: bool,
    error: Option<String>,
    first_byte_nanos: u128,
    ended_nanos: u128,
}

impl StreamState {
    fn new(stream_id: u32) -> Self {
        Self {
            stream_id,
            header_block: Vec::new(),
            body: Vec::new(),
            headers: Vec::new(),
            trailers: Vec::new(),
            continuing: false,
            end_stream_after_headers: false,
            complete: false,
            cut: false,
            error: None,
            first_byte_nanos: 0,
            ended_nanos: 0,
        }
    }

    fn status(&self) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == ":status")
            .map(|(_, v)| v.as_str())
    }
}

fn check_windows(settings: &Settings, requests: &[HttpMessage]) -> Result<(), H2RaceError> {
    let mut total_body = 0usize;
    for req in requests {
        let len = req.body().len();
        if len > settings.initial_window_size {
            return Err(H2RaceError::Refused(format!(
                "a request body is larger than the server's stream window ({} bytes)",
                settings.initial_window_size
            )));
        }
        total_body = total_body.saturating_add(len);
        if total_body > CONNECTION_WINDOW {
            return Err(H2RaceError::Refused(format!(
                "the group's bodies are larger than the connection window ({CONNECTION_WINDOW} bytes)"
            )));
        }
    }
    Ok(())
}

fn prepare_stream<'a>(
    request: &'a HttpMessage,
    service: &HttpService,
    stream_id: u32,
    max_frame: usize,
    encoder: &HpackEncoder,
) -> Result<PreparedStream<'a>, H2RaceError> {
    let owned_headers = build_h2_headers(request, service);
    let borrowed: Vec<(&str, &str)> = owned_headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let block = encoder.encode(&borrowed).map_err(|err| {
        H2RaceError::Refused(format!(
            "a request header cannot be sent over HTTP/2: {err}"
        ))
    })?;

    let mut frames = Vec::new();
    let mut at = 0usize;
    let mut first = true;
    loop {
        let take = max_frame.min(block.len().saturating_sub(at));
        let chunk = &block[at..at + take];
        at += take;
        let last = at >= block.len();
        let kind = if first {
            FRAME_HEADERS
        } else {
            FRAME_CONTINUATION
        };
        let flags = if last { FLAG_END_HEADERS } else { 0 };
        frames.push(frame(kind, flags, stream_id, chunk));
        first = false;
        if last {
            break;
        }
    }

    let body = request.body();
    if body.is_empty() {
        frames.push(frame(FRAME_DATA, FLAG_END_STREAM, stream_id, &[]));
    } else {
        let early = body.len() - 1;
        let mut off = 0usize;
        while off < early {
            let take = max_frame.min(early - off);
            frames.push(frame(FRAME_DATA, 0, stream_id, &body[off..off + take]));
            off += take;
        }
        frames.push(frame(
            FRAME_DATA,
            FLAG_END_STREAM,
            stream_id,
            &[body[body.len() - 1]],
        ));
    }

    Ok(PreparedStream {
        frames,
        stream_id,
        request,
    })
}

fn build_h2_headers(request: &HttpMessage, service: &HttpService) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let raw_bytes = request.raw();
    // Split head from body before lossy UTF-8 conversion so large/binary bodies are never scanned.
    let head_bytes = raw_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| &raw_bytes[..pos])
        .or_else(|| {
            raw_bytes
                .windows(2)
                .position(|w| w == b"\n\n")
                .map(|pos| &raw_bytes[..pos])
        })
        .unwrap_or(raw_bytes);
    let head = String::from_utf8_lossy(head_bytes);

    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("GET / HTTP/1.1");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/");
    let path = if target.is_empty() { "/" } else { target };

    out.push((":method".to_string(), method));
    out.push((
        ":scheme".to_string(),
        if service.is_secure() { "https" } else { "http" }.to_string(),
    ));
    out.push((":authority".to_string(), authority(service)));
    out.push((":path".to_string(), path.to_string()));

    for line in lines {
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            continue;
        };
        let name = raw_name.trim().to_ascii_lowercase();
        let value = raw_val.trim();
        if name.is_empty() {
            continue;
        }
        match name.as_str() {
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
            | "host" | "expect" | "content-length" => continue,
            "te" if !value.eq_ignore_ascii_case("trailers") => continue,
            _ => {}
        }
        out.push((name, value.to_string()));
    }

    if !request.body().is_empty() {
        out.push((
            "content-length".to_string(),
            request.body().len().to_string(),
        ));
    }
    out
}

fn authority(service: &HttpService) -> String {
    let host = if service.host().contains(':') && !service.host().starts_with('[') {
        format!("[{}]", service.host())
    } else {
        service.host().to_string()
    };
    let default_port = if service.is_secure() { 443 } else { 80 };
    if service.port() == default_port {
        host
    } else {
        format!("{host}:{}", service.port())
    }
}

fn settings_payload() -> [u8; 6] {
    [0, 2, 0, 0, 0, 0]
}

fn read_settings(wire: &mut dyn Wire) -> Result<Settings, H2RaceError> {
    let mut settings = Settings::default();
    loop {
        let Some(f) = read_frame(wire).map_err(|err| H2RaceError::NothingSent(err.to_string()))?
        else {
            return Err(H2RaceError::NothingSent(
                "the server closed the connection before its SETTINGS".to_string(),
            ));
        };
        match f.kind {
            FRAME_SETTINGS if (f.flags & FLAG_ACK) == 0 => {
                apply_settings(&mut settings, &f.payload)?;
                return Ok(settings);
            }
            FRAME_PING if (f.flags & FLAG_ACK) == 0 => {
                wire.write_all(&frame(FRAME_PING, FLAG_ACK, 0, &f.payload))
                    .and_then(|()| wire.flush())
                    .map_err(|err| H2RaceError::NothingSent(err.to_string()))?;
            }
            FRAME_GOAWAY => {
                return Err(H2RaceError::NothingSent(
                    "the server closed the connection before the requests were sent".to_string(),
                ));
            }
            _ => {}
        }
    }
}

fn apply_settings(settings: &mut Settings, payload: &[u8]) -> Result<(), H2RaceError> {
    for chunk in payload.chunks_exact(6) {
        let id = u16::from_be_bytes([chunk[0], chunk[1]]);
        let value = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]) as usize;
        match id {
            1 => settings.header_table_size = value,
            3 => settings.max_concurrent_streams = value,
            4 => {
                if value > i32::MAX as usize {
                    return Err(H2RaceError::Refused(
                        "the server asked for an invalid initial window".to_string(),
                    ));
                }
                settings.initial_window_size = value;
            }
            5 => settings.max_frame_size = value,
            _ => {}
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn read_answers(
    wire: &mut dyn Wire,
    service: &HttpService,
    prepared: &[PreparedStream<'_>],
    answer_millis: u64,
    origin: Instant,
    sent_at: i64,
    released_nanos: u128,
    cancel: Option<&AtomicBool>,
    mtu_exceeded: bool,
) -> Result<Batch, H2RaceError> {
    let n = prepared.len();
    let mut by_stream: HashMap<u32, StreamState> = HashMap::with_capacity(n);
    for p in prepared {
        by_stream.insert(p.stream_id, StreamState::new(p.stream_id));
    }

    let body_limit = memory_guard::effective_body_capture_limit(memory_guard::MAX_BODY_LIMIT);
    let mut decoder = HpackDecoder::new(DEFAULT_TABLE);
    let mut left = n;
    let deadline_nanos = released_nanos + u128::from(answer_millis.max(1)) * 1_000_000;
    let mut closed = false;
    let mut cancelled = false;

    while left > 0 {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            cancelled = true;
            break;
        }
        let now_nanos = origin.elapsed().as_nanos();
        if now_nanos >= deadline_nanos {
            break;
        }
        let remaining_ms = ((deadline_nanos - now_nanos) / 1_000_000).max(1) as u64;
        let poll_ms = if cancel.is_some() {
            remaining_ms.min(150)
        } else {
            remaining_ms
        };
        if let Err(err) = wire.set_read_timeout(Some(Duration::from_millis(poll_ms))) {
            return Err(H2RaceError::Io(err.to_string()));
        }

        let f = match read_frame(wire) {
            Ok(Some(frame)) => frame,
            Ok(None) => {
                closed = true;
                break;
            }
            Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                if cancel.is_some() && origin.elapsed().as_nanos() < deadline_nanos {
                    continue;
                }
                break;
            }
            Err(_) => {
                closed = true;
                break;
            }
        };

        match f.kind {
            FRAME_SETTINGS if (f.flags & FLAG_ACK) == 0 => {
                if f.payload.len() % 6 != 0 {
                    return Err(H2RaceError::Io(
                        "a SETTINGS frame is not a multiple of 6 bytes".to_string(),
                    ));
                }
                wire.write_all(&frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]))
                    .and_then(|()| wire.flush())
                    .map_err(|err| H2RaceError::Io(err.to_string()))?;
            }
            FRAME_PING => {
                if f.payload.len() != 8 {
                    return Err(H2RaceError::Io(
                        "a PING frame did not carry 8 bytes".to_string(),
                    ));
                }
                if (f.flags & FLAG_ACK) == 0 {
                    wire.write_all(&frame(FRAME_PING, FLAG_ACK, 0, &f.payload))
                        .and_then(|()| wire.flush())
                        .map_err(|err| H2RaceError::Io(err.to_string()))?;
                }
            }
            FRAME_GOAWAY => {
                let last = last_stream_id(&f.payload);
                for state in by_stream.values_mut() {
                    if !state.complete && state.stream_id > last {
                        state.error =
                            Some("the server did not process the request (GOAWAY)".to_string());
                        state.complete = true;
                        state.ended_nanos = origin.elapsed().as_nanos();
                        left = left.saturating_sub(1);
                    }
                }
            }
            FRAME_RST_STREAM => {
                if let Some(state) = by_stream.get_mut(&f.stream) {
                    if !state.complete {
                        state.error = Some(format!(
                            "the server reset the stream (error {})",
                            error_code(&f.payload)
                        ));
                        state.complete = true;
                        state.ended_nanos = origin.elapsed().as_nanos();
                        left = left.saturating_sub(1);
                    }
                }
            }
            FRAME_DATA => {
                if let Some(state) = by_stream.get_mut(&f.stream) {
                    if !state.complete {
                        if state.first_byte_nanos == 0 {
                            state.first_byte_nanos = origin.elapsed().as_nanos();
                        }
                        let mut off = 0usize;
                        let mut len = f.payload.len() as isize;
                        if (f.flags & FLAG_PADDED) != 0 && !f.payload.is_empty() {
                            let pad = f.payload[0] as isize;
                            off = 1;
                            len = len - 1 - pad;
                        }
                        if len < 0 {
                            state.error = Some(
                                "a padded DATA frame was shorter than its padding".to_string(),
                            );
                            state.complete = true;
                            state.ended_nanos = origin.elapsed().as_nanos();
                            left = left.saturating_sub(1);
                            drop(wire.write_all(&frame(
                                FRAME_RST_STREAM,
                                0,
                                f.stream,
                                &1u32.to_be_bytes(),
                            )));
                        } else {
                            let ulen = len as usize;
                            let room = body_limit.saturating_sub(state.body.len());
                            let copy_len = ulen.min(room);
                            if copy_len > 0 {
                                state.body.extend_from_slice(&f.payload[off..off + copy_len]);
                            }
                            if !f.payload.is_empty() {
                                update_window(wire, f.stream, f.payload.len() as u32);
                            }
                            if ulen > room {
                                state.cut = true;
                                memory_guard::append_truncation_marker(
                                    &mut state.body,
                                    body_limit as u64,
                                    None,
                                );
                                state.complete = true;
                                state.ended_nanos = origin.elapsed().as_nanos();
                                left = left.saturating_sub(1);
                                // ignore: best-effort RST_STREAM after hitting capture limit
                                let _ = wire.write_all(&frame(
                                    FRAME_RST_STREAM,
                                    0,
                                    f.stream,
                                    &8u32.to_be_bytes(),
                                ));
                            } else if (f.flags & FLAG_END_STREAM) != 0 {
                                state.complete = true;
                                state.ended_nanos = origin.elapsed().as_nanos();
                                left = left.saturating_sub(1);
                            }
                        }
                    }
                }
            }
            FRAME_HEADERS => {
                if let Some(state) = by_stream.get_mut(&f.stream) {
                    if !state.complete {
                        if state.first_byte_nanos == 0 {
                            state.first_byte_nanos = origin.elapsed().as_nanos();
                        }
                        let mut off = 0usize;
                        let mut len = f.payload.len() as isize;
                        if (f.flags & FLAG_PADDED) != 0 && !f.payload.is_empty() {
                            let pad = f.payload[0] as isize;
                            off = 1;
                            len = len - 1 - pad;
                        }
                        if (f.flags & FLAG_PRIORITY) != 0 && len >= 5 {
                            off += 5;
                            len -= 5;
                        }
                        if len < 0 {
                            state.error = Some(
                                "a padded HEADERS frame was shorter than its padding".to_string(),
                            );
                            state.complete = true;
                            state.ended_nanos = origin.elapsed().as_nanos();
                            left = left.saturating_sub(1);
                            drop(wire.write_all(&frame(
                                FRAME_RST_STREAM,
                                0,
                                f.stream,
                                &1u32.to_be_bytes(),
                            )));
                        } else {
                            let ulen = len as usize;
                            if state.header_block.len() + ulen > MAX_HEADER_BYTES {
                                state.error = Some(format!(
                                    "the answer's headers are larger than {MAX_HEADER_BYTES} bytes"
                                ));
                                state.complete = true;
                                state.ended_nanos = origin.elapsed().as_nanos();
                                left = left.saturating_sub(1);
                                drop(wire.write_all(&frame(
                                    FRAME_RST_STREAM,
                                    0,
                                    f.stream,
                                    &11u32.to_be_bytes(),
                                )));
                            } else {
                                state
                                    .header_block
                                    .extend_from_slice(&f.payload[off..off + ulen]);
                                state.continuing = (f.flags & FLAG_END_HEADERS) == 0;
                                state.end_stream_after_headers =
                                    state.continuing && (f.flags & FLAG_END_STREAM) != 0;
                                if !state.continuing {
                                    if decode_headers(&mut decoder, state, &origin) {
                                        left = left.saturating_sub(1);
                                    } else if (f.flags & FLAG_END_STREAM) != 0 {
                                        state.complete = true;
                                        state.ended_nanos = origin.elapsed().as_nanos();
                                        left = left.saturating_sub(1);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            FRAME_CONTINUATION => {
                if let Some(state) = by_stream.get_mut(&f.stream) {
                    if !state.complete && state.continuing {
                        if state.header_block.len() + f.payload.len() > MAX_HEADER_BYTES {
                            state.error = Some(format!(
                                "the answer's headers are larger than {MAX_HEADER_BYTES} bytes"
                            ));
                            state.complete = true;
                            state.ended_nanos = origin.elapsed().as_nanos();
                            left = left.saturating_sub(1);
                            drop(wire.write_all(&frame(
                                FRAME_RST_STREAM,
                                0,
                                f.stream,
                                &11u32.to_be_bytes(),
                            )));
                        } else {
                            state.header_block.extend_from_slice(&f.payload);
                            if (f.flags & FLAG_END_HEADERS) != 0 {
                                state.continuing = false;
                                if decode_headers(&mut decoder, state, &origin) {
                                    left = left.saturating_sub(1);
                                } else if state.end_stream_after_headers {
                                    state.end_stream_after_headers = false;
                                    state.complete = true;
                                    state.ended_nanos = origin.elapsed().as_nanos();
                                    left = left.saturating_sub(1);
                                }
                            }
                        }
                    }
                }
            }
            FRAME_PUSH_PROMISE => {
                return Err(H2RaceError::Io(
                    "the server pushed a stream after push was disabled".to_string(),
                ));
            }
            _ => {}
        }
    }

    let now_nanos = origin.elapsed().as_nanos();
    let remote_ip = wire.remote_ip();
    let mut sent = Vec::with_capacity(n);

    for p in prepared {
        let Some(state) = by_stream.get(&p.stream_id) else {
            continue;
        };
        if !state.complete {
            let why = if cancelled {
                "Cancelled"
            } else if closed {
                "the server closed the connection before the answer"
            } else {
                "no answer in time"
            };
            sent.push(Sent {
                result: None,
                error: why.to_string(),
                millis: (now_nanos / 1_000_000) as i64,
                ended_nanos: 0,
            });
            continue;
        }
        if let Some(ref err) = state.error {
            sent.push(Sent {
                result: None,
                error: err.clone(),
                millis: (state.ended_nanos / 1_000_000) as i64,
                ended_nanos: state.ended_nanos,
            });
            continue;
        }
        let Some(status) = state.status() else {
            sent.push(Sent {
                result: None,
                error: "the answer had no :status".to_string(),
                millis: (state.ended_nanos / 1_000_000) as i64,
                ended_nanos: state.ended_nanos,
            });
            continue;
        };

        let raw_response = response_bytes(state, status);
        let response = HttpMessage::new(raw_response);
        let first_byte_millis = if state.first_byte_nanos == 0 {
            -1
        } else {
            ((state.first_byte_nanos.saturating_sub(released_nanos)) / 1_000_000) as i64
        };
        let millis = (state.ended_nanos / 1_000_000) as i64;
        let mut note = if state.cut {
            format!(
                "Response body truncated at {}.",
                memory_guard::format_bytes(body_limit as u64)
            )
        } else {
            String::new()
        };
        if mtu_exceeded && prepared.len() > 1 {
            let warn = "Single-packet release exceeded 1400 B MTU; server may see >1 TCP packet.";
            if note.is_empty() {
                note.push_str(warn);
            } else {
                note.push(' ');
                note.push_str(warn);
            }
        }

        let result = CapturedResult {
            response: Some(response),
            remote_ip: remote_ip.clone(),
            millis,
            sent_at,
            first_byte_millis,
            error: String::new(),
            note,
            redirects_followed: 0,
            interim: None,
            final_service: Some(service.clone()),
            final_request: Some(p.request.clone()),
        };
        sent.push(Sent {
            result: Some(result),
            error: String::new(),
            millis,
            ended_nanos: state.ended_nanos,
        });
    }

    Ok(Batch {
        sent,
        spread_nanos: 0,
    })
}

fn decode_headers(decoder: &mut HpackDecoder, state: &mut StreamState, origin: &Instant) -> bool {
    match decoder.decode(&state.header_block) {
        Ok(fields) => {
            state.header_block.clear();
            if let Some((prohibited, _)) = fields.iter().find(|(k, _)| {
                matches!(
                    k.as_str(),
                    "keep-alive"
                        | "connection"
                        | "proxy-connection"
                        | "transfer-encoding"
                        | "upgrade"
                )
            }) {
                state.error = Some(format!(
                    "malformed response: Prohibited header name '{prohibited}'"
                ));
                state.complete = true;
                state.ended_nanos = origin.elapsed().as_nanos();
                return true;
            }
            if state.headers.is_empty() || (is_interim(&state.headers) && has_status(&fields)) {
                state.headers = fields;
            } else {
                state.trailers.extend(fields);
            }
            false
        }
        Err(err) => {
            state.error = Some(format!("the answer's headers could not be decoded: {err}"));
            state.complete = true;
            state.ended_nanos = origin.elapsed().as_nanos();
            true
        }
    }
}

fn has_status(fields: &[(String, String)]) -> bool {
    fields.iter().any(|(k, _)| k == ":status")
}

fn is_interim(fields: &[(String, String)]) -> bool {
    fields
        .iter()
        .find(|(k, _)| k == ":status")
        .is_some_and(|(_, v)| v.starts_with('1'))
}

fn response_bytes(state: &StreamState, status: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + state.body.len());
    out.extend_from_slice(b"HTTP/2 ");
    out.extend_from_slice(status.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (k, v) in state.headers.iter().chain(state.trailers.iter()) {
        if k.starts_with(':') {
            continue;
        }
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&state.body);
    out
}

/// Reusable client-side HTTP/2 session allowing sequential request/response
/// reuse over a single TCP/TLS connection (`h2_reuse` / `SequenceSingle`).
pub struct H2Session {
    wire: Box<dyn Wire>,
    settings: Settings,
    encoder: HpackEncoder,
    next_stream_id: u32,
    closed: bool,
}

impl H2Session {
    /// Sends the HTTP/2 connection preface and reads the server's initial SETTINGS.
    pub fn open(
        mut wire: Box<dyn Wire>,
        answer_millis: u64,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, H2RaceError> {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(H2RaceError::Io("Cancelled".to_string()));
        }
        wire.write_all(PREFACE)
            .and_then(|()| wire.write_all(&frame(FRAME_SETTINGS, 0, 0, &settings_payload())))
            .and_then(|()| wire.flush())
            .map_err(|err| {
                H2RaceError::NothingSent(format!(
                    "the HTTP/2 connection failed before the requests were sent: {err}"
                ))
            })?;
        let initial_timeout = Duration::from_millis(answer_millis.clamp(1_000, 10_000));
        wire.set_read_timeout(Some(initial_timeout))
            .map_err(|err| H2RaceError::NothingSent(err.to_string()))?;
        let settings = read_settings(wire.as_mut())?;
        wire.write_all(&frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]))
            .and_then(|()| wire.flush())
            .map_err(|err| H2RaceError::NothingSent(err.to_string()))?;
        if settings.max_frame_size < 16_384 || settings.max_frame_size > 16_777_215 {
            return Err(H2RaceError::Refused(format!(
                "the server asked for an invalid maximum frame size ({})",
                settings.max_frame_size
            )));
        }
        let encoder = HpackEncoder::new(settings.header_table_size);
        Ok(Self {
            wire,
            settings,
            encoder,
            next_stream_id: 1,
            closed: false,
        })
    }

    /// Sends one request on the already-open HTTP/2 connection using the next odd stream ID.
    pub fn send_one(
        &mut self,
        service: &HttpService,
        request: &HttpMessage,
        answer_millis: u64,
        cancel: Option<&AtomicBool>,
    ) -> Result<Sent, H2RaceError> {
        if self.closed {
            return Err(H2RaceError::NothingSent("HTTP/2 session is closed".into()));
        }
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(H2RaceError::Io("Cancelled".to_string()));
        }
        check_windows(&self.settings, std::slice::from_ref(request))?;
        let stream_id = self.next_stream_id;
        self.next_stream_id = self
            .next_stream_id
            .checked_add(2)
            .ok_or_else(|| H2RaceError::NothingSent("HTTP/2 stream IDs exhausted".into()))?;
        let origin = Instant::now();
        let prepared = prepare_stream(
            request,
            service,
            stream_id,
            self.settings.max_frame_size,
            &self.encoder,
        )?;
        for f in &prepared.frames {
            self.wire
                .write_all(f)
                .map_err(|err| {
                    self.closed = true;
                    H2RaceError::Io(err.to_string())
                })?;
        }
        self.wire.flush().map_err(|err| {
            self.closed = true;
            H2RaceError::Io(err.to_string())
        })?;
        let sent_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(i64::MAX as u128) as i64;
        let released_nanos = origin.elapsed().as_nanos();
        let batch = read_answers(
            self.wire.as_mut(),
            service,
            &[prepared],
            answer_millis,
            origin,
            sent_at,
            released_nanos,
            cancel,
            false,
        )?;
        let sent = batch
            .sent
            .into_iter()
            .next()
            .ok_or_else(|| H2RaceError::Io("Empty HTTP/2 response".into()))?;
        if sent.result.is_none() {
            self.closed = true;
        }
        Ok(sent)
    }

    pub fn is_alive(&self) -> bool {
        !self.closed
    }

    pub fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            self.wire.close();
        }
    }
}

impl Drop for H2Session {
    fn drop(&mut self) {
        self.close();
    }
}

fn read_frame(wire: &mut dyn Wire) -> io::Result<Option<Frame>> {
    let Some(head) = read_exact_or_eof(wire, 9)? else {
        return Ok(None);
    };
    let length = ((head[0] as usize) << 16) | ((head[1] as usize) << 8) | (head[2] as usize);
    let kind = head[3];
    let flags = head[4];
    let stream = u32::from_be_bytes([head[5] & 0x7f, head[6], head[7], head[8]]);
    let payload = if length == 0 {
        Vec::new()
    } else {
        read_exact_or_eof(wire, length)?.ok_or_else(|| {
            io::Error::new(
                ErrorKind::UnexpectedEof,
                "the connection ended inside a frame",
            )
        })?
    };
    Ok(Some(Frame {
        kind,
        flags,
        stream,
        payload,
    }))
}

fn read_exact_or_eof(wire: &mut dyn Wire, n: usize) -> io::Result<Option<Vec<u8>>> {
    let mut out = vec![0u8; n];
    let mut at = 0usize;
    while at < n {
        let k = wire.read(&mut out[at..n])?;
        if k == 0 {
            if at == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "the connection ended inside a frame",
            ));
        }
        at += k;
    }
    Ok(Some(out))
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn last_stream_id(payload: &[u8]) -> u32 {
    if payload.len() < 4 {
        return 0;
    }
    u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]])
}

fn error_code(payload: &[u8]) -> i32 {
    if payload.len() < 4 {
        return -1;
    }
    i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
}

fn update_window(wire: &mut dyn Wire, stream: u32, bytes: u32) {
    let inc = bytes.to_be_bytes();
    drop(wire.write_all(&frame(FRAME_WINDOW_UPDATE, 0, 0, &inc)));
    drop(wire.write_all(&frame(FRAME_WINDOW_UPDATE, 0, stream, &inc)));
    drop(wire.flush());
}
