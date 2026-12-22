//! Asynchronous approval for HTTP and WebSocket traffic on the fixed loopback route.
//! Queue snapshots share immutable message bytes. Editor drafts are independent.
use super::*;
use crate::{
    Entry,
    core::{
        Annotation, Highlight,
        http_message::{
            HttpMessage, body_has_parameters, title_from_html, visit_body_parameter_names,
            visit_cookie_names, visit_cookie_values, visit_structured_values,
        },
        http_service::HttpService,
        scope::Scope,
    },
    proxy::proxy_rule::{ReviewRules, RuleFacts, ValueMatches},
    websocket::FrameReview,
};
use std::{
    borrow::Cow,
    ops::ControlFlow,
    sync::{Mutex, MutexGuard, OnceLock, atomic::AtomicU64},
};

// One shared queue for all listeners. Bound the stored message data dynamically
// by 80% of total physical RAM (and up to 10 GiB for rule scanning).
const MAX_HELD_BYTES: usize = 10 * 1024 * 1024 * 1024;
const MAX_WAIT: Duration = Duration::from_secs(600);
const TITLE_SCAN_LIMIT: usize = 256 * 1024;
const BODY_RULE_LIMIT: u64 = crate::proxy::memory_guard::MAX_BODY_LIMIT;
const STRUCTURED_FIELDS_LIMIT: usize = 16 * 1024 * 1024;
const PARAM_VALUE_LIMIT: usize = 1024 * 1024;
const HEADER_RULE_LIMIT: usize = 1024 * 1024;
const COOKIE_RULE_LIMIT: usize = 1024 * 1024;
const TARGET_RULE_LIMIT: usize = 1024 * 1024;
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Forward,
    ForwardAndPauseResponse,
    Drop,
}

/// Result of a single Capture response action, independent of the HTTP status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureOutcome {
    Held(u64),
    Disabled,
    ProjectChanged,
    QueueFull,
    TimedOut,
    TooLarge,
    Unavailable,
    Cancelled,
}

// All requests held during one continuous period of interception share this
// marker. Rule edits keep it alive. Disabling Intercept ends it permanently.
type CaptureSession = Arc<OnceLock<CaptureOutcome>>;

/// Kept by the presenter until the reply arrives. No message bytes or URLs.
pub struct ResponseCapture {
    pub request_id: u64,
    started: std::time::Instant,
    result: oneshot::Receiver<CaptureOutcome>,
    session: CaptureSession,
}

impl ResponseCapture {
    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    pub fn poll(&mut self) -> Option<CaptureOutcome> {
        use oneshot::error::TryRecvError;
        // A reply enqueued just before shutdown already has a result. Read
        // the stop marker first so the channel always gets the final say.
        let stopped = self.session.get().copied();
        match self.result.try_recv() {
            Ok(outcome) => Some(outcome),
            Err(TryRecvError::Empty) => stopped,
            Err(TryRecvError::Closed) => Some(stopped.unwrap_or(CaptureOutcome::Cancelled)),
        }
    }
}

/// Final disposition of a queue slot. A release records the handoff to the
/// waiting task, not the result of a subsequent network operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterceptOutcome {
    ReleasedOriginal,
    ReleasedEdited,
    Dropped,
    TimedOut,
    Cancelled,
}

pub(super) enum FrameDecision {
    Forward {
        edited: Option<Vec<u8>>,
        annotation: Option<FrameReview>,
    },
    Drop,
}

pub(super) enum HttpReview {
    Request(Option<u64>),
    Response {
        length: Option<u64>,
        force: bool,
        body: Option<BufferedReview>,
        header_lines: String,
        cookie_matches: ValueMatches,
    },
}

impl Review {
    pub(super) fn response(&mut self, reply: &mut Reply, mut force: bool) -> HttpReview {
        self.event_stream = matches!(reply.body(), Either::Right(_));
        // A late reply can still match current rules. Restore the ordinary
        // header and body inputs when its one-shot capture has ended.
        if force && let Some(ended) = self.request_session.as_ref().and_then(|s| s.get()) {
            self.finish_capture(*ended);
            force = false;
        }
        let cookies = reply.extensions_mut().remove::<ResponseCookieMatches>();
        HttpReview::Response {
            length: reply.body().size_hint().exact(),
            force,
            body: if force { None } else { buffered_body(reply) },
            header_lines: if force {
                String::new()
            } else {
                rule_header_lines(reply.headers(), RESPONSE_RULE_HEADERS, None)
            },
            cookie_matches: cookies.map_or_else(ValueMatches::new, |cookies| cookies.0),
        }
    }
}

#[derive(Default)]
pub(super) struct RequestMatches {
    parameters: ValueMatches,
    body: ValueMatches,
    cookies: ValueMatches,
    target: ValueMatches,
}

// Only the comparison results cross the reply's header filtering boundary.
#[derive(Clone)]
pub(super) struct ResponseCookieMatches(ValueMatches);

// These inputs are for matching only. Do not derive the list from wire traffic
// or add credential-bearing headers, even if the transport accepts them.
const REQUEST_RULE_HEADERS: &[header::HeaderName] = &[
    header::ACCEPT,
    header::ACCEPT_ENCODING,
    header::ACCEPT_LANGUAGE,
    header::CONTENT_TYPE,
    header::CONTENT_ENCODING,
    header::CONTENT_LENGTH,
];
const RESPONSE_RULE_HEADERS: &[header::HeaderName] = &[
    header::CONTENT_TYPE,
    header::CONTENT_ENCODING,
    header::CONTENT_LENGTH,
    header::CONTENT_RANGE,
    header::CACHE_CONTROL,
    header::VARY,
];

fn rule_header_lines(
    headers: &hyper::HeaderMap,
    fields: &[header::HeaderName],
    host: Option<&str>,
) -> String {
    use std::fmt::Write;
    let mut lines = host.map_or_else(String::new, |host| format!("host: {host}"));
    for name in fields {
        for value in headers.get_all(name) {
            let Ok(value) = value.to_str() else { continue };
            if value.len() > 512
                || lines.len() + name.as_str().len() + value.len() + 3 > HEADER_RULE_LIMIT
            {
                continue;
            }
            if !lines.is_empty() {
                lines.push('\n');
            }
            let _ = write!(lines, "{name}: {value}");
        }
    }
    lines
}

pub(super) fn request_header_lines(headers: &hyper::HeaderMap, uri: &hyper::Uri) -> String {
    // The listener has already validated Host and :authority. Represent the
    // HTTP/2 authority as Host when the request has no explicit Host header.
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| uri.authority().map(|authority| authority.as_str()));
    rule_header_lines(headers, REQUEST_RULE_HEADERS, host)
}

fn cookie_rule_text(headers: &hyper::HeaderMap, response: bool) -> Option<Cow<'_, str>> {
    let field = if response {
        header::SET_COOKIE
    } else {
        header::COOKIE
    };
    let headers = headers.get_all(field);
    let mut values = headers.iter().peekable();
    let Some(first) = values.next() else {
        return Some(Cow::Borrowed(""));
    };
    if !response && values.peek().is_none() {
        let value = first.to_str().ok()?;
        return (value.len() <= COOKIE_RULE_LIMIT).then_some(Cow::Borrowed(value));
    }
    let mut text = String::new();
    for (index, value) in std::iter::once(first).chain(values).enumerate() {
        let value = value.to_str().ok()?;
        let (prefix, suffix) = if response {
            ("set-cookie: ", "\n")
        } else if index == 0 {
            ("", "")
        } else {
            ("; ", "")
        };
        if text.len() + prefix.len() + value.len() + suffix.len() > COOKIE_RULE_LIMIT {
            return None;
        }
        text.push_str(prefix);
        text.push_str(value);
        text.push_str(suffix);
    }
    Some(Cow::Owned(text))
}

pub(super) struct BufferedReview {
    bytes: Bytes,
    mime: String,
    partial: bool,
}

fn buffered_body(reply: &Reply) -> Option<BufferedReview> {
    let Either::Left(body) = reply.body() else {
        return None;
    };
    let mime = body_rule_mime(reply.headers())?;
    // A cloned Full<Bytes> shares the buffer; the client's body is untouched.
    Some(BufferedReview {
        bytes: body.clone().into_inner().unwrap_or_default(),
        mime: mime.to_ascii_lowercase(),
        partial: reply.status() == StatusCode::PARTIAL_CONTENT
            || reply.headers().contains_key(header::CONTENT_RANGE),
    })
}

/// Opt-in approval at the first frame of uncompressed WebSocket messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct WebSocketReview {
    pub client_to_server: bool,
    pub server_to_client: bool,
    pub in_scope_only: bool,
}

/// Captured when a message enters the queue, independent of transport timeouts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum InterceptWait {
    #[default]
    UntilDecision,
    Timed,
}

/// The opcode of a held WebSocket data frame, without its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebSocketFrameKind {
    Text,
    Binary,
}

#[derive(Clone)]
pub struct Held {
    pub id: u64,
    pub entry: Arc<Entry>,
    pub response: bool,
    /// HTTP body or WebSocket payload length.
    pub length: Option<u64>,
    /// Complete serialized HTTP message or WebSocket payload. Header-only
    /// previews and local service summaries use the text in `entry` instead.
    pub raw_bytes: Option<Arc<[u8]>>,
    /// Stored message bytes, excluding transport buffers and editor drafts.
    pub queued_bytes: usize,
    pub expires: Option<std::time::Instant>,
    // UI snapshots can outlive their slot. Publish its outcome before the
    // queue lock is released, without retaining another copy of the message.
    outcome: Arc<OnceLock<InterceptOutcome>>,
    // A response keeps its request identity after the completion channel closes.
    captured_for: Option<u64>,
    review: Review,
}

// Both decisions on one exchange share the local annotations. They never
// travel in HTTP headers or bodies, and need no URL or arrival-order lookup.
#[derive(Clone, Default)]
pub(super) struct Review {
    marks: Arc<Mutex<Marks>>,
    request_session: Option<CaptureSession>,
    request_has_parameters: bool,
    websocket_upgrade: bool,
    websocket_frame: Option<WebSocketFrameKind>,
    event_stream: bool,
}

#[derive(Default)]
struct Marks {
    note: Option<Annotation>,
    highlight: Option<Highlight>,
    capture: Option<(u64, oneshot::Sender<CaptureOutcome>)>,
}

// Like the message parser, count a nonblank bare field without retaining it.
fn has_parameters(data: &[u8], separator: u8) -> bool {
    data.iter()
        .any(|&b| b != separator && !matches!(b, 9..=13 | 28..=32))
}

fn urlencoded_values(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    data.split(|&b| b == b'&').take(64).filter_map(|field| {
        let eq = field.iter().take(193).position(|&b| b == b'=')?;
        let value = &field[eq + 1..];
        (!field[..eq].trim_ascii().is_empty() && value.len() <= PARAM_VALUE_LIMIT).then_some(value)
    })
}

fn limited_values(
    mut visit: impl FnMut(&[u8]) -> ControlFlow<()>,
) -> impl FnMut(&[u8]) -> ControlFlow<()> {
    let mut fields = 0;
    move |value| {
        if fields == 64 {
            return ControlFlow::Break(());
        }
        fields += 1;
        if value.len() <= PARAM_VALUE_LIMIT {
            visit(value)
        } else {
            ControlFlow::Continue(())
        }
    }
}

fn plain_body_content_type(headers: &hyper::HeaderMap) -> Option<&str> {
    if headers.contains_key(header::CONTENT_ENCODING)
        || headers
            .get_all(header::CONTENT_TYPE)
            .iter()
            .nth(1)
            .is_some()
    {
        return None;
    }
    headers
        .get(header::CONTENT_TYPE)
        .map_or(Some(""), |value| value.to_str().ok())
}

fn body_rule_mime(headers: &hyper::HeaderMap) -> Option<&str> {
    let mime = plain_body_content_type(headers)?.split(';').next()?.trim();
    (mime.len() <= 128).then_some(mime)
}

fn body_rule_text<'a>(mime: &str, body: &'a [u8]) -> Option<&'a str> {
    let limit = crate::proxy::memory_guard::effective_body_capture_limit(BODY_RULE_LIMIT);
    if body.len() > limit {
        return None;
    }
    if !body.is_empty()
        && !mime.starts_with("text/")
        && !matches!(
            mime,
            "application/json" | "application/xml" | "application/x-www-form-urlencoded"
        )
        && !mime
            .strip_prefix("application/")
            .is_some_and(|subtype| subtype.ends_with("+json") || subtype.ends_with("+xml"))
    {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    text.chars()
        .all(|ch| !ch.is_control() || matches!(ch, '\r' | '\n' | '\t'))
        .then_some(text)
}

fn collect_names(names: &mut Vec<String>) -> impl FnMut(&[u8]) -> ControlFlow<()> + '_ {
    let mut fields = 0;
    let mut bytes = 0;
    move |name| {
        if fields == 64 {
            return ControlFlow::Break(());
        }
        fields += 1;
        if let Ok(name) = std::str::from_utf8(name)
            && history::valid_parameter_name(name)
        {
            if bytes + name.len() > 2048 {
                return ControlFlow::Break(());
            }
            bytes += name.len();
            names.push(name.to_owned());
        }
        ControlFlow::Continue(())
    }
}

pub(super) fn collect_cookie_names(headers: &hyper::HeaderMap, names: &mut Vec<String>) {
    let mut collect = collect_names(names);
    for cookie in headers.get_all(header::COOKIE) {
        if visit_cookie_names(cookie.as_bytes(), &mut collect).is_break() {
            break;
        }
    }
}

impl Review {
    pub(super) fn new(req: &Request<Incoming>, websocket_upgrade: bool) -> Self {
        Self {
            websocket_upgrade,
            request_has_parameters: req
                .uri()
                .query()
                .is_some_and(|query| has_parameters(query.as_bytes(), b'&'))
                || req
                    .headers()
                    .get_all(header::COOKIE)
                    .iter()
                    .any(|cookie| has_parameters(cookie.as_bytes(), b';')),
            ..Self::default()
        }
    }

    pub(super) fn include_body_parameters(
        &mut self,
        headers: &hyper::HeaderMap,
        body: &[u8],
        names: Option<&mut Vec<String>>,
    ) {
        if body.is_empty() {
            return;
        }
        let Some(content_type) = plain_body_content_type(headers) else {
            return;
        };
        if !self.request_has_parameters {
            self.request_has_parameters = body_has_parameters(content_type, body);
        }
        if body.len() <= STRUCTURED_FIELDS_LIMIT
            && let Some(names) = names
        {
            visit_body_parameter_names(content_type, body, collect_names(names));
        }
    }

    fn lock(&self) -> MutexGuard<'_, Marks> {
        self.marks.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn finish_capture(&self, outcome: CaptureOutcome) {
        let pending = self.lock().capture.take();
        if let Some((_, sender)) = pending {
            let ended = self
                .request_session
                .as_ref()
                .and_then(|session| session.get());
            let _ = sender.send(ended.copied().unwrap_or(outcome));
        }
    }

    fn frame_annotation(&self) -> Option<FrameReview> {
        let marks = self.lock();
        if marks.note.is_none() && marks.highlight.is_none() {
            return None;
        }
        Some(FrameReview {
            notes: marks
                .note
                .as_ref()
                .map(|n| n.notes.clone())
                .unwrap_or_default(),
            highlighted: marks.highlight.is_some(),
            color: marks.highlight,
        })
    }

    pub(super) fn apply(&self, entry: &mut Entry) {
        let marks = self.lock();
        entry.annotation.clone_from(&marks.note);
        entry.highlight = marks.highlight;
    }
}

impl Held {
    pub const QUEUE_LIMIT: usize = MAX_ACTIVE_CLIENTS;
    pub const QUEUE_BYTES: usize = MAX_HELD_BYTES;
    pub const WAIT_LIMIT: Duration = MAX_WAIT;

    pub fn seconds_remaining(&self, now: std::time::Instant) -> Option<u64> {
        let left = self.expires?.saturating_duration_since(now);
        Some(left.as_secs() + u64::from(left.subsec_nanos() != 0))
    }

    fn expired(&self, now: std::time::Instant) -> bool {
        self.expires.is_some_and(|deadline| deadline <= now)
    }

    pub fn is_pending(&self) -> bool {
        self.outcome().is_none() && !self.expired(std::time::Instant::now())
    }

    pub fn timed_out(&self) -> bool {
        self.outcome() == Some(InterceptOutcome::TimedOut)
    }

    pub fn outcome(&self) -> Option<InterceptOutcome> {
        self.outcome.get().copied()
    }

    /// The queue measures the actual editor snapshot, after header normalization.
    /// A summary and a body size hint cannot establish the full message size.
    pub fn message_length(&self) -> Option<u64> {
        self.raw_bytes.as_ref().map(|bytes| bytes.len() as u64)
    }

    pub fn displayed_length(&self) -> u64 {
        self.message_length().unwrap_or_else(|| {
            let text = if self.response {
                &self.entry.response
            } else {
                &self.entry.request
            };
            self.entry.http_encoding[usize::from(self.response)].byte_len(text) as u64
        })
    }

    /// Build exclusions from the local service and the displayed, sanitized target.
    pub fn exclusion_context(&self) -> Option<(HttpService, HttpMessage)> {
        if self.response || self.websocket_frame().is_some() {
            return None;
        }
        let url = &self.entry.url;
        let service = HttpService::new(
            url.host_str()?,
            url.port_or_known_default()?,
            url.scheme() == "https",
        );
        Some((
            service,
            HttpMessage::new(self.entry.request.as_bytes().to_vec()),
        ))
    }

    pub fn is_event_stream(&self) -> bool {
        self.review.event_stream
    }

    pub fn is_websocket_upgrade(&self) -> bool {
        self.review.websocket_upgrade
    }

    /// Returns a kind for data frames, not for HTTP upgrade requests or responses.
    pub fn websocket_frame(&self) -> Option<WebSocketFrameKind> {
        self.review.websocket_frame
    }

    /// Snapshot only the selected payload. The pending decision and live
    /// connection stay with the listener, independent of the resulting draft.
    pub fn websocket_copy(&self, edited: Option<&str>) -> Option<crate::websocket::SavedMessage> {
        use crate::websocket::{PayloadEncoding, SavedMessage, websocket_url};
        let payload = self.raw_bytes.as_deref()?;
        let edited = edited.filter(|text| text.as_bytes() != payload);
        let (opcode, data, encoding) = match self.websocket_frame()? {
            WebSocketFrameKind::Text => {
                let (text, encoding) = match edited {
                    Some(text) => (text.to_owned(), PayloadEncoding::Utf8),
                    None => PayloadEncoding::decode(payload.to_vec()),
                };
                (1, text, encoding)
            }
            WebSocketFrameKind::Binary => {
                use base64::{Engine, prelude::BASE64_STANDARD};
                (2, BASE64_STANDARD.encode(payload), PayloadEncoding::Base64)
            }
        };
        let frame = crate::WebSocketFrame {
            direction: if self.response { "receive" } else { "send" }.into(),
            opcode,
            encoding,
            payload_bytes: Some(if opcode == 2 {
                payload.len()
            } else {
                encoding.byte_len(&data)
            } as u64),
            edited: Some(edited.is_some() && opcode == 1),
            listener_port: self.entry.listener_port,
            connection_id: None,
            time: chrono::DateTime::parse_from_rfc3339(&self.entry.time)
                .ok()
                .map(|t| t.timestamp_millis() as f64 / 1000.),
            data,
        };
        Some(SavedMessage::detached(
            websocket_url(&self.entry.url),
            frame,
        ))
    }

    /// Editable UTF-8/Latin-1 text of the held live HTTP message or WebSocket text frame.
    pub fn live_text(&self) -> String {
        if let Some(bytes) = &self.raw_bytes {
            if self.websocket_frame().is_some() {
                String::from_utf8_lossy(bytes).into_owned()
            } else {
                crate::core::bytes::latin1(bytes)
            }
        } else if self.response {
            self.entry.response.clone()
        } else {
            self.entry.request.clone()
        }
    }

    /// Compare a draft with the editor's original text without allocating a second
    /// copy of every pending message each time the queue is drawn.
    pub fn matches_text(&self, text: &str) -> bool {
        match self.raw_bytes.as_deref() {
            Some(bytes) if self.websocket_frame().is_some() => {
                String::from_utf8_lossy(bytes) == text
            }
            Some(bytes) if text.is_ascii() => bytes == text.as_bytes(),
            Some(bytes) => text.chars().eq(bytes.iter().copied().map(char::from)),
            None if self.response => self.entry.response == text,
            None => self.entry.request == text,
        }
    }

    pub fn is_editable(&self) -> bool {
        match self.websocket_frame() {
            Some(WebSocketFrameKind::Binary) => false,
            Some(WebSocketFrameKind::Text) => true,
            None => !self.is_event_stream(),
        }
    }

    /// The local service and WebSocket opening handlers consume only the
    /// decision. Their editor contents are still available for export.
    pub fn edits_copy_only(&self) -> bool {
        self.is_websocket_upgrade() || self.raw_bytes.is_none()
    }

    pub fn request_was_held(&self) -> bool {
        self.review.request_session.is_some()
    }

    pub fn captured_for(&self) -> Option<u64> {
        self.captured_for
    }

    /// The HTTP message before automatic changes, if a previous version exists.
    /// A WebSocket frame never inherits the opening handshake's original bytes.
    pub fn before_rules(&self) -> Option<(&str, raw_bytes::PayloadEncoding)> {
        if self.websocket_frame().is_some() {
            return None;
        }
        self.entry.original_http(self.response)
    }

    /// Immutable bytes as presented to Intercept, before manual editing.
    pub fn intercepted_bytes(&self) -> Option<Cow<'_, [u8]>> {
        if let Some(bytes) = self.raw_bytes.as_deref() {
            return Some(Cow::Borrowed(bytes));
        }
        if self.websocket_frame().is_some() {
            return None;
        }
        let text = if self.response {
            &self.entry.response
        } else {
            &self.entry.request
        };
        Some(self.entry.http_encoding[usize::from(self.response)].bytes(text))
    }

    /// A held HTTP reply carries its own request, even if several requests to
    /// the same URL were in flight when the user selected Capture response.
    pub fn has_request_comparison(&self) -> bool {
        self.response && self.websocket_frame().is_none() && self.entry.original_request.is_some()
    }

    pub fn note(&self) -> String {
        self.review
            .lock()
            .note
            .as_ref()
            .map(|a| a.notes.clone())
            .unwrap_or_default()
    }

    pub fn set_note(&self, text: String) {
        let mut marks = self.review.lock();
        if text.trim().is_empty() {
            marks.note = None;
        } else {
            marks
                .note
                .get_or_insert_with(|| Annotation {
                    source_tool: "Proxy".into(),
                    saved_at: chrono::Local::now().to_rfc3339(),
                    ..Default::default()
                })
                .notes = text;
        }
    }

    pub fn highlight(&self) -> Option<Highlight> {
        self.review.lock().highlight
    }

    pub fn set_highlight(&self, color: Option<Highlight>) {
        self.review.lock().highlight = color;
    }
}

#[derive(Default, Clone)]
pub(super) struct Gate {
    state: Arc<Mutex<State>>,
    pub(super) sockets: Arc<super::websocket::SocketScope>,
}

type DecisionResult = std::result::Result<(Decision, Option<Vec<u8>>), StatusCode>;

struct Slot {
    item: Held,
    resume: oneshot::Sender<DecisionResult>,
}

impl Slot {
    fn expire(self) {
        let _ = self.item.outcome.set(InterceptOutcome::TimedOut);
        let _ = self.resume.send(Err(StatusCode::GATEWAY_TIMEOUT));
    }

    fn resolve(self, decision: Decision, edit: Option<Vec<u8>>) -> bool {
        // The timer task may still be waiting to run when Intercept is turned off.
        // Check each handoff, including the last item of a bulk decision.
        if self.item.expired(std::time::Instant::now()) {
            self.expire();
            return false;
        }
        let edited = edit.is_some() && !self.item.edits_copy_only();
        let accepted = self.resume.send(Ok((decision, edit))).is_ok();
        let outcome = match (accepted, decision, edited) {
            (false, _, _) => InterceptOutcome::Cancelled,
            (_, Decision::Drop, _) => InterceptOutcome::Dropped,
            (_, _, true) => InterceptOutcome::ReleasedEdited,
            (_, _, false) => InterceptOutcome::ReleasedOriginal,
        };
        let _ = self.item.outcome.set(outcome);
        accepted
    }
}

struct Pending {
    id: u64,
    expires: Option<std::time::Instant>,
    decision: oneshot::Receiver<DecisionResult>,
}

#[derive(Default)]
struct State {
    rules: Option<Arc<ReviewRules>>,
    session: CaptureSession,
    websocket: WebSocketReview,
    wait: InterceptWait,
    scope: Arc<Scope>,
    held: BTreeMap<u64, Slot>,
    queued_bytes: usize,
    rejected: usize,
    retired: bool,
}

impl State {
    fn expire_elapsed(&mut self) {
        let now = std::time::Instant::now();
        for (_, slot) in self.held.extract_if(.., |_, slot| slot.item.expired(now)) {
            self.queued_bytes -= slot.item.queued_bytes;
            slot.expire();
        }
    }

    fn can_hold(&self, bytes: usize) -> bool {
        // Scale strictly with 80% of the host machine's physical RAM (no hardcoded ceiling).
        let budget = usize::try_from(crate::proxy::memory_guard::ram_budget_bytes())
            .unwrap_or(usize::MAX);
        self.held.len() < Held::QUEUE_LIMIT
            && bytes <= budget.saturating_sub(self.queued_bytes)
    }

    fn enqueue(
        &mut self,
        entry: &Entry,
        review: &Review,
        response: bool,
        length: Option<u64>,
        raw_bytes: Option<&[u8]>,
    ) -> std::result::Result<Pending, StatusCode> {
        let queued_bytes = entry.request.len()
            + entry.response.len()
            + entry.original_request.as_ref().map_or(0, String::len)
            + entry.original_response.as_ref().map_or(0, String::len)
            + entry.url.as_str().len()
            + entry.method.len()
            + entry
                .frames
                .iter()
                .map(|frame| frame.data.len())
                .sum::<usize>()
            + raw_bytes.map_or(0, <[u8]>::len);
        if !self.can_hold(queued_bytes) {
            self.expire_elapsed();
            if !self.can_hold(queued_bytes) {
                self.rejected = self.rejected.saturating_add(1);
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        // History keeps the request time; the queue shows when each item arrived.
        let mut queued = entry.clone();
        queued.time = chrono::Local::now().to_rfc3339();
        let expires = match self.wait {
            InterceptWait::UntilDecision => None,
            InterceptWait::Timed => Some(std::time::Instant::now() + MAX_WAIT),
        };
        let item = Held {
            id,
            entry: Arc::new(queued),
            captured_for: if response && review.request_session.is_some() {
                review.lock().capture.as_ref().map(|(id, _)| *id)
            } else {
                None
            },
            review: review.clone(),
            response,
            length,
            raw_bytes: raw_bytes.map(Arc::from),
            queued_bytes,
            expires,
            outcome: Arc::default(),
        };
        let (resume, decision) = oneshot::channel();
        self.held.insert(id, Slot { item, resume });
        self.queued_bytes += queued_bytes;
        Ok(Pending {
            id,
            expires,
            decision,
        })
    }

    fn remove(&mut self, id: u64) -> Option<Slot> {
        let slot = self.held.remove(&id)?;
        self.queued_bytes -= slot.item.queued_bytes;
        Some(slot)
    }

    fn take_all(&mut self) -> BTreeMap<u64, Slot> {
        self.queued_bytes = 0;
        std::mem::take(&mut self.held)
    }
}

struct Waiting<'a> {
    gate: &'a Gate,
    id: u64,
    on_remove: InterceptOutcome,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        // Explicit decisions already removed their slot. A dropped future
        // still owns its pending slot, even if the deadline never arrived.
        let mut state = self.gate.lock();
        if let Some(slot) = state.remove(self.id) {
            let _ = slot.item.outcome.set(self.on_remove);
        }
    }
}

impl Gate {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn active(&self) -> bool {
        let state = self.lock();
        state.rules.is_some() || state.retired
    }

    pub(super) fn has_updates(&self) -> bool {
        let state = self.lock();
        !state.held.is_empty() || state.rejected != 0
    }

    pub(super) fn update_scope(&self, scope: &Scope) {
        self.lock().scope = Arc::new(scope.clone());
    }

    pub(super) fn retire(&self) {
        self.sockets.retire();
        let mut state = self.lock();
        state.retired = true;
        let _ = state.session.set(CaptureOutcome::ProjectChanged);
        for slot in state.take_all().into_values() {
            let _ = slot.item.outcome.set(InterceptOutcome::Cancelled);
        }
    }

    pub(super) fn match_request_content(
        &self,
        uri: &hyper::Uri,
        headers: &hyper::HeaderMap,
        body: Option<&[u8]>,
    ) -> RequestMatches {
        let rules = self.lock().rules.clone();
        let Some(rules) = rules else {
            return RequestMatches::default();
        };
        let body_matches = rules.match_text("body", false, || {
            if headers.contains_key(header::CONTENT_RANGE) {
                return None;
            }
            body_rule_text(&body_rule_mime(headers)?.to_ascii_lowercase(), body?)
        });
        let parameters = rules.match_parameter_values(|visit| {
            for value in urlencoded_values(uri.query().unwrap_or_default().as_bytes()) {
                if visit(value).is_break() {
                    return;
                }
            }
            if let Some(body) = body {
                if history::is_urlencoded_form(headers) {
                    for value in urlencoded_values(body) {
                        if visit(value).is_break() {
                            return;
                        }
                    }
                } else if body.len() <= STRUCTURED_FIELDS_LIMIT
                    && let Some(content_type) = plain_body_content_type(headers)
                {
                    visit_structured_values(content_type, body, limited_values(&mut *visit));
                }
            }
            // Compare cookie values in place. Never copy them into request facts.
            let mut visit = limited_values(visit);
            for cookie in headers.get_all(header::COOKIE) {
                if visit_cookie_values(cookie.as_bytes(), &mut visit).is_break() {
                    break;
                }
            }
        });
        RequestMatches {
            parameters,
            body: body_matches,
            cookies: rules.match_text("cookie", false, || cookie_rule_text(headers, false)),
            target: rules.match_text("URL", false, || {
                let target = request_target(uri);
                (target.len() <= TARGET_RULE_LIMIT).then_some(target)
            }),
        }
    }

    pub(super) fn match_response_cookies(
        &self,
        headers: &hyper::HeaderMap,
    ) -> ResponseCookieMatches {
        let rules = self.lock().rules.clone();
        ResponseCookieMatches(rules.map_or_else(ValueMatches::new, |rules| {
            rules.match_text("cookie", true, || cookie_rule_text(headers, true))
        }))
    }

    pub(super) fn edit_flags(&self) -> (bool, [bool; 2]) {
        let state = self.lock();
        state.rules.as_ref().map_or((false, [true, true]), |r| {
            (
                r.fix_newlines(),
                [r.update_length(false), r.update_length(true)],
            )
        })
    }

    pub(super) async fn check(
        &self,
        entry: &Entry,
        review: &mut Review,
        parameter_names: &[String],
        request_matches: &RequestMatches,
        request_headers: &str,
        message: HttpReview,
        raw_bytes: Option<&[u8]>,
    ) -> DecisionResult {
        let capturing = matches!(message, HttpReview::Response { force: true, .. });
        let (rules, scope, session) = {
            let state = self.lock();
            if state.retired {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            let Some(rules) = state.rules.clone() else {
                if capturing {
                    review.finish_capture(CaptureOutcome::Disabled);
                }
                return Ok((Decision::Forward, None));
            };
            // The switch may have changed between preparing the reply and
            // taking this lock. Never enqueue a capture from an ended session.
            if capturing && let Some(ended) = review.request_session.as_ref().and_then(|s| s.get())
            {
                review.finish_capture(*ended);
                return Ok((Decision::Forward, None));
            }
            (rules, state.scope.clone(), state.session.clone())
        };
        let (response, length, body, response_headers, response_cookies) = match message {
            HttpReview::Request(length) => (false, length, None, None, ValueMatches::new()),
            HttpReview::Response {
                length,
                body,
                header_lines,
                cookie_matches,
                ..
            } => (true, length, body, Some(header_lines), cookie_matches),
        };
        if !capturing {
            let response_matches = rules.match_text("body", true, || {
                let body = body.as_ref().filter(|body| !body.partial)?;
                body_rule_text(&body.mime, &body.bytes)
            });
            let title_matches = rules.match_text("page title", true, || {
                let body = body.filter(|body| !body.partial)?;
                if body.mime.contains("html") {
                    title_from_html(&body.bytes, TITLE_SCAN_LIMIT)
                } else {
                    Some(String::new())
                }
            });
            let facts = RuleFacts {
                request_has_parameters: Some(review.request_has_parameters),
                request_parameter_names: Some(parameter_names),
                request_value_matches: Some(&request_matches.parameters),
                request_target_matches: Some(&request_matches.target),
                request_body_matches: Some(&request_matches.body),
                response_body_matches: Some(&response_matches),
                request_cookie_matches: Some(&request_matches.cookies),
                response_cookie_matches: Some(&response_cookies),
                request_header_lines: Some(request_headers),
                response_header_lines: response_headers.as_deref(),
                response_title_matches: Some(&title_matches),
            };
            let prior = response.then_some(review.request_session.is_some());
            if !rules.classify_with_request(entry, &scope, prior, facts)[usize::from(response)] {
                return Ok((Decision::Forward, None));
            }
        }
        let pending = {
            let mut state = self.lock();
            if state.retired {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            // Classification runs without the gate lock. A stop followed by
            // a restart in that interval also invalidates the old decision.
            if state.rules.is_none() || session.get().is_some() {
                if capturing {
                    review.finish_capture(CaptureOutcome::Disabled);
                }
                return Ok((Decision::Forward, None));
            }
            if !response {
                review.request_session = Some(session);
            }
            let result = state.enqueue(entry, review, response, length, raw_bytes);
            if capturing {
                review.finish_capture(match &result {
                    Ok(pending) => CaptureOutcome::Held(pending.id),
                    Err(_) => CaptureOutcome::QueueFull,
                });
            }
            result?
        };
        match self.wait(pending).await? {
            (Decision::Drop, _) => Err(StatusCode::FORBIDDEN),
            (action, edited) => Ok((action, edited)),
        }
    }

    /// Hold a WebSocket data frame for review and optional live payload editing.
    pub(super) async fn check_frame(
        &self,
        entry: &Entry,
        outgoing: bool,
        kind: WebSocketFrameKind,
        payload: &[u8],
    ) -> std::result::Result<FrameDecision, StatusCode> {
        let (pending, review) = {
            let mut state = self.lock();
            if state.retired {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            let rules = state.websocket;
            let enabled = if outgoing {
                rules.client_to_server
            } else {
                rules.server_to_client
            };
            if state.rules.is_none()
                || !enabled
                || (rules.in_scope_only && !state.scope.contains(&entry.url))
            {
                return Ok(FrameDecision::Forward {
                    edited: None,
                    annotation: None,
                });
            }
            let review = Review {
                websocket_frame: Some(kind),
                ..Review::default()
            };
            let pending = state.enqueue(
                entry,
                &review,
                !outgoing,
                Some(payload.len() as u64),
                Some(payload),
            )?;
            (pending, review)
        };
        match self.wait(pending).await? {
            (Decision::Drop, _) => Ok(FrameDecision::Drop),
            (_, edited) => Ok(FrameDecision::Forward {
                edited,
                annotation: review.frame_annotation(),
            }),
        }
    }

    async fn wait(&self, pending: Pending) -> DecisionResult {
        let mut waiting = Waiting {
            gate: self,
            id: pending.id,
            on_remove: InterceptOutcome::Cancelled,
        };
        let result = if let Some(deadline) = pending.expires {
            match tokio::time::timeout_at(deadline.into(), pending.decision).await {
                Ok(result) => result,
                Err(_) => {
                    waiting.on_remove = InterceptOutcome::TimedOut;
                    return Err(StatusCode::GATEWAY_TIMEOUT);
                }
            }
        } else {
            // Closing the project drops the sender. Cancelling the connection
            // drops Waiting, so an abandoned message cannot occupy a slot.
            pending.decision.await
        };
        result.unwrap_or(Err(StatusCode::SERVICE_UNAVAILABLE))
    }
}

impl Listeners {
    pub fn configure_intercept(&self, rules: Option<ReviewRules>, scope: &Scope) {
        self.configure_intercept_with_websocket(rules, scope, WebSocketReview::default());
    }

    /// Apply request, response, and WebSocket rules together without rebinding listeners.
    pub fn configure_intercept_with_websocket(
        &self,
        rules: Option<ReviewRules>,
        scope: &Scope,
        websocket: WebSocketReview,
    ) {
        // Existing callers without an interactive presenter retain their deadline.
        self.configure_review(rules, scope, websocket, InterceptWait::Timed);
    }

    pub fn configure_review(
        &self,
        rules: Option<ReviewRules>,
        scope: &Scope,
        websocket: WebSocketReview,
        wait: InterceptWait,
    ) {
        let mut state = self.gate.lock();
        state.wait = wait;
        if state.rules.is_some() && rules.is_none() {
            let ended = std::mem::take(&mut state.session);
            let _ = ended.set(CaptureOutcome::Disabled);
        }
        state.rules = rules.map(Arc::new);
        state.scope = Arc::new(scope.clone());
        state.websocket = websocket;
        if state.rules.is_none() {
            for slot in state.take_all().into_values() {
                slot.resolve(Decision::Forward, None);
            }
        }
    }

    pub fn held(&self) -> Vec<Held> {
        let mut state = self.gate.lock();
        state.expire_elapsed();
        state.held.values().map(|s| s.item.clone()).collect()
    }

    /// A timer tick usually sees the same messages. Compare identities under
    /// the lock and only clone snapshots when the set of pending IDs changes.
    pub fn poll_held(&self, previous: &[Held]) -> (Option<Vec<Held>>, usize) {
        let mut state = self.gate.lock();
        state.expire_elapsed();
        let rejected = std::mem::take(&mut state.rejected);
        let unchanged = state.held.len() == previous.len()
            && state
                .held
                .keys()
                .copied()
                .eq(previous.iter().map(|item| item.id));
        let next =
            (!unchanged).then(|| state.held.values().map(|slot| slot.item.clone()).collect());
        (next, rejected)
    }

    /// Commit a quick rule only if its original request can still be released.
    /// New arrivals see the updated rules when the queue lock is released.
    pub fn forward_with_rules(&self, id: u64, rules: ReviewRules) -> bool {
        self.forward_edited_with_rules(id, rules, None)
    }

    /// Match exclusions against the original request, but resolve the same
    /// editor revision as Forward. A failed handoff must leave rules intact.
    pub fn forward_edited_with_rules(
        &self,
        id: u64,
        rules: ReviewRules,
        edited: Option<Vec<u8>>,
    ) -> bool {
        let mut state = self.gate.lock();
        let Some(slot) = state.held.get(&id) else {
            return false;
        };
        if slot.item.response || slot.item.websocket_frame().is_some() {
            return false;
        }
        if !state
            .remove(id)
            .is_some_and(|slot| slot.resolve(Decision::Forward, edited))
        {
            return false;
        }
        state.rules = Some(Arc::new(rules));
        true
    }

    /// Subscribe before releasing the request, including for local replies that
    /// can arrive before the next UI tick. Only the matching exchange can reply.
    pub fn capture_response(&self, id: u64, edited: Option<Vec<u8>>) -> Option<ResponseCapture> {
        let mut state = self.gate.lock();
        let item = &state.held.get(&id)?.item;
        if item.response || item.websocket_frame().is_some() {
            return None;
        }
        let (tx, result) = oneshot::channel();
        let session = state.session.clone();
        let started = std::time::Instant::now();
        item.review.lock().capture = Some((id, tx));
        state
            .remove(id)?
            .resolve(Decision::ForwardAndPauseResponse, edited)
            .then_some(ResponseCapture {
                request_id: id,
                started,
                result,
                session,
            })
    }

    /// Resolve a single held item, optionally replacing its live HTTP or WebSocket payload.
    pub fn decide_with_edit(&self, id: u64, decision: Decision, edited: Option<Vec<u8>>) -> bool {
        let mut state = self.gate.lock();
        let Some(slot) = state.held.get(&id) else {
            return false;
        };
        if decision == Decision::ForwardAndPauseResponse
            && (slot.item.response || slot.item.websocket_frame().is_some())
        {
            return false;
        }
        state
            .remove(id)
            .is_some_and(|slot| slot.resolve(decision, edited))
    }

    /// Only IDs shown to the user can be resolved by a bulk action.
    pub fn decide(&self, ids: &[u64], decision: Decision) -> usize {
        let mut state = self.gate.lock();
        ids.iter()
            .filter_map(|id| {
                let slot = state.held.get(id)?;
                if decision == Decision::ForwardAndPauseResponse
                    && (slot.item.response || slot.item.websocket_frame().is_some())
                {
                    return None;
                }
                state.remove(*id)
            })
            .map(|slot| usize::from(slot.resolve(decision, None)))
            .sum()
    }
}
