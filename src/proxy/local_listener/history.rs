//! One FIFO for completed exchanges across all local listeners in a project.
use super::{InterceptWait, Listeners, WebSocketReview};
use crate::{
    Entry, Project, WebSocketFrame,
    core::{history_filter::ProxyLogging, scope::Scope},
    proxy::{memory_guard, proxy_rule::ReviewRules},
    websocket::FrameReview,
};
use std::{
    collections::{BTreeSet, HashSet, VecDeque},
    ops::Range,
    sync::{
        Arc, Mutex, OnceLock, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TransactionId(pub u64);

/// Build an editable parameter template. Never decode a field value or copy
/// a bare query fragment, which may itself be a token. Preserve duplicate keys.
pub(super) fn parameter_names(data: &[u8]) -> Option<String> {
    let mut fields = String::new();
    for pair in data.split(|b| *b == b'&').take(64) {
        let Some(eq) = pair.iter().take(193).position(|b| *b == b'=') else {
            continue;
        };
        let name = percent_encoding::percent_decode(&pair[..eq])
            .decode_utf8()
            .ok();
        let Some(name) = name else { continue };
        if !valid_parameter_name(&name) {
            continue;
        }
        if fields.len() + name.len() + 2 > 2048 {
            break;
        }
        if !fields.is_empty() {
            fields.push('&');
        }
        fields.push_str(&name);
        fields.push('=');
    }
    (!fields.is_empty()).then_some(fields)
}

pub(super) fn valid_parameter_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-[]".contains(&b))
}

pub(super) fn template_parameter_names(template: &str) -> impl Iterator<Item = &str> {
    template
        .split('&')
        .filter_map(|field| field.strip_suffix('='))
}

#[derive(Clone)]
pub(super) struct FormNames(String);

pub(super) fn is_urlencoded_form(headers: &hyper::HeaderMap) -> bool {
    use hyper::header;
    !headers.contains_key(header::CONTENT_ENCODING)
        && headers.get_all(header::CONTENT_TYPE).iter().count() == 1
        && headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|mime| {
                mime.trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
}

impl FormNames {
    pub(super) fn read(headers: &hyper::HeaderMap, body: &[u8]) -> Option<Self> {
        if !is_urlencoded_form(headers) {
            return None;
        }
        parameter_names(body).map(Self)
    }

    pub(super) fn names(&self) -> impl Iterator<Item = &str> {
        template_parameter_names(&self.0)
    }

    #[allow(dead_code)]
    pub(super) fn append_to(&self, request: &mut String) {
        use std::fmt::Write;
        let _ = write!(
            request,
            "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
            self.0.len(),
            self.0
        );
    }
}

/// A buffered reply has already been read from the service. A streamed reply
/// still owns its body, so its elapsed time is finalized at end of stream.
pub(super) struct Capture {
    pub tx_id: Option<TransactionId>,
    pub entry: Entry,
    pub stream_start: Option<std::time::Instant>,
}

impl Capture {
    pub fn finish(mut self) -> Entry {
        if let Some(start) = self.stream_start {
            self.entry.duration_ms = Some(start.elapsed().as_secs_f64() * 1000.);
        }
        self.entry
    }
}

const DRAIN_BATCH: usize = 1024;
const FINISHED_ID_WINDOW: usize = 16_384;
/// Unlimited local history rows. Queue admission is dynamically governed by
/// [`memory_guard::ram_budget_bytes`] (80% of total physical RAM) with
/// automatic LZ4 compression under memory pressure.
pub const MAX_LOCAL_ROWS: usize = usize::MAX;

/// Counts only records rejected for capacity, never intentionally filtered traffic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistorySkips {
    pub buffer: usize,
    pub http_limit: usize,
    pub frame_limit: usize,
}

impl HistorySkips {
    pub fn total(self) -> usize {
        self.buffer + self.http_limit + self.frame_limit
    }
}

/// Counts records intentionally excluded before entering RAM history by retention policy
/// (separate from capacity skips in [`HistorySkips`] and UI view filters).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicySkips {
    pub off: usize,
    pub out_of_scope: usize,
}

impl PolicySkips {
    pub fn total(self) -> usize {
        self.off + self.out_of_scope
    }
}

#[derive(Default)]
pub(super) struct PolicyCounters {
    off: AtomicUsize,
    out_of_scope: AtomicUsize,
}

impl PolicyCounters {
    fn snapshot(&self) -> PolicySkips {
        PolicySkips {
            off: self.off.load(Ordering::Relaxed),
            out_of_scope: self.out_of_scope.load(Ordering::Relaxed),
        }
    }
}

// A handshake gets its project index on the next drain. Frames may arrive
// before that drain, and excluded handshakes must never attach to another row.
type Parent = Arc<OnceLock<Option<usize>>>;
type LiveScope = Arc<RwLock<Scope>>;

fn in_scope(scope: &LiveScope, url: &url::Url) -> bool {
    scope
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .contains(url)
}

enum StoredText {
    Lz4 { bytes: Vec<u8>, raw_len: usize },
}

impl StoredText {
    fn compress(plain: &mut String) -> Option<(Self, usize)> {
        let compressed = memory_guard::compress_bytes(plain.as_bytes())?;
        let raw_len = plain.len();
        let saved = raw_len.saturating_sub(compressed.len());
        plain.clear();
        plain.shrink_to_fit();
        Some((
            Self::Lz4 {
                bytes: compressed,
                raw_len,
            },
            saved,
        ))
    }

    fn restore(self, fallback: String) -> String {
        match self {
            Self::Lz4 { bytes, raw_len } => memory_guard::decompress_bytes(&bytes, raw_len)
                .and_then(|raw| String::from_utf8(raw).ok())
                .unwrap_or(fallback),
        }
    }
}

struct QueuedEntry {
    entry: Entry,
    request_gz: Option<StoredText>,
    response_gz: Option<StoredText>,
    original_request_gz: Option<StoredText>,
    original_response_gz: Option<StoredText>,
    bytes: usize,
    compressed: bool,
}

impl QueuedEntry {
    fn new(entry: Entry) -> Self {
        let bytes = entry_memory_bytes(&entry);
        Self {
            entry,
            request_gz: None,
            response_gz: None,
            original_request_gz: None,
            original_response_gz: None,
            bytes,
            compressed: false,
        }
    }

    fn compress(&mut self) -> usize {
        if self.compressed {
            return 0;
        }
        let mut saved = 0usize;
        if let Some((gz, s)) = StoredText::compress(&mut self.entry.request) {
            self.request_gz = Some(gz);
            saved += s;
        }
        if let Some((gz, s)) = StoredText::compress(&mut self.entry.response) {
            self.response_gz = Some(gz);
            saved += s;
        }
        if let Some(orig) = self.entry.original_request.as_mut()
            && let Some((gz, s)) = StoredText::compress(orig)
        {
            self.original_request_gz = Some(gz);
            saved += s;
        }
        if let Some(orig) = self.entry.original_response.as_mut()
            && let Some((gz, s)) = StoredText::compress(orig)
        {
            self.original_response_gz = Some(gz);
            saved += s;
        }
        self.bytes = self.bytes.saturating_sub(saved);
        self.compressed = true;
        saved
    }

    fn has_compressed(&self) -> bool {
        self.request_gz.is_some()
            || self.response_gz.is_some()
            || self.original_request_gz.is_some()
            || self.original_response_gz.is_some()
    }

    fn into_entry(mut self) -> Entry {
        if let Some(gz) = self.request_gz {
            let fallback = std::mem::take(&mut self.entry.request);
            self.entry.request = gz.restore(fallback);
        }
        if let Some(gz) = self.response_gz {
            let fallback = std::mem::take(&mut self.entry.response);
            self.entry.response = gz.restore(fallback);
        }
        if let Some(gz) = self.original_request_gz {
            let fallback = self.entry.original_request.take().unwrap_or_default();
            self.entry.original_request = Some(gz.restore(fallback));
        }
        if let Some(gz) = self.original_response_gz {
            let fallback = self.entry.original_response.take().unwrap_or_default();
            self.entry.original_response = Some(gz.restore(fallback));
        }
        self.entry
    }
}

struct QueuedFrame {
    frame: WebSocketFrame,
    data_gz: Option<StoredText>,
    bytes: usize,
    compressed: bool,
}

impl QueuedFrame {
    fn new(frame: WebSocketFrame) -> Self {
        let bytes = frame.data.len() + 128;
        Self {
            frame,
            data_gz: None,
            bytes,
            compressed: false,
        }
    }

    fn compress(&mut self) -> usize {
        if self.compressed {
            return 0;
        }
        let mut saved = 0usize;
        if let Some((gz, s)) = StoredText::compress(&mut self.frame.data) {
            self.data_gz = Some(gz);
            saved += s;
        }
        self.bytes = self.bytes.saturating_sub(saved);
        self.compressed = true;
        saved
    }

    fn has_compressed(&self) -> bool {
        self.data_gz.is_some()
    }

    fn into_frame(mut self) -> WebSocketFrame {
        if let Some(gz) = self.data_gz {
            let fallback = std::mem::take(&mut self.frame.data);
            self.frame.data = gz.restore(fallback);
        }
        self.frame
    }
}

fn entry_memory_bytes(entry: &Entry) -> usize {
    entry.request.len()
        + entry.response.len()
        + entry.original_request.as_ref().map_or(0, String::len)
        + entry.original_response.as_ref().map_or(0, String::len)
        + entry.url.as_str().len()
        + entry.method.len()
        + entry.frames.iter().map(|f| f.data.len()).sum::<usize>()
        + 256
}

fn queue_ram_budget() -> usize {
    usize::try_from(memory_guard::ram_budget_bytes()).unwrap_or(usize::MAX)
}

#[derive(Default)]
struct Pending {
    entries: VecDeque<(QueuedEntry, Option<Parent>)>,
    frames: VecDeque<(Parent, QueuedFrame, Option<FrameReview>)>,
    bytes: usize,
    compressed: usize,
    missed: usize,
}

impl Pending {
    fn compress_backlog(&mut self) {
        for (item, _) in &mut self.entries {
            if !item.compressed {
                let saved = item.compress();
                self.bytes = self.bytes.saturating_sub(saved);
                if item.request_gz.is_some()
                    || item.response_gz.is_some()
                    || item.original_request_gz.is_some()
                    || item.original_response_gz.is_some()
                {
                    self.compressed += 1;
                }
            }
        }
        for (_, item, _) in &mut self.frames {
            if !item.compressed {
                let saved = item.compress();
                self.bytes = self.bytes.saturating_sub(saved);
                if item.data_gz.is_some() {
                    self.compressed += 1;
                }
            }
        }
    }

    fn ensure_budget(&mut self, incoming: usize) -> bool {
        let budget = queue_ram_budget();
        let pressure = memory_guard::memory_pressure();
        if pressure >= memory_guard::MemoryPressure::Elevated
            || self.bytes.saturating_add(incoming) >= budget / 2
        {
            self.compress_backlog();
        }
        if self.bytes.saturating_add(incoming) <= budget {
            return true;
        }
        // Final sweep before rejecting any record for the 80% RAM budget.
        self.compress_backlog();
        self.bytes.saturating_add(incoming) <= budget
    }
}

struct PendingBatch {
    entries: VecDeque<(Entry, Option<Parent>)>,
    frames: VecDeque<(Parent, WebSocketFrame, Option<FrameReview>)>,
    missed: usize,
}

impl Default for PendingBatch {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            frames: VecDeque::new(),
            missed: 0,
        }
    }
}

// Pause HTTP capture without replacing the queue used by upgraded connections.
struct Queue {
    pending: Mutex<Pending>,
    next_tx_id: AtomicU64,
    finished_ids: Mutex<(HashSet<u64>, VecDeque<u64>)>,
    http_full: AtomicBool,
}

impl Default for Queue {
    fn default() -> Self {
        Self {
            pending: Mutex::new(Pending::default()),
            next_tx_id: AtomicU64::new(1),
            finished_ids: Mutex::new((HashSet::new(), VecDeque::new())),
            http_full: AtomicBool::new(false),
        }
    }
}

impl Queue {
    fn has_updates(&self) -> bool {
        let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        !pending.entries.is_empty() || !pending.frames.is_empty() || pending.missed != 0
    }

    fn claim_finish(&self, id: TransactionId) -> bool {
        let mut guard = self.finished_ids.lock().unwrap_or_else(|e| e.into_inner());
        let (set, order) = &mut *guard;
        if !set.insert(id.0) {
            return false;
        }
        order.push_back(id.0);
        if order.len() > FINISHED_ID_WINDOW
            && let Some(oldest) = order.pop_front()
        {
            set.remove(&oldest);
        }
        true
    }
}

/// Readiness only. Checking from a timer never consumes a history entry.
#[derive(Clone)]
pub struct ListenerActivity {
    queue: Option<Arc<Queue>>,
    gate: super::intercept::Gate,
    passthrough: Arc<Mutex<Vec<String>>>,
}

impl std::hash::Hash for ListenerActivity {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        // Restart the subscription on project or logging changes only.
        self.queue.as_ref().map(Arc::as_ptr).hash(state);
        Arc::as_ptr(&self.passthrough).hash(state);
    }
}

impl ListenerActivity {
    pub fn has_updates(&self) -> bool {
        self.queue.as_ref().is_some_and(|q| q.has_updates())
            || self.gate.has_updates()
            || !self
                .passthrough
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
    }
}

pub(super) struct SocketLog {
    queue: Weak<Queue>,
    parent: Parent,
    port: Option<u16>,
    filter: Option<(LiveScope, url::Url)>,
}

impl SocketLog {
    pub(super) fn accepts_frame(&self) -> bool {
        self.parent.get() != Some(&None)
            && self
                .filter
                .as_ref()
                .is_none_or(|(scope, url)| in_scope(scope, url))
    }

    pub(super) fn frame(
        &self,
        outgoing: bool,
        opcode: u8,
        len: u64,
        data: String,
        edited: bool,
        connection_id: Option<u64>,
        annotation: Option<FrameReview>,
    ) {
        let Some(queue) = self.queue.upgrade() else {
            return;
        };
        let mut queued = QueuedFrame::new(WebSocketFrame {
            direction: if outgoing { "send" } else { "receive" }.into(),
            encoding: if opcode == 2 {
                crate::websocket::PayloadEncoding::Base64
            } else {
                crate::websocket::PayloadEncoding::Utf8
            },
            time: Some(chrono::Utc::now().timestamp_micros() as f64 / 1_000_000.0),
            listener_port: self.port,
            connection_id,
            opcode,
            payload_bytes: Some(len),
            edited: Some(edited),
            data,
            ..Default::default()
        });
        let mut pending = queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        if !pending.ensure_budget(queued.bytes) {
            let saved = queued.compress();
            let _ = saved;
            if pending.bytes.saturating_add(queued.bytes) > queue_ram_budget() {
                pending.missed += 1;
                return;
            }
        }
        if memory_guard::memory_pressure() >= memory_guard::MemoryPressure::Elevated {
            queued.compress();
            if queued.data_gz.is_some() {
                pending.compressed += 1;
            }
        }
        pending.bytes = pending.bytes.saturating_add(queued.bytes);
        pending
            .frames
            .push_back((self.parent.clone(), queued, annotation));
    }
}

#[derive(Clone)]
pub(super) struct History {
    queue: Option<Arc<Queue>>,
    scope: Option<LiveScope>,
    policy: Arc<PolicyCounters>,
}

impl Default for History {
    fn default() -> Self {
        Self::new(true)
    }
}

impl History {
    pub(super) fn new(enabled: bool) -> Self {
        Self::with_policy(enabled, Arc::default())
    }

    pub(super) fn with_policy(enabled: bool, policy: Arc<PolicyCounters>) -> Self {
        Self {
            queue: enabled.then(Arc::default),
            scope: None,
            policy,
        }
    }

    pub(super) fn http_enabled(&self) -> bool {
        self.queue
            .as_ref()
            .is_some_and(|q| !q.http_full.load(Ordering::Relaxed))
    }

    pub(super) fn begin_transaction(&self) -> Option<TransactionId> {
        let Some(queue) = &self.queue else {
            self.policy.off.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        if queue.http_full.load(Ordering::Relaxed) {
            return None;
        }
        Some(TransactionId(
            queue.next_tx_id.fetch_add(1, Ordering::Relaxed),
        ))
    }

    pub(super) fn finish_transaction(&self, id: TransactionId, entry: Entry) -> Option<SocketLog> {
        let Some(queue) = self.queue.as_ref() else {
            self.policy.off.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        if !queue.claim_finish(id) {
            return None;
        }
        self.push_inner(queue, entry)
    }

    pub(super) fn missed_count(&self) -> usize {
        self.queue
            .as_ref()
            .map_or(0, |q| q.pending.lock().unwrap_or_else(|e| e.into_inner()).missed)
    }

    pub(super) fn push(&self, entry: Entry) -> Option<SocketLog> {
        let Some(queue) = self.queue.as_ref() else {
            self.policy.off.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        self.push_inner(queue, entry)
    }

    fn push_inner(&self, queue: &Arc<Queue>, entry: Entry) -> Option<SocketLog> {
        if queue.http_full.load(Ordering::Relaxed) {
            return None;
        }
        // Excluded handshakes never acquire a frame log or consume queue space.
        // Scope edits are shared by active connections, including keep-alive.
        if let Some(scope) = &self.scope
            && !in_scope(scope, &entry.url)
        {
            self.policy.out_of_scope.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut queued = QueuedEntry::new(entry);
        let log = (queued.entry.status == 101).then(|| SocketLog {
            queue: Arc::downgrade(queue),
            parent: Arc::default(),
            port: queued.entry.listener_port,
            filter: self
                .scope
                .as_ref()
                .map(|scope| (scope.clone(), queued.entry.url.clone())),
        });
        let mut pending = queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        if !pending.ensure_budget(queued.bytes) {
            queued.compress();
            if pending.bytes.saturating_add(queued.bytes) > queue_ram_budget() {
                pending.missed += 1;
                return None;
            }
        }
        if memory_guard::memory_pressure() >= memory_guard::MemoryPressure::Elevated {
            queued.compress();
            if queued.request_gz.is_some()
                || queued.response_gz.is_some()
                || queued.original_request_gz.is_some()
                || queued.original_response_gz.is_some()
            {
                pending.compressed += 1;
            }
        }
        pending.bytes = pending.bytes.saturating_add(queued.bytes);
        pending
            .entries
            .push_back((queued, log.as_ref().map(|log| log.parent.clone())));
        log
    }

    pub(super) fn pop(&self) -> Option<Entry> {
        let mut pending = self.queue.as_ref()?.pending.lock().unwrap_or_else(|e| e.into_inner());
        let (queued, _) = pending.entries.pop_front()?;
        pending.bytes = pending.bytes.saturating_sub(queued.bytes);
        Some(queued.into_entry())
    }

    fn depth(&self) -> (usize, usize) {
        let Some(queue) = &self.queue else {
            return (0, 0);
        };
        let pending = queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        (pending.entries.len(), pending.frames.len())
    }

    fn queue_stats(&self) -> (usize, usize, usize) {
        let Some(queue) = &self.queue else {
            return (0, 0, queue_ram_budget());
        };
        let pending = queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        (pending.bytes, pending.compressed, queue_ram_budget())
    }

    pub(super) fn congested(&self) -> bool {
        let Some(queue) = &self.queue else {
            return false;
        };
        let pending = queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        let budget = queue_ram_budget();
        pending.bytes >= budget.saturating_mul(3) / 4
            || memory_guard::memory_pressure() == memory_guard::MemoryPressure::High
    }

    fn take(&self, limit: usize) -> PendingBatch {
        let Some(queue) = &self.queue else {
            return PendingBatch::default();
        };
        let mut pending = queue.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.entries.len().max(pending.frames.len()) <= limit {
            let drained = std::mem::take(&mut *pending);
            return PendingBatch {
                entries: drained
                    .entries
                    .into_iter()
                    .map(|(q, p)| (q.into_entry(), p))
                    .collect(),
                frames: drained
                    .frames
                    .into_iter()
                    .map(|(p, q, r)| (p, q.into_frame(), r))
                    .collect(),
                missed: drained.missed,
            };
        }
        let count = limit.min(pending.entries.len());
        let raw_entries: VecDeque<_> = pending.entries.drain(..count).collect();
        let removed_entry_bytes: usize = raw_entries.iter().map(|(q, _)| q.bytes).sum();
        let removed_compressed_entries =
            raw_entries.iter().filter(|(q, _)| q.has_compressed()).count();
        // A frame cannot leave the queue before its handshake.
        let parents: HashSet<_> = raw_entries
            .iter()
            .filter_map(|(_, parent)| parent.as_ref().map(Arc::as_ptr))
            .collect();
        let ready = pending
            .frames
            .iter()
            .take(limit)
            .take_while(|(parent, _, _)| {
                parent.get().is_some() || parents.contains(&Arc::as_ptr(parent))
            })
            .count();
        let raw_frames: VecDeque<_> = pending.frames.drain(..ready).collect();
        let removed_frame_bytes: usize = raw_frames.iter().map(|(_, q, _)| q.bytes).sum();
        let removed_compressed_frames =
            raw_frames.iter().filter(|(_, q, _)| q.has_compressed()).count();
        pending.bytes = pending
            .bytes
            .saturating_sub(removed_entry_bytes.saturating_add(removed_frame_bytes));
        pending.compressed = pending.compressed.saturating_sub(
            removed_compressed_entries.saturating_add(removed_compressed_frames),
        );
        PendingBatch {
            entries: raw_entries
                .into_iter()
                .map(|(q, p)| (q.into_entry(), p))
                .collect(),
            frames: raw_frames
                .into_iter()
                .map(|(p, q, r)| (p, q.into_frame(), r))
                .collect(),
            missed: std::mem::take(&mut pending.missed),
        }
    }
}

impl Listeners {
    pub fn begin_project(&mut self, project: &Project) {
        self.begin_project_with_review(
            project,
            None,
            WebSocketReview::default(),
            InterceptWait::default(),
        );
    }

    /// Prepare the next project's state before publishing it to any listener.
    /// Existing connections retain their own configuration and event queue.
    pub fn begin_project_with_review(
        &mut self,
        project: &Project,
        rules: Option<ReviewRules>,
        websocket: WebSocketReview,
        wait: InterceptWait,
    ) {
        let live = self.project_config(project);
        self.gate.retire();
        self.gate = Default::default();
        self.configure_review(rules, &project.scope, websocket, wait);
        self.live = Arc::new(RwLock::new(live));
        self.auto_passthrough = Arc::default();
        self.http = project.proxy_http;
        self.recorded = 0;
        self.recorded_frames = 0;
        self.local_socket_rows.clear();
        self.skipped = HistorySkips::default();
        self.policy = Arc::default();
        self.configure_logging(project, true);
    }

    pub fn set_logging(&mut self, project: &Project) {
        self.configure_logging(project, false);
    }

    fn effective_row_limit(&self) -> usize {
        #[cfg(test)]
        if let Some(limit) = self.row_limit {
            return limit;
        }
        MAX_LOCAL_ROWS
    }

    fn configure_logging(&mut self, project: &Project, new_project: bool) {
        let row_limit = self.effective_row_limit();
        let enabled = project.proxy_logging != ProxyLogging::Off && self.recorded < row_limit;
        let mut history = History::with_policy(enabled, Arc::clone(&self.policy));
        if enabled && project.proxy_logging == ProxyLogging::InScope {
            history.scope = Some(Arc::new(RwLock::new(project.scope.clone())));
        }
        self.replace_history(history, new_project);
    }

    pub fn update_scope(&self, scope: &Scope) {
        self.gate.update_scope(scope);
        self.live.write().unwrap_or_else(|e| e.into_inner()).scope = scope.clone();
        if let Some(current) = &self.history.scope {
            let next = scope.clone();
            *current.write().unwrap_or_else(|e| e.into_inner()) = next;
        }
    }

    /// In-flight connections keep the old queue across project changes.
    fn replace_history(&mut self, history: History, new_project: bool) {
        self.history = history;
        for server in self.servers.values() {
            server.route.send_modify(|current| {
                if new_project {
                    current.0.lifetime = Arc::default();
                    self.wire_route(&mut current.0);
                }
                current.0.pool = super::upstream::Pool::default();
                current.1 = self.history.clone();
            });
        }
    }

    pub fn recorded(&self) -> usize {
        self.recorded
    }

    pub fn recorded_frames(&self) -> usize {
        self.recorded_frames
    }

    /// Reclaim only frames from handshakes accepted during this session.
    /// Imported and reopened archives can carry the very same listener ports.
    pub fn remove_frames(
        &mut self,
        project: &mut Project,
        keys: &BTreeSet<crate::websocket::FrameIndex>,
    ) -> usize {
        let removed = project.remove_frames(keys);
        if removed != 0 {
            self.recorded_frames = self
                .local_socket_rows
                .iter()
                .filter_map(|&i| project.entries.get(i))
                .map(|entry| entry.frames.len())
                .sum();
        }
        removed
    }

    pub fn missed(&self) -> usize {
        self.skipped.total()
    }

    pub fn history_skips(&self) -> HistorySkips {
        self.skipped
    }

    pub fn policy_skips(&self) -> PolicySkips {
        self.policy.snapshot()
    }

    pub fn not_recorded(&self) -> usize {
        self.policy.snapshot().total() + self.skipped.total()
    }

    pub fn activity(&self) -> ListenerActivity {
        ListenerActivity {
            queue: self.history.queue.clone(),
            gate: self.gate.clone(),
            passthrough: self.auto_passthrough.clone(),
        }
    }

    pub fn needs_poll(&self) -> bool {
        if !self.servers.is_empty() && self.gate.active() {
            return true;
        }
        self.history.queue.as_ref().is_some_and(|q| {
            // Each active SocketLog holds a weak reference to this queue.
            if (!self.servers.is_empty() && self.history.http_enabled()) || Arc::weak_count(q) != 0
            {
                return true;
            }
            q.has_updates()
        })
    }

    /// Append the batch in completion order, including entries from stopped
    /// listeners. Callers use the returned range to refresh dependent views.
    pub fn collect_history(&mut self, project: &mut Project) -> Range<usize> {
        self.collect_history_batch(project, DRAIN_BATCH)
    }

    pub fn history_depth(&self) -> (usize, usize, usize) {
        let (http, frames) = self.history.depth();
        (http, frames, DRAIN_BATCH)
    }

    /// Returns `(queued_bytes, compressed_items, ram_budget_bytes)`.
    pub fn history_ram_stats(&self) -> (usize, usize, usize) {
        self.history.queue_stats()
    }

    pub fn collect_history_batch(&mut self, project: &mut Project, limit: usize) -> Range<usize> {
        self.collect_history_with_updates(project, limit).0
    }

    pub fn collect_history_with_updates(
        &mut self,
        project: &mut Project,
        limit: usize,
    ) -> (Range<usize>, Vec<usize>) {
        let start = project.entries.len();
        let mut updated = Vec::new();
        let pending = self.history.take(limit);
        self.skipped.buffer += pending.missed;
        let row_limit = self.effective_row_limit();
        for (entry, parent) in pending.entries {
            let included = match project.proxy_logging {
                ProxyLogging::Off => false,
                ProxyLogging::InScope => project.scope.contains(&entry.url),
                ProxyLogging::All => true,
            };
            let existing = entry
                .transaction_id
                .as_deref()
                .is_some_and(|id| project.contains_transaction_id(id));
            let accepted = included && (self.recorded < row_limit || existing);
            if accepted {
                let outcome = project.upsert_entry(entry);
                let index = outcome.index();
                if let Some(parent) = parent {
                    let _ = parent.set(Some(index));
                    if !outcome.is_updated() {
                        self.local_socket_rows.push(index);
                    }
                }
                if outcome.is_updated() {
                    updated.push(index);
                } else {
                    self.recorded += 1;
                }
            } else if included {
                if let Some(parent) = parent {
                    let _ = parent.set(None);
                }
                self.skipped.http_limit += 1;
            } else {
                if let Some(parent) = parent {
                    let _ = parent.set(None);
                }
                match project.proxy_logging {
                    ProxyLogging::Off => {
                        self.policy.off.fetch_add(1, Ordering::Relaxed);
                    }
                    ProxyLogging::InScope => {
                        self.policy.out_of_scope.fetch_add(1, Ordering::Relaxed);
                    }
                    ProxyLogging::All => {}
                }
            }
        }
        for (parent, mut frame, annotation) in pending.frames {
            let Some(&Some(index)) = parent.get() else {
                continue;
            };
            let Some(entry) = project.entries.get_mut(index) else {
                continue;
            };
            if project.proxy_logging == ProxyLogging::Off
                || (project.proxy_logging == ProxyLogging::InScope
                    && !project.scope.contains(&entry.url))
            {
                continue;
            }
            if self.recorded_frames >= row_limit {
                self.skipped.frame_limit += 1;
                continue;
            }
            frame.connection_id = Some(index as u64 + 1);
            let key = (index, entry.frames.len());
            entry.frames.push(frame);
            if let Some(review) = annotation {
                project.set_frame_review(key, review);
            }
            self.recorded_frames += 1;
        }
        if self.recorded == row_limit
            && let Some(queue) = &self.history.queue
        {
            queue.http_full.store(true, Ordering::Relaxed);
        }
        if project.entries.len() != start {
            project.header_audit = None;
        }
        (start..project.entries.len(), updated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;

    #[test]
    fn batch_drain_coalesces_thousand_entries_without_dropping_any_transaction() {
        let mut project = Project::default();
        let history = History::new(true);
        for i in 0..1000 {
            let entry = Entry {
                transaction_id: None,
                tool: None,
                http_encoding: Default::default(),
                original_http_encoding: None,
                response_bytes: None,
                server_ip: None,
                listener_port: None,
                edited: None,
                time: String::new(),
                duration_ms: None,
                method: "GET".into(),
                url: Url::parse(&format!("http://example.invalid/{i}")).unwrap(),
                status: 200,
                request: "GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n".into(),
                response: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into(),
                original_request: None,
                original_response: None,
                annotation: None,
                highlight: None,
                frames: Vec::new(),
            };
            history.push(entry);
        }

        let mut listeners = Listeners::default();
        listeners.history = history;
        let mut cycles = 0usize;
        while listeners.recorded() < 1000 {
            let range = listeners.collect_history_batch(&mut project, 128);
            assert!(!range.is_empty());
            cycles += 1;
        }
        assert_eq!(project.entries.len(), 1000);
        assert_eq!(listeners.missed(), 0);
        assert_eq!(cycles, 8);
    }

    #[test]
    fn compress_backlog_shrinks_ram_and_preserves_lossless_entries() {
        let history = History::new(true);
        let big_body = "A".repeat(16 * 1024);
        let request = format!(
            "POST /upload HTTP/1.1\r\nHost: example.invalid\r\nContent-Length: {}\r\n\r\n{big_body}",
            big_body.len()
        );
        let entry = Entry {
            transaction_id: None,
            tool: None,
            http_encoding: Default::default(),
            original_http_encoding: None,
            response_bytes: None,
            server_ip: None,
            listener_port: None,
            edited: None,
            time: String::new(),
            duration_ms: None,
            method: "POST".into(),
            url: Url::parse("http://example.invalid/upload").unwrap(),
            status: 200,
            request: request.clone(),
            response: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into(),
            original_request: None,
            original_response: None,
            annotation: None,
            highlight: None,
            frames: Vec::new(),
        };
        history.push(entry);
        let before = {
            let queue = history.queue.as_ref().unwrap();
            let mut pending = queue.pending.lock().unwrap();
            let before = pending.bytes;
            pending.compress_backlog();
            assert!(pending.bytes < before / 2, "expected lz4 to shrink queue bytes");
            assert!(pending.compressed >= 1);
            before
        };
        assert!(before > 16 * 1024);
        let mut listeners = Listeners::default();
        listeners.history = history;
        let mut project = Project::default();
        listeners.collect_history(&mut project);
        assert_eq!(project.entries.len(), 1);
        assert_eq!(project.entries[0].request, request);
    }
}
