//! 100% pure-Rust automated web crawler, passive reviewer, and active security scanner.
//! Runs on dedicated OS threads with pause/cancel support, no JAR dependencies,
//! full `ScanConfig` & `SessionGuard` parity, and optional external HTTP scan endpoint support.

use super::{
    HeaderReview,
    loop_check::{LoopCheck, Page},
    review_captured_response,
    scan_config::{
        INJECT_BODY, INJECT_COOKIE, INJECT_HEADERS, INJECT_PATH, INJECT_QUERY, Options, RPC_JSON,
        ScanConfig, Skip,
    },
    session_guard,
};
use crate::{
    core::{
        Entry, bytes,
        bytes::PayloadEncoding,
        http_client::{send_http1_tcp, unpack},
        http_message::HttpMessage,
        http_service::HttpService,
        issue::{Confidence, Dedupe, Issue, IssueDetails, Severity},
        read_local,
        resource_pool::PoolPacer,
    },
    intruder::sqli::sql_catalogue::SqlCatalogue,
    session::{cookie::Cookie, cookie_jar::CookieJar},
    target::link_finder,
};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use quick_xml::{Reader as XmlReader, events::Event as XmlEvent};
use regex::Regex;
use scraper::{ElementRef, Html, Selector};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque},
    fs,
    io::{self, Read as _},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use url::Url;
use zip::ZipArchive;

const MAX_CRAWL_DEPTH: usize = 4;
const MAX_CRAWL_PAGES: usize = 200;
const MAX_UNPACK_BYTES: usize = 4 * 1024 * 1024;
const MAX_REPORT_BYTES: u64 = 64 << 20;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(8);
const USER_AGENT: &str = "Kibo-Crawler/0.1";
const XSS_CANARY: &str = "kibov7x<'\"";
const REDIRECT_TARGET: &str = "https://kibo-redirect.invalid/check";
const GRAPHQL_PATHS: [&str; 13] = [
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/v2/graphql",
    "/api/v1/graphql",
    "/graphql/v1",
    "/graphiql",
    "/query",
    "/api/query",
    "/graphql.php",
    "/graphql/console",
    "/gql",
    "/api/gql",
];

static NEXT_SCAN_RUN: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanMode {
    CrawlOnly,
    CrawlAndAudit,
    ActiveAuditOnly,
}

impl ScanMode {
    pub const ALL: [Self; 3] = [Self::CrawlAndAudit, Self::CrawlOnly, Self::ActiveAuditOnly];

    pub fn label(self) -> &'static str {
        match self {
            Self::CrawlOnly => "Crawl only",
            Self::CrawlAndAudit => "Crawl & Audit",
            Self::ActiveAuditOnly => "Active audit",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanPhase {
    Starting,
    Crawling,
    Auditing,
    Finished,
    Failed,
    Cancelled,
}

impl ScanPhase {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Finished | Self::Failed | Self::Cancelled)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Starting => "Starting scan engine",
            Self::Crawling => "Crawling",
            Self::Auditing => "Active scan",
            Self::Finished => "Finished",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
        }
    }
}

#[derive(Clone)]
pub struct LiveScanConfig {
    pub seed_url: String,
    pub mode: ScanMode,
    pub zap_url: Option<String>,
    pub zap_api_key: String,
    pub scope_includes: Vec<String>,
    pub scope_excludes: Vec<String>,
    pub seed_cookies: Arc<CookieJar>,
    pub poll_interval: Duration,
    /// When `true`, captures PNG screenshots from open/attached Chromium DevTools targets.
    pub capture_browser_screenshots: bool,
    /// When `true` and `cdp_ports` is empty, launches an isolated headless Chromium for live preview.
    pub launch_headless_browser: bool,
    /// Optional loopback DevTools ports (`--remote-debugging-port`) to watch directly.
    pub cdp_ports: Vec<u16>,
    /// Optional concurrency ceiling from the bound `ResourcePool`.
    pub max_concurrency: Option<usize>,
    /// Optional fixed inter-request pacing in milliseconds from the bound `ResourcePool`.
    pub request_delay_ms: u64,
    /// Optional bound `ResourcePool` driving `DelayMode::Fixed`/`Random`/`Increment` and 429/503 throttling.
    pub resource_pool: Option<crate::core::resource_pool::ResourcePool>,
    /// Optional granular crawl/audit/API/skip configuration from `ScanConfig`.
    pub scan_config: Option<ScanConfig>,
    /// Additional URL regex patterns this scan must avoid requesting (`SessionGuard::avoid_patterns`).
    pub avoid_patterns: Vec<String>,
    /// Optional authenticated session headers sent with scan probes.
    pub extra_headers: Vec<(String, String)>,
    /// Optional captured project/target exchanges to include directly in crawl/active audit.
    pub seed_entries: Vec<Entry>,
    /// Crawl queue ordering strategy (Katana breadth-first / depth-first / priority).
    pub queue_strategy: QueueStrategy,
    /// Crawl engine selection: Hybrid (default), Standard (HTTP-only) or Headless.
    pub crawl_engine: CrawlEngineKind,
    /// Optional JSON checkpoint file: pending + visited state is saved when the
    /// crawl ends and resumed from when the file exists at the next start.
    pub checkpoint_path: Option<PathBuf>,
}

impl LiveScanConfig {
    pub fn new(seed_url: impl Into<String>, mode: ScanMode) -> Self {
        Self {
            seed_url: seed_url.into(),
            mode,
            zap_url: None,
            zap_api_key: String::new(),
            scope_includes: Vec::new(),
            scope_excludes: Vec::new(),
            seed_cookies: Arc::new(CookieJar::default()),
            poll_interval: Duration::from_millis(500),
            capture_browser_screenshots: true,
            launch_headless_browser: !cfg!(test),
            cdp_ports: Vec::new(),
            max_concurrency: None,
            request_delay_ms: 0,
            resource_pool: None,
            scan_config: None,
            avoid_patterns: Vec::new(),
            extra_headers: Vec::new(),
            seed_entries: Vec::new(),
            queue_strategy: QueueStrategy::default(),
            crawl_engine: CrawlEngineKind::default(),
            checkpoint_path: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PageShotUpdate {
    pub site: Option<String>,
    pub url: String,
    pub title: String,
    pub pages: usize,
    pub css_width: usize,
    pub png: Vec<u8>,
    pub live: bool,
}

#[derive(Clone, Debug)]
pub struct ScanProgress {
    pub phase: ScanPhase,
    pub percent: u8,
    pub urls_found: usize,
    pub issues_found: usize,
    pub message: String,
}

pub enum ScanUpdate {
    Progress(ScanProgress),
    Log(String),
    Entries(Vec<Entry>),
    Issues(Vec<Issue>),
    PageShot(PageShotUpdate),
    RuleProgress { run_id: u64, saved: String },
    Paused(bool),
    Done(ScanPhase),
}

pub(crate) fn send_page_shot(
    tx: &Sender<ScanUpdate>,
    shot: super::crawl_watch::CapturedScreenshot,
) {
    let _ = tx.send(ScanUpdate::PageShot(PageShotUpdate {
        site: super::crawl_watch::site_of(&shot.url),
        url: shot.url,
        title: shot.title,
        pages: shot.pages,
        css_width: shot.css_width as usize,
        png: shot.png,
        live: true,
    }));
}

/// Coordinates a live automated crawl and/or active scan on a dedicated OS background thread.
pub struct LiveScanHandle {
    run_id: u64,
    pub receiver: Receiver<ScanUpdate>,
    paused: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl LiveScanHandle {
    pub fn start(config: LiveScanConfig) -> Result<Self, String> {
        let parsed =
            Url::parse(config.seed_url.trim()).map_err(|e| format!("Invalid target URL: {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err("Target URL must use http:// or https:// with a valid host.".to_owned());
        }

        let id = NEXT_SCAN_RUN.fetch_add(1, Ordering::Relaxed);
        let (tx, receiver) = mpsc::channel();
        let paused = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        let p_flag = Arc::clone(&paused);
        let c_flag = Arc::clone(&cancelled);

        let uses_external_scanner = config
            .zap_url
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let thread_name = if uses_external_scanner {
            format!("kibo-ext-scan-{id}")
        } else {
            format!("kibo-rust-scan-{id}")
        };
        let thread = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Cpu,
            thread_name,
            move || {
                if uses_external_scanner {
                    let mut runner = LiveRunner {
                        id,
                        config,
                        tx,
                        paused: p_flag,
                        cancelled: c_flag,
                        passive: super::live_passive_scanner::LivePassiveScanner::default(),
                        rule_feed: super::rule_feed::RuleFeed::default(),
                        rule_progress: crate::core::rule_progress::RuleProgress::default(),
                        seen_urls: HashSet::new(),
                        msg_offset: 0,
                        issues_found: 0,
                        watch: super::crawl_watch::LiveBrowserWatch::default(),
                    };
                    runner.passive.set_enabled(true);
                    runner.execute();
                } else {
                    run_native_scan(id, &config, &tx, &p_flag, &c_flag);
                }
            })
            .map_err(|e| format!("Could not spawn dedicated scan thread: {e}"))?;

        Ok(Self {
            run_id: id,
            receiver,
            paused,
            cancelled,
            thread: Some(thread),
        })
    }

    pub fn run_id(&self) -> u64 {
        self.run_id
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn join(mut self) {
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LiveScanHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Extracts real browser cookies from proxy/project history (`Cookie:` request headers
/// and `Set-Cookie:` response headers) in chronological order for authenticated crawling.
pub fn seed_cookie_jar_from_entries(entries: &[Entry]) -> Arc<CookieJar> {
    let jar = Arc::new(CookieJar::default());
    for entry in entries {
        let Some(service) = service_from_url(&entry.url) else {
            continue;
        };
        if !entry.request.is_empty() {
            let req = HttpMessage::new(entry.request.as_bytes().to_vec());
            for header in req.headers("Cookie") {
                for pair in header.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                    if let Some((name, value)) = pair.split_once('=') {
                        let name = name.trim();
                        if !name.is_empty() {
                            let mut cookie = Cookie::new(
                                name,
                                value.trim(),
                                service.host(),
                                "/",
                                service.is_secure(),
                                0,
                            );
                            cookie.host_only = true;
                            jar.set(cookie);
                        }
                    }
                }
            }
        }
        if !entry.response.is_empty() {
            let resp = HttpMessage::new(entry.response.as_bytes().to_vec());
            jar.update_from(&service, &resp);
        }
    }
    jar
}

struct ScopeMatcher {
    origin: String,
    includes: Vec<Regex>,
    excludes: Vec<Regex>,
}

impl ScopeMatcher {
    fn from_config(seed: &Url, config: &LiveScanConfig) -> Self {
        let origin = origin_of(seed);
        let includes = config
            .scope_includes
            .iter()
            .filter_map(|pat| Regex::new(pat).ok())
            .collect();
        let excludes = config
            .scope_excludes
            .iter()
            .filter_map(|pat| Regex::new(pat).ok())
            .collect();
        Self {
            origin,
            includes,
            excludes,
        }
    }

    fn allows(&self, raw: &str) -> bool {
        let Ok(url) = Url::parse(raw) else {
            return false;
        };
        if !matches!(url.scheme(), "http" | "https") {
            return false;
        }
        if origin_of(&url) != self.origin {
            return false;
        }
        if self.excludes.iter().any(|re| re.is_match(raw)) {
            return false;
        }
        self.includes.is_empty() || self.includes.iter().any(|re| re.is_match(raw))
    }
}

pub(crate) fn run_native_scan(
    run_id: u64,
    config: &LiveScanConfig,
    tx: &Sender<ScanUpdate>,
    paused: &Arc<AtomicBool>,
    cancelled: &Arc<AtomicBool>,
) {
    let mut runner = match NativeRunner::new(run_id, config, tx, paused, cancelled) {
        Ok(r) => r,
        Err(err) => {
            emit_done(tx, ScanPhase::Failed, 0, 0, 0, err);
            return;
        }
    };
    runner.execute();
}

#[derive(Clone)]
struct SkipRuleSet {
    trace_re: Option<Regex>,
    logout_re: Option<Regex>,
    avoid_res: Vec<Regex>,
}

impl SkipRuleSet {
    fn from_config(seed_origin: &str, config: &LiveScanConfig, skip_logout: bool) -> Self {
        let trace_re = Regex::new(session_guard::SOURCE_POSITION).ok();
        let logout_re = skip_logout
            .then(|| Regex::new(&session_guard::logout_guess(seed_origin)).ok())
            .flatten();
        let mut avoid_res = Vec::new();
        let sites = vec![seed_origin.to_owned()];
        for typed in &config.avoid_patterns {
            for pat in session_guard::avoid_patterns(typed, &sites) {
                if let Ok(re) = Regex::new(&pat) {
                    avoid_res.push(re);
                }
            }
        }
        Self {
            trace_re,
            logout_re,
            avoid_res,
        }
    }

    fn reason(&self, url: &str) -> Option<&'static str> {
        if self.trace_re.as_ref().is_some_and(|re| re.is_match(url)) {
            return Some(session_guard::WHY_TRACE);
        }
        if is_destructive_logout_url(url)
            || self.logout_re.as_ref().is_some_and(|re| re.is_match(url))
        {
            return Some(session_guard::WHY_LOGOUT);
        }
        if self.avoid_res.iter().any(|re| re.is_match(url)) {
            return Some(session_guard::WHY_LISTED);
        }
        None
    }
}

fn effective_scan_config(config: &LiveScanConfig) -> ScanConfig {
    config
        .scan_config
        .clone()
        .unwrap_or_else(|| ScanConfig::preset("Balanced"))
}

fn timeouts_for_secs(own_secs: i32) -> (Duration, Duration) {
    if own_secs == 0 {
        // The original implementation interprets 0 as infinite; bound on OS sockets so dead peers still cancel cleanly.
        (Duration::from_secs(30), Duration::from_secs(60))
    } else if own_secs > 0 {
        let secs = u64::try_from(own_secs).unwrap_or(8).clamp(1, 300);
        (Duration::from_secs(secs.min(30)), Duration::from_secs(secs))
    } else {
        (CONNECT_TIMEOUT, READ_TIMEOUT)
    }
}

/// Reports when a crawl or audit ended at its configured minute limit and whether new items appeared in its last minute.
pub fn time_limit_note(
    what: &str,
    limit_min: i32,
    stopped_at_limit: bool,
    since_new: Duration,
) -> Option<String> {
    if limit_min <= 0 || !stopped_at_limit {
        return None;
    }
    let unit = if limit_min == 1 { "minute" } else { "minutes" };
    let limit = format!("{limit_min} {unit}");
    Some(if since_new < Duration::from_secs(60) {
        format!(
            "{what} stopped at its time limit ({limit}) while still discovering new locations. \
             Coverage is incomplete: use a deeper scan configuration to continue."
        )
    } else {
        format!(
            "{what} stopped at its time limit ({limit}). No new location was discovered in its final minute."
        )
    })
}

// =====================================================================
// Katana-pattern crawl core (reference/katana: pkg/utils/queue,
// pkg/engine/common/{priority,checkpoint}.go, pkg/engine/engine.go)
// =====================================================================

/// Crawl queue ordering strategy mirroring Katana's `queue.Strategy` (strategy.go).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QueueStrategy {
    /// FIFO: same-depth pages complete before deeper ones.
    #[default]
    BreadthFirst,
    /// LIFO stack: finish one navigation branch before the next.
    DepthFirst,
    /// Lowest score first; equal scores keep insertion order.
    Priority,
}

impl QueueStrategy {
    pub const ALL: [Self; 3] = [Self::BreadthFirst, Self::DepthFirst, Self::Priority];

    /// Katana strategy labels (`breadth-first`, `depth-first`, `priority`).
    pub fn label(self) -> &'static str {
        match self {
            Self::BreadthFirst => "breadth-first",
            Self::DepthFirst => "depth-first",
            Self::Priority => "priority",
        }
    }

    /// # Errors
    ///
    /// Returns `Err` when `label` names no known Katana strategy.
    pub fn from_label(label: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|s| s.label() == label.trim())
            .ok_or_else(|| {
                format!(
                    "unknown crawl strategy {label}: expected breadth-first, depth-first or priority"
                )
            })
    }
}

/// One pending navigation: URL plus crawl depth and priority score (lower first).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrawlJob {
    pub url: String,
    pub depth: usize,
    pub score: i64,
}

/// Heap entry for the `Priority` strategy; min-heap on `(score, seq)` so equal
/// scores keep FIFO order like Katana's bucket queue.
#[derive(Clone, Debug)]
struct ScoredJob {
    score: i64,
    seq: u64,
    job: CrawlJob,
}

impl PartialEq for ScoredJob {
    fn eq(&self, other: &Self) -> bool {
        self.score == other.score && self.seq == other.seq
    }
}

impl Eq for ScoredJob {}

impl Ord for ScoredJob {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Reversed: BinaryHeap is a max-heap, we want lowest (score, seq) first.
        other
            .score
            .cmp(&self.score)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for ScoredJob {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Strategy-selected crawl queue mirroring Katana's `queue.Queue` (queue.go):
/// breadth-first keeps a FIFO deque, depth-first a LIFO stack and priority a
/// min-heap scored by [`crawl_priority`].
pub struct CrawlQueue {
    strategy: QueueStrategy,
    bfs: VecDeque<CrawlJob>,
    dfs: Vec<CrawlJob>,
    heap: BinaryHeap<ScoredJob>,
    seq: u64,
}

impl CrawlQueue {
    pub fn new(strategy: QueueStrategy) -> Self {
        Self {
            strategy,
            bfs: VecDeque::new(),
            dfs: Vec::new(),
            heap: BinaryHeap::new(),
            seq: 0,
        }
    }

    pub fn strategy(&self) -> QueueStrategy {
        self.strategy
    }

    /// Queues `url` at `depth`; `score` is only consulted by the `Priority` strategy.
    pub fn push(&mut self, url: impl Into<String>, depth: usize, score: i64) {
        let job = CrawlJob {
            url: url.into(),
            depth,
            score,
        };
        self.seq += 1;
        match self.strategy {
            QueueStrategy::BreadthFirst => self.bfs.push_back(job),
            QueueStrategy::DepthFirst => self.dfs.push(job),
            QueueStrategy::Priority => self.heap.push(ScoredJob {
                score,
                seq: self.seq,
                job,
            }),
        }
    }

    pub fn pop(&mut self) -> Option<CrawlJob> {
        match self.strategy {
            QueueStrategy::BreadthFirst => self.bfs.pop_front(),
            QueueStrategy::DepthFirst => self.dfs.pop(),
            QueueStrategy::Priority => self.heap.pop().map(|entry| entry.job),
        }
    }

    pub fn len(&self) -> usize {
        match self.strategy {
            QueueStrategy::BreadthFirst => self.bfs.len(),
            QueueStrategy::DepthFirst => self.dfs.len(),
            QueueStrategy::Priority => self.heap.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drops every pending job; used when a crawl budget or time limit is hit.
    pub fn clear(&mut self) {
        match self.strategy {
            QueueStrategy::BreadthFirst => self.bfs.clear(),
            QueueStrategy::DepthFirst => self.dfs.clear(),
            QueueStrategy::Priority => self.heap.clear(),
        }
    }

    /// Pending jobs in pop order, for checkpoint snapshots.
    pub fn pending(&self) -> Vec<CrawlJob> {
        match self.strategy {
            QueueStrategy::BreadthFirst => self.bfs.iter().cloned().collect(),
            QueueStrategy::DepthFirst => self.dfs.iter().rev().cloned().collect(),
            // Sorted explicitly by (score, seq): the heap's own Ord is reversed
            // for the max-heap, so into_sorted_vec would order it backwards.
            QueueStrategy::Priority => {
                let mut entries: Vec<(i64, u64, CrawlJob)> = self
                    .heap
                    .iter()
                    .map(|entry| (entry.score, entry.seq, entry.job.clone()))
                    .collect();
                entries.sort_by_key(|(score, seq, _)| (*score, *seq));
                entries.into_iter().map(|(_, _, job)| job).collect()
            }
        }
    }
}

/// Path segments that usually lead to more attack surface than an average
/// page, so the `Priority` strategy visits them first (priority.go surfaceWords).
const SURFACE_WORDS: [&str; 32] = [
    "account",
    "admin",
    "administrator",
    "api",
    "auth",
    "backup",
    "config",
    "console",
    "debug",
    "download",
    "export",
    "file",
    "files",
    "graphql",
    "import",
    "internal",
    "login",
    "manage",
    "oauth",
    "password",
    "profile",
    "register",
    "reset",
    "rest",
    "settings",
    "signin",
    "signup",
    "sso",
    "token",
    "upload",
    "uploads",
    "user",
];

/// Surface bonus of a URL (priority.go surfaceScore): +2 when any path word is
/// a surface word, +1 for a query string, +1 for a non-GET method.
pub fn surface_bonus(url: &str, method: &str) -> i64 {
    let parsed = match Url::parse(url) {
        Ok(parsed) => parsed,
        Err(_) => return 0,
    };
    let mut score = 0;
    let has_surface_word = parsed
        .path()
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| SURFACE_WORDS.contains(&word.to_ascii_lowercase().as_str()));
    if has_surface_word {
        score += 2;
    }
    if parsed.query().is_some_and(|q| !q.is_empty()) {
        score += 1;
    }
    if !method.is_empty() && !method.eq_ignore_ascii_case("GET") {
        score += 1;
    }
    score
}

/// Queue priority of a crawl job (priority.go `Shared::priority`): each score
/// point is worth one level of depth, so a promising link one level deeper
/// still goes ahead of a plain one. Lower runs first.
pub fn crawl_priority(depth: usize, url: &str) -> i64 {
    depth as i64 - surface_bonus(url, "GET")
}

/// One pending navigation request in a checkpoint (checkpoint.go RequestState).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RequestState {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default)]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub depth: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

/// What a crawl of one seed needs to continue where it stopped (checkpoint.go
/// SeedState): the requests still to make and the URLs already visited, so
/// pages that were crawled are not requested again.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SeedState {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<RequestState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub visited: Vec<String>,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

impl SeedState {
    /// Snapshots a queue plus visited set into a resumable state.
    pub fn capture(queue: &CrawlQueue, visited: impl Iterator<Item = String>) -> Self {
        Self {
            pending: queue
                .pending()
                .into_iter()
                .map(|job| RequestState {
                    method: "GET".to_owned(),
                    url: job.url,
                    depth: job.depth,
                    body: String::new(),
                    headers: BTreeMap::new(),
                })
                .collect(),
            visited: visited.collect(),
        }
    }

    /// # Errors
    ///
    /// Returns `Err` when the file cannot be written or serialized.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "could not create checkpoint folder {}: {err}",
                    parent.display()
                )
            })?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|err| format!("could not serialize checkpoint: {err}"))?;
        fs::write(path, json)
            .map_err(|err| format!("could not write checkpoint {}: {err}", path.display()))
    }

    /// # Errors
    ///
    /// Returns `Err` when the file is missing, unreadable or not valid JSON.
    pub fn load(path: &Path) -> Result<Self, String> {
        let json = fs::read_to_string(path)
            .map_err(|err| format!("could not read checkpoint {}: {err}", path.display()))?;
        serde_json::from_str(&json)
            .map_err(|err| format!("could not parse checkpoint {}: {err}", path.display()))
    }
}

/// Crawl engine selection mirroring Katana's runner choice (runner.go:158).
/// `Hybrid` keeps the current behavior: HTTP crawl plus browser preview and
/// the AJAX DevTools pass. `Standard` is HTTP-only. `Headless` forces the
/// browser pass whenever a DevTools endpoint is reachable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CrawlEngineKind {
    /// HTTP client plus browser assist (current default behavior).
    #[default]
    Hybrid,
    /// HTTP client and HTML parser only; no browser is launched.
    Standard,
    /// Browser-driven crawl: every page renders through a DevTools browser.
    Headless,
}

impl CrawlEngineKind {
    pub const ALL: [Self; 3] = [Self::Hybrid, Self::Standard, Self::Headless];

    pub fn label(self) -> &'static str {
        match self {
            Self::Hybrid => "Hybrid (HTTP + browser assist)",
            Self::Standard => "Standard (HTTP only)",
            Self::Headless => "Headless (browser-driven)",
        }
    }
}

/// Result of one engine crawl step: the final URL after redirects, the service,
/// request, response and decoded body text.
pub type CrawledExchange = (Url, HttpService, HttpMessage, HttpMessage, String);

/// Engine contract mirroring Katana's `Engine` interface (engine.go):
/// the runner knows only `crawl`/`close`, never engine internals.
trait CrawlEngine {
    /// Fetches one URL, returning the crawled exchange or `None` on failure.
    fn crawl(&mut self, url: &str) -> Option<CrawledExchange>;

    /// Releases engine resources (browser connections).
    fn close(&mut self) {}
}

/// RAII wrapper so a worker's engine closes on every exit path of the loop.
struct EngineGuard<'a>(Box<dyn CrawlEngine + 'a>);

impl Drop for EngineGuard<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// HTTP crawler engine wrapping the shared native fetch (Katana standard engine).
struct HttpCrawlEngine<'a> {
    run_id: u64,
    seq: &'a AtomicU64,
    config: &'a LiveScanConfig,
    user_agent: &'a str,
    timeouts: (Duration, Duration),
    scope: &'a ScopeMatcher,
    pacer: &'a PoolPacer,
    cancelled: &'a AtomicBool,
    tx: &'a Sender<ScanUpdate>,
}

impl CrawlEngine for HttpCrawlEngine<'_> {
    fn crawl(&mut self, url: &str) -> Option<CrawledExchange> {
        fetch_crawl_exchange_with_opts(
            self.run_id,
            self.seq,
            self.config,
            self.user_agent,
            self.timeouts,
            self.scope,
            self.pacer,
            self.cancelled,
            url,
            "Rust crawl",
            self.tx,
        )
    }
}

/// Browser-driven crawler engine (Katana headless engine): renders each page
/// through a DevTools-connected browser and extracts the live DOM HTML,
/// falling back to the HTTP engine when the browser is unreachable.
struct BrowserCrawlEngine<'a> {
    http: HttpCrawlEngine<'a>,
    devtools_port: u16,
    cdp: Option<Arc<crate::spider::cdp::Cdp>>,
    fallback_logged: bool,
}

impl CrawlEngine for BrowserCrawlEngine<'_> {
    fn crawl(&mut self, url: &str) -> Option<CrawledExchange> {
        if self.cdp.is_none()
            && let Err(err) = self.connect()
        {
            if !self.fallback_logged {
                self.fallback_logged = true;
                let _ = self.http.tx.send(ScanUpdate::Log(format!(
                    "Headless crawl engine unavailable ({err}); falling back to HTTP fetch"
                )));
            }
            return self.http.crawl(url);
        }
        let Some(cdp) = self.cdp.as_ref() else {
            return self.http.crawl(url);
        };
        let _ = cdp.send_with_timeout(
            "Page.navigate",
            serde_json::json!({ "url": url }),
            Duration::from_secs(4),
        );
        thread::sleep(Duration::from_millis(250));
        let html_expr = "(function(){return document.documentElement.outerHTML;})()";
        let rendered = cdp
            .send_with_timeout(
                "Runtime.evaluate",
                serde_json::json!({ "expression": html_expr, "returnByValue": true }),
                Duration::from_secs(2),
            )
            .ok()
            .and_then(|eval| {
                eval.get("result")
                    .and_then(|r| r.get("value"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
        let Some(rendered) = rendered.filter(|html| !html.is_empty()) else {
            return self.http.crawl(url);
        };
        let parsed = Url::parse(url).ok()?;
        let service = service_from_url(&parsed)?;
        let request = build_request_with_opts("GET", &parsed, None, None, self.http.user_agent);
        let response = HttpMessage::new(
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{rendered}")
                .into_bytes(),
        );
        Some((parsed, service, request, response, rendered))
    }

    fn close(&mut self) {
        if let Some(cdp) = self.cdp.take() {
            cdp.close();
        }
    }
}

impl<'a> BrowserCrawlEngine<'a> {
    /// Connects to the first debuggable page on the DevTools port.
    ///
    /// # Errors
    ///
    /// Returns `Err` when targets cannot be listed or the socket refuses.
    fn connect(&mut self) -> Result<(), String> {
        let targets =
            crate::spider::cdp::fetch_devtools_targets(self.devtools_port, Duration::from_secs(2))?;
        let page = super::crawl_watch::debug_pages_in(&targets)
            .into_iter()
            .next()
            .ok_or_else(|| "no debuggable browser page".to_owned())?;
        let cdp = crate::spider::cdp::Cdp::connect(&page.socket, Duration::from_secs(3))?;
        let _ = cdp.send_with_timeout(
            "Page.enable",
            Value::Object(Default::default()),
            Duration::from_secs(2),
        );
        let _ = cdp.send_with_timeout(
            "Runtime.enable",
            Value::Object(Default::default()),
            Duration::from_secs(2),
        );
        self.cdp = Some(cdp);
        Ok(())
    }
}

/// Selects the crawl engine like Katana's runner (runner.go:158): HTTP-only for
/// `Standard`, DevTools-rendered pages for `Headless`, and HTTP fetching with
/// browser phases for `Hybrid`.
fn crawl_engine_for<'a>(
    kind: CrawlEngineKind,
    ctx: CrawlEngineContext<'a>,
    devtools_port: Option<u16>,
) -> Box<dyn CrawlEngine + 'a> {
    let http = HttpCrawlEngine {
        run_id: ctx.run_id,
        seq: ctx.seq,
        config: ctx.config,
        user_agent: ctx.user_agent,
        timeouts: ctx.timeouts,
        scope: ctx.scope,
        pacer: ctx.pacer,
        cancelled: ctx.cancelled,
        tx: ctx.tx,
    };
    match kind {
        CrawlEngineKind::Headless if let Some(port) = devtools_port => {
            Box::new(BrowserCrawlEngine {
                http,
                devtools_port: port,
                cdp: None,
                fallback_logged: false,
            })
        }
        _ => Box::new(http),
    }
}

/// Borrowed fetch context shared by every crawl worker (Katana session state).
struct CrawlEngineContext<'a> {
    run_id: u64,
    seq: &'a AtomicU64,
    config: &'a LiveScanConfig,
    user_agent: &'a str,
    timeouts: (Duration, Duration),
    scope: &'a ScopeMatcher,
    pacer: &'a PoolPacer,
    cancelled: &'a AtomicBool,
    tx: &'a Sender<ScanUpdate>,
}

struct NativeRunner<'a> {
    run_id: u64,
    config: &'a LiveScanConfig,
    scan_cfg: ScanConfig,
    seed: Url,
    scope: ScopeMatcher,
    skip_rules: SkipRuleSet,
    tx: &'a Sender<ScanUpdate>,
    paused: &'a Arc<AtomicBool>,
    cancelled: &'a Arc<AtomicBool>,
    pacer: Arc<PoolPacer>,
    loops: LoopCheck,
    path_trie: PathTrie,
    page_archive: HashMap<String, Page>,
    visited_urls: HashSet<String>,
    seen_nodes: HashSet<String>,
    seen_forms: HashSet<String>,
    forms: Vec<DiscoveredForm>,
    seen_issue_keys: HashSet<String>,
    technologies: std::sync::Mutex<BTreeMap<String, super::checks::fingerprint::Technology>>,
    skipped_urls: HashMap<&'static str, Vec<String>>,
    issues_found: usize,
    requests_sent: usize,
    probe_errors_logged: usize,
    seq: u64,
    rule_watch: crate::gate::rule_watch::RuleWatch,
    rule_feed: super::rule_feed::RuleFeed,
    rule_progress: crate::core::rule_progress::RuleProgress,
    rule_rows: Vec<crate::core::rule_progress::Rule>,
    last_rule_version: u64,
    last_rule_emit: Instant,
}

impl<'a> NativeRunner<'a> {
    fn new(
        run_id: u64,
        config: &'a LiveScanConfig,
        tx: &'a Sender<ScanUpdate>,
        paused: &'a Arc<AtomicBool>,
        cancelled: &'a Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let seed =
            Url::parse(config.seed_url.trim()).map_err(|e| format!("Invalid target URL: {e}"))?;
        if !matches!(seed.scheme(), "http" | "https") || seed.host_str().is_none() {
            return Err("Target URL must use http:// or https:// with a valid host.".to_owned());
        }
        let scan_cfg = effective_scan_config(config);
        let scope = ScopeMatcher::from_config(&seed, config);
        let skip_rules = SkipRuleSet::from_config(&scope.origin, config, true);
        let pacer = Arc::new(match &config.resource_pool {
            Some(pool) => PoolPacer::from_pool(pool),
            None => PoolPacer::fixed_delay(if config.request_delay_ms > 0 {
                config.request_delay_ms
            } else {
                u64::try_from(scan_cfg.delay_ms().max(0)).unwrap_or(0)
            }),
        });
        Ok(Self {
            run_id,
            config,
            scan_cfg,
            seed,
            scope,
            skip_rules,
            tx,
            paused,
            cancelled,
            pacer,
            loops: LoopCheck::default(),
            path_trie: PathTrie::default(),
            page_archive: HashMap::new(),
            visited_urls: HashSet::new(),
            seen_nodes: HashSet::new(),
            seen_forms: HashSet::new(),
            forms: Vec::new(),
            seen_issue_keys: HashSet::new(),
            technologies: std::sync::Mutex::new(BTreeMap::new()),
            skipped_urls: HashMap::new(),
            issues_found: 0,
            requests_sent: 0,
            probe_errors_logged: 0,
            seq: 0,
            rule_watch: crate::gate::rule_watch::RuleWatch::default(),
            rule_feed: super::rule_feed::RuleFeed::default(),
            rule_progress: crate::core::rule_progress::RuleProgress::default(),
            rule_rows: Vec::new(),
            last_rule_version: 0,
            last_rule_emit: Instant::now(),
        })
    }

    fn init_active_rules(&mut self, strength: &str) {
        const RULES: [(i32, &str); 7] = [
            (40012, "Reflected XSS"),
            (40018, "SQL Injection"),
            (6, "Path Traversal"),
            (20019, "Open Redirect"),
            (90035, "Server Side Template Injection"),
            (40003, "CRLF Injection"),
            (40040, "Cross-Origin Resource Sharing"),
        ];
        let ssti_enabled = strength.eq_ignore_ascii_case("MEDIUM")
            || strength.eq_ignore_ascii_case("HIGH")
            || strength.eq_ignore_ascii_case("INSANE");
        self.rule_rows = RULES
            .into_iter()
            .map(|(id, name)| crate::core::rule_progress::Rule {
                site: self.scope.origin.clone(),
                id,
                name: name.to_owned(),
                per_site: false,
                state: 'P',
                skipped: id == 90035 && !ssti_enabled,
                missed: false,
            })
            .collect();
        self.rule_progress.rules(self.rule_rows.clone());
    }

    fn record_rule_step(&mut self, rule_id: i32, rule_name: &str, url: &str) {
        if let Some(row) = self.rule_rows.iter_mut().find(|r| r.id == rule_id)
            && row.state == 'P'
        {
            row.state = 'R';
        }
        self.rule_watch
            .host_progress(&format!("{rule_name}: {url}"));
        let (next, names, addrs) = self.rule_feed.cursor();
        let batch = self
            .rule_watch
            .steps
            .after(next as i32, names as i32, addrs as i32, 256);
        let page = super::rule_feed::RuleSteps {
            names: (!batch.names.is_empty()).then_some(batch.names),
            addresses: (!batch.addresses.is_empty()).then_some(batch.addresses),
            steps: (!batch.steps.is_empty()).then_some(batch.steps),
            rules: None,
            next: batch.next,
            more: batch.more,
        };
        let _ = self.rule_feed.take_checked(&page, &mut self.rule_progress);
        self.flush_rule_progress(false);
    }

    fn flush_rule_progress(&mut self, complete: bool) {
        if complete {
            for row in &mut self.rule_rows {
                if row.state == 'R' {
                    row.state = 'C';
                } else if row.state == 'P' {
                    row.skipped = true;
                }
            }
        }
        if !self.rule_rows.is_empty() {
            self.rule_progress.rules(self.rule_rows.clone());
        }
        let version = self.rule_progress.version();
        if (complete || self.last_rule_emit.elapsed() >= Duration::from_millis(250))
            && (version != self.last_rule_version || complete)
            && self.rule_progress.known()
        {
            self.last_rule_version = version;
            self.last_rule_emit = Instant::now();
            let _ = self.tx.send(ScanUpdate::RuleProgress {
                run_id: self.run_id,
                saved: self.rule_progress.save(),
            });
        }
    }

    fn emit_progress(&self, phase: ScanPhase, percent: u8, message: impl Into<String>) {
        let _ = self.tx.send(ScanUpdate::Progress(ScanProgress {
            phase,
            percent,
            urls_found: self.visited_urls.len(),
            issues_found: self.issues_found,
            message: message.into(),
        }));
    }

    fn log(&self, msg: impl Into<String>) {
        let _ = self.tx.send(ScanUpdate::Log(msg.into()));
    }

    fn user_agent(&self) -> &str {
        let custom = self.scan_cfg.options().user_agent;
        if custom.trim().is_empty() {
            USER_AGENT
        } else {
            // Lifetime tied to self via Box::leak avoided; resolve per request via helper.
            USER_AGENT
        }
    }

    fn record_skip(&mut self, reason: &'static str, url: &str) {
        let list = self.skipped_urls.entry(reason).or_default();
        if !list.iter().any(|u| u == url) {
            list.push(url.to_owned());
        }
    }

    fn report_skipped(&self) {
        const LISTED: usize = 100;
        let total: usize = self.skipped_urls.values().map(Vec::len).sum();
        if total == 0 {
            return;
        }
        let mut counts: Vec<String> = self
            .skipped_urls
            .iter()
            .map(|(why, urls)| format!("{} {why}", urls.len()))
            .collect();
        counts.sort();
        self.log(format!(
            "Skipped {total} URL(s) under this scan's rules: {}.",
            counts.join(", ")
        ));
        for (why, urls) in &self.skipped_urls {
            for (idx, u) in urls.iter().enumerate() {
                if idx >= LISTED {
                    self.log(format!("Skipped ({why}): {} more", urls.len() - LISTED));
                    break;
                }
                self.log(format!("Skipped ({why}): {u}"));
            }
        }
    }

    fn wait_if_paused(&self, phase: ScanPhase, percent: u8) -> bool {
        let mut notified = false;
        while self.paused.load(Ordering::Acquire) {
            if self.cancelled.load(Ordering::Acquire) {
                return false;
            }
            if !notified {
                let _ = self.tx.send(ScanUpdate::Paused(true));
                self.emit_progress(phase, percent, format!("{} (Paused)", phase.label()));
                notified = true;
            }
            thread::sleep(Duration::from_millis(100));
        }
        if notified && !self.cancelled.load(Ordering::Acquire) {
            let _ = self.tx.send(ScanUpdate::Paused(false));
        }
        !self.cancelled.load(Ordering::Acquire)
    }

    fn execute(&mut self) {
        let _ = self.user_agent();
        let initial_cookies = self.config.seed_cookies.len();
        self.log(format!(
            "Starting built-in Rust {} [{}] for {} ({initial_cookies} proxy/browser cookie(s) loaded)",
            self.config.mode.label(),
            self.scan_cfg.name,
            self.seed
        ));

        self.absorb_seed_entries();

        if matches!(
            self.config.mode,
            ScanMode::CrawlOnly | ScanMode::CrawlAndAudit
        ) {
            self.run_crawl();
            self.discover_api_definitions();
            self.report_skipped();
        } else {
            // ActiveAuditOnly: inspect seed page once to gather forms/links and headers.
            let seed_url = canonical_url(&self.seed);
            self.visited_urls.insert(seed_url.clone());
            self.seen_nodes.insert(node_key(&seed_url));
            if let Some((resp, body_text, final_str)) =
                self.crawl_single_page(&seed_url, "Rust active scan")
            {
                let extracted = extract_from_response_with_options(
                    &final_str,
                    &resp,
                    &body_text,
                    self.scan_cfg.options().hidden_links,
                );
                for form in extracted.forms {
                    if !self.scope.allows(&form.action_url) {
                        continue;
                    }
                    let key = format!(
                        "{} {} {:?}",
                        form.method,
                        form.action_url,
                        form.params.iter().map(|(k, _)| k).collect::<Vec<_>>()
                    );
                    if self.seen_forms.insert(key) {
                        self.forms.push(form);
                    }
                }
            }
            self.discover_api_definitions();
        }

        if self.cancelled.load(Ordering::Acquire) {
            emit_done(
                self.tx,
                ScanPhase::Cancelled,
                0,
                self.visited_urls.len(),
                self.issues_found,
                "Scan cancelled.".to_owned(),
            );
            return;
        }

        if matches!(
            self.config.mode,
            ScanMode::CrawlAndAudit | ScanMode::ActiveAuditOnly
        ) {
            self.run_sensitive_file_probe();
            self.run_active_audit();
        }

        let phase = if self.cancelled.load(Ordering::Acquire) {
            ScanPhase::Cancelled
        } else {
            ScanPhase::Finished
        };
        let summary = if phase == ScanPhase::Cancelled {
            "Scan cancelled.".to_owned()
        } else {
            format!(
                "Completed: {} URL(s) crawled, {} finding(s)",
                self.visited_urls.len(),
                self.issues_found
            )
        };
        emit_done(
            self.tx,
            phase,
            if phase == ScanPhase::Finished { 100 } else { 0 },
            self.visited_urls.len(),
            self.issues_found,
            summary,
        );
    }

    fn absorb_seed_entries(&mut self) {
        let opts = self.scan_cfg.options();
        for entry in &self.config.seed_entries {
            let u = canonical_url(&entry.url);
            if !self.scope.allows(&u) {
                continue;
            }
            self.seen_nodes.insert(node_key(&u));
            self.visited_urls.insert(u.clone());
            if !entry.response.is_empty() {
                let resp = HttpMessage::new(entry.response.as_bytes().to_vec());
                let body = String::from_utf8_lossy(resp.body()).into_owned();
                let extracted =
                    extract_from_response_with_options(&u, &resp, &body, opts.hidden_links);
                if self.scan_cfg.submit_forms() {
                    for form in extracted.forms {
                        if self.scope.allows(&form.action_url) {
                            let key = format!(
                                "{} {} {:?}",
                                form.method,
                                form.action_url,
                                form.params.iter().map(|(k, _)| k).collect::<Vec<_>>()
                            );
                            if self.seen_forms.insert(key) {
                                self.forms.push(form);
                            }
                        }
                    }
                }
            }
        }
    }

    fn run_crawl(&mut self) {
        struct QueueState {
            queue: CrawlQueue,
            queued: HashSet<String>,
            visited_urls: HashSet<String>,
            seen_nodes: HashSet<String>,
            path_trie: PathTrie,
            loops: LoopCheck,
            page_archive: HashMap<String, Page>,
            seen_forms: HashSet<String>,
            forms: Vec<DiscoveredForm>,
            seen_issue_keys: HashSet<String>,
            technologies: std::sync::Mutex<BTreeMap<String, super::checks::fingerprint::Technology>>,
            skipped_urls: HashMap<&'static str, Vec<String>>,
            issues_found: usize,
            active_workers: usize,
            cap_logged: bool,
            last_new_loc_at: Instant,
        }

        let opts = self.scan_cfg.options();
        let configured_depth = self.scan_cfg.crawl_depth();
        let max_depth = if configured_depth <= 0 {
            if self.config.scan_config.is_some() {
                usize::MAX
            } else {
                MAX_CRAWL_DEPTH
            }
        } else {
            usize::try_from(configured_depth).unwrap_or(MAX_CRAWL_DEPTH)
        };
        let crawl_duration_min = self.scan_cfg.crawl_duration_min();
        let crawl_deadline = (crawl_duration_min > 0).then(|| {
            Instant::now()
                + Duration::from_secs(u64::try_from(crawl_duration_min).unwrap_or(1) * 60)
        });
        let submit_forms = self.scan_cfg.submit_forms();
        let extract_comments = opts.hidden_links;
        let (conn_timeout, read_timeout) = timeouts_for_secs(opts.crawl_timeout_secs);

        let crawl_engine_kind = self.config.crawl_engine;
        let queue_strategy = self.config.queue_strategy;
        let mut initial_state = QueueState {
            queue: CrawlQueue::new(queue_strategy),
            queued: HashSet::new(),
            visited_urls: std::mem::take(&mut self.visited_urls),
            seen_nodes: std::mem::take(&mut self.seen_nodes),
            path_trie: std::mem::take(&mut self.path_trie),
            loops: std::mem::take(&mut self.loops),
            page_archive: std::mem::take(&mut self.page_archive),
            seen_forms: std::mem::take(&mut self.seen_forms),
            forms: std::mem::take(&mut self.forms),
            seen_issue_keys: std::mem::take(&mut self.seen_issue_keys),
            technologies: std::mem::take(&mut self.technologies),
            skipped_urls: std::mem::take(&mut self.skipped_urls),
            issues_found: self.issues_found,
            active_workers: 0,
            cap_logged: false,
            last_new_loc_at: Instant::now(),
        };

        let seed_str = canonical_url(&self.seed);
        if initial_state.queued.insert(seed_str.clone()) {
            let score = crawl_priority(0, &seed_str);
            initial_state.queue.push(seed_str.clone(), 0, score);
        }
        for u in initial_state.visited_urls.clone() {
            if max_depth > 0 && initial_state.queued.insert(u.clone()) {
                let score = crawl_priority(1, &u);
                initial_state.queue.push(u, 1, score);
            }
        }
        for extra in self.seed_robots_and_sitemap_into(
            &mut initial_state.seen_issue_keys,
            &mut initial_state.issues_found,
        ) {
            if self.scope.allows(&extra) && initial_state.queued.insert(extra.clone()) {
                let score = crawl_priority(1, &extra);
                initial_state.queue.push(extra, 1, score);
            }
        }
        // Katana checkpoint restore (checkpoint.go restoreSeed): visited URLs
        // are marked seen and pending requests are queued directly, without a
        // second filtering pass, so a resumed crawl continues where it stopped.
        if let Some(path) = self.config.checkpoint_path.as_deref()
            && path.exists()
        {
            match SeedState::load(path) {
                Ok(state) => {
                    let mut resumed_pending = 0usize;
                    let mut resumed_visited = 0usize;
                    for url in state.visited {
                        if initial_state.visited_urls.insert(url.clone()) {
                            initial_state.seen_nodes.insert(node_key(&url));
                            resumed_visited += 1;
                        }
                    }
                    for pending in state.pending {
                        if pending.depth > max_depth || !self.scope.allows(&pending.url) {
                            continue;
                        }
                        if initial_state.queued.insert(pending.url.clone()) {
                            let score = crawl_priority(pending.depth, &pending.url);
                            initial_state.queue.push(pending.url, pending.depth, score);
                            resumed_pending += 1;
                        }
                    }
                    if resumed_pending + resumed_visited > 0 {
                        self.log(format!(
                            "Resumed crawl from checkpoint {}: {} pending, {} visited URL(s) restored",
                            path.display(),
                            resumed_pending,
                            resumed_visited
                        ));
                    }
                }
                Err(err) => {
                    self.log(format!(
                        "Ignoring unreadable crawl checkpoint {}: {err}",
                        path.display()
                    ));
                }
            }
        }

        let mut cdp_ports = self.config.cdp_ports.clone();
        let mut using_headless = false;
        let ajax_requested =
            crawl_engine_kind == CrawlEngineKind::Headless || self.scan_cfg.ajax_spider();
        let _headless_browser = if crawl_engine_kind != CrawlEngineKind::Standard
            && (self.config.capture_browser_screenshots || ajax_requested)
            && cdp_ports.is_empty()
            && self.config.launch_headless_browser
        {
            match crate::proxy::embedded_browser::HeadlessCdpBrowser::launch(
                None,
                "",
                "about:blank",
                Duration::from_secs(3),
            ) {
                Ok(browser) => {
                    let port = browser.port();
                    cdp_ports.push(port);
                    using_headless = true;
                    self.log(format!(
                        "Live crawl browser preview attached via DevTools on 127.0.0.1:{port}"
                    ));
                    Some(browser)
                }
                Err(err) => {
                    self.log(format!(
                        "Live browser preview unavailable ({err}); continuing HTTP crawl"
                    ));
                    None
                }
            }
        } else {
            None
        };

        let shared_state = Mutex::new(initial_state);
        let wake = Condvar::new();
        let seq = AtomicU64::new(self.seq);
        let requests_sent = AtomicUsize::new(self.requests_sent);
        let scope = &self.scope;
        let skip_rules = &self.skip_rules;
        let config = self.config;
        let opts_ref = &opts;
        let custom_ua = opts.user_agent.trim();
        let tx = self.tx;
        let paused = self.paused;
        let cancelled = self.cancelled;
        let pacer = Arc::clone(&self.pacer);
        let run_id = self.run_id;
        let worker_count = self.config.max_concurrency.map_or_else(
            crate::core::resource_pool::min_worker_threads,
            crate::core::resource_pool::clamp_worker_threads,
        );
        let latest_preview_url: Mutex<Option<String>> = Mutex::new(Some(seed_str.clone()));
        let crawl_done = AtomicBool::new(false);
        let engine_port = cdp_ports.first().copied();

        thread::scope(|s| {
            let mut worker_handles = Vec::with_capacity(worker_count);
            for wid in 0..worker_count {
                let state_ref = &shared_state;
                let wake_ref = &wake;
                let seq_ref = &seq;
                let req_count_ref = &requests_sent;
                let preview_ref = &latest_preview_url;
                let worker_pacer = Arc::clone(&pacer);
                if let Ok(handle) = crate::core::resource_pool::spawn_managed_scoped(
                    s,
                    crate::core::resource_pool::ThreadClass::Io,
                    format!("kibo-crawl-{run_id}-w{wid}"),
                    move || {
                        let mut engine = EngineGuard(crawl_engine_for(
                            crawl_engine_kind,
                            CrawlEngineContext {
                                run_id,
                                seq: seq_ref,
                                config,
                                user_agent: custom_ua,
                                timeouts: (conn_timeout, read_timeout),
                                scope,
                                pacer: &worker_pacer,
                                cancelled,
                                tx,
                            },
                            engine_port,
                        ));
                        loop {
                            let (url, depth, pct) = {
                                let mut guard =
                                    state_ref.lock().unwrap_or_else(|e| e.into_inner());
                                loop {
                                    if cancelled.load(Ordering::Acquire) {
                                        return;
                                    }
                                    if paused.load(Ordering::Acquire) {
                                        drop(guard);
                                        thread::sleep(Duration::from_millis(80));
                                        guard = state_ref
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        continue;
                                    }
                                    if let Some(dl) = crawl_deadline
                                        && Instant::now() >= dl
                                    {
                                        if !guard.cap_logged {
                                            guard.cap_logged = true;
                                            if let Some(note) = time_limit_note(
                                                "Crawl",
                                                crawl_duration_min,
                                                true,
                                                guard.last_new_loc_at.elapsed(),
                                            ) {
                                                let _ = tx.send(ScanUpdate::Log(note));
                                            }
                                        }
                                        guard.queue.clear();
                                        if guard.active_workers == 0 {
                                            wake_ref.notify_all();
                                            return;
                                        }
                                        drop(guard);
                                        thread::sleep(Duration::from_millis(20));
                                        guard = state_ref
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        continue;
                                    }
                                    if let Some(job) = guard.queue.pop() {
                                        let (u, d) = (job.url, job.depth);
                                        let locs = guard.seen_nodes.len() as i32;
                                        let reqs = req_count_ref.load(Ordering::Relaxed) as i32;
                                        if let Some(cap_reason) = crawl_cap(opts_ref, locs, reqs) {
                                            if !guard.cap_logged {
                                                guard.cap_logged = true;
                                                let _ = tx.send(ScanUpdate::Log(cap_reason));
                                            }
                                            guard.queue.clear();
                                            if guard.active_workers == 0 {
                                                wake_ref.notify_all();
                                                return;
                                            }
                                            continue;
                                        }
                                        if guard.visited_urls.len() >= MAX_CRAWL_PAGES {
                                            if !guard.cap_logged {
                                                guard.cap_logged = true;
                                                let _ = tx.send(ScanUpdate::Log(format!(
                                                    "Crawl cap reached ({MAX_CRAWL_PAGES} pages)."
                                                )));
                                            }
                                            guard.queue.clear();
                                            if guard.active_workers == 0 {
                                                wake_ref.notify_all();
                                                return;
                                            }
                                            continue;
                                        }
                                        if d > max_depth || !scope.allows(&u) {
                                            continue;
                                        }
                                        if guard.loops.is_loop(&u) {
                                            guard
                                                .skipped_urls
                                                .entry(session_guard::WHY_LOOP)
                                                .or_default()
                                                .push(u);
                                            continue;
                                        }
                                        if let Some(why) = skip_rules.reason(&u) {
                                            let list = guard.skipped_urls.entry(why).or_default();
                                            if !list.contains(&u) {
                                                list.push(u);
                                            }
                                            continue;
                                        }
                                        if !guard.visited_urls.insert(u.clone())
                                            || !guard.path_trie.accept(&u)
                                        {
                                            continue;
                                        }
                                        guard.active_workers += 1;
                                        let done = guard.visited_urls.len().max(1);
                                        let total = (done + guard.queue.len()).min(MAX_CRAWL_PAGES);
                                        let pct = ((done * 100) / total.max(1)).clamp(1, 99) as u8;
                                        break (u, d, pct);
                                    }
                                    if guard.active_workers == 0 {
                                        wake_ref.notify_all();
                                        return;
                                    }
                                    let (next_guard, _) = wake_ref
                                        .wait_timeout(guard, Duration::from_millis(100))
                                        .unwrap_or_else(|e| e.into_inner());
                                    guard = next_guard;
                                }
                            };

                            if cancelled.load(Ordering::Acquire) {
                                let mut guard =
                                    state_ref.lock().unwrap_or_else(|e| e.into_inner());
                                guard.active_workers = guard.active_workers.saturating_sub(1);
                                wake_ref.notify_all();
                                return;
                            }

                            req_count_ref.fetch_add(1, Ordering::Relaxed);
                            let fetched = engine.0.crawl(&url);

                            // If `url` matches a 3x repeated path segment, fetch `shorter(url, name)` outside the lock if missing so LoopCheck can confirm live.
                            let loop_shorter = fetched.as_ref().and_then(|_| {
                                super::loop_check::repeated_name(&url).and_then(|name| {
                                    let short = super::loop_check::shorter(&url, &name);
                                    (short != url && scope.allows(&short)).then_some(short)
                                })
                            });
                            let shorter_page = loop_shorter.and_then(|short| {
                                let already = state_ref
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .page_archive
                                    .contains_key(&short);
                                if already {
                                    None
                                } else {
                                    req_count_ref.fetch_add(1, Ordering::Relaxed);
                                    engine
                                        .0
                                        .crawl(&short)
                                        .map(|(_, _, _, r, b)| {
                                        (
                                            short,
                                            Page {
                                                status: i32::from(r.status_code()),
                                                body: b,
                                            },
                                        )
                                    })
                                }
                            });

                            let mut guard = state_ref.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some((short_url, page)) = shorter_page {
                                guard.page_archive.insert(short_url, page);
                            }
                            if let Some((final_url, service, req, resp, body_text)) = fetched {
                                if guard
                                    .seen_nodes
                                    .insert(node_key(final_url.as_str()))
                                {
                                    guard.last_new_loc_at = Instant::now();
                                }
                                if let Ok(mut slot) = preview_ref.try_lock() {
                                    *slot = Some(final_url.as_str().to_owned());
                                }
                                let resp_text = resp.raw_utf8_lossy();
                                let mut page_issues = passive_issues_for(
                                    &final_url,
                                    &service,
                                    &req,
                                    &resp,
                                    &resp_text,
                                );
                                page_issues.extend(scan_secrets_for_response(
                                    &final_url,
                                    &service,
                                    &req,
                                    &resp,
                                    &body_text,
                                ));
                                {
                                    let mut known = guard
                                        .technologies
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    page_issues.extend(technology_issues(
                                        &final_url,
                                        &service,
                                        &req,
                                        &resp,
                                        &body_text,
                                        &mut known,
                                    ));
                                }
                                let fresh: Vec<Issue> = page_issues
                                    .into_iter()
                                    .filter(|i| guard.seen_issue_keys.insert(i.dedupe_key()))
                                    .collect();
                                if !fresh.is_empty() {
                                    guard.issues_found += fresh.len();
                                    let _ = tx.send(ScanUpdate::Issues(fresh));
                                }

                                guard.page_archive.insert(
                                    url.clone(),
                                    Page {
                                        status: i32::from(resp.status_code()),
                                        body: body_text.clone(),
                                    },
                                );
                                let qs = &mut *guard;
                                for finding in qs.loops.examine(
                                    &scope.origin,
                                    [url.as_str()],
                                    &qs.page_archive,
                                ) {
                                    if finding.is_loop {
                                        let _ = tx.send(ScanUpdate::Log(format!(
                                            "Crawl loop confirmed: {} matches {}. Repeating /{}/ URLs skipped.",
                                            finding.sample, finding.shorter, finding.name
                                        )));
                                    }
                                }

                                if depth < max_depth {
                                    let extracted = extract_from_response_with_options(
                                        final_url.as_str(),
                                        &resp,
                                        &body_text,
                                        extract_comments,
                                    );
                                    for found in extracted.urls {
                                        if !scope.allows(&found) {
                                            continue;
                                        }
                                        if let Some(why) = skip_rules.reason(&found) {
                                            let list = guard.skipped_urls.entry(why).or_default();
                                            if !list.contains(&found) {
                                                list.push(found);
                                            }
                                            continue;
                                        }
                                        if guard.loops.is_loop(&found) {
                                            let list = guard
                                                .skipped_urls
                                                .entry(session_guard::WHY_LOOP)
                                                .or_default();
                                            if !list.contains(&found) {
                                                list.push(found);
                                            }
                                            continue;
                                        }
                                        if !guard.visited_urls.contains(&found)
                                            && guard.queued.insert(found.clone())
                                        {
                                            let score = crawl_priority(depth + 1, &found);
                                            guard.queue.push(found, depth + 1, score);
                                        }
                                    }
                                    if submit_forms {
                                        for form in extracted.forms {
                                            if !scope.allows(&form.action_url) {
                                                continue;
                                            }
                                            let key = format!(
                                                "{} {} {:?}",
                                                form.method,
                                                form.action_url,
                                                form.params
                                                    .iter()
                                                    .map(|(k, _)| k)
                                                    .collect::<Vec<_>>()
                                            );
                                            if guard.seen_forms.insert(key) {
                                                if form.method.eq_ignore_ascii_case("GET")
                                                    && let Ok(action_url) = build_url_with_params(
                                                        &form.action_url,
                                                        &form.params,
                                                    )
                                                    && !guard.visited_urls.contains(&action_url)
                                                    && skip_rules.reason(&action_url).is_none()
                                                    && guard.queued.insert(action_url.clone())
                                                {
                                                    let score = crawl_priority(depth + 1, &action_url);
                                                    guard.queue.push(action_url, depth + 1, score);
                                                }
                                                guard.forms.push(form);
                                            }
                                        }
                                    }
                                }
                            }
                            let _ = tx.send(ScanUpdate::Progress(ScanProgress {
                                phase: ScanPhase::Crawling,
                                percent: pct,
                                urls_found: guard.visited_urls.len(),
                                issues_found: guard.issues_found,
                                message: format!("Crawling {url}"),
                            }));
                            guard.active_workers = guard.active_workers.saturating_sub(1);
                            wake_ref.notify_all();
                        }
                    })
                {
                    worker_handles.push(handle);
                }
            }

            let preview_handle = (!cdp_ports.is_empty() && config.capture_browser_screenshots)
                .then(|| {
                    let preview_ref = &latest_preview_url;
                    let crawl_done_ref = &crawl_done;
                    let ports = cdp_ports.clone();
                    crate::core::resource_pool::spawn_managed_scoped(
                        s,
                        crate::core::resource_pool::ThreadClass::Service,
                        format!("kibo-crawl-watch-{run_id}"),
                        move || {
                            let mut watch = super::crawl_watch::LiveBrowserWatch::default();
                            let mut last_shot_at: Option<Instant> = None;
                            let hold =
                                Duration::from_millis(crate::dashboard::crawl_graph::HOLD_MS);
                            loop {
                                if cancelled.load(Ordering::Acquire) {
                                    break;
                                }
                                if !paused.load(Ordering::Acquire) {
                                    let due = last_shot_at.is_none_or(|t| t.elapsed() >= hold);
                                    if using_headless && due {
                                        let next_url = preview_ref
                                            .lock()
                                            .ok()
                                            .and_then(|mut slot| slot.take());
                                        if let Some(target_url) = next_url
                                            && let Some(shot) = watch.navigate_and_capture(
                                                ports[0],
                                                &target_url,
                                                Duration::from_millis(200),
                                            )
                                        {
                                            send_page_shot(tx, shot);
                                            last_shot_at = Some(Instant::now());
                                        }
                                    } else if !using_headless && due {
                                        let now_ms = std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH)
                                            .unwrap_or_default()
                                            .as_millis()
                                            .min(i64::MAX as u128)
                                            as i64;
                                        if let Some(shot) = watch.look_ports_for_site(
                                            &ports,
                                            now_ms,
                                            &config.seed_url,
                                        ) {
                                            send_page_shot(tx, shot);
                                            last_shot_at = Some(Instant::now());
                                        }
                                    }
                                }
                                if crawl_done_ref.load(Ordering::Acquire) {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(120));
                            }
                        })
                        .ok()
                })
                .flatten();

            for handle in worker_handles {
                let _ = handle.join();
            }
            crawl_done.store(true, Ordering::Release);
            if let Some(handle) = preview_handle {
                let _ = handle.join();
            }
        });

        let final_state = shared_state.into_inner().unwrap_or_else(|e| e.into_inner());
        let checkpoint = self.config.checkpoint_path.as_deref().map(|path| {
            (
                path,
                SeedState::capture(&final_state.queue, final_state.visited_urls.iter().cloned()),
            )
        });
        self.visited_urls = final_state.visited_urls;
        self.seen_nodes = final_state.seen_nodes;
        self.path_trie = final_state.path_trie;
        self.loops = final_state.loops;
        self.page_archive = final_state.page_archive;
        self.seen_forms = final_state.seen_forms;
        self.forms = final_state.forms;
        self.seen_issue_keys = final_state.seen_issue_keys;
        self.technologies = final_state.technologies;
        self.skipped_urls = final_state.skipped_urls;
        self.issues_found = final_state.issues_found;
        self.requests_sent = requests_sent.load(Ordering::Relaxed);
        self.seq = seq.load(Ordering::Relaxed);

        // Katana checkpoint save (checkpoint.go Checkpoint): pending queue plus
        // visited URLs, so a later run resumes where this one stopped.
        if let Some((path, state)) = checkpoint {
            match state.save(path) {
                Ok(()) => self.log(format!(
                    "Saved crawl checkpoint {} ({} pending, {} visited)",
                    path.display(),
                    state.pending.len(),
                    state.visited.len()
                )),
                Err(err) => self.log(format!(
                    "Could not save crawl checkpoint {}: {err}",
                    path.display()
                )),
            }
        }

        let run_ajax = match crawl_engine_kind {
            CrawlEngineKind::Standard => false,
            CrawlEngineKind::Hybrid => {
                self.config
                    .scan_config
                    .as_ref()
                    .is_some_and(ScanConfig::ajax_spider)
                    || using_headless
            }
            CrawlEngineKind::Headless => true,
        };
        if run_ajax && !cdp_ports.is_empty() && !self.cancelled.load(Ordering::Acquire) {
            self.run_ajax_cdp_crawl(cdp_ports[0]);
        }
    }

    fn run_ajax_cdp_crawl(&mut self, cdp_port: u16) {
        let opts = self.scan_cfg.options();
        let max_dur_min = self.scan_cfg.ajax_max_duration_min();
        let budget = if max_dur_min > 0 {
            Duration::from_secs(u64::try_from(max_dur_min).unwrap_or(1) * 60)
        } else {
            Duration::from_secs(30)
        };
        let state_cap = usize::try_from(self.scan_cfg.ajax_max_states().max(0)).unwrap_or(0);
        let state_limit = if state_cap == 0 {
            16
        } else {
            state_cap.min(40)
        };
        let Ok(targets_json) =
            crate::spider::cdp::fetch_devtools_targets(cdp_port, Duration::from_secs(2))
        else {
            return;
        };
        let Some(page) = super::crawl_watch::debug_pages_in(&targets_json)
            .into_iter()
            .next()
        else {
            return;
        };
        let Ok(cdp) = crate::spider::cdp::Cdp::connect(&page.socket, Duration::from_secs(3)) else {
            return;
        };
        let _ = cdp.send_with_timeout(
            "Page.enable",
            Value::Object(Default::default()),
            Duration::from_secs(2),
        );
        let _ = cdp.send_with_timeout(
            "Runtime.enable",
            Value::Object(Default::default()),
            Duration::from_secs(2),
        );

        let click_expr = if opts.click_all {
            "(function(){var u=[];document.querySelectorAll('a[href],area[href],[data-href],[data-url],form[action]').forEach(function(e){var v=e.getAttribute('href')||e.getAttribute('action')||e.getAttribute('data-href')||e.getAttribute('data-url');if(v)u.push(v);});return JSON.stringify(u);})()"
        } else {
            "(function(){var u=[];document.querySelectorAll('a[href],form[action]').forEach(function(e){var v=e.getAttribute('href')||e.getAttribute('action');if(v)u.push(v);});return JSON.stringify(u);})()"
        };

        let mut to_visit: VecDeque<String> = VecDeque::new();
        let mut seen_ajax: HashSet<String> = HashSet::new();
        to_visit.push_back(canonical_url(&self.seed));
        let started = Instant::now();
        let mut visited_states = 0usize;

        while let Some(next_url) = to_visit.pop_front() {
            if self.cancelled.load(Ordering::Acquire)
                || started.elapsed() >= budget
                || visited_states >= state_limit
                || !self.wait_if_paused(ScanPhase::Crawling, 90)
            {
                break;
            }
            if !seen_ajax.insert(next_url.clone()) {
                continue;
            }
            visited_states += 1;
            let _ = cdp.send_with_timeout(
                "Page.navigate",
                serde_json::json!({ "url": next_url }),
                Duration::from_secs(4),
            );
            thread::sleep(Duration::from_millis(250));
            let Ok(eval) = cdp.send_with_timeout(
                "Runtime.evaluate",
                serde_json::json!({ "expression": click_expr, "returnByValue": true }),
                Duration::from_secs(2),
            ) else {
                continue;
            };
            let Some(raw_json) = eval
                .get("result")
                .and_then(|r| r.get("value"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let Ok(items) = serde_json::from_str::<Vec<String>>(raw_json) else {
                continue;
            };
            let Ok(base) = Url::parse(&next_url) else {
                continue;
            };
            for candidate in items {
                let Some(resolved) = link_finder::resolve_url(&base, &candidate) else {
                    continue;
                };
                if !self.scope.allows(&resolved) {
                    continue;
                }
                if let Some(why) = self.skip_rules.reason(&resolved) {
                    self.record_skip(why, &resolved);
                    continue;
                }
                if self.visited_urls.insert(resolved.clone()) {
                    self.seen_nodes.insert(node_key(&resolved));
                    to_visit.push_back(resolved);
                }
            }
        }
        cdp.close();
    }

    fn seed_robots_and_sitemap_into(
        &mut self,
        seen_issue_keys: &mut HashSet<String>,
        issues_found: &mut usize,
    ) -> Vec<String> {
        let opts = self.scan_cfg.options();
        let mut discovered = Vec::new();
        let Ok(base) = Url::parse(&self.scope.origin) else {
            return discovered;
        };
        let timeouts = timeouts_for_secs(opts.crawl_timeout_secs);
        let custom_ua = opts.user_agent.trim();
        let seq_atomic = AtomicU64::new(self.seq);

        if opts.robots
            && !self.cancelled.load(Ordering::Acquire)
            && let Ok(robots_url) = base.join("/robots.txt")
        {
            self.requests_sent += 1;
            if let Some((final_url, service, req, resp, body)) = fetch_crawl_exchange_with_opts(
                self.run_id,
                &seq_atomic,
                self.config,
                custom_ua,
                timeouts,
                &self.scope,
                &self.pacer,
                self.cancelled,
                robots_url.as_str(),
                "Rust crawl",
                self.tx,
            ) {
                self.record_exchange_findings(
                    seen_issue_keys,
                    issues_found,
                    &final_url,
                    &service,
                    &req,
                    &resp,
                    &body,
                );
                for line in body.lines() {
                    let trimmed = line.trim();
                    let lower = trimmed.to_ascii_lowercase();
                    if let Some(rest) = lower
                        .strip_prefix("disallow:")
                        .or_else(|| lower.strip_prefix("allow:"))
                    {
                        let path = trimmed[trimmed.len() - rest.len()..].trim();
                        if path.starts_with('/')
                            && !path.contains('*')
                            && let Ok(joined) = base.join(path)
                        {
                            discovered.push(joined.into());
                        }
                    } else if let Some(rest) = lower.strip_prefix("sitemap:") {
                        let s = trimmed[trimmed.len() - rest.len()..].trim();
                        if self.scope.allows(s) {
                            discovered.push(s.to_owned());
                        }
                    }
                }
            }
        }

        if opts.sitemap
            && !self.cancelled.load(Ordering::Acquire)
            && let Ok(sitemap_url) = base.join("/sitemap.xml")
        {
            self.requests_sent += 1;
            if let Some((final_url, service, req, resp, body)) = fetch_crawl_exchange_with_opts(
                self.run_id,
                &seq_atomic,
                self.config,
                custom_ua,
                timeouts,
                &self.scope,
                &self.pacer,
                self.cancelled,
                sitemap_url.as_str(),
                "Rust crawl",
                self.tx,
            ) {
                self.record_exchange_findings(
                    seen_issue_keys,
                    issues_found,
                    &final_url,
                    &service,
                    &req,
                    &resp,
                    &body,
                );
                let mut listed = sitemap_locations(&body);
                if body.to_ascii_lowercase().contains("<sitemapindex") {
                    let child_maps = std::mem::take(&mut listed);
                    let max_entries = if opts.sitemap_max > 0 {
                        opts.sitemap_max as usize
                    } else {
                        usize::MAX
                    };
                    for child in child_maps.into_iter().take(10) {
                        if self.cancelled.load(Ordering::Acquire) || listed.len() >= max_entries {
                            break;
                        }
                        if !self.scope.allows(&child) {
                            continue;
                        }
                        self.requests_sent += 1;
                        if let Some((_, _, _, _, child_body)) = fetch_crawl_exchange_with_opts(
                            self.run_id,
                            &seq_atomic,
                            self.config,
                            custom_ua,
                            timeouts,
                            &self.scope,
                            &self.pacer,
                            self.cancelled,
                            &child,
                            "Rust crawl",
                            self.tx,
                        ) {
                            listed.extend(sitemap_locations(&child_body));
                        }
                    }
                }
                let cap = if opts.sitemap_max > 0 {
                    opts.sitemap_max as usize
                } else {
                    usize::MAX
                };
                let listed_len = listed.len();
                let mut taken = 0usize;
                for loc in listed {
                    if taken >= cap {
                        break;
                    }
                    if self.scope.allows(&loc) && !discovered.contains(&loc) {
                        discovered.push(loc);
                        taken += 1;
                    }
                }
                if opts.sitemap_max > 0 && listed_len > 0 {
                    self.log(format!(
                        "Site map of {}: queued {taken} of the {listed_len} addresses it lists (limit {})",
                        self.scope.origin, opts.sitemap_max
                    ));
                }
            }
        }

        self.seq = seq_atomic.load(Ordering::Relaxed);
        discovered
    }

    fn record_exchange_findings(
        &self,
        seen_issue_keys: &mut HashSet<String>,
        issues_found: &mut usize,
        url: &Url,
        service: &HttpService,
        req: &HttpMessage,
        resp: &HttpMessage,
        body: &str,
    ) {
        let resp_text = resp.raw_utf8_lossy();
        let mut found_issues = passive_issues_for(url, service, req, resp, &resp_text);
        found_issues.extend(scan_secrets_for_response(url, service, req, resp, body));
        found_issues.extend(technology_issues(url, service, req, resp, body, &mut self.technologies.lock().unwrap_or_else(|e| e.into_inner())));
        let fresh: Vec<Issue> = found_issues
            .into_iter()
            .filter(|i| seen_issue_keys.insert(i.dedupe_key()))
            .collect();
        if !fresh.is_empty() {
            *issues_found += fresh.len();
            let _ = self.tx.send(ScanUpdate::Issues(fresh));
        }
    }

    fn discover_api_definitions(&mut self) {
        let opts = self.scan_cfg.options();
        if opts.reads_wsdl() && !self.cancelled.load(Ordering::Acquire) {
            self.read_wsdls();
        }
        if opts.asks_graphql() && !self.cancelled.load(Ordering::Acquire) {
            self.try_graphql();
        }
    }

    fn read_wsdls(&mut self) {
        let mut candidates: Vec<String> = self
            .visited_urls
            .iter()
            .filter(|u| {
                asks_for_wsdl(u)
                    || u.split(['?', '#'])
                        .next()
                        .unwrap_or(u)
                        .to_ascii_lowercase()
                        .ends_with(".wsdl")
            })
            .cloned()
            .collect();
        candidates.sort();
        for u in candidates.into_iter().take(20) {
            if self.cancelled.load(Ordering::Acquire) {
                break;
            }
            let Some((_, body, _)) = self.crawl_single_page(&u, "Rust crawl") else {
                continue;
            };
            let endpoints = extract_wsdl_endpoints(&u, &body);
            for (action_url, params) in endpoints {
                if self.scope.allows(&action_url) {
                    let key = format!("POST {action_url} {params:?}");
                    if self.seen_forms.insert(key) {
                        self.visited_urls.insert(action_url.clone());
                        self.forms.push(DiscoveredForm {
                            action_url,
                            method: "POST".to_owned(),
                            params,
                        });
                    }
                }
            }
            self.log(format!(
                "Read the service description at {u} and queued its operations"
            ));
        }
    }

    fn try_graphql(&mut self) {
        let base = self.scope.origin.trim_end_matches('/');
        let query = r#"{"query":"{__schema{queryType{name} types{name}}}"}"#;
        let timeouts = timeouts_for_secs(self.scan_cfg.options().crawl_timeout_secs);
        let custom_ua = self.scan_cfg.options().user_agent.trim().to_owned();
        for path in GRAPHQL_PATHS {
            if self.cancelled.load(Ordering::Acquire) {
                return;
            }
            let endpoint = format!("{base}{path}");
            if !self.scope.allows(&endpoint) {
                continue;
            }
            let Ok(url) = Url::parse(&endpoint) else {
                continue;
            };
            let started = Instant::now();
            self.requests_sent += 1;
            let Ok((sent_url, service, req, resp, ip)) = send_http_with_options(
                self.config,
                &custom_ua,
                timeouts,
                &self.scope,
                &self.pacer,
                Some(self.cancelled),
                url,
                "POST",
                Some(query),
                Some("application/json"),
                &[],
                &HashSet::new(),
                false,
            ) else {
                continue;
            };
            let body = String::from_utf8_lossy(resp.body()).into_owned();
            if resp.status_code() == 200
                && (body.contains("\"__schema\"") || body.contains("\"queryType\""))
            {
                let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
                if let Some(entry) = make_entry(
                    &mut self.seq,
                    self.run_id,
                    "Rust crawl",
                    &req,
                    &resp,
                    sent_url.as_str(),
                    &ip,
                    duration_ms,
                ) {
                    let _ = self.tx.send(ScanUpdate::Entries(vec![entry]));
                }
                let resp_text = resp.raw_utf8_lossy();
                let mut seen = std::mem::take(&mut self.seen_issue_keys);
                let mut count = self.issues_found;
                self.record_exchange_findings(
                    &mut seen, &mut count, &sent_url, &service, &req, &resp, &body,
                );
                let _ = resp_text;
                self.seen_issue_keys = seen;
                self.issues_found = count;
                self.visited_urls.insert(endpoint.clone());
                self.log(format!(
                    "Found a GraphQL endpoint at {endpoint} and requested what its schema describes"
                ));
            }
        }
    }

    fn send_with_session_cookies(
        &self,
        url: Url,
        method: &str,
        form_body: Option<&str>,
        follow_redirects: bool,
    ) -> Result<(Url, HttpService, HttpMessage, HttpMessage, String), String> {
        let custom_ua = self.scan_cfg.options().user_agent.trim().to_owned();
        let timeouts = timeouts_for_secs(self.scan_cfg.options().crawl_timeout_secs);
        send_http_with_options(
            self.config,
            &custom_ua,
            timeouts,
            &self.scope,
            &self.pacer,
            Some(self.cancelled),
            url,
            method,
            form_body,
            form_body.map(|_| "application/x-www-form-urlencoded"),
            &[],
            &HashSet::new(),
            follow_redirects,
        )
    }

    fn crawl_single_page(
        &mut self,
        url_str: &str,
        tool: &str,
    ) -> Option<(HttpMessage, String, String)> {
        let parsed = Url::parse(url_str).ok()?;
        let started = Instant::now();
        let (final_url, service, req, resp, ip) =
            match self.send_with_session_cookies(parsed, "GET", None, true) {
                Ok(ok) => ok,
                Err(err) => {
                    self.log(format!("GET {url_str} failed: {err}"));
                    return None;
                }
            };
        let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
        let final_str = final_url.as_str().to_owned();
        let entry = make_entry(
            &mut self.seq,
            self.run_id,
            tool,
            &req,
            &resp,
            &final_str,
            &ip,
            duration_ms,
        );
        if let Some(entry) = entry {
            let _ = self.tx.send(ScanUpdate::Entries(vec![entry]));
        }

        let resp_text = resp.raw_utf8_lossy();
        let body_text = String::from_utf8_lossy(resp.body()).into_owned();
        let mut passive = passive_issues_for(&final_url, &service, &req, &resp, &resp_text);
        passive.extend(scan_secrets_for_response(
            &final_url, &service, &req, &resp, &body_text,
        ));
        passive.extend(technology_issues(
            &final_url,
            &service,
            &req,
            &resp,
            &body_text,
            &mut self.technologies.lock().unwrap_or_else(|e| e.into_inner()),
        ));
        self.emit_issues(passive);

        Some((resp, body_text, final_str))
    }

    fn emit_issues(&mut self, issues: Vec<Issue>) {
        let fresh: Vec<Issue> = issues
            .into_iter()
            .filter(|issue| self.seen_issue_keys.insert(issue.dedupe_key()))
            .collect();
        if !fresh.is_empty() {
            self.issues_found += fresh.len();
            let _ = self.tx.send(ScanUpdate::Issues(fresh));
        }
    }

    /// Low-volume sensitive-file probe: ~25 well-known paths on the scan
    /// origin, GET only, each finding requiring a distinctive content marker.
    fn run_sensitive_file_probe(&mut self) {
        let custom_ua = self.scan_cfg.options().user_agent.trim().to_owned();
        let timeouts = timeouts_for_secs(self.scan_cfg.options().crawl_timeout_secs);
        let base = format!("{}/", self.scope.origin.trim_end_matches('/'));
        self.log("Probing a small list of common sensitive file and debug panel paths...");
        for path in super::checks::exposure::SENSITIVE_PATHS {
            if self.cancelled.load(Ordering::Acquire) {
                return;
            }
            let url_str = format!("{base}{path}");
            if !self.scope.allows(&url_str) {
                continue;
            }
            if !self.wait_if_paused(ScanPhase::Auditing, 1) {
                return;
            }
            let Ok(url) = Url::parse(&url_str) else {
                continue;
            };
            self.requests_sent += 1;
            let started = Instant::now();
            let Ok((sent_url, service, req, resp, ip)) = send_http_with_options(
                self.config,
                &custom_ua,
                timeouts,
                &self.scope,
                &self.pacer,
                Some(self.cancelled),
                url,
                "GET",
                None,
                None,
                &[],
                &HashSet::new(),
                false,
            ) else {
                continue;
            };
            let body = String::from_utf8_lossy(resp.body()).into_owned();
            let content_type = resp.header("Content-Type").unwrap_or_default();
            let Some(finding) = super::checks::exposure::sensitive_file_finding(
                path,
                resp.status_code(),
                &content_type,
                &body,
            ) else {
                continue;
            };
            if let Some(entry) = make_entry(
                &mut self.seq,
                self.run_id,
                "Rust active scan",
                &req,
                &resp,
                sent_url.as_str(),
                &ip,
                started.elapsed().as_secs_f64() * 1000.0,
            ) {
                let _ = self.tx.send(ScanUpdate::Entries(vec![entry]));
            }
            let mut d = Issue::builder(finding.title.clone());
            d.severity = finding.severity;
            d.confidence = finding.confidence;
            d.service = Some(service);
            d.path = path_with_query(&sent_url);
            d.dedupe = Dedupe::Site;
            d.detail = format!(
                "Probing `{}` on the scan origin returned HTTP 200 with a distinctive marker ({}).",
                finding.path, finding.evidence
            );
            d.remediation = "Remove or restrict access to sensitive, backup, and debug files at the web server level.".to_owned();
            d.evidence = finding.evidence.clone();
            d.cwe = finding.cwe;
            d.wasc = 15;
            d.request = Some(req);
            d.response = Some(resp);
            let mut issue = d.build();
            issue.set_source("Rust active scan");
            self.issues_found += 1;
            self.log(format!("Found exposed sensitive path: {}", finding.path));
            let _ = self.tx.send(ScanUpdate::Issues(vec![issue]));
        }
    }

    fn run_active_audit(&mut self) {
        let strength = self.scan_cfg.attack_strength();
        let threshold = self.scan_cfg.alert_threshold();
        if threshold.trim().eq_ignore_ascii_case("OFF") {
            self.log("Active audit skipped: alert threshold is OFF.");
            return;
        }
        let targets = self.collect_active_targets();
        if targets.is_empty() {
            self.log("No parameterized URLs, forms, or API payloads found for active probes.");
            return;
        }
        let dur_min = self.scan_cfg.scan_duration_min();
        let audit_started = Instant::now();
        let audit_deadline = (dur_min > 0)
            .then(|| audit_started + Duration::from_secs(u64::try_from(dur_min).unwrap_or(1) * 60));
        self.log(format!(
            "Auditing {} input vector(s) (tier {}, strength {strength}, threshold {threshold})...",
            targets.len(),
            self.scan_cfg.name
        ));

        let sqli = SqlCatalogue::standard();
        self.init_active_rules(&strength);
        let total = targets.len();
        let mut baseline_cache: HashMap<String, BaselineProfile> = HashMap::new();
        let mut cors_checked: HashSet<String> = HashSet::new();

        for (idx, target) in targets.into_iter().enumerate() {
            let pct = ((idx * 100) / total.max(1)).clamp(1, 99) as u8;
            if let Some(dl) = audit_deadline
                && Instant::now() >= dl
            {
                if let Some(note) = time_limit_note("Audit", dur_min, true, Duration::ZERO) {
                    self.log(note);
                }
                self.flush_rule_progress(true);
                return;
            }
            if !self.wait_if_paused(ScanPhase::Auditing, pct) {
                self.flush_rule_progress(true);
                return;
            }
            self.emit_progress(
                ScanPhase::Auditing,
                pct,
                format!(
                    "Auditing {} {} [{}]",
                    target.method, target.url, target.param
                ),
            );

            let baseline_key = format!("{} {}", target.method, target.base_key);
            let baseline = if let Some(b) = baseline_cache.get(&baseline_key) {
                b.clone()
            } else {
                let b = self.capture_baseline(&target, &sqli);
                baseline_cache.insert(baseline_key, b.clone());
                b
            };

            if !matches!(target.kind, TargetKind::Cookie | TargetKind::Header) {
                self.record_rule_step(40012, "Reflected XSS", &target.url);
                self.check_reflected_xss(&target);
                if self.cancelled.load(Ordering::Acquire) {
                    self.flush_rule_progress(true);
                    return;
                }
            }
            self.record_rule_step(40018, "SQL Injection", &target.url);
            self.check_sqli(&target, &sqli, &baseline, &strength);
            if self.cancelled.load(Ordering::Acquire) {
                self.flush_rule_progress(true);
                return;
            }
            if is_path_param(&target.param) || strength.eq_ignore_ascii_case("INSANE") {
                self.record_rule_step(6, "Path Traversal", &target.url);
                self.check_path_traversal(&target, &baseline);
            }
            if is_redirect_param(&target.param) {
                self.record_rule_step(20019, "Open Redirect", &target.url);
                self.check_open_redirect(&target);
            }
            if strength.eq_ignore_ascii_case("MEDIUM")
                || strength.eq_ignore_ascii_case("HIGH")
                || strength.eq_ignore_ascii_case("INSANE")
            {
                self.record_rule_step(90035, "Server Side Template Injection", &target.url);
                self.check_ssti(&target, &baseline, &strength);
            }
            if (strength.eq_ignore_ascii_case("HIGH")
                || strength.eq_ignore_ascii_case("INSANE")
                || is_redirect_param(&target.param)
                || matches!(target.kind, TargetKind::Header))
                && !self.cancelled.load(Ordering::Acquire)
            {
                self.record_rule_step(40003, "CRLF Injection", &target.url);
                self.check_crlf(&target);
            }
            if cors_checked.insert(target.base_key.clone())
                && !self.cancelled.load(Ordering::Acquire)
            {
                self.record_rule_step(40040, "Cross-Origin Resource Sharing", &target.url);
                self.check_active_cors(&target.url);
            }
        }
        self.flush_rule_progress(true);
    }

    fn collect_active_targets(&self) -> Vec<ActiveTarget> {
        let mut targets = Vec::new();
        let mut dedup = HashSet::new();
        let inject_mask = self.scan_cfg.injectable_mask();
        let rpc_mask = self.scan_cfg.rpc_mask();
        let strength = self.scan_cfg.attack_strength();
        let opts = self.scan_cfg.options();
        let skips = opts.skips.as_deref().unwrap_or(&[]);

        // 1. Seeded requests from Proxy / Target (`AuditSelected`).
        if (rpc_mask & RPC_JSON) != 0 {
            for entry in &self.config.seed_entries {
                let raw_url = canonical_url(&entry.url);
                if !self.scope.allows(&raw_url) || entry.request.is_empty() {
                    continue;
                }
                let req = HttpMessage::new(entry.request.as_bytes().to_vec());
                let ctype = req
                    .header("Content-Type")
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if ctype.contains("json")
                    && let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(req.body())
                {
                    let body_str = String::from_utf8_lossy(req.body()).into_owned();
                    for (key, val) in &map {
                        if !val.is_string() || should_skip_param(skips, 37, key) {
                            continue;
                        }
                        let dedup_key = format!("JSON {} {} {key}", req.method(), raw_url);
                        if dedup.insert(dedup_key) {
                            targets.push(ActiveTarget {
                                kind: TargetKind::JsonField {
                                    template: body_str.clone(),
                                },
                                method: req.method(),
                                url: raw_url.clone(),
                                base_key: raw_url.clone(),
                                params: vec![(
                                    key.clone(),
                                    val.as_str().unwrap_or_default().to_owned(),
                                )],
                                param: key.clone(),
                            });
                        }
                    }
                }
            }
        }

        // 2. Query string parameters (`INJECT_QUERY`).
        let mut urls: Vec<String> = self.visited_urls.iter().cloned().collect();
        urls.sort();
        if (inject_mask & INJECT_QUERY) != 0 {
            for raw in &urls {
                if let Ok(url) = Url::parse(raw) {
                    let params: Vec<(String, String)> = url
                        .query_pairs()
                        .map(|(k, v)| (k.into_owned(), v.into_owned()))
                        .collect();
                    for (name, _) in &params {
                        if name.is_empty() || should_skip_param(skips, 1, name) {
                            continue;
                        }
                        let mut base = url.clone();
                        base.set_query(None);
                        let base_str: String = base.into();
                        let key = format!("GET {base_str} {name}");
                        if dedup.insert(key) {
                            targets.push(ActiveTarget {
                                kind: TargetKind::QueryOrForm,
                                method: "GET".to_owned(),
                                url: raw.clone(),
                                base_key: base_str,
                                params: params.clone(),
                                param: name.clone(),
                            });
                        }
                    }
                }
            }
        }

        // 3. Discovered form body / query inputs (`INJECT_BODY` / `INJECT_QUERY`).
        for form in &self.forms {
            let method = if form.method.eq_ignore_ascii_case("POST") {
                "POST"
            } else {
                "GET"
            };
            let allow_kind = if method == "POST" {
                (inject_mask & INJECT_BODY) != 0
            } else {
                (inject_mask & INJECT_QUERY) != 0
            };
            if !allow_kind {
                continue;
            }
            let type_id = if method == "POST" { 2 } else { 1 };
            for (name, _) in &form.params {
                if name.is_empty() || should_skip_param(skips, type_id, name) {
                    continue;
                }
                let key = format!("{method} {} {name}", form.action_url);
                if dedup.insert(key) {
                    targets.push(ActiveTarget {
                        kind: TargetKind::QueryOrForm,
                        method: method.to_owned(),
                        url: form.action_url.clone(),
                        base_key: form.action_url.clone(),
                        params: form.params.clone(),
                        param: name.clone(),
                    });
                }
            }
        }

        // 4. URL path segment injection (`INJECT_PATH`) when HIGH/INSANE.
        if (inject_mask & INJECT_PATH) != 0
            && (strength.eq_ignore_ascii_case("HIGH") || strength.eq_ignore_ascii_case("INSANE"))
        {
            for raw in urls.iter().take(12) {
                if let Ok(url) = Url::parse(raw) {
                    let segments: Vec<&str> =
                        url.path().split('/').filter(|s| !s.is_empty()).collect();
                    if let Some((idx, seg)) = segments.iter().enumerate().last() {
                        let key = format!("PATH {raw} seg:{idx}");
                        if dedup.insert(key) {
                            targets.push(ActiveTarget {
                                kind: TargetKind::PathSegment { index: idx },
                                method: "GET".to_owned(),
                                url: raw.clone(),
                                base_key: raw.clone(),
                                params: vec![(format!("path[{idx}]"), (*seg).to_owned())],
                                param: format!("path[{idx}]"),
                            });
                        }
                    }
                }
            }
        }

        // 5. Header & Cookie injection (`INJECT_HEADERS` / `INJECT_COOKIE`) when HIGH/INSANE.
        let deep_vectors =
            strength.eq_ignore_ascii_case("HIGH") || strength.eq_ignore_ascii_case("INSANE");
        if deep_vectors && let Some(primary) = urls.first() {
            if (inject_mask & INJECT_HEADERS) != 0 {
                for hdr in ["Referer", "User-Agent", "X-Forwarded-For"] {
                    if should_skip_param(skips, 8, hdr) {
                        continue;
                    }
                    let key = format!("HDR {primary} {hdr}");
                    if dedup.insert(key) {
                        targets.push(ActiveTarget {
                            kind: TargetKind::Header,
                            method: "GET".to_owned(),
                            url: primary.clone(),
                            base_key: primary.clone(),
                            params: vec![(hdr.to_owned(), "https://opensuite.local/".to_owned())],
                            param: hdr.to_owned(),
                        });
                    }
                }
            }
            if (inject_mask & INJECT_COOKIE) != 0
                && let Ok(parsed) = Url::parse(primary)
                && let Some(svc) = service_from_url(&parsed)
            {
                let matching = matching_cookies(&self.config.seed_cookies, &svc, parsed.path());
                for cookie in matching.into_iter().take(5) {
                    if should_skip_param(skips, 4, &cookie.name) {
                        continue;
                    }
                    let key = format!("COOKIE {primary} {}", cookie.name);
                    if dedup.insert(key) {
                        targets.push(ActiveTarget {
                            kind: TargetKind::Cookie,
                            method: "GET".to_owned(),
                            url: primary.clone(),
                            base_key: primary.clone(),
                            params: vec![(cookie.name.clone(), cookie.value.clone())],
                            param: cookie.name,
                        });
                    }
                }
            }
        }

        targets
    }

    fn send_probe(
        &mut self,
        target: &ActiveTarget,
        payload: &str,
    ) -> Option<(Url, HttpService, HttpMessage, HttpMessage)> {
        let mut override_headers: Vec<(String, String)> = Vec::new();
        let mut overridden_cookies: HashSet<String> = HashSet::new();
        let (final_url, body, content_type): (String, Option<String>, Option<&str>) = match &target
            .kind
        {
            TargetKind::QueryOrForm => {
                let mut updated = target.params.clone();
                for (k, v) in &mut updated {
                    if k == &target.param {
                        *v = payload.to_owned();
                    }
                }
                if target.method == "POST" {
                    let form_encoded: String = url::form_urlencoded::Serializer::new(String::new())
                        .extend_pairs(updated.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                        .finish();
                    (
                        target.url.clone(),
                        Some(form_encoded),
                        Some("application/x-www-form-urlencoded"),
                    )
                } else {
                    (
                        build_url_with_params(&target.url, &updated).ok()?,
                        None,
                        None,
                    )
                }
            }
            TargetKind::JsonField { template } => {
                let mut doc = serde_json::from_str::<Value>(template).ok()?;
                if let Some(obj) = doc.as_object_mut() {
                    obj.insert(target.param.clone(), Value::String(payload.to_owned()));
                }
                (
                    target.url.clone(),
                    Some(doc.to_string()),
                    Some("application/json"),
                )
            }
            TargetKind::PathSegment { index } => {
                let mut parsed = Url::parse(&target.url).ok()?;
                let mut segs: Vec<String> = parsed
                    .path()
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                if let Some(slot) = segs.get_mut(*index) {
                    *slot = url::form_urlencoded::byte_serialize(payload.as_bytes()).collect();
                }
                parsed.set_path(&format!("/{}", segs.join("/")));
                (parsed.into(), None, None)
            }
            TargetKind::Header => {
                override_headers.push((target.param.clone(), payload.to_owned()));
                (target.url.clone(), None, None)
            }
            TargetKind::Cookie => {
                overridden_cookies.insert(target.param.clone());
                override_headers.push(("Cookie".to_owned(), format!("{}={payload}", target.param)));
                (target.url.clone(), None, None)
            }
        };

        let parsed = Url::parse(&final_url).ok()?;
        let custom_ua = self.scan_cfg.options().user_agent.trim().to_owned();
        let timeouts = timeouts_for_secs(self.scan_cfg.options().audit_timeout_secs);
        let started = Instant::now();
        let (sent_url, service, req, resp, ip) = match send_http_with_options(
            self.config,
            &custom_ua,
            timeouts,
            &self.scope,
            &self.pacer,
            Some(self.cancelled),
            parsed,
            &target.method,
            body.as_deref(),
            content_type,
            &override_headers,
            &overridden_cookies,
            false,
        ) {
            Ok(ok) => ok,
            Err(err) => {
                if self.probe_errors_logged < 8 {
                    self.probe_errors_logged += 1;
                    self.log(format!(
                        "Active probe {} {} [{}] failed: {err}",
                        target.method, target.url, target.param
                    ));
                }
                return None;
            }
        };
        let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
        if let Some(entry) = make_entry(
            &mut self.seq,
            self.run_id,
            "Rust active scan",
            &req,
            &resp,
            sent_url.as_str(),
            &ip,
            duration_ms,
        ) {
            let _ = self.tx.send(ScanUpdate::Entries(vec![entry]));
        }
        Some((sent_url, service, req, resp))
    }

    fn capture_baseline(&mut self, target: &ActiveTarget, sqli: &SqlCatalogue) -> BaselineProfile {
        let original = target
            .params
            .iter()
            .find(|(k, _)| k == &target.param)
            .map(|(_, v)| v.as_str())
            .unwrap_or("1");
        let Some((_, _, _, resp)) = self.send_probe(target, original) else {
            return BaselineProfile::default();
        };
        let body = String::from_utf8_lossy(resp.body()).into_owned();
        let sqli_hits = find_sqli_labels(sqli, &body);
        BaselineProfile { body, sqli_hits }
    }

    fn check_reflected_xss(&mut self, target: &ActiveTarget) {
        let Some((url, service, req, resp)) = self.send_probe(target, XSS_CANARY) else {
            return;
        };
        let content_type = resp
            .header("Content-Type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !content_type.is_empty() && !content_type.contains("html") {
            return;
        }
        let body = String::from_utf8_lossy(resp.body());
        if body.contains(XSS_CANARY) {
            let mut d = Issue::builder("Cross-site scripting (reflected)");
            d.severity = Severity::High;
            d.confidence = Confidence::Firm;
            d.service = Some(service);
            d.path = path_with_query(&url);
            d.param = Some(target.param.clone());
            d.dedupe = Dedupe::Param;
            d.detail = format!(
                "Parameter `{}` echoed an unescaped HTML probe (`{XSS_CANARY}`) in the HTML response.",
                target.param
            );
            d.remediation = "Encode untrusted output according to the HTML/attribute context and deploy a strict Content-Security-Policy.".to_owned();
            d.evidence = XSS_CANARY.to_owned();
            d.cwe = 79;
            d.wasc = 8;
            d.request = Some(req);
            d.response = Some(resp);
            let mut issue = d.build();
            issue.attack = XSS_CANARY.to_owned();
            issue.set_source("Rust active scan");
            self.emit_issues(vec![issue]);
        }
    }

    fn check_sqli(
        &mut self,
        target: &ActiveTarget,
        sqli: &SqlCatalogue,
        baseline: &BaselineProfile,
        strength: &str,
    ) {
        let payloads: &[&str] = if strength.eq_ignore_ascii_case("LOW") {
            &["'"]
        } else if strength.eq_ignore_ascii_case("HIGH") || strength.eq_ignore_ascii_case("INSANE") {
            &["'", "\"", "' OR '1'='1"]
        } else {
            &["'", "\""]
        };
        for &payload in payloads {
            let Some((url, service, req, resp)) = self.send_probe(target, payload) else {
                continue;
            };
            let body = String::from_utf8_lossy(resp.body());
            for (db_title, matched) in find_sqli_matches(sqli, &body) {
                if baseline.sqli_hits.contains(&db_title) {
                    continue;
                }
                let mut d = Issue::builder("SQL injection (error-based)");
                d.severity = Severity::High;
                d.confidence = Confidence::Certain;
                d.service = Some(service);
                d.path = path_with_query(&url);
                d.param = Some(target.param.clone());
                d.dedupe = Dedupe::Param;
                d.detail = format!(
                    "Parameter `{}` triggered a {db_title} database error signature (`{matched}`) not present in the baseline response.",
                    target.param
                );
                d.remediation =
                    "Use parameterized queries / prepared statements for all SQL data inputs."
                        .to_owned();
                d.evidence = matched;
                d.cwe = 89;
                d.wasc = 19;
                d.request = Some(req);
                d.response = Some(resp);
                let mut issue = d.build();
                issue.attack = payload.to_owned();
                issue.set_source("Rust active scan");
                self.emit_issues(vec![issue]);
                return;
            }
        }
    }

    fn check_path_traversal(&mut self, target: &ActiveTarget, baseline: &BaselineProfile) {
        for (payload, marker) in [
            ("../../../../etc/passwd", "root:x:0:0:"),
            ("..\\..\\..\\..\\windows\\win.ini", "[extensions]"),
        ] {
            let Some((url, service, req, resp)) = self.send_probe(target, payload) else {
                continue;
            };
            let body = String::from_utf8_lossy(resp.body());
            if body.contains(marker) && !baseline.body.contains(marker) {
                let mut d = Issue::builder("Path traversal");
                d.severity = Severity::High;
                d.confidence = Confidence::Certain;
                d.service = Some(service);
                d.path = path_with_query(&url);
                d.param = Some(target.param.clone());
                d.dedupe = Dedupe::Param;
                d.detail = format!(
                    "Parameter `{}` returned system file marker `{marker}` for traversal payload.",
                    target.param
                );
                d.remediation = "Validate file identifiers against an allowlist and never join user input directly into filesystem paths.".to_owned();
                d.evidence = marker.to_owned();
                d.cwe = 22;
                d.wasc = 33;
                d.request = Some(req);
                d.response = Some(resp);
                let mut issue = d.build();
                issue.attack = payload.to_owned();
                issue.set_source("Rust active scan");
                self.emit_issues(vec![issue]);
                return;
            }
        }
    }

    fn check_open_redirect(&mut self, target: &ActiveTarget) {
        let Some((url, service, req, resp)) = self.send_probe(target, REDIRECT_TARGET) else {
            return;
        };
        if !(300..400).contains(&resp.status_code()) {
            return;
        }
        if let Some(location) = resp.header("Location")
            && location
                .to_ascii_lowercase()
                .contains("kibo-redirect.invalid")
        {
            let mut d = Issue::builder("Open redirection");
            d.severity = Severity::Medium;
            d.confidence = Confidence::Certain;
            d.service = Some(service);
            d.path = path_with_query(&url);
            d.param = Some(target.param.clone());
            d.dedupe = Dedupe::Param;
            d.detail = format!(
                "Parameter `{}` controlled an HTTP redirect (`Location: {location}`).",
                target.param
            );
            d.remediation = "Validate redirect destinations against relative paths or an explicit domain allowlist.".to_owned();
            d.evidence = location;
            d.cwe = 601;
            d.wasc = 38;
            d.request = Some(req);
            d.response = Some(resp);
            let mut issue = d.build();
            issue.attack = REDIRECT_TARGET.to_owned();
            issue.set_source("Rust active scan");
            self.emit_issues(vec![issue]);
        }
    }

    fn check_ssti(&mut self, target: &ActiveTarget, baseline: &BaselineProfile, strength: &str) {
        if baseline.body.contains("603729") {
            return;
        }
        let payloads: &[&str] =
            if strength.eq_ignore_ascii_case("HIGH") || strength.eq_ignore_ascii_case("INSANE") {
                &["{{777*777}}", "${777*777}"]
            } else {
                &["{{777*777}}"]
            };
        for &payload in payloads {
            let Some((url, service, req, resp)) = self.send_probe(target, payload) else {
                continue;
            };
            let body = String::from_utf8_lossy(resp.body());
            if body.contains("603729") {
                let mut d = Issue::builder("Server-side template injection");
                d.severity = Severity::High;
                d.confidence = Confidence::Firm;
                d.service = Some(service);
                d.path = path_with_query(&url);
                d.param = Some(target.param.clone());
                d.dedupe = Dedupe::Param;
                d.detail = format!(
                    "Parameter `{}` evaluated arithmetic expression `{payload}` to `603729`.",
                    target.param
                );
                d.remediation = "Do not concatenate untrusted input into server-side template strings; pass data strictly through template context variables.".to_owned();
                d.evidence = "603729".to_owned();
                d.cwe = 1336;
                d.wasc = 20;
                d.request = Some(req);
                d.response = Some(resp);
                let mut issue = d.build();
                issue.attack = payload.to_owned();
                issue.set_source("Rust active scan");
                self.emit_issues(vec![issue]);
                return;
            }
        }
    }

    fn check_crlf(&mut self, target: &ActiveTarget) {
        let probe = "kibov7x\r\nX-Kibo-Injected: 1";
        let Some((url, service, req, resp)) = self.send_probe(target, probe) else {
            return;
        };
        if resp.header("X-Kibo-Injected").is_some() {
            let mut d = Issue::builder("CRLF / HTTP response header injection");
            d.severity = Severity::High;
            d.confidence = Confidence::Certain;
            d.service = Some(service);
            d.path = path_with_query(&url);
            d.param = Some(target.param.clone());
            d.dedupe = Dedupe::Param;
            d.detail = format!(
                "Parameter `{}` injected arbitrary HTTP response header `X-Kibo-Injected`.",
                target.param
            );
            d.remediation = "Reject or strip CR/LF characters before writing untrusted input into response headers.".to_owned();
            d.evidence = "X-Kibo-Injected: 1".to_owned();
            d.cwe = 113;
            d.wasc = 25;
            d.request = Some(req);
            d.response = Some(resp);
            let mut issue = d.build();
            issue.attack = probe.to_owned();
            issue.set_source("Rust active scan");
            self.emit_issues(vec![issue]);
        }
    }

    fn check_active_cors(&mut self, raw_url: &str) {
        let Ok(parsed) = Url::parse(raw_url) else {
            return;
        };
        let custom_ua = self.scan_cfg.options().user_agent.trim().to_owned();
        let timeouts = timeouts_for_secs(self.scan_cfg.options().audit_timeout_secs);
        let evil_origin = "https://evil.opensuite.invalid";
        let headers = vec![("Origin".to_owned(), evil_origin.to_owned())];
        let Ok((url, service, req, resp, _)) = send_http_with_options(
            self.config,
            &custom_ua,
            timeouts,
            &self.scope,
            &self.pacer,
            Some(self.cancelled),
            parsed,
            "GET",
            None,
            None,
            &headers,
            &HashSet::new(),
            false,
        ) else {
            return;
        };
        let acao = resp
            .header("Access-Control-Allow-Origin")
            .unwrap_or_default();
        if acao.eq_ignore_ascii_case(evil_origin) {
            let creds = resp
                .header("Access-Control-Allow-Credentials")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
            let mut d =
                Issue::builder("Cross-origin resource sharing (arbitrary origin reflected)");
            d.severity = if creds {
                Severity::High
            } else {
                Severity::Medium
            };
            d.confidence = Confidence::Certain;
            d.service = Some(service);
            d.path = path_with_query(&url);
            d.dedupe = Dedupe::Site;
            d.detail = if creds {
                format!(
                    "Endpoint reflected untrusted `Origin: {evil_origin}` with `Access-Control-Allow-Credentials: true`."
                )
            } else {
                format!(
                    "Endpoint reflected untrusted `Origin: {evil_origin}` in `Access-Control-Allow-Origin`."
                )
            };
            d.remediation = "Validate `Origin` against a strict allowlist of trusted origins rather than echoing arbitrary values.".to_owned();
            d.evidence = acao;
            d.cwe = 942;
            d.wasc = 14;
            d.request = Some(req);
            d.response = Some(resp);
            let mut issue = d.build();
            issue.attack = format!("Origin: {evil_origin}");
            issue.set_source("Rust active scan");
            self.emit_issues(vec![issue]);
        }
    }
}

fn should_skip_param(skips: &[Skip], kind_id: i32, name: &str) -> bool {
    for skip in skips {
        let tid = skip.type_id();
        if tid != -1 && tid != kind_id {
            continue;
        }
        let expr = skip.expression.trim();
        if expr.is_empty() {
            continue;
        }
        if skip.match_type.trim() == "Matches regex" {
            let full = format!("(?i)^(?:{expr})$");
            let fallback = format!("(?i){expr}");
            if Regex::new(&full).is_ok_and(|re| re.is_match(name))
                || Regex::new(&fallback).is_ok_and(|re| re.is_match(name))
            {
                return true;
            }
        } else if name.eq_ignore_ascii_case(expr) {
            return true;
        }
    }
    false
}

#[derive(Clone)]
enum TargetKind {
    QueryOrForm,
    JsonField { template: String },
    PathSegment { index: usize },
    Header,
    Cookie,
}

#[derive(Clone)]
struct ActiveTarget {
    kind: TargetKind,
    method: String,
    url: String,
    base_key: String,
    params: Vec<(String, String)>,
    param: String,
}

#[derive(Clone, Default)]
struct BaselineProfile {
    body: String,
    sqli_hits: HashSet<String>,
}

fn emit_done(
    tx: &Sender<ScanUpdate>,
    phase: ScanPhase,
    percent: u8,
    urls_found: usize,
    issues_found: usize,
    message: String,
) {
    let _ = tx.send(ScanUpdate::Log(message.clone()));
    let _ = tx.send(ScanUpdate::Progress(ScanProgress {
        phase,
        percent,
        urls_found,
        issues_found,
        message,
    }));
    let _ = tx.send(ScanUpdate::Done(phase));
}

fn origin_of(url: &Url) -> String {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let port = url.port_or_known_default().unwrap_or(80);
    let default = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
    if default {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

fn canonical_url(url: &Url) -> String {
    let mut copy = url.clone();
    copy.set_fragment(None);
    copy.into()
}

fn path_with_query(url: &Url) -> String {
    match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    }
}

fn service_from_url(url: &Url) -> Option<HttpService> {
    let host = url.host_str()?;
    let secure = url.scheme().eq_ignore_ascii_case("https");
    let port = url
        .port_or_known_default()
        .unwrap_or(if secure { 443 } else { 80 });
    Some(HttpService::new(host, port, secure))
}

#[cfg(test)]
fn build_request(method: &str, url: &Url, form_body: Option<&str>) -> HttpMessage {
    build_request_with_opts(method, url, form_body, None, USER_AGENT)
}

fn build_request_with_opts(
    method: &str,
    url: &Url,
    form_body: Option<&str>,
    content_type: Option<&str>,
    user_agent: &str,
) -> HttpMessage {
    let host = url.host_str().unwrap_or_default();
    let secure = url.scheme().eq_ignore_ascii_case("https");
    let port = url
        .port_or_known_default()
        .unwrap_or(if secure { 443 } else { 80 });
    let default = (secure && port == 443) || (!secure && port == 80);
    let host_hdr = if default {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let ua = if user_agent.trim().is_empty() {
        USER_AGENT
    } else {
        user_agent.trim()
    };
    let target = path_with_query(url);
    let mut raw = format!(
        "{method} {target} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {ua}\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nConnection: close\r\n"
    );
    if let Some(body) = form_body {
        let ctype = content_type.unwrap_or("application/x-www-form-urlencoded");
        raw.push_str(&format!(
            "Content-Type: {ctype}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
    } else {
        raw.push_str("\r\n");
    }
    HttpMessage::new(raw.into_bytes())
}

fn build_url_with_params(base_raw: &str, params: &[(String, String)]) -> Result<String, String> {
    let mut url = Url::parse(base_raw).map_err(|e| e.to_string())?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.clear();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
    }
    Ok(url.into())
}

#[allow(clippy::too_many_arguments)]
fn make_entry(
    seq: &mut u64,
    run_id: u64,
    tool: &str,
    req: &HttpMessage,
    resp: &HttpMessage,
    url_str: &str,
    ip: &str,
    duration_ms: f64,
) -> Option<Entry> {
    let url = Url::parse(url_str).ok()?;
    *seq = seq.saturating_add(1);
    let server_ip = ip.parse().ok();
    Some(Entry {
        transaction_id: Some(format!("rust-scan:{run_id}:{}", *seq)),
        tool: Some(tool.to_owned()),
        http_encoding: [PayloadEncoding::Utf8, PayloadEncoding::Utf8],
        original_http_encoding: None,
        response_bytes: Some(resp.raw().len()),
        server_ip,
        listener_port: None,
        edited: None,
        time: chrono::Local::now().to_rfc3339(),
        duration_ms: Some(duration_ms),
        method: req.method(),
        url,
        status: resp.status_code(),
        request: req.raw_utf8_lossy(),
        response: resp.raw_utf8_lossy(),
        original_request: None,
        original_response: None,
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    })
}

const PROMOTION_THRESHOLD: usize = 10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredForm {
    pub action_url: String,
    pub method: String,
    pub params: Vec<(String, String)>,
}

#[derive(Default)]
pub struct ExtractedDocument {
    pub urls: Vec<String>,
    pub forms: Vec<DiscoveredForm>,
}

/// Adaptive per-host trie collapsing high-cardinality URL path positions into `{param}`
/// (matching Katana's `pkg/utils/pathtrie.go` and `pkg/utils/urlfingerprint.go`).
#[derive(Default)]
pub struct PathTrie {
    hosts: HashMap<String, TrieNode>,
    seen_fingerprints: HashSet<String>,
}

#[derive(Default)]
struct TrieNode {
    children: HashMap<String, TrieNode>,
    param_child: Option<Box<TrieNode>>,
    promoted: bool,
}

impl PathTrie {
    /// Tracks structural novelty of `raw_url` and returns `true` if this URL's
    /// structural shape has not exceeded `PROMOTION_THRESHOLD` repetitions.
    pub fn accept(&mut self, raw_url: &str) -> bool {
        let fp = self.fingerprint_url(raw_url);
        self.seen_fingerprints.insert(fp)
    }

    pub fn fingerprint_url(&mut self, raw_url: &str) -> String {
        let Ok(url) = Url::parse(raw_url) else {
            return raw_url.to_owned();
        };
        let path = url.path();
        let trimmed = path.trim_matches('/');
        let fp_path = if trimmed.is_empty() {
            "/".to_owned()
        } else {
            let mut segments: Vec<String> = trimmed
                .split('/')
                .map(|seg| normalize_segment(seg).map_or_else(|| seg.to_owned(), str::to_owned))
                .collect();
            let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
            let root = self.hosts.entry(host).or_default();
            segments = root.walk_and_promote(&segments);
            let mut joined = format!("/{}", segments.join("/"));
            if path.ends_with('/') {
                joined.push('/');
            }
            joined
        };

        let scheme = url.scheme();
        let host = url.host_str().unwrap_or_default();
        let port_part = url
            .port()
            .filter(|&p| !((scheme == "https" && p == 443) || (scheme == "http" && p == 80)))
            .map_or_else(String::new, |p| format!(":{p}"));
        let mut keys: Vec<String> = url
            .query_pairs()
            .map(|(k, _)| k.into_owned())
            .filter(|k| !k.is_empty())
            .collect();
        keys.sort();
        keys.dedup();
        if keys.is_empty() {
            format!("{scheme}://{host}{port_part}{fp_path}")
        } else {
            format!("{scheme}://{host}{port_part}{fp_path}?{}", keys.join("&"))
        }
    }
}

impl TrieNode {
    fn walk_and_promote(&mut self, segments: &[String]) -> Vec<String> {
        let mut out = Vec::with_capacity(segments.len());
        let mut cur = self;
        for seg in segments {
            if cur.promoted {
                out.push("{param}".to_owned());
                cur = cur
                    .param_child
                    .get_or_insert_with(|| Box::new(TrieNode::default()));
                continue;
            }
            if !cur.children.contains_key(seg) {
                if cur.children.len() >= PROMOTION_THRESHOLD {
                    cur.promoted = true;
                    cur.children.clear();
                    out.push("{param}".to_owned());
                    cur = cur
                        .param_child
                        .get_or_insert_with(|| Box::new(TrieNode::default()));
                    continue;
                }
                cur.children.insert(seg.clone(), TrieNode::default());
            }
            out.push(seg.clone());
            cur = cur.children.get_mut(seg).expect("inserted child");
        }
        out
    }
}

fn normalize_segment(seg: &str) -> Option<&'static str> {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let list = PATTERNS.get_or_init(|| {
        [
            (
                r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
                "{uuid}",
            ),
            (r"^[0-9a-fA-F]{64}$", "{sha256}"),
            (r"^[0-9a-fA-F]{40}$", "{sha1}"),
            (r"^[0-9a-fA-F]{32}$", "{md5}"),
            (r"^[0-9a-fA-F]{24}$", "{oid}"),
            (r"^\d{4}-\d{2}-\d{2}$", "{date}"),
            (r"^\d{10}(\d{3})?$", "{ts}"),
            (r"^\d+$", "{num}"),
        ]
        .into_iter()
        .filter_map(|(pat, lbl)| Regex::new(pat).ok().map(|re| (re, lbl)))
        .collect()
    });
    for (re, label) in list {
        if (*label != "{sha256}" && *label != "{sha1}" && *label != "{md5}" && *label != "{oid}")
            || seg.bytes().any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'))
        {
            if re.is_match(seg) {
                return Some(label);
            }
        }
    }
    None
}

pub use super::checks::crawler::is_destructive_logout_url;

/// Extracts URLs and smartly filled HTML forms using Katana's header, HTML,
/// lazy-attr, srcset, CSS, inline event-handler, comment (`hidden_links`), and JS endpoint rules.
pub fn extract_from_response(
    page_url: &str,
    resp: &HttpMessage,
    body_text: &str,
) -> ExtractedDocument {
    extract_from_response_with_options(page_url, resp, body_text, true)
}

pub fn extract_from_response_with_options(
    page_url: &str,
    resp: &HttpMessage,
    body_text: &str,
    extract_comments: bool,
) -> ExtractedDocument {
    let mut doc = ExtractedDocument::default();
    let Ok(page_parsed) = Url::parse(page_url) else {
        return doc;
    };
    let mut seen = HashSet::new();
    let mut push_url = |base: &Url, candidate: &str| {
        if let Some(resolved) = link_finder::resolve_url(base, candidate)
            && seen.insert(resolved.clone())
        {
            doc.urls.push(resolved);
        }
    };

    // 1. Response headers (Content-Location, Link, Refresh).
    if let Some(loc) = resp.header("Content-Location") {
        push_url(&page_parsed, &loc);
    }
    for link_hdr in resp.headers("Link") {
        for part in link_hdr.split(',') {
            if let Some(rest) = part.trim().strip_prefix('<')
                && let Some((href, _)) = rest.split_once('>')
            {
                push_url(&page_parsed, href.trim());
            }
        }
    }
    if let Some(refresh) = resp.header("Refresh")
        && let Some(target) = parse_meta_refresh(&refresh)
    {
        push_url(&page_parsed, target);
    }

    if body_text.is_empty() {
        return doc;
    }

    let ctype = resp
        .header("Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_script_or_style = page_parsed.path().to_ascii_lowercase().ends_with(".js")
        || page_parsed.path().to_ascii_lowercase().ends_with(".css")
        || ctype.contains("javascript")
        || ctype.contains("text/css");

    if is_script_or_style {
        extract_css_and_js(&page_parsed, body_text, &mut push_url);
        return doc;
    }

    // 2. HTML document parsing + `<base href>` resolution (`reference/katana/pkg/engine/parser/parser.go`).
    let html = Html::parse_document(body_text);
    let base_url = find_document_base(&page_parsed, &html).unwrap_or(page_parsed);

    for found in link_finder::links(base_url.as_str(), body_text) {
        push_url(&base_url, &found);
    }

    // Tag & lazy attributes (`parser_html_extra.go`, `parser.go`).
    let attr_groups: &[(&str, &[&str])] = &[
        ("object[data]", &["data"]),
        (
            "img, source, iframe, video, audio, track, input, bgsound",
            &[
                "src",
                "data-src",
                "data-original",
                "data-lazy-src",
                "data-lazy",
                "data-url",
            ],
        ),
        (
            "a, area, link",
            &["href", "data-href", "data-url", "hx-get", "hx-post"],
        ),
        (
            "[hx-get], [hx-post], [hx-put], [hx-delete]",
            &["hx-get", "hx-post", "hx-put", "hx-delete"],
        ),
        ("q[cite], ins[cite], del[cite], blockquote[cite]", &["cite"]),
        ("button[formaction], input[formaction]", &["formaction"]),
        ("use, feImage, feimage", &["href", "xlink:href"]),
    ];
    for &(sel_str, attrs) in attr_groups {
        if let Ok(sel) = Selector::parse(sel_str) {
            for el in html.select(&sel) {
                for &attr in attrs {
                    if let Some(raw) = el.value().attr(attr) {
                        let val = raw.trim();
                        if looks_like_url_value(val) {
                            push_url(&base_url, val);
                        }
                    }
                }
                for srcset_attr in ["srcset", "data-srcset", "data-lazy-srcset"] {
                    if let Some(raw) = el.value().attr(srcset_attr) {
                        for candidate in parse_srcset(raw) {
                            push_url(&base_url, &candidate);
                        }
                    }
                }
            }
        }
    }

    // `<meta http-equiv="refresh" content="0;url=...">`
    if let Ok(meta_sel) = Selector::parse("meta[content]") {
        for el in html.select(&meta_sel) {
            if let Some(eq) = el.value().attr("http-equiv")
                && eq.eq_ignore_ascii_case("refresh")
                && let Some(content) = el.value().attr("content")
                && let Some(target) = parse_meta_refresh(content)
            {
                push_url(&base_url, target);
            }
        }
    }

    // HTML comments (`Options::hidden_links`).
    if extract_comments {
        extract_comment_urls(&base_url, body_text, &mut push_url);
    }

    // Inline `<style>`, `style="..."`, `<script>` & inline event handlers (`onclick`, etc.).
    extract_css_and_js(&base_url, body_text, &mut push_url);

    // 3. Forms + Katana smart semantic autofill (`pkg/utils/formfill.go`).
    extract_smart_forms(&base_url, &html, &mut doc.forms);

    doc
}

fn extract_comment_urls(base: &Url, body: &str, mut push_url: impl FnMut(&Url, &str)) {
    static RE: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (comment_re, url_re) = RE.get_or_init(|| {
        (
            Regex::new(r"(?s)<!--(.*?)-->").expect("valid static regex literal"),
            Regex::new(
                r#"((?:https?://[^\s"'<>]+)|(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{2,}))"#,
            )
            .expect("valid static regex literal"),
        )
    });
    for caps in comment_re.captures_iter(body) {
        if let Some(comment) = caps.get(1) {
            for m in url_re.find_iter(comment.as_str()) {
                let candidate = m.as_str().trim_end_matches(['.', ',', ';', ')']);
                if candidate.len() > 1 && !candidate.starts_with("//") {
                    push_url(base, candidate);
                }
            }
        }
    }
}

fn extract_wsdl_endpoints(base_raw: &str, xml: &str) -> Vec<(String, Vec<(String, String)>)> {
    static WSDL_RE: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (loc_re, op_re) = WSDL_RE.get_or_init(|| {
        (
            Regex::new(r#"(?i)location\s*=\s*["']([^"']+)["']"#)
                .expect("valid static regex literal"),
            Regex::new(r#"(?i)<(?:wsdl:)?operation\b[^>]*\bname\s*=\s*["']([^"']+)["']"#)
                .expect("valid static regex literal"),
        )
    });
    let Ok(base) = Url::parse(base_raw) else {
        return Vec::new();
    };
    let mut service_urls: Vec<String> = loc_re
        .captures_iter(xml)
        .filter_map(|c| c.get(1))
        .filter_map(|m| base.join(m.as_str().trim()).ok().map(String::from))
        .collect();
    if service_urls.is_empty() {
        let mut fallback = base;
        fallback.set_query(None);
        service_urls.push(fallback.into());
    }
    let ops: Vec<String> = op_re
        .captures_iter(xml)
        .filter_map(|c| c.get(1).map(|m| m.as_str().trim().to_owned()))
        .filter(|s| !s.is_empty())
        .take(20)
        .collect();
    let mut out = Vec::new();
    for url in service_urls {
        if ops.is_empty() {
            out.push((url, vec![("body".to_owned(), "opensuite".to_owned())]));
        } else {
            for op in &ops {
                out.push((url.clone(), vec![(op.clone(), "opensuite".to_owned())]));
            }
        }
    }
    out
}

fn find_document_base(request_url: &Url, html: &Html) -> Option<Url> {
    let sel = Selector::parse("base[href]").ok()?;
    let el = html.select(&sel).find(|node| {
        !node
            .ancestors()
            .filter_map(ElementRef::wrap)
            .any(|anc| anc.value().name().eq_ignore_ascii_case("template"))
    })?;
    let href = el.value().attr("href")?.trim();
    let resolved = link_finder::resolve_url(request_url, href)?;
    Url::parse(&resolved).ok()
}

fn looks_like_url_value(value: &str) -> bool {
    if value.is_empty()
        || value.starts_with('#')
        || value.to_ascii_lowercase().starts_with("data:")
        || value.to_ascii_lowercase().starts_with("javascript:")
        || value.parse::<f64>().is_ok()
    {
        return false;
    }
    value.contains(['/', '.', ':', '?'])
}

/// Port of Katana's `ParseSRCSetTag` (`pkg/utils/srcset.go`).
pub fn parse_srcset(value: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let mut rest = value.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(rest.len());
        let mut candidate = &rest[..end];
        rest = &rest[end..];
        if candidate.ends_with(',') {
            candidate = candidate.trim_end_matches(',');
        } else {
            let mut depth = 0usize;
            let mut next_start = rest.len();
            for (idx, ch) in rest.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => depth = depth.saturating_sub(1),
                    ',' if depth == 0 => {
                        next_start = idx + 1;
                        break;
                    }
                    _ => {}
                }
            }
            rest = &rest[next_start..];
        }
        if !candidate.is_empty() && !candidate.to_ascii_lowercase().starts_with("data:") {
            urls.push(candidate.to_owned());
        }
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
    }
    urls
}

fn parse_meta_refresh(content: &str) -> Option<&str> {
    let lower = content.to_ascii_lowercase();
    let idx = lower.find("url=")?;
    let raw = content[idx + 4..].trim();
    Some(raw.trim_matches(['"', '\'']))
}

fn extract_css_and_js(base: &Url, body: &str, mut push_url: impl FnMut(&Url, &str)) {
    static PATS: OnceLock<(Regex, Regex, Regex, Regex)> = OnceLock::new();
    let (css_url, css_import, js_nav, js_endpoint) = PATS.get_or_init(|| {
        (
            Regex::new(r#"(?i)url\(\s*["']?([^)"'\s]+)["']?\s*\)"#).expect("valid static regex literal"),
            Regex::new(r#"(?i)@import\s+["']([^"']+)["']"#).expect("valid static regex literal"),
            Regex::new(
                r#"(?:location(?:\.href)?\s*=|location\.(?:assign|replace)\s*\(|window\.open\s*\()\s*["']([^"']+)["']"#,
            )
            .expect("valid static regex literal"),
            Regex::new(
                r#"["']((?:https?://[^"'\s<>]+)|(?:/(?:api|v[0-9]+|rest|graphql|admin|auth|user|users|account|search|login|dashboard|products|orders|items)[^"'\s<>]{0,160}))["']"#,
            )
            .expect("valid static regex literal"),
        )
    });

    for caps in css_url.captures_iter(body) {
        if let Some(m) = caps.get(1) {
            push_url(base, m.as_str());
        }
    }
    for caps in css_import.captures_iter(body) {
        if let Some(m) = caps.get(1) {
            push_url(base, m.as_str());
        }
    }
    for caps in js_nav.captures_iter(body) {
        if let Some(m) = caps.get(1) {
            push_url(base, m.as_str());
        }
    }
    for caps in js_endpoint.captures_iter(body) {
        if let Some(m) = caps.get(1) {
            let val = m.as_str();
            if val.len() > 1 && !val.starts_with("//") {
                push_url(base, val);
            }
        }
    }
}

fn extract_smart_forms(base: &Url, html: &Html, out: &mut Vec<DiscoveredForm>) {
    let Ok(form_sel) = Selector::parse("form") else {
        return;
    };
    let Ok(field_sel) = Selector::parse("input[name], textarea[name], select[name]") else {
        return;
    };
    for form in html.select(&form_sel) {
        let action = form.value().attr("action").unwrap_or("");
        let action_url = if action.trim().is_empty() {
            let mut clean = base.clone();
            clean.set_fragment(None);
            clean.into()
        } else if let Some(resolved) = link_finder::resolve_url(base, action) {
            resolved
        } else {
            continue;
        };
        if is_destructive_logout_url(&action_url) {
            continue;
        }
        let method = if form
            .value()
            .attr("method")
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("POST"))
        {
            "POST"
        } else {
            "GET"
        }
        .to_owned();
        let mut params = Vec::new();
        for el in form.select(&field_sel) {
            let Some(name) = el
                .value()
                .attr("name")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let ftype = el.value().attr("type").unwrap_or("").to_ascii_lowercase();
            let value = el
                .value()
                .attr("value")
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| smart_default_field_value(name, &ftype));
            params.push((name.to_owned(), value));
        }
        if !params.is_empty() {
            out.push(DiscoveredForm {
                action_url,
                method,
                params,
            });
        }
    }
}

fn smart_default_field_value(name: &str, ftype: &str) -> String {
    let n = name.to_ascii_lowercase();
    if ftype == "email" || n.contains("email") {
        "crawler@example.org".to_owned()
    } else if ftype == "password" || n.contains("pass") {
        "OpenSuitePass1!".to_owned()
    } else if ftype == "tel" || n.contains("phone") || n.contains("mobile") {
        "2124567890".to_owned()
    } else if ftype == "url" || n.contains("url") || n.contains("website") || n.contains("redirect")
    {
        "https://example.org/".to_owned()
    } else if ftype == "number" || ftype == "range" || n == "id" || n.ends_with("_id") {
        "1".to_owned()
    } else if ftype == "checkbox" || ftype == "radio" {
        "on".to_owned()
    } else {
        "opensuite".to_owned()
    }
}

trait HttpMessageExt {
    fn raw_utf8_lossy(&self) -> String;
}

impl HttpMessageExt for HttpMessage {
    fn raw_utf8_lossy(&self) -> String {
        String::from_utf8_lossy(self.raw()).into_owned()
    }
}

fn find_sqli_labels(sqli: &SqlCatalogue, body: &str) -> HashSet<String> {
    let mut hits = HashSet::new();
    for db in sqli.databases() {
        if db.signatures.iter().any(|sig| sig.pattern.is_match(body)) {
            hits.insert(db.title.clone());
        }
    }
    hits
}

fn find_sqli_matches(sqli: &SqlCatalogue, body: &str) -> Vec<(String, String)> {
    let mut matches = Vec::new();
    for db in sqli.databases() {
        for sig in &db.signatures {
            if let Some(m) = sig.pattern.find(body) {
                matches.push((db.title.clone(), m.as_str().to_owned()));
                break;
            }
        }
    }
    matches
}

fn is_path_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "file", "path", "page", "doc", "template", "dir", "view", "include",
    ]
    .iter()
    .any(|k| lower.contains(k))
}

fn is_redirect_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "next", "url", "redirect", "return", "goto", "target", "dest", "continue",
    ]
    .iter()
    .any(|k| lower.contains(k))
}

fn passive_classification(review: HeaderReview) -> (Severity, i32, i32) {
    match review {
        HeaderReview::ContentSecurityPolicy => (Severity::Low, 693, 15),
        HeaderReview::NoSniff => (Severity::Low, 16, 15),
        HeaderReview::StrictTransportSecurity => (Severity::Low, 319, 4),
        HeaderReview::FramingPolicy => (Severity::Low, 1021, 15),
        HeaderReview::CookieSameSite => (Severity::Low, 1275, 13),
        HeaderReview::CookieSecure => (Severity::Low, 614, 13),
        HeaderReview::CookieHttpOnly => (Severity::Low, 1004, 13),
        HeaderReview::SharedCacheWithCookie => (Severity::Low, 525, 13),
    }
}

fn wait_for_pacing(delay_ms: u64, cancelled: Option<&AtomicBool>) -> bool {
    let mut remaining = delay_ms;
    while remaining > 0 {
        if cancelled.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return false;
        }
        let step = remaining.min(50);
        thread::sleep(Duration::from_millis(step));
        remaining = remaining.saturating_sub(step);
    }
    !cancelled.is_some_and(|flag| flag.load(Ordering::Acquire))
}

fn matching_cookies(jar: &CookieJar, service: &HttpService, path: &str) -> Vec<Cookie> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64;
    jar.all()
        .into_iter()
        .filter(|cookie| cookie.matches_at(service, path, now))
        .collect()
}

/// Sends an HTTP request with proxy-captured & live-rotated `CookieJar` cookies,
/// Per-header/per-cookie overrides, configured timeouts,
/// custom `User-Agent`, and adaptive 429/503 `PoolPacer` throttling.
#[allow(clippy::too_many_arguments)]
fn send_http_with_options(
    config: &LiveScanConfig,
    user_agent: &str,
    (connect_timeout, read_timeout): (Duration, Duration),
    scope: &ScopeMatcher,
    pacer: &PoolPacer,
    cancelled: Option<&AtomicBool>,
    mut url: Url,
    method: &str,
    mut form_body: Option<&str>,
    content_type: Option<&str>,
    override_headers: &[(String, String)],
    overridden_cookies: &HashSet<String>,
    follow_redirects: bool,
) -> Result<(Url, HttpService, HttpMessage, HttpMessage, String), String> {
    let mut cur_method = method.to_owned();
    for hop in 0..=4 {
        let wait_ms = pacer.next_delay_ms();
        if !wait_for_pacing(wait_ms, cancelled) {
            return Err("Scan cancelled".to_owned());
        }
        let service =
            service_from_url(&url).ok_or_else(|| format!("Invalid target host: {url}"))?;
        let mut req =
            build_request_with_opts(&cur_method, &url, form_body, content_type, user_agent);
        for (hname, hval) in &config.extra_headers {
            req.set_header(hname, hval);
        }
        for (hname, hval) in override_headers {
            req.set_header(hname, hval);
        }
        let existing = req.header("Cookie");
        if overridden_cookies.is_empty() {
            if let Some(cookie_hdr) =
                config
                    .seed_cookies
                    .header_for(&service, Some(&req), existing.as_deref())
            {
                req.set_header("Cookie", &cookie_hdr);
            }
        } else {
            // Preserve non-mutated session cookies while letting the
            // active probe's mutated cookie value reach the target un-clobbered.
            let mut merged = matching_cookies(&config.seed_cookies, &service, url.path())
                .into_iter()
                .filter(|c| !overridden_cookies.contains(&c.name))
                .map(|c| format!("{}={}", c.name, c.value))
                .collect::<Vec<_>>();
            if let Some(ov) = existing {
                for part in ov.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                    merged.push(part.to_owned());
                }
            }
            if !merged.is_empty() {
                req.set_header("Cookie", &merged.join("; "));
            }
        }
        let (mut resp, ip, _) =
            send_http1_tcp(&service, &req, connect_timeout, read_timeout, None)?;
        pacer.record_status(resp.status_code());
        config.seed_cookies.update_from(&service, &resp);
        let _ = unpack(&mut resp, MAX_UNPACK_BYTES);

        if follow_redirects
            && hop < 4
            && matches!(resp.status_code(), 301 | 302 | 303 | 307 | 308)
            && let Some(loc) = resp.header("Location")
            && let Ok(next_url) = url.join(loc.trim())
            && scope.allows(next_url.as_str())
            && !is_destructive_logout_url(next_url.as_str())
        {
            if matches!(resp.status_code(), 301 | 302 | 303)
                && !cur_method.eq_ignore_ascii_case("HEAD")
            {
                cur_method = "GET".to_owned();
                form_body = None;
            }
            url = next_url;
            continue;
        }
        return Ok((url, service, req, resp, ip));
    }
    Err("Too many redirects".to_owned())
}

#[allow(clippy::too_many_arguments)]
fn fetch_crawl_exchange_with_opts(
    run_id: u64,
    seq: &AtomicU64,
    config: &LiveScanConfig,
    user_agent: &str,
    timeouts: (Duration, Duration),
    scope: &ScopeMatcher,
    pacer: &PoolPacer,
    cancelled: &AtomicBool,
    url_str: &str,
    tool: &str,
    tx: &Sender<ScanUpdate>,
) -> Option<(Url, HttpService, HttpMessage, HttpMessage, String)> {
    let parsed = Url::parse(url_str).ok()?;
    let started = Instant::now();
    let (final_url, service, req, resp, ip) = match send_http_with_options(
        config,
        user_agent,
        timeouts,
        scope,
        pacer,
        Some(cancelled),
        parsed,
        "GET",
        None,
        None,
        &[],
        &HashSet::new(),
        true,
    ) {
        Ok(ok) => ok,
        Err(err) => {
            let _ = tx.send(ScanUpdate::Log(format!("GET {url_str} failed: {err}")));
            return None;
        }
    };
    let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    let mut seq_val = seq.fetch_add(1, Ordering::Relaxed);
    let entry = make_entry(
        &mut seq_val,
        run_id,
        tool,
        &req,
        &resp,
        final_url.as_str(),
        &ip,
        duration_ms,
    );
    if let Some(entry) = entry {
        let _ = tx.send(ScanUpdate::Entries(vec![entry]));
    }
    let body_text = String::from_utf8_lossy(resp.body()).into_owned();
    Some((final_url, service, req, resp, body_text))
}

fn passive_issues_for(
    url: &Url,
    service: &HttpService,
    req: &HttpMessage,
    resp: &HttpMessage,
    resp_text: &str,
) -> Vec<Issue> {
    let https = url.scheme().eq_ignore_ascii_case("https");
    let path = path_with_query(url);
    let mut out = Vec::new();
    if let Some(reviews) = review_captured_response(https, &req.method(), resp_text) {
        for r in reviews {
            let (severity, cwe, wasc) = passive_classification(r);
            let mut d = Issue::builder(format!("Passive: {}", r.header()));
            d.severity = severity;
            d.confidence = Confidence::Firm;
            d.service = Some(service.clone());
            d.path = path.clone();
            d.detail = r.evidence().to_owned();
            d.remediation = r.recommendation().to_owned();
            d.evidence = r.evidence().to_owned();
            d.cwe = cwe;
            d.wasc = wasc;
            d.request = Some(req.clone());
            d.response = Some(resp.clone());
            let mut issue = d.build();
            issue.set_source("Rust passive audit");
            out.push(issue);
        }
    }

    let push_passive = |out: &mut Vec<Issue>,
                        title: &str,
                        severity: Severity,
                        confidence: Confidence,
                        cwe: i32,
                        wasc: i32,
                        detail: String,
                        evidence: String,
                        remediation: &str| {
        let mut d = Issue::builder(title);
        d.severity = severity;
        d.confidence = confidence;
        d.service = Some(service.clone());
        d.path = path.clone();
        d.dedupe = Dedupe::Site;
        d.detail = detail;
        d.evidence = evidence;
        d.remediation = remediation.to_owned();
        d.cwe = cwe;
        d.wasc = wasc;
        d.request = Some(req.clone());
        d.response = Some(resp.clone());
        let mut issue = d.build();
        issue.set_source("Rust passive audit");
        out.push(issue);
    };

    // 1. Overly permissive CORS (`Access-Control-Allow-Origin: *` + `Allow-Credentials: true`).
    if let Some(acao) = resp.header("Access-Control-Allow-Origin")
        && acao.trim() == "*"
    {
        let creds = resp
            .header("Access-Control-Allow-Credentials")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        if creds {
            push_passive(
                &mut out,
                "Passive: Permissive CORS with credentials",
                Severity::Medium,
                Confidence::Certain,
                942,
                14,
                "Response combines `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`.".to_owned(),
                "Access-Control-Allow-Origin: *".to_owned(),
                "Specify an explicit origin allowlist when credentials are enabled.",
            );
        }
    }

    // 2. Technology banner disclosure (`Server` / `X-Powered-By` with version digits).
    for hdr in ["Server", "X-Powered-By"] {
        if let Some(val) = resp.header(hdr)
            && val.contains('/')
            && val.bytes().any(|b| b.is_ascii_digit())
        {
            push_passive(
                &mut out,
                "Passive: Server technology version banner disclosure",
                Severity::Information,
                Confidence::Certain,
                200,
                13,
                format!("HTTP response header `{hdr}: {val}` discloses software version details."),
                format!("{hdr}: {val}"),
                "Strip detailed version numbers from `Server` and `X-Powered-By` headers.",
            );
            break;
        }
    }

    let body = String::from_utf8_lossy(resp.body());
    let body_lower = body.to_ascii_lowercase();
    // 3. Directory listing detection.
    if body_lower.contains("<title>index of /")
        || body_lower.contains("<h1>directory listing for /")
    {
        push_passive(
            &mut out,
            "Passive: Directory listing enabled",
            Severity::Medium,
            Confidence::Firm,
            548,
            16,
            "Server returned an automated directory index listing files and subdirectories."
                .to_owned(),
            "Index of /".to_owned(),
            "Disable directory auto-indexing on the web server.",
        );
    }

    // 4. Insecure HTTP form target on HTTPS page.
    if https
        && let Some(form_action) = body_lower
            .find("action=\"http://")
            .or_else(|| body_lower.find("action='http://"))
    {
        let snippet = &body[form_action..body.len().min(form_action + 64)];
        push_passive(
            &mut out,
            "Passive: Insecure form submission over HTTP from HTTPS page",
            Severity::Medium,
            Confidence::Firm,
            319,
            15,
            "An HTTPS page contains an HTML form whose `action` points to an unencrypted `http://` URL.".to_owned(),
            snippet.to_owned(),
            "Submit sensitive forms exclusively over HTTPS endpoints.",
        );
    }

    // 5. HTML body reviews: mixed content, password transport/autocomplete,
    //    missing SRI, exposed source maps, email leakage.
    let page_host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    for finding in super::checks::body_audit::audit_body(https, &page_host, &body) {
        push_passive(
            &mut out,
            &format!("Passive: {}", finding.title),
            finding.severity,
            finding.confidence,
            finding.cwe,
            15,
            finding.detail,
            finding.evidence,
            finding.remediation,
        );
    }

    out
}

pub use super::checks::secrets::{SecretMatch, find_secrets_in_text, should_scan_for_secrets};

/// Fingerprints technologies from a crawled response, stores each new one in
/// `known`, and emits one Information issue per newly discovered technology.
fn technology_issues(
    url: &Url,
    service: &HttpService,
    req: &HttpMessage,
    resp: &HttpMessage,
    body: &str,
    known: &mut BTreeMap<String, super::checks::fingerprint::Technology>,
) -> Vec<Issue> {
    let mut out = Vec::new();
    for tech in super::checks::fingerprint::detect_technologies(resp, body) {
        let key = tech.name.to_ascii_lowercase();
        if known.contains_key(&key) {
            continue;
        }
        known.insert(key, tech.clone());
        let path = path_with_query(url);
        let mut d = Issue::builder(format!("Technology detected: {}", tech.name));
        d.severity = Severity::Information;
        d.confidence = Confidence::Certain;
        d.service = Some(service.clone());
        d.path = path.clone();
        d.dedupe = Dedupe::Site;
        d.detail = format!(
            "Fingerprint classified this target as {} based on {} at {}.",
            tech.name, tech.category, path
        );
        d.remediation = "Keep framework and library versions patched and limit version disclosure to reduce targeted-attack surface.".to_owned();
        d.evidence = tech.evidence.clone();
        d.cwe = 200;
        d.wasc = 13;
        d.request = Some(req.clone());
        d.response = Some(resp.clone());
        let mut issue = d.build();
        issue.set_source("Rust fingerprinter");
        out.push(issue);
    }
    out
}

fn scan_secrets_for_response(
    url: &Url,
    service: &HttpService,
    req: &HttpMessage,
    resp: &HttpMessage,
    body_text: &str,
) -> Vec<Issue> {
    if body_text.is_empty() || !should_scan_for_secrets(url, resp) {
        return Vec::new();
    }
    let path = path_with_query(url);
    find_secrets_in_text(body_text)
        .into_iter()
        .map(|secret| {
            let mut d = Issue::builder(format!("SecretFinder: {}", secret.rule));
            d.severity = secret.severity;
            d.confidence = secret.confidence;
            d.service = Some(service.clone());
            d.path = path.clone();
            d.dedupe = Dedupe::Path;
            d.check = Some(format!("secretfinder:{}", secret.masked));
            d.detail = format!(
                "Detected potential {} in response: `{}`.",
                secret.rule, secret.masked
            );
            d.remediation = "Remove embedded credentials or tokens from client-accessible responses and rotate any exposed keys.".to_owned();
            d.evidence = format!("{}: {}", secret.rule, secret.masked);
            d.cwe = secret.cwe;
            d.wasc = 13;
            d.request = Some(req.clone());
            d.response = Some(resp.clone());
            let mut issue = d.build();
            issue.set_source("Rust secret finder");
            issue
        })
        .collect()
}

/// Runs the built-in Rust passive audit (security headers, CORS, version disclosure,
/// directory listings, insecure HTTP forms on HTTPS pages, and SecretFinder with
/// SVG/image/base64 suppression) on a captured HTTP/HTTPS `Entry`.
pub fn passive_audit_entry(entry: &Entry) -> Vec<Issue> {
    if entry.response.is_empty() || !matches!(entry.url.scheme(), "http" | "https") {
        return Vec::new();
    }
    let Some(host) = entry.url.host_str() else {
        return Vec::new();
    };
    let secure = entry.url.scheme().eq_ignore_ascii_case("https");
    let port = entry
        .url
        .port_or_known_default()
        .unwrap_or(if secure { 443 } else { 80 });
    let service = HttpService::new(host, port, secure);
    let req_bytes = entry.recorded_http_bytes(false);
    let resp_bytes = entry.recorded_http_bytes(true);
    let req = if req_bytes.is_empty() && !entry.method.is_empty() {
        HttpMessage::new(
            format!(
                "{} {} HTTP/1.1\r\nHost: {host}\r\n\r\n",
                entry.method,
                path_with_query(&entry.url)
            )
            .into_bytes(),
        )
    } else {
        HttpMessage::new(req_bytes.into_owned())
    };
    let mut resp = HttpMessage::new(resp_bytes.into_owned());
    let _ = unpack(&mut resp, MAX_UNPACK_BYTES);
    let resp_text = resp.raw_utf8_lossy();
    let body_text = String::from_utf8_lossy(resp.body()).into_owned();
    let mut out = passive_issues_for(&entry.url, &service, &req, &resp, &resp_text);
    out.extend(scan_secrets_for_response(
        &entry.url, &service, &req, &resp, &body_text,
    ));
    out
}

/// Runs the built-in Rust passive audit over a batch of captured entries,
/// deduplicating issues within the batch by `dedupe_key()`.
pub fn passive_audit_entries(entries: &[Entry]) -> Vec<Issue> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in entries {
        for issue in passive_audit_entry(entry) {
            if seen.insert(issue.dedupe_key()) {
                out.push(issue);
            }
        }
    }
    out
}

fn str_field<'a>(record: &'a Value, key: &str) -> Cow<'a, str> {
    match record.get(key) {
        Some(Value::String(s)) => Cow::Borrowed(s),
        Some(Value::Number(n)) => Cow::Owned(n.to_string()),
        Some(Value::Bool(b)) => Cow::Owned(b.to_string()),
        _ => Cow::Borrowed(""),
    }
}

fn numeric(record: &Value, key: &str) -> i32 {
    str_field(record, key).trim().parse().unwrap_or(-1)
}

pub fn severity(risk: &str) -> Severity {
    match risk.trim().to_ascii_lowercase().as_str() {
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Information,
    }
}

pub fn confidence(description: &str) -> Confidence {
    match description.trim().to_ascii_lowercase().as_str() {
        "high" | "confirmed" | "user confirmed" => Confidence::Certain,
        "medium" => Confidence::Firm,
        _ => Confidence::Tentative,
    }
}

/// Preserve the recorded path and query exactly, including percent escapes.
fn path_of(url: &str) -> String {
    let Some((_, rest)) = url.split_once("://") else {
        return "/".into();
    };
    let rest = rest.split('#').next().unwrap_or_default();
    match rest.find(['/', '?']) {
        Some(at) if rest.as_bytes()[at] == b'?' => format!("/{}", &rest[at..]),
        Some(at) => rest[at..].into(),
        None => "/".into(),
    }
}

fn display_request(header: &str) -> Cow<'_, str> {
    let Some((line, headers)) = header.split_once('\n') else {
        return Cow::Borrowed(header);
    };
    let mut parts = line.splitn(3, ' ');
    if let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    {
        if (target.starts_with("http://") || target.starts_with("https://"))
            && target.parse::<HttpService>().is_ok()
        {
            return Cow::Owned(format!("{method} {} {version}\n{headers}", path_of(target)));
        }
    }
    Cow::Borrowed(header)
}

fn message(record: &Value, request: bool) -> Option<HttpMessage> {
    let (h, b) = if request {
        ("requestHeader", "requestBody")
    } else {
        ("responseHeader", "responseBody")
    };
    let header = str_field(record, h);
    if header.is_empty() {
        return None;
    }
    let formatted = if request {
        display_request(header.as_ref())
    } else {
        Cow::Borrowed(header.as_ref())
    };
    let mut raw = bytes::bytes(formatted.trim_end_matches(['\r', '\n']));
    raw.extend_from_slice(b"\r\n\r\n");
    raw.extend(bytes::bytes(&str_field(record, b)));
    Some(HttpMessage::new(raw))
}

#[derive(Clone)]
struct Evidence {
    request: Option<HttpMessage>,
    response: Option<HttpMessage>,
}

impl Evidence {
    fn from_record(record: &Value) -> Self {
        Self {
            request: message(record, true),
            response: message(record, false),
        }
    }
}

/// Offline & archive alert/evidence mapper converted from `ZapScanner`.
pub struct SavedAlerts<'a> {
    messages: &'a HashMap<String, Value>,
    evidence: HashMap<String, Evidence>,
}

impl<'a> SavedAlerts<'a> {
    pub fn new(messages: &'a HashMap<String, Value>) -> Self {
        Self {
            messages,
            evidence: HashMap::new(),
        }
    }

    pub fn import_json_str(json: &str) -> Result<Import, serde_json::Error> {
        let root: Value = serde_json::from_str(json)?;
        let messages = extract_messages(&root);
        let alerts = extract_alerts(&root);
        let mut importer = SavedAlerts::new(&messages);
        Ok(importer.import(&alerts))
    }

    /// Read a local JSON report export strictly read-only without mutating the source file.
    pub fn import_file(path: &Path) -> io::Result<Import> {
        let file = fs::File::open(path)?;
        let mut buf = Vec::new();
        io::Read::read_to_end(&mut file.take(MAX_REPORT_BYTES + 1), &mut buf)?;
        if buf.len() as u64 > MAX_REPORT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Saved report exceeds 64 MiB.",
            ));
        }
        let text = std::str::from_utf8(&buf)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Report is not UTF-8."))?;
        Self::import_json_str(text).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }

    fn build_details(&mut self, a: &Value) -> Result<(IssueDetails, String), &'static str> {
        if !a.is_object() {
            return Err("record is not a JSON object");
        }
        let mut name = str_field(a, "name");
        if name.is_empty() {
            name = str_field(a, "alert");
        }
        if name.is_empty() {
            return Err("missing alert name");
        }
        let url = str_field(a, "url");
        let Ok(service) = url.parse::<HttpService>() else {
            return Err("missing or invalid url");
        };
        let mut details = Issue::builder(name.into_owned());
        details.severity = severity(&str_field(a, "risk"));
        details.confidence = confidence(&str_field(a, "confidence"));
        details.service = Some(service);
        details.path = path_of(&url);
        let param = str_field(a, "param");
        details.param = (!param.is_empty()).then(|| param.into_owned());
        details.detail = str_field(a, "description").into_owned();
        details.background = str_field(a, "other").into_owned();
        details.remediation = str_field(a, "solution").into_owned();
        details.references = str_field(a, "reference").into_owned();
        details.evidence = str_field(a, "evidence").into_owned();
        details.cwe = numeric(a, "cweid");
        details.wasc = numeric(a, "wascid");
        details.module_id = numeric(a, "pluginId");
        let recorded = str_field(a, "attack");
        details.dedupe = if recorded.is_empty() {
            Dedupe::Site
        } else {
            details.detail.push_str("\n\nAttack: ");
            details.detail.push_str(&recorded);
            Dedupe::Param
        };
        collect_tags(a.get("tags"), &mut details.tags);
        let id = str_field(a, "messageId");
        if !id.is_empty() {
            if let Some(record) = self.messages.get(id.as_ref()).filter(|m| m.is_object()) {
                let pair = self
                    .evidence
                    .entry(id.into_owned())
                    .or_insert_with(|| Evidence::from_record(record));
                details.request = pair.request.clone();
                details.response = pair.response.clone();
            }
        }
        if details.request.is_none() {
            details.request = message(a, true);
        }
        if details.response.is_none() {
            details.response = message(a, false);
        }
        Ok((details, recorded.into_owned()))
    }

    pub fn map_alert(&mut self, a: &Value) -> Option<Issue> {
        let (details, recorded) = self.build_details(a).ok()?;
        let mut issue = details.build();
        issue.attack = recorded;
        Some(issue)
    }

    /// Group in first-seen order and keep every original observation, preserving tags
    /// and duplicate HTTP evidence across merged instances.
    pub fn import(&mut self, alerts: &[Value]) -> Import {
        struct DraftItem {
            details: IssueDetails,
            attack: String,
        }
        let mut index = HashMap::<String, usize>::new();
        let mut grouped: Vec<Vec<DraftItem>> = Vec::new();
        let mut result = Import::default();
        for (row, alert) in alerts.iter().enumerate() {
            let (details, attack) = match self.build_details(alert) {
                Ok(parsed) => parsed,
                Err(reason) => {
                    result.skipped.push(row);
                    result.diagnostics.push(SkippedRow {
                        row,
                        reason,
                        label: str_field(alert, "name")
                            .is_empty()
                            .then(|| str_field(alert, "alert").into_owned())
                            .unwrap_or_else(|| str_field(alert, "name").into_owned()),
                    });
                    continue;
                }
            };
            let key = {
                let preview = details.clone().build();
                preview.dedupe_key()
            };
            let group = *index.entry(key).or_insert_with(|| {
                grouped.push(Vec::new());
                grouped.len() - 1
            });
            grouped[group].push(DraftItem { details, attack });
        }
        for mut group in grouped {
            let mut built: Vec<Issue> = group
                .iter()
                .map(|item| {
                    let mut issue = item.details.clone().build();
                    issue.attack = item.attack.clone();
                    issue
                })
                .collect();
            let Some((best, _)) = built
                .iter()
                .enumerate()
                .min_by_key(|(_, issue)| issue.rank())
            else {
                continue;
            };
            group.swap(0, best);
            built.swap(0, best);
            if let Some((head_draft, tail_drafts)) = group.split_first_mut() {
                for other in tail_drafts {
                    for tag in &other.details.tags {
                        if !head_draft.details.tags.contains(tag) {
                            head_draft.details.tags.push(tag.clone());
                        }
                    }
                    if head_draft.details.request.is_none() {
                        head_draft.details.request = other.details.request.clone();
                    }
                    if head_draft.details.response.is_none() {
                        head_draft.details.response = other.details.response.clone();
                    }
                }
                let mut primary = head_draft.details.clone().build();
                primary.attack = head_draft.attack.clone();
                for other in built.iter().skip(1) {
                    let details = other.details();
                    primary.add_location(&details.path, details.param.as_deref());
                }
                built[0] = primary;
            }
            result.groups.push(built);
        }
        result
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedRow {
    pub row: usize,
    pub reason: &'static str,
    pub label: String,
}

#[derive(Default)]
pub struct Import {
    /// The first observation in each group also lists all affected locations.
    pub groups: Vec<Vec<Issue>>,
    /// Zero-based positions of records missing a name or usable service URL.
    pub skipped: Vec<usize>,
    /// Detailed reasons for every skipped record.
    pub diagnostics: Vec<SkippedRow>,
}

fn collect_tags(value: Option<&Value>, out: &mut Vec<String>) {
    let Some(val) = value else {
        return;
    };
    match val {
        Value::Object(map) => {
            for k in map.keys() {
                if !out.contains(k) {
                    out.push(k.clone());
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::String(s) if !s.is_empty() && !out.contains(s) => out.push(s.clone()),
                    Value::Object(obj) => {
                        if let Some(name) = obj.get("name").and_then(Value::as_str) {
                            if !name.is_empty() && !out.contains(&name.to_owned()) {
                                out.push(name.to_owned());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn extract_messages(root: &Value) -> HashMap<String, Value> {
    let mut out = HashMap::new();
    match root.get("messages") {
        Some(Value::Object(map)) => {
            for (k, v) in map {
                out.insert(k.clone(), v.clone());
            }
        }
        Some(Value::Array(items)) => {
            for item in items {
                let id = str_field(item, "id");
                if !id.is_empty() {
                    out.insert(id.into_owned(), item.clone());
                }
            }
        }
        _ => {}
    }
    out
}

fn extract_alerts(root: &Value) -> Vec<Value> {
    match root {
        Value::Array(items) => flatten_instances(items),
        Value::Object(map) => {
            if let Some(Value::Array(items)) = map.get("alerts") {
                return flatten_instances(items);
            }
            if let Some(Value::Array(sites)) = map.get("site") {
                let mut out = Vec::new();
                for site in sites {
                    if let Some(Value::Array(items)) = site.get("alerts") {
                        out.extend(flatten_instances(items));
                    }
                }
                return out;
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

fn flatten_instances(alerts: &[Value]) -> Vec<Value> {
    let mut out = Vec::with_capacity(alerts.len());
    for alert in alerts {
        let Some(Value::Array(instances)) = alert.get("instances") else {
            out.push(alert.clone());
            continue;
        };
        if instances.is_empty() {
            out.push(alert.clone());
            continue;
        }
        let Some(base) = alert.as_object() else {
            out.push(alert.clone());
            continue;
        };
        for inst in instances {
            let mut merged = base.clone();
            if let Some(inst_obj) = inst.as_object() {
                if let Some(uri) = inst_obj.get("uri") {
                    merged.insert("url".to_owned(), uri.clone());
                }
                for key in ["url", "param", "attack", "evidence", "messageId"] {
                    if let Some(val) = inst_obj.get(key) {
                        merged.insert(key.to_owned(), val.clone());
                    }
                }
            }
            out.push(Value::Object(merged));
        }
    }
    out
}

struct LiveRunner {
    id: u64,
    config: LiveScanConfig,
    tx: Sender<ScanUpdate>,
    paused: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    passive: super::live_passive_scanner::LivePassiveScanner,
    rule_feed: super::rule_feed::RuleFeed,
    rule_progress: crate::core::rule_progress::RuleProgress,
    seen_urls: HashSet<String>,
    msg_offset: usize,
    issues_found: usize,
    watch: super::crawl_watch::LiveBrowserWatch,
}

enum StageKind<'a> {
    Spider { source: &'a str },
    ActiveScan { source: &'a str },
}

impl LiveRunner {
    fn emit_progress(&self, phase: ScanPhase, percent: u8, message: impl Into<String>) {
        let _ = self.tx.send(ScanUpdate::Progress(ScanProgress {
            phase,
            percent,
            urls_found: self.seen_urls.len(),
            issues_found: self.issues_found,
            message: message.into(),
        }));
    }

    fn finish_with(&self, phase: ScanPhase, message: impl Into<String>) {
        let msg = message.into();
        let _ = self.tx.send(ScanUpdate::Log(msg.clone()));
        self.emit_progress(
            phase,
            if phase == ScanPhase::Finished { 100 } else { 0 },
            msg,
        );
        let _ = self.tx.send(ScanUpdate::Done(phase));
    }

    fn execute(&mut self) {
        self.emit_progress(
            ScanPhase::Starting,
            0,
            format!(
                "Connecting external scanner endpoint for {}",
                self.config.seed_url
            ),
        );

        let daemon = match self.connect_daemon() {
            Ok(d) => d,
            Err(err) => {
                self.finish_with(ScanPhase::Failed, err);
                return;
            }
        };

        let run_result = self.run_stages(daemon.api());
        match run_result {
            Ok(()) if self.cancelled.load(Ordering::Acquire) => {
                self.finish_with(ScanPhase::Cancelled, "External scan cancelled.");
            }
            Ok(()) => {
                self.finish_with(
                    ScanPhase::Finished,
                    format!(
                        "Completed: {} URL(s), {} issue(s)",
                        self.seen_urls.len(),
                        self.issues_found
                    ),
                );
            }
            Err(err) if self.cancelled.load(Ordering::Acquire) => {
                let _ = self.tx.send(ScanUpdate::Log(err));
                self.finish_with(ScanPhase::Cancelled, "External scan cancelled.");
            }
            Err(err) => {
                self.finish_with(ScanPhase::Failed, err);
            }
        }
        drop(daemon);
    }

    fn connect_daemon(&self) -> Result<ZapDaemon, String> {
        let Some(url) = self
            .config
            .zap_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(
                "No external zap_url specified; built-in scans run natively via rust_scanner."
                    .to_owned(),
            );
        };
        let daemon = ZapDaemon::attach(url, self.config.zap_api_key.as_str())?;
        let ver = daemon.api().core_version()?;
        let _ = self.tx.send(ScanUpdate::Log(format!(
            "Attached to external HTTP scan endpoint {ver} at {url}"
        )));
        Ok(daemon)
    }

    fn run_stages(&mut self, api: &ZapApiClient) -> Result<(), String> {
        let context_name = format!("Kibo scope {}", self.id);
        let _ = api.remove_context(&context_name);
        let context_id = api.new_context(&context_name)?;
        if self.config.scope_includes.is_empty() {
            if let Ok(origin) = self.config.seed_url.parse::<HttpService>() {
                let regex = format!(
                    "^{}://{}(:[0-9]+)?(/.*)?$",
                    regex_escape(origin.protocol()),
                    regex_escape(origin.host()),
                );
                api.include_in_context(&context_name, &regex)?;
            }
        } else {
            for inc in &self.config.scope_includes {
                api.include_in_context(&context_name, inc)?;
            }
        }
        for exc in &self.config.scope_excludes {
            api.exclude_from_context(&context_name, exc)?;
        }
        api.set_context_in_scope(&context_name, true)?;
        api.core_access_url(&self.config.seed_url)?;

        if self.cancelled.load(Ordering::Acquire) {
            return Ok(());
        }

        if matches!(
            self.config.mode,
            ScanMode::CrawlOnly | ScanMode::CrawlAndAudit
        ) {
            let spider_id = api.spider_scan(&self.config.seed_url, 0, Some(&context_name))?;
            self.poll_stage(
                api,
                &spider_id,
                StageKind::Spider {
                    source: "ZAP crawl",
                },
            )?;
        }

        if self.cancelled.load(Ordering::Acquire) {
            return Ok(());
        }

        if matches!(
            self.config.mode,
            ScanMode::CrawlAndAudit | ScanMode::ActiveAuditOnly
        ) {
            let ascan_id = api.active_scan_in_context(&self.config.seed_url, Some(&context_id))?;
            self.poll_stage(
                api,
                &ascan_id,
                StageKind::ActiveScan {
                    source: "ZAP active scan",
                },
            )?;
        }

        Ok(())
    }

    fn poll_stage(
        &mut self,
        api: &ZapApiClient,
        scan_id: &str,
        kind: StageKind<'_>,
    ) -> Result<(), String> {
        let mut engine_paused = false;
        let phase = match kind {
            StageKind::Spider { .. } => ScanPhase::Crawling,
            StageKind::ActiveScan { .. } => ScanPhase::Auditing,
        };
        let source_label = match kind {
            StageKind::Spider { source } | StageKind::ActiveScan { source } => source,
        };
        let base_origin = self
            .config
            .seed_url
            .parse::<HttpService>()
            .map(|s| s.url())
            .unwrap_or_else(|_| self.config.seed_url.clone());

        loop {
            if self.cancelled.load(Ordering::Acquire) {
                match kind {
                    StageKind::Spider { .. } => {
                        let _ = api.spider_stop(scan_id);
                    }
                    StageKind::ActiveScan { .. } => {
                        let _ = api.active_scan_stop(scan_id);
                    }
                }
                return Ok(());
            }

            let want_pause = self.paused.load(Ordering::Acquire);
            if want_pause && !engine_paused {
                match kind {
                    StageKind::Spider { .. } => api.spider_pause(scan_id)?,
                    StageKind::ActiveScan { .. } => api.active_scan_pause(scan_id)?,
                }
                engine_paused = true;
                let _ = self.tx.send(ScanUpdate::Paused(true));
                self.emit_progress(phase, 0, format!("{} (Paused)", phase.label()));
            } else if !want_pause && engine_paused {
                match kind {
                    StageKind::Spider { .. } => api.spider_resume(scan_id)?,
                    StageKind::ActiveScan { .. } => api.active_scan_resume(scan_id)?,
                }
                engine_paused = false;
                let _ = self.tx.send(ScanUpdate::Paused(false));
            }

            let status = if want_pause {
                -1
            } else {
                match kind {
                    StageKind::Spider { .. } => api.spider_status(scan_id)?,
                    StageKind::ActiveScan { .. } => api.active_scan_status(scan_id)?,
                }
            };

            if let StageKind::Spider { .. } = kind
                && let Ok(urls) = api.spider_results(scan_id)
            {
                for url in urls {
                    self.seen_urls.insert(url);
                }
            }

            self.drain_messages(api, &base_origin, source_label);
            self.drain_alerts(api, source_label);
            if matches!(kind, StageKind::ActiveScan { .. }) {
                self.drain_rule_steps(api, scan_id);
            }
            if !want_pause
                && self.config.capture_browser_screenshots
                && !self.config.cdp_ports.is_empty()
            {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
                    .min(i64::MAX as u128) as i64;
                if let Some(shot) = self.watch.look_ports_for_site(
                    &self.config.cdp_ports,
                    now_ms,
                    &self.config.seed_url,
                ) {
                    send_page_shot(&self.tx, shot);
                }
            }

            if status >= 0 {
                let pct = status.clamp(0, 100) as u8;
                self.emit_progress(phase, pct, format!("{}: {pct}%", phase.label()));
                if pct >= 100 {
                    return Ok(());
                }
            }
            thread::sleep(self.config.poll_interval);
        }
    }

    fn drain_messages(&mut self, api: &ZapApiClient, base_origin: &str, tool_label: &str) {
        let Ok(rows) = api.messages(base_origin, self.msg_offset, 50) else {
            return;
        };
        if rows.is_empty() {
            return;
        }
        self.msg_offset += rows.len();
        let mut entries = Vec::with_capacity(rows.len());
        for row in &rows {
            if let Some(entry) = zap_message_to_entry(row, &self.config.seed_url, tool_label) {
                self.seen_urls.insert(entry.url.as_str().to_owned());
                entries.push(entry);
            }
        }
        if !entries.is_empty() {
            let _ = self.tx.send(ScanUpdate::Entries(entries));
        }
    }

    fn drain_alerts(&mut self, api: &ZapApiClient, source_label: &str) {
        let Some(budget) = NonZeroUsize::new(4) else {
            return;
        };
        let msgs = HashMap::new();
        if let Ok(mut review) = self.passive.poll_live(api, &msgs, budget)
            && !review.issues.is_empty()
        {
            for issue in &mut review.issues {
                issue.set_source(source_label);
            }
            self.issues_found += review.issues.len();
            let _ = self.tx.send(ScanUpdate::Issues(review.issues));
        }
    }

    fn drain_rule_steps(&mut self, api: &ZapApiClient, scan_id: &str) {
        let mut client = api.clone();
        if client.gate_version() < super::rule_feed::NEEDS_GATE {
            return;
        }
        let before = self.rule_progress.version();
        if self
            .rule_feed
            .pull_archive(&mut client, scan_id, &mut self.rule_progress)
            .is_ok()
            && self.rule_progress.version() != before
        {
            let _ = self.tx.send(ScanUpdate::RuleProgress {
                run_id: self.id,
                saved: self.rule_progress.save(),
            });
        }
    }
}

fn zap_message_to_entry(row: &Value, fallback_url: &str, tool_label: &str) -> Option<Entry> {
    let req_hdr = str_field(row, "requestHeader");
    if req_hdr.is_empty() {
        return None;
    }
    let req_body = str_field(row, "requestBody");
    let resp_hdr = str_field(row, "responseHeader");
    let resp_body = str_field(row, "responseBody");
    let first_line = req_hdr.lines().next().unwrap_or_default();
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let target = parts.next().unwrap_or(fallback_url);
    let url_str = if target.starts_with("http://") || target.starts_with("https://") {
        target
    } else {
        fallback_url
    };
    let url = Url::parse(url_str).ok()?;
    let status = resp_hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let request = if req_body.is_empty() {
        format!("{}\r\n\r\n", req_hdr.trim_end())
    } else {
        format!("{}\r\n\r\n{}", req_hdr.trim_end(), req_body)
    };
    let response = if resp_hdr.is_empty() {
        String::new()
    } else if resp_body.is_empty() {
        format!("{}\r\n\r\n", resp_hdr.trim_end())
    } else {
        format!("{}\r\n\r\n{}", resp_hdr.trim_end(), resp_body)
    };
    let zap_id = str_field(row, "id");
    let tx_id = if zap_id.is_empty() {
        format!("zap:{method}:{url}")
    } else {
        format!("zap:{zap_id}:{url}")
    };
    Some(Entry {
        transaction_id: Some(tx_id),
        tool: Some(tool_label.to_owned()),
        http_encoding: [PayloadEncoding::Utf8, PayloadEncoding::Utf8],
        original_http_encoding: None,
        response_bytes: None,
        server_ip: None,
        listener_port: None,
        edited: None,
        time: chrono::Local::now().to_rfc3339(),
        duration_ms: None,
        method,
        url,
        status,
        request,
        response,
        original_request: None,
        original_response: None,
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    })
}

fn regex_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Checks whether a URL requests a service WSDL description rather than an attack payload.
pub fn asks_for_wsdl(url: &str) -> bool {
    let Some((_, raw_query)) = url.split_once('?') else {
        return false;
    };
    let query = raw_query
        .split_once('#')
        .map_or(raw_query, |(before, _)| before);
    query.split('&').any(|part| {
        let name = part.split_once('=').map_or(part, |(k, _)| k);
        (name.eq_ignore_ascii_case("wsdl") || name.eq_ignore_ascii_case("singleWsdl"))
            && (!part.contains('=') || part.ends_with('='))
    })
}

/// Extracts `<loc>` addresses from a sitemap XML document in document order without regex backtracking.
pub fn sitemap_locations(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = xml.to_ascii_lowercase();
    let mut cursor = 0;
    while let Some(open_rel) = lower[cursor..].find("<loc>") {
        let start = cursor + open_rel + 5;
        let Some(close_rel) = lower[start..].find("</loc>") else {
            break;
        };
        let end = start + close_rel;
        let mut loc = xml[start..end].trim();
        if loc
            .get(..9)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("<![CDATA["))
        {
            loc = &loc[9..];
        }
        if let Some(stripped) = loc.strip_suffix("]]>") {
            loc = stripped;
        }
        let cleaned = loc
            .trim()
            .replace("&amp;", "&")
            .replace("&apos;", "'")
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">");
        if !cleaned.trim().is_empty() {
            out.push(cleaned);
        }
        cursor = end + 6;
    }
    out
}

/// Converts connect/read millisecond limits into the engine's request timeout in seconds (`0` = unlimited).
pub fn global_timeout_secs(connect_ms: i32, read_ms: i32) -> i32 {
    if connect_ms == i32::MAX || read_ms == i32::MAX {
        return 0;
    }
    let max_ms = connect_ms.max(read_ms).max(0) as u32;
    max_ms.div_ceil(1000).max(1) as i32
}

/// Returns the reason a crawl stopped at a configured location/request cap, or `None` within limits.
pub fn crawl_cap(options: &Options, locations: i32, requests: i32) -> Option<String> {
    if options.max_locations > 0 && locations >= options.max_locations {
        return Some(format!(
            "Crawl stopped at its limit of {} unique locations",
            options.max_locations
        ));
    }
    if options.max_requests > 0 && requests >= options.max_requests {
        return Some(format!(
            "Crawl stopped at its limit of {} requests",
            options.max_requests
        ));
    }
    None
}

/// True when an external request recorded by a headless crawl was triggered on behalf of an in-scope page.
pub fn called_by_scan<F>(
    referer: Option<&str>,
    origin: Option<&str>,
    of_scan: F,
    called: &HashSet<String>,
) -> bool
where
    F: Fn(&str) -> bool,
{
    for raw in [referer, origin].into_iter().flatten() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(svc) = trimmed.parse::<HttpService>() {
            let site = svc.url();
            if of_scan(&site) || called.contains(&site) {
                return true;
            }
        }
    }
    false
}

/// True when an answer was synthesized by the crawl scope blocker rather than the remote target.
pub fn refused_by_engine(res: &HttpMessage) -> bool {
    if res.status_code() != 403 {
        return false;
    }
    res.body_text().contains("Out of AJAX Spider scope")
}

/// True for non-navigation resource GET/HEAD/OPTIONS calls a page triggers automatically.
pub fn is_resource_call(req: &HttpMessage) -> bool {
    if req
        .header("Sec-Fetch-Mode")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("navigate"))
    {
        return false;
    }
    if req.header("Sec-Fetch-Dest").is_some_and(|v| {
        let lower = v.trim().to_ascii_lowercase();
        lower == "document" || lower.contains("frame")
    }) {
        return false;
    }
    if req.header("Upgrade-Insecure-Requests").is_some() {
        return false;
    }
    if req
        .header("Accept")
        .is_some_and(|v| v.trim().to_ascii_lowercase().starts_with("text/html"))
    {
        return false;
    }
    let method = req.method();
    method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS")
}

// ---------------------------------------------------------------------------
// Consolidated rule archive, JSON API client & engine session lifecycle
// (migrated from engine.ZapApi / ZapEngine into rust_scanner.rs)
// ---------------------------------------------------------------------------

pub fn field<'a>(row: &'a Value, key: &str) -> Option<Cow<'a, str>> {
    match row.get(key)? {
        Value::String(text) => Some(Cow::Borrowed(text)),
        Value::Number(number) => Some(Cow::Owned(number.to_string())),
        Value::Bool(flag) => Some(Cow::Borrowed(if *flag { "true" } else { "false" })),
        _ => None,
    }
}

pub fn int_of(row: &Value, key: &str) -> i32 {
    field(row, key)
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(-1)
}

pub fn arr<'a>(row: &'a Value, key: &str) -> &'a [Value] {
    row.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Group saved messages by host, raw path and the sorted, distinct parameter names.
/// Retain the spelling of percent escapes and dot segments in the original path.
pub fn node_key(raw: &str) -> String {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return raw.to_owned();
    }
    let document = raw.split('#').next().unwrap_or_default();
    let (address, query) = document.split_once('?').unwrap_or((document, ""));
    let mut key = String::new();
    let authority = address.strip_prefix("//").or_else(|| {
        let (scheme, rest) = address.split_once("://")?;
        (!scheme.contains('/')).then_some(rest)
    });
    if let Some(rest) = authority {
        let end = rest.find('/').unwrap_or(rest.len());
        let host_port = rest[..end].rsplit('@').next().unwrap_or_default();
        let host = if host_port.starts_with('[') {
            let Some(close) = host_port.find(']') else {
                return raw.to_owned();
            };
            &host_port[..=close]
        } else {
            host_port.split(':').next().unwrap_or_default()
        };
        if Url::parse(&format!("http://{host_port}/")).is_err() {
            return raw.to_owned();
        }
        key.push_str(host);
        key.push_str(&rest[end..]);
    } else {
        key.push_str(address);
    }
    if !query.is_empty() {
        let names: BTreeSet<_> = query
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|pair| pair.split_once('=').map_or(pair, |(name, _)| name))
            .collect();
        if !names.is_empty() {
            key.push('?');
            key.push_str(&names.into_iter().collect::<Vec<_>>().join("&"));
        }
    }
    key
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowProblem {
    /// One-based row in the source document.
    pub row: usize,
    pub reason: &'static str,
}

#[derive(Clone, Debug)]
pub struct RuleArchive {
    pub rows: Vec<Value>,
    pub skipped: Vec<RowProblem>,
}

impl RuleArchive {
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read_local(path).map_err(|e| e.to_string())?;
        Self::parse(&bytes)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let root: Value = serde_json::from_slice(
            bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes),
        )
        .map_err(|e| format!("Invalid JSON at line {}, column {}.", e.line(), e.column()))?;
        let rows = match root {
            Value::Array(rows) => rows,
            Value::Object(mut document) => match document.remove("scanners") {
                Some(Value::Array(rows)) => rows,
                _ => return Err("Expected a scanners array.".into()),
            },
            _ => return Err("Expected a rule list or a document containing scanners.".into()),
        };
        let mut accepted = Vec::new();
        let mut skipped = Vec::new();
        for (index, value) in rows.into_iter().enumerate() {
            let valid_id = match value.get("id") {
                Some(Value::String(s)) => !s.trim().is_empty(),
                Some(Value::Number(n)) => n.as_i64().is_some() || n.as_u64().is_some(),
                _ => false,
            };
            let valid_enabled = field(&value, "enabled").is_some_and(|s| {
                let t = s.trim();
                t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("false")
            });
            let reason = if !value.is_object() {
                "Expected an object"
            } else if !valid_id {
                "Missing rule ID"
            } else if !valid_enabled {
                "Missing or invalid enabled flag"
            } else {
                accepted.push(value);
                continue;
            };
            skipped.push(RowProblem {
                row: index + 1,
                reason,
            });
        }
        if accepted.is_empty() && !skipped.is_empty() {
            return Err(format!(
                "No readable rules in {} rows. First error on row {}: {}.",
                skipped.len(),
                skipped[0].row,
                skipped[0].reason
            ));
        }
        Ok(Self {
            rows: accepted,
            skipped,
        })
    }
}

/// Live HTTP/1.x client for optional external scanner JSON endpoints.
#[derive(Clone, Debug)]
pub struct ZapApiClient {
    service: HttpService,
    api_key: String,
    timeout: Duration,
    cached_gate: Arc<std::sync::atomic::AtomicU32>,
}

impl ZapApiClient {
    pub fn new(base_url: &str, api_key: impl Into<String>) -> Result<Self, String> {
        let parsed =
            Url::parse(base_url.trim()).map_err(|e| format!("invalid endpoint URL: {e}"))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| "endpoint URL has no host".to_owned())?;
        let secure = parsed.scheme().eq_ignore_ascii_case("https");
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if secure { 443 } else { 80 });
        Ok(Self {
            service: HttpService::new(host, port, secure),
            api_key: api_key.into(),
            timeout: Duration::from_secs(15),
            cached_gate: Arc::new(std::sync::atomic::AtomicU32::new(u32::MAX)),
        })
    }

    pub fn call(&self, path: &str, params: &[(&str, &str)]) -> Result<Value, String> {
        let mut query = Vec::with_capacity(params.len() + 1);
        if !self.api_key.is_empty() {
            query.push(format!(
                "apikey={}",
                utf8_percent_encode(&self.api_key, NON_ALPHANUMERIC)
            ));
        }
        for (k, v) in params {
            query.push(format!(
                "{}={}",
                utf8_percent_encode(k, NON_ALPHANUMERIC),
                utf8_percent_encode(v, NON_ALPHANUMERIC)
            ));
        }
        let target = if query.is_empty() {
            path.to_owned()
        } else {
            format!("{path}?{}", query.join("&"))
        };
        let host_hdr = if self.service.is_default_port() {
            self.service.host().to_owned()
        } else {
            format!("{}:{}", self.service.host(), self.service.port())
        };
        let req = HttpMessage::new(
            format!("GET {target} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n")
                .into_bytes(),
        );
        let (resp, _, _) = send_http1_tcp(&self.service, &req, self.timeout, self.timeout, None)?;
        if resp.status_code() >= 400 {
            return Err(format!("Endpoint API HTTP {}", resp.status_code()));
        }
        serde_json::from_slice(resp.body()).map_err(|e| format!("invalid endpoint JSON: {e}"))
    }

    fn checked_call(&self, path: &str, params: &[(&str, &str)]) -> Result<Value, String> {
        let v = self.call(path, params)?;
        if let Some(code) = field(&v, "code").filter(|c| !c.is_empty()) {
            let msg = field(&v, "message").unwrap_or_else(|| code.clone());
            let detail = field(&v, "detail").unwrap_or_default();
            return Err(if detail.is_empty() {
                msg.into_owned()
            } else {
                format!("{msg} ({detail})")
            });
        }
        Ok(v)
    }

    pub fn base_url(&self) -> String {
        self.service.url()
    }

    pub fn core_version(&self) -> Result<String, String> {
        let v = self.checked_call("/JSON/core/view/version/", &[])?;
        field(&v, "version")
            .map(Cow::into_owned)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing core version".to_owned())
    }

    pub fn core_access_url(&self, url: &str) -> Result<(), String> {
        self.checked_call(
            "/JSON/core/action/accessUrl/",
            &[("url", url), ("followRedirects", "true")],
        )
        .map(|_| ())
    }

    pub fn core_shutdown(&self) -> Result<(), String> {
        self.call("/JSON/core/action/shutdown/", &[]).map(|_| ())
    }

    pub fn new_context(&self, name: &str) -> Result<String, String> {
        let v = self.checked_call("/JSON/context/action/newContext/", &[("contextName", name)])?;
        field(&v, "contextId")
            .map(Cow::into_owned)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing contextId".to_owned())
    }

    pub fn remove_context(&self, name: &str) -> Result<(), String> {
        self.call(
            "/JSON/context/action/removeContext/",
            &[("contextName", name)],
        )
        .map(|_| ())
    }

    pub fn include_in_context(&self, name: &str, regex: &str) -> Result<(), String> {
        self.checked_call(
            "/JSON/context/action/includeInContext/",
            &[("contextName", name), ("regex", regex)],
        )
        .map(|_| ())
    }

    pub fn exclude_from_context(&self, name: &str, regex: &str) -> Result<(), String> {
        self.checked_call(
            "/JSON/context/action/excludeFromContext/",
            &[("contextName", name), ("regex", regex)],
        )
        .map(|_| ())
    }

    pub fn set_context_in_scope(&self, name: &str, in_scope: bool) -> Result<(), String> {
        let flag = if in_scope { "true" } else { "false" };
        self.checked_call(
            "/JSON/context/action/setContextInScope/",
            &[("contextName", name), ("booleanInScope", flag)],
        )
        .map(|_| ())
    }

    pub fn urls(&self, baseurl: &str) -> Result<Vec<String>, String> {
        let v = self.call("/JSON/core/view/urls/", &[("baseurl", baseurl)])?;
        Ok(arr(&v, "urls")
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect())
    }

    pub fn messages(
        &self,
        baseurl: &str,
        start: usize,
        count: usize,
    ) -> Result<Vec<Value>, String> {
        let s = start.to_string();
        let c = count.to_string();
        let v = self.call(
            "/JSON/core/view/messages/",
            &[("baseurl", baseurl), ("start", &s), ("count", &c)],
        )?;
        Ok(arr(&v, "messages").to_vec())
    }

    pub fn number_of_messages(&self, baseurl: &str) -> Result<i32, String> {
        let v = self.call("/JSON/core/view/numberOfMessages/", &[("baseurl", baseurl)])?;
        Ok(int_of(&v, "numberOfMessages"))
    }

    pub fn gate_version(&self) -> u32 {
        let cached = self.cached_gate.load(Ordering::Acquire);
        if cached != u32::MAX {
            return cached;
        }
        let detected = self
            .call("/JSON/autoupdate/view/installedAddons/", &[])
            .ok()
            .and_then(|v| {
                arr(&v, "installedAddons")
                    .iter()
                    .find(|a| field(a, "id").as_deref() == Some("opensuitegate"))
                    .and_then(|a| field(a, "version"))
                    .and_then(|ver| ver.split('.').next()?.parse::<u32>().ok())
            })
            .unwrap_or(0);
        self.cached_gate.store(detected, Ordering::Release);
        detected
    }

    pub fn active_scan_start(&self, url: &str) -> Result<String, String> {
        self.active_scan_in_context(url, None)
    }

    pub fn active_scan_in_context(
        &self,
        url: &str,
        context_id: Option<&str>,
    ) -> Result<String, String> {
        let in_scope = if context_id.is_some() {
            "true"
        } else {
            "false"
        };
        let mut params = vec![("url", url), ("recurse", "true"), ("inScopeOnly", in_scope)];
        if let Some(cid) = context_id {
            params.push(("contextId", cid));
        }
        let v = self.checked_call("/JSON/ascan/action/scan/", &params)?;
        field(&v, "scan")
            .map(Cow::into_owned)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing scan id".to_owned())
    }

    pub fn active_scan_status(&self, scan_id: &str) -> Result<i32, String> {
        let v = self.call("/JSON/ascan/view/status/", &[("scanId", scan_id)])?;
        Ok(int_of(&v, "status"))
    }

    pub fn active_scan_pause(&self, scan_id: &str) -> Result<(), String> {
        self.call("/JSON/ascan/action/pause/", &[("scanId", scan_id)])
            .map(|_| ())
    }

    pub fn active_scan_resume(&self, scan_id: &str) -> Result<(), String> {
        self.call("/JSON/ascan/action/resume/", &[("scanId", scan_id)])
            .map(|_| ())
    }

    pub fn active_scan_stop(&self, scan_id: &str) -> Result<(), String> {
        self.call("/JSON/ascan/action/stop/", &[("scanId", scan_id)])
            .map(|_| ())
    }

    pub fn spider_start(&self, url: &str) -> Result<String, String> {
        self.spider_scan(url, 0, None)
    }

    pub fn spider_scan(
        &self,
        url: &str,
        max_children: usize,
        context_name: Option<&str>,
    ) -> Result<String, String> {
        let mc = max_children.to_string();
        let mut params = vec![("url", url), ("maxChildren", &mc), ("recurse", "true")];
        if let Some(ctx) = context_name {
            params.push(("contextName", ctx));
        }
        let v = self.checked_call("/JSON/spider/action/scan/", &params)?;
        field(&v, "scan")
            .map(Cow::into_owned)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing spider id".to_owned())
    }

    pub fn spider_status(&self, scan_id: &str) -> Result<i32, String> {
        let v = self.call("/JSON/spider/view/status/", &[("scanId", scan_id)])?;
        Ok(int_of(&v, "status"))
    }

    pub fn spider_results(&self, scan_id: &str) -> Result<Vec<String>, String> {
        let v = self.call("/JSON/spider/view/results/", &[("scanId", scan_id)])?;
        Ok(arr(&v, "results")
            .iter()
            .filter_map(|row| {
                row.as_str()
                    .map(str::to_owned)
                    .or_else(|| field(row, "url").map(Cow::into_owned))
            })
            .collect())
    }

    pub fn spider_pause(&self, scan_id: &str) -> Result<(), String> {
        self.call("/JSON/spider/action/pause/", &[("scanId", scan_id)])
            .map(|_| ())
    }

    pub fn spider_resume(&self, scan_id: &str) -> Result<(), String> {
        self.call("/JSON/spider/action/resume/", &[("scanId", scan_id)])
            .map(|_| ())
    }

    pub fn spider_stop(&self, scan_id: &str) -> Result<(), String> {
        self.call("/JSON/spider/action/stop/", &[("scanId", scan_id)])
            .map(|_| ())
    }
}

impl super::alert_feed::Archive for ZapApiClient {
    type Error = String;

    fn version(&self) -> u32 {
        self.gate_version()
    }

    fn legacy(&self, base: &str, limit: usize) -> Result<Vec<Value>, Self::Error> {
        let count = limit.to_string();
        let v = self.call(
            "/JSON/core/view/alerts/",
            &[("baseurl", base), ("start", "0"), ("count", &count)],
        )?;
        Ok(arr(&v, "alerts").to_vec())
    }

    fn page_after(&self, last: i64, base: &str) -> Result<super::alert_feed::Page, Self::Error> {
        let after = last.to_string();
        let v = self.call(
            "/JSON/opensuitegate/view/alertIds/",
            &[("after", &after), ("baseurl", base)],
        )?;
        let ids = field(&v, "ids")
            .unwrap_or_default()
            .split(',')
            .filter_map(|s| s.trim().parse::<i64>().ok())
            .collect();
        Ok(super::alert_feed::Page {
            ids,
            last: field(&v, "last")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(last),
            top: field(&v, "top")
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(-1),
        })
    }

    fn record(&self, id: i64) -> Result<Option<Value>, Self::Error> {
        let id_str = id.to_string();
        match self.call("/JSON/core/view/alert/", &[("id", &id_str)]) {
            Ok(v) => Ok(v.get("alert").cloned()),
            Err(err) if err.contains("400") => Ok(None),
            Err(err) => Err(err),
        }
    }
}

impl super::rule_feed::RuleArchive for ZapApiClient {
    type Error = String;

    fn version(&self) -> u32 {
        self.gate_version()
    }

    fn steps(
        &mut self,
        task: &str,
        next: usize,
        names: usize,
        addresses: usize,
    ) -> Result<super::rule_feed::RuleSteps, Self::Error> {
        let next_s = next.to_string();
        let names_s = names.to_string();
        let addrs_s = addresses.to_string();
        let v = self.call(
            "/JSON/opensuitegate/view/ruleSteps/",
            &[
                ("scanId", task),
                ("next", &next_s),
                ("names", &names_s),
                ("addresses", &addrs_s),
            ],
        )?;
        serde_json::from_value(v).map_err(|e| format!("invalid ruleSteps JSON: {e}"))
    }
}

const MANIFEST_LIMIT: u64 = 1_000_000;

pub fn candidate_dirs(home: &Path, cwd: &Path) -> [PathBuf; 3] {
    [
        home.join(".kibo/engine"),
        cwd.join("engine"),
        PathBuf::from("/usr/share/zaproxy"),
    ]
}

fn files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            out.push(entry.path());
        }
    }
    out.sort();
    Ok(out)
}

fn jar_version(file: &Path) -> Option<&str> {
    file.file_name()?
        .to_str()?
        .strip_prefix("zap-")?
        .strip_suffix(".jar")
}

pub fn find_jar(dir: &Path) -> Option<PathBuf> {
    files(dir)
        .ok()?
        .into_iter()
        .find(|file| jar_version(file).is_some())
}

fn id_of(file: &Path) -> Option<&str> {
    let (id, _) = file
        .file_name()?
        .to_str()?
        .strip_suffix(".zap")?
        .split_once('-')?;
    (!id.is_empty()).then_some(id)
}

pub fn addon_version(file: &Path) -> Option<&str> {
    let stem = file.file_name()?.to_str()?.strip_suffix(".zap")?;
    stem.splitn(3, '-').nth(2)
}

fn read_ids(dir: &Path) -> io::Result<Vec<String>> {
    Ok(files(dir)?
        .iter()
        .filter_map(|file| id_of(file).map(str::to_owned))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub active: usize,
    pub passive: usize,
    pub dependencies: BTreeSet<String>,
}

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid add-on manifest")
}

impl Manifest {
    pub fn parse(xml: &str) -> io::Result<Self> {
        if xml.len() as u64 > MANIFEST_LIMIT {
            return Err(malformed());
        }
        let mut reader = XmlReader::from_str(xml);
        let mut manifest = Self::default();
        let mut depth = 0usize;
        let mut dependencies = None;
        let mut id_depth = None;
        let mut id = String::new();
        let mut root = false;
        loop {
            let event = reader.read_event().map_err(|_| malformed())?;
            match event {
                XmlEvent::Start(ref tag) | XmlEvent::Empty(ref tag) => {
                    if depth == 0 {
                        if root {
                            return Err(malformed());
                        }
                        root = true;
                    }
                    let empty = matches!(&event, XmlEvent::Empty(_));
                    match tag.local_name().as_ref() {
                        "ascanrule" => manifest.active += 1,
                        "pscanrule" => manifest.passive += 1,
                        "dependencies" if !empty => dependencies = Some(depth + 1),
                        "id" if !empty && dependencies.is_some() => {
                            id.clear();
                            id_depth = Some(depth + 1);
                        }
                        _ => {}
                    }
                    if !empty {
                        depth += 1;
                    }
                }
                XmlEvent::Text(text) => {
                    let value = text.as_ref();
                    if depth == 0 && !value.trim().is_empty() {
                        return Err(malformed());
                    }
                    if id_depth == Some(depth) {
                        id.push_str(value);
                    }
                }
                XmlEvent::End(_) => {
                    if id_depth == Some(depth) {
                        let value = id.trim();
                        if !value.is_empty() && !value.chars().any(char::is_whitespace) {
                            manifest.dependencies.insert(value.into());
                        }
                        id_depth = None;
                    }
                    if dependencies == Some(depth) {
                        dependencies = None;
                    }
                    depth = depth.checked_sub(1).ok_or_else(malformed)?;
                }
                XmlEvent::DocType(_) => return Err(malformed()),
                XmlEvent::Eof if root && depth == 0 => return Ok(manifest),
                XmlEvent::Eof => return Err(malformed()),
                _ => {}
            }
        }
    }

    pub fn read(file: &Path) -> io::Result<Self> {
        let mut zip = ZipArchive::new(fs::File::open(file)?).map_err(|_| malformed())?;
        let entry = zip.by_name("ZapAddOn.xml").map_err(|_| malformed())?;
        if entry.size() > MANIFEST_LIMIT {
            return Err(malformed());
        }
        let mut xml = String::new();
        io::Read::read_to_string(&mut entry.take(MANIFEST_LIMIT + 1), &mut xml)?;
        Self::parse(&xml)
    }
}

/// A package found in the local add-on store, without starting the engine.
#[derive(Debug)]
pub struct InstalledAddon {
    pub file: PathBuf,
    pub version: String,
    pub manifest: Result<Manifest, String>,
}

/// Read installed packages, retaining per-package manifest errors separately
/// from failures to read the directory itself.
pub fn read_installed_addons(dir: &Path) -> io::Result<BTreeMap<String, InstalledAddon>> {
    let mut addons = BTreeMap::new();
    for file in files(dir)? {
        if let Some(id) = id_of(&file) {
            addons
                .entry(id.to_owned())
                .or_insert_with(|| InstalledAddon {
                    version: addon_version(&file).unwrap_or_default().to_owned(),
                    manifest: Manifest::read(&file).map_err(|err| err.to_string()),
                    file,
                });
        }
    }
    Ok(addons)
}

pub struct ZapEngine {
    jar: Option<PathBuf>,
    bundle_version: Option<String>,
    extracted: PathBuf,
    store: PathBuf,
}

impl ZapEngine {
    pub fn locate(home: &Path, cwd: &Path, bundle_version: Option<String>) -> Self {
        let directories = candidate_dirs(home, cwd);
        let jar = directories.iter().find_map(|dir| find_jar(dir));
        Self {
            jar,
            bundle_version,
            extracted: directories[0].clone(),
            store: home.join(".kibo/engine-addons"),
        }
    }
    pub fn available(&self) -> bool {
        self.bundle_version.is_some() || self.jar.is_some()
    }
    pub fn describe(&self) -> String {
        self.jar
            .as_deref()
            .and_then(jar_version)
            .or(self.bundle_version.as_deref())
            .map_or_else(
                || "ZAP (none found)".into(),
                |version| format!("ZAP {}", version.trim()),
            )
    }
    pub fn addon_file(&self, id: &str) -> Option<PathBuf> {
        files(&self.store)
            .ok()?
            .into_iter()
            .find(|file| id_of(file) == Some(id))
    }
    pub fn needs(&self, id: &str) -> io::Result<BTreeSet<String>> {
        let file = self
            .addon_file(id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Missing add-on"))?;
        Ok(Manifest::read(&file)?.dependencies)
    }
    fn plugin_dir(&self) -> PathBuf {
        let directory = if self.bundle_version.is_some() {
            &self.extracted
        } else {
            self.jar
                .as_deref()
                .and_then(Path::parent)
                .unwrap_or(&self.extracted)
        };
        directory.join("plugin")
    }
    pub fn read_included_addons(&self) -> io::Result<Vec<String>> {
        read_ids(&self.plugin_dir())
    }
    pub fn read_bundled_packages(&self) -> io::Result<BTreeMap<String, InstalledAddon>> {
        read_installed_addons(&self.plugin_dir())
    }
    pub fn start_daemon(
        &self,
        _timeout: Duration,
        _cancelled: &AtomicBool,
    ) -> Result<ZapDaemon, String> {
        Err(
            "The legacy engine has been removed. The built-in rust_scanner runs natively."
                .to_owned(),
        )
    }
}

/// Pure-Rust HTTP API session wrapper for an optional external HTTP scanner endpoint.
pub struct ZapDaemon {
    api: ZapApiClient,
}

impl ZapDaemon {
    pub fn attach(base_url: &str, api_key: impl Into<String>) -> Result<Self, String> {
        let api = ZapApiClient::new(base_url, api_key)?;
        Ok(Self { api })
    }
    pub fn api(&self) -> &ZapApiClient {
        &self.api
    }
    pub fn base_url(&self) -> String {
        self.api.base_url()
    }
    pub fn shutdown(&mut self) {}
}

impl Drop for ZapDaemon {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Generate a fresh 128-bit engine API key encoded as 32 lowercase hex digits.
pub fn new_api_key() -> Result<String, String> {
    let mut key_bytes = [0u8; 16];
    getrandom::fill(&mut key_bytes)
        .map_err(|e| format!("failed to generate engine api key: {e}"))?;
    Ok(hex::encode(key_bytes))
}

/// Write an owner-only `api-key.conf` inside `dir`.
pub fn write_key_file(dir: &Path, key: &str) -> io::Result<PathBuf> {
    let path = dir.join("api-key.conf");
    crate::core::private_files::write_bytes(&path, format!("api.key={key}\n").as_bytes())?;
    Ok(path)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineProbe {
    Available {
        description: String,
        version: String,
        endpoint: String,
    },
    Empty(String),
    Error(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum EngineLifecycleState {
    #[default]
    Idle,
    Available(String),
    Empty(String),
    Running,
    Failed(String),
    Closed,
}

impl EngineLifecycleState {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Idle => "Not checked",
            Self::Available(_) => "Available",
            Self::Empty(_) => "Empty (no engine installed)",
            Self::Running => "Running",
            Self::Failed(_) => "Failed",
            Self::Closed => "Closed",
        }
    }
}

/// Single-owner resource handle created when an engine starts.
pub struct EngineLease {
    pub owner_pid: Option<u32>,
    pub endpoint: String,
    pub version: String,
    release_hook: Option<Box<dyn FnMut() + Send>>,
}

impl std::fmt::Debug for EngineLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineLease")
            .field("owner_pid", &self.owner_pid)
            .field("endpoint", &self.endpoint)
            .field("version", &self.version)
            .field("held", &self.release_hook.is_some())
            .finish()
    }
}

impl EngineLease {
    #[must_use]
    pub fn new(
        owner_pid: Option<u32>,
        endpoint: impl Into<String>,
        version: impl Into<String>,
        on_release: impl FnMut() + Send + 'static,
    ) -> Self {
        Self {
            owner_pid,
            endpoint: endpoint.into(),
            version: version.into(),
            release_hook: Some(Box::new(on_release)),
        }
    }
    pub fn is_held(&self) -> bool {
        self.release_hook.is_some()
    }
    pub fn release(&mut self) -> bool {
        let Some(mut hook) = self.release_hook.take() else {
            return false;
        };
        hook();
        true
    }
}

impl Drop for EngineLease {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

#[derive(Debug)]
pub enum EngineStartOutcome {
    Started(EngineLease),
    StartedThenFailed { lease: EngineLease, reason: String },
}

pub trait EngineAdapter: Send + Sync {
    fn probe(&self) -> EngineProbe;
    fn start(&self, api_key: &str) -> Result<EngineStartOutcome, String>;
}

/// Read-only local disk probe without starting any process.
#[derive(Clone, Debug)]
pub struct LocalFixtureEngineAdapter {
    home: PathBuf,
    cwd: PathBuf,
    bundle_version: Option<String>,
}

impl LocalFixtureEngineAdapter {
    #[must_use]
    pub fn new(home: PathBuf, cwd: PathBuf, bundle_version: Option<String>) -> Self {
        Self {
            home,
            cwd,
            bundle_version,
        }
    }
}

impl EngineAdapter for LocalFixtureEngineAdapter {
    fn probe(&self) -> EngineProbe {
        if !self.cwd.exists() && !self.home.exists() && self.bundle_version.is_none() {
            return EngineProbe::Error("Engine search paths do not exist.".into());
        }
        let engine = ZapEngine::locate(&self.home, &self.cwd, self.bundle_version.clone());
        if !engine.available() {
            return EngineProbe::Empty(
                "No external ZAP archive installed locally; built-in Rust scanner is active."
                    .into(),
            );
        }
        let version = engine.describe();
        let addon_count = engine.read_included_addons().map(|v| v.len()).unwrap_or(0);
        EngineProbe::Available {
            description: format!("{version} ({addon_count} bundled add-on(s))"),
            version,
            endpoint: "local-fixture".into(),
        }
    }
    fn start(&self, _api_key: &str) -> Result<EngineStartOutcome, String> {
        Err("Local fixture adapter does not start external processes or network I/O.".into())
    }
}

/// Real production engine adapter for the built-in pure-Rust engine (`rust_scanner`)
/// and optional external HTTP scanner endpoint (`ZapDaemon` / `ZapApiClient`).
#[derive(Clone, Debug)]
pub struct RealEngineAdapter {
    external_zap_url: Option<String>,
    external_zap_api_key: String,
}

impl RealEngineAdapter {
    #[must_use]
    pub fn new(external_zap_url: Option<String>, external_zap_api_key: String) -> Self {
        Self {
            external_zap_url,
            external_zap_api_key,
        }
    }
}

impl EngineAdapter for RealEngineAdapter {
    fn probe(&self) -> EngineProbe {
        if let Some(url) = self
            .external_zap_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return match ZapDaemon::attach(url, self.external_zap_api_key.as_str())
                .and_then(|d| d.api().core_version())
            {
                Ok(ver) => EngineProbe::Available {
                    description: format!(
                        "Built-in rust_scanner ready + external HTTP scanner endpoint {ver}"
                    ),
                    version: ver,
                    endpoint: url.to_owned(),
                },
                Err(err) => EngineProbe::Error(format!(
                    "External scanner endpoint unreachable at {url}: {err} (built-in rust_scanner ready)"
                )),
            };
        }
        EngineProbe::Available {
            description:
                "Built-in rust_scanner active (native Rust crawler with passive and active checks)"
                    .into(),
            version: "rust_scanner".into(),
            endpoint: "in-process://rust_scanner".into(),
        }
    }

    fn start(&self, _api_key: &str) -> Result<EngineStartOutcome, String> {
        let endpoint = self
            .external_zap_url
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "in-process://rust_scanner".to_owned());
        let lease = EngineLease::new(Some(std::process::id()), endpoint, "rust_scanner", || {});
        Ok(EngineStartOutcome::Started(lease))
    }
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MockBehavior {
    Available,
    Empty(String),
    ProbeError(String),
    StartSuccess,
    StartThenFail(String),
}

#[cfg(test)]
#[derive(Clone, Debug)]
pub struct MockEngineAdapter {
    pub behavior: MockBehavior,
    pub starts: Arc<AtomicUsize>,
    pub releases: Arc<AtomicUsize>,
    pub owner_pid: u32,
}

#[cfg(test)]
impl MockEngineAdapter {
    #[must_use]
    pub fn new(behavior: MockBehavior) -> Self {
        Self {
            behavior,
            starts: Arc::new(AtomicUsize::new(0)),
            releases: Arc::new(AtomicUsize::new(0)),
            owner_pid: 42_042,
        }
    }
}

#[cfg(test)]
impl EngineAdapter for MockEngineAdapter {
    fn probe(&self) -> EngineProbe {
        match &self.behavior {
            MockBehavior::Available
            | MockBehavior::StartSuccess
            | MockBehavior::StartThenFail(_) => EngineProbe::Available {
                description: "Mock Engine 1.0 (simulated)".into(),
                version: "1.0-mock".into(),
                endpoint: "mock://127.0.0.1:0".into(),
            },
            MockBehavior::Empty(msg) => EngineProbe::Empty(msg.clone()),
            MockBehavior::ProbeError(err) => EngineProbe::Error(err.clone()),
        }
    }

    fn start(&self, api_key: &str) -> Result<EngineStartOutcome, String> {
        if api_key.len() != 32 {
            return Err("Invalid 128-bit API key length.".into());
        }
        match &self.behavior {
            MockBehavior::ProbeError(err) => Err(err.clone()),
            MockBehavior::Empty(msg) => Err(msg.clone()),
            MockBehavior::Available | MockBehavior::StartSuccess => {
                self.starts.fetch_add(1, Ordering::SeqCst);
                let releases = Arc::clone(&self.releases);
                let lease = EngineLease::new(
                    Some(self.owner_pid),
                    "mock://127.0.0.1:0",
                    "1.0-mock",
                    move || {
                        releases.fetch_add(1, Ordering::SeqCst);
                    },
                );
                Ok(EngineStartOutcome::Started(lease))
            }
            MockBehavior::StartThenFail(reason) => {
                self.starts.fetch_add(1, Ordering::SeqCst);
                let releases = Arc::clone(&self.releases);
                let lease = EngineLease::new(
                    Some(self.owner_pid),
                    "mock://127.0.0.1:0",
                    "1.0-mock",
                    move || {
                        releases.fetch_add(1, Ordering::SeqCst);
                    },
                );
                Ok(EngineStartOutcome::StartedThenFailed {
                    lease,
                    reason: reason.clone(),
                })
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineDiagnostics {
    pub state: EngineLifecycleState,
    pub available: bool,
    pub owner_pid: Option<u32>,
    pub endpoint: String,
    pub version: String,
    pub failure_reason: Option<String>,
    pub release_count: usize,
    pub closed: bool,
}

/// Single session owner governing engine state, lease, failure diagnostics, and idempotent cleanup.
#[derive(Debug, Default)]
pub struct EngineSession {
    state: EngineLifecycleState,
    available: bool,
    lease: Option<EngineLease>,
    owner_pid: Option<u32>,
    endpoint: String,
    version: String,
    failure_reason: Option<String>,
    release_count: usize,
    closed: bool,
}

impl EngineSession {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn apply_probe(&mut self, probe: EngineProbe) {
        self.closed = false;
        match probe {
            EngineProbe::Available {
                description,
                version,
                endpoint,
            } => {
                self.available = true;
                self.version = version;
                self.endpoint = endpoint;
                if self.lease.is_none() {
                    self.failure_reason = None;
                    self.state = EngineLifecycleState::Available(description);
                }
            }
            EngineProbe::Empty(msg) => {
                self.available = false;
                if self.lease.is_none() {
                    self.failure_reason = None;
                    self.state = EngineLifecycleState::Empty(msg);
                }
            }
            EngineProbe::Error(err) => {
                self.available = false;
                self.failure_reason = Some(err.clone());
                if self.lease.is_none() {
                    self.state = EngineLifecycleState::Failed(err);
                }
            }
        }
    }

    pub fn read_status(&mut self, adapter: &dyn EngineAdapter) {
        self.apply_probe(adapter.probe());
    }

    pub fn apply_start_result(&mut self, result: Result<EngineStartOutcome, String>) {
        let _ = self.release_lease_once();
        self.closed = false;
        match result {
            Ok(EngineStartOutcome::Started(lease)) => {
                self.available = true;
                self.owner_pid = lease.owner_pid;
                self.endpoint = lease.endpoint.clone();
                self.version = lease.version.clone();
                self.failure_reason = None;
                self.lease = Some(lease);
                self.state = EngineLifecycleState::Running;
            }
            Ok(EngineStartOutcome::StartedThenFailed { lease, reason }) => {
                self.available = false;
                self.owner_pid = lease.owner_pid;
                self.endpoint = lease.endpoint.clone();
                self.version = lease.version.clone();
                self.failure_reason = Some(reason.clone());
                self.lease = Some(lease);
                self.state = EngineLifecycleState::Failed(reason);
            }
            Err(reason) => {
                self.available = false;
                self.owner_pid = None;
                self.failure_reason = Some(reason.clone());
                self.state = EngineLifecycleState::Failed(reason);
            }
        }
    }

    pub fn start(&mut self, adapter: &dyn EngineAdapter) {
        let result = new_api_key().and_then(|key| adapter.start(&key));
        self.apply_start_result(result);
    }

    pub fn track_live_scan(
        &mut self,
        endpoint: impl Into<String>,
        version: impl Into<String>,
        on_release: impl FnMut() + Send + 'static,
    ) {
        let lease = EngineLease::new(Some(std::process::id()), endpoint, version, on_release);
        self.apply_start_result(Ok(EngineStartOutcome::Started(lease)));
    }

    pub fn mark_live_scan_failed(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        let endpoint = self.endpoint.clone();
        let version = self.version.clone();
        if let Some(lease) = self.lease.take() {
            self.apply_start_result(Ok(EngineStartOutcome::StartedThenFailed { lease, reason }));
        } else {
            let lease = EngineLease::new(Some(std::process::id()), endpoint, version, || {});
            self.apply_start_result(Ok(EngineStartOutcome::StartedThenFailed { lease, reason }));
        }
    }

    fn release_lease_once(&mut self) -> bool {
        let Some(mut lease) = self.lease.take() else {
            return false;
        };
        if lease.release() {
            self.release_count = self.release_count.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn close(&mut self) -> usize {
        let _ = self.release_lease_once();
        self.closed = true;
        self.owner_pid = None;
        if let Some(reason) = &self.failure_reason {
            self.state = EngineLifecycleState::Failed(reason.clone());
        } else {
            self.state = EngineLifecycleState::Closed;
        }
        self.release_count
    }

    #[must_use]
    pub fn failure_reason(&self) -> Option<&str> {
        self.failure_reason.as_deref()
    }

    #[must_use]
    pub fn diagnostics(&self) -> EngineDiagnostics {
        EngineDiagnostics {
            state: self.state.clone(),
            available: self.available,
            owner_pid: self.owner_pid,
            endpoint: self.endpoint.clone(),
            version: self.version.clone(),
            failure_reason: self.failure_reason.clone(),
            release_count: self.release_count,
            closed: self.closed,
        }
    }
}

impl Drop for EngineSession {
    fn drop(&mut self) {
        let _ = self.release_lease_once();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn katana_queue_strategies_order_breadth_depth_and_priority_like_reference() {
        // Katana strategy.go + queue.go: breadth-first is FIFO, depth-first a
        // LIFO stack, priority picks the lowest (score, insertion order).
        let urls = ["/a", "/b", "/c"];

        let mut bfs = CrawlQueue::new(QueueStrategy::BreadthFirst);
        for u in urls {
            bfs.push(u, 1, 0);
        }
        assert_eq!(
            bfs.pending()
                .iter()
                .map(|j| j.url.as_str())
                .collect::<Vec<_>>(),
            ["/a", "/b", "/c"]
        );
        assert_eq!(bfs.pop().map(|j| j.url), Some("/a".to_owned()));

        let mut dfs = CrawlQueue::new(QueueStrategy::DepthFirst);
        for u in urls {
            dfs.push(u, 1, 0);
        }
        assert_eq!(
            dfs.pending()
                .iter()
                .map(|j| j.url.as_str())
                .collect::<Vec<_>>(),
            ["/c", "/b", "/a"]
        );
        assert_eq!(dfs.pop().map(|j| j.url), Some("/c".to_owned()));

        let mut heap = CrawlQueue::new(QueueStrategy::Priority);
        heap.push("/plain", 2, 2);
        heap.push("/admin", 3, 1);
        heap.push("/tie-a", 1, 0);
        heap.push("/tie-b", 1, 0);
        assert_eq!(
            heap.pending()
                .iter()
                .map(|j| j.url.as_str())
                .collect::<Vec<_>>(),
            ["/tie-a", "/tie-b", "/admin", "/plain"]
        );
        assert_eq!(heap.pop().map(|j| j.url), Some("/tie-a".to_owned()));
        assert_eq!(heap.pop().map(|j| j.url), Some("/tie-b".to_owned()));
        assert_eq!(heap.pop().map(|j| j.url), Some("/admin".to_owned()));
        assert_eq!(heap.pop().map(|j| j.url), Some("/plain".to_owned()));
        assert_eq!(heap.pop(), None);
        assert!(heap.is_empty());
    }

    #[test]
    fn crawl_priority_promotes_surface_words_and_queries_like_katana_priority_go() {
        // priority.go: depth - surfaceScore, lower visited first.
        assert_eq!(crawl_priority(2, "https://app.test/docs/intro"), 2);
        assert_eq!(crawl_priority(3, "https://app.test/admin/users"), 1);
        assert_eq!(crawl_priority(2, "https://app.test/search?q=id"), 1);
        assert_eq!(crawl_priority(3, "https://app.test/admin?tab=config"), 0);
        assert_eq!(surface_bonus("https://app.test/login", "POST"), 3);
        assert_eq!(surface_bonus("not a url", "GET"), 0);
        // Invalid labels round-trip through the same naming as Katana's CLI flag.
        assert_eq!(
            QueueStrategy::from_label("depth-first"),
            Ok(QueueStrategy::DepthFirst)
        );
        assert!(QueueStrategy::from_label("random").is_err());
    }

    #[test]
    fn checkpoint_saves_and_restores_pending_and_visited_like_katana_seedstate() {
        let mut queue = CrawlQueue::new(QueueStrategy::Priority);
        queue.push("https://app.test/admin", 2, 1);
        queue.push("https://app.test/docs", 1, 1);
        let state = SeedState::capture(
            &queue,
            ["https://app.test/", "https://app.test/admin"]
                .map(String::from)
                .into_iter(),
        );

        assert_eq!(state.pending.len(), 2);
        // Pop order: lowest score first; ties keep FIFO.
        assert_eq!(state.pending[0].url, "https://app.test/admin");
        assert_eq!(state.pending[0].method, "GET");
        assert_eq!(state.pending[0].depth, 2);
        assert_eq!(
            state.visited,
            ["https://app.test/", "https://app.test/admin"].map(String::from)
        );

        let path =
            std::env::temp_dir().join(format!("kibo-checkpoint-test-{}.json", std::process::id()));
        let saved = state.save(&path);
        assert!(saved.is_ok());
        let loaded = SeedState::load(&path);
        assert_eq!(loaded, Ok(state));
        // Katana checkpoint.go omits empty fields (`omitempty`).
        let json = fs::read_to_string(&path).unwrap_or_default();
        assert!(json.contains("\"pending\""));
        assert!(json.contains("\"visited\""));
        assert!(!json.contains("\"body\""), "empty body must be omitted");
        assert!(
            !json.contains("\"headers\""),
            "empty headers must be omitted"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn checkpoint_resume_requeues_pending_and_marks_visited_seen_like_katana_restore() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let hit_d = Arc::new(AtomicBool::new(false));
        let hit_d_srv = Arc::clone(&hit_d);

        let srv = thread::spawn(move || {
            drop(listener.set_nonblocking(true));
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut conn, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                drop(conn.set_nonblocking(false));
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                if target == "/d" {
                    hit_d_srv.store(true, Ordering::Release);
                }
                let body = "<html>OK</html>".to_owned();
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(reply.as_bytes());
            }
        });

        // SeedState as if a previous crawl visited the seed and still had /d pending.
        let checkpoint = std::env::temp_dir().join(format!(
            "kibo-checkpoint-resume-{}.json",
            std::process::id()
        ));
        let state = SeedState {
            visited: vec![format!("http://127.0.0.1:{port}/")],
            pending: vec![RequestState {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:{port}/d"),
                depth: 1,
                ..RequestState::default()
            }],
        };
        state
            .save(&checkpoint)
            .unwrap_or_else(|e| panic!("save: {e}"));

        let mut cfg = LiveScanConfig::new(format!("http://127.0.0.1:{port}/"), ScanMode::CrawlOnly);
        cfg.poll_interval = Duration::from_millis(5);
        cfg.checkpoint_path = Some(checkpoint.clone());
        let handle = LiveScanHandle::start(cfg).unwrap();
        let mut resumed = false;
        for ev in &handle.receiver {
            if let ScanUpdate::Log(msg) = &ev
                && msg.starts_with("Resumed crawl from checkpoint")
            {
                resumed = true;
            }
            if matches!(ev, ScanUpdate::Done(_)) {
                break;
            }
        }
        handle.join();
        stop.store(true, Ordering::Release);
        drop(srv.join());

        assert!(resumed, "crawl must log the checkpoint resume");
        assert!(
            hit_d.load(Ordering::Acquire),
            "pending /d must be re-requested"
        );
        let _ = fs::remove_file(&checkpoint);
    }

    #[test]
    fn pure_rust_crawler_discovers_links_forms_and_finds_passive_plus_active_issues() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let srv = thread::spawn(move || {
            drop(listener.set_nonblocking(true));
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut conn, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                drop(conn.set_nonblocking(false));
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");

                let (status, ctype, body) = if target == "/" {
                    (
                        "200 OK",
                        "text/html",
                        r#"<html><body><a href="/search?q=hello">Search</a><form action="/login" method="GET"><input name="next" value="/home"></form></body></html>"#.to_owned(),
                    )
                } else if target.starts_with("/search") {
                    if target.contains("kibov7x") {
                        (
                            "200 OK",
                            "text/html",
                            "<html>Results: kibov7x<'\"</html>".to_owned(),
                        )
                    } else if target.contains("%27") || target.contains('\'') {
                        (
                            "500 Internal Server Error",
                            "text/html",
                            "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version".to_owned(),
                        )
                    } else {
                        (
                            "200 OK",
                            "text/html",
                            "<html>Clean search</html>".to_owned(),
                        )
                    }
                } else if target.starts_with("/login")
                    && target.contains("kibo-redirect.invalid")
                {
                    ("302 Found", "text/html", "Redirecting".to_owned())
                } else if target.starts_with("/robots.txt") || target.starts_with("/sitemap.xml") {
                    ("404 Not Found", "text/plain", "not found".to_owned())
                } else {
                    ("200 OK", "text/html", "<html>OK</html>".to_owned())
                };

                let extra = if status.starts_with("302") {
                    format!("Location: {REDIRECT_TARGET}\r\n")
                } else {
                    String::new()
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n{extra}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(reply.as_bytes());
            }
        });

        let mut cfg =
            LiveScanConfig::new(format!("http://127.0.0.1:{port}/"), ScanMode::CrawlAndAudit);
        cfg.poll_interval = Duration::from_millis(5);
        let handle = LiveScanHandle::start(cfg).unwrap();

        let mut entries = Vec::new();
        let mut issues = Vec::new();
        let mut final_phase = None;
        for ev in &handle.receiver {
            match ev {
                ScanUpdate::Entries(batch) => entries.extend(batch),
                ScanUpdate::Issues(batch) => issues.extend(batch),
                ScanUpdate::Done(phase) => {
                    final_phase = Some(phase);
                    break;
                }
                _ => {}
            }
        }
        handle.join();
        stop.store(true, Ordering::Release);
        drop(srv.join());

        assert_eq!(final_phase, Some(ScanPhase::Finished));
        assert!(entries.iter().any(|e| e.url.path() == "/search"));
        assert!(entries.iter().any(|e| e.url.path() == "/login"));
        assert!(
            issues
                .iter()
                .any(|i| i.details().title == "Cross-site scripting (reflected)"
                    && i.source() == "Rust active scan")
        );
        assert!(
            issues.iter().any(
                |i| i.details().title == "SQL injection (error-based)" && i.details().cwe == 89
            )
        );
        assert!(
            issues
                .iter()
                .any(|i| i.details().title == "Open redirection" && i.details().cwe == 601)
        );
        assert!(issues.iter().any(|i| i.source() == "Rust passive audit"));
    }

    #[test]
    fn sensitive_file_probe_and_fingerprinter_report_exposure_and_technologies() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let srv = thread::spawn(move || {
            drop(listener.set_nonblocking(true));
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut conn, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                drop(conn.set_nonblocking(false));
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");

                let (status, ctype, body) = if target == "/" {
                    (
                        "200 OK",
                        "text/html",
                        r#"<html><head><meta name="generator" content="WordPress 6.4"></head>
<body><a href="/about">About</a><!-- admin: ops@corp.example --></body></html>"#
                            .to_owned(),
                    )
                } else if target == "/.env" {
                    (
                        "200 OK",
                        "text/plain",
                        "APP_KEY=live_secret_value\nDB_HOST=internal.db\nDB_PASSWORD=hunter2\n".to_owned(),
                    )
                } else {
                    ("404 Not Found", "text/plain", "not found".to_owned())
                };

                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(reply.as_bytes());
            }
        });

        let mut cfg =
            LiveScanConfig::new(format!("http://127.0.0.1:{port}/"), ScanMode::CrawlAndAudit);
        cfg.poll_interval = Duration::from_millis(5);
        let handle = LiveScanHandle::start(cfg).unwrap();

        let mut entries = Vec::new();
        let mut issues = Vec::new();
        let mut final_phase = None;
        for ev in &handle.receiver {
            match ev {
                ScanUpdate::Entries(batch) => entries.extend(batch),
                ScanUpdate::Issues(batch) => issues.extend(batch),
                ScanUpdate::Done(phase) => {
                    final_phase = Some(phase);
                    break;
                }
                _ => {}
            }
        }
        handle.join();
        stop.store(true, Ordering::Release);
        drop(srv.join());

        assert_eq!(final_phase, Some(ScanPhase::Finished));

        // Sensitive-file probe: /.env returned real assignments -> High finding;
        // every other probed path 404s and stays silent.
        assert!(
            entries.iter().any(|e| e.url.path() == "/.env"),
            "the probe must have requested /.env"
        );
        let env_issue = issues.iter().find(|i| i.details().title.contains(".env"));
        assert!(
            env_issue.is_some(),
            "no .env exposure issue among: {:?}",
            issues
                .iter()
                .map(|i| i.details().title.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(env_issue.unwrap().details().severity, Severity::High);
        assert_eq!(env_issue.unwrap().details().cwe, 538);
        assert!(
            !issues.iter().any(|i| i.details().title.contains("backup.zip")),
            "404 paths must stay silent"
        );

        // Fingerprinter: generator meta -> WordPress; comment email -> passive finding.
        assert!(
            issues
                .iter()
                .any(|i| i.source() == "Rust fingerprinter"
                    && i.details().title == "Technology detected: WordPress 6.4")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.details().title.contains("Email address"))
        );
    }

    #[test]
    fn proxy_browser_cookies_unlock_authenticated_katana_crawl_and_skip_logout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let hit_logout = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let logout_flag = Arc::clone(&hit_logout);

        let srv = thread::spawn(move || {
            drop(listener.set_nonblocking(true));
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut conn, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                drop(conn.set_nonblocking(false));
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                let authed = req.lines().any(|l| {
                    l.to_ascii_lowercase().starts_with("cookie:")
                        && l.contains("sid=browser_real_42")
                });
                if target.starts_with("/logout") {
                    logout_flag.store(true, Ordering::Release);
                }

                let (status, ctype, body) = if !authed {
                    (
                        "401 Unauthorized",
                        "text/plain",
                        "Login required".to_owned(),
                    )
                } else if target == "/" {
                    (
                        "200 OK",
                        "text/html",
                        r#"<html><body><a href="/logout">Sign out</a><script>fetch('/api/admin?filter=all');</script></body></html>"#.to_owned(),
                    )
                } else if target.starts_with("/api/admin") {
                    if target.contains("kibov7x") {
                        (
                            "200 OK",
                            "text/html",
                            "<html>Filter: kibov7x<'\"</html>".to_owned(),
                        )
                    } else {
                        ("200 OK", "text/html", "<html>Admin panel</html>".to_owned())
                    }
                } else {
                    ("404 Not Found", "text/plain", "not found".to_owned())
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(reply.as_bytes());
            }
        });

        let captured = Entry {
            transaction_id: Some("proxy:1".into()),
            tool: Some("Proxy".into()),
            http_encoding: [PayloadEncoding::Utf8, PayloadEncoding::Utf8],
            original_http_encoding: None,
            response_bytes: None,
            server_ip: None,
            listener_port: Some(8080),
            edited: None,
            time: String::new(),
            duration_ms: None,
            method: "GET".into(),
            url: Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap(),
            status: 200,
            request: format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: sid=browser_real_42\r\n\r\n"
            ),
            response: "HTTP/1.1 200 OK\r\nSet-Cookie: prefs=dark; Path=/\r\n\r\nhi".into(),
            original_request: None,
            original_response: None,
            annotation: None,
            highlight: None,
            frames: Vec::new(),
        };

        let jar = seed_cookie_jar_from_entries(&[captured]);
        assert!(jar.len() >= 2);

        let mut cfg =
            LiveScanConfig::new(format!("http://127.0.0.1:{port}/"), ScanMode::CrawlAndAudit);
        cfg.seed_cookies = jar;
        cfg.poll_interval = Duration::from_millis(5);

        let handle = LiveScanHandle::start(cfg).unwrap();
        let mut entries = Vec::new();
        let mut issues = Vec::new();
        for ev in &handle.receiver {
            match ev {
                ScanUpdate::Entries(batch) => entries.extend(batch),
                ScanUpdate::Issues(batch) => issues.extend(batch),
                ScanUpdate::Done(_) => break,
                _ => {}
            }
        }
        handle.join();
        stop.store(true, Ordering::Release);
        drop(srv.join());

        assert!(
            !hit_logout.load(Ordering::Acquire),
            "logout link must never be visited"
        );
        assert!(
            entries
                .iter()
                .any(|e| e.url.path() == "/api/admin" && e.status == 200)
        );
        assert!(
            issues
                .iter()
                .any(|i| i.details().title == "Cross-site scripting (reflected)"
                    && i.details().path.starts_with("/api/admin"))
        );
    }

    #[test]
    fn pathtrie_promotes_high_cardinality_segments_like_katana() {
        let mut trie = PathTrie::default();
        assert_eq!(
            trie.fingerprint_url("https://app.test/items/123/detail?b=2&a=1"),
            "https://app.test/items/{num}/detail?a&b"
        );
        assert_eq!(
            trie.fingerprint_url("https://app.test/orders/550e8400-e29b-41d4-a716-446655440000"),
            "https://app.test/orders/{uuid}"
        );
        for idx in 0..=PROMOTION_THRESHOLD {
            let url = format!("https://app.test/category/slug-{idx}/detail?tab=1");
            assert!(
                trie.accept(&url),
                "slug-{idx} before collapse should be distinct"
            );
        }
        assert!(
            !trie.accept("https://app.test/category/slug-another/detail?tab=9"),
            "after promotion threshold, new slug collapses into {{param}}"
        );
    }

    #[test]
    fn katana_parser_extracts_base_lazy_srcset_js_endpoints_and_smart_forms() {
        let html = r#"<!doctype html>
<html>
<head><base href="https://app.test/v2/"><meta http-equiv="refresh" content="5;url=/notice"></head>
<body>
  <img data-src="/lazy/pic.png" srcset="/img/1x.jpg 1x, /img/2x.jpg 2x">
  <button formaction="submit?step=1">Go</button>
  <a href="/logout">Logout</a>
  <div hx-get="/api/feed">Feed</div>
  <script>fetch('/api/orders?limit=10'); window.open('/dashboard');</script>
  <form action="register" method="POST">
    <input name="email" type="email">
    <input name="csrf" type="hidden" value="tok_123">
  </form>
  <form action="/logout" method="POST"><input name="do" value="1"></form>
</body>
</html>"#;
        let resp = HttpMessage::new(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nLink: </next>; rel=next\r\n\r\n"
                .to_vec(),
        );
        let doc = extract_from_response("https://app.test/home", &resp, html);
        assert!(doc.urls.contains(&"https://app.test/next".to_owned()));
        assert!(doc.urls.contains(&"https://app.test/notice".to_owned()));
        assert!(
            doc.urls
                .contains(&"https://app.test/lazy/pic.png".to_owned())
        );
        assert!(doc.urls.contains(&"https://app.test/img/2x.jpg".to_owned()));
        assert!(
            doc.urls
                .contains(&"https://app.test/v2/submit?step=1".to_owned())
        );
        assert!(doc.urls.contains(&"https://app.test/api/feed".to_owned()));
        assert!(
            doc.urls
                .contains(&"https://app.test/api/orders?limit=10".to_owned())
        );
        assert!(doc.urls.contains(&"https://app.test/dashboard".to_owned()));
        assert!(is_destructive_logout_url("https://app.test/logout"));

        assert_eq!(doc.forms.len(), 1);
        assert_eq!(doc.forms[0].action_url, "https://app.test/v2/register");
        assert_eq!(doc.forms[0].method, "POST");
        assert!(
            doc.forms[0]
                .params
                .contains(&("email".into(), "crawler@example.org".into()))
        );
        assert!(
            doc.forms[0]
                .params
                .contains(&("csrf".into(), "tok_123".into()))
        );
    }

    #[test]
    fn secret_finder_detects_real_secrets_and_rejects_svg_image_and_base64_false_positives() {
        let html_with_svg_base64_and_real_secrets = r#"
<html>
<body>
  <!-- Inline SVG & Data URIs should never trigger false positives -->
  <svg viewBox="0 0 100 100"><path d="M10 10 L90 90" id="AIzaFakeInsideSvg000000000000000000000"/></svg>
  <img src="data:image/svg+xml;base64,QUl6YVN5Q29vbFNlY3JldEluU3ZnMTIzNDU2Nzg5MDEyMzQ1Njc4OTA="/>
  <script>
    // Long opaque base64 asset / SHA1 hash / UUID should NOT trigger false positives:
    const bundleData = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5";
    const chunkSha1 = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3";
    const reqUuid = "550e8400-e29b-41d4-a716-446655440000";
    const fakeJwt = "eyNotJsonHeader123.eyNotJsonPayload456.signature789";
    const placeholder = "api_key = 'your_api_key_placeholder_here'";

    // Real secrets SHOULD be detected cleanly:
    const gApi = "AIzaSyD4k7pX9qL2mN8vR1tZ5wY3cB6fH0jK2mP";
    const stripe = "sk_live_51H9xYzAbCdEfGhIjKlMnOpQr";
    const awsKey = "AKIA4X9M2Q7L8P3R5T6W";
    const aws_secret_access_key = "k9M2pQ7xL4vN8bR3cT6wZ1yF5hJ0dG9sA2eK4mP8";
    const validJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Ik9wZW5TdWl0ZSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
  </script>
</body>
</html>"#;

        let hits = find_secrets_in_text(html_with_svg_base64_and_real_secrets);
        let rules: Vec<&str> = hits.iter().map(|h| h.rule).collect();

        assert!(rules.contains(&"Google API Key"), "{rules:?}");
        assert!(rules.contains(&"Stripe Live API Key"), "{rules:?}");
        assert!(rules.contains(&"AWS Access Key ID"), "{rules:?}");
        assert!(rules.contains(&"AWS Secret Access Key"), "{rules:?}");
        assert!(rules.contains(&"JSON Web Token"), "{rules:?}");
        assert!(!rules.contains(&"API Key / Secret Assignment"));
        assert!(!rules.contains(&"GCP Service Account Key ID"));
        assert!(!rules.contains(&"GitHub/Social Token Assignment"));
        assert!(hits.iter().all(|h| !h.masked.contains("FakeInsideSvg")));

        // Verify SVG / image Content-Type responses are skipped cleanly:
        let svg_url = Url::parse("https://app.test/assets/logo.svg").unwrap();
        let svc = HttpService::new("app.test", 443, true);
        let req = build_request("GET", &svg_url, None);
        let svg_resp = HttpMessage::new(
            b"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\n\r\nAIzaSyD4k7pX9qL2mN8vR1tZ5wY3cB6fH0jK2mP"
                .to_vec(),
        );
        assert!(
            scan_secrets_for_response(
                &svg_url,
                &svc,
                &req,
                &svg_resp,
                "AIzaSyD4k7pX9qL2mN8vR1tZ5wY3cB6fH0jK2mP"
            )
            .is_empty()
        );
    }

    #[test]
    fn native_scan_emits_live_cdp_page_shot_from_debugger_port() {
        use sha1::{Digest, Sha1};
        use std::io::BufRead;

        let http_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let cdp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let cdp_port = cdp_listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_http = Arc::clone(&stop);
        let stop_cdp = Arc::clone(&stop);

        let http_srv = thread::spawn(move || {
            let _ = http_listener.set_nonblocking(true);
            while !stop_http.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = http_listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                let body =
                    "<html><title>CDP Live</title><body><a href=\"/slow\">next</a></body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                if std::str::from_utf8(&buf)
                    .unwrap_or("")
                    .starts_with("GET /slow")
                {
                    thread::sleep(Duration::from_millis(350));
                }
                let _ = std::io::Write::write_all(&mut stream, resp.as_bytes());
            }
        });

        let cdp_srv = thread::spawn(move || {
            let _ = cdp_listener.set_nonblocking(true);
            while !stop_cdp.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = cdp_listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                thread::spawn(move || {
                    let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                    let mut req = String::new();
                    if reader.read_line(&mut req).is_err() {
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
                    if req.starts_with("GET /json/list") {
                        let body = format!(
                            r#"[{{"id":"tab1","type":"page","url":"http://127.0.0.1:{http_port}/","title":"CDP Live","webSocketDebuggerUrl":"ws://127.0.0.1:{cdp_port}/devtools/page/tab1"}}]"#
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = std::io::Write::write_all(&mut stream, resp.as_bytes());
                        return;
                    }
                    let mut h = Sha1::new();
                    h.update(ws_key.as_bytes());
                    h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                    let accept = general_purpose::STANDARD.encode(h.finalize());
                    let _ = std::io::Write::write_all(
                        &mut stream,
                        format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                        )
                        .as_bytes(),
                    );
                    loop {
                        let mut head = [0u8; 2];
                        if std::io::Read::read_exact(&mut reader, &mut head).is_err() {
                            break;
                        }
                        if head[0] & 0x0f == 8 {
                            break;
                        }
                        let mut len = usize::from(head[1] & 0x7f);
                        if len == 126 {
                            let mut ext = [0u8; 2];
                            let _ = std::io::Read::read_exact(&mut reader, &mut ext);
                            len = usize::from(u16::from_be_bytes(ext));
                        }
                        let mut mask = [0u8; 4];
                        if head[1] & 0x80 != 0 {
                            let _ = std::io::Read::read_exact(&mut reader, &mut mask);
                        }
                        let mut payload = vec![0u8; len];
                        if std::io::Read::read_exact(&mut reader, &mut payload).is_err() {
                            break;
                        }
                        if head[1] & 0x80 != 0 {
                            for (i, b) in payload.iter_mut().enumerate() {
                                *b ^= mask[i % 4];
                            }
                        }
                        let cmd: Value = serde_json::from_slice(&payload).unwrap();
                        let id = cmd["id"].as_u64().unwrap();
                        let result = match cmd["method"].as_str().unwrap_or("") {
                            "Page.captureScreenshot" => serde_json::json!({
                                "data": general_purpose::STANDARD.encode(include_bytes!("../../assets/kibo_16.png"))
                            }),
                            "Page.getLayoutMetrics" => serde_json::json!({
                                "cssLayoutViewport": { "clientWidth": 1280 }
                            }),
                            _ => serde_json::json!({}),
                        };
                        let reply = serde_json::json!({ "id": id, "result": result }).to_string();
                        let bytes = reply.as_bytes();
                        let mut frame = vec![0x81u8];
                        if bytes.len() < 126 {
                            frame.push(bytes.len() as u8);
                        } else {
                            frame.push(126);
                            frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                        }
                        frame.extend_from_slice(bytes);
                        if std::io::Write::write_all(&mut stream, &frame).is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let mut cfg = LiveScanConfig::new(
            format!("http://127.0.0.1:{http_port}/"),
            ScanMode::CrawlOnly,
        );
        cfg.poll_interval = Duration::from_millis(5);
        cfg.cdp_ports = vec![cdp_port];
        let handle = LiveScanHandle::start(cfg).unwrap();

        let mut shots = Vec::new();
        for ev in &handle.receiver {
            match ev {
                ScanUpdate::PageShot(shot) => shots.push(shot),
                ScanUpdate::Done(_) => break,
                _ => {}
            }
        }
        handle.join();
        stop.store(true, Ordering::Release);
        drop(http_srv.join());
        drop(cdp_srv.join());

        assert!(!shots.is_empty(), "expected live CDP PageShot updates");
        assert_eq!(shots[0].png, include_bytes!("../../assets/kibo_16.png"));
        assert_eq!(shots[0].title, "CDP Live");
    }

    #[test]
    fn zap_scanner_maps_severity_confidence_and_flattens_report_instances() {
        use serde_json::json;

        assert_eq!(severity("High"), Severity::High);
        assert_eq!(severity("medium"), Severity::Medium);
        assert_eq!(severity("low"), Severity::Low);
        assert_eq!(severity("informational"), Severity::Information);
        assert_eq!(confidence("User Confirmed"), Confidence::Certain);
        assert_eq!(confidence("Medium"), Confidence::Firm);
        assert_eq!(confidence("Low"), Confidence::Tentative);

        let report = json!({
            "site": [{
                "alerts": [{
                    "name": "Reflected XSS",
                    "risk": "High",
                    "confidence": "High",
                    "instances": [
                        {"uri": "https://app.test/search?q=1", "param": "q", "evidence": "<svg>"},
                        {"uri": "https://app.test/search?q=2", "param": "q", "evidence": "<img/>"}
                    ]
                }]
            }]
        });
        let flattened = extract_alerts(&report);
        assert_eq!(flattened.len(), 2);

        let msgs = HashMap::new();
        let mut mapper = SavedAlerts::new(&msgs);
        let issue = mapper.map_alert(&flattened[0]).unwrap();
        assert_eq!(issue.details().severity, Severity::High);
        assert_eq!(issue.details().confidence, Confidence::Certain);
        assert_eq!(issue.details().path, "/search?q=1");
    }

    #[test]
    fn live_scan_handle_runs_crawl_and_active_audit_on_dedicated_thread() {
        use std::sync::atomic::AtomicUsize;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let spider_polls = Arc::new(AtomicUsize::new(0));
        let ascan_polls = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let sp = Arc::clone(&spider_polls);
        let ap = Arc::clone(&ascan_polls);
        let stop_srv = Arc::clone(&stop);

        let srv = thread::spawn(move || {
            drop(listener.set_nonblocking(true));
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut conn, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                drop(conn.set_nonblocking(false));
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("/JSON/core/view/version/") {
                    r#"{"version":"2.15.0"}"#.to_owned()
                } else if req.contains("/JSON/context/action/newContext/") {
                    r#"{"contextId":"ctx-1"}"#.to_owned()
                } else if req.contains("/JSON/context/action/")
                    || req.contains("/JSON/core/action/accessUrl/")
                {
                    r#"{"Result":"OK"}"#.to_owned()
                } else if req.contains("/JSON/spider/action/scan/") {
                    r#"{"scan":"sp-1"}"#.to_owned()
                } else if req.contains("/JSON/spider/view/status/") {
                    let n = sp.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        r#"{"status":"50"}"#.to_owned()
                    } else {
                        r#"{"status":"100"}"#.to_owned()
                    }
                } else if req.contains("/JSON/spider/view/results/") {
                    r#"{"results":["https://app.test/","https://app.test/login"]}"#.to_owned()
                } else if req.contains("/JSON/ascan/action/scan/") {
                    r#"{"scan":"as-1"}"#.to_owned()
                } else if req.contains("/JSON/ascan/view/status/") {
                    let n = ap.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        r#"{"status":"50"}"#.to_owned()
                    } else {
                        r#"{"status":"100"}"#.to_owned()
                    }
                } else if req.contains("/JSON/autoupdate/view/installedAddons/") {
                    r#"{"installedAddons":[]}"#.to_owned()
                } else if req.contains("/JSON/core/view/alerts/") {
                    r#"{"alerts":[{"id":"10","url":"https://app.test/login","name":"SQL Injection","risk":"High","confidence":"Firm","param":"user","evidence":"SQL syntax","cweid":"89","wascid":"19"}]}"#.to_owned()
                } else if req.contains("/JSON/core/view/messages/") {
                    if req.contains("start=0") {
                        r#"{"messages":[{"id":"1","requestHeader":"GET https://app.test/login HTTP/1.1\r\nHost: app.test","requestBody":"","responseHeader":"HTTP/1.1 200 OK\r\nContent-Type: text/html","responseBody":"ok"}]}"#.to_owned()
                    } else {
                        r#"{"messages":[]}"#.to_owned()
                    }
                } else {
                    r#"{}"#.to_owned()
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(reply.as_bytes());
            }
        });

        let mut cfg = LiveScanConfig::new("https://app.test/", ScanMode::CrawlAndAudit);
        cfg.zap_url = Some(format!("http://127.0.0.1:{port}"));
        cfg.scope_includes = vec!["https://app\\.test/.*".into()];
        cfg.poll_interval = Duration::from_millis(5);
        cfg.capture_browser_screenshots = false;
        cfg.launch_headless_browser = false;
        let handle = LiveScanHandle::start(cfg).unwrap();

        let mut seen_phases = Vec::new();
        let mut collected_entries = Vec::new();
        let mut collected_issues = Vec::new();
        let mut final_phase = None;
        for ev in &handle.receiver {
            match ev {
                ScanUpdate::Progress(p) => seen_phases.push(p.phase),
                ScanUpdate::Entries(entries) => collected_entries.extend(entries),
                ScanUpdate::Issues(issues) => collected_issues.extend(issues),
                ScanUpdate::Done(phase) => {
                    final_phase = Some(phase);
                    break;
                }
                ScanUpdate::Log(_)
                | ScanUpdate::PageShot(_)
                | ScanUpdate::RuleProgress { .. }
                | ScanUpdate::Paused(_) => {}
            }
        }
        handle.join();
        stop.store(true, Ordering::Release);
        drop(srv.join());

        assert_eq!(final_phase, Some(ScanPhase::Finished));
        assert!(seen_phases.contains(&ScanPhase::Crawling));
        assert!(seen_phases.contains(&ScanPhase::Auditing));
        assert_eq!(collected_entries.len(), 1);
        assert_eq!(collected_entries[0].url.as_str(), "https://app.test/login");
        assert_eq!(collected_entries[0].status, 200);
        assert_eq!(collected_issues.len(), 1);
        assert_eq!(collected_issues[0].details().title, "SQL Injection");
        assert_eq!(collected_issues[0].details().cwe, 89);
        assert!(
            collected_issues[0].found_by("ZAP crawl")
                || collected_issues[0].found_by("ZAP active scan")
        );
    }

    #[test]
    fn zap_parity_config_ssti_crlf_cors_skip_rules_and_seen_elsewhere() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let skipped_hit = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let skip_flag = Arc::clone(&skipped_hit);

        let srv = thread::spawn(move || {
            drop(listener.set_nonblocking(true));
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut conn, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                drop(conn.set_nonblocking(false));
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("/");
                if target.contains("skipme=kibov7x") {
                    skip_flag.store(true, Ordering::Release);
                }
                let acao = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("origin:"))
                    .and_then(|l| l.split_once(':'))
                    .map(|(_, v)| v.trim().to_owned());

                let (extra_hdr, body) = if target.contains("777*777")
                    || target.contains("777%2A777")
                {
                    (String::new(), "<html>Eval: 603729</html>".to_owned())
                } else if target.contains("X-Kibo-Injected") {
                    (
                        "X-Kibo-Injected: 1\r\n".to_owned(),
                        "<html>ok</html>".to_owned(),
                    )
                } else if target == "/" {
                    (
                        String::new(),
                        r#"<html><body><!-- hidden /secret-admin?name=test&skipme=1 --></body></html>"#.to_owned(),
                    )
                } else {
                    (String::new(), "<html>ok</html>".to_owned())
                };
                let cors_hdr = acao
                    .map(|o| {
                        format!(
                            "Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Credentials: true\r\n"
                        )
                    })
                    .unwrap_or_default();
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nServer: Apache/2.4.58\r\nContent-Type: text/html\r\n{extra_hdr}{cors_hdr}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(reply.as_bytes());
            }
        });

        let mut opts = Options::default();
        opts.robots = false;
        opts.sitemap = false;
        opts.hidden_links = true;
        opts.skips = Some(vec![Skip {
            parameter: "URL parameter".into(),
            match_type: "Is".into(),
            expression: "skipme".into(),
            all_tests: true,
        }]);
        let scan_cfg = ScanConfig::preset("Deep").with(&opts);
        let mut cfg =
            LiveScanConfig::new(format!("http://127.0.0.1:{port}/"), ScanMode::CrawlAndAudit);
        cfg.scan_config = Some(scan_cfg);
        cfg.poll_interval = Duration::from_millis(5);
        let handle = LiveScanHandle::start(cfg).unwrap();

        let mut issues = Vec::new();
        for ev in &handle.receiver {
            match ev {
                ScanUpdate::Issues(batch) => issues.extend(batch),
                ScanUpdate::Done(_) => break,
                _ => {}
            }
        }
        handle.join();
        stop.store(true, Ordering::Release);
        drop(srv.join());

        assert!(
            !skipped_hit.load(Ordering::Acquire),
            "excluded param must not be probed"
        );
        assert!(
            issues
                .iter()
                .any(|i| i.details().title == "Server-side template injection")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.details().title == "CRLF / HTTP response header injection")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.details().title.contains("Cross-origin resource sharing"))
        );
        assert!(
            issues.iter().any(
                |i| i.details().title == "Passive: Server technology version banner disclosure"
            )
        );

        // SeenElsewhere parity assertions:
        let called = HashSet::from(["https://cdn.example".to_owned()]);
        assert!(called_by_scan(
            Some("http://app.example/page"),
            None,
            |s| s == "http://app.example",
            &called,
        ));
        assert!(called_by_scan(
            Some("https://cdn.example/lib.js"),
            None,
            |s| s == "http://app.example",
            &called,
        ));
        assert!(!called_by_scan(
            None,
            None,
            |s| s == "http://app.example",
            &called
        ));
        let refused = HttpMessage::new(
            b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\n(403 Forbidden) Out of AJAX Spider scope"
                .to_vec(),
        );
        assert!(refused_by_engine(&refused));
    }
    #[test]
    fn native_scan_applies_increment_pacing_and_429_throttling_from_resource_pool() {
        use crate::core::resource_pool::{DelayMode, ResourcePool};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let hits = Arc::new(AtomicU64::new(0));
        let hits_srv = Arc::clone(&hits);
        let srv = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop_flag.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let n = hits_srv.fetch_add(1, Ordering::Relaxed);
                let mut buf = [0u8; 1024];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                let resp = if n == 0 {
                    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\n\r\nwait".as_slice()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 27\r\n\r\n<html><a href='/next'>n</a>".as_slice()
                };
                let _ = std::io::Write::write_all(&mut stream, resp);
            }
        });

        let mut pool = ResourcePool::new("Throttled");
        pool.limit_concurrent = true;
        pool.set_concurrent(1);
        pool.delay_on = true;
        pool.set_delay_ms(20);
        pool.delay_mode = DelayMode::Increment;
        pool.set_increment_ms(20);
        pool.throttle_on = true;
        pool.throttle_429 = true;

        let mut cfg = LiveScanConfig::new(format!("http://127.0.0.1:{port}/"), ScanMode::CrawlOnly);
        cfg.poll_interval = Duration::from_millis(5);
        cfg.max_concurrency = Some(1);
        cfg.resource_pool = Some(pool);

        let started = Instant::now();
        let handle = LiveScanHandle::start(cfg).unwrap();
        for ev in &handle.receiver {
            if matches!(ev, ScanUpdate::Done(_)) {
                break;
            }
        }
        handle.join();
        stop.store(true, Ordering::Release);
        drop(srv.join());
        // Seed page returned 429; even with zero links extracted, pacer waited >= base delay.
        assert!(started.elapsed() >= Duration::from_millis(15));
        assert!(hits.load(Ordering::Acquire) >= 1);
    }

    #[test]
    fn node_key_and_rule_archive_parse_validate_inputs() {
        assert_eq!(
            node_key("https://app.test:8443/p%201?b=2&a=1#frag"),
            "app.test/p%201?a&b"
        );
        let parsed = RuleArchive::parse(
            br#"{"scanners":[{"id":"100","enabled":"true"},{"id":"","enabled":"true"}]}"#,
        )
        .unwrap();
        assert_eq!(parsed.rows.len(), 1);
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn zap_api_client_streams_live_alerts_through_alert_feed() {
        use crate::engine::alert_feed::AlertFeed;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            for _ in 0..4 {
                let (mut conn, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("installedAddons") {
                    r#"{"installedAddons":[{"id":"opensuitegate","version":"4.0.0"}]}"#
                } else if req.contains("alertIds") {
                    r#"{"ids":"0,1","last":"1","top":"1"}"#
                } else if req.contains("id=0") {
                    r#"{"alert":{"id":"0","url":"http://app.test/a","name":"XSS"}}"#
                } else {
                    r#"{"alert":{"id":"1","url":"http://other.test/b","name":"CSRF"}}"#
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(reply.as_bytes());
            }
        });

        let client = ZapApiClient::new(&format!("http://127.0.0.1:{port}"), "k").unwrap();
        let mut feed = AlertFeed::new("http://app.test");
        let alerts = feed.next(&client).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0]["name"], "XSS");
        drop(srv.join());
    }

    #[test]
    fn included_inventory_uses_the_located_engine_and_reports_read_errors() {
        let home = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let engine_dir = work.path().join("engine");
        let plugin_dir = engine_dir.join("plugin");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(engine_dir.join("zap-fixture.jar"), []).unwrap();
        for name in [
            "reports-release-2.zap",
            "reports-release-1.zap",
            "ignore.txt",
        ] {
            fs::write(plugin_dir.join(name), []).unwrap();
        }

        let engine = ZapEngine::locate(home.path(), work.path(), None);
        assert_eq!(engine.read_included_addons().unwrap(), ["reports"]);

        fs::remove_dir_all(&plugin_dir).unwrap();
        assert!(engine.read_included_addons().unwrap().is_empty());
        fs::write(&plugin_dir, []).unwrap();
        assert!(engine.read_included_addons().is_err());
    }

    #[test]
    fn zap_engine_parses_manifest_and_rejects_malformed_archives() {
        let xml = r#"<zapaddon><version>1</version><dependencies><addons><addon><id>commonlib</id></addon></addons></dependencies><ascanrules><ascanrule>A</ascanrule></ascanrules><pscanrules><pscanrule>P</pscanrule></pscanrules></zapaddon>"#;
        let m = Manifest::parse(xml).unwrap();
        assert!(m.dependencies.contains("commonlib"));
        assert_eq!(m.active, 1);
        assert_eq!(m.passive, 1);

        let dir = tempfile::tempdir().unwrap();
        let bad_zip = dir.path().join("broken-release-1.zap");
        std::fs::write(&bad_zip, b"not a zip archive").unwrap();
        assert!(Manifest::read(&bad_zip).is_err());

        let engine = ZapEngine::locate(dir.path(), dir.path(), Some("2.15.0".into()));
        assert!(engine.available());
        assert_eq!(engine.describe(), "ZAP 2.15.0");
    }

    #[test]
    fn engine_key_helpers_match_engine_key_test_contract() {
        let a = new_api_key().unwrap();
        let b = new_api_key().unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
        assert_ne!(a, b);

        let dir = tempfile::tempdir().unwrap();
        let fixed = "00112233445566778899aabbccddeeff";
        let key_path = write_key_file(dir.path(), fixed).unwrap();
        assert_eq!(
            fs::read_to_string(&key_path).unwrap(),
            format!("api.key={fixed}\n")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn mock_adapter_start_then_fail_closes_twice_and_releases_once() {
        let adapter = MockEngineAdapter::new(MockBehavior::StartThenFail(
            "simulated engine crash after launch".into(),
        ));
        let mut session = EngineSession::new();
        session.read_status(&adapter);
        assert!(session.diagnostics().available);

        session.start(&adapter);
        assert_eq!(adapter.starts.load(Ordering::SeqCst), 1);
        assert_eq!(adapter.releases.load(Ordering::SeqCst), 0);
        assert_eq!(
            session.failure_reason(),
            Some("simulated engine crash after launch")
        );

        assert_eq!(session.close(), 1);
        assert_eq!(session.close(), 1);
        assert_eq!(adapter.releases.load(Ordering::SeqCst), 1);
        assert_eq!(
            session.failure_reason(),
            Some("simulated engine crash after launch")
        );
        drop(session);
        assert_eq!(adapter.releases.load(Ordering::SeqCst), 1);

        let empty_adapter = MockEngineAdapter::new(MockBehavior::Empty("no bundle".into()));
        let mut s2 = EngineSession::new();
        s2.read_status(&empty_adapter);
        assert!(matches!(
            s2.diagnostics().state,
            EngineLifecycleState::Empty(_)
        ));

        let err_adapter =
            MockEngineAdapter::new(MockBehavior::ProbeError("permission denied".into()));
        s2.read_status(&err_adapter);
        assert_eq!(s2.failure_reason(), Some("permission denied"));

        let real = RealEngineAdapter::new(None, String::new());
        let mut s_real = EngineSession::new();
        s_real.read_status(&real);
        assert!(s_real.diagnostics().available);
        assert_eq!(s_real.diagnostics().version, "rust_scanner");
    }

    #[test]
    fn native_active_scan_emits_rule_progress_pause_state_and_preserves_session_cookies() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let saw_session_cookie_with_probe = Arc::new(AtomicBool::new(false));
        let probe_cookie_flag = Arc::clone(&saw_session_cookie_with_probe);

        let srv = thread::spawn(move || {
            drop(listener.set_nonblocking(true));
            let mut req_idx = 0usize;
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut conn, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                drop(conn.set_nonblocking(false));
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).unwrap_or(0);
                if req_idx == 0 {
                    thread::sleep(Duration::from_millis(40));
                }
                req_idx += 1;
                let req = String::from_utf8_lossy(&buf[..n]);
                let cookie_line = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                    .unwrap_or("");
                if cookie_line.contains("keep=stay123") && cookie_line.contains("probe_tok=") {
                    probe_cookie_flag.store(true, Ordering::Release);
                }
                let reply = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 28\r\n\r\n<html><body>ok</body></html>";
                let _ = conn.write_all(reply.as_bytes());
            }
        });

        let jar = Arc::new(CookieJar::default());
        let svc =
            service_from_url(&Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap()).unwrap();
        let mut keep_c = Cookie::new("keep", "stay123", svc.host(), "/", false, 0);
        keep_c.host_only = true;
        jar.set(keep_c);
        let mut probe_c = Cookie::new("probe_tok", "orig", svc.host(), "/", false, 0);
        probe_c.host_only = true;
        jar.set(probe_c);

        let opts = Options::default();
        let base_cfg = ScanConfig::preset("Standard").with(&opts);
        let mut dials = base_cfg.dials();
        dials.injectable_mask = INJECT_QUERY | INJECT_COOKIE;
        let scan_cfg = base_cfg.with_dials(&dials);
        let mut cfg = LiveScanConfig::new(
            format!("http://127.0.0.1:{port}/?q=1"),
            ScanMode::ActiveAuditOnly,
        );
        cfg.seed_cookies = jar;
        cfg.scan_config = Some(scan_cfg);
        cfg.poll_interval = Duration::from_millis(5);

        let handle = LiveScanHandle::start(cfg).unwrap();
        let run_id = handle.run_id();
        handle.set_paused(true);

        let mut saw_paused = false;
        let mut saw_resumed = false;
        let mut rule_snapshots = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            match handle.receiver.recv_timeout(Duration::from_millis(100)) {
                Ok(ScanUpdate::Paused(true)) => {
                    saw_paused = true;
                    handle.set_paused(false);
                }
                Ok(ScanUpdate::Paused(false)) => saw_resumed = true,
                Ok(ScanUpdate::RuleProgress { run_id: rid, saved }) => {
                    assert_eq!(rid, run_id);
                    rule_snapshots.push(saved);
                }
                Ok(ScanUpdate::Done(_)) => break,
                Ok(_) => {}
                Err(_) if saw_paused && !handle.is_paused() => continue,
                Err(_) => continue,
            }
        }
        handle.join();
        stop.store(true, Ordering::Release);
        drop(srv.join());

        assert!(saw_paused, "worker should confirm PauseState entry");
        assert!(saw_resumed, "worker should confirm resume transition");
        assert!(
            !rule_snapshots.is_empty(),
            "native active scan must emit cumulative RuleProgress snapshots"
        );
        let final_saved = rule_snapshots.last().unwrap();
        let mut parsed = crate::core::rule_progress::RuleProgress::default();
        parsed.load(final_saved);
        assert!(parsed.known());
        let [total, done] = parsed.totals();
        assert!(total >= 1 && done >= 1);
        assert!(
            saw_session_cookie_with_probe.load(Ordering::Acquire),
            "Cookie preservation must send non-mutated session cookie alongside mutated probe cookie"
        );
    }

    #[test]
    fn https_active_and_passive_scan_survive_tls_peer_close_without_close_notify() {
        use std::io::{Read, Write};
        use std::net::{Shutdown, TcpListener};
        use tokio_rustls::rustls::{
            ServerConfig, ServerConnection, StreamOwned,
            crypto::aws_lc_rs,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        };

        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                )
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let srv = std::thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
                        let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                        let mut tls = StreamOwned::new(conn, tcp);
                        let mut buf = [0u8; 4096];
                        let n = tls.read(&mut buf).unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req_str.lines().next().unwrap_or("");
                        let target = first_line.split_whitespace().nth(1).unwrap_or("/");
                        let body = if let Some((_, query)) = target.split_once('?') {
                            let val = url::form_urlencoded::parse(query.as_bytes())
                                .find(|(k, _)| k == "q")
                                .map(|(_, v)| v.into_owned())
                                .unwrap_or_default();
                            format!("<html><body>Search result: {val}</body></html>")
                        } else if target.starts_with("/comment") {
                            let raw_body =
                                req_str.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                            let val = url::form_urlencoded::parse(raw_body.as_bytes())
                                .find(|(k, _)| k == "msg")
                                .map(|(_, v)| v.into_owned())
                                .unwrap_or_default();
                            format!("<html><body>Posted: {val}</body></html>")
                        } else {
                            // Seed page with link, HTML form, and non-placeholder API key.
                            "<html><body>\
                             <a href=\"/search?q=hello\">Search</a>\
                             <form method=\"POST\" action=\"/comment\"><input name=\"msg\" value=\"hi\"></form>\
                             <script>const k = \"AIzaSyD9xK2mP7qR4tV8wZ1cF5hJ3nL6bN0pQ2s\";</script>\
                             </body></html>"
                                .to_owned()
                        };
                        // Omit Content-Length on some responses and ALWAYS drop without close_notify.
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n{body}"
                        );
                        let _ = tls.write_all(resp.as_bytes());
                        let _ = tls.flush();
                        let _ = tls.sock.shutdown(Shutdown::Both);
                        drop(tls);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        // 1. CrawlAndAudit over HTTPS without close_notify.
        let mut cfg = LiveScanConfig::new(
            format!("https://127.0.0.1:{port}/"),
            ScanMode::CrawlAndAudit,
        );
        cfg.poll_interval = Duration::from_millis(5);
        let handle = LiveScanHandle::start(cfg).unwrap();
        let mut issues = Vec::new();
        let mut logs = Vec::new();
        let mut final_phase = None;
        for ev in &handle.receiver {
            match ev {
                ScanUpdate::Issues(batch) => issues.extend(batch),
                ScanUpdate::Log(line) => logs.push(line),
                ScanUpdate::Done(phase) => {
                    final_phase = Some(phase);
                    break;
                }
                _ => {}
            }
        }
        handle.join();
        assert_eq!(final_phase, Some(ScanPhase::Finished));
        assert!(
            !logs.iter().any(|l| l.contains("close_notify")),
            "HTTPS scan must not fail with close_notify errors: {logs:?}"
        );
        assert!(
            issues
                .iter()
                .any(|i| i.details().title.contains("Passive:")),
            "expected passive findings over HTTPS, got: {:?}",
            issues
                .iter()
                .map(|i| i.details().title.as_str())
                .collect::<Vec<_>>()
        );
        assert!(
            issues.iter().any(|i| i
                .details()
                .title
                .contains("Cross-site scripting (reflected)")),
            "expected active Cross-site scripting (reflected) finding over HTTPS, got: {:?}",
            issues
                .iter()
                .map(|i| i.details().title.as_str())
                .collect::<Vec<_>>()
        );

        // 2. ActiveAuditOnly over HTTPS on seed page with HTML <form> (no URL query params).
        let mut active_cfg = LiveScanConfig::new(
            format!("https://127.0.0.1:{port}/"),
            ScanMode::ActiveAuditOnly,
        );
        active_cfg.poll_interval = Duration::from_millis(5);
        let handle2 = LiveScanHandle::start(active_cfg).unwrap();
        let mut issues2 = Vec::new();
        let mut logs2 = Vec::new();
        let mut final_phase2 = None;
        for ev in &handle2.receiver {
            match ev {
                ScanUpdate::Issues(batch) => issues2.extend(batch),
                ScanUpdate::Log(line) => logs2.push(line),
                ScanUpdate::Done(phase) => {
                    final_phase2 = Some(phase);
                    break;
                }
                _ => {}
            }
        }
        handle2.join();
        stop.store(true, Ordering::Release);
        let _ = srv.join();

        assert_eq!(final_phase2, Some(ScanPhase::Finished));
        assert!(
            !logs2.iter().any(|l| l.contains("close_notify")),
            "ActiveAuditOnly over HTTPS must not fail with close_notify: {logs2:?}"
        );
        assert!(
            issues2.iter().any(|i| i
                .details()
                .title
                .contains("Cross-site scripting (reflected)")),
            "ActiveAuditOnly must extract seed page forms and detect XSS over HTTPS, got: {:?}",
            issues2
                .iter()
                .map(|i| i.details().title.as_str())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn passive_audit_entry_scans_gzip_headers_cors_and_secrets_without_svg_false_positives() {
        use flate2::{Compression, write::GzEncoder};
        use std::io::Write;

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"<html><body>const apiKey = \"AIzaSyD9xK2mP7qR4tV8wZ1cF5hJ3nL6bN0pQ2s\";</body></html>")
            .unwrap();
        let compressed = gz.finish().unwrap();
        let mut raw_resp = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.58\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\n\r\n".to_vec();
        raw_resp.extend_from_slice(&compressed);

        let mut seq = 0u64;
        let req =
            HttpMessage::new(b"GET /dashboard HTTP/1.1\r\nHost: app.example\r\n\r\n".to_vec());
        let resp = HttpMessage::new(raw_resp);
        let entry = make_entry(
            &mut seq,
            1,
            "Proxy",
            &req,
            &resp,
            "https://app.example/dashboard",
            "127.0.0.1",
            1.0,
        )
        .expect("build gzip entry");
        let findings = passive_audit_entry(&entry);
        let titles: Vec<&str> = findings
            .iter()
            .map(|i| i.details().title.as_str())
            .collect();
        assert!(
            titles.iter().any(|t| t.contains("Permissive CORS")),
            "missing CORS finding: {titles:?}"
        );
        assert!(
            titles
                .iter()
                .any(|t| t.contains("Server technology version")),
            "missing banner finding: {titles:?}"
        );
        assert!(
            titles.iter().any(|t| t.contains("SecretFinder:")),
            "missing SecretFinder finding on gzip-decoded body: {titles:?}"
        );

        let svg_req =
            HttpMessage::new(b"GET /icon.svg HTTP/1.1\r\nHost: app.example\r\n\r\n".to_vec());
        let svg_resp = HttpMessage::new(
            b"HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\n\r\n<svg>AIzaSyD9xK2mP7qR4tV8wZ1cF5hJ3nL6bN0pQ2s</svg>"
                .to_vec(),
        );
        let svg_entry = make_entry(
            &mut seq,
            1,
            "Proxy",
            &svg_req,
            &svg_resp,
            "https://app.example/icon.svg",
            "127.0.0.1",
            1.0,
        )
        .expect("build svg entry");
        let svg_findings = passive_audit_entry(&svg_entry);
        assert!(
            !svg_findings
                .iter()
                .any(|i| i.details().title.contains("SecretFinder")),
            "SVG image asset must not trigger SecretFinder false positives"
        );
    }
}
