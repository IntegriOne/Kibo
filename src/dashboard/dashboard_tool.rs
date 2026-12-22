//! Local task dashboard and saved history review from DashboardTool.
//! All interaction is with the open project. No worker is launched by this view.
use super::{
    crawl_graph::{CrawlGraph, HISTORY, Page, TargetKey},
    page_image::{ColorImage, decode_png},
};
use crate::{
    core::{
        bytes,
        issue::{Confidence, Issue, Severity},
        message_store::Entry,
        resource_pool::{self, PoolCapacity},
        rule_progress::{self, Count},
        save_local_with,
        scan_task::{Counts, ScanTask, State, TaskSession, Type},
        site_progress::Site,
        suite_context::{SuiteContext, Task},
        task_schedule::{self, Entry as ScheduleEntry, ScheduledAction},
    },
    engine::{
        scan_auth::{SessionCheckOutcome, redact_secrets},
        scan_config::{Properties, ScanConfig},
    },
    report::report,
};
use chrono::{DateTime, Local, NaiveDateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Arc, LazyLock, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime},
};

pub type PageShotDecoder = Arc<dyn Fn(&[u8]) -> Option<ColorImage> + Send + Sync>;

const MAX_ROWS: usize = 50_000;
const DATE: &str = "%H:%M:%S %-d %b %Y";
pub const EVENT_LEVELS: [&str; 4] = ["Critical", "Error", "Info", "Debug"];
static ERRORS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\b(error|failed|could not|was not accepted)\b").ok());

pub fn event_type(line: &str) -> &'static str {
    if ERRORS.as_ref().is_some_and(|re| re.is_match(line)) {
        "Error"
    } else {
        "Info"
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn when(millis: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(millis)
        .map(|d| d.with_timezone(&Local).format(DATE).to_string())
        .unwrap_or_default()
}

fn time(t: SystemTime) -> i64 {
    DateTime::<Utc>::from(t).timestamp_millis()
}

pub fn type_label(kind: Type) -> &'static str {
    match kind {
        Type::LivePassive => "Live audit",
        Type::LiveActive => "Crawl",
        Type::Audit => "Audit",
    }
}

pub fn same_site(filter: Option<&str>, url: &str) -> bool {
    filter.is_none_or(|f| rule_progress::site(f) == rule_progress::site(url))
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Tab {
    #[default]
    Summary,
    Items,
    Issues,
    Events,
    Logger,
    AuditLog,
    Activity,
}

pub const TABS: [(Tab, &str); 7] = [
    (Tab::Summary, "Summary"),
    (Tab::Items, "Audit items"),
    (Tab::Issues, "Issues"),
    (Tab::Events, "Event log"),
    (Tab::Logger, "Logger"),
    (Tab::AuditLog, "Audit log"),
    (Tab::Activity, "Live crawl view"),
];

#[derive(Clone, Debug)]
pub struct TaskCard {
    pub number: u64,
    pub title: String,
    pub configuration: String,
    pub state: State,
    pub kind: Type,
    pub progress: f64,
    pub counts: Counts,
    pub live: bool,
    pub selected: bool,
}

struct Card {
    task: Task,
    number: u64,
    title: String,
    configuration: String,
    state: State,
    kind: Type,
    progress: f64,
    counts: Counts,
    live: bool,
}

impl Card {
    fn new(task: Task, live: bool) -> Self {
        let data = lock(&task);
        Self {
            task: task.clone(),
            number: data.number(),
            title: data.title.clone(),
            configuration: data.configuration.clone(),
            state: data.state,
            kind: data.kind,
            progress: data.progress(),
            counts: data.counts,
            live: live || data.kind == Type::LivePassive,
        }
    }

    fn matches(&self, filter: &[bool; 5], query: &str) -> bool {
        let state = match self.state {
            State::Running => 0,
            State::Paused => 1,
            State::Finished => 2,
        };
        filter[state]
            && filter[if self.live { 3 } else { 4 }]
            && (query.is_empty()
                || format!(
                    "{} {} {} {}",
                    self.number,
                    self.title,
                    self.configuration,
                    self.state.label()
                )
                .to_lowercase()
                .contains(query))
    }

    fn to_public(&self, selected: bool) -> TaskCard {
        TaskCard {
            number: self.number,
            title: self.title.clone(),
            configuration: self.configuration.clone(),
            state: self.state,
            kind: self.kind,
            progress: self.progress,
            counts: self.counts,
            live: self.live,
            selected,
        }
    }
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableLayout {
    pub visible: Option<Vec<usize>>,
    pub widths: HashMap<usize, f32>,
}

/// Enabled facets in the saved Issues view. An empty list matches no rows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueFilter {
    pub severities: Vec<Severity>,
    pub confidences: Vec<Confidence>,
    pub scan_checks: bool,
    pub manually_generated: bool,
}

impl IssueFilter {
    fn matches(&self, (severity, confidence, manual): (Severity, Confidence, bool)) -> bool {
        self.severities.contains(&severity)
            && self.confidences.contains(&confidence)
            && if manual {
                self.manually_generated
            } else {
                self.scan_checks
            }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDetail {
    pub key: String,
    pub time: String,
    pub category: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct TaskFilters {
    site: Option<String>,
    event_kinds: [bool; 4],
    searches: HashMap<Tab, String>,
    issue_filter: Option<IssueFilter>,
}

impl Default for TaskFilters {
    fn default() -> Self {
        Self {
            site: None,
            event_kinds: [true; 4],
            searches: HashMap::new(),
            issue_filter: None,
        }
    }
}

#[derive(Default)]
struct Table {
    rows: Vec<Row>,
    search: String,
    visible: Vec<usize>,
    sort: Option<(usize, bool)>,
    selected: Option<String>,
    layout: TableLayout,
    issue_filter: Option<IssueFilter>,
}

struct Row {
    key: String,
    cells: Vec<String>,
    stamp: i64,
    issue_facets: Option<(Severity, Confidence, bool)>,
}

impl Row {
    fn new(key: impl Into<String>, stamp: i64, cells: impl Into<Vec<String>>) -> Self {
        Self {
            key: key.into(),
            stamp,
            cells: cells.into(),
            issue_facets: None,
        }
    }
}

fn compare(a: &str, b: &str) -> Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(a), Ok(b)) => a.cmp(&b),
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        _ => a.cmp(b),
    }
}

impl Table {
    fn active_columns(&self, headers: &[&str]) -> Vec<usize> {
        let mut cols: Vec<usize> = match &self.layout.visible {
            Some(saved) => saved
                .iter()
                .copied()
                .filter(|&i| i < headers.len())
                .collect(),
            None => (0..headers.len()).collect(),
        };
        if cols.is_empty() && !headers.is_empty() {
            cols = (0..headers.len()).collect();
        }
        cols
    }

    fn contains_visible(&self, key: &str) -> bool {
        self.visible
            .iter()
            .any(|&index| self.rows[index].key == key)
    }

    fn replace(&mut self, rows: Vec<Row>, headers: &[&str]) {
        self.rows = rows;
        self.filter(headers);
    }

    fn filter(&mut self, headers: &[&str]) {
        let query = self.search.trim().to_lowercase();
        self.visible = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                self.issue_filter
                    .as_ref()
                    .zip(r.issue_facets)
                    .is_none_or(|(filter, facets)| filter.matches(facets))
                    && (query.is_empty()
                        || r.cells.iter().any(|s| s.to_lowercase().contains(&query)))
            })
            .map(|(i, _)| i)
            .collect();
        if self
            .selected
            .as_deref()
            .is_some_and(|key| !self.contains_visible(key))
        {
            self.selected = None;
        }
        if let Some((col, descending)) = self.sort
            && col < headers.len()
        {
            let rows = &self.rows;
            self.visible.sort_by(|&a, &b| {
                let a = &rows[a];
                let b = &rows[b];
                let cmp = if headers[col] == "Time" {
                    a.stamp.cmp(&b.stamp)
                } else {
                    compare(&a.cells[col], &b.cells[col])
                };
                if descending { cmp.reverse() } else { cmp }
            });
        }
    }
}

pub const ISSUE_COLUMNS: [&str; 9] = [
    "Time",
    "Source",
    "Issue type",
    "Host",
    "Path",
    "Insertion point",
    "Severity",
    "Confidence",
    "Comment",
];
pub const AUDIT_COLUMNS: [&str; 10] = [
    "#",
    "Time",
    "Source",
    "Action",
    "Issue type",
    "Host",
    "Path",
    "Insertion point",
    "Severity",
    "Confidence",
];
pub const EVENT_COLUMNS: [&str; 4] = ["Time", "Type", "Source", "Message"];
pub const LOG_COLUMNS: [&str; 9] = [
    "#", "Time", "Tool", "Method", "Host", "Path", "Query", "Status", "Length",
];
pub const ITEM_COLUMNS: [&str; 12] = [
    "#",
    "Host",
    "URL",
    "Status",
    "Progress",
    "Issues",
    "Requests",
    "Errors",
    "Parameters",
    "Start time",
    "End time",
    "Comment",
];

#[derive(Default)]
struct Totals {
    notes: String,
    first: Option<Entry>,
    requests: usize,
    errors: usize,
    start: Option<i64>,
    end: Option<i64>,
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct SiteSummary {
    pub requests: usize,
    pub errors: usize,
    pub issues: usize,
    pub locations: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageLoadTicket {
    pub generation: u64,
    pub target: TargetKey,
    pub url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueSummary {
    pub dedupe_key: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub host: String,
    pub path: String,
    pub parameter: Option<String>,
    pub comment: String,
    pub false_positive: bool,
    pub conflict: bool,
    pub detail: String,
    pub background: String,
    pub remediation: String,
    pub evidence: String,
    pub locations: Vec<String>,
}

impl IssueSummary {
    fn from_review(review: &Review) -> Self {
        let issue = &review.original;
        let d = issue.details();
        let host = d.service.as_ref().map(|s| s.url()).unwrap_or_default();
        let severity = if issue.false_positive {
            format!("False positive (reported as {})", d.severity.label())
        } else {
            d.severity.label().to_owned()
        };
        let locations = issue
            .locations()
            .into_iter()
            .map(|loc| format!("{host}{loc}"))
            .collect();
        Self {
            dedupe_key: issue.dedupe_key(),
            title: d.title.clone(),
            severity,
            confidence: d.confidence.label().to_owned(),
            host,
            path: d.path.clone(),
            parameter: d.param.clone().filter(|p| !p.trim().is_empty()),
            comment: review.comment.clone(),
            false_positive: review.false_positive,
            conflict: review.conflict,
            detail: d.detail.clone(),
            background: d.background.clone(),
            remediation: d.remediation.clone(),
            evidence: d.evidence.clone(),
            locations,
        }
    }
}

#[derive(Clone)]
pub struct DashboardViewMetrics {
    pub scope: String,
    pub session: String,
    pub stage: String,
    pub note: String,
    pub caution: String,
    pub detail: String,
    pub requests: u64,
    pub locations: u64,
    pub total: u64,
    pub done: u64,
    pub sites: Vec<Site>,
    pub site_summaries: HashMap<String, SiteSummary>,
    pub saved_shot_meta: Option<(usize, usize, usize)>,
    pub recent_events: Vec<String>,
    pub top_findings: Vec<Arc<Issue>>,
}

#[derive(Default)]
struct View {
    selected_site: Option<String>,
    scope: String,
    session: String,
    stage: String,
    note: String,
    caution: String,
    detail: String,
    requests: u64,
    locations: u64,
    total: u64,
    done: u64,
    sites: Vec<Site>,
    site_summaries: HashMap<String, SiteSummary>,
    saved_shot_meta: Option<(usize, usize, usize)>,
    lines: Vec<String>,
    issues: Vec<Arc<Issue>>,
    entries: HashMap<String, Entry>,
    counts: HashMap<String, Totals>,
}

struct Review {
    original: Arc<Issue>,
    comment: String,
    false_positive: bool,
    conflict: bool,
}

impl Review {
    fn new(issue: Arc<Issue>) -> Self {
        Self {
            comment: issue.comment.clone(),
            false_positive: issue.false_positive,
            original: issue,
            conflict: false,
        }
    }
}

#[derive(Default, Clone, Serialize, Deserialize)]
struct TableSnapshot {
    search: String,
    sort: Option<(usize, bool)>,
    selected: Option<String>,
    layout: TableLayout,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    issue_filter: Option<IssueFilter>,
}

use crate::core::scan_task::LiveTaskSpec as CoreLiveTaskSpec;
pub type LiveTaskSpec = CoreLiveTaskSpec;

#[derive(Default, Clone, Serialize, Deserialize)]
struct SavedDashboardState {
    selected_task: Option<u64>,
    selected_site: Option<String>,
    active_tab: Tab,
    task_filter: [bool; 5],
    task_search: String,
    event_kinds: [bool; 4],
    detached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detached_task: Option<u64>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    per_task_filters: HashMap<u64, TaskFilters>,
    tables: HashMap<String, TableSnapshot>,
    task_configs: HashMap<u64, Properties>,
}

pub struct DashboardTool {
    selected: Option<Task>,
    pending_task: Option<u64>,
    listed: HashSet<u64>,
    listed_ready: bool,
    live: HashSet<u64>,
    crawl: HashSet<u64>,
    tab: Tab,
    filter: [bool; 5],
    search: String,
    site: Option<String>,
    event_kinds: [bool; 4],
    graph: CrawlGraph,
    shot_decoder: Option<PageShotDecoder>,
    saved_pages: HashMap<TargetKey, Page>,
    decoded_shot_key: Option<(TargetKey, usize, u64, bool)>,
    task_configs: HashMap<u64, ScanConfig>,
    live_specs: HashMap<u64, LiveTaskSpec>,
    view: View,
    tables: HashMap<Tab, Table>,
    review: Option<Review>,
    selected_event: Option<EventDetail>,
    per_task_filters: HashMap<u64, TaskFilters>,
    messages: Option<[String; 2]>,
    parameters: HashMap<String, String>,
    detached: bool,
    detached_task: Option<u64>,
    stamp: Option<u64>,
    last_update: Instant,
}

impl Default for DashboardTool {
    fn default() -> Self {
        Self {
            selected: None,
            pending_task: None,
            listed: HashSet::new(),
            listed_ready: false,
            live: HashSet::new(),
            crawl: HashSet::new(),
            tab: Tab::Summary,
            filter: [true; 5],
            search: String::new(),
            site: None,
            event_kinds: [true, true, true, false],
            graph: CrawlGraph::default(),
            shot_decoder: None,
            saved_pages: HashMap::new(),
            decoded_shot_key: None,
            task_configs: HashMap::new(),
            live_specs: HashMap::new(),
            view: View::default(),
            tables: HashMap::new(),
            review: None,
            selected_event: None,
            per_task_filters: HashMap::new(),
            messages: None,
            parameters: HashMap::new(),
            detached: false,
            detached_task: None,
            stamp: None,
            last_update: Instant::now() - Duration::from_secs(1),
        }
    }
}

impl DashboardTool {
    pub fn table_headers(tab: Tab) -> &'static [&'static str] {
        match tab {
            Tab::Issues => &ISSUE_COLUMNS,
            Tab::AuditLog => &AUDIT_COLUMNS,
            Tab::Events => &EVENT_COLUMNS,
            Tab::Logger => &LOG_COLUMNS,
            Tab::Items => &ITEM_COLUMNS,
            Tab::Summary | Tab::Activity => &[],
        }
    }

    pub fn configure_task(&mut self, number: u64, live: bool, has_activity: bool) {
        for (flag, set) in [(live, &mut self.live), (has_activity, &mut self.crawl)] {
            if flag {
                set.insert(number);
            } else {
                set.remove(&number);
            }
        }
        self.invalidate();
    }

    pub fn set_task_config(&mut self, task_number: u64, config: ScanConfig) {
        self.task_configs.insert(task_number, config);
    }

    pub fn task_config(&self, task_number: u64) -> Option<&ScanConfig> {
        self.task_configs.get(&task_number)
    }

    pub fn set_page_shot_decoder(&mut self, decoder: PageShotDecoder) {
        self.shot_decoder = Some(decoder);
        self.decoded_shot_key = None;
        self.invalidate();
    }

    pub fn set_saved_page(&mut self, task_number: u64, page: Page, now: u64) {
        self.set_saved_page_for_site(task_number, None, page, now);
    }

    pub fn set_saved_page_for_site(
        &mut self,
        task_number: u64,
        site: Option<&str>,
        page: Page,
        _now: u64,
    ) -> bool {
        let target = TargetKey::new(task_number, site);
        if !same_site(target.site.as_deref(), &page.url)
            || !super::page_image::valid_pixels(&page.image)
        {
            return false;
        }
        self.saved_pages.insert(target.clone(), page.clone());
        self.crawl.insert(task_number);
        let applied = if self.selected_target() == Some(target) {
            self.graph.select_target(Some(task_number), site);
            self.graph.begin_page_load();
            self.graph.set_saved_page_for(task_number, site, None, page)
        } else {
            false
        };
        self.invalidate();
        applied
    }

    /// Starts a site- and task-scoped page load ticket so late completions are discarded
    /// when the user switches task or site before loading finishes.
    pub fn begin_page_load(
        &mut self,
        task_number: u64,
        site: Option<&str>,
        url: impl Into<String>,
    ) -> PageLoadTicket {
        let generation = if self.selected_target() == Some(TargetKey::new(task_number, site)) {
            self.graph.select_target(Some(task_number), site);
            self.graph.begin_page_load()
        } else {
            self.graph.load_generation()
        };
        PageLoadTicket {
            generation,
            target: TargetKey::new(task_number, site),
            url: url.into(),
        }
    }

    /// Applies a finished page image load only if the target `(task, site)` and generation
    /// are still selected; stale completions leave current summary and image untouched.
    pub fn complete_page_load(
        &mut self,
        ticket: &PageLoadTicket,
        page: Page,
        live: bool,
        now: u64,
    ) -> bool {
        let Some(active) = self.selected_target() else {
            return false;
        };
        if active != ticket.target
            || ticket.generation != self.graph.load_generation()
            || ticket.url != page.url
            || !same_site(active.site.as_deref(), &page.url)
        {
            return false;
        }
        let applied = if live {
            self.graph.set_page_for(
                ticket.target.task,
                ticket.target.site.as_deref(),
                Some(ticket.generation),
                page.clone(),
                now,
            )
        } else {
            self.graph.set_saved_page_for(
                ticket.target.task,
                ticket.target.site.as_deref(),
                Some(ticket.generation),
                page.clone(),
            )
        };
        if !applied {
            return false;
        }
        self.graph.begin_page_load(); // Consume this ticket, including duplicate deliveries.
        if live {
            self.live.insert(ticket.target.task);
        }
        self.crawl.insert(ticket.target.task);
        self.saved_pages.insert(ticket.target.clone(), page);
        if let Some(current) = self.graph.current_page() {
            let [w, h] = current.image.size;
            self.view.saved_shot_meta = Some((w, h, w.saturating_mul(h).saturating_mul(4)));
        }
        true
    }

    fn selected_target(&self) -> Option<TargetKey> {
        self.selected_task_number()
            .map(|id| TargetKey::new(id, self.site.as_deref()))
    }

    pub fn selected_task_number(&self) -> Option<u64> {
        self.selected
            .as_ref()
            .map(|t| lock(t).number())
            .or(self.pending_task)
    }

    pub fn active_tab(&self) -> Tab {
        self.tab
    }

    pub fn set_active_tab(&mut self, tab: Tab) {
        self.tab = tab;
        if matches!(tab, Tab::Issues | Tab::AuditLog) {
            self.sync_review(tab);
        }
    }

    pub fn task_filter(&self) -> [bool; 5] {
        self.filter
    }

    pub fn set_task_filter(&mut self, filter: [bool; 5]) {
        if self.filter != filter {
            self.filter = filter;
            self.invalidate();
        }
    }

    pub fn task_search(&self) -> &str {
        &self.search
    }

    pub fn set_task_search(&mut self, search: impl Into<String>) {
        let next = search.into();
        if self.search != next {
            self.search = next;
            self.invalidate();
        }
    }

    pub fn selected_site(&self) -> Option<&str> {
        self.site.as_deref()
    }

    pub fn set_selected_site(&mut self, site: Option<String>) {
        if self.site != site {
            self.site = site;
            self.reset_view();
        }
    }

    pub fn detached(&self) -> bool {
        self.detached || self.detached_task.is_some()
    }

    pub fn detached_task_number(&self) -> Option<u64> {
        self.detached_task
    }

    pub fn is_selected_detached(&self) -> bool {
        self.detached_task
            .is_some_and(|n| Some(n) == self.selected_task_number())
            || (self.detached_task.is_none() && self.detached)
    }

    pub fn set_detached(&mut self, detached: bool) {
        self.detached = detached;
        self.detached_task = detached.then(|| self.selected_task_number()).flatten();
    }

    pub fn detach_task(&mut self, ctx: &SuiteContext, task_number: Option<u64>) -> bool {
        let Some(number) = task_number else {
            self.detached = false;
            self.detached_task = None;
            return true;
        };
        if !self.select_task(ctx, Some(number)) {
            return false;
        }
        self.detached = true;
        self.detached_task = Some(number);
        true
    }

    pub fn event_filter(&self) -> [bool; 4] {
        self.event_kinds
    }

    pub fn set_event_filter(&mut self, kinds: [bool; 4]) {
        if self.event_kinds != kinds {
            self.event_kinds = kinds;
            self.table(Tab::Events).replace(Vec::new(), &EVENT_COLUMNS);
            self.selected_event = None;
            self.invalidate();
        }
    }

    pub fn crawl_graph(&self) -> &CrawlGraph {
        &self.graph
    }

    pub fn crawl_graph_mut(&mut self) -> &mut CrawlGraph {
        &mut self.graph
    }

    pub fn select_task(&mut self, ctx: &SuiteContext, task_number: Option<u64>) -> bool {
        let Some(number) = task_number else {
            self.select(None);
            return true;
        };
        let found = ctx.tasks().into_iter().find(|t| lock(t).number() == number);
        if let Some(task) = found {
            self.select(Some(task));
            true
        } else {
            false
        }
    }

    pub fn rename_task(&mut self, ctx: &SuiteContext, task_number: u64, new_title: &str) -> bool {
        let trimmed = new_title.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Some(task) = ctx
            .tasks()
            .into_iter()
            .find(|t| lock(t).number() == task_number)
        else {
            return false;
        };
        lock(&task).title = trimmed.to_owned();
        ctx.task_changed(&task);
        self.invalidate();
        true
    }

    pub fn set_task_state(&mut self, ctx: &SuiteContext, task_number: u64, state: State) -> bool {
        let Some(task) = ctx
            .tasks()
            .into_iter()
            .find(|t| lock(t).number() == task_number)
        else {
            return false;
        };
        {
            let mut guard = lock(&task);
            if guard.state == State::Finished {
                return false;
            }
            if guard.state != state {
                guard.state = state;
                guard.log(if state == State::Running {
                    "Task resumed"
                } else {
                    "Task paused"
                });
            }
        }
        if state == State::Paused {
            ctx.resource_pools.release_task(task_number);
        } else if state == State::Running
            && let Some(spec) = self.live_specs.get(&task_number)
        {
            let pool_name = if spec.pool_name.trim().is_empty() {
                resource_pool::DEFAULT_NAME
            } else {
                spec.pool_name.trim()
            };
            ctx.resource_pools.acquire_task(task_number, pool_name, 1);
        }
        ctx.task_changed(&task);
        self.invalidate();
        true
    }

    pub fn toggle_task_state(&mut self, ctx: &SuiteContext, task_number: u64) -> Option<State> {
        let task = ctx
            .tasks()
            .into_iter()
            .find(|t| lock(t).number() == task_number)?;
        let next = {
            let mut guard = lock(&task);
            if guard.state == State::Finished {
                return None;
            }
            let next = if guard.state == State::Running {
                State::Paused
            } else {
                State::Running
            };
            guard.state = next;
            guard.log(if next == State::Running {
                "Task resumed"
            } else {
                "Task paused"
            });
            next
        };
        ctx.task_changed(&task);
        self.invalidate();
        Some(next)
    }

    pub fn assign_task_profile(
        &mut self,
        ctx: &SuiteContext,
        task_number: u64,
        profile_label: &str,
        owner: Option<&str>,
        header_names: &[String],
    ) -> bool {
        let Some(task) = ctx
            .tasks()
            .into_iter()
            .find(|t| lock(t).number() == task_number)
        else {
            return false;
        };
        {
            let mut guard = lock(&task);
            guard
                .session_state
                .assign_profile(profile_label, owner, header_names);
            guard.session = guard.session_state.summary_line();
            guard.session_headers = guard.session_state.header_names.iter().cloned().collect();
        }
        ctx.task_changed(&task);
        self.invalidate();
        true
    }

    pub fn apply_task_session_check(
        &mut self,
        ctx: &SuiteContext,
        task_number: u64,
        outcome: &SessionCheckOutcome,
        secrets: &[&str],
    ) -> bool {
        let Some(task) = ctx
            .tasks()
            .into_iter()
            .find(|t| lock(t).number() == task_number)
        else {
            return false;
        };
        {
            let mut guard = lock(&task);
            guard.session_state.apply_outcome(outcome, secrets);
            guard.session = guard.session_state.summary_line();
            let log_line = redact_secrets(
                &format!(
                    "{}: {}{}",
                    guard.session_state.status.label(),
                    outcome.explanation,
                    if outcome.checked_at.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", outcome.checked_at)
                    }
                ),
                secrets,
            );
            guard.log(log_line);
        }
        ctx.task_changed(&task);
        self.invalidate();
        true
    }

    pub fn task_session(&self, ctx: &SuiteContext, task_number: u64) -> Option<TaskSession> {
        ctx.tasks()
            .into_iter()
            .find(|t| lock(t).number() == task_number)
            .map(|t| lock(&t).session_state.clone())
    }

    pub fn create_live_task(
        &mut self,
        ctx: &SuiteContext,
        spec: LiveTaskSpec,
    ) -> std::result::Result<u64, &'static str> {
        if !(spec.proxy || spec.repeater || spec.intruder) {
            return Err("Select at least one tool to monitor.");
        }
        let title = spec.title.trim();
        let kind = if spec.passive_crawl {
            Type::LiveActive
        } else {
            Type::LivePassive
        };
        let default_title = if spec.passive_crawl {
            "Live passive crawl"
        } else {
            "Live audit"
        };
        let title = if title.is_empty() {
            default_title
        } else {
            title
        };
        let config = if spec.configuration.trim().is_empty() {
            if spec.passive_crawl {
                "Live passive crawl".to_owned()
            } else {
                "Audit checks - passive".to_owned()
            }
        } else {
            spec.configuration.trim().to_owned()
        };
        let mut task = ScanTask::new(kind, title, config);
        task.scope = if spec.scope.trim().is_empty() {
            "Everything".to_owned()
        } else {
            spec.scope.trim().to_owned()
        };
        task.log(format!("{default_title} started. {title}"));
        if spec.dedupe {
            task.log("Ignoring duplicate items based on URL and parameter names");
        }
        if !spec.pool_name.trim().is_empty() {
            task.log(format!("Resource pool: {}", spec.pool_name.trim()));
        }
        let pool_name = if spec.pool_name.trim().is_empty() {
            resource_pool::DEFAULT_NAME.to_owned()
        } else {
            spec.pool_name.trim().to_owned()
        };
        let handle = ctx.add_task(task);
        let number = lock(&handle).number();
        ctx.resource_pools.acquire_task(number, &pool_name, 1);
        self.live.insert(number);
        self.live_specs.insert(number, spec);
        self.select(Some(handle));
        self.invalidate();
        Ok(number)
    }

    pub fn pool_capacity(&self, ctx: &SuiteContext, pool_name: &str) -> PoolCapacity {
        ctx.resource_pools.capacity_for(pool_name)
    }

    pub fn next_scheduled_run(
        &self,
        ctx: &SuiteContext,
        from: NaiveDateTime,
    ) -> Option<(ScheduleEntry, NaiveDateTime)> {
        let entries = task_schedule::parse(&ctx.settings.get(task_schedule::KEY, ""));
        task_schedule::next_run(&entries, from)
    }

    pub fn advance_schedule(
        &mut self,
        ctx: &SuiteContext,
        since: NaiveDateTime,
        now: NaiveDateTime,
    ) -> Vec<ScheduledAction> {
        let mut actions = Vec::new();
        task_schedule::poll_once(ctx, since, now, |action| {
            match &action {
                ScheduledAction::PauseTasks => {
                    ctx.pause_all_tasks();
                }
                ScheduledAction::ResumeTasks => {
                    ctx.resume_all_tasks();
                }
                ScheduledAction::ScanTarget(_) => {}
            }
            actions.push(action);
        });
        if !actions.is_empty() {
            self.invalidate();
        }
        actions
    }

    pub fn live_spec(&self, task_number: u64) -> Option<&LiveTaskSpec> {
        self.live_specs.get(&task_number)
    }

    pub fn delete_task(&mut self, ctx: &SuiteContext, task_number: u64) -> bool {
        let Some(task) = ctx
            .tasks()
            .into_iter()
            .find(|t| lock(t).number() == task_number)
        else {
            return false;
        };
        lock(&task).cancel();
        self.live.remove(&task_number);
        self.crawl.remove(&task_number);
        self.saved_pages.retain(|k, _| k.task != task_number);
        self.task_configs.remove(&task_number);
        self.live_specs.remove(&task_number);
        if self.detached_task == Some(task_number) {
            self.detached_task = None;
            self.detached = false;
        }
        ctx.resource_pools.release_task(task_number);
        ctx.remove_task(&task);
        if self
            .selected
            .as_ref()
            .is_some_and(|t| Arc::ptr_eq(t, &task))
        {
            self.select(None);
        }
        self.per_task_filters.remove(&task_number);
        self.invalidate();
        true
    }

    fn resolve_cards(&mut self, ctx: &SuiteContext) -> (Vec<Card>, Option<Card>) {
        let mut cards: Vec<_> = ctx
            .tasks()
            .into_iter()
            .rev()
            .map(|task| {
                let id = lock(&task).number();
                Card::new(task, self.live.contains(&id))
            })
            .collect();
        let fresh = if self.listed_ready {
            cards
                .iter()
                .find(|c| !self.listed.contains(&c.number))
                .map(|c| c.task.clone())
        } else {
            None
        };
        self.listed = cards.iter().map(|c| c.number).collect();
        self.listed_ready = true;
        let query = self.search.trim().to_lowercase();
        cards.retain(|c| c.matches(&self.filter, &query));
        if let Some(pending) = self.pending_task {
            if let Some(found) = cards.iter().find(|c| c.number == pending) {
                self.selected = Some(found.task.clone());
                self.pending_task = None;
                self.invalidate();
            }
        } else if let Some(task) = fresh {
            self.select(Some(task));
        }
        if !cards.iter().any(|c| {
            self.selected
                .as_ref()
                .is_some_and(|selected| Arc::ptr_eq(selected, &c.task))
        }) {
            self.select(cards.first().map(|c| c.task.clone()));
        }
        let selected_idx = cards.iter().position(|c| {
            self.selected
                .as_ref()
                .is_some_and(|s| Arc::ptr_eq(s, &c.task))
        });
        let selected_card = selected_idx.map(|idx| {
            let c = &cards[idx];
            Card {
                task: c.task.clone(),
                number: c.number,
                title: c.title.clone(),
                configuration: c.configuration.clone(),
                state: c.state,
                kind: c.kind,
                progress: c.progress,
                counts: c.counts,
                live: c.live,
            }
        });
        (cards, selected_card)
    }

    /// Synchronize filtered task cards, live crawl activity, and selected task views without UI coupling.
    pub fn sync(&mut self, ctx: &SuiteContext, now: u64) -> Vec<TaskCard> {
        let (cards, selected_card) = self.resolve_cards(ctx);
        let public_cards = cards
            .iter()
            .map(|c| {
                let is_sel = self
                    .selected
                    .as_ref()
                    .is_some_and(|s| Arc::ptr_eq(s, &c.task));
                c.to_public(is_sel)
            })
            .collect();
        if let Some(card) = selected_card {
            if card.state != State::Running {
                self.graph.not_live(card.number, now);
            } else if self.crawl.contains(&card.number) || card.kind == Type::LiveActive {
                self.graph.still_live(card.number, now);
            }
            let stamp = ctx.change_stamp();
            if self.stamp != Some(stamp) {
                self.refresh(ctx, &card, stamp, now);
            }
            let target_key = TargetKey::new(card.number, self.site.as_deref());
            let has_saved_shot =
                self.view.saved_shot_meta.is_some() || self.saved_pages.contains_key(&target_key);
            let active = card.kind == Type::LiveActive
                || self.crawl.contains(&card.number)
                || has_saved_shot;
            if !active && self.tab == Tab::Activity {
                self.tab = Tab::Summary;
            }
        }
        public_cards
    }

    pub fn summary_metrics(&self) -> DashboardViewMetrics {
        DashboardViewMetrics {
            scope: self.view.scope.clone(),
            session: self.view.session.clone(),
            stage: self.view.stage.clone(),
            note: self.view.note.clone(),
            caution: self.view.caution.clone(),
            detail: self.view.detail.clone(),
            requests: self.view.requests,
            locations: self.view.locations,
            total: self.view.total,
            done: self.view.done,
            sites: self.view.sites.clone(),
            site_summaries: self.view.site_summaries.clone(),
            saved_shot_meta: self.view.saved_shot_meta,
            recent_events: self.view.lines.clone(),
            top_findings: self.view.issues.iter().take(10).cloned().collect(),
        }
    }

    pub fn visible_rows(&self, tab: Tab) -> Vec<(&str, &[String])> {
        let Some(table) = self.tables.get(&tab) else {
            return Vec::new();
        };
        table
            .visible
            .iter()
            .filter_map(|&idx| table.rows.get(idx))
            .map(|row| (row.key.as_str(), row.cells.as_slice()))
            .collect()
    }

    pub fn active_table_columns(&self, tab: Tab) -> Vec<usize> {
        let headers = Self::table_headers(tab);
        match self.tables.get(&tab) {
            Some(table) => table.active_columns(headers),
            None => (0..headers.len()).collect(),
        }
    }

    pub fn set_table_search(&mut self, tab: Tab, query: impl Into<String>) {
        let headers = Self::table_headers(tab);
        let table = self.table(tab);
        table.search = query.into();
        table.filter(headers);
        self.sync_filtered_detail(tab);
    }

    pub fn set_table_sort(&mut self, tab: Tab, column: usize, descending: bool) {
        let headers = Self::table_headers(tab);
        let table = self.table(tab);
        table.sort = Some((column, descending));
        table.filter(headers);
    }

    /// Sets Issues view facets without changing the captured data or report scope.
    /// Passing `None` enables all facets.
    pub fn set_issue_filter(&mut self, filter: Option<IssueFilter>) {
        let table = self.table(Tab::Issues);
        table.issue_filter = filter;
        table.filter(&ISSUE_COLUMNS);
        self.sync_filtered_detail(Tab::Issues);
    }

    pub fn select_row(&mut self, tab: Tab, key: &str) -> bool {
        let exists = self
            .tables
            .get(&tab)
            .is_some_and(|t| t.contains_visible(key));
        if !exists {
            return false;
        }
        self.table(tab).selected = Some(key.to_owned());
        match tab {
            Tab::Items => self.load_item_parameter_count(key),
            Tab::Logger => self.load_logger_messages(key),
            Tab::Events => {
                self.selected_event = self.event_detail_for_key(key);
            }
            Tab::Issues | Tab::AuditLog => {
                self.review = self
                    .view
                    .issues
                    .iter()
                    .find(|i| i.dedupe_key() == key)
                    .cloned()
                    .map(Review::new);
            }
            _ => {}
        }
        true
    }

    pub fn selected_event_detail(&self) -> Option<&EventDetail> {
        self.selected_event.as_ref()
    }

    pub fn selected_messages(&self) -> Option<&[String; 2]> {
        self.messages.as_ref()
    }

    pub fn selected_item_rules(&self) -> Option<(Vec<String>, Vec<String>)> {
        let key = self.tables.get(&Tab::Items)?.selected.as_deref()?;
        let task = self.selected.as_ref()?;
        let guard = lock(task);
        Some((
            guard
                .rules
                .waiting(key)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            guard
                .rules
                .skipped(key)
                .into_iter()
                .map(str::to_owned)
                .collect(),
        ))
    }

    pub fn selected_issue_summary(&self) -> Option<IssueSummary> {
        self.review.as_ref().map(IssueSummary::from_review)
    }

    pub fn review_selected_issue(
        &mut self,
        ctx: &SuiteContext,
        comment: String,
        false_positive: bool,
    ) -> Result<(), &'static str> {
        let Some(review) = &mut self.review else {
            return Err("No finding is currently selected.");
        };
        review.comment = comment.clone();
        review.false_positive = false_positive;
        review.conflict = !ctx.review_issue(&review.original, comment, false_positive);
        if review.conflict {
            return Err(
                "This finding changed. Select its row again to reload the current version.",
            );
        }
        if let Some(updated) = ctx.existing_issue(&review.original) {
            review.original = updated;
        }
        self.invalidate();
        Ok(())
    }

    pub fn export_issues(&self) -> Vec<Issue> {
        self.report_issues().iter().map(|i| (**i).clone()).collect()
    }

    /// Saves a plaintext HTML or XML report for the current task and site.
    /// Table search and facets do not narrow the report.
    ///
    /// # Errors
    /// Fails when the scope has no findings ready to export or the file cannot be written.
    pub fn export_report(&self, path: &Path, options: &report::Options) -> crate::Result<()> {
        let issues = self.export_issues();
        if issues.is_empty() {
            return Err("no findings to export for the current dashboard scope".into());
        }
        let document = if options.html {
            report::html(&issues, options)
        } else {
            report::xml(&issues, options)
        };
        crate::save_local(path, document.as_bytes())
    }

    fn report_issues(&self) -> &[Arc<Issue>] {
        // Do not export the previous site's findings under the new selection.
        if self.view.selected_site != self.site {
            return &[];
        }
        &self.view.issues
    }

    pub fn report_base_name(&self) -> String {
        let mut base = String::from("kibo-report");
        if let Some(site) = self
            .site
            .as_deref()
            .and_then(|name| self.view.sites.iter().find(|s| s.site == name))
        {
            base.push('-');
            base.extend(site.host().chars().map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') {
                    c
                } else {
                    '_'
                }
            }));
        }
        base
    }

    pub fn save_state(&self) -> Value {
        serde_json::to_value(self.snapshot()).unwrap_or(Value::Null)
    }

    /// Writes the existing dashboard snapshot format to a plaintext JSON file.
    ///
    /// # Errors
    /// Fails if the snapshot cannot be serialized or written within the file limit.
    pub fn save_state_file(&self, path: &Path) -> crate::Result<()> {
        save_local_with(path, |out| {
            serde_json::to_writer(out, &self.snapshot())?;
            Ok(())
        })
    }

    /// Restores dashboard state against the current project without running any tasks.
    ///
    /// # Errors
    /// Unreadable, oversized, or malformed snapshots leave the dashboard unchanged.
    pub fn load_state_file(&mut self, path: &Path, ctx: &SuiteContext) -> crate::Result<()> {
        let saved = serde_json::from_slice(&crate::read_local(path)?)?;
        self.apply_snapshot(saved, ctx);
        Ok(())
    }

    fn snapshot(&self) -> SavedDashboardState {
        let mut tables = HashMap::new();
        for (tab, table) in &self.tables {
            tables.insert(
                tab_key(*tab).to_owned(),
                TableSnapshot {
                    search: table.search.clone(),
                    sort: table.sort,
                    selected: table.selected.clone(),
                    layout: table.layout.clone(),
                    issue_filter: table.issue_filter.clone(),
                },
            );
        }
        let task_configs = self
            .task_configs
            .iter()
            .map(|(&num, cfg)| {
                let mut props = cfg.fields().clone();
                if !cfg.name.is_empty() {
                    props.insert("name".into(), cfg.name.clone());
                }
                (num, props)
            })
            .collect();
        SavedDashboardState {
            selected_task: self.selected_task_number(),
            selected_site: self.site.clone(),
            active_tab: self.tab,
            task_filter: self.filter,
            task_search: self.search.clone(),
            event_kinds: self.event_kinds,
            detached: self.detached,
            detached_task: self.detached_task,
            // The active tab snapshot already holds the current task's filters.
            per_task_filters: self
                .per_task_filters
                .iter()
                .filter(|(id, _)| Some(**id) != self.selected_task_number())
                .map(|(&id, filters)| (id, filters.clone()))
                .collect(),
            tables,
            task_configs,
        }
    }

    pub fn restore_state(&mut self, state: &Value, ctx: &SuiteContext) {
        let Ok(saved) = serde_json::from_value::<SavedDashboardState>(state.clone()) else {
            return;
        };
        self.apply_snapshot(saved, ctx);
    }

    fn apply_snapshot(&mut self, saved: SavedDashboardState, ctx: &SuiteContext) {
        self.selected = None;
        self.per_task_filters = saved.per_task_filters;
        self.reset_view();
        self.tables.clear();
        self.filter = saved.task_filter;
        self.search = saved.task_search;
        self.event_kinds = saved.event_kinds;
        self.detached = saved.detached;
        self.detached_task = saved
            .detached_task
            .or_else(|| saved.detached.then_some(saved.selected_task).flatten());
        self.tab = saved.active_tab;
        self.site = saved.selected_site;
        self.pending_task = saved.selected_task;
        self.task_configs = saved
            .task_configs
            .into_iter()
            .map(|(num, mut props)| {
                let name = props.remove("name").unwrap_or_default();
                (num, ScanConfig::from_properties(&name, props))
            })
            .collect();
        for (name, snap) in saved.tables {
            if let Some(tab) = tab_from_key(&name) {
                let table = self.table(tab);
                table.search = snap.search;
                table.sort = snap.sort.or(table.sort);
                table.selected = snap.selected;
                table.layout = snap.layout;
                if tab == Tab::Issues {
                    table.issue_filter = snap.issue_filter;
                }
            }
        }
        let tasks = ctx.tasks();
        self.listed = tasks.iter().map(|t| lock(t).number()).collect();
        self.listed_ready = true;
        if let Some(num) = self.pending_task
            && let Some(found) = tasks.into_iter().find(|t| lock(t).number() == num)
        {
            self.selected = Some(found);
            self.pending_task = None;
        }
    }

    pub fn invalidate(&mut self) {
        self.stamp = None;
    }

    fn select(&mut self, task: Option<Task>) {
        if match (&self.selected, &task) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        } {
            return;
        }
        if let Some(prev) = self.selected.as_ref().map(|t| lock(t).number()) {
            self.save_task_filters(prev);
        }
        self.selected = task;
        self.pending_task = None;
        let next = self.selected.as_ref().map(|t| lock(t).number());
        self.detached = next.is_some() && next == self.detached_task;
        if next.is_none() {
            self.tab = Tab::Summary;
        }
        self.reset_view();
        self.restore_task_filters(next);
        if let Some(task_number) = next {
            self.graph
                .select_target(Some(task_number), self.site.as_deref());
        }
    }

    fn save_task_filters(&mut self, task_number: u64) {
        let searches = self
            .tables
            .iter()
            .filter(|(_, table)| !table.search.is_empty())
            .map(|(&tab, table)| (tab, table.search.clone()))
            .collect();
        let issue_filter = self
            .tables
            .get(&Tab::Issues)
            .and_then(|table| table.issue_filter.clone());
        self.per_task_filters.insert(
            task_number,
            TaskFilters {
                site: self.site.clone(),
                event_kinds: self.event_kinds,
                searches,
                issue_filter,
            },
        );
    }

    fn restore_task_filters(&mut self, task_number: Option<u64>) {
        let filters = task_number
            .and_then(|id| self.per_task_filters.get(&id))
            .cloned()
            .unwrap_or_default();
        self.site = filters.site;
        self.event_kinds = filters.event_kinds;
        self.decoded_shot_key = None;
        for (&tab, table) in &mut self.tables {
            table.search = filters.searches.get(&tab).cloned().unwrap_or_default();
            if tab == Tab::Issues {
                table.issue_filter.clone_from(&filters.issue_filter);
            }
        }
        for (tab, query) in filters.searches {
            self.table(tab).search = query;
        }
        if let Some(issue_filter) = filters.issue_filter {
            self.table(Tab::Issues).issue_filter = Some(issue_filter);
        }
    }

    fn event_detail_for_key(&self, key: &str) -> Option<EventDetail> {
        let row = self
            .tables
            .get(&Tab::Events)?
            .rows
            .iter()
            .find(|r| r.key == key)?;
        Some(EventDetail {
            key: row.key.clone(),
            time: row.cells.first().cloned().unwrap_or_default(),
            category: row.cells.get(1).cloned().unwrap_or_default(),
            source: row.cells.get(2).cloned().unwrap_or_default(),
            message: row.cells.get(3).cloned().unwrap_or_default(),
        })
    }

    fn sync_review(&mut self, tab: Tab) {
        self.sync_filtered_detail(tab);
        if self.review.is_none()
            && let Some(key) = self.table(tab).selected.clone()
        {
            self.select_row(tab, &key);
        }
    }

    fn sync_filtered_detail(&mut self, tab: Tab) {
        let key = self.tables.get(&tab).and_then(|t| t.selected.as_deref());
        match tab {
            Tab::Events => self.selected_event = key.and_then(|k| self.event_detail_for_key(k)),
            Tab::Logger if key.is_none() => self.messages = None,
            Tab::Issues | Tab::AuditLog => {
                if self
                    .review
                    .as_ref()
                    .is_some_and(|r| Some(r.original.dedupe_key().as_str()) != key)
                {
                    self.review = None;
                }
            }
            _ => {}
        }
    }

    fn reset_view(&mut self) {
        self.invalidate();
        self.review = None;
        self.selected_event = None;
        self.messages = None;
        self.view = View::default();
        self.parameters.clear();
        self.decoded_shot_key = None;
        // Keep the generation monotonic across A -> B -> A, even when IDs repeat.
        self.graph
            .select_target(self.selected_task_number(), self.site.as_deref());
        for table in self.tables.values_mut() {
            table.selected = None;
            table.visible.clear();
            table.rows.clear();
        }
    }

    fn table(&mut self, tab: Tab) -> &mut Table {
        self.tables.entry(tab).or_insert_with(|| Table {
            sort: (tab == Tab::Issues).then_some((0, true)),
            ..Table::default()
        })
    }

    fn load_item_parameter_count(&mut self, key: &str) {
        if let Some(entry) = self
            .view
            .counts
            .get(key)
            .and_then(|item| item.first.as_ref())
        {
            let first = lock(entry).clone();
            let count = first
                .request()
                .ok()
                .flatten()
                .map(|r| r.parameters().len().to_string())
                .unwrap_or_default();
            self.parameters.insert(key.to_owned(), count.clone());
            let items = self.table(Tab::Items);
            if let Some(row) = items.rows.iter_mut().find(|r| r.key == key) {
                row.cells[8] = count;
            }
            items.filter(&ITEM_COLUMNS);
        }
    }

    fn load_logger_messages(&mut self, id: &str) {
        self.messages = self.view.entries.get(id).map(|entry| {
            let log = lock(entry).clone();
            [log.request(), log.response_for_review()].map(|msg| match msg {
                Ok(Some(message)) => bytes::latin1(message.raw()),
                Ok(None) => "No message recorded".into(),
                Err(e) => format!("Message unavailable ({e})"),
            })
        });
    }

    fn refresh(&mut self, ctx: &SuiteContext, card: &Card, stamp: u64, now: u64) {
        let mut view = View::default();
        let (start, headers, events) = {
            let task = lock(&card.task);
            view.sites = task.sites.all().to_owned();
            for st in &view.sites {
                view.site_summaries
                    .entry(rule_progress::site(&st.site))
                    .or_default()
                    .locations = st.locations;
            }
            if self
                .site
                .as_ref()
                .is_some_and(|s| task.sites.get(s).is_none())
            {
                self.site = None;
            }
            view.scope = if task.scope.is_empty() && task.kind == Type::LivePassive {
                "Proxy (all traffic)".into()
            } else {
                task.scope.clone()
            };
            view.session = task.session.clone();
            view.note = task.note.clone();
            view.caution = task.caution.clone();
            view.detail = task.caution_detail.clone();
            view.stage = stage(&task);
            view.requests = task.requests;
            view.locations = task.discovered_locations;
            if task.kind == Type::LivePassive {
                view.total = task.discovered_locations;
                view.done = view.total;
            } else if task.rules.known() {
                let [total, done] = match self.site.as_deref() {
                    Some(selected) => task.rules.site_totals(selected),
                    None => task.rules.totals(),
                };
                view.total = total as u64;
                view.done = done as u64;
            } else {
                view.total = task.audit_items_total;
                view.done = (view.total as f64 * task.progress().max(0.)).round() as u64;
            }
            (
                task.started_at,
                task.session_headers.iter().cloned().collect(),
                task.events().cloned().collect::<Vec<_>>(),
            )
        };
        let site = self.site.clone();
        let mut event_rows = vec![];
        for (i, event) in events.into_iter().enumerate().rev() {
            if site
                .as_deref()
                .is_some_and(|origin| !rule_progress::event_matches_site(&event.line, origin))
            {
                continue;
            }
            let clean_line = redact_secrets(&event.line, &[]);
            let category = event_type(&clean_line);
            view.lines.push(clean_line.clone());
            if !self.event_kinds[if category == "Error" { 1 } else { 2 }] {
                continue;
            }
            event_rows.push(Row::new(
                format!("{}:{i}", event.at),
                event.at,
                [
                    when(event.at),
                    category.to_owned(),
                    format!("Task {}", card.number),
                    clean_line,
                ],
            ));
        }
        self.table(Tab::Events).replace(event_rows, &EVENT_COLUMNS);
        self.sync_filtered_detail(Tab::Events);

        let source = format!("Scan {}", card.number);
        let mut counts = HashMap::<String, usize>::new();
        for issue in ctx.issues() {
            let assigned = issue.sources().any(|s| {
                s.strip_prefix("Scan ")
                    .is_some_and(|id| id.parse::<u64>().is_ok())
            });
            if (assigned || card.kind != Type::LivePassive) && !issue.found_by(&source) {
                continue;
            }
            let d = issue.details();
            if let Some(service) = &d.service {
                let svc_url = service.url();
                let site_key = rule_progress::site(&svc_url);
                view.site_summaries.entry(site_key).or_default().issues += 1;
                if !same_site(site.as_deref(), &svc_url) {
                    continue;
                }
                *counts
                    .entry(rule_progress::key(&format!("{service}{}", d.path)))
                    .or_default() += 1;
            } else if site.is_some() {
                continue;
            }
            view.issues.push(issue);
        }
        view.issues.sort_by_key(|i| i.rank());
        let mut issue_rows = Vec::new();
        let mut audit_rows = Vec::new();
        for issue in &view.issues {
            let d = issue.details();
            let t = time(issue.time);
            let key = issue.dedupe_key();
            let param = d.param.clone().unwrap_or_default();
            let severity = issue.severity_label().to_owned();
            let confidence = d.confidence.label().to_owned();
            let mut row = Row::new(
                key.clone(),
                t,
                [
                    when(t),
                    issue.source().into(),
                    d.title.clone(),
                    d.service
                        .as_ref()
                        .map(|service| service.url())
                        .unwrap_or_default(),
                    d.path.clone(),
                    param.clone(),
                    severity.clone(),
                    confidence.clone(),
                    issue.comment.clone(),
                ],
            );
            row.issue_facets = Some((d.severity, d.confidence, issue.source() == "Manual"));
            issue_rows.push(row);
            audit_rows.push(Row::new(
                key,
                t,
                [
                    String::new(),
                    when(t),
                    issue.source().into(),
                    "Issue present".into(),
                    d.title.clone(),
                    issue.host().into(),
                    d.path.clone(),
                    param,
                    severity,
                    confidence,
                ],
            ));
        }
        audit_rows.sort_by_key(|r| r.stamp);
        for (i, row) in audit_rows.iter_mut().enumerate() {
            row.cells[0] = (i + 1).to_string();
        }
        self.table(Tab::Issues).replace(issue_rows, &ISSUE_COLUMNS);
        self.table(Tab::AuditLog)
            .replace(audit_rows, &AUDIT_COLUMNS);

        // Snapshot handles under the collection lock, then visit metadata
        // without holding that lock or reading offloaded message bodies.
        let mut history = Vec::new();
        let mut latest = Vec::new();
        // Old projects do not carry task IDs. Only attribute a legacy row
        // when there is one possible owner for its origin and timestamp.
        let owners: Vec<_> = ctx
            .tasks()
            .into_iter()
            .filter_map(|task| {
                let task = lock(&task);
                (task.kind != Type::LivePassive).then(|| {
                    let origins: HashSet<_> = task
                        .sites
                        .all()
                        .iter()
                        .map(|s| rule_progress::site(&s.site))
                        .collect();
                    (task.number(), task.started_at, origins)
                })
            })
            .collect();
        let entries = lock(&ctx.store).all();
        for entry in entries.into_iter().rev() {
            let log = lock(&entry);
            if !matches!(log.meta.tool.as_str(), "audit" | "crawl") || !log.has_request() {
                continue;
            }
            let at = time(log.meta.time);
            let svc_site = rule_progress::site(&log.meta.service.url());
            let owned = match log.meta.dashboard_task {
                Some(id) => id == card.number,
                None if card.kind == Type::LivePassive => at >= start,
                None => {
                    let mut candidates = owners.iter().filter(|(_, since, sites)| {
                        at >= *since && (sites.is_empty() || sites.contains(&svc_site))
                    });
                    candidates
                        .next()
                        .is_some_and(|(id, _, _)| *id == card.number)
                        && candidates.next().is_none()
                }
            };
            if !owned {
                continue;
            }
            let ss = view.site_summaries.entry(svc_site).or_default();
            ss.requests += 1;
            ss.errors += usize::from(!log.meta.error.is_empty());
            if !same_site(site.as_deref(), &log.meta.service.url()) {
                continue;
            }
            let info = log.request_info();
            if log.meta.tool == "audit" {
                let url = rule_progress::key(&log.url());
                let item = view.counts.entry(url).or_default();
                item.requests += 1;
                item.errors += usize::from(!log.meta.error.is_empty());
                item.end.get_or_insert(at);
                item.start = Some(at);
                item.first = Some(entry.clone());
                item.notes.clone_from(&log.meta.notes);
            }
            if history.len() >= MAX_ROWS {
                continue;
            }
            if latest.len() < HISTORY {
                latest.push(Arc::new((*log).clone()));
            }
            let number = log.meta.number.to_string();
            let status = log.response_info().status;
            let len = log.response_len();
            history.push(Row::new(
                number.clone(),
                at,
                [
                    number.clone(),
                    when(at),
                    log.meta.tool.clone(),
                    info.method.clone(),
                    log.meta.service.host().to_owned(),
                    info.path.clone(),
                    info.query.clone(),
                    if status == 0 {
                        String::new()
                    } else {
                        status.to_string()
                    },
                    if len == 0 {
                        String::new()
                    } else {
                        len.to_string()
                    },
                ],
            ));
            view.entries.insert(number, entry.clone());
        }
        self.table(Tab::Logger).replace(history, &LOG_COLUMNS);
        if let Some(selected) = site.as_deref() {
            let site_key = rule_progress::site(selected);
            view.requests = view
                .site_summaries
                .get(&site_key)
                .map_or(0, |s| s.requests as u64);
            if let Some(st) = view
                .sites
                .iter()
                .find(|s| rule_progress::site(&s.site) == site_key)
            {
                view.locations = u64::from(st.locations);
            }
        }

        let mut items = Vec::new();
        let mut tree = std::collections::BTreeMap::<String, Vec<String>>::new();
        {
            let task = lock(&card.task);
            for (i, url) in task.rules.addresses(0).iter().enumerate() {
                if !same_site(site.as_deref(), url) {
                    continue;
                }
                let key = rule_progress::key(url);
                let parsed = url::Url::parse(url).ok();
                let host = parsed
                    .as_ref()
                    .and_then(|v| v.host_str())
                    .unwrap_or_default();
                let summary = view.counts.get(&key);
                let progress = task.rules.count(url);
                let status = if progress.is_some_and(Count::done) {
                    "Finished"
                } else {
                    match task.state {
                        State::Running => "Scanning",
                        State::Paused => "Paused",
                        State::Finished => "Stopped",
                    }
                };
                let issue_count = counts.get(&key).copied().unwrap_or_default();
                tree.entry(host.into()).or_default().push(url.clone());
                items.push(Row::new(
                    key,
                    summary.and_then(|s| s.start).unwrap_or_default(),
                    [
                        (i + 1).to_string(),
                        host.into(),
                        url.clone(),
                        status.into(),
                        progress.map(|p| p.to_string()).unwrap_or_default(),
                        issue_count.to_string(),
                        summary.map_or(0, |s| s.requests).to_string(),
                        summary.map_or(0, |s| s.errors).to_string(),
                        String::new(),
                        summary.and_then(|s| s.start).map(when).unwrap_or_default(),
                        summary.and_then(|s| s.end).map(when).unwrap_or_default(),
                        String::new(),
                    ],
                ));
            }
        }
        for row in &mut items {
            if let Some(count) = self.parameters.get(&row.key) {
                row.cells[8].clone_from(count);
            }
            if let Some(summary) = view.counts.get(&row.key) {
                row.cells[11].clone_from(&summary.notes);
            }
        }
        self.table(Tab::Items).replace(items, &ITEM_COLUMNS);
        let one = self
            .site
            .as_deref()
            .and_then(|s| view.sites.iter().find(|item| item.site == s));
        if let Some(site) = one {
            view.stage = site.status.label().to_owned();
        }
        let found = match one {
            Some(s) => format!(
                "{}: {}, {} {}",
                s.host(),
                s.status.label(),
                s.locations,
                if s.locations == 1 {
                    "location"
                } else {
                    "locations"
                }
            ),
            None => format!("{} locations, {} requests", view.locations, view.requests),
        };
        self.graph.select_target(Some(card.number), site.as_deref());
        self.graph.set_activity_for(
            card.number,
            site.as_deref(),
            view.stage.clone(),
            view.session.clone(),
            found,
            latest,
            headers,
        );
        self.graph
            .set_sites_for(card.number, site.as_deref(), tree.into_iter().collect());
        let target_key = TargetKey::new(card.number, site.as_deref());
        let task_shot = if site.is_none()
            || (view.sites.len() == 1 && same_site(site.as_deref(), &view.sites[0].site))
        {
            lock(&card.task).last_shot.clone()
        } else {
            None
        };
        if let Some(page) = self.saved_pages.get(&target_key).cloned() {
            let [w, h] = page.image.size;
            view.saved_shot_meta = Some((w, h, w.saturating_mul(h).saturating_mul(4)));
            self.decoded_shot_key = None;
            if card.live {
                self.graph
                    .set_page_for(card.number, site.as_deref(), None, page, now);
            } else {
                self.graph
                    .set_saved_page_for(card.number, site.as_deref(), None, page);
            }
        } else if let Some(bytes) = task_shot {
            view.saved_shot_meta = png_dimensions(&bytes).map(|(w, h)| (w, h, bytes.len()));
            let key = (target_key, bytes.len(), fnv64(&bytes), card.live);
            if self.decoded_shot_key != Some(key.clone()) {
                self.decoded_shot_key = Some(key);
                let decoded = match &self.shot_decoder {
                    Some(decoder) => decoder(&bytes),
                    None => decode_png(&bytes),
                };
                if let Some(image) = decoded {
                    let [w, _] = image.size;
                    let page = Page {
                        image: Arc::new(image),
                        fitted: None,
                        css_width: w,
                        url: site.clone().unwrap_or_else(|| view.scope.clone()),
                        title: card.title.clone(),
                        pages: 1,
                    };
                    if card.live {
                        self.graph
                            .set_page_for(card.number, site.as_deref(), None, page, now);
                    } else {
                        self.graph
                            .set_saved_page_for(card.number, site.as_deref(), None, page);
                    }
                }
            }
        } else {
            self.decoded_shot_key = None;
            if self.graph.page_is_saved() {
                self.graph.clear_page();
            }
        }
        if let Some(review) = &self.review
            && !view
                .issues
                .iter()
                .any(|i| i.dedupe_key() == review.original.dedupe_key())
        {
            self.review = None;
        }
        view.selected_site = site;
        self.view = view;
        if let Some(key) = self.table(Tab::Logger).selected.clone() {
            self.load_logger_messages(&key);
        } else {
            self.messages = None;
        }
        if let Some(key) = self.table(Tab::Items).selected.clone()
            && !self.parameters.contains_key(&key)
        {
            self.load_item_parameter_count(&key);
        }
        if matches!(self.tab, Tab::Issues | Tab::AuditLog) {
            self.sync_review(self.tab);
        } else if self.review.is_none() {
            for tab in [Tab::Issues, Tab::AuditLog] {
                if let Some(key) = self.table(tab).selected.clone() {
                    self.select_row(tab, &key);
                    break;
                }
            }
        }
        self.stamp = Some(stamp);
        self.last_update = Instant::now();
    }
}

fn stage(task: &ScanTask) -> String {
    if task.state != State::Running {
        return if task.note.is_empty() {
            task.state.label().into()
        } else {
            task.note.clone()
        };
    }
    if !task.waiting.is_empty() {
        return task.waiting.clone();
    }
    let summary = task.sites.summary();
    if !summary.is_empty() {
        return summary;
    }
    match task.kind {
        Type::LivePassive => "Running",
        Type::LiveActive => "Crawling",
        Type::Audit => "Auditing",
    }
    .into()
}

fn png_dimensions(data: &[u8]) -> Option<(usize, usize)> {
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if data.len() < 24 || &data[..8] != SIG || &data[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes([data[16], data[17], data[18], data[19]]) as usize;
    let h = u32::from_be_bytes([data[20], data[21], data[22], data[23]]) as usize;
    Some((w, h))
}

fn fnv64(data: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn tab_key(tab: Tab) -> &'static str {
    match tab {
        Tab::Summary => "summary",
        Tab::Items => "items",
        Tab::Issues => "issues",
        Tab::Events => "events",
        Tab::Logger => "logger",
        Tab::AuditLog => "audit_log",
        Tab::Activity => "activity",
    }
}

fn tab_from_key(name: &str) -> Option<Tab> {
    match name {
        "summary" => Some(Tab::Summary),
        "items" => Some(Tab::Items),
        "issues" => Some(Tab::Issues),
        "events" => Some(Tab::Events),
        "logger" => Some(Tab::Logger),
        "audit_log" => Some(Tab::AuditLog),
        "activity" => Some(Tab::Activity),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        http_message::HttpMessage,
        http_service::HttpService,
        issue::{Confidence, IssueDetails, Severity},
        log_entry::LogEntry,
        settings::Settings,
    };

    #[test]
    fn card_matches_search_and_state_filters() {
        let task = Arc::new(Mutex::new(ScanTask::new(
            Type::Audit,
            "API Audit",
            "Default",
        )));
        let card = Card::new(task, false);
        let all_on = [true; 5];
        assert!(card.matches(&all_on, ""));
        assert!(card.matches(&all_on, "api"));
        assert!(!card.matches(&all_on, "missing"));

        let mut no_running = [true; 5];
        no_running[0] = false;
        assert!(!card.matches(&no_running, ""));

        let mut no_scan = [true; 5];
        no_scan[4] = false;
        assert!(!card.matches(&no_scan, ""));
    }

    #[test]
    fn table_replace_sorts_filters_and_clears_removed_selection() {
        let headers = ["Time", "Host"];
        let mut table = Table::default();
        table.selected = Some("k2".into());
        table.sort = Some((0, true));
        table.replace(
            vec![
                Row::new("k1", 10, ["10".into(), "a.test".into()]),
                Row::new("k2", 20, ["20".into(), "b.test".into()]),
            ],
            &headers,
        );
        assert_eq!(table.selected.as_deref(), Some("k2"));
        assert_eq!(table.visible, vec![1, 0]);

        // Removing k2 must invalidate selection
        table.replace(
            vec![Row::new("k1", 10, ["10".into(), "a.test".into()])],
            &headers,
        );
        assert_eq!(table.selected, None);
        assert_eq!(table.visible, vec![0]);
    }

    #[test]
    fn event_type_and_same_site_classify_inputs() {
        assert_eq!(event_type("Scan failed on host"), "Error");
        assert_eq!(event_type("Scan started"), "Info");
        assert!(same_site(Some("http://app.test/a"), "http://app.test/b"));
        assert!(!same_site(Some("http://app.test/a"), "http://other.test/b"));
    }

    #[test]
    fn export_waits_for_findings_to_refresh_after_site_change() {
        let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
        let mut task = ScanTask::new(Type::Audit, "Report fixture", "Default");
        task.sites.add("https://one.test", None);
        task.sites.add("https://two.test", None);
        let task = ctx.add_task(task);
        let mut issue = IssueDetails {
            title: "Saved finding <local>".into(),
            service: Some(HttpService::new("one.test", 443, true)),
            path: "/".into(),
            ..IssueDetails::default()
        }
        .build();
        issue.add_found_by(&format!("Scan {}", lock(&task).number()));
        ctx.add_issue(issue);

        let mut dashboard = DashboardTool::default();
        dashboard.sync(&ctx, 0);
        assert_eq!(dashboard.export_issues().len(), 1);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.xml");
        let options = crate::report::report::Options {
            html: false,
            ..Default::default()
        };
        dashboard.set_table_search(Tab::Issues, "no matching rows");
        dashboard.export_report(&path, &options).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.starts_with("<?xml"));
        assert!(saved.contains("Saved finding &lt;local&gt;"));
        let html = dir.path().join("report.html");
        dashboard
            .export_report(&html, &report::Options::default())
            .unwrap();
        assert!(
            std::fs::read_to_string(html)
                .unwrap()
                .contains("Saved finding &lt;local&gt;")
        );

        dashboard.set_selected_site(Some("https://two.test".into()));
        assert!(dashboard.export_issues().is_empty());
        assert!(dashboard.export_report(&path, &options).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), saved);
        dashboard.sync(&ctx, 1);
        assert!(dashboard.export_issues().is_empty());

        dashboard.set_selected_site(None);
        dashboard.sync(&ctx, 2);
        assert_eq!(dashboard.export_issues().len(), 1);
    }

    #[test]
    fn issues_default_to_newest_without_changing_summary_or_report_scope() {
        let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
        let mut task = ScanTask::new(Type::Audit, "Report fixture", "Default");
        task.sites.add("https://one.test", None);
        task.sites.add("https://two.test", None);
        let task = ctx.add_task(task);
        let source = format!("Scan {}", lock(&task).number());
        for (host, name, severity, seconds, owned) in [
            ("one.test", "Older", Severity::High, 1, true),
            ("one.test", "Newer", Severity::Low, 86_400, true),
            ("two.test", "Other site", Severity::High, 3, true),
            ("one.test", "Other task", Severity::High, 4, false),
        ] {
            let mut issue = IssueDetails {
                title: name.into(),
                severity,
                service: Some(HttpService::new(host, 443, true)),
                path: "/".into(),
                ..IssueDetails::default()
            }
            .build();
            issue.time = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
            issue.add_found_by(if owned { &source } else { "Scan other" });
            ctx.add_issue(issue);
        }
        let mut dashboard = DashboardTool::default();
        dashboard.sync(&ctx, 0);
        dashboard.set_selected_site(Some("https://one.test".into()));
        dashboard.sync(&ctx, 1);

        let titles: Vec<_> = dashboard
            .visible_rows(Tab::Issues)
            .into_iter()
            .map(|(_, cells)| cells[2].as_str())
            .collect();
        assert_eq!(titles, ["Newer", "Older"]);
        assert_eq!(
            dashboard.summary_metrics().top_findings[0].details().title,
            "Older"
        );

        dashboard.set_table_search(Tab::Issues, "no matching row");
        assert!(dashboard.visible_rows(Tab::Issues).is_empty());
        let report = dashboard.export_issues();
        let exported: Vec<_> = report.iter().map(|i| i.details().title.as_str()).collect();
        assert_eq!(exported, ["Older", "Newer"]);
        assert_eq!(dashboard.report_base_name(), "kibo-report-one.test");
    }

    #[test]
    fn dashboard_file_round_trip_restores_view_and_keeps_it_on_invalid_input() {
        let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dashboard.json");
        let mut original = DashboardTool::default();
        original.set_active_tab(Tab::Issues);
        original.set_task_search("archived");
        original.set_table_search(Tab::Issues, "reviewed");
        original.save_state_file(&path).unwrap();
        let data: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(data, original.save_state());

        let mut restored = DashboardTool::default();
        restored.load_state_file(&path, &ctx).unwrap();
        assert_eq!(restored.save_state(), data);

        std::fs::write(&path, "{}").unwrap();
        assert!(restored.load_state_file(&path, &ctx).is_err());
        assert_eq!(restored.save_state(), data);
    }

    #[test]
    fn saved_task_image_stays_visible_after_dashboard_sync_and_grace() {
        let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
        let mut task = ScanTask::new(Type::Audit, "Saved screenshot", "Default");
        task.last_shot = Some(include_bytes!("../../assets/kibo_16.png").to_vec());
        ctx.add_task(task);
        let mut dashboard = DashboardTool::default();

        dashboard.sync(&ctx, 1);
        assert!(dashboard.crawl_graph().page_is_saved());
        dashboard.sync(&ctx, 10_001);
        assert_eq!(
            dashboard.crawl_graph().current_page().unwrap().image.size,
            [16, 16]
        );
    }

    #[test]
    fn issue_facets_persist_and_do_not_narrow_exports() {
        let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
        let task = ctx.add_task(ScanTask::new(Type::Audit, "Saved findings", "Default"));
        let source = format!("Scan {}", lock(&task).number());
        for (name, severity, confidence, origin) in [
            ("Manual high", Severity::High, Confidence::Firm, "Manual"),
            (
                "Scan high",
                Severity::High,
                Confidence::Firm,
                source.as_str(),
            ),
            ("Scan low", Severity::Low, Confidence::Firm, source.as_str()),
            (
                "Scan tentative",
                Severity::High,
                Confidence::Tentative,
                source.as_str(),
            ),
        ] {
            let mut issue = IssueDetails {
                title: name.into(),
                severity,
                confidence,
                ..IssueDetails::default()
            }
            .build();
            issue.set_source(origin);
            issue.add_found_by(&source);
            issue.false_positive = name == "Scan high";
            ctx.add_issue(issue);
        }

        let mut dashboard = DashboardTool::default();
        dashboard.sync(&ctx, 0);
        dashboard.set_issue_filter(Some(IssueFilter {
            severities: vec![Severity::High],
            confidences: vec![Confidence::Firm],
            scan_checks: true,
            manually_generated: false,
        }));
        let mut restored = DashboardTool::default();
        restored.restore_state(&dashboard.save_state(), &ctx);
        restored.sync(&ctx, 1);

        let rows = restored.visible_rows(Tab::Issues);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1[2], "Scan high");
        assert_eq!(restored.export_issues().len(), 4);
        restored.set_table_search(Tab::Issues, "missing");
        assert!(restored.visible_rows(Tab::Issues).is_empty());
        restored.set_table_search(Tab::Issues, "");
        restored.set_issue_filter(None);
        assert_eq!(restored.visible_rows(Tab::Issues).len(), 4);
    }

    #[test]
    fn dashboard_tool_syncs_tasks_loads_parameters_reviews_issues_and_persists_state() {
        let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
        let mut task = ScanTask::new(Type::Audit, "Checkout Audit", "Balanced");
        task.started_at = 0;
        task.scope = "https://shop.example".into();
        task.requests = 12;
        task.discovered_locations = 3;
        task.log("Crawl started");
        task.log("Request failed on /cart");
        task.rules
            .started("SQLi", "https://shop.example/cart?sku=42&qty=1");
        task.last_shot = Some(include_bytes!("../../assets/kibo_16.png").to_vec());
        let task_handle = ctx.add_task(task);
        let task_num = lock(&task_handle).number();

        let service = HttpService::new("shop.example", 443, true);
        let req = HttpMessage::new(
            b"GET /cart?sku=42&qty=1 HTTP/1.1\r\nHost: shop.example\r\n\r\n".to_vec(),
        );
        let resp = HttpMessage::new(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
        let mut entry = LogEntry::new("audit", service.clone(), Some(req));
        entry.set_response(Some(resp));
        entry.meta.notes = "checked cart".into();
        lock(&ctx.store).add(Arc::new(Mutex::new(entry))).unwrap();

        let mut finding = IssueDetails {
            title: "SQL injection".into(),
            severity: Severity::High,
            confidence: Confidence::Certain,
            service: Some(service),
            path: "/cart".into(),
            param: Some("sku".into()),
            evidence: "syntax error".into(),
            ..IssueDetails::default()
        }
        .build();
        finding.add_found_by(&format!("Scan {task_num}"));
        let dedupe_key = finding.dedupe_key();
        ctx.add_issue(finding);

        let mut dash = DashboardTool::default();
        let mut cfg_props = Properties::new();
        cfg_props.insert("maxRequests".into(), "500".into());
        dash.set_task_config(
            task_num,
            ScanConfig::from_properties("CustomCfg", cfg_props),
        );

        let cards = dash.sync(&ctx, 1_000);
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].title, "Checkout Audit");
        assert!(cards[0].selected);
        assert_eq!(
            dash.summary_metrics()
                .saved_shot_meta
                .map(|(w, h, _)| (w, h)),
            Some((16, 16))
        );
        assert!(dash.crawl_graph().current_page().is_some());

        // Lazy parameter count loading when selecting an Audit Item row
        let item_rows = dash.visible_rows(Tab::Items);
        assert_eq!(item_rows.len(), 1);
        assert_eq!(item_rows[0].1[8], "");
        let item_key = item_rows[0].0.to_owned();
        assert!(dash.select_row(Tab::Items, &item_key));
        assert_eq!(dash.visible_rows(Tab::Items)[0].1[8], "2");

        // Logger message loading
        let log_key = dash.visible_rows(Tab::Logger)[0].0.to_owned();
        assert!(dash.select_row(Tab::Logger, &log_key));
        assert!(dash.selected_messages().unwrap()[0].contains("GET /cart?sku=42&qty=1"));

        // Issue review round-trip
        assert!(dash.select_row(Tab::Issues, &dedupe_key));
        assert!(
            dash.review_selected_issue(&ctx, "Confirmed by triage".into(), false)
                .is_ok()
        );
        dash.sync(&ctx, 2_000);
        assert_eq!(
            dash.selected_issue_summary().unwrap().comment,
            "Confirmed by triage"
        );

        // Save and restore dashboard state, including task config name
        dash.set_active_tab(Tab::Issues);
        dash.set_detached(true);
        let saved = dash.save_state();
        let mut restored = DashboardTool::default();
        restored.restore_state(&saved, &ctx);
        assert_eq!(restored.selected_task_number(), Some(task_num));
        assert_eq!(restored.active_tab(), Tab::Issues);
        assert!(restored.detached());
        assert_eq!(restored.task_config(task_num).unwrap().name, "CustomCfg");
        restored.sync(&ctx, 2_500);
        assert_eq!(
            restored
                .selected_issue_summary()
                .map(|issue| issue.dedupe_key),
            Some(dedupe_key)
        );
        assert_eq!(restored.visible_rows(Tab::Items)[0].1[8], "2");

        // Hidden rows cannot remain selected or be reselected by a delayed click.
        restored.set_table_search(Tab::Logger, "absent-logger-row");
        assert!(restored.selected_messages().is_none());
        assert!(!restored.select_row(Tab::Logger, &log_key));
        restored.set_table_search(Tab::Items, "absent-item-row");
        assert!(restored.selected_item_rules().is_none());
        assert!(!restored.select_row(Tab::Items, &item_key));
        restored.set_table_search(Tab::Issues, "absent-issue-row");
        assert!(restored.selected_issue_summary().is_none());
        let key = restored.visible_rows(Tab::AuditLog)[0].0.to_owned();
        restored.set_active_tab(Tab::AuditLog);
        assert!(restored.select_row(Tab::AuditLog, &key));
        assert!(restored.selected_issue_summary().is_some());
        restored.set_active_tab(Tab::Issues);
        assert!(restored.selected_issue_summary().is_none());
        restored.set_active_tab(Tab::AuditLog);
        assert!(restored.selected_issue_summary().is_some());
        restored.set_selected_site(Some("https://other.test".into()));
        assert!(restored.selected_issue_summary().is_none());
        assert!(restored.visible_rows(Tab::AuditLog).is_empty());

        // The passive task may show unassigned findings, not a different scan's evidence.
        let passive = ctx.add_task(ScanTask::new(Type::LivePassive, "Passive", ""));
        let passive_id = lock(&passive).number();
        assert!(restored.select_task(&ctx, Some(passive_id)));
        restored.sync(&ctx, 2_600);
        assert!(restored.visible_rows(Tab::Issues).is_empty());
        assert!(restored.visible_rows(Tab::AuditLog).is_empty());
        assert!(restored.delete_task(&ctx, passive_id));

        // Rename and delete task
        assert!(restored.rename_task(&ctx, task_num, "Checkout Audit v2"));
        assert_eq!(restored.sync(&ctx, 3_000)[0].title, "Checkout Audit v2");
        assert!(restored.delete_task(&ctx, task_num));
        assert!(restored.sync(&ctx, 4_000).is_empty());
    }

    #[test]
    fn detached_task_shares_id_across_rename_reattach_and_live_lifecycle() {
        let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
        let mut dash = DashboardTool::default();
        let id = dash
            .create_live_task(
                &ctx,
                LiveTaskSpec {
                    title: "T".into(),
                    passive_crawl: false,
                    ..LiveTaskSpec::default()
                },
            )
            .expect("live task created");
        assert_eq!(dash.sync(&ctx, 1).len(), 1);
        assert!(dash.detach_task(&ctx, Some(id)));
        assert_eq!(dash.detached_task_number(), Some(id));
        assert!(dash.is_selected_detached());
        assert!(dash.rename_task(&ctx, id, "T Renamed"));
        assert!(dash.detach_task(&ctx, None));
        assert!(!dash.detached());
        let cards = dash.sync(&ctx, 2);
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].number, id);
        assert_eq!(cards[0].title, "T Renamed");
        assert_eq!(dash.toggle_task_state(&ctx, id), Some(State::Paused));
        assert_eq!(dash.sync(&ctx, 3)[0].state, State::Paused);
        assert_eq!(dash.toggle_task_state(&ctx, id), Some(State::Running));
        assert!(dash.delete_task(&ctx, id));
        assert!(dash.sync(&ctx, 4).is_empty());
    }

    #[test]
    fn expiring_session_updates_only_target_task_and_redacts_secrets() {
        use crate::engine::scan_auth::evaluate_simulated_check;

        let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
        let mut dash = DashboardTool::default();
        let t1 = dash
            .create_live_task(
                &ctx,
                LiveTaskSpec {
                    title: "Task 1".into(),
                    ..LiveTaskSpec::default()
                },
            )
            .unwrap();
        let t2 = dash
            .create_live_task(
                &ctx,
                LiveTaskSpec {
                    title: "Task 2".into(),
                    ..LiveTaskSpec::default()
                },
            )
            .unwrap();
        let headers = vec!["Cookie".into(), "Authorization".into()];
        assert!(dash.assign_task_profile(&ctx, t1, "Admin profile", Some("alice"), &headers));
        assert!(dash.assign_task_profile(&ctx, t2, "Admin profile", Some("alice"), &headers));

        let secret = "super-secret-password-999";
        let cookie_secret = "sid=topsecretcookie";
        let active = evaluate_simulated_check(
            "Welcome alice",
            200,
            &format!("HTTP/1.1 200 OK\r\nSet-Cookie: {cookie_secret}\r\n\r\nWelcome alice"),
            "2026-12-15 14:30:00 UTC",
            &[secret, cookie_secret],
        );
        assert!(dash.apply_task_session_check(&ctx, t1, &active, &[secret, cookie_secret]));
        assert!(dash.apply_task_session_check(&ctx, t2, &active, &[secret, cookie_secret]));

        let expired = evaluate_simulated_check(
            "Welcome alice",
            200,
            &format!("HTTP/1.1 200 OK\r\nCookie: {cookie_secret}\r\n\r\nPlease log in ({secret})"),
            "2026-12-15 14:35:00 UTC",
            &[secret, cookie_secret],
        );
        assert!(dash.apply_task_session_check(&ctx, t1, &expired, &[secret, cookie_secret]));

        let s1 = dash.task_session(&ctx, t1).unwrap();
        let s2 = dash.task_session(&ctx, t2).unwrap();
        assert_eq!(s1.status, crate::core::scan_task::SessionHealth::Expired);
        assert_eq!(s2.status, crate::core::scan_task::SessionHealth::Active);
        assert_eq!(s1.checked_at.as_deref(), Some("2026-12-15 14:35:00 UTC"));
        assert_eq!(s2.checked_at.as_deref(), Some("2026-12-15 14:30:00 UTC"));
        assert!(!s1.summary_line().contains(secret));
        assert!(!s1.summary_line().contains(cookie_secret));
        assert!(!s1.detail.contains(secret));
        assert!(!s1.detail.contains(cookie_secret));

        dash.select_task(&ctx, Some(t1));
        dash.sync(&ctx, 10);
        let metrics = dash.summary_metrics();
        assert!(metrics.session.contains("Session expired"));
        assert!(!metrics.session.contains(secret));
        assert!(
            metrics
                .recent_events
                .iter()
                .all(|line| !line.contains(secret))
        );
    }

    #[test]
    fn example_loading_site_a_image_late_after_selecting_site_b_does_not_overwrite_b() {
        use crate::dashboard::{
            crawl_graph::Page,
            page_image::{Color32, ColorImage},
        };

        let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
        let mut task = ScanTask::new(Type::Audit, "Multi-site scan", "Balanced");
        task.started_at = 0;
        task.sites.add("https://a.test", Some("https://a.test/"));
        task.sites.add("https://b.test", Some("https://b.test/"));
        task.sites.set_locations("https://a.test", 11);
        task.sites.set_locations("https://b.test", 4);
        task.rules.started("SQLi", "https://a.test/one");
        task.rules.started("XSS", "https://b.test/two");
        task.rules.rules([
            crate::core::rule_progress::Rule {
                site: "https://a.test:443".into(),
                id: 1,
                name: "SQLi".into(),
                per_site: false,
                state: 'C',
                skipped: false,
                missed: false,
            },
            crate::core::rule_progress::Rule {
                site: "https://b.test:443".into(),
                id: 2,
                name: "XSS".into(),
                per_site: false,
                state: 'R',
                skipped: false,
                missed: false,
            },
            crate::core::rule_progress::Rule {
                site: "https://b.test:443".into(),
                id: 3,
                name: "CSRF".into(),
                per_site: false,
                state: 'P',
                skipped: false,
                missed: false,
            },
        ]);
        let task_handle = ctx.add_task(task);
        let task_num = lock(&task_handle).number();

        for (host, path) in [("a.test", "/one"), ("b.test", "/two")] {
            let svc = HttpService::new(host, 443, true);
            let mut entry = LogEntry::new(
                "audit",
                svc.clone(),
                Some(HttpMessage::new(
                    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
                )),
            );
            entry.set_response(Some(HttpMessage::new(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
            )));
            lock(&ctx.store).add(Arc::new(Mutex::new(entry))).unwrap();
        }
        ctx.record_for_task(
            Some(task_num + 1),
            "audit",
            HttpService::new("b.test", 443, true),
            Some(HttpMessage::new(
                b"GET /foreign HTTP/1.1\r\nHost: b.test\r\n\r\n".to_vec(),
            )),
        )
        .unwrap();
        let mut issue_b = IssueDetails {
            title: "Finding on B".into(),
            severity: Severity::High,
            confidence: Confidence::Certain,
            service: Some(HttpService::new("b.test", 443, true)),
            path: "/two".into(),
            ..IssueDetails::default()
        }
        .build();
        issue_b.add_found_by(&format!("Scan {task_num}"));
        ctx.add_issue(issue_b);

        let mut dash = DashboardTool::default();
        dash.sync(&ctx, 100);
        dash.set_selected_site(Some("https://a.test".into()));
        dash.sync(&ctx, 110);

        // Start loading site A image
        let load_a = dash.begin_page_load(task_num, Some("https://a.test"), "https://a.test/one");

        // Switch selection to site B and give B its own page & summary
        dash.set_selected_site(Some("https://b.test".into()));
        dash.sync(&ctx, 200);
        let old_b = dash.begin_page_load(task_num, Some("https://b.test"), "https://b.test/two");
        let load_b = dash.begin_page_load(task_num, Some("https://b.test"), "https://b.test/two");
        let page_b = Page {
            image: Arc::new(ColorImage::new([8, 4], Color32::WHITE)),
            fitted: None,
            css_width: 8,
            url: "https://b.test/two".into(),
            title: "Page B".into(),
            pages: 1,
        };
        let mut wrong_page = page_b.clone();
        wrong_page.url = "https://a.test/two".into();
        assert!(!dash.complete_page_load(&load_b, wrong_page, true, 240));
        assert!(!dash.complete_page_load(&old_b, page_b.clone(), true, 245));
        assert!(dash.complete_page_load(&load_b, page_b.clone(), true, 250));
        assert!(!dash.complete_page_load(&load_b, page_b, true, 255));

        // Site A finishes loading late -> must be ignored without overwriting B!
        let page_a = Page {
            image: Arc::new(ColorImage::new([16, 16], Color32::RED)),
            fitted: None,
            css_width: 16,
            url: "https://a.test/one".into(),
            title: "Page A".into(),
            pages: 2,
        };
        assert!(!dash.complete_page_load(&load_a, page_a.clone(), true, 300));

        let current = dash.crawl_graph().current_page().unwrap();
        assert_eq!(current.url, "https://b.test/two");
        assert_eq!(current.title, "Page B");
        assert_eq!(current.image.size, [8, 4]);

        let metrics = dash.summary_metrics();
        assert_eq!(metrics.locations, 4);
        assert_eq!(metrics.requests, 1);
        assert_eq!(metrics.total, 1);
        assert_eq!(metrics.done, 0);
        assert_eq!(metrics.top_findings.len(), 1);
        assert_eq!(metrics.top_findings[0].details().title, "Finding on B");

        dash.set_selected_site(Some("https://a.test".into()));
        let new_a = dash.begin_page_load(task_num, Some("https://a.test"), "https://a.test/one");
        assert!(!dash.complete_page_load(&load_a, page_a.clone(), true, 310));
        assert!(dash.complete_page_load(&new_a, page_a, true, 320));
    }

    #[test]
    fn example_switching_from_task_with_events_to_empty_task_clears_event_list_and_detail() {
        let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
        let mut task_x = ScanTask::new(Type::Audit, "Task X", "Balanced");
        task_x.log("Started scan on target");
        task_x.log("Connection timeout error on /api");
        let handle_x = ctx.add_task(task_x);
        let id_x = lock(&handle_x).number();

        let task_y = ScanTask::new(Type::Audit, "Task Y", "Balanced");
        let handle_y = ctx.add_task(task_y);
        let id_y = lock(&handle_y).number();

        let mut dash = DashboardTool::default();
        assert!(dash.select_task(&ctx, Some(id_x)));
        dash.set_active_tab(Tab::Events);
        dash.sync(&ctx, 100);

        let rows_x = dash.visible_rows(Tab::Events);
        assert_eq!(rows_x.len(), 2);
        let first_key = rows_x[0].0.to_owned();
        assert!(dash.select_row(Tab::Events, &first_key));
        let detail_x = dash.selected_event_detail().unwrap();
        assert_eq!(detail_x.key, first_key);
        assert!(detail_x.message.contains("Connection timeout error"));
        dash.set_table_search(Tab::Events, "missing-event");
        assert!(dash.selected_event_detail().is_none());
        assert!(!dash.select_row(Tab::Events, &first_key));
        dash.set_table_search(Tab::Events, "");
        assert!(dash.select_row(Tab::Events, &first_key));

        assert!(dash.select_task(&ctx, Some(id_y)));
        dash.sync(&ctx, 110);
        assert_eq!(dash.active_tab(), Tab::Events);
        assert!(dash.visible_rows(Tab::Events).is_empty());
        assert!(dash.selected_event_detail().is_none());
    }

    #[test]
    fn switching_tasks_restores_per_task_filters_without_leaking_between_tasks() {
        let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
        let mut task_x = ScanTask::new(Type::Audit, "Task X", "Default");
        task_x.sites.add("https://alpha.test", None);
        task_x.log("alpha.test info message");
        task_x.log("alpha.test failure error");
        let id_x = lock(&ctx.add_task(task_x)).number();

        let mut task_y = ScanTask::new(Type::Audit, "Task Y", "Default");
        task_y.sites.add("https://beta.test", None);
        task_y.log("beta.test healthy event");
        let id_y = lock(&ctx.add_task(task_y)).number();

        let mut dash = DashboardTool::default();
        assert!(dash.select_task(&ctx, Some(id_x)));
        dash.set_active_tab(Tab::Events);
        dash.set_selected_site(Some("https://alpha.test".into()));
        dash.set_event_filter([true, true, false, false]);
        dash.set_table_search(Tab::Events, "failure");
        dash.sync(&ctx, 100);
        assert_eq!(dash.visible_rows(Tab::Events).len(), 1);

        assert!(dash.select_task(&ctx, Some(id_y)));
        dash.sync(&ctx, 110);
        assert_eq!(dash.selected_site(), None);
        assert_eq!(dash.event_filter(), [true; 4]);
        assert_eq!(dash.visible_rows(Tab::Events).len(), 1);
        assert!(dash.visible_rows(Tab::Events)[0].1[3].contains("beta.test healthy"));
        dash.set_table_search(Tab::Events, "healthy");
        let snapshot = dash.save_state();
        let mut dash = DashboardTool::default();
        dash.restore_state(&snapshot, &ctx);
        dash.sync(&ctx, 115);
        assert_eq!(dash.selected_task_number(), Some(id_y));
        assert_eq!(dash.table(Tab::Events).search, "healthy");

        assert!(dash.select_task(&ctx, Some(id_x)));
        dash.sync(&ctx, 120);
        assert_eq!(dash.selected_site(), Some("https://alpha.test"));
        assert_eq!(dash.event_filter(), [true, true, false, false]);
        assert_eq!(dash.visible_rows(Tab::Events).len(), 1);
        assert!(dash.visible_rows(Tab::Events)[0].1[3].contains("alpha.test failure"));
    }
}
