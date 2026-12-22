//! Dashboard state, local scope checks and saved task history from ScanTask.
//! The owning context provides synchronization for a shared task.
use super::{issue::Severity, rule_progress::RuleProgress, site_progress::SiteProgress};
use crate::engine::scan_auth::redact_secrets;
use fancy_regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const LOG_LIMIT: usize = 500;
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}
pub fn reset_counter() {
    SEQUENCE.store(0, Ordering::Relaxed);
}
pub fn set_counter(last: u64) {
    // Legacy task numbers are signed 32-bit values. Never let an imported
    // outlier exhaust the wider in-memory counter.
    SEQUENCE.fetch_max(last.min(i64::MAX as u64), Ordering::Relaxed);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Type {
    LivePassive,
    LiveActive,
    Audit,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    Running,
    Paused,
    Finished,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveTaskSpec {
    pub title: String,
    pub passive_crawl: bool,
    pub configuration: String,
    pub scope: String,
    pub proxy: bool,
    pub repeater: bool,
    pub intruder: bool,
    pub dedupe: bool,
    pub pool_name: String,
}

impl Default for LiveTaskSpec {
    fn default() -> Self {
        Self {
            title: "Live audit".into(),
            passive_crawl: false,
            configuration: "Audit checks - passive".into(),
            scope: "Everything".into(),
            proxy: true,
            repeater: false,
            intruder: false,
            dedupe: true,
            pool_name: "Default resource pool".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionHealth {
    #[default]
    Unconfigured,
    Active,
    Expired,
    Unknown,
}

impl SessionHealth {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unconfigured => "No login configured",
            Self::Active => "Signed in",
            Self::Expired => "Session expired",
            Self::Unknown => "Unknown",
        }
    }
}

/// Per-task identity and session-check state stored apart from reusable profiles
/// and stripped of passwords, scripts, and raw header secrets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TaskSession {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub header_names: Vec<String>,
    pub status: SessionHealth,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

impl TaskSession {
    pub fn assign_profile(
        &mut self,
        profile_label: &str,
        owner: Option<&str>,
        header_names: &[String],
    ) {
        let label = profile_label.trim();
        self.profile_label = (!label.is_empty()).then(|| redact_secrets(label, &[]));
        self.owner = owner
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| redact_secrets(s, &[]));
        self.header_names = header_names
            .iter()
            .map(|name| name.trim())
            .filter(|name| valid_header_name(name))
            .map(str::to_owned)
            .collect();
        // A verdict belongs to the previous assignment, even for a reused label.
        self.checked_at = None;
        self.detail.clear();
        self.status = if self.profile_label.is_some() || self.owner.is_some() {
            SessionHealth::Unknown
        } else {
            SessionHealth::Unconfigured
        };
    }

    pub fn apply_outcome(
        &mut self,
        outcome: &crate::engine::scan_auth::SessionCheckOutcome,
        secrets: &[&str],
    ) {
        self.status = match outcome.state {
            crate::engine::scan_auth::State::In => SessionHealth::Active,
            crate::engine::scan_auth::State::Out => SessionHealth::Expired,
            crate::engine::scan_auth::State::Unknown => SessionHealth::Unknown,
        };
        let checked = outcome.checked_at.trim();
        self.checked_at = (!checked.is_empty())
            .then(|| crate::engine::scan_auth::redact_secrets(checked, secrets));
        self.detail = crate::engine::scan_auth::redact_secrets(&outcome.explanation, secrets);
    }

    pub fn is_configured(&self) -> bool {
        self.profile_label.is_some()
            || self.owner.is_some()
            || self.status != SessionHealth::Unconfigured
    }

    pub fn owner_display(&self) -> String {
        match (self.profile_label.as_deref(), self.owner.as_deref()) {
            (Some(label), Some(owner)) => format!("{label} ({owner})"),
            (Some(label), None) => label.to_owned(),
            (None, Some(owner)) => owner.to_owned(),
            (None, None) => "No login configured".to_owned(),
        }
    }

    pub fn checked_local(&self) -> Option<String> {
        let raw = self.checked_at.as_deref()?;
        Some(super::log_entry::local_instant(raw).map_or_else(
            || raw.to_owned(),
            |t| t.format("%Y-%m-%d %H:%M:%S %:z").to_string(),
        ))
    }

    pub fn summary_line(&self) -> String {
        if !self.is_configured() {
            return "No login configured".to_owned();
        }
        let mut parts = vec![self.owner_display(), self.status.label().to_owned()];
        if let Some(at) = self.checked_local() {
            parts.push(format!("Checked {at}"));
        }
        parts.join(" · ")
    }
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn read_session<'de, D: Deserializer<'de>>(de: D) -> Result<TaskSession, D::Error> {
    let mut session = TaskSession::deserialize(de)?;
    session.header_names.retain(|name| valid_header_name(name));
    for value in [
        &mut session.profile_label,
        &mut session.owner,
        &mut session.checked_at,
    ]
    .into_iter()
    .flatten()
    {
        *value = redact_secrets(value, &[]);
    }
    session.detail = redact_secrets(&session.detail, &[]);
    Ok(session)
}

fn read_task_logs<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<Event>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stored {
        Timed(Event),
        Legacy(String),
    }
    let mut logs = Vec::<Stored>::deserialize(de)?;
    let start = logs.len().saturating_sub(LOG_LIMIT);
    Ok(logs
        .drain(start..)
        .map(|row| {
            let mut event = match row {
                Stored::Timed(event) => event,
                Stored::Legacy(line) => Event { at: 0, line },
            };
            event.line = redact_secrets(&event.line, &[]);
            event
        })
        .collect())
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedDashboardView {
    pub selected_task: Option<u64>,
    pub page: usize,
    pub filters: BTreeMap<u64, SavedTaskFilters>,
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedTaskFilters {
    pub site: Option<String>,
    pub searches: BTreeMap<usize, String>,
    pub errors_only: bool,
}

/// Persistent and UI-shared task entry keyed by its monotonic `ScanTask` ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DashboardTask {
    pub id: u64,
    pub kind: Type,
    pub title: String,
    pub configuration: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pool_name: String,
    pub paused: bool,
    pub finished: bool,
    pub passive_review: bool,
    pub live_spec: Option<LiveTaskSpec>,
    pub requests: u64,
    pub locations: u64,
    pub issues_found: usize,
    pub progress_percent: u8,
    pub detail: String,
    pub error: Option<String>,
    #[serde(default, deserialize_with = "read_task_logs")]
    pub logs: Vec<Event>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub config_properties: crate::engine::scan_config::Properties,
    #[serde(default, deserialize_with = "read_session")]
    pub session: TaskSession,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sites_saved: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rules_saved: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub skip_asked_sites: BTreeSet<String>,
}

impl Default for DashboardTask {
    fn default() -> Self {
        Self {
            id: 1,
            kind: Type::LivePassive,
            title: "Review captured traffic".into(),
            configuration: "Passive review of saved HTTP traffic".into(),
            scope: "Local archives".into(),
            pool_name: String::new(),
            paused: false,
            finished: false,
            passive_review: true,
            live_spec: None,
            requests: 0,
            locations: 0,
            issues_found: 0,
            progress_percent: 0,
            detail: String::new(),
            error: None,
            logs: Vec::new(),
            config_properties: Default::default(),
            session: TaskSession::default(),
            sites_saved: String::new(),
            rules_saved: String::new(),
            skip_asked_sites: BTreeSet::new(),
        }
    }
}

impl DashboardTask {
    pub fn state(&self) -> State {
        if self.finished {
            State::Finished
        } else if self.paused {
            State::Paused
        } else {
            State::Running
        }
    }

    pub fn is_live(&self) -> bool {
        matches!(self.kind, Type::LivePassive | Type::LiveActive)
    }

    pub fn effective_pool_name(&self) -> &str {
        if !self.pool_name.trim().is_empty() {
            self.pool_name.trim()
        } else if let Some(spec) = &self.live_spec
            && !spec.pool_name.trim().is_empty()
        {
            spec.pool_name.trim()
        } else {
            super::resource_pool::DEFAULT_NAME
        }
    }

    pub fn push_log(&mut self, line: impl Into<String>) {
        if self.logs.len() >= LOG_LIMIT {
            self.logs.remove(0);
        }
        self.logs.push(Event {
            at: now_ms(),
            line: redact_secrets(&line.into(), &[]),
        });
    }

    /// Keep the scanner's transaction ID inside a project-local task namespace.
    /// A restarted scanner may reuse its sequence numbers.
    pub fn attribute_entry(&self, entry: &mut super::Entry, sequence: u64) {
        let id = entry
            .transaction_id
            .take()
            .filter(|id| !id.is_empty())
            .map_or_else(|| format!("row:{sequence}"), |id| format!("tx:{id}"));
        entry.transaction_id = Some(format!("dashboard:{}:{id}", self.id));
    }

    pub fn matches_entry(&self, entry: &super::Entry, origin: Option<&str>) -> bool {
        let owner = entry
            .transaction_id
            .as_deref()
            .and_then(|id| id.strip_prefix("dashboard:"))
            .and_then(|id| id.split_once(':'))
            .and_then(|(id, _)| id.parse::<u64>().ok());
        owner.map_or(self.passive_review, |id| id == self.id)
            && origin.is_none_or(|site| super::rule_progress::site(entry.url.as_str()) == site)
    }

    pub fn matches_issue(&self, issue: &crate::reports::Issue, origin: Option<&str>) -> bool {
        let mut owners = std::iter::once(&issue.source)
            .chain(&issue.found_by)
            .filter_map(|source| source.strip_prefix("Scan ")?.parse::<u64>().ok())
            .peekable();
        let assigned = if owners.peek().is_some() {
            owners.any(|id| id == self.id)
        } else {
            self.passive_review
        };
        assigned
            && origin.is_none_or(|origin| {
                if issue.host.contains("://") {
                    return super::rule_progress::site(&issue.host) == origin;
                }
                let Some((scheme, authority)) = origin.split_once("://") else {
                    return issue.host.eq_ignore_ascii_case(origin);
                };
                let default_port = if scheme == "https" { ":443" } else { ":80" };
                issue.host.eq_ignore_ascii_case(authority)
                    || authority
                        .strip_suffix(default_port)
                        .is_some_and(|host| issue.host.eq_ignore_ascii_case(host))
            })
    }

    pub fn site_logs<'a>(&'a self, origin: Option<&'a str>) -> impl Iterator<Item = &'a String> {
        self.site_events(origin).map(|event| &event.line)
    }

    pub fn site_events<'a>(&'a self, origin: Option<&'a str>) -> impl Iterator<Item = &'a Event> {
        self.logs.iter().rev().filter(move |event| {
            origin.is_none_or(|site| super::rule_progress::event_matches_site(&event.line, site))
        })
    }

    pub fn site_progress(&self) -> SiteProgress {
        let mut progress = SiteProgress::default();
        if self.sites_saved.is_empty() {
            return progress;
        }
        if self.finished {
            progress.load(&self.sites_saved);
        } else {
            parse_sites_live(&self.sites_saved, &mut progress);
            for site in &self.skip_asked_sites {
                progress.skip(site);
            }
        }
        progress
    }

    pub fn with_site_progress<R>(&mut self, f: impl FnOnce(&mut SiteProgress) -> R) -> R {
        let mut progress = SiteProgress::default();
        if !self.sites_saved.is_empty() {
            parse_sites_live(&self.sites_saved, &mut progress);
            for site in &self.skip_asked_sites {
                progress.skip(site);
            }
        }
        let out = f(&mut progress);
        self.skip_asked_sites = progress
            .all()
            .iter()
            .filter(|s| s.skip_asked)
            .map(|s| s.site.clone())
            .collect();
        self.sites_saved = progress.save();
        out
    }

    pub fn rule_progress(&self) -> RuleProgress {
        let mut progress = RuleProgress::default();
        if !self.rules_saved.is_empty() {
            progress.load(&self.rules_saved);
        }
        progress
    }

    pub fn with_rule_progress<R>(&mut self, f: impl FnOnce(&mut RuleProgress) -> R) -> R {
        let mut progress = self.rule_progress();
        let out = f(&mut progress);
        self.rules_saved = progress.save();
        out
    }
}

fn parse_sites_live(saved: &str, progress: &mut SiteProgress) {
    for line in saved.lines() {
        let mut fields = line.split('\t');
        let (Some(site), Some(start), Some(status), Some(count)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        progress.add(site, Some(start));
        let parsed_status = match status {
            "WAITING" => crate::core::site_progress::Status::Waiting,
            "CRAWLING" => crate::core::site_progress::Status::Crawling,
            "QUEUED" => crate::core::site_progress::Status::Queued,
            "CRAWLED" => crate::core::site_progress::Status::Crawled,
            "AUDITING" => crate::core::site_progress::Status::Auditing,
            "FINISHED" => crate::core::site_progress::Status::Finished,
            "FAILED" => crate::core::site_progress::Status::Failed,
            "SKIPPED" => crate::core::site_progress::Status::Skipped,
            _ => crate::core::site_progress::Status::Stopped,
        };
        progress.set(site, parsed_status, Some(fields.next().unwrap_or_default()));
        if let Ok(locs) = count.parse::<u32>() {
            progress.set_locations(site, locs);
        }
    }
}
impl State {
    pub fn label(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Paused => "Paused",
            Self::Finished => "Finished",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub at: i64,
    pub line: String,
}

impl Event {
    /// Old projects have no clock for text-only entries.
    pub fn local_label(&self) -> String {
        if self.at <= 0 {
            return String::new();
        }
        chrono::DateTime::from_timestamp_millis(self.at)
            .map(|t| {
                t.with_timezone(&chrono::Local)
                    .format("%Y-%m-%d %H:%M:%S%.3f %:z")
                    .to_string()
            })
            .unwrap_or_default()
    }
}

fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Value-only project representation. Older projects may lack timings or per-site details.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub number: u64,
    #[serde(rename = "type")]
    pub kind: Type,
    pub title: String,
    pub configuration: String,
    #[serde(default, deserialize_with = "nullable")]
    pub scope: String,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
    pub requests: u64,
    pub items_total: u64,
    pub items_done: u64,
    #[serde(default)]
    pub discovered_locations: u64,
    #[serde(default)]
    pub audit_items_total: u64,
    pub started_at: i64,
    pub last_shot: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "nullable")]
    pub log: Vec<String>,
    #[serde(default, deserialize_with = "nullable")]
    pub log_at: Vec<i64>,
    #[serde(default, deserialize_with = "nullable")]
    pub rules: String,
    #[serde(default, deserialize_with = "nullable")]
    pub sites: String,
}

#[derive(Default, Clone, Copy, Debug)]
pub struct Counts {
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
}
impl Counts {
    pub fn count_issue(&mut self, severity: Severity) {
        let counter = match severity {
            Severity::High => &mut self.high,
            Severity::Medium => &mut self.medium,
            Severity::Low => &mut self.low,
            Severity::Information => &mut self.info,
        };
        *counter = counter.saturating_add(1);
    }
}

#[derive(Default)]
struct Limits {
    allowed: Vec<Regex>,
    barred: Vec<Regex>,
    invalid: bool,
}
fn compile(pattern: &str) -> Result<Regex, fancy_regex::Error> {
    // Translate literal spans emitted by legacy Pattern.quote. Full-match
    // anchors apply to the whole alternation, including unanchored branches.
    let mut translated = String::new();
    let mut rest = pattern;
    while let Some((head, quoted)) = rest.split_once(r"\Q") {
        translated.push_str(head);
        let (literal, tail) = quoted.split_once(r"\E").unwrap_or((quoted, ""));
        translated.push_str(&regex::escape(literal));
        rest = tail;
    }
    translated.push_str(rest);
    Regex::new(&format!(r"\A(?:{translated})\z"))
}
impl Limits {
    fn add(&mut self, source: &str, allow: bool) -> bool {
        match compile(source) {
            Ok(re) => {
                if allow {
                    self.allowed.push(re)
                } else {
                    self.barred.push(re)
                }
                true
            }
            Err(_) => {
                self.invalid = true;
                false
            }
        }
    }
    fn refuses(&self, url: &str) -> bool {
        if !url.get(..4).is_some_and(|s| s.eq_ignore_ascii_case("http")) {
            return false;
        }
        if self.invalid {
            return true;
        }
        if self.allowed.is_empty() {
            return false;
        }
        let whole = url.split_once('#').map_or(url, |(s, _)| s);
        let bare = whole.split_once('?').map_or(whole, |(s, _)| s);
        let matches = |rule: &Regex| -> Result<bool, fancy_regex::Error> {
            Ok(rule.is_match(bare)? || (bare != whole && rule.is_match(whole)?))
        };
        !self.allowed.iter().any(|r| matches(r).unwrap_or(false))
            || self.barred.iter().any(|r| matches(r).unwrap_or(true))
    }
}

pub struct ScanTask {
    number: u64,
    pub kind: Type,
    pub title: String,
    pub configuration: String,
    pub scope: String,
    pub state: State,
    pub counts: Counts,
    pub requests: u64,
    pub items_total: u64,
    pub items_done: u64,
    pub discovered_locations: u64,
    pub audit_items_total: u64,
    pub started_at: i64,
    pub last_shot: Option<Vec<u8>>,
    pub rules: RuleProgress,
    pub sites: SiteProgress,
    events: VecDeque<Event>,
    cancelled: bool,
    pub note: String,
    pub caution: String,
    pub caution_detail: String,
    pub session: String,
    pub session_headers: BTreeSet<String>,
    pub session_state: TaskSession,
    pub waiting: String,
    limits: Limits,
}

impl ScanTask {
    pub fn new(kind: Type, title: impl Into<String>, configuration: impl Into<String>) -> Self {
        let number = SEQUENCE.fetch_add(1, Ordering::Relaxed) + 1;
        Self::with_number(number, kind, title.into(), configuration.into())
    }
    fn with_number(number: u64, kind: Type, title: String, configuration: String) -> Self {
        Self {
            number,
            kind,
            title,
            configuration,
            scope: String::new(),
            state: State::Running,
            counts: Counts::default(),
            requests: 0,
            items_total: 0,
            items_done: 0,
            discovered_locations: 0,
            audit_items_total: 0,
            started_at: now_ms(),
            last_shot: None,
            rules: RuleProgress::default(),
            sites: SiteProgress::default(),
            events: VecDeque::new(),
            cancelled: false,
            note: String::new(),
            caution: String::new(),
            caution_detail: String::new(),
            session: String::new(),
            session_headers: BTreeSet::new(),
            session_state: TaskSession::default(),
            waiting: String::new(),
            limits: Limits::default(),
        }
    }
    pub fn number(&self) -> u64 {
        self.number
    }
    pub fn cancelled(&self) -> bool {
        self.cancelled
    }
    pub fn cancel(&mut self) {
        self.cancelled = true;
    }
    pub fn set_caution(&mut self, short: &str, detail: &str) {
        short.clone_into(&mut self.caution);
        detail.clone_into(&mut self.caution_detail);
    }
    pub fn add_requests(&mut self, count: u64) {
        self.requests = self.requests.saturating_add(count);
    }
    pub fn progress(&self) -> f64 {
        match self.kind {
            Type::LivePassive | Type::LiveActive => -1.,
            Type::Audit if self.items_total == 0 => 0.,
            Type::Audit => (self.items_done as f64 / self.items_total as f64).min(1.),
        }
    }
    pub fn log(&mut self, line: impl Into<String>) {
        self.push_event(Event {
            at: now_ms(),
            line: line.into(),
        });
    }
    fn push_event(&mut self, mut event: Event) {
        event.line = redact_secrets(&event.line, &[]);
        if self.events.len() == LOG_LIMIT {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }
    pub fn events(&self) -> impl ExactSizeIterator<Item = &Event> {
        self.events.iter()
    }
    pub fn log_lines(&self) -> Vec<String> {
        self.events.iter().map(|e| e.line.clone()).collect()
    }
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            number: self.number,
            kind: self.kind,
            title: self.title.clone(),
            configuration: self.configuration.clone(),
            scope: self.scope.clone(),
            high: self.counts.high,
            medium: self.counts.medium,
            low: self.counts.low,
            info: self.counts.info,
            requests: self.requests,
            items_total: self.items_total,
            items_done: self.items_done,
            discovered_locations: self.discovered_locations,
            audit_items_total: self.audit_items_total,
            started_at: self.started_at,
            last_shot: self.last_shot.clone(),
            log: self.log_lines(),
            log_at: self.events.iter().map(|e| e.at).collect(),
            rules: self.rules.save(),
            sites: self.sites.save(),
        }
    }
    pub fn from_snapshot(s: Snapshot) -> Self {
        let mut task = Self::with_number(s.number, s.kind, s.title, s.configuration);
        task.scope = s.scope;
        task.state = State::Finished;
        task.counts = Counts {
            high: s.high,
            medium: s.medium,
            low: s.low,
            info: s.info,
        };
        task.requests = s.requests;
        task.items_total = s.items_total;
        task.items_done = s.items_done;
        task.discovered_locations = s.discovered_locations;
        task.audit_items_total = s.audit_items_total;
        task.started_at = s.started_at;
        task.last_shot = s.last_shot;
        let timed = s.log_at.len() == s.log.len();
        for (i, line) in s.log.into_iter().enumerate() {
            task.push_event(Event {
                at: if timed { s.log_at[i] } else { s.started_at },
                line,
            });
        }
        task.sites.load(&s.sites);
        task.rules.load(&s.rules);
        set_counter(task.number);
        task
    }
    /// An unsupported scope expression is reported and leaves HTTP URLs denied.
    pub fn set_reach(&mut self, include: &[String], exclude: &[String]) -> bool {
        let mut limits = Limits::default();
        for pattern in include {
            limits.add(pattern, true);
        }
        for pattern in exclude {
            limits.add(pattern, false);
        }
        self.limits = limits;
        !self.limits.invalid
    }
    pub fn bar(&mut self, pattern: &str) -> bool {
        self.limits.add(pattern, false)
    }
    pub fn refuses(&self, url: &str) -> bool {
        self.limits.refuses(url)
    }
}

#[cfg(test)]
mod session_regressions {
    use super::*;

    #[test]
    fn replacing_a_profile_resets_the_entire_verdict() {
        let mut session = TaskSession::default();
        session.assign_profile("First", None, &[]);
        let outcome = crate::engine::scan_auth::evaluate_simulated_check(
            "Welcome",
            200,
            "Welcome",
            "before",
            &[],
        );
        session.apply_outcome(&outcome, &[]);
        assert_eq!(session.status, SessionHealth::Active);
        session.assign_profile(
            "",
            Some("Second"),
            &["Cookie: CANARY".into(), "X-User".into()],
        );
        assert!(session.is_configured());
        assert_eq!(session.status, SessionHealth::Unknown);
        assert_eq!(session.checked_at, None);
        assert!(session.detail.is_empty());
        assert_eq!(session.header_names, ["X-User"]);
        assert!(!serde_json::to_string(&session).unwrap().contains("CANARY"));
    }

    #[test]
    fn dashboard_local_time_respects_the_offset_at_the_event_instant() {
        let event = Event {
            at: 1_700_000_000_123,
            line: String::new(),
        };
        let expected = chrono::DateTime::parse_from_rfc3339("2023-11-14T22:13:20.123Z")
            .unwrap()
            .with_timezone(&chrono::Local);
        assert_eq!(
            event.local_label(),
            expected.format("%Y-%m-%d %H:%M:%S%.3f %:z").to_string()
        );
        let session = TaskSession {
            checked_at: Some("2023-11-14 22:13:20 UTC".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            session.checked_local().unwrap(),
            expected.format("%Y-%m-%d %H:%M:%S %:z").to_string()
        );
        println!("Local event time: {}", event.local_label());
    }

    #[test]
    fn task_history_is_redacted_on_input_and_on_restoring_older_data() {
        let mut task: DashboardTask = serde_json::from_str(
            r#"{
            "logs":["info: Cookie: id=CANARY"],
            "session":{"owner":"token=CANARY","header_names":["Cookie: CANARY"],
                       "detail":"Bearer CANARY","checked_at":"secret=CANARY"}
        }"#,
        )
        .unwrap();
        task.push_log("Authorization: Basic CANARY");
        assert_eq!(task.logs.len(), 2);
        assert!(task.logs[0].local_label().is_empty());
        let stamp = task.logs[1].local_label();
        let parsed = chrono::DateTime::parse_from_str(&stamp, "%Y-%m-%d %H:%M:%S%.3f %:z").unwrap();
        assert_eq!(parsed.timestamp_millis(), task.logs[1].at);
        assert_eq!(
            parsed.offset(),
            parsed.with_timezone(&chrono::Local).offset()
        );
        let reopened: DashboardTask =
            serde_json::from_value(serde_json::to_value(&task).unwrap()).unwrap();
        assert_eq!(reopened.logs, task.logs);
        assert!(!serde_json::to_string(&task).unwrap().contains("CANARY"));
    }
}
