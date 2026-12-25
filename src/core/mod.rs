pub mod alert;
pub mod body_encoding;
pub mod bytes;
pub mod classifications;
pub mod debug;
pub mod freeze_watch;
pub mod header_visibility;
pub mod history_filter;
pub mod http2_client;
pub mod http_client;
pub mod http_message;
pub mod http_mode;
pub mod http_service;
pub(crate) mod http_text;
pub mod issue;
pub mod log_entry;
pub mod manual_issue;
pub mod memory_use;
pub mod message_inspector;
pub mod message_store;
pub mod network_config;
pub mod param;
pub mod platform_auth;
pub mod private_files;
pub mod project_crypto;
pub mod project_object_filter;
pub mod project_options;
pub mod project_store;
pub mod streaming_store;
pub mod request_writer;
pub mod resource_pool;
pub mod rest_api;
pub mod rule_progress;
mod rust_capture;
pub mod scan_task;
pub mod scope;
pub mod scope_rules;
pub mod session_hook;
pub mod settings;
pub mod site_progress;
pub mod start_gate;
pub mod stored_scope;
pub mod suite_context;
pub mod task_schedule;
pub mod tool_module;
pub mod traffic_log;
pub mod upstream_proxy;
pub mod upstream_proxy_manager;
pub mod urls;
pub mod web_socket_message;
pub mod web_socket_store;
mod workspace;
pub(crate) mod xml;
pub use workspace::{EntryUpsert, read_local, save_local};

/// Internal O(1) index mapping cross-tool `transaction_id` values to entry indices.
#[derive(Clone, Default)]
pub struct TransactionIndex {
    pub(crate) map: std::collections::HashMap<String, usize>,
    pub(crate) scanned: usize,
}
pub(crate) use workspace::{save_local_with, write_local};

use crate::{Issue, audit::HeaderAudit, collaborator::Interaction};
use serde::{Deserialize, Serialize};
use url::Url;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftGroup {
    /// Stable 1-based group id. Zero denotes a legacy group without an id.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub id: usize,
    pub name: String,
    pub color: usize,
    #[serde(default)]
    pub collapsed: bool,
    #[serde(default, skip_serializing_if = "is_default_send_mode")]
    pub send_mode: crate::repeater::settings::SendMode,
}

fn is_default_send_mode(mode: &crate::repeater::settings::SendMode) -> bool {
    *mode == crate::repeater::settings::SendMode::Current
}

fn is_default_http_mode(mode: &crate::core::http_mode::HttpMode) -> bool {
    *mode == crate::core::http_mode::HttpMode::Http1
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DraftInfo {
    /// Stable tab number. Zero denotes a legacy draft without a number.
    pub number: usize,
    pub name: String,
    pub source: Option<usize>,
    #[serde(skip_serializing_if = "bytes::PayloadEncoding::is_utf8")]
    pub request_encoding: bytes::PayloadEncoding,
    pub group: Option<DraftGroup>,
    pub websocket: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_url: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub socket_headers: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub socket_subprotocols: String,
    /// Recorded ID for display. It may be a history row number or come from another run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_connection_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_frame: Option<crate::websocket::RecordedFrame>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_display: Option<crate::websocket::DraftDisplay>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_origin: Option<String>,
    #[serde(default, skip_serializing_if = "is_default_http_mode")]
    pub http_mode: crate::core::http_mode::HttpMode,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub override_sni: bool,
    #[serde(
        default,
        skip_serializing_if = "crate::repeater::settings::RepeaterTabOverrides::is_empty"
    )]
    pub overrides: crate::repeater::settings::RepeaterTabOverrides,
    pub encode_typing: bool,
}

/// A saved Proxy column. Source is data, never a project-supplied executable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryColumn {
    pub name: String,
    pub source: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectProfile {
    #[default]
    Standard,
    BugBounty,
    Pentester,
    SecurityEngineer,
}

impl ProjectProfile {
    pub const ALL: [Self; 4] = [
        Self::Standard,
        Self::BugBounty,
        Self::Pentester,
        Self::SecurityEngineer,
    ];

    pub fn is_default(&self) -> bool {
        *self == Self::Standard
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::BugBounty => "Bug Bounty",
            Self::Pentester => "Pentester",
            Self::SecurityEngineer => "Security Engineer",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Standard => "Blank workspace with default proxy and tool settings.",
            Self::BugBounty => "Pre-seeded Organizer folders (Recon, JS & Assets, Candidates, Submitted) for bounty hunting.",
            Self::Pentester => "Pre-seeded Organizer folders (Auth, IDOR, Business Logic, Confirmed, Evidence) for engagements.",
            Self::SecurityEngineer => "Pre-seeded Organizer folders (Regression, API Security, Release Review, Fixed) for AppSec reviews.",
        }
    }

    pub fn default_collections(self) -> &'static [&'static str] {
        match self {
            Self::Standard => &[],
            Self::BugBounty => &["Recon", "JS & Assets", "Candidates", "Submitted"],
            Self::Pentester => &["Auth", "IDOR", "Business Logic", "Confirmed", "Evidence"],
            Self::SecurityEngineer => &["Regression", "API Security", "Release Review", "Fixed"],
        }
    }

    pub fn apply_defaults(self, project: &mut Project) {
        project.profile = self;
        for &name in self.default_collections() {
            if !project
                .organizer_collections
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(name))
            {
                project.organizer_collections.push(name.to_owned());
            }
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Project {
    #[serde(default, skip_serializing_if = "ProjectProfile::is_default")]
    pub profile: ProjectProfile,
    pub entries: Vec<Entry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history_columns: Vec<HistoryColumn>,
    #[serde(default)]
    pub proxy_history: history_filter::ProxyHistory,
    #[serde(default)]
    pub proxy_logging: history_filter::ProxyLogging,
    #[serde(default)]
    pub proxy_http: crate::proxy::local_listener::HttpOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_interception: Option<crate::proxy::proxy_rule::InterceptionSettings>,
    #[serde(default)]
    pub websocket_history: history_filter::WebSocketHistory,
    #[serde(default)]
    pub websocket_filter_off: bool,
    #[serde(default)]
    pub match_rules: crate::proxy::match_replace_rule::MatchRules,
    #[serde(default)]
    pub response_modifiers: crate::proxy::local_listener::ResponseModifiers,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_passthrough: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_passthrough_auto_add: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_proxies: Vec<crate::core::upstream_proxy::UpstreamProxy>,
    #[serde(default, skip_serializing_if = "network_config::ProjectDns::is_empty")]
    pub dns: network_config::ProjectDns,
    /// User-created folders are also kept when empty. Older projects only
    /// contain collection names on individual annotations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub organizer_collections: Vec<String>,
    /// Independent Organizer snapshots are not captured history entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub organizer_copies: Vec<Entry>,
    /// Indexed by exchange, then frame. Kept separate from HAR payloads.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub frame_reviews: crate::websocket::Reviews,
    #[serde(default, skip_serializing_if = "scope::Scope::is_empty")]
    pub scope: scope::Scope,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scope_advanced: bool,
    #[serde(default)]
    pub issues: Vec<Issue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_audit: Option<HeaderAudit>,
    #[serde(default)]
    pub drafts: Vec<String>,
    /// Optional parallel metadata keeps older projects with plain draft strings readable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub draft_info: Vec<DraftInfo>,
    /// Keep numbering monotonic even after the newest tab is closed.
    #[serde(default)]
    pub draft_counter: usize,
    /// Project-wide Repeater defaults (connections, message modification, redirects, streaming).
    #[serde(
        default,
        skip_serializing_if = "crate::repeater::settings::RepeaterSettings::is_default"
    )]
    pub repeater_settings: crate::repeater::settings::RepeaterSettings,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub comparer_items: Vec<crate::comparer::Item>,
    /// Selected left/right Comparer item IDs (stable across reordering and deletions).
    #[serde(default, skip_serializing_if = "is_none_pair")]
    pub comparer_selected: [Option<usize>; 2],
    /// Monotonic Comparer item ID counter preserved across deletions and restarts.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub comparer_counter: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub decoder_input: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub decoder_hex: bool,
    #[serde(
        default,
        skip_serializing_if = "crate::decoder::decoder_tool::DecoderTool::is_empty"
    )]
    pub decoder_chain: crate::decoder::decoder_tool::DecoderTool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interactions: Vec<Interaction>,
    /// The resource pools attacks and tasks run in, newest last.
    #[serde(default = "default_resource_pools")]
    pub resource_pools: Vec<crate::core::resource_pool::ResourcePool>,
    /// Scheduled task automation rows (`Time`, `Repeat`, `Task`, `Enabled`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub task_schedules: Vec<crate::core::task_schedule::Entry>,
    /// Every Intruder attack tab, its numbered title included.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intruder_tabs: Vec<crate::intruder::AttackTab>,
    /// Keep Intruder tab numbering above any restored numeric title.
    #[serde(default)]
    pub intruder_counter: usize,
    /// Open and retained Intruder attack results saved with the project.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intruder_results: Vec<crate::intruder::attack_file::SavedAttack>,
    /// Dashboard tasks persisted with this project, each keyed by its monotonic ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tasks: Vec<crate::core::scan_task::DashboardTask>,
    /// Restored only when opening a saved workspace, never from an imported capture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dashboard_view: Option<scan_task::SavedDashboardView>,
    /// Keep Dashboard task numbering monotonic across additions and deletions.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub task_counter: u64,
    /// Per-extension JSON state saved inside this project (keyed by extension id).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub extension_state: std::collections::BTreeMap<String, serde_json::Value>,
    /// In-memory lookup from cross-tool `transaction_id` to entry index (never serialized).
    #[serde(skip)]
    pub entry_tx_index: TransactionIndex,
}

impl Project {
    pub fn with_profile(profile: ProjectProfile) -> Self {
        let mut project = Self::default();
        profile.apply_defaults(&mut project);
        project
    }

    // Opening a legacy project alone must not change its saved metadata.
    pub fn ensure_draft_numbers(&mut self) {
        let p = self;
        if p.draft_counter != 0 && p.draft_info.len() == p.drafts.len() {
            return;
        }
        p.draft_info.resize_with(p.drafts.len(), DraftInfo::default);
        for info in &p.draft_info {
            p.draft_counter = p.draft_counter.max(info.number);
        }
        for info in &mut p.draft_info {
            if info.number == 0 {
                p.draft_counter = p.draft_counter.saturating_add(1);
                info.number = p.draft_counter;
            }
        }
    }

    pub fn push_draft(&mut self, text: String, mut info: DraftInfo) {
        self.ensure_draft_numbers();
        if info.number == 0 {
            self.draft_counter = self.draft_counter.saturating_add(1);
            info.number = self.draft_counter;
        }
        self.draft_info.push(info);
        self.drafts.push(text);
    }
}

fn default_resource_pools() -> Vec<crate::core::resource_pool::ResourcePool> {
    vec![crate::core::resource_pool::ResourcePool::default_pool()]
}

fn is_none_pair(pair: &[Option<usize>; 2]) -> bool {
    pair[0].is_none() && pair[1].is_none()
}

fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Highlight {
    Red,
    Orange,
    Yellow,
    Green,
    Cyan,
    Blue,
    Pink,
    Magenta,
    Grey,
}

fn default_http_encoding(encodings: &[bytes::PayloadEncoding; 2]) -> bool {
    encodings.iter().all(bytes::PayloadEncoding::is_utf8)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    /// Cross-tool transaction identifier used to merge updates without duplicating rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
    /// Originating tool label for Logger display (e.g., "Proxy", "Repeater", "Intruder").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Request followed by response. Legacy project strings were stored as UTF-8.
    #[serde(default, skip_serializing_if = "default_http_encoding")]
    pub http_encoding: [bytes::PayloadEncoding; 2],
    /// Older projects only recorded the encoding of the displayed exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_http_encoding: Option<[bytes::PayloadEncoding; 2]>,
    /// HTTP bytes written to the client when the stored message is a summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_ip: Option<std::net::IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listener_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited: Option<bool>,
    pub time: String,
    pub duration_ms: Option<f64>,
    pub method: String,
    pub url: Url,
    pub status: u16,
    pub request: String,
    pub response: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_response: Option<String>,
    pub annotation: Option<Annotation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlight: Option<Highlight>,
    #[serde(default)]
    pub frames: Vec<WebSocketFrame>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct WebSocketFrame {
    #[serde(
        rename = "_openSuitePayloadEncoding",
        default,
        skip_serializing_if = "crate::websocket::PayloadEncoding::is_utf8"
    )]
    pub encoding: crate::websocket::PayloadEncoding,
    /// Measured wire payload size when a local listener archives metadata only.
    #[serde(
        rename = "_openSuitePayloadBytes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub payload_bytes: Option<u64>,
    #[serde(
        rename = "_openSuiteEdited",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub edited: Option<bool>,
    #[serde(
        rename = "_openSuiteListenerPort",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub listener_port: Option<u16>,
    #[serde(
        rename = "_openSuiteConnectionId",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub connection_id: Option<u64>,
    #[serde(rename = "type")]
    pub direction: String,
    pub opcode: u8,
    pub time: Option<f64>,
    pub data: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub enum Review {
    #[default]
    New,
    #[serde(rename = "In progress")]
    InProgress,
    Postponed,
    Done,
    Ignored,
}

impl Review {
    pub const fn label(self) -> &'static str {
        match self {
            Self::New => "New",
            Self::InProgress => "In progress",
            Self::Postponed => "Postponed",
            Self::Done => "Done",
            Self::Ignored => "Ignored",
        }
    }

    pub fn from_label(label: &str) -> Self {
        let s = label.trim();
        if s.eq_ignore_ascii_case("In progress") {
            Self::InProgress
        } else if s.eq_ignore_ascii_case("Postponed") {
            Self::Postponed
        } else if s.eq_ignore_ascii_case("Done") {
            Self::Done
        } else if s.eq_ignore_ascii_case("Ignored") {
            Self::Ignored
        } else {
            Self::New
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Annotation {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_tool: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub saved_at: String,
    pub caption: String,
    pub collection: String,
    pub status: Review,
    pub notes: String,
}

impl Default for Annotation {
    fn default() -> Self {
        Self {
            source_tool: String::new(),
            saved_at: String::new(),
            caption: String::new(),
            collection: "Inbox".into(),
            status: Review::New,
            notes: String::new(),
        }
    }
}

impl WebSocketFrame {
    pub fn has_payload(&self) -> bool {
        self.payload_bytes.is_none_or(|len| len == 0) || !self.data.is_empty()
    }

    pub fn payload_len(&self) -> u64 {
        self.payload_bytes
            .unwrap_or_else(|| self.encoding.byte_len(&self.data) as u64)
    }
}

impl Entry {
    /// Returns the originating tool name for Logger tables and exports.
    pub fn source_tool(&self) -> &str {
        if let Some(tool) = self.tool.as_deref().filter(|s| !s.is_empty()) {
            return tool;
        }
        if self.listener_port.is_some() {
            return "Proxy";
        }
        if let Some(source) = self
            .annotation
            .as_ref()
            .map(|a| a.source_tool.as_str())
            .filter(|s| !s.is_empty())
        {
            return source;
        }
        "Import"
    }

    /// True while a recorded transaction is still awaiting its response.
    pub fn is_waiting(&self) -> bool {
        self.status == 0 && self.response.is_empty() && self.response_bytes.is_none()
    }

    /// Merge an incoming update into this entry without duplicating its row.
    pub fn merge_from(&mut self, incoming: Self) {
        if self.transaction_id.is_none() {
            self.transaction_id = incoming.transaction_id;
        }
        if let Some(tool) = incoming.tool.filter(|t| !t.is_empty()) {
            self.tool = Some(tool);
        }
        if incoming.server_ip.is_some() {
            self.server_ip = incoming.server_ip;
        }
        if incoming.listener_port.is_some() {
            self.listener_port = incoming.listener_port;
        }
        if incoming.duration_ms.is_some() {
            self.duration_ms = incoming.duration_ms;
        }
        if incoming.response_bytes.is_some() {
            self.response_bytes = incoming.response_bytes;
        }
        if self.time.is_empty() && !incoming.time.is_empty() {
            self.time = incoming.time;
        }
        if !incoming.method.is_empty() {
            self.method = incoming.method;
        }
        if incoming.url.as_str() != "about:blank"
            && (self.url.as_str() == "about:blank"
                || !incoming.request.is_empty()
                || incoming.status != 0)
        {
            self.url = incoming.url;
        }
        if !incoming.request.is_empty() {
            self.request = incoming.request;
            self.http_encoding[0] = incoming.http_encoding[0];
        }
        if !incoming.response.is_empty() {
            self.response = incoming.response;
            self.http_encoding[1] = incoming.http_encoding[1];
        }
        if incoming.status != 0 {
            self.status = incoming.status;
        }
        if incoming.original_request.is_some() {
            self.original_request = incoming.original_request;
        }
        if incoming.original_response.is_some() {
            self.original_response = incoming.original_response;
        }
        if incoming.original_http_encoding.is_some() {
            self.original_http_encoding = incoming.original_http_encoding;
        }
        if incoming.edited == Some(true) || self.edited.is_none() {
            self.edited = incoming.edited.or(self.edited);
        }
        match (&mut self.annotation, incoming.annotation) {
            (None, Some(ann)) => self.annotation = Some(ann),
            (Some(existing), Some(ann)) => {
                if existing.source_tool.is_empty() && !ann.source_tool.is_empty() {
                    existing.source_tool = ann.source_tool;
                }
                if existing.caption.is_empty() && !ann.caption.is_empty() {
                    existing.caption = ann.caption;
                }
                if existing.collection.is_empty() && !ann.collection.is_empty() {
                    existing.collection = ann.collection;
                }
                if existing.notes.is_empty() && !ann.notes.is_empty() {
                    existing.notes = ann.notes;
                }
            }
            (_, None) => {}
        }
        if self.highlight.is_none() {
            self.highlight = incoming.highlight;
        }
        if !incoming.frames.is_empty() {
            if self.frames.is_empty() {
                self.frames = incoming.frames;
            } else {
                self.frames.extend(incoming.frames);
            }
        }
    }

    /// Copy an HTTP exchange without cloning an associated frame history.
    pub(crate) fn http_copy(&self) -> Self {
        Self {
            transaction_id: None,
            tool: self.tool.clone(),
            frames: Vec::new(),
            request: self.request.clone(),
            response: self.response.clone(),
            original_request: self.original_request.clone(),
            original_response: self.original_response.clone(),
            method: self.method.clone(),
            url: self.url.clone(),
            time: self.time.clone(),
            annotation: self.annotation.clone(),
            ..*self
        }
    }

    /// Keep the first recorded version even when a copy is edited repeatedly.
    pub(crate) fn replace_recorded_http(
        &mut self,
        response: bool,
        text: String,
        encoding: bytes::PayloadEncoding,
    ) {
        let side = usize::from(response);
        let mut original = self.original_http_encoding.unwrap_or(self.http_encoding);
        let (current, first) = if response {
            self.response_bytes = None;
            (&mut self.response, &mut self.original_response)
        } else {
            (&mut self.request, &mut self.original_request)
        };
        let previous = std::mem::replace(current, text);
        if first.is_none() {
            *first = Some(previous);
            original[side] = self.http_encoding[side];
        }
        self.http_encoding[side] = encoding;
        self.original_http_encoding = (original != self.http_encoding).then_some(original);
        self.edited = Some(true);
    }

    pub fn recorded_http_bytes(&self, response: bool) -> std::borrow::Cow<'_, [u8]> {
        let stored = if response {
            &self.response
        } else {
            &self.request
        };
        self.http_encoding[usize::from(response)].bytes(stored)
    }

    /// Read the pre-edit and recorded messages using their respective encodings.
    /// Either side can change encoding independently when an archive is edited.
    pub fn http_versions(&self, response: bool) -> Option<[std::borrow::Cow<'_, [u8]>; 2]> {
        let (text, encoding) = self.original_http(response)?;
        Some([encoding.bytes(text), self.recorded_http_bytes(response)])
    }

    pub fn original_http(&self, response: bool) -> Option<(&str, bytes::PayloadEncoding)> {
        let text = if response {
            self.original_response.as_deref()?
        } else {
            self.original_request.as_deref()?
        };
        let encoding = self.original_http_encoding.unwrap_or(self.http_encoding);
        Some((text, encoding[usize::from(response)]))
    }

    /// The original implementation can record WebSocket traffic without saving its HTTP upgrade.
    pub fn websocket_only(&self) -> bool {
        matches!(self.url.scheme(), "ws" | "wss")
            && self.method.is_empty()
            && self.status == 0
            && self.request.is_empty()
            && self.response.is_empty()
    }

    pub fn response_len(&self) -> usize {
        self.response_bytes
            .unwrap_or_else(|| self.http_encoding[1].bytes(&self.response).len())
    }

    pub fn origin(&self) -> String {
        self.url.origin().ascii_serialization()
    }
}

/// Shared TLS certificate verifier that intentionally accepts self-signed,
/// expired, or mismatched server certificates for security-testing clients
/// (Repeater HTTP/1, HTTP/2 single-packet, and WebSocket tabs).
#[derive(Debug)]
pub struct PermissiveTlsVerifier;

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for PermissiveTlsVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> std::result::Result<
        tokio_rustls::rustls::client::danger::ServerCertVerified,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> std::result::Result<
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
    ) -> std::result::Result<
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
