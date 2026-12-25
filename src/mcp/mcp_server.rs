//! Local, stateless MCP Streamable HTTP server from mcp.McpServer.
//!
//! Exposes read-only queries over project history, findings, Organizer, and
//! settings directly against `SuiteContext`, and routes active actions
//! (editor text, task engine state, proxy intercept toggle, Collaborator, and
//! live HTTP sending) through [`McpBridge`] so callers can attach desktop or
//! headless runtime backends without tying protocol handling to sockets or UI.

use super::{
    mcp_content::{self, TextEncoding},
    mcp_search::SearchFilter,
};
use crate::{
    core::{
        http_message::HttpMessage,
        http_mode::HttpMode,
        http_service::HttpService,
        issue::Issue,
        log_entry::{Retention, lock as lock_entry},
        project_options,
        scope_rules::{Match, Rule},
        suite_context::SuiteContext,
        web_socket_message::{Direction, Op, lock as lock_ws},
    },
    oast::interaction::Interaction,
    organizer::organizer_item::OrganizerItem,
};
const DEFAULT_FONT_SIZE: f32 = 13.0;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::HashMap,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
        Arc, LazyLock, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const VERSION: &str = "2025-11-25";
pub const MODERN_VERSION: &str = "2026-07-28";
pub const VERSIONS: &[&str] = &[VERSION, "2025-06-18", "2025-03-26"];
pub const SUPPORTED_VERSIONS: &[&str] = &[MODERN_VERSION, "2025-11-25", "2025-06-18", "2025-03-26"];
pub const REQUEST_LIMIT: usize = 1024 * 1024;
const WORKER_COUNT: usize = 4;

/// Fine-grained permission policy matching Burp Suite's `McpConfig`.
/// Defaults keep offline/CLI callers backward-compatible; the Desktop UI
/// constructs a least-privilege policy with toggles defaulting to `false`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpAccessPolicy {
    pub allow_http_history: bool,
    pub allow_websocket_history: bool,
    pub allow_organizer: bool,
    pub allow_config_editing: bool,
    pub auto_approve_targets: Vec<String>,
}

impl Default for McpAccessPolicy {
    fn default() -> Self {
        Self {
            allow_http_history: true,
            allow_websocket_history: true,
            allow_organizer: true,
            allow_config_editing: true,
            auto_approve_targets: Vec::new(),
        }
    }
}

impl McpAccessPolicy {
    /// Least-privilege preset for the desktop MCP panel.
    pub fn desktop_default() -> Self {
        Self {
            allow_http_history: false,
            allow_websocket_history: false,
            allow_organizer: false,
            allow_config_editing: false,
            auto_approve_targets: Vec::new(),
        }
    }

    pub fn is_target_auto_approved(&self, hostname: &str, port: u16) -> bool {
        let host_port = format!("{hostname}:{port}");
        self.auto_approve_targets.iter().any(|raw| {
            let approved = raw.trim();
            if approved.is_empty() {
                return false;
            }
            if approved.eq_ignore_ascii_case(&host_port)
                || approved.eq_ignore_ascii_case(hostname)
            {
                return true;
            }
            if let Some(domain) = approved.strip_prefix("*.") {
                return is_valid_wildcard_match(hostname, domain);
            }
            false
        })
    }
}

/// Validates a target pattern for `auto_approve_targets` (host, IP, `host:port`,
/// `[::1]:port`, or `*.domain`). Mirrors Burp `TargetValidation.isValidTarget`.
pub fn is_valid_auto_approve_target(target: &str) -> bool {
    let target = target.trim();
    if target.is_empty() || target.len() > 255 {
        return false;
    }
    if target.contains(',') || target.chars().any(char::is_whitespace) {
        return false;
    }
    if target.starts_with('[') && target.contains("]:") {
        let Some(port_part) = target.rsplit(':').next() else {
            return false;
        };
        return port_part.parse::<u16>().is_ok_and(|p| p >= 1);
    }
    if let Some(domain) = target.strip_prefix("*.") {
        return !domain.is_empty() && !domain.contains('*');
    }
    let parts: Vec<&str> = target.split(':').collect();
    if parts.len() == 2 {
        return parts[1].parse::<u16>().is_ok_and(|p| p >= 1);
    }
    if parts.len() > 2 {
        return target.parse::<std::net::IpAddr>().is_ok();
    }
    true
}

fn is_valid_wildcard_match(hostname: &str, domain: &str) -> bool {
    if domain.is_empty() || domain.contains('*') {
        return false;
    }
    if hostname.len() <= domain.len() {
        return false;
    }
    let suffix = format!(".{domain}");
    if hostname.len() <= suffix.len()
        || !hostname[hostname.len() - suffix.len()..].eq_ignore_ascii_case(&suffix)
    {
        return false;
    }
    let subdomain = &hostname[..hostname.len() - suffix.len()];
    !subdomain.is_empty()
        && subdomain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Normalizes HTTP request line endings in the prelude (request line + headers up
/// to and including the first blank line) to CRLF while preserving the body
/// byte-exact. Ports Burp's `normalizeHttpContent` so literal `\r\n` / `\n`
/// sequences emitted by LLM MCP clients do not break strict HTTP/1.1 servers.
pub fn normalize_http_content(content: &str) -> String {
    const MARKERS: [&str; 4] = ["\r\n\r\n", "\n\n", "\\r\\n\\r\\n", "\\n\\n"];
    let mut best: Option<(usize, usize)> = None;
    for marker in MARKERS {
        if let Some(idx) = content.find(marker) {
            if best.is_none_or(|(b, _)| idx < b) {
                best = Some((idx, marker.len()));
            }
        }
    }
    let Some((start, len)) = best else {
        return normalize_prelude(content);
    };
    let end = start + len;
    let mut out = normalize_prelude(&content[..end]);
    out.push_str(&content[end..]);
    out
}

fn normalize_prelude(prelude: &str) -> String {
    prelude
        .replace("\\r\\n", "\n")
        .replace("\\n", "\n")
        .replace("\\r", "")
        .replace('\r', "")
        .replace('\n', "\r\n")
}

/// Hydrates a `SuiteContext` with saved HTTP exchanges, WebSocket frames,
/// scanner issues, and Organizer items from a `Project`. Used by headless
/// `--mcp-stdio` and desktop full-access MCP mode.
pub fn hydrate_context_from_project(context: &SuiteContext, project: &crate::Project) {
    let mut store = context.store.lock().unwrap_or_else(|e| e.into_inner());
    let mut ws_store = context.ws_store.lock().unwrap_or_else(|e| e.into_inner());
    let _ = store.replace_all(&[]);
    let _ = ws_store.replace_all(Vec::new());
    for (idx, entry) in project.entries.iter().enumerate() {
        let host = entry.url.host_str().unwrap_or("localhost").to_owned();
        let secure = entry.url.scheme() == "https" || entry.url.scheme() == "wss";
        let port = entry
            .url
            .port_or_known_default()
            .unwrap_or(if secure { 443 } else { 80 });
        let service = HttpService::new(host.clone(), port, secure);
        let req_bytes = entry.http_encoding[0].bytes(&entry.request);
        let resp_bytes = entry.http_encoding[1].bytes(&entry.response);
        let req = (!req_bytes.is_empty()).then(|| HttpMessage::new(req_bytes.into_owned()));
        let resp = (!resp_bytes.is_empty()).then(|| HttpMessage::new(resp_bytes.into_owned()));
        let mut log = crate::core::log_entry::LogEntry::new(
            entry.tool.as_deref().unwrap_or("Proxy"),
            service,
            req,
        );
        log.set_response(resp);
        log.meta.number = (idx + 1) as u32;
        let _ = store.add(Arc::new(Mutex::new(log)));

        for frame in &entry.frames {
            let dir = if frame.direction.eq_ignore_ascii_case("send")
                || frame.direction.eq_ignore_ascii_case("c2s")
                || frame.direction.eq_ignore_ascii_case("client_to_server")
            {
                Direction::C2S
            } else {
                Direction::S2C
            };
            let op = match frame.opcode {
                0 => Op::Continuation,
                1 => Op::Text,
                2 => Op::Binary,
                8 => Op::Close,
                9 => Op::Ping,
                10 => Op::Pong,
                _ => Op::Other,
            };
            let conn_id = frame.connection_id.unwrap_or(idx as u64) as i32;
            let data = frame.encoding.bytes(&frame.data);
            let msg = crate::core::web_socket_message::WebSocketMessage::new(
                conn_id,
                host.clone(),
                dir,
                op,
                data.into_owned(),
                frame.edited.unwrap_or(false),
            );
            let _ = ws_store.add(msg);
        }
    }
    drop(store);
    drop(ws_store);
    for issue in &project.issues {
        let sev = match issue.severity.trim().to_ascii_lowercase().as_str() {
            "high" => crate::core::issue::Severity::High,
            "medium" => crate::core::issue::Severity::Medium,
            "low" => crate::core::issue::Severity::Low,
            _ => crate::core::issue::Severity::Information,
        };
        let conf = match issue.confidence.trim().to_ascii_lowercase().as_str() {
            "certain" => crate::core::issue::Confidence::Certain,
            "tentative" => crate::core::issue::Confidence::Tentative,
            _ => crate::core::issue::Confidence::Firm,
        };
        let service = (!issue.host.is_empty()).then(|| {
            if let Ok(url) = url::Url::parse(&issue.host) {
                let secure = url.scheme() == "https";
                let port = url
                    .port_or_known_default()
                    .unwrap_or(if secure { 443 } else { 80 });
                HttpService::new(url.host_str().unwrap_or(&issue.host), port, secure)
            } else {
                HttpService::new(issue.host.clone(), 443, true)
            }
        });
        let details = crate::core::issue::IssueDetails {
            title: issue.title.clone(),
            severity: sev,
            confidence: conf,
            service,
            path: if issue.path.is_empty() {
                "/".into()
            } else {
                issue.path.clone()
            },
            param: (!issue.parameter.is_empty()).then(|| issue.parameter.clone()),
            detail: issue.detail.clone(),
            background: issue.background.clone(),
            remediation: issue.remediation.clone(),
            cwe: issue.cwe.trim().parse().unwrap_or(-1),
            wasc: issue.wasc.trim().parse().unwrap_or(-1),
            references: issue.references.clone(),
            evidence: issue.evidence.clone(),
            ..Default::default()
        };
        context.add_issue(details.build());
    }
    context.sync_organizer_from_project(project);
}

#[derive(Clone, Debug)]
pub struct ToolDef {
    pub name: &'static str,
    pub description: &'static str,
    pub schema_json: Cow<'static, str>,
    pub read_only: bool,
}

impl ToolDef {
    pub fn definition_value(&self) -> Result<Value, String> {
        let schema: Value = serde_json::from_str(&self.schema_json)
            .map_err(|err| format!("invalid schema for {}: {err}", self.name))?;
        Ok(json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": schema,
            "annotations": {
                "readOnlyHint": self.read_only,
                "destructiveHint": false,
                "openWorldHint": false,
            }
        }))
    }
}

const EMPTY_SCHEMA: &str = r#"{"type":"object","properties":{},"additionalProperties":false}"#;
const PROJECT_OPTIONS_SCHEMA: &str = r#"{"type":"object","properties":{"advancedScopeEditor":{"type":"boolean"},"keepAuditBodies":{"type":"boolean"},"bodyCapBytes":{"type":"integer","minimum":0,"maximum":1073741824,"multipleOf":1024},"auditMemoryBytes":{"type":"integer","minimum":1048576,"maximum":1073741824,"multipleOf":1048576},"webSocketMemoryBytes":{"type":"integer","minimum":1048576,"maximum":1073741824,"multipleOf":1048576},"logOutOfScope":{"type":"boolean"},"json":{"type":"string"}},"minProperties":1,"additionalProperties":false}"#;
const USER_OPTIONS_SCHEMA: &str = r#"{"type":"object","properties":{"editorFontFamily":{"type":"string","minLength":1},"editorFontSize":{"type":"integer","minimum":6,"maximum":40},"releaseChannel":{"type":"string","enum":["Stable","Early Adopter"]},"json":{"type":"string"}},"anyOf":[{"required":["json"]},{"required":["editorFontFamily","editorFontSize"]},{"required":["releaseChannel"]}],"dependentRequired":{"editorFontFamily":["editorFontSize"],"editorFontSize":["editorFontFamily"]},"additionalProperties":false}"#;
const PAGE_SCHEMA: &str = r#"{"type":"object","properties":{"offset":{"type":"integer","minimum":0,"default":0},"limit":{"type":"integer","minimum":1,"maximum":200,"default":50},"count":{"type":"integer","minimum":1,"maximum":200,"description":"Alternative to limit."},"search":{"type":"string","description":"Case-insensitive search in the listed metadata."},"regex":{"type":"boolean","default":false,"description":"Interpret search as a regular expression."},"searchContent":{"type":"boolean","default":false,"description":"Also search recorded text when available."}},"additionalProperties":false}"#;
const COMPAT_REGEX_SCHEMA: &str = r#"{"type":"object","properties":{"count":{"type":"integer","minimum":1,"maximum":200},"offset":{"type":"integer","minimum":0},"regex":{"type":"string"}},"required":["count","offset","regex"],"additionalProperties":false}"#;
const FRAME_SCHEMA: &str = r#"{"type":"object","properties":{"index":{"type":"integer","minimum":0}},"required":["index"],"additionalProperties":false}"#;
const EDITOR_CONTENT_SCHEMA: &str = r#"{"type":"object","properties":{"text":{"type":"string"}},"required":["text"],"additionalProperties":false}"#;
const COLLABORATOR_PAYLOAD_SCHEMA: &str = r#"{"type":"object","properties":{"customData":{"type":"string","maxLength":29,"pattern":"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$"}},"additionalProperties":false}"#;
const COLLABORATOR_INTERACTIONS_SCHEMA: &str = r#"{"type":"object","properties":{"payloadId":{"type":"string","minLength":1},"offset":{"type":"integer","minimum":0,"default":0},"limit":{"type":"integer","minimum":1,"maximum":200,"default":50},"count":{"type":"integer","minimum":1,"maximum":200}},"additionalProperties":false}"#;
const TASK_STATE_SCHEMA: &str = r#"{"type":"object","properties":{"running":{"type":"boolean"}},"required":["running"],"additionalProperties":false}"#;
const INTERCEPT_SCHEMA: &str = r#"{"type":"object","properties":{"intercepting":{"type":"boolean"}},"required":["intercepting"],"additionalProperties":false}"#;
const TEXT_SCHEMA: &str = r#"{"type":"object","properties":{"text":{"type":"string"},"content":{"type":"string"}},"oneOf":[{"required":["text"]},{"required":["content"]}],"additionalProperties":false}"#;
const RANDOM_SCHEMA: &str = r#"{"type":"object","properties":{"length":{"type":"integer","minimum":1},"characters":{"type":"string","minLength":1},"characterSet":{"type":"string","minLength":1}},"required":["length"],"oneOf":[{"required":["characters"]},{"required":["characterSet"]}],"additionalProperties":false}"#;

/// MCP-only tools that have no equivalent in Kibo Agents.
/// Overlapping HTTP/WebSocket proxy, Repeater, Intruder, and active HTTP tools
/// are replaced directly by Kibo Agent tools in [`TOOLS`].
const MCP_UNIQUE_TOOLS: &[(&str, &str, &str, bool)] = &[
    (
        "get_organizer_items",
        "List saved Organizer items. Use nextOffset to continue.",
        PAGE_SCHEMA,
        true,
    ),
    (
        "get_organizer_item",
        "Read a saved Organizer item by its current list index.",
        FRAME_SCHEMA,
        true,
    ),
    (
        "get_organizer_items_regex",
        "Search Organizer items and include matching messages.",
        COMPAT_REGEX_SCHEMA,
        true,
    ),
    (
        "get_scanner_issues",
        "List recorded scanner findings. Use nextOffset to continue.",
        PAGE_SCHEMA,
        true,
    ),
    (
        "get_scanner_issue",
        "Read the description and remediation of a recorded finding by list index.",
        FRAME_SCHEMA,
        true,
    ),
    (
        "generate_collaborator_payload",
        "Generate a Collaborator payload host and ID from the running session.",
        COLLABORATOR_PAYLOAD_SCHEMA,
        true,
    ),
    (
        "get_collaborator_interactions",
        "Poll for and read Collaborator callbacks, optionally filtered by payloadId.",
        COLLABORATOR_INTERACTIONS_SCHEMA,
        true,
    ),
    (
        "output_project_options",
        "Read project storage and scope options.",
        EMPTY_SCHEMA,
        true,
    ),
    (
        "output_user_options",
        "Read editor font and release channel preferences.",
        EMPTY_SCHEMA,
        true,
    ),
    (
        "set_project_options",
        "Save allowlisted project storage, logging, and scope-editor options.",
        PROJECT_OPTIONS_SCHEMA,
        false,
    ),
    (
        "set_user_options",
        "Save the message editor font or release channel preference.",
        USER_OPTIONS_SCHEMA,
        false,
    ),
    (
        "set_task_execution_engine_state",
        "Pause or resume all running Kibo tasks.",
        TASK_STATE_SCHEMA,
        false,
    ),
    (
        "set_proxy_intercept_state",
        "Enable or disable HTTP and WebSocket interception in the proxy.",
        INTERCEPT_SCHEMA,
        false,
    ),
    (
        "get_active_editor_contents",
        "Read the most recently focused HTTP message editor in the main window.",
        EMPTY_SCHEMA,
        true,
    ),
    (
        "set_active_editor_contents",
        "Replace the contents of the focused editable HTTP message editor.",
        EDITOR_CONTENT_SCHEMA,
        false,
    ),
    (
        "url_encode",
        "Form-URL encode UTF-8 text.",
        TEXT_SCHEMA,
        true,
    ),
    (
        "url_decode",
        "Decode form-URL encoded UTF-8 text.",
        TEXT_SCHEMA,
        true,
    ),
    (
        "base64_encode",
        "Base64 encode UTF-8 text.",
        TEXT_SCHEMA,
        true,
    ),
    (
        "base64_decode",
        "Decode Base64 as UTF-8 text, preserving binary as Base64.",
        TEXT_SCHEMA,
        true,
    ),
    (
        "generate_random_string",
        "Generate random text from the supplied characters.",
        RANDOM_SCHEMA,
        true,
    ),
];

/// Returns true if `name` is a Kibo Agent tool exposed through MCP.
pub fn is_agent_tool(name: &str) -> bool {
    crate::agents::tools::find_tool_spec(name).is_some()
        || name == crate::agents::tools::test_endpoint_tool_spec().name
}

/// Unified MCP runtime tool catalog: unique MCP-only tools plus all Kibo Agent
/// tools pulled directly from `crate::agents::tools` with zero duplication.
pub static TOOLS: LazyLock<Vec<ToolDef>> = LazyLock::new(|| {
    let mut defs: Vec<ToolDef> = MCP_UNIQUE_TOOLS
        .iter()
        .map(|&(name, description, schema_json, read_only)| ToolDef {
            name,
            description,
            schema_json: Cow::Borrowed(schema_json),
            read_only,
        })
        .collect();
    let mut seen: std::collections::HashSet<&'static str> =
        defs.iter().map(|d| d.name).collect();
    let agent_specs = crate::agents::tools::all_tool_specs()
        .iter()
        .chain(std::iter::once(crate::agents::tools::test_endpoint_tool_spec()));
    for spec in agent_specs {
        if seen.insert(spec.name) {
            defs.push(ToolDef {
                name: spec.name,
                description: spec.description,
                schema_json: Cow::Owned(spec.schema.to_string()),
                read_only: spec.risk == crate::agents::tools::RiskTier::ReadOnly,
            });
        }
    }
    defs
});

pub fn tool_summaries() -> Vec<String> {
    TOOLS
        .iter()
        .map(|tool| {
            format!(
                "{}{}",
                tool.name,
                if tool.read_only {
                    " — read-only"
                } else {
                    " — changes local state"
                }
            )
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct HttpSendResult {
    pub response: HttpMessage,
    pub duration_ms: i64,
    pub note: String,
}

#[derive(Clone, Debug)]
pub struct CollaboratorSession {
    pub correlation_id: String,
    pub server: String,
}

pub trait McpBridge: Send + Sync {
    fn pause_all_tasks(&self) -> bool {
        false
    }
    fn resume_all_tasks(&self) -> bool {
        false
    }
    fn set_proxy_intercepting(&self, _intercepting: bool) -> bool {
        false
    }
    fn active_editor_message(&self) -> Result<HttpMessage, String> {
        Err("No focused HTTP message editor.".to_string())
    }
    fn set_active_editor_text(&self, _text: &str) -> Result<(), String> {
        Err("No focused HTTP message editor.".to_string())
    }
    fn collaborator_payload_host(&self, _custom_data: Option<&str>) -> Option<(String, String)> {
        None
    }
    fn collaborator_interactions(&self) -> Result<(String, Vec<Interaction>), String> {
        Err("Collaborator is not running. Start it in the Collaborator tab first.".to_string())
    }
    fn send_http(
        &self,
        _service: &HttpService,
        _request: &HttpMessage,
        _mode: HttpMode,
    ) -> Result<HttpSendResult, String> {
        Err("HTTP transport is not connected in this runtime.".to_string())
    }
    /// Optional live Organizer item projection supplied by an attached workspace/project.
    fn organizer_items(&self) -> Option<Vec<OrganizerItem>> {
        None
    }
    /// Execute a Kibo Agent tool against the live desktop workspace (`App`).
    /// Returning `None` falls back to headless library execution when supported.
    fn call_agent_tool(&self, _name: &str, _arguments: &Value) -> Option<Result<Value, String>> {
        None
    }
    fn available_font_families(&self) -> Vec<String> {
        vec![
            "Monospaced".to_string(),
            "SansSerif".to_string(),
            "Serif".to_string(),
            "Consolas".to_string(),
            "JetBrains Mono".to_string(),
        ]
    }
}

#[derive(Default)]
pub struct DefaultMcpBridge;

impl McpBridge for DefaultMcpBridge {}

#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Option<String>,
}

pub type ToolCallListener = Arc<dyn Fn(&str, bool) + Send + Sync>;
pub type ToolCallAuthorizer = Arc<dyn Fn(&str) -> bool + Send + Sync>;

struct EntropyPool {
    counter: AtomicU64,
    state: Mutex<[u8; 32]>,
}

impl EntropyPool {
    fn new() -> Self {
        let mut state = [0u8; 32];
        if let Err(err) = getrandom::fill(&mut state) {
            panic!("OS CSPRNG unavailable for MCP entropy pool: {err}");
        }
        Self {
            counter: AtomicU64::new(1),
            state: Mutex::new(state),
        }
    }

    fn next_bytes(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        if getrandom::fill(&mut out).is_ok() {
            return out;
        }
        let mut out = Vec::with_capacity(len);
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while out.len() < len {
            let ctr = self.counter.fetch_add(1, Ordering::Relaxed);
            let mut hasher = Sha256::new();
            hasher.update(*guard);
            hasher.update(ctr.to_le_bytes());
            let block = hasher.finalize();
            guard.copy_from_slice(&block);
            let take = (len - out.len()).min(block.len());
            out.extend_from_slice(&block[..take]);
        }
        out
    }
}

/// Only these pure conversions may run on the isolated local text listener.
pub const TEXT_TOOLS: [&str; 4] = ["url_encode", "url_decode", "base64_encode", "base64_decode"];

/// The same catalog is used for desktop disclosure and MCP discovery.
pub fn tool_catalog(text_only: bool) -> impl Iterator<Item = &'static ToolDef> {
    TOOLS
        .iter()
        .filter(move |tool| !text_only || TEXT_TOOLS.contains(&tool.name))
}

pub struct McpServer {
    text_only: bool,
    context: Arc<SuiteContext>,
    bridge: Arc<dyn McpBridge>,
    token: String,
    port: u16,
    entropy: Arc<EntropyPool>,
    stop_flag: Arc<AtomicBool>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    authorizer: RwLock<ToolCallAuthorizer>,
    listener: RwLock<ToolCallListener>,
    policy: RwLock<McpAccessPolicy>,
}

impl McpServer {
    /// Creates an in-process MCP dispatcher without binding a TCP listener.
    pub fn new_offline(context: Arc<SuiteContext>, bridge: Arc<dyn McpBridge>) -> Self {
        let entropy = Arc::new(EntropyPool::new());
        let token = URL_SAFE_NO_PAD.encode(entropy.next_bytes(32));
        Self {
            text_only: false,
            context,
            bridge,
            token,
            port: 0,
            entropy,
            stop_flag: Arc::new(AtomicBool::new(false)),
            workers: Mutex::new(Vec::new()),
            authorizer: RwLock::new(Arc::new(|_| true)),
            listener: RwLock::new(Arc::new(|_, _| {})),
            policy: RwLock::new(McpAccessPolicy::default()),
        }
    }

    pub fn set_access_policy(&self, policy: McpAccessPolicy) {
        if let Ok(mut guard) = self.policy.write() {
            *guard = policy;
        }
    }

    pub fn access_policy(&self) -> McpAccessPolicy {
        self.policy
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| McpAccessPolicy::desktop_default())
    }

    /// Binds `127.0.0.1:<port>` and handles local Streamable HTTP MCP requests.
    pub fn bind(
        context: Arc<SuiteContext>,
        port: u16,
        bridge: Arc<dyn McpBridge>,
    ) -> io::Result<Arc<Self>> {
        Self::new_offline(context, bridge).listen(port)
    }

    /// Local text conversions accept no project state and require no client credentials.
    pub fn bind_text_tools(port: u16, listener: ToolCallListener) -> io::Result<Arc<Self>> {
        let context = SuiteContext::new(Arc::default())?;
        let mut server = Self::new_offline(Arc::new(context), Arc::new(DefaultMcpBridge));
        server.text_only = true;
        server.set_tool_call_listener(listener);
        server.listen(port)
    }

    fn listen(mut self, port: u16) -> io::Result<Arc<Self>> {
        let tcp = TcpListener::bind(("127.0.0.1", port))?;
        self.port = tcp.local_addr()?.port();
        tcp.set_nonblocking(true)?;
        let server = Arc::new(self);
        let (tx, rx) = std::sync::mpsc::sync_channel::<TcpStream>(32);
        let shared_rx = Arc::new(Mutex::new(rx));
        let mut handles = Vec::with_capacity(WORKER_COUNT + 1);
        for index in 0..WORKER_COUNT {
            let rx_clone = Arc::clone(&shared_rx);
            let srv = Arc::clone(&server);
            let handle = crate::core::resource_pool::spawn_managed(
                crate::core::resource_pool::ThreadClass::Service,
                format!("mcp-worker-{index}"),
                move || {
                    loop {
                        let stream = {
                            let guard = rx_clone.lock().unwrap_or_else(|e| e.into_inner());
                            guard.recv()
                        };
                        let Ok(stream) = stream else {
                            break;
                        };
                        srv.handle_connection(stream);
                    }
                })?;
            handles.push(handle);
        }

        let accept_srv = Arc::clone(&server);
        let accept_handle = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Service,
            "mcp-accept",
            move || {
                while !accept_srv.stop_flag.load(Ordering::Acquire) {
                    match tcp.accept() {
                        Ok((stream, _)) => {
                            if tx.send(stream).is_err() {
                                break;
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(25));
                        }
                        Err(_) => break,
                    }
                }
            })?;
        handles.push(accept_handle);

        *server.workers.lock().unwrap_or_else(|e| e.into_inner()) = handles;
        Ok(server)
    }

    pub fn endpoint(&self) -> String {
        format!("http://{}/mcp", self.authority())
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn authority(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    pub fn set_tool_call_listener(&self, listener: ToolCallListener) {
        if let Ok(mut guard) = self.listener.write() {
            *guard = listener;
        }
    }

    pub fn set_tool_call_authorizer(&self, authorizer: ToolCallAuthorizer) {
        if let Ok(mut guard) = self.authorizer.write() {
            *guard = authorizer;
        }
    }

    pub fn close(&self) {
        if self.stop_flag.swap(true, Ordering::AcqRel) {
            return;
        }
        if self.port != 0 {
            if let Ok(conn) = TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], self.port)),
                Duration::from_millis(100),
            ) {
                let _closed = conn.shutdown(Shutdown::Both);
            }
        }
        let handles = {
            let mut guard = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for handle in handles {
            if handle.thread().id() != thread::current().id() {
                drop(handle.join());
            }
        }
    }

    fn handle_connection(&self, mut stream: TcpStream) {
        let _nbo = stream.set_nonblocking(false);
        let _rto = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _wto = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let Ok(cloned) = stream.try_clone() else {
            return;
        };
        let mut reader = BufReader::new(cloned);
        let mut request_line = String::new();
        let Ok(n) = reader.read_line(&mut request_line) else {
            return;
        };
        if n == 0 {
            return;
        }
        let mut parts = request_line
            .trim_end_matches(['\r', '\n'])
            .split_whitespace();
        let method = parts.next().unwrap_or_default();
        let path = parts.next().unwrap_or_default();

        let mut headers = HashMap::<String, String>::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((name, val)) = trimmed.split_once(':') {
                headers
                    .entry(name.trim().to_ascii_lowercase())
                    .or_insert_with(|| val.trim().to_string());
            }
        }

        if path != "/mcp" {
            self.write_http(&mut stream, 404, &[], None);
            Self::drain_small_body(&mut reader, &headers);
            return;
        }
        let host = headers.get("host").map(String::as_str).unwrap_or_default();
        let referer = headers.get("referer").map(String::as_str);
        let user_agent = headers.get("user-agent").map(String::as_str);
        if !is_valid_host(host, self.port)
            || headers.contains_key("origin")
            || referer.is_some_and(|r| !is_valid_referer(r))
            || is_browser_user_agent(user_agent)
        {
            self.write_http(&mut stream, 403, &[], None);
            Self::drain_small_body(&mut reader, &headers);
            return;
        }
        if !self.text_only {
            let expected_auth = format!("Bearer {}", self.token);
            let actual_auth = headers
                .get("authorization")
                .map(String::as_str)
                .unwrap_or_default();
            if !constant_time_eq(expected_auth.as_bytes(), actual_auth.as_bytes()) {
                self.write_http(&mut stream, 401, &[("WWW-Authenticate", "Bearer")], None);
                Self::drain_small_body(&mut reader, &headers);
                return;
            }
        }
        if method != "POST" {
            self.write_http(&mut stream, 405, &[("Allow", "POST")], None);
            Self::drain_small_body(&mut reader, &headers);
            return;
        }

        let content_len = headers
            .get("content-length")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        if content_len > REQUEST_LIMIT {
            self.write_http(&mut stream, 413, &[], None);
            return;
        }
        // HTTP/1.1 clients sending Content-Length keep their connection open while waiting for the reply.
        let has_content_length = headers.contains_key("content-length");
        let limit = if has_content_length {
            content_len
        } else {
            REQUEST_LIMIT + 1
        };
        let mut limited = reader.take(limit as u64);
        let mut body_bytes = Vec::with_capacity(content_len.min(REQUEST_LIMIT));
        if limited.read_to_end(&mut body_bytes).is_err() || body_bytes.len() > REQUEST_LIMIT {
            self.write_http(&mut stream, 413, &[], None);
            return;
        }
        if has_content_length && body_bytes.len() != content_len {
            self.write_http(&mut stream, 400, &[], None);
            return;
        }
        let Ok(body) = std::str::from_utf8(&body_bytes) else {
            let reply = Reply {
                status: 400,
                body: Some(error_json(&Value::Null, -32700, "Parse error")),
            };
            self.write_http(&mut stream, reply.status, &[], reply.body.as_deref());
            return;
        };
        let reply = self.dispatch(body, &headers);
        self.write_http(&mut stream, reply.status, &[], reply.body.as_deref());
    }

    fn write_http(
        &self,
        stream: &mut TcpStream,
        status: u16,
        extra_headers: &[(&str, &str)],
        body: Option<&str>,
    ) {
        let reason = match status {
            200 => "OK",
            202 => "Accepted",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Payload Too Large",
            _ => "Error",
        };
        let mut head = format!(
            "HTTP/1.1 {status} {reason}\r\nCache-Control: no-store\r\nConnection: close\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'\r\n"
        );
        for (k, v) in extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        let payload = body.map(str::as_bytes).unwrap_or(&[]);
        if body.is_some() {
            head.push_str("Content-Type: application/json; charset=utf-8\r\n");
            head.push_str(&format!("Content-Length: {}\r\n\r\n", payload.len()));
        } else {
            head.push_str("Content-Length: 0\r\n\r\n");
        }
        if stream.write_all(head.as_bytes()).is_ok() && !payload.is_empty() {
            drop(stream.write_all(payload));
        }
        drop(stream.flush());
        drop(stream.shutdown(std::net::Shutdown::Write));
    }

    /// Drain a small unread request body after early error replies (401/405) so
    /// macOS/Windows do not send TCP RST while the client is finishing its write.
    fn drain_small_body(reader: &mut BufReader<TcpStream>, headers: &HashMap<String, String>) {
        const DRAIN_CAP: u64 = 64 * 1024;
        let len = headers
            .get("content-length")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        if len == 0 || len > DRAIN_CAP {
            return;
        }
        let _ = reader.get_ref().set_read_timeout(Some(Duration::from_millis(200)));
        let _ = io::copy(&mut reader.take(len), &mut io::sink());
    }

    pub fn dispatch(&self, body: &str, headers: &HashMap<String, String>) -> Reply {
        let Ok(request) = serde_json::from_str::<Value>(body) else {
            return Reply {
                status: 400,
                body: Some(error_json(&Value::Null, -32700, "Parse error")),
            };
        };
        let Some(obj) = request.as_object() else {
            return Reply {
                status: 400,
                body: Some(error_json(&Value::Null, -32600, "Invalid request")),
            };
        };
        let rpc = obj.get("jsonrpc").and_then(Value::as_str);
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return Reply {
                status: 400,
                body: Some(error_json(&Value::Null, -32600, "Invalid request")),
            };
        };
        if rpc != Some("2.0") {
            return Reply {
                status: 400,
                body: Some(error_json(&Value::Null, -32600, "Invalid request")),
            };
        }
        let id = obj.get("id");
        if let Some(id_val) = id {
            if !id_val.is_number() && !id_val.is_string() {
                return Reply {
                    status: 400,
                    body: Some(error_json(&Value::Null, -32600, "Invalid request ID")),
                };
            }
        }
        let request_id = id.cloned().unwrap_or(Value::Null);
        let params = obj.get("params");

        let meta_version = protocol_version(&request);
        let header_version = header_lookup(headers, "mcp-protocol-version");
        let modern = meta_version.is_some()
            || header_version == Some(MODERN_VERSION)
            || method == "server/discover";
        if modern {
            let name = routed_name(&request);
            let header_method = header_lookup(headers, "mcp-method");
            let header_name = header_lookup(headers, "mcp-name").and_then(decode_header_name);
            let name_ok =
                !requires_name(method) || (name.is_some() && name == header_name.as_deref());
            if meta_version.is_none()
                || meta_version != header_version
                || header_method != Some(method)
                || !name_ok
            {
                return Reply {
                    status: 400,
                    body: Some(error_json(&request_id, -32020, "Header mismatch")),
                };
            }
            if meta_version != Some(MODERN_VERSION) {
                return unsupported_version(&request_id, meta_version.unwrap_or_default());
            }
        } else if let Some(hv) = header_version {
            if !VERSIONS.contains(&hv) {
                return unsupported_version(&request_id, hv);
            }
        }

        if id.is_none() {
            return Reply {
                status: 202,
                body: None,
            };
        }

        let result: Option<Value> = match method {
            "server/discover" => Some(json!({
                "supportedVersions": SUPPORTED_VERSIONS,
                "capabilities": { "tools": {} },
                "ttlMs": 0,
                "cacheScope": "private",
            })),
            "initialize" if !modern => Some(initialize_result(params)),
            "ping" if !modern => Some(json!({})),
            "tools/list" => {
                let defs: Vec<Value> = tool_catalog(self.text_only)
                    .filter_map(|t| t.definition_value().ok())
                    .collect();
                let mut res = json!({ "tools": defs });
                if modern {
                    if let Some(map) = res.as_object_mut() {
                        map.insert("ttlMs".to_string(), json!(0));
                        map.insert("cacheScope".to_string(), json!("private"));
                    }
                }
                Some(res)
            }
            "tools/call" => Some(self.call_tool(params)),
            _ => None,
        };

        let Some(mut result_val) = result else {
            return Reply {
                status: if modern { 404 } else { 200 },
                body: Some(error_json(&request_id, -32601, "Method not found")),
            };
        };

        if modern {
            if let Some(map) = result_val.as_object_mut() {
                map.insert("resultType".to_string(), json!("complete"));
                map.insert(
                    "_meta".to_string(),
                    json!({
                        "io.modelcontextprotocol/serverInfo": {
                            "name": "kibo",
                            "version": "1.0.0"
                        }
                    }),
                );
            }
        }

        Reply {
            status: 200,
            body: Some(
                json!({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": result_val,
                })
                .to_string(),
            ),
        }
    }

    fn call_tool(&self, params: Option<&Value>) -> Value {
        let params_obj = params.and_then(Value::as_object);
        let arguments = params_obj.and_then(|m| m.get("arguments"));
        if let Some(arg_val) = arguments {
            if !arg_val.is_object() {
                return tool_error("Expected an object for arguments.");
            }
        }
        let Some(name) = params_obj
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
        else {
            return tool_error("Missing tool name.");
        };

        if self.text_only && !TEXT_TOOLS.contains(&name) {
            if let Ok(listener) = self.listener.read() {
                listener("Unavailable tool", false);
            }
            return tool_error("Unknown tool.");
        }
        if let Some(def) = TOOLS.iter().find(|t| t.name == name) {
            let allowed = if def.read_only {
                true
            } else {
                self.authorizer
                    .read()
                    .map(|auth| auth(name))
                    .unwrap_or(false)
            };
            if let Ok(listener) = self.listener.read() {
                listener(name, allowed);
            }
            if !allowed {
                return tool_error("User denied this local change.");
            }
        }

        let args_map = arguments.and_then(Value::as_object);
        let outcome: Result<Value, String> = match name {
            "get_organizer_items" => {
                let include_details = uses_count(args_map);
                self.get_organizer_items(args_map, include_details)
            }
            "get_organizer_items_regex" => {
                let compat = compat_page(args_map, true);
                compat.and_then(|m| self.get_organizer_items(Some(&m), true))
            }
            "get_organizer_item" => self.organizer_details(args_map),
            "get_scanner_issues" => {
                let include_details = uses_count(args_map);
                self.get_scanner_issues(args_map, include_details)
            }
            "get_scanner_issue" => self.issue_details(args_map),
            "generate_collaborator_payload" => self.generate_collaborator_payload(args_map),
            "get_collaborator_interactions" => self.collaborator_interactions(args_map),
            "output_project_options" => self.output_project_options(args_map),
            "output_user_options" => self.output_user_options(args_map),
            "set_project_options" => self.set_project_options(args_map),
            "set_user_options" => self.set_user_options(args_map),
            "set_task_execution_engine_state" => self.set_task_execution_state(args_map),
            "set_proxy_intercept_state" => self.set_proxy_intercept_state(args_map),
            "get_active_editor_contents" => self.active_editor_contents(args_map),
            "set_active_editor_contents" => self.set_active_editor_contents(args_map),
            "url_encode" => text_argument(args_map).map(|t| text_result(&form_url_encode(&t))),
            "url_decode" => text_argument(args_map)
                .and_then(|t| form_url_decode(&t))
                .map(|decoded| text_result(&decoded)),
            "base64_encode" => {
                text_argument(args_map).map(|t| text_result(&STANDARD.encode(t.as_bytes())))
            }
            "base64_decode" => text_argument(args_map)
                .and_then(|t| {
                    STANDARD
                        .decode(t.as_bytes())
                        .map_err(|_| "Invalid tool arguments.".to_string())
                })
                .map(|raw| tool_result(mcp_content::payload_value(&raw, Some(TextEncoding::Utf8)))),
            "generate_random_string" => self.random_string(args_map),
            other if is_agent_tool(other) => self.call_agent_tool(other, args_map),
            _ => return tool_error("Unknown tool."),
        };

        match outcome {
            Ok(val) => val,
            Err(msg) => tool_error(&msg),
        }
    }

    fn call_agent_tool(
        &self,
        name: &str,
        args: Option<&Map<String, Value>>,
    ) -> Result<Value, String> {
        let policy = self.access_policy();
        if matches!(name, "search_http_proxy" | "get_http_full") && !policy.allow_http_history {
            return Err("HTTP history access denied by Kibo MCP policy.".to_string());
        }
        if matches!(name, "search_websocket_proxy" | "get_websocket_full")
            && !policy.allow_websocket_history
        {
            return Err("WebSocket history access denied by Kibo MCP policy.".to_string());
        }
        let args_val = Value::Object(args.cloned().unwrap_or_default());
        if let Some(res) = self.bridge.call_agent_tool(name, &args_val) {
            return res.map(tool_result);
        }
        self.call_agent_tool_headless(name, &args_val)
            .map(tool_result)
    }

    /// Headless/offline fallback for Kibo Agent tools that can run directly
    /// against `SuiteContext`, `~/.kibo` memory stores, or `McpBridge::send_http`.
    fn call_agent_tool_headless(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "search_http_proxy" => self.headless_search_http_proxy(args),
            "search_websocket_proxy" => self.headless_search_websocket_proxy(args),
            "get_http_full" => self.headless_get_http_full(args),
            "get_websocket_full" => self.headless_get_websocket_full(args),
            "read_web_memory" => self.headless_read_web_memory(args),
            "find_web_memory" => self.headless_find_web_memory(args),
            "test_endpoint" => self.headless_test_endpoint(args),
            _ => Err(format!(
                "Agent tool '{name}' requires an active Kibo desktop session (enable Project access in Kibo)."
            )),
        }
    }

    fn headless_search_http_proxy(&self, args: &Value) -> Result<Value, String> {
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let host_filter = args
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let method_filter = args
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        let status_filter = args.get("status").and_then(Value::as_u64).map(|s| s as u16);
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .clamp(1, 200) as usize;
        let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;

        let entries = self
            .context
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .all();
        let mut matched = Vec::new();
        for entry in entries {
            let Ok(item) = lock_entry(&entry) else {
                continue;
            };
            let req_info = item.request_info();
            let resp_info = item.response_info();
            let host = item.meta.service.host().to_ascii_lowercase();
            if !host_filter.is_empty() && !host.contains(&host_filter) {
                continue;
            }
            if !method_filter.is_empty() && !req_info.method.eq_ignore_ascii_case(&method_filter) {
                continue;
            }
            if let Some(st) = status_filter
                && resp_info.status != st
            {
                continue;
            }
            let url = format!("{}{}", item.meta.service.url(), req_info.path);
            if !query.is_empty() {
                let req_text = item
                    .request()
                    .ok()
                    .flatten()
                    .map(|m| String::from_utf8_lossy(m.raw()).to_ascii_lowercase())
                    .unwrap_or_default();
                let resp_text = item
                    .response()
                    .ok()
                    .flatten()
                    .map(|m| String::from_utf8_lossy(m.raw()).to_ascii_lowercase())
                    .unwrap_or_default();
                if !url.to_ascii_lowercase().contains(&query)
                    && !req_text.contains(&query)
                    && !resp_text.contains(&query)
                {
                    continue;
                }
            }
            matched.push(json!({
                "id": item.meta.number,
                "host": item.meta.service.host(),
                "method": req_info.method,
                "url": url,
                "status": resp_info.status,
                "response_bytes": item.response_len(),
            }));
        }
        let total = matched.len();
        let page: Vec<Value> = matched.into_iter().skip(offset).take(limit).collect();
        Ok(json!({
            "total": total,
            "offset": offset,
            "count": page.len(),
            "entries": page,
        }))
    }

    fn headless_search_websocket_proxy(&self, args: &Value) -> Result<Value, String> {
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let host_filter = args
            .get("host")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .clamp(1, 200) as usize;
        let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;

        let frames = self
            .context
            .ws_store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .all();
        let mut matched = Vec::new();
        for (idx, frame) in frames.iter().enumerate() {
            let Ok(guard) = lock_ws(frame) else {
                continue;
            };
            if !host_filter.is_empty() && !guard.meta.host.to_ascii_lowercase().contains(&host_filter) {
                continue;
            }
            let payload = guard
                .payload()
                .ok()
                .map(|b| String::from_utf8_lossy(b.as_ref()).into_owned())
                .unwrap_or_default();
            if !query.is_empty()
                && !guard.meta.host.to_ascii_lowercase().contains(&query)
                && !payload.to_ascii_lowercase().contains(&query)
            {
                continue;
            }
            let direction = match guard.meta.direction {
                Direction::C2S => "send",
                Direction::S2C => "receive",
            };
            matched.push(json!({
                "id": idx + 1,
                "connection_id": guard.meta.connection_id,
                "host": guard.meta.host,
                "direction": direction,
                "length": guard.len(),
                "preview": payload.chars().take(180).collect::<String>(),
            }));
        }
        let total = matched.len();
        let page: Vec<Value> = matched.into_iter().skip(offset).take(limit).collect();
        Ok(json!({
            "total": total,
            "offset": offset,
            "count": page.len(),
            "entries": page,
        }))
    }

    fn headless_get_http_full(&self, args: &Value) -> Result<Value, String> {
        let id = args
            .get("id")
            .and_then(Value::as_u64)
            .ok_or_else(|| "Missing required integer 'id'.".to_string())? as u32;
        let entries = self
            .context
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .all();
        for entry in entries {
            let Ok(item) = lock_entry(&entry) else {
                continue;
            };
            if item.meta.number == id {
                let req = item.request().ok().flatten();
                let resp = item.response().ok().flatten();
                let req_info = item.request_info();
                let resp_info = item.response_info();
                let (dropped, truncated) = match item.meta.retention {
                    Retention::HeadersOnly { .. } => (true, false),
                    Retention::Truncated { .. } => (false, true),
                    Retention::Complete => (false, false),
                };
                return Ok(json!({
                    "id": id,
                    "host": item.meta.service.host(),
                    "method": req_info.method,
                    "url": format!("{}{}", item.meta.service.url(), req_info.path),
                    "status": resp_info.status,
                    "request": mcp_content::format_message(req.as_deref()),
                    "response": mcp_content::format_message(resp.as_deref()),
                    "body_dropped": dropped,
                    "body_truncated": truncated,
                }));
            }
        }
        Err("No HTTP history entry found for this ID.".to_string())
    }

    fn headless_get_websocket_full(&self, args: &Value) -> Result<Value, String> {
        let id = args
            .get("id")
            .and_then(Value::as_u64)
            .ok_or_else(|| "Missing required integer 'id'.".to_string())? as usize;
        if id == 0 {
            return Err("WebSocket id must be >= 1.".to_string());
        }
        let frame = self
            .context
            .ws_store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id - 1)
            .cloned();
        let Some(frame) = frame else {
            return Err("No WebSocket frame found for this ID.".to_string());
        };
        let guard = lock_ws(&frame).map_err(|err| err.to_string())?;
        let direction = match guard.meta.direction {
            Direction::C2S => "send",
            Direction::S2C => "receive",
        };
        let payload = guard
            .payload()
            .ok()
            .map(|b| String::from_utf8_lossy(b.as_ref()).into_owned())
            .unwrap_or_default();
        Ok(json!({
            "id": id,
            "connection_id": guard.meta.connection_id,
            "host": guard.meta.host,
            "direction": direction,
            "payload": payload,
        }))
    }

    fn headless_web_memory_dir() -> Result<std::path::PathBuf, String> {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .ok_or_else(|| "Home directory is unavailable for web memory.".to_string())?;
        Ok(std::path::PathBuf::from(home).join(".kibo").join("web_memory"))
    }

    fn headless_read_web_memory(&self, args: &Value) -> Result<Value, String> {
        let dir = Self::headless_web_memory_dir()?;
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| "Missing required 'target'.".to_string())?;
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("summary");
        let manifest = crate::agents::kibo::web_memory::load_manifest(&dir, target)?;
        match action {
            "summary" => Ok(manifest.stats_json()),
            "index" => crate::agents::kibo::web_memory::index_manifest(
                &manifest,
                args.get("kind").and_then(Value::as_str).unwrap_or("all"),
                args.get("host").and_then(Value::as_str),
                args.get("asset_kind").and_then(Value::as_str),
                args.get("discovery").and_then(Value::as_str),
                args.get("status").and_then(Value::as_str),
                args.get("url_contains").and_then(Value::as_str),
                args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize,
                args.get("limit").and_then(Value::as_u64).unwrap_or(25) as usize,
            ),
            "extract_routes" => crate::agents::kibo::web_memory::extract_routes(
                &dir,
                &manifest,
                args.get("asset_id").and_then(Value::as_u64),
            ),
            "search" => {
                let query = args
                    .get("query")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "Missing 'query' for search.".to_string())?;
                let scopes: Vec<String> = args
                    .get("scopes")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                crate::agents::kibo::web_memory::search_blobs(
                    &dir,
                    &manifest,
                    query,
                    args.get("regex").and_then(Value::as_bool).unwrap_or(false),
                    &scopes,
                    args.get("case_sensitive")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize,
                    args.get("context_chars")
                        .and_then(Value::as_u64)
                        .unwrap_or(120) as usize,
                )
            }
            other => Err(format!(
                "Action '{other}' requires an active Kibo desktop session."
            )),
        }
    }

    fn headless_find_web_memory(&self, args: &Value) -> Result<Value, String> {
        let dir = Self::headless_web_memory_dir()?;
        let query = args.get("query").and_then(Value::as_str);
        let asset_kind = args.get("asset_kind").and_then(Value::as_str);
        let discovery = args.get("discovery").and_then(Value::as_str);
        let status = args.get("status").and_then(Value::as_str);
        let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(25) as usize;
        crate::agents::kibo::web_memory::find_across_targets(
            &dir, query, asset_kind, discovery, status, limit,
        )
    }

    fn headless_test_endpoint(&self, args: &Value) -> Result<Value, String> {
        let url_str = args
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| "Headless test_endpoint requires 'url'.".to_string())?;
        let parsed = url::Url::parse(url_str).map_err(|e| format!("Invalid url: {e}"))?;
        let secure = parsed.scheme().eq_ignore_ascii_case("https");
        let host = parsed
            .host_str()
            .ok_or_else(|| "URL missing host.".to_string())?;
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| "URL missing port.".to_string())?;
        let service = HttpService::new(host, port, secure);
        let method = args
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("GET");
        let mut path = parsed.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }
        let body = args.get("body").and_then(Value::as_str).unwrap_or("");
        let mut raw = format!("{method} {path} HTTP/1.1
Host: {host}
");
        if let Some(headers) = args.get("headers").and_then(Value::as_object) {
            for (k, v) in headers {
                if let Some(val) = v.as_str() {
                    raw.push_str(&format!("{k}: {val}
"));
                }
            }
        }
        if !body.is_empty() {
            raw.push_str(&format!("Content-Length: {}
", body.len()));
        }
        raw.push_str("Connection: close

");
        raw.push_str(body);
        let result = self
            .bridge
            .send_http(&service, &HttpMessage::new(raw.into_bytes()), HttpMode::Http1)?;
        Ok(json!({
            "url": url_str,
            "status": result.response.status_code(),
            "duration_ms": result.duration_ms,
            "note": result.note,
            "response": mcp_content::format_message(Some(&result.response)),
        }))
    }

    fn organizer_snapshot(&self) -> Vec<OrganizerItem> {
        if let Some(items) = self.bridge.organizer_items() {
            return items;
        }
        self.context
            .organizer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
    }

    fn get_organizer_items(
        &self,
        args: Option<&Map<String, Value>>,
        include_details: bool,
    ) -> Result<Value, String> {
        if !self.access_policy().allow_organizer {
            return Err("Organizer access denied by Kibo MCP policy.".to_string());
        }
        let items = self.organizer_snapshot();
        paginate(
            args,
            &items,
            organizer_row,
            |item, filter| {
                Ok(mcp_content::matches_http(filter, item.request.as_ref())?
                    || mcp_content::matches_http(filter, item.response.as_ref())?)
            },
            if include_details {
                Some(|item: &OrganizerItem| organizer_fields(item))
            } else {
                None
            },
        )
    }

    fn get_scanner_issues(
        &self,
        args: Option<&Map<String, Value>>,
        include_details: bool,
    ) -> Result<Value, String> {
        let issues = self.context.issues();
        paginate(
            args,
            &issues,
            |issue| issue_row(issue),
            |issue, filter| {
                let d = issue.details();
                Ok(filter.matches(&d.title)?
                    || filter.matches(&d.detail)?
                    || filter.matches(&d.background)?
                    || filter.matches(&d.remediation)?
                    || filter.matches(&d.evidence)?)
            },
            if include_details {
                Some(|issue: &Arc<Issue>| issue_fields(issue))
            } else {
                None
            },
        )
    }

    fn organizer_details(&self, args: Option<&Map<String, Value>>) -> Result<Value, String> {
        if !self.access_policy().allow_organizer {
            return Err("Organizer access denied by Kibo MCP policy.".to_string());
        }
        let index = required_integer(args, "index", 0)? as usize;
        let items = self.organizer_snapshot();
        let Some(item) = items.get(index) else {
            return Err("No Organizer item found for this index.".to_string());
        };
        let mut out = json!({
            "index": index,
            "item": organizer_row(item),
        });
        if let Some(map) = out.as_object_mut() {
            for (k, v) in organizer_fields(item) {
                map.insert(k.to_string(), v);
            }
        }
        Ok(tool_result(out))
    }

    fn issue_details(&self, args: Option<&Map<String, Value>>) -> Result<Value, String> {
        let index = required_integer(args, "index", 0)? as usize;
        let issues = self.context.issues();
        let Some(issue) = issues.get(index) else {
            return Err("No scanner finding found for this index.".to_string());
        };
        let mut out = json!({
            "index": index,
            "issue": issue_row(issue),
        });
        if let Some(map) = out.as_object_mut() {
            for (k, v) in issue_fields(issue) {
                map.insert(k.to_string(), v);
            }
        }
        Ok(tool_result(out))
    }

    fn generate_collaborator_payload(
        &self,
        args: Option<&Map<String, Value>>,
    ) -> Result<Value, String> {
        if let Some(map) = args {
            if map.keys().any(|k| k != "customData") {
                return Err("Invalid tool arguments.".to_string());
            }
        }
        let custom_data = match args.and_then(|m| m.get("customData")) {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| "Invalid tool arguments.".to_string())?,
            ),
        };
        let Some((host, correlation)) = self.bridge.collaborator_payload_host(custom_data) else {
            return Err(
                "Collaborator is not running. Start it in the Collaborator tab first.".to_string(),
            );
        };
        let Some((label, server)) = host.split_once('.') else {
            return Err("Collaborator host format is invalid.".to_string());
        };
        let payload_id = label.strip_prefix(&correlation).unwrap_or(label);
        Ok(tool_result(json!({
            "payload": format!("http://{host}/"),
            "payloadId": payload_id,
            "collaboratorServer": server,
        })))
    }

    fn collaborator_interactions(
        &self,
        args: Option<&Map<String, Value>>,
    ) -> Result<Value, String> {
        const ALLOWED: &[&str] = &["payloadId", "offset", "limit", "count"];
        if let Some(map) = args {
            if map.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
                return Err("Invalid tool arguments.".to_string());
            }
        }
        let payload_id = match args.and_then(|m| m.get("payloadId")) {
            None => None,
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| "Invalid tool arguments.".to_string())?;
                if s.trim().is_empty() {
                    return Err("Invalid tool arguments.".to_string());
                }
                Some(s)
            }
        };
        let count_mode = uses_count(args);
        if count_mode && args.is_some_and(|m| m.contains_key("limit")) {
            return Err("Invalid tool arguments.".to_string());
        }
        let offset = integer(args, "offset", 0)?;
        let limit = integer(args, if count_mode { "count" } else { "limit" }, 50)?;
        if offset < 0 || !(1..=200).contains(&limit) {
            return Err("Invalid tool arguments.".to_string());
        }
        let (correlation, mut interactions) = self
            .bridge
            .collaborator_interactions()
            .map_err(|err| format!("Collaborator polling failed: {err}"))?;
        if let Some(pid) = payload_id {
            let mut host = pid;
            if let Some((_, rest)) = host.split_once("://") {
                host = rest;
            }
            if let Some((before_slash, _)) = host.split_once('/') {
                host = before_slash;
            }
            if let Some((before_dot, _)) = host.split_once('.') {
                host = before_dot;
            }
            let target_nonce = if !correlation.is_empty() {
                host.strip_prefix(&correlation).unwrap_or(host)
            } else {
                host
            };
            interactions.retain(|item| item.nonce(Some(&correlation)) == target_nonce);
        }
        let mut normalized = Map::new();
        normalized.insert("offset".to_string(), json!(offset));
        normalized.insert("limit".to_string(), json!(limit));
        paginate(
            Some(&normalized),
            &interactions,
            interaction_row,
            |_, _| Ok(false),
            Some(|interaction: &Interaction| {
                vec![
                    ("fullId", json!(interaction.full_id)),
                    ("rawRequest", json!(interaction.raw_request)),
                    ("rawResponse", json!(interaction.raw_response)),
                ]
            }),
        )
    }

    fn output_project_options(&self, args: Option<&Map<String, Value>>) -> Result<Value, String> {
        require_empty(args)?;
        let s = &self.context.settings;
        let scope = self.context.scope();
        let include: Vec<Value> = scope.include.iter().map(scope_rule_json).collect();
        let exclude: Vec<Value> = scope.exclude.iter().map(scope_rule_json).collect();
        Ok(tool_result(json!({
            "project_options": {
                "keepAuditBodies": project_options::keep_audit_bodies(s),
                "bodyCapBytes": project_options::body_cap_bytes(s),
                "auditMemoryBytes": project_options::audit_memory_bytes(s),
                "webSocketMemoryBytes": project_options::ws_memory_bytes(s),
                "logOutOfScope": project_options::log_out_of_scope(s),
                "advancedScopeEditor": s.get_bool(project_options::SCOPE_ADVANCED, false),
                "targetScope": {
                    "include": include,
                    "exclude": exclude,
                }
            }
        })))
    }

    fn output_user_options(&self, args: Option<&Map<String, Value>>) -> Result<Value, String> {
        require_empty(args)?;
        let s = &self.context.settings;
        let default_font = format!("Monospaced {}pt", DEFAULT_FONT_SIZE as i32);
        Ok(tool_result(json!({
            "user_options": {
                "editorFont": s.get("editor.font", &default_font),
                "releaseChannel": s.get("updates.channel", "Stable"),
            }
        })))
    }

    fn set_project_options(&self, args: Option<&Map<String, Value>>) -> Result<Value, String> {
        if !self.access_policy().allow_config_editing {
            return Err(
                "Configuration editing is disabled in the MCP tab.".to_string(),
            );
        }
        let unwrapped = unwrap_options_json(args, "project_options")?;
        let Some(map) = unwrapped.as_object() else {
            return Err("Invalid tool arguments.".to_string());
        };
        if map.is_empty() {
            return Err("Invalid tool arguments.".to_string());
        }
        const ALLOWED: &[&str] = &[
            "advancedScopeEditor",
            "keepAuditBodies",
            "bodyCapBytes",
            "auditMemoryBytes",
            "webSocketMemoryBytes",
            "logOutOfScope",
        ];
        if map.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err("Invalid tool arguments.".to_string());
        }
        let s = &self.context.settings;
        let advanced = optional_bool(map, "advancedScopeEditor")?;
        let keep_audit = optional_bool(map, "keepAuditBodies")?;
        let log_out = optional_bool(map, "logOutOfScope")?;
        let body_cap_kb =
            optional_bytes_in_units(map, "bodyCapBytes", 0, 1_073_741_824, 1024, 1024)?;
        let audit_mb = optional_bytes_in_units(
            map,
            "auditMemoryBytes",
            1_048_576,
            1_073_741_824,
            1_048_576,
            1_048_576,
        )?;
        let ws_mb = optional_bytes_in_units(
            map,
            "webSocketMemoryBytes",
            1_048_576,
            1_073_741_824,
            1_048_576,
            1_048_576,
        )?;
        if let Some(v) = advanced {
            s.set_bool(project_options::SCOPE_ADVANCED, v)
                .map_err(|e| e.to_string())?;
        }
        if let Some(v) = keep_audit {
            s.set_bool(project_options::KEEP_AUDIT_BODIES, v)
                .map_err(|e| e.to_string())?;
        }
        if let Some(v) = body_cap_kb {
            s.set_int(project_options::BODY_CAP_KB, v)
                .map_err(|e| e.to_string())?;
        }
        if let Some(v) = audit_mb {
            s.set_int(project_options::AUDIT_MEMORY_MB, v)
                .map_err(|e| e.to_string())?;
        }
        if let Some(v) = ws_mb {
            s.set_int(project_options::WS_MEMORY_MB, v)
                .map_err(|e| e.to_string())?;
        }
        if let Some(v) = log_out {
            s.set_bool(project_options::LOG_OUT_OF_SCOPE, v)
                .map_err(|e| e.to_string())?;
        }
        self.output_project_options(None)
    }

    fn set_user_options(&self, args: Option<&Map<String, Value>>) -> Result<Value, String> {
        if !self.access_policy().allow_config_editing {
            return Err(
                "Configuration editing is disabled in the MCP tab.".to_string(),
            );
        }
        let unwrapped = unwrap_options_json(args, "user_options")?;
        let Some(map) = unwrapped.as_object() else {
            return Err("Invalid tool arguments.".to_string());
        };
        const ALLOWED: &[&str] = &["editorFontFamily", "editorFontSize", "releaseChannel"];
        if map.is_empty() || map.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err("Invalid tool arguments.".to_string());
        }
        let has_family = map.contains_key("editorFontFamily");
        let has_size = map.contains_key("editorFontSize");
        let channel = match map.get("releaseChannel") {
            Some(val) => {
                let s = val
                    .as_str()
                    .ok_or_else(|| "Invalid tool arguments.".to_string())?;
                if s != "Stable" && s != "Early Adopter" {
                    return Err("Invalid tool arguments.".to_string());
                }
                Some(s)
            }
            None => None,
        };
        if has_family != has_size || (!has_family && channel.is_none()) {
            return Err("Invalid tool arguments.".to_string());
        }
        let mut selected_font: Option<String> = None;
        if has_family {
            let size = integer(Some(map), "editorFontSize", 0)?;
            let family = map
                .get("editorFontFamily")
                .and_then(Value::as_str)
                .ok_or_else(|| "Invalid tool arguments.".to_string())?;
            if !(6..=40).contains(&size) {
                return Err("Invalid tool arguments.".to_string());
            }
            for candidate in self.bridge.available_font_families() {
                if candidate.eq_ignore_ascii_case(family) {
                    selected_font = Some(format!("{candidate} {size}pt"));
                    break;
                }
            }
            if selected_font.is_none() {
                return Err("Editor font family is not installed.".to_string());
            }
        }
        if let Some(font) = selected_font {
            self.context
                .settings
                .set("editor.font", &font)
                .map_err(|e| e.to_string())?;
        }
        if let Some(ch) = channel {
            self.context
                .settings
                .set("updates.channel", ch)
                .map_err(|e| e.to_string())?;
        }
        self.output_user_options(None)
    }

    fn set_task_execution_state(&self, args: Option<&Map<String, Value>>) -> Result<Value, String> {
        let map = args.ok_or_else(|| "Invalid tool arguments.".to_string())?;
        if map.len() != 1 {
            return Err("Invalid tool arguments.".to_string());
        }
        let running = map
            .get("running")
            .and_then(Value::as_bool)
            .ok_or_else(|| "Invalid tool arguments.".to_string())?;
        let changed = if running {
            self.bridge.resume_all_tasks()
        } else {
            self.bridge.pause_all_tasks()
        };
        if !changed {
            return Err("The task dashboard is not available in this session.".to_string());
        }
        Ok(tool_result(json!({ "running": running })))
    }

    fn set_proxy_intercept_state(
        &self,
        args: Option<&Map<String, Value>>,
    ) -> Result<Value, String> {
        let map = args.ok_or_else(|| "Invalid tool arguments.".to_string())?;
        if map.len() != 1 {
            return Err("Invalid tool arguments.".to_string());
        }
        let intercepting = map
            .get("intercepting")
            .and_then(Value::as_bool)
            .ok_or_else(|| "Invalid tool arguments.".to_string())?;
        if !self.bridge.set_proxy_intercepting(intercepting) {
            return Err("The proxy tool is not available in this session.".to_string());
        }
        Ok(tool_result(json!({ "intercepting": intercepting })))
    }

    fn active_editor_contents(&self, args: Option<&Map<String, Value>>) -> Result<Value, String> {
        require_empty(args)?;
        let msg = self.bridge.active_editor_message()?;
        Ok(tool_result(json!({
            "message": mcp_content::format_message(Some(&msg))
        })))
    }

    fn set_active_editor_contents(
        &self,
        args: Option<&Map<String, Value>>,
    ) -> Result<Value, String> {
        let map = args.ok_or_else(|| "Invalid tool arguments.".to_string())?;
        if map.len() != 1 {
            return Err("Invalid tool arguments.".to_string());
        }
        let text = map
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| "Invalid tool arguments.".to_string())?;
        self.bridge.set_active_editor_text(text)?;
        Ok(tool_result(json!({
            "updated": true,
            "length": text.encode_utf16().count(),
        })))
    }

    fn random_string(&self, args: Option<&Map<String, Value>>) -> Result<Value, String> {
        let map = args.ok_or_else(|| "Invalid tool arguments.".to_string())?;
        let length = integer(Some(map), "length", 0)?;
        let chars_a = map.get("characters").and_then(Value::as_str);
        let chars_b = map.get("characterSet").and_then(Value::as_str);
        let exact_keys = (map.len() == 2)
            && map.contains_key("length")
            && ((chars_a.is_some() && chars_b.is_none())
                || (chars_a.is_none() && chars_b.is_some()));
        if !(1..=65_536).contains(&length) || !exact_keys {
            return Err("Invalid tool arguments.".to_string());
        }
        let charset = chars_a.or(chars_b).unwrap_or_default();
        let alphabet: Vec<char> = charset.chars().collect();
        if alphabet.is_empty() {
            return Err("Invalid tool arguments.".to_string());
        }
        let count = length as usize;
        let random_bytes = self.entropy.next_bytes(count * 4);
        let mut out = String::with_capacity(count);
        for chunk in random_bytes.chunks_exact(4) {
            let num = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as usize;
            out.push(alphabet[num % alphabet.len()]);
        }
        Ok(text_result(&out))
    }

}

impl Drop for McpServer {
    fn drop(&mut self) {
        self.close();
    }
}

pub fn protocol_version(request: &Value) -> Option<&str> {
    request
        .get("params")?
        .get("_meta")?
        .get("io.modelcontextprotocol/protocolVersion")?
        .as_str()
}

pub fn routed_name(request: &Value) -> Option<&str> {
    let params = request.get("params")?;
    let method = request.get("method").and_then(Value::as_str);
    let key = if method == Some("resources/read") {
        "uri"
    } else {
        "name"
    };
    params.get(key)?.as_str()
}

pub fn requires_name(method: &str) -> bool {
    matches!(method, "tools/call" | "resources/read" | "prompts/get")
}

fn header_lookup<'a>(headers: &'a HashMap<String, String>, lower_name: &str) -> Option<&'a str> {
    if let Some(v) = headers.get(lower_name) {
        return Some(v.as_str());
    }
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(lower_name))
        .map(|(_, v)| v.as_str())
}

fn decode_header_name(header: &str) -> Option<String> {
    if let Some(rest) = header.strip_prefix("=?base64?") {
        if let Some(b64) = rest.strip_suffix("?=") {
            let bytes = STANDARD.decode(b64.as_bytes()).ok()?;
            return String::from_utf8(bytes).ok();
        }
    }
    Some(header.to_string())
}

fn is_valid_host(host: &str, expected_port: u16) -> bool {
    let Some((hostname, port_str)) = host.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    port == expected_port
        && (hostname.eq_ignore_ascii_case("127.0.0.1")
            || hostname.eq_ignore_ascii_case("localhost"))
}

fn is_valid_referer(referer: &str) -> bool {
    let Ok(url) = url::Url::parse(referer) else {
        return false;
    };
    matches!(
        url.host_str().map(str::to_ascii_lowercase).as_deref(),
        Some("127.0.0.1") | Some("localhost")
    )
}

fn is_browser_user_agent(user_agent: Option<&str>) -> bool {
    let Some(ua) = user_agent else {
        return false;
    };
    let lower = ua.to_ascii_lowercase();
    [
        "mozilla/",
        "chrome/",
        "safari/",
        "webkit/",
        "gecko/",
        "firefox/",
        "edge/",
        "opera/",
        "browser",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn initialize_result(params: Option<&Value>) -> Value {
    let requested = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);
    let version = match requested {
        Some(v) if VERSIONS.contains(&v) => v,
        _ => VERSION,
    };
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "kibo", "version": "1.0.0" },
    })
}

fn unsupported_version(id: &Value, version: &str) -> Reply {
    Reply {
        status: 400,
        body: Some(
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32022,
                    "message": "Unsupported protocol version",
                    "data": {
                        "supported": SUPPORTED_VERSIONS,
                        "requested": version,
                    }
                }
            })
            .to_string(),
        ),
    }
}

fn error_json(id: &Value, code: i32, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
    .to_string()
}

fn tool_result(payload: Value) -> Value {
    let text = payload.to_string();
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
    })
}

fn text_result(text: &str) -> Value {
    tool_result(json!({ "text": text }))
}

fn tool_error(message: &str) -> Value {
    json!({
        "isError": true,
        "content": [{ "type": "text", "text": message }],
    })
}

fn uses_count(args: Option<&Map<String, Value>>) -> bool {
    args.is_some_and(|m| m.contains_key("count"))
}

fn require_empty(args: Option<&Map<String, Value>>) -> Result<(), String> {
    if args.is_some_and(|m| !m.is_empty()) {
        return Err("Invalid tool arguments.".to_string());
    }
    Ok(())
}

fn integer(args: Option<&Map<String, Value>>, field: &str, fallback: i64) -> Result<i64, String> {
    let Some(map) = args else {
        return Ok(fallback);
    };
    let Some(val) = map.get(field) else {
        return Ok(fallback);
    };
    val.as_i64()
        .ok_or_else(|| "Invalid tool arguments.".to_string())
}

fn required_integer(
    args: Option<&Map<String, Value>>,
    field: &str,
    minimum: i64,
) -> Result<i64, String> {
    let map = args.ok_or_else(|| "Invalid tool arguments.".to_string())?;
    if map.len() != 1 || !map.contains_key(field) {
        return Err("Invalid tool arguments.".to_string());
    }
    let val = integer(Some(map), field, -1)?;
    if val < minimum {
        return Err("Invalid tool arguments.".to_string());
    }
    Ok(val)
}

fn optional_bool(map: &Map<String, Value>, field: &str) -> Result<Option<bool>, String> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    val.as_bool()
        .map(Some)
        .ok_or_else(|| "Invalid tool arguments.".to_string())
}

fn optional_bytes_in_units(
    map: &Map<String, Value>,
    field: &str,
    minimum: i64,
    maximum: i64,
    multiple: i64,
    unit: i64,
) -> Result<Option<i32>, String> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    let bytes = val
        .as_i64()
        .ok_or_else(|| "Invalid tool arguments.".to_string())?;
    if bytes < minimum || bytes > maximum || bytes % multiple != 0 {
        return Err("Invalid tool arguments.".to_string());
    }
    i32::try_from(bytes / unit)
        .map(Some)
        .map_err(|_| "Invalid tool arguments.".to_string())
}

fn unwrap_options_json(args: Option<&Map<String, Value>>, wrapper: &str) -> Result<Value, String> {
    let map = args.ok_or_else(|| "Invalid tool arguments.".to_string())?;
    if !map.contains_key("json") {
        return Ok(Value::Object(map.clone()));
    }
    if map.len() != 1 {
        return Err("Invalid tool arguments.".to_string());
    }
    let raw = map
        .get("json")
        .and_then(Value::as_str)
        .ok_or_else(|| "Invalid tool arguments.".to_string())?;
    let parsed: Value =
        serde_json::from_str(raw).map_err(|_| "Invalid tool arguments.".to_string())?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| "Invalid tool arguments.".to_string())?;
    if let Some(nested) = obj.get(wrapper) {
        if obj.len() != 1 || !nested.is_object() {
            return Err("Invalid tool arguments.".to_string());
        }
        return Ok(nested.clone());
    }
    Ok(parsed)
}

fn compat_page(
    args: Option<&Map<String, Value>>,
    regex: bool,
) -> Result<Map<String, Value>, String> {
    let map = args.ok_or_else(|| "Invalid tool arguments.".to_string())?;
    let count = integer(Some(map), "count", 0)?;
    let offset = integer(Some(map), "offset", -1)?;
    let expected_keys = if regex { 3 } else { 2 };
    if count < 1
        || offset < 0
        || map.len() != expected_keys
        || !map.contains_key("count")
        || !map.contains_key("offset")
        || (regex && !map.contains_key("regex"))
    {
        return Err("Invalid tool arguments.".to_string());
    }
    let pattern = if regex {
        map.get("regex")
            .and_then(Value::as_str)
            .ok_or_else(|| "Invalid tool arguments.".to_string())?
    } else {
        ""
    };
    let mut normalized = Map::new();
    normalized.insert("offset".to_string(), json!(offset));
    normalized.insert("limit".to_string(), json!(count));
    normalized.insert("search".to_string(), json!(pattern));
    normalized.insert("regex".to_string(), json!(regex));
    normalized.insert("searchContent".to_string(), json!(true));
    Ok(normalized)
}

fn paginate<T>(
    args: Option<&Map<String, Value>>,
    entries: &[T],
    row: impl Fn(&T) -> Value,
    content_filter: impl Fn(&T, &SearchFilter) -> Result<bool, String>,
    details: Option<impl Fn(&T) -> Vec<(&'static str, Value)>>,
) -> Result<Value, String> {
    const ALLOWED: &[&str] = &[
        "offset",
        "limit",
        "count",
        "search",
        "regex",
        "searchContent",
    ];
    if let Some(map) = args {
        if map.keys().any(|k| !ALLOWED.contains(&k.as_str()))
            || (uses_count(Some(map)) && map.contains_key("limit"))
        {
            return Err("Invalid tool arguments.".to_string());
        }
    }
    let offset = integer(args, "offset", 0)? as usize;
    let limit_key = if uses_count(args) { "count" } else { "limit" };
    let limit_i = integer(args, limit_key, 50)?;
    if !(1..=200).contains(&limit_i) {
        return Err("Invalid tool arguments.".to_string());
    }
    let limit = limit_i as usize;
    let search = match args.and_then(|m| m.get("search")) {
        None => "",
        Some(v) => v
            .as_str()
            .ok_or_else(|| "Invalid tool arguments.".to_string())?,
    };
    let regex_flag = optional_bool_map(args, "regex")?;
    let search_content = optional_bool_map(args, "searchContent")?;
    let filter = if regex_flag {
        if search.len() > crate::mcp::mcp_search::MAX_REGEX_LEN {
            return Err("Invalid tool arguments.".to_string());
        }
        let compiled = regex::RegexBuilder::new(search)
            .case_insensitive(true)
            .size_limit(1 << 20)
            .dfa_size_limit(1 << 20)
            .build()
            .map_err(|_| "Invalid tool arguments.".to_string())?;
        SearchFilter::with_custom(Arc::new(move |text: &str| Ok(compiled.is_match(text))))
    } else {
        SearchFilter::compile(search, false).map_err(|_| "Invalid tool arguments.".to_string())?
    };

    let mut items = Vec::new();
    let mut total = if search.is_empty() { entries.len() } else { 0 };
    let first = if search.is_empty() {
        offset.min(entries.len())
    } else {
        0
    };
    let end = if search.is_empty() {
        first + limit.min(entries.len() - first)
    } else {
        entries.len()
    };

    for (index, entry) in entries.iter().enumerate().take(end).skip(first) {
        let row_val = row(entry);
        let row_str = row_val.to_string();
        if !search.is_empty() {
            let meta_hit = filter
                .matches(&row_str)
                .map_err(|_| "Invalid tool arguments.".to_string())?;
            let content_hit = if !meta_hit && search_content {
                content_filter(entry, &filter).map_err(|_| "Invalid tool arguments.".to_string())?
            } else {
                false
            };
            if !meta_hit && !content_hit {
                continue;
            }
            let cur = total;
            total += 1;
            if cur < offset || items.len() == limit {
                continue;
            }
        }
        let mut item = Map::new();
        item.insert("index".to_string(), json!(index));
        if let Some(row_map) = row_val.as_object() {
            for (k, v) in row_map {
                item.insert(k.clone(), v.clone());
            }
        }
        if let Some(ref extra_fn) = details {
            for (k, v) in extra_fn(entry) {
                item.insert(k.to_string(), v);
            }
        }
        items.push(Value::Object(item));
    }

    let next_offset = offset + items.len();
    let next_val = if next_offset < total {
        json!(next_offset)
    } else {
        Value::Null
    };
    Ok(tool_result(json!({
        "items": items,
        "total": total,
        "nextOffset": next_val,
    })))
}

fn optional_bool_map(args: Option<&Map<String, Value>>, key: &str) -> Result<bool, String> {
    let Some(map) = args else {
        return Ok(false);
    };
    let Some(val) = map.get(key) else {
        return Ok(false);
    };
    val.as_bool()
        .ok_or_else(|| "Invalid tool arguments.".to_string())
}

fn system_time_ms(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

fn organizer_row(item: &OrganizerItem) -> Value {
    let mut row = json!({
        "caption": item.caption,
        "collection": item.collection(),
        "sourceTool": item.source_tool,
        "status": item.status_label(),
        "host": item.host(),
        "path": item.path(),
        "time": system_time_ms(item.time),
    });
    if let Some(id) = item.transaction_id.as_deref()
        && let Some(obj) = row.as_object_mut()
    {
        obj.insert("transactionId".to_string(), json!(id));
    }
    row
}

fn issue_row(issue: &Issue) -> Value {
    let d = issue.details();
    json!({
        "title": d.title,
        "severity": issue.severity_label(),
        "confidence": d.confidence.label(),
        "origin": d.service.as_ref().map_or_else(String::new, HttpService::url),
        "path": d.path,
        "time": system_time_ms(issue.time),
    })
}

fn interaction_row(interaction: &Interaction) -> Value {
    json!({
        "protocol": interaction.protocol,
        "remoteAddress": interaction.remote_address,
        "timestamp": interaction.timestamp,
        "queryType": interaction.query_type,
        "receivedAt": interaction.received_at,
    })
}

fn exchange_fields(
    request: Option<&HttpMessage>,
    response: Option<&HttpMessage>,
) -> Vec<(&'static str, Value)> {
    vec![
        ("request", mcp_content::format_message(request)),
        ("response", mcp_content::format_message(response)),
    ]
}

fn organizer_fields(item: &OrganizerItem) -> Vec<(&'static str, Value)> {
    let mut fields = exchange_fields(item.request.as_ref(), item.response.as_ref());
    fields.push(("notes", json!(item.notes)));
    fields
}

fn issue_fields(issue: &Issue) -> Vec<(&'static str, Value)> {
    let d = issue.details();
    let request_responses = if d.request.is_some() || d.response.is_some() {
        vec![json!({
            "request": mcp_content::format_message(d.request.as_ref()),
            "response": mcp_content::format_message(d.response.as_ref()),
            "notes": issue.comment,
        })]
    } else {
        Vec::new()
    };
    vec![
        ("detail", json!(d.detail)),
        ("background", json!(d.background)),
        ("remediation", json!(d.remediation)),
        ("references", json!(d.references)),
        ("evidence", json!(d.evidence)),
        ("cwe", json!(d.cwe)),
        ("wasc", json!(d.wasc)),
        ("tags", json!(d.tags)),
        ("falsePositive", json!(issue.false_positive)),
        ("requestResponses", Value::Array(request_responses)),
        ("collaboratorInteractions", json!([])),
    ]
}

fn scope_rule_json(rule: &Rule) -> Value {
    match &rule.condition {
        Match::Prefix { url, subdomains } => json!({
            "enabled": rule.enabled,
            "protocol": url.scheme(),
            "host": url.host_str().unwrap_or_default(),
            "port": url.port().map(|p| p.to_string()).unwrap_or_default(),
            "file": url.path(),
            "prefix": url.as_str(),
            "subdomains": subdomains,
        }),
        Match::Advanced {
            protocol,
            host,
            port,
            file,
        } => json!({
            "enabled": rule.enabled,
            "protocol": protocol,
            "host": host.source(),
            "port": port.source(),
            "file": file.source(),
            "prefix": Value::Null,
            "subdomains": false,
        }),
    }
}

fn text_argument(args: Option<&Map<String, Value>>) -> Result<String, String> {
    let map = args.ok_or_else(|| "Invalid tool arguments.".to_string())?;
    let text = map.get("text").and_then(Value::as_str);
    let content = map.get("content").and_then(Value::as_str);
    let exact = map.len() == 1
        && ((text.is_some() && content.is_none()) || (text.is_none() && content.is_some()));
    if !exact {
        return Err("Invalid tool arguments.".to_string());
    }
    Ok(text.or(content).unwrap_or_default().to_string())
}

fn form_url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(char::from(b))
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn form_url_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                decoded.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("Invalid tool arguments.".to_string());
                }
                let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| "Invalid tool arguments.".to_string())?;
                let val = u8::from_str_radix(hex_str, 16)
                    .map_err(|_| "Invalid tool arguments.".to_string())?;
                decoded.push(val);
                i += 3;
            }
            other => {
                decoded.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8(decoded).map_err(|_| "Invalid tool arguments.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::issue::{Confidence, IssueDetails, Severity};

    #[test]
    fn discovery_matches_the_runtime_catalog() {
        let context = Arc::new(SuiteContext::new(Arc::default()).unwrap());
        let mut server = McpServer::new_offline(context, Arc::new(DefaultMcpBridge));
        for text_only in [false, true] {
            server.text_only = text_only;
            let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
            let reply = server.dispatch(&request.to_string(), &HashMap::new());
            assert_eq!(reply.status, 200);
            let rpc: Value = serde_json::from_str(&reply.body.unwrap()).unwrap();
            let tools = rpc["result"]["tools"].as_array().unwrap();
            let names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
            let unique: std::collections::HashSet<_> = names.iter().collect();
            assert_eq!(names.len(), unique.len());
            assert!(
                names
                    .iter()
                    .copied()
                    .eq(tool_catalog(text_only).map(|t| t.name))
            );
            if text_only {
                assert_eq!(names, TEXT_TOOLS);
            } else {
                assert_eq!(names.len(), TOOLS.len());
            }
            println!(
                "tools/list (text_only={text_only}) returned {} unique tools",
                unique.len()
            );
        }
    }

    #[test]
    fn normalize_http_content_fixes_prelude_and_preserves_body_verbatim() {
        let escaped = r#"POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{"msg":"line1\nline2\\r\\n"}"#;
        let normalized = normalize_http_content(escaped);
        assert_eq!(
            normalized,
            "POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{\"msg\":\"line1\\nline2\\\\r\\\\n\"}"
        );
        let bare_lf = "GET / HTTP/1.1\nHost: a.b\n\nhello\nworld";
        assert_eq!(
            normalize_http_content(bare_lf),
            "GET / HTTP/1.1\r\nHost: a.b\r\n\r\nhello\nworld"
        );
    }

    #[test]
    fn access_policy_wildcards_and_data_gates_work() {
        assert!(is_valid_auto_approve_target("example.com"));
        assert!(is_valid_auto_approve_target("example.com:8443"));
        assert!(is_valid_auto_approve_target("*.api.example.com"));
        assert!(is_valid_auto_approve_target("[::1]:8080"));
        assert!(!is_valid_auto_approve_target("*.bad.*.com"));
        assert!(!is_valid_auto_approve_target("bad host"));
        assert!(!is_valid_auto_approve_target("host:0"));

        let policy = McpAccessPolicy {
            auto_approve_targets: vec!["*.example.com".into(), "127.0.0.1:9000".into()],
            ..McpAccessPolicy::desktop_default()
        };
        assert!(policy.is_target_auto_approved("sub.example.com", 443));
        assert!(policy.is_target_auto_approved("a.b.example.com", 80));
        assert!(!policy.is_target_auto_approved("example.com", 443));
        assert!(!policy.is_target_auto_approved("evil-example.com", 443));
        assert!(policy.is_target_auto_approved("127.0.0.1", 9000));
        assert!(!policy.is_target_auto_approved("127.0.0.1", 9001));

        let ctx = Arc::new(SuiteContext::new(Arc::default()).unwrap());
        let server = McpServer::new_offline(ctx, Arc::new(DefaultMcpBridge));
        server.set_access_policy(policy);
        let call = |name: &str, args: Value| -> Value {
            let req = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}).to_string();
            let reply = server.dispatch(&req, &HashMap::new());
            serde_json::from_str::<Value>(&reply.body.unwrap()).unwrap()["result"].take()
        };
        assert_eq!(call("search_http_proxy", json!({}))["isError"], true);
        assert_eq!(call("search_websocket_proxy", json!({}))["isError"], true);
        assert_eq!(call("get_http_traffics", json!({}))["isError"], true);
        assert_eq!(call("send_http1_request", json!({}))["isError"], true);
        assert_eq!(call("get_organizer_items", json!({}))["isError"], true);
        assert_eq!(
            call("set_project_options", json!({"logOutOfScope": true}))["isError"],
            true
        );
    }

    #[test]
    fn rebinding_guards_and_request_limit_match_burp_security_baseline() {
        assert_eq!(REQUEST_LIMIT, 1024 * 1024);
        assert!(is_valid_host("127.0.0.1:9876", 9876));
        assert!(is_valid_host("localhost:9876", 9876));
        assert!(!is_valid_host("evil.example:9876", 9876));
        assert!(!is_valid_host("127.0.0.1:9999", 9876));
        assert!(is_valid_referer("http://127.0.0.1:9876/"));
        assert!(is_valid_referer("http://localhost:3000/app"));
        assert!(!is_valid_referer("https://evil.example/"));
        assert!(is_browser_user_agent(Some("Mozilla/5.0 Chrome/120.0")));
        assert!(!is_browser_user_agent(Some("codex-mcp-client/1.0")));
        assert!(!is_browser_user_agent(None));
    }

    #[test]
    fn scanner_issues_include_request_responses_and_support_word_boundary_regex() {
        let ctx = Arc::new(SuiteContext::new(Arc::default()).unwrap());
        let issue = IssueDetails {
            title: "SQL Injection".into(),
            severity: Severity::High,
            confidence: Confidence::Certain,
            service: Some(HttpService::new("app.example", 443, true)),
            path: "/login".into(),
            detail: "Injected token marker_xyz in username".into(),
            remediation: "Use parameterized queries".into(),
            request: Some(HttpMessage::new(b"GET /login HTTP/1.1\r\nHost: app.example\r\n\r\n".to_vec())),
            response: Some(HttpMessage::new(b"HTTP/1.1 500 Internal\r\nContent-Length: 3\r\n\r\nerr".to_vec())),
            evidence: "syntax error".into(),
            ..Default::default()
        }
        .build();
        ctx.add_issue(issue);
        let server = McpServer::new_offline(ctx, Arc::new(DefaultMcpBridge));
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_scanner_issues",
                "arguments": {
                    "search": r"\bmarker_xyz\b",
                    "regex": true,
                    "searchContent": true
                }
            }
        })
        .to_string();
        let body = server.dispatch(&req, &HashMap::new()).body.unwrap();
        let result = &serde_json::from_str::<Value>(&body).unwrap()["result"]["structuredContent"];
        assert_eq!(result["total"], 1);

        let detail_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "get_scanner_issue", "arguments": { "index": 0 } }
        })
        .to_string();
        let d_body = server.dispatch(&detail_req, &HashMap::new()).body.unwrap();
        let d_res = &serde_json::from_str::<Value>(&d_body).unwrap()["result"]["structuredContent"];
        assert_eq!(d_res["evidence"], "syntax error");
        assert_eq!(d_res["requestResponses"].as_array().unwrap().len(), 1);
        assert!(d_res["collaboratorInteractions"].is_array());
    }

    #[test]
    fn hydrate_context_from_project_populates_http_ws_and_issues() {
        let mut project = crate::Project::from_har(
            br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://app.example/one"},"response":{"status":200,"content":{"text":"hello"}}}]}}"#,
        )
        .unwrap();
        project.entries[0].frames.push(crate::core::WebSocketFrame {
            direction: "send".into(),
            opcode: 1,
            data: "ws-ping".into(),
            ..Default::default()
        });
        project.issues.push(crate::reports::Issue {
            title: "XSS".into(),
            severity: "Medium".into(),
            ..Default::default()
        });
        let ctx = Arc::new(SuiteContext::new(Arc::default()).unwrap());
        hydrate_context_from_project(&ctx, &project);
        assert_eq!(ctx.store.lock().unwrap().all().len(), 1);
        assert_eq!(ctx.ws_store.lock().unwrap().all().len(), 1);
        assert_eq!(ctx.issues().len(), 1);
    }

    #[test]
    fn agent_tools_replace_overlapping_mcp_tools_and_are_callable() {
        let mut project = crate::Project::from_har(
            br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://app.example/api/ping"},"response":{"status":200,"content":{"text":"pong"}}}]}}"#,
        )
        .unwrap();
        project.entries[0].frames.push(crate::core::WebSocketFrame {
            direction: "send".into(),
            opcode: 1,
            data: "hello-ws".into(),
            ..Default::default()
        });
        let ctx = Arc::new(SuiteContext::new(Arc::default()).unwrap());
        hydrate_context_from_project(&ctx, &project);
        let server = McpServer::new_offline(ctx, Arc::new(DefaultMcpBridge));

        let list_req = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string();
        let list_body = server.dispatch(&list_req, &HashMap::new()).body.unwrap();
        let tools = serde_json::from_str::<Value>(&list_body).unwrap()["result"]["tools"]
            .as_array()
            .unwrap()
            .clone();
        let names: std::collections::HashSet<&str> = tools
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();

        // Kibo Agent tools are exposed in MCP.
        for expected in [
            "save_memory",
            "read_memory",
            "find_memory",
            "save_web_memory",
            "fetch_web_assets",
            "read_web_memory",
            "find_web_memory",
            "search_http_proxy",
            "search_websocket_proxy",
            "get_http_full",
            "get_websocket_full",
            "set_http_to_repeater",
            "edit_repeater_request",
            "send_repeater_http",
            "set_http_to_intruder",
            "configure_intruder",
            "test_endpoint",
        ] {
            assert!(names.contains(expected), "missing agent tool {expected}");
        }
        // Overlapping legacy MCP duplicates are removed.
        for removed in [
            "get_http_traffics",
            "get_proxy_http_history",
            "get_proxy_http_history_regex",
            "get_websocket_traffics",
            "get_http_traffic",
            "get_websocket_traffic",
            "create_repeater",
            "create_repeater_tab",
            "create_repeater_tab_http2",
            "send_to_intruder",
            "send_http1_request",
            "send_http2_request",
        ] {
            assert!(!names.contains(removed), "duplicate tool {removed} should be removed");
        }

        // Calling Agent tools via MCP executes cleanly.
        let search_req = json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"search_http_proxy","arguments":{"query":"ping"}}
        })
        .to_string();
        let search_body = server.dispatch(&search_req, &HashMap::new()).body.unwrap();
        let search_res = &serde_json::from_str::<Value>(&search_body).unwrap()["result"]["structuredContent"];
        assert_eq!(search_res["total"], 1);
        assert_eq!(search_res["entries"][0]["id"], 1);

        let full_req = json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{"name":"get_http_full","arguments":{"id":1}}
        })
        .to_string();
        let full_body = server.dispatch(&full_req, &HashMap::new()).body.unwrap();
        let full_res = &serde_json::from_str::<Value>(&full_body).unwrap()["result"]["structuredContent"];
        assert_eq!(full_res["status"], 200);
    }
}
