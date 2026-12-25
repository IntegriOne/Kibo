//! Line-delimited JSON-RPC 2.0 (NDJSON) protocol types between Kibo host and IPC extensions.
use super::manifest::Permission;
use super::ui_tree::{TableRow, UiEventKind, UiNode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const JSONRPC_VERSION: &str = "2.0";

/// Maximum body preview characters sent inline with `event.http_completed`.
/// Full bodies can be fetched lazily via `exchange.get_body`.
pub const INLINE_BODY_PREVIEW_CHARS: usize = 4_096;

/// Outbound JSON-RPC 2.0 request or notification (Host -> Extension).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcOutbound {
    pub jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl RpcOutbound {
    pub fn notification(method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id: None,
            method: method.into(),
            params: Some(params),
        }
    }

    pub fn request(id: Value, method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id: Some(id),
            method: method.into(),
            params: Some(params),
        }
    }
}

/// Outbound JSON-RPC 2.0 response (Host -> Extension reply to an extension request).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcResponseOutbound {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcErrorObject>,
}

impl RpcResponseOutbound {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: None,
            error: Some(RpcErrorObject {
                code,
                message: message.into(),
            }),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcErrorObject {
    pub code: i32,
    pub message: String,
}

/// Inbound JSON-RPC 2.0 frame parsed from extension stdout.
#[derive(Clone, Debug, Deserialize)]
pub struct RpcInbound {
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error: Option<RpcErrorObject>,
}

/// Handshake payload sent immediately after spawning the extension process.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InitParams {
    pub api_version: u32,
    pub kibo_version: String,
    pub extension_id: String,
    pub project_name: String,
    pub project_profile: String,
    pub saved_state: Value,
}

/// Lightweight HTTP exchange notification dispatched asynchronously to subscribed extensions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpExchangeEvent {
    pub index: usize,
    #[serde(default)]
    pub transaction_id: Option<String>,
    pub method: String,
    pub url: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub content_type: String,
    pub response_bytes: usize,
    pub in_scope: bool,
    pub source_tool: String,
    #[serde(default)]
    pub request_headers: Vec<(String, String)>,
    #[serde(default)]
    pub response_headers: Vec<(String, String)>,
    #[serde(default)]
    pub request_preview: String,
    #[serde(default)]
    pub response_preview: String,
}

impl HttpExchangeEvent {
    /// Build a lightweight, preview-bounded IPC event from a recorded Kibo `Entry`.
    pub fn from_entry(index: usize, entry: &crate::core::Entry, in_scope: bool) -> Self {
        let request_headers = parse_headers(&entry.request);
        let response_headers = parse_headers(&entry.response);
        let content_type = response_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let host = entry.url.host_str().unwrap_or("").to_owned();
        let path = entry.url.path().to_owned();
        Self {
            index,
            transaction_id: entry.transaction_id.clone(),
            method: entry.method.clone(),
            url: entry.url.to_string(),
            host,
            path,
            status: entry.status,
            content_type,
            response_bytes: entry.response_len(),
            in_scope,
            source_tool: entry.source_tool().to_owned(),
            request_headers,
            response_headers,
            request_preview: truncate_chars(&entry.request, INLINE_BODY_PREVIEW_CHARS),
            response_preview: truncate_chars(&entry.response, INLINE_BODY_PREVIEW_CHARS),
        }
    }
}

/// Project switch notification sent when the user opens/switches projects.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProjectSwitchedEvent {
    pub project_name: String,
    pub project_profile: String,
    pub saved_state: Value,
}

/// UI interaction event dispatched from Kibo's Iced renderer to the extension.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UiEventParams {
    pub surface_id: String,
    pub action_id: String,
    pub kind: UiEventKind,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub checked: Option<bool>,
    #[serde(default)]
    pub row_id: Option<String>,
}

/// Synchronous HTTP hook payload (fail-open with strict timeout).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpHookParams {
    pub url: String,
    pub method: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: String,
}

/// Synchronous HTTP hook response from an extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHookResult {
    /// `"pass"`, `"modify"`, or `"drop"`.
    #[serde(default = "default_pass")]
    pub action: String,
    #[serde(default)]
    pub headers: Option<Vec<(String, String)>>,
    #[serde(default)]
    pub body: Option<String>,
}

fn default_pass() -> String {
    "pass".to_owned()
}

/// Issue submitted by an extension via `issues.add`.
#[derive(Clone, Debug, Deserialize)]
pub struct ExtIssue {
    pub title: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub evidence: String,
}

/// Repeater draft request submitted by an extension via `repeater.send`.
#[derive(Clone, Debug, Deserialize)]
pub struct ExtRepeaterRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub target_origin: Option<String>,
    pub raw_request: String,
}

/// Organizer note/item submitted by an extension via `organizer.add`.
#[derive(Clone, Debug, Deserialize)]
pub struct ExtOrganizerItem {
    #[serde(default)]
    pub entry_index: Option<usize>,
    #[serde(default)]
    pub collection: Option<String>,
    #[serde(default)]
    pub notes: String,
}

/// Validated, capability-checked host actions emitted by an extension to the UI/application layer.
#[derive(Clone, Debug)]
pub enum HostAction {
    UiToast {
        level: String,
        message: String,
    },
    AddIssue(ExtIssue),
    AddOrganizerItem(ExtOrganizerItem),
    SendToRepeater(ExtRepeaterRequest),
    SetProjectState {
        value: Value,
    },
    GetProjectState {
        rpc_id: Value,
    },
    GetExchangeBody {
        rpc_id: Value,
        index: usize,
        side: String,
    },
    PermissionDenied {
        method: String,
        required: Permission,
    },
    /// Internal UI update applied directly by `ExtensionHost` during `poll_all`.
    UiUpdated {
        surface_id: String,
    },
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct UiRenderParams {
    #[serde(default = "default_surface_id")]
    pub surface_id: String,
    #[serde(default)]
    pub title: String,
    pub root: UiNode,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct UiAppendTableRowsParams {
    #[serde(default = "default_surface_id")]
    pub surface_id: String,
    pub table_id: String,
    #[serde(default)]
    pub rows: Vec<TableRow>,
    #[serde(default)]
    pub max_rows: Option<usize>,
}

fn default_surface_id() -> String {
    "main".to_owned()
}

pub fn parse_headers(raw_http: &str) -> Vec<(String, String)> {
    let head = raw_http
        .split("\r\n\r\n")
        .next()
        .or_else(|| raw_http.split("\n\n").next())
        .unwrap_or("");
    let mut headers = Vec::new();
    for line in head.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), val.trim().to_owned()));
        }
    }
    headers
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in text.chars().enumerate() {
        if i >= max_chars {
            out.push_str("\n...[truncated]");
            break;
        }
        out.push(ch);
    }
    out
}
