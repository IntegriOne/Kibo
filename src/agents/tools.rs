//! Unified Kibo tool schemas, risk classification, and redaction helpers for Agent Chat.

use super::providers::Format;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::LazyLock;

pub const MAX_TOOL_OUTPUT_BYTES: usize = 24 * 1024;
pub const MAX_HTTP_BODY_PREVIEW: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    ReadOnly,
    MutateWorkspace,
    NetworkActive,
    DestructiveOrDisk,
}

impl RiskTier {
    pub fn label(self) -> &'static str {
        match self {
            Self::ReadOnly => "Read-only",
            Self::MutateWorkspace => "Workspace change",
            Self::NetworkActive => "Active network action",
            Self::DestructiveOrDisk => "Project / disk action",
        }
    }

    pub fn requires_confirmation(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }
}

#[derive(Clone, Debug)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub risk: RiskTier,
    pub schema: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallRequest {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolResultItem {
    pub call_id: String,
    pub name: String,
    pub ok: bool,
    pub content: String,
}

/// Rich conversation turn supporting multi-turn function calling across all providers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ChatTurn {
    System(String),
    User(String),
    Assistant {
        text: String,
        tool_calls: Vec<ToolCallRequest>,
    },
    Tool {
        call_id: String,
        name: String,
        content: String,
    },
}

impl ChatTurn {
    pub fn byte_len(&self) -> usize {
        match self {
            Self::System(text) | Self::User(text) => text.len(),
            Self::Assistant { text, tool_calls } => {
                text.len()
                    + tool_calls
                        .iter()
                        .map(|c| c.name.len() + c.arguments.to_string().len())
                        .sum::<usize>()
            }
            Self::Tool { name, content, .. } => name.len() + content.len(),
        }
    }
}

fn def(name: &'static str, risk: RiskTier, description: &'static str, schema: Value) -> ToolSpec {
    ToolSpec {
        name,
        description,
        risk,
        schema,
    }
}

static TOOL_SPECS: LazyLock<Vec<ToolSpec>> = LazyLock::new(|| {
    vec![
        def(
            "save_memory",
            RiskTier::MutateWorkspace,
            "Save non-sensitive recon facts, lessons, endpoint x BugClass matrix verdicts, and graph-first nodes/edges (with SHA-256 content_hash incremental skip) into the target's LZ4-compressed memory file (.kmem.lz4). For information gathering / JS / page references, store ONLY the compact `location` URL with `:line:column` (e.g. \"https://example.com/assets/js/01.js:50:100\"), NEVER full JS or HTML bodies. Supports action=add_fact, set_matrix, seed_endpoint, seed_from_project, upsert_node, upsert_edge, record_test (atomic matrix+graph pass), and ingest_batch.",
            json!({
                "type":"object",
                "properties":{
                    "target":{"type":"string","minLength":1,"description":"Target host or URL (determines `<safe_host>.kmem.lz4`)."},
                    "action":{"type":"string","enum":["add_fact","set_matrix","seed_endpoint","seed_from_project","upsert_node","upsert_edge","record_test","ingest_batch"],"default":"add_fact"},
                    "kind":{"type":"string","description":"Fact kind (tech, endpoint, js, auth, waf, refuted, finding, lesson) or graph node kind (host, endpoint, parameter, tech, auth, finding, evidence, bug_class, tool, hypothesis, observation)."},
                    "text":{"type":"string","description":"Short non-sensitive fact or refinement note (never full JS/page body)."},
                    "location":{"type":"string","description":"Compact full proxy URL reference with optional :line:column position (e.g. \"https://example.com/assets/js/01.js:50:100\"). Never paste full JS/HTML/page content."},
                    "key":{"type":"string","description":"Stable graph node key (e.g. `POST /api/checkout`, `hist#42`)."},
                    "name":{"type":"string","description":"Optional human-readable node name."},
                    "attrs":{"type":"object","description":"Non-sensitive key/value attributes for upsert_node.","additionalProperties":{"type":"string"}},
                    "from":{"type":"string","description":"Source node id for upsert_edge (e.g. `endpoint:POST /api/checkout`)."},
                    "to":{"type":"string","description":"Target node id for upsert_edge (e.g. `bug_class:price_manipulation`)."},
                    "edge_type":{"type":"string","description":"Relationship type for upsert_edge (e.g. EXPOSES, HAS_PARAM, TESTS, REFUTED_BY, CONFIRMED_BY, EVIDENCED_BY, USES_TECH)."},
                    "props":{"type":"object","description":"Non-sensitive key/value properties for upsert_edge.","additionalProperties":{"type":"string"}},
                    "method":{"type":"string","description":"HTTP method for set_matrix, record_test, or seed_endpoint."},
                    "path":{"type":"string","description":"Endpoint path for set_matrix, record_test, or seed_endpoint."},
                    "query":{"type":"string","description":"Optional query string for seed_endpoint."},
                    "content_type":{"type":"string","description":"Optional content type for seed_endpoint."},
                    "bug_class":{"type":"string","description":"Canonical BugClass id (e.g. idor_bola, xss_blind, ssti, price_manipulation, race_condition)."},
                    "status":{"type":"string","description":"Matrix status: not_tested, testing, refuted, vuln, skipped."},
                    "notes":{"type":"string","description":"Short non-sensitive verification notes."},
                    "evidence_ref":{"type":"string","description":"Evidence reference (e.g. hist#12, issue#3, or full URL:line:col)."},
                    "tool":{"type":"string","description":"Optional provenance tool name (e.g. send_repeater, start_scan)."},
                    "intent_id":{"type":"integer","minimum":0,"description":"Optional provenance intent id."},
                    "nodes":{"type":"array","description":"Batch of nodes ({kind, key, name?, location?, attrs?, tool?, intent_id?}) for ingest_batch.","items":{"type":"object"}},
                    "edges":{"type":"array","description":"Batch of edges ({from, to, edge_type, location?, props?}) for ingest_batch.","items":{"type":"object"}}
                },
                "required":["target"],
                "additionalProperties":false
            }),
        ),
        def(
            "read_memory",
            RiskTier::ReadOnly,
            "Read or query a target's LZ4-compressed memory file (.kmem.lz4) and embedded knowledge graph. action=inspect (default) returns full summary; action=outline returns node/edge counts and hubs; action=neighbors/trace runs bounded BFS (depth 1-5); action=coverage reports untested endpoints, findings without evidence, and missing provenance; action=search filters graph nodes/edges.",
            json!({
                "type":"object",
                "properties":{
                    "target":{"type":"string","minLength":1,"description":"Target host or URL to inspect."},
                    "action":{"type":"string","enum":["inspect","outline","neighbors","trace","coverage","search"],"default":"inspect"},
                    "query":{"type":"string","description":"Optional filter over matrix entries or graph nodes/edges."},
                    "key":{"type":"string","description":"Start node id or key for action=neighbors/trace (e.g. `endpoint:POST /api/checkout`)."},
                    "depth":{"type":"integer","minimum":1,"maximum":5,"default":2,"description":"Max BFS depth for action=neighbors/trace."},
                    "direction":{"type":"string","enum":["in","out","both"],"default":"both","description":"Traversal direction for action=neighbors/trace."},
                    "edge_types":{"type":"array","items":{"type":"string"},"description":"Optional edge type filter for action=neighbors/trace."},
                    "kind":{"type":"string","description":"Optional node kind filter for action=search."},
                    "edge_type":{"type":"string","description":"Optional edge type filter for action=search."},
                    "limit":{"type":"integer","minimum":1,"maximum":100,"default":25}
                },
                "required":["target"],
                "additionalProperties":false
            }),
        ),
        def(
            "find_memory",
            RiskTier::ReadOnly,
            "Search across ALL stored global LZ4-compressed target memory files (.kmem.lz4 in kibo/target_memory/, shared across projects) by host, fact, location, endpoint, bug_class, status, note, or embedded knowledge graph nodes/edges. Pass `kind` or `edge_type` to filter graph entries directly across all targets. Omit query, kind, and edge_type to list all targets.",
            json!({
                "type":"object",
                "properties":{
                    "query":{"type":"string","description":"Search keyword across target names, facts, locations, matrix cells, and graph nodes/edges."},
                    "kind":{"type":"string","description":"Optional graph node kind filter across all targets (e.g. endpoint, js, tech, auth, finding, evidence, bug_class)."},
                    "edge_type":{"type":"string","description":"Optional graph edge type filter across all targets (e.g. EXPOSES, TESTS, REFUTED_BY, CONFIRMED_BY, EVIDENCED_BY, USES_TECH)."},
                    "limit":{"type":"integer","minimum":1,"maximum":100,"default":25}
                },
                "additionalProperties":false
            }),
        ),
        def(
            "save_web_memory",
            RiskTier::MutateWorkspace,
            "Capture FULL raw HTTP request/response bytes and inline/history JavaScript assets into project web memory (stored in `<project_dir>/<project_stem>.web-memory/` for saved projects, or OS temp `/tmp/kibo-web-memory-temp-<pid>/` for temporary projects). Separate from `.kmem.lz4`. Automatically updates the rebuildable SQLite metadata sidecar (`index.db`). Supports action=sync_history (default), capture_repeater, extract_js, and sync_index (runs in background worker).",
            json!({
                "type":"object",
                "properties":{
                    "target":{"type":"string","minLength":1,"description":"Target host or URL."},
                    "action":{"type":"string","enum":["sync_history","capture_repeater","extract_js","sync_index"],"default":"sync_history"},
                    "ids":{"type":"array","items":{"type":"integer","minimum":1},"description":"Specific 1-based proxy history IDs to capture (sync_history)."},
                    "since_id":{"type":"integer","minimum":0,"description":"Start scanning proxy history after this ID."},
                    "limit":{"type":"integer","minimum":1,"maximum":2000,"default":200},
                    "extract_js":{"type":"boolean","default":true,"description":"Extract inline scripts and external script refs from captured HTML."},
                    "index":{"type":"integer","minimum":1,"description":"1-based Repeater tab number for capture_repeater."},
                    "force":{"type":"boolean","default":false,"description":"Re-scan already extracted HTML exchanges (extract_js)."},
                    "rebuild":{"type":"boolean","default":false,"description":"Force full rebuild of SQLite index.db for target (sync_index)."}
                },
                "required":["target"],
                "additionalProperties":false
            }),
        ),
        def(
            "fetch_web_assets",
            RiskTier::NetworkActive,
            "Fetch unauthenticated external same-host or CDN JavaScript (and optional source map) assets referenced in project web memory, enforcing SSRF guards on every redirect hop and never sending Cookie/Authorization headers.",
            json!({
                "type":"object",
                "properties":{
                    "target":{"type":"string","minLength":1,"description":"Target host owning the web memory manifest."},
                    "action":{"type":"string","enum":["collect_js"],"default":"collect_js"},
                    "include_cdn":{"type":"boolean","default":true,"description":"Allow fetching referenced third-party/CDN scripts (ports 80/443, public IPs only)."},
                    "cdn_host":{"type":"string","description":"Optional alternative to include_cdn: fetch all referenced scripts hosted on this specific CDN host and store them in the target's web memory (SSRF/port guards still apply)."},
                    "include_source_maps":{"type":"boolean","default":false,"description":"Also fetch referenced sourceMappingURL files."},
                    "follow_nested":{"type":"boolean","default":true,"description":"Extract and fetch nested chunk scripts referenced by fetched JS."},
                    "max_depth":{"type":"integer","minimum":1,"maximum":4,"default":1},
                    "max_assets":{"type":"integer","minimum":0,"default":0,"description":"Maximum assets to fetch (0 = unlimited; automatically fetch and store all JS/CDN/chunks in one call)."},
                    "dry_run":{"type":"boolean","default":false,"description":"Plan only without network I/O or manifest writes."},
                    "urls":{"type":"array","items":{"type":"string"},"description":"Additional explicit script URLs to fetch (subject to SSRF/policy guards)."}
                },
                "required":["target"],
                "additionalProperties":false
            }),
        ),
        def(
            "read_web_memory",
            RiskTier::ReadOnly,
            "Query project web memory (`<project_dir>/<project_stem>.web-memory/` or OS temp `/tmp/kibo-web-memory-temp-<pid>/` for temporary projects) in bounded slices: action=stats (default), index, exchange (raw HTTP with header redaction default on), asset (JS by byte or line range), search (literal/regex over JS/request/response), extract (static routes & source maps from JS), coverage (SQLite index gaps/freshness), outline (SQLite document/edge/JS call graph summary), versions (history for a URL), trace (bounded BFS over document edges), search_index (fast non-blob SQLite FTS5/LIKE metadata search), js_symbols (list extracted JS functions/methods/classes), callers (who calls a JS function), callees (what a JS function calls), or js_trace (bounded BFS over JS CALLS edges for impact/call chains).",
            json!({
                "type":"object",
                "properties":{
                    "target":{"type":"string","minLength":1,"description":"Target host."},
                    "action":{"type":"string","enum":["stats","index","exchange","asset","search","extract","coverage","outline","versions","trace","search_index","js_symbols","callers","callees","js_trace"],"default":"stats"},
                    "kind":{"type":"string","enum":["all","exchanges","assets","refs"],"default":"all"},
                    "host":{"type":"string"},
                    "asset_kind":{"type":"string"},
                    "discovery":{"type":"string"},
                    "status":{"type":"string"},
                    "url_contains":{"type":"string"},
                    "id":{"type":"integer","minimum":1,"description":"Exchange or asset ID."},
                    "asset_id":{"type":"integer","minimum":1,"description":"Asset ID for action=extract, js_symbols, callers, or callees."},
                    "url":{"type":"string","description":"Asset URL for action=asset or action=versions."},
                    "key":{"type":"string","description":"Start ref for action=trace or JS function name for action=callers/callees/js_trace."},
                    "depth":{"type":"integer","minimum":1,"maximum":5,"default":2,"description":"Max BFS depth for action=trace or js_trace."},
                    "direction":{"type":"string","enum":["in","out","both"],"default":"both"},
                    "edge_types":{"type":"array","items":{"type":"string"}},
                    "current_only":{"type":"boolean","default":false,"description":"Only return current versions for action=search_index."},
                    "part":{"type":"string","enum":["request","response","both"],"default":"both"},
                    "offset":{"type":"integer","minimum":0,"default":0},
                    "limit":{"type":"integer","minimum":1,"maximum":16384},
                    "line_start":{"type":"integer","minimum":1},
                    "line_end":{"type":"integer","minimum":1},
                    "redact_secrets":{"type":"boolean","default":true},
                    "query":{"type":"string","description":"Search literal or regex for action=search or metadata query for action=search_index."},
                    "regex":{"type":"boolean","default":false},
                    "in":{"type":"array","items":{"type":"string","enum":["js","request","response"]}},
                    "case_sensitive":{"type":"boolean","default":false},
                    "context_chars":{"type":"integer","minimum":10,"maximum":200,"default":80}
                },
                "required":["target"],
                "additionalProperties":false
            }),
        ),
        def(
            "find_web_memory",
            RiskTier::ReadOnly,
            "Metadata-only search across ALL targets in the active project's web memory (`<project_dir>/<project_stem>.web-memory/` or OS temp `/tmp/kibo-web-memory-temp-<pid>/` for temporary projects). Matches target host, URL, sha256 prefix, asset_kind, discovery, or ref status without decompressing blobs.",
            json!({
                "type":"object",
                "properties":{
                    "query":{"type":"string"},
                    "asset_kind":{"type":"string"},
                    "discovery":{"type":"string"},
                    "status":{"type":"string"},
                    "limit":{"type":"integer","minimum":1,"maximum":100,"default":25}
                },
                "additionalProperties":false
            }),
        ),
        def(
            "search_http_proxy",
            RiskTier::ReadOnly,
            "Search HTTP proxy history for matching words (case-insensitive) across URL, request, and response. Returns compact [{\"id\": number, \"host\": string}] matches, or a paginated object with `items`, `total`, and `has_more` when `offset` or `limit` is provided.",
            json!({
                "type":"object",
                "properties":{
                    "query":{"type":"string","minLength":1,"description":"Word or phrase to search in HTTP proxy history."},
                    "offset":{"type":"integer","minimum":0,"description":"Optional 0-based pagination offset."},
                    "limit":{"type":"integer","minimum":1,"maximum":500,"description":"Optional page size when paginating."}
                },
                "required":["query"],
                "additionalProperties":false
            }),
        ),
        def(
            "search_websocket_proxy",
            RiskTier::ReadOnly,
            "Search WebSocket proxy history frames for matching words (case-insensitive) across URL, direction, opcode, and payload. Returns compact deduplicated [{\"id\": number, \"host\": string}] matches, or a paginated object with `items`, `total`, and `has_more` when `offset` or `limit` is provided.",
            json!({
                "type":"object",
                "properties":{
                    "query":{"type":"string","minLength":1,"description":"Word or phrase to search in WebSocket proxy history."},
                    "offset":{"type":"integer","minimum":0,"description":"Optional 0-based pagination offset."},
                    "limit":{"type":"integer","minimum":1,"maximum":500,"description":"Optional page size when paginating."}
                },
                "required":["query"],
                "additionalProperties":false
            }),
        ),
        def(
            "get_http_full",
            RiskTier::ReadOnly,
            "Return the full HTTP request and response for a 1-based proxy history id.",
            json!({
                "type":"object",
                "properties":{
                    "id":{"type":"integer","minimum":1,"description":"1-based HTTP proxy history id."}
                },
                "required":["id"],
                "additionalProperties":false
            }),
        ),
        def(
            "get_websocket_full",
            RiskTier::ReadOnly,
            "Return the WebSocket upgrade handshake and decoded UTF-8 frames for a 1-based proxy history id (supports offset/limit pagination, direction, and UTF-8 query filter).",
            json!({
                "type":"object",
                "properties":{
                    "id":{"type":"integer","minimum":1,"description":"1-based WebSocket proxy history id."},
                    "offset":{"type":"integer","minimum":0,"default":0},
                    "limit":{"type":"integer","minimum":1,"maximum":100,"default":50},
                    "direction":{"type":"string","enum":["all","client","server"],"default":"all"},
                    "query":{"type":"string","description":"Optional case-insensitive UTF-8 filter over frame payloads."}
                },
                "required":["id"],
                "additionalProperties":false
            }),
        ),
        def(
            "set_http_to_repeater",
            RiskTier::MutateWorkspace,
            "Send a 1-based HTTP proxy history entry to Repeater, switch the user view to Repeater, and keep Agent Chat docked on the left.",
            json!({
                "type":"object",
                "properties":{
                    "id":{"type":"integer","minimum":1,"description":"1-based HTTP proxy history id."}
                },
                "required":["id"],
                "additionalProperties":false
            }),
        ),
        def(
            "set_websocket_to_repeater",
            RiskTier::MutateWorkspace,
            "Send a 1-based WebSocket proxy history entry to Repeater, switch the user view to Repeater, and keep Agent Chat docked on the left.",
            json!({
                "type":"object",
                "properties":{
                    "id":{"type":"integer","minimum":1,"description":"1-based WebSocket proxy history id."}
                },
                "required":["id"],
                "additionalProperties":false
            }),
        ),
        def(
            "edit_repeater_request",
            RiskTier::MutateWorkspace,
            "Surgically edit an HTTP Repeater tab request without resending the whole request (auto-updates Content-Length and rejects CRLF injection in headers). op: set_header | remove_header | set_query | set_body_field | replace_text | set_raw.",
            json!({
                "type":"object",
                "properties":{
                    "id":{"type":"integer","minimum":1,"description":"Optional 1-based Repeater tab number (defaults to active tab)."},
                    "op":{"type":"string","enum":["set_header","remove_header","set_query","set_body_field","replace_text","set_raw"]},
                    "key":{"type":"string","description":"Header name, query parameter, JSON dot-path, or form field."},
                    "value":{"type":"string","description":"New value."},
                    "old":{"type":"string","description":"Exact text to replace (for op=replace_text)."},
                    "raw":{"type":"string","description":"Full raw HTTP request (for op=set_raw)."}
                },
                "required":["op"],
                "additionalProperties":false
            }),
        ),
        def(
            "send_repeater_http",
            RiskTier::NetworkActive,
            "Send an HTTP Repeater tab identified by its 1-based UI tab number.",
            json!({
                "type":"object",
                "properties":{
                    "id":{"type":"integer","minimum":1,"description":"1-based HTTP Repeater tab number."},
                    "redact_secrets":{"type":"boolean","default":true}
                },
                "required":["id"],
                "additionalProperties":false
            }),
        ),
        def(
            "send_repeater_websocket",
            RiskTier::NetworkActive,
            "Send the current draft frame on a connected WebSocket Repeater tab identified by its 1-based UI tab number.",
            json!({
                "type":"object",
                "properties":{
                    "id":{"type":"integer","minimum":1,"description":"1-based WebSocket Repeater tab number."}
                },
                "required":["id"],
                "additionalProperties":false
            }),
        ),
        def(
            "create_repeater_group",
            RiskTier::MutateWorkspace,
            "Group HTTP Repeater tabs by their 1-based UI tab numbers (`tab_ids`) for synchronized / single-packet sending, returning a stable 1-based `group_id`.",
            json!({
                "type":"object",
                "properties":{
                    "tab_ids":{"type":"array","minItems":1,"items":{"type":"integer","minimum":1},"description":"List of 1-based HTTP Repeater tab numbers to group."},
                    "name":{"type":"string","description":"Optional display name (defaults to 'Group <group_id>')."},
                    "color":{"type":"integer","minimum":0,"maximum":8,"default":0}
                },
                "required":["tab_ids"],
                "additionalProperties":false
            }),
        ),
        def(
            "send_group_single_packet",
            RiskTier::NetworkActive,
            "Send all HTTP Repeater tabs in a group (by 1-based `group_id`) simultaneously using Kibo's single-packet attack (HTTP/2) or synchronized parallel send (HTTP/1).",
            json!({
                "type":"object",
                "properties":{
                    "group_id":{"type":"integer","minimum":1,"description":"1-based Repeater group id returned by create_repeater_group."},
                    "rounds":{"type":"integer","minimum":1,"maximum":20,"default":1},
                    "redact_secrets":{"type":"boolean","default":true}
                },
                "required":["group_id"],
                "additionalProperties":false
            }),
        ),
        def(
            "set_http_to_intruder",
            RiskTier::MutateWorkspace,
            "Open a new Intruder tab from a 1-based HTTP Proxy history_id OR raw content + targetHostname, optionally auto-placing § markers, and switch view to Intruder with chat docked on the left.",
            json!({
                "type":"object",
                "properties":{
                    "history_id":{"type":"integer","minimum":1,"description":"1-based HTTP Proxy history id."},
                    "content":{"type":"string","description":"Raw HTTP request template (used when history_id is omitted)."},
                    "targetHostname":{"type":"string","description":"Target hostname (used with content)."},
                    "targetPort":{"type":"integer","minimum":1,"maximum":65535,"default":443},
                    "usesHttps":{"type":"boolean","default":true},
                    "tabName":{"type":"string"},
                    "auto_mark":{"type":"boolean","default":true,"description":"Auto-place § markers on parameter values."},
                    "append_mode":{"type":"boolean","default":false}
                },
                "additionalProperties":false
            }),
        ),
        def(
            "list_intruder_tabs",
            RiskTier::ReadOnly,
            "List open Intruder tabs with stable 1-based tab id, 0-based index, attack_type, position count, estimated_requests, capped status, and resource_pool.",
            json!({"type":"object","properties":{},"additionalProperties":false}),
        ),
        def(
            "configure_intruder",
            RiskTier::MutateWorkspace,
            "Configure an Intruder tab by its 1-based id: marked_request/auto_mark, attack_type (sniper|battering_ram|pitchfork|cluster_bomb), payload_sets (simple|runtime_file|numbers|dates|brute_forcer|custom_iterator + optional processor rules), grep (match/extract/payload_grep), and options.",
            json!({
                "type":"object",
                "properties":{
                    "id":{"type":"integer","minimum":1,"description":"1-based Intruder tab id."},
                    "target_url":{"type":"string"},
                    "marked_request":{"type":"string"},
                    "auto_mark":{"type":"boolean","default":false},
                    "attack_type":{"type":"string","enum":["sniper","battering_ram","pitchfork","cluster_bomb"]},
                    "payloads":{"type":"array","description":"Legacy shorthand: array of string arrays (simple lists).","items":{"type":"array","items":{"type":"string"}}},
                    "payload_sets":{"type":"array","description":"Typed payload sets (simple|runtime_file|numbers|dates|brute_forcer|custom_iterator) with optional processor.","items":{"type":"object"}},
                    "options":{"type":"object","properties":{
                        "baseline_request":{"type":"boolean"},
                        "store_requests":{"type":"boolean"},
                        "store_responses":{"type":"boolean"},
                        "store_full_payloads":{"type":"boolean"},
                        "redirects":{"type":"string","enum":["never","onsite","inscope","always"]},
                        "cookies_in_redirects":{"type":"boolean"},
                        "resource_pool":{"type":"string"},
                        "retries":{"type":"integer","minimum":0},
                        "retry_pause_ms":{"type":"integer","minimum":0},
                        "auto_pause":{"type":"object"}
                    }},
                    "grep":{"type":"object","properties":{
                        "match":{"type":"object","properties":{
                            "mode":{"type":"string","enum":["replace","append"],"default":"replace"},
                            "enabled":{"type":"boolean"},
                            "expressions":{"type":"array","items":{"type":"string"}},
                            "regex":{"type":"boolean"},
                            "case_sensitive":{"type":"boolean"},
                            "exclude_headers":{"type":"boolean"}
                        }},
                        "extract":{"type":"array","items":{"type":"object"}},
                        "payload_grep":{"type":"object"}
                    }}
                },
                "required":["id"],
                "additionalProperties":false
            }),
        ),
        def(
            "start_intruder",
            RiskTier::NetworkActive,
            "Launch an Intruder tab (by 1-based id) inside the isolated worker sandbox. Enforces optional max_requests cap and can wait until finished.",
            json!({
                "type":"object",
                "properties":{
                    "id":{"type":"integer","minimum":1,"description":"1-based Intruder tab id."},
                    "wait_until_done":{"type":"boolean","default":false},
                    "wait_timeout_secs":{"type":"integer","minimum":5,"maximum":600,"default":120},
                    "max_requests":{"type":"integer","minimum":1,"description":"Abort before launch if estimated_requests exceeds this cap."}
                },
                "required":["id"],
                "additionalProperties":false
            }),
        ),
        def(
            "list_intruder_attacks",
            RiskTier::ReadOnly,
            "List active and retained Intruder attacks with attack_number, completion progress, paused/finished state, and sandbox PID.",
            json!({"type":"object","properties":{},"additionalProperties":false}),
        ),
        def(
            "control_intruder",
            RiskTier::MutateWorkspace,
            "Pause, resume, or stop a running Intruder attack by attack_number.",
            json!({
                "type":"object",
                "properties":{
                    "attack_number":{"type":"integer","minimum":1},
                    "action":{"type":"string","enum":["pause","resume","stop"]}
                },
                "required":["attack_number","action"],
                "additionalProperties":false
            }),
        ),
        def(
            "await_engine_task",
            RiskTier::ReadOnly,
            "Wait until an Intruder attack (kind='intruder', id=attack_number) finishes or times out, returning status_counts and sample rows.",
            json!({
                "type":"object",
                "properties":{
                    "kind":{"type":"string","enum":["intruder","scan"]},
                    "id":{"type":"integer","minimum":1},
                    "timeout_secs":{"type":"integer","minimum":5,"maximum":600,"default":120}
                },
                "required":["kind","id"],
                "additionalProperties":false
            }),
        ),
        def(
            "get_intruder_results",
            RiskTier::ReadOnly,
            "Read paginated Intruder result rows with baseline #0, status_counts, extra grep columns, baseline deltas, anomaly filtering, and sorting.",
            json!({
                "type":"object",
                "properties":{
                    "attack_number":{"type":"integer","minimum":1},
                    "offset":{"type":"integer","minimum":0,"default":0},
                    "limit":{"type":"integer","minimum":1,"maximum":100,"default":25},
                    "status_filter":{"type":"integer"},
                    "exclude_status":{"type":"integer"},
                    "only_anomalies":{"type":"boolean","default":false},
                    "min_length":{"type":"integer"},
                    "max_length":{"type":"integer"},
                    "min_time_ms":{"type":"integer"},
                    "has_error":{"type":"boolean"},
                    "grep_matched":{"type":"boolean"},
                    "payload_contains":{"type":"string"},
                    "sort_by":{"type":"string","enum":["request","status","length","delta_length","first_byte_ms","total_time_ms"],"default":"request"},
                    "sort_asc":{"type":"boolean","default":true}
                },
                "required":["attack_number"],
                "additionalProperties":false
            }),
        ),
        def(
            "get_intruder_result_detail",
            RiskTier::ReadOnly,
            "Read full raw HTTP request and response plus extra grep columns for a single Intruder result row (attack_number, request). Note: request=0 is baseline.",
            json!({
                "type":"object",
                "properties":{
                    "attack_number":{"type":"integer","minimum":1},
                    "request":{"type":"integer","minimum":0,"description":"Row request number (0=baseline, 1..=N=payload requests)."},
                    "redact_secrets":{"type":"boolean","default":true},
                    "max_bytes":{"type":"integer","minimum":256,"maximum":65536,"default":16384}
                },
                "required":["attack_number","request"],
                "additionalProperties":false
            }),
        ),
        def(
            "read_skill",
            RiskTier::ReadOnly,
            "Read the full procedure of an approved workspace skill by name (listed in the Skills section of the prompt). Use this before repeating a saved workflow.",
            json!({
                "type":"object",
                "properties":{
                    "name":{"type":"string","minLength":1,"description":"Skill name (lowercase, no leading slash)."}
                },
                "required":["name"],
                "additionalProperties":false
            }),
        ),
        def(
            "propose_skill",
            RiskTier::MutateWorkspace,
            "Propose a reusable, non-sensitive procedural skill for Memory & skills (Pending review) when a non-trivial workflow is verified during recon or testing (e.g. bootloader JS discovery, persisted GraphQL enumeration, or a verified replay/race pattern). Do NOT store target-specific facts (use save_memory), secrets, cookies, auth headers, or raw HTTP/JS bodies. The user must approve it in Memory & skills before it becomes active.",
            json!({
                "type":"object",
                "properties":{
                    "name":{"type":"string","minLength":1,"description":"Unique lowercase skill name using letters, digits, hyphens, or underscores (no leading slash)."},
                    "procedure":{"type":"string","minLength":1,"description":"Concise step-by-step reusable procedure referencing Kibo tool names. No secrets, cookies, tokens, or raw HTTP/JS bodies."},
                    "reason":{"type":"string","description":"Short note explaining why this procedure is worth reusing."},
                    "temporary":{"type":"boolean","default":true,"description":"Mark as temporary (30 days unless updated/approved)."}
                },
                "required":["name","procedure"],
                "additionalProperties":false
            }),
        ),
    ]
});

static SUBAGENT_READONLY_SPECS: LazyLock<Vec<ToolSpec>> = LazyLock::new(|| {
    TOOL_SPECS
        .iter()
        .filter(|spec| {
            !spec.risk.requires_confirmation()
                && matches!(
                    spec.name,
                    "read_memory"
                        | "find_memory"
                        | "read_web_memory"
                        | "find_web_memory"
                        | "search_http_proxy"
                        | "search_websocket_proxy"
                        | "get_http_full"
                        | "get_websocket_full"
                        | "list_intruder_tabs"
                        | "list_intruder_attacks"
                        | "await_engine_task"
                        | "get_intruder_results"
                        | "get_intruder_result_detail"
                        | "read_skill"
                )
        })
        .cloned()
        .collect()
});

pub fn all_tool_specs() -> &'static [ToolSpec] {
    &TOOL_SPECS
}

pub fn readonly_subagent_tool_specs() -> &'static [ToolSpec] {
    &SUBAGENT_READONLY_SPECS
}

pub fn find_tool_spec(name: &str) -> Option<&'static ToolSpec> {
    TOOL_SPECS.iter().find(|spec| spec.name == name)
}

/// Format tool schemas for the selected wire protocol.
pub fn format_tools_for(format: Format, specs: &[ToolSpec]) -> Vec<Value> {
    specs
        .iter()
        .map(|spec| match format {
            Format::Chat => json!({
                "type": "function",
                "function": {
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": spec.schema,
                }
            }),
            Format::Messages => json!({
                "name": spec.name,
                "description": spec.description,
                "input_schema": spec.schema,
            }),
            Format::Responses => json!({
                "type": "function",
                "name": spec.name,
                "description": spec.description,
                "parameters": spec.schema,
                "strict": false,
            }),
        })
        .collect()
}

/// Render a raw HTTP request or response into a bounded JSON summary, redacting secrets by default.
pub fn redact_raw_http(raw: &[u8], redact_secrets: bool, max_body_bytes: usize) -> Value {
    let text = String::from_utf8_lossy(raw);
    let (head, body, _sep) = if let Some((h, b)) = text.split_once("\r\n\r\n") {
        (h, b, "\r\n\r\n")
    } else if let Some((h, b)) = text.split_once("\n\n") {
        (h, b, "\n\n")
    } else {
        (text.as_ref(), "", "")
    };

    let mut clean_headers = String::with_capacity(head.len());
    for (idx, line) in head.lines().enumerate() {
        if idx > 0 {
            clean_headers.push('\n');
        }
        if idx > 0
            && redact_secrets
            && let Some((k, _)) = line.split_once(':')
            && matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "authorization" | "proxy-authorization" | "cookie" | "set-cookie" | "x-api-key"
            )
        {
            clean_headers.push_str(k.trim());
            clean_headers.push_str(": [REDACTED]");
            continue;
        }
        clean_headers.push_str(line);
    }

    let body_bytes = body.as_bytes();
    let truncated = body_bytes.len() > max_body_bytes;
    let body_preview = if truncated {
        let mut end = max_body_bytes.min(body.len());
        while end > 0 && !body.is_char_boundary(end) {
            end -= 1;
        }
        format!(
            "{}... [truncated {} bytes]",
            &body[..end],
            body_bytes.len() - end
        )
    } else {
        body.to_owned()
    };

    json!({
        "headers": clean_headers,
        "body": body_preview,
        "total_bytes": raw.len(),
        "body_bytes": body_bytes.len(),
        "truncated": truncated,
        "secrets_redacted": redact_secrets,
    })
}

pub fn cap_tool_json(value: Value) -> String {
    let serialized = value.to_string();
    if serialized.len() <= MAX_TOOL_OUTPUT_BYTES {
        return serialized;
    }
    let total_bytes = serialized.len();
    let wrap = |end: usize| {
        json!({
            "truncated": true,
            "total_bytes": total_bytes,
            "preview": &serialized[..end],
        })
        .to_string()
    };
    // Binary-search the largest valid UTF-8 prefix whose JSON-escaped wrapper
    // strictly stays within MAX_TOOL_OUTPUT_BYTES.
    let mut lo = 0usize;
    let mut hi = MAX_TOOL_OUTPUT_BYTES.min(total_bytes);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let mut end = mid;
        while end > lo && !serialized.is_char_boundary(end) {
            end -= 1;
        }
        if end == lo {
            break;
        }
        if wrap(end).len() <= MAX_TOOL_OUTPUT_BYTES {
            lo = end;
        } else {
            hi = end - 1;
        }
    }
    wrap(lo)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn tool_catalog_has_unique_names_and_valid_provider_formats() {
        let specs = all_tool_specs();
        assert_eq!(
            specs.len(),
            29,
            "agent chat should expose memory + proxy + repeater + group + intruder + skill tools"
        );
        let mut seen = HashSet::new();
        for spec in specs {
            assert!(seen.insert(spec.name), "duplicate tool {}", spec.name);
            assert!(spec.schema.is_object(), "schema object for {}", spec.name);
        }
        for name in [
            "save_memory",
            "save_web_memory",
            "fetch_web_assets",
            "set_http_to_repeater",
            "set_websocket_to_repeater",
            "edit_repeater_request",
            "send_repeater_http",
            "send_repeater_websocket",
            "create_repeater_group",
            "send_group_single_packet",
            "set_http_to_intruder",
            "configure_intruder",
            "start_intruder",
            "control_intruder",
            "propose_skill",
        ] {
            let found = find_tool_spec(name).unwrap_or_else(|| panic!("missing {name}"));
            assert!(found.risk.requires_confirmation(), "{name} should confirm");
        }
        for name in [
            "read_memory",
            "find_memory",
            "read_web_memory",
            "find_web_memory",
            "search_http_proxy",
            "search_websocket_proxy",
            "get_http_full",
            "get_websocket_full",
            "list_intruder_tabs",
            "list_intruder_attacks",
            "await_engine_task",
            "get_intruder_results",
            "get_intruder_result_detail",
            "read_skill",
        ] {
            let found = find_tool_spec(name).unwrap_or_else(|| panic!("missing {name}"));
            assert!(
                !found.risk.requires_confirmation(),
                "{name} should be read-only"
            );
        }
        assert_eq!(readonly_subagent_tool_specs().len(), 14);
        for removed in [
            "create_project",
            "send_repeater",
            "set_intruder",
            "start_scan",
            "get_http_traffics",
            "workflow_update",
        ] {
            assert!(find_tool_spec(removed).is_none(), "{removed} should be removed");
        }

        for fmt in [Format::Chat, Format::Messages, Format::Responses] {
            let formatted = format_tools_for(fmt, specs);
            assert_eq!(formatted.len(), specs.len());
            for (spec, entry) in specs.iter().zip(&formatted) {
                match fmt {
                    Format::Chat => {
                        assert_eq!(entry["type"], "function");
                        assert_eq!(entry["function"]["name"], spec.name);
                        assert_eq!(entry["function"]["description"], spec.description);
                        assert!(!spec.description.trim().is_empty());
                        assert_eq!(entry["function"]["parameters"], spec.schema);
                    }
                    Format::Messages => {
                        assert_eq!(entry["name"], spec.name);
                        assert_eq!(entry["description"], spec.description);
                        assert!(!spec.description.trim().is_empty());
                        assert_eq!(entry["input_schema"], spec.schema);
                    }
                    Format::Responses => {
                        assert_eq!(entry["type"], "function");
                        assert_eq!(entry["name"], spec.name);
                        assert_eq!(entry["description"], spec.description);
                        assert!(!spec.description.trim().is_empty());
                        assert_eq!(entry["parameters"], spec.schema);
                        assert_eq!(entry["strict"], false);
                    }
                }
            }
        }
    }

    #[test]
    fn redact_raw_http_masks_sensitive_headers_and_bounds_body() {
        let raw = b"GET /api HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer topsecret\r\nCookie: session=xyz\r\n\r\n{\"ok\":true}";
        let redacted = redact_raw_http(raw, true, 128);
        let headers = redacted["headers"].as_str().unwrap();
        assert!(!headers.contains("topsecret"));
        assert!(!headers.contains("session=xyz"));
        assert!(headers.contains("Authorization: [REDACTED]"));
        assert!(headers.contains("Cookie: [REDACTED]"));
        assert_eq!(redacted["body"], "{\"ok\":true}");

        let unredacted = redact_raw_http(raw, false, 4);
        assert!(
            unredacted["headers"]
                .as_str()
                .unwrap()
                .contains("topsecret")
        );
        assert_eq!(unredacted["truncated"], true);
    }

    #[test]
    fn cap_tool_json_strictly_bounds_escaped_output() {
        let noisy = json!({
            "items": (0..1000)
                .map(|i| format!("row-{i}: \"quoted\" \\path\\to\\file\\{i}\n"))
                .collect::<Vec<_>>()
        });
        let capped = cap_tool_json(noisy);
        assert!(
            capped.len() <= MAX_TOOL_OUTPUT_BYTES,
            "capped JSON exceeded limit: {} > {}",
            capped.len(),
            MAX_TOOL_OUTPUT_BYTES
        );
        let parsed: Value = serde_json::from_str(&capped).expect("valid JSON");
        assert_eq!(parsed["truncated"], true);
    }
}
