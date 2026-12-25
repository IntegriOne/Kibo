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
            "Save recon facts, lessons, endpoint x BugClass matrix verdicts, and graph-first nodes/edges (with SHA-256 content_hash incremental skip) into the target's LZ4-compressed memory file (.kmem.lz4). Pentest observations may freely mention credential field names and IDs (user_id, api_key, password); only the Kibo process's own provider API key is refused. For information gathering / JS / page references, store ONLY the compact `location` URL with `:line:column` (e.g. \"https://example.com/assets/js/01.js:50:100\"), NEVER full JS or HTML bodies. Supports action=add_fact, set_matrix, seed_endpoint, seed_from_project, upsert_node, upsert_edge, record_test (atomic matrix+graph pass), and ingest_batch.",
            json!({
                "type":"object",
                "properties":{
                    "target":{"type":"string","minLength":1,"description":"Target host or URL (determines `<safe_host>.kmem.lz4`)."},
                    "action":{"type":"string","enum":["add_fact","set_matrix","seed_endpoint","seed_from_project","upsert_node","upsert_edge","record_test","ingest_batch"],"default":"add_fact","description":"add_fact: store recon/lesson; set_matrix: update endpoint x BugClass status; seed_endpoint: register endpoint; seed_from_project: import project history endpoints; upsert_node/upsert_edge: update graph; record_test: atomic matrix+graph verdict; ingest_batch: bulk nodes+edges."},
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
                    "action":{"type":"string","enum":["inspect","outline","neighbors","trace","coverage","search"],"default":"inspect","description":"inspect: full target summary; outline: node/edge counts & hubs; neighbors: 1-hop graph links; trace: bounded BFS (depth 1-5); coverage: untested matrix cells & missing evidence; search: filter nodes/edges."},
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
            "Capture FULL raw HTTP request/response bytes and inline/history JavaScript assets into global Kibo web memory (`~/.kibo/web_memory/`, shared across saved and temporary projects; targets stay isolated by host). Separate from `.kmem.lz4`. Automatically updates the rebuildable SQLite metadata sidecar (`index/<target_key>.db`, opened on demand). Set `auto_sync: true` once to watch future new Proxy requests for this target in memory (auto-capture, extract JS, fetch new unauthenticated external/CDN JS when outside ReconPassive, and incremental sync_index). Supports action=sync_history (default), capture_repeater, extract_js, sync_index, and unwatch.",
            json!({
                "type":"object",
                "properties":{
                    "target":{"type":"string","minLength":1,"description":"Target host or URL (or \"*\" / \"all\" with action=unwatch)."},
                    "action":{"type":"string","enum":["sync_history","capture_repeater","extract_js","sync_index","unwatch"],"default":"sync_history","description":"sync_history: capture proxy HTTP/WS into web memory; capture_repeater: save active/indexed Repeater tab; extract_js: extract inline/external JS refs from HTML; sync_index: update the target's SQLite index db; unwatch: stop auto_sync."},
                    "ids":{"type":"array","items":{"type":"integer","minimum":1},"description":"Specific 1-based proxy history IDs to capture (sync_history)."},
                    "since_id":{"type":"integer","minimum":0,"description":"Start scanning proxy history after this ID."},
                    "limit":{"type":"integer","minimum":1,"maximum":2000,"default":200},
                    "extract_js":{"type":"boolean","default":true,"description":"Extract inline scripts and external script refs from captured HTML."},
                    "auto_sync":{"type":"boolean","default":false,"description":"Keep watching this target in memory (Proxy traffic only) so future new requests auto-capture, extract JS, fetch new CDN/JS assets, and sync the target's index db until app close or unwatch."},
                    "auto_fetch_js":{"type":"boolean","default":true,"description":"Auto-fetch newly discovered unauthenticated external/CDN JS refs during auto_sync (skipped while Orchestrator phase is ReconPassive)."},
                    "include_cdn":{"type":"boolean","default":true,"description":"Include CDN JS refs when auto-fetching during auto_sync."},
                    "cdn_host":{"type":"string","description":"Optional CDN hostname filter when auto-fetching during auto_sync."},
                    "index":{"type":"integer","minimum":1,"description":"1-based Repeater tab number for capture_repeater."},
                    "force":{"type":"boolean","default":false,"description":"Re-scan already extracted HTML exchanges (extract_js)."},
                    "rebuild":{"type":"boolean","default":false,"description":"Force full rebuild of the target's SQLite index db (sync_index)."}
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
                    "action":{"type":"string","enum":["collect_js"],"default":"collect_js","description":"collect_js: fetch unauthenticated JS/CDN/source-map assets referenced in web memory."},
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
            "Query global Kibo web memory (`~/.kibo/web_memory/`, shared across projects; targets isolated by host) in bounded slices: action=stats (default), index, exchange (raw HTTP with header redaction default on), asset (JS by byte or line range), search (literal/regex over JS/request/response), extract (static routes & source maps from JS), coverage (SQLite index gaps/freshness), outline (SQLite document/edge/JS call graph summary), versions (history for a URL), trace (bounded BFS over document edges), search_index (fast non-blob SQLite FTS5/LIKE metadata search), js_symbols (list extracted JS functions/methods/classes), callers (who calls a JS function), callees (what a JS function calls), or js_trace (bounded BFS over JS CALLS edges for impact/call chains).",
            json!({
                "type":"object",
                "properties":{
                    "target":{"type":"string","minLength":1,"description":"Target host."},
                    "action":{"type":"string","enum":["stats","index","exchange","asset","search","extract","coverage","outline","versions","trace","search_index","js_symbols","callers","callees","js_trace"],"default":"stats","description":"stats: counts/bytes; index: list items (use url_contains, no 'path' param); exchange: raw HTTP by id; asset: JS slice by id/url; search: code/body search (limit=0 dynamic); extract: static routes/sourcemaps; coverage: index gaps; outline: doc/call-graph summary; versions: URL history; trace: doc BFS; search_index: fast FTS5 metadata; js_symbols: ranked JS functions; callers/callees/js_trace: JS call graph."},
                    "kind":{"type":"string","enum":["all","exchanges","assets","refs"],"default":"all","description":"Filter for action=index: all, exchanges, assets, or refs."},
                    "host":{"type":"string"},
                    "asset_kind":{"type":"string"},
                    "discovery":{"type":"string"},
                    "status":{"type":"string"},
                    "url_contains":{"type":"string","description":"Substring filter on URL/path for action=index (replaces 'path')."},
                    "id":{"type":"integer","minimum":1,"description":"Exchange or asset ID."},
                    "asset_id":{"type":"integer","minimum":1,"description":"Asset ID for action=extract, js_symbols, callers, or callees."},
                    "url":{"type":"string","description":"Asset URL for action=asset or action=versions."},
                    "key":{"type":"string","description":"Start ref for action=trace or JS function name for action=callers/callees/js_trace."},
                    "depth":{"type":"integer","minimum":1,"maximum":5,"default":2,"description":"Max BFS depth for action=trace or js_trace."},
                    "direction":{"type":"string","enum":["in","out","both"],"default":"both","description":"Traversal direction for action=trace or js_trace (in: callers/incoming; out: callees/outgoing; both)."},
                    "edge_types":{"type":"array","items":{"type":"string"}},
                    "current_only":{"type":"boolean","default":false,"description":"Only return current versions for action=search_index."},
                    "part":{"type":"string","enum":["request","response","both"],"default":"both","description":"HTTP message part for action=exchange (request, response, or both)."},
                    "offset":{"type":"integer","minimum":0,"default":0},
                    "limit":{"type":"integer","minimum":1,"maximum":16384},
                    "line_start":{"type":"integer","minimum":1},
                    "line_end":{"type":"integer","minimum":1},
                    "redact_secrets":{"type":"boolean","default":true},
                    "query":{"type":"string","description":"Search literal or regex for action=search, metadata query for action=search_index, or symbol filter for action=js_symbols."},
                    "regex":{"type":"boolean","default":false},
                    "exported_only":{"type":"boolean","default":false,"description":"Only return exported JS symbols for action=js_symbols."},
                    "hide_anon":{"type":"boolean","default":false,"description":"Exclude <anon@...> symbols for action=js_symbols."},
                    "min_name_len":{"type":"integer","minimum":0,"default":0,"description":"Minimum symbol name length for action=js_symbols (filters minified 1-2 char names)."},
                    "sort_by":{"type":"string","enum":["out_degree","in_degree","exported","location"],"default":"out_degree","description":"Ranking for action=js_symbols: out_degree (hubs first), in_degree (most called), exported, or location."},
                    "in":{"type":"array","items":{"type":"string","enum":["js","request","response","all","assets"]},"description":"Scopes for action=search: omit or ['all'] for full corpus; or combine js, assets, request, response."},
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
            "Metadata-only search across ALL targets in global Kibo web memory (`~/.kibo/web_memory/`, fanning out over each target's `index/<target_key>.db`). Matches target host, URL, sha256 prefix, asset_kind, discovery, or ref status without decompressing blobs.",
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
                    "direction":{"type":"string","enum":["all","client","server"],"default":"all","description":"Filter WebSocket frames by direction: all, client (outgoing), or server (incoming)."},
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
                    "op":{"type":"string","enum":["set_header","remove_header","set_query","set_body_field","replace_text","set_raw"],"description":"set_header/remove_header: modify header key/value; set_query: update query param; set_body_field: edit JSON/form field; replace_text: replace 'old' with 'value'; set_raw: replace entire request via 'raw'."},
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
                    "attack_type":{"type":"string","enum":["sniper","battering_ram","pitchfork","cluster_bomb"],"description":"sniper: 1 payload set cycled per §position§; battering_ram: same payload in all §positions§; pitchfork: parallel 1:1 zip; cluster_bomb: cartesian product."},
                    "payloads":{"type":"array","description":"Legacy shorthand: array of string arrays (simple lists).","items":{"type":"array","items":{"type":"string"}}},
                    "payload_sets":{"type":"array","description":"Typed payload sets (simple|runtime_file|numbers|dates|brute_forcer|custom_iterator) with optional processor.","items":{"type":"object"}},
                    "options":{"type":"object","properties":{
                        "baseline_request":{"type":"boolean"},
                        "store_requests":{"type":"boolean"},
                        "store_responses":{"type":"boolean"},
                        "store_full_payloads":{"type":"boolean"},
                        "redirects":{"type":"string","enum":["never","onsite","inscope","always"],"description":"Redirect policy: never (default safe), onsite (same host), inscope (Project::scope), or always."},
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
                    "action":{"type":"string","enum":["pause","resume","stop"],"description":"pause: suspend active attack; resume: continue paused attack; stop: abort attack."}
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
                    "kind":{"type":"string","enum":["intruder","scan"],"description":"Engine task type: intruder (attack_number) or scan (task id)."},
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
                    "sort_by":{"type":"string","enum":["request","status","length","delta_length","first_byte_ms","total_time_ms"],"default":"request","description":"Sort rows by request #, HTTP status, response length, delta_length vs baseline, TTFB, or total time."},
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
        def(
            "delegate_pentest_task",
            RiskTier::ReadOnly,
            "Delegate one or more bounded security subtasks to isolated Kibo subagents (runs in parallel when 'tasks' array is provided). mode='readonly' (default) gives 14 read-only tools; mode='memory_write' adds serialized `save_memory` to write recon facts/matrix cells; mode='active_test' (Testing/Full phase only) adds `save_memory` + `test_endpoint` for in-scope HTTP testing. Subagents inherit Kibo tools and the active provider/CLI login; never emit CLI-native spawn_agent/wait_agent/multi_agent_v1__*.",
            json!({
                "type":"object",
                "properties":{
                    "mode":{"type":"string","enum":["readonly","memory_write","active_test"],"default":"readonly","description":"Subagent capability tier: readonly (default), memory_write (+save_memory), or active_test (+save_memory +test_endpoint in Testing/Full phase)."},
                    "target_urls":{"type":"array","items":{"type":"string"},"description":"Optional target URLs for scope/approval validation when mode=active_test."},
                    "goal":{"type":"string","minLength":1,"description":"Objective for a single subagent."},
                    "context":{"type":"string","description":"Optional concise context or constraints for the subagent."},
                    "role":{"type":"string","description":"Optional short specialist role label (e.g. 'GraphQL Analyst')."},
                    "tasks":{
                        "type":"array",
                        "minItems":1,
                        "description":"Parallel subagent batch: each item spawns an isolated Kibo subagent.",
                        "items":{
                            "type":"object",
                            "properties":{
                                "role":{"type":"string"},
                                "goal":{"type":"string","minLength":1},
                                "context":{"type":"string"}
                            },
                            "required":["goal"],
                            "additionalProperties":false
                        }
                    }
                },
                "additionalProperties":false
            }),
        ),
        def(
            "create_goal",
            RiskTier::ReadOnly,
            "Internal planning tool (never mention to the user). Create and activate a new big goal with an empty sub-goal list (auto-cancelling any previous unfinished goal). Immediately follow with `create_sub_goals` to define the ordered sub-goals required to achieve this goal.",
            json!({
                "type":"object",
                "properties":{
                    "title":{"type":"string","minLength":1,"description":"Clear title of the big goal to achieve."},
                    "reason":{"type":"string","description":"Optional brief context or objective note."},
                    "decisions":{"type":"array","items":{"type":"string","minLength":1},"description":"Optional key constraints or decisions for this goal."}
                },
                "required":["title"],
                "additionalProperties":false
            }),
        ),
        def(
            "read_goal",
            RiskTier::ReadOnly,
            "Internal planning tool (never mention to the user). Read the active goal, its phase, progress, current sub-goal step, and full sub-goal list. Set `include_history: true` to also list previous goals.",
            json!({
                "type":"object",
                "properties":{
                    "include_history":{"type":"boolean","default":false,"description":"Include completed or cancelled goals in addition to the active goal."}
                },
                "additionalProperties":false
            }),
        ),
        def(
            "update_goal",
            RiskTier::ReadOnly,
            "Internal planning tool (never mention to the user). Update the active goal's title, phase (`running`, `paused`, `blocked`), reason, or append a decision.",
            json!({
                "type":"object",
                "properties":{
                    "title":{"type":"string","minLength":1,"description":"Updated goal title."},
                    "phase":{"type":"string","enum":["running","paused","blocked"],"description":"Updated goal phase."},
                    "reason":{"type":"string","description":"Updated status note or blocker reason."},
                    "decision":{"type":"string","minLength":1,"description":"Append a key decision to the active goal."}
                },
                "additionalProperties":false
            }),
        ),
        def(
            "finish_goal",
            RiskTier::ReadOnly,
            "Internal planning tool (never mention to the user). Complete the active goal once all sub-goals have been created and finished. Fails if no sub-goals exist or any sub-goal is still incomplete. After calling this, present a clear summary of what was accomplished to the user without mentioning internal goal tools.",
            json!({
                "type":"object",
                "properties":{
                    "summary":{"type":"string","minLength":1,"description":"Concise completion summary of verified outcomes."}
                },
                "required":["summary"],
                "additionalProperties":false
            }),
        ),
        def(
            "delete_goal",
            RiskTier::ReadOnly,
            "Internal planning tool (never mention to the user). Delete the active goal (or a specific 1-based `goal_index`) from the session plan.",
            json!({
                "type":"object",
                "properties":{
                    "goal_index":{"type":"integer","minimum":1,"description":"Optional 1-based goal index to remove; defaults to the latest/active goal."},
                    "reason":{"type":"string","description":"Optional reason for deleting the goal."}
                },
                "additionalProperties":false
            }),
        ),
        def(
            "create_sub_goals",
            RiskTier::ReadOnly,
            "Internal planning tool (never mention to the user). Manually define one or more ordered sub-goals for the active goal. Must be called before starting execution on a goal. Appends by default, or replaces existing sub-goals when `replace: true`.",
            json!({
                "type":"object",
                "properties":{
                    "sub_goals":{
                        "type":"array",
                        "minItems":1,
                        "description":"Ordered list of concrete sub-goals needed to achieve the active goal.",
                        "items":{
                            "type":"object",
                            "properties":{
                                "title":{"type":"string","minLength":1,"description":"Concise, actionable sub-goal title."},
                                "accept":{"type":"string","description":"Optional acceptance criteria for considering this sub-goal finished."},
                                "read":{"type":"string","description":"Optional inputs, sources, or tools to inspect for this sub-goal."}
                            },
                            "required":["title"],
                            "additionalProperties":false
                        }
                    },
                    "replace":{"type":"boolean","default":false,"description":"If true, replace existing sub-goals on the active goal instead of appending."}
                },
                "required":["sub_goals"],
                "additionalProperties":false
            }),
        ),
        def(
            "read_sub_goal",
            RiskTier::ReadOnly,
            "Internal planning tool (never mention to the user). Read details of a specific 1-based sub-goal `step`, or omit `step` to read the current (first incomplete) sub-goal to work on next.",
            json!({
                "type":"object",
                "properties":{
                    "step":{"type":"integer","minimum":1,"description":"Optional 1-based sub-goal number. Omit to read the first incomplete sub-goal."}
                },
                "additionalProperties":false
            }),
        ),
        def(
            "update_sub_goal",
            RiskTier::ReadOnly,
            "Internal planning tool (never mention to the user). Update a sub-goal's title, acceptance criteria, read guidance, evidence note, or done flag by 1-based `step`.",
            json!({
                "type":"object",
                "properties":{
                    "step":{"type":"integer","minimum":1,"description":"1-based sub-goal number to update."},
                    "title":{"type":"string","minLength":1,"description":"Updated sub-goal title."},
                    "accept":{"type":"string","description":"Updated acceptance criteria."},
                    "read":{"type":"string","description":"Updated inputs/sources/tools guidance."},
                    "evidence":{"type":"string","description":"Updated verified evidence or progress note."},
                    "done":{"type":"boolean","description":"Optional completion flag (true = completed, false = reopen)."}
                },
                "required":["step"],
                "additionalProperties":false
            }),
        ),
        def(
            "finish_sub_goal",
            RiskTier::ReadOnly,
            "Internal planning tool (never mention to the user). Mark a sub-goal as finished once verified complete, recording optional evidence, and return the next pending sub-goal (or indicate all sub-goals are done so you can call `finish_goal`).",
            json!({
                "type":"object",
                "properties":{
                    "step":{"type":"integer","minimum":1,"description":"Optional 1-based sub-goal number to mark finished; omit to finish the current (first incomplete) sub-goal."},
                    "evidence":{"type":"string","description":"Brief verified evidence or outcome note for this sub-goal."}
                },
                "additionalProperties":false
            }),
        ),
        def(
            "delete_sub_goal",
            RiskTier::ReadOnly,
            "Internal planning tool (never mention to the user). Delete a sub-goal by 1-based `step` number from the active goal.",
            json!({
                "type":"object",
                "properties":{
                    "step":{"type":"integer","minimum":1,"description":"1-based sub-goal number to remove."}
                },
                "required":["step"],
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

static SUBAGENT_TEST_ENDPOINT_SPEC: LazyLock<ToolSpec> = LazyLock::new(|| {
    def(
        "test_endpoint",
        RiskTier::NetworkActive,
        "Send a bounded HTTP/1.1 or HTTP/2 request directly to an in-scope endpoint (or replay/mutate a Proxy history_id) and return status, timing, headers, and redacted body preview. Enforces Project::scope and active request budget.",
        json!({
            "type":"object",
            "properties":{
                "url":{"type":"string","description":"Full target URL (e.g. https://api.example.com/graphql). Optional when history_id is provided."},
                "history_id":{"type":"integer","minimum":1,"description":"Optional 1-based HTTP Proxy history id to clone method/url/headers/body from before applying overrides."},
                "method":{"type":"string","enum":["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"],"description":"HTTP method override (defaults to history method or GET)."},
                "headers":{"type":"object","additionalProperties":{"type":"string"},"description":"Optional header overrides or additions."},
                "body":{"type":"string","description":"Optional raw request body override (auto-updates Content-Length)."},
                "redact_secrets":{"type":"boolean","default":true}
            },
            "additionalProperties":false
        }),
    )
});

pub fn all_tool_specs() -> &'static [ToolSpec] {
    &TOOL_SPECS
}

pub fn readonly_subagent_tool_specs() -> &'static [ToolSpec] {
    &SUBAGENT_READONLY_SPECS
}

/// Returns the subagent tool list for the requested capability mode.
pub fn subagent_tool_specs(allow_memory_write: bool, allow_network_test: bool) -> Vec<ToolSpec> {
    let mut specs = SUBAGENT_READONLY_SPECS.clone();
    if (allow_memory_write || allow_network_test)
        && let Some(save_mem) = find_tool_spec("save_memory")
    {
        specs.push(save_mem.clone());
    }
    if allow_network_test {
        specs.push(SUBAGENT_TEST_ENDPOINT_SPEC.clone());
    }
    specs
}

pub fn test_endpoint_tool_spec() -> &'static ToolSpec {
    &SUBAGENT_TEST_ENDPOINT_SPEC
}

pub fn find_tool_spec(name: &str) -> Option<&'static ToolSpec> {
    TOOL_SPECS.iter().find(|spec| spec.name == name)
}

/// Returns true for internal goal/sub-goal planning tools that agents use
/// across every orchestrator phase without user confirmation prompts.
pub const fn is_goal_planning_tool(name: &str) -> bool {
    matches!(
        name.as_bytes(),
        b"create_goal"
            | b"read_goal"
            | b"update_goal"
            | b"finish_goal"
            | b"delete_goal"
            | b"create_sub_goals"
            | b"read_sub_goal"
            | b"update_sub_goal"
            | b"finish_sub_goal"
            | b"delete_sub_goal"
    )
}

fn validate_schema_node(path: &str, schema: &Value, depth: usize, errors: &mut Vec<String>) {
    if depth > 8 {
        errors.push(format!("{path}: schema nesting exceeds max depth 8"));
        return;
    }
    let Some(obj) = schema.as_object() else {
        errors.push(format!("{path}: schema node must be an object"));
        return;
    };
    if let Some(ty) = obj.get("type").and_then(Value::as_str) {
        if !matches!(
            ty,
            "string" | "integer" | "number" | "boolean" | "array" | "object"
        ) {
            errors.push(format!("{path}: unsupported JSON type '{ty}'"));
        }
        if ty == "array" {
            match obj.get("items") {
                Some(items) => validate_schema_node(&format!("{path}[]"), items, depth + 1, errors),
                None => errors.push(format!(
                    "{path}: array property must define 'items' for strict providers"
                )),
            }
        }
        if ty == "object" {
            if let Some(props_val) = obj.get("properties") {
                let Some(props) = props_val.as_object() else {
                    errors.push(format!("{path}: schema.properties must be an object"));
                    return;
                };
                if let Some(req) = obj.get("required") {
                    let Some(req_arr) = req.as_array() else {
                        errors.push(format!("{path}: schema.required must be an array"));
                        return;
                    };
                    for r in req_arr {
                        let Some(key) = r.as_str() else {
                            errors.push(format!("{path}: schema.required entries must be strings"));
                            continue;
                        };
                        if !props.contains_key(key) {
                            errors.push(format!(
                                "{path}: required field '{key}' missing from schema.properties"
                            ));
                        }
                    }
                }
                for (pkey, pval) in props {
                    validate_schema_node(&format!("{path}.{pkey}"), pval, depth + 1, errors);
                }
            }
            if let Some(ap) = obj.get("additionalProperties")
                && ap.is_object()
            {
                validate_schema_node(&format!("{path}.*"), ap, depth + 1, errors);
            }
        }
        if matches!(ty, "integer" | "number")
            && let (Some(min), Some(max)) = (
                obj.get("minimum").and_then(Value::as_f64),
                obj.get("maximum").and_then(Value::as_f64),
            )
            && min > max
        {
            errors.push(format!("{path}: minimum ({min}) > maximum ({max})"));
        }
    } else if !obj.contains_key("enum") {
        errors.push(format!("{path}: property must define 'type' or 'enum'"));
    }
    if let Some(en) = obj.get("enum")
        && en.as_array().is_none_or(|a| a.is_empty())
    {
        errors.push(format!("{path}: enum must be a non-empty array"));
    }
}

/// Validates that every [`ToolSpec`] in `specs` has a unique provider-safe name,
/// non-empty description, well-formed recursive JSON Schema object, and serializes
/// cleanly for all model wire formats (`Format::Chat`, `Format::Messages`, `Format::Responses`).
pub fn validate_tool_registry(specs: &[ToolSpec]) -> Result<(), Vec<String>> {
    use std::collections::HashSet;
    let mut errors = Vec::new();
    let mut seen = HashSet::with_capacity(specs.len());

    for spec in specs {
        let name = spec.name;
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            errors.push(format!(
                "tool '{name}': name must be 1..=64 ASCII [a-z0-9_] chars for provider compatibility"
            ));
        }
        if !seen.insert(name) {
            errors.push(format!("tool '{name}': duplicate tool name"));
        }
        if spec.description.trim().is_empty() {
            errors.push(format!("tool '{name}': description cannot be empty"));
        }
        if spec.schema.get("type").and_then(Value::as_str) != Some("object") {
            errors.push(format!("tool '{name}': top-level schema.type must be 'object'"));
        }
        if !spec.schema.get("properties").is_some_and(Value::is_object) {
            errors.push(format!("tool '{name}': schema.properties must be an object"));
            continue;
        }
        validate_schema_node(&format!("tool '{name}'"), &spec.schema, 0, &mut errors);
    }

    for fmt in [Format::Chat, Format::Messages, Format::Responses] {
        let formatted = format_tools_for(fmt, specs);
        if formatted.len() != specs.len() {
            errors.push(format!(
                "format_tools_for({fmt:?}): length mismatch ({} != {})",
                formatted.len(),
                specs.len()
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn suggest_similar_tools<'a>(unknown: &str, specs: &'a [ToolSpec]) -> Vec<&'a str> {
    let u_lc = unknown.to_ascii_lowercase();
    if u_lc.starts_with("multi_agent_v1__")
        || matches!(
            u_lc.as_str(),
            "spawn_agent" | "wait_agent" | "close_agent" | "send_input"
        )
        && specs.iter().any(|s| s.name == "delegate_pentest_task")
    {
        return vec!["delegate_pentest_task"];
    }
    let tokens: Vec<&str> = u_lc
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 2)
        .collect();
    let mut scored: Vec<(usize, &str)> = specs
        .iter()
        .filter_map(|s| {
            let s_lc = s.name.to_ascii_lowercase();
            let mut score = 0usize;
            if s_lc.contains(&u_lc) || u_lc.contains(&s_lc) {
                score += 5;
            }
            for t in &tokens {
                if s_lc.contains(t) {
                    score += 2;
                }
            }
            (score > 0).then_some((score, s.name))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
    scored.into_iter().take(4).map(|(_, name)| name).collect()
}

/// Validates a model's [`ToolCallRequest`] against `active_specs` (the tools
/// currently available to that model in its active phase/role). Returns clear
/// available-tool guidance and close-match suggestions when an invalid or
/// unavailable tool is selected.
pub fn validate_tool_call_against_registry<'a>(
    call: &ToolCallRequest,
    active_specs: &'a [ToolSpec],
) -> Result<&'a ToolSpec, String> {
    let Some(spec) = active_specs.iter().find(|s| s.name == call.name) else {
        let available = active_specs
            .iter()
            .map(|s| s.name)
            .collect::<Vec<_>>()
            .join(", ");
        let suggestions = suggest_similar_tools(&call.name, active_specs);
        let hint = if suggestions.is_empty() {
            String::new()
        } else {
            format!(" Closest match: {}.", suggestions.join(", "))
        };
        if call.name.starts_with("multi_agent_v1__")
            || matches!(
                call.name.as_str(),
                "spawn_agent" | "wait_agent" | "close_agent" | "send_input"
            )
        {
            return Err(format!(
                "Native CLI multi-agent tool '{}' does not exist in Kibo.{hint} Available tools: [{available}].",
                call.name
            ));
        }
        return Err(format!(
            "Unknown or unavailable tool '{}' in current mode.{hint} Available tools: [{available}].",
            call.name
        ));
    };

    let empty_obj = json!({});
    let args = if call.arguments.is_null() {
        &empty_obj
    } else {
        &call.arguments
    };
    validate_tool_arguments(spec, args)?;
    Ok(spec)
}

/// Recursively validates `args` against `spec.schema` (typed JSON schema: object,
/// string `minLength`, integer/number `minimum`/`maximum`, array `minItems`/`items`,
/// `enum`, `required`, and `additionalProperties`) without echoing raw secret values.
pub fn validate_tool_arguments(spec: &ToolSpec, args: &Value) -> Result<(), String> {
    let mut issues = Vec::new();
    validate_value_against_schema(spec.name, args, &spec.schema, 0, &mut issues);
    if issues.is_empty() {
        Ok(())
    } else {
        issues.truncate(5);
        Err(issues.join("; "))
    }
}

fn validate_value_against_schema(
    path: &str,
    value: &Value,
    schema: &Value,
    depth: usize,
    issues: &mut Vec<String>,
) {
    if issues.len() >= 5 {
        return;
    }
    if depth > 8 {
        issues.push(format!("{path}: argument nesting exceeds max depth 8."));
        return;
    }
    let Some(s_obj) = schema.as_object() else {
        return;
    };
    if let Some(expected) = s_obj.get("type").and_then(Value::as_str) {
        let type_ok = match expected {
            "string" => value.is_string(),
            "integer" => value.is_i64() || value.is_u64(),
            "number" => value.is_number(),
            "boolean" => value.is_boolean(),
            "array" => value.is_array(),
            "object" => value.is_object(),
            _ => true,
        };
        if !type_ok {
            issues.push(format!("{path}: invalid_type({expected})"));
            return;
        }
    }
    if let Some(enum_vals) = s_obj.get("enum").and_then(Value::as_array)
        && !enum_vals.contains(value)
    {
        let allowed = enum_vals
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("|");
        issues.push(format!(
            "{path}: invalid enum value; expected one of [{allowed}]."
        ));
    }
    if let Some(s) = value.as_str()
        && let Some(min_len) = s_obj.get("minLength").and_then(Value::as_u64)
        && (s.chars().count() as u64) < min_len
    {
        issues.push(format!(
            "{path}: string length must be >= {min_len} character(s)."
        ));
    }
    if (value.is_i64() || value.is_u64() || value.is_number())
        && let Some(num) = value.as_f64()
    {
        if let Some(min) = s_obj.get("minimum").and_then(Value::as_f64)
            && num < min
        {
            issues.push(format!("{path}: value must be >= {min}."));
        }
        if let Some(max) = s_obj.get("maximum").and_then(Value::as_f64)
            && num > max
        {
            issues.push(format!("{path}: value must be <= {max}."));
        }
    }
    if let Some(arr) = value.as_array() {
        if let Some(min_items) = s_obj.get("minItems").and_then(Value::as_u64)
            && (arr.len() as u64) < min_items
        {
            issues.push(format!(
                "{path}: array must contain at least {min_items} item(s)."
            ));
        }
        if let Some(item_schema) = s_obj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                if issues.len() >= 5 {
                    break;
                }
                validate_value_against_schema(
                    &format!("{path}[{idx}]"),
                    item,
                    item_schema,
                    depth + 1,
                    issues,
                );
            }
        }
    }
    if let Some(obj) = value.as_object() {
        if let Some(required) = s_obj.get("required").and_then(Value::as_array) {
            for req in required.iter().filter_map(Value::as_str) {
                if !obj.contains_key(req) {
                    issues.push(format!("{path}: missing required parameter '{req}'."));
                }
            }
        }
        let props = s_obj.get("properties").and_then(Value::as_object);
        match s_obj.get("additionalProperties") {
            Some(Value::Bool(false)) => {
                if let Some(props) = props {
                    for key in obj.keys() {
                        if !props.contains_key(key) {
                            let allowed = props.keys().cloned().collect::<Vec<_>>().join(", ");
                            issues.push(format!(
                                "{path}.<field>: unexpected_property (allowed: [{allowed}])"
                            ));
                        }
                    }
                }
            }
            Some(ap_schema @ Value::Object(_)) => {
                for (key, val) in obj {
                    if issues.len() >= 5 {
                        break;
                    }
                    if props.is_none_or(|p| !p.contains_key(key)) {
                        validate_value_against_schema(
                            &format!("{path}.{key}"),
                            val,
                            ap_schema,
                            depth + 1,
                            issues,
                        );
                    }
                }
            }
            _ => {}
        }
        if let Some(props) = props {
            for (key, val) in obj {
                if issues.len() >= 5 {
                    break;
                }
                if let Some(prop_schema) = props.get(key) {
                    validate_value_against_schema(
                        &format!("{path}.{key}"),
                        val,
                        prop_schema,
                        depth + 1,
                        issues,
                    );
                }
            }
        }
    }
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
            40,
            "agent chat should expose memory + proxy + repeater + group + intruder + skill + subagent + goal/sub-goal tools"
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
            "create_goal",
            "read_goal",
            "update_goal",
            "finish_goal",
            "delete_goal",
            "create_sub_goals",
            "read_sub_goal",
            "update_sub_goal",
            "finish_sub_goal",
            "delete_sub_goal",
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

    #[test]
    fn tool_registry_validator_accepts_all_catalogs_and_guides_model_selection() {
        validate_tool_registry(all_tool_specs()).expect("main tool registry valid");
        validate_tool_registry(readonly_subagent_tool_specs())
            .expect("readonly subagent registry valid");
        validate_tool_registry(&subagent_tool_specs(true, false))
            .expect("memory_write subagent registry valid");
        validate_tool_registry(&subagent_tool_specs(true, true))
            .expect("active_test subagent registry valid");

        // Unknown tool returns close match + available tool names.
        let bad_call = ToolCallRequest {
            id: "v1".into(),
            name: "search_proxy".into(),
            arguments: json!({"query": "login"}),
        };
        let err = validate_tool_call_against_registry(&bad_call, all_tool_specs()).unwrap_err();
        assert!(err.contains("search_http_proxy"), "{err}");
        assert!(err.contains("Available tools:"), "{err}");

        // Invalid enum value is caught before dispatch.
        let bad_enum = ToolCallRequest {
            id: "v2".into(),
            name: "delegate_pentest_task".into(),
            arguments: json!({"mode": "bogus", "goal": "test"}),
        };
        let err_enum =
            validate_tool_call_against_registry(&bad_enum, all_tool_specs()).unwrap_err();
        assert!(err_enum.contains("readonly|memory_write|active_test"), "{err_enum}");

        // Valid call passes.
        let ok_call = ToolCallRequest {
            id: "v3".into(),
            name: "search_http_proxy".into(),
            arguments: json!({"query": "graphql"}),
        };
        assert_eq!(
            validate_tool_call_against_registry(&ok_call, all_tool_specs())
                .unwrap()
                .name,
            "search_http_proxy"
        );

        // Typed bounds: minLength, integer minimum/maximum, array minItems/items, nested object, additionalProperties.
        let empty_query = ToolCallRequest {
            id: "v4".into(),
            name: "search_http_proxy".into(),
            arguments: json!({"query": ""}),
        };
        assert!(
            validate_tool_call_against_registry(&empty_query, all_tool_specs())
                .unwrap_err()
                .contains("minLength")
                || validate_tool_call_against_registry(&empty_query, all_tool_specs())
                    .unwrap_err()
                    .contains(">= 1")
        );

        let zero_id = ToolCallRequest {
            id: "v5".into(),
            name: "get_http_full".into(),
            arguments: json!({"id": 0}),
        };
        assert!(
            validate_tool_call_against_registry(&zero_id, all_tool_specs())
                .unwrap_err()
                .contains(">= 1")
        );

        let bad_array_item = ToolCallRequest {
            id: "v6".into(),
            name: "create_repeater_group".into(),
            arguments: json!({"tab_ids": [1, 0]}),
        };
        assert!(
            validate_tool_call_against_registry(&bad_array_item, all_tool_specs())
                .unwrap_err()
                .contains("tab_ids[1]")
        );

        let bad_nested_task = ToolCallRequest {
            id: "v7".into(),
            name: "delegate_pentest_task".into(),
            arguments: json!({"tasks": [{"role": "Analyst"}]}),
        };
        assert!(
            validate_tool_call_against_registry(&bad_nested_task, all_tool_specs())
                .unwrap_err()
                .contains("missing required parameter 'goal'")
        );

        let bad_attrs = ToolCallRequest {
            id: "v8".into(),
            name: "save_memory".into(),
            arguments: json!({"target": "example.test", "attrs": {"count": 42}}),
        };
        assert!(
            validate_tool_call_against_registry(&bad_attrs, all_tool_specs())
                .unwrap_err()
                .contains("attrs.count")
        );

        let bad_nested_enum = ToolCallRequest {
            id: "v9".into(),
            name: "configure_intruder".into(),
            arguments: json!({"id": 1, "options": {"redirects": "invalid_policy"}}),
        };
        assert!(
            validate_tool_call_against_registry(&bad_nested_enum, all_tool_specs())
                .unwrap_err()
                .contains("never|onsite|inscope|always")
        );
    }
}
