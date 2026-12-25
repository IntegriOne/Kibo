//! Minimalist manual Skill editor and Memory / Web Memory tool runner inside `Memory & skills`.
use super::{Action as A, App, M, Task, agent_bridge, msg};
use crate::{View, widgets::*};
use iced::{
    Border, Center, Fill,
    widget::{checkbox, column, container, pick_list, row, space, text_editor},
};
use kibo::agents::kibo::target_memory;
use super::ToolCallRequest;
const AMBER: iced::Color = iced::Color::from_rgb8(180, 108, 12);
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fmt;

pub(super) const MANUAL_CALL_PREFIX: &str = "manual-mem-tool-";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemoryToolKind {
    ReadMemory,
    SaveMemory,
    FindMemory,
    ReadWebMemory,
    SaveWebMemory,
    FetchWebAssets,
    FindWebMemory,
}

impl MemoryToolKind {
    pub const ALL: [Self; 7] = [
        Self::ReadMemory,
        Self::SaveMemory,
        Self::FindMemory,
        Self::ReadWebMemory,
        Self::SaveWebMemory,
        Self::FetchWebAssets,
        Self::FindWebMemory,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadMemory => "read_memory",
            Self::SaveMemory => "save_memory",
            Self::FindMemory => "find_memory",
            Self::ReadWebMemory => "read_web_memory",
            Self::SaveWebMemory => "save_web_memory",
            Self::FetchWebAssets => "fetch_web_assets",
            Self::FindWebMemory => "find_web_memory",
        }
    }

    pub const fn needs_target(self) -> bool {
        matches!(
            self,
            Self::ReadMemory
                | Self::SaveMemory
                | Self::ReadWebMemory
                | Self::SaveWebMemory
                | Self::FetchWebAssets
        )
    }

    pub fn actions(self) -> &'static [&'static str] {
        match self {
            Self::ReadMemory => &["inspect", "outline", "neighbors", "trace", "coverage", "search"],
            Self::SaveMemory => &[
                "add_fact",
                "set_matrix",
                "seed_endpoint",
                "seed_from_project",
                "upsert_node",
                "upsert_edge",
                "record_test",
                "ingest_batch",
            ],
            Self::ReadWebMemory => &[
                "stats",
                "index",
                "exchange",
                "asset",
                "search",
                "extract",
                "coverage",
                "outline",
                "versions",
                "trace",
                "search_index",
                "js_symbols",
                "callers",
                "callees",
                "js_trace",
            ],
            Self::SaveWebMemory => &[
                "sync_history",
                "capture_repeater",
                "extract_js",
                "sync_index",
                "unwatch",
            ],
            Self::FetchWebAssets => &["collect_js"],
            Self::FindMemory | Self::FindWebMemory => &[],
        }
    }

    pub fn default_action(self) -> &'static str {
        self.actions().first().copied().unwrap_or("")
    }
}

impl fmt::Display for MemoryToolKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SkillChoice {
    Existing(String),
    NewSkill,
}

impl fmt::Display for SkillChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Existing(name) => write!(f, "/{name}"),
            Self::NewSkill => f.write_str("+ New skill..."),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TargetChoice {
    Existing(String),
    NewTarget,
}

impl fmt::Display for TargetChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Existing(host) => f.write_str(host),
            Self::NewTarget => f.write_str("+ New target..."),
        }
    }
}

const MAX_OUTPUT_DISPLAY_BYTES: usize = 512 * 1024;

fn json_reports_truncated(raw: &str) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return false;
    };
    val.get("truncated").and_then(Value::as_bool) == Some(true)
        || val.get("eof").and_then(Value::as_bool) == Some(false)
}

pub(super) struct ToolOutput {
    pub tool_name: String,
    pub ok: bool,
    pub truncated: bool,
    pub pretty_json: String,
    pub content: text_editor::Content,
}

impl ToolOutput {
    fn new(tool_name: String, ok: bool, pretty_json: String) -> Self {
        let payload_truncated = json_reports_truncated(&pretty_json);
        let display_truncated = pretty_json.len() > MAX_OUTPUT_DISPLAY_BYTES;
        let display_text = if display_truncated {
            let mut cut = MAX_OUTPUT_DISPLAY_BYTES.min(pretty_json.len());
            while cut > 0 && !pretty_json.is_char_boundary(cut) {
                cut -= 1;
            }
            format!(
                "{}\n\n... [truncated: showing {} of {} bytes — click Copy for full output]",
                &pretty_json[..cut],
                cut,
                pretty_json.len()
            )
        } else if payload_truncated {
            format!(
                "{pretty_json}\n\n// [truncated — output hit tool limit; displayed results above are partial]"
            )
        } else {
            pretty_json.clone()
        };
        let content = text_editor::Content::with_text(&display_text);
        Self {
            tool_name,
            ok,
            truncated: payload_truncated || display_truncated,
            pretty_json,
            content,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Action {
    SelectSkill(SkillChoice),
    SkillName(String),
    SkillBody(text_editor::Action),
    EditSkill { name: String, body: String },
    CancelEditSkill,
    DeleteSelectedSkill,
    SaveSkill,
    SelectTool(MemoryToolKind),
    SelectTarget(TargetChoice),
    NewTargetInput(String),
    RefreshTargets,
    SetAction(String),
    SetEnum(&'static str, String),
    SetField(&'static str, String),
    SetBool(&'static str, bool),
    Run,
    OutputAction(text_editor::Action),
    ClearOutput,
    CopyOutput,
}

pub(super) struct MemoryConsole {
    // Manual Skill editor
    pub editing_skill: Option<String>,
    pub skill_name: String,
    pub skill_body: text_editor::Content,
    pub skill_status: Option<(bool, String)>,

    // Manual Memory / Web Memory tool runner
    pub tool: MemoryToolKind,
    pub known_targets: Vec<String>,
    pub selected_target: TargetChoice,
    pub new_target_input: String,
    pub action: String,

    // Enum dropdown selections
    pub kind_opt: String,
    pub method_opt: String,
    pub status_opt: String,
    pub direction_opt: String,
    pub web_kind_opt: String,
    pub search_index_kind_opt: String,
    pub part_opt: String,
    pub sort_by_opt: String,
    pub search_in_opt: String,

    // Parameter text inputs
    pub query: String,
    pub key: String,
    pub text: String,
    pub location: String,
    pub name: String,
    pub from: String,
    pub to: String,
    pub edge_type: String,
    pub path: String,
    pub bug_class: String,
    pub notes: String,
    pub evidence_ref: String,
    pub content_type: String,
    pub attrs_json: String,
    pub props_json: String,
    pub nodes_json: String,
    pub edges_json: String,
    pub url: String,
    pub url_contains: String,
    pub host: String,
    pub asset_kind: String,
    pub discovery: String,
    pub status_filter: String,
    pub id_input: String,
    pub asset_id_input: String,
    pub since_id_input: String,
    pub index_input: String,
    pub depth_input: String,
    pub offset_input: String,
    pub limit_input: String,
    pub line_start_input: String,
    pub line_end_input: String,
    pub context_chars_input: String,
    pub min_name_len_input: String,
    pub ids_input: String,
    pub cdn_host_input: String,
    pub max_depth_input: String,
    pub max_assets_input: String,
    pub urls_input: String,

    // Boolean flags
    pub extract_js: bool,
    pub auto_sync: bool,
    pub auto_fetch_js: bool,
    pub include_cdn: bool,
    pub include_source_maps: bool,
    pub follow_nested: bool,
    pub dry_run: bool,
    pub force: bool,
    pub rebuild: bool,
    pub redact_secrets: bool,
    pub regex: bool,
    pub case_sensitive: bool,
    pub current_only: bool,
    pub exported_only: bool,
    pub hide_anon: bool,

    // Execution state & on-demand pretty JSON output
    pub running: bool,
    pub seq: u64,
    pub last_output: Option<ToolOutput>,
}

impl Default for MemoryConsole {
    fn default() -> Self {
        Self {
            editing_skill: None,
            skill_name: String::new(),
            skill_body: text_editor::Content::new(),
            skill_status: None,
            tool: MemoryToolKind::ReadMemory,
            known_targets: Vec::new(),
            selected_target: TargetChoice::NewTarget,
            new_target_input: String::new(),
            action: MemoryToolKind::ReadMemory.default_action().to_owned(),
            kind_opt: "endpoint".into(),
            method_opt: "GET".into(),
            status_opt: "not_tested".into(),
            direction_opt: "both".into(),
            web_kind_opt: "all".into(),
            search_index_kind_opt: "all".into(),
            part_opt: "both".into(),
            sort_by_opt: "out_degree".into(),
            search_in_opt: "all".into(),
            query: String::new(),
            key: String::new(),
            text: String::new(),
            location: String::new(),
            name: String::new(),
            from: String::new(),
            to: String::new(),
            edge_type: String::new(),
            path: String::new(),
            bug_class: String::new(),
            notes: String::new(),
            evidence_ref: String::new(),
            content_type: String::new(),
            attrs_json: String::new(),
            props_json: String::new(),
            nodes_json: String::new(),
            edges_json: String::new(),
            url: String::new(),
            url_contains: String::new(),
            host: String::new(),
            asset_kind: String::new(),
            discovery: String::new(),
            status_filter: String::new(),
            id_input: String::new(),
            asset_id_input: String::new(),
            since_id_input: String::new(),
            index_input: String::new(),
            depth_input: String::new(),
            offset_input: String::new(),
            limit_input: String::new(),
            line_start_input: String::new(),
            line_end_input: String::new(),
            context_chars_input: String::new(),
            min_name_len_input: String::new(),
            ids_input: String::new(),
            cdn_host_input: String::new(),
            max_depth_input: String::new(),
            max_assets_input: String::new(),
            urls_input: String::new(),
            extract_js: true,
            auto_sync: false,
            auto_fetch_js: true,
            include_cdn: true,
            include_source_maps: false,
            follow_nested: true,
            dry_run: false,
            force: false,
            rebuild: false,
            redact_secrets: true,
            regex: false,
            case_sensitive: false,
            current_only: false,
            exported_only: false,
            hide_anon: false,
            running: false,
            seq: 0,
            last_output: None,
        }
    }
}

const FACT_AND_NODE_KINDS: [&str; 15] = [
    "endpoint",
    "tech",
    "js",
    "auth",
    "waf",
    "refuted",
    "finding",
    "lesson",
    "host",
    "parameter",
    "evidence",
    "bug_class",
    "tool",
    "hypothesis",
    "observation",
];
const HTTP_METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"];
const MATRIX_STATUSES: [&str; 5] = ["not_tested", "testing", "refuted", "vuln", "skipped"];
const DIRECTIONS: [&str; 3] = ["both", "in", "out"];
const WEB_INDEX_KINDS: [&str; 4] = ["all", "exchanges", "assets", "refs"];
const SEARCH_INDEX_KINDS: [&str; 5] = ["all", "assets", "exchanges", "refs", "source_maps"];
const EXCHANGE_PARTS: [&str; 3] = ["both", "request", "response"];
const JS_SORT_BY: [&str; 4] = ["out_degree", "in_degree", "exported", "location"];
const SEARCH_SCOPES: [&str; 5] = ["all", "js", "assets", "request", "response"];

fn send(a: Action) -> M {
    msg(A::MemoryConsole(a))
}

fn push_nonempty(map: &mut Map<String, Value>, key: &str, val: &str) {
    let trimmed = val.trim();
    if !trimmed.is_empty() {
        map.insert(key.to_owned(), Value::String(trimmed.to_owned()));
    }
}

fn push_u64(map: &mut Map<String, Value>, key: &str, val: &str) -> Result<(), String> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed = trimmed
        .parse::<u64>()
        .map_err(|_| format!("Invalid integer for `{key}`: '{trimmed}'"))?;
    map.insert(key.to_owned(), Value::Number(parsed.into()));
    Ok(())
}

fn push_json(map: &mut Map<String, Value>, key: &str, val: &str) -> Result<(), String> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("Invalid JSON for `{key}`: {e}"))?;
    map.insert(key.to_owned(), parsed);
    Ok(())
}

pub(super) fn pretty_json_str(raw: &str) -> String {
    match serde_json::from_str::<Value>(raw) {
        Ok(val) => serde_json::to_string_pretty(&val).unwrap_or_else(|_| raw.to_owned()),
        Err(_) => raw.to_owned(),
    }
}

impl MemoryConsole {
    pub fn target_options(&self) -> Vec<TargetChoice> {
        let mut opts: Vec<TargetChoice> = self
            .known_targets
            .iter()
            .cloned()
            .map(TargetChoice::Existing)
            .collect();
        // Always place "+ New target..." as the last item in the dropdown.
        opts.push(TargetChoice::NewTarget);
        opts
    }

    pub fn effective_target(&self) -> String {
        match &self.selected_target {
            TargetChoice::Existing(host) => host.trim().to_owned(),
            TargetChoice::NewTarget => self.new_target_input.trim().to_owned(),
        }
    }

    pub fn set_known_targets(&mut self, targets: Vec<String>) {
        self.known_targets = targets;
        match &self.selected_target {
            TargetChoice::Existing(cur) if self.known_targets.iter().any(|t| t == cur) => {}
            TargetChoice::NewTarget if !self.new_target_input.trim().is_empty() => {}
            _ => {
                if let Some(first) = self.known_targets.first() {
                    self.selected_target = TargetChoice::Existing(first.clone());
                } else {
                    self.selected_target = TargetChoice::NewTarget;
                }
            }
        }
    }

    pub fn build_args(&self) -> Result<Value, String> {
        let mut map = Map::new();
        if self.tool.needs_target() {
            let target = self.effective_target();
            if target.is_empty() {
                return Err("Select an existing target or enter a new target host.".into());
            }
            map.insert("target".into(), Value::String(target));
        }

        match self.tool {
            MemoryToolKind::ReadMemory => {
                let act = if self.action.is_empty() {
                    "inspect"
                } else {
                    self.action.as_str()
                };
                map.insert("action".into(), Value::String(act.to_owned()));
                match act {
                    "neighbors" | "trace" => {
                        push_nonempty(&mut map, "key", &self.key);
                        push_u64(&mut map, "depth", &self.depth_input)?;
                        map.insert(
                            "direction".into(),
                            Value::String(self.direction_opt.clone()),
                        );
                    }
                    "search" => {
                        push_nonempty(&mut map, "query", &self.query);
                        push_nonempty(&mut map, "kind", &self.kind_opt);
                        push_nonempty(&mut map, "edge_type", &self.edge_type);
                    }
                    _ => {
                        push_nonempty(&mut map, "query", &self.query);
                    }
                }
                push_u64(&mut map, "limit", &self.limit_input)?;
            }
            MemoryToolKind::SaveMemory => {
                let act = if self.action.is_empty() {
                    "add_fact"
                } else {
                    self.action.as_str()
                };
                map.insert("action".into(), Value::String(act.to_owned()));
                match act {
                    "add_fact" => {
                        push_nonempty(&mut map, "kind", &self.kind_opt);
                        push_nonempty(&mut map, "text", &self.text);
                        push_nonempty(&mut map, "location", &self.location);
                    }
                    "set_matrix" | "record_test" => {
                        push_nonempty(&mut map, "method", &self.method_opt);
                        push_nonempty(&mut map, "path", &self.path);
                        push_nonempty(&mut map, "bug_class", &self.bug_class);
                        push_nonempty(&mut map, "status", &self.status_opt);
                        push_nonempty(&mut map, "notes", &self.notes);
                        push_nonempty(&mut map, "evidence_ref", &self.evidence_ref);
                    }
                    "seed_endpoint" => {
                        push_nonempty(&mut map, "method", &self.method_opt);
                        push_nonempty(&mut map, "path", &self.path);
                        push_nonempty(&mut map, "query", &self.query);
                        push_nonempty(&mut map, "content_type", &self.content_type);
                    }
                    "seed_from_project" => {}
                    "upsert_node" => {
                        push_nonempty(&mut map, "kind", &self.kind_opt);
                        push_nonempty(&mut map, "key", &self.key);
                        push_nonempty(&mut map, "name", &self.name);
                        push_nonempty(&mut map, "location", &self.location);
                        push_json(&mut map, "attrs", &self.attrs_json)?;
                    }
                    "upsert_edge" => {
                        push_nonempty(&mut map, "from", &self.from);
                        push_nonempty(&mut map, "to", &self.to);
                        push_nonempty(&mut map, "edge_type", &self.edge_type);
                        push_nonempty(&mut map, "location", &self.location);
                        push_json(&mut map, "props", &self.props_json)?;
                    }
                    "ingest_batch" => {
                        push_json(&mut map, "nodes", &self.nodes_json)?;
                        push_json(&mut map, "edges", &self.edges_json)?;
                    }
                    _ => {}
                }
            }
            MemoryToolKind::FindMemory => {
                push_nonempty(&mut map, "query", &self.query);
                push_nonempty(&mut map, "kind", &self.text);
                push_nonempty(&mut map, "edge_type", &self.edge_type);
                push_u64(&mut map, "limit", &self.limit_input)?;
            }
            MemoryToolKind::ReadWebMemory => {
                let act = if self.action.is_empty() {
                    "stats"
                } else {
                    self.action.as_str()
                };
                map.insert("action".into(), Value::String(act.to_owned()));
                match act {
                    "index" => {
                        map.insert("kind".into(), Value::String(self.web_kind_opt.clone()));
                        push_nonempty(&mut map, "url_contains", &self.url_contains);
                        push_nonempty(&mut map, "host", &self.host);
                        push_nonempty(&mut map, "asset_kind", &self.asset_kind);
                        push_nonempty(&mut map, "discovery", &self.discovery);
                        push_nonempty(&mut map, "status", &self.status_filter);
                        push_u64(&mut map, "offset", &self.offset_input)?;
                        push_u64(&mut map, "limit", &self.limit_input)?;
                    }
                    "exchange" => {
                        push_u64(&mut map, "id", &self.id_input)?;
                        map.insert("part".into(), Value::String(self.part_opt.clone()));
                        map.insert("redact_secrets".into(), Value::Bool(self.redact_secrets));
                        push_u64(&mut map, "offset", &self.offset_input)?;
                        push_u64(&mut map, "limit", &self.limit_input)?;
                    }
                    "asset" => {
                        push_u64(&mut map, "id", &self.id_input)?;
                        push_nonempty(&mut map, "url", &self.url);
                        push_u64(&mut map, "line_start", &self.line_start_input)?;
                        push_u64(&mut map, "line_end", &self.line_end_input)?;
                        push_u64(&mut map, "offset", &self.offset_input)?;
                        push_u64(&mut map, "limit", &self.limit_input)?;
                    }
                    "search" => {
                        push_nonempty(&mut map, "query", &self.query);
                        if !self.search_in_opt.is_empty() {
                            map.insert(
                                "in".into(),
                                Value::Array(vec![Value::String(self.search_in_opt.clone())]),
                            );
                        }
                        map.insert("regex".into(), Value::Bool(self.regex));
                        map.insert("case_sensitive".into(), Value::Bool(self.case_sensitive));
                        push_u64(&mut map, "context_chars", &self.context_chars_input)?;
                        push_u64(&mut map, "limit", &self.limit_input)?;
                    }
                    "extract" => {
                        push_u64(&mut map, "asset_id", &self.asset_id_input)?;
                        push_u64(&mut map, "limit", &self.limit_input)?;
                    }
                    "versions" => {
                        push_nonempty(&mut map, "url", &self.url);
                        push_u64(&mut map, "limit", &self.limit_input)?;
                    }
                    "trace" | "js_trace" => {
                        push_nonempty(&mut map, "key", &self.key);
                        push_u64(&mut map, "depth", &self.depth_input)?;
                        map.insert(
                            "direction".into(),
                            Value::String(self.direction_opt.clone()),
                        );
                        push_u64(&mut map, "limit", &self.limit_input)?;
                    }
                    "search_index" => {
                        push_nonempty(&mut map, "query", &self.query);
                        if self.search_index_kind_opt != "all" {
                            push_nonempty(&mut map, "kind", &self.search_index_kind_opt);
                        }
                        map.insert("current_only".into(), Value::Bool(self.current_only));
                        push_u64(&mut map, "limit", &self.limit_input)?;
                    }
                    "js_symbols" => {
                        push_u64(&mut map, "asset_id", &self.asset_id_input)?;
                        push_nonempty(&mut map, "query", &self.query);
                        map.insert("sort_by".into(), Value::String(self.sort_by_opt.clone()));
                        map.insert("exported_only".into(), Value::Bool(self.exported_only));
                        map.insert("hide_anon".into(), Value::Bool(self.hide_anon));
                        push_u64(&mut map, "min_name_len", &self.min_name_len_input)?;
                        push_u64(&mut map, "limit", &self.limit_input)?;
                    }
                    "callers" | "callees" => {
                        push_nonempty(&mut map, "key", &self.key);
                        push_u64(&mut map, "asset_id", &self.asset_id_input)?;
                        push_u64(&mut map, "limit", &self.limit_input)?;
                    }
                    _ => {}
                }
            }
            MemoryToolKind::SaveWebMemory => {
                let act = if self.action.is_empty() {
                    "sync_history"
                } else {
                    self.action.as_str()
                };
                map.insert("action".into(), Value::String(act.to_owned()));
                match act {
                    "sync_history" => {
                        if !self.ids_input.trim().is_empty() {
                            let mut ids = Vec::new();
                            for part in self.ids_input.split(',') {
                                let t = part.trim();
                                if t.is_empty() {
                                    continue;
                                }
                                let id = t
                                    .parse::<u64>()
                                    .map_err(|_| format!("Invalid integer in `ids`: '{t}'"))?;
                                ids.push(Value::Number(id.into()));
                            }
                            if !ids.is_empty() {
                                map.insert("ids".into(), Value::Array(ids));
                            }
                        }
                        push_u64(&mut map, "since_id", &self.since_id_input)?;
                        push_u64(&mut map, "limit", &self.limit_input)?;
                        map.insert("extract_js".into(), Value::Bool(self.extract_js));
                        map.insert("auto_sync".into(), Value::Bool(self.auto_sync));
                        map.insert("auto_fetch_js".into(), Value::Bool(self.auto_fetch_js));
                        map.insert("include_cdn".into(), Value::Bool(self.include_cdn));
                        push_nonempty(&mut map, "cdn_host", &self.cdn_host_input);
                    }
                    "capture_repeater" => {
                        push_u64(&mut map, "index", &self.index_input)?;
                    }
                    "extract_js" => {
                        map.insert("force".into(), Value::Bool(self.force));
                    }
                    "sync_index" => {
                        map.insert("rebuild".into(), Value::Bool(self.rebuild));
                    }
                    _ => {}
                }
            }
            MemoryToolKind::FetchWebAssets => {
                map.insert("action".into(), Value::String("collect_js".into()));
                map.insert("include_cdn".into(), Value::Bool(self.include_cdn));
                push_nonempty(&mut map, "cdn_host", &self.cdn_host_input);
                map.insert(
                    "include_source_maps".into(),
                    Value::Bool(self.include_source_maps),
                );
                map.insert("follow_nested".into(), Value::Bool(self.follow_nested));
                push_u64(&mut map, "max_depth", &self.max_depth_input)?;
                push_u64(&mut map, "max_assets", &self.max_assets_input)?;
                map.insert("dry_run".into(), Value::Bool(self.dry_run));
                if !self.urls_input.trim().is_empty() {
                    let urls: Vec<Value> = self
                        .urls_input
                        .split([',', '\n'])
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| Value::String(s.to_owned()))
                        .collect();
                    if !urls.is_empty() {
                        map.insert("urls".into(), Value::Array(urls));
                    }
                }
            }
            MemoryToolKind::FindWebMemory => {
                push_nonempty(&mut map, "query", &self.query);
                push_nonempty(&mut map, "asset_kind", &self.asset_kind);
                push_nonempty(&mut map, "discovery", &self.discovery);
                push_nonempty(&mut map, "status", &self.status_filter);
                push_u64(&mut map, "limit", &self.limit_input)?;
            }
        }
        Ok(Value::Object(map))
    }

    pub fn manual_skill_panel(&self, available_skills: &[String]) -> View<'_> {
        let mut skill_opts: Vec<SkillChoice> = available_skills
            .iter()
            .cloned()
            .map(SkillChoice::Existing)
            .collect();
        skill_opts.push(SkillChoice::NewSkill);
        let selected_skill = match &self.editing_skill {
            Some(name) if available_skills.iter().any(|s| s == name) => {
                SkillChoice::Existing(name.clone())
            }
            _ => SkillChoice::NewSkill,
        };
        let mut header_row = row![
            bold("Skill editor").size(13),
            pick_list(skill_opts, Some(selected_skill), |choice| {
                send(Action::SelectSkill(choice))
            })
            .text_size(12)
            .width(185),
            field("Skill name (e.g. idor-check)", &self.skill_name, |v| {
                send(Action::SkillName(v))
            })
            .width(Fill),
            primary("Save skill", send(Action::SaveSkill)),
        ]
        .spacing(8)
        .align_y(Center);
        if self.editing_skill.is_some() {
            header_row = header_row
                .push(btn("Delete", send(Action::DeleteSelectedSkill)))
                .push(btn("Cancel", send(Action::CancelEditSkill)));
        }
        let mut col = column![
            header_row,
            text_editor(&self.skill_body)
                .placeholder("SKILL.md content...")
                .on_action(|a| send(Action::SkillBody(a)))
                .height(104)
                .size(12),
        ]
        .spacing(6);

        if let Some((ok, msg_text)) = &self.skill_status {
            col = col.push(
                label(msg_text.as_str())
                    .size(11)
                    .tone(if *ok { ACCENT } else { AMBER }),
            );
        }
        super::view::panel(col).into()
    }

    pub fn tools_panel(&self) -> View<'_> {
        let tool_picker = pick_list(MemoryToolKind::ALL.to_vec(), Some(self.tool), |t| {
            send(Action::SelectTool(t))
        })
        .text_size(12)
        .width(165);

        let mut toolbar = row![tool_picker].spacing(8).align_y(Center);

        if self.tool.needs_target() {
            let target_opts = self.target_options();
            toolbar = toolbar.push(
                pick_list(target_opts, Some(self.selected_target.clone()), |c| {
                    send(Action::SelectTarget(c))
                })
                .text_size(12)
                .width(210),
            );
            toolbar = toolbar.push(btn("↻", send(Action::RefreshTargets)));
        }

        let actions = self.tool.actions();
        if !actions.is_empty() {
            let action_opts: Vec<String> = actions.iter().map(|s| (*s).to_owned()).collect();
            let current_act = if self.action.is_empty() {
                self.tool.default_action().to_owned()
            } else {
                self.action.clone()
            };
            toolbar = toolbar.push(
                pick_list(action_opts, Some(current_act), |a| send(Action::SetAction(a)))
                    .text_size(12)
                    .width(145),
            );
        }

        let run_label = if self.running { "Running..." } else { "▶ Run" };
        toolbar = toolbar
            .push(space().width(Fill))
            .push(primary(run_label, send(Action::Run)));

        let mut col = column![
            bold("Memory & Web Memory Tools").size(13),
            toolbar,
        ]
        .spacing(8);

        if self.tool.needs_target() && self.selected_target == TargetChoice::NewTarget {
            col = col.push(
                field("New target host (e.g. api.example.com)", &self.new_target_input, |v| {
                    send(Action::NewTargetInput(v))
                })
                .width(Fill),
            );
        }

        // Context-aware parameter inputs per tool & action
        col = self.push_param_fields(col);

        // Return JSON box ONLY appears after the user clicks Run (last_output is Some).
        // Uses a read-only text_editor so the user can select and copy any text with the cursor.
        if let Some(out) = &self.last_output {
            let status_color = if out.ok { ACCENT } else { AMBER };
            let status_text = if out.ok { "OK" } else { "ERROR" };
            let output_box = container(
                text_editor(&out.content)
                    .font(iced::Font::MONOSPACE)
                    .size(11)
                    .height(220)
                    .on_action(|a| send(Action::OutputAction(a))),
            )
            .width(Fill)
            .style(|theme: &iced::Theme| {
                let p = theme.extended_palette();
                container::Style {
                    background: Some(p.background.weak.color.into()),
                    border: Border {
                        color: p.background.strong.color,
                        width: 1.0,
                        radius: 4.0.into(),
                    },
                    ..Default::default()
                }
            });

            let mut header = row![
                bold(format!("Result · {}", out.tool_name)).size(12),
                label(status_text).size(11).tone(status_color),
            ]
            .spacing(6)
            .align_y(Center);
            if out.truncated {
                header = header.push(label("TRUNCATED").size(11).tone(AMBER));
            }
            header = header
                .push(space().width(Fill))
                .push(btn("Copy", send(Action::CopyOutput)))
                .push(btn("×", send(Action::ClearOutput)));
            col = col.push(hline()).push(
                column![
                    header,
                    output_box,
                ]
                .spacing(4),
            );
        }

        super::view::panel(col).into()
    }

    fn push_param_fields<'a>(
        &'a self,
        mut col: iced::widget::Column<'a, M>,
    ) -> iced::widget::Column<'a, M> {
        let act = if self.action.is_empty() {
            self.tool.default_action()
        } else {
            self.action.as_str()
        };
        let f = |placeholder: &'static str, value: &'a str, key: &'static str| {
            field(placeholder, value, move |v| send(Action::SetField(key, v))).width(Fill)
        };
        let dd = |opts: &[&str], current: &str, key: &'static str, w: f32| {
            let list: Vec<String> = opts.iter().map(|s| (*s).to_owned()).collect();
            pick_list(list, Some(current.to_owned()), move |v| {
                send(Action::SetEnum(key, v))
            })
            .text_size(12)
            .width(w)
        };

        match self.tool {
            MemoryToolKind::ReadMemory => match act {
                "neighbors" | "trace" => {
                    col = col.push(
                        row![
                            f("key (e.g. endpoint:POST /api/login)", &self.key, "key"),
                            dd(&DIRECTIONS, &self.direction_opt, "direction", 95.),
                            f("depth (1-5)", &self.depth_input, "depth").width(85),
                            f("limit", &self.limit_input, "limit").width(75),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
                "search" => {
                    col = col.push(
                        row![
                            f("query", &self.query, "query"),
                            dd(&FACT_AND_NODE_KINDS, &self.kind_opt, "kind", 120.),
                            f("edge_type", &self.edge_type, "edge_type").width(120),
                            f("limit", &self.limit_input, "limit").width(75),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
                _ => {
                    col = col.push(
                        row![
                            f("query (optional filter)", &self.query, "query"),
                            f("limit", &self.limit_input, "limit").width(85),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
            },
            MemoryToolKind::SaveMemory => match act {
                "add_fact" => {
                    col = col
                        .push(
                            row![
                                dd(&FACT_AND_NODE_KINDS, &self.kind_opt, "kind", 125.),
                                f("location (optional URL:line:col)", &self.location, "location"),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        )
                        .push(f("text (fact or observation)", &self.text, "text"));
                }
                "set_matrix" | "record_test" => {
                    col = col
                        .push(
                            row![
                                dd(&HTTP_METHODS, &self.method_opt, "method", 95.),
                                f("path (e.g. /api/users/{id})", &self.path, "path"),
                                f("bug_class (e.g. idor_bola)", &self.bug_class, "bug_class")
                                    .width(150),
                                dd(&MATRIX_STATUSES, &self.status_opt, "status", 115.),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        )
                        .push(
                            row![
                                f("notes", &self.notes, "notes"),
                                f("evidence_ref (e.g. hist#12)", &self.evidence_ref, "evidence_ref")
                                    .width(180),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        );
                }
                "seed_endpoint" => {
                    col = col.push(
                        row![
                            dd(&HTTP_METHODS, &self.method_opt, "method", 95.),
                            f("path", &self.path, "path"),
                            f("query", &self.query, "query").width(130),
                            f("content_type", &self.content_type, "content_type").width(150),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
                "upsert_node" => {
                    col = col
                        .push(
                            row![
                                dd(&FACT_AND_NODE_KINDS, &self.kind_opt, "kind", 120.),
                                f("key", &self.key, "key"),
                                f("name (optional)", &self.name, "name").width(150),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        )
                        .push(
                            row![
                                f("location (optional)", &self.location, "location"),
                                f("attrs JSON (optional)", &self.attrs_json, "attrs_json"),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        );
                }
                "upsert_edge" => {
                    col = col
                        .push(
                            row![
                                f("from node id", &self.from, "from"),
                                f("to node id", &self.to, "to"),
                                f("edge_type (e.g. EXPOSES)", &self.edge_type, "edge_type")
                                    .width(145),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        )
                        .push(
                            row![
                                f("location (optional)", &self.location, "location"),
                                f("props JSON (optional)", &self.props_json, "props_json"),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        );
                }
                "ingest_batch" => {
                    col = col.push(
                        row![
                            f("nodes JSON array", &self.nodes_json, "nodes_json"),
                            f("edges JSON array", &self.edges_json, "edges_json"),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
                _ => {}
            },
            MemoryToolKind::FindMemory => {
                col = col.push(
                    row![
                        f("query (empty = list all)", &self.query, "query"),
                        f("kind (optional)", &self.text, "text").width(115),
                        f("edge_type (optional)", &self.edge_type, "edge_type").width(125),
                        f("limit", &self.limit_input, "limit").width(70),
                    ]
                    .spacing(6)
                    .align_y(Center),
                );
            }
            MemoryToolKind::ReadWebMemory => match act {
                "index" => {
                    col = col
                        .push(
                            row![
                                dd(&WEB_INDEX_KINDS, &self.web_kind_opt, "web_kind", 105.),
                                f("url_contains", &self.url_contains, "url_contains"),
                                f("host", &self.host, "host").width(130),
                                f("offset", &self.offset_input, "offset").width(70),
                                f("limit", &self.limit_input, "limit").width(70),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        )
                        .push(
                            row![
                                f("asset_kind (js/html/json)", &self.asset_kind, "asset_kind"),
                                f("discovery (optional)", &self.discovery, "discovery"),
                                f("status (pending/fetched)", &self.status_filter, "status_filter"),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        );
                }
                "exchange" => {
                    col = col.push(
                        row![
                            f("exchange id", &self.id_input, "id").width(105),
                            dd(&EXCHANGE_PARTS, &self.part_opt, "part", 105.),
                            f("offset", &self.offset_input, "offset").width(75),
                            f("limit", &self.limit_input, "limit").width(75),
                            checkbox(self.redact_secrets)
                                .label("Redact secrets")
                                .text_size(12)
                                .on_toggle(|v| send(Action::SetBool("redact_secrets", v))),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
                "asset" => {
                    col = col
                        .push(
                            row![
                                f("asset id", &self.id_input, "id").width(90),
                                f("url (optional)", &self.url, "url"),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        )
                        .push(
                            row![
                                f("line_start", &self.line_start_input, "line_start"),
                                f("line_end", &self.line_end_input, "line_end"),
                                f("offset", &self.offset_input, "offset"),
                                f("limit", &self.limit_input, "limit"),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        );
                }
                "search" => {
                    col = col
                        .push(
                            row![
                                f("query (literal or regex)", &self.query, "query"),
                                dd(&SEARCH_SCOPES, &self.search_in_opt, "search_in", 105.),
                                f("ctx", &self.context_chars_input, "context_chars").width(60),
                                f("limit (0=dyn)", &self.limit_input, "limit").width(90),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        )
                        .push(
                            row![
                                checkbox(self.regex)
                                    .label("Regex")
                                    .text_size(12)
                                    .on_toggle(|v| send(Action::SetBool("regex", v))),
                                checkbox(self.case_sensitive)
                                    .label("Case sensitive")
                                    .text_size(12)
                                    .on_toggle(|v| send(Action::SetBool("case_sensitive", v))),
                            ]
                            .spacing(12)
                            .align_y(Center),
                        );
                }
                "extract" => {
                    col = col.push(
                        row![
                            f("asset_id (optional)", &self.asset_id_input, "asset_id"),
                            f("limit", &self.limit_input, "limit").width(85),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
                "versions" => {
                    col = col.push(
                        row![
                            f("url", &self.url, "url"),
                            f("limit", &self.limit_input, "limit").width(85),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
                "trace" | "js_trace" => {
                    col = col.push(
                        row![
                            f("key (ref or JS function)", &self.key, "key"),
                            dd(&DIRECTIONS, &self.direction_opt, "direction", 95.),
                            f("depth (1-5)", &self.depth_input, "depth").width(85),
                            f("limit", &self.limit_input, "limit").width(75),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
                "search_index" => {
                    col = col.push(
                        row![
                            f("query", &self.query, "query"),
                            dd(
                                &SEARCH_INDEX_KINDS,
                                &self.search_index_kind_opt,
                                "search_index_kind",
                                115.,
                            ),
                            f("limit", &self.limit_input, "limit").width(70),
                            checkbox(self.current_only)
                                .label("Current only")
                                .text_size(12)
                                .on_toggle(|v| send(Action::SetBool("current_only", v))),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
                "js_symbols" => {
                    col = col
                        .push(
                            row![
                                f("query (symbol filter)", &self.query, "query"),
                                f("asset_id", &self.asset_id_input, "asset_id").width(80),
                                dd(&JS_SORT_BY, &self.sort_by_opt, "sort_by", 105.),
                                f("min_len", &self.min_name_len_input, "min_name_len").width(70),
                                f("limit", &self.limit_input, "limit").width(65),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        )
                        .push(
                            row![
                                checkbox(self.exported_only)
                                    .label("Exported only")
                                    .text_size(12)
                                    .on_toggle(|v| send(Action::SetBool("exported_only", v))),
                                checkbox(self.hide_anon)
                                    .label("Hide anon")
                                    .text_size(12)
                                    .on_toggle(|v| send(Action::SetBool("hide_anon", v))),
                            ]
                            .spacing(12)
                            .align_y(Center),
                        );
                }
                "callers" | "callees" => {
                    col = col.push(
                        row![
                            f("key (JS function name)", &self.key, "key"),
                            f("asset_id (optional)", &self.asset_id_input, "asset_id").width(120),
                            f("limit", &self.limit_input, "limit").width(75),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
                _ => {}
            },
            MemoryToolKind::SaveWebMemory => match act {
                "sync_history" => {
                    col = col
                        .push(
                            row![
                                f("ids (e.g. 1,2,3)", &self.ids_input, "ids").width(130),
                                f("since_id", &self.since_id_input, "since_id").width(85),
                                f("limit", &self.limit_input, "limit").width(75),
                                f("cdn_host (optional)", &self.cdn_host_input, "cdn_host"),
                            ]
                            .spacing(6)
                            .align_y(Center),
                        )
                        .push(
                            row![
                                checkbox(self.extract_js)
                                    .label("Extract JS")
                                    .text_size(12)
                                    .on_toggle(|v| send(Action::SetBool("extract_js", v))),
                                checkbox(self.auto_sync)
                                    .label("Auto sync")
                                    .text_size(12)
                                    .on_toggle(|v| send(Action::SetBool("auto_sync", v))),
                                checkbox(self.auto_fetch_js)
                                    .label("Auto fetch JS")
                                    .text_size(12)
                                    .on_toggle(|v| send(Action::SetBool("auto_fetch_js", v))),
                                checkbox(self.include_cdn)
                                    .label("Include CDN")
                                    .text_size(12)
                                    .on_toggle(|v| send(Action::SetBool("include_cdn", v))),
                            ]
                            .spacing(10)
                            .align_y(Center),
                        );
                }
                "capture_repeater" => {
                    col = col.push(
                        f("index (1-based Repeater tab #)", &self.index_input, "index").width(210),
                    );
                }
                "extract_js" => {
                    col = col.push(
                        checkbox(self.force)
                            .label("Force re-scan extracted HTML")
                            .text_size(12)
                            .on_toggle(|v| send(Action::SetBool("force", v))),
                    );
                }
                "sync_index" => {
                    col = col.push(
                        checkbox(self.rebuild)
                            .label("Force full SQLite index rebuild")
                            .text_size(12)
                            .on_toggle(|v| send(Action::SetBool("rebuild", v))),
                    );
                }
                _ => {}
            },
            MemoryToolKind::FetchWebAssets => {
                col = col
                    .push(
                        row![
                            f("cdn_host (optional)", &self.cdn_host_input, "cdn_host"),
                            f("max_depth (1-4)", &self.max_depth_input, "max_depth").width(110),
                            f("max_assets (0=all)", &self.max_assets_input, "max_assets")
                                .width(120),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    )
                    .push(f(
                        "explicit urls (comma-separated, optional)",
                        &self.urls_input,
                        "urls",
                    ))
                    .push(
                        row![
                            checkbox(self.include_cdn)
                                .label("Include CDN")
                                .text_size(12)
                                .on_toggle(|v| send(Action::SetBool("include_cdn", v))),
                            checkbox(self.include_source_maps)
                                .label("Source maps")
                                .text_size(12)
                                .on_toggle(|v| send(Action::SetBool("include_source_maps", v))),
                            checkbox(self.follow_nested)
                                .label("Follow nested")
                                .text_size(12)
                                .on_toggle(|v| send(Action::SetBool("follow_nested", v))),
                            checkbox(self.dry_run)
                                .label("Dry run")
                                .text_size(12)
                                .on_toggle(|v| send(Action::SetBool("dry_run", v))),
                        ]
                        .spacing(10)
                        .align_y(Center),
                    );
            }
            MemoryToolKind::FindWebMemory => {
                col = col.push(
                    row![
                        f("query", &self.query, "query"),
                        f("asset_kind", &self.asset_kind, "asset_kind").width(110),
                        f("discovery", &self.discovery, "discovery").width(110),
                        f("status", &self.status_filter, "status_filter").width(90),
                        f("limit", &self.limit_input, "limit").width(70),
                    ]
                    .spacing(6)
                    .align_y(Center),
                );
            }
        }
        col
    }
}

impl App {
    pub(super) fn refresh_memory_console_targets(&mut self) {
        let mut set = BTreeSet::new();
        if let Ok(dir) = self.target_memory_dir()
            && let Ok(list) = target_memory::list_targets(&dir)
        {
            for item in list {
                let host = item.target.trim();
                if !host.is_empty() {
                    set.insert(host.to_owned());
                }
            }
        }
        if let Ok(root) = self.web_memory_dir() {
            let index_dir = root.join("index");
            if let Ok(entries) = std::fs::read_dir(&index_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) == Some("db")
                        && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                        && !stem.trim().is_empty()
                    {
                        set.insert(stem.to_owned());
                    }
                }
            }
            if let Ok(entries) = std::fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir()
                        && let Some(name) = path.file_name().and_then(|s| s.to_str())
                        && name != "index"
                        && path.join("manifest.json").exists()
                    {
                        set.insert(name.to_owned());
                    }
                }
            }
        }
        for entry in &self.project.entries {
            if let Some(host) = entry.url.host_str().filter(|h| !h.is_empty()) {
                set.insert(host.to_owned());
            }
        }
        self.chat
            .memory_console
            .set_known_targets(set.into_iter().collect());
    }

    pub(super) fn finish_manual_memory_tool(
        &mut self,
        outcome: agent_bridge::AsyncToolOutcome,
    ) -> Task<M> {
        let (item, ui_task) = self.finalize_async_tool(outcome);
        let tool_name = item.name.clone();
        let pretty_json = pretty_json_str(&item.content);
        self.chat.memory_console.running = false;
        self.chat.memory_console.last_output = Some(ToolOutput::new(
            tool_name,
            item.ok,
            pretty_json,
        ));
        if item.ok {
            self.refresh_memory_console_targets();
        }
        ui_task
    }

    pub(super) fn handle_memory_console(&mut self, event: Action) -> Task<M> {
        match event {
            Action::SkillName(v) => {
                self.chat.memory_console.skill_name = v;
                self.chat.memory_console.skill_status = None;
            }
            Action::SkillBody(act) => {
                self.chat.memory_console.skill_body.perform(act);
                self.chat.memory_console.skill_status = None;
            }
            Action::SelectSkill(choice) => match choice {
                SkillChoice::NewSkill => {
                    self.chat.memory_console.editing_skill = None;
                    self.chat.memory_console.skill_name.clear();
                    self.chat.memory_console.skill_body = text_editor::Content::new();
                    self.chat.memory_console.skill_status = None;
                }
                SkillChoice::Existing(name) => {
                    let idx = self.chat.index;
                    if let Some(body) = self.chat.sessions[idx]
                        .record
                        .library
                        .skill_body(&name)
                    {
                        self.chat.memory_console.editing_skill = Some(name.clone());
                        self.chat.memory_console.skill_name = name;
                        self.chat.memory_console.skill_body =
                            text_editor::Content::with_text(&body);
                        self.chat.memory_console.skill_status = None;
                    }
                }
            }
            Action::DeleteSelectedSkill => {
                if let Some(target) = self.chat.memory_console.editing_skill.take() {
                    let idx = self.chat.index;
                    if self.chat.sessions[idx]
                        .record
                        .library
                        .delete_skill_by_name(&target)
                    {
                        self.chat.memory_console.skill_name.clear();
                        self.chat.memory_console.skill_body = text_editor::Content::new();
                        self.chat.memory_console.skill_status =
                            Some((true, format!("Deleted /{target}.")));
                        return self.chat.publish_library(idx);
                    }
                }
            }
            Action::EditSkill { name, body } => {
                self.chat.memory_console.editing_skill = Some(name.clone());
                self.chat.memory_console.skill_name = name;
                self.chat.memory_console.skill_body = text_editor::Content::with_text(&body);
                self.chat.memory_console.skill_status = None;
            }
            Action::CancelEditSkill => {
                self.chat.memory_console.editing_skill = None;
                self.chat.memory_console.skill_name.clear();
                self.chat.memory_console.skill_body = text_editor::Content::new();
                self.chat.memory_console.skill_status = None;
            }
            Action::SaveSkill => {
                let original = self.chat.memory_console.editing_skill.clone();
                let name = self.chat.memory_console.skill_name.trim().to_owned();
                let body = self.chat.memory_console.skill_body.text();
                let idx = self.chat.index;
                match self.chat.sessions[idx]
                    .record
                    .library
                    .save_manual_skill(original.as_deref(), &name, &body)
                {
                    Ok(saved_name) => {
                        self.chat.memory_console.editing_skill = None;
                        self.chat.memory_console.skill_name.clear();
                        self.chat.memory_console.skill_body = text_editor::Content::new();
                        self.chat.memory_console.skill_status =
                            Some((true, format!("Saved /{saved_name}.")));
                        return self.chat.publish_library(idx);
                    }
                    Err(err) => {
                        self.chat.memory_console.skill_status = Some((false, err.to_owned()));
                    }
                }
            }
            Action::SelectTool(tool) => {
                self.chat.memory_console.tool = tool;
                self.chat.memory_console.action = tool.default_action().to_owned();
                self.chat.memory_console.last_output = None;
            }
            Action::SelectTarget(choice) => {
                self.chat.memory_console.selected_target = choice;
            }
            Action::NewTargetInput(v) => {
                self.chat.memory_console.new_target_input = v;
            }
            Action::RefreshTargets => {
                self.refresh_memory_console_targets();
            }
            Action::SetAction(act) => {
                self.chat.memory_console.action = act;
            }
            Action::SetEnum(key, val) => {
                let mc = &mut self.chat.memory_console;
                match key {
                    "kind" => mc.kind_opt = val,
                    "method" => mc.method_opt = val,
                    "status" => mc.status_opt = val,
                    "direction" => mc.direction_opt = val,
                    "web_kind" => mc.web_kind_opt = val,
                    "search_index_kind" => mc.search_index_kind_opt = val,
                    "part" => mc.part_opt = val,
                    "sort_by" => mc.sort_by_opt = val,
                    "search_in" => mc.search_in_opt = val,
                    _ => {}
                }
            }
            Action::SetField(key, val) => {
                let mc = &mut self.chat.memory_console;
                match key {
                    "query" => mc.query = val,
                    "key" => mc.key = val,
                    "text" => mc.text = val,
                    "location" => mc.location = val,
                    "name" => mc.name = val,
                    "from" => mc.from = val,
                    "to" => mc.to = val,
                    "edge_type" => mc.edge_type = val,
                    "path" => mc.path = val,
                    "bug_class" => mc.bug_class = val,
                    "notes" => mc.notes = val,
                    "evidence_ref" => mc.evidence_ref = val,
                    "content_type" => mc.content_type = val,
                    "attrs_json" => mc.attrs_json = val,
                    "props_json" => mc.props_json = val,
                    "nodes_json" => mc.nodes_json = val,
                    "edges_json" => mc.edges_json = val,
                    "url" => mc.url = val,
                    "url_contains" => mc.url_contains = val,
                    "host" => mc.host = val,
                    "asset_kind" => mc.asset_kind = val,
                    "discovery" => mc.discovery = val,
                    "status_filter" => mc.status_filter = val,
                    "id" => mc.id_input = val,
                    "asset_id" => mc.asset_id_input = val,
                    "since_id" => mc.since_id_input = val,
                    "index" => mc.index_input = val,
                    "depth" => mc.depth_input = val,
                    "offset" => mc.offset_input = val,
                    "limit" => mc.limit_input = val,
                    "line_start" => mc.line_start_input = val,
                    "line_end" => mc.line_end_input = val,
                    "context_chars" => mc.context_chars_input = val,
                    "min_name_len" => mc.min_name_len_input = val,
                    "ids" => mc.ids_input = val,
                    "cdn_host" => mc.cdn_host_input = val,
                    "max_depth" => mc.max_depth_input = val,
                    "max_assets" => mc.max_assets_input = val,
                    "urls" => mc.urls_input = val,
                    _ => {}
                }
            }
            Action::SetBool(key, val) => {
                let mc = &mut self.chat.memory_console;
                match key {
                    "extract_js" => mc.extract_js = val,
                    "auto_sync" => mc.auto_sync = val,
                    "auto_fetch_js" => mc.auto_fetch_js = val,
                    "include_cdn" => mc.include_cdn = val,
                    "include_source_maps" => mc.include_source_maps = val,
                    "follow_nested" => mc.follow_nested = val,
                    "dry_run" => mc.dry_run = val,
                    "force" => mc.force = val,
                    "rebuild" => mc.rebuild = val,
                    "redact_secrets" => mc.redact_secrets = val,
                    "regex" => mc.regex = val,
                    "case_sensitive" => mc.case_sensitive = val,
                    "current_only" => mc.current_only = val,
                    "exported_only" => mc.exported_only = val,
                    "hide_anon" => mc.hide_anon = val,
                    _ => {}
                }
            }
            Action::OutputAction(act) => {
                if !act.is_edit()
                    && let Some(out) = &mut self.chat.memory_console.last_output
                {
                    out.content.perform(act);
                }
            }
            Action::ClearOutput => {
                self.chat.memory_console.last_output = None;
            }
            Action::CopyOutput => {
                if let Some(out) = &self.chat.memory_console.last_output {
                    let text = out
                        .content
                        .selection()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| out.pretty_json.clone());
                    return iced::clipboard::write(text);
                }
            }
            Action::Run => {
                if self.chat.memory_console.running {
                    return Task::none();
                }
                let tool = self.chat.memory_console.tool;
                let tool_name = tool.as_str().to_owned();
                let args = match self.chat.memory_console.build_args() {
                    Ok(v) => v,
                    Err(e) => {
                        let pretty = serde_json::to_string_pretty(&json!({
                            "ok": false,
                            "error": e,
                        }))
                        .unwrap_or(e);
                        self.chat.memory_console.last_output =
                            Some(ToolOutput::new(tool_name, false, pretty));
                        return Task::none();
                    }
                };

                if matches!(
                    tool,
                    MemoryToolKind::SaveWebMemory
                        | MemoryToolKind::FetchWebAssets
                        | MemoryToolKind::ReadWebMemory
                        | MemoryToolKind::FindWebMemory
                ) {
                    self.chat.memory_console.seq = self.chat.memory_console.seq.wrapping_add(1);
                    let call = ToolCallRequest {
                        id: format!("{MANUAL_CALL_PREFIX}{}", self.chat.memory_console.seq),
                        name: tool_name.clone(),
                        arguments: args,
                    };
                    let dispatch = match tool {
                        MemoryToolKind::SaveWebMemory => {
                            self.tool_save_web_memory_async(self.chat.index, &call)
                        }
                        MemoryToolKind::FetchWebAssets => self.tool_fetch_web_assets_async(&call),
                        MemoryToolKind::ReadWebMemory => self.tool_read_web_memory_async(&call),
                        MemoryToolKind::FindWebMemory => self.tool_find_web_memory_async(&call),
                        _ => {
                            self.chat.memory_console.running = false;
                            return Task::none();
                        }
                    };
                    match dispatch {
                        agent_bridge::ToolDispatch::Ready { item, ui_task } => {
                            self.chat.memory_console.running = false;
                            self.chat.memory_console.last_output = Some(ToolOutput::new(
                                tool_name,
                                item.ok,
                                pretty_json_str(&item.content),
                            ));
                            if item.ok {
                                self.refresh_memory_console_targets();
                            }
                            return ui_task.unwrap_or_else(Task::none);
                        }
                        agent_bridge::ToolDispatch::Pending { task, ui_task } => {
                            self.chat.memory_console.running = true;
                            return match ui_task {
                                Some(u) => Task::batch([u, task]),
                                None => task,
                            };
                        }
                        agent_bridge::ToolDispatch::AwaitEngine { ui_task, .. } => {
                            self.chat.memory_console.running = false;
                            return ui_task.unwrap_or_else(Task::none);
                        }
                    }
                }

                match self.execute_sync_tool(&tool_name, &args) {
                    Ok(val) => {
                        let pretty_json = serde_json::to_string_pretty(&val)
                            .unwrap_or_else(|_| val.to_string());
                        self.chat.memory_console.last_output =
                            Some(ToolOutput::new(tool_name, true, pretty_json));
                        if tool == MemoryToolKind::SaveMemory {
                            self.refresh_memory_console_targets();
                        }
                    }
                    Err(e) => {
                        let pretty = serde_json::to_string_pretty(&json!({
                            "ok": false,
                            "error": e,
                        }))
                        .unwrap_or(e);
                        self.chat.memory_console.last_output =
                            Some(ToolOutput::new(tool_name, false, pretty));
                    }
                }
            }
        }
        Task::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced::widget::text_editor::{Action as EditorAction, Edit, Motion};

    #[test]
    fn result_box_allows_selection_and_blocks_edits() {
        let mut out = ToolOutput::new(
            "read_memory".into(),
            true,
            "{\n  \"ok\": true\n}".into(),
        );
        out.content.perform(EditorAction::Move(Motion::DocumentStart));
        out.content.perform(EditorAction::Select(Motion::End));
        assert_eq!(out.content.selection().as_deref(), Some("{"));

        let edit_act = EditorAction::Edit(Edit::Insert('X'));
        assert!(edit_act.is_edit());
        if !edit_act.is_edit() {
            out.content.perform(edit_act);
        }
        assert_eq!(out.content.text().trim_end(), "{\n  \"ok\": true\n}");
    }
}
