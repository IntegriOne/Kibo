//! Bridge executing Kibo API tool calls against live desktop engines (`App`, `Project`,
//! Repeater / Race Condition engine, Intruder sandbox, pure-Rust Scanner/Crawl, Proxy, Issues,
//! Sequencer, Comparer, Organizer, Resource Pools, and Task Schedules).
// Non-memory tool handlers are temporarily kept un-dispatched during the 7-tool reset
// until the upcoming Orchestrator re-wires them.
#![allow(dead_code)]

use super::super::{App, Message as M, Task, projects};
use crate::tools::intruder::CloseChoice;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use kibo::{
    FindingsFormat, Issue, Project,
    agents::{
        Profile,
        providers::{Call, Reply},
        runtime::{
            GuardrailDecision, IterationBudget, SUBAGENT_MAX_ROUNDS, ToolGuardrails,
            VerificationLedger, compact_agent_turns, extract_target_urls, is_repetition_dominated,
            max_parallel_subagents, wrap_untrusted_http_output,
        },
        tools::{
            ChatTurn, MAX_HTTP_BODY_PREVIEW, ToolCallRequest, ToolResultItem, cap_tool_json,
            redact_raw_http,
        },
    },
    comparer::diff::{Mode as DiffMode, compare as compare_bytes},
    core::{
        Review,
        bytes::{PayloadEncoding, bytes as latin1_bytes},
        http_mode::HttpMode,
        http_service::HttpService,
        resource_pool::{DelayMode, ResourcePool},
        scope::Rule,
        task_schedule::{DAILY, Entry as ScheduleEntry, ONCE, PAUSE, RESUME},
    },
    engine::rust_scanner::ScanMode,
    intruder::{AttackType, sandbox},
    issue_report::{Attachment, Attachments},
    proxy::{
        local_listener::{Decision, Held},
        match_replace_rule::{
            MatchReplaceRule, REQ_BODY, REQ_FIRST_LINE, REQ_HEADER, RESP_BODY, RESP_HEADER,
        },
    },
    race::race_runner::MAX_REQUESTS,
    repeater::{
        group_send::{GroupTabSink, PreparedTab},
        http_engine::{
            CancelToken, RepeaterResponse, RepeaterSnapshot, build_group_send,
            format_size_and_timing, prepare_request, send_request, spawn_sequence_send,
            to_prepared_tab,
        },
        settings::SendMode,
    },
    scanner::scanner_tool::PolicyTab,
    sequencer::sequencer_tool::SequencerTool,
};
use md5::Md5;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EngineWaitKind {
    Scan(u64),
    Intruder(usize),
}

/// In-memory watch entry for automatic Proxy -> Web Memory capture.
#[derive(Clone, Debug)]
pub(crate) struct WebMemoryWatchTarget {
    pub(crate) target_key: String,
    pub(crate) target: String,
    pub(crate) include_cdn: bool,
    pub(crate) cdn_host: Option<String>,
    pub(crate) allow_fetch: bool,
}

/// Process-local, project-scoped state for Proxy -> Web Memory auto-sync.
#[derive(Default)]
pub(crate) struct WebMemoryWatchState {
    pub(crate) targets: std::collections::BTreeMap<String, WebMemoryWatchTarget>,
    pub(crate) pending_indices: std::collections::BTreeSet<usize>,
    pub(crate) in_flight: bool,
}

fn host_matches_watch_target(entry_host: &str, target_key: &str) -> bool {
    let h = entry_host.trim().trim_end_matches('.').to_ascii_lowercase();
    let t = target_key.trim().trim_end_matches('.').to_ascii_lowercase();
    !h.is_empty() && !t.is_empty() && (h == t || h.ends_with(&format!(".{t}")))
}

#[derive(Clone, Debug)]
pub(super) struct EngineWait {
    pub(super) session_idx: usize,
    pub(super) call_id: String,
    pub(super) tool_name: String,
    pub(super) kind: EngineWaitKind,
    pub(super) deadline: std::time::Instant,
}

pub(super) enum ToolDispatch {
    Ready {
        item: ToolResultItem,
        ui_task: Option<Task<M>>,
    },
    Pending {
        task: Task<M>,
        ui_task: Option<Task<M>>,
    },
    AwaitEngine {
        wait: EngineWait,
        ui_task: Option<Task<M>>,
    },
}

#[derive(Clone)]
pub(crate) struct AsyncToolOutcome {
    pub(super) call_id: String,
    pub(super) tool_name: String,
    pub(super) result: Result<AsyncToolPayload, String>,
}

#[derive(Clone)]
pub(crate) enum AsyncToolPayload {
    Json(Value),
    ProjectLoaded {
        path: Option<PathBuf>,
        project: Arc<Project>,
        create: bool,
    },
    ProjectSaved {
        path: PathBuf,
        entries: usize,
        issues: usize,
    },
    RepeaterSent {
        tab_index: usize,
        tab_id: usize,
        send_id: usize,
        request_raw: Vec<u8>,
        response: Arc<RepeaterResponse>,
        redact_secrets: bool,
    },
}

fn ok_result(call: &ToolCallRequest, val: Value) -> ToolResultItem {
    ToolResultItem {
        call_id: call.id.clone(),
        name: call.name.clone(),
        ok: true,
        content: cap_tool_json(val),
    }
}

fn err_result(call: &ToolCallRequest, msg: impl Into<String>) -> ToolResultItem {
    let text = msg.into();
    ToolResultItem {
        call_id: call.id.clone(),
        name: call.name.clone(),
        ok: false,
        content: cap_tool_json(json!({"error": text})),
    }
}

pub(super) fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

fn arg_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(Value::as_u64)
}

fn arg_usize(args: &Value, key: &str) -> Option<usize> {
    arg_u64(args, key).and_then(|v| usize::try_from(v).ok())
}

fn arg_bool(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(Value::as_bool).unwrap_or(default)
}

impl App {
    /// Resolves all target URLs referenced by a tool call (both direct args and Repeater/Intruder tabs)
    /// so the Hardline Safety Floor validates scope and destructive routes accurately.
    pub(super) fn resolve_tool_target_urls(&self, call: &ToolCallRequest) -> Vec<String> {
        let mut urls = extract_target_urls(call);
        match call.name.as_str() {
            "send_repeater" | "update_repeater_tab" => {
                if let Some(idx) = arg_usize(&call.arguments, "index")
                    && let Some(raw_req) = self.project.drafts.get(idx)
                {
                    let origin = self
                        .project
                        .draft_info
                        .get(idx)
                        .and_then(|info| info.target_origin.as_deref())
                        .map(str::trim)
                        .unwrap_or("");
                    let path = raw_req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .filter(|p| p.starts_with('/'))
                        .unwrap_or("/");
                    if !origin.is_empty() {
                        urls.push(format!("{}{path}", origin.trim_end_matches('/')));
                    }
                }
            }
            "send_batch_group" => {
                let mut indices = Vec::new();
                if let Some(arr) = call.arguments.get("tab_indices").and_then(Value::as_array) {
                    for v in arr {
                        if let Some(i) = v.as_u64().and_then(|n| usize::try_from(n).ok()) {
                            indices.push(i);
                        }
                    }
                } else if let Some(gname) = arg_str(&call.arguments, "group") {
                    for (i, info) in self.project.draft_info.iter().enumerate() {
                        if info.group.as_ref().is_some_and(|g| g.name == gname) {
                            indices.push(i);
                        }
                    }
                }
                for idx in indices {
                    if let Some(raw_req) = self.project.drafts.get(idx) {
                        let origin = self
                            .project
                            .draft_info
                            .get(idx)
                            .and_then(|info| info.target_origin.as_deref())
                            .map(str::trim)
                            .unwrap_or("");
                        let path = raw_req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .filter(|p| p.starts_with('/'))
                            .unwrap_or("/");
                        if !origin.is_empty() {
                            urls.push(format!("{}{path}", origin.trim_end_matches('/')));
                        }
                    }
                }
            }
            "send_repeater_http" | "send_repeater_websocket" => {
                if let Some(number) = arg_usize(&call.arguments, "id")
                    && number > 0
                    && let Some(idx) = self
                        .project
                        .draft_info
                        .iter()
                        .position(|info| info.number == number)
                        .or_else(|| {
                            number.checked_sub(1).filter(|&i| {
                                i < self.project.draft_info.len()
                                    && self.project.draft_info[i].number == 0
                            })
                        })
                {
                    if let Some(info) = self.project.draft_info.get(idx) {
                        if info.websocket {
                            if let Some(ws_url) = info.socket_url.as_deref()
                                && !ws_url.trim().is_empty()
                            {
                                urls.push(ws_url.trim().to_owned());
                            }
                        } else if let Some(raw_req) = self.project.drafts.get(idx) {
                            let origin = info
                                .target_origin
                                .as_deref()
                                .map(str::trim)
                                .unwrap_or("");
                            let path = raw_req
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .filter(|p| p.starts_with('/'))
                                .unwrap_or("/");
                            if !origin.is_empty() {
                                urls.push(format!("{}{path}", origin.trim_end_matches('/')));
                            }
                        }
                    }
                }
            }
            "fetch_web_assets" => {
                // When include_cdn (default true) or cdn_host is enabled, third-party CDN
                // script URLs in `urls` are protected by web_memory's SSRF + port 80/443 +
                // public-IP + JS-content-type + unauthenticated guards; scope checks apply
                // to the owning `target` host (matching either https:// or http:// in scope).
                let allow_cdn = arg_bool(&call.arguments, "include_cdn", true)
                    || arg_str(&call.arguments, "cdn_host")
                        .is_some_and(|h| !h.trim().is_empty());
                if allow_cdn {
                    urls.clear();
                }
                if let Some(target) = arg_str(&call.arguments, "target")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if target.starts_with("http://") || target.starts_with("https://") {
                        urls.push(target.to_owned());
                    } else {
                        let https_candidate = format!("https://{target}/");
                        let http_candidate = format!("http://{target}/");
                        let picked = if url::Url::parse(&https_candidate)
                            .ok()
                            .is_some_and(|u| self.project.scope.contains(&u))
                        {
                            https_candidate
                        } else if url::Url::parse(&http_candidate)
                            .ok()
                            .is_some_and(|u| self.project.scope.contains(&u))
                        {
                            http_candidate
                        } else {
                            https_candidate
                        };
                        urls.push(picked);
                    }
                }
            }
            "send_group_single_packet" => {
                if let Some(gid) = arg_usize(&call.arguments, "group_id")
                    && gid > 0
                {
                    for (idx, info) in self.project.draft_info.iter().enumerate() {
                        if info.group.as_ref().is_some_and(|g| g.id == gid)
                            && let Some(raw_req) = self.project.drafts.get(idx)
                        {
                            let origin = info
                                .target_origin
                                .as_deref()
                                .map(str::trim)
                                .unwrap_or("");
                            let path = raw_req
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .filter(|p| p.starts_with('/'))
                                .unwrap_or("/");
                            if !origin.is_empty() {
                                urls.push(format!("{}{path}", origin.trim_end_matches('/')));
                            }
                        }
                    }
                }
            }
            "start_intruder" => {
                if let Some(id) = arg_usize(&call.arguments, "id")
                    && let Ok(idx) = self.resolve_intruder_tab_index(id)
                    && let Some(sheet) = self.tools.workspace.sheets.get(idx)
                {
                    let svc = sheet.tab.target.service();
                    let origin = svc.url();
                    let path = sheet
                        .tab
                        .positions
                        .text
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .filter(|p| p.starts_with('/'))
                        .unwrap_or("/");
                    if !origin.is_empty() {
                        urls.push(format!("{}{path}", origin.trim_end_matches('/')));
                    }
                    // Also validate any static (non-payload-marked) Host header override
                    // so out-of-scope virtual host targeting cannot bypass Project::scope.
                    for line in sheet.tab.positions.text.lines().skip(1) {
                        if line.trim().is_empty() {
                            break;
                        }
                        if let Some((hname, hval)) = line.split_once(':')
                            && hname.trim().eq_ignore_ascii_case("host")
                        {
                            let hv = hval.trim();
                            if !hv.is_empty()
                                && !hv.contains('§')
                                && !hv.eq_ignore_ascii_case(svc.host())
                            {
                                urls.push(format!("{}://{hv}{path}", svc.protocol()));
                            }
                            break;
                        }
                    }
                }
            }
            "delegate_pentest_task" => {
                let mode = arg_str(&call.arguments, "mode").unwrap_or("readonly");
                if mode == "active_test"
                    && let Some(arr) = call.arguments.get("target_urls").and_then(Value::as_array)
                {
                    for item in arr {
                        if let Some(u) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            urls.push(u.to_owned());
                        }
                    }
                }
            }
            "create_repeater" | "add_to_organizer" => {
                if let Some(id) = arg_usize(&call.arguments, "id")
                    .or_else(|| arg_usize(&call.arguments, "history_id"))
                    && id >= 1
                    && let Some(entry) = self.project.entries.get(id - 1)
                {
                    urls.push(entry.url.as_str().to_owned());
                }
            }
            _ => {}
        }
        urls
    }

    /// Synchronously drains all buffered live Proxy HTTP exchanges, WebSocket frames, Intercept
    /// items, Scanner updates, and Intruder sandbox rows into live `App`/`Project` memory so every
    /// agent tool always reads and saves real-time state.
    fn sync_live_workspace_for_agent(&mut self) -> Option<Task<M>> {
        let mut tasks = Vec::new();
        tasks.push(self.collect_listener_history());
        if self.auto_scan.handle.is_some() {
            tasks.push(self.pump_auto_scan());
        }
        if !self.attack_runs.windows.is_empty() {
            tasks.push(self.pump_attacks());
        }
        Some(Task::batch(tasks))
    }

    fn tool_needs_live_workspace_sync(name: &str) -> bool {
        matches!(
            name,
            "get_project_info"
                | "save_project"
                | "get_site_map"
                | "compare_site_maps"
                | "get_http_traffics"
                | "search_http_history"
                | "get_http_request"
                | "get_http_traffic"
                | "get_websocket_traffics"
                | "get_websocket_traffic"
                | "get_proxy_status"
                | "list_intercept_queue"
                | "forward_intercept"
                | "drop_intercept"
                | "create_repeater"
                | "add_to_organizer"
                | "get_organizer_items"
                | "get_organizer_item"
                | "get_scanner_issues"
                | "get_scanner_issue"
                | "list_scan_tasks"
                | "get_scan_progress"
                | "set_http_to_intruder"
                | "list_intruder_tabs"
                | "configure_intruder"
                | "list_intruder_attacks"
                | "control_intruder"
                | "get_intruder_results"
                | "get_intruder_result_detail"
                | "await_engine_task"
                | "export_report"
                | "delegate_pentest_task"
                | "save_memory"
                | "save_web_memory"
                | "read_web_memory"
                | "find_web_memory"
                | "search_http_proxy"
                | "search_websocket_proxy"
                | "get_http_full"
                | "get_websocket_full"
                | "set_http_to_repeater"
                | "set_websocket_to_repeater"
                | "edit_repeater_request"
                | "send_repeater_http"
                | "send_repeater_websocket"
                | "create_repeater_group"
                | "send_group_single_packet"
        )
    }

    /// Dispatch a single tool call against live Kibo state or a background Tokio worker.
    pub(super) fn dispatch_agent_tool(
        &mut self,
        session_idx: usize,
        call: &ToolCallRequest,
    ) -> ToolDispatch {
        // Hard Rust-side phase allowlist, duplicate-call, fetch/bootloader/expansion cap,
        // repeated-error, record_test settlement guards, and unified tool registry validator.
        if let Some(session) = self.chat.sessions.get_mut(session_idx) {
            let canonical_args = kibo::agents::orchestrator::canonical_json(&call.arguments);
            if let Err(dead_end) = session.phase_guard.check_tool_call(&call.name, &canonical_args) {
                let msg = dead_end.user_message();
                session.status = msg.clone();
                return err_result(call, msg).into_ready();
            }
            let active_specs = kibo::agents::orchestrator::filter_tools_for_phase(
                session.phase_guard.phase,
                kibo::agents::tools::all_tool_specs(),
            );
            if let Err(err) =
                kibo::agents::tools::validate_tool_call_against_registry(call, &active_specs)
            {
                return err_result(call, err).into_ready();
            }
            session.workflow_store.record_tool_start(
                &call.name,
                session.phase_guard.phase,
                session.phase_guard.recon.current_stage,
                session.tool_budget.used(),
                session.tool_budget.max_rounds(),
            );
        }
        self.dispatch_agent_tool_unchecked(session_idx, call)
    }

    /// Execute a Kibo Agent tool call queued by the local MCP server without
    /// mutating chat session phase guards or workflow state.
    pub(crate) fn execute_mcp_agent_tool(
        &mut self,
        pending: crate::tools::mcp::bridge::PendingAgentToolCall,
    ) -> Task<M> {
        let call_id = self.tools.mcp.alloc_agent_call_id();
        let req = ToolCallRequest {
            id: call_id.clone(),
            name: pending.name.clone(),
            arguments: pending.arguments.clone(),
        };
        let mut all_specs: Vec<kibo::agents::tools::ToolSpec> =
            kibo::agents::tools::all_tool_specs().to_vec();
        all_specs.push(kibo::agents::tools::test_endpoint_tool_spec().clone());
        if let Err(err) = kibo::agents::tools::validate_tool_call_against_registry(&req, &all_specs)
        {
            let _ = pending.reply.send(Err(err));
            return Task::none();
        }
        if req.name == "test_endpoint" {
            let snap = SubagentSnapshot {
                project: Arc::new(self.project.clone()),
                project_name: self.name.clone(),
                web_memory_dir: self.web_memory_dir().ok(),
                target_memory_dir: self.target_memory_dir().ok(),
                library: std::sync::Mutex::new(
                    self.chat
                        .sessions
                        .get(self.chat.index)
                        .map(|s| s.record.library.clone())
                        .unwrap_or_default(),
                ),
                intruder_tabs: self.tool_list_intruder_tabs().unwrap_or_else(|_| json!({})),
                intruder_attacks: self
                    .tool_list_intruder_attacks()
                    .unwrap_or_else(|_| json!({})),
                allow_memory_write: true,
                allow_network_test: true,
                allow_out_of_scope: false,
                api_key: None,
                active_requests_budget: Arc::new(std::sync::atomic::AtomicUsize::new(10)),
                active_requests_used: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            };
            let args = req.arguments.clone();
            let cid = call_id.clone();
            self.tools
                .mcp
                .register_pending_agent_reply(call_id, pending.reply);
            return Task::perform(
                async move {
                    let res = kibo::core::resource_pool::spawn_blocking_managed(
                        kibo::core::resource_pool::ThreadClass::Io,
                        "mcp-test-endpoint",
                        move || execute_subagent_test_endpoint(&snap, &args),
                    )
                    .await;
                    let result = match res {
                        Ok((true, body)) => serde_json::from_str::<Value>(&body)
                            .map(AsyncToolPayload::Json)
                            .map_err(|e| format!("Invalid test_endpoint JSON: {e}")),
                        Ok((false, body)) => {
                            let err = serde_json::from_str::<Value>(&body)
                                .ok()
                                .and_then(|v| {
                                    v.get("error").and_then(Value::as_str).map(str::to_owned)
                                })
                                .unwrap_or(body);
                            Err(err)
                        }
                        Err(err) => Err(format!("test_endpoint worker failed: {err}")),
                    };
                    AsyncToolOutcome {
                        call_id: cid,
                        tool_name: "test_endpoint".into(),
                        result,
                    }
                },
                |outcome| super::msg(super::Action::ToolDone(outcome)),
            );
        }
        let session_idx = self.chat.index;
        match self.dispatch_agent_tool_unchecked(session_idx, &req) {
            ToolDispatch::Ready { item, ui_task } => {
                let parsed = if item.ok {
                    serde_json::from_str::<Value>(&item.content)
                        .map_err(|e| format!("Invalid tool JSON: {e}"))
                } else {
                    let err = serde_json::from_str::<Value>(&item.content)
                        .ok()
                        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
                        .unwrap_or(item.content);
                    Err(err)
                };
                let _ = pending.reply.send(parsed);
                ui_task.unwrap_or_else(Task::none)
            }
            ToolDispatch::Pending { task, ui_task } => {
                self.tools
                    .mcp
                    .register_pending_agent_reply(call_id, pending.reply);
                if let Some(ui) = ui_task {
                    Task::batch([ui, task])
                } else {
                    task
                }
            }
            ToolDispatch::AwaitEngine { wait, ui_task } => {
                self.tools
                    .mcp
                    .register_pending_agent_reply(call_id, pending.reply);
                self.chat.engine_waits.push(wait);
                ui_task.unwrap_or_else(Task::none)
            }
        }
    }

    fn dispatch_agent_tool_unchecked(
        &mut self,
        session_idx: usize,
        call: &ToolCallRequest,
    ) -> ToolDispatch {
        let sync_ui_task = if Self::tool_needs_live_workspace_sync(&call.name) {
            self.sync_live_workspace_for_agent()
        } else {
            None
        };
        let dispatched = match call.name.as_str() {
            // ---- Asynchronous web memory, repeater & intruder tools ----
            "fetch_web_assets" => self.tool_fetch_web_assets_async(call),
            "save_web_memory" => self.tool_save_web_memory_async(session_idx, call),
            "delegate_pentest_task" => self.tool_delegate_pentest_task_async(call),
            "send_repeater_http" => self.tool_send_repeater_http_async(call),
            "send_group_single_packet" => self.tool_send_group_single_packet_async(call),
            "start_intruder" => self.tool_start_intruder(session_idx, call),
            "await_engine_task" => self.tool_await_engine_task(session_idx, call),
            "propose_skill" => match self.tool_propose_skill(session_idx, &call.arguments) {
                Ok((val, ui_task)) => ToolDispatch::Ready {
                    item: ok_result(call, wrap_untrusted_http_output(&call.name, val)),
                    ui_task: Some(ui_task),
                },
                Err(err) => err_result(call, err).into_ready(),
            },
            // ---- Synchronous memory, proxy, repeater, intruder & skill tools ----
            _ => match self.execute_sync_tool(&call.name, &call.arguments) {
                Ok(val) => {
                    let wrapped = wrap_untrusted_http_output(&call.name, val);
                    ToolDispatch::Ready {
                        item: ok_result(call, wrapped),
                        ui_task: None,
                    }
                }
                Err(err) => err_result(call, err).into_ready(),
            },
        };
        merge_sync_ui_task(dispatched, sync_ui_task)
    }

    pub(super) fn finalize_async_tool(
        &mut self,
        outcome: AsyncToolOutcome,
    ) -> (ToolResultItem, Task<M>) {
        let call_id = outcome.call_id;
        let name = outcome.tool_name;
        let mut ui_task = Task::none();
        let result = match outcome.result {
            Err(err) => Err(err),
            Ok(AsyncToolPayload::Json(val)) => Ok(val),
            Ok(AsyncToolPayload::ProjectLoaded {
                path,
                project,
                create,
            }) => {
                let saved_chat = std::mem::take(&mut self.chat);
                let project = Arc::unwrap_or_clone(project);
                let name_label = path
                    .as_ref()
                    .and_then(|p| p.file_stem())
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Temporary Project".into());
                let entries = project.entries.len();
                let issues = project.issues.len();
                ui_task = self.finish_project_start(project, path.clone(), !create, None);
                self.chat = saved_chat;
                let storage = if path.is_some() {
                    "disk_osrust_project"
                } else {
                    "memory_temporary_project"
                };
                Ok(json!({
                    "created": create,
                    "opened": !create,
                    "name": name_label,
                    "path": path.map(|p| p.display().to_string()),
                    "entries": entries,
                    "issues": issues,
                    "storage": storage,
                }))
            }
            Ok(AsyncToolPayload::ProjectSaved {
                path,
                entries,
                issues,
            }) => {
                self.name = path
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                self.project_file = Some(path.clone());
                self.projects.record(&path);
                self.dirty = false;
                Ok(json!({
                    "saved": true,
                    "path": path.display().to_string(),
                    "entries": entries,
                    "issues": issues,
                    "storage": "disk_osrust_project",
                }))
            }
            Ok(AsyncToolPayload::RepeaterSent {
                tab_index,
                tab_id,
                send_id,
                request_raw,
                response,
                redact_secrets,
            }) => {
                let rep = &*response;
                let (response_text, response_encoding) =
                    PayloadEncoding::decode(rep.response.raw().to_vec());
                let (req_text, req_encoding) = PayloadEncoding::decode(request_raw);
                let size_timing = format_size_and_timing(rep.response.raw().len(), rep.elapsed_ms);
                let mut snap = RepeaterSnapshot::from_exchange(
                    &rep.final_service,
                    &req_text,
                    &response_text,
                    "Done".to_owned(),
                    size_timing.clone(),
                    rep.used_http2,
                );
                snap.request_encoding = req_encoding;
                snap.response_encoding = response_encoding;
                self.record_repeater_entry(rep, &snap, tab_id, send_id);
                self.mark_dirty();
                let rt = self.drafts.runtime.http.entry(tab_id).or_default();
                rt.sending = false;
                rt.cancel = None;
                rt.active_send_id = None;
                rt.status = if rep.note.is_empty() {
                    "Done".into()
                } else {
                    format!("Done. {}", rep.note)
                };
                rt.size_timing = size_timing;
                rt.last_used_http2 = Some(rep.used_http2);
                rt.history.push(snap);
                rt.history_pos = Some(rt.history.len().saturating_sub(1));
                Ok(json!({
                    "id": tab_id,
                    "number": tab_id,
                    "tab_index": tab_index,
                    "target": rep.final_service.url(),
                    "status": rep.response.status_code(),
                    "http2": rep.used_http2,
                    "elapsed_ms": rep.elapsed_ms,
                    "first_byte_ms": rep.first_byte_ms,
                    "redirects_followed": rep.redirects_followed,
                    "note": rep.note,
                    "storage": "project.entries + repeater.history",
                    "request": redact_raw_http(rep.final_request.raw(), redact_secrets, MAX_HTTP_BODY_PREVIEW),
                    "response": redact_raw_http(rep.response.raw(), redact_secrets, MAX_HTTP_BODY_PREVIEW),
                }))
            }
        };

        let item = match result {
            Ok(val) => {
                let wrapped = wrap_untrusted_http_output(&name, val);
                ToolResultItem {
                    call_id,
                    name,
                    ok: true,
                    content: cap_tool_json(wrapped),
                }
            }
            Err(err) => ToolResultItem {
                call_id,
                name,
                ok: false,
                content: cap_tool_json(json!({"error": err})),
            },
        };
        (item, ui_task)
    }

    pub(super) fn execute_sync_tool(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "save_memory" => {
                let mut patched = args.clone();
                if let Some(obj) = patched.as_object_mut()
                    && !obj.contains_key("action")
                {
                    obj.insert("action".into(), json!("add_fact"));
                }
                self.tool_target_memory_update(&patched)
            }
            "read_memory" => {
                let dir = self.target_memory_dir()?;
                search_target_memory_in_dir(&dir, &normalize_read_memory_args(args))
            }
            "find_memory" => {
                let dir = self.target_memory_dir()?;
                search_target_memory_in_dir(&dir, &normalize_find_memory_args(args))
            }
            "read_web_memory" => self.tool_read_web_memory(args),
            "find_web_memory" => self.tool_find_web_memory(args),
            "search_http_proxy" => self.tool_search_http_proxy(args),
            "search_websocket_proxy" => self.tool_search_websocket_proxy(args),
            "get_http_full" => self.tool_get_http_full(args),
            "get_websocket_full" => self.tool_get_websocket_full(args),
            "set_http_to_repeater" => self.tool_set_http_to_repeater(args),
            "set_websocket_to_repeater" => self.tool_set_websocket_to_repeater(args),
            "edit_repeater_request" => self.tool_edit_repeater_request(args),
            "send_repeater_websocket" => self.tool_send_repeater_websocket(args),
            "create_repeater_group" => self.tool_create_repeater_group(args),
            "set_http_to_intruder" => self.tool_set_http_to_intruder(args),
            "list_intruder_tabs" => self.tool_list_intruder_tabs(),
            "configure_intruder" => self.tool_configure_intruder(args),
            "list_intruder_attacks" => self.tool_list_intruder_attacks(),
            "control_intruder" => self.tool_control_intruder(args),
            "get_intruder_results" => self.tool_get_intruder_results(args),
            "get_intruder_result_detail" => self.tool_get_intruder_result_detail(args),
            "read_skill" => self.tool_read_skill(args),
            "create_goal" => self.tool_create_goal(args),
            "read_goal" => self.tool_read_goal(args),
            "update_goal" => self.tool_update_goal(args),
            "finish_goal" => self.tool_finish_goal(args),
            "delete_goal" => self.tool_delete_goal(args),
            "create_sub_goals" => self.tool_create_sub_goals(args),
            "read_sub_goal" => self.tool_read_sub_goal(args),
            "update_sub_goal" => self.tool_update_sub_goal(args),
            "finish_sub_goal" => self.tool_finish_sub_goal(args),
            "delete_sub_goal" => self.tool_delete_sub_goal(args),
            other if other.starts_with("multi_agent_v1__")
                || matches!(
                    other,
                    "spawn_agent" | "wait_agent" | "close_agent" | "send_input"
                ) =>
            {
                Err(format!(
                    "Native CLI multi-agent tool '{other}' does not exist in Kibo. Use Kibo's `delegate_pentest_task` tool (with `tasks: [{{\"role\": \"...\", \"goal\": \"...\", \"context\": \"...\"}}]`) or call Kibo's listed tools directly via `opensuite-tool-call`."
                ))
            }
            other => Err(format!("Unknown Kibo tool: {other}")),
        }
    }

    // =========================================================================
    // Async project / repeater / batch / report dispatchers
    // =========================================================================

    fn tool_create_project_async(&self, call: &ToolCallRequest) -> ToolDispatch {
        let path_str = arg_str(&call.arguments, "path")
            .unwrap_or("")
            .trim()
            .to_owned();
        if path_str.contains('\0') {
            return err_result(call, "Invalid file path.").into_ready();
        }
        let defaults = self.settings.interception_defaults();
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-create-project",
                    move || {
                    let project = Project {
                        proxy_interception: Some(defaults),
                        ..Project::default()
                    };
                    let path = if path_str.is_empty() {
                        None
                    } else {
                        let pb = PathBuf::from(&path_str);
                        if pb.try_exists().map_err(|e| e.to_string())? {
                            return Err("Project file already exists.".into());
                        }
                        if let Some(parent) = pb.parent().filter(|p| !p.as_os_str().is_empty()) {
                            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        }
                        project.create(&pb).map_err(|e| e.to_string())?;
                        Some(pb)
                    };
                    Ok(AsyncToolPayload::ProjectLoaded {
                        path,
                        project: Arc::new(project),
                        create: true,
                    })
                })
                .await
                .unwrap_or_else(|e| Err(format!("Project worker failed: {e}")));
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    fn tool_open_project_async(&self, call: &ToolCallRequest) -> ToolDispatch {
        let Some(path_str) = arg_str(&call.arguments, "path").map(str::trim) else {
            return err_result(call, "Missing path.").into_ready();
        };
        if path_str.is_empty() || path_str.contains('\0') {
            return err_result(call, "Invalid path.").into_ready();
        }
        let pb = PathBuf::from(path_str);
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-open-project",
                    move || {
                    let project = projects::load_project(&pb).map_err(|e| e.to_string())?;
                    Ok(AsyncToolPayload::ProjectLoaded {
                        path: Some(pb),
                        project: Arc::new(project),
                        create: false,
                    })
                })
                .await
                .unwrap_or_else(|e| Err(format!("Project open worker failed: {e}")));
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    fn tool_save_project_async(&mut self, call: &ToolCallRequest) -> ToolDispatch {
        let path_opt = arg_str(&call.arguments, "path")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| self.project_file.clone());
        let Some(pb) = path_opt else {
            return err_result(call, "No project file path set and none provided.").into_ready();
        };
        if pb.to_string_lossy().contains('\0') {
            return err_result(call, "Invalid path.").into_ready();
        }
        self.sync_tasks_to_project();
        let project = self.project.clone();
        let entries = project.entries.len();
        let issues = project.issues.len();
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-save-project",
                    move || {
                    if let Some(parent) = pb.parent().filter(|p| !p.as_os_str().is_empty()) {
                        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                    project.save(&pb).map_err(|e| e.to_string())?;
                    Ok(AsyncToolPayload::ProjectSaved {
                        path: pb,
                        entries,
                        issues,
                    })
                })
                .await
                .unwrap_or_else(|e| Err(format!("Save worker failed: {e}")));
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    fn tool_send_repeater_async(&mut self, call: &ToolCallRequest) -> ToolDispatch {
        let Some(idx) = arg_usize(&call.arguments, "index") else {
            return err_result(call, "Missing index.").into_ready();
        };
        if idx >= self.project.drafts.len() {
            return err_result(call, "Repeater tab index out of range.").into_ready();
        }
        self.project.ensure_draft_numbers();
        let Some(prepared) = self.build_prepared_for_tab(idx) else {
            return err_result(
                call,
                "Tab has no target configured. Use create_repeater_tab or update_repeater_tab first.",
            )
            .into_ready();
        };
        let redact_secrets = arg_bool(&call.arguments, "redact_secrets", true);
        let tab_id = self.tab_id_at(idx);
        let send_id = self.drafts.runtime.next_revision();
        let request_raw = prepared.request.raw().to_vec();
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let cancel = CancelToken::new();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-send-repeater",
                    move || {
                    let res = send_request(&prepared, &cancel, None, false)?;
                    Ok(AsyncToolPayload::RepeaterSent {
                        tab_index: idx,
                        tab_id,
                        send_id,
                        request_raw,
                        response: Arc::new(res),
                        redact_secrets,
                    })
                })
                .await
                .unwrap_or_else(|e| Err(format!("Repeater send worker failed: {e}")));
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    fn tool_send_batch_group_async(&mut self, call: &ToolCallRequest) -> ToolDispatch {
        let redact_secrets = arg_bool(&call.arguments, "redact_secrets", true);
        let rounds = arg_usize(&call.arguments, "rounds")
            .unwrap_or(1)
            .clamp(1, 20);
        let explicit_indices: Option<Vec<usize>> = call
            .arguments
            .get("tab_indices")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_u64().and_then(|u| usize::try_from(u).ok()))
                    .collect()
            });
        let group_name = arg_str(&call.arguments, "group").map(str::to_owned);
        let mode_str = arg_str(&call.arguments, "mode");

        let indices: Vec<usize> = if let Some(list) = explicit_indices {
            list
        } else if let Some(ref gname) = group_name {
            (0..self.project.drafts.len())
                .filter(|&i| {
                    self.project
                        .draft_info
                        .get(i)
                        .and_then(|info| info.group.as_ref())
                        .is_some_and(|g| g.name == *gname && !info_is_ws(self, i))
                })
                .collect()
        } else {
            return err_result(call, "Supply either group or tab_indices.").into_ready();
        };
        if indices.is_empty() {
            return err_result(call, "No matching Repeater tabs for group/indices.").into_ready();
        }
        let default_mode = group_name
            .as_deref()
            .and_then(|name| {
                self.project
                    .draft_info
                    .iter()
                    .filter_map(|i| i.group.as_ref())
                    .find(|g| g.name == name)
                    .map(|g| g.send_mode)
            })
            .unwrap_or(SendMode::Parallel);
        let mode = match mode_str {
            Some("sequence_single") => SendMode::SequenceSingle,
            Some("sequence_separate") => SendMode::SequenceSeparate,
            Some("parallel") => SendMode::Parallel,
            _ => match default_mode {
                SendMode::Current => SendMode::Parallel,
                other => other,
            },
        };
        self.project.ensure_draft_numbers();
        let mut prepared_items = Vec::with_capacity(indices.len());
        for idx in indices {
            if let Some(prep) = self.build_prepared_for_tab(idx) {
                prepared_items.push((idx, prep));
            }
        }
        if prepared_items.is_empty() {
            return err_result(call, "Selected tabs have no valid target configured.").into_ready();
        }
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-send-batch",
                    move || {
                    run_batch_blocking(prepared_items, mode, rounds, redact_secrets)
                })
                .await
                .unwrap_or_else(|e| Err(format!("Batch send worker failed: {e}")))
                .map(AsyncToolPayload::Json);
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    fn tool_send_one_off_async(&mut self, call: &ToolCallRequest, http2: bool) -> ToolDispatch {
        let Some(raw) = arg_str(&call.arguments, "content") else {
            return err_result(call, "Missing content.").into_ready();
        };
        let Some(host) = arg_str(&call.arguments, "targetHostname") else {
            return err_result(call, "Missing targetHostname.").into_ready();
        };
        let default_port = if http2 { 443 } else { 80 };
        let port = arg_u64(&call.arguments, "targetPort")
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(default_port);
        let https = if http2 {
            true
        } else {
            arg_bool(&call.arguments, "usesHttps", false)
        };
        let redact_secrets = arg_bool(&call.arguments, "redact_secrets", true);
        let service = HttpService::new(host.trim().to_owned(), port, https);
        let mode = if http2 {
            HttpMode::Http2
        } else {
            HttpMode::Http1
        };
        let scope = (!self.project.scope.is_empty()).then(|| Arc::new(self.project.scope.clone()));
        let prepared = prepare_request(
            raw.as_bytes(),
            service,
            mode,
            false,
            self.project.repeater_settings,
            scope,
            self.project.upstream_proxies.clone(),
        );
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let cancel = CancelToken::new();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-send-probe",
                    move || {
                    let res = send_request(&prepared, &cancel, None, false)?;
                    Ok(AsyncToolPayload::Json(json!({
                        "target": res.final_service.url(),
                        "status": res.response.status_code(),
                        "http2": res.used_http2,
                        "elapsed_ms": res.elapsed_ms,
                        "first_byte_ms": res.first_byte_ms,
                        "redirects_followed": res.redirects_followed,
                        "note": res.note,
                        "storage": "ephemeral_direct_request",
                        "response": redact_raw_http(res.response.raw(), redact_secrets, MAX_HTTP_BODY_PREVIEW),
                    })))
                })
                .await
                .unwrap_or_else(|e| Err(format!("HTTP send worker failed: {e}")));
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    fn tool_verify_finding_pair_async(
        &mut self,
        session_idx: usize,
        call: &ToolCallRequest,
    ) -> ToolDispatch {
        use kibo::agents::kibo::{
            EngagementMarker, PocMode, evaluate_dual_run_poc, poc_warnings, sha256_hex,
        };
        let Some(url_str) = arg_str(&call.arguments, "url").map(str::trim) else {
            return err_result(call, "Missing url.").into_ready();
        };
        let Some(attack_raw) = arg_str(&call.arguments, "attack_request") else {
            return err_result(call, "Missing attack_request.").into_ready();
        };
        let Some(control_raw) = arg_str(&call.arguments, "control_request") else {
            return err_result(call, "Missing control_request.").into_ready();
        };
        let Ok(parsed) = url::Url::parse(url_str) else {
            return err_result(call, "Invalid target url.").into_ready();
        };
        let Some(host) = parsed.host_str().map(str::to_owned) else {
            return err_result(call, "Target url missing hostname.").into_ready();
        };
        let https = parsed.scheme().eq_ignore_ascii_case("https");
        let port = parsed.port_or_known_default().unwrap_or(if https { 443 } else { 80 });
        let mode = arg_str(&call.arguments, "mode")
            .and_then(PocMode::parse)
            .unwrap_or(PocMode::Required);
        let attack_marker = arg_str(&call.arguments, "attack_marker").map(str::to_owned);
        let attack_status = arg_u64(&call.arguments, "attack_status").and_then(|v| u16::try_from(v).ok());
        let finding_id = arg_u64(&call.arguments, "finding_id");
        let warnings = arg_str(&call.arguments, "poc_script")
            .map(poc_warnings)
            .unwrap_or_default();
        let marker = arg_str(&call.arguments, "marker_value")
            .and_then(|v| EngagementMarker::new(v).ok())
            .or_else(|| {
                self.chat
                    .sessions
                    .get(session_idx)
                    .and_then(|s| s.kibo.as_ref())
                    .and_then(|k| k.marker.clone())
            });
        let attack_final = marker
            .as_ref()
            .map(|m| m.apply_to_raw_http(attack_raw))
            .unwrap_or_else(|| attack_raw.to_owned());
        let control_final = marker
            .as_ref()
            .map(|m| m.apply_to_raw_http(control_raw))
            .unwrap_or_else(|| control_raw.to_owned());
        let service = HttpService::new(host, port, https);
        let scope = (!self.project.scope.is_empty()).then(|| Arc::new(self.project.scope.clone()));
        let prep_attack = prepare_request(
            attack_final.as_bytes(),
            service.clone(),
            HttpMode::Http1,
            false,
            self.project.repeater_settings,
            scope.clone(),
            self.project.upstream_proxies.clone(),
        );
        let prep_control = prepare_request(
            control_final.as_bytes(),
            service,
            HttpMode::Http1,
            false,
            self.project.repeater_settings,
            scope,
            self.project.upstream_proxies.clone(),
        );
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let cancel = CancelToken::new();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-verify-pair",
                    move || {
                    if mode == PocMode::Off {
                        let poc = evaluate_dual_run_poc(
                            mode,
                            attack_final,
                            "",
                            false,
                            control_final,
                            "",
                            false,
                            "skipped (mode=off)",
                        );
                        return Ok(AsyncToolPayload::Json(json!({
                            "finding_id": finding_id,
                            "poc": poc,
                            "poc_warnings": warnings,
                        })));
                    }
                    let atk = send_request(&prep_attack, &cancel, None, false)?;
                    let ctl = send_request(&prep_control, &cancel, None, false)?;
                    let atk_raw = atk.response.raw();
                    let ctl_raw = ctl.response.raw();
                    let atk_status = atk.response.status_code();
                    let ctl_status = ctl.response.status_code();
                    let atk_text = String::from_utf8_lossy(atk_raw);
                    let ctl_text = String::from_utf8_lossy(ctl_raw);
                    let indicator_check = |code: u16, body: &str| -> bool {
                        let marker_ok = attack_marker
                            .as_deref()
                            .filter(|m| !m.is_empty())
                            .is_none_or(|m| body.contains(m));
                        let status_ok = attack_status.is_none_or(|s| code == s);
                        marker_ok && status_ok && (attack_marker.is_some() || attack_status.is_some())
                    };
                    let (atk_hit, ctl_hit) = if attack_marker.is_some() || attack_status.is_some() {
                        (indicator_check(atk_status, &atk_text), indicator_check(ctl_status, &ctl_text))
                    } else {
                        let diff_status = atk_status != ctl_status;
                        (atk_raw != ctl_raw && (diff_status || atk_raw.len() != ctl_raw.len()), false)
                    };
                    let diff_rows = compare_bytes(atk_raw, ctl_raw, DiffMode::Words);
                    let changed_segments = diff_rows
                        .iter()
                        .filter(|b| b.kind != kibo::comparer::diff::Kind::Same)
                        .count();
                    let diff_summary = format!(
                        "attack_status={atk_status} ({}B) vs control_status={ctl_status} ({}B), changed_segments={changed_segments}",
                        atk_raw.len(),
                        ctl_raw.len()
                    );
                    let poc = evaluate_dual_run_poc(
                        mode,
                        attack_final,
                        sha256_hex(atk_raw),
                        atk_hit,
                        control_final,
                        sha256_hex(ctl_raw),
                        ctl_hit,
                        diff_summary,
                    );
                    Ok(AsyncToolPayload::Json(json!({
                        "finding_id": finding_id,
                        "poc": poc,
                        "attack_status": atk_status,
                        "control_status": ctl_status,
                        "poc_warnings": warnings,
                    })))
                })
                .await
                .unwrap_or_else(|e| Err(format!("Dual-run PoC worker failed: {e}")));
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    fn tool_verify_council(&mut self, session_idx: usize, args: &Value) -> Result<Value, String> {
        use kibo::agents::kibo::{
            BugClass, CouncilAssessment, CouncilRole, CouncilVerdictKind, KiboFinding,
            KiboFindingStatus, KiboSeverity, build_council_prompts, evaluate_council,
        };
        let bug_class = arg_str(args, "bug_class").and_then(BugClass::from_id);
        let finding_id = arg_u64(args, "finding_id");
        let allow_low = arg_bool(args, "allow_low", false);

        let parse_assessment = |role: CouncilRole, key: &str| -> Result<Option<CouncilAssessment>, String> {
            let Some(obj) = args.get(key).and_then(Value::as_object) else {
                return Ok(None);
            };
            let verdict = obj
                .get("verdict")
                .and_then(Value::as_str)
                .and_then(CouncilVerdictKind::parse)
                .ok_or_else(|| format!("Invalid {key}.verdict (use validated|rejected|uncertain)."))?;
            let severity = obj
                .get("severity")
                .and_then(Value::as_str)
                .and_then(KiboSeverity::parse)
                .ok_or_else(|| format!("Invalid {key}.severity (use info|low|medium|high|critical)."))?;
            let reason = obj
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            Ok(Some(CouncilAssessment {
                role,
                verdict,
                severity,
                reason,
            }))
        };

        let adv = parse_assessment(CouncilRole::Advocate, "advocate")?;
        let sk = parse_assessment(CouncilRole::Skeptic, "skeptic")?;
        let judge = parse_assessment(CouncilRole::Judge, "judge")?;

        if let (Some(a), Some(s), Some(j)) = (adv, sk, judge) {
            let decision = evaluate_council(&a, &s, &j, bug_class, allow_low);
            let mut updated_finding = false;
            if let Some(id) = finding_id
                && let Some(session) = self.chat.sessions.get_mut(session_idx)
                && let Some(kibo) = session.kibo.as_mut()
            {
                updated_finding = kibo
                    .findings
                    .apply_council(id, decision.status, decision.final_severity);
            }
            return Ok(json!({
                "mode": "decision",
                "finding_id": finding_id,
                "updated_finding": updated_finding,
                "decision": decision,
            }));
        }

        let target = if let Some(id) = finding_id
            && let Some(f) = self
                .chat
                .sessions
                .get(session_idx)
                .and_then(|s| s.kibo.as_ref())
                .and_then(|k| k.findings.get(id))
        {
            f.clone()
        } else {
            KiboFinding {
                id: finding_id.unwrap_or(0),
                title: arg_str(args, "title").unwrap_or("Candidate finding").to_owned(),
                severity: KiboSeverity::Medium,
                host: arg_str(args, "host").unwrap_or("").to_owned(),
                path: arg_str(args, "path").unwrap_or("/").to_owned(),
                evidence: arg_str(args, "evidence").unwrap_or("").to_owned(),
                status: KiboFindingStatus::Proposed,
                observations: 1,
                fingerprint: String::new(),
                recorded_at: chrono::Local::now().timestamp(),
                poc: None,
                poc_warnings: Vec::new(),
            }
        };
        let pack = build_council_prompts(&target, bug_class);
        Ok(json!({
            "mode": "prompts",
            "instructions": "Run advocate_prompt and skeptic_prompt in parallel subagents (via delegate_pentest_task), then synthesize with judge_prompt_template and call verify_council again with advocate, skeptic, and judge objects.",
            "prompt_pack": pack,
        }))
    }

    fn tool_recon_probe_async(
        &mut self,
        session_idx: usize,
        call: &ToolCallRequest,
    ) -> ToolDispatch {
        use kibo::agents::kibo::{
            EngagementMarker, GENTLE_DISCOVERY_BURST, ResponseSignature, SoftNotFoundDetector,
            extract_from_html, extract_from_script, extract_openapi_routes, extract_robots_paths,
            extract_sitemap_paths, is_trailing_slash_redirect,
        };
        let Some(url_str) = arg_str(&call.arguments, "url").map(str::trim) else {
            return err_result(call, "Missing url.").into_ready();
        };
        let Ok(parsed) = url::Url::parse(url_str) else {
            return err_result(call, "Invalid target url.").into_ready();
        };
        let Some(host) = parsed.host_str().map(str::to_owned) else {
            return err_result(call, "Target url missing hostname.").into_ready();
        };
        let https = parsed.scheme().eq_ignore_ascii_case("https");
        let port = parsed.port_or_known_default().unwrap_or(if https { 443 } else { 80 });
        let origin = parsed.origin().ascii_serialization();
        let max_requests = arg_usize(&call.arguments, "max_requests")
            .unwrap_or(40)
            .clamp(1, 120);
        let wordlist: Vec<String> = call
            .arguments
            .get("wordlist")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().trim_start_matches('/').to_owned())
                    .filter(|s| !s.is_empty() && !s.contains(".."))
                    .take(40)
                    .collect()
            })
            .unwrap_or_default();
        let marker = arg_str(&call.arguments, "marker_value")
            .and_then(|v| EngagementMarker::new(v).ok())
            .or_else(|| {
                self.chat
                    .sessions
                    .get(session_idx)
                    .and_then(|s| s.kibo.as_ref())
                    .and_then(|k| k.marker.clone())
            });
        let scope = (!self.project.scope.is_empty()).then(|| Arc::new(self.project.scope.clone()));
        let settings = self.project.repeater_settings;
        let proxies = self.project.upstream_proxies.clone();
        let host_hdr = if (https && port == 443) || (!https && port == 80) {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let cancel = CancelToken::new();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-run-probes",
                    move || {
                    let requests_sent = std::cell::Cell::new(0usize);
                    let send_probe = |method: &str, path: &str| -> Option<(u16, String, String, Vec<u8>)> {
                        if requests_sent.get() >= max_requests {
                            return None;
                        }
                        requests_sent.set(requests_sent.get() + 1);
                        let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
                        if let Some(m) = &marker {
                            raw = m.apply_to_raw_http(&raw);
                        }
                        let svc = HttpService::new(host.clone(), port, https);
                        let prep = prepare_request(raw.as_bytes(), svc, HttpMode::Http1, false, settings, scope.clone(), proxies.clone());
                        let res = send_request(&prep, &cancel, None, false).ok()?;
                        let status = res.response.status_code();
                        let raw_bytes = res.response.raw();
                        let text_head = String::from_utf8_lossy(&raw_bytes[..raw_bytes.len().min(4096)]);
                        let mut ct = String::new();
                        let mut loc = String::new();
                        for line in text_head.lines().skip(1) {
                            if line.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = line.split_once(':') {
                                let kl = k.trim().to_ascii_lowercase();
                                if kl == "content-type" {
                                    ct = v.trim().to_owned();
                                } else if kl == "location" {
                                    loc = v.trim().to_owned();
                                }
                            }
                        }
                        let body = raw_bytes
                            .windows(4)
                            .position(|w| w == b"\r\n\r\n")
                            .map(|p| raw_bytes[p + 4..].to_vec())
                            .unwrap_or_default();
                        Some((status, ct, loc, body))
                    };

                    let mut detector = SoftNotFoundDetector::default();
                    for _ in 0..2 {
                        let p = SoftNotFoundDetector::random_probe_path("/");
                        if let Some((st, ct, _, body)) = send_probe("GET", &p) {
                            detector.record_global(ResponseSignature::from_response(st, &ct, &body));
                        }
                    }

                    let mut discovered: Vec<(String, String)> = Vec::new();
                    let mut script_queue: Vec<String> = Vec::new();
                    let mut verify_queue: Vec<String> = Vec::new();
                    let mut drift_events = 0usize;

                    if let Some((st, ct, _, body)) = send_probe("GET", "/") {
                        let sig = ResponseSignature::from_response(st, &ct, &body);
                        if !detector.is_not_found("/", &sig) {
                            discovered.push(("GET".into(), "/".into()));
                            let html = String::from_utf8_lossy(&body);
                            let ex = extract_from_html(&origin, &html);
                            script_queue.extend(ex.scripts);
                            verify_queue.extend(ex.pages);
                            verify_queue.extend(ex.unverified_paths);
                            for pr in ex.parameterized_routes {
                                discovered.push(("GET".into(), pr));
                            }
                        }
                    }
                    if let Some((200, _, _, body)) = send_probe("GET", "/robots.txt") {
                        let text = String::from_utf8_lossy(&body);
                        let ex = extract_robots_paths(&origin, &text);
                        verify_queue.extend(ex.pages);
                    }
                    if let Some((200, _, _, body)) = send_probe("GET", "/sitemap.xml") {
                        let text = String::from_utf8_lossy(&body);
                        verify_queue.extend(extract_sitemap_paths(&origin, &text));
                    }
                    for spec in ["/openapi.json", "/swagger.json", "/api/openapi.json"] {
                        if let Some((200, ct, _, body)) = send_probe("GET", spec)
                            && ct.to_ascii_lowercase().contains("json")
                        {
                            discovered.extend(extract_openapi_routes(&String::from_utf8_lossy(&body)));
                            break;
                        }
                    }
                    if let Some((st, ct, _, body)) = send_probe("POST", "/graphql") {
                        let sig = ResponseSignature::from_response(st, &ct, &body);
                        if !detector.is_not_found("/", &sig) {
                            discovered.push(("POST".into(), "/graphql".into()));
                        }
                    }

                    for word in wordlist {
                        verify_queue.push(format!("/{word}"));
                    }
                    let mut seen_scripts = std::collections::BTreeSet::new();
                    let mut seen_paths = std::collections::BTreeSet::new();
                    while requests_sent.get() < max_requests && (!script_queue.is_empty() || !verify_queue.is_empty()) {
                        if let Some(sp) = script_queue.pop()
                            && seen_scripts.insert(sp.clone())
                            && let Some((200, _, _, body)) = send_probe("GET", &sp)
                        {
                            let ex = extract_from_script(&String::from_utf8_lossy(&body));
                            script_queue.extend(ex.scripts);
                            verify_queue.extend(ex.unverified_paths);
                            for pr in ex.parameterized_routes {
                                discovered.push(("GET".into(), pr));
                            }
                            continue;
                        }
                        if let Some(vp) = verify_queue.pop()
                            && seen_paths.insert(vp.clone())
                            && let Some((mut st, mut ct, loc, mut body)) = send_probe("GET", &vp)
                        {
                            let mut final_path = vp.clone();
                            if matches!(st, 301 | 302 | 307 | 308) && is_trailing_slash_redirect(&vp, &loc) {
                                final_path = if vp.ends_with('/') {
                                    vp.trim_end_matches('/').to_owned()
                                } else {
                                    format!("{vp}/")
                                };
                                if let Some((st2, ct2, _, body2)) = send_probe("GET", &final_path) {
                                    st = st2;
                                    ct = ct2;
                                    body = body2;
                                }
                            }
                            let sig = ResponseSignature::from_response(st, &ct, &body);
                            if detector.needs_drift_check("/", &sig) {
                                let probe_path = SoftNotFoundDetector::random_probe_path("/");
                                if let Some((cs, cct, _, cbody)) = send_probe("GET", &probe_path) {
                                    let csig = ResponseSignature::from_response(cs, &cct, &cbody);
                                    if detector.apply_drift_probe("/", &sig, &csig) {
                                        drift_events += 1;
                                        continue;
                                    }
                                }
                            }
                            if !detector.is_not_found("/", &sig) || matches!(st, 400 | 401 | 403 | 405 | 500) {
                                discovered.push(("GET".into(), final_path.clone()));
                                if st == 405 {
                                    let _ = send_probe("OPTIONS", &final_path);
                                }
                                if st == 200 && ct.to_ascii_lowercase().contains("html") {
                                    let ex = extract_from_html(&origin, &String::from_utf8_lossy(&body));
                                    script_queue.extend(ex.scripts);
                                    verify_queue.extend(ex.unverified_paths);
                                }
                            }
                        }
                    }
                    discovered.sort();
                    discovered.dedup();
                    Ok(AsyncToolPayload::Json(json!({
                        "origin": origin,
                        "requests_sent": requests_sent.get(),
                        "gentle_burst_cap": GENTLE_DISCOVERY_BURST,
                        "soft_404_baselines": detector.global_baseline.len(),
                        "drift_recalibrations": drift_events,
                        "discovered_count": discovered.len(),
                        "discovered": discovered.iter().map(|(m, p)| json!({"method": m, "path": p})).collect::<Vec<_>>(),
                    })))
                })
                .await
                .unwrap_or_else(|e| Err(format!("Pre-recon worker failed: {e}")));
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    fn tool_export_report_async(&self, call: &ToolCallRequest) -> ToolDispatch {
        let Some(path_str) = arg_str(&call.arguments, "path").map(str::trim) else {
            return err_result(call, "Missing path.").into_ready();
        };
        if path_str.is_empty() || path_str.contains('\0') {
            return err_result(call, "Invalid path.").into_ready();
        }
        let format = arg_str(&call.arguments, "format")
            .unwrap_or("html")
            .to_owned();
        let title = arg_str(&call.arguments, "title")
            .unwrap_or("Kibo Report")
            .to_owned();
        if self.project.issues.is_empty() {
            return err_result(call, "Project has no issues to export.").into_ready();
        }
        let project_snapshot = Project {
            issues: self.project.issues.clone(),
            header_audit: self.project.header_audit.clone(),
            ..Project::default()
        };
        let pb = PathBuf::from(path_str);
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-export-report",
                    move || {
                    if let Some(parent) = pb.parent().filter(|p| !p.as_os_str().is_empty()) {
                        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                    let count = project_snapshot.issues.len();
                    match format.as_str() {
                        "xml" => {
                            project_snapshot
                                .export_findings(&pb, FindingsFormat::Xml)
                                .map_err(|e| e.to_string())?;
                        }
                        "json" => {
                            let content = serde_json::to_string_pretty(
                                &project_snapshot
                                    .issues
                                    .iter()
                                    .map(issue_summary_json)
                                    .collect::<Vec<_>>(),
                            )
                            .map_err(|e| e.to_string())?;
                            kibo::save_local(&pb, content.as_bytes())
                                .map_err(|e| e.to_string())?;
                        }
                        "markdown" => {
                            let mut md = format!("# {title}\n\nTotal issues: {count}\n\n");
                            for (idx, issue) in project_snapshot.issues.iter().enumerate() {
                                md.push_str(&format!(
                                    "## {}. [{}] {} ({})\n- Host: `{}`\n- Path: `{}`\n- Evidence: {}\n\n",
                                    idx + 1,
                                    issue.severity,
                                    issue.title,
                                    issue.confidence,
                                    issue.host,
                                    issue.path,
                                    issue.evidence,
                                ));
                            }
                            kibo::save_local(&pb, md.as_bytes())
                                .map_err(|e| e.to_string())?;
                        }
                        _ => {
                            project_snapshot
                                .export_findings(&pb, FindingsFormat::Html)
                                .map_err(|e| e.to_string())?;
                        }
                    }
                    Ok(AsyncToolPayload::Json(json!({
                        "exported": true,
                        "path": pb.display().to_string(),
                        "format": format,
                        "issues": count,
                        "storage": "disk_report_file",
                    })))
                })
                .await
                .unwrap_or_else(|e| Err(format!("Report export failed: {e}")));
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    // =========================================================================
    // Target, Proxy, Repeater
    // =========================================================================

    fn tool_site_map(&self, args: &Value) -> Result<Value, String> {
        let host_filter = arg_str(args, "host").map(|s| s.to_ascii_lowercase());
        let limit = arg_usize(args, "limit").unwrap_or(50).clamp(1, 200);
        let mut by_origin: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for entry in &self.project.entries {
            let origin = format!(
                "{}://{}",
                entry.url.scheme(),
                entry.url.host_str().unwrap_or_default()
            );
            if let Some(ref filter) = host_filter
                && !origin.to_ascii_lowercase().contains(filter)
            {
                continue;
            }
            let path = entry.url.path().to_owned();
            let paths = by_origin.entry(origin).or_default();
            if paths.len() < 40 && !paths.contains(&path) {
                paths.push(path);
            }
        }
        let sites: Vec<Value> = by_origin
            .into_iter()
            .take(limit)
            .map(|(origin, paths)| {
                let issue_count = self
                    .project
                    .issues
                    .iter()
                    .filter(|i| !i.host.is_empty() && origin.contains(&i.host))
                    .count();
                json!({
                    "origin": origin,
                    "distinct_paths": paths.len(),
                    "sample_paths": paths,
                    "issues": issue_count,
                })
            })
            .collect();
        Ok(json!({"count": sites.len(), "sites": sites}))
    }

    fn tool_compare_site_maps(&self, args: &Value) -> Result<Value, String> {
        let left = arg_str(args, "left_host")
            .ok_or("Missing left_host.")?
            .to_ascii_lowercase();
        let right = arg_str(args, "right_host")
            .ok_or("Missing right_host.")?
            .to_ascii_lowercase();
        let mut left_paths: BTreeMap<String, Vec<u16>> = BTreeMap::new();
        let mut right_paths: BTreeMap<String, Vec<u16>> = BTreeMap::new();
        for entry in &self.project.entries {
            let host = entry
                .url
                .host_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let path = entry.url.path().to_owned();
            if host == left {
                left_paths.entry(path).or_default().push(entry.status);
            } else if host == right {
                right_paths.entry(path).or_default().push(entry.status);
            }
        }
        let only_left: Vec<&String> = left_paths
            .keys()
            .filter(|k| !right_paths.contains_key(*k))
            .take(100)
            .collect();
        let only_right: Vec<&String> = right_paths
            .keys()
            .filter(|k| !left_paths.contains_key(*k))
            .take(100)
            .collect();
        let shared_diff: Vec<Value> = left_paths
            .iter()
            .filter_map(|(path, ls)| {
                let rs = right_paths.get(path)?;
                (ls != rs).then(|| json!({"path": path, "left_statuses": ls, "right_statuses": rs}))
            })
            .take(100)
            .collect();
        Ok(json!({
            "left_host": left,
            "right_host": right,
            "only_left": only_left,
            "only_right": only_right,
            "status_differences": shared_diff,
        }))
    }

    fn tool_search_http_proxy(&self, args: &Value) -> Result<Value, String> {
        search_http_proxy_in_project(&self.project, args)
    }

    fn tool_search_websocket_proxy(&self, args: &Value) -> Result<Value, String> {
        search_websocket_proxy_in_project(&self.project, args)
    }

    fn tool_get_http_full(&self, args: &Value) -> Result<Value, String> {
        get_http_full_in_project(&self.project, args)
    }

    fn tool_get_websocket_full(&self, args: &Value) -> Result<Value, String> {
        get_websocket_full_in_project(&self.project, args)
    }

    fn tool_set_http_to_repeater(&mut self, args: &Value) -> Result<Value, String> {
        let mut val = self.tool_create_repeater_from_history(args)?;
        self.project.ensure_draft_numbers();
        let tab_number = self.tab_id_at(self.draft);
        self.go(crate::Tab::Repeater, 0);
        self.chat.dock = true;
        self.chat.previous = crate::Tab::Repeater;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("id".into(), json!(tab_number));
            obj.insert("number".into(), json!(tab_number));
            obj.insert("view".into(), json!("repeater_with_chat_left"));
            obj.insert("chat_docked_left".into(), json!(true));
        }
        Ok(val)
    }

    fn tool_set_websocket_to_repeater(&mut self, args: &Value) -> Result<Value, String> {
        let id = arg_usize(args, "id").ok_or("Missing 1-based history id.")?;
        if id == 0 || id > self.project.entries.len() {
            return Err(format!(
                "History id {id} out of range (1..={}).",
                self.project.entries.len()
            ));
        }
        let e = &self.project.entries[id - 1];
        if e.frames.is_empty() {
            return Err(format!("History id {id} has no WebSocket frames."));
        }
        let host = e.url.host_str().unwrap_or_default().to_owned();
        self.create_recorded_socket_draft((id - 1, 0));
        self.project.ensure_draft_numbers();
        let tab_number = self.tab_id_at(self.draft);
        self.go(crate::Tab::Repeater, 0);
        self.chat.dock = true;
        self.chat.previous = crate::Tab::Repeater;
        Ok(json!({
            "id": tab_number,
            "index": self.draft,
            "number": tab_number,
            "from_history_id": id,
            "websocket": true,
            "host": host,
            "view": "repeater_with_chat_left",
            "chat_docked_left": true,
        }))
    }

    fn resolve_repeater_tab_index(&mut self, number: usize) -> Result<usize, String> {
        if number == 0 {
            return Err("Repeater tab numbers start at 1.".to_owned());
        }
        self.project.ensure_draft_numbers();
        self.project
            .draft_info
            .iter()
            .position(|info| info.number == number)
            .ok_or_else(|| format!("Repeater tab #{number} not found."))
    }

    fn tool_send_repeater_http_async(&mut self, call: &ToolCallRequest) -> ToolDispatch {
        let Some(number) = arg_usize(&call.arguments, "id") else {
            return err_result(call, "Missing 1-based Repeater tab number id.").into_ready();
        };
        let idx = match self.resolve_repeater_tab_index(number) {
            Ok(i) => i,
            Err(err) => return err_result(call, err).into_ready(),
        };
        if self.project.draft_info.get(idx).is_some_and(|i| i.websocket) {
            return err_result(
                call,
                format!("Tab #{number} is a WebSocket tab. Use send_repeater_websocket instead."),
            )
            .into_ready();
        }
        let translated = ToolCallRequest {
            id: call.id.clone(),
            name: call.name.clone(),
            arguments: json!({
                "index": idx,
                "redact_secrets": arg_bool(&call.arguments, "redact_secrets", true),
            }),
        };
        self.tool_send_repeater_async(&translated)
    }

    fn tool_send_repeater_websocket(&mut self, args: &Value) -> Result<Value, String> {
        let number = arg_usize(args, "id").ok_or("Missing 1-based WebSocket tab number id.")?;
        let idx = self.resolve_repeater_tab_index(number)?;
        if !self.project.draft_info.get(idx).is_some_and(|i| i.websocket) {
            return Err(format!(
                "Tab #{number} is an HTTP tab. Use send_repeater_http instead."
            ));
        }
        self.open_draft(idx);
        self.go(crate::Tab::Repeater, 0);
        self.chat.dock = true;
        self.chat.previous = crate::Tab::Repeater;
        let (payload_len, opcode_label, dir_label) = self.ws_send_tab(idx)?;
        Ok(json!({
            "id": number,
            "sent": true,
            "bytes": payload_len,
            "opcode": opcode_label,
            "direction": dir_label,
        }))
    }

    fn tool_edit_repeater_request(&mut self, args: &Value) -> Result<Value, String> {
        self.project.ensure_draft_numbers();
        if self.project.drafts.is_empty() {
            return Err("No Repeater tabs exist.".to_owned());
        }
        let (idx, tab_number) = if let Some(number) = arg_usize(args, "id") {
            let i = self.resolve_repeater_tab_index(number)?;
            (i, number)
        } else {
            let i = self.draft.min(self.project.drafts.len() - 1);
            let num = self.project.draft_info.get(i).map_or(i + 1, |v| v.number);
            (i, num)
        };
        if self.project.draft_info.get(idx).is_some_and(|i| i.websocket) {
            return Err(format!(
                "Tab #{tab_number} is a WebSocket tab; edit_repeater_request only edits HTTP tabs."
            ));
        }
        let op = arg_str(args, "op")
            .ok_or("Missing op.")?
            .trim();
        let (updated, changed, content_length) = apply_repeater_edit(
            &self.project.drafts[idx],
            op,
            arg_str(args, "key"),
            arg_str(args, "value"),
            arg_str(args, "old"),
            arg_str(args, "raw"),
        )?;
        if changed {
            self.project.drafts[idx] = updated;
            if idx == self.draft {
                self.load_draft(idx);
            }
            self.mark_dirty();
        }
        Ok(json!({
            "id": tab_number,
            "op": op,
            "changed": changed,
            "content_length": content_length,
        }))
    }

    fn tool_http_traffics(&self, args: &Value, include_snippets: bool) -> Result<Value, String> {
        let offset = arg_usize(args, "offset").unwrap_or(0);
        let limit = arg_usize(args, "limit").unwrap_or(25).clamp(1, 100);
        let search_raw = arg_str(args, "search")
            .or_else(|| arg_str(args, "filter"))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let use_regex = arg_bool(args, "regex", false);
        let compiled_regex = if use_regex {
            match search_raw {
                Some(pat) => Some(
                    regex::RegexBuilder::new(pat)
                        .case_insensitive(true)
                        .size_limit(1024 * 1024)
                        .build()
                        .map_err(|e| format!("Invalid search regex: {e}"))?,
                ),
                None => None,
            }
        } else {
            None
        };
        let search_lower = (!use_regex)
            .then_some(search_raw)
            .flatten()
            .map(str::to_ascii_lowercase);
        let host_filter = arg_str(args, "host")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let in_scope_only = arg_bool(args, "in_scope_only", false);
        let newest_first = arg_bool(args, "newest_first", true);
        let after_id = arg_usize(args, "after_id").unwrap_or(0);
        let redact = arg_bool(args, "redact_secrets", true);

        let mut matched = Vec::new();
        for (idx, entry) in self.project.entries.iter().enumerate() {
            let id = idx + 1;
            if id <= after_id {
                continue;
            }
            if in_scope_only && !self.project.scope.contains(&entry.url) {
                continue;
            }
            if let Some(ref host) = host_filter {
                let entry_host = entry
                    .url
                    .host_str()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if !entry_host.contains(host) {
                    continue;
                }
            }
            if let Some(ref re) = compiled_regex {
                if !re.is_match(entry.url.as_str())
                    && !re.is_match(&entry.request)
                    && !re.is_match(&entry.response)
                {
                    continue;
                }
            } else if let Some(ref needle) = search_lower {
                let in_url = entry.url.as_str().to_ascii_lowercase().contains(needle);
                let in_req = entry.request.to_ascii_lowercase().contains(needle);
                let in_resp = entry.response.to_ascii_lowercase().contains(needle);
                if !in_url && !in_req && !in_resp {
                    continue;
                }
            }
            matched.push((id, entry));
        }
        if newest_first {
            matched.reverse();
        }
        let total = matched.len();
        let rows: Vec<Value> = matched
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(id, e)| {
                let mut row = json!({
                    "id": id,
                    "time": e.time,
                    "method": e.method,
                    "url": e.url.as_str(),
                    "status": e.status,
                    "tool": e.tool,
                    "duration_ms": e.duration_ms,
                    "request_bytes": e.request.len(),
                    "response_bytes": e.response.len(),
                });
                if include_snippets {
                    row["request_preview"] = redact_raw_http(e.request.as_bytes(), redact, 512);
                    row["response_preview"] = redact_raw_http(e.response.as_bytes(), redact, 512);
                }
                row
            })
            .collect();
        Ok(json!({
            "total": total,
            "total_project_entries": self.project.entries.len(),
            "latest_id": self.project.entries.len(),
            "newest_first": newest_first,
            "offset": offset,
            "proxy_logging": self.project.proxy_logging.to_string(),
            "items": rows,
        }))
    }

    fn tool_http_request(&self, args: &Value) -> Result<Value, String> {
        let id = arg_usize(args, "id").ok_or("Missing 1-based history id.")?;
        if id == 0 || id > self.project.entries.len() {
            return Err(format!(
                "History id {id} out of range (1..={}).",
                self.project.entries.len()
            ));
        }
        let redact = arg_bool(args, "redact_secrets", true);
        let e = &self.project.entries[id - 1];
        Ok(json!({
            "id": id,
            "time": e.time,
            "method": e.method,
            "url": e.url.as_str(),
            "status": e.status,
            "tool": e.tool,
            "duration_ms": e.duration_ms,
            "request": redact_raw_http(e.request.as_bytes(), redact, MAX_HTTP_BODY_PREVIEW),
            "response": redact_raw_http(e.response.as_bytes(), redact, MAX_HTTP_BODY_PREVIEW),
        }))
    }

    fn tool_websocket_traffics(&self, args: &Value) -> Result<Value, String> {
        let offset = arg_usize(args, "offset").unwrap_or(0);
        let limit = arg_usize(args, "limit").unwrap_or(25).clamp(1, 100);
        let search = arg_str(args, "search")
            .or_else(|| arg_str(args, "filter"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let host_filter = arg_str(args, "host")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let in_scope_only = arg_bool(args, "in_scope_only", false);
        let newest_first = arg_bool(args, "newest_first", true);
        let mut flat: Vec<Value> = Vec::new();
        let mut flat_idx = 0usize;
        for (ei, e) in self.project.entries.iter().enumerate() {
            for (fi, f) in e.frames.iter().enumerate() {
                let idx = flat_idx;
                flat_idx += 1;
                if in_scope_only && !self.project.scope.contains(&e.url) {
                    continue;
                }
                if let Some(ref host) = host_filter
                    && !e
                        .url
                        .host_str()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .contains(host)
                {
                    continue;
                }
                if let Some(ref q) = search
                    && !e.url.as_str().to_ascii_lowercase().contains(q)
                    && !f.data.to_ascii_lowercase().contains(q)
                {
                    continue;
                }
                flat.push(json!({
                    "index": idx,
                    "entry_id": ei + 1,
                    "frame_in_entry": fi,
                    "url": e.url.as_str(),
                    "direction": f.direction,
                    "opcode": f.opcode,
                    "bytes": f.data.len(),
                }));
            }
        }
        if newest_first {
            flat.reverse();
        }
        let total = flat.len();
        let items: Vec<Value> = flat.into_iter().skip(offset).take(limit).collect();
        Ok(json!({"total": total, "newest_first": newest_first, "offset": offset, "items": items}))
    }

    fn tool_websocket_traffic(&self, args: &Value) -> Result<Value, String> {
        let idx = arg_usize(args, "index").ok_or("Missing 0-based flat frame index.")?;
        let mut cursor = 0usize;
        for (ei, entry) in self.project.entries.iter().enumerate() {
            for frame in &entry.frames {
                if cursor == idx {
                    return Ok(json!({
                        "index": idx,
                        "entry_id": ei + 1,
                        "url": entry.url.as_str(),
                        "direction": frame.direction,
                        "opcode": frame.opcode,
                        "data": frame.data,
                    }));
                }
                cursor += 1;
            }
        }
        Err("WebSocket frame index out of range.".into())
    }

    fn tool_resolve_intercept(
        &mut self,
        args: &Value,
        decision: Decision,
    ) -> Result<Value, String> {
        let _ = self.refresh_live_intercept();
        if self.traffic.intercept.held.is_empty() {
            return Err("Proxy Intercept queue is empty.".into());
        }
        let target_id = arg_u64(args, "id").unwrap_or_else(|| self.traffic.intercept.held[0].id);
        let edited_raw = if decision == Decision::Forward {
            arg_str(args, "edited_raw").map(|s| s.as_bytes().to_vec())
        } else {
            None
        };
        let resolved = self
            .settings
            .resolve_local_intercept_edited(target_id, decision, edited_raw);
        if resolved {
            self.traffic.intercept.held.retain(|h| h.id != target_id);
            let _ = self.refresh_live_intercept();
        }
        Ok(json!({
            "id": target_id,
            "resolved": resolved,
            "remaining": self.traffic.intercept.held.len(),
            "storage": "live_proxy_runtime",
        }))
    }

    fn tool_upsert_match_replace(&mut self, args: &Value) -> Result<Value, String> {
        let ws = arg_bool(args, "websocket", false);
        let item_type_raw = arg_str(args, "item_type").ok_or("Missing item_type.")?;
        let rule_type = match item_type_raw.to_ascii_lowercase().as_str() {
            "request header" | "request_header" => REQ_HEADER,
            "request body" | "request_body" => REQ_BODY,
            "request first line" | "request_first_line" => REQ_FIRST_LINE,
            "response header" | "response_header" => RESP_HEADER,
            "response body" | "response_body" => RESP_BODY,
            other => other,
        }
        .to_owned();
        let match_expr = arg_str(args, "match_pattern")
            .ok_or("Missing match_pattern.")?
            .to_owned();
        let replace = arg_str(args, "replace")
            .ok_or("Missing replace.")?
            .to_owned();
        let rule = MatchReplaceRule {
            enabled: arg_bool(args, "enabled", true),
            rule_type,
            name: String::new(),
            match_expr,
            replace,
            literal: !arg_bool(args, "regex", false),
            comment: arg_str(args, "comment").unwrap_or("").to_owned(),
        };
        let (idx, total_rules) = {
            let list = if ws {
                &mut self.project.match_rules.websocket
            } else {
                &mut self.project.match_rules.http
            };
            let idx = if let Some(i) = arg_usize(args, "index").filter(|&i| i < list.len()) {
                list[i] = rule;
                i
            } else {
                list.push(rule);
                list.len() - 1
            };
            (idx, list.len())
        };
        self.settings.sync_proxy_runtime(&self.project);
        self.mark_dirty();
        Ok(json!({
            "websocket": ws,
            "index": idx,
            "total_rules": total_rules,
            "storage": "project.match_rules + live_proxy_runtime",
        }))
    }

    fn tool_list_repeater_tabs(&mut self) -> Result<Value, String> {
        self.project.ensure_draft_numbers();
        let mut tabs = Vec::with_capacity(self.project.drafts.len());
        for (i, text) in self.project.drafts.iter().enumerate() {
            let info = self.project.draft_info.get(i);
            let tab_id = self.tab_id_at(i);
            let rt = self.drafts.runtime.http.get(&tab_id);
            let last_snap = rt.and_then(|r| r.history.last());
            tabs.push(json!({
                "index": i,
                "number": info.map_or(i + 1, |v| v.number),
                "name": info.map(|v| v.name.as_str()).unwrap_or(""),
                "group": info.and_then(|v| v.group.as_ref()).map(|g| &g.name),
                "send_mode": info.and_then(|v| v.group.as_ref()).map(|g| format!("{:?}", g.send_mode)),
                "target_origin": info.and_then(|v| v.target_origin.as_deref()),
                "http_mode": format!("{:?}", info.map(|v| v.http_mode).unwrap_or_default()),
                "request_first_line": text.lines().next().unwrap_or(""),
                "sending": rt.is_some_and(|r| r.sending),
                "last_status": rt.map(|r| r.status.as_str()).unwrap_or(""),
                "last_response_bytes": last_snap.map(|s| s.response.len()),
            }));
        }
        Ok(json!({"active": self.draft, "count": tabs.len(), "tabs": tabs}))
    }

    fn tool_get_repeater_tab(&mut self, args: &Value) -> Result<Value, String> {
        // The agent speaks in UI tab numbers (1-based); the drafts array is
        // 0-based, so tab 1 arrives as `index: 1` and reads drafts[0].
        let idx = arg_usize(args, "index")
            .ok_or("Missing index.")?
            .checked_sub(1)
            .ok_or("Repeater tab numbers start at 1; pass 1 for the first tab.")?;
        let redact = arg_bool(args, "redact_secrets", true);
        let raw = self
            .project
            .drafts
            .get(idx)
            .ok_or("Repeater tab number out of range.")?;
        let tab_id = self.tab_id_at(idx);
        let rt = self.drafts.runtime.http.get(&tab_id);
        let info = self.project.draft_info.get(idx);
        Ok(json!({
            "index": idx,
            "number": idx + 1,
            "target_origin": info.and_then(|i| i.target_origin.as_deref()),
            "group": info.and_then(|i| i.group.as_ref()).map(|g| &g.name),
            "request": redact_raw_http(raw.as_bytes(), redact, MAX_HTTP_BODY_PREVIEW),
            "last_response": rt.and_then(|r| r.history.last()).map(|s| redact_raw_http(s.response.as_bytes(), redact, MAX_HTTP_BODY_PREVIEW)),
        }))
    }

    fn tool_create_repeater_from_history(&mut self, args: &Value) -> Result<Value, String> {
        let id = arg_usize(args, "id").ok_or("Missing 1-based history id.")?;
        if id == 0 || id > self.project.entries.len() {
            return Err("History id out of range.".into());
        }
        let entry = &self.project.entries[id - 1];
        let req = entry.request.clone();
        let origin = format!(
            "{}://{}:{}",
            entry.url.scheme(),
            entry.url.host_str().unwrap_or_default(),
            entry.url.port_or_known_default().unwrap_or(80)
        );
        self.receive_http_draft(
            req,
            entry.http_encoding[0],
            Some(id - 1),
            Some(origin.clone()),
        );
        let idx = self.draft;
        Ok(json!({"index": idx, "target_origin": origin, "from_history_id": id}))
    }

    fn tool_create_repeater_tab(&mut self, args: &Value, http2: bool) -> Result<Value, String> {
        let content = arg_str(args, "content")
            .ok_or("Missing content.")?
            .to_owned();
        let host = arg_str(args, "targetHostname").ok_or("Missing targetHostname.")?;
        let port = arg_u64(args, "targetPort")
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(if http2 { 443 } else { 80 });
        let https = if http2 {
            true
        } else {
            arg_bool(args, "usesHttps", true)
        };
        let origin = HttpService::new(host.trim().to_owned(), port, https).url();
        self.receive_http_draft(content, PayloadEncoding::Utf8, None, Some(origin.clone()));
        let idx = self.draft;
        if let Some(info) = self.project.draft_info.get_mut(idx) {
            if let Some(name) = arg_str(args, "tabName") {
                info.name = name.to_owned();
            }
            if http2 {
                info.http_mode = HttpMode::Http2;
            }
        }
        self.mark_dirty();
        Ok(json!({"index": idx, "target_origin": origin, "http2": http2}))
    }

    fn tool_update_repeater_tab(&mut self, args: &Value) -> Result<Value, String> {
        let idx = arg_usize(args, "index").ok_or("Missing index.")?;
        if idx >= self.project.drafts.len() {
            return Err("Repeater tab index out of range.".into());
        }
        self.project.ensure_draft_numbers();
        if let Some(content) = arg_str(args, "content") {
            self.project.drafts[idx] = content.to_owned();
            if idx == self.draft {
                self.load_draft(idx);
            }
        }
        if let Some(info) = self.project.draft_info.get_mut(idx) {
            if let Some(origin) = arg_str(args, "target_origin") {
                info.target_origin = Some(origin.trim().to_owned());
            }
            if let Some(name) = arg_str(args, "tab_name") {
                info.name = name.to_owned();
            }
            if let Some(h2) = args.get("http2").and_then(Value::as_bool) {
                info.http_mode = if h2 { HttpMode::Http2 } else { HttpMode::Http1 };
            }
        }
        self.mark_dirty();
        Ok(json!({"updated": true, "index": idx}))
    }

    fn tool_delete_repeater_tab(&mut self, args: &Value) -> Result<Value, String> {
        let idx = arg_usize(args, "index").ok_or("Missing index.")?;
        if idx >= self.project.drafts.len() || self.project.drafts.len() <= 1 {
            return Err("Cannot close last or out-of-range Repeater tab.".into());
        }
        self.project.drafts.remove(idx);
        if idx < self.project.draft_info.len() {
            self.project.draft_info.remove(idx);
        }
        if idx < self.drafts.inactive.len() {
            self.drafts.inactive.remove(idx);
        }
        if self.draft >= self.project.drafts.len() {
            self.draft = self.project.drafts.len() - 1;
        }
        self.load_draft(self.draft);
        self.mark_dirty();
        Ok(json!({"deleted": idx, "remaining": self.project.drafts.len()}))
    }

    fn tool_list_repeater_groups(&self) -> Result<Value, String> {
        let mut groups: BTreeMap<String, (SendMode, bool, Vec<usize>)> = BTreeMap::new();
        for (i, info) in self.project.draft_info.iter().enumerate() {
            if let Some(g) = &info.group {
                let entry = groups
                    .entry(g.name.clone())
                    .or_insert_with(|| (g.send_mode, g.collapsed, Vec::new()));
                entry.2.push(i);
            }
        }
        let list: Vec<Value> = groups
            .into_iter()
            .map(|(name, (mode, collapsed, members))| {
                json!({
                    "name": name,
                    "send_mode": format!("{mode:?}"),
                    "collapsed": collapsed,
                    "members": members,
                })
            })
            .collect();
        Ok(json!({"count": list.len(), "groups": list}))
    }

    fn tool_create_repeater_group(&mut self, args: &Value) -> Result<Value, String> {
        let raw_ids = args
            .get("tab_ids")
            .and_then(Value::as_array)
            .ok_or("Missing tab_ids (array of 1-based Repeater tab numbers).")?;
        if raw_ids.is_empty() {
            return Err("tab_ids must contain at least one 1-based Repeater tab number.".into());
        }
        self.project.ensure_draft_numbers();
        let mut tab_ids = Vec::with_capacity(raw_ids.len());
        let mut indices = Vec::with_capacity(raw_ids.len());
        for v in raw_ids {
            let number = v
                .as_u64()
                .and_then(|u| usize::try_from(u).ok())
                .ok_or("Every tab_ids entry must be a positive integer.")?;
            let idx = self.resolve_repeater_tab_index(number)?;
            if self.project.draft_info.get(idx).is_some_and(|i| i.websocket) {
                return Err(format!(
                    "Tab #{number} is a WebSocket tab; Repeater groups only support HTTP tabs."
                ));
            }
            if !tab_ids.contains(&number) {
                tab_ids.push(number);
                indices.push(idx);
            }
        }
        let group_id = self
            .project
            .draft_info
            .iter()
            .filter_map(|info| info.group.as_ref())
            .map(|g| g.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let explicit_name = arg_str(args, "name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let name_in_use = |candidate: &str| {
            self.project.draft_info.iter().any(|info| {
                info.group
                    .as_ref()
                    .is_some_and(|g| g.name.eq_ignore_ascii_case(candidate))
            })
        };
        let name = if let Some(explicit) = explicit_name {
            if name_in_use(&explicit) {
                return Err(format!(
                    "A Repeater group named '{explicit}' already exists. Choose a distinct group name."
                ));
            }
            explicit
        } else {
            let mut n = group_id;
            while name_in_use(&format!("Group {n}")) {
                n = n.saturating_add(1);
            }
            format!("Group {n}")
        };
        let color = arg_usize(args, "color").unwrap_or(0).min(8);
        let group = kibo::core::DraftGroup {
            id: group_id,
            name: name.clone(),
            color,
            collapsed: false,
            send_mode: SendMode::Parallel,
        };
        for &idx in &indices {
            if let Some(info) = self.project.draft_info.get_mut(idx) {
                info.group = Some(group.clone());
            }
        }
        self.arrange_groups();
        let arranged_indices: Vec<usize> = tab_ids
            .iter()
            .filter_map(|&num| {
                self.project
                    .draft_info
                    .iter()
                    .position(|info| info.number == num)
            })
            .collect();
        self.go(crate::Tab::Repeater, 0);
        self.chat.dock = true;
        self.chat.previous = crate::Tab::Repeater;
        self.mark_dirty();
        Ok(json!({
            "group_id": group_id,
            "name": name,
            "tab_ids": tab_ids,
            "tab_indices": arranged_indices,
            "send_mode": "Parallel",
            "view": "repeater_with_chat_left",
            "chat_docked_left": true,
        }))
    }

    fn tool_send_group_single_packet_async(&mut self, call: &ToolCallRequest) -> ToolDispatch {
        let Some(group_id) = arg_usize(&call.arguments, "group_id") else {
            return err_result(call, "Missing 1-based group_id.").into_ready();
        };
        if group_id == 0 {
            return err_result(call, "Repeater group_id values start at 1.").into_ready();
        }
        let rounds = arg_usize(&call.arguments, "rounds")
            .unwrap_or(1)
            .clamp(1, 20);
        let redact_secrets = arg_bool(&call.arguments, "redact_secrets", true);
        self.project.ensure_draft_numbers();

        let mut group_name = None;
        let mut members = Vec::new();
        for (idx, info) in self.project.draft_info.iter().enumerate() {
            if let Some(g) = &info.group
                && g.id == group_id
            {
                if info.websocket {
                    return err_result(
                        call,
                        format!(
                            "Tab #{} in group #{group_id} is a WebSocket tab; single-packet send only supports HTTP tabs.",
                            info.number
                        ),
                    )
                    .into_ready();
                }
                if group_name.is_none() {
                    group_name = Some(g.name.clone());
                }
                members.push((idx, info.number));
            }
        }
        if members.is_empty() {
            return err_result(call, format!("Repeater group #{group_id} not found.")).into_ready();
        }

        let mut prepared_items = Vec::with_capacity(members.len());
        let mut id_by_index = std::collections::HashMap::with_capacity(members.len());
        let mut tab_ids = Vec::with_capacity(members.len());
        for (idx, num) in members {
            let Some(prep) = self.build_prepared_for_tab(idx) else {
                return err_result(
                    call,
                    format!("Tab #{num} in group #{group_id} has no valid target configured."),
                )
                .into_ready();
            };
            prepared_items.push((idx, prep));
            id_by_index.insert(idx, num);
            tab_ids.push(num);
        }

        self.go(crate::Tab::Repeater, 0);
        self.chat.dock = true;
        self.chat.previous = crate::Tab::Repeater;
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-send-group-single-packet",
                    move || {
                    let mut val =
                        run_batch_blocking(prepared_items, SendMode::Parallel, rounds, redact_secrets)?;
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("group_id".into(), json!(group_id));
                        obj.insert("group_name".into(), json!(group_name));
                        obj.insert("tab_ids".into(), json!(tab_ids));
                        obj.insert("mode".into(), json!("single_packet"));
                        if let Some(results) = obj.get_mut("results").and_then(Value::as_array_mut) {
                            for round_val in results {
                                if let Some(outcomes) =
                                    round_val.get_mut("outcomes").and_then(Value::as_array_mut)
                                {
                                    for item in outcomes {
                                        if let Some(ti) = item
                                            .get("tab_index")
                                            .and_then(Value::as_u64)
                                            .and_then(|u| usize::try_from(u).ok())
                                            && let Some(&tab_num) = id_by_index.get(&ti)
                                            && let Some(item_obj) = item.as_object_mut()
                                        {
                                            item_obj.insert("id".into(), json!(tab_num));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(AsyncToolPayload::Json(val))
                })
                .await
                .unwrap_or_else(|e| Err(format!("Single-packet group send worker failed: {e}")));
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    fn tool_update_repeater_group(&mut self, args: &Value) -> Result<Value, String> {
        let name = arg_str(args, "name").ok_or("Missing name.")?;
        let new_name = arg_str(args, "new_name").map(str::to_owned);
        let mode = arg_str(args, "send_mode").map(parse_send_mode);
        let collapsed = args.get("collapsed").and_then(Value::as_bool);
        let mut updated = 0usize;
        for info in &mut self.project.draft_info {
            if let Some(g) = &mut info.group
                && g.name == name
            {
                if let Some(ref nn) = new_name {
                    g.name = nn.clone();
                }
                if let Some(m) = mode {
                    g.send_mode = m;
                }
                if let Some(c) = collapsed {
                    g.collapsed = c;
                }
                updated += 1;
            }
        }
        if updated == 0 {
            return Err(format!("No Repeater group named '{name}'."));
        }
        self.mark_dirty();
        Ok(json!({"updated_tabs": updated}))
    }

    // =========================================================================
    // Intruder Sandbox
    // =========================================================================

    fn resolve_intruder_tab_index(&self, number: usize) -> Result<usize, String> {
        if number == 0 {
            return Err("Intruder tab ids start at 1.".to_owned());
        }
        self.tools
            .workspace
            .sheets
            .iter()
            .position(|s| s.number == number)
            .ok_or_else(|| format!("Intruder tab #{number} not found."))
    }

    fn tool_set_http_to_intruder(&mut self, args: &Value) -> Result<Value, String> {
        let auto_mark = arg_bool(args, "auto_mark", true);
        let append_mode = arg_bool(args, "append_mode", false);
        let (service, request_text, from_history_id) =
            if let Some(hid) = arg_usize(args, "history_id") {
                if hid == 0 || hid > self.project.entries.len() {
                    return Err(format!(
                        "History id {hid} out of range (1..={}).",
                        self.project.entries.len()
                    ));
                }
                let entry = &self.project.entries[hid - 1];
                let host = entry.url.host_str().unwrap_or_default().to_owned();
                let https = entry.url.scheme().eq_ignore_ascii_case("https");
                let port = entry
                    .url
                    .port_or_known_default()
                    .unwrap_or(if https { 443 } else { 80 });
                (
                    HttpService::new(host, port, https),
                    entry.request.clone(),
                    Some(hid),
                )
            } else {
                let content = arg_str(args, "content")
                    .ok_or("Provide either history_id or content + targetHostname.")?;
                let host = arg_str(args, "targetHostname")
                    .ok_or("Missing targetHostname when history_id is omitted.")?;
                let port = arg_u64(args, "targetPort")
                    .and_then(|p| u16::try_from(p).ok())
                    .unwrap_or(443);
                let https = arg_bool(args, "usesHttps", true);
                (
                    HttpService::new(host.trim().to_owned(), port, https),
                    content.to_owned(),
                    None,
                )
            };

        if auto_mark {
            self.tools
                .workspace
                .open_request(&service, &request_text, append_mode);
        } else {
            self.tools
                .workspace
                .open_request(&service, "", false);
            let idx = self.tools.workspace.active;
            self.tools.workspace.sheets[idx]
                .tab
                .positions
                .set_marked_text(request_text);
            self.tools.workspace.sheets[idx].tab.sync_positions();
            self.tools.workspace.load_editor();
        }
        let idx = self.tools.workspace.active;
        if let Some(name) = arg_str(args, "tabName") {
            self.tools.workspace.sheets[idx].tab.title = name.to_owned();
        }
        self.go(crate::Tab::Intruder, 0);
        self.chat.dock = true;
        self.chat.previous = crate::Tab::Intruder;
        self.mark_dirty();
        let sheet = &self.tools.workspace.sheets[idx];
        Ok(json!({
            "id": sheet.number,
            "index": idx,
            "title": sheet.tab.title,
            "from_history_id": from_history_id,
            "target_url": sheet.tab.target.url,
            "positions": sheet.tab.positions.position_count(),
            "view": "intruder_with_chat_left",
            "chat_docked_left": true,
        }))
    }

    fn tool_list_intruder_tabs(&self) -> Result<Value, String> {
        let active_index = self.tools.workspace.active;
        let active_id = self
            .tools
            .workspace
            .sheets
            .get(active_index)
            .map(|s| s.number);
        let tabs: Vec<Value> = self
            .tools
            .workspace
            .sheets
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let (_, _, est, capped, _) = intruder_estimate_summary(&s.tab);
                json!({
                    "id": s.number,
                    "index": i,
                    "title": s.tab.title,
                    "target_url": s.tab.target.url,
                    "attack_type": intruder_attack_type_label(s.tab.positions.attack_type),
                    "positions": s.tab.positions.position_count(),
                    "estimated_requests": est,
                    "capped": capped,
                    "resource_pool": if s.tab.pool.use_existing { &s.tab.pool.existing } else { &s.tab.pool.new_pool.name },
                })
            })
            .collect();
        Ok(json!({
            "active_id": active_id,
            "active_index": active_index,
            "tabs": tabs,
        }))
    }

    fn tool_configure_intruder(&mut self, args: &Value) -> Result<Value, String> {
        let id = arg_usize(args, "id").ok_or("Missing 1-based Intruder tab id.")?;
        let idx = self.resolve_intruder_tab_index(id)?;
        let sheet = self
            .tools
            .workspace
            .sheets
            .get_mut(idx)
            .ok_or_else(|| format!("Intruder tab #{id} not found."))?;

        if let Some(url) = arg_str(args, "target_url") {
            sheet.tab.target.url = url.trim().to_owned();
        }
        if let Some(req) = arg_str(args, "marked_request") {
            if arg_bool(args, "auto_mark", false) {
                sheet.tab.positions.set_request(req.as_bytes(), false);
            } else {
                sheet.tab.positions.set_marked_text(req.to_owned());
            }
        }
        if let Some(kind) = arg_str(args, "attack_type") {
            sheet.tab.positions.attack_type = match kind {
                "sniper" => AttackType::Sniper,
                "battering_ram" => AttackType::BatteringRam,
                "pitchfork" => AttackType::Pitchfork,
                "cluster_bomb" => AttackType::ClusterBomb,
                other => return Err(format!("Unsupported attack_type: {other}")),
            };
        }
        // Sync position count and payload set vector size BEFORE loading payload sets.
        sheet.tab.sync_positions();

        let mut warnings = Vec::new();
        let positions = sheet.tab.positions.position_count();
        let attack_type = sheet.tab.positions.attack_type;

        if let Some(sets) = args.get("payload_sets").and_then(Value::as_array) {
            validate_intruder_set_count(attack_type, positions, sets.len())?;
            for (si, set_val) in sets.iter().enumerate() {
                if si >= sheet.tab.payloads.sets.len() {
                    break;
                }
                apply_intruder_payload_set(&mut sheet.tab.payloads.sets[si], set_val, &mut warnings)?;
            }
        } else if let Some(sets) = args.get("payloads").and_then(Value::as_array) {
            validate_intruder_set_count(attack_type, positions, sets.len())?;
            for (si, set_val) in sets.iter().enumerate() {
                if si >= sheet.tab.payloads.sets.len() {
                    break;
                }
                let arr = set_val
                    .as_array()
                    .ok_or_else(|| format!("payloads[{si}] must be an array of strings."))?;
                let items: Vec<String> = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                sheet.tab.payloads.sets[si].selected = 0;
                sheet.tab.payloads.sets[si].simple.items = items;
            }
        }

        if let Some(opts) = args.get("options").and_then(Value::as_object) {
            apply_intruder_options(&mut sheet.tab, opts)?;
        }
        if let Some(grep) = args.get("grep").and_then(Value::as_object) {
            apply_intruder_grep(&mut sheet.tab, grep);
        }

        sheet.tab.sync_positions();
        let (set_counts, baseline_included, est, capped, mut est_warnings) =
            intruder_estimate_summary(&sheet.tab);
        warnings.append(&mut est_warnings);
        if !baseline_included {
            warnings.push(
                "baseline_request is disabled; enable options.baseline_request=true to guard against SPA/soft-404 false positives."
                    .to_owned(),
            );
        }

        let summary = json!({
            "id": sheet.number,
            "index": idx,
            "target_url": sheet.tab.target.url,
            "attack_type": intruder_attack_type_label(sheet.tab.positions.attack_type),
            "positions": positions,
            "set_counts": set_counts,
            "baseline_request": baseline_included,
            "estimated_requests": est,
            "capped": capped,
            "warnings": warnings,
            "sandbox_max_threads": sandbox::max_worker_threads(),
        });
        if idx == self.tools.workspace.active {
            self.tools.workspace.load_editor();
        }
        self.mark_dirty();
        Ok(summary)
    }

    fn tool_start_intruder(&mut self, session_idx: usize, call: &ToolCallRequest) -> ToolDispatch {
        let Some(id) = arg_usize(&call.arguments, "id") else {
            return err_result(call, "Missing 1-based Intruder tab id.").into_ready();
        };
        let idx = match self.resolve_intruder_tab_index(id) {
            Ok(i) => i,
            Err(err) => return err_result(call, err).into_ready(),
        };
        let wait_until_done = arg_bool(&call.arguments, "wait_until_done", false);
        let timeout_secs = arg_u64(&call.arguments, "wait_timeout_secs")
            .unwrap_or(120)
            .clamp(5, 600);
        let max_requests = arg_u64(&call.arguments, "max_requests");
        let Some(sheet) = self.tools.workspace.sheets.get(idx) else {
            return err_result(call, format!("Intruder tab #{id} not found.")).into_ready();
        };
        let tab = sheet.tab.clone();
        if tab.target.service().host().trim().is_empty() {
            return err_result(call, "No target host is set on the Intruder tab.").into_ready();
        }
        let (_, _, est, _, _) = intruder_estimate_summary(&tab);
        const DEFAULT_AUTO_INTRUDER_MAX_REQUESTS: u64 = 2000;
        let effective_cap = max_requests.or_else(|| {
            let sess = self.chat.sessions.get(session_idx)?;
            let is_auto = sess.autonomy_policy != kibo::agents::runtime::AutonomyPolicy::Manual
                || sess.phase_guard.phase
                    == kibo::agents::orchestrator::OrchestratorPhase::DiscoveryExpansion;
            is_auto.then_some(DEFAULT_AUTO_INTRUDER_MAX_REQUESTS)
        });
        if let Some(cap) = effective_cap
            && est > cap
        {
            return err_result(
                call,
                format!(
                    "Aborting launch: estimated_requests ({est}) exceeds max_requests ({cap}). Narrow payload sets or pass an explicit approved max_requests cap."
                ),
            )
            .into_ready();
        }
        let before = self.attack_runs.windows.len();
        let ui_task = self.launch_attack(tab);
        if self.attack_runs.windows.len() <= before {
            return err_result(call, self.status.clone()).into_ready();
        }
        self.go(crate::Tab::Intruder, 0);
        self.chat.dock = true;
        self.chat.previous = crate::Tab::Intruder;
        let newest = self.attack_runs.windows.values().max_by_key(|w| w.number);
        let attack_number = newest.map(|w| w.number);
        if wait_until_done && let Some(num) = attack_number {
            let wait = EngineWait {
                session_idx,
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                kind: EngineWaitKind::Intruder(num),
                deadline: std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs),
            };
            return ToolDispatch::AwaitEngine {
                wait,
                ui_task: Some(ui_task.map(|_| M::Ignore)),
            };
        }
        let val = match newest {
            Some(w) => json!({
                "started": true,
                "id": id,
                "attack_number": w.number,
                "title": w.title,
                "sandbox_pid": w.run.as_ref().and_then(|r| r.sandbox_pid()),
                "total_requests": w.total(),
                "status": w.status,
                "sandbox_max_threads": sandbox::max_worker_threads(),
                "view": "intruder_with_chat_left",
                "chat_docked_left": true,
            }),
            None => json!({"started": true, "id": id}),
        };
        let outcome = AsyncToolOutcome {
            call_id: call.id.clone(),
            tool_name: call.name.clone(),
            result: Ok(AsyncToolPayload::Json(val)),
        };
        ToolDispatch::Pending {
            task: Task::done(M::Chat(super::Action::ToolDone(outcome))),
            ui_task: Some(ui_task.map(|_| M::Ignore)),
        }
    }

    fn tool_list_intruder_attacks(&self) -> Result<Value, String> {
        let mut runs: Vec<Value> = self
            .attack_runs
            .windows
            .values()
            .chain(&self.attack_runs.retained)
            .map(|w| {
                json!({
                    "attack_number": w.number,
                    "title": w.title,
                    "paused": w.paused,
                    "finished": w.finished,
                    "completed": w.completed(),
                    "total": w.total(),
                    "rows": w.rows.len(),
                    "sandbox_pid": w.run.as_ref().and_then(|r| r.sandbox_pid()),
                    "status": w.status,
                })
            })
            .collect();
        runs.sort_by_key(|v| v["attack_number"].as_u64().unwrap_or(0));
        Ok(json!({
            "count": runs.len(),
            "storage": "intruder_sandbox_runtime",
            "attacks": runs,
        }))
    }

    fn tool_control_intruder(&mut self, args: &Value) -> Result<Value, String> {
        let num = arg_u64(args, "attack_number").ok_or("Missing attack_number.")? as usize;
        let action = arg_str(args, "action").ok_or("Missing action.")?;
        let win_id = self
            .attack_runs
            .windows
            .iter()
            .find_map(|(id, w)| (w.number == num).then_some(*id))
            .ok_or("Running Intruder attack not found.")?;
        match action {
            "pause" => {
                if let Some(w) = self.attack_runs.windows.get_mut(&win_id)
                    && let Some(run) = &w.run
                {
                    w.paused = true;
                    run.set_paused(true);
                }
            }
            "resume" => {
                if let Some(w) = self.attack_runs.windows.get_mut(&win_id)
                    && let Some(run) = &w.run
                {
                    w.paused = false;
                    run.set_paused(false);
                }
            }
            "stop" => {
                if let Some(w) = self.attack_runs.windows.get_mut(&win_id)
                    && let Some(run) = &w.run
                {
                    run.stop();
                }
                let _ = self.resolve_close(win_id, CloseChoice::Background);
            }
            _ => return Err("Unsupported control_intruder action.".into()),
        }
        let _ = self.pump_attacks();
        Ok(json!({
            "attack_number": num,
            "action": action,
            "storage": "intruder_sandbox_runtime",
        }))
    }

    fn tool_get_intruder_results(&self, args: &Value) -> Result<Value, String> {
        let num = arg_u64(args, "attack_number").ok_or("Missing attack_number.")? as usize;
        let offset = arg_usize(args, "offset").unwrap_or(0);
        let limit = arg_usize(args, "limit").unwrap_or(25).clamp(1, 100);
        let status_filter = args
            .get("status_filter")
            .and_then(Value::as_i64)
            .map(|s| s as i32);
        let exclude_status = args
            .get("exclude_status")
            .and_then(Value::as_i64)
            .map(|s| s as i32);
        let only_anomalies = arg_bool(args, "only_anomalies", false);
        let min_length = args.get("min_length").and_then(Value::as_i64);
        let max_length = args.get("max_length").and_then(Value::as_i64);
        let min_time_ms = args.get("min_time_ms").and_then(Value::as_i64);
        let has_error = args.get("has_error").and_then(Value::as_bool);
        let grep_matched = args.get("grep_matched").and_then(Value::as_bool);
        let payload_contains = arg_str(args, "payload_contains")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
        let sort_by = arg_str(args, "sort_by").unwrap_or("request");
        let sort_asc = arg_bool(args, "sort_asc", true);

        let w = self
            .attack_runs
            .windows
            .values()
            .chain(&self.attack_runs.retained)
            .find(|w| w.number == num)
            .ok_or("Intruder attack not found.")?;

        let mut status_counts: BTreeMap<i32, usize> = BTreeMap::new();
        for row in &w.rows {
            *status_counts.entry(row.status).or_insert(0) += 1;
        }
        let baseline_row = w.rows.iter().find(|r| r.number == 0);
        let baseline_json = baseline_row.map(|b| {
            json!({
                "request": b.number,
                "status": b.status,
                "length": b.length,
                "first_byte_ms": b.first_byte,
                "total_time_ms": b.millis,
            })
        });

        let mut filtered: Vec<&kibo::intruder::attack_file::SavedResult> = w
            .rows
            .iter()
            .filter(|r| {
                if let Some(code) = status_filter
                    && r.status != code
                {
                    return false;
                }
                if let Some(code) = exclude_status
                    && r.status == code
                {
                    return false;
                }
                if let Some(min_l) = min_length
                    && r.length < min_l
                {
                    return false;
                }
                if let Some(max_l) = max_length
                    && r.length > max_l
                {
                    return false;
                }
                if let Some(min_t) = min_time_ms
                    && r.millis < min_t
                {
                    return false;
                }
                if let Some(want_err) = has_error
                    && (!r.error.is_empty()) != want_err
                {
                    return false;
                }
                let any_grep = intruder_row_has_grep_match(r);
                if let Some(want_grep) = grep_matched
                    && any_grep != want_grep
                {
                    return false;
                }
                if let Some(needle) = &payload_contains
                    && !r
                        .payload
                        .as_deref()
                        .unwrap_or_default()
                        .to_lowercase()
                        .contains(needle)
                {
                    return false;
                }
                if only_anomalies {
                    if let Some(base) = baseline_row {
                        if r.number == 0 {
                            return false;
                        }
                        if r.status == base.status
                            && r.length == base.length
                            && r.error.is_empty()
                            && !any_grep
                        {
                            return false;
                        }
                    } else if r.error.is_empty() && !any_grep {
                        return false;
                    }
                }
                true
            })
            .collect();

        let base_len = baseline_row.map_or(0, |b| b.length);
        let base_time = baseline_row.map_or(0, |b| b.millis);
        filtered.sort_by(|a, b| {
            let ord = match sort_by {
                "status" => a.status.cmp(&b.status),
                "length" => a.length.cmp(&b.length),
                "delta_length" => (a.length - base_len)
                    .abs()
                    .cmp(&(b.length - base_len).abs()),
                "first_byte_ms" => a.first_byte.cmp(&b.first_byte),
                "total_time_ms" => a.millis.cmp(&b.millis),
                _ => a.number.cmp(&b.number),
            }
            .then_with(|| a.number.cmp(&b.number));
            if sort_asc { ord } else { ord.reverse() }
        });

        let matched_rows = filtered.len();
        let rows: Vec<Value> = filtered
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|r| {
                let extra = intruder_extra_map(&w.extra_names, &r.extra);
                json!({
                    "request": r.number,
                    "payload": r.payload,
                    "status": r.status,
                    "length": r.length,
                    "delta_length": baseline_row.map(|_| r.length - base_len),
                    "status_changed": baseline_row.map(|base| r.status != base.status),
                    "first_byte_ms": r.first_byte,
                    "total_time_ms": r.millis,
                    "delta_time_ms": baseline_row.map(|_| r.millis - base_time),
                    "error": r.error,
                    "comment": r.comment,
                    "extra": extra,
                })
            })
            .collect();
        let has_more = offset.saturating_add(rows.len()) < matched_rows;
        Ok(json!({
            "attack_number": num,
            "completed": w.completed(),
            "total_expected": w.total(),
            "finished": w.finished,
            "status_counts": status_counts,
            "extra_names": w.extra_names,
            "baseline": baseline_json,
            "matched_rows": matched_rows,
            "offset": offset,
            "limit": limit,
            "has_more": has_more,
            "rows": rows,
        }))
    }

    fn tool_get_intruder_result_detail(&self, args: &Value) -> Result<Value, String> {
        let num = arg_u64(args, "attack_number").ok_or("Missing attack_number.")? as usize;
        let req_num = arg_u64(args, "request")
            .ok_or("Missing request number (0=baseline, 1..=N=payload).")?
            as i32;
        let redact_secrets = arg_bool(args, "redact_secrets", true);
        let max_bytes = arg_usize(args, "max_bytes")
            .unwrap_or(MAX_HTTP_BODY_PREVIEW)
            .clamp(256, 65536);

        let w = self
            .attack_runs
            .windows
            .values()
            .chain(&self.attack_runs.retained)
            .find(|w| w.number == num)
            .ok_or("Intruder attack not found.")?;
        let r = w
            .rows
            .iter()
            .find(|r| r.number == req_num)
            .ok_or_else(|| format!("Request #{req_num} not found in Intruder attack #{num}."))?;

        let req_json = r
            .request
            .as_ref()
            .map(|m| redact_raw_http(m.raw(), redact_secrets, max_bytes));
        let resp_json = r
            .response
            .as_ref()
            .map(|m| redact_raw_http(m.raw(), redact_secrets, max_bytes));
        let truncated = req_json
            .as_ref()
            .is_some_and(|v| v["truncated"].as_bool() == Some(true))
            || resp_json
                .as_ref()
                .is_some_and(|v| v["truncated"].as_bool() == Some(true));

        Ok(json!({
            "attack_number": num,
            "request": r.number,
            "payload": r.payload,
            "status": r.status,
            "length": r.length,
            "first_byte_ms": r.first_byte,
            "total_time_ms": r.millis,
            "error": r.error,
            "comment": r.comment,
            "extra": intruder_extra_map(&w.extra_names, &r.extra),
            "request_stored": req_json.is_some(),
            "response_stored": resp_json.is_some(),
            "request_raw": req_json,
            "response_raw": resp_json,
            "truncated": truncated,
        }))
    }

    // =========================================================================
    // Scanner, Tasks, Policies, Issues
    // =========================================================================

    fn tool_list_scan_tasks(&self) -> Result<Value, String> {
        let tasks: Vec<Value> = self
            .tasks
            .iter()
            .map(|t| {
                json!({
                    "id": t.id,
                    "title": t.title,
                    "kind": format!("{:?}", t.kind),
                    "scope": t.scope,
                    "pool": t.effective_pool_name(),
                    "paused": t.paused,
                    "finished": t.finished,
                    "requests": t.requests,
                    "locations": t.locations,
                    "issues_found": t.issues_found,
                    "progress_percent": t.progress_percent,
                    "recent_logs": t.logs.iter().rev().take(10).map(|ev| &ev.line).collect::<Vec<_>>(),
                })
            })
            .collect();
        Ok(json!({
            "auto_scan_running": self.auto_scan.is_running(),
            "storage": "live_task_engine",
            "tasks": tasks,
        }))
    }

    fn tool_get_scan_progress(&self, args: &Value) -> Result<Value, String> {
        let task_id = arg_u64(args, "task_id").ok_or("Missing task_id.")?;
        let task = self
            .tasks
            .iter()
            .find(|t| t.id == task_id)
            .ok_or("Scan task not found.")?;
        Ok(json!({
            "id": task.id,
            "title": task.title,
            "paused": task.paused,
            "finished": task.finished,
            "requests": task.requests,
            "locations": task.locations,
            "issues_found": task.issues_found,
            "progress_percent": task.progress_percent,
            "detail": task.detail,
            "error": task.error,
            "progress": self.auto_scan.task_id.filter(|&id| id == task_id).and(self.auto_scan.progress.as_ref()).map(|p| json!({
                "phase": format!("{:?}", p.phase),
                "percent": p.percent,
                "urls_found": p.urls_found,
                "issues_found": p.issues_found,
                "message": p.message,
            })),
        }))
    }

    fn tool_start_scan_dispatch(
        &mut self,
        session_idx: usize,
        call: &ToolCallRequest,
    ) -> ToolDispatch {
        let wait_until_done = arg_bool(&call.arguments, "wait_until_done", false);
        let timeout_secs = arg_u64(&call.arguments, "wait_timeout_secs")
            .unwrap_or(120)
            .clamp(5, 600);
        match self.tool_start_scan(&call.arguments) {
            Ok(val) => {
                if wait_until_done && let Some(task_id) = val.get("task_id").and_then(Value::as_u64)
                {
                    return ToolDispatch::AwaitEngine {
                        wait: EngineWait {
                            session_idx,
                            call_id: call.id.clone(),
                            tool_name: call.name.clone(),
                            kind: EngineWaitKind::Scan(task_id),
                            deadline: std::time::Instant::now()
                                + std::time::Duration::from_secs(timeout_secs),
                        },
                        ui_task: None,
                    };
                }
                ToolDispatch::Ready {
                    item: ok_result(call, val),
                    ui_task: None,
                }
            }
            Err(err) => err_result(call, err).into_ready(),
        }
    }

    fn tool_await_engine_task(
        &mut self,
        session_idx: usize,
        call: &ToolCallRequest,
    ) -> ToolDispatch {
        let Some(kind_str) = arg_str(&call.arguments, "kind") else {
            return err_result(call, "Missing 'kind' ('scan' or 'intruder').").into_ready();
        };
        let Some(id) = arg_u64(&call.arguments, "id") else {
            return err_result(call, "Missing numeric 'id'.").into_ready();
        };
        let timeout_secs = arg_u64(&call.arguments, "timeout_secs")
            .unwrap_or(120)
            .clamp(5, 600);
        let kind = match kind_str {
            "scan" => {
                if let Some(summary) = self.build_scan_completion_summary(id, false) {
                    return ToolDispatch::Ready {
                        item: ok_result(call, summary),
                        ui_task: None,
                    };
                }
                if !self.tasks.iter().any(|t| t.id == id) {
                    return err_result(call, format!("Scan task {id} not found.")).into_ready();
                }
                EngineWaitKind::Scan(id)
            }
            "intruder" => {
                let num = id as usize;
                if let Some(summary) = self.build_intruder_completion_summary(num, false) {
                    return ToolDispatch::Ready {
                        item: ok_result(call, summary),
                        ui_task: None,
                    };
                }
                let exists = self
                    .attack_runs
                    .windows
                    .values()
                    .chain(&self.attack_runs.retained)
                    .any(|w| w.number == num);
                if !exists {
                    return err_result(call, format!("Intruder attack {num} not found."))
                        .into_ready();
                }
                EngineWaitKind::Intruder(num)
            }
            other => {
                return err_result(call, format!("Unsupported engine task kind '{other}'."))
                    .into_ready();
            }
        };
        ToolDispatch::AwaitEngine {
            wait: EngineWait {
                session_idx,
                call_id: call.id.clone(),
                tool_name: call.name.clone(),
                kind,
                deadline: std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs),
            },
            ui_task: None,
        }
    }

    fn build_scan_completion_summary(&self, task_id: u64, timed_out: bool) -> Option<Value> {
        let task = self.tasks.iter().find(|t| t.id == task_id)?;
        let active_this = self.auto_scan.task_id == Some(task_id) && self.auto_scan.is_running();
        if !timed_out && (!task.finished || active_this) {
            return None;
        }
        let tag = format!("Scan {task_id}");
        let mut issues: Vec<Value> = self
            .project
            .issues
            .iter()
            .enumerate()
            .filter(|(_, iss)| iss.is_found_by(&tag))
            .take(25)
            .map(|(idx, iss)| {
                json!({
                    "index": idx,
                    "title": iss.title,
                    "severity": iss.severity,
                    "confidence": iss.confidence,
                    "host": iss.host,
                    "path": iss.path,
                })
            })
            .collect();
        if issues.is_empty() {
            issues = self
                .project
                .issues
                .iter()
                .enumerate()
                .rev()
                .take(15)
                .map(|(idx, iss)| {
                    json!({
                        "index": idx,
                        "title": iss.title,
                        "severity": iss.severity,
                        "confidence": iss.confidence,
                        "host": iss.host,
                        "path": iss.path,
                    })
                })
                .collect();
        }
        Some(json!({
            "kind": "scan",
            "task_id": task.id,
            "title": task.title,
            "finished": task.finished,
            "timed_out": timed_out && !task.finished,
            "phase": if task.finished { "Finished" } else { "InProgress" },
            "requests": task.requests,
            "locations": task.locations,
            "issues_found": task.issues_found,
            "progress_percent": task.progress_percent,
            "detail": task.detail,
            "error": task.error,
            "issues_sample": issues,
        }))
    }

    fn build_intruder_completion_summary(
        &self,
        attack_number: usize,
        timed_out: bool,
    ) -> Option<Value> {
        let w = self
            .attack_runs
            .windows
            .values()
            .chain(&self.attack_runs.retained)
            .find(|w| w.number == attack_number)?;
        if !timed_out && !w.finished {
            return None;
        }
        let mut status_counts: BTreeMap<i32, usize> = BTreeMap::new();
        for row in &w.rows {
            *status_counts.entry(row.status).or_insert(0) += 1;
        }
        let baseline = w.rows.iter().find(|r| r.number == 0).map(|b| {
            json!({
                "request": b.number,
                "status": b.status,
                "length": b.length,
                "first_byte_ms": b.first_byte,
                "total_time_ms": b.millis,
            })
        });
        let sample_rows: Vec<Value> = w
            .rows
            .iter()
            .take(20)
            .map(|r| {
                json!({
                    "request": r.number,
                    "payload": r.payload,
                    "status": r.status,
                    "length": r.length,
                    "total_time_ms": r.millis,
                    "error": r.error,
                    "extra": intruder_extra_map(&w.extra_names, &r.extra),
                })
            })
            .collect();
        Some(json!({
            "kind": "intruder",
            "attack_number": w.number,
            "title": w.title,
            "finished": w.finished,
            "timed_out": timed_out && !w.finished,
            "completed": w.completed(),
            "total_expected": w.total(),
            "rows_captured": w.rows.len(),
            "extra_names": w.extra_names,
            "baseline": baseline,
            "status_counts": status_counts,
            "sample_rows": sample_rows,
            "status": w.status,
        }))
    }

    /// Checks active awaitable scan/Intruder tool waits and emits `ToolDone` as soon as an engine
    /// finishes or hits its configured deadline.
    pub(crate) fn poll_engine_waits(&mut self) -> Task<M> {
        if self.chat.engine_waits.is_empty() {
            return Task::none();
        }
        let now = std::time::Instant::now();
        let mut remaining = Vec::with_capacity(self.chat.engine_waits.len());
        let mut ready_outcomes = Vec::new();

        for wait in std::mem::take(&mut self.chat.engine_waits) {
            let timed_out = now >= wait.deadline;
            let resolved = match wait.kind {
                EngineWaitKind::Scan(task_id) => {
                    self.build_scan_completion_summary(task_id, timed_out)
                }
                EngineWaitKind::Intruder(num) => {
                    self.build_intruder_completion_summary(num, timed_out)
                }
            };
            if let Some(val) = resolved {
                ready_outcomes.push(AsyncToolOutcome {
                    call_id: wait.call_id,
                    tool_name: wait.tool_name,
                    result: Ok(AsyncToolPayload::Json(val)),
                });
            } else if timed_out {
                ready_outcomes.push(AsyncToolOutcome {
                    call_id: wait.call_id,
                    tool_name: wait.tool_name,
                    result: Err("Engine wait timed out before task became available.".into()),
                });
            } else {
                remaining.push(wait);
            }
        }
        self.chat.engine_waits = remaining;

        if ready_outcomes.is_empty() {
            return Task::none();
        }
        let mut tasks = Vec::with_capacity(ready_outcomes.len());
        for outcome in ready_outcomes {
            tasks.push(self.chat_event(super::Action::ToolDone(outcome)));
        }
        Task::batch(tasks)
    }

    fn tool_start_scan(&mut self, args: &Value) -> Result<Value, String> {
        if self.auto_scan.handle.is_some() {
            return Err("An automated scan is already running.".into());
        }
        let urls: Vec<String> = args
            .get("urls")
            .and_then(Value::as_array)
            .ok_or("Missing urls array.")?
            .iter()
            .filter_map(|v| v.as_str().map(str::trim))
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if urls.is_empty() {
            return Err("Provide at least one start URL.".into());
        }
        let mode = match arg_str(args, "mode").unwrap_or("crawl_and_audit") {
            "crawl_only" => ScanMode::CrawlOnly,
            "active_audit_only" => ScanMode::ActiveAuditOnly,
            _ => ScanMode::CrawlAndAudit,
        };
        self.auto_scan.seed_url = urls[0].clone();
        self.auto_scan.mode = mode;
        if let Some(pool) = arg_str(args, "resource_pool") {
            self.scan_wizard.draft.resource_pool_name = pool.to_owned();
        }
        self.start_auto_scan_with_config(None);
        if let Some(ref err) = self.auto_scan.error {
            return Err(err.clone());
        }
        Ok(json!({
            "started": true,
            "task_id": self.auto_scan.task_id,
            "seed_url": self.auto_scan.seed_url,
            "mode": mode.label(),
        }))
    }

    fn tool_set_engine_state(&mut self, args: &Value) -> Result<Value, String> {
        let running = arg_bool(args, "running", true);
        self.sync_all_tasks_paused(!running);
        Ok(json!({
            "running": running,
            "paused": self.paused,
            "storage": "live_task_engine",
        }))
    }

    fn tool_get_scanner_policies(&self, args: &Value) -> Result<Value, String> {
        let tab = match arg_str(args, "tab").unwrap_or("active") {
            "passive" => PolicyTab::Passive,
            _ => PolicyTab::Active,
        };
        let filter = arg_str(args, "filter").map(str::to_ascii_lowercase);
        let matches = |name: &str| {
            filter
                .as_deref()
                .is_none_or(|f| name.to_ascii_lowercase().contains(f))
        };
        let (tab_label, summary, rules) = match tab {
            PolicyTab::Passive => {
                let rules: Vec<Value> = self
                    .settings
                    .scanner
                    .passive
                    .rules()
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| matches(&r.name))
                    .take(100)
                    .map(|(i, r)| {
                        json!({
                            "index": i,
                            "name": r.name,
                            "enabled": r.enabled,
                            "threshold": r.threshold,
                            "quality": r.quality,
                        })
                    })
                    .collect();
                ("passive", self.settings.scanner.passive.summary(), rules)
            }
            PolicyTab::Active => {
                let rules: Vec<Value> = self
                    .settings
                    .scanner
                    .active
                    .rules()
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| matches(&r.name))
                    .take(100)
                    .map(|(i, r)| {
                        json!({
                            "index": i,
                            "name": r.name,
                            "enabled": r.enabled,
                            "threshold": r.threshold,
                            "strength": r.strength,
                        })
                    })
                    .collect();
                ("active", self.settings.scanner.active.summary(), rules)
            }
        };
        Ok(json!({
            "tab": tab_label,
            "summary": summary,
            "rules": rules,
        }))
    }

    fn tool_set_scanner_policy(&mut self, args: &Value) -> Result<Value, String> {
        let tab = match arg_str(args, "tab").ok_or("Missing tab.")? {
            "passive" => PolicyTab::Passive,
            "active" => PolicyTab::Active,
            _ => return Err("Invalid policy tab.".into()),
        };
        let idx = arg_usize(args, "index").ok_or("Missing rule index.")?;
        let enabled = args.get("enabled").and_then(Value::as_bool);
        let threshold = arg_str(args, "threshold");
        let strength = arg_str(args, "strength");
        let mut changed = false;
        let summary = match tab {
            PolicyTab::Passive => {
                if idx >= self.settings.scanner.passive.rules().len() {
                    return Err("Policy rule index out of range.".into());
                }
                if let Some(en) = enabled {
                    changed |= self.settings.scanner.passive.set_enabled(idx, en);
                }
                if let Some(th) = threshold {
                    let upper = th.trim().to_ascii_uppercase();
                    if !kibo::scanner::scanner_tool::THRESHOLDS.contains(&upper.as_str()) {
                        return Err(format!("Invalid threshold '{th}'."));
                    }
                    changed |= self.settings.scanner.passive.set_threshold(idx, &upper);
                }
                self.settings.scanner.passive.summary()
            }
            PolicyTab::Active => {
                if idx >= self.settings.scanner.active.rules().len() {
                    return Err("Policy rule index out of range.".into());
                }
                if let Some(en) = enabled {
                    changed |= self.settings.scanner.active.set_enabled(idx, en);
                }
                if let Some(th) = threshold {
                    let upper = th.trim().to_ascii_uppercase();
                    if !kibo::scanner::scanner_tool::THRESHOLDS.contains(&upper.as_str()) {
                        return Err(format!("Invalid threshold '{th}'."));
                    }
                    changed |= self.settings.scanner.active.set_threshold(idx, &upper);
                }
                if let Some(st) = strength {
                    let upper = st.trim().to_ascii_uppercase();
                    if !kibo::scanner::active_scan_panel::STRENGTHS.contains(&upper.as_str()) {
                        return Err(format!("Invalid strength '{st}'."));
                    }
                    changed |= self.settings.scanner.active.set_strength(idx, &upper);
                }
                self.settings.scanner.active.summary()
            }
        };
        Ok(json!({
            "updated": true,
            "changed": changed,
            "summary": summary,
            "storage": "scanner_policy_catalogue",
        }))
    }

    fn tool_get_scanner_issues(&self, args: &Value) -> Result<Value, String> {
        let offset = arg_usize(args, "offset").unwrap_or(0);
        let limit = arg_usize(args, "limit").unwrap_or(25).clamp(1, 100);
        let sev = arg_str(args, "severity").map(str::to_ascii_lowercase);
        let filtered: Vec<(usize, &Issue)> = self
            .project
            .issues
            .iter()
            .enumerate()
            .filter(|(_, i)| {
                sev.as_deref()
                    .is_none_or(|s| i.severity.eq_ignore_ascii_case(s))
            })
            .collect();
        let total = filtered.len();
        let items: Vec<Value> = filtered
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(i, issue)| {
                let mut v = issue_summary_json(issue);
                v["index"] = json!(i);
                v
            })
            .collect();
        Ok(json!({"total": total, "offset": offset, "items": items}))
    }

    fn tool_get_scanner_issue(&self, args: &Value) -> Result<Value, String> {
        let idx = arg_usize(args, "index").ok_or("Missing issue index.")?;
        let issue = self
            .project
            .issues
            .get(idx)
            .ok_or("Issue index out of range.")?;
        Ok(json!({
            "index": idx,
            "title": issue.title,
            "severity": issue.severity,
            "confidence": issue.confidence,
            "host": issue.host,
            "path": issue.path,
            "parameter": issue.parameter,
            "evidence": issue.evidence,
            "detail": issue.detail,
            "background": issue.background,
            "remediation": issue.remediation,
            "cwe": issue.cwe,
            "source": issue.source,
            "false_positive": issue.false_positive(),
        }))
    }

    fn tool_create_issue(&mut self, args: &Value) -> Result<Value, String> {
        let title = arg_str(args, "title")
            .ok_or("Missing title.")?
            .trim()
            .to_owned();
        let host = arg_str(args, "host")
            .ok_or("Missing host.")?
            .trim()
            .to_owned();
        if title.is_empty() || host.is_empty() {
            return Err("title and host are required.".into());
        }
        let messages = arg_usize(args, "history_id")
            .filter(|&eid| eid >= 1)
            .and_then(|eid| self.project.entries.get(eid - 1))
            .map(|entry| Attachments {
                request: Some(Attachment::from(latin1_bytes(&entry.request))),
                response: (!entry.response.is_empty())
                    .then(|| Attachment::from(latin1_bytes(&entry.response))),
            });
        let mut issue = Issue {
            title,
            time: chrono::Local::now().to_rfc3339(),
            severity: arg_str(args, "severity").unwrap_or("Medium").to_owned(),
            confidence: arg_str(args, "confidence").unwrap_or("Firm").to_owned(),
            host,
            path: arg_str(args, "path").unwrap_or("/").to_owned(),
            evidence: arg_str(args, "evidence").unwrap_or("").to_owned(),
            detail: arg_str(args, "detail").unwrap_or("").to_owned(),
            remediation: arg_str(args, "remediation").unwrap_or("").to_owned(),
            cwe: arg_str(args, "cwe").unwrap_or("").to_owned(),
            messages,
            ..Default::default()
        };
        issue.source = "Agent Chat".to_owned();
        issue.add_found_by("Agent Chat");
        let idx = self.project.issues.len();
        self.project.issues.push(issue);
        self.reset_issue_selection();
        self.mark_dirty();
        Ok(json!({
            "created": true,
            "index": idx,
            "total_issues": self.project.issues.len(),
            "storage": "project.issues",
        }))
    }

    fn tool_update_issue(&mut self, args: &Value) -> Result<Value, String> {
        let idx = arg_usize(args, "index").ok_or("Missing issue index.")?;
        let issue = self
            .project
            .issues
            .get_mut(idx)
            .ok_or("Issue index out of range.")?;
        if let Some(true) = args.get("false_positive").and_then(Value::as_bool) {
            issue.set_severity("False positive");
        } else if let Some(false) = args.get("false_positive").and_then(Value::as_bool) {
            issue.restore_reported_severity();
        }
        if let Some(sev) = arg_str(args, "severity") {
            issue.set_severity(sev);
        }
        if let Some(conf) = arg_str(args, "confidence") {
            issue.confidence = conf.to_owned();
        }
        let rev = issue.revision();
        let fp = issue.false_positive();
        let conf_out = issue.confidence.clone();
        self.reset_issue_selection();
        self.mark_dirty();
        Ok(json!({
            "index": idx,
            "revision": rev,
            "confidence": conf_out,
            "false_positive": fp,
            "storage": "project.issues",
        }))
    }

    // =========================================================================
    // Organizer, Collaborator, Sequencer, Comparer, Pools, Schedules, Utilities
    // =========================================================================

    fn unified_organizer_refs(project: &Project) -> Vec<(bool, usize)> {
        let mut out = Vec::new();
        for (i, e) in project.entries.iter().enumerate() {
            if e.annotation.is_some() {
                out.push((false, i));
            }
        }
        for i in 0..project.organizer_copies.len() {
            out.push((true, i));
        }
        out
    }

    fn organizer_entry_ref(
        project: &Project,
        unified_idx: usize,
    ) -> Option<(&'static str, &kibo::Entry)> {
        let (is_copy, raw_idx) = Self::unified_organizer_refs(project).get(unified_idx).copied()?;
        if is_copy {
            project.organizer_copies.get(raw_idx).map(|e| ("copy", e))
        } else {
            project.entries.get(raw_idx).map(|e| ("bookmark", e))
        }
    }

    fn tool_get_organizer_items(&self, args: &Value) -> Result<Value, String> {
        let offset = arg_usize(args, "offset").unwrap_or(0);
        let limit = arg_usize(args, "limit").unwrap_or(25).clamp(1, 100);
        let refs = Self::unified_organizer_refs(&self.project);
        let total = refs.len();
        let bookmark_count = refs.iter().filter(|(is_copy, _)| !*is_copy).count();
        let copy_count = refs.len().saturating_sub(bookmark_count);
        let items: Vec<Value> = refs
            .into_iter()
            .enumerate()
            .skip(offset)
            .take(limit)
            .filter_map(|(unified_idx, (is_copy, raw_idx))| {
                let e = if is_copy {
                    self.project.organizer_copies.get(raw_idx)?
                } else {
                    self.project.entries.get(raw_idx)?
                };
                let ann = e.annotation.as_ref();
                Some(json!({
                    "index": unified_idx,
                    "source_kind": if is_copy { "copy" } else { "bookmark" },
                    "transaction_id": e.transaction_id,
                    "method": e.method,
                    "url": e.url.as_str(),
                    "status": e.status,
                    "review_status": ann.map(|a| a.status.label()).unwrap_or("New"),
                    "collection": ann.map(|a| if a.collection.trim().is_empty() { "Inbox" } else { a.collection.as_str() }).unwrap_or("Inbox"),
                    "caption": ann.map(|a| a.caption.as_str()).unwrap_or(""),
                    "source_tool": ann.map(|a| a.source_tool.as_str()).unwrap_or(""),
                    "notes": ann.map(|a| a.notes.as_str()).unwrap_or(""),
                }))
            })
            .collect();
        Ok(json!({
            "total": total,
            "bookmark_count": bookmark_count,
            "copy_count": copy_count,
            "offset": offset,
            "storage": "unified(project.entries+organizer_copies)",
            "items": items,
        }))
    }

    fn tool_get_organizer_item(&self, args: &Value) -> Result<Value, String> {
        let idx = arg_usize(args, "index").ok_or("Missing index.")?;
        let (kind, e) =
            Self::organizer_entry_ref(&self.project, idx).ok_or("Organizer index out of range.")?;
        let ann = e.annotation.as_ref();
        Ok(json!({
            "index": idx,
            "source_kind": kind,
            "transaction_id": e.transaction_id,
            "method": e.method,
            "url": e.url.as_str(),
            "status": e.status,
            "review_status": ann.map(|a| a.status.label()).unwrap_or("New"),
            "collection": ann.map(|a| if a.collection.trim().is_empty() { "Inbox" } else { a.collection.as_str() }).unwrap_or("Inbox"),
            "caption": ann.map(|a| a.caption.as_str()).unwrap_or(""),
            "source_tool": ann.map(|a| a.source_tool.as_str()).unwrap_or(""),
            "notes": ann.map(|a| a.notes.as_str()).unwrap_or(""),
            "storage": "unified(project.entries+organizer_copies)",
            "request": redact_raw_http(e.request.as_bytes(), true, MAX_HTTP_BODY_PREVIEW),
            "response": redact_raw_http(e.response.as_bytes(), true, MAX_HTTP_BODY_PREVIEW),
        }))
    }

    fn tool_add_to_organizer(&mut self, args: &Value) -> Result<Value, String> {
        let id = arg_usize(args, "history_id")
            .or_else(|| arg_usize(args, "id"))
            .ok_or("Missing 1-based history_id.")?;
        if id == 0 || id > self.project.entries.len() {
            return Err("History id out of range.".into());
        }
        let target_idx = id - 1;
        let tx_id = self.project.entries[target_idx].transaction_id.clone();
        // Bookmark directly on project.entries to stay unified with UI "Send to Organizer".
        // Deduplicate against an existing matching transaction_id when present.
        let mut updated_existing = false;
        let entry = &mut self.project.entries[target_idx];
        if entry.annotation.is_some() {
            updated_existing = true;
        }
        let ann = entry.annotation.get_or_insert_with(|| kibo::Annotation {
            source_tool: "Agent Chat".into(),
            saved_at: chrono::Local::now().to_rfc3339(),
            collection: "Inbox".into(),
            ..Default::default()
        });
        if let Some(st) = arg_str(args, "status") {
            ann.status = Review::from_label(st);
        }
        if let Some(col) = arg_str(args, "collection").map(str::trim)
            && !col.is_empty()
        {
            ann.collection = col.to_owned();
        }
        if let Some(cap) = arg_str(args, "caption") {
            ann.caption = cap.to_owned();
        }
        if let Some(notes) = arg_str(args, "note").or_else(|| arg_str(args, "notes")) {
            ann.notes = notes.to_owned();
        }
        if ann.source_tool.trim().is_empty() {
            ann.source_tool = "Agent Chat".into();
        }
        let col_name = ann.collection.clone();
        if col_name != "Inbox"
            && !self
                .project
                .organizer_collections
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&col_name))
        {
            self.project.organizer_collections.push(col_name);
        }
        let unified_index = Self::unified_organizer_refs(&self.project)
            .iter()
            .position(|&(is_copy, raw)| !is_copy && raw == target_idx)
            .unwrap_or(0);
        self.mark_dirty();
        Ok(json!({
            "added": !updated_existing,
            "updated": updated_existing,
            "history_id": id,
            "transaction_id": tx_id,
            "organizer_index": unified_index,
            "storage": "unified(project.entries+organizer_copies)",
        }))
    }

    fn tool_update_organizer_item(&mut self, args: &Value) -> Result<Value, String> {
        let idx = arg_usize(args, "index").ok_or("Missing index.")?;
        let (is_copy, raw_idx) = Self::unified_organizer_refs(&self.project)
            .get(idx)
            .copied()
            .ok_or("Organizer item index out of range.")?;
        let (label, notes_out, collection_out, caption_out) = {
            let entry = if is_copy {
                self.project.organizer_copies.get_mut(raw_idx)
            } else {
                self.project.entries.get_mut(raw_idx)
            }
            .ok_or("Organizer item index out of range.")?;
            let ann = entry.annotation.get_or_insert_with(Default::default);
            if let Some(st) = arg_str(args, "status") {
                ann.status = Review::from_label(st);
            }
            if let Some(col) = arg_str(args, "collection").map(str::trim) {
                ann.collection = if col.is_empty() {
                    "Inbox".to_owned()
                } else {
                    col.to_owned()
                };
            }
            if let Some(cap) = arg_str(args, "caption") {
                ann.caption = cap.to_owned();
            }
            if let Some(notes) = arg_str(args, "note").or_else(|| arg_str(args, "notes")) {
                ann.notes = notes.to_owned();
            }
            (
                ann.status.label().to_owned(),
                ann.notes.clone(),
                ann.collection.clone(),
                ann.caption.clone(),
            )
        };
        if collection_out != "Inbox"
            && !self
                .project
                .organizer_collections
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&collection_out))
        {
            self.project.organizer_collections.push(collection_out.clone());
        }
        self.mark_dirty();
        Ok(json!({
            "index": idx,
            "source_kind": if is_copy { "copy" } else { "bookmark" },
            "status": label,
            "collection": collection_out,
            "caption": caption_out,
            "notes": notes_out,
            "storage": "unified(project.entries+organizer_copies)",
        }))
    }

    fn tool_collaborator_payload(&self, args: &Value) -> Result<Value, String> {
        let custom = arg_str(args, "custom_data")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let session = &self.tools.collaborator.session;
        if session.is_running() {
            let Some(host) = session.payload_host(custom) else {
                return Err(
                    "The Collaborator session is up but could not mint a payload; check the status in the Collaborator tab."
                        .to_owned(),
                );
            };
            return Ok(json!({
                "payload": host,
                "url": format!("http://{host}/"),
                "correlation_id": session.correlation_id(),
                "note": "Plant this hostname where the target may issue an out-of-band request; callbacks appear in the Collaborator tab and via get_collaborator_interactions.",
            }));
        }
        Ok(json!({
            "running": false,
            "active_interactions": self.project.interactions.len(),
            "note": "Collaborator is not polling. Enable \"Polling automatically\" or press \"Copy to clipboard\" in the Collaborator tab to register and mint live OOB payloads; previously saved project interactions remain available via get_collaborator_interactions.",
        }))
    }

    fn tool_collaborator_interactions(&self, args: &Value) -> Result<Value, String> {
        let limit = arg_usize(args, "limit").unwrap_or(25).clamp(1, 100);
        let payload_filter = arg_str(args, "payload_id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let session = &self.tools.collaborator.session;
        // Synchronous poll so callers can return callbacks received since the
        // last interval (`Collaborator.pollNowAndWait`).
        let mut poll_error: Option<String> = None;
        if session.is_running()
            && let Err(err) = session.poll_now_and_wait()
        {
            poll_error = Some(err);
        }
        let live = session.interactions();
        let total = live.len() + self.project.interactions.len();
        let mut matched = 0usize;
        let mut list = Vec::new();
        // The live session and the saved archive are different structs with
        // matching field names; one row builder serves both.
        let item_row = |item: &str, protocol: &str, remote: &str, ts: &str, source: &str| {
            json!({
                "id": item,
                "protocol": protocol,
                "remote_address": remote,
                "timestamp": ts,
                "source": source,
            })
        };
        // Live callbacks first (newest last), then the saved archive.
        for item in &live {
            if payload_filter
                .as_deref()
                .is_none_or(|f| item.full_id.to_ascii_lowercase().contains(f))
            {
                matched += 1;
                if list.len() < limit {
                    list.push(item_row(
                        &item.full_id,
                        &item.protocol,
                        &item.remote_address,
                        &item.timestamp,
                        "live",
                    ));
                }
            }
        }
        for item in &self.project.interactions {
            if payload_filter
                .as_deref()
                .is_none_or(|f| item.full_id.to_ascii_lowercase().contains(f))
            {
                matched += 1;
                if list.len() < limit {
                    list.push(item_row(
                        &item.full_id,
                        &item.protocol,
                        &item.remote_address,
                        &item.timestamp,
                        "archive",
                    ));
                }
            }
        }
        let mut out = json!({
            "total": total,
            "matched": matched,
            "live_callbacks": live.len(),
            "items": list,
        });
        if let Some(err) = poll_error {
            out["poll_error"] = json!(err);
        }
        Ok(out)
    }

    fn tool_list_resource_pools(&self) -> Result<Value, String> {
        let cap = sandbox::max_worker_threads();
        let pools: Vec<Value> = self
            .project
            .resource_pools
            .iter()
            .map(|p| {
                json!({
                    "name": p.name,
                    "limit_concurrent": p.limit_concurrent,
                    "concurrent": p.concurrent,
                    "effective_concurrent": p.effective_concurrent(),
                    "delay_on": p.delay_on,
                    "delay_mode": format!("{:?}", p.delay_mode),
                    "delay_ms": p.delay_ms,
                    "throttle_on": p.throttle_on,
                    "throttle_429": p.throttle_429,
                    "throttle_503": p.throttle_503,
                })
            })
            .collect();
        Ok(json!({"intruder_sandbox_max_threads": cap, "pools": pools}))
    }

    fn tool_upsert_resource_pool(&mut self, args: &Value) -> Result<Value, String> {
        let name = arg_str(args, "name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("Missing pool name.")?;
        let snapshot = {
            let pool = match self
                .project
                .resource_pools
                .iter_mut()
                .find(|p| p.name.eq_ignore_ascii_case(name))
            {
                Some(existing) => existing,
                None => {
                    self.project.resource_pools.push(ResourcePool {
                        name: name.to_owned(),
                        ..Default::default()
                    });
                    self.project
                        .resource_pools
                        .last_mut()
                        .ok_or("Failed to allocate resource pool.")?
                }
            };
            if let Some(v) = args
                .get("limit_concurrent")
                .or_else(|| args.get("concurrent_on"))
                .and_then(Value::as_bool)
            {
                pool.limit_concurrent = v;
            }
            if let Some(c) = arg_u64(args, "concurrent") {
                pool.concurrent = (c as u32).clamp(1, 50);
            }
            if let Some(v) = args.get("delay_on").and_then(Value::as_bool) {
                pool.delay_on = v;
            }
            if let Some(d) = arg_u64(args, "delay_ms") {
                pool.delay_ms = (d as u32).clamp(0, 60_000);
            }
            if let Some(inc) = arg_u64(args, "increment_ms") {
                pool.increment_ms = (inc as u32).clamp(0, 60_000);
            }
            if let Some(mode) = arg_str(args, "delay_mode") {
                pool.delay_mode = match mode {
                    "random" => DelayMode::Random,
                    "increment" => DelayMode::Increment,
                    _ => DelayMode::Fixed,
                };
            }
            if let Some(at) = args.get("auto_throttle_429_503").and_then(Value::as_bool) {
                pool.throttle_on = at;
                pool.throttle_429 = at;
                pool.throttle_503 = at;
            }
            if let Some(v) = args.get("throttle_on").and_then(Value::as_bool) {
                pool.throttle_on = v;
            }
            if let Some(v) = args.get("throttle_429").and_then(Value::as_bool) {
                pool.throttle_429 = v;
            }
            if let Some(v) = args.get("throttle_503").and_then(Value::as_bool) {
                pool.throttle_503 = v;
            }
            json!({
                "name": pool.name,
                "limit_concurrent": pool.limit_concurrent,
                "concurrent": pool.concurrent,
                "delay_on": pool.delay_on,
                "delay_ms": pool.delay_ms,
                "increment_ms": pool.increment_ms,
                "delay_mode": format!("{:?}", pool.delay_mode),
                "throttle_on": pool.throttle_on,
                "throttle_429": pool.throttle_429,
                "throttle_503": pool.throttle_503,
                "storage": "project.resource_pools",
            })
        };
        self.mark_dirty();
        Ok(snapshot)
    }

    fn tool_list_task_schedules(&self) -> Result<Value, String> {
        let rows: Vec<Value> = self
            .project
            .task_schedules
            .iter()
            .enumerate()
            .map(|(i, s)| {
                json!({
                    "index": i,
                    "time": s.time,
                    "repeat": s.repeat,
                    "task": s.task,
                    "enabled": s.enabled,
                })
            })
            .collect();
        Ok(json!({
            "count": rows.len(),
            "storage": "project.task_schedules",
            "schedules": rows,
        }))
    }

    fn tool_upsert_task_schedule(&mut self, args: &Value) -> Result<Value, String> {
        let time = arg_str(args, "time").unwrap_or("00:00").trim().to_owned();
        let repeat = if let Some(daily) = args.get("daily").and_then(Value::as_bool) {
            if daily { DAILY } else { ONCE }
        } else {
            match arg_str(args, "repeat").unwrap_or("daily") {
                "none" | "once" => ONCE,
                _ => DAILY,
            }
        };
        let task = if let Some(raw_task) = arg_str(args, "task")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let lower = raw_task.to_ascii_lowercase();
            if lower.contains("resume") {
                RESUME.to_owned()
            } else if lower.contains("pause") {
                PAUSE.to_owned()
            } else {
                raw_task.to_owned()
            }
        } else {
            match arg_str(args, "action").unwrap_or("pause_all") {
                "resume_all" => RESUME.to_owned(),
                _ => PAUSE.to_owned(),
            }
        };
        let mut entry = ScheduleEntry::new(time.clone(), repeat, task.clone());
        entry.enabled = arg_bool(args, "enabled", true);
        let idx = if let Some(i) =
            arg_usize(args, "index").filter(|&i| i < self.project.task_schedules.len())
        {
            self.project.task_schedules[i] = entry;
            i
        } else {
            self.project.task_schedules.push(entry);
            self.project.task_schedules.len() - 1
        };
        self.mark_dirty();
        Ok(json!({
            "index": idx,
            "time": time,
            "repeat": repeat,
            "task": task,
            "total": self.project.task_schedules.len(),
            "storage": "project.task_schedules",
        }))
    }
}

trait IntoReady {
    fn into_ready(self) -> ToolDispatch;
}
impl IntoReady for ToolResultItem {
    fn into_ready(self) -> ToolDispatch {
        ToolDispatch::Ready {
            item: self,
            ui_task: None,
        }
    }
}

fn merge_sync_ui_task(dispatch: ToolDispatch, sync_task: Option<Task<M>>) -> ToolDispatch {
    let Some(sync_task) = sync_task else {
        return dispatch;
    };
    let combine = |existing: Option<Task<M>>, extra: Task<M>| match existing {
        Some(prev) => Some(Task::batch([extra, prev])),
        None => Some(extra),
    };
    match dispatch {
        ToolDispatch::Ready { item, ui_task } => ToolDispatch::Ready {
            item,
            ui_task: combine(ui_task, sync_task),
        },
        ToolDispatch::Pending { task, ui_task } => ToolDispatch::Pending {
            task,
            ui_task: combine(ui_task, sync_task),
        },
        ToolDispatch::AwaitEngine { wait, ui_task } => ToolDispatch::AwaitEngine {
            wait,
            ui_task: combine(ui_task, sync_task),
        },
    }
}

fn apply_repeater_edit(
    raw: &str,
    op: &str,
    key: Option<&str>,
    value: Option<&str>,
    old: Option<&str>,
    full_raw: Option<&str>,
) -> Result<(String, bool, usize), String> {
    if op == "set_raw" {
        let next = full_raw.ok_or("Missing raw request for op=set_raw.")?;
        let (_, body) = split_http_head_body(next);
        return Ok((next.to_owned(), next != raw, body.len()));
    }
    if op == "replace_text" {
        let needle = old.filter(|s| !s.is_empty()).ok_or("Missing old text for op=replace_text.")?;
        let replacement = value.ok_or("Missing value for op=replace_text.")?;
        if !raw.contains(needle) {
            return Err("Text specified in `old` was not found in request.".to_owned());
        }
        let next = raw.replace(needle, replacement);
        let updated = refresh_content_length(&next, false);
        let final_len = split_http_head_body(&updated).1.len();
        let changed = updated != raw;
        return Ok((updated, changed, final_len));
    }

    let eol = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let (head, body) = split_http_head_body(raw);
    let mut lines: Vec<String> = head
        .split(eol)
        .map(str::to_owned)
        .collect();
    if lines.is_empty() {
        return Err("Empty HTTP request.".to_owned());
    }
    let sep = if head.is_empty() { "" } else { eol };
    let blank = if body.is_empty() && !raw.contains("\r\n\r\n") && !raw.contains("\n\n") {
        ""
    } else {
        eol
    };

    let (new_head, new_body, force_cl) = match op {
        "set_header" => {
            let hkey = key.map(str::trim).filter(|s| !s.is_empty()).ok_or("Missing key for set_header.")?;
            let hval = value.ok_or("Missing value for set_header.")?;
            if hkey.contains(['\r', '\n', ':']) || hval.contains(['\r', '\n']) {
                return Err("Header name/value must not contain CR/LF (or ':' in name).".to_owned());
            }
            let prefix = format!("{}:", hkey.to_ascii_lowercase());
            let new_line = format!("{hkey}: {hval}");
            if let Some(pos) = lines
                .iter()
                .skip(1)
                .position(|l| l.to_ascii_lowercase().starts_with(&prefix))
            {
                lines[pos + 1] = new_line;
            } else {
                lines.push(new_line);
            }
            (lines.join(eol), body.to_owned(), false)
        }
        "remove_header" => {
            let hkey = key.map(str::trim).filter(|s| !s.is_empty()).ok_or("Missing key for remove_header.")?;
            let prefix = format!("{}:", hkey.to_ascii_lowercase());
            let first = lines.remove(0);
            lines.retain(|l| !l.to_ascii_lowercase().starts_with(&prefix));
            lines.insert(0, first);
            (lines.join(eol), body.to_owned(), false)
        }
        "set_query" => {
            let qkey = key.map(str::trim).filter(|s| !s.is_empty()).ok_or("Missing key for set_query.")?;
            let qval = value.ok_or("Missing value for set_query.")?;
            let parts: Vec<&str> = lines[0].splitn(3, ' ').collect();
            if parts.len() < 2 {
                return Err("Malformed HTTP request line.".to_owned());
            }
            let target = parts[1];
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            if let Some(existing) = pairs.iter_mut().find(|(k, _)| k == qkey) {
                existing.1 = qval.to_owned();
            } else {
                pairs.push((qkey.to_owned(), qval.to_owned()));
            }
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in pairs {
                ser.append_pair(&k, &v);
            }
            let new_target = format!("{path}?{}", ser.finish());
            lines[0] = if parts.len() == 3 {
                format!("{} {} {}", parts[0], new_target, parts[2])
            } else {
                format!("{} {}", parts[0], new_target)
            };
            (lines.join(eol), body.to_owned(), false)
        }
        "set_body_field" => {
            let fkey = key.map(str::trim).filter(|s| !s.is_empty()).ok_or("Missing key for set_body_field.")?;
            let fval = value.ok_or("Missing value for set_body_field.")?;
            let trimmed_body = body.trim();
            let updated_body = if trimmed_body.starts_with('{') || trimmed_body.starts_with('[') {
                let mut doc: Value = serde_json::from_str(trimmed_body)
                    .map_err(|e| format!("Invalid JSON body: {e}"))?;
                let parsed_val: Value =
                    serde_json::from_str(fval).unwrap_or_else(|_| Value::String(fval.to_owned()));
                set_json_dot_path(&mut doc, fkey, parsed_val)?;
                serde_json::to_string(&doc).map_err(|e| e.to_string())?
            } else {
                let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes())
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                if let Some(existing) = pairs.iter_mut().find(|(k, _)| k == fkey) {
                    existing.1 = fval.to_owned();
                } else {
                    pairs.push((fkey.to_owned(), fval.to_owned()));
                }
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                for (k, v) in pairs {
                    ser.append_pair(&k, &v);
                }
                ser.finish()
            };
            (lines.join(eol), updated_body, true)
        }
        other => return Err(format!("Unsupported edit_repeater_request op: {other}")),
    };

    let combined = format!("{new_head}{sep}{blank}{new_body}");
    let finalized = refresh_content_length(&combined, force_cl);
    let final_len = split_http_head_body(&finalized).1.len();
    let changed = finalized != raw;
    Ok((finalized, changed, final_len))
}

fn split_http_head_body(raw: &str) -> (&str, &str) {
    if let Some((h, b)) = raw.split_once("\r\n\r\n") {
        (h, b)
    } else if let Some((h, b)) = raw.split_once("\n\n") {
        (h, b)
    } else {
        (raw, "")
    }
}

fn refresh_content_length(raw: &str, force_add: bool) -> String {
    let eol = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let (head, body) = split_http_head_body(raw);
    let sep = if raw.contains("\r\n\r\n") {
        "\r\n\r\n"
    } else if raw.contains("\n\n") {
        "\n\n"
    } else {
        return raw.to_owned();
    };
    let mut lines: Vec<String> = head.split(eol).map(str::to_owned).collect();
    let new_cl = format!("Content-Length: {}", body.len());
    if let Some(pos) = lines
        .iter()
        .skip(1)
        .position(|l| l.to_ascii_lowercase().starts_with("content-length:"))
    {
        lines[pos + 1] = new_cl;
    } else if force_add || !body.is_empty() {
        lines.push(new_cl);
    }
    format!("{}{sep}{body}", lines.join(eol))
}

fn set_json_dot_path(doc: &mut Value, path: &str, new_val: Value) -> Result<(), String> {
    let segments: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Err("Empty JSON key path.".to_owned());
    }
    let mut cur = doc;
    for (i, seg) in segments.iter().enumerate() {
        let is_last = i + 1 == segments.len();
        if let Value::Array(arr) = cur {
            let idx = seg
                .parse::<usize>()
                .map_err(|_| format!("Invalid array index '{seg}' in path '{path}'."))?;
            let slot = arr
                .get_mut(idx)
                .ok_or_else(|| format!("Array index {idx} out of range in path '{path}'."))?;
            if is_last {
                *slot = new_val;
                return Ok(());
            }
            cur = slot;
        } else if let Value::Object(map) = cur {
            if is_last {
                map.insert((*seg).to_owned(), new_val);
                return Ok(());
            }
            cur = map
                .entry((*seg).to_owned())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
        } else {
            return Err(format!("Cannot traverse '{seg}' inside non-container JSON value."));
        }
    }
    Ok(())
}

fn intruder_attack_type_label(kind: AttackType) -> &'static str {
    match kind {
        AttackType::Sniper => "sniper",
        AttackType::BatteringRam => "battering_ram",
        AttackType::Pitchfork => "pitchfork",
        AttackType::ClusterBomb => "cluster_bomb",
    }
}

fn validate_intruder_set_count(
    attack_type: AttackType,
    positions: usize,
    provided_sets: usize,
) -> Result<(), String> {
    match attack_type {
        AttackType::Pitchfork | AttackType::ClusterBomb => {
            if provided_sets < positions {
                return Err(format!(
                    "attack_type '{}' requires {positions} payload sets for {positions} positions (got {provided_sets}).",
                    intruder_attack_type_label(attack_type)
                ));
            }
        }
        AttackType::Sniper | AttackType::BatteringRam => {
            if provided_sets == 0 {
                return Err(format!(
                    "attack_type '{}' requires at least 1 payload set.",
                    intruder_attack_type_label(attack_type)
                ));
            }
        }
    }
    Ok(())
}

fn intruder_estimate_summary(
    tab: &kibo::intruder::intruder_tool::AttackTab,
) -> (Vec<usize>, bool, u64, bool, Vec<String>) {
    let positions = tab.positions.position_count();
    let attack_type = tab.positions.attack_type;
    let active_sets = attack_type.set_count(positions);
    let mut set_counts = Vec::with_capacity(active_sets);
    let mut capped = false;
    let mut warnings = Vec::new();
    let gen_cap = kibo::intruder::payload_generator::CAP;
    for i in 0..active_sets {
        let count = tab
            .payloads
            .sets
            .get(i)
            .and_then(|s| s.count())
            .unwrap_or(0);
        if count >= gen_cap {
            capped = true;
            warnings.push(format!("Payload set #{} reached generator CAP ({gen_cap}).", i + 1));
        }
        set_counts.push(count);
    }
    match attack_type {
        AttackType::Pitchfork if set_counts.len() >= 2 => {
            let min = set_counts.iter().copied().min().unwrap_or(0);
            let max = set_counts.iter().copied().max().unwrap_or(0);
            if min != max {
                warnings.push(format!(
                    "pitchfork truncates to the shortest payload set length ({min} of {max})."
                ));
            }
        }
        AttackType::ClusterBomb => {
            for (i, &c) in set_counts.iter().enumerate() {
                if c == 0 {
                    warnings.push(format!(
                        "estimated_requests = 0 because payload set #{} is empty.",
                        i + 1
                    ));
                }
            }
        }
        _ => {}
    }
    let combo_est = attack_type.request_count(positions, &set_counts);
    let max_req = kibo::intruder::attack_engine::MAX_REQUESTS as u64;
    let capped_combo = if combo_est > max_req {
        capped = true;
        warnings.push(format!(
            "Total combinations exceed MAX_REQUESTS ({max_req}); execution will cap at {max_req}."
        ));
        max_req
    } else {
        combo_est
    };
    let baseline = tab.options.baseline_request;
    let total = capped_combo.saturating_add(u64::from(baseline));
    (set_counts, baseline, total, capped, warnings)
}

fn apply_intruder_payload_set(
    set: &mut kibo::intruder::payload_set::PayloadSet,
    spec: &Value,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if let Some(arr) = spec.as_array() {
        set.selected = 0;
        set.simple.items = arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        return Ok(());
    }
    let obj = spec
        .as_object()
        .ok_or("Each payload_sets entry must be an object or array of strings.")?;
    let ty = obj
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("simple")
        .trim();
    match ty {
        "simple" => {
            let items = obj
                .get("items")
                .and_then(Value::as_array)
                .ok_or("payload set type 'simple' requires 'items' array.")?
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            set.selected = 0;
            set.simple.items = items;
        }
        "runtime_file" => {
            let path_str = obj
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .ok_or("payload set type 'runtime_file' requires valid 'path'.")?;
            let path = std::path::PathBuf::from(path_str);
            let meta = std::fs::metadata(&path)
                .map_err(|e| format!("runtime_file '{path_str}' unreadable: {e}"))?;
            if !meta.is_file() {
                return Err(format!("runtime_file '{path_str}' is not a regular file."));
            }
            let content = std::fs::read_to_string(&path)
                .map_err(|e| format!("runtime_file '{path_str}' read failed: {e}"))?;
            let lines = content.lines().count();
            set.selected = 1;
            set.runtime_file.path = Some(path);
            set.runtime_file.line_count = Some(lines);
            set.runtime_file.status = format!("Loaded {lines} lines");
        }
        "numbers" => {
            set.selected = 2;
            if let Some(v) = obj.get("from").and_then(json_scalar_string) {
                set.numbers.from_text = v;
            }
            if let Some(v) = obj.get("to").and_then(json_scalar_string) {
                set.numbers.to_text = v;
            }
            if let Some(v) = obj.get("step").and_then(json_scalar_string) {
                set.numbers.step_text = v;
            }
            if let Some(v) = obj.get("random").and_then(Value::as_bool) {
                set.numbers.random = v;
            }
            if let Some(v) = obj.get("hex").and_then(Value::as_bool) {
                set.numbers.hex = v;
            }
        }
        "dates" => {
            use kibo::intruder::dates_generator::DateStepUnit;
            set.selected = 3;
            if let Some(v) = obj.get("from").and_then(Value::as_str) {
                set.dates.from = v.to_owned();
            }
            if let Some(v) = obj.get("to").and_then(Value::as_str) {
                set.dates.to = v.to_owned();
            }
            if let Some(v) = obj.get("step").and_then(json_scalar_string) {
                set.dates.step_text = v;
            }
            if let Some(v) = obj.get("pattern").and_then(Value::as_str) {
                set.dates.pattern = v.to_owned();
            }
            if let Some(u) = obj.get("unit").and_then(Value::as_str) {
                set.dates.unit = match u.to_ascii_lowercase().as_str() {
                    "weeks" | "week" => DateStepUnit::Weeks,
                    "months" | "month" => DateStepUnit::Months,
                    "years" | "year" => DateStepUnit::Years,
                    "days" | "day" => DateStepUnit::Days,
                    other => return Err(format!("Unsupported dates unit: {other}")),
                };
            }
        }
        "brute_forcer" => {
            set.selected = 4;
            if let Some(cs) = obj.get("charset").and_then(Value::as_str) {
                if cs.is_empty() {
                    return Err("brute_forcer charset must not be empty.".to_owned());
                }
                set.brute_forcer.charset = cs.to_owned();
            }
            if let Some(v) = obj.get("min_len").and_then(json_scalar_string) {
                set.brute_forcer.min_len_text = v;
            }
            if let Some(v) = obj.get("max_len").and_then(json_scalar_string) {
                set.brute_forcer.max_len_text = v;
            }
        }
        "custom_iterator" => {
            set.selected = 8;
            set.custom_iterator.items = std::array::from_fn(|_| String::new());
            set.custom_iterator.separators = std::array::from_fn(|_| String::new());
            let items = obj
                .get("items")
                .and_then(Value::as_array)
                .ok_or("custom_iterator requires 'items' array of string arrays.")?;
            if items.len() > kibo::intruder::custom_iterator_generator::POSITIONS {
                warnings.push(format!(
                    "custom_iterator supports at most {} positions; extras ignored.",
                    kibo::intruder::custom_iterator_generator::POSITIONS
                ));
            }
            for (pi, slot) in items
                .iter()
                .take(kibo::intruder::custom_iterator_generator::POSITIONS)
                .enumerate()
            {
                let lines: Vec<String> = slot
                    .as_array()
                    .ok_or_else(|| format!("custom_iterator.items[{pi}] must be an array."))?
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                set.custom_iterator.items[pi] = lines.join("\n");
            }
            if let Some(seps) = obj.get("separators").and_then(Value::as_array) {
                for (pi, sep) in seps
                    .iter()
                    .take(kibo::intruder::custom_iterator_generator::POSITIONS)
                    .enumerate()
                {
                    if let Some(s) = sep.as_str() {
                        set.custom_iterator.separators[pi] = s.to_owned();
                    }
                }
            }
        }
        other => {
            return Err(format!(
                "Unsupported payload set type '{other}' (use simple|runtime_file|numbers|dates|brute_forcer|custom_iterator)."
            ));
        }
    }

    if let Some(proc_obj) = obj.get("processor").and_then(Value::as_object) {
        apply_intruder_processor(&mut set.processor, proc_obj)?;
    }
    Ok(())
}

fn json_scalar_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn apply_intruder_processor(
    proc: &mut kibo::intruder::payload_processor::PayloadProcessor,
    obj: &serde_json::Map<String, Value>,
) -> Result<(), String> {
    use kibo::intruder::payload_processor::{ProcessingRule, RuleKind};
    if let Some(en) = obj.get("encode_enabled").and_then(Value::as_bool) {
        proc.encode_enabled = en;
    }
    if let Some(chars) = obj.get("url_chars").and_then(Value::as_str) {
        proc.url_chars = chars.to_owned();
    }
    if let Some(rules) = obj.get("rules").and_then(Value::as_array) {
        let mut parsed = Vec::with_capacity(rules.len());
        for rv in rules {
            let ro = rv
                .as_object()
                .ok_or("Each processor rule must be an object.")?;
            let kind_str = ro
                .get("kind")
                .and_then(Value::as_str)
                .ok_or("Processor rule missing 'kind'.")?;
            let kind = match kind_str {
                "prefix" => RuleKind::Prefix,
                "suffix" => RuleKind::Suffix,
                "match_replace" => RuleKind::MatchReplace,
                "substring" => RuleKind::Substring,
                "reverse_substring" => RuleKind::ReverseSubstring,
                "case" => RuleKind::Case,
                "encode" => RuleKind::Encode,
                "decode" => RuleKind::Decode,
                "hash" => RuleKind::Hash,
                "raw" => RuleKind::Raw,
                "skip" => RuleKind::Skip,
                "base" => RuleKind::Base,
                "collaborator" => RuleKind::Collaborator,
                other => return Err(format!("Unsupported processor rule kind: {other}")),
            };
            let mut rule = ProcessingRule::new(kind);
            if let Some(en) = ro.get("enabled").and_then(Value::as_bool) {
                rule.enabled = en;
            }
            if let Some(a) = ro.get("a").and_then(Value::as_str) {
                rule.a = a.to_owned();
            }
            if let Some(b) = ro.get("b").and_then(Value::as_str) {
                rule.b = b.to_owned();
            }
            if let Some(f) = ro.get("from").and_then(Value::as_u64) {
                rule.from = f as usize;
            }
            if let Some(l) = ro.get("length").and_then(Value::as_u64) {
                rule.length = l as usize;
            }
            if let Some(loc) = ro.get("location").and_then(Value::as_bool) {
                rule.location = loc;
            }
            parsed.push(rule);
        }
        proc.rules = parsed;
    }
    Ok(())
}

fn apply_intruder_options(
    tab: &mut kibo::intruder::intruder_tool::AttackTab,
    opts: &serde_json::Map<String, Value>,
) -> Result<(), String> {
    if let Some(v) = opts.get("baseline_request").and_then(Value::as_bool) {
        tab.options.baseline_request = v;
    }
    if let Some(v) = opts.get("store_requests").and_then(Value::as_bool) {
        tab.options.store_requests = v;
    }
    if let Some(v) = opts.get("store_responses").and_then(Value::as_bool) {
        tab.options.store_responses = v;
    }
    if let Some(v) = opts.get("store_full_payloads").and_then(Value::as_bool) {
        tab.options.store_full_payloads = v;
    }
    if let Some(v) = opts.get("redirects").and_then(Value::as_str) {
        match v {
            "never" | "onsite" | "inscope" | "always" => tab.options.redirects = v.to_owned(),
            other => return Err(format!("Unsupported redirects policy: {other}")),
        }
    }
    if let Some(v) = opts.get("cookies_in_redirects").and_then(Value::as_bool) {
        tab.options.cookies_in_redirects = v;
    }
    if let Some(pool) = opts.get("resource_pool").and_then(Value::as_str) {
        tab.pool.use_existing = true;
        tab.pool.existing = pool.trim().to_owned();
    }
    if let Some(v) = opts.get("retries").and_then(json_scalar_string) {
        tab.options.retries_text = v;
    }
    if let Some(v) = opts.get("retry_pause_ms").and_then(json_scalar_string) {
        tab.options.retry_pause_text = v;
    }
    if let Some(ap) = opts.get("auto_pause").and_then(Value::as_object) {
        if let Some(v) = ap.get("enabled").and_then(Value::as_bool) {
            tab.options.auto_pause = v;
        }
        if let Some(v) = ap.get("on_missing").and_then(Value::as_bool) {
            tab.options.pause_on_missing = v;
        }
        if let Some(v) = ap.get("regex").and_then(Value::as_bool) {
            tab.options.pause_regex = v;
        }
        if let Some(v) = ap.get("case_sensitive").and_then(Value::as_bool) {
            tab.options.pause_case_sensitive = v;
        }
        if let Some(arr) = ap.get("expressions").and_then(Value::as_array) {
            tab.options.pause_expressions = arr
                .iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect();
        }
    }
    Ok(())
}

fn apply_intruder_grep(
    tab: &mut kibo::intruder::intruder_tool::AttackTab,
    grep: &serde_json::Map<String, Value>,
) {
    if let Some(m) = grep.get("match").and_then(Value::as_object) {
        let mode = m.get("mode").and_then(Value::as_str).unwrap_or("replace");
        if let Some(en) = m.get("enabled").and_then(Value::as_bool) {
            tab.options.flag_matches = en;
        } else {
            tab.options.flag_matches = true;
        }
        if let Some(arr) = m.get("expressions").and_then(Value::as_array) {
            let exprs: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            if mode == "append" {
                tab.options.grep_expressions.extend(exprs);
            } else {
                tab.options.grep_expressions = exprs;
            }
        }
        if let Some(v) = m.get("regex").and_then(Value::as_bool) {
            tab.options.match_regex = v;
        }
        if let Some(v) = m.get("case_sensitive").and_then(Value::as_bool) {
            tab.options.match_case_sensitive = v;
        }
        if let Some(v) = m.get("exclude_headers").and_then(Value::as_bool) {
            tab.options.match_exclude_headers = v;
        }
    }
    if let Some(extracts) = grep.get("extract").and_then(Value::as_array) {
        use kibo::intruder::response_grep::ExtractRule;
        let mut parsed = Vec::with_capacity(extracts.len());
        for ev in extracts {
            if let Some(eo) = ev.as_object() {
                parsed.push(ExtractRule {
                    name: eo
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    start_after: eo
                        .get("start_after")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    end_at: eo
                        .get("end_at")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    regex: eo
                        .get("regex")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    case_sensitive: eo
                        .get("case_sensitive")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    exclude_headers: eo
                        .get("exclude_headers")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
                    max_length: eo
                        .get("max_length")
                        .and_then(Value::as_u64)
                        .unwrap_or(100) as usize,
                });
            }
        }
        tab.options.extract_enabled = !parsed.is_empty();
        tab.options.extracts = parsed;
    }
    if let Some(pg) = grep.get("payload_grep").and_then(Value::as_object) {
        if let Some(v) = pg.get("enabled").and_then(Value::as_bool) {
            tab.options.payload_grep_enabled = v;
        }
        if let Some(v) = pg.get("case_sensitive").and_then(Value::as_bool) {
            tab.options.payload_case_sensitive = v;
        }
        if let Some(v) = pg.get("exclude_headers").and_then(Value::as_bool) {
            tab.options.payload_exclude_headers = v;
        }
        if let Some(v) = pg.get("pre_encoded").and_then(Value::as_bool) {
            tab.options.payload_pre_encoded = v;
        }
    }
}

fn intruder_extra_map(
    names: &[String],
    cells: &[kibo::intruder::attack_file::Cell],
) -> Value {
    use kibo::intruder::attack_file::Cell;
    let mut map = serde_json::Map::new();
    for (i, cell) in cells.iter().enumerate() {
        let key = names
            .get(i)
            .cloned()
            .unwrap_or_else(|| format!("col_{i}"));
        let val = match cell {
            Cell::Empty => Value::Null,
            Cell::Number(n) => json!(n),
            Cell::Flag(b) => json!(b),
            Cell::Text(s) => json!(s),
        };
        map.insert(key, val);
    }
    Value::Object(map)
}

fn intruder_row_has_grep_match(r: &kibo::intruder::attack_file::SavedResult) -> bool {
    use kibo::intruder::attack_file::Cell;
    r.extra.iter().any(|c| match c {
        Cell::Flag(true) => true,
        Cell::Text(s) => !s.is_empty(),
        Cell::Number(n) => *n > 0,
        _ => false,
    })
}

fn info_is_ws(app: &App, index: usize) -> bool {
    app.project
        .draft_info
        .get(index)
        .is_some_and(|i| i.websocket)
}

fn parse_send_mode(raw: &str) -> SendMode {
    match raw {
        "sequence_single" => SendMode::SequenceSingle,
        "sequence_separate" => SendMode::SequenceSeparate,
        "parallel" => SendMode::Parallel,
        _ => SendMode::Current,
    }
}

fn scope_rule_json(index: usize, rule: &Rule) -> Value {
    json!({
        "index": index,
        "enabled": rule.enabled,
        "exclude": rule.exclude,
        "subdomains": rule.subdomains,
        "target": rule.prefix(),
        "patterns": rule.patterns(),
    })
}

fn held_summary_json(held: &Held) -> Value {
    json!({
        "id": held.id,
        "is_response": held.response,
        "method": held.entry.method,
        "url": held.entry.url.as_str(),
        "preview": redact_raw_http(held.live_text().as_bytes(), true, 1024),
    })
}

fn match_rule_json(index: usize, rule: &MatchReplaceRule) -> Value {
    json!({
        "index": index,
        "enabled": rule.enabled,
        "rule_type": rule.rule_type,
        "match_expr": rule.match_expr,
        "replace": rule.replace,
        "literal": rule.literal,
        "comment": rule.comment,
    })
}

fn issue_summary_json(issue: &Issue) -> Value {
    json!({
        "title": issue.title,
        "severity": issue.severity,
        "confidence": issue.confidence,
        "host": issue.host,
        "path": issue.path,
        "source": issue.source,
        "false_positive": issue.false_positive(),
    })
}

fn run_batch_blocking(
    mut prepared_items: Vec<(usize, kibo::repeater::http_engine::PreparedRequest)>,
    mode: SendMode,
    rounds: usize,
    redact_secrets: bool,
) -> Result<Value, String> {
    if prepared_items.is_empty() {
        return Err("No prepared requests for batch execution.".into());
    }
    let truncated_from = if matches!(mode, SendMode::Parallel | SendMode::Current)
        && prepared_items.len() > MAX_REQUESTS
    {
        let original = prepared_items.len();
        prepared_items.truncate(MAX_REQUESTS);
        Some(original)
    } else {
        None
    };
    let outcomes = Arc::new(Mutex::new(Vec::<Value>::new()));
    let done_pair = Arc::new((Mutex::new((0usize, false)), std::sync::Condvar::new()));
    let total_tabs = prepared_items.len();

    struct CollectorSink {
        expected: usize,
        outcomes: Arc<Mutex<Vec<Value>>>,
        done: Arc<(Mutex<(usize, bool)>, std::sync::Condvar)>,
        redact: bool,
    }

    impl GroupTabSink for CollectorSink {
        fn mark_sending(&self, _tab_index: usize) {}
        fn show_result(
            &self,
            tab_index: usize,
            res: &kibo::race::outcome::CapturedResult,
            millis: i64,
        ) {
            let status = res.response.as_ref().map(|r| r.status_code());
            let raw_resp = res
                .response
                .as_ref()
                .map(|r| redact_raw_http(r.raw(), self.redact, 1024));
            if let Ok(mut guard) = self.outcomes.lock() {
                guard.push(json!({
                    "tab_index": tab_index,
                    "ok": true,
                    "status": status,
                    "duration_ms": millis,
                    "first_byte_ms": res.first_byte_millis,
                    "note": res.note,
                    "response": raw_resp,
                }));
            }
        }
        fn show_failure(&self, tab_index: usize, message: &str) {
            if let Ok(mut guard) = self.outcomes.lock() {
                guard.push(json!({
                    "tab_index": tab_index,
                    "ok": false,
                    "error": message,
                }));
            }
        }
        fn stop_waiting(&self, _tab_index: usize) {
            let (lock, cvar) = &*self.done;
            if let Ok(mut state) = lock.lock() {
                state.0 = state.0.saturating_add(1);
                if state.0 >= self.expected {
                    cvar.notify_all();
                }
            }
        }
        fn finish_report(&self, _report: &kibo::race::race_report::RaceReport) {
            let (lock, cvar) = &*self.done;
            if let Ok(mut state) = lock.lock() {
                state.1 = true;
                cvar.notify_all();
            }
        }
    }

    let mut all_rounds = Vec::with_capacity(rounds);
    for round in 0..rounds {
        if let Ok(mut g) = outcomes.lock() {
            g.clear();
        }
        if let Ok(mut c) = done_pair.0.lock() {
            *c = (0, false);
        }
        let sink: Arc<dyn GroupTabSink> = Arc::new(CollectorSink {
            expected: total_tabs,
            outcomes: Arc::clone(&outcomes),
            done: Arc::clone(&done_pair),
            redact: redact_secrets,
        });
        let cancel = CancelToken::new();
        match mode {
            SendMode::SequenceSingle | SendMode::SequenceSeparate => {
                let single = mode == SendMode::SequenceSingle;
                spawn_sequence_send(prepared_items.clone(), single, cancel.clone(), sink);
            }
            SendMode::Parallel | SendMode::Current => {
                let first = &prepared_items
                    .first()
                    .ok_or("No prepared requests for batch execution.")?
                    .1;
                let gs = build_group_send(
                    first.settings,
                    first.override_sni,
                    first.scope.clone(),
                    first.upstream_proxies.clone(),
                    cancel.clone(),
                );
                let tabs: Vec<PreparedTab> = prepared_items
                    .iter()
                    .map(|(slot, prep)| to_prepared_tab(*slot, prep))
                    .collect();
                if !gs.send(tabs, sink) {
                    return Err("Batch runner busy or empty.".into());
                }
            }
        }
        let (lock, cvar) = &*done_pair;
        if let Ok(mut guard) = lock.lock() {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            while guard.0 < total_tabs && !guard.1 {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    cancel.cancel();
                    return Err("Timed out waiting for batch/race execution.".into());
                }
                let res = cvar
                    .wait_timeout(guard, remaining)
                    .map_err(|_| "Batch lock poisoned.")?;
                guard = res.0;
                if res.1.timed_out() {
                    cancel.cancel();
                    return Err("Timed out waiting for batch/race execution.".into());
                }
            }
        }
        let round_outcomes = outcomes
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        all_rounds.push(json!({"round": round + 1, "outcomes": round_outcomes}));
    }

    let mut result = json!({
        "mode": format!("{mode:?}"),
        "rounds": rounds,
        "tab_count": total_tabs,
        "results": all_rounds,
    });
    if let Some(orig) = truncated_from
        && let Some(obj) = result.as_object_mut()
    {
        obj.insert("truncated_from".to_owned(), json!(orig));
        obj.insert("max_parallel_tabs".to_owned(), json!(MAX_REQUESTS));
    }
    Ok(result)
}

fn tool_sequencer_analyze(args: &Value) -> Result<Value, String> {
    let tokens: Vec<String> = args
        .get("tokens")
        .and_then(Value::as_array)
        .ok_or("Missing tokens array.")?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    let mut tool = SequencerTool::default();
    tool.append(&tokens.join("\n"))?;
    let report = tool.analyze_now()?;
    Ok(json!({
        "token_count": tokens.len(),
        "summary": report.summary,
        "characters": report.characters,
        "bits": report.bits,
    }))
}

fn tool_source_map(args: &Value) -> Result<Value, String> {
    use kibo::agents::kibo::{
        CodeEvidence, SourceSnapshot, canonicalize_evidence, extract_routes,
        score_files_for_bug_classes,
    };
    let Some(path) = arg_str(args, "path").map(str::trim).filter(|s| !s.is_empty()) else {
        return Err("Missing path.".to_owned());
    };
    let top_files = arg_usize(args, "top_files").unwrap_or(12).clamp(1, 50);
    let snapshot = SourceSnapshot::capture(path)?;
    let routes = extract_routes(&snapshot);
    let risky_files = score_files_for_bug_classes(&snapshot, top_files);
    let evidence_check = if let (Some(file), Some(quote)) = (
        arg_str(args, "evidence_file"),
        arg_str(args, "evidence_quote"),
    ) {
        let candidate = CodeEvidence {
            file: file.to_owned(),
            line: arg_usize(args, "evidence_line").unwrap_or(1),
            end_line: arg_usize(args, "evidence_end_line").unwrap_or(1),
            evidence: quote.to_owned(),
        };
        match canonicalize_evidence(&snapshot, &candidate) {
            Ok(canon) => Some(json!({"valid": true, "canonical": canon})),
            Err(reason) => Some(json!({"valid": false, "reason": reason})),
        }
    } else {
        None
    };
    Ok(json!({
        "source_hash": snapshot.source_hash,
        "files_indexed": snapshot.files.len(),
        "total_bytes": snapshot.total_bytes,
        "skipped": snapshot.skipped,
        "limited": snapshot.limited,
        "route_count": routes.len(),
        "routes": routes,
        "risky_files": risky_files,
        "evidence_check": evidence_check,
    }))
}

fn tool_comparer_diff(args: &Value) -> Result<Value, String> {
    const MAX_TOOL_DIFF_BYTES: usize = 512 * 1024;
    let left = arg_str(args, "left").ok_or("Missing left text.")?;
    let right = arg_str(args, "right").ok_or("Missing right text.")?;
    let left_bytes = left.as_bytes();
    let right_bytes = right.as_bytes();
    if left_bytes.len() > MAX_TOOL_DIFF_BYTES || right_bytes.len() > MAX_TOOL_DIFF_BYTES {
        return Err(format!(
            "Inputs exceed maximum diff size ({MAX_TOOL_DIFF_BYTES} bytes per side)."
        ));
    }
    let blocks = compare_bytes(left_bytes, right_bytes, DiffMode::Words);
    let diffs: Vec<Value> = blocks
        .iter()
        .filter(|b| b.kind != kibo::comparer::diff::Kind::Same)
        .take(50)
        .map(|b| {
            let ls = b.left.start.min(left_bytes.len());
            let le = b.left.end.min(left_bytes.len()).max(ls);
            let rs = b.right.start.min(right_bytes.len());
            let re = b.right.end.min(right_bytes.len()).max(rs);
            json!({
                "kind": format!("{:?}", b.kind),
                "left": String::from_utf8_lossy(&left_bytes[ls..le]),
                "right": String::from_utf8_lossy(&right_bytes[rs..re]),
            })
        })
        .collect();
    Ok(json!({"difference_blocks": diffs.len(), "blocks": diffs}))
}

fn tool_hash_text(args: &Value) -> Result<Value, String> {
    let text = arg_str(args, "text").ok_or("Missing text.")?;
    let alg = arg_str(args, "algorithm").unwrap_or("sha256");
    let digest = match alg {
        "sha1" => {
            let mut h = Sha1::new();
            h.update(text.as_bytes());
            hex::encode(h.finalize())
        }
        "md5" => {
            let mut h = Md5::new();
            h.update(text.as_bytes());
            hex::encode(h.finalize())
        }
        _ => {
            let mut h = Sha256::new();
            h.update(text.as_bytes());
            hex::encode(h.finalize())
        }
    };
    Ok(json!({"algorithm": alg, "digest": digest}))
}

fn tool_decode_jwt(args: &Value) -> Result<Value, String> {
    let token = arg_str(args, "token").ok_or("Missing token.")?.trim();
    let mut parts = token.split('.');
    let h_raw = parts.next().ok_or("Invalid JWT header segment.")?;
    let p_raw = parts.next().ok_or("Invalid JWT payload segment.")?;
    let sig_raw = parts.next().unwrap_or("");
    let decode_seg = |s: &str| -> Result<Value, String> {
        let padded = match s.len() % 4 {
            2 => format!("{s}=="),
            3 => format!("{s}="),
            _ => s.to_owned(),
        };
        let norm: String = padded
            .chars()
            .map(|c| match c {
                '-' => '+',
                '_' => '/',
                o => o,
            })
            .collect();
        let bytes = BASE64
            .decode(norm.as_bytes())
            .map_err(|_| "Invalid base64url in JWT.")?;
        serde_json::from_slice(&bytes).map_err(|_| "JWT segment is not valid JSON.".into())
    };
    Ok(json!({
        "header": decode_seg(h_raw)?,
        "payload": decode_seg(p_raw)?,
        "signature_present": !sig_raw.is_empty(),
    }))
}

fn tool_random_string(args: &Value) -> Result<Value, String> {
    let len = arg_usize(args, "length")
        .ok_or("Missing length.")?
        .clamp(1, 4096);
    let charset: Vec<char> = arg_str(args, "characters")
        .filter(|s| !s.is_empty())
        .unwrap_or("abcdefghijklmnopqrstuvwxyz0123456789")
        .chars()
        .collect();
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).map_err(|_| "OS RNG failed.")?;
    let result: String = bytes
        .into_iter()
        .map(|b| charset[(b as usize) % charset.len()])
        .collect();
    Ok(json!({"length": len, "result": result}))
}

// =========================================================================
// Agent Skills, Persistent Memory & Penetration Workflow Tool Handlers
// =========================================================================

impl App {
    fn resolve_chat_home(&self) -> Result<super::home::Home, String> {
        if let Some(home) = self.chat.storage.home.as_ref() {
            if let Some(pf) = self.project_file.as_deref() {
                return Ok(super::home::Home::new(home.root.clone(), Some(pf)));
            }
            return Ok(home.clone());
        }
        super::home::Home::for_project(self.project_file.as_deref())
            .ok_or_else(|| "Could not resolve Kibo home storage directory.".to_owned())
    }

    fn tool_skill_list(&self) -> Result<Value, String> {
        let lib = &self.chat.sessions[self.chat.index].record.library;
        let active: Vec<Value> = lib
            .list_skill_summaries()
            .into_iter()
            .map(|(name, preview, global, pinned, locked, uses, versions)| {
                json!({
                    "name": name,
                    "scope": if global { "global" } else { "project" },
                    "pinned": pinned,
                    "locked": locked,
                    "uses": uses,
                    "versions": versions,
                    "preview": preview,
                })
            })
            .collect();
        let presets: Vec<Value> = super::pentest::presets()
            .iter()
            .map(|p| {
                json!({
                    "name": p.name,
                    "title": p.title,
                    "summary": p.summary,
                    "steps": p.steps.len(),
                })
            })
            .collect();
        Ok(json!({
            "storage": "disk_skills_and_pending",
            "active_skills": active,
            "pending_review": lib.pending_names(),
            "pentest_workflows": presets,
        }))
    }

    fn tool_read_skill(&mut self, args: &Value) -> Result<Value, String> {
        let name = arg_str(args, "name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("Missing skill name.")?;
        let si = self.chat.index;
        let Some((resolved_name, scope, version_count, procedure)) =
            self.chat.sessions[si].record.library.read_approved_skill(name)
        else {
            return Err(format!(
                "Approved skill '{name}' not found (or disabled). Only approved skills in Memory & skills can be read."
            ));
        };
        Ok(json!({
            "name": resolved_name,
            "scope": scope,
            "version_count": version_count,
            "procedure": procedure,
        }))
    }

    fn tool_propose_skill(
        &mut self,
        session_idx: usize,
        args: &Value,
    ) -> Result<(Value, Task<M>), String> {
        let raw_name = arg_str(args, "name")
            .map(|s| s.trim().trim_start_matches('/'))
            .filter(|s| !s.is_empty())
            .ok_or("Missing skill name.")?;
        let procedure = arg_str(args, "procedure")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("Missing skill procedure.")?;
        let reason = arg_str(args, "reason").map(str::trim).unwrap_or("");
        let temporary = arg_bool(args, "temporary", true);
        let session = self
            .chat
            .sessions
            .get(session_idx)
            .ok_or("Chat session not found.")?;
        if session.contains_key(procedure) || (!reason.is_empty() && session.contains_key(reason)) {
            return Err("Refusing to store active provider API key inside a skill.".into());
        }
        if !reason.is_empty() && super::library::sensitive(reason) {
            return Err("Skill reason contains sensitive data.".into());
        }
        let body = if reason.is_empty() {
            procedure.to_owned()
        } else {
            format!("{procedure}\n\nWhy reuse: {reason}")
        };
        let newly_staged = self.chat.sessions[session_idx]
            .record
            .library
            .propose_agent_skill(raw_name, &body, temporary)
            .map_err(|e| e.to_owned())?;
        let pending_count = self.chat.sessions[session_idx]
            .record
            .library
            .pending_names()
            .len();
        if newly_staged {
            self.chat.sessions[session_idx].status =
                format!("Skill suggestion '/{raw_name}' ready in Memory & skills.");
        }
        let ui_task = self.chat.publish_library(session_idx);
        Ok((
            json!({
                "staged": true,
                "already_existed": !newly_staged,
                "name": raw_name,
                "status": "pending_review",
                "pending_count": pending_count,
                "note": "Review and approve in Memory & skills before this skill becomes active.",
            }),
            ui_task,
        ))
    }

    fn tool_skill_view(&mut self, args: &Value) -> Result<Value, String> {
        let name = arg_str(args, "name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("Missing skill name.")?;
        let si = self.chat.index;
        let Some((resolved_name, scope, versions, procedure)) = self.chat.sessions[si]
            .record
            .library
            .view_skill_or_preset(name)
        else {
            return Err(format!("Skill or workflow '{name}' not found or disabled."));
        };
        Ok(json!({
            "name": resolved_name,
            "scope": scope,
            "version_count": versions.len(),
            "storage": "disk_skills_and_pending",
            "procedure": procedure,
        }))
    }

    fn tool_skill_manage(&mut self, args: &Value) -> Result<Value, String> {
        let action = arg_str(args, "action").ok_or("Missing action.")?;
        let name = arg_str(args, "name");
        let body = arg_str(args, "body");
        let temporary = arg_bool(args, "temporary", true);
        let si = self.chat.index;
        if let Some(b) = body
            && self.chat.sessions[si].contains_key(b)
        {
            return Err("Refusing to store active provider API key inside a skill.".into());
        }
        let tool_names = self.chat.sessions[si]
            .record
            .library
            .session_tool_names
            .clone();
        let mut val = self.chat.sessions[si].record.library.manage_skill(
            action,
            name,
            body,
            temporary,
            &tool_names,
        )?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("storage".into(), json!("disk_skills_and_pending"));
        }
        Ok(val)
    }

    pub(super) fn target_memory_dir(&self) -> Result<std::path::PathBuf, String> {
        let home = self.resolve_chat_home()?;
        Ok(home.target_memory_root())
    }

    pub(super) fn web_memory_dir(&self) -> Result<std::path::PathBuf, String> {
        let home = self.resolve_chat_home()?;
        Ok(home.web_memory_root(self.project_file.as_deref()))
    }

    pub(super) fn tool_save_web_memory_async(
        &mut self,
        session_idx: usize,
        call: &ToolCallRequest,
    ) -> ToolDispatch {
        use kibo::agents::kibo::{web_index, web_memory};
        let args = &call.arguments;
        let Some(target) = arg_str(args, "target")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        else {
            return err_result(call, "Missing target").into_ready();
        };
        let action = arg_str(args, "action").unwrap_or("sync_history").to_owned();
        if action == "unwatch" {
            let key = target.to_ascii_lowercase();
            let removed = if key == "*" || key == "all" {
                let n = self.chat.web_watch.targets.len();
                self.chat.web_watch.targets.clear();
                self.chat.web_watch.pending_indices.clear();
                n
            } else {
                let sanitized = kibo::agents::kibo::target_memory::sanitize_target_key(&target)
                    .unwrap_or_else(|_| key);
                usize::from(self.chat.web_watch.targets.remove(&sanitized).is_some())
            };
            let watched: Vec<String> = self.chat.web_watch.targets.keys().cloned().collect();
            return ok_result(
                call,
                json!({
                    "action": "unwatch",
                    "removed": removed,
                    "watching": !watched.is_empty(),
                    "watched_targets": watched,
                }),
            )
            .into_ready();
        }
        let root = match self.web_memory_dir() {
            Ok(d) => d,
            Err(e) => return err_result(call, e).into_ready(),
        };
        let now = kibo::agents::kibo::target_memory::now_unix_secs();
        let call_id = call.id.clone();
        let tool_name = call.name.clone();

        match action.as_str() {
            "sync_history" => {
                let manifest = match web_memory::load_or_create_manifest(&root, &target, now) {
                    Ok(m) => m,
                    Err(e) => return err_result(call, e).into_ready(),
                };
                let auto_sync = arg_bool(args, "auto_sync", false);
                let include_cdn = arg_bool(args, "include_cdn", true);
                let cdn_host = arg_str(args, "cdn_host")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let is_passive_phase = self
                    .chat
                    .sessions
                    .get(session_idx)
                    .is_some_and(|s| {
                        s.phase_guard.phase
                            == kibo::agents::orchestrator::OrchestratorPhase::ReconPassive
                    });
                let allow_fetch =
                    auto_sync && arg_bool(args, "auto_fetch_js", true) && !is_passive_phase;
                let watched_targets = if auto_sync {
                    let target_key = manifest.target_key.clone();
                    self.chat.web_watch.targets.insert(
                        target_key.clone(),
                        WebMemoryWatchTarget {
                            target_key,
                            target: target.clone(),
                            include_cdn,
                            cdn_host: cdn_host.clone(),
                            allow_fetch,
                        },
                    );
                    Some(
                        self.chat
                            .web_watch
                            .targets
                            .keys()
                            .cloned()
                            .collect::<Vec<_>>(),
                    )
                } else {
                    None
                };
                let total_entries = self.project.entries.len();
                let extract_js = arg_bool(args, "extract_js", true) || auto_sync;
                let explicit_ids_opt: Option<Vec<usize>> = args
                    .get("ids")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_u64().and_then(|n| usize::try_from(n).ok()))
                            .collect()
                    });
                let explicit_ids = explicit_ids_opt.is_some();
                let mut has_more = false;
                let indices: Vec<usize> = if let Some(ref ids) = explicit_ids_opt {
                    for &id in ids {
                        if id == 0 || id > total_entries {
                            return err_result(call, "History id out of range").into_ready();
                        }
                    }
                    ids.clone()
                } else {
                    let since_id = arg_u64(args, "since_id").unwrap_or(manifest.history_watermark);
                    let start_id = usize::try_from(since_id.max(manifest.history_watermark))
                        .unwrap_or(total_entries)
                        .saturating_add(1);
                    let limit = arg_usize(args, "limit").unwrap_or(200).clamp(1, 2000);
                    if start_id > total_entries {
                        Vec::new()
                    } else {
                        let end_id = start_id.saturating_add(limit - 1).min(total_entries);
                        has_more = end_id < total_entries;
                        (start_id..=end_id).collect()
                    }
                };
                let batch: Vec<web_memory::HistoryBatchEntry> = indices
                    .into_iter()
                    .map(|hist_id| {
                        let entry = &self.project.entries[hist_id - 1];
                        let req_bytes = entry.http_encoding[0].bytes(&entry.request).into_owned();
                        let resp_bytes = if entry.response.is_empty() {
                            None
                        } else {
                            Some(entry.http_encoding[1].bytes(&entry.response).into_owned())
                        };
                        web_memory::HistoryBatchEntry {
                            hist_id,
                            method: entry.method.clone(),
                            url: entry.url.as_str().to_owned(),
                            req_bytes,
                            resp_bytes,
                        }
                    })
                    .collect();

                let task = Task::perform(
                    async move {
                        let result = crate::workers::run(move || {
                            let mut val = web_memory::sync_history_batch(
                                &root,
                                &target,
                                batch,
                                extract_js,
                                explicit_ids,
                                now,
                            )?;
                            let auto_fetch_res = if allow_fetch
                                && val.get("refs_pending").and_then(Value::as_u64).unwrap_or(0) > 0
                            {
                                Some(web_memory::fetch_web_assets_blocking(
                                    &root,
                                    kibo::agents::kibo::FetchAssetsParams {
                                        target: target.clone(),
                                        include_cdn,
                                        cdn_host,
                                        include_source_maps: false,
                                        follow_nested: true,
                                        max_depth: 1,
                                        max_assets: 32,
                                        dry_run: false,
                                        explicit_urls: Vec::new(),
                                    },
                                ))
                            } else {
                                None
                            };
                            let auto_index_res = if auto_sync {
                                web_memory::load_manifest(&root, &target)
                                    .and_then(|m| web_index::sync_manifest_to_index(&root, &m, false))
                                    .ok()
                            } else {
                                None
                            };
                            if let Some(obj) = val.as_object_mut() {
                                obj.insert("has_more".into(), json!(has_more));
                                if let Some(watched) = watched_targets {
                                    obj.insert("auto_sync".into(), json!(true));
                                    obj.insert("auto_fetch_js".into(), json!(allow_fetch));
                                    obj.insert("watched_targets".into(), json!(watched));
                                }
                                if let Some(fetch_res) = auto_fetch_res {
                                    match fetch_res {
                                        Ok(v) => {
                                            obj.insert("auto_fetch".into(), v);
                                        }
                                        Err(e) => {
                                            obj.insert("auto_fetch_error".into(), json!(e));
                                        }
                                    }
                                }
                                if let Some(stats) = auto_index_res {
                                    obj.insert("auto_index".into(), serde_json::to_value(stats).unwrap_or(Value::Null));
                                }
                            }
                            Ok(AsyncToolPayload::Json(val))
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("sync_history worker failed: {e}")));
                        AsyncToolOutcome {
                            call_id,
                            tool_name,
                            result,
                        }
                    },
                    |out| M::Chat(super::Action::ToolDone(out)),
                );
                ToolDispatch::Pending {
                    task,
                    ui_task: None,
                }
            }
            "capture_repeater" => {
                let Some(idx) = arg_usize(args, "index").and_then(|n| n.checked_sub(1)) else {
                    return err_result(
                        call,
                        if arg_usize(args, "index") == Some(0) {
                            "Repeater tab numbers start at 1."
                        } else {
                            "Missing Repeater tab index (1-based)."
                        },
                    )
                    .into_ready();
                };
                if idx >= self.project.drafts.len() {
                    return err_result(call, "Repeater tab number out of range.").into_ready();
                }
                let tab_id = self.tab_id_at(idx);
                let Some(rt) = self.drafts.runtime.http.get(&tab_id) else {
                    return err_result(call, "Repeater tab has no response").into_ready();
                };
                let Some(snap_idx) = rt.history.len().checked_sub(1) else {
                    return err_result(call, "Repeater tab has no response").into_ready();
                };
                let snap = &rt.history[snap_idx];
                let req_bytes = snap.request_encoding.bytes(&snap.request).into_owned();
                let resp_bytes = snap.response_encoding.bytes(&snap.response).into_owned();
                let service_url = snap.service_url.clone();
                let extract_js = arg_bool(args, "extract_js", true);

                let task = Task::perform(
                    async move {
                        let result = crate::workers::run(move || {
                            let mut manifest =
                                web_memory::load_or_create_manifest(&root, &target, now)?;
                            let target_key = manifest.target_key.clone();
                            let req_msg = kibo::core::http_message::HttpMessage::new(req_bytes.clone());
                            let resp_msg =
                                kibo::core::http_message::HttpMessage::new(resp_bytes.clone());
                            let method = req_msg.method();
                            let target_path = req_msg
                                .start_line()
                                .split_whitespace()
                                .nth(1)
                                .unwrap_or("/")
                                .to_owned();
                            let url = if target_path.starts_with("http://")
                                || target_path.starts_with("https://")
                            {
                                target_path
                            } else {
                                format!("{}{}", service_url.trim_end_matches('/'), target_path)
                            };
                            let status = Some(resp_msg.status_code()).filter(|&s| s > 0);
                            let (maybe_id, created, mut reason) = web_memory::record_exchange(
                                &root,
                                &mut manifest,
                                "repeater",
                                &format!("repeater:{tab_id}:{snap_idx}"),
                                &method,
                                &url,
                                status,
                                &req_bytes,
                                Some(&resp_bytes),
                                now,
                            )?;
                            let mut assets_created = 0usize;
                            if let Some(eid) = maybe_id
                                && extract_js
                            {
                                let (ac, _, lr) = web_memory::extract_js_from_exchange(
                                    &root,
                                    &mut manifest,
                                    eid,
                                    false,
                                    now,
                                )?;
                                assets_created = ac;
                                if reason.is_none() {
                                    reason = lr;
                                }
                            }
                            web_memory::save_manifest(&root, &mut manifest)?;
                            Ok(AsyncToolPayload::Json(json!({
                                "action": "capture_repeater",
                                "target": target_key,
                                "storage": "project_web_memory",
                                "captured": created,
                                "exchange_id": maybe_id,
                                "assets_created": assets_created,
                                "limit_reached": reason.is_some(),
                                "reason": reason,
                            })))
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("capture_repeater worker failed: {e}")));
                        AsyncToolOutcome {
                            call_id,
                            tool_name,
                            result,
                        }
                    },
                    |out| M::Chat(super::Action::ToolDone(out)),
                );
                ToolDispatch::Pending {
                    task,
                    ui_task: None,
                }
            }
            "extract_js" => {
                let force = arg_bool(args, "force", false);
                let task = Task::perform(
                    async move {
                        let result = crate::workers::run(move || {
                            web_memory::extract_js_batch(&root, &target, force, now)
                                .map(AsyncToolPayload::Json)
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("extract_js worker failed: {e}")));
                        AsyncToolOutcome {
                            call_id,
                            tool_name,
                            result,
                        }
                    },
                    |out| M::Chat(super::Action::ToolDone(out)),
                );
                ToolDispatch::Pending {
                    task,
                    ui_task: None,
                }
            }
            "sync_index" => {
                let rebuild = arg_bool(args, "rebuild", false);
                let task = Task::perform(
                    async move {
                        let result = crate::workers::run(move || {
                            let manifest = web_memory::load_manifest(&root, &target)?;
                            let target_key = manifest.target_key.clone();
                            let _ = web_index::set_target_status(&root, &target_key, "indexing");
                            match web_index::sync_manifest_to_index(&root, &manifest, rebuild) {
                                Ok(stats) => Ok(AsyncToolPayload::Json(json!({
                                    "action": "sync_index",
                                    "target": target_key,
                                    "storage": "project_web_memory_sqlite_index",
                                    "stats": stats,
                                }))),
                                Err(e) => {
                                    let _ = web_index::set_target_status(&root, &target_key, "failed");
                                    Err(e)
                                }
                            }
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("sync_index worker failed: {e}")));
                        AsyncToolOutcome {
                            call_id,
                            tool_name,
                            result,
                        }
                    },
                    |out| M::Chat(super::Action::ToolDone(out)),
                );
                ToolDispatch::Pending {
                    task,
                    ui_task: None,
                }
            }
            other => err_result(call, format!("Unknown action '{other}'")).into_ready(),
        }
    }

    /// Queues newly arrived Proxy HTTP entries matching any in-memory watched target
    /// and starts a single-flight background auto-sync (`capture + extract_js +
    /// optional unauthenticated CDN/JS fetch + incremental sync_index`).
    pub(crate) fn schedule_web_memory_autosync(
        &mut self,
        added: std::ops::Range<usize>,
        updated: &[usize],
    ) -> Task<M> {
        if self.chat.web_watch.targets.is_empty() {
            return Task::none();
        }
        let mut matched_any = false;
        for idx in added.chain(updated.iter().copied()) {
            let Some(entry) = self.project.entries.get(idx) else {
                continue;
            };
            if !matches!(entry.url.scheme(), "http" | "https") {
                continue;
            }
            let Some(host) = entry.url.host_str() else {
                continue;
            };
            if self
                .chat
                .web_watch
                .targets
                .keys()
                .any(|key| host_matches_watch_target(host, key))
            {
                self.chat.web_watch.pending_indices.insert(idx);
                matched_any = true;
            }
        }
        if !matched_any && self.chat.web_watch.pending_indices.is_empty() {
            return Task::none();
        }
        self.start_next_web_memory_autosync()
    }

    pub(super) fn finish_web_memory_autosync(&mut self, epoch: u64, changed: bool) -> Task<M> {
        if epoch != self.project_epoch {
            return Task::none();
        }
        self.chat.web_watch.in_flight = false;
        if changed {
            for session in &mut self.chat.sessions {
                session.phase_guard.invalidate_web_memory_reads();
            }
        }
        self.start_next_web_memory_autosync()
    }

    fn start_next_web_memory_autosync(&mut self) -> Task<M> {
        use kibo::agents::kibo::{web_index, web_memory};
        if self.chat.web_watch.in_flight
            || self.chat.web_watch.targets.is_empty()
            || self.chat.web_watch.pending_indices.is_empty()
        {
            return Task::none();
        }
        let Ok(root) = self.web_memory_dir() else {
            self.chat.web_watch.pending_indices.clear();
            return Task::none();
        };
        let is_passive_phase = self.chat.sessions.get(self.chat.index).is_some_and(|s| {
            s.phase_guard.phase == kibo::agents::orchestrator::OrchestratorPhase::ReconPassive
        });
        let indices: Vec<usize> = std::mem::take(&mut self.chat.web_watch.pending_indices)
            .into_iter()
            .collect();
        let mut grouped: std::collections::BTreeMap<
            String,
            (WebMemoryWatchTarget, Vec<web_memory::HistoryBatchEntry>),
        > = std::collections::BTreeMap::new();
        for &idx in &indices {
            let Some(entry) = self.project.entries.get(idx) else {
                continue;
            };
            if !matches!(entry.url.scheme(), "http" | "https") {
                continue;
            }
            let Some(host) = entry.url.host_str() else {
                continue;
            };
            let Some(watch) = self
                .chat
                .web_watch
                .targets
                .values()
                .find(|w| host_matches_watch_target(host, &w.target_key))
            else {
                continue;
            };
            let host_key = host.trim_matches(['[', ']']).to_ascii_lowercase();
            let req_bytes = entry.http_encoding[0].bytes(&entry.request).into_owned();
            let resp_bytes = if entry.response.is_empty() {
                None
            } else {
                Some(entry.http_encoding[1].bytes(&entry.response).into_owned())
            };
            let slot = grouped.entry(host_key.clone()).or_insert_with(|| {
                let mut host_watch = watch.clone();
                host_watch.target_key = host_key.clone();
                host_watch.target = host_key;
                (host_watch, Vec::new())
            });
            slot.1.push(web_memory::HistoryBatchEntry {
                hist_id: idx + 1,
                method: entry.method.clone(),
                url: entry.url.as_str().to_owned(),
                req_bytes,
                resp_bytes,
            });
        }
        let jobs: Vec<(WebMemoryWatchTarget, Vec<web_memory::HistoryBatchEntry>)> =
            grouped.into_values().collect();
        if jobs.is_empty() {
            return Task::none();
        }
        self.chat.web_watch.in_flight = true;
        let epoch = self.project_epoch;
        let now = kibo::agents::kibo::target_memory::now_unix_secs();
        Task::perform(
            async move {
                kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "web-memory-autosync",
                    move || {
                        let mut changed = false;
                        for (watch, batch) in jobs {
                            let Ok(val) = web_memory::sync_history_batch(
                                &root,
                                &watch.target,
                                batch,
                                true,
                                true,
                                now,
                            ) else {
                                continue;
                            };
                            let captured = val
                                .get("captured_exchanges")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                            let assets_created = val
                                .get("assets_created")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                            let refs_added =
                                val.get("refs_added").and_then(Value::as_u64).unwrap_or(0);
                            let refs_pending =
                                val.get("refs_pending").and_then(Value::as_u64).unwrap_or(0);
                            let mut fetched = 0u64;
                            if watch.allow_fetch
                                && !is_passive_phase
                                && refs_pending > 0
                                && (captured > 0 || refs_added > 0)
                                && let Ok(fetch_val) = web_memory::fetch_web_assets_blocking(
                                    &root,
                                    kibo::agents::kibo::FetchAssetsParams {
                                        target: watch.target.clone(),
                                        include_cdn: watch.include_cdn,
                                        cdn_host: watch.cdn_host.clone(),
                                        include_source_maps: false,
                                        follow_nested: true,
                                        max_depth: 1,
                                        max_assets: 32,
                                        dry_run: false,
                                        explicit_urls: Vec::new(),
                                    },
                                )
                            {
                                fetched = fetch_val
                                    .get("fetched")
                                    .and_then(Value::as_u64)
                                    .unwrap_or(0);
                            }
                            if captured > 0 || assets_created > 0 || fetched > 0 {
                                changed = true;
                                if let Ok(manifest) = web_memory::load_manifest(&root, &watch.target)
                                {
                                    let _ = web_index::sync_manifest_to_index(
                                        &root, &manifest, false,
                                    );
                                }
                            }
                        }
                        changed
                    },
                )
                .await
                .unwrap_or(false)
            },
            move |changed| M::Chat(super::Action::WebMemoryAutoSyncDone { epoch, changed }),
        )
    }

    pub(super) fn tool_fetch_web_assets_async(&mut self, call: &ToolCallRequest) -> ToolDispatch {
        let action = arg_str(&call.arguments, "action").unwrap_or("collect_js");
        if action != "collect_js" {
            return err_result(call, format!("Unknown action '{action}'")).into_ready();
        }
        let Some(target) = arg_str(&call.arguments, "target")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        else {
            return err_result(call, "Missing target").into_ready();
        };
        let root = match self.web_memory_dir() {
            Ok(d) => d,
            Err(e) => return err_result(call, e).into_ready(),
        };
        let params = kibo::agents::kibo::FetchAssetsParams {
            target,
            include_cdn: arg_bool(&call.arguments, "include_cdn", true),
            cdn_host: arg_str(&call.arguments, "cdn_host")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            include_source_maps: arg_bool(&call.arguments, "include_source_maps", false),
            follow_nested: arg_bool(&call.arguments, "follow_nested", true),
            max_depth: arg_u64(&call.arguments, "max_depth")
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(1),
            max_assets: arg_usize(&call.arguments, "max_assets").unwrap_or(0),
            dry_run: arg_bool(&call.arguments, "dry_run", false),
            explicit_urls: call
                .arguments
                .get("urls")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
        };
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-fetch-web-assets",
                    move || {
                    kibo::agents::kibo::web_memory::fetch_web_assets_blocking(&root, params)
                        .map(AsyncToolPayload::Json)
                })
                .await
                .unwrap_or_else(|e| Err(format!("fetch_web_assets worker failed: {e}")));
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    pub(super) fn tool_read_web_memory_async(&self, call: &ToolCallRequest) -> ToolDispatch {
        let root = match self.web_memory_dir() {
            Ok(d) => d,
            Err(e) => return err_result(call, e).into_ready(),
        };
        let args = call.arguments.clone();
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-read-web-memory",
                    move || read_web_memory_in_dir(&root, &args).map(AsyncToolPayload::Json),
                )
                .await
                .unwrap_or_else(|e| Err(format!("read_web_memory worker failed: {e}")));
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    pub(super) fn tool_find_web_memory_async(&self, call: &ToolCallRequest) -> ToolDispatch {
        let root = match self.web_memory_dir() {
            Ok(d) => d,
            Err(e) => return err_result(call, e).into_ready(),
        };
        let args = call.arguments.clone();
        let call_id = call.id.clone();
        let tool_name = call.name.clone();
        let task = Task::perform(
            async move {
                let result = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "agent-find-web-memory",
                    move || find_web_memory_in_dir(&root, &args).map(AsyncToolPayload::Json),
                )
                .await
                .unwrap_or_else(|e| Err(format!("find_web_memory worker failed: {e}")));
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }

    fn tool_read_web_memory(&self, args: &Value) -> Result<Value, String> {
        let root = self.web_memory_dir()?;
        read_web_memory_in_dir(&root, args)
    }

    fn tool_find_web_memory(&self, args: &Value) -> Result<Value, String> {
        let root = self.web_memory_dir()?;
        find_web_memory_in_dir(&root, args)
    }

    fn tool_bug_catalog(&self, args: &Value) -> Result<Value, String> {
        use kibo::agents::kibo::{BUG_CATALOG, BugCategory, suggest_bug_classes};
        if let Some(path) = arg_str(args, "path").filter(|s| !s.trim().is_empty()) {
            let method = arg_str(args, "method").unwrap_or("GET");
            let query = arg_str(args, "query").unwrap_or("");
            let ct = arg_str(args, "content_type");
            let suggested: Vec<Value> = suggest_bug_classes(method, path, query, ct)
                .into_iter()
                .map(|b| {
                    let d = b.descriptor();
                    json!({
                        "id": d.id,
                        "label": d.label,
                        "category": d.category.id(),
                        "recommended_tool": d.recommended_tool,
                        "variants": d.variants,
                    })
                })
                .collect();
            return Ok(json!({
                "mode": "suggest",
                "method": method,
                "path": path,
                "count": suggested.len(),
                "suggested": suggested,
            }));
        }
        let cat_filter = arg_str(args, "category")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let classes: Vec<Value> = BUG_CATALOG
            .iter()
            .filter(|d| {
                cat_filter
                    .as_deref()
                    .is_none_or(|f| d.category.id() == f || d.category.label().to_ascii_lowercase().contains(f))
            })
            .map(|d| {
                json!({
                    "id": d.id,
                    "label": d.label,
                    "category": d.category.id(),
                    "category_label": d.category.label(),
                    "recommended_tool": d.recommended_tool,
                    "variants": d.variants,
                })
            })
            .collect();
        let categories: Vec<Value> = BugCategory::ALL
            .into_iter()
            .map(|c| json!({"id": c.id(), "label": c.label()}))
            .collect();
        Ok(json!({
            "mode": "catalog",
            "total_classes": classes.len(),
            "categories": categories,
            "classes": classes,
        }))
    }

    /// Permissive like `is_sensitive_memory_value`: only the session's own
    /// provider credential is refused.
    fn is_sensitive_memory_text(&self, text: &str) -> bool {
        self.chat
            .sessions
            .get(self.chat.index)
            .is_some_and(|sess| sess.contains_key(text))
    }

    /// Rejects raw HTML documents or multi-kilobyte JS/HTML body dumps pasted into
    /// `.kmem.lz4` target memory (`docs/orchestrator-recon.md` Stage 5).
    fn looks_like_raw_body_dump(text: &str) -> bool {
        let lower = text.trim_start().to_ascii_lowercase();
        if lower.contains("<!doctype html")
            || (lower.contains("<html") && lower.contains("</html>"))
            || (lower.contains("<script") && lower.contains("</script>"))
        {
            return true;
        }
        text.len() > 4096
    }

    fn parse_memory_map(
        &self,
        raw: Option<&Value>,
        field_name: &str,
    ) -> Result<std::collections::BTreeMap<String, String>, String> {
        let mut out = std::collections::BTreeMap::new();
        let Some(val) = raw else {
            return Ok(out);
        };
        let obj = val
            .as_object()
            .ok_or_else(|| format!("'{field_name}' must be a JSON object of string values."))?;
        for (k, v) in obj {
            let s = v
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| v.to_string());
            if self.is_sensitive_memory_text(k) || self.is_sensitive_memory_text(&s) {
                return Err(format!(
                    "Refusing to store sensitive secret or key in '{field_name}'."
                ));
            }
            if Self::looks_like_raw_body_dump(&s) {
                return Err(format!(
                    "Refusing to store raw HTML/JS body in '{field_name}'. Keep raw bodies in Web Memory and store only compact summary + location URL:line:col."
                ));
            }
            out.insert(k.clone(), s);
        }
        Ok(out)
    }

    fn tool_target_memory_search(&self, args: &Value) -> Result<Value, String> {
        let dir = self.target_memory_dir()?;
        search_target_memory_in_dir(&dir, args)
    }

    fn tool_target_memory_update(&mut self, args: &Value) -> Result<Value, String> {
        let dir = self.target_memory_dir()?;
        let api_key = self
            .chat
            .sessions
            .get(self.chat.index)
            .map(|sess| sess.profile.key.as_str())
            .filter(|k| !k.trim().is_empty())
            .map(str::to_owned);
        update_target_memory_in_dir(&dir, &self.project, api_key.as_deref(), args)
    }

    fn tool_workflow_status(&self) -> Result<Value, String> {
        let plan = &self.chat.sessions[self.chat.index].record.plan;
        let goals: Vec<Value> = plan
            .goals
            .iter()
            .map(|g| {
                let steps: Vec<Value> = g
                    .tasks
                    .iter()
                    .enumerate()
                    .map(|(i, (title, done))| {
                        let brief = g.briefs.get(i);
                        json!({
                            "step": i + 1,
                            "title": title,
                            "done": done,
                            "read": brief.map(|b| b.read.as_str()).unwrap_or(""),
                            "accept": brief.map(|b| b.accept.as_str()).unwrap_or(""),
                        })
                    })
                    .collect();
                json!({
                    "title": g.title,
                    "phase": format!("{:?}", g.phase),
                    "done": g.done(),
                    "total": g.tasks.len(),
                    "decisions": g.decisions,
                    "reason": g.reason,
                    "steps": steps,
                })
            })
            .collect();
        let presets: Vec<Value> = super::pentest::presets()
            .iter()
            .map(|p| json!({"name": p.name, "title": p.title, "summary": p.summary}))
            .collect();
        let s = &self.chat.sessions[self.chat.index];
        Ok(json!({
            "storage": "disk_workflow_goals",
            "workflows": goals,
            "strict_verify": s.strict_verify,
            "budget_used": s.tool_budget.used(),
            "budget_max": s.tool_budget.max_rounds(),
            "evidence_total": s.evidence_ledger.total_proofs(),
            "presets": presets
        }))
    }

    fn tool_workflow_evidence(&self) -> Result<Value, String> {
        let s = &self.chat.sessions[self.chat.index];
        let active = s.record.plan.active();
        Ok(json!({
            "active_workflow": active.map(|g| g.title.as_str()),
            "phase": active.map(super::pentest::current_phase_label),
            "strict_verify": s.strict_verify,
            "budget_used": s.tool_budget.used(),
            "budget_max": s.tool_budget.max_rounds(),
            "ledger": &s.evidence_ledger,
            "summary": s.evidence_ledger.prompt_summary(),
        }))
    }

    fn serialize_goal_json(goal: &super::plan::Goal, goal_index: usize) -> Value {
        let current_step = goal.first_pending_index().map(|i| i + 1);
        let sub_goals: Vec<Value> = goal
            .tasks
            .iter()
            .enumerate()
            .map(|(i, (title, done))| {
                let brief = goal.briefs.get(i);
                json!({
                    "step": i + 1,
                    "title": title,
                    "done": done,
                    "is_current": current_step == Some(i + 1),
                    "accept": brief.map(|b| b.accept.as_str()).unwrap_or(""),
                    "read": brief.map(|b| b.read.as_str()).unwrap_or(""),
                    "evidence": brief.map(|b| b.evidence.as_str()).unwrap_or(""),
                })
            })
            .collect();
        json!({
            "goal_index": goal_index,
            "title": goal.title,
            "phase": goal.phase_str(),
            "reason": goal.reason,
            "decisions": goal.decisions,
            "done": goal.done(),
            "total": goal.tasks.len(),
            "current_step": current_step,
            "sub_goals": sub_goals,
        })
    }

    fn tool_create_goal(&mut self, args: &Value) -> Result<Value, String> {
        let title = arg_str(args, "title")
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or("Missing non-empty 'title' for create_goal.")?;
        let reason = arg_str(args, "reason").map(str::trim).unwrap_or("");
        let decisions: Vec<String> = args
            .get("decisions")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let si = self.chat.index;
        let s = &mut self.chat.sessions[si];
        s.record
            .plan
            .auto_cancel_active("Superseded by a new goal.");
        let goal = super::plan::Goal::new_running(
            title.to_owned(),
            Vec::new(),
            Vec::new(),
            decisions,
            reason,
        );
        s.record.plan.goals.push(goal);
        let goal_index = s.record.plan.goals.len();
        s.workflow_active = true;
        s.orchestration.dismissed_goal_index = None;
        s.mark_goal_started();
        let goal_json = s
            .record
            .plan
            .goals
            .last()
            .map(|g| Self::serialize_goal_json(g, goal_index))
            .unwrap_or(Value::Null);
        Ok(json!({
            "created": true,
            "goal": goal_json,
            "next_action": "Now call `create_sub_goals` to define the ordered sub-goals needed to achieve this goal before starting execution."
        }))
    }

    fn tool_read_goal(&self, args: &Value) -> Result<Value, String> {
        let include_history = args
            .get("include_history")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let si = self.chat.index;
        let s = &self.chat.sessions[si];
        let active_goal = s.record.plan.current().map(|g| {
            let idx = s.record.plan.goals.len();
            Self::serialize_goal_json(g, idx)
        });
        let mut out = json!({
            "active": active_goal.is_some(),
            "goal": active_goal,
            "total_goals": s.record.plan.goals.len(),
        });
        if include_history {
            let history: Vec<Value> = s
                .record
                .plan
                .goals
                .iter()
                .enumerate()
                .map(|(i, g)| Self::serialize_goal_json(g, i + 1))
                .collect();
            if let Some(obj) = out.as_object_mut() {
                obj.insert("goals".into(), Value::Array(history));
            }
        }
        Ok(out)
    }

    fn tool_update_goal(&mut self, args: &Value) -> Result<Value, String> {
        let si = self.chat.index;
        let s = &mut self.chat.sessions[si];
        let goal_index = s.record.plan.goals.len();
        let g = s
            .record
            .plan
            .current_mut()
            .ok_or("No active goal to update. Call `create_goal` first.")?;

        let mut updated = false;
        if let Some(title) = arg_str(args, "title").map(str::trim).filter(|t| !t.is_empty()) {
            g.title = title.to_owned();
            updated = true;
        }
        if let Some(decision) = arg_str(args, "decision")
            .map(str::trim)
            .filter(|d| !d.is_empty())
        {
            g.decisions.push(decision.to_owned());
            updated = true;
        }
        let reason_override = arg_str(args, "reason").map(str::trim);
        if let Some(phase_str) = arg_str(args, "phase") {
            let next_phase = match phase_str {
                "running" => super::plan::Phase::Running,
                "paused" => super::plan::Phase::Paused,
                "blocked" => super::plan::Phase::Blocked,
                other => {
                    return Err(format!(
                        "Unsupported phase '{other}'. Use 'running', 'paused', or 'blocked'."
                    ));
                }
            };
            let note = reason_override.unwrap_or(&g.reason).to_owned();
            if next_phase == super::plan::Phase::Running {
                g.clear_stall();
            }
            g.transition(next_phase, &note);
            updated = true;
        } else if let Some(reason) = reason_override {
            g.reason = reason.to_owned();
            updated = true;
        }
        if !updated {
            return Err(
                "Provide at least one field to update: 'title', 'phase', 'reason', or 'decision'."
                    .into(),
            );
        }
        let goal_json = Self::serialize_goal_json(g, goal_index);
        Ok(json!({
            "updated": true,
            "goal": goal_json,
        }))
    }

    fn tool_finish_goal(&mut self, args: &Value) -> Result<Value, String> {
        let summary = arg_str(args, "summary")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("Missing non-empty 'summary' for finish_goal.")?;
        let si = self.chat.index;
        let s = &mut self.chat.sessions[si];
        let goal_index = s.record.plan.goals.len();
        let g = s
            .record
            .plan
            .current_mut()
            .ok_or("No active goal to finish.")?;

        if g.tasks.is_empty() {
            return Err(
                "Cannot finish goal before defining and completing sub-goals. Call `create_sub_goals` first."
                    .into(),
            );
        }
        let incomplete: Vec<String> = g
            .tasks
            .iter()
            .enumerate()
            .filter(|(_, (_, done))| !*done)
            .map(|(i, (title, _))| format!("#{} ({title})", i + 1))
            .collect();
        if !incomplete.is_empty() {
            return Err(format!(
                "Cannot finish goal: {} sub-goal(s) still incomplete: {}. Complete each sub-goal with `finish_sub_goal` first.",
                incomplete.len(),
                incomplete.join(", ")
            ));
        }

        g.transition(super::plan::Phase::Completed, summary);
        let goal_json = Self::serialize_goal_json(g, goal_index);
        s.freeze_goal_usage();
        s.workflow_active = false;
        Ok(json!({
            "finished": true,
            "goal": goal_json,
            "next_action": "All sub-goals and the goal are finished. Now write a clear summary for the user explaining what was accomplished, without mentioning internal goal or sub-goal tools."
        }))
    }

    fn tool_delete_goal(&mut self, args: &Value) -> Result<Value, String> {
        let si = self.chat.index;
        let s = &mut self.chat.sessions[si];
        if s.record.plan.goals.is_empty() {
            return Err("No goals exist to delete.".into());
        }
        let idx = match arg_usize(args, "goal_index") {
            Some(n) => {
                let zero = n
                    .checked_sub(1)
                    .ok_or("goal_index must be 1 or greater.")?;
                if zero >= s.record.plan.goals.len() {
                    return Err(format!(
                        "goal_index {n} is out of range (total goals: {}).",
                        s.record.plan.goals.len()
                    ));
                }
                zero
            }
            None => s.record.plan.goals.len() - 1,
        };
        let removed = s.record.plan.goals.remove(idx);
        let reason = arg_str(args, "reason").map(str::trim).unwrap_or("");
        if s.record.plan.current().is_none() {
            s.freeze_goal_usage();
            s.workflow_active = false;
        }
        Ok(json!({
            "deleted": true,
            "deleted_goal_index": idx + 1,
            "deleted_title": removed.title,
            "reason": reason,
            "remaining_goals": s.record.plan.goals.len(),
        }))
    }

    fn tool_create_sub_goals(&mut self, args: &Value) -> Result<Value, String> {
        let arr = args
            .get("sub_goals")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .ok_or("Provide a non-empty 'sub_goals' array.")?;
        let replace = args
            .get("replace")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut parsed: Vec<(String, super::plan::Brief)> = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let title = item
                .get("title")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| format!("sub_goals[{i}] is missing a non-empty 'title'."))?;
            let mut brief = super::plan::Brief::manual(title);
            if let Some(accept) = item
                .get("accept")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                brief.accept = accept.to_owned();
            }
            if let Some(read) = item
                .get("read")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                brief.read = read.to_owned();
            }
            parsed.push((title.to_owned(), brief));
        }

        let si = self.chat.index;
        let s = &mut self.chat.sessions[si];
        let goal_index = s.record.plan.goals.len();
        let g = s
            .record
            .plan
            .current_mut()
            .ok_or("No active goal. Call `create_goal` before `create_sub_goals`.")?;

        if replace {
            g.tasks.clear();
            g.briefs.clear();
        } else {
            g.align_briefs();
        }
        let added_count = parsed.len();
        for (title, brief) in parsed {
            g.tasks.push((title, false));
            g.briefs.push(brief);
        }
        g.clear_stall();
        let first_step = g.first_pending_index().map(|i| i + 1);
        let goal_json = Self::serialize_goal_json(g, goal_index);
        s.workflow_active = true;
        s.orchestration.dismissed_goal_index = None;
        Ok(json!({
            "added": added_count,
            "replaced": replace,
            "goal": goal_json,
            "next_action": match first_step {
                Some(step) => format!("Call `read_sub_goal(step={step})` and execute sub-goal #{step} to completion, then call `finish_sub_goal(step={step})` before moving to the next sub-goal."),
                None => "All sub-goals are completed. Call `finish_goal` now.".to_owned(),
            }
        }))
    }

    fn tool_read_sub_goal(&self, args: &Value) -> Result<Value, String> {
        let si = self.chat.index;
        let s = &self.chat.sessions[si];
        let g = s
            .record
            .plan
            .current()
            .ok_or("No active goal. Call `create_goal` first.")?;
        if g.tasks.is_empty() {
            return Err(
                "Active goal has no sub-goals yet. Call `create_sub_goals` first.".into(),
            );
        }
        let first_pending = g.first_pending_index();
        let idx = match arg_usize(args, "step") {
            Some(step) => {
                let zero = step.checked_sub(1).ok_or("step must be 1 or greater.")?;
                if zero >= g.tasks.len() {
                    return Err(format!(
                        "Sub-goal step {step} is out of range (1..={}).",
                        g.tasks.len()
                    ));
                }
                zero
            }
            None => match first_pending {
                Some(i) => i,
                None => {
                    return Ok(json!({
                        "all_sub_goals_done": true,
                        "done": g.done(),
                        "total": g.tasks.len(),
                        "next_action": "All sub-goals are completed. Call `finish_goal` with a summary now."
                    }));
                }
            },
        };
        let (title, done) = &g.tasks[idx];
        let brief = g.briefs.get(idx);
        Ok(json!({
            "step": idx + 1,
            "title": title,
            "done": done,
            "is_current": first_pending == Some(idx),
            "accept": brief.map(|b| b.accept.as_str()).unwrap_or(""),
            "read": brief.map(|b| b.read.as_str()).unwrap_or(""),
            "evidence": brief.map(|b| b.evidence.as_str()).unwrap_or(""),
            "done_count": g.done(),
            "total": g.tasks.len(),
            "remaining": g.tasks.len().saturating_sub(g.done()),
        }))
    }

    fn tool_update_sub_goal(&mut self, args: &Value) -> Result<Value, String> {
        let step = arg_usize(args, "step").ok_or("Missing 1-based 'step' for update_sub_goal.")?;
        let idx = step.checked_sub(1).ok_or("step must be 1 or greater.")?;
        let si = self.chat.index;
        let s = &mut self.chat.sessions[si];
        let g = s
            .record
            .plan
            .current_mut()
            .ok_or("No active goal. Call `create_goal` first.")?;
        g.align_briefs();
        if idx >= g.tasks.len() {
            return Err(format!(
                "Sub-goal step {step} is out of range (1..={}).",
                g.tasks.len()
            ));
        }

        let mut updated = false;
        if let Some(title) = arg_str(args, "title").map(str::trim).filter(|t| !t.is_empty()) {
            g.tasks[idx].0 = title.to_owned();
            updated = true;
        }
        if let Some(accept) = arg_str(args, "accept").map(str::trim) {
            g.briefs[idx].accept = accept.to_owned();
            updated = true;
        }
        if let Some(read) = arg_str(args, "read").map(str::trim) {
            g.briefs[idx].read = read.to_owned();
            updated = true;
        }
        if let Some(evidence) = arg_str(args, "evidence").map(str::trim) {
            g.briefs[idx].evidence = evidence.to_owned();
            updated = true;
        }
        if let Some(done) = args.get("done").and_then(Value::as_bool) {
            if g.tasks[idx].1 != done {
                g.tasks[idx].1 = done;
                g.clear_stall();
            }
            updated = true;
        }
        if !updated {
            return Err(
                "Provide at least one field to update: 'title', 'accept', 'read', 'evidence', or 'done'."
                    .into(),
            );
        }

        let (title, done) = &g.tasks[idx];
        let brief = &g.briefs[idx];
        Ok(json!({
            "updated": true,
            "step": step,
            "title": title,
            "done": done,
            "accept": brief.accept,
            "read": brief.read,
            "evidence": brief.evidence,
            "done_count": g.done(),
            "total": g.tasks.len(),
        }))
    }

    fn tool_finish_sub_goal(&mut self, args: &Value) -> Result<Value, String> {
        let si = self.chat.index;
        let s = &mut self.chat.sessions[si];
        let g = s
            .record
            .plan
            .current_mut()
            .ok_or("No active goal. Call `create_goal` first.")?;
        g.align_briefs();
        if g.tasks.is_empty() {
            return Err(
                "Active goal has no sub-goals yet. Call `create_sub_goals` first.".into(),
            );
        }
        let idx = match arg_usize(args, "step") {
            Some(step) => {
                let zero = step.checked_sub(1).ok_or("step must be 1 or greater.")?;
                if zero >= g.tasks.len() {
                    return Err(format!(
                        "Sub-goal step {step} is out of range (1..={}).",
                        g.tasks.len()
                    ));
                }
                zero
            }
            None => g
                .first_pending_index()
                .ok_or("All sub-goals are already finished. Call `finish_goal` now.")?,
        };

        g.tasks[idx].1 = true;
        if let Some(evidence) = arg_str(args, "evidence")
            .map(str::trim)
            .filter(|e| !e.is_empty())
        {
            g.briefs[idx].evidence = evidence.to_owned();
        } else if g.briefs[idx].evidence.is_empty() {
            g.briefs[idx].evidence = "Completed by agent".into();
        }
        g.clear_stall();

        let finished_title = g.tasks[idx].0.clone();
        let next_idx = g.first_pending_index();
        let next_sub_goal = next_idx.map(|ni| {
            let brief = g.briefs.get(ni);
            json!({
                "step": ni + 1,
                "title": g.tasks[ni].0,
                "accept": brief.map(|b| b.accept.as_str()).unwrap_or(""),
                "read": brief.map(|b| b.read.as_str()).unwrap_or(""),
            })
        });
        let all_done = next_idx.is_none();
        let next_action = match next_idx {
            Some(ni) => format!(
                "Proceed to sub-goal #{}: {}. Complete it before moving further.",
                ni + 1,
                g.tasks[ni].0
            ),
            None => "All sub-goals are finished! Call `finish_goal(summary=...)` now, then summarize your work for the user without mentioning internal goal tools.".to_owned(),
        };
        Ok(json!({
            "finished_step": idx + 1,
            "title": finished_title,
            "done": g.done(),
            "total": g.tasks.len(),
            "remaining": g.tasks.len().saturating_sub(g.done()),
            "all_sub_goals_done": all_done,
            "next_sub_goal": next_sub_goal,
            "next_action": next_action,
        }))
    }

    fn tool_delete_sub_goal(&mut self, args: &Value) -> Result<Value, String> {
        let step = arg_usize(args, "step").ok_or("Missing 1-based 'step' for delete_sub_goal.")?;
        let idx = step.checked_sub(1).ok_or("step must be 1 or greater.")?;
        let si = self.chat.index;
        let s = &mut self.chat.sessions[si];
        let g = s
            .record
            .plan
            .current_mut()
            .ok_or("No active goal. Call `create_goal` first.")?;
        g.align_briefs();
        if idx >= g.tasks.len() {
            return Err(format!(
                "Sub-goal step {step} is out of range (1..={}).",
                g.tasks.len()
            ));
        }
        let (deleted_title, _) = g.tasks.remove(idx);
        if idx < g.briefs.len() {
            g.briefs.remove(idx);
        }
        g.clear_stall();
        let remaining_sub_goals: Vec<Value> = g
            .tasks
            .iter()
            .enumerate()
            .map(|(i, (t, d))| json!({"step": i + 1, "title": t, "done": d}))
            .collect();
        Ok(json!({
            "deleted_step": step,
            "deleted_title": deleted_title,
            "done": g.done(),
            "total": g.tasks.len(),
            "sub_goals": remaining_sub_goals,
        }))
    }

    #[allow(dead_code)]
    fn tool_workflow_update(&mut self, args: &Value) -> Result<Value, String> {
        let action = arg_str(args, "action").ok_or("Missing workflow action.")?;
        let si = self.chat.index;
        let out = {
            let s = &mut self.chat.sessions[si];
            s.workflow_active = true;
            match action {
                "start" => {
                    let target = arg_str(args, "target")
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .ok_or("Missing workflow target preset name or objective.")?;
                    // Auto-renew: cancel an unfinished goal so the new workflow
                    // starts without a manual cancellation step.
                    s.record
                        .plan
                        .auto_cancel_active("Superseded by a new workflow (auto-renew).");
                    let goal = super::pentest::build_workflow_goal(target);
                    let step_count = goal.tasks.len();
                    let title = goal.title.clone();
                    let strict = args
                        .get("strict_verify")
                        .and_then(Value::as_bool)
                        .unwrap_or_else(|| super::pentest::preset_uses_strict_verify(target));
                    s.strict_verify = strict;
                    s.record.plan.goals.push(goal);
                    json!({
                        "started": true,
                        "title": title,
                        "steps": step_count,
                        "strict_verify": strict,
                        "procedure": super::pentest::find_preset(target).map(|p| p.procedure),
                    })
                }
                "add_step" => {
                    let note = arg_str(args, "note")
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .ok_or("Missing step description in 'note'.")?;
                    s.record
                        .plan
                        .command(&format!("add {note}"))
                        .map_err(str::to_owned)?;
                    json!({"added": note})
                }
                "complete_step" => {
                    let step = arg_usize(args, "step").ok_or("Missing 1-based step number.")?;
                    s.record
                        .plan
                        .command(&format!("done {step}"))
                        .map_err(str::to_owned)?;
                    json!({"completed_step": step})
                }
                "undo_step" => {
                    let step = arg_usize(args, "step").ok_or("Missing 1-based step number.")?;
                    s.record
                        .plan
                        .command(&format!("undo {step}"))
                        .map_err(str::to_owned)?;
                    json!({"reopened_step": step})
                }
                "decision" => {
                    let note = arg_str(args, "note")
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .ok_or("Missing decision 'note'.")?;
                    s.record
                        .plan
                        .command(&format!("decision {note}"))
                        .map_err(str::to_owned)?;
                    json!({"recorded_decision": note})
                }
                "pause" | "resume" | "cancel" => {
                    s.record.plan.command(action).map_err(str::to_owned)?;
                    json!({"status": action})
                }
                "complete" => {
                    let summary =
                        arg_str(args, "note").unwrap_or("Completed with verified evidence.");
                    s.record
                        .plan
                        .command(&format!("complete {summary}"))
                        .map_err(str::to_owned)?;
                    json!({"status": "completed", "summary": summary})
                }
                other => return Err(format!("Unknown workflow_update action '{other}'.")),
            }
        };
        let mut out = out;
        if let Some(obj) = out.as_object_mut() {
            obj.insert("storage".into(), json!("disk_workflow_goals"));
        }
        Ok(out)
    }

    fn tool_delegate_pentest_task_async(&self, call: &ToolCallRequest) -> ToolDispatch {
        let mut specs_list: Vec<(String, String, String)> = Vec::new();
        if let Some(tasks_arr) = call.arguments.get("tasks").and_then(Value::as_array) {
            for (idx, item) in tasks_arr.iter().enumerate() {
                if let Some(goal) = item
                    .get("goal")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let ctx = item
                        .get("context")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_owned();
                    let role = item
                        .get("role")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("Specialist #{}", idx + 1));
                    specs_list.push((role, goal.to_owned(), ctx));
                }
            }
        }
        let is_parallel_request = call.arguments.get("tasks").is_some();
        if specs_list.is_empty()
            && let Some(goal) = arg_str(&call.arguments, "goal")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        {
            let context = arg_str(&call.arguments, "context")
                .unwrap_or("")
                .trim()
                .to_owned();
            let role = arg_str(&call.arguments, "role")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Read-Only Specialist")
                .to_owned();
            specs_list.push((role, goal, context));
        }
        if specs_list.is_empty() {
            return err_result(
                call,
                "Missing 'goal' or non-empty 'tasks' array for delegated pentest subagent(s).",
            )
            .into_ready();
        }
        let mode = arg_str(&call.arguments, "mode")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("readonly");
        let (allow_memory_write, allow_network_test) = match mode {
            "readonly" => (false, false),
            "memory_write" => (true, false),
            "active_test" => (true, true),
            other => {
                return err_result(
                    call,
                    format!("Unknown subagent mode '{other}'. Expected 'readonly', 'memory_write', or 'active_test'."),
                )
                .into_ready();
            }
        };
        let s = &self.chat.sessions[self.chat.index];
        if allow_network_test
            && !matches!(
                s.phase_guard.phase,
                kibo::agents::orchestrator::OrchestratorPhase::Full
                    | kibo::agents::orchestrator::OrchestratorPhase::Testing
            )
        {
            return err_result(
                call,
                format!(
                    "Subagent mode 'active_test' is not permitted in phase {}. Switch to Testing or Full phase (or use mode='readonly' / 'memory_write').",
                    s.phase_guard.phase.short_label()
                ),
            )
            .into_ready();
        }
        let cli_login = if s.profile.provider.cli().is_some() {
            match s.login.clone() {
                Some(login) => Some(login),
                None => {
                    return err_result(
                        call,
                        "Allow access to your CLI login in Provider before delegating subagents.",
                    )
                    .into_ready();
                }
            }
        } else {
            None
        };
        let mut sub_profile: Profile = s.profile.clone();
        sub_profile.stream = false;
        let remaining_active = s
            .max_active_requests
            .map_or(usize::MAX, |max| max.saturating_sub(s.active_requests_used));
        let api_key = (!s.profile.key.trim().is_empty()).then(|| s.profile.key.to_string());
        let snapshot = Arc::new(SubagentSnapshot {
            project: Arc::new(self.project.clone()),
            project_name: self.name.clone(),
            web_memory_dir: self.web_memory_dir().ok(),
            target_memory_dir: self.target_memory_dir().ok(),
            library: std::sync::Mutex::new(s.record.library.clone()),
            intruder_tabs: self.tool_list_intruder_tabs().unwrap_or_else(|_| json!({"tabs": []})),
            intruder_attacks: self
                .tool_list_intruder_attacks()
                .unwrap_or_else(|_| json!({"attacks": []})),
            allow_memory_write,
            allow_network_test,
            allow_out_of_scope: s.autonomy_policy
                == kibo::agents::runtime::AutonomyPolicy::AutoTest,
            api_key,
            active_requests_budget: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(
                remaining_active,
            )),
            active_requests_used: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        let call_id = call.id.clone();
        let tool_name = call.name.clone();

        let task = Task::perform(
            async move {
                let result = if !is_parallel_request && specs_list.len() == 1 {
                    let (_, goal, context) = specs_list.remove(0);
                    run_readonly_pentest_subagent(
                        sub_profile,
                        cli_login,
                        snapshot,
                        goal,
                        context,
                    )
                    .await
                    .map(AsyncToolPayload::Json)
                } else {
                    let cap = max_parallel_subagents().max(1);
                    let mut pending: std::collections::VecDeque<(usize, String, String, String)> =
                        specs_list
                            .into_iter()
                            .enumerate()
                            .map(|(idx, (role, goal, context))| (idx, role, goal, context))
                            .collect();
                    let mut set = tokio::task::JoinSet::new();
                    let spawn_one = |set: &mut tokio::task::JoinSet<_>,
                                     item: (usize, String, String, String)| {
                        let (idx, role, goal, context) = item;
                        let prof = sub_profile.clone();
                        let login = cli_login.clone();
                        let snap = Arc::clone(&snapshot);
                        let goal_clone = goal.clone();
                        let role_clone = role.clone();
                        set.spawn(async move {
                            let res = run_readonly_pentest_subagent(
                                prof, login, snap, goal_clone, context,
                            )
                            .await;
                            (idx, role_clone, goal, res)
                        });
                    };
                    while set.len() < cap {
                        let Some(next) = pending.pop_front() else {
                            break;
                        };
                        spawn_one(&mut set, next);
                    }
                    let mut collected: Vec<(usize, Value)> = Vec::new();
                    while let Some(joined) = set.join_next().await {
                        if let Some(next) = pending.pop_front() {
                            spawn_one(&mut set, next);
                        }
                        match joined {
                            Ok((idx, role, goal, Ok(val))) => {
                                collected.push((
                                    idx,
                                    json!({
                                        "index": idx,
                                        "role": role,
                                        "goal": goal,
                                        "ok": true,
                                        "result": val,
                                    }),
                                ));
                            }
                            Ok((idx, role, goal, Err(err))) => {
                                collected.push((
                                    idx,
                                    json!({
                                        "index": idx,
                                        "role": role,
                                        "goal": goal,
                                        "ok": false,
                                        "error": err,
                                    }),
                                ));
                            }
                            Err(join_err) => {
                                collected.push((
                                    usize::MAX,
                                    json!({
                                        "ok": false,
                                        "error": format!("Subagent task panicked/cancelled: {join_err}"),
                                    }),
                                ));
                            }
                        }
                    }
                    collected.sort_by_key(|(idx, _)| *idx);
                    let results: Vec<Value> = collected.into_iter().map(|(_, v)| v).collect();
                    Ok(AsyncToolPayload::Json(json!({
                        "mode": "parallel",
                        "concurrency_cap": cap,
                        "completed_tasks": results.len(),
                        "tasks": results,
                    })))
                };
                AsyncToolOutcome {
                    call_id,
                    tool_name,
                    result,
                }
            },
            |out| M::Chat(super::Action::ToolDone(out)),
        );
        ToolDispatch::Pending {
            task,
            ui_task: None,
        }
    }
}

pub(super) struct SubagentSnapshot {
    pub(super) project: Arc<Project>,
    pub(super) project_name: String,
    pub(super) web_memory_dir: Option<std::path::PathBuf>,
    pub(super) target_memory_dir: Option<std::path::PathBuf>,
    pub(super) library: std::sync::Mutex<super::library::Library>,
    pub(super) intruder_tabs: Value,
    pub(super) intruder_attacks: Value,
    pub(super) allow_memory_write: bool,
    pub(super) allow_network_test: bool,
    pub(super) allow_out_of_scope: bool,
    pub(super) api_key: Option<String>,
    pub(super) active_requests_budget: Arc<std::sync::atomic::AtomicUsize>,
    pub(super) active_requests_used: Arc<std::sync::atomic::AtomicUsize>,
}

async fn run_readonly_pentest_subagent(
    profile: Profile,
    cli_login: Option<kibo::agents::subscription::Login>,
    snapshot: Arc<SubagentSnapshot>,
    goal: String,
    context: String,
) -> Result<Value, String> {
    let sys = match (snapshot.allow_memory_write, snapshot.allow_network_test) {
        (true, true) => {
            "You are an isolated Kibo security testing subagent. \
             You have Kibo's read-only inspection tools, `save_memory` (for recording facts, matrix cells, and `record_test` verdicts), \
             and `test_endpoint` (for in-scope HTTP testing). Respect Project::scope, never spawn nested subagents, \
             and never invent history IDs, endpoints, or issues. Return a concise, evidence-backed summary."
        }
        (true, false) => {
            "You are an isolated Kibo security analysis subagent with memory-write access. \
             Inspect the supplied project snapshot, target memory, and web memory via Kibo's listed read-only tools, \
             and record verified facts/endpoints/matrix entries via `save_memory`. You cannot make network requests or spawn nested subagents. \
             Return a concise, evidence-backed summary."
        }
        _ => {
            "You are an isolated Kibo read-only security analysis subagent. \
             Inspect the supplied project snapshot, target memory, and web memory strictly via Kibo's listed read-only tools. \
             You cannot mutate workspace state, make network requests, or spawn further subagents. \
             Never invent history IDs, endpoints, or issues. Return a concise, evidence-backed summary."
        }
    };
    let user_msg = if context.is_empty() {
        format!("Subagent objective:\n{goal}")
    } else {
        format!("Subagent objective:\n{goal}\n\nContext:\n{context}")
    };
    let mut turns = vec![ChatTurn::System(sys.to_owned()), ChatTurn::User(user_msg)];
    let specs = kibo::agents::tools::subagent_tool_specs(
        snapshot.allow_memory_write,
        snapshot.allow_network_test,
    );
    let mut budget = IterationBudget::new(SUBAGENT_MAX_ROUNDS);
    let mut guardrails = ToolGuardrails::default();
    let mut ledger = VerificationLedger::default();
    let mut executed_tools: Vec<String> = Vec::new();
    const SUBAGENT_CONTEXT_BYTES: usize = 128 * 1024;
    static SUBAGENT_SLOTS: std::sync::LazyLock<tokio::sync::Semaphore> =
        std::sync::LazyLock::new(|| {
            tokio::sync::Semaphore::new(kibo::agents::runtime::MAX_CONCURRENT_SUBAGENTS)
        });
    let _subagent_permit = SUBAGENT_SLOTS
        .acquire()
        .await
        .map_err(|_| "Subagent queue closed.".to_owned())?;

    loop {
        if !budget.consume() {
            let summary = if budget.take_grace_call() {
                let grace_reply = if let Some(login) = cli_login.as_ref() {
                    login
                        .request_with_tools(&profile, &turns, &[])
                        .map_err(|e| format!("Subagent CLI wrap-up build failed: {e}"))?
                        .run()
                        .await
                } else {
                    Call::chat_with_tools(&profile, &turns, &[])
                        .map_err(|e| format!("Subagent wrap-up failed: {e}"))?
                        .with_project_network(&snapshot.project)
                        .run_metered_retrying(
                            &mut kibo::agents::providers::Usage::default(),
                            |_| {},
                            kibo::agents::providers::RATE_LIMIT_DELAYS,
                            |_, _| {},
                        )
                        .await
                };
                match grace_reply {
                    Ok(Reply::Text(t)) if !is_repetition_dominated(&t) => t,
                    _ => "Subagent reached max iteration budget.".to_owned(),
                }
            } else {
                "Subagent reached max iteration budget.".to_owned()
            };
            return Ok(json!({
                "status": "budget_exhausted",
                "iterations_used": budget.used(),
                "tools_called": executed_tools,
                "active_requests_used": snapshot.active_requests_used.load(std::sync::atomic::Ordering::Relaxed),
                "summary": summary,
            }));
        }

        let _ = compact_agent_turns(&mut turns, SUBAGENT_CONTEXT_BYTES, sys, &ledger);
        let reply = if let Some(login) = cli_login.as_ref() {
            login
                .request_with_tools(&profile, &turns, &specs)
                .map_err(|e| format!("Subagent CLI build failed: {e}"))?
                .run()
                .await
                .map_err(|e| format!("Subagent CLI request failed: {e}"))?
        } else {
            let req = Call::chat_with_tools(&profile, &turns, &specs)
                .map_err(|e| format!("Subagent API build failed: {e}"))?
                .with_project_network(&snapshot.project);
            req.run_metered_retrying(
                &mut kibo::agents::providers::Usage::default(),
                |_| {},
                kibo::agents::providers::RATE_LIMIT_DELAYS,
                |_, _| {},
            )
            .await
            .map_err(|e| format!("Subagent request failed: {e}"))?
        };
        match reply {
            Reply::Text(text) => {
                let safe_summary = if is_repetition_dominated(&text) {
                    "Subagent reply stopped due to repetition loop.".to_owned()
                } else {
                    text
                };
                return Ok(json!({
                    "status": "completed",
                    "iterations_used": budget.used(),
                    "tools_called": executed_tools,
                    "active_requests_used": snapshot.active_requests_used.load(std::sync::atomic::Ordering::Relaxed),
                    "summary": safe_summary,
                }));
            }
            Reply::Status(code) => {
                return Ok(json!({
                    "status": "completed",
                    "iterations_used": budget.used(),
                    "tools_called": executed_tools,
                    "active_requests_used": snapshot.active_requests_used.load(std::sync::atomic::Ordering::Relaxed),
                    "summary": format!("HTTP {code}"),
                }));
            }
            Reply::ToolCalls { text, calls } => {
                let deduped = ToolGuardrails::deduplicate_batch(calls);
                turns.push(ChatTurn::Assistant {
                    text,
                    tool_calls: deduped.clone(),
                });
                for tc in deduped {
                    let (ok, mut content) = if let Err(reg_err) =
                        kibo::agents::tools::validate_tool_call_against_registry(&tc, &specs)
                    {
                        (false, cap_tool_json(json!({"error": reg_err})))
                    } else {
                        match guardrails.before_call(&tc) {
                            GuardrailDecision::Steer(msg) => {
                                (false, cap_tool_json(json!({"guardrail_steer": msg})))
                            }
                            decision => {
                                executed_tools.push(tc.name.clone());
                                let (ok, mut body) = if tc.name == "test_endpoint" {
                                    if !snapshot.allow_network_test {
                                        (
                                            false,
                                            cap_tool_json(json!({"error": "Tool 'test_endpoint' requires delegate_pentest_task mode='active_test'."})),
                                        )
                                    } else {
                                        let snap = Arc::clone(&snapshot);
                                        let args = tc.arguments.clone();
                                        kibo::core::resource_pool::spawn_blocking_managed(
                                            kibo::core::resource_pool::ThreadClass::Io,
                                            "subagent-test-endpoint",
                                            move || execute_subagent_test_endpoint(&snap, &args),
                                        )
                                        .await
                                        .unwrap_or_else(|e| {
                                            (
                                                false,
                                                cap_tool_json(json!({"error": format!("Subagent HTTP test worker failed: {e}")})),
                                            )
                                        })
                                    }
                                } else {
                                    execute_readonly_snapshot_tool(
                                        &snapshot,
                                        &tc.name,
                                        &tc.arguments,
                                    )
                                };
                                if let GuardrailDecision::Warn(warn) = decision {
                                    body.push('\n');
                                    body.push_str(&warn);
                                }
                                (ok, body)
                            }
                        }
                    };
                    ledger.record_tool_outcome(&tc.name, ok, &content);
                    let after = guardrails.after_call(&tc, ok, &content);
                    if let Some(stub) = after.content_override {
                        content = stub;
                    }
                    if let Some(notice) = after.notice {
                        content.push('\n');
                        content.push_str(&notice);
                    }
                    turns.push(ChatTurn::Tool {
                        call_id: tc.id,
                        name: tc.name,
                        content,
                    });
                }
            }
        }
    }
}

pub(super) fn execute_readonly_snapshot_tool(
    snapshot: &SubagentSnapshot,
    name: &str,
    args: &Value,
) -> (bool, String) {
    let project = &snapshot.project;
    let project_name = snapshot.project_name.as_str();
    let res: Result<Value, String> = match name {
        "save_memory" => {
            if !snapshot.allow_memory_write {
                Err("Tool 'save_memory' requires delegate_pentest_task mode='memory_write' or 'active_test'.".to_owned())
            } else {
                let mut patched = args.clone();
                if let Some(obj) = patched.as_object_mut()
                    && !obj.contains_key("action")
                {
                    obj.insert("action".into(), json!("add_fact"));
                }
                snapshot
                    .target_memory_dir
                    .as_deref()
                    .ok_or_else(|| "Target memory directory unavailable.".to_owned())
                    .and_then(|dir| {
                        update_target_memory_in_dir(
                            dir,
                            project,
                            snapshot.api_key.as_deref(),
                            &patched,
                        )
                    })
            }
        }
        "read_memory" => snapshot
            .target_memory_dir
            .as_deref()
            .ok_or_else(|| "Target memory directory unavailable.".to_owned())
            .and_then(|dir| search_target_memory_in_dir(dir, &normalize_read_memory_args(args))),
        "find_memory" => snapshot
            .target_memory_dir
            .as_deref()
            .ok_or_else(|| "Target memory directory unavailable.".to_owned())
            .and_then(|dir| search_target_memory_in_dir(dir, &normalize_find_memory_args(args))),
        "read_web_memory" => snapshot
            .web_memory_dir
            .as_deref()
            .ok_or_else(|| "Web memory directory unavailable.".to_owned())
            .and_then(|dir| read_web_memory_in_dir(dir, args)),
        "find_web_memory" => snapshot
            .web_memory_dir
            .as_deref()
            .ok_or_else(|| "Web memory directory unavailable.".to_owned())
            .and_then(|dir| find_web_memory_in_dir(dir, args)),
        "search_http_proxy" => search_http_proxy_in_project(project, args),
        "search_websocket_proxy" => search_websocket_proxy_in_project(project, args),
        "get_http_full" => get_http_full_in_project(project, args),
        "get_websocket_full" => get_websocket_full_in_project(project, args),
        "list_intruder_tabs" => Ok(snapshot.intruder_tabs.clone()),
        "list_intruder_attacks" => Ok(snapshot.intruder_attacks.clone()),
        "await_engine_task" | "get_intruder_results" | "get_intruder_result_detail" => Err(format!(
            "Tool '{name}' requires live UI attack state; call it from the parent orchestrator, or inspect `list_intruder_tabs` / `list_intruder_attacks`."
        )),
        "read_skill" => {
            let skill_name = arg_str(args, "name")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Missing skill name.".to_owned());
            skill_name.and_then(|sn| {
                snapshot
                    .library
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .read_approved_skill(sn)
                    .map(|(resolved_name, scope, version_count, procedure)| {
                        json!({
                            "name": resolved_name,
                            "scope": scope,
                            "version_count": version_count,
                            "procedure": procedure,
                        })
                    })
                    .ok_or_else(|| format!("Approved skill '{sn}' not found (or disabled)."))
            })
        }
        "get_project_info" => Ok(json!({
            "name": project_name,
            "http_entries": project.entries.len(),
            "scope_include": project.scope.rules().iter().filter(|r| !r.exclude).count(),
            "scope_exclude": project.scope.rules().iter().filter(|r| r.exclude).count(),
            "issues": project.issues.len(),
            "organizer_items": project.organizer_copies.len()
                + project.entries.iter().filter(|e| e.annotation.is_some()).count(),
        })),
        "get_scope" => {
            let rules = project.scope.rules();
            let include: Vec<Value> = rules
                .iter()
                .enumerate()
                .filter(|(_, r)| !r.exclude)
                .map(|(i, r)| scope_rule_json(i, r))
                .collect();
            let exclude: Vec<Value> = rules
                .iter()
                .enumerate()
                .filter(|(_, r)| r.exclude)
                .map(|(i, r)| scope_rule_json(i, r))
                .collect();
            Ok(json!({
                "advanced": project.scope_advanced,
                "include": include,
                "exclude": exclude,
            }))
        }
        "get_site_map" => {
            let host_filter = arg_str(args, "host").unwrap_or("").to_ascii_lowercase();
            let limit = arg_usize(args, "limit").unwrap_or(50).clamp(1, 200);
            let mut by_host: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for e in &project.entries {
                let host = e.url.host_str().unwrap_or("").to_owned();
                if !host_filter.is_empty() && !host.to_ascii_lowercase().contains(&host_filter) {
                    continue;
                }
                let paths = by_host.entry(host).or_default();
                let path = e.url.path().to_owned();
                if paths.len() < limit && !paths.contains(&path) {
                    paths.push(path);
                }
            }
            Ok(json!({"hosts": by_host}))
        }
        "get_http_traffics" => {
            let offset = arg_usize(args, "offset").unwrap_or(0);
            let limit = arg_usize(args, "limit").unwrap_or(25).clamp(1, 100);
            let host_filter = arg_str(args, "host").unwrap_or("").to_ascii_lowercase();
            let search_filter = arg_str(args, "search")
                .or_else(|| arg_str(args, "filter"))
                .unwrap_or("")
                .to_ascii_lowercase();
            let in_scope_only = arg_bool(args, "in_scope_only", false);
            let newest_first = arg_bool(args, "newest_first", true);
            let after_id = arg_usize(args, "after_id").unwrap_or(0);
            let mut items: Vec<Value> = project
                .entries
                .iter()
                .enumerate()
                .filter(|(i, e)| {
                    (i + 1) > after_id
                        && (!in_scope_only || project.scope.contains(&e.url))
                        && (host_filter.is_empty()
                            || e.url
                                .host_str()
                                .unwrap_or("")
                                .to_ascii_lowercase()
                                .contains(&host_filter))
                        && (search_filter.is_empty()
                            || e.url.as_str().to_ascii_lowercase().contains(&search_filter)
                            || e.request.to_ascii_lowercase().contains(&search_filter)
                            || e.response.to_ascii_lowercase().contains(&search_filter))
                })
                .map(|(i, e)| {
                    json!({
                        "id": i + 1,
                        "method": e.method,
                        "url": e.url.as_str(),
                        "status": e.status,
                    })
                })
                .collect();
            if newest_first {
                items.reverse();
            }
            let total = items.len();
            Ok(json!({
                "total": total,
                "latest_id": project.entries.len(),
                "newest_first": newest_first,
                "offset": offset,
                "items": items.into_iter().skip(offset).take(limit).collect::<Vec<_>>(),
            }))
        }
        "get_http_request" | "get_http_traffic" => {
            let id = arg_usize(args, "id").ok_or("Missing 1-based id.");
            match id.and_then(|n| {
                n.checked_sub(1)
                    .and_then(|idx| project.entries.get(idx))
                    .ok_or("HTTP entry not found.")
            }) {
                Ok(e) => {
                    let redact = arg_bool(args, "redact_secrets", true);
                    Ok(json!({
                        "id": arg_usize(args, "id").unwrap_or(0),
                        "method": e.method,
                        "url": e.url.as_str(),
                        "status": e.status,
                        "request": redact_raw_http(e.request.as_bytes(), redact, MAX_HTTP_BODY_PREVIEW),
                        "response": redact_raw_http(e.response.as_bytes(), redact, MAX_HTTP_BODY_PREVIEW),
                    }))
                }
                Err(msg) => Err(msg.to_owned()),
            }
        }
        "search_http_history" => {
            let query = arg_str(args, "search").unwrap_or("").to_ascii_lowercase();
            let limit = arg_usize(args, "limit").unwrap_or(25).clamp(1, 100);
            let mut matched = Vec::new();
            for (i, e) in project.entries.iter().enumerate() {
                if query.is_empty()
                    || e.url.as_str().to_ascii_lowercase().contains(&query)
                    || e.request.to_ascii_lowercase().contains(&query)
                    || e.response.to_ascii_lowercase().contains(&query)
                {
                    matched.push(json!({
                        "id": i + 1,
                        "method": e.method,
                        "url": e.url.as_str(),
                        "status": e.status,
                    }));
                    if matched.len() >= limit {
                        break;
                    }
                }
            }
            Ok(json!({"matched": matched.len(), "items": matched}))
        }
        "get_scanner_issues" => {
            let offset = arg_usize(args, "offset").unwrap_or(0);
            let limit = arg_usize(args, "limit").unwrap_or(25).clamp(1, 100);
            let sev = arg_str(args, "severity").unwrap_or("").to_ascii_lowercase();
            let items: Vec<Value> = project
                .issues
                .iter()
                .enumerate()
                .filter(|(_, issue)| sev.is_empty() || issue.severity.to_ascii_lowercase() == sev)
                .map(|(i, issue)| {
                    json!({
                        "index": i,
                        "title": issue.title,
                        "severity": issue.severity,
                        "confidence": issue.confidence,
                        "host": issue.host,
                        "path": issue.path,
                        "source": issue.source,
                    })
                })
                .collect();
            let total = items.len();
            Ok(json!({
                "total": total,
                "offset": offset,
                "items": items.into_iter().skip(offset).take(limit).collect::<Vec<_>>(),
            }))
        }
        "get_scanner_issue" => {
            match arg_usize(args, "index").and_then(|idx| project.issues.get(idx)) {
                Some(issue) => Ok(json!({
                    "title": issue.title,
                    "severity": issue.severity,
                    "confidence": issue.confidence,
                    "host": issue.host,
                    "path": issue.path,
                    "evidence": issue.evidence,
                    "detail": issue.detail,
                    "remediation": issue.remediation,
                    "cwe": issue.cwe,
                })),
                None => Err("Issue index out of range.".to_owned()),
            }
        }
        "get_organizer_items" => {
            let all: Vec<(&'static str, &kibo::Entry)> = project
                .entries
                .iter()
                .filter(|e| e.annotation.is_some())
                .map(|e| ("bookmark", e))
                .chain(project.organizer_copies.iter().map(|e| ("copy", e)))
                .collect();
            let total = all.len();
            let items: Vec<Value> = all
                .into_iter()
                .take(50)
                .enumerate()
                .map(|(i, (kind, e))| {
                    let ann = e.annotation.as_ref();
                    json!({
                        "index": i,
                        "source_kind": kind,
                        "method": e.method,
                        "url": e.url.as_str(),
                        "status": e.status,
                        "review_status": ann.map(|a| a.status.label()).unwrap_or("New"),
                        "collection": ann.map(|a| if a.collection.trim().is_empty() { "Inbox" } else { a.collection.as_str() }).unwrap_or("Inbox"),
                    })
                })
                .collect();
            Ok(json!({"total": total, "items": items}))
        }
        "get_organizer_item" => {
            let item = arg_usize(args, "index").and_then(|idx| {
                project
                    .entries
                    .iter()
                    .filter(|e| e.annotation.is_some())
                    .map(|e| ("bookmark", e))
                    .chain(project.organizer_copies.iter().map(|e| ("copy", e)))
                    .nth(idx)
            });
            match item {
                Some((kind, e)) => Ok(json!({
                    "source_kind": kind,
                    "url": e.url.as_str(),
                    "status": e.status,
                    "review_status": e.annotation.as_ref().map(|a| a.status.label()).unwrap_or("New"),
                    "collection": e.annotation.as_ref().map(|a| if a.collection.trim().is_empty() { "Inbox" } else { a.collection.as_str() }).unwrap_or("Inbox"),
                    "notes": e.annotation.as_ref().map(|a| a.notes.as_str()).unwrap_or(""),
                    "request": redact_raw_http(e.request.as_bytes(), true, MAX_HTTP_BODY_PREVIEW),
                    "response": redact_raw_http(e.response.as_bytes(), true, MAX_HTTP_BODY_PREVIEW),
                })),
                None => Err("Organizer item out of range.".to_owned()),
            }
        }
        "compare_site_maps" => {
            let left = arg_str(args, "left_host").unwrap_or("");
            let right = arg_str(args, "right_host").unwrap_or("");
            let paths_for = |h: &str| -> std::collections::BTreeSet<String> {
                project
                    .entries
                    .iter()
                    .filter(|e| e.url.host_str().is_some_and(|x| x.eq_ignore_ascii_case(h)))
                    .map(|e| e.url.path().to_owned())
                    .collect()
            };
            let lp = paths_for(left);
            let rp = paths_for(right);
            Ok(json!({
                "only_left": lp.difference(&rp).cloned().collect::<Vec<_>>(),
                "only_right": rp.difference(&lp).cloned().collect::<Vec<_>>(),
                "shared": lp.intersection(&rp).cloned().collect::<Vec<_>>(),
            }))
        }
        "get_websocket_traffics" => {
            let frames: Vec<Value> = project
                .entries
                .iter()
                .flat_map(|e| e.frames.iter().map(move |f| (e.url.as_str(), f)))
                .enumerate()
                .take(50)
                .map(|(idx, (url, f))| {
                    json!({
                        "index": idx,
                        "url": url,
                        "direction": f.direction,
                        "opcode": f.opcode,
                        "length": f.data.len(),
                    })
                })
                .collect();
            Ok(json!({"total": frames.len(), "items": frames}))
        }
        "get_websocket_traffic" => {
            let idx = arg_usize(args, "index").unwrap_or(usize::MAX);
            match project
                .entries
                .iter()
                .flat_map(|e| e.frames.iter())
                .nth(idx)
            {
                Some(f) => Ok(json!({
                    "index": idx,
                    "direction": f.direction,
                    "opcode": f.opcode,
                    "data": f.data,
                })),
                None => Err("WebSocket frame index out of range.".to_owned()),
            }
        }
        "sequencer_analyze_tokens" => tool_sequencer_analyze(args),
        "comparer_diff" => tool_comparer_diff(args),
        "source_map" => tool_source_map(args),
        "url_encode" => arg_str(args, "text")
            .ok_or_else(|| "Missing text.".to_owned())
            .map(|t| json!({"result": utf8_percent_encode(t, NON_ALPHANUMERIC).to_string()})),
        "url_decode" => arg_str(args, "text")
            .ok_or_else(|| "Missing text.".to_owned())
            .map(|t| json!({"result": percent_decode_str(t).decode_utf8_lossy().into_owned()})),
        "base64_encode" => arg_str(args, "text")
            .ok_or_else(|| "Missing text.".to_owned())
            .map(|t| json!({"result": BASE64.encode(t.as_bytes())})),
        "base64_decode" => arg_str(args, "text")
            .ok_or_else(|| "Missing text.".to_owned())
            .and_then(|t| {
                BASE64
                    .decode(t.trim().as_bytes())
                    .map(|b| json!({"result": String::from_utf8_lossy(&b).into_owned()}))
                    .map_err(|_| "Invalid base64 input.".to_owned())
            }),
        "hash_text" => tool_hash_text(args),
        "decode_jwt" => tool_decode_jwt(args),
        other if other.starts_with("multi_agent_v1__")
            || matches!(
                other,
                "spawn_agent" | "wait_agent" | "close_agent" | "send_input" | "delegate_pentest_task"
            ) =>
        {
            Err(format!(
                "Subagents cannot spawn nested subagents or call '{other}'. Use Kibo's listed read-only tools directly via `opensuite-tool-call`."
            ))
        }
        other => Err(format!(
            "Tool '{other}' is not permitted in read-only subagent."
        )),
    };
    match res {
        Ok(val) => (true, cap_tool_json(val)),
        Err(err) => (false, cap_tool_json(json!({"error": err}))),
    }
}

fn normalize_read_memory_args(args: &Value) -> Value {
    let mut patched = args.clone();
    if let Some(obj) = patched.as_object_mut()
        && !obj.contains_key("action")
    {
        obj.insert("action".into(), json!("inspect"));
    }
    patched
}

fn normalize_find_memory_args(args: &Value) -> Value {
    let mut patched = args.clone();
    if let Some(obj) = patched.as_object_mut() {
        let is_blank = |k: &str| {
            obj.get(k)
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .is_empty()
        };
        let list_mode = is_blank("query") && is_blank("kind") && is_blank("edge_type");
        obj.insert(
            "action".into(),
            json!(if list_mode { "list" } else { "search" }),
        );
    }
    patched
}

fn search_http_proxy_in_project(project: &Project, args: &Value) -> Result<Value, String> {
    let Some(query) = arg_str(args, "query")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("Missing query.".to_owned());
    };
    let needle = query.to_lowercase();
    let mut results = Vec::new();
    for (idx, entry) in project.entries.iter().enumerate().rev() {
        let matched = entry.url.as_str().to_lowercase().contains(&needle)
            || entry.request.to_lowercase().contains(&needle)
            || entry.response.to_lowercase().contains(&needle);
        if matched {
            results.push(json!({
                "id": idx + 1,
                "host": entry.url.host_str().unwrap_or_default(),
            }));
        }
    }
    let has_pagination = args.get("offset").is_some() || args.get("limit").is_some();
    if !has_pagination {
        return Ok(Value::Array(results));
    }
    let total = results.len();
    let offset = arg_usize(args, "offset").unwrap_or(0);
    let limit = arg_usize(args, "limit").unwrap_or(100).clamp(1, 500);
    let page: Vec<Value> = results.into_iter().skip(offset).take(limit).collect();
    let has_more = offset.saturating_add(page.len()) < total;
    Ok(json!({
        "items": page,
        "offset": offset,
        "limit": limit,
        "total": total,
        "has_more": has_more,
    }))
}

fn search_websocket_proxy_in_project(project: &Project, args: &Value) -> Result<Value, String> {
    let Some(query) = arg_str(args, "query")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("Missing query.".to_owned());
    };
    let needle = query.to_lowercase();
    let mut results = Vec::new();
    for (idx, entry) in project.entries.iter().enumerate().rev() {
        if entry.frames.is_empty() {
            continue;
        }
        let url_hit = entry.url.as_str().to_lowercase().contains(&needle);
        let matched = entry.frames.iter().any(|f| {
            let opcode_label = match f.opcode {
                1 => "text",
                2 => "binary",
                8 => "close",
                9 => "ping",
                10 => "pong",
                _ => "",
            };
            if url_hit
                || f.direction.to_lowercase().contains(&needle)
                || opcode_label.contains(&needle)
            {
                return true;
            }
            let decoded_bytes = f.encoding.bytes(&f.data);
            let payload_utf8 = String::from_utf8_lossy(&decoded_bytes);
            payload_utf8.to_lowercase().contains(&needle)
        });
        if matched {
            let host: String = entry.url.host_str().unwrap_or_default().to_owned();
            results.push(json!({
                "id": idx + 1,
                "host": host,
            }));
        }
    }
    let has_pagination = args.get("offset").is_some() || args.get("limit").is_some();
    if !has_pagination {
        return Ok(Value::Array(results));
    }
    let total = results.len();
    let offset = arg_usize(args, "offset").unwrap_or(0);
    let limit = arg_usize(args, "limit").unwrap_or(100).clamp(1, 500);
    let page: Vec<Value> = results.into_iter().skip(offset).take(limit).collect();
    let has_more = offset.saturating_add(page.len()) < total;
    Ok(json!({
        "items": page,
        "offset": offset,
        "limit": limit,
        "total": total,
        "has_more": has_more,
    }))
}

fn get_http_full_in_project(project: &Project, args: &Value) -> Result<Value, String> {
    let id = arg_usize(args, "id").ok_or("Missing 1-based history id.")?;
    if id == 0 || id > project.entries.len() {
        return Err(format!(
            "History id {id} out of range (1..={}).",
            project.entries.len()
        ));
    }
    let e = &project.entries[id - 1];
    Ok(json!({
        "id": id,
        "host": e.url.host_str().unwrap_or_default(),
        "url": e.url.as_str(),
        "request": e.request,
        "response": e.response,
    }))
}

fn get_websocket_full_in_project(project: &Project, args: &Value) -> Result<Value, String> {
    let id = arg_usize(args, "id").ok_or("Missing 1-based history id.")?;
    if id == 0 || id > project.entries.len() {
        return Err(format!(
            "History id {id} out of range (1..={}).",
            project.entries.len()
        ));
    }
    let e = &project.entries[id - 1];
    if e.frames.is_empty() {
        return Err(format!("History id {id} has no WebSocket frames."));
    }
    let offset = arg_usize(args, "offset").unwrap_or(0);
    let limit = arg_usize(args, "limit").unwrap_or(50).clamp(1, 100);
    let direction_filter = arg_str(args, "direction")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");
    let query_lower = arg_str(args, "query")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);

    let mut matched: Vec<Value> = Vec::new();
    for (fi, f) in e.frames.iter().enumerate() {
        if let Some(ref want) = direction_filter
            && !f.direction.to_ascii_lowercase().contains(want)
        {
            continue;
        }
        let decoded_bytes = f.encoding.bytes(&f.data);
        let raw_len = f
            .payload_bytes
            .unwrap_or_else(|| decoded_bytes.len() as u64);
        let data_utf8 = String::from_utf8_lossy(&decoded_bytes).into_owned();
        if let Some(ref needle) = query_lower
            && !data_utf8.to_lowercase().contains(needle)
        {
            continue;
        }
        let opcode_label = match f.opcode {
            1 => "text",
            2 => "binary",
            8 => "close",
            9 => "ping",
            10 => "pong",
            _ => "unknown",
        };
        let encoding_label = match f.encoding {
            PayloadEncoding::Utf8 => "utf8",
            PayloadEncoding::Latin1 => "latin1",
            PayloadEncoding::Base64 => "base64",
        };
        matched.push(json!({
            "index": fi,
            "direction": f.direction,
            "opcode": opcode_label,
            "encoding": encoding_label,
            "bytes": raw_len,
            "time": f.time,
            "data": data_utf8,
        }));
    }

    let matched_count = matched.len();
    let page: Vec<Value> = matched.into_iter().skip(offset).take(limit).collect();
    let has_more = offset.saturating_add(page.len()) < matched_count;
    let mut out = json!({
        "id": id,
        "host": e.url.host_str().unwrap_or_default(),
        "url": e.url.as_str(),
        "total_frames": e.frames.len(),
        "matched_frames": matched_count,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
        "frames": page,
    });
    if offset == 0
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("handshake_request".into(), json!(e.request));
        obj.insert("handshake_response".into(), json!(e.response));
    }
    Ok(out)
}

fn read_web_memory_in_dir(root: &std::path::Path, args: &Value) -> Result<Value, String> {
    use kibo::agents::kibo::web_memory;
    let target = arg_str(args, "target")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("Missing target")?;
    let action = arg_str(args, "action").unwrap_or("stats");
    let manifest = web_memory::load_manifest(root, target)?;

    match action {
        "stats" => Ok(manifest.stats_json()),
        "index" => {
            let kind = arg_str(args, "kind").unwrap_or("all");
            let offset = arg_usize(args, "offset").unwrap_or(0);
            let limit = arg_usize(args, "limit").unwrap_or(25);
            web_memory::index_manifest(
                &manifest,
                kind,
                arg_str(args, "host"),
                arg_str(args, "asset_kind"),
                arg_str(args, "discovery"),
                arg_str(args, "status"),
                arg_str(args, "url_contains"),
                offset,
                limit,
            )
        }
        "exchange" => {
            let id = arg_u64(args, "id").ok_or("Missing exchange id")?;
            let part = arg_str(args, "part").unwrap_or("both");
            let offset = arg_usize(args, "offset").unwrap_or(0);
            let limit = arg_usize(args, "limit").unwrap_or(4096);
            let redact = arg_bool(args, "redact_secrets", true);
            match part {
                "request" | "response" => {
                    web_memory::read_exchange_part(root, &manifest, id, part, offset, limit, redact)
                }
                "both" => {
                    let req = web_memory::read_exchange_part(
                        root, &manifest, id, "request", offset, limit, redact,
                    )?;
                    let resp = web_memory::read_exchange_part(
                        root, &manifest, id, "response", offset, limit, redact,
                    )?;
                    Ok(json!({
                        "ref": manifest.exchange_ref(id),
                        "request": req,
                        "response": resp,
                    }))
                }
                other => Err(format!("Unknown exchange part '{other}'")),
            }
        }
        "asset" => {
            let id = arg_u64(args, "id");
            let url = arg_str(args, "url");
            let offset = arg_usize(args, "offset").unwrap_or(0);
            let limit = arg_usize(args, "limit").unwrap_or(4096);
            let line_start = arg_usize(args, "line_start");
            let line_end = arg_usize(args, "line_end");
            web_memory::read_asset_slice(
                root, &manifest, id, url, offset, limit, line_start, line_end,
            )
        }
        "search" => {
            let query = arg_str(args, "query").ok_or("Missing query")?;
            let use_regex = arg_bool(args, "regex", false);
            let scopes: Vec<String> = args
                .get("in")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let case_sensitive = arg_bool(args, "case_sensitive", false);
            let limit = arg_usize(args, "limit").unwrap_or(0);
            let ctx = arg_usize(args, "context_chars").unwrap_or(80);
            web_memory::search_blobs(
                root,
                &manifest,
                query,
                use_regex,
                &scopes,
                case_sensitive,
                limit,
                ctx,
            )
        }
        "extract" => {
            let asset_id = arg_u64(args, "asset_id").or_else(|| arg_u64(args, "id"));
            web_memory::extract_routes(root, &manifest, asset_id)
        }
        "coverage" => {
            let live_digest = kibo::agents::kibo::web_index::manifest_metadata_digest(&manifest);
            kibo::agents::kibo::web_index::coverage_report_with_freshness(
                root,
                &manifest.target_key,
                Some(&live_digest),
            )
        }
        "search_index" => {
            let query = arg_str(args, "query").ok_or("Missing query for action=search_index")?;
            let doc_kind = arg_str(args, "kind")
                .filter(|k| *k != "all")
                .or_else(|| arg_str(args, "asset_kind"))
                .map(|k| match k.trim().to_ascii_lowercase().as_str() {
                    "assets" => "asset",
                    "exchanges" => "exchange",
                    "refs" => "ref",
                    "source_maps" | "sourcemap" | "sourcemaps" => "source_map",
                    other => match other {
                        "asset" => "asset",
                        "exchange" => "exchange",
                        "ref" => "ref",
                        "source_map" => "source_map",
                        _ => k,
                    },
                });
            let current_only = arg_bool(args, "current_only", false);
            let limit = arg_usize(args, "limit").unwrap_or(25);
            let live_digest = kibo::agents::kibo::web_index::manifest_metadata_digest(&manifest);
            kibo::agents::kibo::web_index::search_index(
                root,
                Some(&manifest.target_key),
                query,
                doc_kind,
                current_only,
                limit,
                Some(&live_digest),
            )
        }
        "outline" => {
            let limit = arg_usize(args, "limit").unwrap_or(10);
            kibo::agents::kibo::web_index::outline_report(root, &manifest.target_key, limit)
        }
        "versions" => {
            let url = arg_str(args, "url").ok_or("Missing url for action=versions")?;
            kibo::agents::kibo::web_index::versions_report(root, &manifest.target_key, url)
        }
        "trace" => {
            use kibo::agents::kibo::TraceDirection;
            let start = arg_str(args, "key")
                .or_else(|| arg_str(args, "url"))
                .ok_or("Missing key for action=trace")?;
            let depth = arg_usize(args, "depth").unwrap_or(2);
            let dir = arg_str(args, "direction")
                .and_then(TraceDirection::from_label)
                .unwrap_or(TraceDirection::Both);
            let edge_types: Vec<String> = args
                .get("edge_types")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let limit = arg_usize(args, "limit").unwrap_or(25);
            kibo::agents::kibo::web_index::trace_documents(
                root,
                &manifest.target_key,
                start,
                depth,
                dir,
                &edge_types,
                limit,
            )
        }
        "js_symbols" => {
            let asset_id = arg_u64(args, "asset_id").or_else(|| arg_u64(args, "id"));
            let query = arg_str(args, "query");
            let use_regex = arg_bool(args, "regex", false);
            let exported_only = arg_bool(args, "exported_only", false);
            let hide_anon = arg_bool(args, "hide_anon", false);
            let min_name_len = arg_usize(args, "min_name_len").unwrap_or(0);
            let sort_by = arg_str(args, "sort_by").or(Some("out_degree"));
            let limit = arg_usize(args, "limit").unwrap_or(50);
            let live_digest = kibo::agents::kibo::web_index::manifest_metadata_digest(&manifest);
            kibo::agents::kibo::web_index::js_symbols_report_filtered(
                root,
                &manifest.target_key,
                kibo::agents::kibo::web_index::JsSymbolsFilter {
                    asset_id,
                    query,
                    use_regex,
                    exported_only,
                    hide_anon,
                    min_name_len,
                    sort_by,
                    limit,
                    live_manifest_digest: Some(&live_digest),
                },
            )
        }
        "callers" => {
            let name = arg_str(args, "key")
                .or_else(|| arg_str(args, "query"))
                .ok_or("Missing function name (`key` or `query`) for action=callers")?;
            let asset_id = arg_u64(args, "asset_id").or_else(|| arg_u64(args, "id"));
            let limit = arg_usize(args, "limit").unwrap_or(50);
            let live_digest = kibo::agents::kibo::web_index::manifest_metadata_digest(&manifest);
            kibo::agents::kibo::web_index::js_callers_report(
                root,
                &manifest.target_key,
                name,
                asset_id,
                limit,
                Some(&live_digest),
            )
        }
        "callees" => {
            let name = arg_str(args, "key")
                .or_else(|| arg_str(args, "query"))
                .ok_or("Missing function name (`key` or `query`) for action=callees")?;
            let asset_id = arg_u64(args, "asset_id").or_else(|| arg_u64(args, "id"));
            let limit = arg_usize(args, "limit").unwrap_or(50);
            let live_digest = kibo::agents::kibo::web_index::manifest_metadata_digest(&manifest);
            kibo::agents::kibo::web_index::js_callees_report(
                root,
                &manifest.target_key,
                name,
                asset_id,
                limit,
                Some(&live_digest),
            )
        }
        "js_trace" => {
            use kibo::agents::kibo::TraceDirection;
            let name = arg_str(args, "key")
                .or_else(|| arg_str(args, "query"))
                .ok_or("Missing function name (`key` or `query`) for action=js_trace")?;
            let depth = arg_usize(args, "depth").unwrap_or(2);
            let dir = arg_str(args, "direction")
                .and_then(TraceDirection::from_label)
                .unwrap_or(TraceDirection::Both);
            let limit = arg_usize(args, "limit").unwrap_or(50);
            let live_digest = kibo::agents::kibo::web_index::manifest_metadata_digest(&manifest);
            kibo::agents::kibo::web_index::js_trace_report(
                root,
                &manifest.target_key,
                name,
                dir,
                depth,
                limit,
                Some(&live_digest),
            )
        }
        other => Err(format!("Unknown action '{other}'")),
    }
}

fn find_web_memory_in_dir(root: &std::path::Path, args: &Value) -> Result<Value, String> {
    let limit = arg_usize(args, "limit").unwrap_or(25);
    kibo::agents::kibo::web_memory::find_across_targets(
        root,
        arg_str(args, "query"),
        arg_str(args, "asset_kind"),
        arg_str(args, "discovery"),
        arg_str(args, "status"),
        limit,
    )
}

fn search_target_memory_in_dir(dir: &std::path::Path, args: &Value) -> Result<Value, String> {
    use kibo::agents::kibo::{GraphSearchQuery, TestStatus, TraceDirection, target_memory};
    let action = arg_str(args, "action").unwrap_or("search");
    let limit = arg_usize(args, "limit").unwrap_or(25).clamp(1, 100);
    match action {
        "list" => {
            let targets = target_memory::list_targets(dir)?;
            Ok(json!({
                "dir": dir.display().to_string(),
                "storage": "lz4(.kmem.lz4)",
                "total": targets.len(),
                "targets": targets,
            }))
        }
        "inspect" => {
            let target = arg_str(args, "target")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Missing target host for action=inspect.")?;
            let mem = target_memory::load_or_create_target(dir, target)?;
            let path = target_memory::target_memory_path(dir, target)?;
            let summary = mem.matrix.summary();
            let next: Vec<Value> = mem
                .matrix
                .next_candidates(limit)
                .into_iter()
                .map(|e| {
                    json!({
                        "method": e.method,
                        "path": e.path,
                        "bug_class": e.bug_class.id(),
                        "label": e.bug_class.label(),
                        "recommended_tool": e.bug_class.descriptor().recommended_tool,
                        "status": e.status.label(),
                    })
                })
                .collect();
            let q = arg_str(args, "query").unwrap_or("");
            let matrix_hits: Vec<Value> = mem
                .matrix
                .search(q, limit)
                .into_iter()
                .map(|e| {
                    json!({
                        "method": e.method,
                        "path": e.path,
                        "bug_class": e.bug_class.id(),
                        "status": e.status.label(),
                        "attempts": e.attempts,
                        "notes": e.notes,
                        "evidence_ref": e.evidence_ref,
                    })
                })
                .collect();
            Ok(json!({
                "target": mem.target,
                "path": path.display().to_string(),
                "storage": "lz4(.kmem.lz4)",
                "schema_version": mem.schema_version,
                "tech_stack": mem.tech_stack,
                "auth_notes": mem.auth_notes,
                "refinements": mem.refinements,
                "facts": mem.facts,
                "matrix_summary": summary,
                "graph_outline": mem.graph.outline(8),
                "next_untested": next,
                "matrix_entries": matrix_hits,
                "compact_prompt": mem.to_compact_prompt(8),
            }))
        }
        "outline" => {
            let target = arg_str(args, "target")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Missing target host for action=outline.")?;
            let mem = target_memory::load_or_create_target(dir, target)?;
            let outline = mem.graph.outline(limit.min(20));
            Ok(json!({
                "target": mem.target,
                "storage": "lz4(.kmem.lz4)",
                "action": "outline",
                "outline": outline,
            }))
        }
        "neighbors" | "trace" => {
            let target = arg_str(args, "target")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Missing target host for action=trace.")?;
            let key = arg_str(args, "key")
                .or_else(|| arg_str(args, "query"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Missing 'key' start node for action=neighbors/trace.")?;
            let default_depth = if action == "neighbors" { 1 } else { 2 };
            let depth = arg_usize(args, "depth").unwrap_or(default_depth);
            let direction = arg_str(args, "direction")
                .and_then(TraceDirection::from_label)
                .unwrap_or(TraceDirection::Both);
            let edge_types: Vec<String> = args
                .get("edge_types")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let mem = target_memory::load_or_create_target(dir, target)?;
            let trace = mem.graph.trace(key, depth, direction, &edge_types, limit);
            Ok(json!({
                "target": mem.target,
                "storage": "lz4(.kmem.lz4)",
                "action": action,
                "trace": trace,
            }))
        }
        "coverage" => {
            let target = arg_str(args, "target")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Missing target host for action=coverage.")?;
            let mem = target_memory::load_or_create_target(dir, target)?;
            let coverage = mem.graph.coverage(limit);
            let mut not_tested_cells = Vec::new();
            let mut in_progress_testing_cells = Vec::new();
            let mut vuln_without_evidence = Vec::new();
            for entry in mem.matrix.entries() {
                match entry.status {
                    TestStatus::NotTested => {
                        if not_tested_cells.len() < limit {
                            not_tested_cells.push(json!({
                                "method": entry.method,
                                "path": entry.path,
                                "bug_class": entry.bug_class.id(),
                                "attempts": entry.attempts,
                            }));
                        }
                    }
                    TestStatus::Testing => {
                        if in_progress_testing_cells.len() < limit {
                            in_progress_testing_cells.push(json!({
                                "method": entry.method,
                                "path": entry.path,
                                "bug_class": entry.bug_class.id(),
                                "notes": entry.notes,
                                "updated_at": entry.updated_at,
                            }));
                        }
                    }
                    TestStatus::Vuln => {
                        let missing_ev = entry
                            .evidence_ref
                            .as_deref()
                            .is_none_or(|s| s.trim().is_empty());
                        if missing_ev && vuln_without_evidence.len() < limit {
                            vuln_without_evidence.push(json!({
                                "method": entry.method,
                                "path": entry.path,
                                "bug_class": entry.bug_class.id(),
                            }));
                        }
                    }
                    _ => {}
                }
            }
            Ok(json!({
                "target": mem.target,
                "storage": "lz4(.kmem.lz4)",
                "action": "coverage",
                "coverage": coverage,
                "matrix_summary": mem.matrix.summary(),
                "not_tested_cells": not_tested_cells,
                "in_progress_testing_cells": in_progress_testing_cells,
                "vuln_without_evidence": vuln_without_evidence,
            }))
        }
        "search" => {
            if let Some(target) = arg_str(args, "target")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let mem = target_memory::load_or_create_target(dir, target)?;
                let query = arg_str(args, "query").unwrap_or("");
                let kind = arg_str(args, "kind");
                let edge_type = arg_str(args, "edge_type");
                let res = mem.graph.search(
                    &GraphSearchQuery {
                        query,
                        kind,
                        edge_type,
                    },
                    limit,
                );
                Ok(json!({
                    "target": mem.target,
                    "storage": "lz4(.kmem.lz4)",
                    "action": "search",
                    "query": query,
                    "nodes": res.nodes,
                    "edges": res.edges,
                    "truncated": res.truncated,
                }))
            } else {
                let query = arg_str(args, "query").unwrap_or("");
                let kind = arg_str(args, "kind");
                let edge_type = arg_str(args, "edge_type");
                let hits = target_memory::search_all_filtered(dir, query, kind, edge_type, limit)?;
                Ok(json!({
                    "dir": dir.display().to_string(),
                    "storage": "lz4(.kmem.lz4)",
                    "query": query,
                    "kind": kind,
                    "edge_type": edge_type,
                    "count": hits.len(),
                    "hits": hits,
                }))
            }
        }
        other => Err(format!("Unknown target_memory_search action '{other}'.")),
    }
}

/// Target memory is intentionally permissive: pentest observations freely name
/// credential fields (user_id, api_key, password) and carry token-shaped
/// values. Only the Kibo process's own provider API key is refused so the CLI
/// credential can never be copied into a memory file.
fn is_sensitive_memory_value(text: &str, api_key: Option<&str>) -> bool {
    api_key.is_some_and(|k| !k.trim().is_empty() && text.contains(k.trim()))
}

fn looks_like_raw_body_dump(text: &str) -> bool {
    let lower = text.trim_start().to_ascii_lowercase();
    if lower.contains("<!doctype html")
        || (lower.contains("<html") && lower.contains("</html>"))
        || (lower.contains("<script") && lower.contains("</script>"))
    {
        return true;
    }
    text.len() > 4096
}

fn parse_memory_map_checked(
    raw: Option<&Value>,
    field_name: &str,
    api_key: Option<&str>,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut out = std::collections::BTreeMap::new();
    let Some(val) = raw else {
        return Ok(out);
    };
    let obj = val
        .as_object()
        .ok_or_else(|| format!("'{field_name}' must be a JSON object of string values."))?;
    for (k, v) in obj {
        let s = v
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| v.to_string());
        if is_sensitive_memory_value(k, api_key) || is_sensitive_memory_value(&s, api_key) {
            return Err(format!(
                "Refusing to store sensitive secret or key in '{field_name}'."
            ));
        }
        if looks_like_raw_body_dump(&s) {
            return Err(format!(
                "Refusing to store raw HTML/JS body in '{field_name}'. Keep raw bodies in Web Memory and store only compact summary + location URL:line:col."
            ));
        }
        out.insert(k.clone(), s);
    }
    Ok(out)
}

fn update_target_memory_in_dir(
    dir: &std::path::Path,
    project: &Project,
    api_key: Option<&str>,
    args: &Value,
) -> Result<Value, String> {
    use kibo::agents::kibo::{
        BugClass, KiboProvenance, TestStatus, UpsertStatus,
        target_memory::{self, TargetFactKind},
    };
    let target = arg_str(args, "target")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("Missing target host.")?;
    let action = arg_str(args, "action").ok_or("Missing action.")?;
    let lock = target_memory::target_memory_lock(dir, target)?;
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());

    let now = target_memory::now_unix_secs();
    let mut mem = target_memory::load_or_create_target(dir, target)?;
    let prov = KiboProvenance {
        worker: "agent".into(),
        tool: arg_str(args, "tool").map(str::to_owned),
        intent_id: args.get("intent_id").and_then(Value::as_u64),
        recorded_at: i64::try_from(now).unwrap_or(i64::MAX),
    };

    let mut dirty = true;
    let top_location = match arg_str(args, "location") {
        Some(raw) => {
            let norm = target_memory::normalize_location(raw)?;
            if is_sensitive_memory_value(&norm, api_key) {
                return Err("Refusing to store sensitive secret or key in location.".into());
            }
            Some(norm)
        }
        None => None,
    };
    let detail = match action {
        "add_fact" => {
            let kind_raw = arg_str(args, "kind").unwrap_or("endpoint");
            let kind = TargetFactKind::from_label(kind_raw)
                .ok_or_else(|| format!("Unknown fact kind '{kind_raw}'."))?;
            let text = arg_str(args, "text")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Missing fact text.")?;
            if is_sensitive_memory_value(text, api_key) {
                return Err("Refusing to store sensitive secret or key in target memory.".into());
            }
            if looks_like_raw_body_dump(text) {
                return Err("Refusing to store raw HTML/JS body in .kmem.lz4 target memory. Store raw assets in Web Memory (save_web_memory) and save only a concise summary with `location: \"https://host/path.js:line:col\"`.".into());
            }
            let added = mem.add_fact_with_location_and_provenance(
                kind,
                text,
                top_location.clone(),
                Some(prov),
                now,
            );
            dirty = added;
            json!({
                "action": "add_fact",
                "kind": kind.label(),
                "location": top_location,
                "added": added,
                "status": if added { "created" } else { "unchanged" },
            })
        }
        "set_matrix" => {
            let method = arg_str(args, "method").ok_or("Missing method.")?;
            let path = arg_str(args, "path").ok_or("Missing path.")?;
            let bug_raw = arg_str(args, "bug_class").ok_or("Missing bug_class.")?;
            let bug = BugClass::from_id(bug_raw)
                .ok_or_else(|| format!("Unknown bug_class '{bug_raw}'."))?;
            let status_raw = arg_str(args, "status").ok_or("Missing status.")?;
            let status = TestStatus::from_label(status_raw)
                .ok_or_else(|| format!("Unknown status '{status_raw}'."))?;
            let notes = arg_str(args, "notes").map(str::to_owned);
            if let Some(ref n) = notes
                && is_sensitive_memory_value(n, api_key)
            {
                return Err("Refusing to store sensitive secret or key in target matrix notes.".into());
            }
            let evidence_ref = arg_str(args, "evidence_ref").map(str::to_owned);
            if let Some(ref ev) = evidence_ref
                && is_sensitive_memory_value(ev, api_key)
            {
                return Err("Refusing to store sensitive secret or key in target matrix evidence_ref.".into());
            }
            let gstatus = mem.record_test(method, path, bug, status, notes, evidence_ref, Some(prov), now)?;
            json!({
                "action": "set_matrix",
                "method": method,
                "path": path,
                "bug_class": bug.id(),
                "status": status.label(),
                "graph_status": gstatus.label(),
            })
        }
        "record_test" => {
            let method = arg_str(args, "method").ok_or("Missing method for record_test.")?;
            let path = arg_str(args, "path").ok_or("Missing path for record_test.")?;
            let bug_raw = arg_str(args, "bug_class").ok_or("Missing bug_class for record_test.")?;
            let bug = BugClass::from_id(bug_raw)
                .ok_or_else(|| format!("Unknown bug_class '{bug_raw}'."))?;
            let status_raw = arg_str(args, "status").ok_or("Missing status for record_test.")?;
            let status = TestStatus::from_label(status_raw)
                .ok_or_else(|| format!("Unknown status '{status_raw}'."))?;
            let notes = arg_str(args, "notes").map(str::to_owned);
            if let Some(ref n) = notes
                && is_sensitive_memory_value(n, api_key)
            {
                return Err("Refusing to store sensitive secret or key in record_test notes.".into());
            }
            if let Some(ref n) = notes
                && looks_like_raw_body_dump(n)
            {
                return Err("Refusing to store raw HTML/JS body in record_test notes. Use evidence_ref/location URL:line:col instead.".into());
            }
            let evidence_ref = arg_str(args, "evidence_ref")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| top_location.clone());
            if let Some(ref ev) = evidence_ref
                && is_sensitive_memory_value(ev, api_key)
            {
                return Err("Refusing to store sensitive secret or key in record_test evidence_ref.".into());
            }
            if status == TestStatus::Vuln && evidence_ref.is_none() {
                return Err(
                    "record_test with status='vuln' requires a concrete evidence_ref (e.g. 'hist#42', 'attack#3/req#12', or 'https://host/app.js:line:col')."
                        .into(),
                );
            }
            if matches!(status, TestStatus::Refuted | TestStatus::Skipped)
                && notes.as_deref().is_none_or(|n| n.trim().is_empty())
            {
                return Err(format!(
                    "record_test with status='{}' requires concise 'notes' explaining the baseline comparison or missing prerequisite.",
                    status.label()
                ));
            }
            let gstatus = mem.record_test(method, path, bug, status, notes, evidence_ref, Some(prov), now)?;
            dirty = gstatus.changed();
            json!({
                "action": "record_test",
                "method": method,
                "path": path,
                "bug_class": bug.id(),
                "status": status.label(),
                "location": top_location,
                "graph_status": gstatus.label(),
            })
        }
        "upsert_node" => {
            let kind = arg_str(args, "kind").ok_or("Missing 'kind' for upsert_node.")?;
            let key = arg_str(args, "key")
                .or_else(|| arg_str(args, "text"))
                .ok_or("Missing 'key' for upsert_node.")?;
            let name = arg_str(args, "name");
            if is_sensitive_memory_value(key, api_key)
                || name.is_some_and(|n| is_sensitive_memory_value(n, api_key))
            {
                return Err("Refusing to store sensitive secret or key in graph node.".into());
            }
            let mut attrs = parse_memory_map_checked(args.get("attrs"), "attrs", api_key)?;
            if let Some(ref loc) = top_location {
                attrs.insert("location".into(), loc.clone());
            }
            let (node_id, gstatus) = mem.graph.upsert_node(kind, key, name, attrs, Some(prov), now)?;
            dirty = gstatus.changed();
            if dirty {
                mem.schema_version = target_memory::TARGET_MEMORY_SCHEMA_VERSION;
                mem.updated_at = now;
            }
            json!({
                "action": "upsert_node",
                "id": node_id,
                "location": top_location,
                "status": gstatus.label(),
            })
        }
        "upsert_edge" => {
            let from = arg_str(args, "from").ok_or("Missing 'from' for upsert_edge.")?;
            let to = arg_str(args, "to").ok_or("Missing 'to' for upsert_edge.")?;
            let edge_type = arg_str(args, "edge_type").ok_or("Missing 'edge_type' for upsert_edge.")?;
            if is_sensitive_memory_value(from, api_key)
                || is_sensitive_memory_value(to, api_key)
                || is_sensitive_memory_value(edge_type, api_key)
            {
                return Err("Refusing to store sensitive secret or key in graph edge.".into());
            }
            let mut props = parse_memory_map_checked(args.get("props"), "props", api_key)?;
            if let Some(ref loc) = top_location {
                props.insert("location".into(), loc.clone());
            }
            let (edge_id, gstatus) = mem.graph.upsert_edge(from, to, edge_type, props, now)?;
            dirty = gstatus.changed();
            if dirty {
                mem.schema_version = target_memory::TARGET_MEMORY_SCHEMA_VERSION;
                mem.updated_at = now;
            }
            json!({
                "action": "upsert_edge",
                "id": edge_id,
                "location": top_location,
                "status": gstatus.label(),
            })
        }
        "ingest_batch" => {
            let mut created = 0usize;
            let mut updated = 0usize;
            let mut unchanged = 0usize;
            if let Some(nodes) = args.get("nodes").and_then(Value::as_array) {
                for item in nodes {
                    let kind = arg_str(item, "kind").ok_or("Batch node missing 'kind'.")?;
                    let key = arg_str(item, "key").ok_or("Batch node missing 'key'.")?;
                    let name = arg_str(item, "name");
                    if is_sensitive_memory_value(key, api_key)
                        || name.is_some_and(|n| is_sensitive_memory_value(n, api_key))
                    {
                        return Err("Refusing to store sensitive secret or key in batch node.".into());
                    }
                    let mut attrs = parse_memory_map_checked(item.get("attrs"), "attrs", api_key)?;
                    if let Some(raw_loc) = arg_str(item, "location") {
                        let norm = target_memory::normalize_location(raw_loc)?;
                        if is_sensitive_memory_value(&norm, api_key) {
                            return Err("Refusing to store sensitive secret or key in batch node location.".into());
                        }
                        attrs.insert("location".into(), norm);
                    }
                    let node_prov = KiboProvenance {
                        worker: "agent".into(),
                        tool: arg_str(item, "tool").map(str::to_owned).or_else(|| prov.tool.clone()),
                        intent_id: item.get("intent_id").and_then(Value::as_u64).or(prov.intent_id),
                        recorded_at: prov.recorded_at,
                    };
                    let (_, st) = mem.graph.upsert_node(kind, key, name, attrs, Some(node_prov), now)?;
                    match st {
                        UpsertStatus::Created => created += 1,
                        UpsertStatus::Updated => updated += 1,
                        UpsertStatus::Unchanged => unchanged += 1,
                    }
                }
            }
            if let Some(edges) = args.get("edges").and_then(Value::as_array) {
                for item in edges {
                    let from = arg_str(item, "from").ok_or("Batch edge missing 'from'.")?;
                    let to = arg_str(item, "to").ok_or("Batch edge missing 'to'.")?;
                    let edge_type = arg_str(item, "edge_type").ok_or("Batch edge missing 'edge_type'.")?;
                    if is_sensitive_memory_value(from, api_key)
                        || is_sensitive_memory_value(to, api_key)
                        || is_sensitive_memory_value(edge_type, api_key)
                    {
                        return Err("Refusing to store sensitive secret or key in batch edge.".into());
                    }
                    let mut props = parse_memory_map_checked(item.get("props"), "props", api_key)?;
                    if let Some(raw_loc) = arg_str(item, "location") {
                        let norm = target_memory::normalize_location(raw_loc)?;
                        if is_sensitive_memory_value(&norm, api_key) {
                            return Err("Refusing to store sensitive secret or key in batch edge location.".into());
                        }
                        props.insert("location".into(), norm);
                    }
                    let (_, st) = mem.graph.upsert_edge(from, to, edge_type, props, now)?;
                    match st {
                        UpsertStatus::Created => created += 1,
                        UpsertStatus::Updated => updated += 1,
                        UpsertStatus::Unchanged => unchanged += 1,
                    }
                }
            }
            dirty = created > 0 || updated > 0;
            if dirty {
                mem.schema_version = target_memory::TARGET_MEMORY_SCHEMA_VERSION;
                mem.updated_at = now;
            }
            json!({
                "action": "ingest_batch",
                "created": created,
                "updated": updated,
                "unchanged": unchanged,
            })
        }
        "seed_endpoint" => {
            let method = arg_str(args, "method").unwrap_or("GET");
            let path = arg_str(args, "path").ok_or("Missing path.")?;
            let query = arg_str(args, "query").unwrap_or("");
            let ct = arg_str(args, "content_type");
            let evidence_ref = arg_str(args, "evidence_ref")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if let Some(ref ev) = evidence_ref
                && is_sensitive_memory_value(ev, api_key)
            {
                return Err("Refusing to store sensitive secret or key in seed_endpoint evidence_ref.".into());
            }
            let added = mem.matrix.seed_endpoint(method, path, query, ct, now);
            let gstatus = mem.seed_endpoint_graph_with_evidence(
                method,
                path,
                ct,
                top_location.as_deref(),
                evidence_ref.as_deref(),
                Some(prov),
                now,
            );
            dirty = added > 0 || gstatus.changed();
            if dirty {
                mem.updated_at = now;
            }
            json!({
                "action": "seed_endpoint",
                "method": method,
                "path": path,
                "added_cells": added,
                "location": top_location,
                "evidence_ref": evidence_ref,
                "graph_status": gstatus.label(),
            })
        }
        "seed_from_project" => {
            let key = mem.target.clone();
            let mut endpoints = 0usize;
            let mut added_cells = 0usize;
            let mut fact_batch = Vec::new();
            for entry in &project.entries {
                let host = entry.url.host_str().unwrap_or("");
                if !host.eq_ignore_ascii_case(&key) {
                    continue;
                }
                let method = &entry.method;
                let path = entry.url.path();
                let query = entry.url.query().unwrap_or("");
                let added = mem.matrix.seed_endpoint(method, path, query, None, now);
                let gstatus = mem.seed_endpoint_graph(method, path, None, Some(prov.clone()), now);
                if added > 0 || gstatus.changed() {
                    endpoints += 1;
                    added_cells += added;
                }
                fact_batch.push(format!("{method} {path}"));
            }
            let facts_added = mem.add_facts_batch(TargetFactKind::Endpoint, fact_batch, now);
            dirty = endpoints > 0 || facts_added > 0;
            if dirty {
                mem.schema_version = target_memory::TARGET_MEMORY_SCHEMA_VERSION;
                mem.updated_at = now;
            }
            json!({
                "action": "seed_from_project",
                "matched_endpoints": endpoints,
                "added_cells": added_cells,
                "facts_added": facts_added,
            })
        }
        other => return Err(format!("Unknown target_memory_update action '{other}'.")),
    };

    let (path, raw_bytes, compressed_bytes, parts) = if dirty {
        let stats = target_memory::save_target_sharded(
            dir,
            &mem,
            target_memory::MAX_TARGET_MEMORY_BYTES,
        )?;
        (stats.path, stats.raw_bytes, stats.compressed_bytes, stats.parts)
    } else {
        let p = target_memory::target_memory_path(dir, target)?;
        (p, 0, 0, 0)
    };
    Ok(json!({
        "target": mem.target,
        "path": path.display().to_string(),
        "storage": "lz4(.kmem.lz4)",
        "persisted": dirty,
        "raw_bytes": raw_bytes,
        "compressed_bytes": compressed_bytes,
        "parts": parts,
        "graph_digest": mem.graph.doc_digest(),
        "matrix_summary": mem.matrix.summary(),
        "detail": detail,
    }))
}

pub(super) fn execute_subagent_test_endpoint(
    snapshot: &SubagentSnapshot,
    args: &Value,
) -> (bool, String) {
    let inner = || -> Result<Value, String> {
        if !snapshot.allow_network_test {
            return Err("Tool 'test_endpoint' requires delegate_pentest_task mode='active_test'.".into());
        }
        let base_entry = if let Some(hid) = arg_usize(args, "history_id") {
            if hid == 0 || hid > snapshot.project.entries.len() {
                return Err(format!(
                    "History id {hid} out of range (1..={}).",
                    snapshot.project.entries.len()
                ));
            }
            Some(&snapshot.project.entries[hid - 1])
        } else {
            None
        };
        let raw_url = arg_str(args, "url")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| base_entry.map(|e| e.url.as_str().to_owned()))
            .ok_or("Missing 'url' or 'history_id' for test_endpoint.")?;
        let parsed = url::Url::parse(&raw_url).map_err(|e| format!("Invalid URL '{raw_url}': {e}"))?;
        let https = match parsed.scheme() {
            "https" => true,
            "http" => false,
            other => return Err(format!("Unsupported URL scheme '{other}'.")),
        };
        let host = parsed
            .host_str()
            .ok_or("URL missing host.")?
            .trim_matches(['[', ']'])
            .to_owned();
        let port = parsed.port_or_known_default().unwrap_or(if https { 443 } else { 80 });

        if kibo::agents::runtime::is_destructive_url(&raw_url) {
            return Err(format!(
                "Hardline safety floor blocked destructive URL '{raw_url}' (logout/delete-account route)."
            ));
        }

        if !snapshot.allow_out_of_scope {
            if snapshot.project.scope.rules().is_empty() {
                return Err("Project::scope is empty; add target scope or use YOLO Mode before subagent active testing.".into());
            }
            if !snapshot.project.scope.contains(&parsed) {
                return Err(format!("URL '{raw_url}' is outside Project::scope."));
            }
        }

        // Atomically reserve 1 active request from the session budget.
        let mut cur = snapshot
            .active_requests_budget
            .load(std::sync::atomic::Ordering::Relaxed);
        loop {
            if cur == 0 {
                return Err("Active request budget exhausted for this turn.".into());
            }
            match snapshot.active_requests_budget.compare_exchange_weak(
                cur,
                cur - 1,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        snapshot
            .active_requests_used
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let mut msg = if let Some(entry) = base_entry
            && arg_str(args, "url").is_none()
        {
            kibo::core::http_message::HttpMessage::new(
                entry.http_encoding[0].bytes(&entry.request).into_owned(),
            )
        } else {
            let method = arg_str(args, "method")
                .or_else(|| base_entry.map(|e| e.method.as_str()))
                .unwrap_or("GET")
                .trim()
                .to_ascii_uppercase();
            let path_q = match parsed.query() {
                Some(q) => format!("{}?{q}", parsed.path()),
                None => parsed.path().to_owned(),
            };
            let host_header = match parsed.port() {
                Some(p) => format!("{host}:{p}"),
                None => host.clone(),
            };
            let mut raw = format!("{method} {path_q} HTTP/1.1\r\nHost: {host_header}\r\n");
            if let Some(entry) = base_entry {
                let base_bytes = entry.http_encoding[0].bytes(&entry.request);
                let base_req = String::from_utf8_lossy(&base_bytes);
                if let Some((head, _)) = base_req.split_once("\r\n\r\n") {
                    for line in head.lines().skip(1) {
                        if let Some((k, _)) = line.split_once(':')
                            && !k.trim().eq_ignore_ascii_case("host")
                            && !k.trim().eq_ignore_ascii_case("content-length")
                        {
                            raw.push_str(line);
                            raw.push_str("\r\n");
                        }
                    }
                }
            }
            raw.push_str("\r\n");
            kibo::core::http_message::HttpMessage::new(raw.into_bytes())
        };

        if let Some(method_override) = arg_str(args, "method") {
            let m = method_override.trim().to_ascii_uppercase();
            let raw_str = String::from_utf8_lossy(msg.raw()).into_owned();
            if let Some((first, rest)) = raw_str.split_once("\r\n") {
                let mut parts = first.splitn(3, ' ');
                let _old_m = parts.next();
                let target_p = parts.next().unwrap_or("/");
                let ver = parts.next().unwrap_or("HTTP/1.1");
                let rebuilt = format!("{m} {target_p} {ver}\r\n{rest}");
                msg = kibo::core::http_message::HttpMessage::new(rebuilt.into_bytes());
            }
        }
        if let Some(headers_obj) = args.get("headers").and_then(Value::as_object) {
            for (k, v) in headers_obj {
                let val = v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string());
                if k.contains(['\r', '\n']) || val.contains(['\r', '\n']) {
                    return Err("Header name/value cannot contain CR or LF.".into());
                }
                if k.trim().eq_ignore_ascii_case("host") {
                    return Err("Overriding the Host header is not allowed in subagent test_endpoint.".into());
                }
                msg.set_header(k.trim(), &val);
            }
        }
        if let Some(raw_marker) = arg_str(args, "marker") {
            let marker = kibo::agents::kibo::EngagementMarker::new(raw_marker)?;
            let raw_with_marker =
                marker.apply_to_raw_http(&String::from_utf8_lossy(msg.raw()));
            msg = kibo::core::http_message::HttpMessage::new(raw_with_marker.into_bytes());
        }
        if let Some(body_str) = args.get("body").and_then(Value::as_str) {
            msg.set_body(body_str.as_bytes());
        }

        let service = HttpService::new(host, port, https);
        let prepared = kibo::repeater::http_engine::PreparedRequest {
            service,
            request: msg,
            settings: Default::default(),
            http_mode: HttpMode::Auto,
            override_sni: false,
            scope: Some(Arc::new(snapshot.project.scope.clone())),
            upstream_proxies: snapshot.project.upstream_proxies.clone(),
            connect_timeout_ms: 10_000,
            read_timeout_ms: 20_000,
        };
        let cancel = CancelToken::new();
        let rep = send_request(&prepared, &cancel, None, false)?;
        let redact = arg_bool(args, "redact_secrets", true);
        Ok(json!({
            "url": raw_url,
            "status": rep.response.status_code(),
            "elapsed_ms": rep.elapsed_ms,
            "first_byte_ms": rep.first_byte_ms,
            "http2": rep.used_http2,
            "remote_ip": rep.remote_ip,
            "response": redact_raw_http(rep.response.raw(), redact, MAX_HTTP_BODY_PREVIEW),
        }))
    };
    match inner() {
        Ok(val) => (true, cap_tool_json(val)),
        Err(err) => (false, cap_tool_json(json!({"error": err}))),
    }
}
