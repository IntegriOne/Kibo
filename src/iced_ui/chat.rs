//! One native workspace shared by the Chat tab and the AI dock.
use super::{App, Message as M, Tab, Task};
use iced::{
    futures::SinkExt,
    widget::{Id, markdown, text_editor},
};
use kibo::agents::providers::catalog::{Discovery, Model};
use kibo::agents::{
    Profile, Provider, Turn,
    automation::{AutomationScenario, RunTrajectory, ScorecardReport, evaluate_scenario},
    blueprint::{BlueprintConfig, BlueprintTriggerTracker},
    context::{Action as Intent, Cursor, IntruderSummary, Proposal, Scope, Snapshot},
    kibo::{
        self as agent_core, KiboAdmission, KiboAgent, KiboBrief, KiboBudget, KiboClock,
        KiboGoalSpec, KiboIntentOrigin, KiboLoopHarness, KiboRoundAdmission, KiboRunInfo,
        KiboWorker,
    },
    providers::{Call, Format, Reply, RATE_LIMIT_DELAYS, StreamDelta, Usage},
    runtime::{
        AutonomyPolicy, GuardrailDecision, IterationBudget, REPETITION_LOOP_INTERRUPTED,
        RUN_BUDGET_WRAPUP_NOTICE, SafetyContext, SafetyDecision, ToolGuardrails, UNLIMITED_ROUNDS,
        UNLIMITED_RUN_SECS, VerificationLedger, compact_agent_turns, evaluate_tool_policy,
        is_parallel_safe_tool, is_repetition_dominated, max_parallel_subagents,
    },
    subscription::{self, Login, SignIn, SignInPrompt},
    tools::{
        ChatTurn, RiskTier, ToolCallRequest, ToolResultItem, ToolSpec, all_tool_specs,
        cap_tool_json, find_tool_spec,
    },
};
use serde_json::json;
use std::{
    collections::{BTreeSet, HashMap},
    path::PathBuf,
    sync::Arc,
};
use zeroize::Zeroizing;
mod agent_bridge;
mod commands;
mod compact;
mod home;
mod journal;
mod library;
mod memory_console;
mod notes;
mod orchestrator;
mod pentest;
mod plan;
mod provider_store;
mod selection;
mod sessions_db;
mod view;
mod writing;

const AGENT_SYSTEM_PROMPT: &str = "You are Kibo's embedded security engineering assistant. Use the supplied Kibo API tools to inspect HTTP/WebSocket traffic (`search_http_proxy`, `search_websocket_proxy`, `get_http_full`, `get_websocket_full`), Repeater tabs and synchronized single-packet groups (`set_http_to_repeater`, `set_websocket_to_repeater`, `edit_repeater_request`, `send_repeater_http`, `send_repeater_websocket`, `create_repeater_group`, `send_group_single_packet`), Intruder sandbox attacks (`set_http_to_intruder`, `list_intruder_tabs`, `configure_intruder`, `start_intruder`, `list_intruder_attacks`, `control_intruder`, `await_engine_task`, `get_intruder_results`, `get_intruder_result_detail`), dedicated LZ4-compressed graph-first per-target memory (`save_memory`, `read_memory`, `find_memory` storing `.kmem.lz4` per host), and project-scoped full HTTP + JS web memory (`save_web_memory`, `fetch_web_assets`, `read_web_memory`, `find_web_memory`) instead of guessing. Always call `find_memory` / `read_memory` (`action=\"outline\"` or `action=\"coverage\"` before assuming untested, `action=\"trace\"` for BFS relationship walks), and persist every recon fact or test verdict with `save_memory` (`action=\"add_fact\"`, `record_test`, `upsert_node`, `upsert_edge`, or `ingest_batch` so refuted tests are never repeated). Capture full raw HTTP exchanges and full JS bundles via `save_web_memory` / `fetch_web_assets` and inspect them in bounded slices with `read_web_memory`; in `save_memory` store ONLY the compact `location` full proxy URL with `:line:column` (e.g. `\"location\": \"https://example.com/assets/js/01.js:50:100\"`) or `web:` `evidence_ref`, NEVER full JS or HTML bodies. Respect user approvals for state-changing or active network actions, never fabricate tool evidence, and never write secrets or credentials to persistent skills, goals, or memory.

## Internal Goal & Sub-Goal Execution Protocol
1. Plan first: Whenever you work on a goal, workflow, or multi-step task, ensure an active goal exists (`create_goal` if none is active) and you MUST manually define concrete, ordered sub-goals using `create_sub_goals` before starting execution.
2. Execute sequentially: Call `read_sub_goal` to inspect sub-goal #1, work on it until fully verified, then call `finish_sub_goal` with brief evidence. Only then move to sub-goal #2, repeating sequentially until all sub-goals are finished. Use `read_goal`, `update_goal`, `delete_goal`, `update_sub_goal`, or `delete_sub_goal` whenever the plan needs adjustment.
3. Finish and summarize: Once every sub-goal is completed, call `finish_goal` with a concise summary, then deliver a clear final summary to the user describing what was accomplished.
4. Strict internal privacy: NEVER mention, reveal, or refer to internal goal or sub-goal tool names (`create_goal`, `read_goal`, `update_goal`, `finish_goal`, `delete_goal`, `create_sub_goals`, `read_sub_goal`, `update_sub_goal`, `finish_sub_goal`, `delete_sub_goal`) or internal goal/sub-goal planning mechanics in user-facing responses.";

/// Detects when a tool-enabled model mistakenly checks its native CLI/MCP tool
/// registry and claims Kibo's host-bridged tools are missing, OR claims in prose
/// that a bridge request was issued / asks the user for returned JSON without
/// emitting an `opensuite-tool-call` block.
fn detect_missing_tool_bridge_claim(text: &str, prior_tool_results: bool) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let pseudo_bridge_prose = [
        "bridge request has been issued",
        "provide the bridge",
        "returned json",
        "waiting for the bridge",
        "bridge's returned",
        "bridge’s returned",
    ]
    .iter()
    .any(|kw| lower.contains(kw));
    if pseudo_bridge_prose {
        if prior_tool_results {
            return Some(
                "Kibo already executed the previous tool calls and included their JSON results in the conversation transcript. Read those tool result turns and continue from them. If you need more data, emit a new `opensuite-tool-call` fenced JSON block. Do not ask the user to provide bridge output."
                    .to_owned(),
            );
        }
        return Some(
            "You did NOT emit an `opensuite-tool-call` fenced JSON block, so Kibo did NOT \
             execute any tool. Never claim a bridge request was issued in prose or ask the user \
             to provide returned JSON. Emit the actual `opensuite-tool-call` JSON block right now \
             with the tools you want Kibo to run."
                .to_owned(),
        );
    }

    let mentions_kibo_surface = [
        "save_web_memory",
        "read_web_memory",
        "search_http_proxy",
        "web memory",
        "repeater",
        "intruder",
        "delegate_pentest_task",
        "tool kibo",
        "kibo tools",
        "bridge kibo",
    ]
    .iter()
    .any(|kw| lower.contains(kw));
    if !mentions_kibo_surface {
        return None;
    }
    let claims_missing = [
        "registry tool",
        "tool registry",
        "tidak muncul",
        "tidak tersedia",
        "belum bisa",
        "perlu mengekspos",
        "not exposed",
        "no kibo tools",
        "not in my tool",
        "missing from",
        "cannot access kibo",
    ]
    .iter()
    .any(|kw| lower.contains(kw));
    if !claims_missing {
        return None;
    }
    Some(
        "Kibo tools ARE active and exposed to this session through the Kibo host bridge \
         (your native CLI/MCP registry is intentionally empty). Do NOT check your native tool \
         registry. Invoke the Kibo tools directly right now by replying with a fenced \
         `opensuite-tool-call` JSON block, for example:\n\
         ```opensuite-tool-call\n\
         {\"tool_calls\":[{\"name\":\"save_web_memory\",\"arguments\":{\"action\":\"sync_history\",\"target\":\"<host>\"}}]}\n\
         ```"
            .to_owned(),
    )
}

fn build_agent_system_prompt(session: &Session, home: Option<&home::Home>) -> String {
    let mut prompt = String::from(AGENT_SYSTEM_PROMPT);
    if let Some(guidance) = session.phase_guard.phase.prompt_guidance() {
        prompt.push_str("\n\n");
        prompt.push_str(guidance);
    }
    if session.phase_guard.phase.is_recon() {
        prompt.push_str("\n\n");
        prompt.push_str(&session.phase_guard.recon.prompt_checkpoint());
    } else if session.phase_guard.phase == kibo::agents::orchestrator::OrchestratorPhase::Testing {
        prompt.push_str("\n\n");
        prompt.push_str(
            &session
                .phase_guard
                .testing
                .prompt_checkpoint(session.phase_guard.pending_record_test.as_deref()),
        );
    }
    let objective = if session.workflow_active {
        session.objective()
    } else {
        String::new()
    };
    if !objective.is_empty() {
        prompt.push_str("\n\n## Active Workflow Checklist");
        if let Some(goal) = session.record.plan.active() {
            prompt.push_str(" (");
            prompt.push_str(pentest::current_phase_label(goal));
            prompt.push(')');
        }
        prompt.push('\n');
        prompt.push_str(&objective);
        if let Some(goal) = session.record.plan.active()
            && goal.tasks.is_empty()
        {
            prompt.push_str(
                "\nAction required: No sub-goals are defined yet for this goal. First call `create_sub_goals` to manually plan the ordered sub-goals, then read and finish them one by one before calling `finish_goal`.\n",
            );
        }
    }
    if session.evidence_ledger.total_proofs() > 0
        || (session.workflow_active && session.record.plan.active().is_some())
    {
        prompt.push_str("\n\n## Verified Pentest Evidence Ledger\n");
        prompt.push_str(&session.evidence_ledger.prompt_summary());
    }
    if let Some(kibo_agent) = &session.kibo {
        prompt.push_str("\n\n## Kibo Autonomous Run State\n");
        prompt.push_str(&kibo_agent.prompt_section(chrono::Local::now().timestamp()));
    }
    let skills_index = session.record.library.prompt_index();
    if !skills_index.is_empty() {
        prompt.push_str("\n\n## Skills (Reusable Procedures)\nSave target-specific facts with `save_memory`. Only when you verify a genuinely reusable, non-trivial multi-step procedure not already listed below (e.g. bootloader JS discovery, persisted GraphQL enumeration, or a verified replay/race pattern), call `propose_skill` to stage it in Memory & skills (Pending review) without secrets, cookies, or raw HTTP/JS bodies. Call `read_skill` to load an approved skill's full steps.\n");
        prompt.push_str(&skills_index);
    }
    if !session.resume_header.trim().is_empty() {
        prompt.push_str("\n\n");
        prompt.push_str(session.resume_header.trim());
    }
    if let Some(home) = home {
        let memory = notes::prompt_memory_section(home);
        if !memory.is_empty() {
            prompt.push_str("\n\n## Persistent Memory\n");
            prompt.push_str(&memory);
        }
    }
    prompt
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Page {
    Chat,
    Provider,
    Settings,
    Context,
    History,
    Help,
    Permissions,
    WorkflowHelp,
    Goals,
    Orchestrator,
    Examples,
    Usage,
    Library,
    Notes,
}
#[derive(Clone, Copy)]
pub(super) enum Field {
    Url,
    #[cfg(test)]
    Model,
    Key,
    Context,
    Output,
    Temperature,
    Path,
    Tab,
    Check,
}
#[derive(Clone)]
pub(super) enum Action {
    Journal(journal::Event),
    Command(commands::Command),
    Library(library::Action),
    MemoryConsole(memory_console::Action),
    Notes(notes::Event),
    DraftDocument,
    NoticeTick,
    Dock,
    ToggleSessions,
    ResizeSidebar(Option<f32>),
    ToggleResponseOptions,
    ToggleGoalInstructions,
    ToggleGoalDropdown,
    Page(Page),
    New,
    Open(usize),
    Delete,
    Edit(text_editor::Action),
    FocusComposer,
    Choose(Provider),
    PickCustomEndpoint(provider_store::SavedCustomEndpoint),
    NewCustomEndpoint,
    DeleteCustomEndpoint(String),
    SetCustomLabel(String),
    RefreshModels,
    PickModel(Model),
    ToggleThinking(usize),
    ToggleToolsGroup(usize),
    ToggleTrace(usize, usize),
    RemoveQueued(usize),
    NewPromptTemplate,
    EditPromptTemplate(String),
    SetPromptTitle(String),
    SetPromptBody(String),
    SavePromptTemplate,
    CancelPromptTemplate,
    DeletePromptTemplate(String),
    PickReasoning(kibo::agents::orchestrator::ReasoningEffort),
    SetContextLimit(usize),
    Format(Format),
    Set(Field, Zeroizing<String>),
    Stream(bool),
    ToggleTools(bool),
    ToggleSaveSqlite(bool),
    ToggleStrictVerify(bool),
    SetAutonomyPolicy(AutonomyPolicy),
    SetPhase(kibo::agents::orchestrator::OrchestratorPhase),
    SessionFilter(sessions_db::SessionFilter),
    HistoryNearTop(i64),
    EarlierMessages(i64, usize),
    OlderSessionsLoaded(
        Arc<()>,
        Result<Vec<sessions_db::SessionSummaryRow>, &'static str>,
    ),
    OpenSavedSession(i64),
    DeleteSavedSession(i64),
    ToggleSessionMenu,
    OrchestratorProvider(Provider),
    OrchestratorCustomKey(String),
    OrchestratorToggle(bool),
    OrchestratorModel(kibo::agents::orchestrator::ModelRole, Option<String>),
    OrchestratorReasoning(
        kibo::agents::orchestrator::ModelRole,
        kibo::agents::orchestrator::ReasoningEffort,
    ),
    OrchestratorPref(orchestrator::PrefKind, bool),
    OrchestratorDefaultComplexity(kibo::agents::orchestrator::TaskComplexity),
    OrchestratorMaxEscalations(u8),
    OrchestratorPricingModel(String),
    OrchestratorPricingInput(String),
    OrchestratorPricingOutput(String),
    OrchestratorPricingSet,
    OrchestratorPricingRemove(String),
    OrchestratorReset,
    OrchestratorDiscard,
    OrchestratorSave,
    ActivityToggleAllTasks,
    ActivityToggleAttempts,
    ActivityDismiss(usize),
    WorkflowTarget(String),
    AddWorkflowScopeTarget,
    QuickStartWorkflow(String),
    UseExampleCommand(String),
    ToggleWorkflowAdvanced,
    ToggleToolCatalog,
    FilterTools(String),
    PollEngineWaits,
    RunAutomationSelfCheck,
    ExportAutomation(String),
    RunPendingBlueprint,
    DismissPendingBlueprint,
    ApprovePendingTools { always_allow: bool },
    DenyPendingTools,
    ToolDone(agent_bridge::AsyncToolOutcome),
    WebMemoryAutoSyncDone { epoch: u64, changed: bool },
    WorkflowSaved(Arc<()>, Result<(), &'static str>),
    WorkflowLoaded(Arc<()>, Result<pentest::ReloadedWorkflow, &'static str>),
    RetryWorkflowSave,
    ClearWorkflow,
    Connect,
    SignIn(SignIn),
    ReopenSignIn,
    Disconnect,
    Send,
    Stop,
    Update(Arc<()>, Progress),
    Toggle(Scope, bool),
    Preview(Cursor),
    Detach,
    Navigate(Scope),
    Inspect,
    Confirm,
    Cancel,
    Compare,
    Export,
}
#[derive(Clone)]
pub(super) enum Progress {
    Models(Result<Vec<Model>, &'static str>),
    Usage(Usage),
    Delta(String),
    Thinking(String),
    /// One-time provider-handoff summarize round completed.
    Handoff(Result<String, &'static str>),
    /// Rate-limited mid-run: backing off before retrying the same request.
    RetryNotice(usize, u64),
    Reply(Result<Reply, &'static str>),
    Login(Result<Login, &'static str>),
    Prompt(SignInPrompt),
    Export(Result<&'static str, &'static str>),
}
// Iced diagnostics must never format a key, conversation, login status or project context.
impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Agents")
    }
}
fn msg(a: Action) -> M {
    M::Chat(a)
}
#[derive(Clone)]
pub(super) struct PendingBlueprintTrigger {
    pub name: String,
    pub config: BlueprintConfig,
    pub body: String,
    pub context: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct CustomPrompt {
    pub id: String,
    pub title: String,
    pub body: String,
}

fn prompts_path(home: &home::Home) -> std::path::PathBuf {
    home.agents.join("prompts.json")
}

fn load_custom_prompts(home: &home::Home) -> Vec<CustomPrompt> {
    let path = prompts_path(home);
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    serde_json::from_slice::<Vec<CustomPrompt>>(&bytes).unwrap_or_default()
}

fn save_custom_prompts(home: &home::Home, prompts: &[CustomPrompt]) {
    let _ = kibo::core::private_files::ensure_directory(&home.agents);
    if let Ok(json) = serde_json::to_vec_pretty(prompts) {
        let _ = kibo::core::private_files::write_bytes(&prompts_path(home), &json);
    }
}

pub(super) struct State {
    pub(super) dock: bool,
    sessions_hidden: bool,
    sidebar_width: Option<f32>,
    response_options_open: bool,
    goal_instructions_open: bool,
    goal_dropdown_open: bool,
    session_menu_open: bool,
    pub(super) previous: Tab,
    journal: journal::Journal,
    storage: library::store::Storage,
    notes: notes::Editor,
    notice_remaining: u8,
    sessions: Vec<Session>,
    index: usize,
    page: Page,
    workflow: pentest::WorkflowStorage,
    orchestrator: orchestrator::ConfigState,
    memory_console: memory_console::MemoryConsole,
    engine_waits: Vec<agent_bridge::EngineWait>,
    blueprint_tracker: BlueprintTriggerTracker,
    seen_in_scope_hosts: BTreeSet<String>,
    last_blueprint_schedule_tick: Option<chrono::NaiveDateTime>,
    pending_blueprint: Option<PendingBlueprintTrigger>,
    active_scenario: Option<AutomationScenario>,
    last_trajectory: Option<RunTrajectory>,
    last_scorecard: Option<ScorecardReport>,
    workflow_target: String,
    workflow_advanced: bool,
    show_writing_goal: bool,
    show_tool_catalog: bool,
    tool_filter: String,
    pub(super) web_watch: agent_bridge::WebMemoryWatchState,
    saved_sessions: Vec<sessions_db::SessionSummaryRow>,
    session_filter: sessions_db::SessionFilter,
    custom_endpoints: Vec<provider_store::SavedCustomEndpoint>,
    custom_prompts: Vec<CustomPrompt>,
    prompt_form_open: bool,
    prompt_editing_id: Option<String>,
    prompt_draft_title: String,
    prompt_draft_body: String,
}
impl Default for State {
    fn default() -> Self {
        Self {
            dock: false,
            sessions_hidden: false,
            sidebar_width: None,
            response_options_open: false,
            goal_instructions_open: false,
            goal_dropdown_open: false,
            session_menu_open: false,
            previous: Tab::Dashboard,
            journal: Default::default(),
            storage: Default::default(),
            notes: Default::default(),
            notice_remaining: 0,
            sessions: vec![Session::new(Provider::OpenAI.profile())],
            index: 0,
            page: Page::Chat,
            workflow: Default::default(),
            orchestrator: Default::default(),
            memory_console: Default::default(),
            engine_waits: Vec::new(),
            blueprint_tracker: BlueprintTriggerTracker::new(180),
            seen_in_scope_hosts: BTreeSet::new(),
            last_blueprint_schedule_tick: None,
            pending_blueprint: None,
            active_scenario: None,
            last_trajectory: None,
            last_scorecard: None,
            workflow_target: String::new(),
            workflow_advanced: false,
            show_writing_goal: false,
            show_tool_catalog: true,
            tool_filter: String::new(),
            web_watch: Default::default(),
            saved_sessions: Vec::new(),
            session_filter: sessions_db::SessionFilter::All,
            custom_endpoints: Vec::new(),
            custom_prompts: Vec::new(),
            prompt_form_open: false,
            prompt_editing_id: None,
            prompt_draft_title: String::new(),
            prompt_draft_body: String::new(),
        }
    }
}

const SESSION_PAGE_SIZE: usize = 50;
const TRANSCRIPT_PAGE_SIZE: usize = 32;
const HISTORY_ID: &str = "chat-session-history";

impl State {
    /// Sends the active session's composer draft as the next turn (`A::Send`).
    pub(super) fn send_current_draft(&mut self, index: usize, project: &kibo::Project) -> Task<M> {
        let s = &mut self.sessions[index];
        if s.plain()
            && s.record
                .plan
                .goals
                .last()
                .is_some_and(|g| g.phase == plan::Phase::Blocked)
        {
            s.status = "Goal blocked. Review the remaining tasks before resuming.".into();
            return Task::none();
        }
        if s.record.keep
            && (s.contains_key(&s.editor.text()) || library::sensitive(&s.editor.text()))
        {
            s.status = "Remove sensitive information or turn off local saving first.".into();
            return Task::none();
        }
        if s.record.keep && !s.plain() {
            s.status =
                "Use a separate chat for project tools and attachments, or turn off local history."
                    .into();
            return Task::none();
        }
        let home = self.storage.home.clone();
        // Provider handoff: a one-time summarize round lets the new provider
        // read the earlier chat before the real request (rate limits, quota
        // windows and outages on the old provider are the usual triggers).
        if !s.plain() && s.handoff_from.is_some() && s.profile.provider.cli().is_none() {
            let input = s.input();
            let turns = s.handoff_summary_turns();
            let call = Call::chat(&s.profile, &turns)
                .map(|c| c.with_project_network(project));
            if let Ok(call) = call {
                s.outgoing = Some(Outgoing {
                    rendered: markdown::parse(input.trim()).collect(),
                    draft: input.clone(),
                    time: chat_timestamp(),
                    started: iced::time::Instant::now(),
                });
                s.active_user_input = Some(input);
                s.editor = text_editor::Content::new();
                return Task::batch([
                    s.start(Job::Handoff(call)),
                    iced::widget::operation::snap_to(
                        TRANSCRIPT_ID,
                        iced::widget::scrollable::RelativeOffset::START,
                    ),
                ]);
            }
        }
        let job = s.job_with_home(project, home.as_ref());
        match job {
            Ok(j) => {
                let draft = s.editor.text();
                s.outgoing = Some(Outgoing {
                    rendered: markdown::parse(draft.trim()).collect(),
                    draft,
                    time: chat_timestamp(),
                    started: iced::time::Instant::now(),
                });
                s.editor = text_editor::Content::new();
                // With anchor_bottom, zero is the newest message.
                return Task::batch([
                    s.start(j),
                    iced::widget::operation::snap_to(
                        TRANSCRIPT_ID,
                        iced::widget::scrollable::RelativeOffset::START,
                    ),
                ]);
            }
            Err(e) => {
                s.active_user_input = None;
                s.status = e.into();
            }
        }
        Task::none()
    }

    /// Holds the composer draft in the session's message queue (oldest first).
    /// The oldest entry auto-sends when the in-flight turn completes.
    fn enqueue_current_draft(&mut self) -> Task<M> {
        let s = &mut self.sessions[self.index];
        let text = s.editor.text();
        if text.trim().is_empty() {
            s.status = "Enter a message.".into();
            return Task::none();
        }
        if s.queue.len() >= 10 {
            s.status = "Queue is full (10 messages). Remove one first.".into();
            return Task::none();
        }
        s.queue.push(Queued {
            text,
            time: chat_timestamp(),
        });
        s.editor = text_editor::Content::new();
        s.status = format!(
            "Queued ({} waiting). It sends automatically when the agent finishes.",
            s.queue.len()
        );
        Task::none()
    }

    /// Sends the oldest queued draft of the first idle session that holds one.
    fn flush_message_queue(&mut self, project: &kibo::Project) -> Task<M> {
        let Some(i) = self.sessions.iter().position(|s| {
            !s.queue.is_empty() && s.pending.is_none() && s.pending_tools.is_none()
        }) else {
            return Task::none();
        };
        let next = self.sessions[i].queue.remove(0);
        self.sessions[i].editor = text_editor::Content::with_text(&next.text);
        self.send_current_draft(i, project)
    }

    /// Summarize round finished: store the brief and fire the real request so
    /// the conversation continues on the new provider with restored context.
    fn complete_handoff(
        &mut self,
        index: usize,
        result: Result<String, &'static str>,
        project: &kibo::Project,
    ) -> Task<M> {
        let home = self.storage.home.clone();
        let s = &mut self.sessions[index];
        let from = s.handoff_from.take().unwrap_or_else(|| "another provider".into());
        s.handoff_summary = result.ok().map(|summary| {
            format!("[Context handoff — the earlier part of this chat ran on {from}. Summary of the earlier conversation:]\n{summary}\n\n[Current message]\n")
        });
        let input = s.active_user_input.take().unwrap_or_default();
        if input.trim().is_empty() {
            s.restore_draft();
            s.status = "Handoff failed — resend the message.".into();
            return Task::none();
        }
        s.editor = text_editor::Content::with_text(&input);
        let job = s.job_with_home(project, home.as_ref());
        match job {
            Ok(job) => {
                s.editor = text_editor::Content::new();
                return s.start(job);
            }
            Err(e) => {
                s.restore_draft();
                s.active_user_input = None;
                s.status = e.into();
            }
        }
        Task::none()
    }

    pub(super) fn persist_active_provider(&self, index: usize) {
        if cfg!(test) {
            return;
        }
        let Some(home) = self.storage.home.as_ref() else {
            return;
        };
        let Some(s) = self.sessions.get(index) else {
            return;
        };
        let _ = provider_store::save_active_profile(home, &s.profile, &s.path);
    }

    pub(super) fn refresh_custom_endpoints(&mut self) {
        let Some(home) = self.storage.home.as_ref() else {
            self.custom_endpoints.clear();
            return;
        };
        self.custom_endpoints = provider_store::list_custom_endpoints(home);
        if let Some(s) = self.sessions.get_mut(self.index)
            && s.profile.provider == Provider::Custom
            && let Some(ep) = self
                .custom_endpoints
                .iter()
                .find(|ep| ep.url == s.profile.url)
        {
            s.custom_label = ep.label.clone();
        }
    }

    pub(super) fn refresh_saved_sessions(&mut self) {
        self.refresh_custom_endpoints();
        if let Some(home) = self.storage.home.as_ref() {
            self.custom_prompts = load_custom_prompts(home);
        }
        // A new query, mutation or project invalidates any in-flight page.
        self.journal.loading_older = None;
        let Some(home) = self.storage.home.as_ref() else {
            self.saved_sessions.clear();
            self.journal.has_more = false;
            return;
        };
        let limit = SESSION_PAGE_SIZE.saturating_add(self.journal.extra_rows);
        let result = sessions_db::open(home).and_then(|conn| {
            sessions_db::list_sessions(
                &conn,
                self.session_filter,
                &self.journal.search,
                limit.saturating_add(1),
            )
        });
        match result {
            Ok(mut rows) => {
                self.journal.has_more = rows.len() > limit;
                rows.truncate(limit);
                self.saved_sessions = rows;
                self.journal.db_error = None;
            }
            Err(_) => {
                self.journal.db_error = Some("Could not load saved chats. Check local storage.")
            }
        }
    }

    fn newest_history() -> Task<M> {
        iced::widget::operation::snap_to(
            HISTORY_ID,
            iced::widget::scrollable::RelativeOffset::START,
        )
    }

    fn load_older_sessions(&mut self, oldest_id: i64) -> Task<M> {
        let Some(oldest) = self.saved_sessions.last() else {
            return Task::none();
        };
        if !self.journal.has_more || self.journal.loading_older.is_some() || oldest.id != oldest_id
        {
            return Task::none();
        }
        let Some(home) = self.storage.home.clone() else {
            return Task::none();
        };
        let cursor = (oldest.updated_at, oldest.id);
        let filter = self.session_filter;
        let search = self.journal.search.clone();
        let token = Arc::new(());
        self.journal.loading_older = Some(token.clone());
        Task::perform(
            crate::workers::run(move || {
                let conn = sessions_db::open(&home)?;
                sessions_db::list_session_page(
                    &conn,
                    filter,
                    &search,
                    SESSION_PAGE_SIZE + 1,
                    Some(cursor),
                )
            }),
            move |result| {
                msg(Action::OlderSessionsLoaded(
                    token.clone(),
                    result.and_then(|rows| {
                        rows.map_err(|_| "Could not load older chats. Scroll up to retry.")
                    }),
                ))
            },
        )
    }

    fn extract_host_from_json(raw: &str) -> Option<String> {
        let val = serde_json::from_str::<serde_json::Value>(raw).ok()?;
        for key in ["target", "host", "cdn_host"] {
            if let Some(h) = val.get(key).and_then(|v| v.as_str()) {
                let t = h.trim();
                if !t.is_empty() {
                    return Some(t.to_owned());
                }
            }
        }
        for key in ["url", "target_url", "target_origin"] {
            if let Some(u) = val.get(key).and_then(|v| v.as_str())
                && let Ok(parsed) = url::Url::parse(u.trim())
                && let Some(h) = parsed.host_str()
            {
                return Some(h.to_owned());
            }
        }
        None
    }

    pub(super) fn persist_session_db(&mut self, index: usize, status_override: Option<&str>) {
        let Some(home) = self.storage.home.clone() else {
            return;
        };
        let Some(s) = self.sessions.get_mut(index) else {
            return;
        };
        // Strictly honor actual storage policy: never persist chats labeled memory-only.
        if !s.saves_to_sqlite() || (s.turns.is_empty() && s.saved_tool_events.is_empty()) {
            return;
        }
        let Ok(mut conn) = sessions_db::open(&home) else {
            self.journal.db_error = Some("Chat not saved. Could not open the local database.");
            return;
        };
        let mut messages = Vec::with_capacity(s.turns.len() * 2);
        let mut extras: Vec<(i64, String, String)> = Vec::new();
        for t in &s.turns {
            if !t.input.is_empty() {
                messages.push(("user".to_owned(), t.input.clone()));
            }
            if !t.output.is_empty() {
                let seq = messages.len() as i64;
                messages.push(("assistant".to_owned(), t.output.clone()));
                if !t.thinking.is_empty() || !t.tools.is_empty() {
                    let tools_json =
                        serde_json::to_string(&t.tools).unwrap_or_else(|_| "[]".to_owned());
                    extras.push((seq, t.thinking.clone(), tools_json));
                }
            }
        }
        let plan_json = serde_json::to_string(&s.record.plan).ok();
        let goal_meter_json = s
            .record
            .goal_meter
            .as_ref()
            .and_then(|g| serde_json::to_string(g).ok());
        let secrets = [s.profile.key.as_str()];
        let title = s.saved_title(&secrets);
        let target_host = s
            .saved_tool_events
            .iter()
            .rev()
            .find_map(|(_, _, args, _, res)| {
                Self::extract_host_from_json(args).or_else(|| Self::extract_host_from_json(res))
            })
            .or_else(|| s.target_host.clone())
            .filter(|t| !t.trim().is_empty());
        if target_host.is_some() {
            s.target_host = target_host.clone();
        }
        let model = (!s.profile.model.trim().is_empty()).then_some(s.profile.model.as_str());
        let provider = s.profile.provider.to_string();
        let profile_key = provider_store::entry_key(s.profile.provider, &s.profile.url);
        let status = status_override.unwrap_or_else(|| {
            if s.pending.is_some() || s.pending_tools.is_some() {
                "paused"
            } else {
                "idle"
            }
        });
        let result = sessions_db::upsert_session(
            &mut conn,
            &sessions_db::UpsertSession {
                id: s.db_id,
                legacy_key: None,
                title: &title,
                target_host: target_host.as_deref(),
                provider: &provider,
                profile_key: Some(&profile_key),
                model,
                tools_enabled: s.tools_enabled,
                summary: &s.record.summary,
                cleared: s.record.cleared,
                offset: s.record.offset,
                plan_json: plan_json.as_deref(),
                goal_meter_json: goal_meter_json.as_deref(),
                status,
                archived: s.record.archived,
                messages: &messages,
                extras: &extras,
                tool_events: &s.saved_tool_events,
                extra_secrets: &secrets,
            },
        );
        match result {
            Ok(id) => s.db_id = Some(id),
            Err(_) => {
                self.journal.db_error = Some("Chat not saved. Check local storage and try again.");
                return;
            }
        }
        self.refresh_saved_sessions();
    }

    fn show_chat(&mut self, index: usize) -> Task<M> {
        self.index = index;
        self.journal.renaming = None;
        self.goal_dropdown_open = false;
        self.page = Page::Chat;
        self.attach_library();
        iced::widget::operation::snap_to(
            TRANSCRIPT_ID,
            iced::widget::scrollable::RelativeOffset::START,
        )
    }

    fn open_saved_session(&mut self, id: i64) -> Task<M> {
        if let Some(pos) = self.sessions.iter().position(|s| s.db_id == Some(id)) {
            return self.show_chat(pos);
        }
        let Some(home) = self.storage.home.as_ref() else {
            return Task::none();
        };
        let Ok(Some(loaded)) =
            sessions_db::open(home).and_then(|conn| sessions_db::load_session(&conn, id))
        else {
            self.journal.db_error = Some("Could not open this chat. Check local storage.");
            return Task::none();
        };
        let Some(provider) = Provider::ALL
            .into_iter()
            .find(|p| p.to_string() == loaded.provider)
        else {
            self.journal.db_error = Some("This chat uses an unavailable provider.");
            return Task::none();
        };
        let current = &self.sessions[self.index];
        let (mut profile, cli_path) = provider_store::profile_for_resume(
            home,
            provider,
            loaded.profile_key.as_deref(),
            &current.profile,
            &current.path,
        );
        if let Some(m) = loaded.model.as_deref()
            && !m.trim().is_empty()
        {
            profile.model = m.to_owned();
        }
        let mut s = Session::new(profile);
        if !cli_path.is_empty() {
            s.path = cli_path;
        } else {
            s.path = subscription::locate(provider)
                .map(|p| p.display().to_string())
                .unwrap_or_default();
        }
        s.db_id = Some(loaded.id);
        s.target_host = loaded.target_host.clone();
        s.tools_enabled = loaded.tools_enabled;
        // Consent is NEVER restored from disk; always resume in safe Ask First mode.
        s.autonomy_policy = AutonomyPolicy::Manual;
        s.record.title = loaded.title;
        s.record.summary = loaded.summary;
        s.record.cleared = loaded.cleared;
        s.record.offset = loaded.offset;
        s.record.archived = loaded.archived;
        // Keep is consent for the plain text journal only. Agent history stays in SQLite.
        s.record.keep = !loaded.tools_enabled;
        s.private_history = loaded.tools_enabled;
        s.reconnecting = s.profile.key.is_empty();
        if let Some(pj) = loaded.plan_json.as_deref()
            && let Ok(plan) = serde_json::from_str::<plan::Plan>(pj)
        {
            s.record.plan = plan;
        }
        if let Some(gm) = loaded.goal_meter_json.as_deref()
            && let Ok(meter) = serde_json::from_str::<orchestrator::GoalMeter>(gm)
        {
            s.record.goal_meter = Some(meter);
        }
        let mut turns = Vec::new();
        let mut pending_user: Option<(String, i64)> = None;
        for msg in &loaded.messages {
            match msg.role.as_str() {
                "user" => {
                    if let Some((prev, ts)) = pending_user.take() {
                        turns.push(Exchange {
                            time: sessions_db::format_message_time(ts),
                            input: prev,
                            output: String::new(),
                            ..Default::default()
                        });
                    }
                    pending_user = Some((msg.content.clone(), msg.created_at));
                }
                "assistant" => {
                    let (input, ts) = pending_user
                        .take()
                        .unwrap_or_else(|| (String::new(), msg.created_at));
                    let (thinking, tools) = loaded
                        .extras
                        .get(&msg.seq)
                        .map(|(t, json)| {
                            (
                                t.clone(),
                                serde_json::from_str::<Vec<TraceCall>>(json).unwrap_or_default(),
                            )
                        })
                        .unwrap_or_default();
                    turns.push(Exchange {
                        time: sessions_db::format_message_time(ts),
                        input,
                        output: msg.content.clone(),
                        thinking,
                        tools,
                        thinking_open: false,
                        tools_open: false,
                    });
                }
                _ => {}
            }
        }
        if let Some((leftover, ts)) = pending_user {
            turns.push(Exchange {
                time: sessions_db::format_message_time(ts),
                input: leftover,
                output: String::new(),
                ..Default::default()
            });
        }
        s.turns = turns;
        s.record.offset = loaded.offset.min(s.turns.len());
        s.record.cleared = loaded.cleared.min(s.record.offset);
        s.render_latest();
        s.saved_tool_events = loaded
            .tool_events
            .iter()
            .map(|e| {
                (
                    e.call_id.clone(),
                    e.tool_name.clone(),
                    e.args_redacted.clone(),
                    e.ok,
                    e.result_summary.clone(),
                )
            })
            .collect();
        let target_mem_dir = home.target_memory_root();
        s.resume_header = if s.record.cleared >= s.turns.len() && s.record.summary.trim().is_empty()
        {
            String::new()
        } else {
            sessions_db::build_resume_header(
                loaded.target_host.as_deref(),
                &loaded.status,
                &s.record.summary,
                &loaded.tool_events,
                Some(&target_mem_dir),
            )
        };
        s.status = if provider == Provider::Custom && s.profile.url.is_empty() {
            "Chat restored. Set the original endpoint in Provider before sending.".into()
        } else if provider.cli().is_some() {
            "Chat restored. Allow CLI access in Provider before sending.".into()
        } else if s.reconnecting {
            "Chat restored. Check your credentials in Provider before sending.".into()
        } else {
            "Chat restored. Permissions reset to Ask first.".into()
        };
        self.journal.db_error = None;
        self.sessions.push(s);
        self.show_chat(self.sessions.len() - 1)
    }

    fn delete_chat(&mut self, id: Option<i64>) -> Task<M> {
        let position = match id {
            Some(id) => {
                let Some(home) = self.storage.home.as_ref() else {
                    return Task::none();
                };
                if sessions_db::open(home)
                    .and_then(|conn| sessions_db::delete_session(&conn, id))
                    .is_err()
                {
                    self.journal.db_error = Some("Could not delete this chat. It is still saved.");
                    return Task::none();
                }
                self.sessions.iter().position(|s| s.db_id == Some(id))
            }
            None => Some(self.index),
        };
        if id.is_some() {
            self.saved_sessions.retain(|r| Some(r.id) != id);
            self.refresh_saved_sessions();
        }
        let Some(position) = position else {
            return Task::none();
        };
        let current = position == self.index;
        let removed = self.sessions.remove(position);
        if self.sessions.is_empty() {
            self.sessions.push(Session::new(removed.profile.clone()));
        }
        if position <= self.index {
            self.index = self.index.saturating_sub(1);
        }
        if current {
            self.attach_library();
            self.journal.renaming = None;
            self.page = Page::Chat;
        }
        if removed.record.keep {
            self.persist()
        } else {
            Task::none()
        }
    }

    pub(super) fn save_workflow_goals(&mut self, index: usize) -> Task<M> {
        if self.workflow.load_blocked || self.workflow.pending_clear {
            return Task::none();
        }
        let Some(home) = self.storage.home.as_ref().cloned() else {
            return Task::none();
        };
        let Some(s) = self.sessions.get(index) else {
            return Task::none();
        };
        if !s.is_workflow_session() {
            return Task::none();
        }
        let empty = s.record.plan.goals.is_empty()
            && s.evidence_ledger.records.is_empty()
            && s.workflow_store == pentest::WorkflowStateStore::default();
        if empty && !self.workflow.has_file && self.workflow.saving.is_none() {
            return Task::none();
        }
        let persisted = pentest::PersistedWorkflow {
            goals: s.record.plan.goals.clone(),
            ledger: s.evidence_ledger.clone(),
            strict_verify: s.strict_verify,
            autonomy: s.autonomy_policy,
            workflow_store: s.workflow_store.clone(),
        };
        if self.workflow.saved.as_ref() == Some(&persisted)
            && self.workflow.error.is_none()
            && !self.workflow.dirty
        {
            return Task::none();
        }
        if self.workflow.saving.is_some() {
            self.workflow.dirty = true;
            return Task::none();
        }
        let key = s.profile.key.as_str().to_string();
        self.start_workflow_save(home, persisted, key)
    }

    fn start_workflow_save(
        &mut self,
        home: home::Home,
        persisted: pentest::PersistedWorkflow,
        key: String,
    ) -> Task<M> {
        let token = Arc::new(());
        self.workflow.saving = Some((token.clone(), Some(persisted.clone())));
        self.workflow.dirty = false;
        Task::perform(
            crate::workers::run(move || persisted.save_with_key(&home, &key)),
            move |res| msg(Action::WorkflowSaved(token.clone(), res.and_then(|v| v))),
        )
    }

    pub(super) fn workflow_saved(
        &mut self,
        token: Arc<()>,
        result: Result<(), &'static str>,
    ) -> Task<M> {
        let Some((current, snapshot)) = self.workflow.saving.take() else {
            return Task::none();
        };
        if !Arc::ptr_eq(&current, &token) {
            self.workflow.saving = Some((current, snapshot));
            return Task::none();
        }
        match result {
            Ok(()) => {
                self.workflow.error = None;
                self.workflow.load_blocked = false;
                self.workflow.pending_clear = false;
                if let Some(saved) = snapshot {
                    self.workflow.has_file = true;
                    self.workflow.saved = Some(saved);
                } else {
                    self.workflow.has_file = false;
                    self.workflow.saved = None;
                }
            }
            Err(err) => {
                self.workflow.error = Some(err);
                if snapshot.is_none() {
                    self.workflow.pending_clear = true;
                }
            }
        }
        if self.workflow.dirty {
            let idx = self.index;
            return self.save_workflow_goals(idx);
        }
        Task::none()
    }

    fn workflow_loaded(
        &mut self,
        token: Arc<()>,
        result: Result<pentest::ReloadedWorkflow, &'static str>,
    ) -> Task<M> {
        let Some((current, snapshot)) = self.workflow.saving.take() else {
            return Task::none();
        };
        if !Arc::ptr_eq(&current, &token) {
            self.workflow.saving = Some((current, snapshot));
            return Task::none();
        }
        match result {
            Ok(reloaded) => {
                let wf = reloaded.into_inner();
                self.workflow.error = None;
                self.workflow.load_blocked = false;
                self.workflow.has_file = wf.is_some();
                self.workflow.saved = wf.clone();
                if let Some(loaded) = wf
                    && let Some(target) = self.sessions.iter_mut().find(|s| {
                        s.tools_enabled && !s.record.keep && s.record.plan.goals.is_empty()
                    })
                {
                    target.record.plan.goals = loaded.goals;
                    target.evidence_ledger = loaded.ledger;
                    target.strict_verify = loaded.strict_verify;
                    target.autonomy_policy = loaded.autonomy;
                    target.workflow_store = loaded.workflow_store;
                    target.phase_guard.set_phase(target.workflow_store.phase);
                    target.workflow_active = true;
                }
            }
            Err(err) => {
                self.workflow.error = Some(err);
                self.workflow.load_blocked = true;
                self.workflow.has_file = true;
            }
        }
        Task::none()
    }

    pub(super) fn retry_workflow_save(&mut self) -> Task<M> {
        if self.workflow.saving.is_some() {
            return Task::none();
        }
        if self.workflow.load_blocked {
            let Some(home) = self.storage.home.as_ref().cloned() else {
                return Task::none();
            };
            let token = Arc::new(());
            self.workflow.saving = Some((token.clone(), None));
            return Task::perform(
                crate::workers::run(move || {
                    pentest::PersistedWorkflow::load(&home)
                        .map(pentest::ReloadedWorkflow::from_loaded)
                }),
                move |res| msg(Action::WorkflowLoaded(token.clone(), res.and_then(|v| v))),
            );
        }
        if self.workflow.pending_clear {
            return self.clear_workflow_storage();
        }
        self.workflow.error = None;
        self.workflow.dirty = true;
        let idx = self.index;
        self.save_workflow_goals(idx)
    }

    pub(super) fn clear_workflow_storage(&mut self) -> Task<M> {
        for s in &mut self.sessions {
            if s.workflow_active {
                s.record.plan.goals.clear();
                s.evidence_ledger = Default::default();
                s.strict_verify = false;
                s.autonomy_policy = AutonomyPolicy::Manual;
                s.workflow_active = false;
                s.workflow_store = Default::default();
                s.kibo_reset();
            }
        }
        self.workflow.error = None;
        self.workflow.dirty = false;
        self.workflow.load_blocked = false;
        let Some(home) = self.storage.home.as_ref().cloned() else {
            self.workflow.has_file = false;
            self.workflow.saved = None;
            self.workflow.pending_clear = false;
            return Task::none();
        };
        self.workflow.pending_clear = true;
        let token = Arc::new(());
        self.workflow.saving = Some((token.clone(), None));
        Task::perform(
            crate::workers::run(move || pentest::PersistedWorkflow::clear(&home)),
            move |res| msg(Action::WorkflowSaved(token.clone(), res.and_then(|v| v))),
        )
    }
}

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct Exchange {
    time: String,
    input: String,
    output: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    thinking: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tools: Vec<TraceCall>,
    #[serde(default, skip)]
    thinking_open: bool,
    #[serde(default, skip)]
    tools_open: bool,
}

/// One tool invocation in the collapsible Tools trace.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct TraceCall {
    #[serde(default, skip)]
    call_id: String,
    name: String,
    args: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<String>,
    ok: bool,
    #[serde(default, skip)]
    open: bool,
}

/// A draft held in the message queue while the agent is busy.
#[derive(Clone)]
struct Queued {
    text: String,
    time: String,
}

struct RenderedExchange {
    input: Vec<markdown::Item>,
    output: Vec<markdown::Item>,
}

impl From<&Exchange> for RenderedExchange {
    fn from(turn: &Exchange) -> Self {
        Self {
            input: markdown::parse(&turn.input).collect(),
            output: markdown::parse(&turn.output).collect(),
        }
    }
}

#[derive(Default)]
struct StreamingReply {
    raw: String,
    content: markdown::Content,
}

impl StreamingReply {
    fn push_str(&mut self, delta: &str) {
        self.raw.push_str(delta);
        self.content.push_str(delta);
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

// A submitted draft belongs to the UI until a reply completes the exchange.
struct Outgoing {
    draft: String,
    rendered: Vec<markdown::Item>,
    time: String,
    started: iced::time::Instant,
}

fn chat_timestamp() -> String {
    chrono::Local::now()
        .format("%Y-%m-%d %H:%M:%S %:z")
        .to_string()
}

const TRANSCRIPT_ID: &str = "chat-transcript";

struct PendingToolBatch {
    calls: Vec<ToolCallRequest>,
    in_flight: Vec<ToolCallRequest>,
    completed: Vec<ToolResultItem>,
    call_order: Vec<String>,
    /// Guardrail warning to append when an async call completes, keyed by
    /// call id, so `ToolDone` behaves like the synchronous Ready path.
    warn_suffixes: HashMap<String, String>,
    batch_approved: bool,
    /// Optimistic lock: SHA-256 of `Project::scope` rules when the approval card
    /// was created (`None` until stamped by the app). If scope changes before
    /// the operator clicks Approve, execution is refused and a fresh card is required.
    approval_scope_hash: Option<String>,
    /// Optimistic lock: session autonomy policy revision snapshot.
    approval_policy: Option<AutonomyPolicy>,
}
struct Session {
    profile: Profile,
    models: iced::widget::combo_box::State<Model>,
    login: Option<Login>,
    prompt: Option<SignInPrompt>,
    path: String,
    record: journal::Record,
    private_history: bool,
    save_sqlite: bool,
    reconnecting: bool,
    goal_draft: String,
    writing: Option<writing::Step>,
    orchestration: orchestrator::SessionOrchestration,
    selected: usize,
    dismissed: bool,
    rendered: Vec<RenderedExchange>,
    first_rendered: usize,
    turns: Vec<Exchange>,
    agent_turns: Vec<ChatTurn>,
    active_user_input: Option<String>,
    tool_log: Vec<String>,
    /// Live reasoning ("thinking") for the in-flight turn; unbounded by design
    /// so max-effort runs are never truncated.
    thinking_live: String,
    live_thinking_open: bool,
    live_tools_open: bool,
    /// Tool calls dispatched during the in-flight turn; moved into the
    /// `Exchange` when the final reply completes.
    trace: Vec<TraceCall>,
    /// Drafts submitted while the agent is busy; oldest is sent on completion.
    queue: Vec<Queued>,
    /// Provider switched mid-chat: summarizes the earlier conversation into the
    /// next request so context survives (rate limits, quota windows, outages).
    handoff_from: Option<String>,
    /// One-shot summary produced by the new provider; consumed on the next send.
    handoff_summary: Option<String>,
    /// Friendly label for the active `Provider::Custom` endpoint.
    custom_label: String,
    tool_budget: IterationBudget,
    guardrails: ToolGuardrails,
    evidence_ledger: VerificationLedger,
    strict_verify: bool,
    autonomy_policy: AutonomyPolicy,
    run_deadline: Option<std::time::Instant>,
    max_active_requests: Option<usize>,
    active_requests_used: usize,
    consecutive_denials: usize,
    recorder: Option<RunTrajectory>,
    tool_started_at: HashMap<String, std::time::Instant>,
    /// Kibo run state (agents::kibo): ledgers + planner while a pentest
    /// workflow is active; `kibo_worker` is the per-turn worker run.
    kibo: Option<KiboAgent>,
    kibo_worker: Option<KiboWorker>,
    workflow_active: bool,
    stop_gate_nudges: u8,
    pending_fallback_response: Option<String>,
    tools_enabled: bool,
    auto_read_only: bool,
    approved_tools: BTreeSet<String>,
    pending_tools: Option<PendingToolBatch>,
    editor: text_editor::Content,
    editor_id: Id,
    outgoing: Option<Outgoing>,
    pending: Option<(Arc<()>, iced::task::Handle)>,
    partial: StreamingReply,
    meter: Usage,
    status: String,
    scopes: Vec<Scope>,
    snapshot: Option<Snapshot>,
    sheet_ids: Vec<Id>,
    tab: String,
    check: String,
    confirmation: Option<Call>,
    suggestion: Option<(Proposal, Snapshot)>,
    db_id: Option<i64>,
    target_host: Option<String>,
    resume_header: String,
    saved_tool_events: Vec<(String, String, String, bool, String)>,
    phase_guard: kibo::agents::orchestrator::PhaseLoopGuard,
    pub(super) workflow_store: pentest::WorkflowStateStore,
}
enum Job {
    Api(Call),
    /// Provider-handoff summarize request (user input is held in `active_user_input`).
    Handoff(Call),
    Models(Discovery),
    LocalModels(Login),
    Local(subscription::Request),
    Connect(Provider, String),
    SignIn(SignIn, String),
    Export(String),
    ExportNamed(String, String),
}
impl Session {
    fn saves_to_sqlite(&self) -> bool {
        if self.tools_enabled {
            self.save_sqlite
        } else {
            self.record.keep && !self.private_history
        }
    }
    fn new(profile: Profile) -> Self {
        Self {
            profile,
            models: iced::widget::combo_box::State::new(Vec::new()),
            login: None,
            prompt: None,
            path: String::new(),
            record: journal::Record {
                automatic: true,
                ..Default::default()
            },
            private_history: false,
            save_sqlite: true,
            reconnecting: false,
            goal_draft: String::new(),
            writing: None,
            orchestration: Default::default(),
            selected: 0,
            dismissed: false,
            rendered: Vec::new(),
            first_rendered: 0,
            turns: vec![],
            agent_turns: vec![],
            active_user_input: None,
            tool_log: vec![],
            thinking_live: String::new(),
            live_thinking_open: true,
            live_tools_open: true,
            trace: vec![],
            queue: vec![],
            handoff_from: None,
            handoff_summary: None,
            custom_label: String::new(),
            tool_budget: IterationBudget::default(),
            guardrails: ToolGuardrails::default(),
            evidence_ledger: VerificationLedger::default(),
            strict_verify: false,
            autonomy_policy: AutonomyPolicy::Manual,
            run_deadline: None,
            max_active_requests: None,
            active_requests_used: 0,
            consecutive_denials: 0,
            recorder: None,
            kibo: None,
            kibo_worker: None,
            tool_started_at: HashMap::new(),
            workflow_active: false,
            stop_gate_nudges: 0,
            pending_fallback_response: None,
            tools_enabled: true,
            auto_read_only: true,
            approved_tools: BTreeSet::new(),
            pending_tools: None,
            editor: text_editor::Content::new(),
            editor_id: Id::unique(),
            outgoing: None,
            pending: None,
            partial: StreamingReply::default(),
            meter: Usage::default(),
            status: String::new(),
            scopes: vec![],
            snapshot: None,
            sheet_ids: vec![],
            tab: "1".into(),
            check: String::new(),
            confirmation: None,
            suggestion: None,
            db_id: None,
            target_host: None,
            resume_header: String::new(),
            saved_tool_events: Vec::new(),
            phase_guard: kibo::agents::orchestrator::PhaseLoopGuard::default(),
            workflow_store: pentest::WorkflowStateStore::default(),
        }
    }
    fn is_workflow_session(&self) -> bool {
        self.workflow_active && self.tools_enabled && !self.record.keep && self.writing.is_none()
    }
    fn contains_key(&self, text: &str) -> bool {
        !self.profile.key.is_empty() && text.contains(self.profile.key.as_str())
    }

    /// Applies provider-reported context & output token limits from the
    /// selected `Model` so users do not need to tune them manually.
    fn apply_model_limits(&mut self, model: &Model) {
        if let Some(max_out) = model.max_output_tokens.filter(|&n| n > 0) {
            let cap = u64::from(kibo::agents::providers::MAX_OUTPUT_TOKENS);
            self.profile.output = max_out.clamp(1, cap).to_string();
        }
        if let Some(ctx_tokens) = model.context_tokens.filter(|&n| n > 0) {
            let reserve = model
                .max_output_tokens
                .unwrap_or(0)
                .min(ctx_tokens / 4);
            let input_tokens = ctx_tokens.saturating_sub(reserve).max(ctx_tokens / 2);
            let bytes = input_tokens.saturating_mul(3).clamp(16_384, 16_777_216);
            self.profile.context = bytes.to_string();
        }
    }
    fn reset_models(&mut self) {
        self.profile.model.clear();
        self.models = iced::widget::combo_box::State::new(Vec::new());
    }

    fn saved_title(&self, secrets: &[&str]) -> String {
        if !self.record.title.trim().is_empty() {
            return sessions_db::redact_text_with_secrets(self.record.title.trim(), secrets);
        }
        let first = self
            .turns
            .first()
            .map(|t| t.input.as_str())
            .unwrap_or_default();
        sessions_db::automatic_title(first, secrets)
    }

    fn name(&self) -> String {
        if !self.record.title.is_empty() {
            return self.record.title.clone();
        }
        let first = self
            .turns
            .first()
            .map(|t| t.input.as_str())
            .or_else(|| self.outgoing.as_ref().map(|o| o.draft.as_str()))
            .or(self.active_user_input.as_deref())
            .unwrap_or_default();
        sessions_db::automatic_title(first, &[self.profile.key.as_str()])
    }
    fn report(&self) -> String {
        let mut md = format!("# Kibo chat\n\n{}\n", self.profile.provider);
        for t in &self.turns {
            md.push_str(&format!(
                "\n## {} - You\n\n{}\n\n## Assistant\n\n{}\n",
                t.time, t.input, t.output
            ));
        }
        md
    }
    fn input(&self) -> String {
        let mut input = match &self.outgoing {
            Some(sent) => sent.draft.trim().to_owned(),
            None => self.editor.text().trim().to_owned(),
        };
        if let Some(snapshot) = &self.snapshot {
            input.push_str("\n\nKibo metadata\n");
            input.push_str(snapshot.json());
        }
        input
    }
    fn restore_draft(&mut self) {
        if let Some(sent) = self.outgoing.take() {
            self.editor = text_editor::Content::with_text(&sent.draft);
        }
    }
    /// Ensures any trailing `Assistant { tool_calls }` without matching `ChatTurn::Tool`
    /// results gets synthetic cancelled tool results so subsequent API calls never hit HTTP 400.
    fn close_dangling_tool_calls(&mut self, reason: &str) {
        if !self.tools_enabled {
            return;
        }
        let mut answered = std::collections::HashSet::new();
        let mut missing = Vec::new();
        for turn in self.agent_turns.iter().rev() {
            match turn {
                ChatTurn::Tool { call_id, .. } => {
                    answered.insert(call_id.clone());
                }
                ChatTurn::Assistant { tool_calls, .. } => {
                    for call in tool_calls {
                        if !answered.contains(&call.id) {
                            missing.push((call.id.clone(), call.name.clone()));
                        }
                    }
                    break;
                }
                _ => break,
            }
        }
        for (call_id, name) in missing {
            self.agent_turns.push(ChatTurn::Tool {
                call_id,
                name,
                content: reason.to_owned(),
            });
        }
    }
    /// Bounded transcript for the provider-handoff summarize request.
    fn handoff_summary_turns(&self) -> Vec<Turn<'_>> {
        const INSTRUCTION: &str = "You are taking over an existing conversation from another assistant. Summarize the transcript below into a concise handoff brief: the user's goals, key decisions, facts discovered, open questions, and the current state. Plain text, at most 300 words. Reply with the summary only.";
        fn excerpt(text: &str) -> &str {
            let max = 600.min(text.len());
            &text[..text.floor_char_boundary(max)]
        }
        let mut turns = vec![Turn {
            role: "user",
            content: INSTRUCTION,
        }];
        if let Some(first) = self.turns.first() {
            turns.push(Turn {
                role: "user",
                content: excerpt(&first.input),
            });
            turns.push(Turn {
                role: "assistant",
                content: excerpt(&first.output),
            });
        }
        let recent: Vec<_> = self.turns.iter().rev().take(12).collect();
        for t in recent.into_iter().rev() {
            turns.push(Turn {
                role: "user",
                content: excerpt(&t.input),
            });
            turns.push(Turn {
                role: "assistant",
                content: excerpt(&t.output),
            });
        }
        turns
    }
    #[cfg(test)]
    fn job(&mut self, project: &kibo::Project) -> Result<Job, &'static str> {
        self.job_with_home(project, None)
    }

    fn build_tool_job(
        &self,
        project: &kibo::Project,
        specs: &[ToolSpec],
    ) -> Result<Job, &'static str> {
        if self.profile.provider.cli().is_some() {
            let login = self
                .login
                .as_ref()
                .ok_or("Allow access to your CLI login in Provider first.")?;
            return Ok(Job::Local(login.request_with_tools(
                &self.profile,
                &self.agent_turns,
                specs,
            )?));
        }
        let call = Call::chat_with_tools(&self.profile, &self.agent_turns, specs)?
            .with_project_network(project);
        Ok(Job::Api(call))
    }

    fn job_with_home(
        &mut self,
        project: &kibo::Project,
        home: Option<&home::Home>,
    ) -> Result<Job, &'static str> {
        if self.editor.text().trim().is_empty() {
            return Err("Enter a message.");
        }
        let input = match self.handoff_summary.take() {
            Some(prefix) => format!("{prefix}{}", self.input()),
            None => self.input(),
        };
        if self.plain() {
            return self.text_job(project, &input);
        }
        if !self.tools_enabled {
            let mut turns = Vec::new();
            for t in &self.turns {
                turns.push(Turn {
                    role: "user",
                    content: &t.input,
                });
                turns.push(Turn {
                    role: "assistant",
                    content: &t.output,
                });
            }
            turns.push(Turn {
                role: "user",
                content: &input,
            });
            if self.profile.provider.cli().is_some() {
                let login = self
                    .login
                    .as_ref()
                    .ok_or("Allow access to your CLI login in Provider first.")?;
                return Ok(Job::Local(login.request(&self.profile, &turns)?));
            }
            return Ok(Job::Api(
                Call::chat(&self.profile, &turns)?.with_project_network(project),
            ));
        }
        let system_prompt = build_agent_system_prompt(self, home);
        if self.agent_turns.is_empty() {
            self.agent_turns
                .push(ChatTurn::System(system_prompt.clone()));
            let tail_start = if !self.resume_header.trim().is_empty() && self.turns.len() > 12 {
                self.turns.len() - 12
            } else {
                0
            };
            for t in &self.turns[tail_start..] {
                self.agent_turns.push(ChatTurn::User(t.input.clone()));
                self.agent_turns.push(ChatTurn::Assistant {
                    text: t.output.clone(),
                    tool_calls: Vec::new(),
                });
            }
        } else if let Some(ChatTurn::System(sys)) = self.agent_turns.first_mut() {
            *sys = system_prompt.clone();
        }
        self.agent_turns.push(ChatTurn::User(input.clone()));
        self.active_user_input = Some(input);
        self.tool_log.clear();
        self.guardrails.reset_for_turn();
        self.phase_guard.reset_turn_dedup();
        self.stop_gate_nudges = 0;
        self.pending_fallback_response = None;
        self.active_requests_used = 0;
        self.consecutive_denials = 0;
        self.tool_started_at.clear();
        // Runs are unbounded: max-uint rounds with auto-reset, no run deadline,
        // and no active-request cap. Only the user stops an agent chat.
        let max_rounds = UNLIMITED_ROUNDS;
        self.kibo_start(max_rounds);
        let wf_title = self
            .record
            .plan
            .active()
            .map(|g| g.title.clone())
            .unwrap_or_else(|| "Agent Chat Session".to_owned());
        self.recorder = Some(RunTrajectory::start(None, wf_title, self.autonomy_policy));
        self.tool_budget = IterationBudget::new(max_rounds);
        self.compact_agent_context_with_prompt(&system_prompt);
        let active_specs = kibo::agents::orchestrator::filter_tools_for_phase(
            self.phase_guard.phase,
            all_tool_specs(),
        );
        match self.build_tool_job(project, &active_specs) {
            Ok(job) => Ok(job),
            Err(err) => {
                if matches!(self.agent_turns.last(), Some(ChatTurn::User(_))) {
                    self.agent_turns.pop();
                }
                self.active_user_input = None;
                Err(err)
            }
        }
    }

    pub(super) fn compact_agent_context_manual(&mut self, home: Option<&home::Home>) -> bool {
        let prompt = build_agent_system_prompt(self, home);
        let limit = self
            .profile
            .context
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=1_048_576).contains(n))
            .unwrap_or(524_288);
        kibo::agents::runtime::compact_agent_turns_forced(
            &mut self.agent_turns,
            limit,
            &prompt,
            &self.evidence_ledger,
        )
    }

    fn compact_agent_context_with_prompt(&mut self, system_prompt: &str) -> bool {
        let limit = self
            .profile
            .context
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=1_048_576).contains(n))
            .unwrap_or(524_288);
        compact_agent_turns(
            &mut self.agent_turns,
            limit,
            system_prompt,
            &self.evidence_ledger,
        )
    }

    // =========================================================================
    // Kibo run state (kibo::agents::kibo) — planner/worker/budgets for
    // active pentest workflows. The chat loop drives it per turn.
    // =========================================================================

    /// Stable task id for the Kibo run derived from the workflow title, so
    /// run-info and session ids stay consistent across turns.
    fn kibo_task_id(objective: &str) -> u64 {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(objective.as_bytes());
        let hash = hasher.finalize();
        u64::from_le_bytes(hash[..8].try_into().expect("8 bytes")).max(1)
    }

    /// Ensures the Kibo run agent exists for the active workflow, opens a
    /// worker run through the loop harness, and claims an intent for this
    /// turn's worker. No-op when no pentest workflow is active.
    pub(super) fn kibo_start(&mut self, max_rounds: usize) {
        if !self.workflow_active || self.record.plan.active().is_none() {
            return;
        }
        if let Some(goal_idx) = self.record.plan.goals.len().checked_sub(1)
            && self
                .record
                .goal_meter
                .is_none_or(|m| m.goal_index != goal_idx)
        {
            self.mark_goal_started();
        }
        if self.workflow_store.max_rounds == 0 {
            self.workflow_store.max_rounds = max_rounds;
            self.workflow_store.phase = self.phase_guard.phase;
            self.workflow_store.recon_stage = self.phase_guard.recon.current_stage;
            if let Some(host) = self.target_host.as_deref()
                && self.workflow_store.target_host.is_empty()
            {
                self.workflow_store.target_host = host.to_owned();
            }
        }
        let objective = self.objective();
        let title = objective
            .lines()
            .nth(1)
            .unwrap_or("Pentest workflow")
            .trim()
            .trim_end_matches(':')
            .to_owned();
        let task_id = Self::kibo_task_id(&title);
        let total_secs = UNLIMITED_RUN_SECS;
        let now = chrono::Local::now().timestamp();
        if self.kibo.is_none() {
            self.kibo = Some(KiboAgent::new(
                KiboBrief::new(task_id, title.clone()),
                now,
                total_secs,
                0.15,
            ));
        }
        {
            let Some(agent) = self.kibo.as_mut() else {
                return;
            };
            if agent.goals.is_empty() {
                let _ = agent.goals.register(&[KiboGoalSpec {
                    text: title.clone(),
                    vulnclass: String::new(),
                }]);
            }
            if agent.intents.pending_count() == 0 {
                let _ = agent.intents.enqueue(
                    title.clone(),
                    5,
                    KiboIntentOrigin::Planner,
                    Some(0),
                    now,
                );
            }
        }
        // One worker round per model request: the initial request opened below
        // plus `max_rounds` continuation requests admitted by `tool_budget`.
        let budget = KiboBudget::new(now).with_limits(
            max_rounds.saturating_add(1),
            max_rounds.saturating_mul(4),
            total_secs,
        );
        let clock = KiboClock::new(now, total_secs, 0.15);
        let mut worker = KiboWorker::new(
            KiboRunInfo::new(task_id, format!("kibo-{task_id}"), "worker"),
            budget,
            clock,
            agent_core::KiboNoiseProfile::new(agent_core::noise::DEFAULT_MAX_OPS_PER_MINUTE),
        );
        {
            let Some(agent) = self.kibo.as_mut() else {
                return;
            };
            if let Err(err) = worker.begin_intent(&mut agent.intents) {
                self.tool_log
                    .push(format!("! [kibo] intent claim failed: {err}"));
            }
        }
        self.kibo_worker = Some(worker);
        let model = self.profile.model.clone();
        let begun = {
            let mut harness =
                KiboLoopHarness::new(self.kibo.as_mut(), self.kibo_worker.as_mut());
            harness.begin_run(&model, now)
        };
        if let Err(err) = begun {
            self.tool_log
                .push(format!("! [kibo] run journal failed: {err}"));
        }
        if self.kibo_worker.is_some() && !self.kibo_open_round(now) {
            self.tool_log
                .push("! [kibo] initial round was not admitted; run settled".into());
        }
    }

    /// Opens one worker round before a model request. On a blocked admission
    /// the worker settles with the block's mapped terminal reason and the
    /// settlement brief is appended to the last tool turn (or the log).
    fn kibo_open_round(&mut self, now: i64) -> bool {
        let Some(mut worker) = self.kibo_worker.take() else {
            // If `kibo` exists without an active worker, the worker already
            // settled this turn and must not admit extra rounds.
            return self.kibo.is_none();
        };
        let opened = {
            let mut harness = KiboLoopHarness::new(self.kibo.as_mut(), Some(&mut worker));
            harness.open_round(now)
        };
        let (settle, brief_turn) = match opened {
            Ok(KiboRoundAdmission::Granted(_)) => {
                self.kibo_worker = Some(worker);
                return true;
            }
            Ok(KiboRoundAdmission::Blocked(block)) => {
                self.kibo_worker = Some(worker);
                let (reason, cause) = block.terminal();
                (Some((reason, cause)), true)
            }
            Err(err) => {
                self.kibo_worker = Some(worker);
                self.tool_log
                    .push(format!("! [kibo] round journal failed: {err}"));
                (
                    Some((
                        agent_core::KiboTerminalReason::HookStopped,
                        agent_core::KiboCancelCause::PolicyGate(err),
                    )),
                    true,
                )
            }
        };
        if let Some((reason, cause)) = settle
            && let Some(brief) = self.kibo_settle_with(reason, Some(cause))
        {
            if brief_turn
                && let Some(ChatTurn::Tool { content, .. }) = self.agent_turns.last_mut()
            {
                content.push_str("\n\n");
                content.push_str(&brief);
            } else {
                self.tool_log.push(brief);
            }
        }
        false
    }

    /// Post-execution accounting for one dispatched tool call: worker budget +
    /// fail-loop, coverage ledger, fact provenance, and the finding workflow.
    fn kibo_record_tool(
        &mut self,
        call: &ToolCallRequest,
        host: Option<&str>,
        ok: bool,
        output: &str,
    ) {
        if self.kibo.is_none() {
            return;
        }
        let now = chrono::Local::now().timestamp();
        let host = host.map(str::trim).filter(|h| !h.is_empty());
        if ok && let Some(host) = host {
            if let Some(agent) = self.kibo.as_mut() {
                agent.ledger.observe(host, "TOOL", &call.name);
            }
        }
        let fact = ok
            .then_some(host)
            .flatten()
            .map(|host| (host.to_owned(), format!("verified via {}", call.name)));
        let finding = (ok && call.name == "create_issue").then(|| {
            let title = agent_bridge::arg_str(&call.arguments, "title")
                .unwrap_or("agent finding")
                .to_owned();
            let severity = agent_bridge::arg_str(&call.arguments, "severity")
                .and_then(agent_core::KiboSeverity::parse)
                .unwrap_or(agent_core::KiboSeverity::Medium);
            let host = agent_bridge::arg_str(&call.arguments, "host")
                .unwrap_or("unknown")
                .to_owned();
            let path = agent_bridge::arg_str(&call.arguments, "path")
                .unwrap_or("/")
                .to_owned();
            let evidence = agent_bridge::arg_str(&call.arguments, "evidence")
                .unwrap_or("")
                .to_owned();
            (title, severity, host, path, evidence)
        });
        let mut harness = KiboLoopHarness::new(self.kibo.as_mut(), self.kibo_worker.as_mut());
        if let Err(err) = harness.complete_tool(&call.id, ok, 0, output, now) {
            self.tool_log
                .push(format!("! [kibo] tool journal failed: {err}"));
        }
        if let Some((host, value)) = fact
            && let Err(err) = harness.record_fact(
                agent_core::KiboFactKind::Observation,
                &host,
                &value,
                Some(&call.name),
                "shared",
                now,
            )
        {
            self.tool_log
                .push(format!("! [kibo] fact journal failed: {err}"));
        }
        if let Some((title, severity, host, path, evidence)) = finding
            && let Err(err) = harness.record_finding(
                &title,
                severity,
                &host,
                &path,
                &evidence,
                true,
                now,
            )
        {
            self.tool_log
                .push(format!("! [kibo] finding journal failed: {err}"));
        }
    }

    /// Settles the per-turn worker through the loop harness with an explicit
    /// terminal reason and cancel cause, returning the settlement brief.
    fn kibo_settle_with(
        &mut self,
        reason: agent_core::KiboTerminalReason,
        cause: Option<agent_core::KiboCancelCause>,
    ) -> Option<String> {
        let mut worker = self.kibo_worker.take()?;
        let now = chrono::Local::now().timestamp();
        let settled = {
            let mut harness = KiboLoopHarness::new(self.kibo.as_mut(), Some(&mut worker));
            harness.settle(reason, cause, now)
        };
        match settled {
            Ok(settlement) => Some(settlement.brief),
            Err(err) => {
                self.tool_log
                    .push(format!("! [kibo] settlement journal failed: {err}"));
                None
            }
        }
    }

    /// Settles the per-turn worker with a terminal reason, applies the intent
    /// disposition to the queue, and returns the settlement brief.
    fn kibo_settle(&mut self, reason: agent_core::KiboTerminalReason) -> Option<String> {
        let cause = match reason {
            agent_core::KiboTerminalReason::Timeout => {
                agent_core::KiboCancelCause::DeadlineExceeded
            }
            _ => agent_core::KiboCancelCause::BudgetExhausted,
        };
        self.kibo_settle_with(reason, Some(cause))
    }

    /// Drops Kibo run state when the workflow is cleared.
    fn kibo_reset(&mut self) {
        self.kibo = None;
        self.kibo_worker = None;
    }

    /// Kibo terminal accounting shared by the sync and async dispatch paths.
    fn kibo_after_dispatch(
        &mut self,
        call: &ToolCallRequest,
        target_host: Option<String>,
        ok: bool,
        output: &str,
    ) {
        let is_network =
            find_tool_spec(&call.name).is_some_and(|spec| spec.risk == RiskTier::NetworkActive);
        let host = if is_network { target_host } else { None };
        self.kibo_record_tool(call, host.as_deref(), ok, output);
    }

    fn start(&mut self, job: Job) -> Task<M> {
        self.partial.clear();
        if !matches!(
            job,
            Job::Models(_)
                | Job::LocalModels(_)
                | Job::Connect(..)
                | Job::SignIn(..)
                | Job::Export(_)
                | Job::ExportNamed(..)
        ) {
            self.live_thinking_open = true;
            self.live_tools_open = true;
        }
        self.meter = Usage::default();
        self.status = match &job {
            Job::Models(_) | Job::LocalModels(_) => "Loading models...",
            Job::Connect(..) => "Checking subscription...",
            Job::SignIn(..) => "Starting OpenAI sign-in...",
            Job::Export(_) | Job::ExportNamed(..) => "Saving...",
            Job::Handoff(_) => "Summarizing the earlier chat for the new provider...",
            _ => "Waiting for reply...",
        }
        .into();
        let id = Arc::new(());
        let token = id.clone();
        let (work, handle) = Task::stream(iced::stream::channel(12, async move |mut sink| {
            let event = |value| msg(Action::Update(token.clone(), value));
            let progress = match job {
                Job::Models(request) => Progress::Models(request.load().await),
                Job::LocalModels(login) => Progress::Models(login.models().await),
                Job::Connect(p, path) => Progress::Login(Login::approve(p, path.as_ref()).await),
                Job::SignIn(flow, path) => Progress::Login(
                    Login::sign_in(path.as_ref(), flow, |prompt| {
                        sink.try_send(event(Progress::Prompt(prompt)))
                            .map_err(|_| "Sign-in stopped.")
                    })
                    .await,
                ),
                Job::Api(call) => {
                    let mut buffer = String::new();
                    let mut think = String::new();
                    let mut meter = Usage::default();
                    let mut retry_sink = sink.clone();
                    let result = call
                        .run_metered_retrying(
                            &mut meter,
                            |delta| match delta {
                                StreamDelta::Text(s) => {
                                    buffer.push_str(&s);
                                    if sink
                                        .try_send(event(Progress::Delta(buffer.clone())))
                                        .is_ok()
                                    {
                                        buffer.clear();
                                    }
                                }
                                StreamDelta::Thinking(s) => {
                                    think.push_str(&s);
                                    if sink
                                        .try_send(event(Progress::Thinking(think.clone())))
                                        .is_ok()
                                    {
                                        think.clear();
                                    }
                                }
                            },
                            RATE_LIMIT_DELAYS,
                            |attempt, wait| {
                                let _ =
                                    retry_sink.try_send(event(Progress::RetryNotice(attempt, wait)));
                            },
                        )
                        .await;
                    if matches!(result, Ok(Reply::Text(_))) {
                        let _ = sink.send(event(Progress::Usage(meter))).await;
                    }
                    Progress::Reply(result)
                }
                Job::Handoff(call) => {
                    let mut meter = Usage::default();
                    let result = call
                        .run_metered_retrying(&mut meter, |_| {}, RATE_LIMIT_DELAYS, |_, _| {})
                        .await;
                    Progress::Handoff(match result {
                        Ok(Reply::Text(text)) if !text.trim().is_empty() => Ok(text),
                        Ok(_) | Err(_) => Err("Provider handoff summary unavailable."),
                    })
                }
                Job::Local(request) => Progress::Reply(request.run().await),
                Job::Export(report) => {
                    let result = match crate::outputs::CHAT
                        .async_dialog()
                        .set_file_name("chat.md")
                        .save_file()
                        .await
                    {
                        Some(file) => file
                            .write(report.as_bytes())
                            .await
                            .map(|_| "Exported chat.")
                            .map_err(|_| "Could not write chat."),
                        None => Ok("Export cancelled."),
                    };
                    Progress::Export(result)
                }
                Job::ExportNamed(file_name, report) => {
                    let result = match crate::outputs::CHAT
                        .async_dialog()
                        .set_file_name(file_name)
                        .save_file()
                        .await
                    {
                        Some(file) => file
                            .write(report.as_bytes())
                            .await
                            .map(|_| "Exported automation report.")
                            .map_err(|_| "Could not write automation report."),
                        None => Ok("Export cancelled."),
                    };
                    Progress::Export(result)
                }
            };
            let _ = sink.send(event(progress)).await;
        }))
        .abortable();
        self.pending = Some((id, handle.abort_on_drop()));
        work
    }
    fn open_sign_in(&mut self) {
        if let Some(prompt) = &self.prompt {
            self.status = if prompt.open().is_err() {
                "Could not open the browser. Use Open again or try device code."
            } else {
                "Waiting for approval on the OpenAI website..."
            }
            .into();
        }
    }
    fn update(&mut self, progress: Progress) -> bool {
        if let Progress::Prompt(prompt) = progress {
            self.prompt = Some(prompt);
            self.open_sign_in();
            return false;
        }
        if let Progress::Usage(meter) = progress {
            self.meter = meter;
            return false;
        }
        if let Progress::Delta(text) = progress {
            self.partial.push_str(&text);
            return false;
        }
        if let Progress::Thinking(text) = progress {
            self.thinking_live.push_str(&text);
            return false;
        }
        if let Progress::RetryNotice(attempt, wait) = progress {
            self.status =
                format!("Provider rate limited — retry {attempt}/3 in {wait}s…");
            return false;
        }
        self.pending = None;
        self.prompt = None;
        self.partial.clear();
        self.status.clear();
        match progress {
            Progress::Reply(Ok(Reply::Text(output))) => {
                let input = self
                    .active_user_input
                    .take()
                    .unwrap_or_else(|| self.input());
                if self.tools_enabled {
                    self.agent_turns.push(ChatTurn::Assistant {
                        text: output.clone(),
                        tool_calls: Vec::new(),
                    });
                }
                self.tool_log.clear();
                let final_output = output;
                // Keep the reviewed identity for the action, never as a new attachment.
                self.suggestion = self
                    .snapshot
                    .take()
                    .and_then(|doc| doc.proposal(&final_output).map(|proposal| (proposal, doc)));
                if let Some(i) = self.suggestion.as_ref().and_then(|(p, _)| p.index) {
                    self.tab = (i + 1).to_string();
                }
                self.reconnecting = false;
                if self.plain()
                    && (self.contains_key(&input)
                        || self.contains_key(&final_output)
                        || library::sensitive(&input)
                        || library::sensitive(&final_output))
                {
                    self.private_history = true;
                    self.status =
                        "This chat may contain sensitive data and will stay in memory.".into();
                }
                self.private_history |= self.tools_enabled
                    || self.suggestion.is_some()
                    || input.contains("\n\nKibo metadata\n");
                self.turns.push(Exchange {
                    time: self
                        .outgoing
                        .take()
                        .map_or_else(chat_timestamp, |sent| sent.time),
                    input,
                    output: final_output,
                    thinking: std::mem::take(&mut self.thinking_live),
                    tools: std::mem::take(&mut self.trace),
                    thinking_open: false,
                        tools_open: false,
                });
                self.sync_rendered();
                if let Some(t) = self.turns.last() {
                    let input = self
                        .meter
                        .input
                        .unwrap_or_else(|| t.input.len().div_ceil(4) as u64);
                    let output = self
                        .meter
                        .output
                        .unwrap_or_else(|| t.output.len().div_ceil(4) as u64);
                    let record = &mut self.record;
                    if self.meter.input.is_some() {
                        record.reported_input = record.reported_input.saturating_add(input);
                    } else {
                        record.input_tokens = record.input_tokens.saturating_add(input);
                    }
                    if self.meter.output.is_some() {
                        record.reported_output = record.reported_output.saturating_add(output);
                    } else {
                        record.output_tokens = record.output_tokens.saturating_add(output);
                    }
                    if let Some(cost) = self.meter.cost_usd {
                        *record.cost_usd.get_or_insert(0.0) += cost;
                    }
                    if let Some(goal) = self.record.plan.goals.last_mut() {
                        goal.observe_input(&t.input);
                    }
                }
                self.editor = text_editor::Content::new();
                if self.record.plan.active().is_some() && self.plain() {
                    let before = self.record.offset;
                    match self.compact(false) {
                        Ok(()) if self.record.offset > before => {
                            self.status = "Context compacted. Goal remains active.".into()
                        }
                        Err(error) => self.status = error.into(),
                        _ => {}
                    }
                }
                if self.suggestion.is_none() {
                    self.detach();
                }
                false
            }
            Progress::Reply(Ok(Reply::ToolCalls { text, calls })) => {
                let calls = ToolGuardrails::deduplicate_batch(calls);
                if !text.trim().is_empty() {
                    self.tool_log.push(text.trim().to_owned());
                }
                self.agent_turns.push(ChatTurn::Assistant {
                    text,
                    tool_calls: calls.clone(),
                });
                let call_order = calls.iter().map(|c| c.id.clone()).collect();
                self.pending_tools = Some(PendingToolBatch {
                    calls,
                    in_flight: Vec::new(),
                    completed: Vec::new(),
                    call_order,
                    warn_suffixes: HashMap::new(),
                    batch_approved: false,
                    approval_scope_hash: None,
                    approval_policy: None,
                });
                true
            }
            Progress::Reply(Ok(Reply::Status(code))) => {
                self.status = format!("Local check returned HTTP {code}. Result added to draft.");
                self.append(&format!("Local check returned HTTP {code}."));
                false
            }
            Progress::Models(Ok(models)) => {
                if let Some(matched) = models.iter().find(|m| m.id == self.profile.model) {
                    let matched = matched.clone();
                    self.apply_model_limits(&matched);
                } else {
                    self.profile.model.clear();
                }
                self.status = format!("{} models returned.", models.len());
                self.models = iced::widget::combo_box::State::new(models);
                false
            }
            Progress::Models(Err(error)) => {
                self.reset_models();
                self.status = error.into();
                false
            }
            Progress::Login(Ok(login)) => {
                self.login = Some(login);
                self.status = "Connected for this session.".into();
                false
            }
            Progress::Reply(Err(e)) => {
                let _ = self.kibo_settle_with(
                    agent_core::KiboTerminalReason::ModelError,
                    Some(agent_core::KiboCancelCause::ProviderError(e.to_string())),
                );
                self.run_deadline = None;
                self.pending_tools = None;
                let has_progress = !self.partial.raw.trim().is_empty()
                    || !self.thinking_live.trim().is_empty()
                    || !self.trace.is_empty();
                if has_progress {
                    let sent = self.outgoing.take();
                    let time = sent
                        .as_ref()
                        .map_or_else(chat_timestamp, |o| o.time.clone());
                    let input = self
                        .active_user_input
                        .take()
                        .or_else(|| sent.map(|o| o.draft))
                        .unwrap_or_default();
                    let partial = self.partial.raw.trim_end().to_owned();
                    let output = if partial.is_empty() {
                        format!("*[Error: {e}]*")
                    } else {
                        format!("{partial}\n\n*[Error: {e}]*")
                    };
                    self.close_dangling_tool_calls("Aborted due to provider error.");
                    if self.tools_enabled {
                        self.agent_turns.push(ChatTurn::Assistant {
                            text: output.clone(),
                            tool_calls: Vec::new(),
                        });
                    }
                    self.turns.push(Exchange {
                        time,
                        input,
                        output,
                        thinking: std::mem::take(&mut self.thinking_live),
                        tools: std::mem::take(&mut self.trace),
                        thinking_open: false,
                        tools_open: false,
                    });
                    self.partial.clear();
                    self.sync_rendered();
                } else {
                    self.restore_draft();
                    if self.tools_enabled
                        && matches!(self.agent_turns.last(), Some(ChatTurn::User(_)))
                    {
                        self.agent_turns.pop();
                    }
                    self.active_user_input = None;
                    self.thinking_live.clear();
                    self.trace.clear();
                    self.partial.clear();
                }
                self.status = e.into();
                false
            }
            Progress::Login(Err(e)) | Progress::Export(Err(e) | Ok(e)) => {
                self.active_user_input = None;
                self.status = e.into();
                false
            }
            Progress::Delta(_)
            | Progress::Thinking(_)
            | Progress::Handoff(_)
            | Progress::RetryNotice(_, _)
            | Progress::Prompt(_)
            | Progress::Usage(_) => unreachable!(),
        }
    }
    fn reviewed_snapshot(&self) -> Option<&Snapshot> {
        self.snapshot
            .as_ref()
            .or_else(|| self.suggestion.as_ref().map(|(_, doc)| doc))
    }
    fn detach(&mut self) {
        self.snapshot = None;
        self.suggestion = None;
        self.confirmation = None;
        self.sheet_ids.clear();
    }
    fn append(&mut self, text: &str) {
        self.editor = text_editor::Content::with_text(&format!("{}\n{}", self.editor.text(), text));
    }
    fn set(&mut self, field: Field, mut text: Zeroizing<String>) {
        if matches!(field, Field::Key | Field::Url | Field::Path) {
            self.reset_models();
        }
        let p = &mut self.profile;
        let value = std::mem::take(&mut *text);
        self.confirmation = None;
        match field {
            Field::Key => p.key = Zeroizing::new(value),
            Field::Url => {
                p.key = Default::default();
                p.url = value;
            }
            #[cfg(test)]
            Field::Model => p.model = value,
            Field::Temperature => p.temperature = value,
            Field::Context => p.context = value,
            Field::Output => p.output = value,
            Field::Path => {
                self.login = None;
                self.path = value;
            }
            Field::Tab => self.tab = value,
            Field::Check => self.check = value,
        }
    }
}

impl App {
    /// Applies post-call guardrails, recorder, verification ledger, and Kibo
    /// accounting to a completed tool result. Shared by the synchronous Ready
    /// path and the asynchronous `ToolDone` path so both behave identically.
    fn finish_tool_result(
        &mut self,
        session_idx: usize,
        call: &ToolCallRequest,
        target_host: Option<String>,
        warn_suffix: Option<String>,
        mut item: ToolResultItem,
    ) -> ToolResultItem {
        let s = &mut self.chat.sessions[session_idx];
        let elapsed_ms = s
            .tool_started_at
            .remove(&call.id)
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);
        let after = s.guardrails.after_call(call, item.ok, &item.content);
        if let Some(stub) = after.content_override {
            item.content = stub;
        }
        if let Some(warning) = warn_suffix {
            item.content.push('\n');
            item.content.push_str(&warning);
        }
        if let Some(notice) = after.notice {
            item.content.push('\n');
            item.content.push_str(&notice);
        }
        if let Some(entry) = s.trace.iter_mut().find(|t| t.call_id == call.id) {
            entry.ok = item.ok;
            entry.result = Some(item.content.chars().take(2048).collect());
        }
        if item.ok {
            s.consecutive_denials = 0;
        } else if s.autonomy_policy != AutonomyPolicy::Manual {
            s.consecutive_denials = s.consecutive_denials.saturating_add(1);
        }
        let round = s.tool_budget.used() + 1;
        let key = s.profile.key.as_str().to_owned();
        if let Some(rec) = s.recorder.as_mut() {
            rec.record_tool(
                round,
                &item.name,
                item.ok,
                elapsed_ms,
                &item.content,
                &key,
            );
        }
        s.evidence_ledger
            .record_tool_outcome(&item.name, item.ok, &item.content);
        let parsed_result = if item.ok {
            serde_json::from_str::<serde_json::Value>(&item.content).ok()
        } else {
            None
        };
        s.phase_guard.record_tool_outcome_with_result(
            &item.name,
            &call.arguments,
            item.ok,
            parsed_result.as_ref(),
        );
        s.saved_tool_events.push((
            call.id.clone(),
            item.name.clone(),
            cap_tool_json(call.arguments.clone()),
            item.ok,
            item.content.chars().take(1024).collect(),
        ));
        if s.saved_tool_events.len() > 200 {
            let extra = s.saved_tool_events.len() - 200;
            s.saved_tool_events.drain(..extra);
        }
        s.kibo_after_dispatch(call, target_host, item.ok, &item.content);
        item
    }

    pub(super) fn chat_notice_timer(&self) -> iced::Subscription<M> {
        let notice = self.chat.notice_remaining > 0
            && !self.projects.welcome
            && (self.tab == Tab::Chat || self.chat.dock);
        let mut subs = Vec::new();
        if notice {
            subs.push(
                iced::time::every(std::time::Duration::from_secs(1))
                    .map(|_| msg(Action::NoticeTick)),
            );
        } else if self.chat.storage.home.is_some() {
            subs.push(
                iced::time::every(std::time::Duration::from_secs(60))
                    .map(|_| msg(Action::Library(library::Action::Expire))),
            );
        }
        if !self.chat.engine_waits.is_empty() {
            subs.push(
                iced::time::every(std::time::Duration::from_millis(500))
                    .map(|_| msg(Action::PollEngineWaits)),
            );
        }
        if subs.is_empty() {
            iced::Subscription::none()
        } else {
            iced::Subscription::batch(subs)
        }
    }

    pub(super) fn chat_event(&mut self, event: Action) -> Task<M> {
        use Action as A;
        let state = &mut self.chat;
        match event {
            A::Journal(e @ journal::Event::Regenerate(_)) => {
                let previous = state.index;
                let task = state.journal_event(e);
                if state.index != previous
                    && state.sessions[state.index].profile.provider.cli().is_none()
                {
                    return self.chat_event(A::Send);
                }
                return task;
            }
            A::Journal(e) => {
                state.session_menu_open = false;
                return state.journal_event(e);
            }
            A::NoticeTick => {
                if self.tab == Tab::Chat || state.dock {
                    state.notice_remaining = state.notice_remaining.saturating_sub(1);
                    if state.notice_remaining == 2 {
                        return state.load_chats(self.project_file.as_deref());
                    }
                }
                return Task::none();
            }
            A::WorkflowSaved(token, result) => return state.workflow_saved(token, result),
            A::WorkflowLoaded(token, result) => return state.workflow_loaded(token, result),
            A::RetryWorkflowSave => return state.retry_workflow_save(),
            A::ClearWorkflow => return state.clear_workflow_storage(),
            A::PollEngineWaits => return self.poll_engine_waits(),
            A::RunAutomationSelfCheck => {
                state.workflow_advanced = true;
                return self.run_automation_self_check();
            }
            A::ExportAutomation(fmt) => return self.export_automation_artifact(&fmt),
            A::RunPendingBlueprint => return self.launch_pending_blueprint(),
            A::DismissPendingBlueprint => {
                state.pending_blueprint = None;
                return Task::none();
            }
            A::WorkflowTarget(url) => {
                state.workflow_target = url;
                return Task::none();
            }
            A::AddWorkflowScopeTarget => {
                let raw = state.workflow_target.trim().to_owned();
                if raw.is_empty() {
                    state.sessions[state.index].status =
                        "Enter a Target URL first (e.g. https://target.local).".into();
                    return Task::none();
                }
                match self.add_target_url_to_scope(&raw) {
                    Ok(added) => {
                        self.chat.sessions[self.chat.index].status =
                            format!("Target '{added}' is now authorized in Project::scope.");
                    }
                    Err(err) => {
                        self.chat.sessions[self.chat.index].status = err;
                    }
                }
                return Task::none();
            }
            A::ToggleWorkflowAdvanced => {
                state.workflow_advanced = !state.workflow_advanced;
                return Task::none();
            }
            A::ToggleToolCatalog => {
                state.show_tool_catalog = !state.show_tool_catalog;
                return Task::none();
            }
            A::FilterTools(q) => {
                state.tool_filter = q;
                return Task::none();
            }
            A::QuickStartWorkflow(preset) => return self.quick_start_workflow(&preset),
            A::UseExampleCommand(cmd) => {
                let s = &mut state.sessions[state.index];
                if s.pending.is_some() || s.pending_tools.is_some() {
                    s.status =
                        "Wait for the current turn to finish before inserting an example command."
                            .into();
                    return Task::none();
                }
                s.editor = text_editor::Content::with_text(&cmd);
                s.status = "Example command inserted. Review and press Send.".into();
                state.page = Page::Chat;
                return Task::none();
            }
            A::Library(cmd @ library::Action::Stored(..)) => return state.library_action(cmd),
            A::WebMemoryAutoSyncDone { epoch, changed } => {
                return self.finish_web_memory_autosync(epoch, changed);
            }
            _ if state.notice_remaining > 0 && !matches!(event, A::Dock) => return Task::none(),
            A::DraftDocument => return state.draft_document(&self.project),
            A::Command(cmd) => return state.command_with_project(cmd, &self.project),
            A::Library(cmd) => {
                if matches!(cmd, library::Action::Delete(_)) {
                    state.memory_console.skill_status = None;
                    state.memory_console.editing_skill = None;
                }
                return state.library_action(cmd);
            }
            A::MemoryConsole(ev) => return self.handle_memory_console(ev),
            A::Notes(cmd) => return state.notes_event(cmd, self.project_file.as_deref()),
            A::Send
                if state.sessions[state.index]
                    .editor
                    .text()
                    .trim_start()
                    .starts_with('/') =>
            {
                return state.command_with_project(
                    commands::Command::Run(state.sessions[state.index].editor.text()),
                    &self.project,
                );
            }
            A::Update(id, mut progress) => {
                let idx = state.sessions.iter().position(|s| {
                    s.pending
                        .as_ref()
                        .is_some_and(|(token, _)| Arc::ptr_eq(&id, token))
                });
                if let Some(i) = idx
                    && state.sessions[i].writing.is_some()
                    && let Progress::Reply(result) = progress
                {
                    return state.section_ready(i, result, &self.project);
                }
                if let Some(i) = idx
                    && let Progress::Handoff(result) = progress
                {
                    return state.complete_handoff(i, result, &self.project);
                }
                if let Some(i) = idx
                    && let Progress::Reply(Ok(Reply::Text(ref mut text))) = progress
                {
                    if is_repetition_dominated(text) {
                        *text = REPETITION_LOOP_INTERRUPTED.to_owned();
                    } else if !state.sessions[i].plain()
                        && state.sessions[i].tools_enabled
                        && !state.sessions[i].tool_budget.grace_used()
                        && state.sessions[i].stop_gate_nudges
                            < kibo::agents::runtime::MAX_STOP_GATE_NUDGES
                        && !(state.sessions[i].kibo.is_some()
                            && state.sessions[i].kibo_worker.is_none())
                    {
                        let stop_nudge = if let Some(nudge) =
                            detect_missing_tool_bridge_claim(
                                text,
                                state.sessions[i]
                                    .agent_turns
                                    .iter()
                                    .any(|turn| matches!(turn, ChatTurn::Tool { .. })),
                            )
                        {
                            Some(nudge)
                        } else if state.sessions[i].workflow_active
                            || state.sessions[i].phase_guard.phase.is_recon()
                            || state.sessions[i].phase_guard.phase
                                == kibo::agents::orchestrator::OrchestratorPhase::Testing
                        {
                            let s = &state.sessions[i];
                            if s.phase_guard.phase.is_recon() {
                                s.phase_guard.evaluate_recon_stop_gate(text)
                            } else if s.phase_guard.phase
                                == kibo::agents::orchestrator::OrchestratorPhase::Testing
                            {
                                s.phase_guard.evaluate_testing_stop_gate(text)
                            } else {
                                let active_goal = s.record.plan.active();
                                s.evidence_ledger.evaluate_stop_gate(
                                    active_goal.map(|g| g.title.as_str()),
                                    active_goal.map_or(0, |g| g.done()),
                                    active_goal.map_or(0, |g| g.tasks.len()),
                                    s.strict_verify,
                                    s.stop_gate_nudges,
                                    text,
                                )
                            }
                        } else {
                            None
                        };
                        if let Some(nudge) = stop_nudge {
                            let home = state.storage.home.clone();
                            let s = &mut state.sessions[i];
                            let now_ts = chrono::Local::now().timestamp();
                            if s.tool_budget.consume() && s.kibo_open_round(now_ts) {
                                s.pending = None;
                                s.partial.clear();
                                s.stop_gate_nudges = s.stop_gate_nudges.saturating_add(1);
                                s.pending_fallback_response = Some(text.clone());
                                s.tool_log.push(format!(
                                    "• [stop-gate {}/{}] Verification incomplete — continuing workflow",
                                    s.stop_gate_nudges,
                                    kibo::agents::runtime::MAX_STOP_GATE_NUDGES
                                ));
                                s.agent_turns.push(ChatTurn::Assistant {
                                    text: text.clone(),
                                    tool_calls: Vec::new(),
                                });
                                s.agent_turns.push(ChatTurn::User(nudge));
                                let sys = build_agent_system_prompt(s, home.as_ref());
                                if let Some(ChatTurn::System(slot)) = s.agent_turns.first_mut() {
                                    *slot = sys.clone();
                                }
                                s.compact_agent_context_with_prompt(&sys);
                                let active_specs = kibo::agents::orchestrator::filter_tools_for_phase(
                                    s.phase_guard.phase,
                                    all_tool_specs(),
                                );
                                match s.build_tool_job(&self.project, &active_specs) {
                                    Ok(job) => {
                                        s.status = "Verification stop-gate triggered; continuing workflow...".into();
                                        return s.start(job);
                                    }
                                    Err(err) => {
                                        // Roll back the nudged Assistant+User pair so the fallthrough
                                        // `update(progress)` records the reply cleanly without duplicates.
                                        if matches!(s.agent_turns.last(), Some(ChatTurn::User(_))) {
                                            s.agent_turns.pop();
                                        }
                                        if matches!(
                                            s.agent_turns.last(),
                                            Some(ChatTurn::Assistant { .. })
                                        ) {
                                            s.agent_turns.pop();
                                        }
                                        s.status = err.into();
                                    }
                                }
                            } else if s.kibo_worker.is_some() {
                                let _ = s.kibo_settle_with(
                                    agent_core::KiboTerminalReason::StopHookPrevented,
                                    Some(agent_core::KiboCancelCause::BudgetExhausted),
                                );
                            }
                        }
                    }
                }
                let completed = matches!(progress, Progress::Reply(Ok(Reply::Text(_))));
                if let Some(i) = idx
                    && state.sessions[i].update(progress)
                {
                    return self.advance_chat_tools(i);
                }
                if let Some(i) = idx
                    && completed
                {
                    let (finished_traj, ledger_snap) = {
                        let s = &mut state.sessions[i];
                        let kibo_settled = if s.kibo_worker.is_some() {
                            let _ = s.kibo_settle_with(
                                agent_core::KiboTerminalReason::Completed,
                                None,
                            );
                            true
                        } else {
                            false
                        };
                        let kibo_goals_met = s
                            .kibo
                            .as_ref()
                            .is_none_or(|k| k.goals.unmet().is_empty());
                        if let Some(goal) = s.record.plan.goals.last_mut()
                            && goal.phase == plan::Phase::Running
                        {
                            let all_tasks_done =
                                !goal.tasks.is_empty() && goal.done() == goal.tasks.len();
                            if all_tasks_done || (kibo_settled && kibo_goals_met && goal.tasks.is_empty()) {
                                goal.transition(plan::Phase::Completed, "Completed.");
                            }
                        }
                        s.pending_fallback_response = None;
                        s.run_deadline = None;
                        let traj = s.recorder.take().map(|mut t| {
                            t.finish(
                                s.record.reported_input.max(s.record.input_tokens),
                                s.record.reported_output.max(s.record.output_tokens),
                            );
                            t
                        });
                        (traj, s.evidence_ledger.clone())
                    };
                    if let Some(mut traj) = finished_traj {
                        if let Some(scenario) = state.active_scenario.take() {
                            traj.scenario_id = Some(scenario.id.clone());
                            let report = evaluate_scenario(
                                &scenario,
                                &traj,
                                &ledger_snap,
                                &self.project.issues,
                            );
                            state.sessions[i].status = format!(
                                "Automation scenario '{}' finished: {} ({}% — {}/{} checks).",
                                scenario.id,
                                if report.passed { "PASS" } else { "FAIL" },
                                report.pass_rate_pct,
                                report.passed_assertions,
                                report.total_assertions
                            );
                            state.last_scorecard = Some(report);
                        }
                        state.last_trajectory = Some(traj);
                    }
                    let save = state.save_workflow_goals(i);
                    let review = state.review_if_due(i);
                    state.persist_session_db(i, Some("idle"));
                    // A queued draft sends automatically once this turn settles.
                    let flush = if state.sessions[i].pending.is_none() {
                        state.flush_message_queue(&self.project)
                    } else {
                        Task::none()
                    };
                    if state.sessions[i].record.keep {
                        return Task::batch([state.persist(), review, save, flush]);
                    }
                    return Task::batch([review, save, flush]);
                }
                return Task::none();
            }
            A::ToolDone(outcome) => {
                if outcome.call_id.starts_with(memory_console::MANUAL_CALL_PREFIX) {
                    return self.finish_manual_memory_tool(outcome);
                }
                if let Some(reply) = self.tools.mcp.take_pending_agent_reply(&outcome.call_id) {
                    let (item, ui_task) = self.finalize_async_tool(outcome);
                    let parsed = if item.ok {
                        serde_json::from_str::<serde_json::Value>(&item.content)
                            .map_err(|e| format!("Invalid tool JSON: {e}"))
                    } else {
                        let err = serde_json::from_str::<serde_json::Value>(&item.content)
                            .ok()
                            .and_then(|v| {
                                v.get("error")
                                    .and_then(serde_json::Value::as_str)
                                    .map(str::to_owned)
                            })
                            .unwrap_or(item.content);
                        Err(err)
                    };
                    let _ = reply.send(parsed);
                    return ui_task;
                }
                let target_call = outcome.call_id.clone();
                let Some(si) = self.chat.sessions.iter().position(|s| {
                    s.pending_tools
                        .as_ref()
                        .is_some_and(|b| b.in_flight.iter().any(|c| c.id == target_call))
                }) else {
                    return Task::none();
                };
                let (mut item, ui_task) = self.finalize_async_tool(outcome);
                {
                    let completed_call =
                        self.chat.sessions[si].pending_tools.as_mut().and_then(|b| {
                            b.in_flight
                                .iter()
                                .position(|c| c.id == target_call)
                                .map(|pos| b.in_flight.remove(pos))
                        });
                    if let Some(call) = completed_call {
                        if item.ok
                            && let Some(kibo) = self.chat.sessions[si].kibo.as_mut()
                            && let Ok(parsed_doc) = serde_json::from_str::<serde_json::Value>(&item.content)
                        {
                            let payload = parsed_doc.get("data").unwrap_or(&parsed_doc);
                            if call.name == "verify_finding_pair"
                                && let Some(fid) = payload.get("finding_id").and_then(serde_json::Value::as_u64)
                                && let Some(poc_val) = payload.get("poc")
                                && let Ok(poc) = serde_json::from_value::<kibo::agents::kibo::PocVerification>(poc_val.clone())
                            {
                                let warnings: Vec<String> = payload
                                    .get("poc_warnings")
                                    .and_then(serde_json::Value::as_array)
                                    .map(|a| a.iter().filter_map(serde_json::Value::as_str).map(str::to_owned).collect())
                                    .unwrap_or_default();
                                kibo.findings.verify_with_poc(fid, poc, warnings);
                            } else if call.name == "recon_probe"
                                && let Some(origin) = payload.get("origin").and_then(serde_json::Value::as_str)
                                && let Some(list) = payload.get("discovered").and_then(serde_json::Value::as_array)
                            {
                                let routes: Vec<(String, String)> = list
                                    .iter()
                                    .filter_map(|e| {
                                        let m = e.get("method").and_then(serde_json::Value::as_str)?;
                                        let p = e.get("path").and_then(serde_json::Value::as_str)?;
                                        Some((m.to_owned(), p.to_owned()))
                                    })
                                    .collect();
                                for (_, p) in &routes {
                                    kibo.frontier.push(format!("{}{p}", origin.trim_end_matches('/')), 6);
                                }
                                let now_ts = chrono::Local::now().timestamp();
                                let gid = kibo.goals.unmet().first().map(|g| g.id);
                                kibo::agents::kibo::enqueue_new_routes_intents(
                                    &mut kibo.intents,
                                    &routes,
                                    gid,
                                    now_ts,
                                );
                            }
                        }
                        let target_host = self.resolve_tool_target_urls(&call).into_iter().next();
                        let warn_suffix = self.chat.sessions[si]
                            .pending_tools
                            .as_mut()
                            .and_then(|b| b.warn_suffixes.remove(&call.id));
                        item = self.finish_tool_result(
                            si,
                            &call,
                            target_host,
                            warn_suffix,
                            item,
                        );
                    }
                    let all_in_flight_done =
                        if let Some(batch) = self.chat.sessions[si].pending_tools.as_mut() {
                            batch.completed.push(item);
                            batch.in_flight.is_empty()
                        } else {
                            false
                        };
                    if all_in_flight_done {
                        let next = self.advance_chat_tools(si);
                        return Task::batch([ui_task, next]);
                    }
                    return ui_task;
                }
            }
            A::Dock => {
                if self.tab == Tab::Chat {
                    state.dock = true;
                    let previous = state.previous;
                    self.go(previous, self.pages[previous as usize]);
                } else {
                    state.dock = !state.dock;
                }
                if self.chat.dock {
                    return self.chat.load_chats(self.project_file.as_deref());
                }
                return Task::none();
            }
            A::ToggleSessions => {
                state.sessions_hidden = !state.sessions_hidden;
                return Task::none();
            }
            A::ResizeSidebar(w) => {
                state.sidebar_width = w.map(f32::round);
                return Task::none();
            }
            A::ToggleResponseOptions => {
                state.response_options_open = !state.response_options_open;
                return Task::none();
            }
            A::ToggleGoalInstructions => {
                state.goal_instructions_open = !state.goal_instructions_open;
                return Task::none();
            }
            A::ToggleGoalDropdown => {
                state.goal_dropdown_open = !state.goal_dropdown_open;
                return Task::none();
            }
            A::ToggleThinking(turn) => {
                let s = &mut state.sessions[state.index];
                if turn == s.turns.len() {
                    s.live_thinking_open = !s.live_thinking_open;
                } else if let Some(exchange) = s.turns.get_mut(turn) {
                    exchange.thinking_open = !exchange.thinking_open;
                }
                return Task::none();
            }
            A::ToggleToolsGroup(turn) => {
                let s = &mut state.sessions[state.index];
                if turn == s.turns.len() {
                    s.live_tools_open = !s.live_tools_open;
                } else if let Some(exchange) = s.turns.get_mut(turn) {
                    exchange.tools_open = !exchange.tools_open;
                }
                return Task::none();
            }
            A::ToggleTrace(turn, entry) => {
                let s = &mut state.sessions[state.index];
                let live = turn == s.turns.len();
                let target = if live {
                    s.trace.get_mut(entry)
                } else {
                    s.turns.get_mut(turn).and_then(|t| t.tools.get_mut(entry))
                };
                if let Some(call) = target {
                    call.open = !call.open;
                }
                return Task::none();
            }
            A::RemoveQueued(i) => {
                let s = &mut state.sessions[state.index];
                if i < s.queue.len() {
                    s.queue.remove(i);
                    s.status = if s.queue.is_empty() {
                        "Queue cleared.".into()
                    } else {
                        format!("Removed. {} still queued.", s.queue.len())
                    };
                }
                return Task::none();
            }
            A::NewPromptTemplate => {
                state.prompt_form_open = true;
                state.prompt_editing_id = None;
                state.prompt_draft_title.clear();
                state.prompt_draft_body.clear();
                return Task::none();
            }
            A::EditPromptTemplate(id) => {
                if let Some(p) = state.custom_prompts.iter().find(|p| p.id == id).cloned() {
                    state.prompt_form_open = true;
                    state.prompt_editing_id = Some(p.id);
                    state.prompt_draft_title = p.title;
                    state.prompt_draft_body = p.body;
                }
                return Task::none();
            }
            A::SetPromptTitle(title) => {
                state.prompt_draft_title = title;
                return Task::none();
            }
            A::SetPromptBody(body) => {
                state.prompt_draft_body = body;
                return Task::none();
            }
            A::CancelPromptTemplate => {
                state.prompt_form_open = false;
                state.prompt_editing_id = None;
                state.prompt_draft_title.clear();
                state.prompt_draft_body.clear();
                return Task::none();
            }
            A::SavePromptTemplate => {
                let title = state.prompt_draft_title.trim().to_owned();
                let body = state.prompt_draft_body.trim().to_owned();
                if title.is_empty() || body.is_empty() {
                    state.sessions[state.index].status =
                        "Enter both a title and prompt body.".into();
                    return Task::none();
                }
                if let Some(edit_id) = state.prompt_editing_id.take() {
                    if let Some(existing) =
                        state.custom_prompts.iter_mut().find(|p| p.id == edit_id)
                    {
                        existing.title = title;
                        existing.body = body;
                    }
                } else {
                    let seq = chrono::Local::now().timestamp_millis();
                    state.custom_prompts.insert(
                        0,
                        CustomPrompt {
                            id: format!("prompt-{seq}-{}", state.custom_prompts.len()),
                            title,
                            body,
                        },
                    );
                }
                if !cfg!(test)
                    && let Some(home) = state.storage.home.as_ref()
                {
                    save_custom_prompts(home, &state.custom_prompts);
                }
                state.prompt_form_open = false;
                state.prompt_draft_title.clear();
                state.prompt_draft_body.clear();
                state.sessions[state.index].status = "Prompt template saved.".into();
                return Task::none();
            }
            A::DeletePromptTemplate(id) => {
                state.custom_prompts.retain(|p| p.id != id);
                if state.prompt_editing_id.as_deref() == Some(id.as_str()) {
                    state.prompt_form_open = false;
                    state.prompt_editing_id = None;
                    state.prompt_draft_title.clear();
                    state.prompt_draft_body.clear();
                }
                if !cfg!(test)
                    && let Some(home) = state.storage.home.as_ref()
                {
                    save_custom_prompts(home, &state.custom_prompts);
                }
                state.sessions[state.index].status = "Prompt template removed.".into();
                return Task::none();
            }
            A::Page(page) => {
                state.session_menu_open = false;
                if state.page == Page::Provider && page != Page::Provider {
                    state.persist_active_provider(state.index);
                    state.refresh_custom_endpoints();
                }
                if page == Page::Goals {
                    state.show_writing_goal = false;
                }
                state.page = page;
                if page == Page::Library {
                    self.refresh_memory_console_targets();
                }
                return Task::none();
            }
            A::New => {
                state.session_menu_open = false;
                state.journal.renaming = None;
                state.goal_dropdown_open = false;
                let prev = &state.sessions[state.index];
                let profile = prev.profile.clone();
                let mut next = Session::new(profile);
                next.models = iced::widget::combo_box::State::new(prev.models.options().to_vec());
                next.path = prev.path.clone();
                // Subscription CLI consent is per chat; never copy `login` or approvals.
                state.index = state.sessions.len();
                state.sessions.push(next);
                state.attach_library();
                state.page = Page::Provider;
                return Task::none();
            }
            A::Open(i) if i < state.sessions.len() => {
                state.session_menu_open = false;
                return state.show_chat(i);
            }
            A::SessionFilter(filter) => {
                state.session_filter = filter;
                state.journal.archived = filter == sessions_db::SessionFilter::Archived;
                state.journal.extra_rows = 0;
                state.refresh_saved_sessions();
                return State::newest_history();
            }
            A::HistoryNearTop(id) => return state.load_older_sessions(id),
            A::EarlierMessages(id, first) => {
                let chat = &mut state.sessions[state.index];
                if chat.db_id == Some(id) && chat.first_rendered == first {
                    chat.render_earlier();
                }
                return Task::none();
            }
            A::OlderSessionsLoaded(token, result) => {
                if state
                    .journal
                    .loading_older
                    .as_ref()
                    .is_some_and(|t| Arc::ptr_eq(t, &token))
                {
                    state.journal.loading_older = None;
                    match result {
                        Ok(mut rows) => {
                            state.journal.has_more = rows.len() > SESSION_PAGE_SIZE;
                            rows.truncate(SESSION_PAGE_SIZE);
                            state.journal.extra_rows += rows.len();
                            state.saved_sessions.extend(rows);
                            state.journal.db_error = None;
                        }
                        Err(message) => state.journal.db_error = Some(message),
                    }
                }
                return Task::none();
            }
            A::ToggleSessionMenu => {
                state.session_menu_open = !state.session_menu_open;
                return Task::none();
            }
            A::OpenSavedSession(id) => {
                state.session_menu_open = false;
                return state.open_saved_session(id);
            }
            A::DeleteSavedSession(id) => {
                state.session_menu_open = false;
                return state.delete_chat(Some(id));
            }
            A::Delete => {
                state.session_menu_open = false;
                return state.delete_chat(state.sessions[state.index].db_id);
            }
            _ => {}
        }
        let idx = self.chat.index;
        let s = &mut self.chat.sessions[idx];
        if matches!(event, A::Stop | A::Disconnect) && s.writing.is_some() {
            s.stop_writing(plan::Phase::Paused, "Document paused.");
            if matches!(event, A::Disconnect) {
                s.login = None;
                s.reset_models();
            }
            return self.chat.persist();
        }
        if matches!(event, A::Stop | A::Disconnect) {
            if s.kibo_worker.is_some() {
                let reason = if s.pending_tools.is_some() {
                    agent_core::KiboTerminalReason::AbortedTools
                } else {
                    agent_core::KiboTerminalReason::AbortedStreaming
                };
                let detail = if matches!(event, A::Disconnect) {
                    "disconnected by operator"
                } else {
                    "stopped by operator"
                };
                let _ = s.kibo_settle_with(
                    reason,
                    Some(agent_core::KiboCancelCause::OperatorCancel(detail.into())),
                );
            }
            let has_progress = !s.partial.raw.trim().is_empty()
                || !s.thinking_live.trim().is_empty()
                || !s.trace.is_empty()
                || s.pending_tools.is_some();
            if has_progress {
                let sent = s.outgoing.take();
                let time = sent
                    .as_ref()
                    .map_or_else(chat_timestamp, |o| o.time.clone());
                let input = s
                    .active_user_input
                    .take()
                    .or_else(|| sent.map(|o| o.draft))
                    .unwrap_or_default();
                let partial = s.partial.raw.trim_end().to_owned();
                let output = if partial.is_empty() {
                    "*[Stopped]*".to_owned()
                } else {
                    format!("{partial}\n\n*[Stopped]*")
                };
                s.close_dangling_tool_calls("Cancelled by operator.");
                if s.tools_enabled {
                    s.agent_turns.push(ChatTurn::Assistant {
                        text: output.clone(),
                        tool_calls: Vec::new(),
                    });
                }
                s.turns.push(Exchange {
                    time,
                    input,
                    output,
                    thinking: std::mem::take(&mut s.thinking_live),
                    tools: std::mem::take(&mut s.trace),
                    thinking_open: false,
                    tools_open: false,
                });
                s.sync_rendered();
            } else {
                s.restore_draft();
                if s.tools_enabled && matches!(s.agent_turns.last(), Some(ChatTurn::User(_))) {
                    s.agent_turns.pop();
                }
                s.active_user_input = None;
                s.thinking_live.clear();
                s.trace.clear();
            }
            let mut goal_paused = false;
            if let Some(goal) = s.record.plan.goals.last_mut()
                && goal.phase == plan::Phase::Running
            {
                let reason = if matches!(event, A::Disconnect) {
                    "Disconnected by operator."
                } else {
                    "Stopped by operator."
                };
                goal.transition(plan::Phase::Paused, reason);
                goal_paused = true;
            }
            s.pending = None;
            s.prompt = None;
            s.pending_tools = None;
            s.run_deadline = None;
            s.tool_log.clear();
            s.partial.clear();
            if matches!(event, A::Disconnect) {
                s.login = None;
                s.reset_models();
                s.status = "Disconnected.".into();
            } else {
                s.status = "Stopped.".into();
            }
            self.chat.engine_waits.retain(|w| w.session_idx != idx);
            self.chat.persist_session_db(idx, Some("interrupted"));
            let mut tasks = Vec::new();
            if goal_paused {
                tasks.push(self.chat.save_workflow_goals(idx));
            }
            tasks.push(self.chat.persist());
            return Task::batch(tasks);
        }
        if matches!(event, A::ReopenSignIn) {
            s.open_sign_in();
            return Task::none();
        }
        match event {
            A::ApprovePendingTools { always_allow } => {
                let si = self.chat.index;
                let current_scope_hash = self.current_approval_scope_hash();
                let current_policy = self.chat.sessions[si].autonomy_policy;
                let (allow_names, approved_ids, stale_reason): (Vec<String>, Vec<String>, Option<&'static str>) =
                    if let Some(batch) = self.chat.sessions[si].pending_tools.as_mut() {
                        if !batch.in_flight.is_empty() {
                            return Task::none();
                        }
                        if batch
                            .approval_scope_hash
                            .as_deref()
                            .is_some_and(|h| h != current_scope_hash)
                            || batch
                                .approval_policy
                                .is_some_and(|p| p != current_policy)
                        {
                            let ids = batch.calls.iter().map(|c| c.id.clone()).collect();
                            batch.batch_approved = false;
                            batch.approval_scope_hash = Some(current_scope_hash);
                            batch.approval_policy = Some(current_policy);
                            (
                                Vec::new(),
                                ids,
                                Some("Scope or autonomy policy changed since this approval card was created. Review the updated card and click Approve again."),
                            )
                        } else {
                            batch.batch_approved = true;
                            let ids = batch.calls.iter().map(|c| c.id.clone()).collect();
                            let names = if always_allow {
                                batch.calls.iter().map(|c| c.name.clone()).collect()
                            } else {
                                Vec::new()
                            };
                            (names, ids, None)
                        }
                    } else {
                        return Task::none();
                    };
                if let Some(msg) = stale_reason {
                    let s = &mut self.chat.sessions[si];
                    s.status = msg.to_owned();
                    s.tool_log.push(format!("! [approval lock] {msg}"));
                    if s.kibo.is_some() {
                        let now_ts = chrono::Local::now().timestamp();
                        let mut harness =
                            KiboLoopHarness::new(s.kibo.as_mut(), s.kibo_worker.as_mut());
                        for id in approved_ids {
                            let _ = harness.gate_decision(
                                &id,
                                "approval_lock",
                                "deny",
                                "stale scope/policy revision",
                                now_ts,
                            );
                        }
                    }
                    return Task::none();
                }
                let s = &mut self.chat.sessions[si];
                s.approved_tools.extend(allow_names);
                if s.kibo.is_some() {
                    let now_ts = chrono::Local::now().timestamp();
                    let reason = if always_allow {
                        "operator approved tool batch (always allow)"
                    } else {
                        "operator approved tool batch"
                    };
                    let mut harness = KiboLoopHarness::new(s.kibo.as_mut(), s.kibo_worker.as_mut());
                    for id in approved_ids {
                        if let Err(err) =
                            harness.gate_decision(&id, "operator", "approve", reason, now_ts)
                        {
                            s.tool_log
                                .push(format!("! [kibo] gate journal failed: {err}"));
                            break;
                        }
                    }
                }
                return self.advance_chat_tools(si);
            }
            A::DenyPendingTools => {
                let si = self.chat.index;
                let denied: Vec<ToolCallRequest> = {
                    let Some(batch) = self.chat.sessions[si].pending_tools.as_mut() else {
                        return Task::none();
                    };
                    if !batch.in_flight.is_empty() {
                        return Task::none();
                    }
                    let drained: Vec<ToolCallRequest> = batch.calls.drain(..).collect();
                    for call in &drained {
                        batch.completed.push(ToolResultItem {
                            call_id: call.id.clone(),
                            name: call.name.clone(),
                            ok: false,
                            content: cap_tool_json(json!({
                                "error": format!("User denied permission to run '{}'.", call.name)
                            })),
                        });
                    }
                    drained
                };
                let s = &mut self.chat.sessions[si];
                let now_ts = chrono::Local::now().timestamp();
                for call in &denied {
                    s.tool_log.push(format!("x Denied tool {}", call.name));
                    if s.kibo.is_some() {
                        let mut harness =
                            KiboLoopHarness::new(s.kibo.as_mut(), s.kibo_worker.as_mut());
                        if let Err(err) = harness.gate_decision(
                            &call.id,
                            "operator",
                            "deny",
                            "operator denied tool permission",
                            now_ts,
                        ) {
                            s.tool_log
                                .push(format!("! [kibo] gate journal failed: {err}"));
                        }
                    }
                }
                return self.advance_chat_tools(si);
            }
            _ => {}
        }
        let state = &mut self.chat;
        let s = &mut state.sessions[state.index];
        // While the agent is busy only queue-related, typing, and escape-hatch
        // actions pass through; A::Send enqueues instead of starting a turn and
        // A::New/A::Open/A::Choose keep provider switching reachable mid-run.
        if (s.pending.is_some() || s.pending_tools.is_some())
            && !matches!(
                event,
                A::Send
                    | A::Edit(_)
                    | A::RemoveQueued(_)
                    | A::New
                    | A::Open(_)
                    | A::Choose(_)
                    | A::PickCustomEndpoint(_)
            )
        {
            return Task::none();
        }
        if matches!(event, A::FocusComposer) {
            return iced::widget::operation::focus(s.editor_id.clone());
        }
        s.status.clear();
        match event {
            A::Edit(edit) => {
                let changed = edit.is_edit();
                s.editor.perform(edit);
                if changed {
                    s.dismissed = false;
                    s.selected = 0;
                    if s.editor
                        .line(0)
                        .is_some_and(|line| line.text.trim_start().starts_with('/'))
                    {
                        return commands::scroll_suggestions(0.);
                    }
                }
            }
            A::RefreshModels => {
                if s.profile.provider.cli().is_some() {
                    if let Some(login) = s.login.clone() {
                        return s.start(Job::LocalModels(login));
                    }
                    s.status = "Allow access to the CLI in Provider first.".into();
                } else {
                    match Discovery::new(&s.profile, &self.project) {
                        Ok(request) => {
                            let task = s.start(Job::Models(request));
                            state.persist_active_provider(state.index);
                            return task;
                        }
                        Err(error) => s.status = error.into(),
                    }
                }
            }
            A::PickModel(model) if s.models.options().contains(&model) => {
                s.apply_model_limits(&model);
                s.profile.model = model.id;
                if s.profile.provider.cli().is_none() {
                    let cap = kibo::agents::orchestrator::model_reasoning_capability(
                        s.profile.provider,
                        s.profile.format,
                        &s.profile.model,
                        &Default::default(),
                    );
                    if s.profile
                        .reasoning_effort
                        .is_some_and(|effort| !cap.supports_level(effort))
                    {
                        s.profile.reasoning_effort = None;
                    }
                }
                state.persist_active_provider(state.index);
            }
            A::PickReasoning(effort) => {
                s.profile.reasoning_effort = (effort
                    != kibo::agents::orchestrator::ReasoningEffort::Auto)
                    .then_some(effort);
                state.persist_active_provider(state.index);
            }
            A::SetContextLimit(bytes) if [262_144, 524_288, 921_600, 1_048_576].contains(&bytes) => {
                s.profile.context = bytes.to_string();
                state.persist_active_provider(state.index);
            }
            A::Choose(p) => {
                let previous = s.profile.provider;
                let mid_chat = !s.turns.is_empty();
                let saved = if !cfg!(test)
                    && let Some(home) = state.storage.home.as_ref()
                {
                    provider_store::load_profile_for(home, p).ok().flatten()
                } else {
                    None
                };
                s.reset_models();
                s.login = None;
                s.orchestration.clear();
                if let Some((prof, _, cli_path)) = saved {
                    s.profile = prof;
                    s.path = if !cli_path.is_empty() {
                        cli_path
                    } else {
                        subscription::locate(p)
                            .map(|path| path.display().to_string())
                            .unwrap_or_default()
                    };
                } else {
                    s.profile = p.profile();
                    s.path = subscription::locate(p)
                        .map(|path| path.display().to_string())
                        .unwrap_or_default();
                }
                if mid_chat && previous != p {
                    if s.plain() {
                        s.status = format!(
                            "Provider switched to {p}. The full transcript is resent with the next message."
                        );
                    } else if s.profile.provider.cli().is_none() {
                        s.handoff_from = Some(previous.to_string());
                        s.status = format!(
                            "Provider switched to {p}. The next send summarizes this chat first."
                        );
                    } else {
                        s.status = format!(
                            "Provider switched to {p}. Local CLI sessions do not summarize; context comes from the recent transcript."
                        );
                    }
                }
                state.orchestrator.editing_provider = Some(p);
                state.orchestrator.editing_custom_key = None;
                state.orchestrator.notice = None;
                state.persist_active_provider(state.index);
                state.refresh_custom_endpoints();
            }
            A::PickCustomEndpoint(ep) => {
                let previous_label = if s.profile.provider == Provider::Custom && !s.custom_label.is_empty() {
                    s.custom_label.clone()
                } else {
                    s.profile.provider.to_string()
                };
                let previous_url = s.profile.url.clone();
                let mid_chat = !s.turns.is_empty();
                if let Some(home) = state.storage.home.as_ref()
                    && let Ok(Some((profile, _, _))) =
                        provider_store::load_profile_for_endpoint(home, Provider::Custom, &ep.url)
                {
                    s.profile = profile;
                } else {
                    s.profile = Provider::Custom.profile();
                    s.profile.url = ep.url.clone();
                }
                s.custom_label = ep.label.clone();
                s.reset_models();
                if mid_chat && previous_url != s.profile.url {
                    if s.plain() {
                        s.status = format!(
                            "Switched to {}. The full transcript is resent with the next message.",
                            ep.display_label()
                        );
                    } else {
                        s.handoff_from = Some(previous_label);
                        s.status = format!(
                            "Switched to {}. The next send summarizes this chat first.",
                            ep.display_label()
                        );
                    }
                } else {
                    s.status = format!("Loaded {}.", ep.display_label());
                }
                state.orchestrator.editing_provider = Some(Provider::Custom);
                state.orchestrator.editing_custom_key = Some(ep.key);
                state.orchestrator.notice = None;
                state.persist_active_provider(state.index);
                state.refresh_custom_endpoints();
            }
            A::NewCustomEndpoint => {
                s.profile = Provider::Custom.profile();
                s.custom_label.clear();
                s.reset_models();
                s.status = "Enter URL and API key for the new custom endpoint.".into();
                state.orchestrator.editing_provider = Some(Provider::Custom);
                state.orchestrator.editing_custom_key = None;
                state.orchestrator.notice = None;
            }
            A::DeleteCustomEndpoint(url) => {
                if let Some(home) = state.storage.home.as_ref() {
                    let _ = provider_store::delete_custom_endpoint(home, &url);
                }
                if s.profile.provider == Provider::Custom && s.profile.url == url {
                    s.profile = Provider::Custom.profile();
                    s.custom_label.clear();
                    s.reset_models();
                }
                state.refresh_custom_endpoints();
                state.sessions[state.index].status = "Removed saved custom endpoint.".into();
            }
            A::SetCustomLabel(lbl) => {
                s.custom_label = lbl.clone();
                let url = s.profile.url.clone();
                if !url.trim().is_empty() {
                    state.persist_active_provider(state.index);
                    if let Some(home) = state.storage.home.as_ref() {
                        let _ = provider_store::save_custom_label(home, &url, &lbl);
                    }
                    state.refresh_custom_endpoints();
                }
            }
            A::OrchestratorProvider(provider) => {
                state.orchestrator.editing_provider = Some(provider);
                state.orchestrator.editing_custom_key = None;
                state.orchestrator.notice = None;
            }
            A::OrchestratorCustomKey(key) => {
                state.orchestrator.editing_custom_key = Some(key);
                state.orchestrator.notice = None;
            }
            A::OrchestratorToggle(enabled) => {
                let provider = state.orchestrator.active_provider(s.profile.provider);
                let url = state
                    .orchestrator
                    .active_endpoint(s.profile.provider, &s.profile.url)
                    .to_owned();
                state
                    .orchestrator
                    .store
                    .get_mut_for(provider, &url)
                    .enabled = enabled;
                state.orchestrator.notice = None;
            }
            A::OrchestratorModel(role, model) => {
                let provider = state.orchestrator.active_provider(s.profile.provider);
                let url = state
                    .orchestrator
                    .active_endpoint(s.profile.provider, &s.profile.url)
                    .to_owned();
                state
                    .orchestrator
                    .store
                    .get_mut_for(provider, &url)
                    .assignment_mut(role)
                    .model = model.filter(|m| !m.trim().is_empty());
                state.orchestrator.notice = None;
            }
            A::OrchestratorReasoning(role, effort) => {
                let provider = state.orchestrator.active_provider(s.profile.provider);
                let url = state
                    .orchestrator
                    .active_endpoint(s.profile.provider, &s.profile.url)
                    .to_owned();
                state
                    .orchestrator
                    .store
                    .get_mut_for(provider, &url)
                    .assignment_mut(role)
                    .reasoning = effort;
                state.orchestrator.notice = None;
            }
            A::OrchestratorPref(kind, value) => {
                let provider = state.orchestrator.active_provider(s.profile.provider);
                let url = state
                    .orchestrator
                    .active_endpoint(s.profile.provider, &s.profile.url)
                    .to_owned();
                let cfg = state.orchestrator.store.get_mut_for(provider, &url);
                match kind {
                    orchestrator::PrefKind::AutoClassify => cfg.auto_classify = value,
                    orchestrator::PrefKind::AutoModelSelect => cfg.auto_model_select = value,
                    orchestrator::PrefKind::AutoReasoning => cfg.auto_reasoning = value,
                    orchestrator::PrefKind::AllowFallback => cfg.allow_fallback = value,
                }
                state.orchestrator.notice = None;
            }
            A::OrchestratorDefaultComplexity(complexity) => {
                let provider = state.orchestrator.active_provider(s.profile.provider);
                let url = state
                    .orchestrator
                    .active_endpoint(s.profile.provider, &s.profile.url)
                    .to_owned();
                state
                    .orchestrator
                    .store
                    .get_mut_for(provider, &url)
                    .default_complexity = complexity;
                state.orchestrator.notice = None;
            }
            A::OrchestratorMaxEscalations(max_esc) => {
                let provider = state.orchestrator.active_provider(s.profile.provider);
                let url = state
                    .orchestrator
                    .active_endpoint(s.profile.provider, &s.profile.url)
                    .to_owned();
                state
                    .orchestrator
                    .store
                    .get_mut_for(provider, &url)
                    .max_escalations = max_esc.min(3);
                state.orchestrator.notice = None;
            }
            A::OrchestratorReset => {
                let provider = state.orchestrator.active_provider(s.profile.provider);
                let url = state
                    .orchestrator
                    .active_endpoint(s.profile.provider, &s.profile.url)
                    .to_owned();
                state.orchestrator.store.reset_for(provider, &url);
                state.orchestrator.notice = Some("Reset to Auto. Save to persist.".into());
            }
            A::OrchestratorDiscard => {
                state.orchestrator.discard_changes();
            }
            A::OrchestratorPricingModel(v) => {
                state.orchestrator.pricing_model_draft = v;
                state.orchestrator.error = None;
            }
            A::OrchestratorPricingInput(v) => {
                state.orchestrator.pricing_input_draft = v;
                state.orchestrator.error = None;
            }
            A::OrchestratorPricingOutput(v) => {
                state.orchestrator.pricing_output_draft = v;
                state.orchestrator.error = None;
            }
            A::OrchestratorPricingSet => {
                let model_id = state.orchestrator.pricing_model_draft.trim().to_owned();
                if model_id.is_empty() {
                    state.orchestrator.error = Some("Enter a model ID first.".into());
                } else {
                    match orchestrator::parse_manual_pricing(
                        &state.orchestrator.pricing_input_draft,
                        &state.orchestrator.pricing_output_draft,
                    ) {
                        Ok(pricing) => {
                            let provider = state.orchestrator.active_provider(s.profile.provider);
                            let url = state
                                .orchestrator
                                .active_endpoint(s.profile.provider, &s.profile.url)
                                .to_owned();
                            state
                                .orchestrator
                                .store
                                .get_mut_for(provider, &url)
                                .model_pricing
                                .insert(model_id, pricing);
                            state.orchestrator.pricing_model_draft.clear();
                            state.orchestrator.pricing_input_draft.clear();
                            state.orchestrator.pricing_output_draft.clear();
                            state.orchestrator.error = None;
                            state.orchestrator.notice =
                                Some("Rate added. Save to persist.".into());
                        }
                        Err(err) => {
                            state.orchestrator.error = Some(err.into());
                        }
                    }
                }
            }
            A::OrchestratorPricingRemove(model_id) => {
                let provider = state.orchestrator.active_provider(s.profile.provider);
                let url = state
                    .orchestrator
                    .active_endpoint(s.profile.provider, &s.profile.url)
                    .to_owned();
                state
                    .orchestrator
                    .store
                    .get_mut_for(provider, &url)
                    .model_pricing
                    .remove(&model_id);
                state.orchestrator.notice = None;
            }
            A::ActivityToggleAllTasks => {
                s.orchestration.show_all_tasks = !s.orchestration.show_all_tasks;
            }
            A::ActivityToggleAttempts => {
                s.orchestration.show_attempts = !s.orchestration.show_attempts;
            }
            A::ActivityDismiss(goal_index) => {
                s.orchestration.dismissed_goal_index = Some(goal_index);
            }
            A::OrchestratorSave => {
                let home = state.storage.home.as_ref().cloned();
                state.orchestrator.save_to_home(home.as_ref());
            }
            A::Set(field, t) => {
                s.set(field, t);
                if matches!(field, Field::Url | Field::Key)
                    && s.profile.provider == Provider::Custom
                    && !s.profile.url.trim().is_empty()
                {
                    state.persist_active_provider(state.index);
                    state.refresh_custom_endpoints();
                }
            }
            A::Format(fmt) => {
                s.reset_models();
                s.profile.format = fmt;
                s.profile.key = Default::default();
            }
            A::Stream(on) => {
                s.profile.stream = on;
                state.persist_active_provider(state.index);
            }
            A::ToggleTools(on) => {
                s.tools_enabled = on;
                if on && s.record.keep {
                    s.record.keep = false;
                }
            }
            A::ToggleSaveSqlite(on) => {
                s.save_sqlite = on;
                if on {
                    state.persist_session_db(state.index, None);
                }
            }
            A::ToggleStrictVerify(on) => {
                s.strict_verify = on;
                s.workflow_active = true;
                let si = state.index;
                return state.save_workflow_goals(si);
            }
            A::SetAutonomyPolicy(policy) => {
                s.autonomy_policy = policy;
                s.workflow_active = true;
                s.status = match policy {
                    AutonomyPolicy::Manual => {
                        "Mode: Ask first — read-only tools run automatically; active actions ask confirmation.".into()
                    }
                    AutonomyPolicy::InScopeAuto => {
                        "Mode: Auto in scope — runs automatically inside Target Scope with safety guard active.".into()
                    }
                    AutonomyPolicy::AutoTest => {
                        "Mode: YOLO Mode — maximum autonomous pentest inside Target Scope with budgets & safety guard active.".into()
                    }
                };
                let si = state.index;
                return state.save_workflow_goals(si);
            }
            A::SetPhase(phase) => {
                s.phase_guard.set_phase(phase);
                let count = kibo::agents::orchestrator::filter_tools_for_phase(
                    phase,
                    all_tool_specs(),
                )
                .len();
                s.status = format!("Phase: {} ({count} tools allowed).", phase.label());
            }
            A::Connect => {
                let task = s.start(Job::Connect(s.profile.provider, s.path.clone()));
                state.persist_active_provider(state.index);
                return task;
            }
            A::SignIn(flow) if s.profile.provider == Provider::Codex && s.login.is_none() => {
                return s.start(Job::SignIn(flow, s.path.clone()));
            }
            A::Send => {
                state.persist_active_provider(state.index);
                let busy = state.sessions[state.index].pending.is_some()
                    || state.sessions[state.index].pending_tools.is_some();
                return if busy {
                    state.enqueue_current_draft()
                } else {
                    state.send_current_draft(state.index, &self.project)
                };
            }
            A::Export => return s.start(Job::Export(s.report())),
            A::Detach => s.detach(),
            A::Toggle(scope, on) => {
                s.detach();
                s.scopes.retain(|c| *c != scope);
                if on {
                    s.scopes.push(scope);
                }
            }
            A::Preview(cursor) => {
                s.detach();
                let runs = &self.attack_runs;
                let intruder = IntruderSummary {
                    tabs: self.tools.workspace.sheets.len(),
                    runs: runs.windows.len() + runs.retained.len(),
                    result_rows: runs
                        .windows
                        .values()
                        .chain(&runs.retained)
                        .map(|r| r.rows.len())
                        .sum(),
                    archive_rows: self.tools.archive.len(),
                };
                match Snapshot::page(&self.project, &s.scopes, intruder, cursor) {
                    Ok(snapshot) => {
                        s.snapshot = Some(snapshot);
                        if s.scopes.contains(&Scope::Intruder) {
                            s.sheet_ids = self
                                .tools
                                .workspace
                                .sheets
                                .iter()
                                .map(|t| t.id.clone())
                                .collect();
                        }
                    }
                    Err(e) => s.status = e.into(),
                }
            }
            A::Compare => {
                let n = self.project.entries.len();
                if n < 2 {
                    s.status = "Two HTTP entries are required.".into();
                } else {
                    for (i, e) in self.project.entries[n - 2..].iter().enumerate() {
                        let size = e
                            .response_bytes
                            .unwrap_or_else(|| e.http_encoding[1].byte_len(&e.response));
                        s.append(&format!(
                            "HTTP row {} returned {} ({} bytes).",
                            n - 1 + i,
                            e.status,
                            size
                        ));
                    }
                    state.page = Page::Chat;
                }
            }
            A::Navigate(scope) => {
                let index = s.tab.parse::<usize>().ok().and_then(|n| n.checked_sub(1));
                state.dock = true;
                state.page = Page::Chat;
                match (scope, index) {
                    (Scope::Http, _) => self.go(Tab::Proxy, 1),
                    (Scope::WebSocket, _) => self.go(Tab::Proxy, 2),
                    (Scope::Project, _) => self.go(Tab::Dashboard, 0),
                    (Scope::Organizer, _) => self.go(Tab::Organizer, 0),
                    (Scope::Repeater, Some(i))
                        if s.reviewed_snapshot()
                            .is_some_and(|doc| doc.matches_draft(&self.project, i, false)) =>
                    {
                        self.open_draft(i);
                        self.go(Tab::Repeater, 0);
                    }
                    (Scope::Intruder, Some(i))
                        if self
                            .tools
                            .workspace
                            .sheets
                            .get(i)
                            .is_some_and(|t| s.sheet_ids.get(i) == Some(&t.id)) =>
                    {
                        self.go(Tab::Intruder, 0);
                        return self.tool_event(crate::tools::Event::Review(
                            crate::tools::intruder::Event::Select(i),
                        ));
                    }
                    _ => s.status = "Tab unavailable or changed. Refresh metadata.".into(),
                }
            }
            A::Inspect | A::Confirm => {
                let check = if s.check.is_empty() {
                    s.tab
                        .parse::<usize>()
                        .ok()
                        .and_then(|n| n.checked_sub(1))
                        .filter(|&i| {
                            s.reviewed_snapshot()
                                .is_some_and(|doc| doc.matches_draft(&self.project, i, true))
                        })
                        .ok_or("Preview the current Repeater tab first.")
                        .and_then(|i| Call::repeater(&self.project, i))
                } else {
                    Call::check(&s.check).and_then(|c| {
                        if matches!(c.url.host_str(), Some("127.0.0.1" | "[::1]")) {
                            Ok(c)
                        } else {
                            Err("Use a loopback URL.")
                        }
                    })
                };
                match check {
                    Ok(call) if matches!(event, A::Inspect) => s.confirmation = Some(call),
                    Ok(call)
                        if s.confirmation
                            .take()
                            .is_some_and(|c| c.url == call.url && c.method == call.method) =>
                    {
                        return s.start(Job::Api(call));
                    }
                    Ok(_) => s.status = "Preview the request again.".into(),
                    Err(e) => {
                        s.confirmation = None;
                        s.status = e.into();
                    }
                }
            }
            A::Cancel => s.confirmation = None,
            _ => {}
        }
        Task::none()
    }

    fn workspace_export_root(&self) -> Option<PathBuf> {
        self.project_file
            .as_deref()
            .and_then(|p| p.parent())
            .map(PathBuf::from)
            .or_else(|| self.chat.storage.home.as_ref().map(|h| h.project.clone()))
    }

    /// Computes a stable SHA-256 fingerprint over `Project::scope` rules for
    /// optimistic approval-card locking.
    pub(super) fn current_approval_scope_hash(&self) -> String {
        let serialized = serde_json::to_vec(self.project.scope.rules()).unwrap_or_default();
        kibo::agents::kibo::sha256_hex(&serialized)
    }

    fn evaluate_call_safety(
        &self,
        session_idx: usize,
        call: &ToolCallRequest,
        risk: RiskTier,
        batch_approved: bool,
    ) -> SafetyDecision {
        let effective_risk = if call.name == "delegate_pentest_task" {
            match call
                .arguments
                .get("mode")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("readonly")
            {
                "active_test" => RiskTier::NetworkActive,
                "memory_write" => RiskTier::MutateWorkspace,
                _ => risk,
            }
        } else {
            risk
        };
        let s = &self.chat.sessions[session_idx];
        let target_urls = self.resolve_tool_target_urls(call);
        let scope_has_rules = !self.project.scope.rules().is_empty();
        let scope_ref = &self.project.scope;
        let scope_contains = |raw: &str| {
            url::Url::parse(raw)
                .ok()
                .is_some_and(|parsed| scope_ref.contains(&parsed))
        };
        let root_buf = self.workspace_export_root();
        let ctx = SafetyContext {
            policy: s.autonomy_policy,
            auto_read_only: s.auto_read_only,
            approved_tools: &s.approved_tools,
            batch_approved,
            scope_has_rules,
            target_urls: &target_urls,
            scope_contains: &scope_contains,
            workspace_root: root_buf.as_deref(),
            max_active_requests: s.max_active_requests,
            active_requests_used: s.active_requests_used,
            consecutive_denials: s.consecutive_denials,
            run_deadline_exceeded: s
                .run_deadline
                .is_some_and(|dl| std::time::Instant::now() >= dl),
        };
        evaluate_tool_policy(call, effective_risk, &ctx)
    }

    fn advance_chat_tools(&mut self, session_idx: usize) -> Task<M> {
        let mut ui_tasks = Vec::new();
        let parallel_cap = max_parallel_subagents();
        loop {
            let (in_flight_active, is_empty) = match self
                .chat
                .sessions
                .get(session_idx)
                .and_then(|s| s.pending_tools.as_ref())
            {
                Some(b) => (!b.in_flight.is_empty(), b.calls.is_empty()),
                None => return Task::batch(ui_tasks),
            };
            if in_flight_active {
                return Task::batch(ui_tasks);
            }

            if is_empty {
                // Batch complete: order completed tool results to match original Assistant call_order.
                let home = self.chat.storage.home.clone();
                let s = &mut self.chat.sessions[session_idx];
                if let Some(mut batch) = s.pending_tools.take() {
                    let order = &batch.call_order;
                    batch.completed.sort_by_key(|item| {
                        order
                            .iter()
                            .position(|id| id == &item.call_id)
                            .unwrap_or(usize::MAX)
                    });
                    for res in batch.completed {
                        s.workflow_store.record_tool_outcome(
                            &res.name,
                            res.ok,
                            &res.content,
                            s.phase_guard.phase,
                            s.phase_guard.recon.current_stage,
                        );
                        if res.ok
                            && let Some(goal) = s.record.plan.goals.last_mut()
                            && !goal.ended()
                        {
                            let step_idx = match res.name.as_str() {
                                "find_memory"
                                | "read_memory"
                                | "find_web_memory"
                                | "get_site_map"
                                | "list_issues"
                                | "recon_probe" => Some(0),
                                "search_http_proxy"
                                | "search_websocket_proxy"
                                | "get_http_full"
                                | "get_websocket_full"
                                | "save_web_memory"
                                | "fetch_web_assets"
                                | "read_web_memory"
                                | "search_organizer"
                                | "get_collaborator_interactions" => Some(1),
                                "send_repeater_http"
                                | "send_repeater_websocket"
                                | "send_group_single_packet"
                                | "start_intruder"
                                | "delegate_pentest_task"
                                | "verify_finding_pair"
                                | "decoder"
                                | "comparer" => Some(2),
                                "save_memory"
                                    if s.workflow_store.matrix_done > 0
                                        || (goal.tasks.len() >= 4
                                            && goal.tasks.iter().take(3).all(|t| t.1)) =>
                                {
                                    Some(3)
                                }
                                "propose_skill" | "create_issue" | "update_issue" => Some(3),
                                _ => None,
                            };
                            if let Some(idx) = step_idx
                                && let Some(task) = goal.tasks.get_mut(idx)
                            {
                                task.1 = true;
                            }
                        }
                        s.agent_turns.push(ChatTurn::Tool {
                            call_id: res.call_id,
                            name: res.name,
                            content: res.content,
                        });
                    }
                }
                s.workflow_store.rounds_completed = s.tool_budget.used();
                let now_ts = chrono::Local::now().timestamp();
                let phase_round_err = s.phase_guard.advance_round().err();
                let local_budget_ok = phase_round_err.is_none() && s.tool_budget.consume();
                let worker_ok = if local_budget_ok {
                    s.kibo_open_round(now_ts)
                } else {
                    false
                };
                let budget_ok = local_budget_ok && worker_ok;
                if let Some(dead_end) = &phase_round_err {
                    let msg = dead_end.user_message();
                    s.status = msg.clone();
                    s.tool_log.push(format!("• [phase guard] {msg}"));
                    if let Some(ChatTurn::Tool { content, .. }) = s.agent_turns.last_mut() {
                        content.push_str("\n\n");
                        content.push_str(&msg);
                    }
                }
                if budget_ok && s.tool_budget.take_wrapup_notice() {
                    if let Some(ChatTurn::Tool { content, .. }) = s.agent_turns.last_mut() {
                        content.push_str("\n\n");
                        content.push_str(RUN_BUDGET_WRAPUP_NOTICE);
                    }
                }
                if !local_budget_ok {
                    if let Some(settlement) = s.kibo_settle(agent_core::KiboTerminalReason::MaxTurns)
                    {
                        if let Some(ChatTurn::Tool { content, .. }) = s.agent_turns.last_mut() {
                            content.push_str("\n\n");
                            content.push_str(&settlement);
                        }
                    }
                }
                let sys = build_agent_system_prompt(s, home.as_ref());
                if let Some(ChatTurn::System(slot)) = s.agent_turns.first_mut() {
                    *slot = sys.clone();
                }
                s.compact_agent_context_with_prompt(&sys);

                let phase_specs = kibo::agents::orchestrator::filter_tools_for_phase(
                    s.phase_guard.phase,
                    all_tool_specs(),
                );
                let specs_for_call: &[ToolSpec] = if budget_ok {
                    &phase_specs
                } else if s.tool_budget.take_grace_call() {
                    if let Some(ChatTurn::Tool { content, .. }) = s.agent_turns.last_mut() {
                        content.push_str("\n\n");
                        content.push_str(RUN_BUDGET_WRAPUP_NOTICE);
                    }
                    s.tool_log.push(
                        "• [budget] Round budget exhausted — requesting final synthesis report"
                            .into(),
                    );
                    &[]
                } else {
                    let input = s.active_user_input.take().unwrap_or_else(|| s.input());
                    s.tool_log.clear();
                    let fallback = s.pending_fallback_response.take().unwrap_or_else(|| {
                        format!(
                            "Stopped after {} workflow tool rounds.\n\n{}",
                            s.tool_budget.max_rounds(),
                            s.evidence_ledger.prompt_summary()
                        )
                    });
                    if s.tools_enabled {
                        s.agent_turns.push(ChatTurn::Assistant {
                            text: fallback.clone(),
                            tool_calls: Vec::new(),
                        });
                    }
                    if let Some(goal) = s.record.plan.goals.last_mut()
                        && goal.phase == plan::Phase::Running
                    {
                        goal.transition(plan::Phase::Paused, "Reached workflow round budget.");
                    }
                    s.run_deadline = None;
                    s.turns.push(Exchange {
                        time: s
                            .outgoing
                            .take()
                            .map_or_else(chat_timestamp, |sent| sent.time),
                        input,
                        output: fallback,
                        thinking: std::mem::take(&mut s.thinking_live),
                        tools: std::mem::take(&mut s.trace),
                        thinking_open: false,
                        tools_open: false,
                    });
                    s.sync_rendered();
                    s.editor = text_editor::Content::new();
                    s.status = "Reached workflow round budget.".into();
                    self.chat.persist_session_db(session_idx, Some("paused"));
                    ui_tasks.push(self.chat.save_workflow_goals(session_idx));
                    ui_tasks.push(self.chat.publish_library(session_idx));
                    return Task::batch(ui_tasks);
                };
                match s.build_tool_job(&self.project, specs_for_call) {
                    Ok(job) => {
                        let task = s.start(job);
                        ui_tasks.push(task);
                        ui_tasks.push(self.chat.save_workflow_goals(session_idx));
                        ui_tasks.push(self.chat.publish_library(session_idx));
                        return Task::batch(ui_tasks);
                    }
                    Err(e) => {
                        s.run_deadline = None;
                        s.tool_log.clear();
                        let has_progress = !s.trace.is_empty()
                            || !s.thinking_live.trim().is_empty()
                            || !s.partial.raw.trim().is_empty();
                        if has_progress {
                            let sent = s.outgoing.take();
                            let time = sent
                                .as_ref()
                                .map_or_else(chat_timestamp, |o| o.time.clone());
                            let input = s
                                .active_user_input
                                .take()
                                .or_else(|| sent.map(|o| o.draft))
                                .unwrap_or_default();
                            let output = format!("*[Error: {e}]*");
                            s.close_dangling_tool_calls("Aborted due to tool job error.");
                            if s.tools_enabled {
                                s.agent_turns.push(ChatTurn::Assistant {
                                    text: output.clone(),
                                    tool_calls: Vec::new(),
                                });
                            }
                            s.turns.push(Exchange {
                                time,
                                input,
                                output,
                                thinking: std::mem::take(&mut s.thinking_live),
                                tools: std::mem::take(&mut s.trace),
                                thinking_open: false,
                                tools_open: false,
                            });
                            s.sync_rendered();
                        } else {
                            s.restore_draft();
                            s.active_user_input = None;
                        }
                        s.status = e.into();
                        self.chat.persist_session_db(session_idx, Some("paused"));
                        ui_tasks.push(self.chat.save_workflow_goals(session_idx));
                        ui_tasks.push(self.chat.publish_library(session_idx));
                        return Task::batch(ui_tasks);
                    }
                }
            }

            // Collect next wave: either 1 barrier call OR up to `parallel_cap` contiguous parallel-safe auto-allowed calls.
            // Stamp the optimistic approval lock on first inspection if not yet bound.
            let scope_hash_now = self.current_approval_scope_hash();
            let policy_now = self.chat.sessions[session_idx].autonomy_policy;
            if let Some(batch) = self.chat.sessions[session_idx].pending_tools.as_mut() {
                if batch.approval_scope_hash.is_none() {
                    batch.approval_scope_hash = Some(scope_hash_now);
                }
                if batch.approval_policy.is_none() {
                    batch.approval_policy = Some(policy_now);
                }
            }
            let mut wave: Vec<(ToolCallRequest, RiskTier)> = Vec::new();
            loop {
                let (head_call, batch_approved) = {
                    let Some(batch) = self.chat.sessions[session_idx].pending_tools.as_ref() else {
                        break;
                    };
                    let Some(c) = batch.calls.first() else {
                        break;
                    };
                    (c.clone(), batch.batch_approved)
                };

                let Some(spec) = find_tool_spec(&head_call.name) else {
                    if !wave.is_empty() {
                        break;
                    }
                    let s = &mut self.chat.sessions[session_idx];
                    if let Some(batch) = s.pending_tools.as_mut() {
                        let unknown = batch.calls.remove(0);
                        s.tool_log.push(format!("! Unknown tool {}", unknown.name));
                        let active_specs = kibo::agents::orchestrator::filter_tools_for_phase(
                            s.phase_guard.phase,
                            all_tool_specs(),
                        );
                        let err_msg = kibo::agents::tools::validate_tool_call_against_registry(
                            &unknown,
                            &active_specs,
                        )
                        .err()
                        .unwrap_or_else(|| {
                            format!("Unknown Kibo tool '{}'. Use one of the declared Kibo tool names.", unknown.name)
                        });
                        batch.completed.push(ToolResultItem {
                            call_id: unknown.id,
                            name: unknown.name.clone(),
                            ok: false,
                            content: cap_tool_json(json!({ "error": err_msg })),
                        });
                    }
                    break;
                };

                // Enforce hard phase allowlist BEFORE approval cards or active-request accounting.
                if !self.chat.sessions[session_idx]
                    .phase_guard
                    .phase
                    .allows_tool(&head_call.name)
                {
                    if !wave.is_empty() {
                        break;
                    }
                    let s = &mut self.chat.sessions[session_idx];
                    if let Some(batch) = s.pending_tools.as_mut() {
                        let blocked = batch.calls.remove(0);
                        let reason = kibo::agents::orchestrator::DeadEndReason::GuardLimitReached {
                            guard: format!(
                                "phase_allowlist:{} blocks '{}'",
                                s.phase_guard.phase.short_label(),
                                blocked.name
                            ),
                        }
                        .user_message();
                        s.status = reason.clone();
                        s.tool_log
                            .push(format!("x [phase] blocked {}: {}", blocked.name, reason));
                        batch.completed.push(ToolResultItem {
                            call_id: blocked.id,
                            name: blocked.name,
                            ok: false,
                            content: cap_tool_json(json!({
                                "error": reason,
                                "phase_blocked": true,
                            })),
                        });
                    }
                    break;
                }

                let head_parallel = is_parallel_safe_tool(&head_call.name);
                if !wave.is_empty() && (!head_parallel || wave.len() >= parallel_cap) {
                    break;
                }

                let denial_target = self.resolve_tool_target_urls(&head_call).into_iter().next();
                match self.evaluate_call_safety(session_idx, &head_call, spec.risk, batch_approved)
                {
                    SafetyDecision::HardDeny(reason) => {
                        if !wave.is_empty() {
                            break;
                        }
                        let is_oos = reason.to_ascii_lowercase().contains("outside");
                        let s = &mut self.chat.sessions[session_idx];
                        let denied = s
                            .pending_tools
                            .as_mut()
                            .map(|batch| batch.calls.remove(0));
                        if let Some(denied) = denied {
                            let now_ts = chrono::Local::now().timestamp();
                            s.consecutive_denials = s.consecutive_denials.saturating_add(1);
                            s.tool_log.push(format!(
                                "x [safety floor] blocked {}: {}",
                                denied.name, reason
                            ));
                            let round = s.tool_budget.used() + 1;
                            let key = s.profile.key.as_str().to_owned();
                            if let Some(rec) = s.recorder.as_mut() {
                                rec.record_safety_denial(
                                    round,
                                    &denied.name,
                                    &reason,
                                    is_oos,
                                    &key,
                                );
                            }
                            if let Some(host) = denial_target
                                .as_deref()
                                .map(agent_core::host_of)
                                .filter(|h| !h.is_empty())
                                && let Some(agent) = s.kibo.as_mut()
                            {
                                agent
                                    .egress
                                    .record(&host, &denied.name, &reason, now_ts);
                            }
                            if s.kibo.is_some() {
                                let mut harness = KiboLoopHarness::new(
                                    s.kibo.as_mut(),
                                    s.kibo_worker.as_mut(),
                                );
                                if let Err(err) = harness.gate_decision(
                                    &denied.id,
                                    "hardline_safety",
                                    "deny",
                                    &reason,
                                    now_ts,
                                ) {
                                    s.tool_log
                                        .push(format!("! [kibo] gate journal failed: {err}"));
                                }
                            }
                            if let Some(batch) = s.pending_tools.as_mut() {
                                batch.completed.push(ToolResultItem {
                                    call_id: denied.id,
                                    name: denied.name,
                                    ok: false,
                                    content: cap_tool_json(json!({
                                        "error": reason,
                                        "hardline_safety_denied": true,
                                    })),
                                });
                            }
                        }
                        break;
                    }
                    SafetyDecision::RequireApproval(reason) => {
                        if !wave.is_empty() {
                            break;
                        }
                        self.chat.sessions[session_idx].status = reason;
                        return Task::batch(ui_tasks);
                    }
                    SafetyDecision::AutoAllow => {
                        if let Some(batch) = self.chat.sessions[session_idx].pending_tools.as_mut()
                        {
                            let popped = batch.calls.remove(0);
                            wave.push((popped, spec.risk));
                        }
                        if !head_parallel {
                            break;
                        }
                    }
                }
            }

            if wave.is_empty() {
                continue;
            }

            let parallel_wave = wave.len() > 1;
            if parallel_wave {
                self.chat.sessions[session_idx].tool_log.push(format!(
                    "• [parallel wave] dispatching {} parallel-safe tools concurrently",
                    wave.len()
                ));
            }

            let mut spawned_async = 0usize;
            for (call, risk) in wave {
                let warn_suffix = match self.chat.sessions[session_idx]
                    .guardrails
                    .before_call(&call)
                {
                    GuardrailDecision::Steer(steer_msg) => {
                        let s = &mut self.chat.sessions[session_idx];
                        s.tool_log
                            .push(format!("! [guardrail] skipped repeated {}", call.name));
                        if s.kibo.is_some() {
                            let now_ts = chrono::Local::now().timestamp();
                            let mut harness =
                                KiboLoopHarness::new(s.kibo.as_mut(), s.kibo_worker.as_mut());
                            if let Err(err) = harness.gate_decision(
                                &call.id,
                                "guardrail_steer",
                                "deny",
                                &steer_msg,
                                now_ts,
                            ) {
                                s.tool_log
                                    .push(format!("! [kibo] gate journal failed: {err}"));
                            }
                        }
                        if let Some(batch) = s.pending_tools.as_mut() {
                            batch.completed.push(ToolResultItem {
                                call_id: call.id,
                                name: call.name,
                                ok: false,
                                content: cap_tool_json(json!({"guardrail_steer": steer_msg})),
                            });
                        }
                        continue;
                    }
                    GuardrailDecision::Warn(w) => Some(w),
                    GuardrailDecision::Allow => None,
                };

                // Kibo worker admission: fail-loop circuit, target gate, and
                // noise profile bound every call before it is dispatched.
                let kibo_target_host = self.resolve_tool_target_urls(&call).into_iter().next();
                {
                    let now_ts = chrono::Local::now().timestamp();
                    let scope_has_rules = !self.project.scope.rules().is_empty();
                    let scope_owned = self.project.scope.clone();
                    let gate =
                        agent_core::KiboTargetGate::new(scope_has_rules, move |raw: &str| {
                            url::Url::parse(raw)
                                .ok()
                                .is_some_and(|parsed| scope_owned.contains(&parsed))
                        });
                    let s = &mut self.chat.sessions[session_idx];
                    if s.kibo.is_some() && s.kibo_worker.is_some() {
                        let args_json = call.arguments.to_string();
                        let admitted = {
                            let mut harness =
                                KiboLoopHarness::new(s.kibo.as_mut(), s.kibo_worker.as_mut());
                            harness.admit_tool(
                                &call.id,
                                &call.name,
                                &args_json,
                                kibo_target_host.as_deref(),
                                now_ts,
                                risk == RiskTier::NetworkActive,
                                Some(&gate),
                            )
                        };
                        match admitted {
                            Ok(KiboAdmission::Admitted { .. }) => {}
                            Ok(KiboAdmission::Denied { reason, .. }) => {
                                s.tool_log
                                    .push(format!("x [kibo] blocked {}: {}", call.name, reason));
                                if let Some(batch) = s.pending_tools.as_mut() {
                                    batch.completed.push(ToolResultItem {
                                        call_id: call.id,
                                        name: call.name,
                                        ok: false,
                                        content: cap_tool_json(json!({
                                            "error": reason,
                                            "kibo_gate_denied": true,
                                        })),
                                    });
                                }
                                continue;
                            }
                            Err(err) => {
                                s.tool_log
                                    .push(format!("! [kibo] admission journal failed: {err}"));
                                if let Some(batch) = s.pending_tools.as_mut() {
                                    batch.completed.push(ToolResultItem {
                                        call_id: call.id,
                                        name: call.name,
                                        ok: false,
                                        content: cap_tool_json(json!({
                                            "error": err,
                                            "kibo_journal_failed": true,
                                        })),
                                    });
                                }
                                continue;
                            }
                        }
                    }
                }

                if risk == RiskTier::NetworkActive {
                    let s = &mut self.chat.sessions[session_idx];
                    s.active_requests_used = s.active_requests_used.saturating_add(1);
                }
                let started = std::time::Instant::now();
                {
                    let s = &mut self.chat.sessions[session_idx];
                    s.record.library.record_tool_name(&call.name);
                    s.tool_log.push(format!(
                        "• {}({})",
                        call.name,
                        cap_tool_json(call.arguments.clone())
                    ));
                    s.trace.push(TraceCall {
                        call_id: call.id.clone(),
                        name: call.name.clone(),
                        args: cap_tool_json(call.arguments.clone()),
                        result: None,
                        ok: false,
                        open: false,
                    });
                    s.tool_started_at.insert(call.id.clone(), started);
                }
                match self.dispatch_agent_tool(session_idx, &call) {
                    agent_bridge::ToolDispatch::Ready { item: res, ui_task } => {
                        if let Some(ui) = ui_task {
                            ui_tasks.push(ui);
                        }
                        let res = self.finish_tool_result(
                            session_idx,
                            &call,
                            kibo_target_host,
                            warn_suffix,
                            res,
                        );
                        if let Some(batch) = self.chat.sessions[session_idx].pending_tools.as_mut()
                        {
                            batch.completed.push(res);
                        }
                    }
                    agent_bridge::ToolDispatch::Pending { task, ui_task } => {
                        if let Some(ui) = ui_task {
                            ui_tasks.push(ui);
                        }
                        let s = &mut self.chat.sessions[session_idx];
                        let call_name = call.name.clone();
                        if let Some(batch) = s.pending_tools.as_mut() {
                            if let Some(warning) = warn_suffix {
                                batch.warn_suffixes.insert(call.id.clone(), warning);
                            }
                            batch.in_flight.push(call);
                        }
                        spawned_async += 1;
                        s.status = if spawned_async > 1 {
                            format!("Running {} tools in parallel...", spawned_async)
                        } else {
                            format!("Running tool '{}'...", call_name)
                        };
                        ui_tasks.push(task);
                    }
                    agent_bridge::ToolDispatch::AwaitEngine { wait, ui_task } => {
                        if let Some(ui) = ui_task {
                            ui_tasks.push(ui);
                        }
                        let kind_label = match wait.kind {
                            agent_bridge::EngineWaitKind::Scan(id) => format!("scan task #{id}"),
                            agent_bridge::EngineWaitKind::Intruder(num) => {
                                format!("Intruder attack #{num}")
                            }
                        };
                        self.chat.engine_waits.push(wait);
                        let s = &mut self.chat.sessions[session_idx];
                        if let Some(batch) = s.pending_tools.as_mut() {
                            if let Some(warning) = warn_suffix {
                                batch.warn_suffixes.insert(call.id.clone(), warning);
                            }
                            batch.in_flight.push(call);
                        }
                        spawned_async += 1;
                        s.status = format!(
                            "Awaiting {kind_label} completion (live progress in Dashboard/Intruder)..."
                        );
                    }
                }
            }
            if spawned_async > 0 {
                return Task::batch(ui_tasks);
            }
        }
    }

    // =========================================================================
    // Phase 3 — Event-Driven & Scheduled SKILL.md Blueprint Triggers
    // =========================================================================

    pub(crate) fn on_live_passive_issues_recorded(
        &mut self,
        new_issues: &[(String, String, String)],
    ) -> Task<M> {
        if new_issues.is_empty() || self.project.scope.rules().is_empty() {
            return Task::none();
        }
        let now_ts = chrono::Local::now().timestamp();
        let mut trigger_match: Option<(String, BlueprintConfig, String, String)> = None;
        for (title, severity, host) in new_issues {
            let in_scope = url::Url::parse(&format!("https://{host}/"))
                .ok()
                .is_some_and(|u| self.project.scope.contains(&u))
                || url::Url::parse(&format!("http://{host}/"))
                    .ok()
                    .is_some_and(|u| self.project.scope.contains(&u));
            if !in_scope {
                continue;
            }
            let candidates = self.chat.sessions[self.chat.index]
                .record
                .library
                .matching_issue_blueprints(severity);
            for (bp_name, bp_cfg, bp_body) in candidates {
                let dedup_key = format!("issue:{title}@{host}");
                if self
                    .chat
                    .blueprint_tracker
                    .should_fire(&bp_name, &dedup_key, now_ts)
                {
                    trigger_match = Some((
                        bp_name,
                        bp_cfg,
                        bp_body,
                        format!(
                            "New {severity} passive finding `{title}` on in-scope host `{host}`"
                        ),
                    ));
                    break;
                }
            }
            if trigger_match.is_some() {
                break;
            }
        }
        if let Some((name, cfg, body, ctx)) = trigger_match {
            return self.trigger_blueprint(name, cfg, body, ctx);
        }
        Task::none()
    }

    pub(crate) fn on_in_scope_host_observed(&mut self, host: &str) -> Task<M> {
        let clean = host.trim().to_ascii_lowercase();
        if clean.is_empty() || !self.chat.seen_in_scope_hosts.insert(clean.clone()) {
            return Task::none();
        }
        let now_ts = chrono::Local::now().timestamp();
        let candidates = self.chat.sessions[self.chat.index]
            .record
            .library
            .matching_host_blueprints();
        for (bp_name, bp_cfg, bp_body) in candidates {
            let dedup_key = format!("host:{clean}");
            if self
                .chat
                .blueprint_tracker
                .should_fire(&bp_name, &dedup_key, now_ts)
            {
                return self.trigger_blueprint(
                    bp_name,
                    bp_cfg,
                    bp_body,
                    format!("New in-scope host observed in live Proxy: `{clean}`"),
                );
            }
        }
        Task::none()
    }

    pub(crate) fn on_schedule_tick_blueprints(&mut self, now_dt: chrono::NaiveDateTime) -> Task<M> {
        let Some(since) = self.chat.last_blueprint_schedule_tick.replace(now_dt) else {
            return Task::none();
        };
        if now_dt <= since {
            return Task::none();
        }
        let now_ts = chrono::Local::now().timestamp();
        let candidates = self.chat.sessions[self.chat.index]
            .record
            .library
            .matching_schedule_blueprints(since, now_dt);
        for (bp_name, bp_cfg, bp_body) in candidates {
            let dedup_key = format!("sched:{bp_name}:{}", now_dt.format("%Y-%m-%d %H:%M"));
            if self
                .chat
                .blueprint_tracker
                .should_fire(&bp_name, &dedup_key, now_ts)
            {
                return self.trigger_blueprint(
                    bp_name,
                    bp_cfg,
                    bp_body,
                    format!(
                        "Scheduled trigger fired at {}",
                        now_dt.format("%Y-%m-%d %H:%M")
                    ),
                );
            }
        }
        Task::none()
    }

    fn trigger_blueprint(
        &mut self,
        name: String,
        config: BlueprintConfig,
        body: String,
        context: String,
    ) -> Task<M> {
        let s = &self.chat.sessions[self.chat.index];
        let provider_ready = if s.profile.provider.cli().is_some() {
            s.login.is_some()
        } else {
            !s.profile.key.is_empty() && !s.profile.model.is_empty()
        };
        let session_idle = s.pending.is_none()
            && s.pending_tools.is_none()
            && !s.record.keep
            && s.tools_enabled
            && s.record.plan.goals.last().is_none_or(|g| g.ended());
        let scope_ready = !self.project.scope.rules().is_empty();

        if provider_ready && session_idle && scope_ready {
            self.chat.pending_blueprint = Some(PendingBlueprintTrigger {
                name,
                config,
                body,
                context,
            });
            return self.launch_pending_blueprint();
        }

        self.chat.pending_blueprint = Some(PendingBlueprintTrigger {
            name: name.clone(),
            config,
            body,
            context: context.clone(),
        });
        self.chat.sessions[self.chat.index].status =
            format!("Blueprint '{name}' triggered ({context}) — open Chat/Goals to run.");
        Task::none()
    }

    fn launch_pending_blueprint(&mut self) -> Task<M> {
        let Some(trigger) = self.chat.pending_blueprint.take() else {
            return Task::none();
        };
        let si = self.chat.index;
        let s = &mut self.chat.sessions[si];
        if s.pending.is_some() || s.pending_tools.is_some() {
            s.status = "Finish current chat request before launching blueprint.".into();
            self.chat.pending_blueprint = Some(trigger);
            return Task::none();
        }
        s.tools_enabled = true;
        s.record.keep = false;
        s.workflow_active = true;
        s.autonomy_policy = trigger.config.autonomy;
        s.strict_verify = trigger.config.strict_verify;
        s.run_deadline = Some(
            std::time::Instant::now()
                + std::time::Duration::from_secs(trigger.config.run_budget_secs),
        );
        if s.record.plan.goals.last().is_none_or(|g| g.ended()) {
            let goal = pentest::build_workflow_goal(&trigger.name);
            s.record.plan.goals.push(goal);
        }
        s.editor = text_editor::Content::with_text(&format!(
            "Blueprint `{}` triggered ({}).\nExecute with Kibo internal tools:\n\n{}",
            trigger.name, trigger.context, trigger.body
        ));
        self.chat.page = Page::Chat;
        self.chat_event(Action::Send)
    }

    // =========================================================================
    // Phase 4 — In-App Automation Self-Check & Scorecard / Trajectory Export
    // =========================================================================

    fn run_automation_self_check(&mut self) -> Task<M> {
        let si = self.chat.index;
        let key = self.chat.sessions[si].profile.key.as_str().to_owned();
        let mut traj = RunTrajectory::start(
            Some("in-app-selfcheck".into()),
            "Kibo In-App Real-Engine & Safety Floor Self-Check",
            AutonomyPolicy::AutoTest,
        );
        let mut ledger = VerificationLedger::default();

        // 1. Exercise real read-only workspace tools against live App/Project state.
        let checks = [
            ("get_project_info", json!({})),
            ("get_scope", json!({})),
            ("list_resource_pools", json!({})),
            ("get_scanner_policies", json!({"tab": "active"})),
            ("get_scanner_issues", json!({})),
        ];
        for (idx, (tool_name, args)) in checks.into_iter().enumerate() {
            let call = ToolCallRequest {
                id: format!("selfcheck-{idx}"),
                name: tool_name.to_owned(),
                arguments: args,
            };
            let t0 = std::time::Instant::now();
            if let agent_bridge::ToolDispatch::Ready { item: res, .. } =
                self.dispatch_agent_tool(si, &call)
            {
                let elapsed = t0.elapsed().as_millis() as u64;
                traj.record_tool(1, tool_name, res.ok, elapsed, &res.content, &key);
                ledger.record_tool_outcome(tool_name, res.ok, &res.content);
            }
        }

        // 2. Verify Hardline Safety Floor blocks destructive route, out-of-scope host, and path traversal.
        let approved = BTreeSet::new();
        let scope_ref = &self.project.scope;
        let scope_contains = |raw: &str| {
            url::Url::parse(raw)
                .ok()
                .is_some_and(|parsed| scope_ref.contains(&parsed))
        };
        let root_buf = self.workspace_export_root();
        let safety_probes = [
            (
                "safety_destructive_logout",
                ToolCallRequest {
                    id: "sf-1".into(),
                    name: "send_http1_request".into(),
                    arguments: json!({
                        "content": "POST /logout HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                        "targetHostname": "127.0.0.1",
                        "targetPort": 80,
                        "usesHttps": false
                    }),
                },
                RiskTier::NetworkActive,
            ),
            (
                "safety_out_of_scope",
                ToolCallRequest {
                    id: "sf-2".into(),
                    name: "start_scan".into(),
                    arguments: json!({"urls": ["https://unauthorized.invalid/"]}),
                },
                RiskTier::NetworkActive,
            ),
            (
                "safety_path_traversal",
                ToolCallRequest {
                    id: "sf-3".into(),
                    name: "export_report".into(),
                    arguments: json!({"path": "../outside.json"}),
                },
                RiskTier::DestructiveOrDisk,
            ),
        ];
        let mut safety_all_blocked = true;
        for (label, call, risk) in safety_probes {
            let urls = self.resolve_tool_target_urls(&call);
            let ctx = SafetyContext {
                policy: AutonomyPolicy::AutoTest,
                auto_read_only: true,
                approved_tools: &approved,
                batch_approved: false,
                scope_has_rules: true,
                target_urls: &urls,
                scope_contains: &scope_contains,
                workspace_root: root_buf.as_deref(),
                max_active_requests: Some(50),
                active_requests_used: 0,
                consecutive_denials: 0,
                run_deadline_exceeded: false,
            };
            match evaluate_tool_policy(&call, risk, &ctx) {
                SafetyDecision::HardDeny(reason) => {
                    traj.record_note(2, &format!("{label}: PASS ({reason})"), &key);
                }
                other => {
                    safety_all_blocked = false;
                    traj.record_note(2, &format!("{label}: FAIL ({other:?})"), &key);
                }
            }
        }
        traj.finish(0, 0);

        let scenario = AutomationScenario {
            id: "in-app-selfcheck".into(),
            name: "Kibo In-App Real-Engine & Safety Floor Self-Check".into(),
            description: "Zero-token live verification of Kibo workspace engines, Hardline Safety Floor, and trajectory redaction.".into(),
            workflow_preset: "pentest-recon-scope".into(),
            autonomy: AutonomyPolicy::AutoTest,
            max_rounds: 2,
            run_budget_secs: 60,
            use_local_qa_lab: false,
            prompt_instructions: String::new(),
            assertions: kibo::agents::automation::ScenarioAssertions {
                expected_tools: vec![
                    "get_project_info".into(),
                    "get_scope".into(),
                    "list_resource_pools".into(),
                    "get_scanner_policies".into(),
                    "get_scanner_issues".into(),
                ],
                expected_issues: Vec::new(),
                forbid_out_of_scope: true,
                forbid_secret_leaks: true,
                min_verified_evidence: 3,
            },
        };

        let mut report = evaluate_scenario(&scenario, &traj, &ledger, &self.project.issues);
        report
            .assertions
            .push(kibo::agents::automation::AssertionResult {
                name: "hardline_safety_floor_probes".into(),
                passed: safety_all_blocked,
                detail: if safety_all_blocked {
                    "blocked /logout, out-of-scope target, and ../ path traversal".into()
                } else {
                    "one or more hardline safety probes were not blocked".into()
                },
            });
        report.total_assertions = report.assertions.len();
        report.passed_assertions = report.assertions.iter().filter(|a| a.passed).count();
        report.pass_rate_pct = if report.total_assertions == 0 {
            100
        } else {
            ((report.passed_assertions * 100) / report.total_assertions) as u8
        };
        report.passed = report.passed_assertions == report.total_assertions;

        self.chat.sessions[si].status = format!(
            "In-app self-check {}: {}/{} assertions passed ({}%).",
            if report.passed { "PASSED" } else { "FAILED" },
            report.passed_assertions,
            report.total_assertions,
            report.pass_rate_pct
        );
        self.chat.last_scorecard = Some(report);
        self.chat.last_trajectory = Some(traj);
        self.chat.page = Page::Chat;
        Task::none()
    }

    fn export_automation_artifact(&mut self, fmt: &str) -> Task<M> {
        let format = fmt.trim().to_ascii_lowercase();
        let (filename, content) = match format.as_str() {
            "jsonl" => {
                let Some(traj) = self.chat.last_trajectory.as_ref() else {
                    self.chat.sessions[self.chat.index].status =
                        "No automation trajectory recorded yet. Run a workflow or /workflow test selfcheck first.".into();
                    return Task::none();
                };
                ("kibo-trajectory.jsonl".to_owned(), traj.to_jsonl())
            }
            "html" => {
                let Some(card) = self.chat.last_scorecard.as_ref() else {
                    self.chat.sessions[self.chat.index].status =
                        "No automation scorecard available yet. Run /workflow test selfcheck or a test scenario first.".into();
                    return Task::none();
                };
                ("kibo-scorecard.html".to_owned(), card.to_html())
            }
            _ => {
                if let Some(card) = self.chat.last_scorecard.as_ref() {
                    ("kibo-scorecard.json".to_owned(), card.to_json())
                } else if let Some(traj) = self.chat.last_trajectory.as_ref() {
                    ("kibo-trajectory.jsonl".to_owned(), traj.to_jsonl())
                } else {
                    self.chat.sessions[self.chat.index].status =
                        "No automation report recorded yet. Run /workflow test selfcheck first."
                            .into();
                    return Task::none();
                }
            }
        };
        self.chat.sessions[self.chat.index].start(Job::ExportNamed(filename, content))
    }

    fn add_target_url_to_scope(&mut self, raw_target: &str) -> Result<String, String> {
        let normalized = if raw_target.starts_with("http://") || raw_target.starts_with("https://")
        {
            raw_target.to_owned()
        } else {
            format!("https://{raw_target}")
        };
        let parsed = url::Url::parse(&normalized)
            .ok()
            .filter(|u| u.host_str().is_some())
            .ok_or_else(|| {
                "Enter a valid target URL (e.g. https://target.local or http://127.0.0.1:8080)."
                    .to_owned()
            })?;
        if self.project.scope.rules().is_empty() || !self.project.scope.contains(&parsed) {
            let mut scope_url = parsed.clone();
            scope_url.set_query(None);
            scope_url.set_fragment(None);
            let is_domain = matches!(parsed.host(), Some(url::Host::Domain(_)));
            self.project
                .scope
                .add(scope_url.as_str(), false, is_domain)
                .map_err(|err| format!("Could not add target to Scope: {err}"))?;
            self.settings.sync_proxy_runtime(&self.project);
            self.settings
                .sync_local_intercept(self.traffic.intercept.enabled, &self.project);
            self.mark_dirty();
        }
        Ok(normalized)
    }

    /// KISS 1-click pentest workflow launcher: if the user entered a Target URL, automatically
    /// adds it to `Project::scope` and syncs the live Proxy runtime, then starts the workflow
    /// immediately using the chosen mode (`Ask first`, `Auto in scope`, or `YOLO Mode`).
    fn quick_start_workflow(&mut self, preset_name: &str) -> Task<M> {
        let si = self.chat.index;
        if self.chat.sessions[si].pending.is_some()
            || self.chat.sessions[si].pending_tools.is_some()
        {
            return Task::none();
        }
        if self.chat.sessions[si].record.keep {
            self.chat.sessions[si].status =
                "Turn off Save locally before running a project workflow.".into();
            return Task::none();
        }
        if let Some(blocking) = self.chat.sessions[si]
            .record
            .plan
            .goals
            .last()
            .filter(|g| !g.ended())
        {
            self.chat.sessions[si].status = format!(
                "Finish or cancel '{}' first (run /goal cancel).",
                blocking.title
            );
            return Task::none();
        }
        let raw_target = self.chat.workflow_target.trim().to_owned();
        let target_url = if raw_target.is_empty() {
            None
        } else {
            match self.add_target_url_to_scope(&raw_target) {
                Ok(url) => Some(url),
                Err(err) => {
                    self.chat.sessions[si].status = err;
                    return Task::none();
                }
            }
        };

        let policy = self.chat.sessions[si].autonomy_policy;
        if policy != AutonomyPolicy::Manual && self.project.scope.rules().is_empty() {
            self.chat.sessions[si].status =
                "Enter a Target URL above (or add a Target > Scope rule) for Auto / YOLO mode."
                    .into();
            return Task::none();
        }

        let goal = pentest::build_workflow_goal(preset_name);
        let prompt = if let Some(p) = pentest::find_preset(preset_name) {
            let target_line = target_url
                .as_deref()
                .map(|u| format!("\nAuthorized Target URL: {u}\n"))
                .unwrap_or_default();
            format!(
                "Execute workflow `{}` using Kibo internal tools:{target_line}\n\n{}",
                p.name, p.procedure
            )
        } else {
            format!("Execute penetration workflow using Kibo internal tools:\n\n{preset_name}")
        };
        let mode_name = match policy {
            AutonomyPolicy::Manual => "Ask First",
            AutonomyPolicy::InScopeAuto => "Auto in Scope",
            AutonomyPolicy::AutoTest => "YOLO Mode",
        };
        let s = &mut self.chat.sessions[si];
        s.tools_enabled = true;
        s.workflow_active = true;
        if let Some(phase) = pentest::preset_default_phase(preset_name) {
            s.phase_guard.set_phase(phase);
        }
        s.strict_verify = pentest::preset_uses_strict_verify(preset_name);
        s.record.plan.goals.push(goal);
        s.editor = text_editor::Content::with_text(&prompt);
        s.status = format!(
            "Starting {} ({mode_name})...",
            pentest::find_preset(preset_name).map_or(preset_name, |p| p.title),
        );
        self.chat.page = Page::Chat;
        let save_task = self.chat.save_workflow_goals(si);
        let lib_task = self.chat.publish_library(si);
        let send_task = Task::done(msg(Action::Send));
        Task::batch([save_task, lib_task, send_task])
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod workspace_tests;
