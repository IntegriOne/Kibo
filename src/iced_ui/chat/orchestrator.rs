//! Chat-layer Orchestrator lifecycle, accurate execution status derivation,
//! Agent Activity progress view, and per-provider / per-endpoint
//! `Chat / Orchestrator` settings page.

use super::super::{View, widgets::*};
use super::view::{MUTED, detail_page, panel, quiet, quiet_dyn};
use super::*;
use Action as A;
use iced::{
    Center, Color, Fill,
    widget::{checkbox, column, pick_list, row, scrollable, space},
};
use kibo::agents::orchestrator::{
    self, ExecutionStatus, ModelPricing, ModelRole, OrchestratorStore, ProviderOrchestratorConfig,
    ReasoningSupport, ResolvedAssignment, TaskComplexity, TaskRunRecord,
    TaskRunState, TaskStage, format_elapsed, format_tokens, progress_bar,
};
use std::{collections::BTreeMap, path::PathBuf};

const STATUS_AMBER: Color = Color::from_rgb8(181, 118, 20);
const STATUS_GREEN: Color = Color::from_rgb8(38, 138, 86);

/// Persistent UI preferences toggleable on the `Chat / Orchestrator` page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrefKind {
    AutoClassify,
    AutoModelSelect,
    AutoReasoning,
    AllowFallback,
}

#[derive(Clone, Copy, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct UsageTotals {
    reported: u64,
    estimated: u64,
    cost_usd: Option<f64>,
}

impl UsageTotals {
    fn since(self, start: Self) -> Self {
        Self {
            reported: self.reported.saturating_sub(start.reported),
            estimated: self.estimated.saturating_sub(start.estimated),
            cost_usd: self
                .cost_usd
                .map(|cost| (cost - start.cost_usd.unwrap_or(0.0)).max(0.0)),
        }
    }
}

/// Only the latest goal's numeric totals are needed after a chat is restored.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub(super) struct GoalMeter {
    pub(super) goal_index: usize,
    baseline: UsageTotals,
    finished: Option<UsageTotals>,
}

/// Per-session runtime orchestration metadata kept separate from UI widgets
/// (`editor`, `rendered`, `selected`, `models`, etc.).
#[derive(Clone, Debug, Default)]
pub(super) struct SessionOrchestration {
    pub active_assignment: Option<ResolvedAssignment>,
    /// Locked initial complexity per task index so revisions carrying the full
    /// previous draft never silently re-classify `Easy` -> `Complex` when
    /// `max_escalations == 0`.
    pub initial_complexity: BTreeMap<usize, TaskComplexity>,
    /// Append-only stage attempt history (`Outline`, `Draft`, `Review`, `Revision`).
    pub task_runs: Vec<TaskRunRecord>,
    pub last_transition_ts: i64,
    step_start_usage: Option<UsageTotals>,
    /// Index of an ended goal whose final Activity Card was dismissed by the user.
    pub dismissed_goal_index: Option<usize>,
    /// UI toggles inside the Activity Card.
    pub show_all_tasks: bool,
    pub show_attempts: bool,
}

impl SessionOrchestration {
    /// Records a new stage attempt without overwriting earlier attempts.
    pub fn record_run(&mut self, start: UsageTotals, mut record: TaskRunRecord) {
        let next_attempt = self
            .task_runs
            .iter()
            .filter(|r| r.task_index == record.task_index && r.stage == record.stage)
            .count() as u32
            + 1;
        record.attempt = next_attempt;
        self.step_start_usage = Some(start);
        self.task_runs.push(record);
        self.last_transition_ts = chrono::Local::now().timestamp();
    }

    /// A reply ends one attempt, even when its section still needs review.
    pub fn finalize_latest_step(&mut self, now: UsageTotals, state: TaskRunState) {
        let Some(start) = self.step_start_usage.take() else {
            return;
        };
        let Some(run) = self.task_runs.last_mut() else {
            return;
        };
        let delta = now.since(start);
        run.reported_tokens = delta.reported;
        run.estimated_tokens = delta.estimated;
        run.cost_usd = delta.cost_usd;
        run.state = state;
        self.active_assignment = None;
        self.last_transition_ts = chrono::Local::now().timestamp();
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// Latest (currently active or most recent) execution record for a task index.
    #[must_use]
    pub fn latest_run_for_task(&self, index: usize) -> Option<&TaskRunRecord> {
        self.task_runs
            .iter()
            .rev()
            .find(|r| r.task_index == Some(index))
    }

    #[must_use]
    pub fn attempt_count_for_task(&self, index: usize) -> usize {
        self.task_runs
            .iter()
            .filter(|r| r.task_index == Some(index))
            .count()
    }

    #[must_use]
    pub fn orchestrator_run(&self) -> Option<&TaskRunRecord> {
        self.task_runs
            .iter()
            .rev()
            .find(|r| r.role == ModelRole::Orchestrator && r.task_index.is_none())
    }
}

/// Snapshot of a single task row rendered in the Agent Activity card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TaskSnapshot {
    pub index: usize,
    pub title: String,
    pub state: TaskRunState,
    pub stage: Option<TaskStage>,
    pub model: Option<String>,
    pub reasoning: Option<&'static str>,
    pub attempts: usize,
}

/// Real-time progress snapshot decoupling display/monitoring from `plan::Goal`.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct ActivitySnapshot {
    pub goal_index: usize,
    pub goal_title: String,
    pub goal_phase: plan::Phase,
    pub goal_ended: bool,
    pub status: ExecutionStatus,
    pub reason: String,
    pub done: usize,
    pub total: usize,
    pub percent: u8,
    pub elapsed_secs: i64,
    pub goal_usage_known: bool,
    pub goal_reported_tokens: u64,
    pub goal_estimated_tokens: u64,
    pub session_reported_tokens: u64,
    pub session_estimated_tokens: u64,
    pub goal_cost_usd: Option<f64>,
    pub session_cost_usd: Option<f64>,
    pub orchestrator_model: Option<String>,
    pub orchestrator_reasoning: Option<&'static str>,
    pub tasks: Vec<TaskSnapshot>,
    pub total_attempts: usize,
    pub can_pause: bool,
    pub can_resume: bool,
    pub can_cancel: bool,
}

/// Workspace-level per-provider / per-endpoint orchestrator config store
/// with explicit unsaved-changes tracking, Discard support, and manual pricing draft inputs.
#[derive(Default)]
pub(super) struct ConfigState {
    pub store: OrchestratorStore,
    pub saved_store: OrchestratorStore,
    pub editing_provider: Option<Provider>,
    pub editing_custom_key: Option<String>,
    pub pricing_model_draft: String,
    pub pricing_input_draft: String,
    pub pricing_output_draft: String,
    pub error: Option<String>,
    pub notice: Option<String>,
}

impl ConfigState {
    #[must_use]
    pub fn active_provider(&self, session_provider: Provider) -> Provider {
        self.editing_provider.unwrap_or(session_provider)
    }

    /// Resolves the active endpoint identity string for `storage_key`.
    ///
    /// When editing `Provider::Custom` while another provider is active in the
    /// session, uses `editing_custom_key` if selected (never silently aliasing
    /// an unrelated Custom endpoint URL).
    #[must_use]
    pub fn active_endpoint<'a>(&'a self, session_provider: Provider, session_url: &'a str) -> &'a str {
        let target = self.active_provider(session_provider);
        if target != Provider::Custom {
            return "";
        }
        if let Some(key) = self.editing_custom_key.as_deref().filter(|k| !k.is_empty()) {
            // The unscoped entry maps to an empty URL, not a URL named "custom".
            return if key == "custom" { "" } else { key };
        }
        if session_provider == Provider::Custom {
            session_url
        } else {
            ""
        }
    }

    fn matches_session_catalog(&self, profile: &Profile) -> bool {
        let provider = self.active_provider(profile.provider);
        provider == profile.provider
            && (provider != Provider::Custom
                || orchestrator::storage_key(
                    provider,
                    self.active_endpoint(provider, &profile.url),
                ) == orchestrator::storage_key(provider, &profile.url))
    }

    #[must_use]
    pub fn has_unsaved_changes(&self) -> bool {
        self.store != self.saved_store
    }

    pub fn discard_changes(&mut self) {
        self.store = self.saved_store.clone();
        self.error = None;
        self.notice = Some("All unsaved orchestrator changes discarded.".into());
    }

    pub fn config_path(home: &home::Home) -> PathBuf {
        home.agents.join("orchestrator.json")
    }

    pub fn load_from_home(&mut self, home: &home::Home) {
        let path = Self::config_path(home);
        match OrchestratorStore::load(&path) {
            Ok(loaded) => {
                self.saved_store = loaded.clone();
                self.store = loaded;
                self.error = None;
            }
            Err(err) => {
                self.error = Some(format!("Could not load orchestrator settings: {err}"));
            }
        }
    }

    pub fn save_to_home(&mut self, home: Option<&home::Home>) -> bool {
        let Some(home) = home else {
            self.saved_store = self.store.clone();
            self.notice = Some("Saved for this session.".into());
            self.error = None;
            return true;
        };
        let path = Self::config_path(home);
        match self.store.save(&path) {
            Ok(()) => {
                self.saved_store = self.store.clone();
                self.error = None;
                self.notice = Some("Orchestrator settings saved to disk.".into());
                true
            }
            Err(err) => {
                self.error = Some(format!("Could not save orchestrator settings: {err}"));
                self.notice = None;
                false
            }
        }
    }

    #[must_use]
    pub fn for_provider_endpoint(
        &self,
        provider: Provider,
        endpoint_url: &str,
    ) -> ProviderOrchestratorConfig {
        self.store.get_for(provider, endpoint_url)
    }

    #[must_use]
    #[allow(dead_code)]
    pub fn for_provider(&self, provider: Provider) -> ProviderOrchestratorConfig {
        self.store.get(provider)
    }
}

/// Option wrapper for the model `pick_list` so `Auto` is always selectable cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ModelChoice(Option<String>);

impl std::fmt::Display for ModelChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0.as_deref().filter(|m| !m.trim().is_empty()) {
            Some(id) => f.write_str(id),
            None => f.write_str("Auto"),
        }
    }
}

impl Session {
    pub(super) fn usage_totals(&self) -> UsageTotals {
        UsageTotals {
            reported: self.actual_tokens(),
            estimated: self.estimated_tokens(),
            cost_usd: self.record.cost_usd,
        }
    }

    pub(super) fn mark_goal_started(&mut self) {
        let Some(goal_index) = self.record.plan.goals.len().checked_sub(1) else {
            return;
        };
        self.orchestration.clear();
        self.orchestration.last_transition_ts = chrono::Local::now().timestamp();
        self.record.goal_meter = Some(GoalMeter {
            goal_index,
            baseline: self.usage_totals(),
            finished: None,
        });
    }

    pub(super) fn freeze_goal_usage(&mut self) {
        let Some(goal_index) = self.record.plan.goals.len().checked_sub(1) else {
            return;
        };
        if !self.record.plan.goals[goal_index].ended() {
            return;
        }
        let now = self.usage_totals();
        if let Some(meter) = &mut self.record.goal_meter
            && meter.goal_index == goal_index
        {
            meter.finished.get_or_insert(now);
        }
    }

    /// Total actual reported tokens (input + output) for this session.
    #[must_use]
    pub(super) fn actual_tokens(&self) -> u64 {
        self.record
            .reported_input
            .saturating_add(self.record.reported_output)
    }

    /// Total locally estimated tokens (input + output) for this session.
    #[must_use]
    pub(super) fn estimated_tokens(&self) -> u64 {
        self.record
            .input_tokens
            .saturating_add(self.record.output_tokens)
    }

    /// Derives the true real-time execution status independently of persisted `plan::Phase`.
    #[must_use]
    pub(super) fn execution_status(&self) -> ExecutionStatus {
        let goal = self.record.plan.goals.last();
        // A later reply in the same session does not reactivate a finished goal.
        if !goal.is_some_and(|g| g.ended()) {
            if let Some(batch) = &self.pending_tools {
                if batch.in_flight.is_empty() {
                    return ExecutionStatus::AwaitingApproval;
                }
                return ExecutionStatus::Running;
            }
            if matches!(self.writing, Some(writing::Step::Review(_)))
                || (self.stop_gate_nudges > 0 && self.pending.is_some())
            {
                return ExecutionStatus::Verifying;
            }
            if self.pending.is_some() || self.kibo_worker.is_some() || self.writing.is_some() {
                return ExecutionStatus::Running;
            }
        }
        let Some(goal) = goal else {
            return ExecutionStatus::Idle;
        };
        match goal.phase {
            plan::Phase::Pending | plan::Phase::Running => ExecutionStatus::Ready,
            plan::Phase::Paused => ExecutionStatus::Paused,
            plan::Phase::Blocked => ExecutionStatus::Blocked,
            plan::Phase::Failed => ExecutionStatus::Failed,
            plan::Phase::Cancelled => ExecutionStatus::Cancelled,
            plan::Phase::Completed => ExecutionStatus::Completed,
        }
    }

    /// Dynamic model IDs currently discovered for this session's active provider.
    #[must_use]
    pub(super) fn available_model_ids(&self) -> Vec<String> {
        self.models.options().iter().map(|m| m.id.clone()).collect()
    }

    /// Computes a full read-only snapshot for the Agent Activity view.
    ///
    /// Ended goals (`Completed`, `Failed`, `Cancelled`) remain visible until the
    /// user explicitly dismisses the card or starts a new goal.
    #[must_use]
    pub(super) fn activity_snapshot(
        &self,
        cfg: &ProviderOrchestratorConfig,
    ) -> Option<ActivitySnapshot> {
        let goal_index = self.record.plan.goals.len().checked_sub(1)?;
        let goal = &self.record.plan.goals[goal_index];
        let goal_ended = goal.ended();
        if goal_ended && self.orchestration.dismissed_goal_index == Some(goal_index) {
            return None;
        }
        let status = self.execution_status();
        let (done, total, percent) = self.workflow_store.progress_fraction(goal, status);

        let active_step = self.writing;
        let first_pending = goal.tasks.iter().position(|(_, d)| !*d);
        let tasks: Vec<TaskSnapshot> = goal
            .tasks
            .iter()
            .enumerate()
            .map(|(i, (title, is_done))| {
                let state = if *is_done {
                    TaskRunState::Completed
                } else if matches!(active_step, Some(writing::Step::Review(ri)) if ri == i) {
                    TaskRunState::Verifying
                } else if matches!(active_step, Some(writing::Step::Section(si)) if si == i)
                    || (status == ExecutionStatus::Running && first_pending == Some(i))
                {
                    TaskRunState::Running
                } else if status == ExecutionStatus::Paused && first_pending == Some(i) {
                    TaskRunState::Paused
                } else if status == ExecutionStatus::Blocked && first_pending == Some(i) {
                    TaskRunState::Blocked
                } else {
                    TaskRunState::Pending
                };
                let run = self.orchestration.latest_run_for_task(i);
                let attempts = self.orchestration.attempt_count_for_task(i);
                TaskSnapshot {
                    index: i,
                    title: title.clone(),
                    state,
                    stage: run.map(|r| r.stage),
                    model: run.map(|r| r.model.clone()),
                    reasoning: run.map(TaskRunRecord::reasoning_badge),
                    attempts,
                }
            })
            .collect();

        let orch_run = self.orchestration.orchestrator_run();
        let (orch_model, orch_reasoning) = if let Some(run) = orch_run {
            (Some(run.model.clone()), Some(run.reasoning_badge()))
        } else if let Some(active) = &self.orchestration.active_assignment {
            (
                (!active.model.is_empty()).then(|| active.model.clone()),
                Some(active.reasoning_badge()),
            )
        } else if cfg.enabled {
            let resolved = orchestrator::resolve_role_preview(
                cfg,
                self.profile.provider,
                self.profile.format,
                &self.profile.model,
                &self.available_model_ids(),
                ModelRole::Orchestrator,
            );
            (
                (!resolved.model.is_empty()).then_some(resolved.model.clone()),
                Some(resolved.reasoning_badge()),
            )
        } else {
            (None, None)
        };

        let session = self.usage_totals();
        // Older saved chats lack a baseline. Never attribute the whole session to a goal.
        let goal_usage = self
            .record
            .goal_meter
            .filter(|m| m.goal_index == goal_index)
            .map(|meter| meter.finished.unwrap_or(session).since(meter.baseline));
        let usage = goal_usage.unwrap_or_default();
        let can_pause = goal.phase == plan::Phase::Running;
        let can_resume = matches!(goal.phase, plan::Phase::Paused | plan::Phase::Blocked);
        let can_cancel = !goal_ended;

        Some(ActivitySnapshot {
            goal_index,
            goal_title: goal.title.clone(),
            goal_phase: goal.phase,
            goal_ended,
            status,
            reason: goal.reason.clone(),
            done,
            total,
            percent,
            elapsed_secs: goal.elapsed(),
            goal_usage_known: goal_usage.is_some(),
            goal_reported_tokens: usage.reported,
            goal_estimated_tokens: usage.estimated,
            session_reported_tokens: session.reported,
            session_estimated_tokens: session.estimated,
            goal_cost_usd: usage.cost_usd,
            session_cost_usd: session.cost_usd,
            orchestrator_model: orch_model,
            orchestrator_reasoning: orch_reasoning,
            tasks,
            total_attempts: self.orchestration.task_runs.len(),
            can_pause,
            can_resume,
            can_cancel,
        })
    }

    /// Resolves the model & reasoning for a writing/orchestrator step without mutating `self.profile`.
    ///
    /// Locks `initial_complexity` per `task_index` on first sight so a revision
    /// prompt containing the previous draft never silently re-classifies
    /// `Easy` -> `Complex` when `max_escalations == 0`.
    pub(super) fn resolve_step_assignment(
        &mut self,
        cfg: &ProviderOrchestratorConfig,
        task_index: Option<usize>,
        is_outline: bool,
        is_review: bool,
        prompt_len: usize,
        prior_attempts: u8,
    ) -> ResolvedAssignment {
        let base_complexity = if is_outline {
            TaskComplexity::Complex
        } else if !cfg.auto_classify {
            cfg.default_complexity
        } else if let Some(idx) = task_index {
            if let Some(&locked) = self.orchestration.initial_complexity.get(&idx) {
                locked
            } else {
                let computed = orchestrator::classify_base_complexity(false, is_review, prompt_len);
                self.orchestration
                    .initial_complexity
                    .insert(idx, computed);
                computed
            }
        } else {
            orchestrator::classify_base_complexity(false, is_review, prompt_len)
        };

        let role = if is_outline {
            ModelRole::Orchestrator
        } else {
            base_complexity.as_role()
        };
        orchestrator::resolve_for_task(
            cfg,
            self.profile.provider,
            self.profile.format,
            &self.profile.model,
            &self.available_model_ids(),
            role,
            base_complexity,
            prior_attempts,
        )
    }

    /// Compact clickable `{icon} Goal >` bar with collapsible goal content above the composer.
    pub(super) fn goal_dropdown(
        &self,
        cfg: &ProviderOrchestratorConfig,
        open: bool,
    ) -> Option<View<'_>> {
        let snap = self.activity_snapshot(cfg)?;
        let arrow = if open { "▾" } else { "▸" };
        let short_title: String = snap.goal_title.chars().take(36).collect();
        let trigger_label = if short_title.is_empty() {
            format!(
                "◎ Goal {}  {} ({}/{})",
                arrow,
                snap.status.short_label(),
                snap.done,
                snap.total
            )
        } else {
            format!(
                "◎ Goal {}  {} · {} ({}/{})",
                arrow,
                short_title,
                snap.status.short_label(),
                snap.done,
                snap.total
            )
        };

        let header = paper(
            row![
                quiet_dyn(trigger_label, msg(A::ToggleGoalDropdown)),
                space().width(Fill),
                label(format!("{}%", snap.percent)).size(11).tone(MUTED),
            ]
            .spacing(8)
            .align_y(Center),
            BG,
        )
        .padding([3, 8])
        .width(Fill);

        let mut col = column![header].spacing(4);

        if open {
            let mut body = column![bold(snap.goal_title.clone()).size(12)].spacing(4);

            if !snap.reason.trim().is_empty() {
                body = body.push(label(snap.reason.clone()).size(11).tone(MUTED));
            }

            if !snap.tasks.is_empty() {
                let mut task_list = column![].spacing(3).width(Fill);
                for task in &snap.tasks {
                    task_list = task_list.push(
                        row![
                            label(format!("{} {}", task.state.icon(), task.title))
                                .size(12)
                                .width(Fill),
                            label(task.state.label()).size(11).tone(MUTED),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
                if snap.tasks.len() > 6 {
                    body = body.push(scrollable(task_list).height(160));
                } else {
                    body = body.push(task_list);
                }
            }

            let mut controls = row![].spacing(6).align_y(Center);
            if snap.can_pause {
                controls = controls.push(quiet(
                    "Pause",
                    msg(A::Command(commands::Command::Run("/goal pause".into()))),
                ));
            } else if snap.can_resume {
                controls = controls.push(quiet(
                    "Resume",
                    msg(A::Command(commands::Command::Run("/goal resume".into()))),
                ));
            }
            if snap.can_cancel {
                controls = controls.push(quiet(
                    "Cancel",
                    msg(A::Command(commands::Command::Run("/goal cancel".into()))),
                ));
            }
            if snap.goal_ended {
                controls = controls.push(quiet("Dismiss", msg(A::ActivityDismiss(snap.goal_index))));
            }
            controls = controls.push(quiet("Goals", msg(A::Page(Page::Goals))));
            controls = controls.push(quiet("Orchestrator", msg(A::Page(Page::Orchestrator))));
            body = body.push(controls);

            col = col.push(panel(body).padding(8).width(Fill));
        }

        Some(col.width(Fill).into())
    }

    /// Compact/expanded Agent Activity monitoring panel.
    pub(super) fn agent_activity_card(
        &self,
        cfg: &ProviderOrchestratorConfig,
        compact: bool,
    ) -> Option<View<'_>> {
        let snap = self.activity_snapshot(cfg)?;
        let status_tone = match snap.status {
            ExecutionStatus::Running | ExecutionStatus::Verifying => ACCENT,
            ExecutionStatus::AwaitingApproval | ExecutionStatus::Blocked => STATUS_AMBER,
            ExecutionStatus::Completed => STATUS_GREEN,
            ExecutionStatus::Paused | ExecutionStatus::Cancelled | ExecutionStatus::Failed => MUTED,
            ExecutionStatus::Ready | ExecutionStatus::Idle => MUTED,
        };
        let bar = progress_bar(snap.percent, if compact { 12 } else { 20 });
        let mut header = row![
            bold("Agent Activity").size(12).tone(MUTED),
            label(
                snap.goal_title
                    .chars()
                    .take(if compact { 32 } else { 52 })
                    .collect::<String>()
            )
            .size(12)
            .width(Fill),
            bold(snap.status.short_label()).size(12).tone(status_tone),
        ]
        .spacing(8)
        .align_y(Center);

        if compact {
            header = header.push(label(format!("{} / {}", snap.done, snap.total)).size(12));
        }

        let goal_tokens = |count| {
            if snap.goal_usage_known {
                format_tokens(count)
            } else {
                "Unknown".to_owned()
            }
        };
        let goal_tok_summary = if snap.goal_usage_known {
            format!(
                "Goal {} rep / {} est",
                format_tokens(snap.goal_reported_tokens),
                format_tokens(snap.goal_estimated_tokens)
            )
        } else {
            "Goal usage unavailable".to_owned()
        };
        let mut col = column![
            header,
            row![
                mono(format!("{bar}  {:>3}%", snap.percent)).size(11),
                space().width(Fill),
                label(if snap.status == ExecutionStatus::Ready {
                    "Ready — press Send".to_owned()
                } else {
                    format!("Elapsed {}", format_elapsed(snap.elapsed_secs))
                })
                .size(11)
                .tone(MUTED),
                label(goal_tok_summary).size(11).tone(MUTED),
            ]
            .spacing(10)
            .align_y(Center),
        ]
        .spacing(if compact { 4 } else { 6 });

        if self.workflow_store.tools_succeeded > 0
            || self.workflow_store.tools_failed > 0
            || self.workflow_store.matrix_total > 0
            || self.workflow_store.web_exchanges > 0
            || self.workflow_store.active_tool.is_some()
        {
            col = col.push(label(self.workflow_store.summary_line()).size(11).tone(MUTED));
        }

        if let Some(run) = self
            .orchestration
            .task_runs
            .last()
            .filter(|r| r.manual_reasoning_omitted())
        {
            col = col.push(
                label(format!(
                    "⚠ Requested {} was not sent. Effective reasoning uses the provider default.",
                    run.requested_reasoning.label()
                ))
                .size(11)
                .tone(STATUS_AMBER),
            );
        }

        if !compact {
            // Explicit Goal vs Session usage breakdown (never conflating totals).
            let fmt_cost = |c: Option<f64>| {
                c.map(|v| format!("${v:.4}"))
                    .unwrap_or_else(|| "Unknown".to_owned())
            };
            col = col.push(
                panel(
                    column![
                        row![
                            bold("Usage").size(11).width(120),
                            bold("Goal").size(11).width(95),
                            bold("Session").size(11).width(95),
                        ]
                        .spacing(8),
                        row![
                            label("Reported tokens").size(11).tone(MUTED).width(120),
                            mono(goal_tokens(snap.goal_reported_tokens))
                                .size(11)
                                .width(95),
                            mono(format_tokens(snap.session_reported_tokens))
                                .size(11)
                                .width(95),
                        ]
                        .spacing(8),
                        row![
                            label("Estimated tokens").size(11).tone(MUTED).width(120),
                            mono(goal_tokens(snap.goal_estimated_tokens))
                                .size(11)
                                .width(95),
                            mono(format_tokens(snap.session_estimated_tokens))
                                .size(11)
                                .width(95),
                        ]
                        .spacing(8),
                        row![
                            label("Estimated cost").size(11).tone(MUTED).width(120),
                            mono(fmt_cost(snap.goal_cost_usd)).size(11).width(95),
                            mono(fmt_cost(snap.session_cost_usd)).size(11).width(95),
                        ]
                        .spacing(8),
                    ]
                    .spacing(3),
                )
                .padding(6),
            );

            if let Some(model) = &snap.orchestrator_model {
                let reasoning = snap.orchestrator_reasoning.unwrap_or("Provider default");
                col = col.push(
                    row![
                        label("● Orchestrator").size(12).tone(ACCENT).width(115),
                        mono(model.clone()).size(11).width(Fill),
                        label(reasoning).size(11).tone(MUTED),
                    ]
                    .spacing(6)
                    .align_y(Center),
                );
            }
            let limit = if self.orchestration.show_all_tasks {
                snap.tasks.len()
            } else {
                12
            };
            for task in snap.tasks.iter().take(limit) {
                let stage_note = task
                    .stage
                    .map(|s| format!(" · {s}"))
                    .unwrap_or_default();
                let title_text = if task.attempts > 1 {
                    format!(
                        "{} {}{} ({} runs)",
                        task.state.icon(),
                        task.title,
                        stage_note,
                        task.attempts
                    )
                } else {
                    format!("{} {}{}", task.state.icon(), task.title, stage_note)
                };
                let mut r = row![label(title_text).size(12).width(Fill)]
                    .spacing(6)
                    .align_y(Center);
                if let Some(model) = &task.model {
                    r = r.push(mono(model.clone()).size(11).tone(MUTED));
                }
                if let Some(reasoning) = task.reasoning {
                    r = r.push(label(reasoning).size(11).tone(MUTED));
                }
                r = r.push(label(task.state.label()).size(11).tone(MUTED).width(68));
                col = col.push(r);
            }
            if snap.tasks.len() > 12 {
                col = col.push(quiet(
                    if self.orchestration.show_all_tasks {
                        "Show fewer tasks"
                    } else {
                        "View all tasks"
                    },
                    msg(A::ActivityToggleAllTasks),
                ));
            }
            if self.orchestration.show_attempts && !self.orchestration.task_runs.is_empty() {
                let mut hist = column![bold("Attempt History").size(12)].spacing(3);
                for run in &self.orchestration.task_runs {
                    let cost_txt = run
                        .cost_usd
                        .map(|c| format!(" · ${c:.4}"))
                        .unwrap_or_default();
                    let reasoning = format!(
                        "{} · Requested {} · Effective {}",
                        run.model,
                        run.requested_reasoning.label(),
                        run.reasoning_badge(),
                    );
                    hist = hist
                        .push(
                            label(format!(
                                "{} #{} · {} · {} · {} rep / {} est{cost_txt}",
                                run.stage,
                                run.attempt,
                                run.label,
                                run.state.label(),
                                format_tokens(run.reported_tokens),
                                format_tokens(run.estimated_tokens),
                            ))
                            .size(11),
                        )
                        .push(
                            label(reasoning)
                                .size(11)
                                .tone(if run.manual_reasoning_omitted() {
                                    STATUS_AMBER
                                } else {
                                    MUTED
                                }),
                        );
                }
                col = col.push(panel(hist).padding(6));
            }
        } else if let Some(active) = snap
            .tasks
            .iter()
            .find(|t| matches!(t.state, TaskRunState::Running | TaskRunState::Verifying))
        {
            let mut active_row = row![
                label(format!("{} {}", active.state.icon(), active.title))
                    .size(11)
                    .width(Fill),
            ]
            .spacing(6)
            .align_y(Center);
            if let Some(model) = &active.model {
                active_row = active_row.push(mono(model.clone()).size(11).tone(MUTED));
            }
            if let Some(reasoning) = active.reasoning {
                active_row = active_row.push(label(reasoning).size(11).tone(MUTED));
            }
            col = col.push(active_row);
        }

        let mut controls = row![].spacing(6).align_y(Center);
        if snap.can_pause {
            controls = controls.push(quiet(
                "Pause",
                msg(A::Command(commands::Command::Run("/goal pause".into()))),
            ));
        } else if snap.can_resume {
            controls = controls.push(quiet(
                "Resume",
                msg(A::Command(commands::Command::Run("/goal resume".into()))),
            ));
        }
        if snap.can_cancel {
            controls = controls.push(quiet(
                "Cancel",
                msg(A::Command(commands::Command::Run("/goal cancel".into()))),
            ));
        }
        if snap.total_attempts > 0 && !compact {
            controls = controls.push(quiet(
                if self.orchestration.show_attempts {
                    "Hide Attempts"
                } else {
                    "View Attempts"
                },
                msg(A::ActivityToggleAttempts),
            ));
        }
        if snap.goal_ended {
            controls = controls.push(quiet("Dismiss", msg(A::ActivityDismiss(snap.goal_index))));
        }
        controls = controls.push(quiet("Orchestrator", msg(A::Page(Page::Orchestrator))));
        col = col.push(controls);

        Some(panel(col).padding(if compact { 8 } else { 10 }).into())
    }

    /// Dedicated `Chat / Orchestrator` configuration page.
    pub(super) fn orchestrator_view<'a>(&'a self, state: &'a State) -> View<'a> {
        let selected_provider = state.orchestrator.active_provider(self.profile.provider);
        let endpoint = state
            .orchestrator
            .active_endpoint(self.profile.provider, &self.profile.url);
        let endpoint_key = orchestrator::storage_key(selected_provider, endpoint);
        let cfg = state
            .orchestrator
            .for_provider_endpoint(selected_provider, endpoint);
        let catalog_matches = state.orchestrator.matches_session_catalog(&self.profile);
        let dynamic_models = if catalog_matches {
            self.available_model_ids()
        } else {
            Vec::new()
        };
        let target_format = if catalog_matches {
            self.profile.format
        } else {
            selected_provider.profile().format
        };

        let provider_picker = pick_list(Provider::ALL, Some(selected_provider), |p| {
            msg(A::OrchestratorProvider(p))
        })
        .text_size(12)
        .width(220);

        let phase_row = {
            let cur_phase = self.phase_guard.phase;
            let count = kibo::agents::orchestrator::filter_tools_for_phase(
                cur_phase,
                kibo::agents::tools::all_tool_specs(),
            )
            .len();
            let mut pills = row![label("Phase").size(13).width(120)].spacing(6).align_y(Center);
            for phase in kibo::agents::orchestrator::OrchestratorPhase::ALL {
                let active = phase == cur_phase;
                pills = pills.push(control(
                    label(phase.short_label()).size(12),
                    msg(A::SetPhase(phase)),
                    if active { SELECTED } else { CLEAR },
                ));
            }
            pills.push(space().width(Fill)).push(
                label(format!("{count} tools")).size(12).tone(MUTED),
            )
        };

        let mut col = column![
            row![
                label("Provider").size(13).width(120),
                provider_picker,
                space().width(Fill),
                checkbox(cfg.enabled)
                    .label("Orchestration enabled")
                    .on_toggle(|on| msg(A::OrchestratorToggle(on))),
            ]
            .spacing(8)
            .align_y(Center),
            phase_row,
        ]
        .spacing(10)
        .width(Fill);

        if selected_provider == Provider::Custom {
            let mut saved_keys = state.orchestrator.store.custom_keys();
            if self.profile.provider == Provider::Custom {
                let live_key = orchestrator::storage_key(Provider::Custom, &self.profile.url);
                if !saved_keys.contains(&live_key) {
                    saved_keys.insert(0, live_key);
                }
            }
            if !saved_keys.contains(&endpoint_key) {
                saved_keys.insert(0, endpoint_key.clone());
            }
            col = col.push(
                row![
                    label("Endpoint profile").size(12).width(120).tone(MUTED),
                    pick_list(saved_keys, Some(endpoint_key.clone()), |k| {
                        msg(A::OrchestratorCustomKey(k))
                    })
                    .text_size(11)
                    .width(220),
                    label(if endpoint_key == "custom" {
                        "unscoped default (set URL in Provider to isolate)"
                    } else {
                        "isolated by normalized URL hash"
                    })
                    .size(11)
                    .tone(MUTED),
                ]
                .spacing(8)
                .align_y(Center),
            );
        }

        col = col.push(
            label(if !catalog_matches && selected_provider == Provider::Custom {
                "No live catalog for this endpoint. Connect it in Provider to load its models.".to_owned()
            } else if !catalog_matches {
                format!(
                    "No live catalog loaded for inactive provider {selected_provider}. Saved manual selections are preserved."
                )
            } else if dynamic_models.is_empty() {
                "Load models on the Provider page to pick specific models, or leave rows on Auto to follow your active session model.".to_owned()
            } else {
                format!(
                    "{} dynamic model(s) loaded for {selected_provider}. Manual selections are never silently overridden.",
                    dynamic_models.len()
                )
            })
            .size(12)
            .tone(MUTED),
        );

        // Next-task execution preview when auto_classify is disabled.
        if !cfg.auto_classify {
            let next_target = orchestrator::resolve_for_task(
                &cfg,
                selected_provider,
                target_format,
                if catalog_matches {
                    &self.profile.model
                } else {
                    ""
                },
                &dynamic_models,
                cfg.default_complexity.as_role(),
                cfg.default_complexity,
                0,
            );
            col = col.push(
                label(format!(
                    "Next task target (auto-classify off): {} → {}",
                    cfg.default_complexity,
                    if next_target.model.is_empty() {
                        "session model"
                    } else {
                        next_target.model.as_str()
                    }
                ))
                .size(12)
                .tone(STATUS_AMBER),
            );
        }

        // Model Assignment card (each role previews ITS OWN assignment independently).
        let mut assignment_col = column![bold("Model Assignment").size(14)].spacing(10);
        for role in ModelRole::ALL {
            let role_cfg = cfg.assignment(role);
            let mut options = Vec::with_capacity(dynamic_models.len() + 2);
            options.push(ModelChoice(None));
            for id in &dynamic_models {
                options.push(ModelChoice(Some(id.clone())));
            }
            if let Some(saved_manual) = role_cfg
                .model
                .as_deref()
                .filter(|m| !m.trim().is_empty() && !dynamic_models.iter().any(|d| d == m))
            {
                options.push(ModelChoice(Some(saved_manual.to_owned())));
            }
            let selected_model =
                ModelChoice(role_cfg.model.clone().filter(|m| !m.trim().is_empty()));

            let resolved = orchestrator::resolve_role_preview(
                &cfg,
                selected_provider,
                target_format,
                if catalog_matches {
                    &self.profile.model
                } else {
                    ""
                },
                &dynamic_models,
                role,
            );
            let cap = &resolved.reasoning_capability;

            let model_picker = pick_list(options, Some(selected_model), move |choice: ModelChoice| {
                msg(A::OrchestratorModel(role, choice.0))
            })
            .text_size(12)
            .width(220);

            let reasoning_picker: View<'_> = match cap.support {
                ReasoningSupport::Unsupported => {
                    label("Provider default").size(12).tone(MUTED).width(120).into()
                }
                ReasoningSupport::Supported | ReasoningSupport::Unknown => pick_list(
                    cap.dropdown_options(),
                    Some(role_cfg.reasoning),
                    move |effort| msg(A::OrchestratorReasoning(role, effort)),
                )
                .text_size(12)
                .width(120)
                .into(),
            };

            let mode_badge = label(role_cfg.mode_label()).size(11).tone(
                if role_cfg.mode_label() == "Manual" {
                    ACCENT
                } else {
                    MUTED
                },
            );

            let mut row_details = column![
                row![
                    column![
                        bold(role.title()).size(13),
                        label(role.description()).size(11).tone(MUTED),
                    ]
                    .spacing(2)
                    .width(Fill),
                    mode_badge,
                ]
                .align_y(Center),
                row![model_picker, reasoning_picker].spacing(8).align_y(Center),
            ]
            .spacing(4);

            if !resolved.model.is_empty() {
                row_details = row_details.push(
                    row![
                        label(format!("Role preview: {}", resolved.model))
                            .size(11)
                            .tone(MUTED)
                            .width(Fill),
                        label(format!("Rate: {}", resolved.cost_badge()))
                            .size(11)
                            .tone(MUTED),
                    ]
                    .spacing(6),
                );
                if role == ModelRole::Easy
                    && cfg.enabled
                    && cfg.auto_model_select
                    && resolved.model_is_auto
                    && resolved.pricing.is_some()
                    && !dynamic_models.is_empty()
                {
                    row_details =
                        row_details.push(label(resolved.reason.clone()).size(11).tone(MUTED));
                }
            }
            if resolved.manual_reasoning_omitted() {
                row_details = row_details.push(
                    label(format!(
                        "⚠ Requested {} is unavailable for this model. Effective reasoning uses the provider default.",
                        resolved.reasoning.label()
                    ))
                    .size(11)
                    .tone(STATUS_AMBER),
                );
            }
            if resolved.model_available == Some(false) {
                row_details = row_details.push(
                    label("⚠ Model unavailable in current provider catalog — requests will fail until changed or catalog refreshes.")
                        .size(11)
                        .tone(STATUS_AMBER),
                );
            } else if !resolved.manual_reasoning_omitted() {
                row_details = row_details.push(
                    label(format!(
                        "Reasoning {} · Requested {} · Effective {}",
                        cap.support.label(),
                        resolved.reasoning.label(),
                        resolved.reasoning_badge()
                    ))
                    .size(11)
                    .tone(MUTED),
                );
            }

            assignment_col = assignment_col.push(row_details);
            if role != ModelRole::Complex {
                assignment_col = assignment_col.push(hline());
            }
        }
        col = col.push(panel(assignment_col));

        // Manual Model Pricing card (USD per 1M tokens — $0.00 marks a model as Free).
        let pricing_card = column![
            bold("Manual Model Rates (USD / 1M tokens)").size(14),
            label("Set 0 / 0 to mark a model as Free. Unlisted models remain Unknown rate.")
                .size(11)
                .tone(MUTED),
            row![
                field("Model ID", &state.orchestrator.pricing_model_draft, |v| {
                    msg(A::OrchestratorPricingModel(v))
                })
                .width(Fill),
                field("In $", &state.orchestrator.pricing_input_draft, |v| {
                    msg(A::OrchestratorPricingInput(v))
                })
                .width(72),
                field("Out $", &state.orchestrator.pricing_output_draft, |v| {
                    msg(A::OrchestratorPricingOutput(v))
                })
                .width(72),
                btn("Set rate", msg(A::OrchestratorPricingSet)),
            ]
            .spacing(6)
            .align_y(Center),
        ]
        .spacing(6);
        let mut pricing_card = pricing_card;
        for (model_id, price) in &cfg.model_pricing {
            let rm_id = model_id.clone();
            pricing_card = pricing_card.push(
                row![
                    mono(model_id.clone()).size(11).width(Fill),
                    label(price.format_rate()).size(11).tone(MUTED),
                    quiet("Remove", msg(A::OrchestratorPricingRemove(rm_id))),
                ]
                .spacing(6)
                .align_y(Center),
            );
        }
        col = col.push(panel(pricing_card));

        // Preferences card
        let mut prefs = column![
            bold("Preferences").size(14),
            checkbox(cfg.auto_classify)
                .label("Automatically classify task complexity")
                .on_toggle(|v| msg(A::OrchestratorPref(PrefKind::AutoClassify, v))),
        ]
        .spacing(8);

        if !cfg.auto_classify {
            prefs = prefs.push(
                row![
                    label("Default task category").size(12).width(150),
                    pick_list(
                        TaskComplexity::ALL.to_vec(),
                        Some(cfg.default_complexity),
                        |c| msg(A::OrchestratorDefaultComplexity(c)),
                    )
                    .text_size(12)
                    .width(120),
                ]
                .spacing(8)
                .align_y(Center),
            );
        }

        prefs = prefs
            .push(
                checkbox(cfg.auto_model_select)
                    .label("Allow automatic model selection")
                    .on_toggle(|v| msg(A::OrchestratorPref(PrefKind::AutoModelSelect, v))),
            )
            .push(
                checkbox(cfg.auto_reasoning)
                    .label("Allow automatic reasoning adjustment")
                    .on_toggle(|v| msg(A::OrchestratorPref(PrefKind::AutoReasoning, v))),
            );
        if cfg.auto_reasoning {
            prefs = prefs.push(
                label("Note: Auto reasoning may send an explicit effort value to confirmed reasoning models; disable to omit it.")
                    .size(11)
                    .tone(MUTED),
            );
        }
        prefs = prefs
            .push(
                checkbox(cfg.allow_fallback)
                    .label("Allow model fallback")
                    .on_toggle(|v| msg(A::OrchestratorPref(PrefKind::AllowFallback, v))),
            )
            .push(
                row![
                    label("Max escalations").size(12).width(130),
                    quiet(
                        "-",
                        msg(A::OrchestratorMaxEscalations(
                            cfg.max_escalations.saturating_sub(1)
                        ))
                    ),
                    bold(cfg.max_escalations.to_string()).size(12),
                    quiet(
                        "+",
                        msg(A::OrchestratorMaxEscalations(
                            cfg.max_escalations.saturating_add(1).min(3)
                        ))
                    ),
                    label(if cfg.max_escalations == 0 {
                        "(locked — initial complexity preserved on revision)"
                    } else {
                        "max tier jumps on retry"
                    })
                    .size(11)
                    .tone(MUTED),
                ]
                .spacing(8)
                .align_y(Center),
            );
        col = col.push(panel(prefs));

        if let Some(err) = &state.orchestrator.error {
            col = col.push(label(err.as_str()).size(12).tone(STATUS_AMBER));
        } else if state.orchestrator.has_unsaved_changes() {
            col = col.push(
                label("Changes not saved — active for new tasks immediately; Save writes them to disk.")
                    .size(12)
                    .tone(STATUS_AMBER),
            );
        } else if let Some(notice) = &state.orchestrator.notice {
            col = col.push(label(notice.as_str()).size(12).tone(STATUS_GREEN));
        }

        let mut footer = row![btn("Reset to Auto", msg(A::OrchestratorReset))]
            .spacing(8)
            .align_y(Center);
        footer = footer.push(space().width(Fill));
        if state.orchestrator.has_unsaved_changes() {
            footer = footer.push(btn("Discard all unsaved", msg(A::OrchestratorDiscard)));
        }
        footer = footer.push(primary("Save Settings", msg(A::OrchestratorSave)));
        col = col.push(footer);

        detail_page("Orchestrator", col)
    }
}

/// Parse non-negative finite USD tariff text into [`ModelPricing`].
pub(super) fn parse_manual_pricing(in_raw: &str, out_raw: &str) -> Result<ModelPricing, &'static str> {
    let parse_num = |s: &str| -> Result<f64, &'static str> {
        let v = s
            .trim()
            .parse::<f64>()
            .map_err(|_| "Enter valid non-negative numeric rates (e.g. 0.15).")?;
        if !v.is_finite() || v < 0.0 {
            return Err("Rates must be finite and non-negative.");
        }
        Ok(v)
    };
    let input = parse_num(in_raw)?;
    let output = parse_num(out_raw)?;
    Ok(ModelPricing::manual(
        input,
        output,
        chrono::Local::now().timestamp(),
    ))
}
