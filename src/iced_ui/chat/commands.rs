//! Local commands are resolved before a provider job is constructed.
use super::view::{MUTED, detail_page, panel, permissions_link};
use super::*;
use crate::{View, widgets::*};
use Action as A;
use iced::{
    Center, Fill,
    keyboard::{Key, key::Named},
    widget::{checkbox, column, container, row, scrollable, space},
};
use kibo::agents::runtime::AutonomyPolicy;

const SUGGESTIONS: &str = "chat-command-suggestions";

pub(super) fn scroll_suggestions(y: f32) -> Task<M> {
    iced::widget::operation::snap_to(SUGGESTIONS, scrollable::RelativeOffset { x: 0., y })
}

const COMMANDS: &[(&str, &str)] = &[
    ("help", "List commands"),
    ("new", "New text chat"),
    ("clear", "Exclude earlier messages from context"),
    ("compact", "Summarize older messages locally"),
    ("context", "Show active context"),
    ("memory", "Manage notes"),
    ("skills", "Manage skills"),
    ("refine", "Review writing preferences & tool workflows"),
    ("goal", "Use /goal <objective> here; /goal opens Goals"),
    ("status", "Session details"),
    ("usage", "Session usage"),
    ("stop", "Stop generation"),
    ("export", "Export transcript"),
];

#[derive(Clone)]
pub(crate) enum Command {
    Move(i32),
    Select(String),
    Run(String),
    Auto(bool),
    Objective(String),
    Start,
    Dismiss,
}

pub(super) fn reserved(name: &str) -> bool {
    COMMANDS.iter().any(|(n, _)| *n == name)
}

fn command_line<'a>(name: &str, hint: &'a str, selected: bool) -> View<'a> {
    let caption = if selected {
        bold(format!("/{name}")).tone(ACCENT)
    } else {
        bold(format!("/{name}"))
    };
    let line = row![
        caption.size(13).width(104),
        label(hint).size(12.5).tone(MUTED).width(Fill),
    ]
    .align_y(Center)
    .spacing(8);
    control(
        line,
        msg(A::Command(Command::Select(name.to_owned()))),
        if selected { SELECTED } else { CLEAR },
    )
    .padding([6, 9])
    .width(Fill)
    .into()
}

impl Session {
    fn options(&self) -> Vec<String> {
        let text = self.editor.text();
        let Some(prefix) = text.trim_start().strip_prefix('/') else {
            return vec![];
        };
        if self.dismissed || prefix.trim_end_matches('\n').contains(char::is_whitespace) {
            return vec![];
        }
        let prefix = prefix.trim_end_matches('\n');
        COMMANDS
            .iter()
            .map(|(name, _)| *name)
            .chain(self.record.library.names())
            .filter(|s| s.starts_with(prefix))
            .map(str::to_owned)
            .collect()
    }
    pub(super) fn command_key(
        &self,
    ) -> impl Fn(text_editor::KeyPress) -> Option<text_editor::Binding<M>> {
        let options = self.options();
        let selected =
            (!options.is_empty()).then(|| options[self.selected % options.len()].clone());
        let complete = selected
            .as_ref()
            .is_some_and(|name| self.editor.text().trim().strip_prefix('/') == Some(name.as_str()));
        move |press: text_editor::KeyPress| {
            use text_editor::Binding;
            if !matches!(press.status, text_editor::Status::Focused { .. })
                || press.modifiers.shift()
            {
                return Binding::from_key_press(press);
            }
            let command = match (press.key.as_ref(), &selected) {
                (Key::Named(Named::Enter), Some(name))
                    if press.modifiers.is_empty() && !complete =>
                {
                    Command::Select(name.clone())
                }
                (Key::Named(Named::Enter), _)
                    if press.modifiers.is_empty() || press.modifiers.command() =>
                {
                    return Some(Binding::Custom(msg(A::Send)));
                }
                (Key::Named(Named::ArrowDown), Some(_)) => Command::Move(1),
                (Key::Named(Named::ArrowUp), Some(_)) => Command::Move(-1),
                (Key::Named(Named::Escape), Some(_)) => Command::Dismiss,
                (Key::Named(Named::Tab), Some(name)) => Command::Select(name.clone()),
                _ => return Binding::from_key_press(press),
            };
            Some(Binding::Custom(msg(A::Command(command))))
        }
    }
    pub(super) fn suggestions(&self) -> Option<View<'_>> {
        let options = self.options();
        if options.is_empty() {
            return None;
        }
        let pos = self.selected % options.len();
        let mut list = column![].spacing(1);
        for (i, name) in options.iter().enumerate() {
            let hint = COMMANDS
                .iter()
                .find(|(cmd, _)| cmd == name)
                .map_or("Insert skill for review", |(_, h)| *h);
            list = list.push(command_line(name, hint, pos == i));
        }
        let menu = scrollable(list).id(SUGGESTIONS).spacing(4);
        Some(container(panel(menu).padding(4)).max_height(168).into())
    }
    pub(super) fn details<'a>(
        &'a self,
        state: &'a State,
        project: &'a kibo::Project,
        page: Page,
    ) -> View<'a> {
        let mut view = column![].spacing(10);
        let heading;
        match page {
            Page::Goals => {
                if self.plain() {
                    heading = "Goals";
                    if self.record.plan.goals.last().is_none_or(|g| g.ended()) {
                        view = view.push(self.writing_goal_form(false));
                    } else {
                        view = view
                            .push(label(
                                "Use /goal add <task> or /goal decision <note>. Finish with /goal complete <report>.",
                            ))
                            .push(label(
                                "Context compacts automatically while this goal is running.",
                            ));
                    }
                } else if state.show_writing_goal {
                    heading = "Writing Goal";
                    view = view
                        .push(self.writing_goal_form(true))
                        .push(btn("Goals", msg(A::Page(Page::Goals))));
                } else {
                    heading = "Goals";
                    let include_rules: Vec<&str> = project
                        .scope
                        .rules()
                        .iter()
                        .filter(|r| r.enabled && !r.exclude)
                        .map(|r| r.prefix())
                        .collect();
                    let scope_summary = match include_rules.len() {
                        0 => "No target in Scope yet — add an authorized target in Target > Scope.".to_owned(),
                        1 => format!("In scope: {}", include_rules[0]),
                        n => format!("In scope: {} (+{} more)", include_rules[0], n - 1),
                    };
                    let mode = self.autonomy_policy;
                    let mode_hint = match mode {
                        AutonomyPolicy::Manual => {
                            "Read-only tools run automatically; active actions ask for confirmation."
                        }
                        AutonomyPolicy::InScopeAuto => {
                            "Tools run automatically inside Target Scope. Out-of-scope & destructive routes stay blocked."
                        }
                        AutonomyPolicy::AutoTest => {
                            "YOLO Mode: autonomous execution inside Target Scope with automatic budgets & safety guard."
                        }
                    };
                    let mode_btn = |text: &'static str, target: AutonomyPolicy| {
                        if mode == target {
                            primary(text, msg(A::SetAutonomyPolicy(target)))
                        } else {
                            btn(text, msg(A::SetAutonomyPolicy(target)))
                        }
                    };
                    let goal_panel = column![
                        row![
                            title("Agent Goals").width(Fill),
                            btn("Settings", msg(A::Page(Page::Settings))),
                        ]
                        .spacing(6)
                        .align_y(Center),
                        label(scope_summary).size(12),
                        bold("Execution mode").size(13),
                        row![
                            mode_btn("Ask first", AutonomyPolicy::Manual),
                            mode_btn("Auto in scope", AutonomyPolicy::InScopeAuto),
                            mode_btn("YOLO Mode", AutonomyPolicy::AutoTest),
                        ]
                        .spacing(6)
                        .align_y(Center),
                        label(mode_hint).size(12),
                        label("Use /goal <objective> in chat to start a goal, or let the agent plan and track sub-goals dynamically.").size(12),
                    ]
                    .spacing(7);
                    view = view.push(paper(goal_panel, BG).padding(12).width(Fill));

                    let show_advanced = state.workflow_advanced
                        || state.pending_blueprint.is_some()
                        || state.last_scorecard.is_some();
                    view = view.push(
                        row![
                            btn(
                                if show_advanced {
                                    "Hide advanced options"
                                } else {
                                    "Advanced (Options, Self-Check, Writing Goal)"
                                },
                                msg(A::ToggleWorkflowAdvanced),
                            ),
                            space().width(Fill),
                        ]
                        .align_y(Center),
                    );

                    if show_advanced {
                        view = view.push(
                            paper(
                                column![
                                    bold("Goal options"),
                                    checkbox(self.strict_verify)
                                        .label("Require verified tool evidence before finishing")
                                        .on_toggle(|v| msg(A::ToggleStrictVerify(v))),
                                    row![
                                        primary(
                                            "Run Real-Engine Self-Check",
                                            msg(A::RunAutomationSelfCheck)
                                        ),
                                    ]
                                    .spacing(6),
                                ]
                                .spacing(6),
                                BG,
                            )
                            .padding(10)
                            .width(Fill),
                        );

                        if let Some(card) = &state.last_scorecard {
                            let mut auto_col = column![
                                bold(format!(
                                    "Latest Scorecard: {} [{} · {}% ({}/{})]",
                                    card.scenario_name,
                                    if card.passed { "PASS" } else { "FAIL" },
                                    card.pass_rate_pct,
                                    card.passed_assertions,
                                    card.total_assertions
                                )),
                                label(format!(
                                    "Policy: {}  ·  Rounds: {}  ·  Evidence proofs: {}  ·  Safety denials: {}  ·  Issues: {}",
                                    card.policy.label(),
                                    card.rounds_used,
                                    card.total_evidence_proofs,
                                    card.safety_denials,
                                    card.issues_recorded
                                ))
                                .size(12),
                            ]
                            .spacing(6);
                            for check in &card.assertions {
                                auto_col = auto_col.push(
                                    label(format!(
                                        "  [{}] {} — {}",
                                        if check.passed { "PASS" } else { "FAIL" },
                                        check.name,
                                        check.detail
                                    ))
                                    .size(12),
                                );
                            }
                            auto_col = auto_col.push(
                                row![
                                    btn("Export JSON", msg(A::ExportAutomation("json".into()))),
                                    btn("Export HTML", msg(A::ExportAutomation("html".into()))),
                                    btn(
                                        "Export JSONL Trajectory",
                                        msg(A::ExportAutomation("jsonl".into()))
                                    ),
                                ]
                                .spacing(6),
                            );
                            view = view.push(paper(auto_col, BG).padding(10).width(Fill));
                        }

                        if self.record.plan.goals.last().is_none_or(|g| g.ended()) {
                            let start = msg(A::Command(Command::Start));
                            view = view.push(
                                paper(
                                    column![
                                        bold("Writing goal (separate text chat)"),
                                        field(
                                            "What would you like to accomplish?",
                                            &self.goal_draft,
                                            |v| msg(A::Command(Command::Objective(v))),
                                        )
                                        .on_submit(start.clone()),
                                        primary("Start goal in text chat", start),
                                        label("Goals use a separate text chat with automatic compaction. The current chat and its tools stay open.").size(12),
                                    ]
                                    .spacing(6),
                                    BG,
                                )
                                .padding(10)
                                .width(Fill),
                            );
                        }
                    }
                }
                if self.plain() || state.show_writing_goal {
                    view = view.push(btn(
                        if state.goal_instructions_open {
                            "Hide goal instructions"
                        } else {
                            "Goal instructions"
                        },
                        msg(A::ToggleGoalInstructions),
                    ));
                    if state.goal_instructions_open {
                        view = view.push(panel(column![
                            bold("Goal instructions"),
                            label(plan::DIRECTIVE),
                            bold("Read first"),
                            label("Use the objective, recorded decisions and text in this chat. Ask for missing sources. Files and links are not opened automatically."),
                            bold("Plan"),
                            label("Identify sources, define tasks, draft and check each one, then report the evidence."),
                        ].spacing(6)));
                    }
                }
                for (gi, goal) in self.record.plan.goals.iter().rev().enumerate() {
                    if gi == 0 {
                        let orch_cfg = state
                            .orchestrator
                            .for_provider_endpoint(self.profile.provider, &self.profile.url);
                        if let Some(card) = self.agent_activity_card(&orch_cfg, false) {
                            view = view.push(hline()).push(card);
                        } else {
                            view = view
                                .push(hline())
                                .push(bold(goal.title.as_str()))
                                .push(label(format!(
                                    "{:?}   {} / {} steps   {}s",
                                    goal.phase,
                                    goal.done(),
                                    goal.tasks.len(),
                                    goal.elapsed()
                                )))
                                .push(label(&goal.reason));
                        }
                    } else {
                        view = view
                            .push(hline())
                            .push(bold(goal.title.as_str()))
                            .push(label(format!(
                                "{:?}   {} / {} steps   {}s",
                                goal.phase,
                                goal.done(),
                                goal.tasks.len(),
                                goal.elapsed()
                            )))
                            .push(label(&goal.reason));
                    }
                    if self.plain()
                        && goal.phase == plan::Phase::Running
                        && self.pending.is_none()
                        && (goal.tasks.is_empty() || goal.done() < goal.tasks.len())
                    {
                        view = view
                            .push(label("Your provider will plan, draft, check and revise sections using this chat. Each request can incur charges. Pause or cancel at any time."))
                            .push(primary(
                                if goal.tasks.is_empty() {
                                    "Plan and draft"
                                } else {
                                    "Continue drafting"
                                },
                                msg(A::DraftDocument),
                            ));
                    }
                    if !goal.ended() {
                        if gi == 0 {
                            view = view.push(btn(
                                "Add task",
                                msg(A::Command(Command::Select("goal add".into()))),
                            ));
                        } else {
                            let action = if goal.phase == plan::Phase::Running {
                                "pause"
                            } else {
                                "resume"
                            };
                            view = view.push(
                                row![
                                    btn(
                                        action,
                                        msg(A::Command(Command::Run(format!("/goal {action}"))))
                                    ),
                                    btn(
                                        "Cancel",
                                        msg(A::Command(Command::Run("/goal cancel".into())))
                                    ),
                                    btn(
                                        "Add task",
                                        msg(A::Command(Command::Select("goal add".into())))
                                    )
                                ]
                                .spacing(6),
                            );
                        }
                    }
                    for decision in &goal.decisions {
                        view = view.push(label(format!("Decision - {decision}")));
                    }
                    for (i, (name, done)) in goal.tasks.iter().enumerate() {
                        let mut item = checkbox(*done).label(name.as_str());
                        if !goal.ended() && self.pending.is_none() {
                            item = item.on_toggle(move |on| {
                                msg(A::Command(Command::Run(format!(
                                    "/goal {} {}",
                                    if on { "done" } else { "undo" },
                                    i + 1
                                ))))
                            })
                        }
                        view = view.push(item);
                        if self.plain()
                            && let Some(brief) = goal.briefs.get(i)
                        {
                            view = view
                                .push(label(format!("Read first: {}", brief.read)))
                                .push(label(format!("Done when: {}", brief.accept)));
                            if !brief.revision.is_empty() {
                                view = view.push(label(format!("Revise: {}", brief.revision)));
                            }
                            if !brief.evidence.is_empty() {
                                view = view.push(label(format!("Evidence: {}", brief.evidence)));
                            } else if brief.draft.is_some() && brief.revision.is_empty() {
                                view = view.push(label("Draft ready for review."));
                            }
                        }
                    }
                }
            }
            Page::Usage => {
                let bytes = self.context_bytes();
                let metric = |name: &'static str, value: String| {
                    row![label(name).tone(MUTED).width(Fill), bold(value)]
                        .spacing(8)
                        .align_y(Center)
                };
                let tokens = |name: &'static str, input: u64, output: u64| {
                    row![
                        label(name).width(Fill),
                        bold(input.to_string()).width(Fill).align_x(iced::Right),
                        bold(output.to_string()).width(Fill).align_x(iced::Right),
                    ]
                    .spacing(4)
                };
                let record = &self.record;
                let context = column![
                    metric("Exchanges", self.turns.len().to_string()),
                    metric(
                        "Active bytes",
                        format!("{bytes} / {}", self.profile.context)
                    ),
                    label(format!(
                        "{} older exchanges excluded or summarized",
                        record.offset
                    ))
                    .size(12)
                    .tone(MUTED),
                ]
                .spacing(8);
                let counts = column![
                    row![
                        bold("Tokens").width(Fill),
                        label("Input").tone(MUTED).width(Fill).align_x(iced::Right),
                        label("Output").tone(MUTED).width(Fill).align_x(iced::Right),
                    ]
                    .spacing(4),
                    hline(),
                    tokens("Reported", record.reported_input, record.reported_output),
                    tokens("Estimated", record.input_tokens, record.output_tokens),
                    hline(),
                    metric(
                        "Reported cost",
                        record
                            .cost_usd
                            .map_or_else(|| "Unavailable".into(), |cost| format!("USD {cost:.6}"))
                    ),
                ]
                .spacing(8);
                heading = "Session usage";
                view = view.push(panel(context))
                    .push(panel(counts))
                    .push(label("Estimates use 4 UTF-8 bytes per token. Local reviews use no provider tokens.")
                        .size(12).tone(MUTED));
                if self.plain() {
                    let auto = self.record.plan.active().is_some();
                    let toggle = checkbox(auto || self.record.automatic).label(if auto {
                        "Auto compact at 80% while goal is running"
                    } else {
                        "Compact automatically at 80%"
                    });
                    let toggle = if auto {
                        toggle
                    } else {
                        toggle.on_toggle(|v| msg(A::Command(Command::Auto(v))))
                    };
                    view = view
                        .push(toggle)
                        .push(btn(
                            "Compact now",
                            msg(A::Command(Command::Run("/compact".into()))),
                        ))
                        .push(label(&self.record.summary));
                }
            }
            _ => {
                heading = "Chat commands";
                view = view
                    .push(
                        row![
                            permissions_link(),
                            btn("Prompts", msg(A::Page(Page::Examples))),
                        ]
                        .spacing(6),
                    )
                    .push(panel(column![
                        bold("Keyboard shortcuts"),
                        label("Type / to browse. Use the arrow keys to highlight a suggestion, Enter or Tab to select it, and Esc to close."),
                        label("Enter sends a message or runs a complete command. Shift+Enter adds a line."),
                    ].spacing(5)));
                let mut commands = column![].spacing(2);
                for (name, description) in COMMANDS {
                    commands = commands.push(command_line(name, description, false));
                }
                view = view.push(panel(commands).padding(6)).push(label(
                    "Use Text chat for local history, compaction and writing skills.",
                ));
            }
        }
        detail_page(heading, view.width(Fill))
    }

    fn writing_goal_form(&self, separate_chat: bool) -> View<'_> {
        let start = msg(A::Command(Command::Start));
        let mut form = column![
            bold("Objective"),
            field(
                "What would you like to accomplish?",
                &self.goal_draft,
                |v| { msg(A::Command(Command::Objective(v))) }
            )
            .on_submit(start.clone()),
        ]
        .spacing(8);
        if separate_chat {
            form = form.push(label("This opens a separate text chat with automatic compaction. Your current chat stays open.").size(13).tone(MUTED));
        }
        let caption = if separate_chat {
            "Start goal in text chat"
        } else {
            "Start goal"
        };
        panel(form.push(primary(caption, start))).into()
    }

}

impl State {
    pub(super) fn command_with_project(
        &mut self,
        action: Command,
        _project: &kibo::Project,
    ) -> Task<M> {
        let follow_up: Option<Task<M>> = None;
        let s = &mut self.sessions[self.index];
        let text = match action {
            Command::Objective(text) => {
                s.goal_draft = text;
                return Task::none();
            }
            Command::Start => format!("/goal start {}", s.goal_draft.trim()),
            Command::Move(d) => {
                let n = s.options().len() as i32;
                if n > 0 {
                    s.selected = (s.selected as i32 + d).rem_euclid(n) as usize;
                    let y = s.selected as f32 / (n - 1).max(1) as f32;
                    return scroll_suggestions(y);
                }
                return Task::none();
            }
            Command::Dismiss => {
                s.dismissed = true;
                return Task::none();
            }
            Command::Auto(value) => {
                s.record.automatic = value;
                return self.persist();
            }
            Command::Select(name) => {
                self.page = Page::Chat;
                s.editor = text_editor::Content::with_text(&format!("/{name} "));
                s.editor
                    .perform(text_editor::Action::Move(text_editor::Motion::DocumentEnd));
                s.selected = 0;
                s.dismissed = true;
                return Task::none();
            }
            Command::Run(text) => text,
        };
        let (name, args) = text
            .trim()
            .trim_start_matches('/')
            .split_once(char::is_whitespace)
            .unwrap_or((text.trim().trim_start_matches('/'), ""));
        let args = args.trim();
        if s.contains_key(args) || (!args.is_empty() && super::library::sensitive(args)) {
            s.status = "Remove sensitive information from local commands.".into();
            return Task::none();
        }
        if name == "stop" {
            return Task::done(msg(A::Stop));
        }
        if s.writing.is_some() && name == "goal" && matches!(args, "pause" | "cancel") {
            if args == "pause" {
                s.stop_writing(plan::Phase::Paused, "Document paused.")
            } else {
                s.stop_writing(plan::Phase::Cancelled, "Document cancelled.")
            }
            return self.persist();
        }
        if s.pending.is_some() || s.pending_tools.is_some() {
            return Task::none();
        }
        s.status.clear();
        let from_editor = s.editor.text().trim() == text.trim();
        let (goal_verb, _) = args
            .trim()
            .split_once(char::is_whitespace)
            .map(|(v, r)| (v.trim(), r.trim()))
            .unwrap_or((args.trim(), ""));
        let is_goal_control = matches!(
            goal_verb,
            "" | "status"
                | "history"
                | "add"
                | "decision"
                | "done"
                | "undo"
                | "pause"
                | "resume"
                | "cancel"
                | "block"
                | "complete"
                | "fail"
        );
        let unsent_goal_draft = s.turns.is_empty()
            && !s.workflow_active
            && s.record.plan.goals.last().is_some_and(|g| !g.ended());
        if name == "goal"
            && !s.plain()
            && !is_goal_control
            && (s.record.plan.goals.last().is_none_or(|g| g.ended()) || unsent_goal_draft)
        {
            if from_editor {
                let replaced = if unsent_goal_draft {
                    s.record.plan.goals.pop()
                } else {
                    None
                };
                if let Err(error) = s.record.plan.command(args) {
                    if let Some(prev) = replaced {
                        s.record.plan.goals.push(prev);
                    }
                    s.status = error.into();
                    return Task::none();
                }
                s.mark_goal_started();
                s.goal_draft.clear();
                s.workflow_active = false;
                s.autonomy_policy = AutonomyPolicy::Manual;
                s.kibo = None;
                s.run_deadline = None;
                s.max_active_requests = None;
                let title = s
                    .record
                    .plan
                    .active()
                    .map(|goal| goal.title.clone())
                    .unwrap_or_default();
                s.editor = text_editor::Content::with_text(&title);
                s.status = "Goal saved in this chat. Review the prompt and press Send to continue in Ask First mode.".into();
                self.page = Page::Chat;
                return Task::none();
            }
            // The writing form's "Start goal in text chat" keeps its separate
            // plain session for the sectioned document workflow.
            let mut plan = plan::Plan::default();
            if let Err(error) = plan.command(args) {
                s.status = error.into();
                return Task::none();
            }
            s.goal_draft.clear();
            let task = self.journal_event(journal::Event::NewText);
            let next = &mut self.sessions[self.index];
            next.record.plan = plan;
            next.mark_goal_started();
            next.status =
                "Goal started in text chat. Select a provider and model to continue.".into();
            self.page = Page::Goals;
            return task;
        }
        let mut consume = from_editor;
        let mut save = false;
        match name {
            "help" => self.page = Page::Help,
            "new" => {
                if from_editor {
                    s.editor = text_editor::Content::new()
                }
                return self.journal_event(journal::Event::NewText);
            }
            "export" => {
                if from_editor {
                    s.editor = text_editor::Content::new()
                }
                return Task::done(msg(A::Export));
            }
            "context" | "usage" | "status" => self.page = Page::Usage,
            "goal" => {
                // Keep Agent chat inline: only open the writing goal form when
                // invoked in a plain text chat or with bare `/goal`.
                if s.plain() || args.is_empty() {
                    self.page = Page::Goals;
                    if !s.plain() {
                        self.show_writing_goal = true;
                    }
                } else if matches!(args, "status" | "history") {
                    s.status = match s.record.plan.goals.last() {
                        Some(g) => format!(
                            "Goal: '{}' ({:?}, {}/{} tasks). Use /goal cancel to clear.",
                            g.title,
                            g.phase,
                            g.done(),
                            g.tasks.len()
                        ),
                        None => {
                            "No active goal. Run /goal <objective>."
                                .into()
                        }
                    };
                }
                let prev_goal_count = s.record.plan.goals.len();
                if let Err(error) = s.record.plan.command(args) {
                    s.status = if error == "Finish or cancel the current goal first."
                        && let Some(g) = s.record.plan.goals.last().filter(|g| !g.ended())
                    {
                        format!("Finish or cancel '{}' first (run /goal cancel).", g.title)
                    } else {
                        error.into()
                    };
                    consume = false
                } else {
                    if s.record.plan.goals.len() > prev_goal_count {
                        s.mark_goal_started();
                    } else {
                        s.freeze_goal_usage();
                    }
                    s.goal_draft.clear();
                    save = true
                }
            }
            "clear" => {
                s.record.offset = s.turns.len();
                s.record.cleared = s.turns.len();
                s.record.library.clear_review();
                s.record.summary.clear();
                if !s.plain() {
                    s.agent_turns.clear();
                    s.tool_log.clear();
                    s.active_user_input = None;
                }
                s.status = "Context cleared. History retained.".into();
                save = true;
            }
            "compact" if s.plain() => {
                if from_editor {
                    s.editor = text_editor::Content::new()
                }
                match s.compact(true) {
                    Ok(()) => {
                        s.status = "Context compacted locally. Original messages retained.".into();
                        save = true
                    }
                    Err(error) => s.status = error.into(),
                }
            }
            "compact" => {
                if from_editor {
                    s.editor = text_editor::Content::new();
                }
                let home = self.storage.home.clone();
                if s.compact_agent_context_manual(home.as_ref()) {
                    s.status =
                        "Agent tool context compacted safely (tool pairs & evidence preserved)."
                            .into();
                } else {
                    s.status = "Agent context is already minimal.".into();
                }
            }
            "memory" | "skills" | "refine" => {
                self.page = Page::Library;
                let tools_snapshot = s.record.library.session_tool_names.clone();
                if let Err(error) = s.record.library.command_with_tools(
                    name,
                    args,
                    s.turns.get(s.record.cleared..).unwrap_or(&[]),
                    &tools_snapshot,
                ) {
                    s.status = error.into();
                    consume = false
                } else {
                    save = true
                }
            }
            _ => {
                if let Some(content) = s.record.library.insert(name, args) {
                    s.editor = text_editor::Content::with_text(&content);
                    s.status = "Review the draft before sending.".into();
                    self.page = Page::Chat;
                    save = true;
                } else {
                    s.status = "Unknown command. See /help.".into()
                }
                consume = false;
            }
        }
        if consume {
            s.editor = text_editor::Content::new()
        }
        let mut tasks = Vec::new();
        if save {
            if name == "goal" {
                tasks.push(self.save_workflow_goals(self.index));
                if let Some(session) = self.sessions.get_mut(self.index)
                    && session.record.plan.goals.last().is_some_and(|g| g.ended())
                {
                    session.workflow_active = false;
                }
            }
            tasks.push(self.publish_library(self.index));
            if matches!(name, "memory" | "compact" | "clear" | "goal" | "refine") {
                self.persist_session_db(self.index, None);
                tasks.push(self.persist());
            }
        }
        if let Some(next) = follow_up {
            tasks.push(next);
        }
        if tasks.is_empty() {
            Task::none()
        } else {
            Task::batch(tasks)
        }
    }
}
