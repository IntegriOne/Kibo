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
use kibo::agents::{
    automation::{builtin_scenarios, find_scenario},
    runtime::AutonomyPolicy,
};
use std::str::FromStr;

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
    ("workflow", "Run pentest agent workflow"),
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
            .chain(
                super::pentest::presets()
                    .iter()
                    .map(|p| p.name)
                    .filter(|p| !self.plain() && !self.record.library.has_skill(p)),
            )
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
            Page::WorkflowHelp => {
                heading = "Agentic Workflow Help (/workflow help)";
                view = view
                    .push(label(format!(
                        "Simple 1-click pentest workflows powered by all {} live Kibo tools, with automatic scope safety.",
                        kibo::agents::tools::all_tool_specs().len()
                    )))
                    .push(
                        row![
                            primary("Open Quick Pentest", msg(A::Page(Page::Goals))),
                            btn("Prompts", msg(A::Page(Page::Examples))),
                            btn("Run Self-Check", msg(A::RunAutomationSelfCheck)),
                        ]
                        .spacing(6),
                    )
                    .push(hline())
                    .push(bold("Slash Commands"));
                for (cmd, desc) in super::pentest::WORKFLOW_HELP_ITEMS {
                    view =
                        view.push(column![bold(*cmd).size(13), label(*desc).size(12)].spacing(2));
                }
                view = view
                    .push(hline())
                    .push(bold("Modes & Safety"))
                    .push(label(format!(
                        "Current mode: {} — {}",
                        if self.autonomy_policy == AutonomyPolicy::Manual {
                            "Ask first"
                        } else {
                            "Auto in scope"
                        },
                        self.autonomy_policy.description()
                    )))
                    .push(label(
                        "Safety guard (always on): blocks out-of-scope hosts, destructive routes (/logout, /delete-account), and out-of-workspace paths.",
                    ))
                    .push(hline())
                    .push(bold("Workflow Presets"));
                for preset in super::pentest::presets() {
                    view = view.push(
                        row![
                            btn(
                                format!("Start {}", preset.name),
                                msg(A::QuickStartWorkflow(preset.name.to_owned()))
                            ),
                            label(preset.summary).size(12),
                        ]
                        .spacing(6)
                        .align_y(Center),
                    );
                }
            }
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
                        .push(btn("Quick Pentest", msg(A::Page(Page::Goals))));
                } else {
                    heading = "Workflow";
                    // ---- KISS Quick Pentest Panel ----
                    let include_rules: Vec<&str> = project
                        .scope
                        .rules()
                        .iter()
                        .filter(|r| r.enabled && !r.exclude)
                        .map(|r| r.prefix())
                        .collect();
                    let scope_summary = match include_rules.len() {
                        0 => {
                            "No target in Scope yet — enter a URL above and click Start.".to_owned()
                        }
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
                            "YOLO Mode: full autonomous pentest inside Target Scope with automatic budgets & safety guard."
                        }
                    };
                    let mode_btn = |text: &'static str, target: AutonomyPolicy| {
                        if mode == target {
                            primary(text, msg(A::SetAutonomyPolicy(target)))
                        } else {
                            btn(text, msg(A::SetAutonomyPolicy(target)))
                        }
                    };
                    let quick_submit = msg(A::QuickStartWorkflow("pentest-full-engagement".into()));

                    let mut quick = column![
                        row![
                            title("Quick Pentest").width(Fill),
                            btn("Settings", msg(A::Page(Page::Settings))),
                            btn("Help", msg(A::Page(Page::WorkflowHelp))),
                        ]
                        .spacing(6)
                        .align_y(Center),
                        bold("1. Target URL (optional if already in Scope)").size(13),
                        field("https://target.local", &state.workflow_target, |u| msg(
                            A::WorkflowTarget(u)
                        ),)
                        .on_submit(quick_submit.clone()),
                        label(scope_summary).size(12),
                        bold("2. Execution mode").size(13),
                        row![
                            mode_btn("Ask first", AutonomyPolicy::Manual),
                            mode_btn("Auto in scope", AutonomyPolicy::InScopeAuto),
                            mode_btn("YOLO Mode", AutonomyPolicy::AutoTest),
                        ]
                        .spacing(6)
                        .align_y(Center),
                        label(mode_hint).size(12),
                        bold("3. Pick a workflow").size(13),
                        row![
                            primary("Start Full Pentest (5-Phase)", quick_submit),
                            label("Recon, Rust scan, replay verification, fuzzing & report")
                                .size(12),
                        ]
                        .spacing(8)
                        .align_y(Center),
                    ]
                    .spacing(7);

                    const QUICK_LABELS: &[(&str, &str, &str)] = &[
                        (
                            "pentest-recon-scope",
                            "Recon & Scope",
                            "Map traffic, site map, and crawl target",
                        ),
                        (
                            "pentest-scanner-audit",
                            "Crawl & Active Scan",
                            "Run Rust scanner and verify alerts in Repeater",
                        ),
                        (
                            "pentest-access-replay",
                            "Auth & IDOR",
                            "Inspect JWTs/sessions and replay access checks",
                        ),
                        (
                            "pentest-race-batch",
                            "Race Condition",
                            "Run parallel Repeater batch sync tests",
                        ),
                        (
                            "pentest-intruder-fuzz",
                            "Intruder Fuzzing",
                            "Fuzz parameters inside the isolated sandbox",
                        ),
                        (
                            "pentest-oob-triage",
                            "OOB & Report",
                            "Check Collaborator callbacks and export report",
                        ),
                    ];
                    for (preset_id, short_name, short_desc) in QUICK_LABELS {
                        quick = quick.push(
                            row![
                                btn(
                                    *short_name,
                                    msg(A::QuickStartWorkflow((*preset_id).to_owned()))
                                )
                                .width(150),
                                label(*short_desc).size(12),
                            ]
                            .spacing(8)
                            .align_y(Center),
                        );
                    }
                    view = view.push(paper(quick, BG).padding(12).width(Fill));

                    // ---- Collapsible Advanced (Blueprints, Automation Self-Check, Writing Goals) ----
                    let show_advanced = state.workflow_advanced
                        || state.pending_blueprint.is_some()
                        || state.last_scorecard.is_some();
                    view = view.push(
                        row![
                            btn(
                                if show_advanced {
                                    "Hide advanced options"
                                } else {
                                    "Advanced (Blueprints, Automation, Writing Goal)"
                                },
                                msg(A::ToggleWorkflowAdvanced),
                            ),
                            space().width(Fill),
                        ]
                        .align_y(Center),
                    );

                    if show_advanced {
                        // Safety & Skills
                        view = view.push(
                            paper(
                                column![
                                    bold("Workflow options"),
                                    checkbox(self.strict_verify)
                                        .label("Require verified tool evidence before finishing")
                                        .on_toggle(|v| msg(A::ToggleStrictVerify(v))),
                                    row![
                                        btn(
                                            "Install workflow skills",
                                            msg(A::Command(Command::Run(
                                                "/workflow install".into()
                                            )))
                                        ),
                                        btn("/workflow help", msg(A::Page(Page::WorkflowHelp))),
                                    ]
                                    .spacing(6),
                                ]
                                .spacing(6),
                                BG,
                            )
                            .padding(10)
                            .width(Fill),
                        );

                        // SKILL.md Auto-Workflow Blueprints
                        let blueprints = self.record.library.list_blueprints();
                        let mut bp_col = column![
                            row![
                                bold("SKILL.md Auto-Workflow Blueprints").width(Fill),
                                btn(
                                    "Install Built-in Blueprints",
                                    msg(A::Command(Command::Run(
                                        "/workflow blueprints install".into()
                                    )))
                                ),
                            ]
                            .spacing(6)
                            .align_y(Center),
                            label("Event-driven (live Proxy passive issues / new in-scope hosts) and TaskScheduler triggers. Opt-in per blueprint.").size(12),
                        ]
                        .spacing(6);
                        if let Some(pending) = &state.pending_blueprint {
                            bp_col = bp_col.push(
                                paper(
                                    row![
                                        label(format!(
                                            "Pending trigger: {} — {}",
                                            pending.name, pending.context
                                        ))
                                        .size(12)
                                        .width(Fill),
                                        primary("Run now", msg(A::RunPendingBlueprint)),
                                        btn("Dismiss", msg(A::DismissPendingBlueprint)),
                                    ]
                                    .spacing(6)
                                    .align_y(Center),
                                    SELECTED,
                                )
                                .padding(6)
                                .width(Fill),
                            );
                        }
                        if blueprints.is_empty() {
                            bp_col = bp_col.push(
                                label("No blueprints installed yet. Click 'Install Built-in Blueprints' or import a SKILL.md with a blueprint: frontmatter block.").size(12),
                            );
                        } else {
                            for (bp_name, bp_cfg, _) in blueprints {
                                let toggle_cmd = if bp_cfg.enabled {
                                    format!("/workflow blueprints disable {bp_name}")
                                } else {
                                    format!("/workflow blueprints enable {bp_name}")
                                };
                                bp_col = bp_col.push(
                                    row![
                                        btn(
                                            if bp_cfg.enabled { "Disable" } else { "Enable" },
                                            msg(A::Command(Command::Run(toggle_cmd)))
                                        ),
                                        label(format!(
                                            "{bp_name}  [{}]  {}  (max {} rounds)",
                                            bp_cfg.trigger.label(),
                                            if bp_cfg.enabled { "ACTIVE" } else { "paused" },
                                            bp_cfg.max_rounds
                                        ))
                                        .size(12),
                                    ]
                                    .spacing(6)
                                    .align_y(Center),
                                );
                            }
                        }
                        view = view.push(paper(bp_col, BG).padding(10).width(Fill));

                        // In-App Automation Testing & Scorecard
                        let mut auto_col = column![
                            row![
                                bold("In-App Automation Testing & Scorecard").width(Fill),
                                primary(
                                    "Run Real-Engine Self-Check",
                                    msg(A::RunAutomationSelfCheck)
                                ),
                            ]
                            .spacing(6)
                            .align_y(Center),
                            label("Runs directly inside Kibo against the active Project, Scope, Scanner, Repeater, Intruder, and Hardline Safety Floor (redacted trajectory + scorecard).").size(12),
                        ]
                        .spacing(6);
                        for sc in builtin_scenarios() {
                            auto_col = auto_col.push(
                                row![
                                    btn(
                                        format!("Run {}", sc.id),
                                        msg(A::Command(Command::Run(format!(
                                            "/workflow test run {}",
                                            sc.id
                                        ))))
                                    ),
                                    label(format!("{} — {}", sc.name, sc.description)).size(12),
                                ]
                                .spacing(6)
                                .align_y(Center),
                            );
                        }
                        if let Some(card) = &state.last_scorecard {
                            auto_col = auto_col
                                .push(hline())
                                .push(bold(format!(
                                    "Latest Scorecard: {} [{} · {}% ({}/{})]",
                                    card.scenario_name,
                                    if card.passed { "PASS" } else { "FAIL" },
                                    card.pass_rate_pct,
                                    card.passed_assertions,
                                    card.total_assertions
                                )))
                                .push(
                                    label(format!(
                                        "Policy: {}  ·  Rounds: {}  ·  Evidence proofs: {}  ·  Safety denials: {}  ·  Issues: {}",
                                        card.policy.label(),
                                        card.rounds_used,
                                        card.total_evidence_proofs,
                                        card.safety_denials,
                                        card.issues_recorded
                                    ))
                                    .size(12),
                                );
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
                        }
                        view = view.push(paper(auto_col, BG).padding(10).width(Fill));

                        // Writing Goal (Text Chat)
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

    pub(super) fn goal_strip(
        &self,
        cfg: &kibo::agents::orchestrator::ProviderOrchestratorConfig,
    ) -> Option<View<'_>> {
        self.agent_activity_card(cfg, true)
    }
}

impl State {
    pub(super) fn command_with_project(
        &mut self,
        action: Command,
        project: &kibo::Project,
    ) -> Task<M> {
        let mut follow_up: Option<Task<M>> = None;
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
                            "No active goal. Run /goal <objective> or /workflow run <preset> [url]."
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
                    &s.turns[s.record.cleared..],
                    &tools_snapshot,
                ) {
                    s.status = error.into();
                    consume = false
                } else {
                    save = true
                }
            }
            "workflow" => {
                let (verb, rest) = args
                    .split_once(char::is_whitespace)
                    .map(|(v, r)| (v.trim(), r.trim()))
                    .unwrap_or((args.trim(), ""));
                if matches!(verb, "help" | "?" | "-h" | "--help") {
                    self.page = Page::WorkflowHelp;
                    s.status = super::pentest::workflow_help_summary();
                } else if verb == "install" {
                    self.page = Page::Library;
                    match s.record.library.stage_pentest_presets() {
                        Ok(n) => {
                            s.status =
                                format!("Staged {n} penetration workflow(s) in Skills for review.");
                            save = true;
                        }
                        Err(error) => {
                            s.status = error.into();
                            consume = false;
                        }
                    }
                } else if verb == "list" {
                    let names: Vec<_> = super::pentest::presets().iter().map(|p| p.name).collect();
                    s.status = format!("Pentest workflows: {}", names.join(", "));
                } else if verb == "policy" {
                    if rest.is_empty() {
                        s.status = format!(
                            "Autonomy policy: {} ({}). Usage: /workflow policy <manual|in_scope_auto|auto_test>",
                            s.autonomy_policy.label(),
                            s.autonomy_policy.slug()
                        );
                    } else {
                        match AutonomyPolicy::from_str(rest) {
                            Ok(policy) => {
                                s.autonomy_policy = policy;
                                s.workflow_active = true;
                                s.status = format!(
                                    "Autonomy policy updated to {} — {}",
                                    policy.label(),
                                    policy.description()
                                );
                                save = true;
                            }
                            Err(err) => {
                                s.status = err.into();
                                consume = false;
                            }
                        }
                    }
                } else if matches!(verb, "blueprints" | "blueprint") {
                    self.page = Page::Goals;
                    self.workflow_advanced = true;
                    let (bp_verb, bp_arg) = rest
                        .split_once(char::is_whitespace)
                        .map(|(a, b)| (a.trim(), b.trim()))
                        .unwrap_or((rest, ""));
                    match bp_verb {
                        "" | "list" => {
                            let bps = s.record.library.list_blueprints();
                            if bps.is_empty() {
                                s.status =
                                    "No blueprints installed. Run /workflow blueprints install."
                                        .into();
                            } else {
                                let lines: Vec<String> = bps
                                    .iter()
                                    .map(|(n, c, _)| {
                                        format!(
                                            "{n}[{}, {}]",
                                            c.trigger.label(),
                                            if c.enabled { "enabled" } else { "disabled" }
                                        )
                                    })
                                    .collect();
                                s.status = format!("Blueprints: {}", lines.join(", "));
                            }
                        }
                        "install" => match s.record.library.install_builtin_blueprints() {
                            Ok(n) => {
                                s.status = format!(
                                    "Installed {n} built-in SKILL.md blueprint(s) (disabled by default; enable with /workflow blueprints enable <name>)."
                                );
                                save = true;
                            }
                            Err(err) => {
                                s.status = err.into();
                                consume = false;
                            }
                        },
                        "enable" | "disable" => {
                            let enable = bp_verb == "enable";
                            if bp_arg.is_empty() {
                                s.status = format!("Usage: /workflow blueprints {bp_verb} <name>");
                                consume = false;
                            } else {
                                match s.record.library.set_blueprint_enabled(bp_arg, enable) {
                                    Ok(_) => {
                                        s.status = format!(
                                            "Blueprint '{bp_arg}' {}.",
                                            if enable { "enabled" } else { "disabled" }
                                        );
                                        save = true;
                                    }
                                    Err(err) => {
                                        s.status = err.into();
                                        consume = false;
                                    }
                                }
                            }
                        }
                        _ => {
                            s.status = "Usage: /workflow blueprints [list|install|enable <name>|disable <name>]".into();
                            consume = false;
                        }
                    }
                } else if verb == "test" {
                    self.workflow_advanced = true;
                    let (t_verb, t_rest) = rest
                        .split_once(char::is_whitespace)
                        .map(|(a, b)| (a.trim(), b.trim()))
                        .unwrap_or((rest, ""));
                    match t_verb {
                        "" | "list" => {
                            let ids: Vec<String> =
                                builtin_scenarios().into_iter().map(|sc| sc.id).collect();
                            s.status = format!(
                                "In-app automation scenarios: {} (or /workflow test selfcheck)",
                                ids.join(", ")
                            );
                        }
                        "selfcheck" => {
                            follow_up = Some(Task::done(msg(A::RunAutomationSelfCheck)));
                        }
                        "status" => {
                            if let Some(card) = &self.last_scorecard {
                                s.status = format!(
                                    "Scorecard '{}': {} ({}% — {}/{} checks, {} rounds, {} proofs).",
                                    card.scenario_id,
                                    if card.passed { "PASS" } else { "FAIL" },
                                    card.pass_rate_pct,
                                    card.passed_assertions,
                                    card.total_assertions,
                                    card.rounds_used,
                                    card.total_evidence_proofs
                                );
                            } else {
                                s.status = "No automation scorecard yet. Run /workflow test selfcheck or /workflow test run <id>.".into();
                            }
                        }
                        "export" => {
                            let fmt = if t_rest.is_empty() { "json" } else { t_rest };
                            follow_up = Some(Task::done(msg(A::ExportAutomation(fmt.to_owned()))));
                        }
                        "run" => {
                            let mut parts = t_rest.split_whitespace();
                            let scenario_id = parts.next().unwrap_or("");
                            let target_override = parts.next();
                            let Some(scenario) = find_scenario(scenario_id) else {
                                s.status = format!(
                                    "Unknown automation scenario '{scenario_id}'. Run /workflow test list."
                                );
                                consume = false;
                                if consume {
                                    s.editor = text_editor::Content::new();
                                }
                                return Task::none();
                            };
                            if s.record.keep {
                                s.status =
                                    "Turn off Save locally before running an automation workflow."
                                        .into();
                                consume = false;
                            } else if project.scope.rules().is_empty() {
                                s.status = "Project::scope is empty. Add an authorized target scope rule (Target > Scope) before running Auto-Test.".into();
                                consume = false;
                            } else if let Some(target_url) = target_override
                                && url::Url::parse(target_url)
                                    .ok()
                                    .is_none_or(|u| !project.scope.contains(&u))
                            {
                                s.status = format!(
                                    "Hardline safety floor: target '{target_url}' is outside Project::scope."
                                );
                                consume = false;
                            } else {
                                s.tools_enabled = true;
                                s.workflow_active = true;
                                s.autonomy_policy = scenario.autonomy;
                                s.strict_verify = true;
                                s.run_deadline = Some(
                                    std::time::Instant::now()
                                        + std::time::Duration::from_secs(scenario.run_budget_secs),
                                );
                                s.max_active_requests = Some(120);
                                if s.record.plan.goals.last().is_none_or(|g| g.ended()) {
                                    s.record
                                        .plan
                                        .goals
                                        .push(super::pentest::build_workflow_goal(
                                            &scenario.workflow_preset,
                                        ));
                                }
                                let target_ctx = target_override
                                    .map(|u| format!("\nAuthorized Target URL: {u}"))
                                    .unwrap_or_default();
                                s.editor = text_editor::Content::with_text(&format!(
                                    "Automation Testing Scenario `{}` ({}){target_ctx}\n\n{}",
                                    scenario.id, scenario.name, scenario.prompt_instructions
                                ));
                                s.status = format!(
                                    "Launching in-app automation scenario '{}' ({})...",
                                    scenario.id,
                                    scenario.autonomy.label()
                                );
                                self.active_scenario = Some(scenario);
                                self.page = Page::Chat;
                                consume = false;
                                save = true;
                                follow_up = Some(Task::done(msg(A::Send)));
                            }
                        }
                        _ => {
                            self.page = Page::WorkflowHelp;
                            s.status = "Usage: /workflow test [list|run <scenario_id> [target]|selfcheck|status|export [json|html|jsonl]]".into();
                            consume = false;
                        }
                    }
                } else if verb == "run" {
                    let tokens: Vec<&str> = rest.split_whitespace().collect();
                    let auto_flag = tokens
                        .iter()
                        .any(|t| *t == "--auto" || *t == "--in-scope-auto");
                    let positional: Vec<&str> = tokens
                        .into_iter()
                        .filter(|t| !t.starts_with("--"))
                        .collect();
                    if positional.is_empty() {
                        self.page = Page::WorkflowHelp;
                        s.status =
                            "Usage: /workflow run <preset|objective> [target_url] [--auto]".into();
                        consume = false;
                    } else if s.record.keep {
                        s.status =
                            "Turn off Save locally before running a project workflow.".into();
                        consume = false;
                    } else if !unsent_goal_draft
                        && let Some(blocking) =
                            s.record.plan.goals.last().filter(|g| !g.ended())
                    {
                        self.page = Page::Chat;
                        s.status = format!(
                            "Finish or cancel '{}' first (run /goal cancel).",
                            blocking.title
                        );
                        consume = false;
                    } else {
                        let first = positional[0];
                        let target_url = positional
                            .iter()
                            .skip(1)
                            .find(|t| t.starts_with("http://") || t.starts_with("https://"))
                            .copied();
                        let scope_empty = project.scope.rules().is_empty();
                        let target_out_of_scope = target_url.is_some_and(|u| {
                            url::Url::parse(u)
                                .ok()
                                .is_none_or(|parsed| !project.scope.contains(&parsed))
                        });
                        if auto_flag && scope_empty {
                            self.page = Page::Chat;
                            s.status = "Hardline safety floor: add at least one Target > Scope rule before using /workflow run --auto.".into();
                            consume = false;
                        } else if target_out_of_scope {
                            self.page = Page::Chat;
                            let active_rules: Vec<String> = project
                                .scope
                                .rules()
                                .iter()
                                .filter(|r| r.enabled && !r.exclude)
                                .map(|r| r.to_string())
                                .collect();
                            let rules_text = if active_rules.is_empty() {
                                "(no enabled include rules)".to_owned()
                            } else {
                                active_rules.join("; ")
                            };
                            s.status = format!(
                                "Hardline safety floor: target '{}' is outside Project::scope. \
                                 Active include rules: {rules_text}. Rules match scheme, host, \
                                 port and path prefix exactly — add the exact target in \
                                 Target > Scope (tick subdomains for www/other hosts), then rerun.",
                                target_url.unwrap_or_default()
                            );
                            consume = false;
                        } else {
                            if unsent_goal_draft {
                                s.record.plan.goals.pop();
                            }
                            let full_objective = positional.join(" ");
                            let preset_proc = super::pentest::find_preset(first);
                            let goal =
                                super::pentest::build_workflow_goal(if preset_proc.is_some() {
                                    first
                                } else {
                                    &full_objective
                                });
                            s.tools_enabled = true;
                            s.workflow_active = true;
                            if let Some(phase) = super::pentest::preset_default_phase(first) {
                                s.phase_guard.set_phase(phase);
                            }
                            if auto_flag {
                                s.autonomy_policy = AutonomyPolicy::InScopeAuto;
                            }
                            s.strict_verify = super::pentest::preset_uses_strict_verify(first);
                            s.record.plan.goals.push(goal);
                            s.mark_goal_started();
                            let max_r = kibo::agents::runtime::PENTEST_WORKFLOW_ROUNDS;
                            s.workflow_store.reset_for_goal(
                                s.phase_guard.phase,
                                s.phase_guard.recon.current_stage,
                                target_url.unwrap_or(""),
                                max_r,
                            );
                            let prompt = if let Some(p) = preset_proc {
                                let target_line = target_url
                                    .map(|u| format!("\nAuthorized Target URL: {u}\n"))
                                    .unwrap_or_default();
                                format!(
                                    "Execute workflow `{}` using Kibo internal tools:{target_line}\n\n{}",
                                    p.name, p.procedure
                                )
                            } else {
                                format!(
                                    "Execute penetration workflow using Kibo internal tools:\n\n{full_objective}"
                                )
                            };
                            s.editor = text_editor::Content::with_text(&prompt);
                            s.status = format!(
                                "Running workflow ({}) — sending Turn 1...",
                                s.autonomy_policy.label()
                            );
                            self.page = Page::Chat;
                            consume = false;
                            save = true;
                            follow_up = Some(Task::done(msg(A::Send)));
                        }
                    }
                } else if matches!(verb, "" | "status" | "history") {
                    self.page = Page::Chat;
                    s.status = match s.record.plan.goals.last() {
                        Some(g) => format!(
                            "Workflow: '{}' ({:?}, {}/{} tasks). Use /goal cancel to clear.",
                            g.title,
                            g.phase,
                            g.done(),
                            g.tasks.len()
                        ),
                        None => {
                            "No active workflow. Run /workflow run <preset> [url] [--auto]."
                                .into()
                        }
                    };
                } else if matches!(
                    verb,
                    "add"
                        | "done"
                        | "undo"
                        | "decision"
                        | "pause"
                        | "resume"
                        | "cancel"
                        | "complete"
                        | "fail"
                ) {
                    self.page = Page::Chat;
                    if s.record.keep {
                        s.status =
                            "Turn off Save locally before updating a project workflow.".into();
                        consume = false;
                    } else if let Err(error) = s.record.plan.command(args) {
                        s.status = error.into();
                        consume = false;
                    } else {
                        s.tools_enabled = true;
                        s.workflow_active = true;
                        save = true;
                    }
                } else {
                    self.page = Page::Chat;
                    if s.record.keep {
                        s.status =
                            "Turn off Save locally before starting a project workflow.".into();
                        consume = false;
                    } else if !unsent_goal_draft
                        && let Some(blocking) =
                            s.record.plan.goals.last().filter(|g| !g.ended())
                    {
                        s.status = format!(
                            "Finish or cancel '{}' first (run /goal cancel).",
                            blocking.title
                        );
                        consume = false;
                    } else {
                        if unsent_goal_draft {
                            s.record.plan.goals.pop();
                        }
                        let goal = super::pentest::build_workflow_goal(args);
                        let preset_proc = super::pentest::find_preset(args);
                        s.tools_enabled = true;
                        s.workflow_active = true;
                        s.strict_verify = super::pentest::preset_uses_strict_verify(args);
                        s.record.plan.goals.push(goal);
                        s.mark_goal_started();
                        s.workflow_store.reset_for_goal(
                            s.phase_guard.phase,
                            s.phase_guard.recon.current_stage,
                            "",
                            kibo::agents::runtime::PENTEST_WORKFLOW_ROUNDS,
                        );
                        if let Some(p) = preset_proc {
                            s.editor = text_editor::Content::with_text(&format!(
                                "Execute workflow `{}` using Kibo internal tools:\n\n{}",
                                p.name, p.procedure
                            ));
                            s.status =
                                "Workflow started with internal tools. Review and Send to execute (or use /workflow run <preset> --auto)."
                                    .into();
                            consume = false;
                        } else {
                            s.status = "Workflow started in active session.".into();
                        }
                        save = true;
                    }
                }
            }
            _ => {
                if let Some(content) = s.record.library.insert(name, args) {
                    s.editor = text_editor::Content::with_text(&content);
                    s.status = "Review the draft before sending.".into();
                    self.page = Page::Chat;
                    save = true;
                } else if !s.plain()
                    && let Some(preset) = super::pentest::find_preset(name)
                {
                    let draft = if args.is_empty() {
                        preset.procedure.to_owned()
                    } else {
                        format!("{}\n\nTarget / context: {args}", preset.procedure)
                    };
                    s.editor = text_editor::Content::with_text(&draft);
                    s.status = "Penetration workflow loaded. Review and Send to execute.".into();
                    self.page = Page::Chat;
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
            if matches!(name, "workflow" | "goal") {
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
