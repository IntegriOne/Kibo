use super::*;
use crate::tests::{TestLayout, finish};
use kibo::agents::runtime::PENTEST_WORKFLOW_ROUNDS;
use journal::Event as J;

mod chat_history;

fn open() -> App {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(&mut app, msg(Action::Journal(J::NewText)));
    app
}
fn active(app: &mut App) -> &mut Session {
    &mut app.chat.sessions[app.chat.index]
}
fn enter(app: &mut App, text: &str) {
    active(app).editor = text_editor::Content::with_text(text);
    finish(app, msg(Action::Send));
}
#[test]
fn picker_only_accepts_returned_options_and_resets_on_key_or_endpoint_change() {
    let mut app = open();
    let model = Model {
        id: "from-response".into(),
        context_tokens: Some(4096),
        max_output_tokens: None,
    };
    finish(&mut app, msg(Action::PickModel(model.clone())));
    assert!(active(&mut app).profile.model.is_empty());
    active(&mut app).update(Progress::Models(Ok(vec![model.clone()])));
    finish(&mut app, msg(Action::PickModel(model.clone())));
    assert_eq!(active(&mut app).profile.model, model.id);
    finish(
        &mut app,
        msg(Action::Set(
            Field::Key,
            Zeroizing::new("credential".to_owned()),
        )),
    );
    assert!(active(&mut app).models.options().is_empty());
    assert!(active(&mut app).profile.model.is_empty());
    active(&mut app).update(Progress::Models(Ok(vec![model])));
    finish(&mut app, msg(Action::Choose(Provider::Custom)));
    assert!(active(&mut app).models.options().is_empty());
    assert!(active(&mut app).profile.key.is_empty());
}

#[test]
fn orchestrator_uses_only_the_selected_custom_endpoint_catalog() {
    use kibo::agents::orchestrator::{ModelRole, ReasoningEffort, storage_key};
    let mut app = open();
    app.height = 1700. * app.zoom;
    finish(&mut app, msg(Action::Choose(Provider::Custom)));
    let s = active(&mut app);
    s.profile.url = "https://example.org/first/".into();
    s.profile.model = "reason-first".into();
    s.update(Progress::Models(Ok(vec![Model {
        id: "reason-first".into(),
        context_tokens: None,
        max_output_tokens: None,
    }])));
    finish(&mut app, msg(Action::Page(Page::Orchestrator)));
    finish(
        &mut app,
        msg(Action::OrchestratorReasoning(
            ModelRole::Easy,
            ReasoningEffort::Max,
        )),
    );
    let first = TestLayout::window(&app, app.main_window);
    assert!(first.has_text("Role preview: reason-first"));
    assert!(first.has_text("Requested Max is unavailable"));

    let second = storage_key(Provider::Custom, "https://example.org/second");
    finish(&mut app, msg(Action::OrchestratorCustomKey(second)));
    finish(
        &mut app,
        msg(Action::OrchestratorModel(
            ModelRole::Easy,
            Some("second-only".into()),
        )),
    );
    let other = TestLayout::window(&app, app.main_window);
    assert!(other.has_text("No live catalog for this endpoint"));
    assert!(other.has_text("Role preview: second-only"));
    assert!(!other.has_text("Role preview: reason-first"));
    assert!(!other.has_text("Requested Max is unavailable"));
    assert!(!other.has_text("Model unavailable in current provider catalog"));

    let same = storage_key(Provider::Custom, "https://example.org/first?version=2");
    finish(&mut app, msg(Action::OrchestratorCustomKey(same)));
    let first_again = TestLayout::window(&app, app.main_window);
    assert!(first_again.has_text("Role preview: reason-first"));
    assert!(!first_again.has_text("second-only"));
}

#[test]
fn terminal_goal_usage_stops_while_session_usage_continues() {
    use kibo::agents::orchestrator::{ExecutionStatus, ProviderOrchestratorConfig};
    let mut app = open();
    let cfg = ProviderOrchestratorConfig::default();
    for (command, status) in [
        ("/goal cancel", ExecutionStatus::Cancelled),
        ("/goal fail No material", ExecutionStatus::Failed),
        ("/goal complete Checked", ExecutionStatus::Completed),
    ] {
        enter(&mut app, "/goal Prepare a note");
        let s = active(&mut app);
        s.record.reported_input += 10;
        s.record.output_tokens += 4;
        *s.record.cost_usd.get_or_insert(0.0) += 0.25;
        enter(&mut app, command);
        let s = active(&mut app);
        s.record.reported_output += 20;
        s.record.input_tokens += 15;
        *s.record.cost_usd.as_mut().unwrap() += 0.5;
        let snap = s.activity_snapshot(&cfg).unwrap();
        assert_eq!(snap.status, status);
        assert_eq!(snap.goal_reported_tokens, 10);
        assert_eq!(snap.goal_estimated_tokens, 4);
        assert_eq!(snap.goal_cost_usd, Some(0.25));
        assert_eq!(snap.session_reported_tokens, s.actual_tokens());
        assert_eq!(snap.session_estimated_tokens, s.estimated_tokens());
        assert_eq!(snap.session_cost_usd, s.record.cost_usd);
    }
}

#[test]
fn slash_goal_with_an_objective_stays_in_the_agent_chat_without_sending() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    app.chat.sessions[0].autonomy_policy = AutonomyPolicy::AutoTest;
    app.chat.sessions[0].workflow_active = true;
    // sessions[0] is the default agent session (tools enabled, not plain).
    enter(&mut app, "/goal Write a guide");
    assert!(
        matches!(app.chat.page, Page::Chat),
        "/goal <objective> must not open the goal view"
    );
    let s = active(&mut app);
    assert!(
        s.record.plan.active().is_some(),
        "the goal registers in the agent chat"
    );
    assert!(!s.plain(), "the goal remains in the same agent session");
    assert!(
        s.pending.is_none() && s.turns.is_empty(),
        "creating a goal must not send a provider request"
    );
    assert_eq!(s.editor.text().trim(), "Write a guide");
    assert_eq!(s.autonomy_policy, AutonomyPolicy::Manual);
    assert!(!s.workflow_active);
    s.kibo_start(PENTEST_WORKFLOW_ROUNDS);
    assert!(s.kibo.is_none());
    assert!(!build_agent_system_prompt(s, None).contains("Active Workflow Checklist"));
    assert!(s.status.contains("Review the prompt"));
    assert_eq!(app.chat.index, 0, "no session fork");
}

#[test]
fn commands_stay_local_and_approval_only_inserts_a_draft() {
    let mut app = open();
    enter(&mut app, "/goal Write a guide");
    enter(&mut app, "/goal add Check the title");
    // The plain workspace keeps its Goals page with the drafting controls.
    assert!(TestLayout::window(&app, app.main_window).has_text("Goals"));
    assert_eq!(active(&mut app).record.plan.goals[0].tasks.len(), 1);
    enter(&mut app, "/refine use a table");
    let s = active(&mut app);
    assert_eq!(s.record.library.names().count(), 0);
    assert!(s.turns.is_empty() && s.pending.is_none());
    assert!(TestLayout::window(&app, app.main_window).has_text("Approve"));
    finish(&mut app, msg(Action::Library(library::Action::Approve(0))));
    enter(&mut app, "/comparison-table Outline");
    let s = active(&mut app);
    assert!(s.editor.text().contains("Outline"));
    assert!(s.turns.is_empty() && s.pending.is_none());
    enter(&mut app, "/clear");
    assert_eq!(active(&mut app).record.plan.goals[0].tasks.len(), 1);
    assert!(app.chat.sessions[0].record.plan.goals.is_empty());
}
#[test]
fn edit_forks_a_text_session_without_replacing_original_messages() {
    let mut app = open();
    let s = active(&mut app);
    s.editor = text_editor::Content::with_text("first draft");
    s.update(Progress::Reply(Ok(Reply::Text(
        "## Heading\n\n\x60\x60\x60rust\nlet x = 1;\n\x60\x60\x60".to_owned(),
    ))));
    assert!(TestLayout::window(&app, app.main_window).has_text("Copy code"));
    finish(&mut app, msg(Action::Journal(J::Revise(0))));
    assert!(active(&mut app).editor.text().contains("first draft"));
    assert_eq!(app.chat.sessions[1].turns.len(), 1);
    assert!(active(&mut app).turns.is_empty());
}
#[test]
fn slash_suggestions_and_unknown_commands_do_not_leak_to_the_provider() {
    let mut app = open();
    active(&mut app).editor = text_editor::Content::with_text("/comp");
    assert!(TestLayout::window(&app, app.main_window).has_text("/compact"));
    enter(&mut app, "/made-up");
    assert!(active(&mut app).status.contains("Unknown command"));
    assert!(active(&mut app).pending.is_none());
}

#[test]
fn slash_goal_has_no_expiry_and_usage_is_separate() {
    let mut app = open();
    enter(&mut app, "/goal");
    assert!(TestLayout::window(&app, app.main_window).has_text("Start goal"));
    finish(
        &mut app,
        msg(Action::Command(commands::Command::Objective(
            "Write documentation".into(),
        ))),
    );
    finish(&mut app, msg(Action::Command(commands::Command::Start)));
    let s = active(&mut app);
    s.update(Progress::Usage(Usage {
        input: Some(200),
        cached_input: None,
        output: Some(100),
        cost_usd: Some(0.01),
    }));
    s.update(Progress::Reply(Ok(Reply::Text("Done".into()))));
    assert_eq!(s.record.reported_input, 200);
    assert_eq!(s.record.reported_output, 100);
    assert_eq!(s.record.input_tokens, 0);
    assert_eq!(s.record.cost_usd, Some(0.01));
    s.record.plan.goals[0].since -= 365 * 86400;
    finish(&mut app, msg(Action::NoticeTick));
    assert_eq!(
        active(&mut app).record.plan.goals[0].phase,
        plan::Phase::Running
    );
    assert_eq!(app.chat.sessions[0].record.reported_input, 0);
}

#[test]
fn local_review_runs_at_the_configured_boundary_and_only_proposes() {
    let mut app = open();
    finish(
        &mut app,
        msg(Action::Library(library::Action::Review(true))),
    );
    for round in 1..=10 {
        let s = active(&mut app);
        s.editor = text_editor::Content::with_text("Please use a table");
        let id = Arc::new(());
        let (_, handle) = Task::<M>::none().abortable();
        s.pending = Some((id.clone(), handle));
        finish(
            &mut app,
            msg(Action::Update(
                id,
                Progress::Reply(Ok(Reply::Text("Noted".into()))),
            )),
        );
        if round == 9 {
            enter(&mut app, "/skills");
            assert!(!TestLayout::window(&app, app.main_window).has_text("Approve"));
        }
    }
    enter(&mut app, "/skills");
    assert!(TestLayout::window(&app, app.main_window).has_text("Approve"));
    assert!(active(&mut app).record.library.names().next().is_none());
}

#[test]
fn selecting_goal_suggestion_leaves_room_for_an_objective() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    active(&mut app).editor = text_editor::Content::with_text("/go");
    finish(
        &mut app,
        msg(Action::Command(commands::Command::Select("goal".into()))),
    );
    assert!(matches!(app.chat.page, Page::Chat));
    assert_eq!(active(&mut app).editor.text(), "/goal ");
    assert!(active(&mut app).pending.is_none());
}

#[test]
fn goal_start_syntax_keeps_only_the_objective_in_the_review_draft() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    enter(&mut app, "/goal start Write a guide");
    assert_eq!(
        active(&mut app).record.plan.active().unwrap().title,
        "Write a guide"
    );
    assert_eq!(active(&mut app).editor.text().trim(), "Write a guide");
    assert!(active(&mut app).pending.is_none());
}

#[test]
fn starting_a_new_goal_auto_cancels_the_running_one() {
    let mut app = open();
    let s = active(&mut app);
    s.workflow_active = true;
    s.record
        .plan
        .goals
        .push(plan::Goal::new_running(
            "First mission".into(),
            vec![],
            vec![],
            vec![],
            "",
        ));
    enter(&mut app, "/goal start Second mission");

    let plan = &active(&mut app).record.plan;
    assert_eq!(plan.goals.len(), 2);
    assert_eq!(plan.goals[0].title, "First mission");
    assert_eq!(plan.goals[0].phase, plan::Phase::Cancelled);
    assert!(
        plan.goals[0].reason.contains("auto-renew"),
        "{}",
        plan.goals[0].reason
    );
    assert_eq!(plan.active().unwrap().title, "Second mission");
    assert_eq!(plan.active().unwrap().phase, plan::Phase::Running);
}

#[test]
fn goal_view_button_is_next_to_attach_and_keeps_the_composer_draft() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("Attach"));
    assert!(layout.has_text("Prompts"));
    assert!(!layout.has_text("🎯 Goals"));
    active(&mut app).editor = text_editor::Content::with_text("Unsent draft");
    finish(&mut app, msg(Action::Page(Page::Examples)));
    assert!(matches!(app.chat.page, Page::Examples));
    assert_eq!(active(&mut app).editor.text(), "Unsent draft");
}

#[test]
fn starting_a_goal_from_the_default_chat_keeps_the_original_session_intact() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    enter(&mut app, "/goal");
    assert!(TestLayout::window(&app, app.main_window).has_text("Start goal in text chat"));
    finish(
        &mut app,
        msg(Action::Command(commands::Command::Objective(
            "Write documentation".into(),
        ))),
    );
    finish(&mut app, msg(Action::Command(commands::Command::Start)));
    assert!(active(&mut app).plain());
    assert_eq!(app.chat.index, 1);
    assert!(app.chat.sessions[0].tools_enabled);
    assert!(app.chat.sessions[0].record.plan.active().is_none());
    assert_eq!(
        app.chat.sessions[1].record.plan.active().unwrap().title,
        "Write documentation"
    );
}

#[test]
fn document_goal_runs_in_order_across_compaction_without_loading_tools() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::time::Duration;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut app = open();
    let s = active(&mut app);
    s.profile = Provider::Custom.profile();
    s.profile.url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    s.profile.context = "2400".into();
    s.profile.stream = false;
    let server = std::thread::spawn(move || {
        for n in 0..10 {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            let mut len = 0;
            for header in reader.by_ref().lines() {
                let header = header.unwrap();
                if header.is_empty() {
                    break;
                }
                if let Some(value) = header.to_lowercase().strip_prefix("content-length: ") {
                    len = value.parse::<usize>().unwrap()
                }
            }
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let doc = if n == 0 {
                assert!(request.starts_with("GET /v1/models "));
                json!({"data":[{"id":"local-document-writer"}]})
            } else {
                assert!(request.starts_with("POST /v1/chat/completions "));
                let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert!(doc.get("tools").is_none());
                assert_eq!(doc["model"], "local-document-writer");
                let list = doc["messages"].as_array().unwrap();
                assert!(
                    list[0]["content"]
                        .as_str()
                        .unwrap()
                        .contains("Write the garden handbook")
                );
                assert!(
                    list[0]["content"]
                        .as_str()
                        .unwrap()
                        .contains("Plan subgoals")
                );
                let latest = list.last().unwrap()["content"].as_str().unwrap();
                let result = if n == 1 {
                    assert!(latest.contains("sections"));
                    json!({"sections":[
                        {"title":"Spring","read":"Goal and soil notes","accept":"Describe sowing"},
                        {"title":"Summer","read":"Watering notes","accept":"Explain watering"},
                        {"title":"Autumn","read":"Harvest notes","accept":"Describe harvest"}
                    ]})
                    .to_string()
                } else if n == 3 {
                    assert!(latest.contains("Paragraph 2."));
                    json!({"verdict":"revise","change":"Include planting depth"}).to_string()
                } else if n % 2 == 1 {
                    assert!(latest.contains(&format!("Paragraph {}.", n - 1)));
                    json!({"verdict":"accept","quote":format!("Paragraph {}.",n-1)}).to_string()
                } else {
                    let section = if n == 2 { 1 } else { n / 2 - 1 };
                    assert!(latest.contains(&format!("section {} of 3", section)));
                    if n == 4 {
                        assert!(latest.contains("Include planting depth"))
                    }
                    format!("Paragraph {n}. {}", "Care for the garden. ".repeat(36))
                };
                json!({"choices":[{"message":{"role":"assistant","content":result}}],"usage":{"prompt_tokens":20,"completion_tokens":24}})
            };
            let body = doc.to_string();
            write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",body.len(),body).unwrap();
        }
    });
    finish(&mut app, msg(Action::RefreshModels));
    let model = active(&mut app).models.options()[0].clone();
    finish(&mut app, msg(Action::PickModel(model)));
    finish(
        &mut app,
        msg(Action::Library(library::Action::Review(true))),
    );
    enter(&mut app, "/goal Write the garden handbook");
    assert!(TestLayout::window(&app, app.main_window).has_text("Plan and draft"));
    finish(&mut app, msg(Action::DraftDocument));
    let session = active(&mut app);
    let goal = &session.record.plan.goals[0];
    assert_eq!(goal.phase, plan::Phase::Completed, "{}", session.status);
    assert_eq!(goal.done(), 3);
    assert_eq!(session.turns.len(), 9);
    // Includes the first draft, the review requesting revision and the rewrite.
    let runs = &session.orchestration.task_runs;
    assert_eq!(runs.len(), 9);
    assert!(
        runs.iter()
            .all(|run| { run.state == kibo::agents::orchestrator::TaskRunState::Completed })
    );
    let cfg = kibo::agents::orchestrator::ProviderOrchestratorConfig::default();
    let completed = session.activity_snapshot(&cfg).unwrap();
    assert_eq!(completed.goal_reported_tokens, 9 * (20 + 24));
    assert_eq!(session.record.reported_input, 180);
    assert_eq!(goal.briefs[0].evidence, "Paragraph 4.");
    assert_eq!(goal.briefs[0].previous_reviews.len(), 1);
    assert!(session.record.offset > 0);
    assert!(session.writing.is_none() && session.pending.is_none());
    session.record.reported_output += 80;
    let later = session.activity_snapshot(&cfg).unwrap();
    assert_eq!(later.goal_reported_tokens, completed.goal_reported_tokens);
    assert_eq!(
        later.session_reported_tokens,
        completed.session_reported_tokens + 80
    );
    server.join().unwrap();
    assert!(session.record.library.names().next().is_none());
    assert!(TestLayout::window(&app, app.main_window).has_text("Goal instructions"));
    assert!(TestLayout::window(&app, app.main_window).has_text("Read first: Goal and soil notes"));
    enter(&mut app, "/skills");
    assert!(TestLayout::window(&app, app.main_window).has_text("/document-3"));
    finish(&mut app, msg(Action::Library(library::Action::Approve(0))));
    enter(&mut app, "/document-3");
    let draft = active(&mut app).editor.text();
    assert!(draft.contains("3 headed section") && draft.contains("after revision"));
    for private in ["garden", "Spring", "Paragraph 4", "depth"] {
        assert!(!draft.contains(private));
    }
}

#[test]
fn pause_invalidates_an_unfinished_document_and_the_next_session_stays_idle() {
    let mut app = open();
    enter(&mut app, "/goal Write a short story");
    let s = active(&mut app);
    s.profile = Provider::Custom.profile();
    s.profile.url = "http://127.0.0.1:1234/chat".into();
    s.profile.model = "fixture".into();
    let pending = app.update(msg(Action::DraftDocument));
    let id = active(&mut app).pending.as_ref().unwrap().0.clone();
    finish(
        &mut app,
        msg(Action::Command(commands::Command::Run(
            "/goal pause".into(),
        ))),
    );
    finish(&mut app, msg(Action::Journal(J::NewText)));
    finish(
        &mut app,
        msg(Action::Update(
            id,
            Progress::Reply(Ok(Reply::Text("late".into()))),
        )),
    );
    drop(pending);
    assert_eq!(
        app.chat.sessions[1].record.plan.goals[0].phase,
        plan::Phase::Paused
    );
    assert!(app.chat.sessions[1].turns.is_empty());
    assert!(active(&mut app).pending.is_none());
}

#[test]
fn clear_ignores_late_learning_and_excludes_previous_requests_from_refine() {
    let mut app = open();
    finish(
        &mut app,
        msg(Action::Library(library::Action::Review(true))),
    );
    let index = app.chat.index;
    for n in 0..10 {
        let s = active(&mut app);
        s.turns.push(Exchange {
            time: String::new(),
            input: "Please use a table".into(),
            output: "Noted".into(),
            ..Default::default()
        });
        s.sync_rendered();
        if n < 9 {
            drop(app.chat.review_if_due(index));
        }
    }
    let task = app.chat.review_if_due(index);
    let id = active(&mut app)
        .record
        .library
        .review_token
        .clone()
        .unwrap();
    enter(&mut app, "/clear");
    finish(
        &mut app,
        msg(Action::Library(library::Action::Reviewed(
            id,
            vec![("old".into(), "Old preference".into())],
        ))),
    );
    enter(&mut app, "/refine");
    assert!(!TestLayout::window(&app, app.main_window).has_text("Approve"));
    drop(task);
}

fn reopen(home: &home::Home) -> App {
    let mut app = open();
    finish(&mut app, msg(Action::Journal(J::TestHome(home.clone()))));
    assert!(
        app.chat.storage.home.is_some(),
        "{:?}",
        app.chat.journal.error
    );
    app
}
fn library_event(app: &mut App, e: library::Action) {
    finish(app, msg(Action::Library(e)));
    assert!(
        app.chat.storage.error.is_none(),
        "{:?}",
        app.chat.storage.error
    );
}

#[test]
fn skills_are_independent_of_saved_chats_and_global_scope_is_explicit() {
    use library::Action as L;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".kibo");
    let a = home::Home::new(root.clone(), Some(std::path::Path::new("a.osp")));
    let b = home::Home::new(root.clone(), Some(std::path::Path::new("b.osp")));
    let mut app = reopen(&a);
    for folder in [
        "agents/skills",
        "agents/pending",
        "agents/providers",
        "agents/sessions",
        "agents/goals",
        "agents/memory",
        "projects",
        "logs",
        "cache",
    ] {
        assert!(root.join(folder).is_dir());
    }
    std::fs::write(root.join("config.toml"), "custom = true").unwrap();
    enter(&mut app, "/refine use a table");
    assert!(a.pending().is_file() && !a.sessions.exists());
    assert_eq!(a.pending(), b.pending());
    drop(app);
    let mut app = reopen(&a);
    enter(&mut app, "/skills");
    let ui = TestLayout::window(&app, app.main_window);
    assert!(ui.has_text("Approve globally") && !ui.has_text("Approve for project"));
    library_event(&mut app, L::Approve(0));
    assert!(a.agents.join("skills/comparison-table/SKILL.md").is_file());
    assert!(!a.pending().exists());
    enter(
        &mut app,
        "/skills add comparison-table Prefer project columns.",
    );
    assert!(TestLayout::window(&app, app.main_window).has_text("Update global skill"));
    library_event(&mut app, L::Approve(0));
    enter(&mut app, "/skills add private-note Project note.");
    library_event(&mut app, L::Approve(0));
    finish(&mut app, msg(Action::Journal(J::NewText)));
    enter(&mut app, "/comparison-table");
    assert!(active(&mut app).editor.text().contains("project columns"));
    finish(&mut app, msg(Action::Journal(J::Keep(true))));
    assert!(a.sessions.is_file());
    let saved = std::fs::read_to_string(&a.sessions).unwrap();
    assert!(!saved.contains("Project note.") && !saved.contains("project columns"));
    finish(&mut app, msg(Action::Delete));
    assert!(!a.sessions.exists());
    let mut other = reopen(&b);
    let names = active(&mut other)
        .record
        .library
        .names()
        .collect::<Vec<_>>();
    assert_eq!(names, ["comparison-table", "private-note"]);
    enter(&mut other, "/comparison-table");
    assert!(active(&mut other).editor.text().contains("project columns"));
    let mut app = reopen(&a);
    assert_eq!(active(&mut app).record.library.names().count(), 2);
    enter(&mut app, "/private-note");
    assert!(active(&mut app).editor.text().contains("Project note."));
    assert_eq!(
        std::fs::read_to_string(root.join("config.toml")).unwrap(),
        "custom = true"
    );
}

#[test]
fn rollback_rejection_and_delete_survive_reopening_without_history() {
    use library::Action as L;
    let tmp = tempfile::tempdir().unwrap();
    let h = home::Home::new(tmp.path().join(".kibo"), Some(std::path::Path::new("p")));
    let mut app = reopen(&h);
    for text in ["First draft.", "Revised draft."] {
        enter(&mut app, &format!("/skills add sample {text}"));
        library_event(&mut app, L::Approve(0));
    }
    let dir = h.agents.join("skills/sample");
    assert_eq!(std::fs::read_dir(dir.join("versions")).unwrap().count(), 1);
    let mut app = reopen(&h);
    library_event(&mut app, L::Rollback(0));
    enter(&mut app, "/refine use a table");
    library_event(&mut app, L::Reject(0));
    assert!(!h.pending().exists());
    let mut app = reopen(&h);
    enter(&mut app, "/sample");
    assert!(active(&mut app).editor.text().contains("First draft."));
    library_event(&mut app, L::Delete(0));
    assert!(!dir.join("SKILL.md").exists());
    assert_eq!(active(&mut reopen(&h)).record.library.names().count(), 0);
}

#[test]
fn legacy_project_sessions_import_once_and_notes_move_without_overwriting_the_source() {
    let tmp = tempfile::tempdir().unwrap();
    let h = home::Home::new(tmp.path().join(".kibo"), Some(std::path::Path::new("p")));
    std::fs::create_dir_all(h.legacy.parent().unwrap()).unwrap();
    let mut rows = Vec::new();
    for text in ["One.", "Two."] {
        let mut record = serde_json::to_value(journal::Record::default()).unwrap();
        record["keep"] = json!(true);
        record["library"]["skills"] = json!([{"name":"report","versions":[text],"pinned":true,"locked":false,"archived":false,"uses":1,"last":13}]);
        record["library"]["pending"] = json!([["proposal", "Try headings."]]);
        rows.push(json!({"provider":Provider::OpenAI.to_string(),"record":record,"turns":[]}));
    }
    std::fs::write(&h.legacy, serde_json::to_vec(&rows).unwrap()).unwrap();
    let notes = h.legacy.with_extension("notes.json");
    std::fs::write(
        &notes,
        r#"{"items":["Note A\n- still A"],"disabled":false}"#,
    )
    .unwrap();
    let mut app = reopen(&h);
    assert_eq!(
        active(&mut app).record.library.names().collect::<Vec<_>>(),
        ["report"]
    );
    assert!(h.pending().exists());
    assert!(!h.sessions.exists());
    assert!(sessions_db::db_path(&h).is_file());
    finish(
        &mut app,
        msg(Action::Notes(notes::Event::Open(notes::Scope::Notes))),
    );
    assert!(h.agents.join("memory/NOTES.md").exists() && notes.exists());
    assert!(TestLayout::window(&app, app.main_window).has_text("Note A"));
    enter(&mut app, "/report");
    assert!(active(&mut app).editor.text().contains("Two."));
    assert!(!h.agents.join("skills/report-2").exists());
    library_event(&mut app, library::Action::Rollback(0));
    enter(&mut app, "/report");
    assert!(active(&mut app).editor.text().contains("One."));
    library_event(&mut app, library::Action::Delete(0));
    let mut restored = reopen(&h);
    assert!(h.legacy.exists() && !h.sessions.exists());
    assert_eq!(active(&mut restored).record.library.names().count(), 0);
}

#[test]
fn invalid_names_are_never_used_as_paths_and_stale_writes_keep_newer_content() {
    use library::Action as L;
    let tmp = tempfile::tempdir().unwrap();
    let h = home::Home::new(tmp.path().join(".kibo"), None);
    let mut app = reopen(&h);
    for invalid in ["../outside", "CON", "nul", "com1", "a/b", "a\\b", "goal"] {
        enter(&mut app, &format!("/skills add {invalid} Some text."));
        assert!(!h.pending().exists());
    }
    enter(&mut app, "/skills add report First version.");
    library_event(&mut app, L::Approve(0));
    let path = h.agents.join("skills/report/SKILL.md");
    let mut other = reopen(&h);
    enter(&mut other, "/skills add report Second version.");
    library_event(&mut other, L::Approve(0));
    finish(&mut app, msg(Action::Library(L::Delete(0))));
    assert!(app.chat.storage.error.is_some());
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("Second version.")
    );
}

#[test]
fn repeated_refine_updates_one_proposal_and_one_approved_skill() {
    use library::Action as L;
    let tmp = tempfile::tempdir().unwrap();
    let h = home::Home::new(tmp.path().join(".kibo"), None);
    let mut app = reopen(&h);
    for n in [50, 75, 75] {
        enter(&mut app, &format!("/refine maksimal {n} kata"));
    }
    let proposals: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(h.pending()).unwrap()).unwrap();
    assert_eq!(proposals.len(), 1);
    assert!(proposals[0]["body"].as_str().unwrap().contains("75 words"));
    library_event(&mut app, L::Approve(0));
    enter(&mut app, "/refine maksimal 75 kata");
    assert!(!h.pending().exists());
    enter(&mut app, "/refine maksimal 80 kata");
    assert!(TestLayout::window(&app, app.main_window).has_text("Update global skill"));
    library_event(&mut app, L::Approve(0));
    let mut app = reopen(&h);
    assert_eq!(
        active(&mut app).record.library.names().collect::<Vec<_>>(),
        ["word-count"]
    );
    enter(&mut app, "/word-count");
    assert!(active(&mut app).editor.text().contains("80 words"));
    library_event(&mut app, L::Rollback(0));
    enter(&mut app, "/word-count");
    assert!(active(&mut app).editor.text().contains("75 words"));
}

#[test]
fn private_notes_use_markdown_and_corrupt_history_cannot_disable_skills() {
    let tmp = tempfile::tempdir().unwrap();
    let h = home::Home::new(tmp.path().join(".kibo"), None);
    let mut app = reopen(&h);
    for (scope, file) in [
        (notes::Scope::User, "USER.md"),
        (notes::Scope::Shared, "MEMORY.md"),
    ] {
        finish(&mut app, msg(Action::Notes(notes::Event::Open(scope))));
        finish(
            &mut app,
            msg(Action::Notes(notes::Event::Change(
                "Keep headings short.".into(),
            ))),
        );
        finish(&mut app, msg(Action::Notes(notes::Event::Add)));
        assert!(
            std::fs::read_to_string(h.agents.join("memory").join(file))
                .unwrap()
                .contains("Keep headings short.")
        );
    }
    std::fs::write(&h.sessions, b"broken").unwrap();
    let mut app = reopen(&h);
    assert!(app.chat.journal.error.is_some());
    enter(&mut app, "/refine use a table");
    library_event(&mut app, library::Action::Approve(0));
    assert!(h.agents.join("skills/comparison-table/SKILL.md").exists());
    assert_eq!(std::fs::read(&h.sessions).unwrap(), b"broken");
}
