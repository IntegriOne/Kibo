use super::*;
use crate::tests::{TestLayout, finish};
use Action as A;

fn act(app: &mut App, action: Action) {
    let _ = app.update(msg(action));
}

#[test]
fn chat_layout_navigation_keeps_each_main_destination_once() {
    use Page::*;
    for (compact, sidebar) in [(true, false), (false, false), (false, true)] {
        let (tabs, more) = view::navigation_pages(compact, sidebar);
        if compact {
            assert!(tabs.is_empty());
            assert!(more.contains(&Chat) && more.contains(&Provider) && more.contains(&Library) && more.contains(&Examples));
            assert_eq!(more.contains(&History), !sidebar);
        } else {
            assert!(more.is_empty());
            assert!(tabs.contains(&Chat) && tabs.contains(&Provider) && tabs.contains(&Library) && tabs.contains(&Examples) && tabs.contains(&Usage) && tabs.contains(&Help));
            assert_eq!(tabs.contains(&History), !sidebar);
        }
        assert!(!tabs.contains(&Goals) && !more.contains(&Goals));
        for page in [
            Chat, History, Orchestrator, Provider, Settings, Context, Examples, Usage, Library, Help,
        ] {
            let count = tabs.iter().chain(&more).filter(|&&p| p == page).count();
            assert_eq!(count + usize::from(sidebar && page == History), 1, "{page}");
        }
    }
}

#[test]
fn chat_layout_collapsing_sessions_keeps_draft_search_and_page() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    app.width = 1200. * app.zoom;
    act(&mut app, A::Journal(journal::Event::NewText));
    let index = app.chat.index;
    app.chat.sessions[index].editor = text_editor::Content::with_text("unfinished draft");
    act(
        &mut app,
        A::Journal(journal::Event::Filter("no-match".into())),
    );
    act(&mut app, A::Page(Page::Usage));
    let open = TestLayout::window(&app, app.main_window);
    assert!(open.has_text("No matching chats") && open.has_text("Hide"));
    act(&mut app, A::ToggleSessions);
    let hidden = TestLayout::window(&app, app.main_window);
    assert!(hidden.has_text("Show sessions") && hidden.has_text("Session usage"));
    assert!(!hidden.has_text("Manage chat"));
    app.width = 760. * app.zoom;
    let narrow = TestLayout::window(&app, app.main_window);
    assert!(narrow.has_text("Sessions") && !narrow.has_text("Show sessions"));
    app.width = 1200. * app.zoom;
    assert!(TestLayout::window(&app, app.main_window).has_text("Show sessions"));
    act(&mut app, A::ToggleSessions);
    assert!(TestLayout::window(&app, app.main_window).has_text("No matching chats"));
    act(&mut app, A::Journal(journal::Event::Filter(String::new())));
    assert!(!TestLayout::window(&app, app.main_window).has_text("No matching chats"));
    assert_eq!(app.chat.index, index);
    assert!(app.chat.page == Page::Usage);
    assert_eq!(app.chat.sessions[index].editor.text(), "unfinished draft");
}

#[test]
fn chat_layout_response_options_preserve_values_across_views() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    app.height = 1050. * app.zoom;
    act(&mut app, A::Page(Page::Provider));
    let closed = TestLayout::window(&app, app.main_window);
    assert!(closed.has_text("Response options") && closed.has_text("API key"));
    assert!(!closed.has_text("Temperature"));
    act(&mut app, A::ToggleResponseOptions);
    let open = TestLayout::window(&app, app.main_window);
    for field in ["Temperature", "Max input bytes", "Max output tokens"] {
        assert!(open.has_text(field), "missing {field}");
    }
    for (field, value) in [
        (Field::Temperature, "0.4"),
        (Field::Context, "8192"),
        (Field::Output, "512"),
    ] {
        act(&mut app, A::Set(field, Zeroizing::new(value.to_owned())));
    }
    let stream = !app.chat.sessions[0].profile.stream;
    act(&mut app, A::Stream(stream));
    act(&mut app, A::ToggleResponseOptions);
    act(&mut app, A::Page(Page::Chat));
    act(&mut app, A::Page(Page::Provider));
    assert!(!TestLayout::window(&app, app.main_window).has_text("Temperature"));
    act(&mut app, A::ToggleResponseOptions);
    let profile = &app.chat.sessions[0].profile;
    assert_eq!(profile.temperature, "0.4");
    assert_eq!(profile.context, "8192");
    assert_eq!(profile.output, "512");
    assert_eq!(profile.stream, stream);
}

#[test]
fn chat_layout_permissions_guide_is_read_only_and_matches_registry() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    let summary = format!("{} internal tools registered", all_tool_specs().len());

    // Normal laptop viewport and narrow docked width render header, summary, and guide cleanly.
    for (w, h) in [(1280., 720.), (360., 720.)] {
        app.width = w * app.zoom;
        app.height = h * app.zoom;
        act(&mut app, A::Page(Page::Permissions));
        let compact_guide = TestLayout::window(&app, app.main_window);
        assert!(compact_guide.has_text(&summary));
        assert!(compact_guide.has_text("What the labels mean"));
        assert!(compact_guide.has_text("Registered tools"));
    }

    // Tall viewport ensures every row inside the scrollable guide is visible for name checks.
    app.width = 1280. * app.zoom;
    app.height = 3600. * app.zoom;
    for source in [Page::Settings, Page::Context, Page::Help] {
        act(&mut app, A::Page(source));
        let layout = TestLayout::window(&app, app.main_window);
        assert!(
            layout.has_text("Tool permissions"),
            "missing guide from {source}"
        );
        if source == Page::Settings {
            assert!(layout.has_text(&summary));
        }
    }
    for enabled in [true, false] {
        app.chat.sessions[0].tools_enabled = enabled;
        act(&mut app, A::Page(Page::Permissions));
        let guide = TestLayout::window(&app, app.main_window);
        assert!(guide.has_text(&summary));
        assert!(guide.has_text(if enabled {
            "Tools enabled for this chat"
        } else {
            "Tools disabled for this chat"
        }));
        assert!(guide.has_text("Registered tools"));
        assert!(!guide.has_text("Active tools"));
        for spec in all_tool_specs() {
            assert!(guide.has_text(spec.name), "missing {}", spec.name);
        }
        assert_eq!(app.chat.sessions[0].tools_enabled, enabled);
        assert!(app.chat.sessions[0].pending.is_none());
        assert!(app.chat.sessions[0].turns.is_empty());
    }
}

#[test]
fn unsent_goal_draft_can_be_replaced_and_blocked_goal_mentions_cancel() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    let send_cmd = |app: &mut App, text: &str| {
        let i = app.chat.index;
        app.chat.sessions[i].editor = text_editor::Content::with_text(text);
        finish(app, msg(A::Send));
    };

    // 1. First /goal stages the draft in Chat without sending; replacing it works without /goal cancel.
    send_cmd(&mut app, "/goal First objective");
    assert!(matches!(app.chat.page, Page::Chat));
    assert_eq!(
        app.chat.sessions[0].record.plan.active().unwrap().title,
        "First objective"
    );
    send_cmd(&mut app, "/goal Second objective");
    assert!(matches!(app.chat.page, Page::Chat));
    assert_eq!(
        app.chat.sessions[0].record.plan.active().unwrap().title,
        "Second objective"
    );
    assert_eq!(app.chat.sessions[0].record.plan.goals.len(), 1);

    // 2. Replacing an unsent /goal draft with /workflow run also succeeds in Chat.
    send_cmd(&mut app, "/workflow run pentest-recon-scope");
    assert!(matches!(app.chat.page, Page::Chat));
    assert!(app.chat.sessions[0].workflow_active);

    // 3. A genuinely active/paused workflow is auto-cancelled when a new /goal is started, staying on Chat.
    app.chat.sessions[0]
        .record
        .plan
        .command("pause")
        .expect("pause active workflow");
    let prev_index = app.chat.sessions[0].record.plan.goals.len() - 1;
    send_cmd(&mut app, "/goal Renewed objective");
    assert!(matches!(app.chat.page, Page::Chat));
    assert_eq!(
        app.chat.sessions[0].record.plan.goals[prev_index].phase,
        plan::Phase::Cancelled
    );
    assert_eq!(
        app.chat.sessions[0].record.plan.active().unwrap().title,
        "Renewed objective"
    );

    // 4. /goal cancel clears the renewed goal while staying on Chat.
    send_cmd(&mut app, "/goal cancel");
    assert!(matches!(app.chat.page, Page::Chat));
    assert!(app.chat.sessions[0].record.plan.goals.last().unwrap().ended());
    assert!(!app.chat.sessions[0].workflow_active);
}

#[test]
fn goal_cancel_persists_workflow_end_and_does_not_resurrect_on_restart() {
    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(dir.path().to_path_buf(), None);
    let mut paused = plan::Goal::new_running(
        "Recon & Scope Mapping Workflow (pentest-recon-scope)".into(),
        vec![("Step 1".into(), true)],
        vec![plan::Brief::manual("Step 1")],
        vec![],
        "",
    );
    paused.transition(plan::Phase::Paused, "");
    pentest::PersistedWorkflow {
        goals: vec![paused],
        ledger: Default::default(),
        strict_verify: true,
        autonomy: AutonomyPolicy::Manual,
        workflow_store: Default::default(),
    }
    .save_with_key(&home, "")
    .unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home.clone()))),
    );
    assert!(app.chat.sessions[0].workflow_active);

    // Cancel via /goal cancel: persists cancelled state to disk and clears workflow_active.
    app.chat.sessions[0].editor = text_editor::Content::with_text("/goal cancel");
    finish(&mut app, msg(A::Send));
    assert!(!app.chat.sessions[0].workflow_active);
    assert!(app.chat.sessions[0].record.plan.goals.last().unwrap().ended());
    let on_disk = pentest::PersistedWorkflow::load(&home).unwrap().unwrap();
    assert!(on_disk.goals.last().unwrap().ended());

    // Starting a new /goal right after works immediately.
    app.chat.sessions[0].editor = text_editor::Content::with_text("/goal Fresh objective");
    finish(&mut app, msg(A::Send));
    assert_eq!(
        app.chat.sessions[0].record.plan.active().unwrap().title,
        "Fresh objective"
    );

    // Reopening a fresh app does NOT restore the cancelled workflow goal.
    let mut reopened = App::default();
    reopened.chat.notice_remaining = 0;
    reopened.go(Tab::Chat, 0);
    finish(
        &mut reopened,
        msg(A::Journal(super::journal::Event::TestHome(home))),
    );
    assert!(reopened.chat.sessions[0].record.plan.goals.is_empty());
    assert!(!reopened.chat.sessions[0].workflow_active);
}

#[test]
fn memory_and_skills_view_is_simplified_without_legacy_controls() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    app.height = 1200. * app.zoom;
    act(&mut app, A::Page(Page::Library));
    let empty = TestLayout::window(&app, app.main_window);
    assert!(empty.has_text("Memory and skills"));
    assert!(empty.has_text("Empty. Use /memory <note> or /skills add <name> <text>."));
    assert!(!empty.has_exact("Notes"));
    assert!(!empty.has_exact("Pending review"));
    assert!(!empty.has_exact("Skills"));

    let i = app.chat.index;
    app.chat.sessions[i]
        .record
        .library
        .command("skills", "add concise-note Keep findings brief.", &[])
        .expect("stage skill");
    let pending = TestLayout::window(&app, app.main_window);
    assert!(pending.has_text("Memory and skills"));
    assert!(pending.has_text("Enable memory & skills"));
    assert!(pending.has_text("Auto-suggest skills locally"));
    assert!(pending.has_text("Pending review"));
    assert!(!pending.has_exact("Skills"));
    assert!(pending.has_text("Approve globally"));
    assert!(pending.has_text("Reject"));
    assert!(!pending.has_text("Import SKILL.md"));
    assert!(!pending.has_text("Install pentest workflows"));
    assert!(!pending.has_text("/workflow install"));
    assert!(!pending.has_text("Templates"));

    finish(
        &mut app,
        msg(A::Library(super::library::Action::Approve(0))),
    );
    let approved = TestLayout::window(&app, app.main_window);
    assert!(approved.has_exact("Skills"));
    assert!(!approved.has_exact("Pending review"));
    assert!(approved.has_text("/concise-note"));
    assert!(approved.has_text("Keep findings brief."));
    assert!(!approved.has_exact("Details"));
    assert!(approved.has_exact("Delete"));
    assert!(!approved.has_exact("Use"));
    assert!(!approved.has_exact("Pin"));
    assert!(!approved.has_exact("Lock"));
    assert!(!approved.has_exact("Export"));
    assert!(!approved.has_exact("Archive"));
    assert!(!approved.has_text("Delete after 30 days without use"));
}

#[test]
fn memory_and_skills_details_expand_one_skill_at_a_time() {
    use library::Action as L;

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    app.height = 1200. * app.zoom;
    act(&mut app, A::Page(Page::Library));
    let brief = "Start with a summary.\nUse short paragraphs.";
    let long = format!("{} End.", "é".repeat(120));
    for (name, body) in [("brief", brief), ("long", long.as_str())] {
        app.chat.sessions[app.chat.index]
            .record
            .library
            .command("skills", &format!("add {name} {body}"), &[])
            .unwrap();
        assert!(TestLayout::window(&app, app.main_window).has_exact(body));
        finish(&mut app, msg(A::Library(L::Approve(0))));
    }
    let closed = TestLayout::window(&app, app.main_window);
    assert!(closed.has_exact("Start with a summary…"));
    assert!(closed.has_exact(&format!("{}…", "é".repeat(120))));
    assert!(closed.has_exact("Details"));
    for (index, first, second) in [(0, true, false), (1, false, true), (1, false, false)] {
        act(&mut app, A::Library(L::ToggleDetails(index)));
        let layout = TestLayout::window(&app, app.main_window);
        assert_eq!(layout.has_exact(brief), first);
        assert_eq!(layout.has_exact(&long), second);
        assert_eq!(layout.has_exact("Hide details"), first || second);
    }
}

#[test]
fn chat_layout_goal_instructions_preserve_the_objective() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    act(&mut app, A::Journal(journal::Event::NewText));
    act(&mut app, A::Page(Page::Goals));
    act(
        &mut app,
        A::Command(commands::Command::Objective("Write a guide".into())),
    );
    for expanded in [false, true, false] {
        let layout = TestLayout::window(&app, app.main_window);
        assert!(layout.has_text("Start goal"));
        assert_eq!(layout.has_text(plan::DIRECTIVE), expanded);
        let session = &app.chat.sessions[app.chat.index];
        assert_eq!(session.goal_draft, "Write a guide");
        assert!(session.record.plan.goals.is_empty());
        act(&mut app, A::ToggleGoalInstructions);
    }
}

#[test]
fn chat_layout_responsive_pages() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    act(&mut app, A::Journal(journal::Event::NewText));
    let session = &mut app.chat.sessions[app.chat.index];
    session.turns.push(Exchange {
        time: "2026-12-17 08:15:21 +07:00".into(),
        input: "Can you help me with **Markdown**?".into(),
        output: "**Of course.** Use `backticks` to format code.\n\n- Add a heading\n- Use *italic* for emphasis".into(),
        ..Default::default()
        });
    session.sync_rendered();
    for (width, height, dock) in [
        (360, 460, true),
        (380, 720, true),
        (729, 610, false),
        (730, 610, false),
        (950, 610, false),
        (1120, 690, false),
    ] {
        app.settings.store.current.dark = width == 380;
        app.chat.sessions[app.chat.index].editor =
            text_editor::Content::with_text(if width == 360 { "/" } else { "" });
        app.width = width as f32 * app.zoom;
        app.height = height as f32 * app.zoom;
        for (page, anchor) in [
            (Page::Chat, "Send"),
            (Page::Provider, "API key"),
            (Page::Settings, "Back to chat"),
            (Page::Goals, "Start goal"),
            (Page::Orchestrator, "Model Assignment"),
            (Page::Permissions, "What the labels mean"),
            (Page::Context, "Tool permissions"),
            (Page::Examples, "Prompts"),
            (Page::Help, "Chat commands"),
            (Page::Usage, "Session usage"),
            (Page::History, "Rename"),
            (Page::Library, "Memory and skills"),
            (Page::Notes, "Back to library"),
        ] {
            act(&mut app, A::Page(page));
            let size = iced::Size::new(width as f32, height as f32);
            let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
            let mut ui = iced_runtime::UserInterface::build(
                app.chat_view(dock),
                size,
                Default::default(),
                &mut renderer,
            );
            let mut layout = TestLayout::default();
            ui.operate(&renderer, &mut layout);
            let bounds = iced::Rectangle::with_size(size);
            let compact = dock || width < 730;
            let expected: &[&str] = if compact {
                &["+ New", anchor]
            } else if width >= 950 {
                &["Chat", "Provider", "Prompts", "Memory & skills", "+ New", anchor]
            } else {
                &["Chat", "Provider", "+ New", anchor]
            };
            for &name in expected {
                let point = layout.point(name, 0);
                assert!(
                    bounds.contains(point),
                    "{name} at {point:?} on {page} {size:?}"
                );
            }
            if page == Page::History {
                assert!(layout.has_text("Can you help me with Markd"));
                assert!(!layout.has_text("**Mark"));
            }
            if page == Page::Chat && width == 360 {
                assert!(layout.has_text("/export"));
                assert!(layout.point("/help", 0).y < layout.point("Send", 0).y);
            }
            let theme = app.settings.store.current.theme();
            ui.draw(
                &mut renderer,
                &theme,
                &Default::default(),
                iced::mouse::Cursor::Unavailable,
            );
        }
    }
}

#[test]
fn chat_slash_menu_wraps_and_resets_on_typing() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    act(&mut app, A::Journal(journal::Event::NewText));
    let i = app.chat.index;
    let insert = |c| A::Edit(text_editor::Action::Edit(text_editor::Edit::Insert(c)));
    act(&mut app, insert('/'));
    let last = app.update(msg(A::Command(commands::Command::Move(-1))));
    assert!(iced_runtime::task::into_stream(last).is_some());
    let selected = app.chat.sessions[i].selected;
    assert!(selected > 0);
    act(
        &mut app,
        A::Edit(text_editor::Action::Move(text_editor::Motion::End)),
    );
    assert_eq!(app.chat.sessions[i].selected, selected);
    let reset = app.update(msg(insert('h')));
    assert!(iced_runtime::task::into_stream(reset).is_some());
    assert_eq!(app.chat.sessions[i].selected, 0);
    assert_eq!(app.chat.sessions[i].editor.text(), "/h");
    assert!(app.chat.sessions[i].suggestions().is_some());
}

#[test]
fn chat_composer_enter_sends_and_shift_enter_inserts_a_line() {
    use iced::keyboard::{
        Key, Modifiers,
        key::{Code, Named, Physical},
    };
    use text_editor::{Binding, KeyPress, Status};

    let press = |key: Named, modifiers| KeyPress {
        key: Key::Named(key),
        modified_key: Key::Named(key),
        physical_key: Physical::Code(if key == Named::Tab {
            Code::Tab
        } else {
            Code::Enter
        }),
        modifiers,
        text: None,
        status: Status::Focused { is_hovered: false },
    };
    let mut session = Session::new(Provider::OpenAI.profile());
    for draft in ["hello", "first\nsecond", "/help", "/goal"] {
        session.editor = text_editor::Content::with_text(draft);
        let binding = session.command_key();
        for modifiers in [Modifiers::empty(), Modifiers::COMMAND] {
            assert!(matches!(
                binding(press(Named::Enter, modifiers)),
                Some(Binding::Custom(M::Chat(A::Send)))
            ));
        }
        assert!(matches!(
            binding(press(Named::Enter, Modifiers::SHIFT)),
            Some(Binding::Enter)
        ));
        let mut unfocused = press(Named::Enter, Modifiers::empty());
        unfocused.status = Status::Active;
        assert!(binding(unfocused).is_none());
    }
    session.editor = text_editor::Content::with_text("/hel");
    for key in [Named::Tab, Named::Enter] {
        assert!(matches!(
            session.command_key()(press(key, Modifiers::empty())),
            Some(Binding::Custom(M::Chat(A::Command(commands::Command::Select(name))))) if name == "help"
        ));
    }

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.chat.sessions[0].editor = text_editor::Content::with_text("/");
    for key in [Named::ArrowDown, Named::Enter] {
        let Some(Binding::Custom(message)) =
            app.chat.sessions[0].command_key()(press(key, Modifiers::empty()))
        else {
            panic!("expected a menu action");
        };
        finish(&mut app, message);
    }
    let s = &app.chat.sessions[0];
    assert_eq!(s.editor.text(), "/new ");
    assert_eq!(s.editor.cursor().position.column, 5);
    assert!(s.suggestions().is_none() && s.pending.is_none());
    assert!(matches!(
        s.command_key()(press(Named::Enter, Modifiers::empty())),
        Some(Binding::Custom(M::Chat(A::Send)))
    ));
}

#[test]
fn sending_while_busy_queues_and_the_queue_flushes_after_the_reply() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    let i = app.chat.index;
    let profile = &mut app.chat.sessions[i].profile;
    profile.model = "gpt-test".into();
    profile.key = Zeroizing::new("k-test".into());
    // Start a busy turn without scheduling the provider task.
    app.chat.sessions[i].editor = text_editor::Content::with_text("first question");
    let _ = app.update(msg(A::Send));
    assert!(app.chat.sessions[i].pending.is_some());
    // While busy, sending a new draft must queue it instead of being swallowed.
    app.chat.sessions[i].editor = text_editor::Content::with_text("follow-up");
    let _ = app.update(msg(A::Send));
    {
        let s = &app.chat.sessions[i];
        assert_eq!(s.queue.len(), 1, "busy send enqueues");
        assert_eq!(s.queue[0].text, "follow-up");
        assert!(s.editor.text().is_empty(), "editor clears after queueing");
    }
    // Completion flushes the queued message as a new turn (oldest first).
    let token = app.chat.sessions[i].pending.as_ref().unwrap().0.clone();
    let _ = app.update(msg(A::Update(
        token,
        Progress::Reply(Ok(Reply::Text("answer".into()))),
    )));
    let s = &app.chat.sessions[i];
    assert!(s.queue.is_empty(), "queue flushed after completion");
    assert!(s.pending.is_some(), "queued message started a new turn");
    assert_eq!(s.outgoing.as_ref().map(|o| o.draft.as_str()), Some("follow-up"));
}

#[test]
fn new_chat_stays_available_while_an_agent_run_is_busy() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    let i = app.chat.index;
    let profile = &mut app.chat.sessions[i].profile;
    profile.model = "gpt-test".into();
    profile.key = Zeroizing::new("k-test".into());
    app.chat.sessions[i].editor = text_editor::Content::with_text("long running question");
    let _ = app.update(msg(A::Send));
    assert!(app.chat.sessions[i].pending.is_some());
    // The escape hatch must stay reachable: start a new chat mid-run...
    let _ = app.update(msg(A::New));
    assert_eq!(app.chat.sessions.len(), 2, "new chat opens during a busy run");
    assert_eq!(app.chat.index, 1);
    assert!(app.chat.sessions[1].turns.is_empty());
    // ...and the fresh chat can switch providers immediately.
    let _ = app.update(msg(A::Choose(Provider::Anthropic)));
    assert_eq!(app.chat.sessions[1].profile.provider, Provider::Anthropic);
    // The original run keeps going in the background.
    assert!(app.chat.sessions[0].pending.is_some());
}

#[test]
fn switching_provider_mid_chat_summarizes_history_into_the_next_send() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    let i = app.chat.index;
    {
        let s = &mut app.chat.sessions[i];
        s.tools_enabled = true;
        s.profile.model = "gpt-test".into();
        s.profile.key = Zeroizing::new("k-test".into());
        s.profile.provider = Provider::OpenAI;
        s.editor = text_editor::Content::with_text("history question");
        s.agent_turns.push(ChatTurn::System("sys".into()));
        s.turns.push(Exchange {
            time: "12:00".into(),
            input: "history question".into(),
            output: "history answer".into(),
            ..Default::default()
        });
    }
    // Switch provider on a chat that already has history.
    let _ = app.update(msg(A::Choose(Provider::Anthropic)));
    assert_eq!(app.chat.sessions[i].profile.provider, Provider::Anthropic);
    assert_eq!(
        app.chat.sessions[i].handoff_from.as_deref(),
        Some("OpenAI"),
        "history chat marks a handoff on provider switch"
    );
    // In production the saved profile for the new provider loads here.
    {
        let s = &mut app.chat.sessions[i];
        s.profile.model = "claude-test".into();
        s.profile.key = Zeroizing::new("k-test".into());
    }
    // Send triggers the one-time summarize round against the new provider.
    app.chat.sessions[i].editor = text_editor::Content::with_text("follow-up after switch");
    let _ = app.update(msg(A::Send));
    assert!(
        app.chat.sessions[i].pending.is_some(),
        "summarize round starts (status: {:?}, handoff: {:?})",
        app.chat.sessions[i].status,
        app.chat.sessions[i].handoff_from
    );
    let token = app.chat.sessions[i].pending.as_ref().unwrap().0.clone();
    let _ = app.update(msg(A::Update(
        token,
        Progress::Handoff(Ok(
            "User probed scope rules; assistant answered with a plan.".into()
        )),
    )));
    let s = &app.chat.sessions[i];
    assert!(s.handoff_from.is_none(), "handoff consumed");
    assert!(
        s.pending.is_some(),
        "the real request starts after the summary"
    );
    let last = s.agent_turns.last().unwrap();
    let ChatTurn::User(text) = last else {
        panic!("expected user turn");
    };
    assert!(text.contains("Context handoff"), "summary injected: {text}");
    assert!(text.contains("User probed scope rules"));
    assert!(text.contains("follow-up after switch"), "message kept: {text}");
}

#[test]
fn thinking_streams_live_then_persists_into_the_exchange() {
    let mut s = Session::new(Provider::OpenAI.profile());
    s.tools_enabled = false;
    s.editor = text_editor::Content::with_text("Explain the plan.");
    s.update(Progress::Thinking("considering options".into()));
    assert_eq!(s.thinking_live, "considering options");
    s.update(Progress::Reply(Ok(Reply::Text("Here is the plan.".into()))));
    assert!(s.thinking_live.is_empty());
    let turn = s.turns.last().unwrap();
    assert_eq!(turn.thinking, "considering options");
    // Completed reasoning collapses by default; clicking re-opens it.
    assert!(!turn.thinking_open);
    assert!(turn.tools.is_empty());
}

#[test]
fn tool_trace_collects_arguments_then_the_return_payload() {
    let mut app = App::default();
    let call = ToolCallRequest {
        id: "trace-1".into(),
        name: "get_scope".into(),
        arguments: serde_json::json!({}),
    };
    app.chat.sessions[0].trace.push(super::TraceCall {
        call_id: call.id.clone(),
        name: call.name.clone(),
        args: "{}".into(),
        result: None,
        ok: false,
        open: false,
    });
    let item = app.finish_tool_result(
        0,
        &call,
        None,
        None,
        ToolResultItem {
            call_id: call.id.clone(),
            name: call.name.clone(),
            ok: true,
            content: r#"{"include":[]}"#.into(),
        },
    );
    assert!(item.ok);
    let entry = &app.chat.sessions[0].trace[0];
    assert_eq!(entry.name, "get_scope");
    assert!(entry.ok);
    assert_eq!(entry.result.as_deref(), Some(r#"{"include":[]}"#));
}

#[test]
fn chat_markdown_stream_and_history_share_inline_styles() {
    use iced::widget::markdown::Item;

    let mut s = Session::new(Provider::OpenAI.profile());
    s.tools_enabled = false;
    let source = "**Bold** and *italic* with `code`";
    s.editor = text_editor::Content::with_text(source);
    for chunk in ["**Bo", "ld** and *italic* with `co", "de`"] {
        s.update(Progress::Delta(chunk.into()));
    }
    fn check(items: &[Item]) {
        let [Item::Paragraph(text)] = items else {
            panic!("expected one paragraph");
        };
        for theme in [iced::Theme::Light, iced::Theme::Dark] {
            let style = view::chat_markdown(&theme).style;
            let spans = text.spans(style);
            assert!(
                spans.iter().any(|span| span.text == "Bold"
                    && span.font.unwrap().weight == iced::font::Weight::Bold)
            );
            assert!(spans.iter().any(|span| span.text == "italic"
                && span.font.unwrap().style == iced::font::Style::Italic));
            let code = spans.iter().find(|span| span.text == "code").unwrap();
            assert_eq!(code.font, Some(iced::Font::MONOSPACE));
            assert_eq!(code.color, Some(theme.palette().text));
            assert_eq!(
                code.highlight.unwrap().background,
                crate::widgets::surface(&theme, crate::widgets::HEAD).into()
            );
        }
    }
    check(s.partial.content.items());
    s.update(Progress::Reply(Ok(Reply::Text(source.into()))));
    assert!(s.partial.content.items().is_empty());
    assert_eq!(s.turns[0].input, source);
    assert_eq!(s.turns[0].output, source);
    check(&s.rendered[0].input);
    check(&s.rendered[0].output);
}

#[test]
fn chat_opens_directly_without_initial_notice_transition() {
    let mut app = App::default();
    assert_eq!(State::default().notice_remaining, 0);
    app.go(Tab::Chat, 0);
    let layout = TestLayout::window(&app, app.main_window);
    assert!(!layout.has_text("Welcome, white hat testers!"));
    assert!(!layout.has_text("KIBO  /  CHAT"));
    assert!(!layout.has_text("Opening local chats and skills..."));
    assert!(layout.has_text("Send"));
}

#[test]
fn chat_layout_keeps_session_management_accessible_after_resize() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    app.width = 1240. * app.zoom;
    let wide = TestLayout::window(&app, app.main_window);
    assert!(wide.has_text("Manage chat"));
    assert!(!wide.has_text("Delete current chat"));
    act(&mut app, A::Page(Page::History));
    let manage = TestLayout::window(&app, app.main_window);
    assert!(manage.has_text("Rename") && manage.has_text("Delete current chat"));
    assert!(manage.has_text("Back to chat"));
    app.width = 800. * app.zoom;
    let narrow = TestLayout::window(&app, app.main_window);
    assert!(narrow.has_text("Chat history") && narrow.has_text("Rename"));
    act(&mut app, A::Page(Page::Chat));
    assert!(TestLayout::window(&app, app.main_window).has_text("Send"));
}

#[test]
fn chat_layout_keeps_send_visible_with_commands_in_a_short_dock() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    act(&mut app, A::Journal(journal::Event::NewText));
    app.chat.sessions[app.chat.index].editor = text_editor::Content::with_text("/");
    let size = iced::Size::new(360., 460.);
    let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
    let mut ui = iced_runtime::UserInterface::build(
        app.chat_view(true),
        size,
        Default::default(),
        &mut renderer,
    );
    let mut layout = TestLayout::default();
    ui.operate(&renderer, &mut layout);
    assert!(layout.has_text("/help"));
    let send = layout.point("Send", 0);
    assert!(send.y > layout.point("Model", 0).y && send.y < size.height - 10.);
    assert!((send.y - layout.point("Attach", 0).y).abs() < 2.);
}

#[test]
fn chat_layout_markdown_uses_dark_theme_text_color() {
    use iced::advanced::graphics::text::Text;

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.settings.store.current.dark = true;
    let session = &mut app.chat.sessions[0];
    session.turns.push(Exchange {
        input: "Hello".into(),
        output: "**Welcome back**".into(),
        time: "12:00".into(),
        ..Default::default()
        });
    session.sync_rendered();

    let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
    let mut ui = iced_runtime::UserInterface::build(
        app.chat_view(true),
        iced::Size::new(360., 600.),
        Default::default(),
        &mut renderer,
    );
    let theme = app.settings.store.current.theme();
    ui.draw(
        &mut renderer,
        &theme,
        &Default::default(),
        iced::mouse::Cursor::Unavailable,
    );
    let iced::Renderer::Secondary(renderer) = &mut renderer else {
        unreachable!()
    };
    let color = renderer
        .layers()
        .iter()
        .flat_map(|layer| &layer.text)
        .flat_map(|group| group.as_slice())
        .find_map(|text| {
            let Text::Paragraph {
                paragraph, color, ..
            } = text
            else {
                return None;
            };
            paragraph
                .upgrade()?
                .buffer()
                .layout_runs()
                .any(|run| run.text == "Welcome back")
                .then_some(*color)
        });
    assert_eq!(color, Some(theme.palette().text));
}

#[test]
fn chat_tab_and_dock_share_session_and_never_auto_connect() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    act(&mut app, A::Page(Page::Provider));
    for p in [Provider::Claude, Provider::Codex] {
        act(&mut app, A::Choose(p));
        let layout = TestLayout::window(&app, app.main_window);
        assert!(layout.has_text("Allow for this chat"));
        assert_eq!(layout.has_text("Device code"), p == Provider::Codex);
        assert_eq!(layout.has_text("Browser login"), p == Provider::Codex);
        let s = &mut app.chat.sessions[0];
        s.editor = text_editor::Content::with_text("hello");
        assert!(s.login.is_none() && s.pending.is_none());
        assert!(s.job(&app.project).is_err());
    }
    act(&mut app, A::Page(Page::Chat));
    act(&mut app, A::Dock);
    assert!(app.chat.dock);
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("Expand") && layout.has_text("Send"));
    act(&mut app, A::New);
    assert!(app.chat.sessions[1].editor.text().trim().is_empty());
    act(&mut app, A::Open(0));
    assert_eq!(app.chat.sessions[0].editor.text().trim(), "hello");
    act(&mut app, A::Delete);
    assert_eq!(app.chat.sessions.len(), 1);
}

#[test]
fn chat_send_shows_draft_and_animates_only_until_visible_text() {
    use iced::window::{Event, RedrawRequest};

    fn animating(app: &App, dock: bool) -> bool {
        let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
        let mut ui = iced_runtime::UserInterface::build(
            app.chat_view(dock),
            iced::Size::new(if dock { 360. } else { 1024. }, 720.),
            Default::default(),
            &mut renderer,
        );
        let now = iced::time::Instant::now();
        let cursor = iced::mouse::Cursor::Unavailable;
        let (state, _) = ui.update(
            &[iced::Event::Window(Event::RedrawRequested(now))],
            cursor,
            &mut renderer,
            &mut iced::advanced::clipboard::Null,
            &mut Vec::new(),
        );
        ui.draw(
            &mut renderer,
            &app.settings.store.current.theme(),
            &Default::default(),
            cursor,
        );
        matches!(state, iced_runtime::user_interface::State::Updated {
            redraw_request: RedrawRequest::At(at), ..
        } if at > now)
    }

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    act(&mut app, A::Journal(journal::Event::NewText));
    act(&mut app, A::Choose(Provider::DeepSeek));
    act(&mut app, A::Set(Field::Key, Zeroizing::new("mock".into())));
    act(
        &mut app,
        A::Set(Field::Model, Zeroizing::new("model".into())),
    );
    let i = app.chat.index;
    app.chat.sessions[i].editor = text_editor::Content::with_text("  ");
    act(&mut app, A::Send);
    assert_eq!(app.chat.sessions[i].editor.text(), "  ");
    assert!(app.chat.sessions[i].outgoing.is_none());
    assert!(!animating(&app, false));
    act(&mut app, A::Edit(text_editor::Action::SelectAll));
    let draft = "  My message\nsecond line  ";
    app.chat.sessions[i].editor = text_editor::Content::with_text(draft);
    let send_y = TestLayout::window(&app, app.main_window).point("Send", 0).y;
    // Never schedule the provider task. Drive the UI with synthetic progress.
    let _unscheduled = app.update(msg(A::Send));
    let s = &app.chat.sessions[i];
    let token = s.pending.as_ref().unwrap().0.clone();
    assert!(s.editor.text().is_empty() && s.turns.is_empty());
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("My message") && layout.has_text("Assistant"));
    assert!(!layout.has_text("Waiting for reply"));
    assert_eq!(layout.point("Stop", 0).y, send_y);
    assert!(animating(&app, false) && animating(&app, true));
    act(&mut app, A::New);
    act(&mut app, A::Page(Page::Chat));
    assert!(!animating(&app, false));
    act(&mut app, A::Open(i));
    act(
        &mut app,
        A::Update(token.clone(), Progress::Delta(" ".into())),
    );
    assert!(animating(&app, true));
    act(
        &mut app,
        A::Update(token.clone(), Progress::Delta("Hi".into())),
    );
    assert!(!animating(&app, false) && !animating(&app, true));
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("My message") && layout.has_text("Hi"));
    act(
        &mut app,
        A::Update(token, Progress::Reply(Ok(Reply::Text("Hi!".into())))),
    );
    let s = &app.chat.sessions[i];
    assert_eq!(s.turns.len(), 1);
    assert_eq!(s.turns[0].input, draft.trim());
    assert!(s.outgoing.is_none() && s.editor.text().is_empty());
    assert!(!animating(&app, true));

    app.chat.sessions[i].editor = text_editor::Content::with_text(draft);
    let _retry = app.update(msg(A::Send));
    let token = app.chat.sessions[i].pending.as_ref().unwrap().0.clone();
    act(
        &mut app,
        A::Update(token, Progress::Reply(Err("Try again"))),
    );
    assert_eq!(app.chat.sessions[i].editor.text(), draft);
    assert!(app.chat.sessions[i].outgoing.is_none());
    assert!(!animating(&app, false));
}

#[test]
fn cancel_ignores_late_reply_and_config_does_not_leak() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    act(&mut app, A::Choose(Provider::DeepSeek));
    act(
        &mut app,
        A::Set(Field::Key, Zeroizing::new("mock-secret".into())),
    );
    act(
        &mut app,
        A::Set(Field::Model, Zeroizing::new("model".into())),
    );
    let s = &mut app.chat.sessions[0];
    s.editor = text_editor::Content::with_text("hello");
    assert!(!s.report().contains("mock-secret"));
    let unscheduled = app.update(msg(A::Send));
    let token = app.chat.sessions[0].pending.as_ref().unwrap().0.clone();
    assert!(app.chat.sessions[0].editor.text().is_empty());
    act(&mut app, A::Stop);
    assert_eq!(app.chat.sessions[0].editor.text(), "hello");
    assert!(app.chat.sessions[0].outgoing.is_none());
    act(
        &mut app,
        A::Update(token, Progress::Reply(Ok(Reply::Text("late".into())))),
    );
    drop(unscheduled);
    assert!(app.chat.sessions[0].turns.is_empty());
    act(&mut app, A::Choose(Provider::Glm));
    assert!(app.chat.sessions[0].profile.key.is_empty());
    assert_eq!(
        app.chat.sessions[0].profile.url,
        "https://api.z.ai/api/paas/v4/chat/completions"
    );
}

#[test]
fn local_stream_reaches_chat_and_preserves_history() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/chat", listener.local_addr().unwrap());
    let thread = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(std::time::Duration::from_secs(4)))
            .unwrap();
        let mut body = vec![];
        loop {
            let mut b = [0; 1024];
            let count = conn.read(&mut b).unwrap();
            assert!(count > 0);
            body.extend_from_slice(&b[..count]);
            let raw = String::from_utf8_lossy(&body);
            if let Some((_, data)) = raw.split_once("\r\n\r\n")
                && let Ok(doc) = serde_json::from_str::<serde_json::Value>(data)
            {
                assert!(
                    doc["messages"][0]["content"]
                        .as_str()
                        .unwrap()
                        .contains("entries")
                );
                assert_eq!(doc["stream"], true);
                break;
            }
        }
        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: Text/Event-Stream; charset=utf-8\r\nConnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n").unwrap();
    });
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    act(&mut app, A::Choose(Provider::Custom));
    act(&mut app, A::ToggleTools(false));
    act(&mut app, A::Set(Field::Url, Zeroizing::new(url)));
    act(
        &mut app,
        A::Set(Field::Model, Zeroizing::new("local".into())),
    );
    act(&mut app, A::Toggle(Scope::Project, true));
    act(&mut app, A::Preview(Cursor::default()));
    app.chat.sessions[0].editor = text_editor::Content::with_text("summary");
    finish(&mut app, msg(A::Send));
    thread.join().unwrap();
    let s = &mut app.chat.sessions[0];
    assert_eq!(s.turns.len(), 1, "{}", s.status);
    assert_eq!(s.turns[0].output, "ok");
    assert!(s.snapshot.is_none());
    s.editor = text_editor::Content::with_text("next");
    let Job::Api(request) = s.job(&app.project).unwrap() else {
        panic!()
    };
    let doc: serde_json::Value = serde_json::from_str(request.body()).unwrap();
    assert_eq!(doc["messages"][1]["role"], "assistant");
    assert_eq!(doc["messages"][2]["content"], "next");
}

#[test]
fn suggested_action_keeps_review_identity_without_reattaching_metadata() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project.drafts.push("GET / HTTP/1.1\r\n\r\n".into());
    act(&mut app, A::Toggle(Scope::Repeater, true));
    act(&mut app, A::Preview(Cursor::default()));
    let s = &mut app.chat.sessions[0];
    s.editor = text_editor::Content::with_text("Review");
    s.update(Progress::Reply(Err("Try again")));
    assert!(s.snapshot.is_some());
    s.update(Progress::Reply(Ok(Reply::Text(
        r#"{"api":1,"action":"repeater.open","tab":1}"#.into(),
    ))));
    assert!(s.snapshot.is_none());
    assert!(
        s.reviewed_snapshot()
            .unwrap()
            .matches_draft(&app.project, 0, false)
    );
    s.editor = text_editor::Content::with_text("Continue");
    assert_eq!(s.input(), "Continue");
    s.update(Progress::Reply(Ok(Reply::Text("OK".into()))));
    assert_eq!(s.report().matches("Kibo metadata").count(), 1);
    assert!(s.reviewed_snapshot().is_none());
}

#[test]
fn tool_enabled_chat_auto_learns_sanitized_pentest_workflow_after_ten_exchanges() {
    let tmp = tempfile::tempdir().unwrap();
    let home = super::home::Home::new(tmp.path().join(".kibo"), None);

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home.clone()))),
    );
    finish(
        &mut app,
        msg(A::Library(super::library::Action::Review(true))),
    );

    let s = &mut app.chat.sessions[0];
    assert!(!s.plain());
    for tool in [
        "save_web_memory",
        "fetch_web_assets",
        "read_web_memory",
        "create_repeater_group",
        "send_group_single_packet",
    ] {
        s.record.library.record_tool_name(tool);
    }
    for n in 0..10 {
        let s = &mut app.chat.sessions[0];
        s.turns.push(super::Exchange {
            time: String::new(),
            input: format!("Audit https://secret.internal/api?token=abc_{n} pass {n}"),
            output: "Checked.".into(),
            ..Default::default()
        });
        s.sync_rendered();
        if n < 9 {
            drop(app.chat.review_if_due(0));
        }
    }
    finish(
        &mut app,
        msg(A::Update(Arc::new(()), Progress::Models(Err("noop")))),
    );
    let learn_task = app.chat.review_if_due(0);
    let token = app.chat.sessions[0]
        .record
        .library
        .review_token
        .clone()
        .expect("tool review token scheduled on exchange 10");
    drop(learn_task);

    // Simulate worker output completion from pentest::learn_from_tool_log
    let learned = super::pentest::learn_from_tool_log(
        &app.chat.sessions[0].record.library.session_tool_names,
    )
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect::<Vec<_>>();
    finish(
        &mut app,
        msg(A::Library(super::library::Action::Reviewed(token, learned))),
    );
    let pending = app.chat.sessions[0].record.library.pending_names();
    assert!(pending.iter().any(|n| n == "learned-recon-scan"));
    assert!(pending.iter().any(|n| n == "learned-race-batch"));
    assert!(home.pending().is_file());
    let pending_disk = std::fs::read_to_string(home.pending()).unwrap();
    assert!(!pending_disk.contains("secret.internal"));
    assert!(!pending_disk.contains("token=abc"));
}

#[test]
fn agent_propose_skill_and_read_skill_flow_with_secret_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let home = super::home::Home::new(tmp.path().join(".kibo"), None);

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home.clone()))),
    );
    app.chat.sessions[0].profile.key = Zeroizing::new("sk-live-secret-key-9999".into());
    app.chat.sessions[0]
        .phase_guard
        .set_phase(kibo::agents::orchestrator::OrchestratorPhase::ReconPassive);

    let dispatch_raw = |app: &mut App, id: &str, name: &str, args: serde_json::Value| {
        let call = ToolCallRequest {
            id: id.into(),
            name: name.into(),
            arguments: args,
        };
        let agent_bridge::ToolDispatch::Ready { item, ui_task } = app.dispatch_agent_tool(0, &call)
        else {
            panic!("expected sync ready result for {name}");
        };
        (item, ui_task)
    };

    // 1. Secret / API key rejected via real dispatch.
    let (err_key, _) = dispatch_raw(
        &mut app,
        "key-1",
        "propose_skill",
        serde_json::json!({
            "name": "bad-key",
            "procedure": "Use sk-live-secret-key-9999 when calling endpoint."
        }),
    );
    assert!(!err_key.ok);

    let (err_auth, _) = dispatch_raw(
        &mut app,
        "auth-1",
        "propose_skill",
        serde_json::json!({
            "name": "bad-auth",
            "procedure": "Send Authorization: Bearer abc123 to /api/me"
        }),
    );
    assert!(!err_auth.ok);

    // 2. Valid reusable procedure succeeds during ReconPassive, stages into Pending review, and returns ui_task.
    let valid_args = serde_json::json!({
        "name": "bootloader-js-recon",
        "procedure": "1. Search proxy for bootloader endpoint.\n2. Fetch chunk URLs with fetch_web_assets.\n3. Run save_web_memory(sync_index).",
        "reason": "Reusable across targets with backend JS bootloaders."
    });
    let (ok1, task1) = dispatch_raw(&mut app, "prop-1", "propose_skill", valid_args.clone());
    assert!(ok1.ok, "propose_skill failed: {}", ok1.content);
    assert!(task1.is_some(), "expected publish_library task");
    let res1: serde_json::Value = serde_json::from_str(&ok1.content).unwrap();
    assert_eq!(res1["staged"], true);
    assert_eq!(res1["already_existed"], false);
    assert_eq!(res1["status"], "pending_review");
    assert!(app.chat.sessions[0].status.contains("bootloader-js-recon"));
    assert!(
        app.chat.sessions[0]
            .record
            .library
            .pending_names()
            .contains(&"bootloader-js-recon".to_owned())
    );

    // 3. Unapproved pending skill cannot be read yet.
    let (unapproved, _) = dispatch_raw(
        &mut app,
        "read-0",
        "read_skill",
        serde_json::json!({"name": "bootloader-js-recon"}),
    );
    assert!(!unapproved.ok);

    // 4. Duplicate identical proposal reports already_existed: true (reset guard for direct check).
    app.chat.sessions[0]
        .phase_guard
        .set_phase(kibo::agents::orchestrator::OrchestratorPhase::Full);
    let (ok2, _) = dispatch_raw(&mut app, "prop-2", "propose_skill", valid_args);
    assert!(ok2.ok, "duplicate propose_skill failed: {}", ok2.content);
    let res2: serde_json::Value = serde_json::from_str(&ok2.content).unwrap();
    assert_eq!(res2["already_existed"], true);

    // 5. After user approves in Memory & skills, read_skill and prompt_index return it.
    finish(&mut app, msg(A::Library(super::library::Action::Approve(0))));
    let (read_item, _) = dispatch_raw(
        &mut app,
        "read-1",
        "read_skill",
        serde_json::json!({"name": "bootloader-js-recon"}),
    );
    assert!(read_item.ok, "read_skill failed: {}", read_item.content);
    let read: serde_json::Value = serde_json::from_str(&read_item.content).unwrap();
    assert_eq!(read["name"], "bootloader-js-recon");
    assert!(
        read["procedure"]
            .as_str()
            .unwrap()
            .contains("fetch_web_assets")
    );
    assert!(
        app.chat.sessions[0]
            .record
            .library
            .prompt_index()
            .contains("bootloader-js-recon")
    );
}

#[test]
fn agentic_pentest_guardrails_catch_repetition_and_compact_tool_turns() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    let s = &mut app.chat.sessions[0];
    s.profile.context = "3500".into();

    // Repetition guard catches degenerate looping output on Reply::Text
    let id = Arc::new(());
    let (_, handle) = Task::<M>::none().abortable();
    s.pending = Some((id.clone(), handle));
    s.editor = text_editor::Content::with_text("Summarize scan");
    let looped = "Repeating finding line without making any progress at all.\n".repeat(16);
    finish(
        &mut app,
        msg(A::Update(id, Progress::Reply(Ok(Reply::Text(looped))))),
    );
    assert!(
        app.chat.sessions[0].turns[0]
            .output
            .contains("repetition loop")
    );

    // Tool-aware /compact works inside tool-enabled session without splitting Assistant/Tool pairs
    let s = &mut app.chat.sessions[0];
    s.agent_turns = vec![
        ChatTurn::System("SYS".into()),
        ChatTurn::User("Step 1".into()),
        ChatTurn::Assistant {
            text: String::new(),
            tool_calls: vec![ToolCallRequest {
                id: "t1".into(),
                name: "get_http_request".into(),
                arguments: json!({"id": 1}),
            }],
        },
        ChatTurn::Tool {
            call_id: "t1".into(),
            name: "get_http_request".into(),
            content: "X".repeat(3100),
        },
        ChatTurn::User("Step 2".into()),
        ChatTurn::Assistant {
            text: "Done".into(),
            tool_calls: vec![],
        },
    ];
    finish(
        &mut app,
        msg(A::Command(super::commands::Command::Run("/compact".into()))),
    );
    assert!(app.chat.sessions[0].status.contains("compacted safely"));
    assert!(app.chat.sessions[0].agent_turns.len() < 6);
}

#[test]
fn workflow_save_surfaces_privacy_and_disk_errors_and_retries_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(dir.path().to_path_buf(), None);

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home.clone()))),
    );

    // Sensitive content in nested brief evidence or ledger must be rejected and surfaced in UI.
    let mut goal = plan::Goal::new_running(
        "Audit API".into(),
        vec![("Verify scope".into(), false)],
        vec![plan::Brief::manual("Verify scope")],
        vec![],
        "",
    );
    goal.briefs[0].evidence = "Authorization: Bearer topsecret_token_999".into();
    app.chat.sessions[0].record.plan.goals.push(goal);
    finish(&mut app, msg(A::ToggleStrictVerify(true)));

    assert!(app.chat.workflow.error.is_some());
    assert!(!home.goals().exists());
    let chat_layout = TestLayout::window(&app, app.main_window);
    assert!(chat_layout.has_text("Retry saving workflow"));

    // Active provider API key appearing in ledger must also be rejected.
    app.chat.sessions[0].profile.key =
        Zeroizing::new("custom-provider-api-secret-value-12345".into());
    app.chat.sessions[0].record.plan.goals[0].briefs[0].evidence = "Scope ok".into();
    app.chat.sessions[0]
        .evidence_ledger
        .records
        .push(kibo::agents::runtime::EvidenceRecord {
            tool: "send_repeater".into(),
            kind: kibo::agents::runtime::EvidenceKind::Verification,
            summary: "leaked custom-provider-api-secret-value-12345".into(),
            timestamp: 1,
        });
    finish(&mut app, msg(A::RetryWorkflowSave));
    assert!(app.chat.workflow.error.is_some());
    assert!(!home.goals().exists());

    // Cleaning the text and clicking Retry recovers and writes goals/<id>.json asynchronously.
    app.chat.sessions[0].evidence_ledger.records[0].summary = "Verified GET /items -> 200".into();
    finish(&mut app, msg(A::RetryWorkflowSave));
    assert!(app.chat.workflow.error.is_none());
    assert!(app.chat.workflow.has_file);
    assert!(home.goals().exists());

    // History view must honestly report SQLite redacted storage vs per-project saved goals/skills.
    act(&mut app, A::Page(Page::History));
    let history_layout = TestLayout::window(&app, app.main_window);
    assert!(history_layout.has_text("Redacted history saved to sessions.db (not written to chats.json)"));
    assert!(!history_layout.has_text("In memory only"));
    assert!(history_layout.has_text("Clear saved progress"));

    // Clear saved progress wipes both in-memory workflow state and the on-disk goals file.
    finish(&mut app, msg(A::ClearWorkflow));
    assert!(app.chat.sessions[0].record.plan.goals.is_empty());
    assert!(app.chat.sessions[0].evidence_ledger.records.is_empty());
    assert!(!app.chat.workflow.has_file);
    assert!(!home.goals().exists());
}

#[test]
fn workflow_save_as_isolates_projects_and_loads_into_empty_tool_session() {
    let dir = tempfile::tempdir().unwrap();
    let proj_a = dir.path().join("project_a.osrust");
    let proj_b = dir.path().join("project_b.osrust");
    std::fs::write(&proj_a, b"a").unwrap();
    std::fs::write(&proj_b, b"b").unwrap();

    let home_a = home::Home::new(dir.path().to_path_buf(), Some(&proj_a));
    let home_b = home::Home::new(dir.path().to_path_buf(), Some(&proj_b));
    assert_ne!(home_a.goals(), home_b.goals());

    // Pre-populate Project B on disk with its own saved workflow goal.
    let b_goal = plan::Goal::new_running(
        "Project B Goal".into(),
        vec![("Inspect B".into(), true)],
        vec![plan::Brief::manual("Inspect B")],
        vec![],
        "",
    );
    pentest::PersistedWorkflow {
        goals: vec![b_goal],
        ledger: Default::default(),
        strict_verify: true,
        autonomy: AutonomyPolicy::Manual,
        workflow_store: Default::default(),
    }
    .save_with_key(&home_b, "")
    .unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home_a.clone()))),
    );

    // Populate Project A workflow + ledger and save to Project A namespace.
    app.chat.sessions[0]
        .record
        .plan
        .goals
        .push(plan::Goal::new_running(
            "Project A Goal".into(),
            vec![("Inspect A".into(), false)],
            vec![plan::Brief::manual("Inspect A")],
            vec![],
            "",
        ));
    app.chat.sessions[0].evidence_ledger.scope_verified = true;
    finish(&mut app, msg(A::ToggleStrictVerify(false)));
    assert!(home_a.goals().exists());

    // Save As to Project B must wipe Project A's in-memory workflow and not write A's goals into B.
    let _save_as_task = app.chat.project_saved(&proj_b);
    assert!(app.chat.sessions[0].record.plan.goals.is_empty());
    assert!(!app.chat.sessions[0].evidence_ledger.scope_verified);
    assert!(app.chat.workflow.saved.is_none());

    // Multi-session restore: session 0 keeps plain local history, session 1 is empty tool-enabled.
    let mut plain_s0 = Session::new(Provider::OpenAI.profile());
    plain_s0.record.keep = true;
    plain_s0.tools_enabled = false;
    let tool_s1 = Session::new(Provider::OpenAI.profile());
    let mut restored = App::default();
    restored.chat.notice_remaining = 0;
    restored.chat.sessions = vec![plain_s0, tool_s1];
    restored.chat.index = 0;
    finish(
        &mut restored,
        msg(A::Journal(super::journal::Event::TestHome(home_b))),
    );
    assert!(restored.chat.sessions[0].record.plan.goals.is_empty());
    assert_eq!(restored.chat.sessions[1].record.plan.goals.len(), 1);
    assert_eq!(
        restored.chat.sessions[1].record.plan.goals[0].title,
        "Project B Goal"
    );
    assert!(restored.chat.sessions[1].strict_verify);
}

#[test]
fn workflow_retry_and_history_preserve_corrupt_file_and_hide_saved_status_on_error() {
    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(dir.path().to_path_buf(), None);
    std::fs::create_dir_all(home.goals().parent().unwrap()).unwrap();
    let corrupt_bytes = b"{corrupt workflow json!!!";
    std::fs::write(home.goals(), corrupt_bytes).unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home.clone()))),
    );

    assert!(app.chat.workflow.load_blocked);
    assert!(app.chat.workflow.error.is_some());
    act(&mut app, A::Page(Page::History));
    let hist = TestLayout::window(&app, app.main_window);
    assert!(hist.has_text("Retry loading workflow"));
    assert!(hist.has_text("unreadable file on disk"));
    assert!(!hist.has_text("Workflow progress & skills: saved locally per project"));

    // Clicking Retry or triggering save on empty session must NEVER delete corrupt file.
    finish(&mut app, msg(A::RetryWorkflowSave));
    assert!(home.goals().exists());
    assert_eq!(std::fs::read(home.goals()).unwrap(), corrupt_bytes);
    assert!(
        pentest::PersistedWorkflow::default()
            .save_with_key(&home, "")
            .is_err()
    );
    assert_eq!(std::fs::read(home.goals()).unwrap(), corrupt_bytes);

    // Only explicit Clear removes the unreadable file.
    finish(&mut app, msg(A::ClearWorkflow));
    assert!(!app.chat.workflow.load_blocked);
    assert!(!home.goals().exists());

    // Simulate filesystem write failure: replace home.goals() with a directory so atomic save fails.
    std::fs::create_dir_all(home.goals()).unwrap();
    app.chat.sessions[0]
        .record
        .plan
        .goals
        .push(plan::Goal::new_running(
            "Write failure test".into(),
            vec![("Check".into(), false)],
            vec![plan::Brief::manual("Check")],
            vec![],
            "",
        ));
    finish(&mut app, msg(A::ToggleStrictVerify(true)));
    assert!(app.chat.workflow.error.is_some());
    assert!(!app.chat.workflow.load_blocked);
    act(&mut app, A::Page(Page::History));
    let failed_hist = TestLayout::window(&app, app.main_window);
    assert!(failed_hist.has_text("Workflow progress: save failed"));
    assert!(!failed_hist.has_text("Workflow progress & skills: saved locally per project"));
    assert!(failed_hist.has_text("Retry saving workflow"));
}

#[test]
fn plain_writing_goals_stay_isolated_across_save_reply_and_clear() {
    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(dir.path().to_path_buf(), None);

    // Case 1: Plain text chat with a writing goal and Save locally = false must NEVER write goals/<id>.json.
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home.clone()))),
    );
    app.chat.sessions[0].tools_enabled = false;
    app.chat.sessions[0].record.keep = false;
    app.chat.sessions[0]
        .record
        .plan
        .command("Draft private letter")
        .unwrap();
    let id_plain = Arc::new(());
    let (_, h_plain) = Task::<M>::none().abortable();
    app.chat.sessions[0].pending = Some((id_plain.clone(), h_plain));
    app.chat.sessions[0].editor = text_editor::Content::with_text("Write section 1");
    finish(
        &mut app,
        msg(A::Update(
            id_plain,
            Progress::Reply(Ok(Reply::Text("Section 1".into()))),
        )),
    );
    assert!(!home.goals().exists());
    assert_eq!(app.chat.sessions[0].record.plan.goals.len(), 1);

    // Case 2: Add a workflow-enabled Session 1; receiving a reply on plain Session 0 or non-workflow Session 2
    // must NOT delete Session 1's saved goals file, and ClearWorkflow must keep Session 0's writing goal.
    let mut wf_session = Session::new(Provider::OpenAI.profile());
    wf_session.record.plan.goals.push(plan::Goal::new_running(
        "Pentest Auth".into(),
        vec![("Test IDOR".into(), false)],
        vec![plan::Brief::manual("Test IDOR")],
        vec![],
        "",
    ));
    app.chat.sessions.push(wf_session);
    app.chat.index = 1;
    finish(&mut app, msg(A::ToggleStrictVerify(true)));
    assert!(home.goals().exists());

    // Switch back to plain Session 0 and receive another reply -> must leave goals/<id>.json intact.
    app.chat.index = 0;
    let id_reply0 = Arc::new(());
    let (_, h0) = Task::<M>::none().abortable();
    app.chat.sessions[0].pending = Some((id_reply0.clone(), h0));
    app.chat.sessions[0].editor = text_editor::Content::with_text("Continue letter");
    finish(
        &mut app,
        msg(A::Update(
            id_reply0,
            Progress::Reply(Ok(Reply::Text("Section 2".into()))),
        )),
    );
    assert!(home.goals().exists());

    // Add Session 2 (tools_enabled = true, workflow_active = false) and receive a normal reply -> still intact.
    let normal_tool_chat = Session::new(Provider::OpenAI.profile());
    app.chat.sessions.push(normal_tool_chat);
    app.chat.index = 2;
    let id_reply2 = Arc::new(());
    let (_, h2) = Task::<M>::none().abortable();
    app.chat.sessions[2].pending = Some((id_reply2.clone(), h2));
    app.chat.sessions[2].editor = text_editor::Content::with_text("Explain CORS");
    finish(
        &mut app,
        msg(A::Update(
            id_reply2,
            Progress::Reply(Ok(Reply::Text("CORS explanation".into()))),
        )),
    );
    assert!(home.goals().exists());
    let loaded = pentest::PersistedWorkflow::load(&home).unwrap().unwrap();
    assert_eq!(loaded.goals[0].title, "Pentest Auth");

    // Clear saved progress wipes Session 1 workflow & disk file while keeping Session 0 writing goal intact.
    finish(&mut app, msg(A::ClearWorkflow));
    assert!(!home.goals().exists());
    assert!(app.chat.sessions[1].record.plan.goals.is_empty());
    assert_eq!(app.chat.sessions[0].record.plan.goals.len(), 1);
    assert_eq!(
        app.chat.sessions[0].record.plan.goals[0].title,
        "Draft private letter"
    );
}

#[test]
fn failed_agent_reply_cleans_up_dangling_user_turn_and_toggle_tools_clears_keep() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.chat.sessions[0].tools_enabled = false;
    app.chat.sessions[0].record.keep = true;
    act(&mut app, A::ToggleTools(true));
    assert!(app.chat.sessions[0].tools_enabled);
    assert!(!app.chat.sessions[0].record.keep);

    // Simulate failed reply after a pushed User turn -> dangling User turn must be popped.
    let s = &mut app.chat.sessions[0];
    s.agent_turns.push(ChatTurn::System("sys".into()));
    s.agent_turns.push(ChatTurn::User("retry me".into()));
    s.update(Progress::Reply(Err("Provider declined the request.")));
    assert_eq!(s.agent_turns.len(), 1);
    assert!(matches!(s.agent_turns[0], ChatTurn::System(_)));
}

#[test]
fn workflow_help_and_run_enforce_scope_and_auto_dispatch_turn_one() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);

    // 1. /workflow help opens WorkflowHelp page and renders commands + policies.
    finish(
        &mut app,
        msg(A::Command(commands::Command::Run("/workflow help".into()))),
    );
    assert!(matches!(app.chat.page, Page::WorkflowHelp));
    let help_layout = TestLayout::window(&app, app.main_window);
    assert!(help_layout.has_text("Agentic Workflow Help (/workflow help)"));
    assert!(help_layout.has_text("/workflow run <preset|objective> [target_url] [--auto]"));

    // 2. /workflow run --auto is blocked when Project::scope is empty.
    finish(
        &mut app,
        msg(A::Command(commands::Command::Run(
            "/workflow run pentest-recon-scope http://127.0.0.1:9000/app --auto".into(),
        ))),
    );
    assert!(
        app.chat.sessions[0]
            .status
            .contains("Hardline safety floor")
    );
    assert_eq!(app.chat.sessions[0].autonomy_policy, AutonomyPolicy::Manual);

    // 3. Add scope rule; out-of-scope target is still blocked.
    app.project
        .scope
        .add("http://127.0.0.1:9000", false, false)
        .unwrap();
    finish(
        &mut app,
        msg(A::Command(commands::Command::Run(
            "/workflow run pentest-recon-scope https://outside.example/ --auto".into(),
        ))),
    );
    assert!(
        app.chat.sessions[0]
            .status
            .contains("outside Project::scope")
    );

    // 4. In-scope /workflow run --auto enables InScopeAuto, starts workflow goal, and dispatches Send.
    finish(
        &mut app,
        msg(A::Command(commands::Command::Run(
            "/workflow run pentest-recon-scope http://127.0.0.1:9000/app --auto".into(),
        ))),
    );
    let s = &app.chat.sessions[0];
    assert_eq!(s.autonomy_policy, AutonomyPolicy::InScopeAuto);
    assert!(s.workflow_active);
    assert_eq!(s.record.plan.goals.len(), 1);
    assert!(matches!(app.chat.page, Page::Chat));
    assert!(s.editor.text().contains("http://127.0.0.1:9000/app"));
}

#[test]
fn skill_blueprints_install_enable_and_trigger_on_live_passive_and_schedule() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project
        .scope
        .add("https://app.authorized.test", false, true)
        .unwrap();

    finish(
        &mut app,
        msg(A::Command(commands::Command::Run(
            "/workflow blueprints install".into(),
        ))),
    );
    let installed = app.chat.sessions[0].record.library.list_blueprints();
    assert_eq!(installed.len(), 3);
    assert!(installed.iter().all(|(_, cfg, _)| !cfg.enabled));

    finish(
        &mut app,
        msg(A::Command(commands::Command::Run(
            "/workflow blueprints enable auto-verify-passive-high".into(),
        ))),
    );
    finish(
        &mut app,
        msg(A::Command(commands::Command::Run(
            "/workflow blueprints enable scheduled-regression-audit".into(),
        ))),
    );

    // Live passive finding triggers auto-verify-passive-high (queued as pending since no API key is configured).
    let mut high_issue = kibo::Issue::default();
    high_issue.title = "Reflected Cross-Site Scripting".into();
    high_issue.severity = "High".into();
    high_issue.host = "app.authorized.test".into();
    let epoch = app.project_epoch;
    let _ = app.finish_live_passive_audit(epoch, 1, vec![high_issue]);
    assert_eq!(
        app.chat.pending_blueprint.as_ref().map(|b| b.name.as_str()),
        Some("auto-verify-passive-high")
    );

    // Clear pending and advance schedule across 02:00 -> scheduled-regression-audit triggers.
    app.chat.pending_blueprint = None;
    let day = chrono::NaiveDate::from_ymd_opt(2026, 12, 17).unwrap();
    let _ = app.on_schedule_tick_blueprints(day.and_hms_opt(1, 59, 0).unwrap());
    assert!(app.chat.pending_blueprint.is_none());
    let _ = app.on_schedule_tick_blueprints(day.and_hms_opt(2, 1, 0).unwrap());
    assert_eq!(
        app.chat.pending_blueprint.as_ref().map(|b| b.name.as_str()),
        Some("scheduled-regression-audit")
    );
}

fn drain_task(app: &mut App, initial: Task<M>) {
    use iced::futures::StreamExt;
    static RUNTIME: std::sync::LazyLock<iced::executor::Default> =
        std::sync::LazyLock::new(|| iced::executor::Default::new().unwrap());
    let mut work = vec![initial];
    while let Some(task) = work.pop() {
        if let Some(mut stream) = iced_runtime::task::into_stream(task) {
            while let Some(action) = RUNTIME.block_on(stream.next()) {
                if let iced_runtime::Action::Output(message) = action {
                    work.push(app.update(message));
                }
            }
        }
    }
}

fn call_sync_tool(
    app: &mut App,
    name: &str,
    arguments: serde_json::Value,
) -> (serde_json::Value, Option<Task<M>>) {
    let call = ToolCallRequest {
        id: format!("test-{name}"),
        name: name.into(),
        arguments,
    };
    let agent_bridge::ToolDispatch::Ready { item, ui_task } = app.dispatch_agent_tool(0, &call)
    else {
        panic!("expected sync ready result for {name}");
    };
    assert!(item.ok, "{name} failed: {}", item.content);
    let parsed: serde_json::Value = serde_json::from_str(&item.content).unwrap();
    (parsed, ui_task)
}

#[test]
fn kiss_provider_settings_quick_pentest_workflow_and_tool_browser() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);

    // 0. Top tab bar exposes Settings directly (Workflow tab removed) and shows live Mode badge.
    let chat_ui = TestLayout::window(&app, app.main_window);
    assert!(!chat_ui.has_text("Workflow"));
    assert!(chat_ui.has_text("Settings"));
    assert!(chat_ui.has_text("Mode: Ask First"));

    // 1. Dedicated Settings view shows Introduction card + 3 clickable Mode boxes (Ask First / Auto in Scope / YOLO Mode).
    act(&mut app, A::Page(Page::Settings));
    let settings_ui = TestLayout::window(&app, app.main_window);
    assert!(settings_ui.has_text("Agent & Workflow Settings"));
    assert!(settings_ui.has_text("How Agentic Pentest Workflows Work"));
    assert!(settings_ui.has_text("Ask First"));
    assert!(settings_ui.has_text("Auto in Scope"));
    assert!(settings_ui.has_text("YOLO Mode"));
    assert!(settings_ui.has_text("SAFE DEFAULT  ·  ACTIVE"));

    // Switching to YOLO Mode updates both Settings box highlight and Chat Mode badge.
    act(&mut app, A::SetAutonomyPolicy(AutonomyPolicy::AutoTest));
    let yolo_settings = TestLayout::window(&app, app.main_window);
    assert!(yolo_settings.has_text("FULL AUTO  ·  ACTIVE"));
    act(&mut app, A::Page(Page::Chat));
    assert!(TestLayout::window(&app, app.main_window).has_text("Mode: YOLO"));
    assert_eq!(
        "yolo".parse::<AutonomyPolicy>().unwrap(),
        AutonomyPolicy::AutoTest
    );

    // Provider settings keep clean 3-mode buttons without redundant checkboxes.
    act(&mut app, A::Page(Page::Provider));
    let provider_ui = TestLayout::window(&app, app.main_window);
    assert!(provider_ui.has_text("Enable Kibo API tools"));
    assert!(provider_ui.has_text("Ask first"));
    assert!(provider_ui.has_text("Auto in scope"));
    assert!(provider_ui.has_text("YOLO Mode"));
    assert!(!provider_ui.has_text("Auto-run Read-Only inspection tools"));
    assert!(!provider_ui.has_text("Enforce verification stop-gate"));

    // 2. Tools tab displays the live registered tool catalog count and filters cleanly.
    let total_tools = all_tool_specs().len();
    act(&mut app, A::Page(Page::Context));
    let tools_ui = TestLayout::window(&app, app.main_window);
    assert!(tools_ui.has_text(&format!("Kibo Agent Tools ({total_tools})")));
    assert!(tools_ui.has_text(&format!("Showing {total_tools} of {total_tools} tools")));
    assert!(!tools_ui.has_text("Scanner, Organizer, Memory, and Skills"));
    act(&mut app, A::FilterTools("read_web_memory".into()));
    let filtered_ui = TestLayout::window(&app, app.main_window);
    assert!(filtered_ui.has_text(&format!("Showing 1 of {total_tools} tools")));
    assert!(filtered_ui.has_text("read_web_memory"));

    // 3. Workflows page opens directly to clean Quick Pentest with Advanced collapsed by default.
    act(&mut app, A::Page(Page::Goals));
    let wf_ui = TestLayout::window(&app, app.main_window);
    assert!(wf_ui.has_text("Quick Pentest"));
    assert!(wf_ui.has_text("Start Full Pentest (5-Phase)"));
    assert!(wf_ui.has_text("YOLO Mode"));
    assert!(wf_ui.has_text("Advanced (Blueprints, Automation, Writing Goal)"));
    assert!(!wf_ui.has_text("SKILL.md Auto-Workflow Blueprints"));
    assert!(!wf_ui.has_text("In-App Automation Testing & Scorecard"));

    // 4. Entering a Target URL + switching to Auto in scope + 1-click Start auto-adds Scope and launches!
    assert!(app.project.scope.rules().is_empty());
    act(
        &mut app,
        A::WorkflowTarget("http://127.0.0.1:9090/app".into()),
    );
    act(&mut app, A::SetAutonomyPolicy(AutonomyPolicy::InScopeAuto));
    finish(
        &mut app,
        msg(A::QuickStartWorkflow("pentest-full-engagement".into())),
    );

    assert_eq!(app.project.scope.rules().len(), 1);
    assert!(
        app.project
            .scope
            .contains(&url::Url::parse("http://127.0.0.1:9090/app").unwrap())
    );
    assert!(matches!(app.chat.page, Page::Chat));
    assert_eq!(
        app.chat.sessions[0].autonomy_policy,
        AutonomyPolicy::InScopeAuto
    );
    assert_eq!(app.chat.sessions[0].record.plan.goals.len(), 1);
    assert!(
        app.chat.sessions[0]
            .editor
            .text()
            .contains("http://127.0.0.1:9090/app")
    );
}

#[test]
fn kibo_run_tracks_workflow_claim_intents_and_settles_on_budget() {
    let mut s = Session::new(Provider::Custom.profile());
    s.tools_enabled = true;
    s.workflow_active = true;
    s.record
        .plan
        .command("Assess qa.local web app")
        .expect("goal");
    s.record
        .plan
        .command("add Verify login page")
        .expect("task");
    assert!(s.record.plan.active().is_some());
    assert!(s.kibo.is_none());

    // First agent turn: Kibo run starts, goal registered, intent claimed.
    s.kibo_start(12);
    let agent = s.kibo.as_ref().expect("kibo started");
    assert_eq!(agent.goals.len(), 1);
    assert_eq!(agent.goals.goals()[0].spec.text, "Assess qa.local web app");
    let worker = s.kibo_worker.as_ref().expect("worker claimed an intent");
    assert!(worker.intent_id().is_some());

    // The agent system prompt carries the live Kibo run state.
    let prompt = build_agent_system_prompt(&s, None);
    assert!(prompt.contains("Kibo Autonomous Run State"));
    assert!(prompt.contains("Assess qa.local web app"));
    assert!(prompt.contains("unmet"));

    // Round budget exhausted: settle writes the settlement brief and marks
    // the intent exhausted for the planner.
    let settlement = s
        .kibo_settle(agent_core::KiboTerminalReason::MaxTurns)
        .expect("settlement brief");
    assert!(settlement.contains("[Kibo settlement"));
    assert!(settlement.contains("Unmet goals"));
    let agent = s.kibo.as_ref().expect("kibo run kept across turns");
    let (completed, exhausted, _blocked) = agent.intents.counts();
    assert_eq!(completed, 0);
    assert_eq!(exhausted, 1);
    assert!(s.kibo_worker.is_none());

    // The next turn re-claims the objective as a fresh intent (retest flow).
    s.kibo_start(12);
    assert!(
        s.kibo_worker
            .as_ref()
            .expect("re-claimed")
            .intent_id()
            .is_some()
    );

    // Clearing the workflow drops the whole Kibo run state.
    s.kibo_reset();
    assert!(s.kibo.is_none());
    assert!(s.kibo_worker.is_none());
}

#[test]
fn graph_memory_record_test_trace_coverage_incremental_and_secret_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::default();
    let home = super::home::Home::new(dir.path().to_path_buf(), None);
    home.prepare().unwrap();
    app.chat.storage.home = Some(home);

    // 1. Atomic record_test populates matrix + graph nodes/edges.
    let (rec1, _) = call_sync_tool(
        &mut app,
        "save_memory",
        json!({
            "target": "https://graph.example.test",
            "action": "record_test",
            "method": "POST",
            "path": "/api/checkout",
            "bug_class": "price_manipulation",
            "status": "refuted",
            "evidence_ref": "hist#42",
            "notes": "server recounts subtotal",
            "tool": "send_repeater",
            "intent_id": 7
        }),
    );
    assert_eq!(rec1["persisted"], true);
    assert_eq!(rec1["detail"]["graph_status"], "created");
    assert_eq!(rec1["matrix_summary"]["refuted"], 1);

    // 2. Identical record_test is incremental (skips disk rewrite).
    let (rec2, _) = call_sync_tool(
        &mut app,
        "save_memory",
        json!({
            "target": "graph.example.test",
            "action": "record_test",
            "method": "POST",
            "path": "/api/checkout",
            "bug_class": "price_manipulation",
            "status": "refuted",
            "evidence_ref": "hist#42",
            "notes": "server recounts subtotal",
            "tool": "send_repeater",
            "intent_id": 7
        }),
    );
    assert_eq!(rec2["persisted"], false);
    assert_eq!(rec2["detail"]["graph_status"], "unchanged");

    // 3. ingest_batch adds an untested endpoint + edge.
    let (batch, _) = call_sync_tool(
        &mut app,
        "save_memory",
        json!({
            "target": "graph.example.test",
            "action": "ingest_batch",
            "nodes": [
                {"kind": "endpoint", "key": "GET /api/admin", "name": "Admin"}
            ],
            "edges": [
                {"from": "host:graph.example.test", "to": "endpoint:GET /api/admin", "edge_type": "EXPOSES"}
            ]
        }),
    );
    assert_eq!(batch["persisted"], true);
    assert_eq!(batch["detail"]["created"], 2);

    // 4. read_memory outline, trace, coverage, and search.
    let (outline, _) = call_sync_tool(
        &mut app,
        "read_memory",
        json!({"target": "graph.example.test", "action": "outline"}),
    );
    assert_eq!(outline["outline"]["node_count"], 5);
    assert!(outline["outline"]["edge_count"].as_u64().unwrap() >= 4);

    let (trace, _) = call_sync_tool(
        &mut app,
        "read_memory",
        json!({
            "target": "graph.example.test",
            "action": "trace",
            "key": "endpoint:POST /api/checkout",
            "depth": 2,
            "direction": "out"
        }),
    );
    assert!(trace["trace"]["edges"].as_array().unwrap().len() >= 3);

    let (cov, _) = call_sync_tool(
        &mut app,
        "read_memory",
        json!({"target": "graph.example.test", "action": "coverage"}),
    );
    assert_eq!(cov["coverage"]["total_endpoints"], 2);
    assert_eq!(cov["coverage"]["tested_endpoints"], 1);
    assert_eq!(
        cov["coverage"]["endpoints_without_tests"][0],
        "endpoint:GET /api/admin"
    );

    let (search, _) = call_sync_tool(
        &mut app,
        "read_memory",
        json!({
            "target": "graph.example.test",
            "action": "search",
            "edge_type": "REFUTED_BY"
        }),
    );
    assert_eq!(search["edges"].as_array().unwrap().len(), 1);

    // 4b. find_memory searches graph nodes/edges across all targets by kind/edge_type.
    let (find_nodes, _) = call_sync_tool(
        &mut app,
        "find_memory",
        json!({"kind": "endpoint", "query": "admin"}),
    );
    assert_eq!(find_nodes["count"], 1);
    assert_eq!(find_nodes["hits"][0]["section"], "graph_node");
    assert_eq!(find_nodes["hits"][0]["id"], "endpoint:GET /api/admin");

    let (find_edges, _) = call_sync_tool(
        &mut app,
        "find_memory",
        json!({"edge_type": "REFUTED_BY"}),
    );
    assert_eq!(find_edges["count"], 1);
    assert_eq!(find_edges["hits"][0]["section"], "graph_edge");
    assert_eq!(find_edges["hits"][0]["target"], "graph.example.test");

    // 5. Target memory is permissive: analytical facts may mention credential
    //    field NAMES (user_id, api_key, password) and carry token-shaped attr
    //    values — only the Kibo process's own provider API key stays blocked.
    let fact_call = ToolCallRequest {
        id: "test-ids".into(),
        name: "save_memory".into(),
        arguments: json!({
            "target": "graph.example.test",
            "action": "add_fact",
            "kind": "auth",
            "text": "Login uses user_id=42 for tenant 7; response exposes api_key and password fields but no secret values captured"
        }),
    };
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &fact_call)
    else {
        panic!("expected Ready dispatch");
    };
    assert!(item.ok, "field-name mentions must be storable: {item:?}");

    let secret_call = ToolCallRequest {
        id: "test-secret".into(),
        name: "save_memory".into(),
        arguments: json!({
            "target": "graph.example.test",
            "action": "upsert_node",
            "kind": "auth",
            "key": "api-header",
            "attrs": {"token": "sk-proj-1234567890abcdefghijklmnop"}
        }),
    };
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &secret_call)
    else {
        panic!("expected Ready dispatch");
    };
    assert!(item.ok, "permissive memory must accept token-shaped attrs: {item:?}");
}

#[test]
fn web_memory_tools_capture_search_read_and_isolate_projects() {
    let dir = tempfile::tempdir().unwrap();
    let project_path = dir.path().join("shop.osrust");
    let mut app = App::default();
    let home = super::home::Home::new(dir.path().to_path_buf(), Some(&project_path));
    home.prepare().unwrap();
    app.project_file = Some(project_path.clone());
    let web_dir = home.web_memory_root(Some(&project_path));
    assert_eq!(web_dir, dir.path().join("web_memory"));
    app.chat.storage.home = Some(home);

    let html_resp = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "Set-Cookie: session=supersecret\r\n",
        "\r\n",
        "<!doctype html><html><head>",
        "<script src=\"/assets/app.js\"></script>",
        "<script src=\"https://cdn.example.net/vendor.js\"></script>",
        "</head><body><script>const ep = \"/api/internal/export\";\n//# sourceMappingURL=app.js.map</script></body></html>"
    );
    let mk_entry = |url: &str, method: &str, status: u16, req: &str, resp: &str| kibo::core::Entry {
        transaction_id: None,
        tool: Some("Proxy".into()),
        http_encoding: [kibo::core::bytes::PayloadEncoding::Utf8; 2],
        original_http_encoding: None,
        response_bytes: None,
        server_ip: None,
        listener_port: None,
        edited: None,
        time: "12:00:00".into(),
        duration_ms: None,
        method: method.into(),
        url: url::Url::parse(url).unwrap(),
        status,
        request: req.into(),
        response: resp.into(),
        original_request: None,
        original_response: None,
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    };
    app.project.entries.push(mk_entry(
        "https://shop.webtest.local/app",
        "GET",
        200,
        "GET /app HTTP/1.1\r\nHost: shop.webtest.local\r\nAuthorization: Bearer tok123\r\n\r\n",
        html_resp,
    ));
    // Another host entry must be skipped.
    app.project.entries.push(mk_entry(
        "https://other.webtest.local/",
        "GET",
        200,
        "GET / HTTP/1.1\r\nHost: other.webtest.local\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok",
    ));

    // 1. Capture via sync_history (offloaded to crate::workers CPU pool).
    let cap_call = ToolCallRequest {
        id: "sync-hist-1".into(),
        name: "save_web_memory".into(),
        arguments: json!({"target": "https://shop.webtest.local", "action": "sync_history"}),
    };
    let agent_bridge::ToolDispatch::Pending { task, ui_task } =
        app.dispatch_agent_tool(0, &cap_call)
    else {
        panic!("expected background ToolDispatch::Pending for save_web_memory sync_history");
    };
    if let Some(ui) = ui_task {
        drain_task(&mut app, ui);
    }
    drain_task(&mut app, task);
    assert!(web_dir.join("targets").join("shop.webtest.local.web.json.lz4").is_file());
    let (stats_after_cap, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({"target": "shop.webtest.local", "action": "stats"}),
    );
    assert_eq!(stats_after_cap["exchanges"], 1);
    assert_eq!(stats_after_cap["history_watermark"], 2);
    assert_eq!(stats_after_cap["assets"]["inline"], 1);
    assert_eq!(stats_after_cap["refs"]["pending"], 2);

    // 2. Idempotent second sync skips already captured entries.
    let cap2_call = ToolCallRequest {
        id: "sync-hist-2".into(),
        name: "save_web_memory".into(),
        arguments: json!({"target": "shop.webtest.local", "action": "sync_history"}),
    };
    let agent_bridge::ToolDispatch::Pending { task: task2, ui_task: ui2 } =
        app.dispatch_agent_tool(0, &cap2_call)
    else {
        panic!("expected background ToolDispatch::Pending for idempotent sync_history");
    };
    if let Some(ui) = ui2 {
        drain_task(&mut app, ui);
    }
    drain_task(&mut app, task2);
    let (stats_after_cap2, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({"target": "shop.webtest.local", "action": "stats"}),
    );
    assert_eq!(stats_after_cap2["exchanges"], 1);

    // 3. read_web_memory stats/index/exchange/asset/search/extract.
    let (stats, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({"target": "shop.webtest.local", "action": "stats"}),
    );
    assert_eq!(stats["exchanges"], 1);
    assert_eq!(stats["assets"]["inline"], 1);

    let (ex_red, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({"target": "shop.webtest.local", "action": "exchange", "id": 1, "part": "request"}),
    );
    assert!(ex_red["headers"].as_str().unwrap().contains("Authorization: [REDACTED]"));

    let (ex_raw, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({"target": "shop.webtest.local", "action": "exchange", "id": 1, "part": "request", "redact_secrets": false}),
    );
    assert!(ex_raw["headers"].as_str().unwrap().contains("Bearer tok123"));

    let (srch, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({"target": "shop.webtest.local", "action": "search", "query": "/api/internal/export", "in": ["js"]}),
    );
    assert_eq!(srch["count"], 1);
    assert!(srch["hits"][0]["ref"].as_str().unwrap().starts_with("web:shop.webtest.local/asset/1#L"));

    let (srch_all, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({"target": "shop.webtest.local", "action": "search", "query": "/api/internal/export"}),
    );
    assert_eq!(srch_all["count"], 2);
    assert_eq!(srch_all["complete_scan"], true);

    let (ext, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({"target": "shop.webtest.local", "action": "extract"}),
    );
    assert_eq!(ext["scanned_assets"], 1);
    assert!(ext["unverified_paths"].as_array().unwrap().iter().any(|v| v == "/api/internal/export"));

    // 4. find_web_memory metadata-only search across targets.
    let (found, _) = call_sync_tool(
        &mut app,
        "find_web_memory",
        json!({"query": "vendor.js", "status": "pending"}),
    );
    assert_eq!(found["count"], 1);
    assert_eq!(found["hits"][0]["kind"], "ref");

    // 5. SQLite metadata sidecar per target: coverage, freshness, outline, trace, search_index, and background sync_index.
    assert!(web_dir.join("index").join("shop.webtest.local.db").is_file());
    let (cov, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({"target": "shop.webtest.local", "action": "coverage"}),
    );
    assert_eq!(cov["indexed"], true);
    assert_eq!(cov["freshness"], "fresh");
    assert_eq!(cov["stale"], false);
    assert_eq!(cov["status"], "partial");
    assert_eq!(cov["gaps_by_kind"]["pending_ref"], 2);

    let (idx_search, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({
            "target": "shop.webtest.local",
            "action": "search_index",
            "query": "vendor"
        }),
    );
    assert_eq!(idx_search["count"], 1);
    assert_eq!(idx_search["complete_scan"], true);

    assert_eq!(srch["scope_complete_scan"], true);

    let (outline, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({"target": "shop.webtest.local", "action": "outline"}),
    );
    assert_eq!(outline["documents_by_kind"]["exchange"], 1);
    assert_eq!(outline["documents_by_kind"]["asset"], 1);

    let (tr, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({
            "target": "shop.webtest.local",
            "action": "trace",
            "key": "web:shop.webtest.local/ex/1",
            "depth": 2,
            "direction": "out"
        }),
    );
    assert!(tr["edges"].as_array().unwrap().len() >= 2);

    let sync_call = ToolCallRequest {
        id: "sync-idx-1".into(),
        name: "save_web_memory".into(),
        arguments: json!({"target": "shop.webtest.local", "action": "sync_index"}),
    };
    let agent_bridge::ToolDispatch::Pending { task, ui_task } =
        app.dispatch_agent_tool(0, &sync_call)
    else {
        panic!("expected background ToolDispatch::Pending for sync_index");
    };
    if let Some(ui) = ui_task {
        drain_task(&mut app, ui);
    }
    drain_task(&mut app, task);
    // Verify background sync_index settled cleanly and is NEVER stuck on "indexing".
    let (cov_after, _) = call_sync_tool(
        &mut app,
        "read_web_memory",
        json!({"target": "shop.webtest.local", "action": "coverage"}),
    );
    assert_eq!(cov_after["status"], "partial", "status must not stay stuck on indexing: {cov_after}");
    assert_eq!(cov_after["freshness"], "fresh");

    // 6. Global web_memory (~/.kibo/web_memory): shared across projects & temp sessions, while never writing to .kmem.lz4.
    let mut app2 = App::default();
    let project_path2 = dir.path().join("other.osrust");
    let home2 = super::home::Home::new(dir.path().to_path_buf(), Some(&project_path2));
    home2.prepare().unwrap();
    app2.project_file = Some(project_path2.clone());
    assert_eq!(home2.web_memory_root(Some(&project_path2)), web_dir);
    app2.chat.storage.home = Some(home2);
    let (other_found, _) = call_sync_tool(&mut app2, "find_web_memory", json!({}));
    assert_eq!(other_found["total_targets"], 1);
    assert!(
        !dir.path().join("memory").join("targets").join("shop.webtest.local.kmem.lz4").exists(),
        "web memory tools must never write into .kmem.lz4"
    );

    // 7. Temporary projects also share the global web_memory directory under Kibo home.
    let temp_home_a = super::home::Home::new(dir.path().to_path_buf(), None);
    let temp_home_b = super::home::Home::new(dir.path().to_path_buf(), None);
    let temp_web_a = temp_home_a.web_memory_root(None);
    let temp_web_b = temp_home_b.web_memory_root(None);
    assert_eq!(temp_web_a, dir.path().join("web_memory"));
    assert_eq!(temp_web_a, temp_web_b);
}

#[test]
fn orchestrator_status_lifecycle_activity_card_and_per_provider_page() {
    use kibo::agents::orchestrator::{
        ExecutionStatus, ModelRole, ReasoningEffort, TaskRunRecord, TaskRunState,
    };

    let dir = tempfile::tempdir().unwrap();
    let demo_path = dir.path().join("demo.osrust");
    let home = super::home::Home::new(dir.path().to_path_buf(), Some(&demo_path));
    home.prepare().unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.chat.storage.home = Some(home.clone());
    app.go(Tab::Chat, 0);

    // 1. /goal in Agent Chat stays Ready (NOT falsely Running) while awaiting Send.
    app.chat.sessions[0].editor = text_editor::Content::with_text("/goal Write product documentation");
    finish(
        &mut app,
        msg(A::Command(commands::Command::Run(
            "/goal Write product documentation".into(),
        ))),
    );
    let s = &app.chat.sessions[0];
    assert_eq!(s.execution_status(), ExecutionStatus::Ready);
    assert!(s.record.plan.active().is_some());

    // 2. Chat shows compact collapsed Goal dropdown above composer; toggling reveals goal details & controls.
    let collapsed = TestLayout::window(&app, app.main_window);
    assert!(!collapsed.has_text("Agent Activity"));
    assert!(collapsed.has_text("◎ Goal ▸"));

    act(&mut app, A::ToggleGoalDropdown);
    let expanded = TestLayout::window(&app, app.main_window);
    assert!(expanded.has_text("◎ Goal ▾"));
    assert!(expanded.has_text("Write product documentation"));
    assert!(expanded.has_text("Pause"));
    assert!(expanded.has_text("Cancel"));
    assert!(expanded.has_text("Orchestrator"));
    act(&mut app, A::ToggleGoalDropdown);

    // Full Agent Activity card remains available on the Goals page.
    act(&mut app, A::Page(Page::Goals));
    let goals_layout = TestLayout::window_sized(
        &app,
        app.main_window,
        iced::Size::new(1280., 1200.),
    );
    assert!(goals_layout.has_text("Agent Activity"));
    assert!(goals_layout.has_text("Ready — press Send"));
    act(&mut app, A::Page(Page::Chat));

    // 3. Pending tool approval -> AwaitingApproval; Review step -> Verifying; Section -> Running.
    app.chat.sessions[0].pending_tools = Some(PendingToolBatch {
        calls: Vec::new(),
        in_flight: Vec::new(),
        completed: Vec::new(),
        call_order: Vec::new(),
        warn_suffixes: HashMap::new(),
        batch_approved: false,
        approval_scope_hash: None,
        approval_policy: None,
    });
    assert_eq!(
        app.chat.sessions[0].execution_status(),
        ExecutionStatus::AwaitingApproval
    );
    app.chat.sessions[0].pending_tools = None;

    app.chat.sessions[0].writing = Some(writing::Step::Section(0));
    assert_eq!(
        app.chat.sessions[0].execution_status(),
        ExecutionStatus::Running
    );
    app.chat.sessions[0].writing = Some(writing::Step::Review(0));
    assert_eq!(
        app.chat.sessions[0].execution_status(),
        ExecutionStatus::Verifying
    );
    app.chat.sessions[0].writing = None;

    // 4. Pause & Resume update execution status accurately.
    finish(&mut app, msg(A::Command(commands::Command::Run("/goal pause".into()))));
    assert_eq!(
        app.chat.sessions[0].execution_status(),
        ExecutionStatus::Paused
    );
    finish(&mut app, msg(A::Command(commands::Command::Run("/goal resume".into()))));
    assert_eq!(
        app.chat.sessions[0].execution_status(),
        ExecutionStatus::Ready
    );

    // 5. TaskRunRecord preserves stage attempt history (Draft -> Review -> Revision),
    //    attributes step deltas, and separates Goal vs Session tokens with NO fallback.
    app.chat.sessions[0].record.reported_input = 15_000;
    app.chat.sessions[0].record.cost_usd = Some(0.50);
    app.chat.sessions[0].mark_goal_started();
    let cfg_zero = app.chat.orchestrator.for_provider(Provider::OpenAI);
    let snap_zero = app.chat.sessions[0].activity_snapshot(&cfg_zero).unwrap();
    assert_eq!(snap_zero.goal_reported_tokens, 0, "must never inherit prior session tokens");
    assert_eq!(snap_zero.session_reported_tokens, 15_000);
    assert_eq!(snap_zero.goal_cost_usd, Some(0.0));

    let start = app.chat.sessions[0].usage_totals();
    app.chat.sessions[0].orchestration.record_run(
        start,
        TaskRunRecord {
            role: ModelRole::Easy,
            stage: kibo::agents::orchestrator::TaskStage::Draft,
            task_index: Some(0),
            attempt: 1,
            label: "Formatting headings".into(),
            model: "draft-model-a".into(),
            requested_reasoning: ReasoningEffort::Low,
            effective_reasoning: Some(ReasoningEffort::Low),
            reasoning_support: kibo::agents::orchestrator::ReasoningSupport::Supported,
            state: TaskRunState::Running,
            reported_tokens: 0,
            estimated_tokens: 0,
            cost_usd: None,
        },
    );
    app.chat.sessions[0].record.reported_input = 15_100;
    app.chat.sessions[0].record.cost_usd = Some(0.52);
    let now = app.chat.sessions[0].usage_totals();
    app.chat.sessions[0]
        .orchestration
        .finalize_latest_step(now, TaskRunState::Completed);
    app.chat.sessions[0].orchestration.record_run(
        now,
        TaskRunRecord {
            role: ModelRole::Medium,
            stage: kibo::agents::orchestrator::TaskStage::Review,
            task_index: Some(0),
            attempt: 1,
            label: "Formatting headings".into(),
            model: "review-model-b".into(),
            requested_reasoning: ReasoningEffort::Max,
            effective_reasoning: None,
            reasoning_support: kibo::agents::orchestrator::ReasoningSupport::Supported,
            state: TaskRunState::Verifying,
            reported_tokens: 0,
            estimated_tokens: 0,
            cost_usd: None,
        },
    );
    finish(
        &mut app,
        msg(A::Command(commands::Command::Run("/goal add Formatting headings".into()))),
    );
    let cfg = app.chat.orchestrator.for_provider(Provider::OpenAI);
    let snap = app.chat.sessions[0].activity_snapshot(&cfg).unwrap();
    assert_eq!(snap.tasks[0].model.as_deref(), Some("review-model-b"));
    assert_eq!(snap.tasks[0].reasoning, Some("Provider default"));
    assert!(app.chat.sessions[0].orchestration.task_runs[1].manual_reasoning_omitted());
    assert_eq!(snap.tasks[0].stage, Some(kibo::agents::orchestrator::TaskStage::Review));
    assert_eq!(snap.tasks[0].attempts, 2);
    assert_eq!(app.chat.sessions[0].orchestration.task_runs[0].reported_tokens, 100);
    assert_eq!(snap.goal_reported_tokens, 100);
    assert_eq!(snap.session_reported_tokens, 15_100);

    // 5b. P1.1: Locked initial complexity survives inflated revision prompt (400B -> 3000B) when max_escalations=0.
    let mut lock_cfg = kibo::agents::orchestrator::ProviderOrchestratorConfig::default();
    lock_cfg.max_escalations = 0;
    lock_cfg.easy.model = Some("easy-locked".into());
    let draft_res = app
        .chat
        .sessions[0]
        .resolve_step_assignment(&lock_cfg, Some(0), false, false, 400, 0);
    assert_eq!(draft_res.complexity, kibo::agents::orchestrator::TaskComplexity::Easy);
    assert_eq!(draft_res.model, "easy-locked");
    let revision_res = app
        .chat
        .sessions[0]
        .resolve_step_assignment(&lock_cfg, Some(0), false, false, 3_000, 2);
    assert_eq!(revision_res.complexity, kibo::agents::orchestrator::TaskComplexity::Easy);
    assert_eq!(revision_res.model, "easy-locked");
    assert_eq!(revision_res.escalated_steps, 0);

    // 5c. P2.5: Completed goal stays visible on Activity Card until explicitly dismissed.
    finish(&mut app, msg(A::Command(commands::Command::Run("/goal done 1".into()))));
    finish(
        &mut app,
        msg(A::Command(commands::Command::Run("/goal complete All done".into()))),
    );
    let done_snap = app.chat.sessions[0].activity_snapshot(&cfg).unwrap();
    assert_eq!(done_snap.status, ExecutionStatus::Completed);
    assert!(done_snap.goal_ended);
    app.chat.sessions[0].record.reported_output += 300;
    app.chat.sessions[0].record.input_tokens += 50;
    app.chat.sessions[0].record.cost_usd = Some(1.0);
    let later = app.chat.sessions[0].activity_snapshot(&cfg).unwrap();
    assert_eq!(later.goal_reported_tokens, 100);
    assert_eq!(later.goal_estimated_tokens, done_snap.goal_estimated_tokens);
    assert_eq!(later.goal_cost_usd, done_snap.goal_cost_usd);
    assert_eq!(later.session_reported_tokens, 15_400);
    assert_eq!(
        later.session_estimated_tokens,
        done_snap.session_estimated_tokens + 50
    );
    assert_eq!(later.session_cost_usd, Some(1.0));
    act(&mut app, A::ActivityDismiss(done_snap.goal_index));
    assert!(app.chat.sessions[0].activity_snapshot(&cfg).is_none());

    // 6. Per-provider Orchestrator page configures, tracks unsaved changes, discards, saves, and restores.
    app.height = 1700. * app.zoom;
    act(&mut app, A::Page(Page::Orchestrator));
    let orch_layout = TestLayout::window(&app, app.main_window);
    assert!(orch_layout.has_text("Model Assignment"));
    assert!(orch_layout.has_text("Orchestrator Model"));
    assert!(orch_layout.has_text("Easy Model"));
    assert!(orch_layout.has_text("Medium Model"));
    assert!(orch_layout.has_text("Complex Model"));
    assert!(orch_layout.has_text("Manual Model Rates (USD / 1M tokens)"));
    assert!(orch_layout.has_text("Save Settings"));

    // P1.2: Manual pricing entry via UI actions (including Free $0.00).
    act(&mut app, A::OrchestratorPricingModel("local-free".into()));
    act(&mut app, A::OrchestratorPricingInput("0".into()));
    act(&mut app, A::OrchestratorPricingOutput("0".into()));
    act(&mut app, A::OrchestratorPricingSet);
    assert!(
        app.chat
            .orchestrator
            .for_provider(Provider::OpenAI)
            .pricing_for("local-free")
            .unwrap()
            .format_rate()
            .contains("Free")
    );

    // Unsaved changes & Discard
    act(&mut app, A::OrchestratorModel(ModelRole::Easy, Some("temp-model".into())));
    assert!(app.chat.orchestrator.has_unsaved_changes());
    let unsaved_layout = TestLayout::window(&app, app.main_window);
    assert!(unsaved_layout.has_text("Discard all unsaved"));
    act(&mut app, A::OrchestratorDiscard);
    assert!(!app.chat.orchestrator.has_unsaved_changes());
    assert!(app.chat.orchestrator.for_provider(Provider::OpenAI).easy.is_model_auto());

    // 6b. Dynamic model resolution honors manual overrides & auto_classify=false without mutating session.profile.model.
    app.chat.sessions[0].profile.model = "session-default".into();
    act(&mut app, A::OrchestratorModel(ModelRole::Orchestrator, Some("openai-top".into())));
    act(&mut app, A::OrchestratorReasoning(ModelRole::Orchestrator, ReasoningEffort::High));
    act(&mut app, A::OrchestratorPref(super::orchestrator::PrefKind::AutoClassify, false));
    act(&mut app, A::OrchestratorDefaultComplexity(kibo::agents::orchestrator::TaskComplexity::Easy));
    act(&mut app, A::OrchestratorMaxEscalations(0));
    act(&mut app, A::OrchestratorSave);
    let openai_cfg = app.chat.orchestrator.for_provider(Provider::OpenAI);
    let resolved_outline = app
        .chat
        .sessions[0]
        .resolve_step_assignment(&openai_cfg, None, true, false, 100, 0);
    assert_eq!(resolved_outline.model, "openai-top");
    assert_eq!(resolved_outline.effective_reasoning, Some(ReasoningEffort::High));
    assert_eq!(app.chat.sessions[0].profile.model, "session-default");
    let resolved_task = app
        .chat
        .sessions[0]
        .resolve_step_assignment(&openai_cfg, Some(99), false, true, 5_000, 3);
    assert_eq!(resolved_task.role, ModelRole::Easy);
    assert_eq!(resolved_task.escalated_steps, 0);

    // Switch provider directly on Orchestrator page -> OpenAI config stays isolated; Custom starts Auto.
    act(&mut app, A::OrchestratorProvider(Provider::Custom));
    assert_eq!(app.chat.orchestrator.active_provider(Provider::OpenAI), Provider::Custom);
    assert!(app.chat.orchestrator.for_provider(Provider::Custom).orchestrator.is_model_auto());
    act(&mut app, A::OrchestratorModel(ModelRole::Complex, Some("custom-deep".into())));
    act(&mut app, A::OrchestratorSave);
    // Reset to session provider syncs back to OpenAI cleanly.
    act(&mut app, A::Choose(Provider::OpenAI));
    assert_eq!(app.chat.orchestrator.active_provider(Provider::OpenAI), Provider::OpenAI);

    // Reload from disk in a fresh ConfigState and verify both providers restored accurately.
    let mut reloaded = super::orchestrator::ConfigState::default();
    reloaded.load_from_home(&home);
    assert_eq!(
        reloaded.for_provider(Provider::OpenAI).orchestrator.model.as_deref(),
        Some("openai-top")
    );
    assert_eq!(
        reloaded.for_provider(Provider::OpenAI).orchestrator.reasoning,
        ReasoningEffort::High
    );
    assert_eq!(
        reloaded.for_provider(Provider::Custom).complex.model.as_deref(),
        Some("custom-deep")
    );
}

#[test]
fn search_http_proxy_returns_compact_id_and_host() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project = kibo::Project::from_har(
        br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://alpha.example/login"},"response":{"status":200,"content":{"text":"welcome user"}}},
            {"request":{"method":"POST","url":"https://beta.example/api/checkout","postData":{"text":"coupon=SAVE50"}},"response":{"status":200,"content":{"text":"ok"}}},
            {"request":{"method":"GET","url":"https://gamma.example/health"},"response":{"status":200,"content":{"text":"healthy"}}}
        ]}}"#,
    )
    .unwrap();

    // Case-insensitive match in request body returns exact compact {"id", "host"} objects only.
    let (res, _) = call_sync_tool(&mut app, "search_http_proxy", json!({"query": "save50"}));
    let arr = res.as_array().expect("expected JSON array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0], json!({"id": 2, "host": "beta.example"}));

    // Match in URL/response returns newest first.
    let (res2, _) = call_sync_tool(&mut app, "search_http_proxy", json!({"query": "EXAMPLE"}));
    assert_eq!(
        res2,
        json!([
            {"id": 3, "host": "gamma.example"},
            {"id": 2, "host": "beta.example"},
            {"id": 1, "host": "alpha.example"}
        ])
    );

    // Empty query fails cleanly.
    let call = ToolCallRequest {
        id: "empty-q".into(),
        name: "search_http_proxy".into(),
        arguments: json!({"query": "   "}),
    };
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &call) else {
        panic!("expected sync ready result");
    };
    assert!(!item.ok);
}

#[test]
fn search_websocket_proxy_returns_compact_deduplicated_id_and_host() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project = kibo::Project::from_har(
        br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"wss://ws1.example/chat"},"response":{"status":101}},
            {"request":{"method":"GET","url":"https://http.example/plain"},"response":{"status":200,"content":{"text":"token=123"}}},
            {"request":{"method":"GET","url":"wss://ws2.example/live"},"response":{"status":101}}
        ]}}"#,
    )
    .unwrap();
    let ws_frame = |direction: &str, data: &str| kibo::core::WebSocketFrame {
        encoding: Default::default(),
        payload_bytes: None,
        edited: None,
        listener_port: None,
        connection_id: None,
        direction: direction.into(),
        opcode: 1,
        time: None,
        data: data.into(),
    };
    app.project.entries[0]
        .frames
        .push(ws_frame("client", r#"{"token":"abc"}"#));
    app.project.entries[0]
        .frames
        .push(ws_frame("server", r#"{"token":"xyz"}"#));
    app.project.entries[2]
        .frames
        .push(ws_frame("server", "hello world"));

    // Only WS entries match (not plain HTTP entry #2), deduplicated per entry id.
    let (res, _) = call_sync_tool(&mut app, "search_websocket_proxy", json!({"query": "TOKEN"}));
    assert_eq!(res, json!([{"id": 1, "host": "ws1.example"}]));

    // Multibyte UTF-8 case-insensitive match and Base64-decoded UTF-8 frame payload.
    app.project.entries[2].frames.push(kibo::core::WebSocketFrame {
        encoding: kibo::core::bytes::PayloadEncoding::Base64,
        payload_bytes: None,
        edited: None,
        listener_port: None,
        connection_id: None,
        direction: "server".into(),
        opcode: 2,
        time: None,
        data: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            "café-utf8-✓".as_bytes(),
        ),
    });
    let (utf8_res, _) = call_sync_tool(&mut app, "search_websocket_proxy", json!({"query": "CAFÉ"}));
    assert_eq!(utf8_res, json!([{"id": 3, "host": "ws2.example"}]));
    assert!(utf8_res[0]["host"].is_string());

    // Empty query fails cleanly.
    let call = ToolCallRequest {
        id: "ws-empty".into(),
        name: "search_websocket_proxy".into(),
        arguments: json!({"query": " "}),
    };
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &call) else {
        panic!("expected sync ready result");
    };
    assert!(!item.ok);
}

#[test]
fn get_http_full_returns_full_request_and_response() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project = kibo::Project::from_har(
        br#"{"log":{"entries":[
            {"request":{"method":"POST","url":"https://api.example/login","headers":[{"name":"X-Test","value":"abc"}],"postData":{"text":"user=alice"}},"response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"}],"content":{"text":"{\"ok\":true}"}}}
        ]}}"#,
    )
    .unwrap();

    let (res, _) = call_sync_tool(&mut app, "get_http_full", json!({"id": 1}));
    assert_eq!(res["id"], 1);
    assert_eq!(res["host"], "api.example");
    assert_eq!(res["url"], "https://api.example/login");
    assert!(res["request"].as_str().unwrap().contains("user=alice"));
    assert!(res["request"].as_str().unwrap().contains("X-Test: abc"));
    assert!(res["response"].as_str().unwrap().contains(r#"{"ok":true}"#));

    // Out-of-range id fails cleanly.
    let call = ToolCallRequest {
        id: "oor".into(),
        name: "get_http_full".into(),
        arguments: json!({"id": 99}),
    };
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &call) else {
        panic!("expected sync ready result");
    };
    assert!(!item.ok);
}

#[test]
fn get_websocket_full_decodes_utf8_paginates_and_filters() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project = kibo::Project::from_har(
        br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"wss://live.example/ws","headers":[{"name":"Upgrade","value":"websocket"}]},"response":{"status":101}},
            {"request":{"method":"GET","url":"https://plain.example/"},"response":{"status":200}}
        ]}}"#,
    )
    .unwrap();
    let frame = |encoding, opcode, direction: &str, data: String| kibo::core::WebSocketFrame {
        encoding,
        payload_bytes: None,
        edited: None,
        listener_port: None,
        connection_id: None,
        direction: direction.into(),
        opcode,
        time: None,
        data,
    };
    app.project.entries[0].frames.push(frame(
        kibo::core::bytes::PayloadEncoding::Utf8,
        1,
        "client",
        r#"{"event":"join"}"#.into(),
    ));
    app.project.entries[0].frames.push(frame(
        kibo::core::bytes::PayloadEncoding::Base64,
        2,
        "server",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            "café-msg-✓".as_bytes(),
        ),
    ));
    app.project.entries[0].frames.push(frame(
        kibo::core::bytes::PayloadEncoding::Utf8,
        1,
        "server",
        "bye".into(),
    ));

    // offset=0 includes handshake + pagination metadata.
    let (p1, _) = call_sync_tool(&mut app, "get_websocket_full", json!({"id": 1, "offset": 0, "limit": 2}));
    assert_eq!(p1["host"], "live.example");
    assert_eq!(p1["total_frames"], 3);
    assert_eq!(p1["has_more"], true);
    assert!(p1.get("handshake_request").is_some());
    assert_eq!(p1["frames"].as_array().unwrap().len(), 2);
    assert_eq!(p1["frames"][1]["data"], "café-msg-✓");
    assert_eq!(p1["frames"][1]["opcode"], "binary");
    assert_eq!(p1["frames"][1]["encoding"], "base64");

    // offset>0 omits handshake for compact paging.
    let (p2, _) = call_sync_tool(&mut app, "get_websocket_full", json!({"id": 1, "offset": 2, "limit": 2}));
    assert_eq!(p2["has_more"], false);
    assert!(p2.get("handshake_request").is_none());
    assert_eq!(p2["frames"][0]["data"], "bye");

    // Direction + UTF-8 query filters.
    let (filtered, _) = call_sync_tool(
        &mut app,
        "get_websocket_full",
        json!({"id": 1, "direction": "server", "query": "CAFÉ"}),
    );
    assert_eq!(filtered["matched_frames"], 1);
    assert_eq!(filtered["frames"][0]["data"], "café-msg-✓");

    // Non-WebSocket entry returns a clean error.
    let non_ws = ToolCallRequest {
        id: "non-ws".into(),
        name: "get_websocket_full".into(),
        arguments: json!({"id": 2}),
    };
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &non_ws) else {
        panic!("expected sync ready result");
    };
    assert!(!item.ok);
}

#[test]
fn set_http_and_websocket_to_repeater_dock_agent_chat_on_left() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    app.project = kibo::Project::from_har(
        br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://http.example/profile"},"response":{"status":200,"content":{"text":"ok"}}},
            {"request":{"method":"GET","url":"wss://ws.example/live","headers":[{"name":"Upgrade","value":"websocket"}]},"response":{"status":101}}
        ]}}"#,
    )
    .unwrap();
    app.project.entries[1].frames.push(kibo::core::WebSocketFrame {
        encoding: Default::default(),
        payload_bytes: None,
        edited: None,
        listener_port: None,
        connection_id: None,
        direction: "client".into(),
        opcode: 1,
        time: None,
        data: r#"{"ping":true}"#.into(),
    });

    // 1. set_http_to_repeater opens Repeater and docks Agent Chat on the left.
    let (http_res, _) = call_sync_tool(&mut app, "set_http_to_repeater", json!({"id": 1}));
    assert_eq!(app.tab, Tab::Repeater);
    assert!(app.chat.dock);
    assert_eq!(http_res["chat_docked_left"], true);
    assert_eq!(http_res["from_history_id"], 1);
    assert!(app.project.drafts[app.draft].contains("/profile"));

    // Verify docked chat renders consistently inside the right column across tabs
    // (Repeater's own "Send" button sits at index 0 on the left; docked chat's "Send" is index 1).
    app.width = 1400. * app.zoom;
    app.height = 900. * app.zoom;
    let layout = TestLayout::window(&app, app.main_window);
    assert!(
        layout.point("Send", 1).x > 520.0,
        "docked chat Send button should sit on the right, got x={}",
        layout.point("Send", 1).x
    );
    assert!(layout.has_text("Expand"));

    // Verify Intruder and Dashboard also keep docked chat on the right.
    app.go(Tab::Intruder, 0);
    let intr_layout = TestLayout::window(&app, app.main_window);
    assert!(
        intr_layout.point("Send", 0).x > 520.0,
        "docked chat on Intruder should stay on the right, got x={}",
        intr_layout.point("Send", 0).x
    );
    app.go(Tab::Dashboard, 0);
    let dash_layout = TestLayout::window(&app, app.main_window);
    assert!(
        dash_layout.point("Send", 0).x > 520.0,
        "docked chat on Dashboard should stay on the right, got x={}",
        dash_layout.point("Send", 0).x
    );
    app.go(Tab::Repeater, 0);

    // 2. set_websocket_to_repeater opens WS Repeater tab and keeps chat docked on the left.
    let (ws_res, _) = call_sync_tool(&mut app, "set_websocket_to_repeater", json!({"id": 2}));
    assert_eq!(app.tab, Tab::Repeater);
    assert!(app.chat.dock);
    assert_eq!(ws_res["websocket"], true);
    assert_eq!(ws_res["host"], "ws.example");
    assert_eq!(ws_res["chat_docked_left"], true);

    // Non-WebSocket entry rejected cleanly.
    let bad = ToolCallRequest {
        id: "bad-ws".into(),
        name: "set_websocket_to_repeater".into(),
        arguments: json!({"id": 1}),
    };
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &bad) else {
        panic!("expected sync ready result");
    };
    assert!(!item.ok);
}

#[test]
fn edit_repeater_request_and_send_tab_number_checks() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project = kibo::Project::from_har(
        br#"{"log":{"entries":[
            {"request":{"method":"POST","url":"https://shop.example/api/checkout?coupon=OLD","headers":[{"name":"Host","value":"shop.example"},{"name":"Content-Type","value":"application/json"},{"name":"X-Role","value":"user"}],"postData":{"text":"{\"cart\":{\"price\":100}}"}},"response":{"status":200,"content":{"text":"ok"}}},
            {"request":{"method":"GET","url":"wss://ws.example/live","headers":[{"name":"Upgrade","value":"websocket"}]},"response":{"status":101}}
        ]}}"#,
    )
    .unwrap();
    app.project.entries[1].frames.push(kibo::core::WebSocketFrame {
        encoding: Default::default(),
        payload_bytes: None,
        edited: None,
        listener_port: None,
        connection_id: None,
        direction: "client".into(),
        opcode: 1,
        time: None,
        data: "hi".into(),
    });

    let (http_res, _) = call_sync_tool(&mut app, "set_http_to_repeater", json!({"id": 1}));
    let http_num = app.project.draft_info[app.draft].number;
    assert_eq!(http_num, 1);
    assert_eq!(http_res["id"], http_num);
    assert_eq!(http_res["number"], http_num);
    assert_eq!(http_res["index"], 0);

    // set_header
    let (h, _) = call_sync_tool(
        &mut app,
        "edit_repeater_request",
        json!({"id": http_num, "op": "set_header", "key": "X-Role", "value": "admin"}),
    );
    assert_eq!(h["changed"], true);
    assert!(app.project.drafts[app.draft].contains("X-Role: admin"));

    // CRLF rejected in header value
    let crlf_call = ToolCallRequest {
        id: "crlf".into(),
        name: "edit_repeater_request".into(),
        arguments: json!({"id": http_num, "op": "set_header", "key": "X-Bad", "value": "a\r\nInjected: 1"}),
    };
    let agent_bridge::ToolDispatch::Ready { item: crlf_item, .. } =
        app.dispatch_agent_tool(0, &crlf_call)
    else {
        panic!("expected sync ready");
    };
    assert!(!crlf_item.ok);

    // set_query
    let (q, _) = call_sync_tool(
        &mut app,
        "edit_repeater_request",
        json!({"id": http_num, "op": "set_query", "key": "coupon", "value": "FREE"}),
    );
    assert_eq!(q["changed"], true);
    assert!(app.project.drafts[app.draft].contains("coupon=FREE"));

    // set_body_field updates nested JSON dot-path and refreshes Content-Length
    let (b, _) = call_sync_tool(
        &mut app,
        "edit_repeater_request",
        json!({"id": http_num, "op": "set_body_field", "key": "cart.price", "value": "1"}),
    );
    assert_eq!(b["changed"], true);
    assert!(app.project.drafts[app.draft].contains(r#""price":1"#));
    let expected_len = app.project.drafts[app.draft]
        .split_once("\r\n\r\n")
        .or_else(|| app.project.drafts[app.draft].split_once("\n\n"))
        .unwrap()
        .1
        .len();
    assert_eq!(b["content_length"], expected_len);
    assert!(
        app.project.drafts[app.draft].contains(&format!("Content-Length: {expected_len}"))
    );

    // replace_text
    let (r, _) = call_sync_tool(
        &mut app,
        "edit_repeater_request",
        json!({"id": http_num, "op": "replace_text", "old": "/api/checkout", "value": "/api/v2/checkout"}),
    );
    assert_eq!(r["changed"], true);
    assert!(app.project.drafts[app.draft].contains("/api/v2/checkout"));

    // send_repeater_http rejects WS tab & send_repeater_websocket rejects HTTP tab.
    let (ws_res, _) = call_sync_tool(&mut app, "set_websocket_to_repeater", json!({"id": 2}));
    let ws_num = app.project.draft_info[app.draft].number;
    assert_eq!(ws_num, 2);
    assert_eq!(ws_res["id"], ws_num);
    assert_eq!(ws_res["number"], ws_num);
    assert_eq!(ws_res["index"], 1);

    let wrong_http = ToolCallRequest {
        id: "wh".into(),
        name: "send_repeater_http".into(),
        arguments: json!({"id": ws_num}),
    };
    let agent_bridge::ToolDispatch::Ready { item: wh_item, .. } =
        app.dispatch_agent_tool(0, &wrong_http)
    else {
        panic!("expected sync error");
    };
    assert!(!wh_item.ok);

    let wrong_ws = ToolCallRequest {
        id: "ww".into(),
        name: "send_repeater_websocket".into(),
        arguments: json!({"id": http_num}),
    };
    let agent_bridge::ToolDispatch::Ready { item: ww_item, .. } =
        app.dispatch_agent_tool(0, &wrong_ws)
    else {
        panic!("expected sync error");
    };
    assert!(!ww_item.ok);

    // Disconnected WS tab fails cleanly.
    let disc_ws = ToolCallRequest {
        id: "dw".into(),
        name: "send_repeater_websocket".into(),
        arguments: json!({"id": ws_num}),
    };
    let agent_bridge::ToolDispatch::Ready { item: dw_item, .. } =
        app.dispatch_agent_tool(0, &disc_ws)
    else {
        panic!("expected sync error");
    };
    assert!(!dw_item.ok);

    // Tab number 0 is always rejected (internal index is 0-based, UI tab numbers are 1-based).
    for (tool, args) in [
        ("edit_repeater_request", json!({"id": 0, "op": "set_header", "key": "X-A", "value": "1"})),
        ("send_repeater_http", json!({"id": 0})),
        ("send_repeater_websocket", json!({"id": 0})),
    ] {
        let call = ToolCallRequest {
            id: format!("zero-{tool}"),
            name: tool.into(),
            arguments: args,
        };
        let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &call)
        else {
            panic!("expected sync error for id=0 on {tool}");
        };
        assert!(!item.ok, "{tool} must reject id=0");
    }

    // Closing tab #1 leaves tab #2 at internal index 0 while its UI tab number stays 2.
    app.project.drafts.remove(0);
    app.project.draft_info.remove(0);
    app.draft = 0;
    assert_eq!(app.project.draft_info[0].number, 2);
    // id=1 no longer exists even though internal index 0 is occupied by tab #2.
    let stale = ToolCallRequest {
        id: "stale".into(),
        name: "edit_repeater_request".into(),
        arguments: json!({"id": 1, "op": "set_header", "key": "X-Stale", "value": "1"}),
    };
    let agent_bridge::ToolDispatch::Ready { item: stale_item, .. } =
        app.dispatch_agent_tool(0, &stale)
    else {
        panic!("expected sync error for stale id=1");
    };
    assert!(!stale_item.ok);
    // id=2 correctly resolves to internal index 0 (the WS tab).
    let by_num = ToolCallRequest {
        id: "by-num".into(),
        name: "send_repeater_http".into(),
        arguments: json!({"id": 2}),
    };
    let agent_bridge::ToolDispatch::Ready { item: by_num_item, .. } =
        app.dispatch_agent_tool(0, &by_num)
    else {
        panic!("expected sync error for ws tab via send_repeater_http");
    };
    assert!(!by_num_item.ok);
    assert!(by_num_item.content.contains("Tab #2 is a WebSocket tab"));
    // Newly added HTTP tab gets UI number 3 even though internal index is 1.
    let (http3_res, _) = call_sync_tool(&mut app, "set_http_to_repeater", json!({"id": 1}));
    assert_eq!(http3_res["index"], 1);
    assert_eq!(http3_res["number"], 3);
    assert_eq!(http3_res["id"], 3);
    let (ws3_res, _) = call_sync_tool(&mut app, "set_websocket_to_repeater", json!({"id": 2}));
    assert_eq!(ws3_res["index"], 2);
    assert_eq!(ws3_res["number"], 4);
    assert_eq!(ws3_res["id"], 4);
}

#[test]
fn intruder_tools_numbering_generators_grep_and_results_work() {
    use kibo::core::http_message::HttpMessage;
    use kibo::intruder::attack_file::{Cell, SavedResult};

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project = kibo::Project::from_har(
        br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://fuzz.example/search?a=foo&b=bar","headers":[{"name":"Host","value":"fuzz.example"}]},"response":{"status":200,"content":{"text":"ok"}}}
        ]}}"#,
    )
    .unwrap();

    // Open tab #2 from history (default workspace starts with tab #1).
    let (opened, _) = call_sync_tool(
        &mut app,
        "set_http_to_intruder",
        json!({"history_id": 1, "auto_mark": true}),
    );
    assert_eq!(opened["id"], 2);
    assert_eq!(opened["index"], 1);
    assert_eq!(opened["positions"], 2);
    assert_eq!(opened["chat_docked_left"], true);
    assert_eq!(app.tab, crate::Tab::Intruder);

    // Reject id=0 everywhere.
    for (tool, args) in [
        ("configure_intruder", json!({"id": 0})),
        ("start_intruder", json!({"id": 0})),
    ] {
        let call = ToolCallRequest {
            id: format!("iz-{tool}"),
            name: tool.into(),
            arguments: args,
        };
        let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &call)
        else {
            panic!("expected ready error for {tool} id=0");
        };
        assert!(!item.ok, "{tool} must reject id=0");
    }

    // Close tab #1 so tab #2 sits at internal index 0 while its id remains 2.
    app.tools.workspace.sheets.remove(0);
    app.tools.workspace.active = 0;
    let (listed, _) = call_sync_tool(&mut app, "list_intruder_tabs", json!({}));
    assert_eq!(listed["active_id"], 2);
    assert_eq!(listed["active_index"], 0);
    assert_eq!(listed["tabs"][0]["id"], 2);

    // Stale id=1 is rejected even though index 0 exists.
    let stale_cfg = ToolCallRequest {
        id: "stale-cfg".into(),
        name: "configure_intruder".into(),
        arguments: json!({"id": 1, "attack_type": "sniper"}),
    };
    let agent_bridge::ToolDispatch::Ready { item: stale_item, .. } =
        app.dispatch_agent_tool(0, &stale_cfg)
    else {
        panic!("expected sync error");
    };
    assert!(!stale_item.ok);

    // pitchfork rejects fewer payload_sets than positions.
    let bad_pf = ToolCallRequest {
        id: "bad-pf".into(),
        name: "configure_intruder".into(),
        arguments: json!({
            "id": 2,
            "attack_type": "pitchfork",
            "payload_sets": [{"type": "simple", "items": ["x"]}]
        }),
    };
    let agent_bridge::ToolDispatch::Ready { item: bad_pf_item, .. } =
        app.dispatch_agent_tool(0, &bad_pf)
    else {
        panic!("expected sync error");
    };
    assert!(!bad_pf_item.ok);

    // pitchfork warns on mismatched lengths.
    let (pf_ok, _) = call_sync_tool(
        &mut app,
        "configure_intruder",
        json!({
            "id": 2,
            "attack_type": "pitchfork",
            "payload_sets": [
                {"type": "simple", "items": ["u1", "u2", "u3"]},
                {"type": "simple", "items": ["c1", "c2"]}
            ],
            "options": {"baseline_request": true}
        }),
    );
    assert_eq!(pf_ok["estimated_requests"], 3); // 2 + baseline
    assert!(!pf_ok["warnings"].as_array().unwrap().is_empty());

    // cluster_bomb combining custom_iterator + brute_forcer digits + processor + grep replace.
    let (cb, _) = call_sync_tool(
        &mut app,
        "configure_intruder",
        json!({
            "id": 2,
            "attack_type": "cluster_bomb",
            "payload_sets": [
                {
                    "type": "custom_iterator",
                    "items": [["dev", "qa"], ["1", "2"]],
                    "separators": ["-", ""],
                    "processor": {
                        "encode_enabled": true,
                        "rules": [{"kind": "prefix", "a": "p_"}]
                    }
                },
                {
                    "type": "brute_forcer",
                    "charset": "0123456789",
                    "min_len": 2,
                    "max_len": 2
                }
            ],
            "options": {"baseline_request": true, "redirects": "onsite"},
            "grep": {
                "match": {"mode": "replace", "expressions": ["boom"]},
                "extract": [{"name": "msg", "start_after": "\"msg\":\"", "end_at": "\""}],
                "payload_grep": {"enabled": true}
            }
        }),
    );
    assert_eq!(cb["set_counts"], json!([4, 100]));
    assert_eq!(cb["estimated_requests"], 401);
    assert_eq!(app.tools.workspace.sheets[0].tab.options.grep_expressions, vec!["boom"]);
    assert_eq!(app.tools.workspace.sheets[0].tab.options.extracts.len(), 1);
    assert!(app.tools.workspace.sheets[0].tab.options.payload_grep_enabled);

    // numbers + dates + runtime_file generators load cleanly.
    let tmp = std::env::temp_dir().join(format!("kibo-intruder-wl-{}.txt", std::process::id()));
    std::fs::write(&tmp, "one\ntwo\nthree\n").unwrap();
    let (gen_ok, _) = call_sync_tool(
        &mut app,
        "configure_intruder",
        json!({
            "id": 2,
            "attack_type": "cluster_bomb",
            "payload_sets": [
                {"type": "numbers", "from": "1", "to": "5", "step": "1", "hex": false},
                {"type": "runtime_file", "path": tmp.to_string_lossy()}
            ]
        }),
    );
    let _ = std::fs::remove_file(&tmp);
    assert_eq!(gen_ok["set_counts"], json!([5, 3]));
    assert_eq!(gen_ok["estimated_requests"], 16); // 15 + baseline

    let (date_ok, _) = call_sync_tool(
        &mut app,
        "configure_intruder",
        json!({
            "id": 2,
            "attack_type": "sniper",
            "payload_sets": [
                {"type": "dates", "from": "2026-01-01", "to": "2026-01-03", "step": "1", "unit": "days"}
            ]
        }),
    );
    assert_eq!(date_ok["set_counts"], json!([3]));
    assert_eq!(date_ok["estimated_requests"], 7); // 2*3 + baseline

    // start_intruder aborts cleanly before launch when estimated_requests > max_requests.
    let capped_start = ToolCallRequest {
        id: "cap-start".into(),
        name: "start_intruder".into(),
        arguments: json!({"id": 2, "max_requests": 3}),
    };
    let agent_bridge::ToolDispatch::Ready { item: cap_item, .. } =
        app.dispatch_agent_tool(0, &capped_start)
    else {
        panic!("expected sync cap error");
    };
    assert!(!cap_item.ok);
    assert!(cap_item.content.contains("exceeds max_requests"));

    // Verify get_intruder_results (baseline #0, extra grep columns, delta_length, anomalies, sort)
    // and get_intruder_result_detail (redaction + full request/response).
    use kibo::intruder::attack_file::{ColumnType, SavedAttack};
    let saved = SavedAttack {
        title: "demo".into(),
        extra_columns: vec!["boom".into(), "msg".into()],
        extra_types: vec![ColumnType::Boolean, ColumnType::String],
        results: vec![
            SavedResult {
                number: 0,
                payload: Some("".into()),
                service: None,
                request: Some(HttpMessage::new(b"GET /search HTTP/1.1\r\nAuthorization: Bearer topsecret\r\n\r\n".to_vec())),
                response: Some(HttpMessage::new(b"HTTP/1.1 200 OK\r\n\r\nnormal".to_vec())),
                status: 200,
                length: 100,
                millis: 20,
                sent_at: 0,
                first_byte: 15,
                error: String::new(),
                extra: vec![Cell::Flag(false), Cell::Empty],
                comment: String::new(),
            },
            SavedResult {
                number: 1,
                payload: Some("same".into()),
                service: None,
                request: None,
                response: None,
                status: 200,
                length: 100,
                millis: 21,
                sent_at: 0,
                first_byte: 16,
                error: String::new(),
                extra: vec![Cell::Flag(false), Cell::Empty],
                comment: String::new(),
            },
            SavedResult {
                number: 2,
                payload: Some("hit".into()),
                service: None,
                request: Some(HttpMessage::new(b"GET /search?a=hit HTTP/1.1\r\nCookie: sid=abc\r\n\r\n".to_vec())),
                response: Some(HttpMessage::new(b"HTTP/1.1 500 Err\r\n\r\n{\"msg\":\"boom\"}".to_vec())),
                status: 500,
                length: 250,
                millis: 60,
                sent_at: 0,
                first_byte: 55,
                error: String::new(),
                extra: vec![Cell::Flag(true), Cell::Text("boom".into())],
                comment: String::new(),
            },
        ],
    };
    let mut res = crate::tools::attack_results::Results::from_saved(
        77,
        "demo".into(),
        saved,
        &app.settings.store.current,
    );
    res.finished = true;
    app.attack_runs.retained.push(res);

    let (summary, _) = call_sync_tool(
        &mut app,
        "get_intruder_results",
        json!({"attack_number": 77, "only_anomalies": true, "sort_by": "delta_length", "sort_asc": false}),
    );
    assert_eq!(summary["baseline"]["request"], 0);
    assert_eq!(summary["baseline"]["length"], 100);
    assert_eq!(summary["matched_rows"], 1);
    let row = &summary["rows"][0];
    assert_eq!(row["request"], 2);
    assert_eq!(row["delta_length"], 150);
    assert_eq!(row["status_changed"], true);
    assert_eq!(row["extra"]["boom"], true);
    assert_eq!(row["extra"]["msg"], "boom");

    let (detail, _) = call_sync_tool(
        &mut app,
        "get_intruder_result_detail",
        json!({"attack_number": 77, "request": 2, "redact_secrets": true}),
    );
    assert_eq!(detail["request_stored"], true);
    assert_eq!(detail["response_stored"], true);
    let req_hdrs = detail["request_raw"]["headers"].as_str().unwrap();
    assert!(!req_hdrs.contains("sid=abc"));
    assert!(req_hdrs.contains("[REDACTED]"));
    assert!(
        detail["response_raw"]["body"]
            .as_str()
            .unwrap()
            .contains("boom")
    );

    // Row 1 had no stored request/response; detail reports request_stored=false explicitly.
    let (unstored, _) = call_sync_tool(
        &mut app,
        "get_intruder_result_detail",
        json!({"attack_number": 77, "request": 1}),
    );
    assert_eq!(unstored["request_stored"], false);
    assert_eq!(unstored["response_stored"], false);
}

#[test]
fn create_repeater_group_and_send_group_single_packet_end_to_end() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let seen_srv = Arc::clone(&seen);
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let server = std::thread::spawn(move || {
        let mut workers = Vec::new();
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let seen_srv = Arc::clone(&seen_srv);
            let barrier = Arc::clone(&barrier);
            workers.push(std::thread::spawn(move || {
                // Read until the full HTTP request terminator arrives; proves both
                // sockets hold open until LastByteRelease releases the final byte together.
                let mut req = Vec::new();
                let mut chunk = [0u8; 512];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") && !req.windows(2).any(|w| w == b"\n\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(k) => req.extend_from_slice(&chunk[..k]),
                    }
                }
                barrier.wait();
                let n = seen_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let body = format!("{{\"hit\":{n}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }));
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    let url_a = format!("http://127.0.0.1:{}/coupon?a=1", addr.port());
    let url_b = format!("http://127.0.0.1:{}/coupon?b=2", addr.port());
    let har = format!(
        r#"{{"log":{{"entries":[
            {{"request":{{"method":"GET","url":"{url_a}","headers":[{{"name":"Host","value":"127.0.0.1:{}"}}]}},"response":{{"status":200,"content":{{"text":"ok"}}}}}},
            {{"request":{{"method":"GET","url":"{url_b}","headers":[{{"name":"Host","value":"127.0.0.1:{}"}}]}},"response":{{"status":200,"content":{{"text":"ok"}}}}}}
        ]}}}}"#,
        addr.port(),
        addr.port()
    );
    app.project = kibo::Project::from_har(har.as_bytes()).unwrap();

    // Open 3 HTTP tabs (numbers 1, 2, 3), then close tab #1 so tab #2 is at index 0.
    let (_, _) = call_sync_tool(&mut app, "set_http_to_repeater", json!({"id": 1}));
    let (_, _) = call_sync_tool(&mut app, "set_http_to_repeater", json!({"id": 1}));
    let (_, _) = call_sync_tool(&mut app, "set_http_to_repeater", json!({"id": 2}));
    app.project.drafts.remove(0);
    app.project.draft_info.remove(0);
    app.draft = 0;
    assert_eq!(app.project.draft_info[0].number, 2);
    assert_eq!(app.project.draft_info[1].number, 3);

    // Reject empty, zero, and stale tab_ids.
    for bad_ids in [json!([]), json!([0, 2]), json!([1, 3])] {
        let bad = ToolCallRequest {
            id: "bad-grp".into(),
            name: "create_repeater_group".into(),
            arguments: json!({"tab_ids": bad_ids}),
        };
        let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &bad)
        else {
            panic!("expected ready error for invalid tab_ids");
        };
        assert!(!item.ok, "should reject {bad_ids}");
    }

    // Create group 1 with 1-based tab_ids [2, 3].
    let (grp, _) = call_sync_tool(
        &mut app,
        "create_repeater_group",
        json!({"tab_ids": [2, 3], "name": "Coupon Race"}),
    );
    assert_eq!(grp["group_id"], 1);
    assert_eq!(grp["name"], "Coupon Race");
    assert_eq!(grp["tab_ids"], json!([2, 3]));
    assert_eq!(grp["chat_docked_left"], true);
    assert_eq!(app.tab, Tab::Repeater);

    // Scope URL resolver returns both member URLs.
    let send_call = ToolCallRequest {
        id: "sp1".into(),
        name: "send_group_single_packet".into(),
        arguments: json!({"group_id": 1, "rounds": 1}),
    };
    let resolved = app.resolve_tool_target_urls(&send_call);
    assert_eq!(resolved.len(), 2);

    // Invalid group ids rejected cleanly.
    for bad_gid in [0, 99] {
        let bad = ToolCallRequest {
            id: format!("bad-gid-{bad_gid}"),
            name: "send_group_single_packet".into(),
            arguments: json!({"group_id": bad_gid}),
        };
        let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &bad)
        else {
            panic!("expected ready error for invalid group_id={bad_gid}");
        };
        assert!(!item.ok);
    }

    // Execute real single-packet / parallel group send against loopback server.
    let agent_bridge::ToolDispatch::Pending { task, .. } = app.dispatch_agent_tool(0, &send_call)
    else {
        panic!("expected pending async task");
    };
    let mut got_json: Option<serde_json::Value> = None;
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        use iced::futures::StreamExt;
        if let Some(mut stream) = iced_runtime::task::into_stream(task) {
            while let Some(ev) = stream.next().await {
                if let iced_runtime::Action::Output(crate::Message::Chat(Action::ToolDone(outcome))) = ev {
                    let (item, _) = app.finalize_async_tool(outcome);
                    assert!(item.ok, "group send failed: {}", item.content);
                    got_json = Some(serde_json::from_str(&item.content).unwrap());
                }
            }
        }
    });
    let _ = server.join();
    assert_eq!(seen.load(Ordering::SeqCst), 2);
    let body = got_json.expect("missing ToolDone json");
    assert_eq!(body["group_id"], 1);
    assert_eq!(body["mode"], "single_packet");
    assert_eq!(body["tab_ids"], json!([2, 3]));
    let outcomes = body["results"][0]["outcomes"].as_array().unwrap();
    assert_eq!(outcomes.len(), 2);
    let mut returned_ids: Vec<u64> = outcomes
        .iter()
        .map(|o| {
            assert_eq!(o["ok"], true, "outcome failed: {o}");
            assert_eq!(o["status"], 200, "unexpected status: {o}");
            o["id"].as_u64().unwrap()
        })
        .collect();
    returned_ids.sort();
    assert_eq!(returned_ids, vec![2, 3]);

    // Reject duplicate group name (case-insensitive) so arrange_groups never merges distinct ids.
    let dup = ToolCallRequest {
        id: "dup-grp".into(),
        name: "create_repeater_group".into(),
        arguments: json!({"tab_ids": [2], "name": "coupon race"}),
    };
    let agent_bridge::ToolDispatch::Ready { item: dup_res, .. } = app.dispatch_agent_tool(0, &dup)
    else {
        panic!("expected ready error for duplicate group name");
    };
    assert!(!dup_res.ok, "duplicate group name should be rejected");
}

#[test]
fn agent_session_persists_to_sqlite_resumes_in_ask_first_and_deletes_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(
        dir.path().to_path_buf(),
        Some(std::path::Path::new("/tmp/audit.osrust")),
    );
    home.prepare().unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(journal::Event::TestHome(home.clone()))),
    );

    // Simulate an agent session in YOLO mode with a non-sk API key and a tool event containing secrets + evidence ptr.
    let s = &mut app.chat.sessions[0];
    s.tools_enabled = true;
    s.autonomy_policy = AutonomyPolicy::AutoTest;
    s.profile.key = Zeroizing::new("custom-non-sk-secret-key-999".into());
    s.saved_tool_events.push((
        "call-1".into(),
        "get_http_full".into(),
        r#"{"target":"shop.example.test","Cookie":"sid=secretcookie"}"#.into(),
        true,
        "200 OK hist#42 Authorization: Bearer supersecret999".into(),
    ));
    let token = Arc::new(());
    let (_, handle) = Task::<M>::none().abortable();
    s.pending = Some((token.clone(), handle.abort_on_drop()));
    s.active_user_input = Some("Audit shop.example.test with custom-non-sk-secret-key-999".into());

    // Completing the turn sets private_history=true for chats.json, yet MUST persist redacted to sessions.db!
    act(
        &mut app,
        A::Update(token, Progress::Reply(Ok(Reply::Text("Checked /api/orders".into())))),
    );
    assert!(app.chat.sessions[0].private_history);
    let saved_id = app.chat.sessions[0]
        .db_id
        .expect("agent session must be persisted to sessions.db");

    // Verify redaction inside SQLite.
    let conn = super::sessions_db::open(&home).unwrap();
    let stored = super::sessions_db::load_session(&conn, saved_id)
        .unwrap()
        .expect("saved session row exists");
    assert!(stored.tools_enabled);
    assert_eq!(stored.target_host.as_deref(), Some("shop.example.test"));
    assert!(!stored.messages[0].content.contains("custom-non-sk-secret-key-999"));
    assert!(!stored.tool_events[0].args_redacted.contains("secretcookie"));
    assert!(!stored.tool_events[0].result_summary.contains("supersecret999"));

    // Filter tabs: Agent finds it, Text hides it.
    act(&mut app, A::SessionFilter(super::sessions_db::SessionFilter::Agent));
    assert_eq!(app.chat.saved_sessions.len(), 1);
    act(&mut app, A::SessionFilter(super::sessions_db::SessionFilter::Text));
    assert!(app.chat.saved_sessions.is_empty());
    act(&mut app, A::SessionFilter(super::sessions_db::SessionFilter::All));
    assert_eq!(app.chat.saved_sessions.len(), 1);

    // Simulate restart by replacing in-memory sessions with a fresh blank session, then click-to-resume.
    app.chat.sessions = vec![Session::new(Provider::OpenAI.profile())];
    app.chat.index = 0;
    act(&mut app, A::OpenSavedSession(saved_id));
    let resumed = &app.chat.sessions[app.chat.index];
    assert_eq!(resumed.db_id, Some(saved_id));
    assert!(resumed.tools_enabled);
    assert_eq!(
        resumed.autonomy_policy,
        AutonomyPolicy::Manual,
        "resumed agent session must always reset consent to Ask First"
    );
    assert!(resumed.resume_header.contains("[Resumed Session]"));
    assert!(resumed.resume_header.contains("shop.example.test"));
    assert!(resumed.resume_header.contains("hist#42"));
    let sys_prompt = build_agent_system_prompt(resumed, Some(&home));
    assert!(sys_prompt.contains("[Resumed Session]"));

    // Rename & archive propagate directly to sessions.db.
    act(&mut app, A::Journal(journal::Event::Rename));
    act(&mut app, A::Journal(journal::Event::Title("Shop IDOR Run".into())));
    act(&mut app, A::Journal(journal::Event::CommitTitle));
    act(&mut app, A::Journal(journal::Event::Archive));
    let updated = super::sessions_db::load_session(&conn, saved_id)
        .unwrap()
        .unwrap();
    assert_eq!(updated.title, "Shop IDOR Run");
    assert!(updated.archived);

    // Deleting active chat also deletes from sessions.db so it never resurfaces.
    act(&mut app, A::Delete);
    assert!(
        super::sessions_db::load_session(&conn, saved_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn legacy_chats_migration_links_db_id_without_duplicating_sidebar_rows() {
    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(
        dir.path().to_path_buf(),
        Some(std::path::Path::new("/tmp/legacy.osrust")),
    );
    home.prepare().unwrap();
    let legacy = serde_json::json!([{
        "provider": "OpenAI",
        "record": {"title": "Legacy Note", "summary": "", "archived": false, "keep": true},
        "turns": [{"time": "10:00", "input": "hello", "output": "world"}]
    }]);
    std::fs::write(&home.sessions, serde_json::to_vec(&legacy).unwrap()).unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(journal::Event::TestHome(home.clone()))),
    );

    assert_eq!(app.chat.saved_sessions.len(), 1);
    let saved_id = app.chat.saved_sessions[0].id;
    let linked = app
        .chat
        .sessions
        .iter()
        .filter(|s| s.db_id == Some(saved_id))
        .count();
    assert_eq!(linked, 1, "migrated legacy chat must link to its sessions.db row");
}

#[test]
fn phase_selector_renders_in_chat_and_resolves_repeater_and_fetch_scope_urls() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    app.chat.sessions[0].tools_enabled = true;

    act(
        &mut app,
        A::SetPhase(kibo::agents::orchestrator::OrchestratorPhase::ReconPassive),
    );
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("Recon (Passive)"));

    // Verify ReconPassive hard allowlist blocks Repeater tools, then switch to Testing to verify scope URLs.
    let har = r#"{"log":{"entries":[{"request":{"method":"GET","url":"https://target.example/api/logout","headers":[{"name":"Host","value":"target.example"}]},"response":{"status":200,"content":{"text":"ok"}}}]}}"#;
    app.project = kibo::Project::from_har(har.as_bytes()).unwrap();
    let blocked_rep = ToolCallRequest {
        id: "r0".into(),
        name: "set_http_to_repeater".into(),
        arguments: json!({"id": 1}),
    };
    let agent_bridge::ToolDispatch::Ready { item: blocked, .. } =
        app.dispatch_agent_tool(0, &blocked_rep)
    else {
        panic!("expected immediate phase guard block in ReconPassive");
    };
    assert!(!blocked.ok);

    act(
        &mut app,
        A::SetPhase(kibo::agents::orchestrator::OrchestratorPhase::Testing),
    );
    let (_, _) = call_sync_tool(&mut app, "set_http_to_repeater", json!({"id": 1}));
    let send_rep = ToolCallRequest {
        id: "r1".into(),
        name: "send_repeater_http".into(),
        arguments: json!({"id": 1}),
    };
    let rep_urls = app.resolve_tool_target_urls(&send_rep);
    assert_eq!(rep_urls.len(), 1);
    assert_eq!(
        url::Url::parse(&rep_urls[0]).unwrap().as_str(),
        "https://target.example/api/logout"
    );

    let fetch_call = ToolCallRequest {
        id: "f1".into(),
        name: "fetch_web_assets".into(),
        arguments: json!({"target": "target.example"}),
    };
    let fetch_urls = app.resolve_tool_target_urls(&fetch_call);
    assert_eq!(fetch_urls, vec!["https://target.example/"]);
}

#[test]
fn recon_workflow_preset_sets_passive_phase_blocks_raw_body_dumps_and_handles_http_cdn_scope() {
    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(dir.path().to_path_buf(), None);
    home.prepare().unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(journal::Event::TestHome(home.clone()))),
    );
    app.project
        .scope
        .add("http://target.local", false, false)
        .unwrap();

    // Launching pentest-recon-scope automatically switches Phase to ReconPassive (10 tools).
    finish(
        &mut app,
        msg(A::Command(commands::Command::Run(
            "/workflow run pentest-recon-scope http://target.local/ --auto".into(),
        ))),
    );
    assert_eq!(
        app.chat.sessions[0].phase_guard.phase,
        kibo::agents::orchestrator::OrchestratorPhase::ReconPassive
    );
    assert!(
        build_agent_system_prompt(&app.chat.sessions[0], Some(&home))
            .contains("Recon Stage State Machine")
    );

    // Stage 5 guard: save_memory must reject raw HTML/JS body dumps in .kmem.lz4.
    let raw_html_call = ToolCallRequest {
        id: "dump1".into(),
        name: "save_memory".into(),
        arguments: json!({
            "target": "target.local",
            "action": "add_fact",
            "kind": "js",
            "text": "<!DOCTYPE html><html><script>alert(1)</script></html>"
        }),
    };
    let agent_bridge::ToolDispatch::Ready { item: dumped, .. } =
        app.dispatch_agent_tool(0, &raw_html_call)
    else {
        panic!("expected sync rejection for raw HTML body dump");
    };
    assert!(!dumped.ok, "raw HTML body must be rejected from .kmem.lz4");

    // Compact fact with URL:line:col location succeeds.
    let (saved_ok, _) = call_sync_tool(
        &mut app,
        "save_memory",
        json!({
            "target": "target.local",
            "action": "add_fact",
            "kind": "js",
            "text": "Bootloader endpoint /api/manifest loads lazy chunks",
            "location": "http://target.local/assets/app.js:42:8"
        }),
    );
    assert_eq!(saved_ok["detail"]["action"], "add_fact");

    // Pagination on search_http_proxy preserves backward compat and emits has_more when paginated.
    let har = r#"{"log":{"entries":[
        {"request":{"method":"GET","url":"http://target.local/a"},"response":{"status":200,"content":{"text":"hit"}}},
        {"request":{"method":"GET","url":"http://target.local/b"},"response":{"status":200,"content":{"text":"hit"}}},
        {"request":{"method":"GET","url":"http://target.local/c"},"response":{"status":200,"content":{"text":"hit"}}}
    ]}}"#;
    app.project = kibo::Project::from_har(har.as_bytes()).unwrap();
    app.project
        .scope
        .add("http://target.local", false, false)
        .unwrap();
    let (page1, _) = call_sync_tool(
        &mut app,
        "search_http_proxy",
        json!({"query": "hit", "offset": 0, "limit": 2}),
    );
    assert_eq!(page1["total"], 3);
    assert_eq!(page1["has_more"], true);
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);

    // fetch_web_assets with include_cdn=true + explicit CDN urls resolves scope to in-scope http://target.local/.
    let cdn_fetch = ToolCallRequest {
        id: "cdn1".into(),
        name: "fetch_web_assets".into(),
        arguments: json!({
            "target": "target.local",
            "include_cdn": true,
            "urls": ["https://cdn.example.net/chunk-abc.js"]
        }),
    };
    let resolved = app.resolve_tool_target_urls(&cdn_fetch);
    assert_eq!(resolved, vec!["http://target.local/"]);
}

#[test]
fn testing_loop_coverage_lists_cells_enforces_evidence_supports_graphql_and_caps_auto_intruder() {
    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(dir.path().to_path_buf(), None);
    home.prepare().unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    app.chat.storage.home = Some(home.clone());
    app.project
        .scope
        .add("https://shop.example.test", false, false)
        .unwrap();

    // 1. Workflow presets auto-select Testing and DiscoveryExpansion phases.
    finish(
        &mut app,
        msg(A::Command(commands::Command::Run(
            "/workflow run pentest-full-engagement https://shop.example.test/ --auto".into(),
        ))),
    );
    assert_eq!(
        app.chat.sessions[0].phase_guard.phase,
        kibo::agents::orchestrator::OrchestratorPhase::Testing
    );
    assert!(
        build_agent_system_prompt(&app.chat.sessions[0], Some(&home))
            .contains("Testing Loop State")
    );

    // 2. GraphQL per-operation seeding preserves distinct #query:... and #mutation:... nodes & matrix cells.
    let (gql_q, _) = call_sync_tool(
        &mut app,
        "save_memory",
        json!({
            "target": "shop.example.test",
            "action": "seed_endpoint",
            "method": "POST",
            "path": "/graphql#query:me",
            "location": "https://shop.example.test/app.js:12:4"
        }),
    );
    let (gql_m, _) = call_sync_tool(
        &mut app,
        "save_memory",
        json!({
            "target": "shop.example.test",
            "action": "seed_endpoint",
            "method": "POST",
            "path": "/graphql#mutation:updateOrder",
            "evidence_ref": "attack#1/req#5",
            "location": "https://shop.example.test/app.js:88:10"
        }),
    );
    assert!(gql_q["detail"]["added_cells"].as_u64().unwrap() >= 1);
    assert!(gql_m["detail"]["added_cells"].as_u64().unwrap() >= 1);
    assert_eq!(gql_m["detail"]["evidence_ref"], "attack#1/req#5");

    // 3. Lock one cell in status="testing" and verify coverage separates in_progress_testing_cells
    //    from not_tested_cells and does NOT count `testing`-only endpoints as tested.
    let (_, _) = call_sync_tool(
        &mut app,
        "save_memory",
        json!({
            "target": "shop.example.test",
            "action": "record_test",
            "method": "POST",
            "path": "/graphql#mutation:updateOrder",
            "bug_class": "idor_bola",
            "status": "testing"
        }),
    );
    let (cov, _) = call_sync_tool(
        &mut app,
        "read_memory",
        json!({"target": "shop.example.test", "action": "coverage"}),
    );
    assert_eq!(cov["coverage"]["tested_endpoints"], 0);
    assert_eq!(
        cov["in_progress_testing_cells"].as_array().unwrap().len(),
        1
    );
    assert!(
        !cov["not_tested_cells"].as_array().unwrap().is_empty(),
        "coverage must return concrete not_tested_cells for the Outer Loop"
    );

    // 4. Anti-hallucination: vuln without evidence_ref and refuted/skipped without notes are rejected.
    for bad_args in [
        json!({
            "target": "shop.example.test",
            "action": "record_test",
            "method": "POST",
            "path": "/graphql#mutation:updateOrder",
            "bug_class": "idor_bola",
            "status": "vuln",
            "notes": "looks broken"
        }),
        json!({
            "target": "shop.example.test",
            "action": "record_test",
            "method": "POST",
            "path": "/graphql#mutation:updateOrder",
            "bug_class": "idor_bola",
            "status": "refuted"
        }),
        json!({
            "target": "shop.example.test",
            "action": "record_test",
            "method": "POST",
            "path": "/graphql#mutation:updateOrder",
            "bug_class": "idor_bola",
            "status": "skipped",
            "notes": "   "
        }),
    ] {
        let bad = ToolCallRequest {
            id: "bad-verdict".into(),
            name: "save_memory".into(),
            arguments: bad_args,
        };
        let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &bad)
        else {
            panic!("expected ready validation error");
        };
        assert!(!item.ok, "invalid verdict must be rejected");
    }

    // Valid vuln verdict with concrete evidence_ref succeeds.
    let (ok_vuln, _) = call_sync_tool(
        &mut app,
        "save_memory",
        json!({
            "target": "shop.example.test",
            "action": "record_test",
            "method": "POST",
            "path": "/graphql#mutation:updateOrder",
            "bug_class": "idor_bola",
            "status": "vuln",
            "evidence_ref": "hist#42",
            "notes": "200 OK updating another tenant order"
        }),
    );
    assert_eq!(ok_vuln["matrix_summary"]["vuln"], 1);

    // 5. Intruder: static out-of-scope Host header override is surfaced in resolve_tool_target_urls,
    //    baseline_request=false emits a soft-404 warning, and autonomous start_intruder without
    //    max_requests enforces the default 2000-request cap.
    let (itab, _) = call_sync_tool(
        &mut app,
        "set_http_to_intruder",
        json!({
            "targetHostname": "shop.example.test",
            "targetPort": 443,
            "usesHttps": true,
            "auto_mark": false,
            "content": "GET /§p§ HTTP/1.1\r\nHost: evil.outside.test\r\n\r\n"
        }),
    );
    let iid = itab["id"].as_u64().unwrap();
    let (cfg_out, _) = call_sync_tool(
        &mut app,
        "configure_intruder",
        json!({
            "id": iid,
            "attack_type": "sniper",
            "payload_sets": [{"type": "numbers", "from": 1, "to": 2500, "step": 1}],
            "options": {"baseline_request": false}
        }),
    );
    assert!(
        cfg_out["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().is_some_and(|s| s.contains("baseline_request"))),
        "disabling baseline_request should emit a soft-404/SPA warning: {cfg_out}"
    );
    let start_call = ToolCallRequest {
        id: "int-cap".into(),
        name: "start_intruder".into(),
        arguments: json!({"id": iid}),
    };
    let resolved_urls = app.resolve_tool_target_urls(&start_call);
    assert!(
        resolved_urls
            .iter()
            .any(|u| u.contains("evil.outside.test")),
        "static out-of-scope Host header must be surfaced for Hardline Scope Gate: {resolved_urls:?}"
    );
    let agent_bridge::ToolDispatch::Ready { item: capped, .. } =
        app.dispatch_agent_tool(0, &start_call)
    else {
        panic!("expected default auto max_requests cap rejection");
    };
    assert!(
        !capped.ok && capped.content.contains("2000"),
        "expected default 2000-request cap error, got: {}",
        capped.content
    );
}

#[test]
fn memory_only_chats_never_persist_to_sqlite_and_ui_label_is_honest() {
    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(
        dir.path().to_path_buf(),
        Some(std::path::Path::new("/tmp/privacy.osrust")),
    );
    home.prepare().unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(journal::Event::TestHome(home.clone()))),
    );

    // 1. Plain text chat with Save locally OFF must say memory only and never enter SQLite.
    let s = &mut app.chat.sessions[0];
    s.tools_enabled = false;
    s.record.keep = false;
    s.turns.push(Exchange {
        time: "10:00".into(),
        input: "ephemeral secret thought".into(),
        output: "should stay in ram".into(),
        ..Default::default()
        });
    app.chat.persist_session_db(0, Some("idle"));
    assert!(app.chat.sessions[0].db_id.is_none());
    let conn = super::sessions_db::open(&home).unwrap();
    assert!(
        super::sessions_db::list_sessions(&conn, super::sessions_db::SessionFilter::All, "", 10)
            .unwrap()
            .is_empty()
    );
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("Conversation in memory only"));

    // 2. Agent chat with Save redacted history OFF must also never enter SQLite.
    act(&mut app, A::ToggleTools(true));
    act(&mut app, A::ToggleSaveSqlite(false));
    app.chat.persist_session_db(0, Some("idle"));
    assert!(app.chat.sessions[0].db_id.is_none());
    assert!(
        super::sessions_db::list_sessions(&conn, super::sessions_db::SessionFilter::All, "", 10)
            .unwrap()
            .is_empty()
    );
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("Conversation in memory only"));
}

#[test]
fn save_as_wipes_old_turns_db_id_saved_sessions_and_resume_header() {
    let dir = tempfile::tempdir().unwrap();
    let proj_a = dir.path().join("alpha.osrust");
    let proj_b = dir.path().join("beta.osrust");
    std::fs::write(&proj_a, b"a").unwrap();
    std::fs::write(&proj_b, b"b").unwrap();
    let home_a = home::Home::new(dir.path().to_path_buf(), Some(&proj_a));
    home_a.prepare().unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(journal::Event::TestHome(home_a.clone()))),
    );

    let s = &mut app.chat.sessions[0];
    s.turns.push(Exchange {
        time: "10:00".into(),
        input: "Project A secret note".into(),
        output: "Project A answer".into(),
        ..Default::default()
        });
    s.resume_header = "[Resumed Session]\nTarget: alpha.example".into();
    app.chat.persist_session_db(0, Some("idle"));
    assert!(app.chat.sessions[0].db_id.is_some());
    assert_eq!(app.chat.saved_sessions.len(), 1);

    let _task = app.chat.project_saved(&proj_b);
    assert_eq!(app.chat.sessions.len(), 1);
    assert!(app.chat.sessions[0].turns.is_empty());
    assert!(app.chat.sessions[0].db_id.is_none());
    assert!(app.chat.sessions[0].resume_header.is_empty());
    assert!(app.chat.saved_sessions.is_empty());
}

#[test]
fn duplicate_title_legacy_chats_bind_distinct_ids_and_delete_prevents_resurrection() {
    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(
        dir.path().to_path_buf(),
        Some(std::path::Path::new("/tmp/duptitles.osrust")),
    );
    home.prepare().unwrap();
    let legacy = serde_json::json!([
        {
            "provider": "OpenAI",
            "record": {"title": "Shared Title", "summary": "", "archived": false, "keep": true},
            "turns": [{"time": "10:00", "input": "alpha", "output": "one"}]
        },
        {
            "provider": "OpenAI",
            "record": {"title": "Shared Title", "summary": "", "archived": false, "keep": true},
            "turns": [{"time": "10:01", "input": "beta", "output": "two"}]
        }
    ]);
    std::fs::write(&home.sessions, serde_json::to_vec(&legacy).unwrap()).unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(journal::Event::TestHome(home.clone()))),
    );
    assert_eq!(app.chat.saved_sessions.len(), 2);

    let k0 = super::sessions_db::legacy_key_for_row(
        0,
        "OpenAI",
        "Shared Title",
        false,
        &[("alpha", "one")],
    );
    let k1 = super::sessions_db::legacy_key_for_row(
        1,
        "OpenAI",
        "Shared Title",
        false,
        &[("beta", "two")],
    );
    let id0 = app
        .chat
        .saved_sessions
        .iter()
        .find(|r| r.legacy_key.as_deref() == Some(k0.as_str()))
        .unwrap()
        .id;
    let id1 = app
        .chat
        .saved_sessions
        .iter()
        .find(|r| r.legacy_key.as_deref() == Some(k1.as_str()))
        .unwrap()
        .id;
    assert_ne!(id0, id1);

    let s0 = app.chat.sessions.iter().find(|s| s.db_id == Some(id0)).unwrap();
    let s1 = app.chat.sessions.iter().find(|s| s.db_id == Some(id1)).unwrap();
    assert_eq!(s0.turns[0].input, "alpha");
    assert_eq!(s1.turns[0].input, "beta");

    // Delete id0: removes open tab, writes tombstone, and does NOT resurrect on reload.
    act(&mut app, A::DeleteSavedSession(id0));
    assert!(app.chat.sessions.iter().all(|s| s.db_id != Some(id0)));

    let mut reloaded = App::default();
    reloaded.chat.notice_remaining = 0;
    reloaded.go(Tab::Chat, 0);
    finish(
        &mut reloaded,
        msg(A::Journal(journal::Event::TestHome(home))),
    );
    assert_eq!(reloaded.chat.saved_sessions.len(), 1);
    assert_eq!(reloaded.chat.saved_sessions[0].id, id1);
    assert!(reloaded.chat.sessions.iter().all(|s| s.db_id != Some(id0)));
}

#[test]
fn clear_boundary_persists_in_sqlite_and_keeps_cleared_turns_out_of_resume_header() {
    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(
        dir.path().to_path_buf(),
        Some(std::path::Path::new("/tmp/clearboundary.osrust")),
    );
    home.prepare().unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(journal::Event::TestHome(home.clone()))),
    );

    let s = &mut app.chat.sessions[0];
    s.tools_enabled = false;
    s.record.keep = true;
    s.turns.push(Exchange {
        time: "10:00".into(),
        input: "Old turn before clear".into(),
        output: "Old answer".into(),
        ..Default::default()
        });
    app.chat.persist_session_db(0, Some("idle"));
    let saved_id = app.chat.sessions[0].db_id.unwrap();

    // Execute /clear via composer command dispatch; must update sessions.db immediately.
    finish(
        &mut app,
        msg(A::Command(commands::Command::Run("/clear".into()))),
    );
    let conn = super::sessions_db::open(&home).unwrap();
    let loaded = super::sessions_db::load_session(&conn, saved_id)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.cleared, 1);
    assert_eq!(loaded.offset, 1);

    // Reopen from SQLite: boundary survives and resume_header stays empty because all turns were cleared.
    app.chat.sessions = vec![Session::new(Provider::OpenAI.profile())];
    app.chat.index = 0;
    act(&mut app, A::OpenSavedSession(saved_id));
    let resumed = &app.chat.sessions[app.chat.index];
    assert_eq!(resumed.record.cleared, 1);
    assert_eq!(resumed.record.offset, 1);
    assert!(resumed.resume_header.is_empty());
}

#[test]
fn examples_tab_renders_english_commands_substitutes_target_and_inserts_into_composer() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    app.height = 3600. * app.zoom;
    act(&mut app, A::WorkflowTarget("https://shop.example".into()));
    act(&mut app, A::Page(Page::Examples));

    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("Prompts"));
    assert!(layout.has_text("My Prompts"));
    assert!(layout.has_text("1. Orchestrator loop (full & phased)"));
    assert!(layout.has_text("2. Manual /goal template (all-in-one)"));
    assert!(layout.has_text("3. Execution mode & workflow helpers"));
    assert!(layout.has_text("4. Session & context helpers"));
    assert!(layout.has_text("/workflow run pentest-full-engagement https://shop.example --auto"));
    assert!(layout.has_text("/workflow run pentest-recon-scope https://shop.example --auto"));
    assert!(layout.has_text("/workflow run pentest-recon-fetch https://shop.example --auto"));
    assert!(layout.has_text("/workflow run pentest-full-engagement https://shop.example --auto"));
    assert!(layout.has_text("/workflow run pentest-discovery-expansion https://shop.example --auto"));
    assert!(layout.has_text("/workflow policy in_scope_auto"));

    // "Use in chat" inserts into composer and switches to Chat without auto-sending.
    let cmd = "/workflow run pentest-recon-fetch https://shop.example --auto".to_owned();
    act(&mut app, A::UseExampleCommand(cmd.clone()));
    assert!(matches!(app.chat.page, Page::Chat));
    assert_eq!(app.chat.sessions[app.chat.index].editor.text(), cmd);
    assert!(app.chat.sessions[app.chat.index].pending.is_none());

    // Busy guard refuses overwriting composer while a turn is pending.
    let token = Arc::new(());
    let (_, handle) = Task::<M>::none().abortable();
    app.chat.sessions[app.chat.index].pending = Some((token, handle.abort_on_drop()));
    act(&mut app, A::UseExampleCommand("/compact".into()));
    assert_eq!(app.chat.sessions[app.chat.index].editor.text(), cmd);
}

#[test]
fn web_memory_auto_sync_watches_proxy_only_extracts_js_indexes_and_resets_on_replace() {
    use kibo::agents::kibo::{web_index, web_memory};
    use kibo::agents::orchestrator::OrchestratorPhase;

    let dir = tempfile::tempdir().unwrap();
    let project_path = dir.path().join("shop.osrust");
    let mut app = App::default();
    let home = super::home::Home::new(dir.path().to_path_buf(), Some(&project_path));
    let web_dir = home.web_memory_root(Some(&project_path));
    home.prepare().unwrap();
    app.project_file = Some(project_path.clone());
    app.chat.storage.home = Some(home);

    let make_entry = |url: &str, body: &str| {
        let har = serde_json::json!({
            "log": {
                "entries": [{
                    "request": { "method": "GET", "url": url },
                    "response": {
                        "status": 200,
                        "headers": [{ "name": "Content-Type", "value": "text/html" }],
                        "content": { "text": body }
                    }
                }]
            }
        });
        kibo::Project::from_har(har.to_string().as_bytes())
            .unwrap()
            .entries
            .into_iter()
            .next()
            .unwrap()
    };

    // 1. In ReconPassive, auto_sync enables watch with allow_fetch=false (zero outbound requests).
    app.chat.sessions[0]
        .phase_guard
        .set_phase(OrchestratorPhase::ReconPassive);
    let call_passive = ToolCallRequest {
        id: "wm-watch-passive".into(),
        name: "save_web_memory".into(),
        arguments: serde_json::json!({
            "target": "shop.example",
            "action": "sync_history",
            "auto_sync": true,
            "auto_fetch_js": true
        }),
    };
    let agent_bridge::ToolDispatch::Pending { task, .. } =
        app.dispatch_agent_tool(0, &call_passive)
    else {
        panic!("expected pending save_web_memory task");
    };
    drop(task);
    assert!(
        !app.chat
            .web_watch
            .targets
            .get("shop.example")
            .unwrap()
            .allow_fetch
    );

    // 2. Outside ReconPassive, allow_fetch=true and initial call succeeds in one shot.
    app.chat.sessions[0]
        .phase_guard
        .set_phase(OrchestratorPhase::ReconWithFetch);
    app.project.entries.push(make_entry(
        "https://shop.example/",
        "<html><script>function initApp(){return '/api/v1/cart';}</script></html>",
    ));
    let call_watch = ToolCallRequest {
        id: "wm-watch-1".into(),
        name: "save_web_memory".into(),
        arguments: serde_json::json!({
            "target": "shop.example",
            "action": "sync_history",
            "auto_sync": true,
            "auto_fetch_js": true,
            "include_cdn": true
        }),
    };
    let agent_bridge::ToolDispatch::Pending { task, .. } = app.dispatch_agent_tool(0, &call_watch)
    else {
        panic!("expected pending save_web_memory task");
    };
    let rt = kibo::core::resource_pool::shared_io_runtime().unwrap();
    let _ = rt.block_on(async {
        use iced::futures::StreamExt;
        let mut s = iced_runtime::task::into_stream(task).unwrap();
        let _ = s.next().await;
    });
    assert!(
        app.chat
            .web_watch
            .targets
            .get("shop.example")
            .unwrap()
            .allow_fetch
    );
    let m0 = web_memory::load_manifest(&web_dir, "shop.example").unwrap();
    assert_eq!(m0.exchanges.len(), 1);
    assert_eq!(m0.assets.len(), 1);

    // 3. Unrelated host is ignored by schedule_web_memory_autosync.
    app.project
        .entries
        .push(make_entry("https://other.example/", "<html>noop</html>"));
    let _ = app.schedule_web_memory_autosync(1..2, &[]);
    assert!(!app.chat.web_watch.in_flight);
    assert!(app.chat.web_watch.pending_indices.is_empty());

    // 4. Matching subdomain Proxy entry arriving while in_flight is queued, not dropped.
    app.project.entries.push(make_entry(
        "https://api.shop.example/app",
        "<html><script>function loadOrders(){return '/api/v1/orders';}</script></html>",
    ));
    app.chat.web_watch.in_flight = true;
    let _ = app.schedule_web_memory_autosync(2..3, &[]);
    assert!(app.chat.web_watch.pending_indices.contains(&2));

    // Finishing the prior cycle drains pending_indices and triggers the follow-up auto-sync.
    let follow_task = app.finish_web_memory_autosync(app.project_epoch, true);
    assert!(app.chat.web_watch.in_flight);
    let done_msg = rt.block_on(async {
        use iced::futures::StreamExt;
        let mut s = iced_runtime::task::into_stream(follow_task).unwrap();
        match s.next().await {
            Some(iced_runtime::Action::Output(m)) => Some(m),
            _ => None,
        }
    });
    let _ = app.update(done_msg.expect("expected WebMemoryAutoSyncDone"));
    assert!(!app.chat.web_watch.in_flight);
    let m1 = web_memory::load_manifest(&web_dir, "shop.example").unwrap();
    assert_eq!(m1.exchanges.len(), 1);
    assert_eq!(m1.assets.len(), 1);
    let m_sub = web_memory::load_manifest(&web_dir, "api.shop.example").unwrap();
    assert_eq!(m_sub.exchanges.len(), 1);
    assert_eq!(m_sub.assets.len(), 1);
    let idx_cov = web_index::coverage_report(&web_dir, "api.shop.example").unwrap();
    assert_eq!(idx_cov["indexed"], true, "{idx_cov}");
    assert!(
        idx_cov["ready_documents"].as_u64().unwrap_or(0) >= 1,
        "{idx_cov}"
    );

    // 5. action=unwatch removes target cleanly.
    let unwatch = ToolCallRequest {
        id: "wm-unwatch".into(),
        name: "save_web_memory".into(),
        arguments: serde_json::json!({
            "target": "shop.example",
            "action": "unwatch"
        }),
    };
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &unwatch)
    else {
        panic!("expected sync ready unwatch result");
    };
    assert!(item.ok);
    assert!(app.chat.web_watch.targets.is_empty());

    // 6. Re-enable then replace project: in-memory watch resets cleanly.
    app.chat.web_watch.targets.insert(
        "shop.example".into(),
        agent_bridge::WebMemoryWatchTarget {
            target_key: "shop.example".into(),
            target: "shop.example".into(),
            include_cdn: true,
            cdn_host: None,
            allow_fetch: true,
        },
    );
    app.replace(kibo::Project::default(), "Other".into());
    assert!(app.chat.web_watch.targets.is_empty());
    assert!(app.chat.web_watch.pending_indices.is_empty());
}

#[test]
fn subagent_delegation_exposes_readonly_tools_and_steers_codex_native_calls() {
    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(dir.path().to_path_buf(), None);
    home.prepare().unwrap();

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home))),
    );

    let har = r#"{"log":{"entries":[
        {"request":{"method":"POST","url":"https://api.example.test/graphql","headers":[{"name":"Host","value":"api.example.test"}]},"response":{"status":200,"content":{"text":"{\"data\":{\"viewer\":{}}}"}}}
    ]}}"#;
    app.project = kibo::Project::from_har(har.as_bytes()).unwrap();

    // 1. Native Codex multi_agent_v1__* returns clear steering toward delegate_pentest_task.
    let native_call = ToolCallRequest {
        id: "codex-native-1".into(),
        name: "multi_agent_v1__spawn_agent".into(),
        arguments: json!({"task": "inspect graphql"}),
    };
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &native_call)
    else {
        panic!("expected sync corrective error for multi_agent_v1__spawn_agent");
    };
    assert!(!item.ok);
    assert!(
        item.content.contains("delegate_pentest_task"),
        "expected steering toward delegate_pentest_task: {}",
        item.content
    );

    // 2. Subagent snapshot executor supports all 14 modern read-only tools and blocks nested spawns.
    let snap = agent_bridge::SubagentSnapshot {
        project: Arc::new(app.project.clone()),
        project_name: app.name.clone(),
        web_memory_dir: app.web_memory_dir().ok(),
        target_memory_dir: app.target_memory_dir().ok(),
        library: std::sync::Mutex::new(app.chat.sessions[0].record.library.clone()),
        intruder_tabs: json!({"tabs": []}),
        intruder_attacks: json!({"attacks": []}),
        allow_memory_write: false,
        allow_network_test: false,
        allow_out_of_scope: false,
        api_key: None,
        active_requests_budget: Arc::new(std::sync::atomic::AtomicUsize::new(10)),
        active_requests_used: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    };
    let (ok_search, search_out) = agent_bridge::execute_readonly_snapshot_tool(
        &snap,
        "search_http_proxy",
        &json!({"query": "graphql"}),
    );
    assert!(ok_search, "{search_out}");
    assert!(search_out.contains("api.example.test"), "{search_out}");

    let (ok_full, full_out) = agent_bridge::execute_readonly_snapshot_tool(
        &snap,
        "get_http_full",
        &json!({"id": 1}),
    );
    assert!(ok_full, "{full_out}");
    assert!(full_out.contains("viewer"), "{full_out}");

    let (ok_find, find_out) =
        agent_bridge::execute_readonly_snapshot_tool(&snap, "find_memory", &json!({}));
    assert!(ok_find, "{find_out}");
    assert!(find_out.contains("targets"), "{find_out}");

    let (ok_tabs, _) =
        agent_bridge::execute_readonly_snapshot_tool(&snap, "list_intruder_tabs", &json!({}));
    assert!(ok_tabs);

    let (ok_nested, nested_out) = agent_bridge::execute_readonly_snapshot_tool(
        &snap,
        "delegate_pentest_task",
        &json!({"goal": "recurse"}),
    );
    assert!(!ok_nested);
    assert!(nested_out.contains("cannot spawn nested subagents"));

    // 3. delegate_pentest_task dispatches as ToolDispatch::Pending in ReconPassive too.
    app.chat.sessions[0]
        .phase_guard
        .set_phase(kibo::agents::orchestrator::OrchestratorPhase::ReconPassive);
    let del_call = ToolCallRequest {
        id: "del-1".into(),
        name: "delegate_pentest_task".into(),
        arguments: json!({
            "tasks": [
                {"role": "GraphQL Analyst", "goal": "Inspect GraphQL operations"},
                {"role": "JS Analyst", "goal": "Inspect JS memory"}
            ]
        }),
    };
    let dispatched = app.dispatch_agent_tool(0, &del_call);
    assert!(
        matches!(dispatched, agent_bridge::ToolDispatch::Pending { .. }),
        "delegate_pentest_task should dispatch async subagents"
    );

    // 4. Subagent mode='memory_write' allows save_memory in ReconPassive (and blocks test_endpoint),
    //    while mode='active_test' is blocked in ReconPassive and allowed in Testing + loopback HTTP.
    let mem_snap = agent_bridge::SubagentSnapshot {
        project: Arc::new(app.project.clone()),
        project_name: app.name.clone(),
        web_memory_dir: app.web_memory_dir().ok(),
        target_memory_dir: app.target_memory_dir().ok(),
        library: std::sync::Mutex::new(app.chat.sessions[0].record.library.clone()),
        intruder_tabs: json!({"tabs": []}),
        intruder_attacks: json!({"attacks": []}),
        allow_memory_write: true,
        allow_network_test: false,
        allow_out_of_scope: false,
        api_key: None,
        active_requests_budget: Arc::new(std::sync::atomic::AtomicUsize::new(5)),
        active_requests_used: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    };
    let (ok_save, save_out) = agent_bridge::execute_readonly_snapshot_tool(
        &mem_snap,
        "save_memory",
        &json!({
            "target": "api.example.test",
            "action": "add_fact",
            "kind": "endpoint",
            "text": "POST /graphql viewer query"
        }),
    );
    assert!(ok_save, "memory_write subagent should write .kmem.lz4: {save_out}");

    let (ok_net_blocked, net_blocked_out) =
        agent_bridge::execute_subagent_test_endpoint(&mem_snap, &json!({"url": "https://api.example.test/graphql"}));
    assert!(!ok_net_blocked);
    assert!(net_blocked_out.contains("active_test"));

    let active_in_recon = ToolCallRequest {
        id: "del-active-recon".into(),
        name: "delegate_pentest_task".into(),
        arguments: json!({
            "mode": "active_test",
            "goal": "Probe /graphql"
        }),
    };
    let agent_bridge::ToolDispatch::Ready { item: blocked_active, .. } =
        app.dispatch_agent_tool(0, &active_in_recon)
    else {
        panic!("active_test must be rejected synchronously in ReconPassive");
    };
    assert!(!blocked_active.ok);
    assert!(blocked_active.content.contains("Testing or Full"));

    // 5. In Testing phase with loopback scope, active_test subagent test_endpoint sends HTTP and enforces scope.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"tested\":true}");
        }
    });
    app.project
        .scope
        .add(&format!("http://127.0.0.1:{port}"), false, false)
        .unwrap();
    let active_snap = agent_bridge::SubagentSnapshot {
        project: Arc::new(app.project.clone()),
        project_name: app.name.clone(),
        web_memory_dir: app.web_memory_dir().ok(),
        target_memory_dir: app.target_memory_dir().ok(),
        library: std::sync::Mutex::new(app.chat.sessions[0].record.library.clone()),
        intruder_tabs: json!({"tabs": []}),
        intruder_attacks: json!({"attacks": []}),
        allow_memory_write: true,
        allow_network_test: true,
        allow_out_of_scope: false,
        api_key: None,
        active_requests_budget: Arc::new(std::sync::atomic::AtomicUsize::new(5)),
        active_requests_used: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    };
    let (ok_oos, oos_out) = agent_bridge::execute_subagent_test_endpoint(
        &active_snap,
        &json!({"url": "https://outside.invalid/"}),
    );
    assert!(!ok_oos);
    assert!(oos_out.contains("outside Project::scope"), "{oos_out}");

    let (ok_hit, hit_out) = agent_bridge::execute_subagent_test_endpoint(
        &active_snap,
        &json!({"url": format!("http://127.0.0.1:{port}/api/check"), "method": "POST", "body": "{\"ping\":1}"}),
    );
    srv.join().unwrap();
    assert!(ok_hit, "{hit_out}");
    assert!(hit_out.contains("\"status\":200"), "{hit_out}");
    assert!(hit_out.contains("tested"), "{hit_out}");
}

#[test]
fn workflow_state_store_tracks_real_agent_progress_and_persists() {
    use kibo::agents::orchestrator::{OrchestratorPhase, ReconStage};

    let dir = tempfile::tempdir().unwrap();
    let home = home::Home::new(dir.path().to_path_buf(), None);

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home.clone()))),
    );

    let mut goal = pentest::build_workflow_goal("api-scan https://api.example.test");
    goal.transition(plan::Phase::Running, "");
    {
        let s = &mut app.chat.sessions[0];
        s.workflow_active = true;
        s.record.plan.goals.push(goal);
        s.mark_goal_started();
        s.workflow_store.reset_for_goal(
            OrchestratorPhase::Testing,
            ReconStage::Stage6VerificationHandoff,
            "api.example.test",
            24,
        );

        s.workflow_store.record_tool_start(
            "save_web_memory",
            OrchestratorPhase::Testing,
            ReconStage::Stage6VerificationHandoff,
            1,
            24,
        );
        s.workflow_store.record_tool_outcome(
            "save_web_memory",
            true,
            r#"{"captured_exchanges":5,"assets_created":2,"refs_pending":1}"#,
            OrchestratorPhase::Testing,
            ReconStage::Stage6VerificationHandoff,
        );

        s.workflow_store.record_tool_start(
            "save_memory",
            OrchestratorPhase::Testing,
            ReconStage::Stage6VerificationHandoff,
            2,
            24,
        );
        s.workflow_store.record_tool_outcome(
            "save_memory",
            true,
            r#"{"target":"api.example.test","matrix_summary":{"total":4,"vuln":1,"refuted":1,"skipped":0}}"#,
            OrchestratorPhase::Testing,
            ReconStage::Stage6VerificationHandoff,
        );

        s.workflow_store.record_tool_start(
            "record_test",
            OrchestratorPhase::Testing,
            ReconStage::Stage6VerificationHandoff,
            3,
            24,
        );
        s.workflow_store.record_tool_outcome(
            "record_test",
            true,
            r#"{"result":{"matrix_summary":{"total":4,"vuln":1,"refuted":2,"skipped":0}}}"#,
            OrchestratorPhase::Testing,
            ReconStage::Stage6VerificationHandoff,
        );

        let orch_cfg = Default::default();
        let snap = s
            .activity_snapshot(&orch_cfg)
            .expect("activity snapshot should be present");
        assert!(snap.goal_usage_known, "goal_meter must be initialized");
        assert_eq!(snap.done, 3);
        assert_eq!(snap.total, 4);
        assert_eq!(snap.percent, 75);
        assert_eq!(s.workflow_store.web_exchanges, 5);
        assert_eq!(s.workflow_store.web_assets, 2);
        assert_eq!(s.workflow_store.web_pending_refs, 1);
        assert_eq!(s.workflow_store.tools_succeeded, 3);

        let summary = s.workflow_store.summary_line();
        assert!(summary.contains("Matrix 3/4"), "{summary}");
        assert!(summary.contains("Tools 3 ok"), "{summary}");

        pentest::PersistedWorkflow {
            goals: s.record.plan.goals.clone(),
            ledger: Default::default(),
            strict_verify: s.strict_verify,
            autonomy: s.autonomy_policy,
            workflow_store: s.workflow_store.clone(),
        }
        .save_with_key(&home, "")
        .unwrap();
    }

    let mut app2 = App::default();
    app2.chat.notice_remaining = 0;
    app2.go(Tab::Chat, 0);
    finish(
        &mut app2,
        msg(A::Journal(super::journal::Event::TestHome(home.clone()))),
    );
    let restored = &app2.chat.sessions[0].workflow_store;
    assert_eq!(restored.matrix_done, 3);
    assert_eq!(restored.matrix_total, 4);
    assert_eq!(restored.web_exchanges, 5);
    assert_eq!(restored.tools_succeeded, 3);
}

#[test]
fn target_memory_and_web_memory_isolate_by_project_and_canonical_host() {
    use kibo::agents::kibo::{target_memory, web_memory};

    let dir = tempfile::tempdir().unwrap();
    let proj_a = dir.path().join("project-a.osrust");
    let proj_b = dir.path().join("project-b.osrust");
    let home_a = home::Home::new(dir.path().join("root"), Some(&proj_a));
    let home_b = home::Home::new(dir.path().join("root"), Some(&proj_b));

    assert_ne!(home_a.target_memory_root(), home_b.target_memory_root());
    assert_eq!(
        home_a.web_memory_root(Some(&proj_a)),
        home_b.web_memory_root(Some(&proj_b))
    );

    let temp_a = home::Home::new(dir.path().join("root"), None);
    let temp_b = home::Home::new(dir.path().join("root"), None);
    assert_ne!(temp_a.target_memory_root(), temp_b.target_memory_root());
    assert_eq!(temp_a.web_memory_root(None), temp_b.web_memory_root(None));

    // Within one project, canonical hostnames share one store while distinct subdomains stay separate.
    let tm_dir_a = home_a.target_memory_root();
    let path_1 = target_memory::target_memory_path(&tm_dir_a, "https://App.Example.com.:8443/login")
        .unwrap();
    let path_2 = target_memory::target_memory_path(&tm_dir_a, "app.example.com").unwrap();
    let path_api = target_memory::target_memory_path(&tm_dir_a, "https://api.example.com/v1")
        .unwrap();
    assert_eq!(path_1, path_2);
    assert_ne!(path_1, path_api);

    let wm_dir_a = home_a.web_memory_root(Some(&proj_a));
    let wm_dir_b = home_b.web_memory_root(Some(&proj_b));
    assert_eq!(wm_dir_a, wm_dir_b);
    let wm_1 = web_memory::WebManifest::new("https://App.Example.com.:8443/", 0).unwrap();
    let wm_2 = web_memory::WebManifest::new("app.example.com", 0).unwrap();
    let wm_api = web_memory::WebManifest::new("https://api.example.com/", 0).unwrap();
    assert_eq!(wm_1.target_key, wm_2.target_key);
    assert_ne!(wm_1.target_key, wm_api.target_key);
}

#[test]
fn tool_bridge_refusal_detector_nudges_and_cli_bridge_lists_save_web_memory() {
    let refusal = "Saya cek ulang registry tool yang bisa dipanggil di sesi ini. Tool Kibo untuk proxy, web memory, Repeater, Intruder, dan delegasi tidak muncul. Bridge Kibo perlu mengekspos save_web_memory ke sesi ini.";
    let nudge = super::detect_missing_tool_bridge_claim(refusal, false)
        .expect("should detect false missing-tool-registry refusal");
    assert!(nudge.contains("opensuite-tool-call"), "{nudge}");
    assert!(nudge.contains("save_web_memory"), "{nudge}");

    let normal_reply = "Web memory sync selesai untuk target example.com.";
    assert!(super::detect_missing_tool_bridge_claim(normal_reply, false).is_none());

    let pseudo_bridge = "The Kibo bridge request has been issued for:\nHTTP proxy history\nPlease provide the bridge’s returned JSON so I can continue.";
    let pseudo_nudge = super::detect_missing_tool_bridge_claim(pseudo_bridge, false)
        .expect("should detect pseudo-bridge prose without opensuite-tool-call");
    assert!(pseudo_nudge.contains("opensuite-tool-call"), "{pseudo_nudge}");
    let after_tools = super::detect_missing_tool_bridge_claim(pseudo_bridge, true)
        .expect("should direct the model to existing tool results");
    assert!(after_tools.contains("already executed"), "{after_tools}");
    assert!(!after_tools.contains("did NOT execute"), "{after_tools}");
}

#[test]
fn subagent_test_endpoint_blocks_destructive_urls_host_override_and_invalid_marker() {
    let mut app = App::default();
    app.project = kibo::Project::from_har(
        r#"{"log":{"entries":[{"request":{"method":"GET","url":"https://api.example.test/health","headers":[{"name":"Host","value":"api.example.test"}]},"response":{"status":200,"content":{"text":"ok"}}}]}}"#
            .as_bytes(),
    )
    .unwrap();
    app.project.scope.add("https://api.example.test/", false, false).unwrap();
    let snap = agent_bridge::SubagentSnapshot {
        project: Arc::new(app.project.clone()),
        project_name: app.name.clone(),
        web_memory_dir: None,
        target_memory_dir: None,
        library: std::sync::Mutex::new(app.chat.sessions[0].record.library.clone()),
        intruder_tabs: json!({"tabs": []}),
        intruder_attacks: json!({"attacks": []}),
        allow_memory_write: false,
        allow_network_test: true,
        allow_out_of_scope: false,
        api_key: None,
        active_requests_budget: Arc::new(std::sync::atomic::AtomicUsize::new(5)),
        active_requests_used: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    };

    let (ok_logout, out_logout) = agent_bridge::execute_subagent_test_endpoint(
        &snap,
        &json!({"url": "https://api.example.test/logout"}),
    );
    assert!(!ok_logout);
    assert!(out_logout.contains("destructive URL"), "{out_logout}");

    let (ok_host, out_host) = agent_bridge::execute_subagent_test_endpoint(
        &snap,
        &json!({"url": "https://api.example.test/health", "headers": {"Host": "evil.invalid"}}),
    );
    assert!(!ok_host);
    assert!(out_host.contains("Host header"), "{out_host}");

    let (ok_marker, out_marker) = agent_bridge::execute_subagent_test_endpoint(
        &snap,
        &json!({"url": "https://api.example.test/health", "marker": "bad\r\nX-Injected: 1"}),
    );
    assert!(!ok_marker);
    assert!(out_marker.contains("engagement marker"), "{out_marker}");
}

#[test]
fn custom_prompt_templates_add_edit_use_and_delete() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    act(&mut app, A::Page(Page::Examples));

    act(&mut app, A::NewPromptTemplate);
    act(&mut app, A::SetPromptTitle("GraphQL Introspect".into()));
    act(
        &mut app,
        A::SetPromptBody("/goal Inspect GraphQL schema on target".into()),
    );
    act(&mut app, A::SavePromptTemplate);
    assert_eq!(app.chat.custom_prompts.len(), 1);
    let id = app.chat.custom_prompts[0].id.clone();
    assert_eq!(app.chat.custom_prompts[0].title, "GraphQL Introspect");

    // Edit existing prompt template.
    act(&mut app, A::EditPromptTemplate(id.clone()));
    act(&mut app, A::SetPromptTitle("GraphQL Audit".into()));
    act(&mut app, A::SavePromptTemplate);
    assert_eq!(app.chat.custom_prompts[0].title, "GraphQL Audit");

    // Use in chat inserts into composer without sending.
    let body = app.chat.custom_prompts[0].body.clone();
    act(&mut app, A::UseExampleCommand(body.clone()));
    assert!(matches!(app.chat.page, Page::Chat));
    assert_eq!(app.chat.sessions[app.chat.index].editor.text(), body);

    // Delete removes it cleanly.
    act(&mut app, A::Page(Page::Examples));
    act(&mut app, A::DeletePromptTemplate(id));
    assert!(app.chat.custom_prompts.is_empty());
}

#[test]
fn stopping_mid_stream_preserves_thinking_tools_and_partial_reply() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    act(&mut app, A::Choose(Provider::DeepSeek));
    act(
        &mut app,
        A::Set(Field::Key, Zeroizing::new("mock-secret".into())),
    );
    act(
        &mut app,
        A::Set(Field::Model, Zeroizing::new("model".into())),
    );
    let s = &mut app.chat.sessions[app.chat.index];
    s.editor = text_editor::Content::with_text("Scan target");
    let _ = app.update(msg(A::Send));
    let token = app.chat.sessions[app.chat.index]
        .pending
        .as_ref()
        .unwrap()
        .0
        .clone();
    act(
        &mut app,
        A::Update(token.clone(), Progress::Thinking("checking scope".into())),
    );
    act(
        &mut app,
        A::Update(token, Progress::Delta("Partial findings".into())),
    );
    act(&mut app, A::Stop);
    let s = &app.chat.sessions[app.chat.index];
    assert_eq!(s.turns.len(), 1);
    assert_eq!(s.turns[0].input, "Scan target");
    assert!(s.turns[0].output.contains("Partial findings"));
    assert!(s.turns[0].output.contains("[Stopped]"));
    assert_eq!(s.turns[0].thinking, "checking scope");
}

#[test]
fn picking_a_model_dynamically_applies_context_and_output_token_limits() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    let large = Model {
        id: "big-reasoner".into(),
        context_tokens: Some(1_000_000),
        max_output_tokens: Some(256_000),
    };
    let unknown = Model {
        id: "custom-no-caps".into(),
        context_tokens: None,
        max_output_tokens: None,
    };
    let s = &mut app.chat.sessions[app.chat.index];
    s.update(Progress::Models(Ok(vec![large.clone(), unknown.clone()])));
    act(&mut app, A::PickModel(large));
    assert_eq!(app.chat.sessions[app.chat.index].profile.output, "256000");
    assert_eq!(app.chat.sessions[app.chat.index].profile.context, "2250000");

    // A model without reported limits preserves the existing profile values.
    act(&mut app, A::PickModel(unknown));
    assert_eq!(app.chat.sessions[app.chat.index].profile.output, "256000");
    assert_eq!(app.chat.sessions[app.chat.index].profile.context, "2250000");

    // Receiving a refreshed catalog applies limits for the already-selected model.
    let refreshed = Model {
        id: "custom-no-caps".into(),
        context_tokens: Some(32_000),
        max_output_tokens: Some(8_192),
    };
    app.chat.sessions[app.chat.index].update(Progress::Models(Ok(vec![refreshed])));
    assert_eq!(app.chat.sessions[app.chat.index].profile.output, "8192");
    assert_eq!(app.chat.sessions[app.chat.index].profile.context, "72000");
}

#[test]
fn top_level_chat_tab_is_labeled_agents() {
    assert_eq!(Tab::Chat.label(), "Agents");
}

#[test]
fn stopping_before_output_pops_orphaned_user_turn_and_pauses_running_goal() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    act(&mut app, A::Choose(Provider::DeepSeek));
    act(
        &mut app,
        A::Set(Field::Key, Zeroizing::new("mock-secret".into())),
    );
    act(
        &mut app,
        A::Set(Field::Model, Zeroizing::new("model".into())),
    );
    let s = &mut app.chat.sessions[app.chat.index];
    s.tools_enabled = true;
    s.record.plan.goals.push(plan::Goal::new_running(
        "Audit endpoints".into(),
        vec![("Recon".into(), false)],
        vec![],
        vec![],
        "",
    ));
    s.editor = text_editor::Content::with_text("Check target");
    let _ = app.update(msg(A::Send));
    assert!(matches!(
        app.chat.sessions[app.chat.index].agent_turns.last(),
        Some(ChatTurn::User(_))
    ));

    act(&mut app, A::Stop);
    let s = &app.chat.sessions[app.chat.index];
    assert!(
        !matches!(s.agent_turns.last(), Some(ChatTurn::User(_))),
        "orphaned User turn should be popped on Stop before any output"
    );
    assert_eq!(s.record.plan.goals[0].phase, plan::Phase::Paused);
    assert_eq!(s.editor.text().trim(), "Check target");
}

#[test]
fn stopping_with_pending_tool_calls_closes_dangling_tool_results() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    let s = &mut app.chat.sessions[app.chat.index];
    s.tools_enabled = true;
    s.active_user_input = Some("Test IDOR".into());
    s.agent_turns.push(ChatTurn::User("Test IDOR".into()));
    let call = ToolCallRequest {
        id: "call_1".into(),
        name: "send_repeater_http".into(),
        arguments: "{}".into(),
    };
    s.agent_turns.push(ChatTurn::Assistant {
        text: String::new(),
        tool_calls: vec![call.clone()],
    });
    s.pending_tools = Some(PendingToolBatch {
        calls: vec![call],
        in_flight: Vec::new(),
        completed: Vec::new(),
        call_order: vec!["call_1".into()],
        warn_suffixes: HashMap::new(),
        batch_approved: false,
        approval_scope_hash: None,
        approval_policy: None,
    });

    act(&mut app, A::Stop);
    let s = &app.chat.sessions[app.chat.index];
    assert!(s.pending_tools.is_none());
    assert_eq!(s.turns.len(), 1);
    assert!(s.turns[0].output.contains("[Stopped]"));
    let len = s.agent_turns.len();
    assert!(len >= 3);
    assert!(matches!(
        &s.agent_turns[len - 2],
        ChatTurn::Tool { call_id, .. } if call_id == "call_1"
    ));
    assert!(matches!(
        &s.agent_turns[len - 1],
        ChatTurn::Assistant { tool_calls, .. } if tool_calls.is_empty()
    ));
}

#[test]
fn provider_error_mid_tool_loop_preserves_completed_tool_trace() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    let s = &mut app.chat.sessions[app.chat.index];
    s.tools_enabled = true;
    s.active_user_input = Some("Check auth".into());
    s.agent_turns.push(ChatTurn::User("Check auth".into()));
    s.agent_turns.push(ChatTurn::Assistant {
        text: String::new(),
        tool_calls: vec![ToolCallRequest {
            id: "call_ok".into(),
            name: "search_http_proxy".into(),
            arguments: "{}".into(),
        }],
    });
    s.agent_turns.push(ChatTurn::Tool {
        call_id: "call_ok".into(),
        name: "search_http_proxy".into(),
        content: "found 2 requests".into(),
    });
    s.trace.push(TraceCall {
        call_id: "call_ok".into(),
        name: "search_http_proxy".into(),
        args: "{}".into(),
        result: Some("found 2 requests".into()),
        ok: true,
        open: false,
    });

    s.update(Progress::Reply(Err("upstream 502")));
    assert_eq!(s.turns.len(), 1);
    assert_eq!(s.turns[0].tools.len(), 1);
    assert!(s.turns[0].output.contains("upstream 502"));
    assert!(matches!(
        s.agent_turns.last(),
        Some(ChatTurn::Assistant { tool_calls, .. }) if tool_calls.is_empty()
    ));
}

#[test]
fn goal_auto_completes_when_all_tasks_checked_and_reply_finishes() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    act(&mut app, A::Choose(Provider::DeepSeek));
    act(
        &mut app,
        A::Set(Field::Key, Zeroizing::new("mock-secret".into())),
    );
    act(
        &mut app,
        A::Set(Field::Model, Zeroizing::new("model".into())),
    );
    let s = &mut app.chat.sessions[app.chat.index];
    s.record.plan.goals.push(plan::Goal::new_running(
        "Verify login".into(),
        vec![("Check proxy".into(), true), ("Test replay".into(), true)],
        vec![],
        vec![],
        "",
    ));
    s.editor = text_editor::Content::with_text("Summarize findings");
    let _ = app.update(msg(A::Send));
    let token = app.chat.sessions[app.chat.index]
        .pending
        .as_ref()
        .unwrap()
        .0
        .clone();
    act(
        &mut app,
        A::Update(token, Progress::Reply(Ok(Reply::Text("All done.".into())))),
    );
    assert_eq!(
        app.chat.sessions[app.chat.index].record.plan.goals[0].phase,
        plan::Phase::Completed
    );
}

#[test]
fn memory_console_saves_manual_skill_directly_into_active_skills() {
    let mut app = App::default();
    app.go(Tab::Chat, 0);
    act(&mut app, A::Page(Page::Library));
    act(
        &mut app,
        A::MemoryConsole(memory_console::Action::SkillName("idor-audit".into())),
    );
    act(
        &mut app,
        A::MemoryConsole(memory_console::Action::SkillBody(
            text_editor::Action::Edit(text_editor::Edit::Paste(std::sync::Arc::new(
                "# IDOR Audit\nReplay every endpoint with User B token.".into(),
            ))),
        )),
    );
    act(&mut app, A::MemoryConsole(memory_console::Action::SaveSkill));
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("/idor-audit"));
    assert!(layout.has_text("Edit"));
    assert!(layout.has_text("Delete"));

    // Pick existing skill from Available skills dropdown to review & edit in-place.
    act(
        &mut app,
        A::MemoryConsole(memory_console::Action::SelectSkill(
            memory_console::SkillChoice::Existing("idor-audit".into()),
        )),
    );
    assert_eq!(app.chat.memory_console.skill_name, "idor-audit");
    assert!(app.chat.memory_console.skill_body.text().contains("# IDOR Audit"));

    act(
        &mut app,
        A::MemoryConsole(memory_console::Action::EditSkill {
            name: "idor-audit".into(),
            body: "# IDOR Audit v2\nCheck horizontal and vertical access control.".into(),
        }),
    );
    act(&mut app, A::MemoryConsole(memory_console::Action::SaveSkill));
    let edited = TestLayout::window(&app, app.main_window);
    assert!(edited.has_text("/idor-audit"));
    assert!(!edited.has_text("previous version"));
    assert!(!edited.has_text("Rollback"));

    // Delete skill directly from view.
    act(&mut app, A::Library(library::Action::Delete(0)));
    let after_del = TestLayout::window(&app, app.main_window);
    assert!(!after_del.has_text("/idor-audit"));
}

#[test]
fn memory_console_dynamic_target_dropdown_ends_with_new_target_and_runs_pretty_json() {
    let mut app = App::default();
    app.go(Tab::Chat, 0);
    act(&mut app, A::Page(Page::Library));

    // Output box is hidden before clicking Run.
    assert!(app.chat.memory_console.last_output.is_none());

    // Target dropdown always ends with "+ New target...".
    app.chat
        .memory_console
        .set_known_targets(vec!["alpha.test".into(), "beta.test".into()]);
    let opts = app.chat.memory_console.target_options();
    assert_eq!(opts.len(), 3);
    assert_eq!(opts.last(), Some(&memory_console::TargetChoice::NewTarget));

    // Select "+ New target..." and run save_memory + read_memory -> pretty-printed JSON appears.
    act(
        &mut app,
        A::MemoryConsole(memory_console::Action::SelectTool(
            memory_console::MemoryToolKind::SaveMemory,
        )),
    );
    act(
        &mut app,
        A::MemoryConsole(memory_console::Action::SelectTarget(
            memory_console::TargetChoice::NewTarget,
        )),
    );
    act(
        &mut app,
        A::MemoryConsole(memory_console::Action::NewTargetInput(
            "manual-ui.example.test".into(),
        )),
    );
    act(
        &mut app,
        A::MemoryConsole(memory_console::Action::SetField(
            "text",
            "Uses JWT auth".into(),
        )),
    );
    act(&mut app, A::MemoryConsole(memory_console::Action::Run));
    let out = app
        .chat
        .memory_console
        .last_output
        .as_ref()
        .expect("output should appear after clicking Run");
    assert_eq!(out.tool_name, "save_memory");
    assert!(out.pretty_json.contains('\n'), "JSON output should be pretty-printed");
}

#[test]
fn dynamic_goal_and_sub_goal_tools_manage_lifecycle_and_render_in_ui() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;

    // 1. create_goal starts active goal with 0 sub-goals and renders in activity_snapshot.
    let created = app
        .execute_sync_tool(
            "create_goal",
            &serde_json::json!({
                "title": "Audit checkout API",
                "reason": "Verify authorization and price integrity",
                "decisions": ["Stay strictly inside authorized scope"]
            }),
        )
        .expect("create_goal should succeed");
    assert_eq!(created["created"], true);
    assert_eq!(created["goal"]["total"], 0);
    assert!(app.chat.sessions[0].workflow_active);

    // 2. finish_goal must fail before sub-goals are defined.
    let err = app
        .execute_sync_tool("finish_goal", &serde_json::json!({"summary": "Too early"}))
        .unwrap_err();
    assert!(err.contains("create_sub_goals"), "unexpected error: {err}");

    // 3. create_sub_goals populates ordered sub-goals dynamically.
    let added = app
        .execute_sync_tool(
            "create_sub_goals",
            &serde_json::json!({
                "sub_goals": [
                    {"title": "Map checkout endpoints", "accept": "All routes recorded"},
                    {"title": "Test price tampering", "accept": "Baseline vs variant compared"},
                    {"title": "Scratch sub-goal to remove"}
                ]
            }),
        )
        .expect("create_sub_goals should succeed");
    assert_eq!(added["added"], 3);
    assert_eq!(added["goal"]["total"], 3);

    // UI activity snapshot dynamically renders all 3 sub-goals; while idle (Ready) they are Pending,
    // and while a turn is actively running (status == Running), the first incomplete sub-goal is Running.
    let cfg = kibo::agents::orchestrator::ProviderOrchestratorConfig::default();
    let snap_idle = app.chat.sessions[0]
        .activity_snapshot(&cfg)
        .expect("activity snapshot should render active goal");
    assert_eq!(snap_idle.goal_title, "Audit checkout API");
    assert_eq!(snap_idle.tasks.len(), 3);
    assert_eq!(snap_idle.tasks[0].title, "Map checkout endpoints");
    assert_eq!(
        snap_idle.tasks[0].state,
        kibo::agents::orchestrator::TaskRunState::Pending
    );

    // Simulate active execution so activity_snapshot highlights the first pending sub-goal as Running.
    app.chat.sessions[0].writing = Some(writing::Step::Section(0));
    let snap = app.chat.sessions[0]
        .activity_snapshot(&cfg)
        .expect("activity snapshot should render active goal while running");
    assert_eq!(
        snap.tasks[0].state,
        kibo::agents::orchestrator::TaskRunState::Running
    );
    assert_eq!(
        snap.tasks[1].state,
        kibo::agents::orchestrator::TaskRunState::Pending
    );
    app.chat.sessions[0].writing = None;

    // 4. read_sub_goal (omitting step) reads current sub-goal #1.
    let sg1 = app
        .execute_sync_tool("read_sub_goal", &serde_json::json!({}))
        .expect("read_sub_goal should succeed");
    assert_eq!(sg1["step"], 1);
    assert_eq!(sg1["title"], "Map checkout endpoints");
    assert_eq!(sg1["is_current"], true);

    // 5. update_sub_goal updates title & evidence; delete_sub_goal removes step #3.
    let upd = app
        .execute_sync_tool(
            "update_sub_goal",
            &serde_json::json!({
                "step": 1,
                "title": "Map checkout & cart endpoints",
                "evidence": "Found POST /api/checkout"
            }),
        )
        .expect("update_sub_goal should succeed");
    assert_eq!(upd["title"], "Map checkout & cart endpoints");

    let del_sg = app
        .execute_sync_tool("delete_sub_goal", &serde_json::json!({"step": 3}))
        .expect("delete_sub_goal should succeed");
    assert_eq!(del_sg["total"], 2);

    // 6. finish_sub_goal marks #1 done and returns #2 as next_sub_goal; UI shifts Running to #2.
    let fin1 = app
        .execute_sync_tool(
            "finish_sub_goal",
            &serde_json::json!({"step": 1, "evidence": "Mapped 4 endpoints"}),
        )
        .expect("finish_sub_goal #1 should succeed");
    assert_eq!(fin1["done"], 1);
    assert_eq!(fin1["all_sub_goals_done"], false);
    assert_eq!(fin1["next_sub_goal"]["step"], 2);

    app.chat.sessions[0].writing = Some(writing::Step::Section(1));
    let snap2 = app.chat.sessions[0]
        .activity_snapshot(&cfg)
        .expect("activity snapshot should update dynamically");
    assert_eq!(snap2.tasks.len(), 2);
    assert_eq!(snap2.done, 1);
    assert_eq!(snap2.total, 2);
    assert_eq!(
        snap2.tasks[0].state,
        kibo::agents::orchestrator::TaskRunState::Completed
    );
    assert_eq!(
        snap2.tasks[1].state,
        kibo::agents::orchestrator::TaskRunState::Running
    );
    app.chat.sessions[0].writing = None;

    // 7. finish_goal still blocked while #2 is incomplete.
    let err2 = app
        .execute_sync_tool("finish_goal", &serde_json::json!({"summary": "Half done"}))
        .unwrap_err();
    assert!(err2.contains("#2"), "unexpected error: {err2}");

    // 8. Finish #2 (omitting step finishes current pending), then finish_goal succeeds.
    let fin2 = app
        .execute_sync_tool(
            "finish_sub_goal",
            &serde_json::json!({"evidence": "Server rejected tampered total"}),
        )
        .expect("finish_sub_goal #2 should succeed");
    assert_eq!(fin2["all_sub_goals_done"], true);

    let fin_goal = app
        .execute_sync_tool(
            "finish_goal",
            &serde_json::json!({"summary": "Audited checkout API; no price tampering found."}),
        )
        .expect("finish_goal should succeed once all sub-goals are done");
    assert_eq!(fin_goal["finished"], true);
    assert_eq!(fin_goal["goal"]["phase"], "completed");
    assert!(!app.chat.sessions[0].workflow_active);

    // 9. Create another goal, update_goal, read_goal, and delete_goal.
    app.execute_sync_tool(
        "create_goal",
        &serde_json::json!({"title": "Temporary goal"}),
    )
    .unwrap();
    let upd_g = app
        .execute_sync_tool(
            "update_goal",
            &serde_json::json!({"title": "Renamed goal", "phase": "paused", "reason": "Waiting"}),
        )
        .unwrap();
    assert_eq!(upd_g["goal"]["title"], "Renamed goal");
    assert_eq!(upd_g["goal"]["phase"], "paused");

    let rg = app
        .execute_sync_tool("read_goal", &serde_json::json!({"include_history": true}))
        .unwrap();
    assert_eq!(rg["active"], true);
    assert_eq!(rg["total_goals"], 2);

    let del_g = app
        .execute_sync_tool("delete_goal", &serde_json::json!({"reason": "No longer needed"}))
        .unwrap();
    assert_eq!(del_g["deleted"], true);
    assert_eq!(del_g["remaining_goals"], 1);
}

#[test]
fn active_session_card_toggles_minimalist_kebab_menu_and_closes_on_action() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);

    let closed = TestLayout::window(&app, app.main_window);
    assert!(closed.has_text("⋮"), "active session card should show top-right kebab button");
    assert!(!app.chat.session_menu_open);

    act(&mut app, A::ToggleSessionMenu);
    assert!(app.chat.session_menu_open);
    let open = TestLayout::window(&app, app.main_window);
    assert!(open.has_text("Rename"));
    assert!(open.has_text("Archive"));
    assert!(open.has_text("Delete"));

    act(&mut app, A::Journal(journal::Event::Rename));
    assert!(!app.chat.session_menu_open, "menu should auto-close after picking Rename");
    assert!(app.chat.journal.renaming.is_some());
}
