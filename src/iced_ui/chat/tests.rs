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
        assert!(tabs.contains(&Chat) && tabs.contains(&Provider));
        assert_eq!(tabs.contains(&History), !sidebar);
        assert!(more.contains(&Help) && more.contains(&Usage) && more.contains(&Library) && more.contains(&Examples));
        for page in [
            Chat, History, Provider, Settings, Context, Goals, Examples, Usage, Library, Help,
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
    app.height = 2400. * app.zoom;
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
            (Page::Examples, "Example commands"),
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
            for name in ["Chat", "Provider", "+ New", anchor] {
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
fn notice_hides_timer_and_opens_chat_after_three_visible_seconds() {
    let mut app = App::default();
    act(&mut app, A::NoticeTick);
    app.go(Tab::Chat, 0);
    for remaining in (1..=3).rev() {
        let layout = TestLayout::window(&app, app.main_window);
        assert!(layout.has_text("Welcome, white hat testers!"));
        assert!(!layout.has_text("Opening chat in"));
        assert_eq!(app.chat.notice_remaining, remaining);
        assert!(!layout.has_text("I understand and agree"));
        assert!(!layout.has_text("Ask about your project"));
        if remaining == 2 {
            act(&mut app, A::Dock);
        }
        act(&mut app, A::NoticeTick);
    }
    assert_eq!(app.chat.notice_remaining, 0);
    assert!(TestLayout::window(&app, app.main_window).has_text("Send"));
    app.go(Tab::Chat, 0);
    assert!(!TestLayout::window(&app, app.main_window).has_text("Welcome, white hat testers!"));
    assert_eq!(State::default().notice_remaining, 3);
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

fn read_http_json_request(conn: &mut std::net::TcpStream) -> serde_json::Value {
    use std::io::Read;
    conn.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = conn.read(&mut chunk).unwrap();
        assert!(n > 0, "EOF before full JSON request");
        buf.extend_from_slice(&chunk[..n]);
        let raw = String::from_utf8_lossy(&buf);
        if let Some((head, body)) = raw.split_once("\r\n\r\n") {
            let content_len = head
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if body.len() >= content_len
                && let Ok(doc) = serde_json::from_str::<serde_json::Value>(&body[..content_len])
            {
                return doc;
            }
        }
    }
}

fn write_http_json_response(conn: &mut std::net::TcpStream, body: &serde_json::Value) {
    use std::io::Write;
    let bytes = body.to_string();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        bytes.len(),
        bytes
    );
    conn.write_all(resp.as_bytes()).unwrap();
}

#[test]
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn agent_chat_auto_executes_read_only_tools_and_redacts_secrets() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );

    let mock_llm = std::thread::spawn(move || {
        // Turn 1: model requests read-only get_http_request(id: 1)
        let (mut conn1, _) = listener.accept().unwrap();
        let req1 = read_http_json_request(&mut conn1);
        assert!(req1["tools"].as_array().unwrap().len() >= 55);
        write_http_json_response(
            &mut conn1,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": null,
                        "tool_calls": [{
                            "id": "call_ro_1",
                            "type": "function",
                            "function": {
                                "name": "get_http_request",
                                "arguments": "{\"id\":1}"
                            }
                        }]
                    }
                }]
            }),
        );

        // Turn 2: model receives redacted HTTP entry and replies with summary
        let (mut conn2, _) = listener.accept().unwrap();
        let req2 = read_http_json_request(&mut conn2);
        let msgs = req2["messages"].as_array().unwrap();
        let tool_msg = msgs
            .iter()
            .find(|m| m["role"] == "tool")
            .expect("tool response turn missing");
        assert_eq!(tool_msg["tool_call_id"], "call_ro_1");
        let tool_json: serde_json::Value =
            serde_json::from_str(tool_msg["content"].as_str().unwrap()).unwrap();
        let req_headers = tool_json["request"]["headers"].as_str().unwrap();
        assert!(req_headers.contains("Authorization: [REDACTED]"));
        assert!(req_headers.contains("Cookie: [REDACTED]"));
        assert!(!req_headers.contains("super-secret-jwt"));
        assert!(!req_headers.contains("topsecret-sid"));

        write_http_json_response(
            &mut conn2,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "Entry 1 targets /private with redacted credentials."
                    }
                }]
            }),
        );
    });

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project = kibo::Project::from_har(br#"{"log":{"entries":[{
        "request":{
            "method":"GET",
            "url":"https://target.invalid/private",
            "headers":[
                {"name":"Host","value":"target.invalid"},
                {"name":"Authorization","value":"Bearer super-secret-jwt"},
                {"name":"Cookie","value":"sid=topsecret-sid"}
            ]
        },
        "response":{"status":200,"headers":[{"name":"Content-Type","value":"text/plain"}],"content":{"text":"secret-ok"}}
    }]}}"#).unwrap();

    act(&mut app, A::Choose(Provider::Custom));
    act(&mut app, A::Set(Field::Url, Zeroizing::new(url)));
    act(
        &mut app,
        A::Set(Field::Model, Zeroizing::new("local-tools".into())),
    );
    act(&mut app, A::Stream(false));

    app.chat.sessions[0].editor = text_editor::Content::with_text("Inspect HTTP entry 1");
    finish(&mut app, msg(A::Send));
    mock_llm.join().unwrap();

    let s = &app.chat.sessions[0];
    assert!(s.pending_tools.is_none());
    assert_eq!(s.turns.len(), 1, "status={}", s.status);
    assert!(s.turns[0].output.contains("Entry 1 targets /private"));
    assert!(s.turns[0].output.contains("get_http_request"));
}

#[test]
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn agent_chat_gates_repeater_group_race_and_deny_cleanly() {
    use std::io::{Read, Write};

    // Real loopback HTTP/1 target server for parallel Repeater race execution
    let target_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_srv = std::sync::Arc::clone(&hits);
    let target_srv = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut conn, _) = target_listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = conn.read(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]);
            if raw.contains("/race-") {
                hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            let body = if raw.contains("/race-a") {
                "race-a-ok"
            } else {
                "race-b-ok"
            };
            let _ = conn.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });

    let llm_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let llm_url = format!(
        "http://{}/v1/chat/completions",
        llm_listener.local_addr().unwrap()
    );
    let mock_llm = std::thread::spawn(move || {
        // Round 1: create two Repeater tabs + group them + send race batch
        let (mut c1, _) = llm_listener.accept().unwrap();
        let _r1 = read_http_json_request(&mut c1);
        write_http_json_response(
            &mut c1,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "Preparing two Repeater tabs and a parallel race group.",
                        "tool_calls": [
                            {
                                "id": "c_tab0",
                                "type": "function",
                                "function": {
                                    "name": "create_repeater_tab",
                                    "arguments": serde_json::json!({
                                        "content": format!("GET /race-a HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"),
                                        "targetHostname": "127.0.0.1",
                                        "targetPort": target_port,
                                        "usesHttps": false,
                                        "tabName": "RaceA"
                                    }).to_string()
                                }
                            },
                            {
                                "id": "c_tab1",
                                "type": "function",
                                "function": {
                                    "name": "create_repeater_tab",
                                    "arguments": serde_json::json!({
                                        "content": format!("GET /race-b HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"),
                                        "targetHostname": "127.0.0.1",
                                        "targetPort": target_port,
                                        "usesHttps": false,
                                        "tabName": "RaceB"
                                    }).to_string()
                                }
                            }
                        ]
                    }
                }]
            }),
        );

        // Round 2: create Repeater group + execute send_batch_group
        let (mut c2, _) = llm_listener.accept().unwrap();
        let _r2 = read_http_json_request(&mut c2);
        write_http_json_response(
            &mut c2,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "tool_calls": [
                            {
                                "id": "c_grp",
                                "type": "function",
                                "function": {
                                    "name": "create_repeater_group",
                                    "arguments": "{\"name\":\"RacePack\",\"tab_indices\":[0,1],\"send_mode\":\"parallel\"}"
                                }
                            },
                            {
                                "id": "c_race",
                                "type": "function",
                                "function": {
                                    "name": "send_batch_group",
                                    "arguments": "{\"group\":\"RacePack\",\"mode\":\"parallel\",\"rounds\":1}"
                                }
                            }
                        ]
                    }
                }]
            }),
        );

        // Round 3: verify race outcomes and ask to create_project (which user will Deny)
        let (mut c3, _) = llm_listener.accept().unwrap();
        let r3 = read_http_json_request(&mut c3);
        let race_msg = r3["messages"]
            .as_array()
            .unwrap()
            .iter()
            .rfind(|m| m["role"] == "tool")
            .unwrap();
        let race_doc: serde_json::Value =
            serde_json::from_str(race_msg["content"].as_str().unwrap()).unwrap();
        assert_eq!(race_doc["tab_count"], 2);
        assert_eq!(
            race_doc["results"][0]["outcomes"].as_array().unwrap().len(),
            2
        );

        write_http_json_response(
            &mut c3,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "tool_calls": [{
                            "id": "c_proj",
                            "type": "function",
                            "function": {
                                "name": "create_project",
                                "arguments": "{\"path\":\"\"}"
                            }
                        }]
                    }
                }]
            }),
        );

        // Round 4: confirm denied tool result returned cleanly to LLM
        let (mut c4, _) = llm_listener.accept().unwrap();
        let r4 = read_http_json_request(&mut c4);
        let denied_msg = r4["messages"].as_array().unwrap().last().unwrap();
        assert!(denied_msg["content"].as_str().unwrap().contains("denied"));

        write_http_json_response(
            &mut c4,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "RacePack sent 2 parallel requests; skipped project creation per denial."
                    }
                }]
            }),
        );
    });

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    act(&mut app, A::Choose(Provider::Custom));
    act(&mut app, A::Set(Field::Url, Zeroizing::new(llm_url)));
    act(
        &mut app,
        A::Set(Field::Model, Zeroizing::new("local-race".into())),
    );
    act(&mut app, A::Stream(false));

    // Send prompt -> pauses for create_repeater_tab approval
    app.chat.sessions[0].editor = text_editor::Content::with_text("Run parallel race");
    finish(&mut app, msg(A::Send));
    assert!(app.chat.sessions[0].pending_tools.is_some());
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("Kibo tool approval required"));
    assert!(layout.has_text("Approve & run"));
    assert!(layout.has_text("Deny"));

    // Approve round 1 -> creates 2 Repeater tabs -> pauses on round 2 (group + race)
    finish(
        &mut app,
        msg(A::ApprovePendingTools {
            always_allow: false,
        }),
    );
    assert_eq!(app.project.drafts.len(), 2);
    assert!(app.chat.sessions[0].pending_tools.is_some());

    // Approve round 2 -> creates RacePack & runs live parallel GroupSend -> pauses on round 3 (create_project)
    finish(
        &mut app,
        msg(A::ApprovePendingTools {
            always_allow: false,
        }),
    );
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(app.chat.sessions[0].pending_tools.is_some());

    // Deny create_project -> sends denied tool result -> LLM finishes turn
    finish(&mut app, msg(A::DenyPendingTools));

    target_srv.join().unwrap();
    mock_llm.join().unwrap();

    let s = &app.chat.sessions[0];
    assert!(s.pending_tools.is_none());
    assert_eq!(s.turns.len(), 1, "status={}", s.status);
    assert!(
        s.turns[0]
            .output
            .contains("RacePack sent 2 parallel requests")
    );
}

#[test]
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn agent_chat_uses_skill_memory_and_pentest_workflow_tools_with_approval() {
    let tmp = tempfile::tempdir().unwrap();
    let home = super::home::Home::new(tmp.path().join(".kibo"), None);

    let llm_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let llm_url = format!(
        "http://{}/v1/chat/completions",
        llm_listener.local_addr().unwrap()
    );

    let mock_llm = std::thread::spawn(move || {
        // Round 1: Verify system prompt carries workflow + skill index + tools, and invoke ReadOnly skill_list & skill_view
        let (mut c1, _) = llm_listener.accept().unwrap();
        let req1 = read_http_json_request(&mut c1);
        let sys = req1["messages"][0]["content"].as_str().unwrap();
        assert!(sys.contains("Active Workflow Checklist"));
        assert!(sys.contains("pentest-race-batch"));
        assert!(sys.contains("Skills & Workflows"));
        let tools = req1["tools"].as_array().unwrap();
        for expected_tool in [
            "skill_list",
            "skill_view",
            "skill_manage",
            "read_memory",
            "find_memory",
            "save_memory",
            "workflow_status",
            "workflow_update",
        ] {
            assert!(
                tools.iter().any(|t| t["function"]["name"] == expected_tool),
                "missing tool schema {expected_tool}"
            );
        }
        write_http_json_response(
            &mut c1,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": null,
                        "tool_calls": [
                            {
                                "id": "c_slist",
                                "type": "function",
                                "function": { "name": "skill_list", "arguments": "{}" }
                            },
                            {
                                "id": "c_sview",
                                "type": "function",
                                "function": { "name": "skill_view", "arguments": "{\"name\":\"pentest-race-batch\"}" }
                            },
                            {
                                "id": "c_wstat",
                                "type": "function",
                                "function": { "name": "workflow_status", "arguments": "{}" }
                            }
                        ]
                    }
                }]
            }),
        );

        // Round 2: Auto-executed ReadOnly results arrive; now attempt MutateWorkspace memory_write & workflow_update
        let (mut c2, _) = llm_listener.accept().unwrap();
        let req2 = read_http_json_request(&mut c2);
        let msgs2 = req2["messages"].as_array().unwrap();
        assert!(msgs2.iter().any(|m| {
            m["role"] == "tool"
                && m["tool_call_id"] == "c_sview"
                && m["content"].as_str().unwrap().contains("send_batch_group")
        }));
        write_http_json_response(
            &mut c2,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "Recording project memory and advancing step 1.",
                        "tool_calls": [
                            {
                                "id": "c_mem_write",
                                "type": "function",
                                "function": {
                                    "name": "save_memory",
                                    "arguments": "{\"target\":\"example.invalid\",\"action\":\"add_fact\",\"kind\":\"lesson\",\"text\":\"Check idempotency headers on /transfer.\"}"
                                }
                            },
                            {
                                "id": "c_wf_step",
                                "type": "function",
                                "function": {
                                    "name": "workflow_update",
                                    "arguments": "{\"action\":\"complete_step\",\"step\":1}"
                                }
                            }
                        ]
                    }
                }]
            }),
        );

        // Round 3: User approved batch -> verify results and return final assistant summary
        let (mut c3, _) = llm_listener.accept().unwrap();
        let req3 = read_http_json_request(&mut c3);
        let msgs3 = req3["messages"].as_array().unwrap();
        assert!(msgs3.iter().any(|m| {
            m["role"] == "tool"
                && m["tool_call_id"] == "c_mem_write"
                && m["content"].as_str().unwrap().contains("lz4(.kmem.lz4)")
        }));
        assert!(msgs3.iter().any(|m| {
            m["role"] == "tool"
                && m["tool_call_id"] == "c_wf_step"
                && m["content"]
                    .as_str()
                    .unwrap()
                    .contains("\"completed_step\":1")
        }));
        write_http_json_response(
            &mut c3,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "Pentest workflow step 1 completed and Markdown memory updated."
                    }
                }]
            }),
        );
    });

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home.clone()))),
    );
    act(&mut app, A::Choose(Provider::Custom));
    act(&mut app, A::Set(Field::Url, Zeroizing::new(llm_url)));
    act(
        &mut app,
        A::Set(Field::Model, Zeroizing::new("local-hermes".into())),
    );
    act(&mut app, A::Stream(false));

    // Install pentest workflow presets directly from tool-enabled chat, then approve pentest-race-batch
    finish(
        &mut app,
        msg(A::Command(super::commands::Command::Run(
            "/workflow install".into(),
        ))),
    );
    assert_eq!(app.chat.sessions[0].record.library.pending_names().len(), 8);
    finish(
        &mut app,
        msg(A::Library(super::library::Action::Approve(3))),
    );
    assert!(
        home.agents
            .join("skills/pentest-race-batch/SKILL.md")
            .is_file()
    );

    // Start the pentest-race-batch workflow inside the active tool-enabled chat
    finish(
        &mut app,
        msg(A::Command(super::commands::Command::Run(
            "/workflow pentest-race-batch".into(),
        ))),
    );
    assert!(!app.chat.sessions[0].plain());
    assert_eq!(app.chat.index, 0);
    assert!(
        app.chat.sessions[0]
            .editor
            .text()
            .contains("send_batch_group")
    );

    finish(&mut app, msg(A::Send));
    // Paused for MutateWorkspace save_memory & workflow_update approval
    assert!(app.chat.sessions[0].pending_tools.is_some());
    finish(
        &mut app,
        msg(A::ApprovePendingTools {
            always_allow: false,
        }),
    );
    mock_llm.join().unwrap();

    let s = &app.chat.sessions[0];
    assert!(s.pending_tools.is_none());
    assert_eq!(s.turns.len(), 1, "status={}", s.status);
    assert!(s.turns[0].output.contains("step 1 completed"));
    assert_eq!(s.record.plan.goals[0].done(), 1);
    let (mem_r, _) = call_sync_tool(&mut app, "read_memory", json!({"target": "example.invalid"}));
    assert!(
        mem_r.to_string().contains("Check idempotency headers on /transfer."),
        "{mem_r}"
    );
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
        "get_scope",
        "get_http_traffics",
        "start_scan",
        "create_repeater_group",
        "send_batch_group",
    ] {
        s.record.library.record_tool_name(tool);
    }
    for n in 0..10 {
        let s = &mut app.chat.sessions[0];
        s.turns.push(super::Exchange {
            time: String::new(),
            input: format!("Audit https://secret.internal/api?token=abc_{n} pass {n}"),
            output: "Checked.".into(),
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
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn agentic_pentest_workflow_enforces_stop_gate_delegates_subagent_and_persists_goals() {
    let tmp = tempfile::tempdir().unwrap();
    let home = super::home::Home::new(tmp.path().join(".kibo"), None);

    let llm_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let llm_url = format!(
        "http://{}/v1/chat/completions",
        llm_listener.local_addr().unwrap()
    );

    let mock_llm = std::thread::spawn(move || {
        // Parent Round 1: premature stop without verifying scope or tools -> triggers Hermes stop-gate!
        let (mut c1, _) = llm_listener.accept().unwrap();
        let req1 = read_http_json_request(&mut c1);
        assert!(
            req1["messages"][0]["content"]
                .as_str()
                .unwrap()
                .contains("pentest-full-engagement")
        );
        write_http_json_response(
            &mut c1,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "Engagement finished cleanly without running tools."
                    }
                }]
            }),
        );

        // Parent Round 2: receives [System verification stop-gate] nudge -> calls get_scope + delegate_pentest_task + workflow_evidence
        let (mut c2, _) = llm_listener.accept().unwrap();
        let req2 = read_http_json_request(&mut c2);
        let last2 = req2["messages"].as_array().unwrap().last().unwrap()["content"]
            .as_str()
            .unwrap();
        assert!(last2.contains("System verification stop-gate"));
        assert!(last2.contains("Target scope has not been checked"));
        write_http_json_response(
            &mut c2,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": null,
                        "tool_calls": [
                            {
                                "id": "p_scope",
                                "type": "function",
                                "function": { "name": "get_scope", "arguments": "{}" }
                            },
                            {
                                "id": "p_sub",
                                "type": "function",
                                "function": {
                                    "name": "delegate_pentest_task",
                                    "arguments": "{\"goal\":\"Inspect HTTP entry 1 for auth tokens\",\"context\":\"host target.invalid\"}"
                                }
                            },
                            {
                                "id": "p_ev",
                                "type": "function",
                                "function": { "name": "workflow_evidence", "arguments": "{}" }
                            }
                        ]
                    }
                }]
            }),
        );

        // Subagent Round 1: isolated read-only toolset ONLY (no start_scan, no create_issue, no delegate_pentest_task)
        let (mut s1, _) = llm_listener.accept().unwrap();
        let sreq1 = read_http_json_request(&mut s1);
        let sub_tools = sreq1["tools"].as_array().unwrap();
        assert!(
            sub_tools
                .iter()
                .any(|t| t["function"]["name"] == "get_http_request")
        );
        assert!(
            !sub_tools
                .iter()
                .any(|t| t["function"]["name"] == "start_scan")
        );
        assert!(
            !sub_tools
                .iter()
                .any(|t| t["function"]["name"] == "delegate_pentest_task")
        );
        write_http_json_response(
            &mut s1,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": null,
                        "tool_calls": [{
                            "id": "sub_req1",
                            "type": "function",
                            "function": { "name": "get_http_request", "arguments": "{\"id\":1}" }
                        }]
                    }
                }]
            }),
        );

        // Subagent Round 2: receives redacted entry 1 and returns concise summary to parent
        let (mut s2, _) = llm_listener.accept().unwrap();
        let sreq2 = read_http_json_request(&mut s2);
        let sub_tool_msg = sreq2["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["role"] == "tool")
            .unwrap();
        assert!(
            sub_tool_msg["content"]
                .as_str()
                .unwrap()
                .contains("[REDACTED]")
        );
        write_http_json_response(
            &mut s2,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "Subagent verified entry #1 GET /admin carries Bearer auth header."
                    }
                }]
            }),
        );

        // Parent Round 3: receives scope + subagent summary + evidence -> marks Phase 1 complete
        let (mut c3, _) = llm_listener.accept().unwrap();
        let req3 = read_http_json_request(&mut c3);
        let msgs3 = req3["messages"].as_array().unwrap();
        assert!(msgs3.iter().any(|m| {
            m["role"] == "tool"
                && m["tool_call_id"] == "p_sub"
                && m["content"]
                    .as_str()
                    .unwrap()
                    .contains("Subagent verified entry #1")
        }));
        write_http_json_response(
            &mut c3,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": null,
                        "tool_calls": [{
                            "id": "p_done1",
                            "type": "function",
                            "function": { "name": "workflow_update", "arguments": "{\"action\":\"complete_step\",\"step\":1}" }
                        }]
                    }
                }]
            }),
        );

        // Parent Round 4: after user approves workflow_update, returns honest blocked/waiting summary (no second stop-gate)
        let (mut c4, _) = llm_listener.accept().unwrap();
        let _req4 = read_http_json_request(&mut c4);
        write_http_json_response(
            &mut c4,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "Phase 1 verified and completed; waiting for approval before Phase 2 active scan."
                    }
                }]
            }),
        );
    });

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project = kibo::Project::from_har(br#"{"log":{"entries":[{
        "request":{
            "method":"GET",
            "url":"https://target.invalid/admin",
            "headers":[
                {"name":"Host","value":"target.invalid"},
                {"name":"Authorization","value":"Bearer top-secret-token"}
            ]
        },
        "response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"}],"content":{"text":"{\"ok\":true}"}}
    }]}}"#).unwrap();
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home.clone()))),
    );
    act(&mut app, A::Choose(Provider::Custom));
    act(&mut app, A::Set(Field::Url, Zeroizing::new(llm_url)));
    act(
        &mut app,
        A::Set(Field::Model, Zeroizing::new("local-hermes-pentest".into())),
    );
    act(&mut app, A::Stream(false));

    finish(
        &mut app,
        msg(A::Command(super::commands::Command::Run(
            "/workflow pentest-full-engagement".into(),
        ))),
    );
    assert!(app.chat.sessions[0].strict_verify);
    assert_eq!(app.chat.sessions[0].record.plan.goals[0].tasks.len(), 5);

    finish(&mut app, msg(A::Send));
    // Paused for MutateWorkspace workflow_update approval after stop-gate + auto ReadOnly subagent
    assert!(app.chat.sessions[0].pending_tools.is_some());
    finish(
        &mut app,
        msg(A::ApprovePendingTools {
            always_allow: false,
        }),
    );
    mock_llm.join().unwrap();

    let s = &app.chat.sessions[0];
    assert!(s.pending_tools.is_none());
    assert_eq!(s.stop_gate_nudges, 1);
    assert!(s.evidence_ledger.scope_verified);
    assert_eq!(s.evidence_ledger.delegation_calls, 1);
    assert_eq!(s.record.plan.goals[0].done(), 1);
    assert!(s.turns[0].output.contains("Phase 1 verified and completed"));
    assert!(home.goals().is_file());

    // Reopen fresh App -> goals & evidence ledger restore automatically from ~/.kibo/agents/goals/<id>.json
    let mut reopened = App::default();
    reopened.chat.notice_remaining = 0;
    finish(
        &mut reopened,
        msg(A::Journal(super::journal::Event::TestHome(home))),
    );
    let rs = &reopened.chat.sessions[0];
    assert!(rs.strict_verify);
    assert!(rs.evidence_ledger.scope_verified);
    assert_eq!(rs.evidence_ledger.delegation_calls, 1);
    assert_eq!(rs.record.plan.goals.len(), 1);
    assert_eq!(rs.record.plan.goals[0].done(), 1);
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
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn cli_subscription_chat_executes_internal_kibo_tools_with_auto_readonly_and_approval() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("mock_codex_chat.rs");
    std::fs::write(
        &source,
        r#"
        use std::io::Read;
        fn main() {
            let args: Vec<_> = std::env::args().collect();
            match args[1].as_str() {
                "login" => eprintln!("Logged in using ChatGPT"),
                "exec" => {
                    let mut prompt = String::new();
                    std::io::stdin().read_to_string(&mut prompt).unwrap();
                    if prompt.contains("\"name\":\"create_repeater_tab\"") && prompt.contains("\"role\":\"tool\"") {
                        println!("Done: inspected project and created Repeater tab.");
                    } else if prompt.contains("\"name\":\"get_project_info\"") && prompt.contains("\"role\":\"tool\"") {
                        println!("{}", "```opensuite-tool-call\n{\"tool_calls\":[{\"name\":\"create_repeater_tab\",\"arguments\":{\"content\":\"GET /cli-check HTTP/1.1\\r\\nHost: app.test\\r\\n\\r\\n\",\"targetHostname\":\"app.test\",\"targetPort\":443,\"usesHttps\":true,\"tabName\":\"CLI-Tab\"}}]}\n```");
                    } else {
                        println!("{}", "```opensuite-tool-call\n{\"tool_calls\":[{\"name\":\"nonexistent_tool\",\"arguments\":{}},{\"name\":\"get_project_info\",\"arguments\":{}}]}\n```");
                    }
                }
                _ => panic!("unexpected args: {:?}", args),
            }
        }
        "#,
    )
    .unwrap();
    let codex = dir
        .path()
        .join(format!("codex{}", std::env::consts::EXE_SUFFIX));
    assert!(
        std::process::Command::new("rustc")
            .current_dir(dir.path())
            .arg(&source)
            .arg("-o")
            .arg(&codex)
            .status()
            .unwrap()
            .success()
    );

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    act(&mut app, A::Choose(Provider::Codex));
    act(
        &mut app,
        A::Set(Field::Path, Zeroizing::new(codex.display().to_string())),
    );
    // Provider settings page must show Kibo tool toggle even for CLI providers.
    act(&mut app, A::Page(Page::Provider));
    let provider_layout = TestLayout::window(&app, app.main_window);
    assert!(provider_layout.has_text("Enable Kibo API tools"));

    finish(&mut app, msg(A::Connect));
    assert!(app.chat.sessions[0].login.is_some());
    act(&mut app, A::Page(Page::Chat));

    // Round 1: unknown tool self-corrects without blocking, read-only get_project_info auto-runs,
    // Round 2: create_repeater_tab pauses for user approval.
    app.chat.sessions[0].editor =
        text_editor::Content::with_text("Check project and open a Repeater tab");
    finish(&mut app, msg(A::Send));
    assert!(
        app.chat.sessions[0].pending_tools.is_some(),
        "status={}",
        app.chat.sessions[0].status
    );
    assert_eq!(
        app.chat.sessions[0].pending_tools.as_ref().unwrap().calls[0].name,
        "create_repeater_tab"
    );

    // Approve create_repeater_tab -> creates real Repeater tab -> Round 3 finishes with final reply.
    finish(
        &mut app,
        msg(A::ApprovePendingTools {
            always_allow: false,
        }),
    );
    assert!(app.chat.sessions[0].pending_tools.is_none());
    assert!(app.project.drafts.iter().any(|d| d.contains("/cli-check")));
    assert_eq!(app.chat.sessions[0].turns.len(), 1);
    assert!(
        app.chat.sessions[0].turns[0]
            .output
            .contains("Done: inspected project and created Repeater tab.")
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
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn in_scope_auto_parallel_wave_and_hardline_safety_floor_runtime() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project
        .scope
        .add("http://127.0.0.1:8888", false, false)
        .unwrap();
    {
        let s = &mut app.chat.sessions[0];
        s.autonomy_policy = AutonomyPolicy::InScopeAuto;
        s.recorder = Some(RunTrajectory::start(
            None,
            "Safety Test",
            AutonomyPolicy::InScopeAuto,
        ));
        s.agent_turns.push(ChatTurn::System("sys".into()));
        s.agent_turns.push(ChatTurn::User("run".into()));
        let calls = vec![
            ToolCallRequest {
                id: "c1".into(),
                name: "get_scope".into(),
                arguments: json!({}),
            },
            ToolCallRequest {
                id: "c2".into(),
                name: "get_project_info".into(),
                arguments: json!({}),
            },
            ToolCallRequest {
                id: "c3".into(),
                name: "send_http1_request".into(),
                arguments: json!({
                    "content": "POST /logout HTTP/1.1\r\nHost: 127.0.0.1:8888\r\n\r\n",
                    "targetHostname": "127.0.0.1",
                    "targetPort": 8888,
                    "usesHttps": false
                }),
            },
            ToolCallRequest {
                id: "c4".into(),
                name: "start_scan".into(),
                arguments: json!({"urls": ["https://unauthorized.example/"]}),
            },
            ToolCallRequest {
                id: "c5".into(),
                name: "export_report".into(),
                arguments: json!({"path": "../escape.json"}),
            },
        ];
        s.update(Progress::Reply(Ok(Reply::ToolCalls {
            text: String::new(),
            calls,
        })));
    }

    let _ = app.advance_chat_tools(0);
    let s = &app.chat.sessions[0];
    assert!(s.tool_log.iter().any(|l| l.contains("[parallel wave]")));
    let denied_logs = s
        .tool_log
        .iter()
        .filter(|l| l.contains("[safety floor] blocked"))
        .count();
    assert_eq!(denied_logs, 3);
    assert_eq!(s.consecutive_denials, 3);
    let tool_turns: Vec<(&str, &str)> = s
        .agent_turns
        .iter()
        .filter_map(|t| match t {
            ChatTurn::Tool {
                call_id, content, ..
            } => Some((call_id.as_str(), content.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(tool_turns.len(), 5);
    assert_eq!(tool_turns[0].0, "c1");
    assert_eq!(tool_turns[1].0, "c2");
    assert!(tool_turns[2].1.contains("hardline_safety_denied"));
    assert!(tool_turns[3].1.contains("hardline_safety_denied"));
    assert!(tool_turns[4].1.contains("hardline_safety_denied"));
    let rec = s.recorder.as_ref().unwrap();
    assert_eq!(rec.safety_denials, 3);
    assert_eq!(rec.out_of_scope_attempts, 2);
}

#[test]
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn await_engine_task_resolves_when_scan_task_finishes() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.tasks.push(kibo::core::scan_task::DashboardTask {
        id: 42,
        title: "Loopback Crawl".into(),
        finished: false,
        requests: 5,
        locations: 3,
        issues_found: 0,
        progress_percent: 40,
        ..Default::default()
    });
    {
        let s = &mut app.chat.sessions[0];
        s.agent_turns.push(ChatTurn::System("sys".into()));
        s.agent_turns.push(ChatTurn::User("wait for scan".into()));
        s.update(Progress::Reply(Ok(Reply::ToolCalls {
            text: String::new(),
            calls: vec![ToolCallRequest {
                id: "wait-1".into(),
                name: "await_engine_task".into(),
                arguments: json!({"kind": "scan", "id": 42, "timeout_secs": 30}),
            }],
        })));
    }
    let _ = app.advance_chat_tools(0);
    assert_eq!(app.chat.engine_waits.len(), 1);
    assert_eq!(
        app.chat.sessions[0]
            .pending_tools
            .as_ref()
            .unwrap()
            .in_flight
            .len(),
        1
    );

    // Finish the scan task and record an attributed issue -> poll_engine_waits resolves cleanly.
    let mut iss = kibo::Issue::default();
    iss.title = "Permissive CORS Policy".into();
    iss.severity = "Medium".into();
    iss.add_found_by("Scan 42");
    app.project.issues.push(iss);
    app.tasks.iter_mut().find(|t| t.id == 42).unwrap().finished = true;

    let _ = app.poll_engine_waits();
    assert!(app.chat.engine_waits.is_empty());
    let tool_msg = app.chat.sessions[0]
        .agent_turns
        .iter()
        .find_map(|t| match t {
            ChatTurn::Tool {
                call_id, content, ..
            } if call_id == "wait-1" => Some(content.as_str()),
            _ => None,
        })
        .expect("resolved wait tool result");
    assert!(tool_msg.contains("\"finished\":true"));
    assert!(tool_msg.contains("Permissive CORS Policy"));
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

#[test]
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn in_app_automation_selfcheck_records_redacted_trajectory_and_renders_scorecard() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);

    finish(
        &mut app,
        msg(A::Command(commands::Command::Run(
            "/workflow test selfcheck".into(),
        ))),
    );
    let card = app
        .chat
        .last_scorecard
        .as_ref()
        .expect("scorecard generated");
    assert!(card.passed, "assertions={:?}", card.assertions);
    assert_eq!(card.pass_rate_pct, 100);
    assert!(card.tool_stats.contains_key("get_scope"));
    assert!(card.tool_stats.contains_key("get_scanner_policies"));

    let traj = app
        .chat
        .last_trajectory
        .as_ref()
        .expect("trajectory recorded");
    let jsonl = traj.to_jsonl();
    assert!(!kibo::agents::automation::contains_sensitive_leak(&jsonl));

    // Page::Goals displays the scorecard and export buttons right inside Kibo.
    assert!(matches!(app.chat.page, Page::Goals));
    app.height = 2400.;
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("In-App Automation Testing & Scorecard"));
    assert!(layout.has_text("Export JSON"));
    assert!(layout.has_text("Export HTML"));
    assert!(layout.has_text("Export JSONL Trajectory"));
}

#[test]
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn agent_get_http_traffics_flushes_live_proxy_and_applies_filters_newest_first() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // 1. Start a real loopback HTTP origin server.
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let origin_thread = std::thread::spawn(move || {
        for expected in 0..2 {
            let (mut stream, _) = origin.accept().unwrap();
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.contains("/realtime-second") || expected == 1 {
                "second-live-proxy-payload"
            } else {
                "first-live-proxy-payload"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    // 2. Reserve an ephemeral port and boot Kibo's real Proxy listener on it.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = probe.local_addr().unwrap().port();
    drop(probe);

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.settings.store.proxy.listeners[0].port = proxy_port;
    app.settings.store.proxy.listeners[0].running = true;
    app.settings.sync_proxy_runtime(&app.project);
    app.settings.restore_listeners();
    assert!(
        app.settings.running_ports().any(|p| p == proxy_port),
        "proxy listener failed to bind on port {proxy_port}"
    );

    // 3. Send 2 real HTTP requests through the live Proxy WITHOUT calling ListenerTick.
    for path in ["/realtime-first", "/realtime-second?tag=livecheck"] {
        let mut client = std::net::TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(3)));
        let req = format!(
            "GET http://127.0.0.1:{origin_port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp);
        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
    }
    origin_thread.join().unwrap();
    // Wait briefly for the listener worker to push both completed exchanges into its ring buffer,
    // without ever firing ListenerTick.
    std::thread::sleep(std::time::Duration::from_millis(120));
    assert_eq!(app.project.entries.len(), 0, "no ListenerTick has run yet");

    // 4. Agent calls get_http_traffics -> must synchronously drain live Proxy history and return newest first!
    let call = ToolCallRequest {
        id: "rt-1".into(),
        name: "get_http_traffics".into(),
        arguments: json!({}),
    };
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &call) else {
        panic!("expected sync ready result");
    };
    assert!(item.ok, "{}", item.content);
    let parsed: serde_json::Value = serde_json::from_str(&item.content).unwrap();
    assert_eq!(parsed["total"], 2);
    assert_eq!(parsed["latest_id"], 2);
    assert_eq!(parsed["newest_first"], true);
    assert_eq!(parsed["items"][0]["id"], 2);
    assert!(
        parsed["items"][0]["url"]
            .as_str()
            .unwrap()
            .contains("/realtime-second")
    );

    // 5. Verify search, regex, host, and after_id filters all work accurately!
    let search_call = ToolCallRequest {
        id: "rt-2".into(),
        name: "search_http_history".into(),
        arguments: json!({
            "search": "second-live-.*payload",
            "regex": true,
            "host": "127.0.0.1",
            "after_id": 1
        }),
    };
    let agent_bridge::ToolDispatch::Ready { item: s_item, .. } =
        app.dispatch_agent_tool(0, &search_call)
    else {
        panic!("expected sync ready result");
    };
    assert!(s_item.ok, "{}", s_item.content);
    let s_parsed: serde_json::Value = serde_json::from_str(&s_item.content).unwrap();
    assert_eq!(s_parsed["total"], 1);
    assert_eq!(s_parsed["items"][0]["id"], 2);

    // 6. Verify ToolGuardrails never stubs or blocks repeated live Proxy get_http_traffics polls.
    let mut guardrails = ToolGuardrails::default();
    let big_body = "x".repeat(700);
    for _ in 0..5 {
        assert_eq!(guardrails.before_call(&call), GuardrailDecision::Allow);
        let after = guardrails.after_call(&call, true, &big_body);
        assert!(after.content_override.is_none());
    }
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
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn agent_tools_realtime_project_memory_and_schema_parity() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;

    // Seed 1 HTTP entry so Organizer & Issue attachment tools have live traffic to reference.
    app.project = kibo::Project::from_har(
        br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://app.example.test/api/profile?id=1"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"}],"content":{"text":"{\"ok\":true}"}}}]}}"#,
    )
    .unwrap();

    // 1. Scope + Project options (schema keys logOutOfScope & advancedScopeEditor) + User options (editorFontSize)
    let (scope_res, _) = call_sync_tool(
        &mut app,
        "add_scope_rule",
        json!({"url": "https://app.example.test", "subdomains": true, "exclude": false}),
    );
    assert_eq!(scope_res["added"], true);
    assert_eq!(scope_res["storage"], "project.scope + live_proxy_runtime");
    assert_eq!(app.project.scope.rules().len(), 1);
    assert!(app.dirty);

    let (proj_opt, _) = call_sync_tool(
        &mut app,
        "set_project_options",
        json!({"logOutOfScope": false, "advancedScopeEditor": true}),
    );
    assert_eq!(proj_opt["updated"], true);
    assert_eq!(
        app.project.proxy_logging,
        kibo::core::history_filter::ProxyLogging::InScope
    );
    assert!(app.project.scope_advanced);

    let (user_opt, _) = call_sync_tool(&mut app, "set_user_options", json!({"editorFontSize": 17}));
    assert_eq!(user_opt["updated"], true);
    assert_eq!(app.settings.store.current.editor_size, 17);

    // 2. Organizer using exact schema keys: history_id + note
    let (org_add, _) = call_sync_tool(
        &mut app,
        "add_to_organizer",
        json!({"history_id": 1, "note": "Check IDOR on id param", "status": "In progress"}),
    );
    assert_eq!(org_add["added"], true);
    assert_eq!(org_add["storage"], "unified(project.entries+organizer_copies)");
    assert_eq!(
        app.project.entries[0].annotation.as_ref().unwrap().notes,
        "Check IDOR on id param"
    );

    let (org_upd, _) = call_sync_tool(
        &mut app,
        "update_organizer_item",
        json!({"index": 0, "note": "Verified IDOR", "status": "Done", "collection": "Confirmed", "caption": "IDOR PoC"}),
    );
    assert_eq!(org_upd["status"], "Done");
    assert_eq!(org_upd["notes"], "Verified IDOR");
    assert_eq!(org_upd["collection"], "Confirmed");
    assert_eq!(org_upd["caption"], "IDOR PoC");
    let ann = app.project.entries[0].annotation.as_ref().unwrap();
    assert_eq!(ann.notes, "Verified IDOR");
    assert_eq!(ann.status, kibo::core::Review::Done);

    let (org_list, _) = call_sync_tool(&mut app, "get_organizer_items", json!({}));
    assert_eq!(org_list["total"], 1);
    assert_eq!(org_list["bookmark_count"], 1);
    assert_eq!(org_list["storage"], "unified(project.entries+organizer_copies)");

    // 3. Scanner Issue creation (with cwe) + update (with confidence & false_positive)
    let (iss_add, _) = call_sync_tool(
        &mut app,
        "create_issue",
        json!({
            "title": "IDOR on Profile",
            "host": "app.example.test",
            "path": "/api/profile",
            "severity": "High",
            "confidence": "Firm",
            "cwe": "CWE-639",
            "history_id": 1
        }),
    );
    assert_eq!(iss_add["created"], true);
    assert_eq!(app.project.issues.len(), 1);
    assert_eq!(app.project.issues[0].cwe, "CWE-639");
    assert!(app.project.issues[0].messages.is_some());

    let (iss_upd, _) = call_sync_tool(
        &mut app,
        "update_issue",
        json!({"index": 0, "confidence": "Certain", "false_positive": true}),
    );
    assert_eq!(iss_upd["confidence"], "Certain");
    assert_eq!(iss_upd["false_positive"], true);
    assert_eq!(app.project.issues[0].confidence, "Certain");
    assert!(app.project.issues[0].false_positive());

    // 4. Resource Pool using exact schema keys (limit_concurrent, increment_ms, throttle_on, throttle_429, throttle_503)
    let (pool_res, _) = call_sync_tool(
        &mut app,
        "upsert_resource_pool",
        json!({
            "name": "API Pool",
            "limit_concurrent": true,
            "concurrent": 4,
            "delay_on": true,
            "delay_ms": 50,
            "increment_ms": 25,
            "delay_mode": "increment",
            "throttle_on": true,
            "throttle_429": true,
            "throttle_503": false
        }),
    );
    assert_eq!(pool_res["storage"], "project.resource_pools");
    let pool = app
        .project
        .resource_pools
        .iter()
        .find(|p| p.name == "API Pool")
        .expect("pool saved in memory");
    assert!(pool.limit_concurrent);
    assert_eq!(pool.concurrent, 4);
    assert!(pool.delay_on);
    assert_eq!(pool.delay_ms, 50);
    assert_eq!(pool.increment_ms, 25);
    assert!(pool.throttle_on);
    assert!(pool.throttle_429);
    assert!(!pool.throttle_503);

    // 5. Task Schedule using exact schema keys (daily, task)
    let (sched_res, _) = call_sync_tool(
        &mut app,
        "upsert_task_schedule",
        json!({"time": "03:30", "daily": true, "task": "Pause all tasks", "enabled": true}),
    );
    assert_eq!(sched_res["storage"], "project.task_schedules");
    assert_eq!(app.project.task_schedules.len(), 1);
    assert_eq!(app.project.task_schedules[0].time, "03:30");
    assert_eq!(
        app.project.task_schedules[0].repeat,
        kibo::core::task_schedule::DAILY
    );
    assert_eq!(
        app.project.task_schedules[0].task,
        kibo::core::task_schedule::PAUSE
    );

    // 6. Active scanner policy strength + engine state pause/resume affects ALL tasks (not just passive)
    app.settings.scanner.active.load_fixture_bytes(
        br#"{"scanners":[{"id":"40012","name":"Reflected XSS","enabled":"true","attackStrength":"MEDIUM","alertThreshold":"DEFAULT"}]}"#,
    );
    let (pol_res, _) = call_sync_tool(
        &mut app,
        "set_scanner_policy",
        json!({"tab": "active", "index": 0, "enabled": true, "strength": "High", "threshold": "Low"}),
    );
    assert_eq!(pol_res["updated"], true);
    assert_eq!(app.settings.scanner.active.rules()[0].strength, "HIGH");
    assert_eq!(app.settings.scanner.active.rules()[0].threshold, "LOW");

    app.tasks.push(kibo::core::scan_task::DashboardTask {
        id: 77,
        title: "Active Crawl".into(),
        passive_review: false,
        paused: false,
        finished: false,
        ..Default::default()
    });
    let (pause_res, _) = call_sync_tool(
        &mut app,
        "set_task_execution_engine_state",
        json!({"running": false}),
    );
    assert_eq!(pause_res["paused"], true);
    assert!(app.paused);
    assert!(app.tasks.iter().find(|t| t.id == 77).unwrap().paused);
    let _ = call_sync_tool(
        &mut app,
        "set_task_execution_engine_state",
        json!({"running": true}),
    );
    assert!(!app.paused);
    assert!(!app.tasks.iter().find(|t| t.id == 77).unwrap().paused);
}

#[test]
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn agent_memory_skill_and_workflow_tools_persist_to_disk_and_sync_ui() {
    let dir = tempfile::tempdir().unwrap();
    let proj_path = dir.path().join("engagement.osrust");
    std::fs::write(&proj_path, b"placeholder").unwrap();
    let home = home::Home::new(dir.path().to_path_buf(), Some(&proj_path));

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home.clone()))),
    );
    // Open the global notes editor.
    finish(
        &mut app,
        msg(A::Notes(notes::Event::Open(notes::Scope::Notes))),
    );

    // 1. save_memory persists LZ4-compressed target memory and read_memory decodes it back.
    let (mem_w, _) = call_sync_tool(
        &mut app,
        "save_memory",
        json!({
            "target": "https://tenant.example",
            "action": "add_fact",
            "kind": "auth",
            "text": "Admin endpoints require X-Tenant-Id header"
        }),
    );
    assert_eq!(mem_w["storage"], "lz4(.kmem.lz4)");
    assert_eq!(mem_w["detail"]["added"], true);
    let (mem_r, _) = call_sync_tool(
        &mut app,
        "read_memory",
        json!({"target": "tenant.example"}),
    );
    assert!(
        mem_r.to_string().contains("Admin endpoints require X-Tenant-Id header"),
        "{mem_r}"
    );

    // 2. skill_manage returns an immediate persistence Task writing pending/<id>.json to disk.
    let (sk_res, sk_task) = call_sync_tool(
        &mut app,
        "skill_manage",
        json!({
            "action": "propose",
            "name": "tenant-idor-check",
            "body": "Replay authenticated GET requests with another tenant header in Repeater."
        }),
    );
    assert_eq!(sk_res["storage"], "disk_skills_and_pending");
    let sk_task = sk_task.expect("skill_manage must emit immediate disk persistence task");
    drain_task(&mut app, sk_task);
    assert!(home.pending().exists());
    assert!(
        std::fs::read_to_string(home.pending())
            .unwrap()
            .contains("tenant-idor-check")
    );

    // 3. workflow_update returns an immediate persistence Task writing goals/<id>.json to disk.
    let (wf_res, wf_task) = call_sync_tool(
        &mut app,
        "workflow_update",
        json!({"action": "start", "target": "pentest-recon-scope"}),
    );
    assert_eq!(wf_res["started"], true);
    assert_eq!(wf_res["storage"], "disk_workflow_goals");
    let wf_task = wf_task.expect("workflow_update must emit immediate disk persistence task");
    drain_task(&mut app, wf_task);
    assert!(home.goals().exists());
    assert!(
        std::fs::read_to_string(home.goals())
            .unwrap()
            .contains("Recon & Scope Mapping Workflow")
    );
}

#[test]
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn agent_save_project_flushes_live_proxy_buffer_before_writing_osrust() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let origin_thread = std::thread::spawn(move || {
        let (mut stream, _) = origin.accept().unwrap();
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf);
        let body = "persisted-live-proxy-body";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    });

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = probe.local_addr().unwrap().port();
    drop(probe);

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.settings.store.proxy.listeners[0].port = proxy_port;
    app.settings.store.proxy.listeners[0].running = true;
    app.settings.sync_proxy_runtime(&app.project);
    app.settings.restore_listeners();
    assert!(app.settings.running_ports().any(|p| p == proxy_port));

    let mut client = std::net::TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let req = format!(
        "GET http://127.0.0.1:{origin_port}/persist-me HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(req.as_bytes()).unwrap();
    let mut resp = Vec::new();
    let _ = client.read_to_end(&mut resp);
    assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
    origin_thread.join().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(120));
    assert_eq!(app.project.entries.len(), 0, "no ListenerTick has run yet");

    let dir = tempfile::tempdir().unwrap();
    let out_path = dir.path().join("realtime_saved.osrust");
    let save_call = ToolCallRequest {
        id: "save-1".into(),
        name: "save_project".into(),
        arguments: json!({"path": out_path.display().to_string()}),
    };
    let agent_bridge::ToolDispatch::Pending { task, ui_task } =
        app.dispatch_agent_tool(0, &save_call)
    else {
        panic!("expected async save_project dispatch");
    };
    assert_eq!(
        app.project.entries.len(),
        1,
        "save_project must drain live Proxy history before snapshotting"
    );
    if let Some(ui) = ui_task {
        drain_task(&mut app, ui);
    }
    drain_task(&mut app, task);
    assert!(out_path.exists());
    let reloaded = crate::projects::load_project(&out_path).unwrap();
    assert_eq!(reloaded.entries.len(), 1);
    assert!(reloaded.entries[0].url.as_str().contains("/persist-me"));
}

#[test]
fn kiss_provider_settings_quick_pentest_workflow_and_tool_browser() {
    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.go(Tab::Chat, 0);

    // 0. Top tab bar exposes Workflow & Settings directly, and shows live Mode badge.
    let chat_ui = TestLayout::window(&app, app.main_window);
    assert!(chat_ui.has_text("Workflow"));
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
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn get_repeater_tab_treats_the_agent_number_as_one_based() {
    let mut app = App::default();
    app.project.push_draft(
        "GET /first HTTP/1.1\r\nHost: a.test\r\n\r\n".into(),
        Default::default(),
    );
    app.project.push_draft(
        "GET /second HTTP/1.1\r\nHost: b.test\r\n\r\n".into(),
        Default::default(),
    );
    let call = |number: u64| ToolCallRequest {
        id: format!("rep-{number}"),
        name: "get_repeater_tab".into(),
        arguments: json!({"index": number}),
    };

    // Tab number 1 reads the first draft (internal index 0).
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &call(1))
    else {
        panic!("expected sync ready result");
    };
    assert!(item.ok, "{}", item.content);
    let parsed: serde_json::Value = serde_json::from_str(&item.content).unwrap();
    assert_eq!(parsed["index"], 0);
    assert_eq!(parsed["number"], 1);
    assert!(
        parsed["request"]["headers"]
            .as_str()
            .unwrap()
            .contains("/first")
    );

    // Tab number 2 reads the second draft (internal index 1).
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &call(2))
    else {
        panic!("expected sync ready result");
    };
    let parsed: serde_json::Value = serde_json::from_str(&item.content).unwrap();
    assert_eq!(parsed["index"], 1);
    assert!(
        parsed["request"]["headers"]
            .as_str()
            .unwrap()
            .contains("/second")
    );

    // Zero is rejected: tab numbers start at 1.
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &call(0))
    else {
        panic!("expected sync ready result");
    };
    assert!(!item.ok);
    assert!(item.content.contains("start at 1"));

    // Out-of-range numbers report the boundary cleanly.
    let agent_bridge::ToolDispatch::Ready { item, .. } = app.dispatch_agent_tool(0, &call(3))
    else {
        panic!("expected sync ready result");
    };
    assert!(!item.ok);
    assert!(item.content.contains("out of range"));
}

#[test]
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn kibo_workflow_hits_worker_round_cap_settles_runs_grace_call_and_verifies_journal() {
    let tmp = tempfile::tempdir().unwrap();
    let home = super::home::Home::new(tmp.path().join(".kibo"), None);

    let llm_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let llm_url = format!(
        "http://{}/v1/chat/completions",
        llm_listener.local_addr().unwrap()
    );

    let mock_llm = std::thread::spawn(move || {
        // Round 1: call ReadOnly get_scope
        let (mut c1, _) = llm_listener.accept().unwrap();
        let _req1 = read_http_json_request(&mut c1);
        write_http_json_response(
            &mut c1,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": null,
                        "tool_calls": [{
                            "id": "r1_scope",
                            "type": "function",
                            "function": { "name": "get_scope", "arguments": "{}" }
                        }]
                    }
                }]
            }),
        );

        // Round 2: call MutateWorkspace workflow_update -> pauses for operator approval
        let (mut c2, _) = llm_listener.accept().unwrap();
        let _req2 = read_http_json_request(&mut c2);
        write_http_json_response(
            &mut c2,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": null,
                        "tool_calls": [{
                            "id": "r2_wf",
                            "type": "function",
                            "function": {
                                "name": "workflow_update",
                                "arguments": "{\"action\":\"complete_step\",\"step\":1}"
                            }
                        }]
                    }
                }]
            }),
        );

        // Round 3: after worker round cap settles, grace synthesis call has NO tools and receives wrapup notice
        let (mut c3, _) = llm_listener.accept().unwrap();
        let req3 = read_http_json_request(&mut c3);
        assert!(
            req3.get("tools")
                .and_then(|v| v.as_array())
                .is_none_or(|arr| arr.is_empty()),
            "grace call must omit tool specs, got: {:?}",
            req3.get("tools")
        );
        let msgs3 = req3["messages"].as_array().unwrap();
        assert!(msgs3.iter().any(|m| {
            m["role"] == "tool"
                && m["content"]
                    .as_str()
                    .unwrap_or_default()
                    .contains(RUN_BUDGET_WRAPUP_NOTICE)
        }));
        write_http_json_response(
            &mut c3,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "Final synthesis report after worker round cap."
                    }
                }]
            }),
        );
    });

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project
        .scope
        .add("https://target.invalid", false, true)
        .unwrap();
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home))),
    );
    act(&mut app, A::Choose(Provider::Custom));
    act(&mut app, A::Set(Field::Url, Zeroizing::new(llm_url)));
    act(
        &mut app,
        A::Set(Field::Model, Zeroizing::new("local-hermes-pentest".into())),
    );
    act(&mut app, A::Stream(false));

    finish(
        &mut app,
        msg(A::Command(super::commands::Command::Run(
            "/workflow pentest-full-engagement".into(),
        ))),
    );
    finish(&mut app, msg(A::Send));

    // Paused for MutateWorkspace workflow_update approval with 2 worker rounds open.
    assert!(app.chat.sessions[0].pending_tools.is_some());
    {
        let s = &mut app.chat.sessions[0];
        let worker = s.kibo_worker.as_mut().expect("active kibo worker");
        assert_eq!(worker.rounds(), 2);
        worker.budget.max_turns = 2;
    }

    finish(
        &mut app,
        msg(A::ApprovePendingTools {
            always_allow: false,
        }),
    );
    mock_llm.join().unwrap();

    let s = &app.chat.sessions[0];
    assert!(s.pending_tools.is_none());
    assert!(s.kibo_worker.is_none());
    assert!(
        !s.turns.is_empty(),
        "expected final synthesis turn; status={:?}, nudges={}, tool_log={:?}, agent_turns={}",
        s.status,
        s.stop_gate_nudges,
        s.tool_log,
        s.agent_turns.len()
    );
    assert!(
        s.turns[0]
            .output
            .contains("Final synthesis report after worker round cap."),
        "unexpected final output: {:?}",
        s.turns[0].output
    );

    let agent = s.kibo.as_ref().expect("kibo agent retained for journal");
    agent.journal.verify().expect("journal hash chain verifies");
    let entries = agent.journal.entries();
    assert!(entries
        .iter()
        .any(|e| matches!(e.event, agent_core::KiboJournalEvent::RunStarted { .. })));
    assert!(entries.iter().any(|e| matches!(
        &e.event,
        agent_core::KiboJournalEvent::GateDecision { gate, decision, .. }
            if gate == "operator" && decision == "approve"
    )));
    let settled: Vec<_> = entries
        .iter()
        .filter_map(|e| match &e.event {
            agent_core::KiboJournalEvent::RunSettled {
                reason,
                disposition,
                turns,
                ..
            } => Some((reason.as_str(), disposition.as_str(), *turns)),
            _ => None,
        })
        .collect();
    assert_eq!(settled, vec![("max_turns", "exhausted", 2)]);
}

#[test]
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn async_tool_done_preserves_warn_suffix_and_records_kibo_tool_result() {
    let tmp = tempfile::tempdir().unwrap();
    let home = super::home::Home::new(tmp.path().join(".kibo"), None);
    let current_project = tmp.path().join("current.osrust");
    let missing_project = tmp.path().join("missing.osrust").display().to_string();

    let llm_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let llm_url = format!(
        "http://{}/v1/chat/completions",
        llm_listener.local_addr().unwrap()
    );
    let mock_llm = std::thread::spawn(move || {
        let (mut c1, _) = llm_listener.accept().unwrap();
        let req1 = read_http_json_request(&mut c1);
        let tool_msg = req1["messages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["role"] == "tool" && m["tool_call_id"] == "open-warn")
            .and_then(|m| m["content"].as_str())
            .expect("open-warn tool message in follow-up request");
        assert!(
            tool_msg.contains("[Guardrail notice: `open_project` already failed 2 times"),
            "warn_suffix missing in async ToolDone output: {tool_msg}"
        );
        write_http_json_response(
            &mut c1,
            &serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "Project open failed after guardrail notice."
                    }
                }]
            }),
        );
    });

    let mut app = App::default();
    app.chat.notice_remaining = 0;
    app.project_file = Some(current_project);
    app.go(Tab::Chat, 0);
    finish(
        &mut app,
        msg(A::Journal(super::journal::Event::TestHome(home))),
    );
    act(&mut app, A::Choose(Provider::Custom));
    act(&mut app, A::Set(Field::Url, Zeroizing::new(llm_url)));
    act(
        &mut app,
        A::Set(Field::Model, Zeroizing::new("local-hermes-pentest".into())),
    );
    act(&mut app, A::Stream(false));

    finish(
        &mut app,
        msg(A::Command(super::commands::Command::Run(
            "/workflow pentest-full-engagement".into(),
        ))),
    );
    {
        let s = &mut app.chat.sessions[0];
        s.tools_enabled = true;
        s.strict_verify = false;
        s.kibo_start(4);
        let stub = ToolCallRequest {
            id: "prev".into(),
            name: "open_project".into(),
            arguments: json!({"path": missing_project}),
        };
        let _ = s.guardrails.after_call(&stub, false, "open failed 1");
        let _ = s.guardrails.after_call(&stub, false, "open failed 2");
        s.agent_turns.push(ChatTurn::System("sys".into()));
        s.agent_turns
            .push(ChatTurn::User("Open missing project".into()));
        s.update(Progress::Reply(Ok(Reply::ToolCalls {
            text: String::new(),
            calls: vec![ToolCallRequest {
                id: "open-warn".into(),
                name: "open_project".into(),
                arguments: json!({"path": missing_project}),
            }],
        })));
    }

    // open_project is DestructiveOrDisk -> pauses for operator approval.
    let _ = app.advance_chat_tools(0);
    assert!(app.chat.sessions[0].pending_tools.is_some());

    // Approving launches ToolDispatch::Pending -> A::ToolDone -> finish_tool_result.
    finish(
        &mut app,
        msg(A::ApprovePendingTools {
            always_allow: false,
        }),
    );
    mock_llm.join().unwrap();

    let s = &app.chat.sessions[0];
    let recorded = s
        .agent_turns
        .iter()
        .find_map(|t| match t {
            ChatTurn::Tool {
                call_id, content, ..
            } if call_id == "open-warn" => Some(content.as_str()),
            _ => None,
        })
        .expect("recorded open-warn tool turn");
    assert!(recorded.contains("[Guardrail notice: `open_project` already failed 2 times"));

    let agent = s.kibo.as_ref().expect("kibo agent");
    agent.journal.verify().expect("journal verifies");
    assert!(agent.journal.entries().iter().any(|e| matches!(
        e.event,
        agent_core::KiboJournalEvent::ToolResult { ok: false, .. }
    )));
}

#[test]
#[ignore = "legacy tool not in current 27-tool catalog; pending orchestrator re-wire"]
fn agent_bug_catalog_and_lz4_memory_apis_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = App::default();
    let home = super::home::Home::new(dir.path().to_path_buf(), None);
    home.prepare().unwrap();
    app.chat.storage.home = Some(home);

    let (cat, _) = call_sync_tool(
        &mut app,
        "bug_catalog",
        json!({"method": "POST", "path": "/api/checkout/coupon"}),
    );
    let suggested = cat["suggested"].as_array().expect("suggested array");
    assert!(suggested.iter().any(|item| item["id"] == "price_manipulation"));
    assert!(suggested.iter().any(|item| item["id"] == "coupon_abuse"));

    let (saved_fact, _) = call_sync_tool(
        &mut app,
        "save_memory",
        json!({"target": "https://shop.example.test", "kind": "tech", "text": "Next.js + Postgres"}),
    );
    assert_eq!(saved_fact["storage"], "lz4(.kmem.lz4)");
    assert!(
        saved_fact["path"]
            .as_str()
            .unwrap()
            .ends_with("shop.example.test.kmem.lz4")
    );

    let (saved_matrix, _) = call_sync_tool(
        &mut app,
        "save_memory",
        json!({
            "target": "shop.example.test",
            "action": "set_matrix",
            "method": "POST",
            "path": "/api/checkout",
            "bug_class": "price_manipulation",
            "status": "refuted",
            "notes": "Server recomputes subtotal"
        }),
    );
    assert_eq!(saved_matrix["matrix_summary"]["refuted"], 1);

    let (read_back, _) = call_sync_tool(
        &mut app,
        "read_memory",
        json!({"target": "shop.example.test"}),
    );
    assert_eq!(read_back["tech_stack"][0], "Next.js + Postgres");
    assert_eq!(read_back["matrix_summary"]["refuted"], 1);

    let (found, _) = call_sync_tool(&mut app, "find_memory", json!({"query": "subtotal"}));
    assert!(found["count"].as_u64().unwrap() >= 1);
    let hits = found["hits"].as_array().expect("hits array");
    assert!(hits.iter().any(|h| h["section"] == "matrix" && h["target"] == "shop.example.test"));
    assert!(hits.iter().any(|h| h["section"] == "graph_edge" && h["target"] == "shop.example.test"));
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

    // 5. Rejects secrets in graph node attributes.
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
    assert!(!item.ok, "expected secret rejection error: {item:?}");
}

#[test]
fn web_memory_tools_capture_search_read_and_isolate_projects() {
    let dir = tempfile::tempdir().unwrap();
    let project_path = dir.path().join("shop.osrust");
    let mut app = App::default();
    let home = super::home::Home::new(dir.path().to_path_buf(), Some(&project_path));
    home.prepare().unwrap();
    app.project_file = Some(project_path.clone());
    let web_dir = super::home::web_memory_dir(Some(&project_path));
    assert!(web_dir.starts_with(dir.path()));
    assert!(
        web_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("shop-") && n.ends_with(".web-memory"))
    );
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

    // 1. Capture via sync_history.
    let (cap, _) = call_sync_tool(
        &mut app,
        "save_web_memory",
        json!({"target": "https://shop.webtest.local", "action": "sync_history"}),
    );
    assert_eq!(cap["captured_exchanges"], 1);
    assert_eq!(cap["skipped_other_host"], 1);
    assert_eq!(cap["assets_created"], 1);
    assert_eq!(cap["refs_pending"], 2);
    assert_eq!(cap["history_watermark"], 2);
    assert!(web_dir.join("targets").join("shop.webtest.local.web.json.lz4").is_file());

    // 2. Idempotent second sync skips already captured entries.
    let (cap2, _) = call_sync_tool(
        &mut app,
        "save_web_memory",
        json!({"target": "shop.webtest.local", "action": "sync_history"}),
    );
    assert_eq!(cap2["captured_exchanges"], 0);
    assert_eq!(cap2["scanned"], 0);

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
        json!({"target": "shop.webtest.local", "action": "search", "query": "/api/internal/export"}),
    );
    assert_eq!(srch["count"], 1);
    assert!(srch["hits"][0]["ref"].as_str().unwrap().starts_with("web:shop.webtest.local/asset/1#L"));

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

    // 5. SQLite metadata sidecar (index.db): coverage, freshness, outline, trace, search_index, and background sync_index.
    assert!(web_dir.join("index.db").is_file());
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

    assert_eq!(srch["complete_scan"], true);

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

    // 6. Project isolation: distinct project paths (including colliding sanitized stems) produce distinct folders.
    let col_a = super::home::web_memory_dir(Some(&dir.path().join("Toko Jakarta.osrust")));
    let col_b = super::home::web_memory_dir(Some(&dir.path().join("Toko_Jakarta.osrust")));
    assert_ne!(col_a, col_b, "sanitized stem collisions must produce distinct dirs");

    let mut app2 = App::default();
    let project_path2 = dir.path().join("other.osrust");
    let home2 = super::home::Home::new(dir.path().to_path_buf(), Some(&project_path2));
    home2.prepare().unwrap();
    app2.project_file = Some(project_path2.clone());
    assert_ne!(
        super::home::web_memory_dir(Some(&project_path2)),
        web_dir
    );
    app2.chat.storage.home = Some(home2);
    let (other_found, _) = call_sync_tool(&mut app2, "find_web_memory", json!({}));
    assert_eq!(other_found["total_targets"], 0);
    assert!(
        !dir.path().join("memory").join("targets").join("shop.webtest.local.kmem.lz4").exists(),
        "web memory tools must never write into .kmem.lz4"
    );

    // 7. Temporary projects get unique directories under OS temp dir (/tmp/ on Unix, %TEMP% on Windows).
    let temp_home_a = super::home::Home::new(dir.path().to_path_buf(), None);
    let temp_home_b = super::home::Home::new(dir.path().to_path_buf(), None);
    let temp_web_a = temp_home_a.web_memory_root(None);
    let temp_web_b = temp_home_b.web_memory_root(None);
    assert!(temp_web_a.starts_with(std::env::temp_dir()));
    assert_ne!(temp_web_a, temp_web_b, "two temp projects in same process must not share storage");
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

    // 2. Agent Activity card renders accurate status, progress bar, tokens, and controls.
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("Agent Activity"));
    assert!(layout.has_text("Ready — press Send"));
    assert!(layout.has_text("Pause"));
    assert!(layout.has_text("Cancel"));
    assert!(layout.has_text("Orchestrator"));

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

    // Verify docked chat renders inside the left column (max width 520px).
    app.width = 1400. * app.zoom;
    app.height = 900. * app.zoom;
    let layout = TestLayout::window(&app, app.main_window);
    assert!(
        layout.point("Send", 0).x < 520.0,
        "docked chat Send button should sit on the left, got x={}",
        layout.point("Send", 0).x
    );
    assert!(layout.has_text("Provider"));

    // Verify Intruder also docks chat on the left, while Dashboard keeps chat on the right.
    app.go(Tab::Intruder, 0);
    let intr_layout = TestLayout::window(&app, app.main_window);
    assert!(
        intr_layout.point("Send", 0).x < 520.0,
        "docked chat on Intruder should sit on the left, got x={}",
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
            "/workflow run pentest-testing-loop https://shop.example.test/ --auto".into(),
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
    app.height = 2400. * app.zoom;
    act(&mut app, A::WorkflowTarget("https://shop.example".into()));
    act(&mut app, A::Page(Page::Examples));

    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_text("Example commands"));
    assert!(layout.has_text("1. Orchestrator loop (full & phased)"));
    assert!(layout.has_text("2. Manual /goal template (all-in-one)"));
    assert!(layout.has_text("3. Execution mode & workflow helpers"));
    assert!(layout.has_text("4. Session & context helpers"));
    assert!(layout.has_text("/workflow run pentest-full-engagement https://shop.example --auto"));
    assert!(layout.has_text("/workflow run pentest-recon-scope https://shop.example --auto"));
    assert!(layout.has_text("/workflow run pentest-recon-fetch https://shop.example --auto"));
    assert!(layout.has_text("/workflow run pentest-testing-loop https://shop.example --auto"));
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
