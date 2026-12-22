use super::*;
use iced::{
    Event, Point, Size,
    keyboard::{Modifiers, key},
    mouse,
};
use iced_runtime::{UserInterface, core::clipboard, user_interface::Cache};

pub(crate) fn press(k: &str, mods: Modifiers) -> keyboard::Event {
    let key = Key::Character(k.into());
    keyboard::Event::KeyPressed {
        key: key.clone(),
        modified_key: key,
        physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
        location: keyboard::Location::Standard,
        modifiers: Modifiers::COMMAND | mods,
        text: None,
        repeat: false,
    }
}

#[derive(Default)]
struct Clipboard(String);
impl clipboard::Clipboard for Clipboard {
    fn read(&self, _: clipboard::Kind) -> Option<String> {
        Some(self.0.clone())
    }
    fn write(&mut self, _: clipboard::Kind, data: String) {
        self.0 = data;
    }
}

#[test]
fn focused_editor_copies_cuts_and_pastes_using_iced() {
    use iced::futures::{FutureExt, StreamExt};

    let mut app = App::default();
    app.create_draft("Café & tea".into(), None);
    let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
    let mut cache = Cache::new();
    let mut clip = Clipboard::default();
    let mut input = |app: &mut App, events: &[Event], clip: &mut Clipboard| {
        let mut tree = UserInterface::build(
            wrap(
                crate::widgets::editor(&app.editors[0], 0),
                app.main_window,
                &app.settings.store.current.hotkeys,
                false,
                false,
                Some(app),
                app.shortcut_editor(),
            ),
            Size::new(420., 160.),
            std::mem::take(&mut cache),
            &mut renderer,
        );
        let mut messages = vec![];
        let _ = tree.update(
            events,
            mouse::Cursor::Available(Point::new(9., 9.)),
            &mut renderer,
            clip,
            &mut messages,
        );
        cache = tree.into_cache();
        for message in messages {
            let task = app.update(message);
            if let Some(mut stream) = iced_runtime::task::into_stream(task)
                && let Some(Some(iced_runtime::Action::Clipboard(
                    iced_runtime::clipboard::Action::Write { contents, .. },
                ))) = stream.next().now_or_never()
            {
                clip.0 = contents;
            }
        }
    };
    input(
        &mut app,
        &[
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ],
        &mut clip,
    );
    for key in ["a", "c", "x", "v", "z", "y"] {
        input(
            &mut app,
            &[Event::Keyboard(press(key, Modifiers::empty()))],
            &mut clip,
        );
        match key {
            "a" => assert_eq!(app.editors[0].selection().as_deref(), Some("Café & tea")),
            "c" => assert_eq!(clip.0, "Café & tea"),
            "x" | "z" => assert_eq!(app.project.drafts[0], ""),
            "v" | "y" => assert_eq!(app.project.drafts[0], "Café & tea"),
            _ => unreachable!(),
        }
    }
    for (key, shift, expected) in [("b", false, "Q2Fm6SAmIHRlYQ=="), ("b", true, "Café & tea")] {
        input(
            &mut app,
            &[Event::Keyboard(press("a", Modifiers::empty()))],
            &mut clip,
        );
        input(
            &mut app,
            &[Event::Keyboard(press(
                key,
                if shift {
                    Modifiers::SHIFT
                } else {
                    Modifiers::empty()
                },
            ))],
            &mut clip,
        );
        assert_eq!(app.project.drafts[0], expected);
    }
    // Remapped editing keys must reach the focused widget, even if a
    // different editing command previously owned the same keystroke.
    let keys = &mut app.settings.store.current.hotkeys;
    keys.assign(action("Copy"), "Ctrl+X".into());
    keys.assign(action("Paste"), "Ctrl+Shift+Alt+J".into());
    clip.0.clear();
    for k in ["a", "c"] {
        input(
            &mut app,
            &[Event::Keyboard(press(k, Modifiers::empty()))],
            &mut clip,
        );
    }
    assert!(clip.0.is_empty());
    input(
        &mut app,
        &[Event::Keyboard(press("x", Modifiers::empty()))],
        &mut clip,
    );
    assert_eq!(clip.0, "Café & tea");
    assert_eq!(app.project.drafts[0], "Café & tea");
    clip.0 = "remapped paste".into();
    input(
        &mut app,
        &[Event::Keyboard(press(
            "j",
            Modifiers::SHIFT | Modifiers::ALT,
        ))],
        &mut clip,
    );
    assert_eq!(app.project.drafts[0], "remapped paste");

    app.settings.store.current.hotkeys = Default::default();
    let mixed = "Café\r\nTea\rMilk\nWater";
    app.create_draft(mixed.into(), None);
    for key in ["a", "c", "x", "z"] {
        clip.0.clear();
        input(
            &mut app,
            &[Event::Keyboard(press(key, Modifiers::empty()))],
            &mut clip,
        );
        match key {
            "c" => assert_eq!(clip.0, mixed),
            "x" => {
                assert_eq!(clip.0, mixed);
                assert!(app.project.drafts[app.draft].is_empty());
            }
            "z" => assert_eq!(app.project.drafts[app.draft], mixed),
            _ => {}
        }
    }

    let original = "keep\r\nSGVsbG8=\r\nnext";
    app.create_draft(original.into(), None);
    app.editors[0].move_to(text_editor::Cursor {
        position: text_editor::Position { line: 1, column: 3 },
        selection: Some(text_editor::Position { line: 1, column: 0 }),
    });
    input(
        &mut app,
        &[Event::Keyboard(press("d", Modifiers::empty()))],
        &mut clip,
    );
    // An unrecognized selection stays intact instead of deleting the whole line.
    assert_eq!(app.project.drafts[app.draft], original);
    // Clear the selection (Iced's move_to leaves an existing selection intact when selection is None)
    // and keep the caret at line 1, column 3.
    app.editors[0].perform(text_editor::Action::Move(text_editor::Motion::Right));
    app.editors[0].move_to(text_editor::Cursor {
        position: text_editor::Position { line: 1, column: 3 },
        selection: None,
    });
    input(
        &mut app,
        &[Event::Keyboard(press("d", Modifiers::empty()))],
        &mut clip,
    );
    assert_eq!(app.project.drafts[app.draft], "keep\r\nnext");
    assert_eq!(
        app.editors[0].cursor().position,
        text_editor::Position { line: 1, column: 3 }
    );
    input(
        &mut app,
        &[Event::Keyboard(press("z", Modifiers::empty()))],
        &mut clip,
    );
    assert_eq!(app.project.drafts[app.draft], original);
}

#[test]
fn rust_shortcuts_follow_the_current_message_and_leave_dialogs_alone() {
    let mut app = App::default();
    let plain = Modifiers::empty();
    let key = |app: &App, k: &str| app.shortcut(press(k, plain));
    assert!(matches!(
        app.shortcut(press("1", Modifiers::SHIFT)),
        M::Select(Tab::Intruder)
    ));
    assert!(matches!(key(&app, "o"), M::File(FileAction::Open)));
    assert!(matches!(key(&app, "s"), M::File(FileAction::Save)));
    app.project=kibo::Project::from_har(br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://example.invalid/a"},"response":{"status":200}}]}}"#).unwrap();
    let _ = app.update(M::Go(Tab::Proxy, 1));
    assert!(matches!(
        key(&app, "o"),
        M::Traffic(traffic::Event::Bookmark(0))
    ));
    assert!(matches!(
        key(&app, "r"),
        M::Traffic(traffic::Event::ToRepeater(0))
    ));
    assert!(matches!(
        key(&app, "s"),
        M::Pane(false, Action::FocusSearch)
    ));
    let _ = app.update(M::Pane(true, Action::Find("HTTP".into())));
    let _ = app.update(key(&app, "."));
    assert!(matches!(key(&app,"c"),M::Copy(ref v) if v=="HTTP"));
    let _ = app.update(key(&app, "a"));
    assert!(matches!(key(&app,"c"),M::Copy(ref v) if v==&app.project.entries[0].response));
    app.traffic.layout = Layout::Single(false);
    assert!(matches!(
        key(&app, ","),
        M::Pane(false, Action::Next(false))
    ));
    app.popup = Some(Popup::About);
    assert!(matches!(key(&app, "r"), M::Ignore));
    app.popup = None;
    let _ = app.update(key(&app, "r"));
    app.create_draft("second".into(), None);
    let _ = app.update(key(&app, "-"));
    assert_eq!(app.draft, 0);
    let _ = app.update(key(&app, "="));
    assert_eq!(app.draft, 1);
}
#[test]
fn draft_search_selects_unicode_text_and_history_stays_in_the_active_tab() {
    use crate::drafts::Event as D;
    let mut app = App::default();
    app.create_draft("Café\r\nTea and tea".into(), None);
    assert!(matches!(
        app.shortcut(press("s", Modifiers::empty())),
        M::FindDraft
    ));
    let _ = app.update(M::DraftAction(D::Find("tea".into())));
    for (key, expected) in [(".", "Tea"), (".", "tea"), (",", "Tea")] {
        let _ = app.update(app.shortcut(press(key, Modifiers::empty())));
        assert_eq!(app.editors[0].selection().as_deref(), Some(expected));
    }
    let _ = app.update(M::Edit(
        0,
        text_editor::Action::Edit(text_editor::Edit::Delete),
    ));
    assert!(!app.project.drafts[0].contains("Tea"));
    app.create_draft("second".into(), None);
    let _ = app.update(M::DraftAction(D::Undo(false)));
    assert_eq!(app.project.drafts[1], "second");
}
fn action(name: &str) -> &'static crate::hotkey_actions::Action {
    crate::hotkey_actions::ACTIONS
        .iter()
        .find(|a| a.name == name)
        .unwrap()
}

#[test]
fn proxy_intercept_global_keys_work_once_from_a_focused_editor() {
    use crate::traffic::{Event as Traffic, intercept::Action as I};
    use mouse::Button::Left;
    let project = kibo::Project::from_har(
        br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"http://example.invalid/first"},"response":{"status":200}},
        {"request":{"method":"GET","url":"http://example.invalid/second"},"response":{"status":200}}
    ]}}"#,
    )
    .unwrap();
    let mut app = App {
        project,
        ..App::default()
    };
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LoadHistory)));
    app.create_draft("keep me".into(), None);
    let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
    let mut cache = Cache::new();
    let mut input = |app: &mut App, events: &[Event]| {
        let mut tree = UserInterface::build(
            wrap(
                crate::widgets::editor(&app.editors[0], 0),
                app.main_window,
                &app.settings.store.current.hotkeys,
                false,
                false,
                app.popup.is_none().then_some(app),
                app.shortcut_editor(),
            ),
            Size::new(420., 160.),
            std::mem::take(&mut cache),
            &mut renderer,
        );
        let mut messages = Vec::new();
        let _ = tree.update(
            events,
            mouse::Cursor::Available(Point::new(9., 9.)),
            &mut renderer,
            &mut clipboard::Null,
            &mut messages,
        );
        cache = tree.into_cache();
        for m in messages {
            let _ = app.update(m);
        }
    };
    let key = |k| Event::Keyboard(press(k, Modifiers::empty()));
    let mut repeated = key("f");
    if let Event::Keyboard(keyboard::Event::KeyPressed { repeat, .. }) = &mut repeated {
        *repeat = true;
    }
    input(
        &mut app,
        &[
            Event::Mouse(mouse::Event::ButtonPressed(Left)),
            Event::Mouse(mouse::Event::ButtonReleased(Left)),
            key("f"),
            repeated,
        ],
    );
    assert_eq!(app.intercept_summary(), "Intercept off · 0 held · 1 saved");
    let name = "Forward intercepted message";
    let keys = &mut app.settings.store.current.hotkeys;
    keys.assign(action(name), "Ctrl+J".into());
    let expected = if cfg!(target_os = "macos") {
        "Forward  (Cmd+J)"
    } else {
        "Forward  (Ctrl+J)"
    };
    assert_eq!(keys.hint(name, "Forward"), expected);
    input(&mut app, &[key("f")]);
    assert!(app.intercept_waiting());
    app.popup = Some(Popup::About);
    input(&mut app, &[key("j")]);
    assert!(app.intercept_waiting());
    app.popup = None;
    input(&mut app, &[key("j")]);
    assert!(!app.intercept_waiting());
    assert_eq!(app.tab, Tab::Repeater);
    assert_eq!(app.editors[0].text(), "keep me");
    let _ = app.update(M::Go(Tab::Proxy, 0));
    input(&mut app, &[key("t")]);
    assert!(app.traffic.intercept.enabled);
}

#[test]
fn custom_shortcuts_drive_the_window_tree_without_duplicate_dispatch() {
    let mut app = App::default();
    let bindings = &mut app.settings.store.current.hotkeys;
    bindings.assign(action("Go to Proxy"), "Ctrl+J".into());
    bindings.assign(action("Open search window"), "Ctrl+Shift+P".into());
    let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
    let mut cache = Cache::new();
    let mut send = |app: &mut App, k, mods| {
        let mut tree = UserInterface::build(
            app.window_view(app.main_window),
            Size::new(1280., 800.),
            std::mem::take(&mut cache),
            &mut renderer,
        );
        let mut messages = vec![];
        let _ = tree.update(
            &[Event::Keyboard(press(k, mods))],
            mouse::Cursor::Unavailable,
            &mut renderer,
            &mut clipboard::Null,
            &mut messages,
        );
        cache = tree.into_cache();
        for m in messages {
            let _ = app.update(m);
        }
    };
    send(&mut app, "j", Modifiers::empty());
    assert_eq!(app.tab, Tab::Proxy);
    send(&mut app, "p", Modifiers::SHIFT);
    assert_eq!(app.searches.len(), 1);
    send(&mut app, "k", Modifiers::empty());
    assert_eq!(app.popup, Some(Popup::Palette));
}
#[tokio::test]
async fn comparer_clipboard_follows_the_most_recent_side() {
    use crate::comparer::Event as C;
    use iced::futures::StreamExt;
    use iced_runtime::{Action, clipboard};
    let mut app = App::default();
    app.go(Tab::Comparer, 0);
    let action = |app: &App, key: &str| app.shortcut(press(key, Modifiers::empty()));
    assert!(matches!(action(&app, "v"), M::Comparer(C::Paste)));
    for s in ["résumé", "tea"] {
        let task = app.update(action(&app, "v"));
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(Action::Clipboard(clipboard::Action::Read { channel, .. })) = stream.next().await
        else {
            panic!("expected clipboard read");
        };
        channel.send(Some(s.into())).unwrap();
        let Some(Action::Output(message)) = stream.next().await else {
            panic!("expected clipboard reply");
        };
        let _ = app.update(message);
    }
    assert!(matches!(action(&app,"c"),M::Copy(ref t) if t=="tea"));
    let _ = app.update(M::Comparer(C::Select(0, 1)));
    assert!(matches!(action(&app,"c"),M::Copy(ref t) if t=="résumé"));
    let _ = app.update(M::Comparer(C::Clear));
    assert!(matches!(action(&app, "c"), M::Ignore));
}

#[test]
fn editor_menu_follows_remapped_clipboard_keys_and_ignores_plain_typing() {
    use crate::edit_menu::{Command, Menu};
    let mut app = App::default();
    app.create_draft("abc".into(), None);
    app.popup = Some(Popup::Editor(Menu::Draft));
    let ctrl = |key| press(key, Modifiers::empty());
    assert!(matches!(
        app.edit_key(&ctrl("c")),
        M::EditMenu(Command::Copy)
    ));
    let copy = crate::hotkey_actions::ACTIONS
        .iter()
        .find(|a| a.name == "Copy")
        .unwrap();
    app.settings
        .store
        .current
        .hotkeys
        .assign(copy, "Ctrl+X".into());
    assert!(matches!(
        app.edit_key(&ctrl("x")),
        M::EditMenu(Command::Copy)
    ));
    assert!(matches!(app.edit_key(&ctrl("c")), M::Ignore));
    let mut key = ctrl("x");
    if let keyboard::Event::KeyPressed { modifiers, .. } = &mut key {
        *modifiers = Modifiers::empty();
    }
    assert!(matches!(app.edit_key(&key), M::Ignore));
}

#[test]
fn repeater_ctrl_d_decodes_selection_preserves_it_and_undoes_in_one_step() {
    let mut app = App::default();
    app.create_draft("x=a%20b".into(), None);
    let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
    let mut cache = Cache::new();
    let mut clip = Clipboard::default();
    let mut send = |app: &mut App, events: &[Event]| {
        let mut tree = UserInterface::build(
            wrap(
                crate::widgets::editor(&app.editors[0], 0),
                app.main_window,
                &app.settings.store.current.hotkeys,
                false,
                false,
                Some(app),
                app.shortcut_editor(),
            ),
            Size::new(420., 160.),
            std::mem::take(&mut cache),
            &mut renderer,
        );
        let mut messages = vec![];
        let _ = tree.update(
            events,
            mouse::Cursor::Available(Point::new(9., 9.)),
            &mut renderer,
            &mut clip,
            &mut messages,
        );
        cache = tree.into_cache();
        for message in messages {
            let _ = app.update(message);
        }
    };

    // Focus the draft editor widget, then select only "a%20b" inside "x=a%20b".
    send(
        &mut app,
        &[
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ],
    );
    app.editors[0].move_to(text_editor::Cursor {
        position: text_editor::Position { line: 0, column: 7 },
        selection: Some(text_editor::Position { line: 0, column: 2 }),
    });

    // Example from 03-aksi.md: Ctrl+D -> "x=a b" with "a b" selected, then Ctrl+Z -> original draft.
    send(&mut app, &[Event::Keyboard(press("d", Modifiers::empty()))]);
    assert_eq!(app.project.drafts[0], "x=a b");
    assert_eq!(app.editors[0].selection().as_deref(), Some("a b"));

    send(&mut app, &[Event::Keyboard(press("z", Modifiers::empty()))]);
    assert_eq!(app.project.drafts[0], "x=a%20b");
    assert_eq!(app.editors[0].selection().as_deref(), Some("a%20b"));

    // Ctrl+Shift+Z redoes the single-step decode and keeps the text synced.
    send(&mut app, &[Event::Keyboard(press("z", Modifiers::SHIFT))]);
    assert_eq!(app.project.drafts[0], "x=a b");

    // Focused-editor remapped Edit hotkeys reach the active draft editor.
    let keys = &mut app.settings.store.current.hotkeys;
    keys.assign(action("Base64 URL-encode"), "Ctrl+Shift+Y".into());
    keys.assign(action("Change request method"), "Ctrl+Shift+M".into());
    app.create_draft(
        "GET /items?a=1 HTTP/1.1\r\nHost: a.test\r\n\r\n".into(),
        None,
    );
    send(
        &mut app,
        &[
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ],
    );
    app.editors[0].move_to(text_editor::Cursor {
        position: text_editor::Position {
            line: 0,
            column: 14,
        },
        selection: Some(text_editor::Position {
            line: 0,
            column: 11,
        }),
    });
    send(&mut app, &[Event::Keyboard(press("y", Modifiers::SHIFT))]);
    assert_eq!(
        app.project.drafts[app.draft],
        "GET /items?YT0x HTTP/1.1\r\nHost: a.test\r\n\r\n"
    );
    send(&mut app, &[Event::Keyboard(press("m", Modifiers::SHIFT))]);
    assert!(app.project.drafts[app.draft].starts_with("POST /items HTTP/1.1\r\n"));
}

#[test]
fn ctrl_i_on_proxy_intercept_sends_archived_and_live_requests_to_intruder() {
    use crate::traffic::{Event as Traffic, intercept::Action as I};
    let project = kibo::Project::from_har(
        br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://one.invalid/api?k=42"},"response":{"status":200}}
    ]}}"#,
    )
    .unwrap();
    let mut app = App {
        project,
        ..App::default()
    };
    let _ = app.update(M::Traffic(Traffic::Intercept(I::LoadHistory)));
    assert!(app.intercept_page());

    let msg = app.shortcut(press("i", Modifiers::empty()));
    let _ = app.update(msg);
    assert_eq!(app.tab, Tab::Intruder);
    assert_eq!(
        app.tools.workspace.tab().target.service().host(),
        "one.invalid"
    );
    assert!(app.tools.workspace.tab().positions.text.contains("k=§42§"));
}
