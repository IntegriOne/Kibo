use super::*;
use crate::{FileAction, message_view::Action};
use preferences::{Accent, Start};
use tempfile::tempdir;

#[test]
fn tool_intro_opt_out_is_per_tool_and_close_only_lasts_for_this_project() {
    use crate::tools::Event::CloseIntro;
    let temp = tempdir().unwrap();
    let path = temp.path().join("intro.json");
    let mut app = App::default();
    app.settings.file = Some(path.clone());
    for (tab, never) in [(Tab::Repeater, false), (Tab::Intruder, true)] {
        let _ = app.update(M::Go(tab, 0));
        assert!(app.showing_tool_intro());
        let _ = app.update(M::Tool(CloseIntro { never }));
        assert!(!app.showing_tool_intro());
        assert!(!app.dirty);
    }
    let mut reopened = App::default();
    reopened.settings.store = Store::load(&path).unwrap();
    let _ = reopened.update(M::Go(Tab::Intruder, 0));
    assert!(!reopened.showing_tool_intro());
    let _ = reopened.update(M::Go(Tab::Repeater, 0));
    assert!(reopened.showing_tool_intro());
    reopened.create_draft("notes".into(), None);
    assert!(!reopened.showing_tool_intro());
    assert_eq!(reopened.project.drafts, ["notes"]);
}

#[test]
fn intruder_panel_defaults_round_trip_and_reset_independently() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("layout.json");
    let mut app = App::default();
    app.settings.file = Some(path.clone());
    for change in [
        Change::Left(true),
        Change::IntruderLeft(true),
        Change::IntruderCollapsed(true),
    ] {
        send(&mut app, Event::Change(change));
    }
    let saved = Store::load(&path).unwrap().current;
    assert!(saved.intruder_left && saved.intruder_collapsed && saved.inspector_left);
    send(&mut app, Event::Change(Change::ResetIntruderLayout));
    let saved = Store::load(&path).unwrap().current;
    assert!(!saved.intruder_left && !saved.intruder_collapsed && saved.inspector_left);
    assert!(!app.dirty);
}

fn send(app: &mut App, event: Event) {
    let _ = app.update(M::Settings(event));
}

#[test]
fn pages_reuse_one_independent_window_and_filter_by_owner() {
    let mut app = App::default();
    send(&mut app, Event::Open(Page::Proxy));
    let id = app.settings.id.unwrap();
    assert_ne!(id, app.main_window);
    assert_eq!(Page::ALL.len(), 27);
    for &page in Page::ALL {
        send(&mut app, Event::Open(page));
        assert_eq!(app.settings.id, Some(id));
        assert_eq!(app.settings.page, page);
        drop(app.window_view(id));
    }
    send(&mut app, Event::Filter(Filter::Project));
    assert!(!Page::Display.matches("", app.settings.filter));
    assert!(Page::Proxy.matches("", app.settings.filter));
    send(&mut app, Event::Search("scope PROJECT".into()));
    assert_eq!(app.settings.page, Page::Scope);
    send(&mut app, Event::Manage);
    drop(app.window_view(id));
    let _ = app.update(M::Close(id));
    assert!(app.settings.id.is_none());
    assert!(!app.dirty);
    drop(app.window_view(app.main_window));
}

#[test]
fn preferences_accept_utf8_bom_and_crlf_without_rewriting_the_file() {
    let temp = tempdir().unwrap();
    let file = temp.path().join("préférences.json");
    let text = "\u{feff}{\r\n  \"current\": {\"dark\": true}\r\n}\r\n";
    std::fs::write(&file, text).unwrap();
    assert!(Store::load(&file).unwrap().current.dark);
    assert_eq!(std::fs::read_to_string(file).unwrap(), text);
}

#[test]
fn preferences_round_trip_without_project_data_and_survive_project_switch() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("nested").join("prefs.json");
    let mut app = App::default();
    app.settings.file = Some(path.clone());
    app.project.drafts.push("private data".into());
    send(&mut app, Event::Open(Page::Library));
    let id = app.settings.id;
    for change in [
        Change::Dark(true),
        Change::Accent(Accent::Purple),
        Change::Sync(true),
        Change::Pause(true),
        Change::Startup(Start::Logger),
        Change::Zoom(125),
        Change::Move(0, 3),
    ] {
        send(&mut app, Event::Change(change));
    }
    assert!(!app.paused);
    assert_eq!(app.zoom, 1.25);
    let p = app.settings.store.current.clone();
    assert!(p.theme().extended_palette().is_dark);
    assert_eq!(p.theme().palette().primary, Accent::Purple.color());
    send(&mut app, Event::Name("Review".into()));
    send(&mut app, Event::SavePreset);
    send(&mut app, Event::Defaults);
    assert_eq!(app.zoom, 1.);
    send(&mut app, Event::LoadPreset("Review".into()));
    assert_eq!(p, Store::load(&path).unwrap().current);
    assert!(
        !std::fs::read_to_string(&path)
            .unwrap()
            .contains("private data")
    );
    assert!(!app.dirty);
    app.file(FileAction::New).unwrap();
    assert_eq!(app.popup, Some(crate::Popup::ChooseProject));
    let _ = app.update(crate::Message::Project(crate::projects::Event::Next));
    assert!(app.popup.is_none());
    assert_eq!(app.tab, crate::Tab::Logger);
    assert!(app.project.drafts.is_empty());
    assert_eq!(app.settings.id, id);
    assert!(app.paused && app.comparer.sync);
    assert_eq!(p, app.settings.store.current);
    send(&mut app, Event::DeletePreset("Review".into()));
    assert!(Store::load(&path).unwrap().presets.is_empty());
}

#[test]
fn invalid_orders_and_sizes_are_rejected_before_use() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("config.json");
    for data in [
        r#"{"order":[1,1,2,3,4,5,6]}"#,
        r#"{"order":[0,1,2,3,4,5,7]}"#,
        r#"{"editor_size":0}"#,
        r#"{"zoom":65535}"#,
    ] {
        std::fs::write(&path, data).unwrap();
        assert!(Store::import(&path).is_err());
        std::fs::write(
            &path,
            format!(r#"{{"current":{{}},"presets":{{"bad":{data}}}}}"#),
        )
        .unwrap();
        assert!(Store::load(&path).is_err());
    }
}

#[test]
fn display_picker_and_table_previews_respond_to_window_input() {
    use iced::{
        Point, Size,
        keyboard::{
            self, Key,
            key::{Named, NativeCode, Physical},
        },
        mouse,
    };
    use iced_runtime::{UserInterface, core::clipboard, user_interface::Cache};
    let mut app = App::default();
    let dir = tempdir().unwrap();
    let file = dir.path().join("settings.json");
    app.settings.file = Some(file.clone());
    send(&mut app, Event::Open(Page::Display));
    let id = app.settings.id.unwrap();
    let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
    let mut cache = Cache::new();
    let mut input = |app: &mut App, point: Point, events: &[iced::Event]| {
        let mut ui = UserInterface::build(
            app.window_view(id),
            Size::new(1280., 800.),
            std::mem::take(&mut cache),
            &mut renderer,
        );
        let mut messages = vec![];
        let _ = ui.update(
            events,
            mouse::Cursor::Available(point),
            &mut renderer,
            &mut clipboard::Null,
            &mut messages,
        );
        cache = ui.into_cache();
        for message in messages {
            let _ = app.update(message);
        }
    };
    let click = [
        iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
    ];
    let key = |name| {
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key: Key::Named(name),
            modified_key: Key::Named(name),
            physical_key: Physical::Unidentified(NativeCode::Unidentified),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::empty(),
            text: None,
            repeat: false,
        })
    };
    let size = Size::new(1280., 800.);
    let layout = crate::tests::TestLayout::window_sized(&app, id, size);
    // table_preview renders 3 "Data" cells per card: Zebra (0..3), No zebra (3..6).
    input(&mut app, layout.point("Data", 4), &click);
    assert!(!app.settings.store.current.zebra);
    input(&mut app, layout.point("Data", 1), &click);
    assert!(app.settings.store.current.zebra);
    let accent_btn = layout.point("#4A3321", 0);
    input(&mut app, accent_btn, &click);
    assert!(app.settings.picking_accent());
    let picker_layout = crate::tests::TestLayout::window_sized(&app, id, size);
    let custom = picker_layout.rect("Custom", 0);
    input(
        &mut app,
        Point::new(custom.x + 161., custom.y + custom.height + 8. + 84.),
        &click,
    );
    input(
        &mut app,
        Point::new(custom.x + 322. + 10. + 11., custom.y + custom.height + 8. + 84.),
        &click,
    );
    input(&mut app, Point::ORIGIN, &[key(Named::Escape)]);
    assert_eq!(app.settings.id, Some(id));
    assert!(!app.settings.picking_accent());
    assert_eq!(app.settings.store.current.accent, Accent::Sand);
    input(&mut app, accent_btn, &click);
    let picker_layout = crate::tests::TestLayout::window_sized(&app, id, size);
    let colours = picker_layout.rect("Colours", 0);
    // Third swatch in row 0 ("Ocean", #1E7BC0): chips are 24x24 with 6px spacing.
    input(
        &mut app,
        Point::new(
            colours.x + 2. * (24. + 6.) + 12.,
            colours.y + colours.height + 8. + 12.,
        ),
        &click,
    );
    input(&mut app, Point::ORIGIN, &[key(Named::Enter)]);
    assert!(!app.settings.picking_accent());
    assert_eq!(app.settings.store.current.accent.hex(), "#1E7BC0");
    assert_eq!(
        Store::load(&file).unwrap().current,
        app.settings.store.current
    );
    assert!(!app.dirty);
}
#[test]
fn proxy_settings_opens_the_same_history_filter_in_the_main_window() {
    let mut app = App::default();
    send(&mut app, Event::Open(Page::Proxy));
    let window = app.settings.id;
    send(&mut app, Event::HistoryFilter);
    assert_eq!(app.settings.id, window);
    assert_eq!((app.tab, app.page()), (Tab::Proxy, 1));
    assert_eq!(app.popup, Some(crate::Popup::Filter));
}

#[test]
fn title_actions_support_old_preferences_and_preserve_the_chosen_order() {
    use TitleAction::*;
    let dir = tempdir().unwrap();
    let file = dir.path().join("prefs.json");
    std::fs::write(&file, b"{}").unwrap();
    assert_eq!(
        Store::import(&file).unwrap().title_actions,
        [Browser, Palette]
    );
    let mut app = App::default();
    app.settings.file = Some(file.clone());
    send(&mut app, Event::Open(Page::Display));
    for change in [
        Change::AddTitle(Search),
        Change::AddTitle(Search),
        Change::MoveTitle(2, 0),
        Change::RemoveTitle(Browser),
    ] {
        send(&mut app, Event::Change(change));
    }
    assert_eq!(
        Store::load(&file).unwrap().current.title_actions,
        [Search, Palette]
    );
    send(&mut app, Event::Change(Change::ResetTitle));
    assert_eq!(app.settings.store.current.title_actions, [Browser, Palette]);
    std::fs::write(&file, br#"{"title_actions":["Search","Search"]}"#).unwrap();
    assert!(Store::import(&file).is_err());
}

#[test]
fn scope_merge_validates_whole_file_and_deduplicates() {
    let mut app = App::default();
    let rule = r#"{"url":"https://example.invalid/","exclude":false,"subdomains":true}"#;
    let bad = format!(r#"[{rule},{{"url":"file:///invalid","exclude":false,"subdomains":false}}]"#);
    assert!(app.merge_scope(bad.as_bytes()).is_err());
    assert!(app.project.scope.is_empty() && !app.dirty);
    let valid = format!("[{rule}]");
    app.merge_scope(valid.as_bytes()).unwrap();
    assert!(app.dirty);
    app.dirty = false;
    app.merge_scope(valid.as_bytes()).unwrap();
    assert!(!app.dirty);
    assert_eq!(app.project.scope.rules().len(), 1);
}

#[test]
fn editor_search_settings_update_both_panes_and_clear_on_deselection() {
    let mut app = App::default();
    for change in [
        Change::Case(true),
        Change::AutoScroll(true),
        Change::Pretty(false),
    ] {
        send(&mut app, Event::Change(change));
    }
    for (side, pane) in app.panes.iter_mut().enumerate() {
        pane.sync(Some(1), "lower LOWER", 320.);
        let _ = pane.handle(side == 1, Action::Find("LOWER".into()));
        assert_eq!(pane.selection(), Some("LOWER"));
        pane.sync(None, "", 320.);
        assert_eq!(pane.selection(), None);
    }
}

#[test]
fn configuration_library_save_apply_remove_and_name_validation() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("iced-settings.json");
    let mut app = App::default();
    app.settings.file = Some(file.clone());
    send(&mut app, Event::Open(Page::Library));

    // Empty, whitespace-only, and over-long names are rejected without writing presets.
    for bad in ["", "   ", &"a".repeat(81)] {
        send(&mut app, Event::Name(bad.into()));
        send(&mut app, Event::SavePreset);
        assert!(app.settings.store.presets.is_empty());
        assert!(app.settings.notice.contains("1 to 80"));
    }

    // Save first preset (leading/trailing whitespace trimmed).
    send(&mut app, Event::Change(Change::Dark(true)));
    send(&mut app, Event::Change(Change::Accent(Accent::Teal)));
    send(&mut app, Event::Change(Change::Zoom(120)));
    send(&mut app, Event::Name("  Audit Dark  ".into()));
    send(&mut app, Event::SavePreset);
    assert!(app.settings.store.presets.contains_key("Audit Dark"));
    assert!(app.settings.name.is_empty());

    // Duplicate name is rejected and does not overwrite the saved preset.
    send(&mut app, Event::Change(Change::Dark(false)));
    send(&mut app, Event::Name("Audit Dark".into()));
    send(&mut app, Event::SavePreset);
    assert!(app.settings.store.presets["Audit Dark"].dark);

    // Save a second preset and verify Apply switches between them cleanly.
    send(&mut app, Event::Change(Change::Accent(Accent::Amber)));
    send(&mut app, Event::Change(Change::Sync(true)));
    send(&mut app, Event::Name("Compact Light".into()));
    send(&mut app, Event::SavePreset);
    assert_eq!(app.settings.store.presets.len(), 2);

    send(&mut app, Event::LoadPreset("Audit Dark".into()));
    assert!(app.settings.store.current.dark);
    assert_eq!(app.settings.store.current.accent, Accent::Teal);
    assert_eq!(app.zoom, 1.2);
    assert!(!app.comparer.sync);

    send(&mut app, Event::LoadPreset("Compact Light".into()));
    assert!(!app.settings.store.current.dark);
    assert_eq!(app.settings.store.current.accent, Accent::Amber);
    assert!(app.comparer.sync);

    // Loading or removing an unknown preset does not disturb state.
    let before = app.settings.store.current.clone();
    send(&mut app, Event::LoadPreset("Missing".into()));
    assert_eq!(app.settings.store.current, before);
    send(&mut app, Event::DeletePreset("Missing".into()));
    assert_eq!(app.settings.store.presets.len(), 2);

    // Remove one preset and confirm disk persistence preserves the other and current state.
    send(&mut app, Event::DeletePreset("Audit Dark".into()));
    let reloaded = Store::load(&file).unwrap();
    assert_eq!(reloaded.presets.len(), 1);
    assert!(reloaded.presets.contains_key("Compact Light"));
    assert_eq!(reloaded.current, before);
}

#[test]
fn local_export_and_import_round_trip_and_reject_invalid_preferences() {
    let dir = tempdir().unwrap();
    let exported = dir.path().join("exports").join("team-config.json");
    let mut prefs = Preferences::default();
    for change in [
        Change::Dark(true),
        Change::Accent(Accent::Custom([245, 98, 33])),
        Change::MergeTitle(!cfg!(windows)),
        Change::GroupEvidence(false),
        Change::ExpandEvidence(true),
        Change::Zoom(135),
        Change::Zebra(false),
        Change::Memory(false),
        Change::Sync(true),
        Change::EditorSize(18),
        Change::Highlight(0, false),
        Change::Pretty(false),
        Change::Wrap(false),
        Change::Endings(true),
        Change::LineNumbers(false),
        Change::Case(true),
        Change::Regex(true),
        Change::AutoScroll(true),
        Change::Left(true),
        Change::Visible(2, false),
        Change::Expanded(3, true),
        Change::InspectorWrap(4, true),
        Change::Move(1, 5),
        Change::Pause(true),
        Change::Startup(Start::Target),
        Change::ConfirmExit(true),
        Change::AddTitle(TitleAction::Search),
    ] {
        change.apply(&mut prefs);
    }

    // Out-of-bounds Change indices are ignored safely without panicking.
    Change::Highlight(99, true).apply(&mut prefs);
    Change::Visible(99, false).apply(&mut prefs);
    Change::Expanded(99, true).apply(&mut prefs);
    Change::InspectorWrap(99, true).apply(&mut prefs);
    Change::Move(0, 99).apply(&mut prefs);

    Store::export(&prefs, &exported).unwrap();
    let imported = Store::import(&exported).unwrap();
    assert_eq!(imported, prefs);

    // Exporting invalid preferences fails before writing to disk.
    let bad_path = dir.path().join("bad-export.json");
    let mut broken = prefs;
    broken.zoom = 500;
    assert!(Store::export(&broken, &bad_path).is_err());
    assert!(!bad_path.exists());
}

#[test]
fn retired_settings_are_removed_from_profiles_presets_and_imports() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.json");
    let old = serde_json::json!({
        "dark": true,
        "reload_extensions": true,
        "hotkeys": {"Go to Extensions > Installed": "Ctrl+F7", "Go to Logger": ""}
    });
    let store = serde_json::json!({"current": old, "presets": {"Work": old}});
    std::fs::write(&path, store.to_string()).unwrap();
    let loaded = Store::load(&path).unwrap();
    assert!(loaded.current.dark);
    assert_eq!(loaded.current, loaded.presets["Work"]);
    let current = serde_json::to_value(&loaded.current).unwrap();
    assert!(current.get("reload_extensions").is_none());
    assert_eq!(current["hotkeys"], serde_json::json!({"Go to Logger": ""}));
    std::fs::write(&path, old.to_string()).unwrap();
    assert_eq!(Store::import(&path).unwrap(), loaded.current);
    std::fs::write(&path, r#"{"hotkeys":{"Unknown action":"Ctrl+F7"}}"#).unwrap();
    assert!(Store::import(&path).is_err());
}

#[test]
fn corrupted_configs_fail_and_older_store_and_preference_versions_load_defaults() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.json");

    // Corrupted JSON, binary junk, wrong types, project files, and invalid backup/preset names.
    for raw in [
        b"{not json" as &[u8],
        b"\xff\xfe\xfd",
        b"[]",
        br#"{"dark":"yes"}"#,
        br#"{"entries":[],"drafts":[]}"#,
        br#"{"unknown_future_field":true}"#,
    ] {
        std::fs::write(&path, raw).unwrap();
        assert!(Store::import(&path).is_err());
        assert!(Store::load(&path).is_err());
    }

    for bad_store in [
        r#"{"backup":{"minutes":0},"current":{},"presets":{}}"#,
        r#"{"backup":{"minutes":100000},"current":{},"presets":{}}"#,
        r#"{"current":{},"presets":{"":{}}}"#,
        r#"{"current":{},"presets":{"   ":{}}}"#,
        r#"{"current":{},"presets":{" padded ":{}}}"#,
        &format!(
            r#"{{"current":{{}},"presets":{{"{}":{{}}}}}}"#,
            "x".repeat(81)
        ),
    ] {
        std::fs::write(&path, bad_store).unwrap();
        assert!(Store::load(&path).is_err());
    }

    // Older preference file with only a small subset of fields fills defaults for newer fields.
    std::fs::write(&path, br#"{"dark":true,"zoom":115}"#).unwrap();
    let legacy_prefs = Store::import(&path).unwrap();
    assert!(legacy_prefs.dark);
    assert_eq!(legacy_prefs.zoom, 115);
    assert_eq!(legacy_prefs.editor_size, Preferences::default().editor_size);
    assert_eq!(
        legacy_prefs.title_actions,
        Preferences::default().title_actions
    );
    assert_eq!(legacy_prefs.order, [0, 1, 2, 3, 4, 5, 6]);

    // Older store file missing presets, proxy, or backup loads cleanly with defaults.
    std::fs::write(&path, br#"{"current":{"dark":true,"sync":true}}"#).unwrap();
    let legacy_store = Store::load(&path).unwrap();
    assert!(legacy_store.current.dark);
    assert!(legacy_store.current.sync);
    assert!(legacy_store.presets.is_empty());
    assert!(legacy_store.backup.minutes >= 1);

    // Empty JSON object as a legacy store also initializes full defaults.
    std::fs::write(&path, b"{}").unwrap();
    let minimal_store = Store::load(&path).unwrap();
    assert_eq!(minimal_store.current, Preferences::default());
    assert!(minimal_store.presets.is_empty());
}

#[test]
fn configuration_changes_never_corrupt_or_dirty_open_project() {
    use kibo::{Entry, comparer::Item};

    let dir = tempdir().unwrap();
    let prefs_file = dir.path().join("user-prefs.json");
    let export_file = dir.path().join("exported.json");

    let mut app = App::default();
    app.settings.file = Some(prefs_file.clone());
    app.project.entries.push(Entry {
        transaction_id: None,
        tool: None,
        server_ip: None,
        response_bytes: None,
        listener_port: Some(8080),
        edited: None,
        time: "12:00:00".into(),
        duration_ms: Some(12.5),
        method: "GET".into(),
        url: url::Url::parse("https://target.invalid/secret-endpoint?token=abc123").unwrap(),
        status: 200,
        request: "GET /secret-endpoint HTTP/1.1\r\nHost: target.invalid\r\n\r\n".into(),
        response: "HTTP/1.1 200 OK\r\n\r\nsecret-body".into(),
        original_request: None,
        original_response: None,
        original_http_encoding: None,
        http_encoding: Default::default(),
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    });
    app.project
        .drafts
        .push("POST /draft HTTP/1.1\r\n\r\nbody".into());
    app.merge_scope(br#"[{"url":"https://target.invalid/","exclude":false,"subdomains":true}]"#)
        .unwrap();
    app.project.comparer_items.push(Item {
        id: 1,
        data: b"compare-blob".to_vec().into(),
    });
    app.dirty = false;

    let project_before = serde_json::to_string(&app.project).unwrap();

    // Exercise user preferences, presets, defaults, export, and import.
    send(&mut app, Event::Open(Page::Library));
    send(&mut app, Event::Change(Change::Dark(true)));
    send(&mut app, Event::Change(Change::Accent(Accent::Purple)));
    send(&mut app, Event::Change(Change::Zoom(125)));
    send(&mut app, Event::Change(Change::Sync(true)));
    send(&mut app, Event::Name("Pentest".into()));
    send(&mut app, Event::SavePreset);
    send(&mut app, Event::Defaults);
    send(&mut app, Event::LoadPreset("Pentest".into()));
    Store::export(&app.settings.store.current, &export_file).unwrap();
    let imported = Store::import(&export_file).unwrap();
    assert_eq!(imported, app.settings.store.current);
    send(&mut app, Event::DeletePreset("Pentest".into()));

    // Project state and dirty flag must remain completely untouched.
    assert!(!app.dirty);
    let project_after = serde_json::to_string(&app.project).unwrap();
    assert_eq!(project_after, project_before);

    // Neither store nor exported preference file may leak project data.
    for path in [&prefs_file, &export_file] {
        let content = std::fs::read_to_string(path).unwrap();
        assert!(!content.contains("secret-endpoint"));
        assert!(!content.contains("secret-body"));
        assert!(!content.contains("compare-blob"));
        assert!(!content.contains("target.invalid"));
    }
}

#[test]
fn negative_timeout_shows_invalid_error_and_keeps_30s_active() {
    use kibo::proxy::local_listener::Timeouts;

    // Arrange: initial active timeout is 30 seconds across all timeout slots.
    let mut app = App::default();
    let initial = Timeouts {
        connect: 30,
        normal: 30,
        open_ended: 30,
    };
    app.project.proxy_http.timeouts = initial;
    app.dirty = false;
    send(&mut app, Event::Open(Page::Connections));

    // Act: enter a negative timeout and try to apply/save.
    send(
        &mut app,
        Event::TimeoutDraft(["-5".into(), "30".into(), "30".into()]),
    );
    drop(app.settings_view());
    send(&mut app, Event::ApplyTimeouts);
    drop(app.settings_view());

    // Assert: error notice is shown, draft remains visible for correction, and 30s stays active.
    assert!(app.settings.notice.contains("non-negative"));
    assert_eq!(app.project.proxy_http.timeouts, initial);
    assert!(!app.dirty);

    // Fix input and apply: active timeout updates cleanly and notice clears.
    send(
        &mut app,
        Event::TimeoutDraft(["45".into(), "30".into(), "0".into()]),
    );
    send(&mut app, Event::ApplyTimeouts);
    assert!(app.settings.notice.is_empty());
    assert_eq!(
        app.project.proxy_http.timeouts,
        Timeouts {
            connect: 45,
            normal: 30,
            open_ended: 0,
        }
    );
    assert!(app.dirty);
}

#[test]
fn invalid_upstream_proxy_keeps_existing_rules_and_secret_stays_out_of_diagnostics() {
    use super::UpstreamProxyAction;
    use kibo::core::upstream_proxy::{ProxyType, UpstreamProxy};

    let mut app = App::default();
    app.project.upstream_proxies.push(UpstreamProxy {
        enabled: true,
        kind: ProxyType::Http,
        host: "proxy.corp.local".into(),
        port: 8080,
        user: "corp-user".into(),
        pass: "corp-super-secret".into(),
        host_pattern: "*.corp.local".into(),
    });
    app.dirty = false;
    send(&mut app, Event::Open(Page::Connections));

    // Attempt to save an invalid negative port rule -> rejected atomically.
    send(
        &mut app,
        Event::UpstreamProxy(UpstreamProxyAction::Kind(ProxyType::Socks)),
    );
    send(
        &mut app,
        Event::UpstreamProxy(UpstreamProxyAction::Host("127.0.0.1".into())),
    );
    send(
        &mut app,
        Event::UpstreamProxy(UpstreamProxyAction::Port("-1".into())),
    );
    send(&mut app, Event::UpstreamProxy(UpstreamProxyAction::Add));

    assert!(app.settings.notice.contains("port"));
    assert_eq!(app.project.upstream_proxies.len(), 1);
    assert_eq!(app.project.upstream_proxies[0].port, 8080);
    assert!(!app.dirty);

    // Neither Debug nor diagnostic summary discloses the upstream proxy password or user.
    let rule = &app.project.upstream_proxies[0];
    assert!(!format!("{rule:?}").contains("corp-super-secret"));
    assert!(!rule.diagnostic_summary().contains("corp-super-secret"));
    assert!(!rule.diagnostic_summary().contains("corp-user"));
}

#[test]
fn moving_disabled_upstream_rule_above_active_and_reopening_keeps_effective_route_a() {
    use super::UpstreamProxyAction;
    use kibo::core::{
        http_service::HttpService,
        upstream_proxy::{ProxyType, UpstreamProxy, select_first},
    };

    let mut app = App::default();
    app.project.upstream_proxies = vec![
        UpstreamProxy {
            enabled: true,
            kind: ProxyType::Http,
            host: "127.0.0.1".into(),
            port: 8081,
            user: "alice-hidden".into(),
            pass: "secret-a".into(),
            host_pattern: "*".into(),
        },
        UpstreamProxy {
            enabled: false,
            kind: ProxyType::Socks,
            host: "127.0.0.1".into(),
            port: 1080,
            user: "bob-hidden".into(),
            pass: "secret-b".into(),
            host_pattern: "*".into(),
        },
    ];
    send(&mut app, Event::Open(Page::Connections));
    drop(app.settings_view());

    // Move disabled profile B above active profile A, then save & restore project
    send(
        &mut app,
        Event::UpstreamProxy(UpstreamProxyAction::Move(1, true)),
    );
    let dir = tempdir().unwrap();
    let path = dir.path().join("upstream-order.osrust");
    app.project.create(&path).unwrap();
    let reopened = kibo::Project::load(&path).unwrap();

    assert_eq!(reopened.upstream_proxies.len(), 2);
    assert_eq!(reopened.upstream_proxies[0].port, 1080);
    assert!(!reopened.upstream_proxies[0].enabled);
    assert_eq!(reopened.upstream_proxies[1].port, 8081);
    assert!(reopened.upstream_proxies[1].enabled);

    let effective = select_first(
        &reopened.upstream_proxies,
        &HttpService::new("target.invalid", 443, true),
    )
    .unwrap();
    assert_eq!(effective.port, 8081);
    assert_eq!(effective.kind, ProxyType::Http);
    assert!(!effective.diagnostic_summary().contains("alice-hidden"));
    assert!(!effective.diagnostic_summary().contains("secret-a"));
    assert!(effective.diagnostic_summary().contains("[auth]"));
}

#[test]
fn scanner_policy_catalogue_distinguishes_offline_from_empty_and_clears_selection_via_worker_pool()
{
    use kibo::scanner::scanner_tool::{PolicyStatus, PolicyTab};

    let mut app = App::default();
    send(&mut app, Event::Open(Page::Scanner));
    let win_id = app.settings.id.unwrap();

    // Load passive rules via the shared worker pool (`crate::workers::run`), then select entry #0.
    let passive_json = br#"{"scanners":[
        {"id":"10020","name":"Anti-clickjacking Header","enabled":"true","quality":"release","alertThreshold":"MEDIUM"},
        {"id":"10021","name":"X-Content-Type-Options","enabled":"false","quality":"release","alertThreshold":"OFF"}
    ]}"#
    .to_vec();
    let _ = crate::tests::finish(
        &mut app,
        M::Settings(Event::Scanner(ScannerPolicyEvent::LoadFixtureBytes {
            tab: PolicyTab::Passive,
            bytes: passive_json,
        })),
    );
    assert_eq!(app.settings.scanner.passive.status(), &PolicyStatus::Loaded);
    send(
        &mut app,
        Event::Scanner(ScannerPolicyEvent::Select(Some(0))),
    );
    assert!(app.settings.scanner.passive.selected_rule().is_some());

    let ui_loaded = crate::tests::TestLayout::window(&app, win_id);
    assert!(ui_loaded.has_text("Anti-clickjacking Header"));
    assert!(ui_loaded.has_text("separate from per-task Scan configuration"));

    // Filter + bulk threshold update works cleanly in memory without touching network.
    send(
        &mut app,
        Event::Scanner(ScannerPolicyEvent::Filter("10020".into())),
    );
    send(
        &mut app,
        Event::Scanner(ScannerPolicyEvent::BulkThreshold("HIGH".into())),
    );
    assert_eq!(app.settings.scanner.passive.rules()[0].threshold, "HIGH");
    assert_eq!(app.settings.scanner.passive.rules()[1].threshold, "OFF");
    assert!(!app.dirty);

    // Example step 1: switch to offline/unavailable service fixture; selection must clear.
    send(
        &mut app,
        Event::Scanner(ScannerPolicyEvent::SimulateOffline {
            tab: PolicyTab::Passive,
            reason: "Engine offline".into(),
        }),
    );
    assert_eq!(
        app.settings.scanner.passive.status(),
        &PolicyStatus::Unavailable("Engine offline".into())
    );
    assert_eq!(app.settings.scanner.passive.selected_rule(), None);
    let ui_offline = crate::tests::TestLayout::window(&app, win_id);
    assert!(ui_offline.has_text("Scan engine unavailable: Engine offline"));
    assert!(ui_offline.has_text("No policy entry selected"));

    // Example step 2: load a valid empty catalogue fixture; distinct state from offline, selection stays cleared.
    let _ = crate::tests::finish(
        &mut app,
        M::Settings(Event::Scanner(ScannerPolicyEvent::LoadFixtureBytes {
            tab: PolicyTab::Passive,
            bytes: br#"{"scanners":[]}"#.to_vec(),
        })),
    );
    assert_eq!(app.settings.scanner.passive.status(), &PolicyStatus::Empty);
    assert_eq!(app.settings.scanner.passive.selected_rule(), None);
    let ui_empty = crate::tests::TestLayout::window(&app, win_id);
    assert!(ui_empty.has_text("0 of 0 rules enabled (empty catalogue)"));
    assert!(!ui_empty.has_text("Engine offline"));

    // Boundary: stale worker completion (outdated token) must be ignored after a newer state change.
    send(
        &mut app,
        Event::Scanner(ScannerPolicyEvent::Loaded {
            token: 0,
            tab: PolicyTab::Passive,
            result: Ok(kibo::engine::rust_scanner::RuleArchive::parse(
                br#"{"scanners":[{"id":"99999","name":"Stale","enabled":"true"}]}"#,
            )
            .unwrap()),
        }),
    );
    assert_eq!(app.settings.scanner.passive.status(), &PolicyStatus::Empty);

    // Active policy tab loads independently from file fixture via worker pool.
    let dir = tempdir().unwrap();
    let active_path = dir.path().join("active.json");
    std::fs::write(
        &active_path,
        br#"{"scanners":[{"id":"40012","name":"XSS","enabled":"true","attackStrength":"MEDIUM","alertThreshold":"DEFAULT"}]}"#,
    )
    .unwrap();
    send(
        &mut app,
        Event::Scanner(ScannerPolicyEvent::Tab(PolicyTab::Active)),
    );
    let _ = crate::tests::finish(
        &mut app,
        M::Settings(Event::Scanner(ScannerPolicyEvent::LoadFile(active_path))),
    );
    assert_eq!(app.settings.scanner.active.status(), &PolicyStatus::Loaded);
    send(
        &mut app,
        Event::Scanner(ScannerPolicyEvent::Select(Some(0))),
    );
    assert_eq!(
        app.settings
            .scanner
            .active
            .selected_rule()
            .map(|r| r.name.as_str()),
        Some("XSS")
    );
}

#[test]
fn real_engine_lifecycle_probes_rust_scanner_and_preserves_failure_on_double_close() {
    use kibo::engine::rust_scanner::EngineLifecycleState;

    let mut app = App::default();
    send(&mut app, Event::Open(Page::Scanner));
    let win_id = app.settings.id.expect("settings window");

    // 1. Real built-in rust_scanner engine probe via crate::workers::run (not a mock adapter).
    let _ = crate::tests::finish(
        &mut app,
        M::Settings(Event::Scanner(ScannerPolicyEvent::ProbeLocalEngine)),
    );
    let diag = app.settings.engine_session.diagnostics();
    assert!(diag.available);
    assert!(
        matches!(diag.state, EngineLifecycleState::Available(ref d) if d.contains("rust_scanner")),
        "unexpected state: {:?}",
        diag.state
    );

    // 2. Real rust_scanner external endpoint failure path when pointed at an unreachable loopback endpoint:
    // the live scan starts on dedicated thread, attempts real ZapDaemon::attach/version check, fails cleanly,
    // and closing Settings twice releases the session lease once while keeping failure diagnostics readable.
    let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    app.auto_scan.seed_url = "http://127.0.0.1/".into();
    app.auto_scan.external_zap_url = format!("http://127.0.0.1:{dead_port}");
    app.start_auto_scan_with_config(None);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while app.auto_scan.is_running() && std::time::Instant::now() < deadline {
        let _ = app.pump_auto_scan();
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(!app.auto_scan.is_running(), "rust_scanner check timed out");
    assert!(app.settings.engine_session.failure_reason().is_some());

    // Close status twice: resource released once and failure diagnostics remain readable in UI.
    let _ = app.update(M::Close(win_id));
    assert_eq!(app.settings.engine_session.diagnostics().release_count, 1);
    send(
        &mut app,
        Event::Scanner(ScannerPolicyEvent::CloseEngineStatus),
    );
    assert_eq!(app.settings.engine_session.diagnostics().release_count, 1);

    send(&mut app, Event::Open(Page::Scanner));
    let new_win_id = app.settings.id.expect("reopened settings window");
    let ui = crate::tests::TestLayout::window(&app, new_win_id);
    assert!(ui.has_text("Engine lifecycle: Failed"));
    assert!(ui.has_text("Released 1 time(s)"));
}
