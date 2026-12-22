use super::*;
use kibo::proxy::match_replace_rule::WS_BOTH;
use tempfile::tempdir;

#[tokio::test]
async fn settings_import_previews_before_apply_and_preserves_state_on_cancel_or_error() {
    use iced::futures::StreamExt;

    let dir = tempdir().unwrap();
    let path = dir.path().join("proxy.properties");
    std::fs::write(&path, "proxy.opt.dontLog=true\n").unwrap();
    let mut app = App::default();
    app.project.proxy_logging = ProxyLogging::InScope;

    for (selection, preview) in [
        (Some(path.clone()), true),
        (None, false),
        (Some(dir.path().join("missing.json")), false),
    ] {
        let owner = app.main_window;
        let task = app.load_project_settings(owner, std::future::ready(selection));
        assert!(!app.settings.project_settings_open(owner));
        let _ = app.update(M::File(crate::files::FileAction::New));
        assert!(app.popup.is_none());
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(iced_runtime::Action::Output(message @ M::ProjectSettingsLoaded(_))) =
            stream.next().await
        else {
            panic!("expected settings import completion");
        };
        let _ = app.update(message);
        assert_eq!(app.project.proxy_logging, ProxyLogging::InScope);
        assert_eq!(app.settings.project_settings_open(owner), preview);
        if let Some(dialog) = &app.settings.project_dialog {
            assert_eq!(dialog.data.proxy_logging, Some(ProxyLogging::Off));
            let _ = app.update(send(Action::Cancel));
        }
    }
    assert!(app.status.starts_with("Could not load project settings."));
    assert!(!app.dirty);
}

#[tokio::test]
async fn settings_export_writes_the_values_captured_before_the_picker() {
    use iced::futures::StreamExt;
    let dir = tempdir().unwrap();
    let mut app = App::default();
    for (properties, name) in [(false, "settings.json"), (true, "proxy.properties")] {
        let path = dir.path().join(name);
        app.project.proxy_logging = ProxyLogging::Off;
        let task = app.export_project_settings(properties, std::future::ready(Some(path.clone())));
        assert!(!path.exists());
        app.project.proxy_logging = ProxyLogging::InScope;
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(iced_runtime::Action::Output(message @ M::ProjectSettingsSaved(_))) =
            stream.next().await
        else {
            panic!("expected settings export completion");
        };
        let _ = app.update(message);
        let saved = Dialog::read(app.main_window, &path, &app.project).unwrap();
        assert_eq!(saved.data.proxy_logging, Some(ProxyLogging::Off));
        assert_eq!(app.project.proxy_logging, ProxyLogging::InScope);
    }
}

#[test]
fn rust_rule_import_respects_scope_and_leaves_an_empty_list_unselected() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("proxy-rules.properties");
    let mut app = App {
        project: sample(),
        ..Default::default()
    };
    let original = app.project.match_rules.clone();
    let bytes = r#"opensuite.rules.version=1
opensuite.rules.http.count=1
opensuite.rules.http.inScope=true
opensuite.rules.http.0.enabled=false
opensuite.rules.http.0.literal=true
opensuite.rules.http.0.type=request body
opensuite.rules.http.0.name=Text \uD83D\uDE80
opensuite.rules.http.0.match=hello
opensuite.rules.http.0.replace=hi
opensuite.rules.http.0.comment=one\ntwo
opensuite.rules.websocket.count=0
opensuite.rules.websocket.inScope=false
"#;
    std::fs::write(&file, bytes).unwrap();
    let dialog = Dialog::read(app.main_window, &file, &app.project).unwrap();
    assert_eq!(
        dialog.available,
        [false, true, true, false, false, false, false, false, false]
    );
    assert_eq!(
        dialog.selected,
        [false, true, false, false, false, false, false, false, false]
    );
    app.settings.project_dialog = Some(dialog);
    drop(app.window_view(app.main_window));
    assert_eq!(app.project.match_rules, original);
    let _ = app.update(send(Action::Apply));
    let cfg = &app.project.match_rules;
    assert!(cfg.http_in_scope && cfg.websocket_in_scope);
    assert_eq!(cfg.websocket, original.websocket);
    assert_eq!(cfg.http[0].name, "Text 🚀");
    assert!(cfg.http[0].literal && !cfg.http[0].enabled);
    assert_eq!(cfg.http[0].comment, "one\ntwo");
    assert_eq!(app.project.entries.len(), 1);
    for bad in [
        bytes.replace("http.count=1", "http.count=2"),
        bytes.replace("http.0.literal=true", "http.0.literal=unknown"),
        bytes.replace("http.0.type=request body", "http.0.type=to server"),
        bytes
            .replace("http.0.match=hello", "http.0.match=[")
            .replace("literal=true", "literal=false"),
    ] {
        std::fs::write(&file, bad).unwrap();
        assert!(Dialog::read(app.main_window, &file, &app.project).is_err());
    }
}

fn sample() -> Project {
    let mut project=Project::from_har(br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://capture.invalid/private"},"response":{"status":200}}]}}"#).unwrap();
    project
        .scope
        .add("https://example.invalid/docs", false, true)
        .unwrap();
    project.scope_advanced = true;
    project.match_rules.http.clear();
    project.match_rules.websocket.push(MatchReplaceRule {
        rule_type: WS_BOTH.into(),
        match_expr: "example".into(),
        literal: true,
        ..Default::default()
    });
    project.match_rules.websocket_in_scope = true;
    project.history_columns.push(HistoryColumn {
        name: "Record".into(),
        source: Some("return 42;".into()),
    });
    project.drafts.push("private draft".into());
    project.decoder_input = "private input".into();
    project
}

#[test]
fn project_settings_round_trip_only_transfers_selected_configuration() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("config.json");
    let original = sample();
    Snapshot::from_project(&original).save(&file).unwrap();
    let json = std::fs::read_to_string(&file).unwrap();
    for token in [
        "private",
        "capture.invalid",
        "entries",
        "drafts",
        "decoder_input",
        "listeners",
        "backup",
        "presets",
        "hotkeys",
    ] {
        assert!(!json.contains(token), "{token}");
    }
    let mut app = App::default();
    app.create_draft("kept".into(), None);
    app.dirty = false;
    app.settings.store.current.dark = true;
    let loaded = Snapshot::read(&file).unwrap();
    assert!(loaded.apply(
        &mut app,
        [true, false, false, true, false, false, false, false, false]
    ));
    assert_eq!(app.project.scope.rules().len(), 1);
    assert!(app.project.scope_advanced);
    assert_eq!(app.project.match_rules, MatchRules::default());
    assert_eq!(app.project.history_columns, original.history_columns);
    assert!(app.dirty);
    assert!(Snapshot::read(&file).unwrap().apply(
        &mut app,
        [false, true, true, false, false, false, false, false, false]
    ));
    assert_eq!(app.project.match_rules, original.match_rules);
    assert!(app.settings.store.current.dark);
    assert_eq!(app.project.drafts, ["kept"]);
    assert!(app.project.entries.is_empty());
    assert!(app.project.decoder_input.is_empty());
    app.dirty = false;
    assert!(!Snapshot::read(&file).unwrap().apply(&mut app, [true; 9]));
    assert!(!app.dirty);
}

#[test]
fn imported_settings_wait_for_confirmation_in_the_settings_window() {
    let mut app = App::default();
    let _ = app.update(crate::settings::Page::Scope.open());
    let owner = app.settings.id.unwrap();
    let dir = tempdir().unwrap();
    let path = dir.path().join("selected.json");
    let original = sample();
    Snapshot::from_project(&original).save(&path).unwrap();
    app.settings.project_dialog = Some(Dialog::read(owner, &path, &app.project).unwrap());
    assert!(!app.settings.project_settings_open(app.main_window));
    assert!(app.settings.project_settings_open(owner));
    drop(app.window_view(owner));
    assert!(app.project.scope.is_empty());
    assert!(!app.dirty);
    let _ = app.update(send(Action::Select(3, false)));
    let _ = app.update(send(Action::Apply));
    assert_eq!(app.project.scope.rules().len(), 1);
    assert_eq!(app.project.match_rules, original.match_rules);
    assert!(app.project.history_columns.is_empty());
    assert!(!app.settings.project_settings_open(owner));
    assert!(app.dirty);
}

#[test]
fn rust_settings_apply_to_a_live_listener_only_after_confirmation() {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    let mut app = App::default();
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    app.settings.store.proxy.listeners[0].port = port;
    let _ = app.update(M::Settings(Event::Proxy(
        crate::settings::proxy::Action::Running(0, true),
    )));
    let get = || {
        let mut conn = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        conn.set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        conn.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut text = String::new();
        conn.read_to_string(&mut text).unwrap();
        text
    };
    let dir = tempdir().unwrap();
    let file = dir.path().join("rust.properties");
    std::fs::write(&file, "proxy.opt.disableWebInterface=true\nproxy.opt.dontLog=true\nproxy.intercept.startup=always\ntimeout.normal.unknown=19\ntimeout.read=22\n").unwrap();
    let dialog = Dialog::read(app.main_window, &file, &app.project).unwrap();
    assert_eq!(
        dialog.available,
        [false, false, false, false, true, true, false, false, false]
    );
    app.settings.project_dialog = Some(dialog);
    drop(app.window_view(app.main_window));
    assert!(get().starts_with("HTTP/1.1 200"));
    let _ = app.update(send(Action::Apply));
    assert_eq!(app.project.proxy_http.timeouts.normal, 22);
    assert_eq!(app.project.proxy_logging, ProxyLogging::Off);
    assert!(get().starts_with("HTTP/1.1 404"));
    let _ = app.update(M::ListenerTick);
    assert_eq!(app.project.entries.len(), 1);
    let _ = app.update(send(Action::Restore));
    let _ = app.update(send(Action::Select(5, false)));
    let _ = app.update(send(Action::Apply));
    assert!(get().starts_with("HTTP/1.1 200"));
    assert_eq!(app.project.proxy_logging, ProxyLogging::Off);
    assert_eq!(app.project.proxy_http, HttpOptions::default());
}

#[test]
fn old_project_settings_leave_proxy_options_intact() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("legacy.json");
    let mut app = App::default();
    app.project.proxy_http.close_requests = true;
    app.project.proxy_logging = ProxyLogging::Off;
    let mut json = serde_json::to_value(Snapshot::from_project(&sample())).unwrap();
    json["version"] = 1.into();
    json.as_object_mut().unwrap().remove("proxy_http");
    json.as_object_mut().unwrap().remove("proxy_logging");
    std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
    let dialog = Dialog::read(app.main_window, &path, &app.project).unwrap();
    assert_eq!(
        dialog.selected,
        [true, true, true, true, false, false, false, false, false]
    );
    app.settings.project_dialog = Some(dialog);
    let _ = app.update(send(Action::Apply));
    assert!(app.project.proxy_http.close_requests);
    assert_eq!(app.project.proxy_logging, ProxyLogging::Off);
    assert_eq!(app.project.history_columns.len(), 1);
}

#[test]
fn broken_files_never_replace_any_section() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("invalid.json");
    let original = serde_json::to_value(Snapshot::from_project(&sample())).unwrap();
    for (pointer, bad) in [
        ("/version", serde_json::json!(9)),
        ("/proxy_http", serde_json::json!({})),
        ("/proxy_logging", serde_json::json!("unknown")),
        ("/scope/0/url", serde_json::json!("file:///bad")),
        ("/history_columns/0/name", serde_json::json!("Host")),
        (
            "/history_columns/0/source",
            serde_json::json!("not an expression"),
        ),
        ("/match_rules", serde_json::json!({})),
        (
            "/match_rules/websocket/0/ruleType",
            serde_json::json!("invalid"),
        ),
    ] {
        let mut data = original.clone();
        *data.pointer_mut(pointer).unwrap() = bad;
        std::fs::write(&file, serde_json::to_vec(&data).unwrap()).unwrap();
        assert!(Snapshot::read(&file).is_err(), "{pointer}");
    }
    let mut data = original;
    data["match_rules"]["websocket"][0]["literal"] = false.into();
    data["match_rules"]["websocket"][0]["matchExpr"] = "[".into();
    std::fs::write(&file, serde_json::to_vec(&data).unwrap()).unwrap();
    assert!(Snapshot::read(&file).is_err());
    for bytes in ["{", " []", r#"{"entries":[]}"#] {
        std::fs::write(&file, bytes).unwrap();
        assert!(Snapshot::read(&file).is_err());
    }
}

#[test]
fn restore_is_cancelable_selective_and_scoped_to_the_current_project() {
    let mut app = App {
        project: sample(),
        ..App::default()
    };
    app.restore_history_columns();
    let before = serde_json::to_value(&app.project).unwrap();
    let _ = app.update(send(Action::Restore));
    assert!(app.settings.project_settings_open(app.main_window));
    let _ = app.update(send(Action::Cancel));
    assert_eq!(serde_json::to_value(&app.project).unwrap(), before);
    assert!(!app.dirty);
    let _ = app.update(send(Action::Restore));
    let _ = app.update(send(Action::Select(0, false)));
    let _ = app.update(send(Action::Select(3, false)));
    let _ = app.update(send(Action::Apply));
    assert_eq!(app.project.match_rules, MatchRules::default());
    assert_eq!(app.project.history_columns.len(), 1);
    assert_eq!(app.project.scope.rules().len(), 1);
    assert_eq!(app.project.entries.len(), 1);
    assert_eq!(app.project.drafts, ["private draft"]);
    assert!(app.dirty);
    let _ = app.update(send(Action::Restore));
    app.replace(sample(), "other".into());
    assert!(!app.settings.project_settings_open(app.main_window));
    let _ = app.update(send(Action::Apply));
    assert_eq!(serde_json::to_value(&app.project).unwrap(), before);
    assert!(!app.dirty);
}
