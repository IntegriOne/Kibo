use super::*;
use Kind::{Http, WebSocket};

fn sample() -> Project {
    Project::from_har(br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://example.invalid/hello"},"response":{"status":200}}]}}"#).unwrap()
}

#[test]
fn shared_rules_edit_cancel_validate_and_round_trip_in_project() {
    let mut app = App::default();
    let run = |app: &mut App, a| {
        let _ = app.update(M::Settings(Event::Replace(a)));
    };
    run(&mut app, A::Open(WebSocket, None, false));
    run(&mut app, A::Save);
    assert!(app.project.match_rules.websocket.is_empty());
    run(&mut app, A::Match("[".into()));
    run(&mut app, A::Save);
    assert!(matches!(&app.settings.matching.dialog,Some(Dialog::Editor(e)) if !e.error.is_empty()));
    run(&mut app, A::Regex(false));
    run(&mut app, A::Replace("(".into()));
    run(&mut app, A::Save);
    assert!(app.dirty);
    run(&mut app, A::Open(WebSocket, Some(0), true));
    run(&mut app, A::Match("changed".into()));
    run(&mut app, A::Close);
    run(&mut app, A::Scope(WebSocket, true));
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("match.osrust");
    app.project.save(&file).unwrap();
    let restored = Project::load(&file).unwrap();
    assert_eq!(restored.match_rules.websocket[0].match_expr, "[");
    assert!(restored.match_rules.websocket_in_scope);
    assert!(!restored.match_rules.http_in_scope);
    run(&mut app, A::Defaults(WebSocket, false));
    run(&mut app, A::Restore);
    assert!(app.project.match_rules.websocket.is_empty());
    assert_eq!(app.project.match_rules.http, Rule::defaults());
    run(&mut app, A::Open(Http, Some(0), true));
    app.replace(restored, "Restored".into());
    assert!(app.settings.matching.dialog.is_none());
}

#[test]
fn http_changes_preserve_boundaries_and_history() {
    let mut p = sample();
    p.entries[0].request = "POST /hello HTTP/1.1\r\nX-Text: old\r\nX-Other: old\r\n\r\nold".into();
    p.match_rules.http = vec![
        Rule::new(true, types::REQ_FIRST_LINE, "hello", "new", ""),
        Rule::new(true, types::REQ_HEADER, "^x-text:.*$", "", ""),
        Rule::new(true, types::REQ_HEADER, "", "X-Note: ok", ""),
        Rule::new(true, types::REQ_BODY, "OLD", "$1", ""),
        Rule::new(true, types::RESP_BODY, "old", "response", ""),
    ];
    let result = preview::test(&p, Http).unwrap();
    assert_eq!(p.entries[0].request, result.before);
    assert_eq!(
        result.after,
        "POST /new HTTP/1.1\r\nX-Other: old\r\nX-Note: ok\r\n\r\n$1"
    );
    p.match_rules.http_in_scope = true;
    p.scope
        .add("https://example.invalid/other", false, false)
        .unwrap();
    assert!(preview::test(&p, Http).is_err());
    p.match_rules.http_in_scope = false;
    p.entries[0].response = "HTTP/1.1 200 OK\n\nold".into();
    p.match_rules.http.drain(..4);
    assert_eq!(
        preview::test(&p, Http).unwrap().after,
        "HTTP/1.1 200 OK\n\nresponse"
    );
}

#[test]
fn websocket_changes_respect_direction_order_and_text_opcode() {
    let mut p = sample();
    p.entries[0].frames = [("send", 2), ("receive", 1), ("send", 1)]
        .into_iter()
        .map(|(d, opcode)| kibo::WebSocketFrame {
            direction: d.into(),
            opcode,
            time: None,
            data: "Hello".into(),
            ..Default::default()
        })
        .collect();
    p.match_rules.websocket = vec![
        Rule::new(true, types::WS_TO_SERVER, "hello", "one", ""),
        Rule::new(true, types::WS_BOTH, "one", "two", ""),
    ];
    let mut s = State::default();
    let hit = preview::test(&p, WebSocket).unwrap();
    assert!(hit.description.contains("Message 3"));
    assert_eq!(hit.after, "two");
    s.update(&mut p, A::Move(WebSocket, false));
    assert_eq!(preview::test(&p, WebSocket).unwrap().after, "one");
    s.update(&mut p, A::Enabled(WebSocket, 1, false));
    assert!(preview::test(&p, WebSocket).is_err());
    s.update(&mut p, A::Remove(WebSocket));
    assert_eq!(p.match_rules.websocket.len(), 1);
    assert!(p.entries[0].frames.iter().all(|f| f.data == "Hello"));
}
#[test]
fn size_limits_and_literal_unicode_previews() {
    let mut p = sample();
    p.entries[0].request = "GET / HTTP/1.1\n\nhé.[x]".into();
    let mut r = Rule::new(true, types::REQ_BODY, "HÉ.[x]", "$text", "");
    r.literal = true;
    p.match_rules.http = vec![r];
    assert_eq!(
        preview::test(&p, Http).unwrap().after,
        "GET / HTTP/1.1\n\n$text"
    );
    p.match_rules.http[0].replace = "x".repeat(16 * 1024 * 1024 + 1);
    assert!(preview::test(&p, Http).err().unwrap().contains("limit"));
    p.entries[0].request = "x".repeat(16 * 1024 * 1024 + 1);
    assert!(preview::test(&p, Http).err().unwrap().contains("Skipped 1"));
}

#[test]
fn browse_both_sides_and_save_only_the_displayed_change() {
    let mut app = App::default();
    app.project = sample();
    let original = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nold";
    app.project.entries[0].response = original.into();
    app.project.entries[0].response_bytes = Some(99);
    app.project.match_rules.http = vec![
        Rule::new(true, types::REQ_FIRST_LINE, "hello", "next", ""),
        Rule::new(true, types::RESP_BODY, "old", "café", ""),
    ];
    let run = |app: &mut App, a| {
        let _ = app.update(M::Settings(Event::Replace(a)));
    };
    run(&mut app, A::Test(Http, false));
    let Some(Dialog::Test(Ok(review))) = &app.settings.matching.dialog else {
        panic!("expected review")
    };
    assert_eq!(
        (review.count(), review.position(), review.checked),
        (2, 1, 2)
    );
    assert_eq!(
        review.edited_copy(&app.project).unwrap().url.path(),
        "/next"
    );
    run(&mut app, A::Step(true));
    run(&mut app, A::Step(false));
    run(&mut app, A::Step(true));
    let Some(Dialog::Test(Ok(review))) = &app.settings.matching.dialog else {
        panic!("expected response")
    };
    assert_eq!(review.applied, [2]);
    assert_eq!(review.position(), 2);
    run(&mut app, A::SaveCopy);
    run(&mut app, A::SaveCopy);
    assert_eq!(app.project.entries.len(), 2);
    let copy = &app.project.entries[1];
    assert_eq!(copy.request, app.project.entries[0].request);
    assert_eq!(
        copy.response,
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\ncafé"
    );
    assert_eq!(copy.response_bytes, None);
    assert_eq!(app.project.entries[0].response, original);
    assert!(app.dirty);
}

#[test]
fn save_one_text_frame_and_reject_stale_preview() {
    let mut app = App::default();
    app.project = sample();
    app.project.entries[0].frames = [("send", 2), ("send", 1), ("receive", 1)]
        .into_iter()
        .map(|(dir, opcode)| kibo::WebSocketFrame {
            direction: dir.into(),
            opcode,
            data: "old".into(),
            ..Default::default()
        })
        .collect();
    app.project.match_rules.websocket = vec![Rule::new(true, types::WS_BOTH, "old", "new", "")];
    let run = |app: &mut App, a| {
        let _ = app.update(M::Settings(Event::Replace(a)));
    };
    run(&mut app, A::Test(WebSocket, true));
    assert!(app.settings.match_dialog(true).is_some());
    run(&mut app, A::Step(true));
    app.project.entries[0].frames[2].data = "changed".into();
    run(&mut app, A::SaveCopy);
    assert_eq!(app.project.entries.len(), 1);
    assert!(matches!(
        app.settings.matching.dialog,
        Some(Dialog::Test(Err(_)))
    ));
    run(&mut app, A::Test(WebSocket, true));
    run(&mut app, A::SaveCopy);
    let frames = &app.project.entries[1].frames;
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].direction, "send");
    assert_eq!(frames[0].data, "new");
    assert_eq!(frames[0].edited, Some(true));
    assert_eq!(app.project.entries[0].frames[1].data, "old");
}

#[test]
fn disabling_demo_http_rule_leaves_websocket_order_and_scope_intact() {
    let mut app = App::default();
    app.project = sample();
    app.project.entries[0].request =
        "GET /hello HTTP/1.1\r\nHost: example.invalid\r\nX-Tag: a\r\n\r\n".into();
    app.project.entries[0].frames = [kibo::WebSocketFrame {
        direction: "send".into(),
        opcode: 1,
        data: "Demo".into(),
        ..Default::default()
    }]
    .into();

    let mut http_demo = Rule::new(true, types::REQ_HEADER, "^X-Tag: a$", "X-Tag: demo", "http");
    http_demo.name = "Demo".into();
    let http_after = Rule::new(true, types::REQ_FIRST_LINE, "/hello", "/after", "order-2");
    let mut ws_demo = Rule::new(true, types::WS_BOTH, "Demo", "Step1", "ws");
    ws_demo.name = "Demo".into();
    let ws_after = Rule::new(true, types::WS_TO_SERVER, "Step1", "Step2", "order-2");

    app.project.match_rules = MatchRules {
        http: vec![http_demo, http_after],
        websocket: vec![ws_demo, ws_after],
        http_in_scope: false,
        websocket_in_scope: true,
    };

    // Disable HTTP "Demo" via UI message, then synchronize/re-render both Proxy & Settings views.
    let _ = app.update(M::Settings(Event::Replace(A::Enabled(Http, 0, false))));
    drop(app.match_page());
    drop(app.match_sections(true));

    assert!(!app.project.match_rules.http[0].enabled);
    assert_eq!(app.project.match_rules.http[0].name, "Demo");
    assert_eq!(app.project.match_rules.http[1].comment, "order-2");
    assert!(app.project.match_rules.websocket[0].enabled);
    assert_eq!(app.project.match_rules.websocket[0].name, "Demo");
    assert_eq!(app.project.match_rules.websocket[1].comment, "order-2");
    assert!(!app.project.match_rules.http_in_scope);
    assert!(app.project.match_rules.websocket_in_scope);

    // Local previews confirm HTTP Demo stays disabled while WS Demo -> Step2 still runs.
    let http_preview = preview::test(&app.project, Http).unwrap();
    assert!(http_preview.after.contains("X-Tag: a"));
    assert!(http_preview.after.contains("GET /after HTTP/1.1"));

    let exported = app.project.match_rules.to_properties();
    let reimported = MatchRules::from_properties(&exported).unwrap();
    assert_eq!(reimported, app.project.match_rules);
}
