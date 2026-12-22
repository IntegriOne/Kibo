use super::*;
use crate::message_view::{Action, Mode};

#[test]
fn fields_follow_the_edited_draft_and_keep_the_linked_response() {
    let mut app = crate::traffic::tests::sample();
    app.project.entries[0].response = "HTTP/1.1 200 OK\r\nX-Reply: saved\r\n\r\n".into();
    let original = app.project.entries[0].request.clone();
    app.create_draft("POST /edit?x=1&x=2 HTTP/1.1\r\nCookie: id=abc; lang=id\r\nContent-Type: application/json\r\n\r\n{\"name\":\"café\"}".into(),Some(0));
    let _ = app.sync_panes();
    let f = &app.traffic.fields.rows;
    assert_eq!(
        f[1],
        [
            ("Method".into(), "POST".into()),
            ("Path".into(), "/edit".into())
        ]
    );
    assert_eq!(f[2], [("x".into(), "1".into()), ("x".into(), "2".into())]);
    assert_eq!(f[3], [("name".into(), "café".into())]);
    assert_eq!(f[4].len(), 2);
    assert_eq!(f[5].len(), 2);
    assert_eq!(f[6], [("X-Reply".into(), "saved".into())]);
    let _ = app.update(M::Edit(0, text_editor::Action::SelectAll));
    let _ = app.update(M::Edit(
        0,
        text_editor::Action::Edit(text_editor::Edit::Paste(
            "GET /draft HTTP/1.1\n\n".to_owned().into(),
        )),
    ));
    assert_eq!(app.traffic.fields.rows[1][1].1, "/draft");
    assert!(app.traffic.fields.rows[3].is_empty());
    let _ = app.update(M::DraftAction(crate::drafts::Event::Original(true)));
    assert_eq!(app.traffic.fields.rows[1][1].1, "/a/b");
    assert_eq!(app.project.entries[0].request, original);
}

#[test]
fn structured_values_preserve_the_surrounding_document() {
    for (content_type, body, index, replacement) in [
        (
            "application/json",
            r#"{"x":"é", "x" : "old", "k":1}"#,
            1,
            "雪",
        ),
        ("application/json", r#"{"x":[1,2,3], "k":false}"#, 3, "true"),
        (
            "application/xml",
            "<item lang='id'> old </item>",
            1,
            "a&amp;b",
        ),
        ("application/xml", "<item lang='old'> text </item>", 0, "id"),
        (
            "multipart/form-data; boundary=BOUND",
            "--BOUND\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nold\r\n--BOUND--\r\n",
            0,
            "new",
        ),
    ] {
        let raw = format!("POST / HTTP/1.1\r\nContent-Type: {content_type}\r\n\r\n{body}");
        let mut app = crate::traffic::tests::sample();
        app.create_draft(raw.clone(), None);
        let _ = app.sync_panes();
        let _ = app.update(M::Traffic(E::FieldDetail(3, index)));
        for action in [Begin(3, Some(index)), Value(replacement.into()), Apply] {
            edit(&mut app, action);
        }
        let old = if body.contains("false") {
            "false"
        } else {
            "old"
        };
        assert_eq!(
            app.project.drafts[0],
            raw.replace(old, replacement),
            "{content_type}"
        );
        assert_eq!(app.traffic.fields.rows[3][index].1, replacement);
    }
}

#[test]
fn invalid_scalar_form_and_decoding_keep_the_original() {
    use kibo::core::message_inspector::{Change, Group, decoded_value};
    let raw = "POST / HTTP/1.1\nContent-Type: application/json\n\n{\"x\":1}";
    assert!(
        Group::Structured
            .change(raw, Change::Update(0, "x", "{"))
            .is_err()
    );
    assert!(Group::Form.change(raw, Change::Add("x", "2")).is_err());
    assert_eq!(decoded_value("a+%C3%A9%zz"), "a+%C3%A9%zz");
    let request = "GET /a& HTTP/1.1\nHost: docs.invalid\n\n";
    let added = Group::Query.change(request, Change::Add("q", "x")).unwrap();
    assert!(added.starts_with("GET /a&?q=x "));
    assert_eq!(
        Group::Query.change(&added, Change::Delete(0)).unwrap(),
        request
    );
    let cookie = Group::Cookies
        .change(request, Change::Add("id", "x"))
        .unwrap();
    assert_eq!(
        Group::Cookies.change(&cookie, Change::Delete(0)).unwrap(),
        request
    );
}

use crate::traffic::intercept::Action as I;
use FieldAction::*;

fn edit(app: &mut App, a: FieldAction) {
    let _ = app.update(app.traffic.fields.send(a));
}
fn review(app: &mut App, a: I) {
    let _ = app.update(M::Traffic(E::Intercept(a)));
}

#[test]
fn rejected_inspector_value_can_be_corrected_without_reopening_the_field() {
    let mut app = crate::traffic::tests::sample();
    let raw = "POST / HTTP/1.1\r\nContent-Type: application/json; charset=windows-1252\r\n\r\n{\"name\":\"old\"}";
    app.project.entries[0].request = raw.into();
    app.project.entries[0].http_encoding[0] = kibo::core::bytes::PayloadEncoding::Latin1;
    app.go(Tab::Proxy, 0);
    review(&mut app, I::LoadHistory);
    review(&mut app, I::Edit);
    let _ = app.update(M::Traffic(E::FieldDetail(3, 0)));
    for action in [Begin(3, Some(0)), Value("猫".into()), Apply] {
        edit(&mut app, action);
    }
    assert!(app.traffic.fields.error.is_some());
    assert!(app.traffic.fields.edit.is_some());
    assert_eq!(app.traffic.intercept.draft(0, false), Some(raw));
    edit(&mut app, Value("new".into()));
    edit(&mut app, Apply);
    assert!(app.traffic.fields.error.is_none());
    assert_eq!(
        app.traffic.intercept.draft(0, false).unwrap(),
        raw.replace("old", "new")
    );
    review(
        &mut app,
        I::EditKey(0, false, kibo::editor_keys::Command::Undo),
    );
    assert_eq!(app.traffic.intercept.draft(0, false), Some(raw));
}

#[test]
fn inspector_edits_the_selected_occurrence_and_undo_restores_the_copy() {
    let mut app = crate::traffic::tests::sample();
    let raw = "POST /a?q=one&q=caf%C3%A9+du+jour HTTP/1.1\r\nHost: docs.invalid\r\nCookie: x=1; y=2\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nn=é&n=2";
    let reply = "HTTP/1.1 200 OK\r\nX-Test: a\r\nX-Test: b\r\n\r\nbody";
    app.project.entries[0].request = raw.into();
    app.project.entries[0].response = reply.into();
    app.go(Tab::Proxy, 0);
    review(&mut app, I::LoadHistory);
    review(&mut app, I::Edit);
    let _ = app.update(M::Traffic(E::ExpandAll(true)));
    let _ = app.update(M::Traffic(E::FieldDetail(2, 1)));
    let preview = app.traffic.fields.preview.as_ref().unwrap();
    assert_eq!(preview.decoded.text.text(), "café du jour");
    edit(&mut app, Begin(2, Some(1)));
    edit(&mut app, Value("two".into()));
    drop(app.intercept_view());
    edit(&mut app, Apply);
    assert_eq!(
        app.traffic.intercept.draft(0, false).unwrap(),
        raw.replace("caf%C3%A9+du+jour", "two")
    );
    let _ = app.update(M::Traffic(E::FieldDetail(4, 1)));
    edit(&mut app, Move(false));
    assert_eq!(app.traffic.fields.detail, Some((4, 0)));
    assert!(
        app.traffic
            .intercept
            .draft(0, false)
            .unwrap()
            .contains("Cookie: y=2; x=1\r\n")
    );
    edit(&mut app, Delete);
    assert!(
        app.traffic
            .intercept
            .draft(0, false)
            .unwrap()
            .contains("Cookie: x=1\r\n")
    );
    for a in [
        Begin(3, None),
        Name("k".into()),
        Value("3".into()),
        Apply,
        Protocol(true),
    ] {
        edit(&mut app, a);
    }
    let draft = app.traffic.intercept.draft(0, false).unwrap();
    assert!(draft.ends_with("n=é&n=2&k=3"));
    assert!(draft.contains(" HTTP/2\r\n"));
    for _ in 0..5 {
        review(
            &mut app,
            I::EditKey(0, false, kibo::editor_keys::Command::Undo),
        );
    }
    assert_eq!(app.traffic.intercept.draft(0, false), Some(raw));
    review(&mut app, I::ShowResponse);
    review(&mut app, I::Edit);
    edit(&mut app, Begin(5, None));
    assert!(app.traffic.fields.edit.is_none());
    let _ = app.update(M::Traffic(E::FieldDetail(6, 1)));
    for a in [Begin(6, Some(1)), Value("changed".into()), Apply] {
        edit(&mut app, a);
    }
    assert_eq!(
        app.traffic.intercept.draft(0, true).unwrap(),
        reply.replace("X-Test: b", "X-Test: changed")
    );
    assert_eq!(app.project.entries[0].request, raw);
    assert_eq!(app.project.entries[0].response, reply);
}

#[test]
fn unfinished_archive_field_returns_only_to_its_own_editor() {
    let mut app = crate::traffic::tests::sample();
    app.go(Tab::Proxy, 0);
    review(&mut app, I::LoadHistory);
    review(&mut app, I::Edit);
    edit(&mut app, Begin(5, None));
    edit(&mut app, Name("X-Note".into()));
    edit(&mut app, Value("pending".into()));
    assert!(app.has_archived_intercept_edits());
    review(&mut app, I::Preview(0, false));
    assert!(app.traffic.fields.edit.is_none());
    review(&mut app, I::Edit);
    assert!(app.traffic.fields.edit.is_some());
    review(&mut app, I::Select(1));
    review(&mut app, I::Edit);
    assert!(app.traffic.fields.edit.is_none());
    edit(&mut app, Apply);
    assert_eq!(
        app.pending_archive_input(),
        Some(crate::traffic::intercept::Target::Http(0, false))
    );
    review(&mut app, I::ForwardAll);
    assert!(app.traffic.fields.edit.is_some());
    for i in [0, 1] {
        assert_eq!(
            app.traffic.intercept.draft(i, false),
            Some(app.project.entries[i].request.as_str())
        );
    }
    edit(&mut app, Apply);
    assert!(app.pending_archive_input().is_none());
    assert!(
        app.traffic
            .intercept
            .draft(0, false)
            .unwrap()
            .contains("X-Note: pending")
    );
    assert!(!app.project.entries[0].request.contains("X-Note"));
}

#[test]
fn repeater_field_edit_refreshes_editor_and_leaves_history_intact() {
    let mut app = crate::traffic::tests::sample();
    let original = app.project.entries[0].request.clone();
    let raw = "GET https://docs.invalid/old?q=1 HTTP/1.1\nHost: docs.invalid\n\n";
    app.create_draft(raw.into(), Some(0));
    let _ = app.sync_panes();
    let _ = app.update(M::Traffic(E::FieldDetail(1, 1)));
    for a in [Begin(1, Some(1)), Value("/new".into()), Apply] {
        edit(&mut app, a);
    }
    let next = raw.replace("/old", "/new");
    assert_eq!(app.project.drafts[0], next);
    assert_eq!(app.editors[0].text(), next);
    for a in [
        Begin(5, None),
        Name("X-Note".into()),
        Value("bad\nline".into()),
        Apply,
    ] {
        edit(&mut app, a);
    }
    assert!(app.traffic.fields.error.is_some());
    assert_eq!(app.project.drafts[0], next);
    edit(&mut app, Value("café".into()));
    edit(&mut app, Apply);
    assert_eq!(
        app.project.drafts[0],
        next.replace("\nHost:", "\nX-Note: café\nHost:")
    );
    let _ = app.update(M::DraftAction(crate::drafts::Event::Undo(false)));
    assert_eq!(app.project.drafts[0], next);
    assert_eq!(app.project.entries[0].request, original);
}

#[test]
fn only_the_active_message_owns_selection_and_hidden_inspector_drops_it() {
    let mut app = crate::traffic::tests::sample();
    app.go(Tab::Proxy, 1);
    let _ = app.update(M::Traffic(E::Select(0)));
    for response in [false, true] {
        let _ = app.update(M::Pane(response, Action::Mode(Mode::Raw)));
        let _ = app.update(M::Pane(
            response,
            Action::Select(0..if response { 4 } else { 3 }),
        ));
        assert_eq!(
            app.traffic.selection.as_ref().unwrap().badge(),
            if response { "4 (0x4)" } else { "3 (0x3)" }
        );
    }
    let _ = app.update(M::Traffic(E::Inspector));
    assert!(app.traffic.selection.is_none());
    let _ = app.update(M::Traffic(E::Inspector));
    assert_eq!(app.traffic.selection.as_ref().unwrap().badge(), "4 (0x4)");
    let _ = app.update(M::Traffic(E::Select(1)));
    assert!(app.traffic.selection.is_none());
    assert!(!app.dirty);
}

#[test]
fn proxy_16_live_intercept_example_preserves_draft_cursor_selection_and_inspector_by_id() {
    use crate::{
        settings::{Change, Event as SettingsEvent},
        traffic::intercept::Target,
    };
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{Ipv4Addr, TcpListener, TcpStream},
        time::{Duration, Instant},
    };

    let seen_paths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_clone = std::sync::Arc::clone(&seen_paths);
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dest = origin.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut sock, _) = origin.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut reader = BufReader::new(&sock);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                if reader.read_line(&mut head).unwrap() == 0 {
                    break;
                }
            }
            if let Some(line) = head.lines().next() {
                seen_clone.lock().unwrap().push(line.to_owned());
            }
            write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            .unwrap();
        }
    });

    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let local = probe.local_addr().unwrap().port();
    drop(probe);

    let mut app = App::default();
    let start_listener = app.settings.bind_test_listener(local);
    let _ = app.update(start_listener);
    let _ = app.update(M::Settings(SettingsEvent::Change(Change::AutoScroll(true))));
    app.go(Tab::Proxy, 0);
    review(&mut app, I::Toggle);

    let send_req = |path: &str| {
        let req = format!(
            "GET http://127.0.0.1:{dest}{path} HTTP/1.1\r\nHost: 127.0.0.1:{dest}\r\nConnection: close\r\n\r\n"
        );
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, local)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            resp
        })
    };
    let wait_held = |app: &mut App, expected: usize| {
        let deadline = Instant::now() + Duration::from_secs(3);
        while app.settings.held_http().len() < expected {
            assert!(Instant::now() < deadline, "expected {expected} held items");
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = app.update(M::ListenerTick);
    };

    let client_a = send_req("/item?color=red");
    wait_held(&mut app, 1);
    let client_b = send_req("/item?color=green");
    wait_held(&mut app, 2);

    let held = app.settings.held_http();
    let (id_a, id_b) = (held[0].id, held[1].id);
    assert_eq!(app.traffic.intercept.live().unwrap().id, id_a);
    assert_eq!(app.traffic.fields.rows[2], [("color".into(), "red".into())]);

    // Example: change A to "blue" via Inspector -> reflected in Raw/Pretty/Hex/Inspector.
    let _ = app.update(M::Traffic(E::ExpandAll(true)));
    let _ = app.update(M::Traffic(E::FieldDetail(2, 0)));
    for a in [Begin(2, Some(0)), Value("blue".into()), Apply] {
        edit(&mut app, a);
    }
    assert_eq!(
        app.traffic.fields.rows[2],
        [("color".into(), "blue".into())]
    );
    assert!(
        app.traffic
            .intercept
            .live_draft(id_a)
            .unwrap()
            .contains("color=blue")
    );

    let target_a = Target::Local(id_a);
    review(&mut app, I::Search(target_a, Action::Find("blue".into())));
    let cursor_a = app.traffic.intercept.live_editor(id_a).unwrap().cursor();
    assert_eq!(
        app.traffic
            .intercept
            .live_editor(id_a)
            .unwrap()
            .selection()
            .as_deref(),
        Some("blue")
    );
    assert_eq!(app.traffic.selection.as_ref().unwrap().badge(), "4 (0x4)");

    review(&mut app, I::HttpMode(target_a, Mode::Raw));
    review(&mut app, I::HttpMode(target_a, Mode::Hex));
    assert!(app.traffic.intercept.live_editor(id_a).is_none());
    assert_eq!(
        app.traffic.fields.rows[2],
        [("color".into(), "blue".into())]
    );
    review(&mut app, I::HttpMode(target_a, Mode::Pretty));
    assert_eq!(
        app.traffic.intercept.live_editor(id_a).unwrap().cursor(),
        cursor_a
    );
    assert_eq!(
        app.traffic
            .intercept
            .live_editor(id_a)
            .unwrap()
            .selection()
            .as_deref(),
        Some("blue")
    );

    // Switch to B: B shows "green", no selection or draft moved from A.
    review(&mut app, I::LiveSelect(id_b));
    assert_eq!(app.traffic.intercept.live().unwrap().id, id_b);
    assert_eq!(
        app.traffic.fields.rows[2],
        [("color".into(), "green".into())]
    );
    assert!(app.traffic.selection.is_none());

    // Return to A: A and Inspector show "blue" with cursor & selection intact; B untouched.
    review(&mut app, I::LiveSelect(id_a));
    assert_eq!(app.traffic.intercept.live().unwrap().id, id_a);
    assert_eq!(
        app.traffic.fields.rows[2],
        [("color".into(), "blue".into())]
    );
    assert_eq!(
        app.traffic.intercept.live_editor(id_a).unwrap().cursor(),
        cursor_a
    );
    assert_eq!(
        app.traffic
            .intercept
            .live_editor(id_a)
            .unwrap()
            .selection()
            .as_deref(),
        Some("blue")
    );
    assert_eq!(app.traffic.selection.as_ref().unwrap().badge(), "4 (0x4)");
    assert!(
        app.traffic
            .intercept
            .live_draft(id_b)
            .unwrap()
            .contains("color=green")
    );
    drop(app.view());

    let forward_a = app.traffic.intercept.command(I::Forward);
    let _ = app.update(forward_a);
    let _ = app.update(M::ListenerTick);
    let forward_b = app.traffic.intercept.command(I::Forward);
    let _ = app.update(forward_b);
    let _ = app.update(M::ListenerTick);
    let _ = client_a.join().unwrap();
    let _ = client_b.join().unwrap();
    server.join().unwrap();
    let seen = seen_paths.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].contains("color=blue"), "{seen:?}");
    assert!(seen[1].contains("color=green"), "{seen:?}");
}

#[test]
fn editor_02_cancels_pending_inspector_worker_on_switch_and_updates_on_revision_change() {
    use iced::futures::StreamExt;

    let mut app = crate::traffic::tests::sample();
    let large_a = format!(
        "POST /a?who=from_a HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\npad={}",
        "x".repeat(64 * 1024)
    );
    let small_b = "GET /b?who=from_b HTTP/1.1\r\nHost: b.test\r\n\r\n".to_owned();
    let large_c = format!(
        "POST /c?who=from_c HTTP/1.1\r\nHost: c.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\npad={}",
        "y".repeat(64 * 1024)
    );
    app.project.entries[0].request = large_a;
    app.project.entries[1].request = small_b;
    app.project.entries[2].request = large_c;
    app.go(Tab::Proxy, 1);

    // Select large message A -> worker job queued and returned from App::update.
    let task_a = app.update(M::Traffic(E::Select(0)));
    assert!(app.traffic.fields.pending.is_some());
    assert!(app.traffic.fields.rows[1].is_empty());

    let runtime = iced::executor::Default::new().unwrap();
    let mut stream_a = iced_runtime::task::into_stream(task_a).unwrap();
    let ready_a = loop {
        match runtime
            .block_on(stream_a.next())
            .expect("expected InspectorReady for A")
        {
            iced_runtime::Action::Output(msg @ M::InspectorReady(..)) => break msg,
            _ => continue,
        }
    };

    // Switch to B before A's result is applied -> Inspector immediately shows only B.
    let _ = app.update(M::Traffic(E::Select(1)));
    assert!(app.traffic.fields.pending.is_none());
    assert_eq!(app.traffic.fields.rows[1][1].1, "/b");
    assert_eq!(
        app.traffic.fields.rows[2],
        [("who".into(), "from_b".into())]
    );

    // Delivering stale A result must NOT overwrite B.
    let _ = app.update(ready_a);
    assert_eq!(app.traffic.fields.rows[1][1].1, "/b");
    assert_eq!(
        app.traffic.fields.rows[2],
        [("who".into(), "from_b".into())]
    );

    // Switch to large C and apply its worker result -> Inspector shows C.
    let task_c = app.update(M::Traffic(E::Select(2)));
    assert!(app.traffic.fields.pending.is_some());
    assert!(app.traffic.fields.rows[2].is_empty());
    let mut stream_c = iced_runtime::task::into_stream(task_c).unwrap();
    let ready_c = loop {
        match runtime
            .block_on(stream_c.next())
            .expect("expected InspectorReady for C")
        {
            iced_runtime::Action::Output(msg @ M::InspectorReady(..)) => break msg,
            _ => continue,
        }
    };
    let _ = app.update(ready_c);
    assert!(app.traffic.fields.pending.is_none());
    assert_eq!(app.traffic.fields.rows[1][1].1, "/c");
    assert_eq!(
        app.traffic.fields.rows[2],
        [("who".into(), "from_c".into())]
    );

    // Switching to another large message or closing Inspector drops any pending handle.
    let _ = app.update(M::Traffic(E::Select(0)));
    assert!(app.traffic.fields.pending.is_some());
    let _ = app.update(M::Traffic(E::Inspector));
    assert!(app.traffic.fields.pending.is_none());
}

#[test]
fn editor_02_websocket_payload_never_parses_http_sections_and_selection_matches_editability() {
    let mut app = crate::traffic::tests::sample();
    app.project.entries[0].frames.push(kibo::WebSocketFrame {
        opcode: 1,
        data: "GET /x?a=1 HTTP/1.1\r\nHost: example.test\r\nCookie: c=1\r\n\r\naGVsbG8=".into(),
        ..Default::default()
    });
    app.go(Tab::Proxy, 0);
    review(&mut app, I::ReviewFrames(vec![(0, 0)]));

    // WebSocket message must not populate HTTP attribute/query/cookie/header sections.
    assert!(app.traffic.fields.rows[1..].iter().all(Vec::is_empty));
    // Saved HTTP request still populates HTTP Inspector sections.
    app.go(Tab::Proxy, 1);
    let _ = app.update(M::Traffic(E::Select(0)));
    assert!(!app.traffic.fields.rows[1].is_empty());

    // Selection on read-only saved response vs editable draft follows editability (WebSocketInspectorTest).
    app.project.entries[0].response = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\naGVsbG8=".into();
    let _ = app.update(M::Pane(true, Action::Mode(Mode::Raw)));
    let _ = app.update(M::Traffic(E::Select(0)));
    let pos = app.project.entries[0].response.replace("\r\n", "\n").len() - 8;
    let _ = app.update(M::Pane(true, Action::Select(pos..pos + 8)));
    assert_eq!(app.traffic.selection.as_ref().unwrap().badge(), "8 (0x8)");
    assert!(!app.traffic.selection.as_ref().unwrap().editable());

    app.create_draft(
        "GET /?q=aGVsbG8= HTTP/1.1\r\nHost: example.test\r\n\r\n".into(),
        Some(0),
    );
    let _ = app.update(M::Edit(0, text_editor::Action::SelectAll));
    assert!(app.traffic.selection.as_ref().unwrap().editable());
}
