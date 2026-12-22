use super::*;
use crate::traffic::intercept::{Action as I, FrameAction as F, Target};
use kibo::editor_keys::Command;
use text_editor::{Action as EditAction, Edit};

fn review(app: &mut App, action: I) {
    let _ = app.update(M::Traffic(E::Intercept(action)));
}

#[test]
fn inspector_apply_keeps_request_and_response_separate() {
    let mut app = crate::traffic::tests::sample();
    let request = "GET /a?q=SGVsbG8%3D HTTP/1.1\r\nHost: docs.invalid\r\n\r\n";
    let response = "HTTP/1.1 200 OK\r\nX-Value: SGVsbG8%3D\r\n\r\n";
    app.project.entries[0].request = request.into();
    app.project.entries[0].response = response.into();
    app.settings.store.current.auto_scroll = true;
    app.go(Tab::Proxy, 0);
    review(&mut app, I::LoadHistory);
    for (side, raw) in [(false, request), (true, response)] {
        if side {
            review(&mut app, I::ShowResponse);
        }
        review(&mut app, I::Edit);
        review(
            &mut app,
            I::Search(
                Target::Http(0, side),
                crate::message_view::Action::Find("SGVsbG8%3D".into()),
            ),
        );
        assert_eq!(app.traffic.selection.as_ref().unwrap().baseline, "Hello");
        replace(&mut app, 2, "World");
        event(&mut app, A::Apply);
        let expected = raw.replace("SGVsbG8%3D", "V29ybGQ%3d");
        assert_eq!(
            app.traffic.intercept.draft(0, side),
            Some(expected.as_str())
        );
        let fields = &app.traffic.fields.rows;
        assert_eq!(fields[1][1].1, "/a");
        assert_eq!(fields[if side { 6 } else { 2 }][0].1, "V29ybGQ%3d");
        review(&mut app, I::EditKey(0, side, Command::Undo));
        assert_eq!(app.traffic.intercept.draft(0, side), Some(raw));
    }
    assert_eq!(app.project.entries[0].request, request);
    assert_eq!(app.project.entries[0].response, response);
}

#[test]
fn inspector_apply_rejects_a_stale_row_and_preview() {
    let mut app = crate::traffic::tests::sample();
    app.project.entries[0].request = "a%20b".into();
    app.go(Tab::Proxy, 0);
    review(&mut app, I::LoadHistory);
    review(&mut app, I::Edit);
    review(&mut app, I::Input(0, false, EditAction::SelectAll));
    replace(&mut app, 1, "changed");
    let stale = app.traffic.selection.take().unwrap();
    review(&mut app, I::Select(1));
    app.traffic.selection = Some(stale);
    event(&mut app, A::Apply);
    review(&mut app, I::Select(0));
    review(&mut app, I::Input(0, false, EditAction::SelectAll));
    replace(&mut app, 1, "changed");
    review(&mut app, I::Preview(0, false));
    event(&mut app, A::Apply);
    assert_eq!(app.traffic.intercept.draft(0, false), Some("a%20b"));
    assert_eq!(app.traffic.intercept.draft(1, false), None);
}

#[test]
fn inspector_apply_on_a_saved_text_frame_is_undoable() {
    let mut app = crate::traffic::tests::sample();
    app.project.entries[0].frames.push(kibo::WebSocketFrame {
        opcode: 1,
        data: "a%20b".into(),
        ..Default::default()
    });
    app.go(Tab::Proxy, 0);
    review(&mut app, I::ReviewFrames(vec![(0, 0)]));
    review(&mut app, I::Frame(0, F::Edit));
    review(&mut app, I::Frame(0, F::Input(EditAction::SelectAll)));
    replace(&mut app, 1, "a/c");
    event(&mut app, A::Apply);
    let text = |app: &App| app.traffic.intercept.archived_editor().unwrap().1.text();
    assert_eq!(text(&app), "a%2fc");
    review(&mut app, I::Frame(0, F::Key(Command::Undo)));
    assert_eq!(text(&app), "a%20b");
    assert_eq!(app.project.entries[0].frames[0].data, "a%20b");
}
fn event(app: &mut App, a: A) {
    let _ = app.update(send(a));
}
fn replace(app: &mut App, i: usize, value: &str) {
    event(app, A::Edit(i, EditAction::SelectAll));
    event(
        app,
        A::Edit(i, EditAction::Edit(Edit::Paste(value.to_owned().into()))),
    );
}

#[test]
fn rust_selection_chains_and_badges() {
    let saved = |text: &str| Selection::new(Source::Saved(Tab::Proxy, 0, false), text.to_string());
    for (input, expected, result) in [
        ("a2VlcC1hbGl2ZQ==", vec![Codec::Base64], "keep-alive"),
        ("a%20b", vec![Codec::Url], "a b"),
        ("plain words", vec![Codec::Url], "plain words"),
        (
            "dGV4dC9odG1sLGFwcGxpY2F0aW9uL3hodG1sK3htbDE=",
            vec![Codec::Base64, Codec::Url],
            "text/html,application/xhtml xml1",
        ),
        ("%26amp%3b", vec![Codec::Url, Codec::Html], "&"),
        ("SGVsbG8%3D", vec![Codec::Url, Codec::Base64], "Hello"),
        ("aGVsbG8_", vec![Codec::Base64Url], "hello?"),
        ("abcdefgh", vec![Codec::Url], "abcdefgh"),
        ("8J-YgA==", vec![Codec::Base64Url], "😀"),
    ] {
        let s = saved(input);
        assert_eq!(s.codecs, expected, "{input}");
        assert_eq!(s.baseline, result);
    }
    assert_eq!(saved(&"x".repeat(31)).badge(), "31 (0x1f)");
    assert_eq!(saved("a😀").badge(), "3 (0x3)");
    assert_eq!(saved("%252525252541").codecs.len(), 4);
}

#[test]
fn draft_preview_cancel_apply_and_undo_keep_both_neighbors() {
    let mut app = crate::traffic::tests::sample();
    let original = app.project.entries[0].request.clone();
    app.create_draft("x=SGVsbG8%3D&b=2".into(), Some(0));
    let pos = |column| text_editor::Position { line: 0, column };
    app.editors[0].move_to(text_editor::Cursor {
        position: pos(2),
        selection: Some(pos(12)),
    });
    app.sync_inspector_selection();
    app.dirty = false;
    replace(&mut app, 2, "World");
    let s = app.traffic.selection.as_ref().unwrap();
    assert_eq!(s.values[0].text(), "V29ybGQ%3d");
    assert_eq!(app.project.drafts[0], "x=SGVsbG8%3D&b=2");
    event(&mut app, A::Cancel);
    assert_eq!(
        app.traffic.selection.as_ref().unwrap().values[2].text(),
        "Hello"
    );
    assert!(!app.dirty);
    replace(&mut app, 2, "World");
    event(&mut app, A::Apply);
    assert_eq!(app.project.drafts[0], "x=V29ybGQ%3d&b=2");
    assert_eq!(app.editors[0].selection().as_deref(), Some("V29ybGQ%3d"));
    let _ = app.update(M::DraftAction(crate::drafts::Event::Undo(false)));
    assert_eq!(app.project.drafts[0], "x=SGVsbG8%3D&b=2");
    assert_eq!(app.project.entries[0].request, original);
}

#[test]
fn saved_text_is_read_only_and_draft_preview_never_follows_a_new_selection() {
    let mut app = crate::traffic::tests::sample();
    app.go(Tab::Proxy, 1);
    let _ = app.update(M::Traffic(E::Select(0)));
    let _ = app.update(M::Pane(false, crate::message_view::Action::Select(0..3)));
    replace(&mut app, 1, "new");
    assert_eq!(
        app.traffic.selection.as_ref().unwrap().values[1].text(),
        "GET"
    );
    assert!(!app.dirty);
    app.create_socket_draft("SGVsbG8=".into());
    let _ = app.update(M::Edit(0, EditAction::SelectAll));
    event(&mut app, A::Insert(0));
    event(&mut app, A::Change(1, Codec::Html));
    assert_eq!(
        app.traffic.selection.as_ref().unwrap().codecs,
        [Codec::Base64, Codec::Html]
    );
    event(&mut app, A::Remove(1));
    replace(&mut app, 1, "ignored");
    let _ = app.update(M::Edit(0, EditAction::Move(text_editor::Motion::End)));
    event(&mut app, A::Apply);
    assert_eq!(app.project.drafts[0], "SGVsbG8=");
    assert!(app.traffic.fields.rows.iter().all(Vec::is_empty));
}

#[test]
fn proxy_16_boundary_end_of_text_selection_replace_and_switch_back() {
    let mut app = crate::traffic::tests::sample();
    let end_a = "GET /?color=abc HTTP/1.1\r\nHost: a.test\nabc";
    let req_b = "GET /b?color=green HTTP/1.1\r\nHost: b.test\r\n\r\n";
    app.project.entries[0].request = end_a.into();
    app.project.entries[1].request = req_b.into();
    app.settings.store.current.auto_scroll = true;
    app.go(Tab::Proxy, 0);
    review(&mut app, I::LoadHistory);
    review(&mut app, I::Edit);

    // Select the trailing "abc" at the end of message A (EditorSearchTest#L93).
    review(
        &mut app,
        I::Search(
            Target::Http(0, false),
            crate::message_view::Action::Find("abc".into()),
        ),
    );
    review(
        &mut app,
        I::Search(
            Target::Http(0, false),
            crate::message_view::Action::Next(true),
        ),
    );
    assert_eq!(
        app.traffic
            .intercept
            .editor(0, false)
            .unwrap()
            .selection()
            .as_deref(),
        Some("abc")
    );
    replace(&mut app, 1, "wxyz");
    event(&mut app, A::Apply);

    let updated = "GET /?color=abc HTTP/1.1\r\nHost: a.test\nwxyz";
    assert_eq!(app.traffic.intercept.draft(0, false), Some(updated));
    assert_eq!(
        app.traffic
            .intercept
            .editor(0, false)
            .unwrap()
            .selection()
            .as_deref(),
        Some("wxyz")
    );
    assert_eq!(
        app.traffic.selection.as_ref().unwrap().values[0].text(),
        "wxyz"
    );

    // Switch to B then return to A: A's draft & end-of-text selection persist by ID.
    review(&mut app, I::Select(1));
    assert!(app.traffic.selection.is_none());
    assert!(app.traffic.intercept.draft(1, false).is_none());

    review(&mut app, I::Select(0));
    assert_eq!(app.traffic.intercept.draft(0, false), Some(updated));
    assert_eq!(
        app.traffic
            .intercept
            .editor(0, false)
            .unwrap()
            .selection()
            .as_deref(),
        Some("wxyz")
    );
    assert_eq!(
        app.traffic.selection.as_ref().unwrap().values[0].text(),
        "wxyz"
    );

    review(&mut app, I::EditKey(0, false, Command::Undo));
    assert_eq!(app.traffic.intercept.draft(0, false), Some(end_a));
    assert_eq!(app.project.entries[0].request, end_a);
    assert_eq!(app.project.entries[1].request, req_b);
}
