use super::*;
use strip::{Close, Command as C, Dialog as D, send};
use tempfile::tempdir;

#[tokio::test]
async fn clipboard_paste_is_discarded_after_leaving_and_returning_to_the_same_tab() {
    use crate::edit_menu::{Command, Menu};
    use iced::futures::StreamExt;
    use iced_runtime::{Action, clipboard};

    for navigation in [
        [M::Draft(1), M::Draft(0)],
        [M::Select(Tab::Proxy), M::Select(Tab::Repeater)],
    ] {
        let mut app = sample();
        app.open_draft(0);
        let before = app.editors[0].cursor();
        app.popup = Some(Popup::Editor(Menu::Draft));
        let task = app.update(M::EditMenu(Command::Paste));
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(Action::Clipboard(clipboard::Action::Read { channel, .. })) = stream.next().await
        else {
            panic!("expected clipboard read");
        };
        for message in navigation {
            let _ = app.update(message);
        }
        assert_eq!(app.tab, Tab::Repeater);
        assert_eq!(app.draft, 0);
        assert_eq!(app.editors[0].cursor(), before);

        channel.send(Some("stale text".into())).unwrap();
        let message = loop {
            match stream.next().await {
                Some(Action::Output(message @ M::EditMenu(Command::Pasted(..)))) => break message,
                Some(_) => {}
                None => panic!("expected clipboard completion"),
            }
        };
        let _ = app.update(message);
        assert_eq!(app.project.drafts, ["alpha", "beta", "gamma"]);
    }
}

#[tokio::test]
async fn saving_a_reverse_multiline_selection_preserves_its_line_endings() {
    use crate::{
        edit_menu::Menu,
        message_view::{Action as ViewAction, Mode},
    };
    use iced::futures::StreamExt;
    use text_editor::{Cursor, Position};

    let dir = tempdir().unwrap();
    let path = dir.path().join("selection.txt");
    let mut app = sample();
    app.open_draft(0);
    app.project.drafts[0] = "POST / HTTP/1.1\r\n\r\nAé\r\nB\rC\nD!".into();
    view(&mut app, ViewAction::Mode(Mode::Raw));
    view(&mut app, ViewAction::BodyOnly);
    app.editors[0].move_to(Cursor {
        position: Position { line: 0, column: 1 },
        selection: Some(Position { line: 3, column: 1 }),
    });

    assert_eq!(
        app.menu_text(Menu::Draft, false).as_deref(),
        Some("é\r\nB\rC\nD")
    );
    let task = app.save_editor_text_with(Menu::Draft, std::future::ready(Some(path.clone())));
    let mut stream = iced_runtime::task::into_stream(task).unwrap();
    let Some(iced_runtime::Action::Output(message)) = stream.next().await else {
        panic!("expected text export completion");
    };
    let _ = app.update(message);
    assert_eq!(std::fs::read(path).unwrap(), "é\r\nB\rC\nD".as_bytes());
}

#[tokio::test]
async fn save_editor_text_exports_full_request_without_a_selection_in_body_view() {
    use crate::edit_menu::Menu;
    use iced::futures::StreamExt;
    use iced_runtime::Action;

    let dir = tempdir().unwrap();
    let raw =
        "POST /notes HTTP/1.1\r\nContent-Type: text/plain; charset=windows-1252\r\n\r\nCafé €";
    for (file, selected, expected) in [
        ("request.txt", false, raw.as_bytes()),
        ("body.txt", true, b"Caf\xe9 \x80".as_slice()),
    ] {
        let mut app = sample();
        app.open_draft(0);
        app.project.drafts[0] = raw.into();
        app.load_draft_view();
        view(&mut app, crate::message_view::Action::BodyOnly);
        if selected {
            app.edit_draft(text_editor::Action::SelectAll);
        }
        let path = dir.path().join(file);
        let task = app.save_editor_text_with(Menu::Draft, std::future::ready(Some(path.clone())));
        app.open_draft(1);
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(Action::Output(message)) = stream.next().await else {
            panic!("expected text export completion");
        };
        let _ = app.update(message);

        assert_eq!(std::fs::read(path).unwrap(), expected);
    }
}

#[tokio::test]
async fn saving_selected_recorded_text_uses_the_charset_of_that_message_side() {
    use crate::{edit_menu::Menu, message_view::Action};
    use iced::futures::StreamExt;

    let dir = tempdir().unwrap();
    let mut app = sample();
    app.open_draft(0);
    let request = "POST / HTTP/1.1\r\nContent-Type: text/plain; charset=ISO-8859-1\r\n\r\nCafé";
    let response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=windows-1252\r\n\r\n€";
    app.project.entries[0].request = request.into();
    app.project.entries[0].response = response.into();
    let _ = app.update(M::DraftAction(Event::Original(true)));

    for (side, raw, suffix) in [
        (false, request, b"Caf\xe9".as_slice()),
        (true, response, b"\x80".as_slice()),
    ] {
        let path = dir
            .path()
            .join(if side { "response.txt" } else { "request.txt" });
        let _ = app.update(M::Pane(side, Action::SelectAll));
        let task =
            app.save_editor_text_with(Menu::Saved(side), std::future::ready(Some(path.clone())));
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(iced_runtime::Action::Output(message)) = stream.next().await else {
            panic!("expected text export completion");
        };
        let _ = app.update(message);
        let mut expected = crate::message_view::sections(raw).0.as_bytes().to_vec();
        expected.extend_from_slice(suffix);
        assert_eq!(std::fs::read(path).unwrap(), expected);
    }
}

#[tokio::test]
async fn paste_file_decodes_text_using_the_http_drafts_declared_charset() {
    use iced::futures::StreamExt;
    use iced_runtime::Action;

    let dir = tempdir().unwrap();
    let path = dir.path().join("snippet.txt");
    std::fs::write(&path, b"Caf\xe9 \x80").unwrap();

    for (charset, expected) in [("ISO-8859-1", "Café \u{80}"), ("windows-1252", "Café €")] {
        let mut app = sample();
        app.open_draft(0);
        app.project.drafts[0] = format!(
            "POST / HTTP/1.1\r\nContent-Type: text/plain; charset=\"{charset}\"\r\n\r\nreplace"
        );
        app.load_draft_view();
        view(&mut app, crate::message_view::Action::BodyOnly);
        app.edit_draft(text_editor::Action::SelectAll);

        let task = app.paste_file_with(std::future::ready(Some(path.clone())));
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(Action::Output(message)) = stream.next().await else {
            panic!("expected file paste completion");
        };
        let _ = app.update(message);
        assert_eq!(app.editors[0].text(), expected);
        assert!(app.project.drafts[0].ends_with(expected));
        assert!(app.project.drafts[0].contains(charset));
    }
}

#[tokio::test]
async fn paste_text_file_replaces_selection_and_ignores_completion_after_switching_tabs() {
    use iced::futures::StreamExt;
    use iced_runtime::Action;

    let dir = tempdir().unwrap();
    let path = dir.path().join("snippet.txt");
    std::fs::write(&path, "Café").unwrap();
    let mut app = sample();
    app.open_draft(0);
    app.edit_draft(text_editor::Action::SelectAll);

    for switch in [false, true] {
        let task = app.paste_file_with(std::future::ready(Some(path.clone())));
        if switch {
            app.open_draft(1);
            app.open_draft(0);
        }
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(Action::Output(message)) = stream.next().await else {
            panic!("expected file paste completion");
        };
        let _ = app.update(message);
        if !switch {
            assert_eq!(app.project.drafts[0], "Café");
            let _ = app.update(M::DraftAction(Event::Undo(false)));
        }
        assert_eq!(app.project.drafts, ["alpha", "beta", "gamma"]);
    }
}

#[test]
fn close_tab_preserves_the_last_visible_request_even_with_a_folded_group() {
    let mut app = sample();
    group(&mut app);
    run(&mut app, C::Toggle(0));
    assert_eq!(app.editors[0].text(), "beta");

    let _ = app.update(M::DraftAction(Event::Close));

    assert_eq!(app.project.drafts, ["alpha", "gamma", "beta"]);
    assert_eq!(app.editors[0].text(), "beta");
    assert!(app.drafts.closed.is_empty());
    assert!(app.group(0).unwrap().collapsed);
}

#[test]
fn duplicate_http_tab_copies_the_draft_and_target_without_inheriting_the_recording() {
    for (override_target, expected_target) in [
        (None, "https://docs.invalid"),
        (
            Some("https://draft.invalid:8443"),
            "https://draft.invalid:8443",
        ),
    ] {
        let mut app = sample();
        app.open_draft(0);
        let _ = app.update(M::DraftAction(Event::Rename("Original tab".into())));
        app.project.draft_info[0].target_origin = override_target.map(str::to_owned);
        let request = "GET /edited HTTP/1.1\r\nHost: docs.invalid\r\n\r\n";
        app.project.drafts[0] = request.into();
        app.load_draft_view();
        let _ = app.update(M::DraftAction(Event::Original(true)));

        let _ = app.update(M::DraftAction(Event::Duplicate));

        let copy = &app.project.draft_info[app.draft];
        assert_eq!(app.draft_source(), None);
        assert_eq!(copy.target_origin.as_deref(), Some(expected_target));
        assert_eq!(app.tab_name(app.draft), "4");
        assert_eq!(app.project.drafts[app.draft], request);
        assert_eq!(app.editors[0].text(), request);
        assert_eq!(app.project.draft_info[0].source, Some(0));
        assert_eq!(app.tab_name(0), "Original tab");
    }
}

#[test]
fn new_websocket_draft_suggests_and_saves_a_local_url() {
    let mut app = App::default();
    app.create_draft("GET /notes HTTP/1.1\r\n\r\n".into(), None);
    app.project.draft_info[0].target_origin = Some("https://docs.invalid:8443".into());

    run(&mut app, C::NewSocket);
    assert_eq!(app.popup, Some(Popup::Draft(D::SocketTarget)));
    assert_eq!(app.drafts.strip.text, "wss://docs.invalid:8443/");
    assert!(app.project.draft_info[1].socket_url.is_none());
    run(&mut app, C::SetText("https://docs.invalid/chat".into()));
    run(&mut app, C::SaveSocketTarget);
    assert_eq!(app.popup, Some(Popup::Draft(D::SocketTarget)));
    assert!(app.project.draft_info[1].socket_url.is_none());

    let url = "wss://other.invalid/chat?q=a%2Fb";
    run(&mut app, C::SetText(url.into()));
    run(&mut app, C::SaveSocketTarget);
    assert!(app.popup.is_none());
    assert!(app.project.entries.is_empty());
    assert_eq!(app.project.drafts[1], "");

    let dir = tempdir().unwrap();
    let path = dir.path().join("socket-target.osrust");
    app.project.save(&path).unwrap();
    let restored = kibo::Project::load(&path).unwrap();
    assert_eq!(restored.draft_info[1].socket_url.as_deref(), Some(url));
    assert!(restored.draft_info[1].recorded_frame.is_none());
}

#[test]
fn configuring_repeater_target_persists_the_origin_without_rewriting_the_request() {
    let mut app = App::default();
    let raw = "POST /notes HTTP/1.1\r\nHost: docs.invalid\r\n\r\nnew";
    app.create_draft(raw.into(), None);
    app.dirty = false;
    run(&mut app, C::Show(D::Target));
    assert_eq!(app.drafts.strip.text, "docs.invalid");
    assert_eq!(app.drafts.strip.target_port, "80");
    run(&mut app, C::TargetHttps(true));
    assert_eq!(app.drafts.strip.target_port, "443");
    run(&mut app, C::SetText("other.invalid".into()));
    run(&mut app, C::TargetPort("not a port".into()));
    run(&mut app, C::SaveTarget);
    assert_eq!(app.popup, Some(Popup::Draft(D::Target)));
    assert!(app.project.draft_info[0].target_origin.is_none());
    assert!(!app.dirty);
    run(&mut app, C::TargetPort("8443".into()));
    run(&mut app, C::SaveTarget);
    assert!(app.popup.is_none());
    assert!(app.dirty);
    assert_eq!(app.project.drafts, [raw]);
    assert!(app.project.entries.is_empty());

    run(&mut app, C::Show(D::Target));
    assert_eq!(app.drafts.strip.text, "other.invalid");
    assert!(app.drafts.strip.target_https);
    assert_eq!(app.drafts.strip.target_port, "8443");
    run(&mut app, C::SetText("cancelled.invalid".into()));
    let _ = app.update(M::Dismiss);
    run(&mut app, C::SaveTarget);

    let dir = tempdir().unwrap();
    let path = dir.path().join("configured-target.osrust");
    app.project.save(&path).unwrap();
    let restored = kibo::Project::load(&path).unwrap();
    assert_eq!(restored.drafts, [raw]);
    assert_eq!(
        restored.draft_info[0].target_origin.as_deref(),
        Some("https://other.invalid:8443")
    );
}

#[test]
fn draft_item_only_pairs_a_recorded_response_with_the_same_target() {
    use crate::edit_menu::Menu;

    let mut app = sample();
    app.open_draft(0);
    let request = "GET /notes HTTP/1.1\r\nHost: docs.invalid\r\n\r\n";
    let response = "HTTP/1.1 200 OK\r\n\r\nrecorded";
    app.project.entries[0].request = request.into();
    app.project.entries[0].response = response.into();
    app.project.drafts[0] = request.into();

    assert_eq!(
        app.editor_item_parts(Menu::Draft),
        Some((request, response))
    );
    app.project.draft_info[0].target_origin = Some("https://docs.invalid:8443".into());
    assert_eq!(app.editor_item_parts(Menu::Draft), Some((request, "")));
    assert_eq!(
        app.editor_item_parts(Menu::Saved(true)),
        Some((request, response))
    );

    app.project.draft_info[0].target_origin = Some("https://docs.invalid".into());
    assert_eq!(
        app.editor_item_parts(Menu::Draft),
        Some((request, response))
    );
}

#[tokio::test]
async fn copy_repeater_links_resolves_against_the_recorded_request_url() {
    use crate::edit_menu::{Command, Menu};
    use iced::futures::StreamExt;
    use iced_runtime::{Action, clipboard};

    let mut app = sample();
    app.open_draft(0);
    app.project.entries[0].request = "GET /docs/index HTTP/1.1\r\n\r\n".into();
    app.project.entries[0].response = concat!(
        "HTTP/1.1 200 OK\r\n\r\n",
        "<a href='guide.html'><a href='guide.html'><img src='/logo.png'>",
    )
    .into();
    app.project.drafts[0] = "GET /draft/index HTTP/1.1\r\n\r\n".into();

    app.popup = Some(Popup::Editor(Menu::Draft));
    let task = app.update(M::EditMenu(Command::CopyRepeaterLinks));
    if let Some(mut stream) = iced_runtime::task::into_stream(task) {
        while let Some(action) = stream.next().await {
            assert!(!matches!(action, Action::Clipboard(_)));
        }
    }

    app.popup = Some(Popup::Editor(Menu::Saved(true)));
    let task = app.update(M::EditMenu(Command::CopyRepeaterLinks));
    let mut stream = iced_runtime::task::into_stream(task).expect("clipboard task");
    while let Some(action) = stream.next().await {
        if let Action::Clipboard(clipboard::Action::Write { contents, .. }) = action {
            assert_eq!(
                contents,
                "https://docs.invalid/docs/guide.html\nhttps://docs.invalid/logo.png"
            );
            return;
        }
    }
    panic!("expected clipboard write");
}

#[tokio::test]
async fn save_item_exports_full_draft_without_pairing_it_with_an_old_response() {
    use crate::edit_menu::Menu;
    use iced::futures::StreamExt;

    let mut app = sample();
    app.open_draft(0);
    let edited = "POST /notes HTTP/1.1\r\nHost: docs.invalid\r\n\r\nnew";
    let recorded = "GET /notes HTTP/1.1\r\nHost: docs.invalid\r\n\r\n";
    let response = "HTTP/1.1 200 OK\r\n\r\nold";
    app.project.drafts[0] = edited.into();
    app.project.entries[0].request = recorded.into();
    app.project.entries[0].response = response.into();
    app.load_draft_view();
    view(&mut app, crate::message_view::Action::BodyOnly);
    let dir = tempdir().unwrap();

    for (name, menu, expected) in [
        ("draft.txt", Menu::Draft, edited.to_owned()),
        (
            "recorded.txt",
            Menu::Saved(true),
            format!("{recorded}\n\n{response}"),
        ),
    ] {
        let path = dir.path().join(name);
        let task = app.export_editor_item_with(menu, std::future::ready(Some(path.clone())));
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        let Some(iced_runtime::Action::Output(message)) = stream.next().await else {
            panic!("expected export completion");
        };
        let _ = app.update(message);
        assert_eq!(std::fs::read(&path).unwrap(), expected.as_bytes());
    }
}

#[test]
fn repeater_add_to_site_map_records_the_draft_and_saved_pair_separately() {
    use crate::edit_menu::{Command, Menu};

    let mut app = sample();
    app.open_draft(0);
    let original_count = app.project.entries.len();
    let recorded = "GET /a HTTP/1.1\r\nHost: docs.invalid\r\n\r\n";
    let response = "HTTP/1.1 200 OK\r\n\r\nold";
    let edited = "POST /offline-note HTTP/1.1\r\nHost: docs.invalid\r\n\r\nnew";
    app.project.entries[0].request = recorded.into();
    app.project.entries[0].response = response.into();
    app.project.drafts[0] = edited.into();
    app.load_draft_view();
    view(&mut app, crate::message_view::Action::BodyOnly);
    app.dirty = false;

    for menu in [Menu::Draft, Menu::Saved(true)] {
        app.popup = Some(Popup::Editor(menu));
        let _ = app.update(M::EditMenu(Command::AddRepeaterItemToSiteMap));
    }
    assert_eq!(app.project.entries.len(), original_count + 2);
    let draft = &app.project.entries[original_count];
    assert_eq!(draft.request, edited);
    assert_eq!(draft.method, "POST");
    assert_eq!(draft.url.as_str(), "https://docs.invalid/offline-note");
    assert!(draft.response.is_empty());
    assert_eq!(draft.status, 0);
    let saved = &app.project.entries[original_count + 1];
    assert_eq!(saved.request, recorded);
    assert_eq!(saved.response, response);
    assert_eq!(saved.status, 200);
    assert_eq!(app.project.entries[0].response, response);
    assert_eq!(app.project.drafts[0], edited);
    assert_eq!(app.draft_source(), Some(0));
    assert!(app.dirty);

    let _ = app.update(M::Go(Tab::Target, 0));
    app.search = "offline-note".into();
    assert_eq!(app.filtered(), [original_count]);

    let dir = tempdir().unwrap();
    let path = dir.path().join("repeater-map.osrust");
    app.project.save(&path).unwrap();
    let restored = kibo::Project::load(&path).unwrap();
    assert_eq!(restored.entries[original_count].request, edited);
    assert_eq!(restored.entries[original_count + 1].response, response);
}

#[test]
fn repeater_add_to_site_map_requires_an_http_target() {
    use crate::edit_menu::{Command, Menu};
    let mut app = App::default();
    app.create_draft("GET /notes HTTP/1.1\r\n\r\n".into(), None);

    for target in [None, Some("file:///notes".into())] {
        app.project.draft_info[0].target_origin = target;
        app.dirty = false;
        app.popup = Some(Popup::Editor(Menu::Draft));
        let _ = app.update(M::EditMenu(Command::AddRepeaterItemToSiteMap));
        assert!(app.project.entries.is_empty());
        assert!(!app.dirty);
    }
}

#[tokio::test]
async fn copy_prettified_keeps_the_full_http_request_in_body_view() {
    use crate::edit_menu::{Command, Menu};
    use iced::futures::StreamExt;
    use iced_runtime::{Action, clipboard};

    let raw = "POST /notes HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"note\":1}";
    let mut app = App::default();
    app.create_draft(raw.into(), None);
    view(&mut app, crate::message_view::Action::BodyOnly);
    assert_eq!(app.editors[0].text(), "{\"note\":1}");
    app.edit_draft(text_editor::Action::SelectAll);
    app.popup = Some(Popup::Editor(Menu::Draft));

    let task = app.update(M::EditMenu(Command::Pretty));
    let mut stream = iced_runtime::task::into_stream(task).unwrap();
    while let Some(action) = stream.next().await {
        if let Action::Clipboard(clipboard::Action::Write { contents, .. }) = action {
            assert!(contents.starts_with("POST /notes HTTP/1.1"));
            assert!(contents.contains("Content-Type: application/json"));
            assert!(contents.contains("\n  \"note\":1\n"));
            assert_eq!(app.project.drafts, [raw]);
            return;
        }
    }
    panic!("expected clipboard write");
}

#[tokio::test]
async fn repeater_copy_url_uses_the_draft_or_recorded_request_not_the_visible_projection() {
    use crate::edit_menu::{Command, Menu};
    use iced::futures::StreamExt;
    use iced_runtime::{Action, clipboard};

    let mut app = sample();
    app.open_draft(0);
    app.project.drafts[0] = "POST /edited?q=a%20b HTTP/1.1\r\n\r\nexample".into();
    app.project.draft_info[0].target_origin = Some("https://draft.invalid:8443".into());
    app.load_draft_view();
    view(&mut app, crate::message_view::Action::BodyOnly);

    for (menu, expected) in [
        (Menu::Draft, "https://draft.invalid:8443/edited?q=a%20b"),
        (Menu::Saved(true), "https://docs.invalid/a"),
    ] {
        app.popup = Some(Popup::Editor(menu));
        let task = app.update(M::EditMenu(Command::CopyRepeaterUrl));
        let mut stream = iced_runtime::task::into_stream(task).unwrap();
        loop {
            match stream.next().await {
                Some(Action::Clipboard(clipboard::Action::Write { contents, .. })) => {
                    assert_eq!(contents, expected);
                    break;
                }
                Some(_) => {}
                None => panic!("expected clipboard write"),
            }
        }
    }
}

#[tokio::test]
async fn paste_url_uses_the_clipboard_and_updates_request_and_target_together() {
    use iced::futures::StreamExt;
    use iced_runtime::{Action, clipboard};

    let mut app = sample();
    app.open_draft(1);
    app.popup = Some(Popup::Editor(crate::edit_menu::Menu::Draft));
    let task = app.update(M::EditMenu(crate::edit_menu::Command::PasteAddress));
    let mut stream = iced_runtime::task::into_stream(task).unwrap();
    let Some(Action::Clipboard(clipboard::Action::Read { channel, .. })) = stream.next().await
    else {
        panic!("expected clipboard read");
    };
    channel
        .send(Some(" https://docs.invalid:8443/a%20b?x=1#local ".into()))
        .unwrap();
    let Some(Action::Output(message)) = stream.next().await else {
        panic!("expected clipboard completion");
    };
    let _ = app.update(message);
    assert_eq!(
        app.project.drafts[1],
        "GET /a%20b?x=1 HTTP/1.1\r\nHost: docs.invalid:8443\r\n\r\n"
    );
    let origin = Some("https://docs.invalid:8443");
    assert_eq!(app.project.draft_info[1].target_origin.as_deref(), origin);

    let _ = app.update(M::DraftAction(Event::Undo(false)));
    assert_eq!(app.project.drafts[1], "beta");
    assert!(app.project.draft_info[1].target_origin.is_none());
    let _ = app.update(M::DraftAction(Event::Undo(true)));
    assert_eq!(app.project.draft_info[1].target_origin.as_deref(), origin);
    let dir = tempdir().unwrap();
    let path = dir.path().join("target.osrust");
    app.project.save(&path).unwrap();
    let restored = kibo::Project::load(&path).unwrap();
    assert_eq!(restored.draft_info[1].target_origin.as_deref(), origin);
}

#[tokio::test]
async fn delayed_paste_address_does_not_overwrite_either_tab_after_switching() {
    use iced::futures::StreamExt;
    use iced_runtime::{Action, clipboard};

    let mut app = sample();
    app.open_draft(0);
    app.popup = Some(Popup::Editor(crate::edit_menu::Menu::Draft));
    let task = app.update(M::EditMenu(crate::edit_menu::Command::PasteAddress));
    let mut stream = iced_runtime::task::into_stream(task).unwrap();
    let Some(Action::Clipboard(clipboard::Action::Read { channel, .. })) = stream.next().await
    else {
        panic!("expected clipboard read");
    };
    app.open_draft(1);
    channel.send(Some("docs.invalid".into())).unwrap();
    let message = loop {
        match stream.next().await {
            Some(Action::Output(
                message @ M::EditMenu(crate::edit_menu::Command::AddressPasted(..)),
            )) => break message,
            Some(_) => {}
            None => panic!("expected clipboard completion"),
        }
    };
    let _ = app.update(message);
    assert_eq!(app.project.drafts, ["alpha", "beta", "gamma"]);
}

#[test]
fn editor_comparison_uses_full_snapshots_without_saving_comparer_items() {
    use crate::edit_menu::Menu;

    let mut app = sample();
    app.open_draft(0);
    let recorded = "POST /notes HTTP/1.1\r\nHost: docs.invalid\r\n\r\nold";
    let edited = "POST /notes HTTP/1.1\r\nHost: docs.invalid\r\n\r\nnew";
    app.project.entries[0].request = recorded.into();
    app.project.drafts[0] = edited.into();
    app.load_draft_view();
    view(&mut app, crate::message_view::Action::BodyOnly);
    app.dirty = false;

    let (original, _) = app.editor_item_parts(Menu::Saved(false)).unwrap();
    let (current, _) = app.editor_item_parts(Menu::Draft).unwrap();
    let comparison = crate::comparer::Comparison::snapshots(
        original.as_bytes(),
        current.as_bytes(),
        "Editor snapshots",
        app.comparer.sync,
    );
    let _ = app.open_comparison(comparison);
    assert_eq!(app.tab, Tab::Repeater);
    assert!(app.project.comparer_items.is_empty());
    assert!(!app.dirty);
    assert_eq!(app.comparisons.len(), 1);

    app.open_draft(1);
    app.project.drafts[0] = "later edit".into();
    let result = app.comparisons.values().next().unwrap();
    assert_eq!(result.copy_text(0), recorded);
    assert_eq!(result.copy_text(1), edited);
}

#[test]
fn restoring_the_recorded_request_is_undoable_and_keeps_the_capture_read_only() {
    let mut app = sample();
    app.open_draft(0);
    view(
        &mut app,
        crate::message_view::Action::Mode(crate::message_view::Mode::Raw),
    );
    app.project.entries[0].request = "POST /notes HTTP/1.1\r\n\r\nCafé".into();
    let original = app.project.entries[0].request.clone();
    let _ = app.update(M::DraftAction(Event::Original(true)));

    let _ = app.update(M::DraftAction(Event::RestoreRecorded));
    assert!(!app.drafts.original);
    assert_eq!(app.project.drafts[0], original);
    assert_eq!(app.editors[0].text(), original);
    assert_eq!(app.draft_source(), Some(0));

    let _ = app.update(M::DraftAction(Event::Undo(false)));
    assert_eq!(app.project.drafts[0], "alpha");
    let _ = app.update(M::DraftAction(Event::Undo(true)));
    assert_eq!(app.project.drafts[0], original);
    assert_eq!(app.project.entries[0].request, original);
    assert_eq!(app.project.drafts[1], "beta");
}

#[test]
fn restoring_does_not_replace_a_draft_when_it_cannot_keep_an_undo_snapshot() {
    let mut app = sample();
    app.open_draft(0);
    let large = "x".repeat(128 * 1024 + 1);
    app.project.drafts[0] = large.clone();
    let _ = app.update(M::DraftAction(Event::Original(true)));
    app.dirty = false;

    let _ = app.update(M::DraftAction(Event::RestoreRecorded));
    assert_eq!(app.project.drafts[0], large);
    assert!(app.drafts.original);
    assert!(!app.dirty);
    assert!(app.status.contains("too large"));
}

#[test]
fn repeater_exposes_one_clean_blank_tab_when_the_intro_is_dismissed_or_disabled() {
    for hidden in [false, true] {
        let mut app = App::default();
        app.settings.store.current.hide_repeater_intro = hidden;
        let _ = app.update(M::Select(Tab::Repeater));
        if !hidden {
            assert!(app.showing_tool_intro());
            let _ = app.update(M::Tool(crate::tools::Event::CloseIntro { never: false }));
        }
        assert!(!app.showing_tool_intro());
        assert_eq!(app.project.drafts, [""]);
        assert_eq!(app.tab_name(0), "1");
        assert!(!app.socket_tab());
        assert!(!app.dirty);

        let _ = app.update(M::Select(Tab::Proxy));
        let _ = app.update(M::Select(Tab::Repeater));
        assert_eq!(app.project.drafts, [""]);
        assert!(!app.dirty);
    }
}

#[test]
fn first_recorded_request_reuses_a_blank_http_tab_and_the_second_opens_a_tab() {
    let mut app = App {
        project: kibo::Project {
            entries: sample().project.entries,
            ..Default::default()
        },
        ..Default::default()
    };
    let _ = app.update(M::NewDraft(String::new()));
    let first = app.project.draft_info[0].number;

    let _ = app.update(M::Traffic(traffic::Event::ToRepeater(0)));
    assert_eq!(app.tab, Tab::Repeater);
    assert_eq!(app.project.drafts, [app.project.entries[0].request.clone()]);
    assert_eq!(app.project.draft_info[0].number, first);
    assert_eq!(app.draft_source(), Some(0));
    assert!(app.drafts.closed.is_empty());

    let _ = app.update(M::Traffic(traffic::Event::ToRepeater(1)));
    assert_eq!(app.project.drafts.len(), 2);
    assert_eq!(app.project.draft_info[0].source, Some(0));
    assert_eq!(app.draft_source(), Some(1));

    run(&mut app, C::Close(Close::All, 0));
    let blank = app.project.draft_info[0].number;
    let _ = app.update(M::Traffic(traffic::Event::ToRepeater(1)));
    assert_eq!(app.project.drafts.len(), 1);
    assert_eq!(app.project.draft_info[0].number, blank);
    assert_eq!(app.draft_source(), Some(1));
}

#[test]
fn recorded_request_reuses_the_only_visible_blank_tab_without_unfolding_groups() {
    let mut app = sample();
    group(&mut app);
    run(&mut app, C::Toggle(0));
    assert_eq!(app.draft, 2);
    app.project.drafts[2].clear();
    app.load_draft_view();
    let blank_number = app.project.draft_info[2].number;

    let _ = app.update(M::Traffic(traffic::Event::ToRepeater(1)));

    assert_eq!(
        app.project.drafts,
        ["alpha", "gamma", &app.project.entries[1].request]
    );
    assert_eq!(app.draft, 2);
    assert_eq!(app.project.draft_info[2].number, blank_number);
    assert_eq!(app.draft_source(), Some(1));
    assert!(app.group(0).unwrap().collapsed);
    assert!(app.drafts.closed.is_empty());
}

#[test]
fn recorded_request_opens_a_new_tab_when_the_empty_draft_has_a_target() {
    let mut app = App::default();
    let mut project = sample().project;
    project.drafts = vec![String::new()];
    project.draft_info = vec![Info {
        target_origin: Some("https://draft.invalid:8443".into()),
        ..Default::default()
    }];
    app.replace(project, "existing draft".into());

    let _ = app.update(M::Traffic(traffic::Event::ToRepeater(0)));

    assert_eq!(app.project.drafts, ["", &app.project.entries[0].request]);
    assert_eq!(app.draft, 1);
    assert_eq!(app.draft_source(), Some(0));
    assert_eq!(app.project.draft_info[1].target_origin, None);
    assert_eq!(app.project.draft_info[0].source, None);
    assert_eq!(
        app.project.draft_info[0].target_origin.as_deref(),
        Some("https://draft.invalid:8443")
    );
}

#[test]
fn recorded_request_keeps_existing_work_and_blank_websocket_tabs() {
    let project = sample().project;
    for websocket in [false, true] {
        let mut app = App {
            project: kibo::Project {
                entries: project.entries.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        if websocket {
            app.create_socket_draft(String::new());
        } else {
            let _ = app.update(M::NewDraft("keep this draft".into()));
        }
        let original = app.project.drafts[0].clone();
        let _ = app.update(M::Traffic(traffic::Event::ToRepeater(0)));
        assert_eq!(app.project.drafts.len(), 2);
        assert_eq!(app.project.drafts[0], original);
        assert_eq!(app.project.draft_info[0].websocket, websocket);
        assert_eq!(app.draft_source(), Some(0));
    }
}

#[tokio::test]
async fn exported_saved_exchange_survives_tab_switch_without_including_draft_edits() {
    use crate::edit_menu::Menu;
    use iced::futures::StreamExt;

    let dir = tempdir().unwrap();
    let path = dir.path().join("saved.txt");
    let mut app = sample();
    let _ = app.update(M::Go(Tab::Repeater, 0));
    app.open_draft(0);
    app.project.entries[0].request = "GET /captured HTTP/1.1\r\n\r\n".into();
    app.project.entries[0].response = "HTTP/1.1 200 OK\r\n\r\nCafé".into();

    let task =
        app.export_editor_item_with(Menu::Saved(false), std::future::ready(Some(path.clone())));
    app.open_draft(1);
    let mut stream = iced_runtime::task::into_stream(task).unwrap();
    let Some(iced_runtime::Action::Output(message)) = stream.next().await else {
        panic!("missing export completion");
    };
    let _ = app.update(message);
    assert!(app.status.starts_with("Saved item to "));
    assert_eq!(app.draft, 1);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        "GET /captured HTTP/1.1\r\n\r\n\n\nHTTP/1.1 200 OK\r\n\r\nCafé".as_bytes()
    );

    app.open_draft(0);
    let task =
        app.export_editor_item_with(Menu::Saved(false), std::future::ready(Some(path.clone())));
    let mut stream = iced_runtime::task::into_stream(task).unwrap();
    let Some(iced_runtime::Action::Output(message)) = stream.next().await else {
        panic!("missing export failure");
    };
    let _ = app.update(message);
    assert!(app.status.starts_with("Could not save item: "));
    assert!(std::fs::read(&path).unwrap().ends_with("Café".as_bytes()));
}

#[test]
fn highlighting_survives_unicode_edits_and_stops_in_raw_mode() {
    use iced::advanced::text::Highlighter as _;
    let syntax =
        crate::message_view::Syntax::new("GET / HTTP/1.1\r\nHost: local\r\n\r\n", "", false);
    let mut colors = appearance::Highlight::new(&Some(syntax));
    let line = "GET /?title=Café&lang=id HTTP/1.1";
    let tokens = colors
        .highlight_line(line)
        .map(|(r, _)| &line[r])
        .collect::<Vec<_>>();
    assert_eq!(tokens, ["title", "Café", "lang", "id"]);
    assert_eq!(colors.highlight_line("Host: local").next().unwrap().0, 0..4);
    colors.change_line(0);
    assert_eq!(colors.highlight_line(line).count(), 4);
    colors.update(&None);
    assert_eq!(colors.highlight_line(line).count(), 0);
}

#[test]
fn draft_search_selects_matches_after_mixed_line_endings() {
    let raw = "Café\rTea\r\nTEA\n\rtea";
    let mut app = App::default();
    app.create_draft(raw.into(), None);
    let _ = app.update(M::DraftAction(Event::Find("tea".into())));

    for (forward, expected) in [(true, "Tea"), (true, "TEA"), (true, "tea"), (false, "TEA")] {
        let _ = app.update(M::DraftAction(Event::Next(forward)));
        assert_eq!(app.editors[0].selection().as_deref(), Some(expected));
    }
    assert_eq!(app.project.drafts, [raw]);
}

#[tokio::test]
async fn draft_search_navigation_returns_focus_to_the_matching_text() {
    use crate::message_view::{Action, Mode};
    use iced::advanced::widget::operation::{Operation, Outcome, black_box, focusable};
    use iced::futures::StreamExt;
    use iced_runtime::{Action as Effect, UserInterface, user_interface::Cache};

    let mut app = App::default();
    app.create_draft("Café and tea".into(), None);
    view(&mut app, Action::Mode(Mode::Raw));
    view(&mut app, Action::Find("missing".into()));
    let no_match = app.update(M::Pane(false, Action::Next(true)));
    assert!(iced_runtime::task::into_stream(no_match).is_none());
    view(&mut app, Action::Find("tea".into()));
    let focus_query = app.update(M::FindDraft);
    let focus_match = app.update(M::Pane(false, Action::Next(true)));
    assert_eq!(app.editors[0].selection().as_deref(), Some("tea"));

    let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
    let mut tree = UserInterface::build(
        app.window_view(app.main_window),
        iced::Size::new(app.width / app.zoom, app.height / app.zoom),
        Cache::new(),
        &mut renderer,
    );
    for (task, target) in [(focus_query, "draft-query"), (focus_match, "draft-editor")] {
        let mut actions = iced_runtime::task::into_stream(task).expect("expected focus task");
        while let Some(Effect::Widget(mut op)) = actions.next().await {
            tree.operate(&renderer, op.as_mut());
            let _ = op.finish();
        }
        let mut focused = focusable::is_focused(target.into());
        tree.operate(&renderer, &mut black_box(&mut focused));
        assert!(matches!(focused.finish(), Outcome::Some(true)), "{target}");
    }
}

#[test]
fn numbers_follow_drafts_across_grouping_search_close_reopen_and_save() {
    let mut app = sample();
    group(&mut app);
    assert_eq!([0, 1, 2].map(|i| app.tab_name(i)), ["1", "3", "2"]);
    run(&mut app, C::Show(D::Search));
    run(&mut app, C::SetText("2".into()));
    assert_eq!(app.find_tabs(), [2]);
    run(&mut app, C::Search);
    assert_eq!(app.editors[0].text(), "beta");
    let _ = app.update(M::DraftAction(Event::Duplicate));
    assert_eq!(app.tab_name(app.draft), "4");
    let _ = app.update(M::DraftAction(Event::Close));
    let _ = app.update(M::DraftAction(Event::Reopen));
    assert_eq!(app.tab_name(app.draft), "4");
    let _ = app.update(M::DraftAction(Event::Close));
    let folder = tempdir().unwrap();
    let path = folder.path().join("tabs.osrust");
    app.project.save(&path).unwrap();
    app.replace(kibo::Project::load(&path).unwrap(), "restored".into());
    assert_eq!([0, 1, 2].map(|i| app.tab_name(i)), ["1", "3", "2"]);
    app.create_socket_draft("message".into());
    assert_eq!(app.tab_name(app.draft), "WS 5");
}

#[test]
fn legacy_drafts_keep_their_original_numbers_after_reordering() {
    let mut app = App::default();
    let project = kibo::Project {
        drafts: vec!["one".into(), "two".into()],
        ..Default::default()
    };
    app.replace(project, "legacy".into());
    assert!(!app.dirty);
    let _ = app.update(M::DraftAction(Event::Move(true)));
    assert_eq!(app.tab_name(0), "2");
    assert_eq!(app.tab_name(1), "1");
    app.create_draft("three".into(), None);
    assert_eq!(app.tab_name(2), "3");
}

#[test]
fn switching_tabs_preserves_independent_history_selection_and_search() {
    use crate::message_view::{Action, Mode};
    let mut app = sample();
    app.open_draft(0);
    view(&mut app, Action::Mode(Mode::Raw));
    view(&mut app, Action::Find("ph".into()));
    view(&mut app, Action::Next(true));
    assert_eq!(app.editors[0].selection().as_deref(), Some("ph"));
    app.open_draft(1);
    assert!(app.drafts.pane.query.is_empty());
    app.edit_draft(text_editor::Action::Edit(text_editor::Edit::Insert('!')));
    let edited = app.editors[0].text();
    assert_ne!(edited, "beta");
    app.open_draft(0);
    assert_eq!(app.drafts.pane.options.mode, Mode::Raw);
    assert_eq!(app.drafts.pane.matches.active, Some(0));
    assert_eq!(app.editors[0].selection().as_deref(), Some("ph"));
    app.edit_draft(text_editor::Action::Edit(text_editor::Edit::Insert('Z')));
    assert_eq!(app.project.drafts[0], "alZa");
    app.open_draft(1);
    let _ = app.update(M::DraftAction(Event::Undo(false)));
    assert_eq!(app.project.drafts, ["alZa", "beta", "gamma"]);
    app.open_draft(0);
    let _ = app.update(M::DraftAction(Event::Undo(false)));
    assert_eq!(app.project.drafts, ["alpha", "beta", "gamma"]);
    app.open_draft(1);
    let _ = app.update(M::DraftAction(Event::Undo(true)));
    assert_eq!(app.editors[0].text(), edited);
}

#[test]
fn inactive_editors_follow_group_reorder_fold_move_and_close() {
    let mut app = sample();
    for (index, name) in ["alpha", "beta", "gamma"].into_iter().enumerate() {
        app.open_draft(index);
        let _ = app.update(M::DraftAction(Event::Find(name.into())));
    }
    group(&mut app);
    run(&mut app, C::Toggle(0));
    assert_eq!(app.drafts.pane.query, "beta");
    run(&mut app, C::Toggle(0));
    app.open_draft(0);
    assert_eq!(app.drafts.pane.query, "alpha");
    let _ = app.update(M::DraftAction(Event::Move(true)));
    app.open_draft(0);
    assert_eq!(app.drafts.pane.query, "gamma");
    run(&mut app, C::Join(None));
    app.open_draft(0);
    assert_eq!(app.drafts.pane.query, "alpha");
    let _ = app.update(M::DraftAction(Event::Close));
    assert_eq!(app.drafts.pane.query, "gamma");
    assert_eq!(app.draft_source(), Some(1));
    run(&mut app, C::Close(Close::Left, 1));
    assert_eq!(app.drafts.pane.query, "beta");
    assert_eq!(app.draft_source(), None);
    app.replace(Default::default(), "clean".into());
    assert!(app.drafts.inactive.is_empty());
    assert!(app.drafts.pane.query.is_empty());
}

#[test]
fn joining_and_leaving_keep_group_order_and_search_reveals_folded_tabs() {
    let mut app = sample();
    run(&mut app, C::NewGroup(true));
    run(&mut app, C::SetText("Review".into()));
    run(&mut app, C::Check(1, true));
    run(&mut app, C::SaveGroup);
    app.open_draft(0);
    run(&mut app, C::Join(Some(1)));
    assert_eq!(app.project.drafts, ["beta", "gamma", "alpha"]);
    assert_eq!(app.draft, 2);
    assert_eq!(app.draft_source(), Some(0));
    app.open_draft(0);
    run(&mut app, C::Join(None));
    assert_eq!(app.project.drafts, ["gamma", "alpha", "beta"]);
    assert_eq!(app.draft, 2);
    assert_eq!(app.draft_source(), None);
    run(&mut app, C::Toggle(0));
    app.create_draft("visible".into(), None);
    app.open_draft(2);
    run(&mut app, C::Join(Some(0)));
    assert!(app.group(2).unwrap().collapsed);
    assert_eq!(app.draft, 3);
    assert_eq!(app.editors[0].text(), "visible");
    run(&mut app, C::Show(D::Search));
    let _ = app.move_tab_search(true);
    run(&mut app, C::Search);
    assert_eq!(app.draft, 1);
    assert!(!app.group(1).unwrap().collapsed);
    assert_eq!(app.draft_source(), Some(0));
}

fn view(app: &mut App, action: crate::message_view::Action) {
    let _ = app.update(M::Pane(false, action));
}

#[test]
fn editing_pretty_request_changes_only_the_selected_bytes() {
    use crate::message_view::{Action, Mode};
    let raw = "POST /notes HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"note\":\"Café\"}";
    let mut app = App::default();
    app.create_draft(raw.into(), None);
    view(&mut app, Action::Mode(Mode::Pretty));
    view(&mut app, Action::Find("Café".into()));
    view(&mut app, Action::Next(true));
    let _ = app.update(M::Edit(
        0,
        text_editor::Action::Edit(text_editor::Edit::Paste("Tea".to_owned().into())),
    ));
    let expected = raw.replace("Café", "Tea");
    assert_eq!(app.project.drafts, [expected]);
}

#[test]
fn draft_history_restores_body_selections_across_request_views() {
    use crate::message_view::{Action, Mode};
    let raw = "POST /notes HTTP/1.1\r\nHost: docs.invalid\r\n\r\nCafé tea";
    let mut app = App::default();
    app.create_draft(raw.into(), None);
    view(&mut app, Action::Mode(Mode::Raw));
    view(&mut app, Action::Find("tea".into()));
    view(&mut app, Action::Next(true));
    let _ = app.update(M::Edit(
        0,
        text_editor::Action::Edit(text_editor::Edit::Paste("coffee".to_owned().into())),
    ));

    view(&mut app, Action::BodyOnly);
    view(&mut app, Action::Find("coffee".into()));
    view(&mut app, Action::Next(true));
    let _ = app.update(M::DraftAction(Event::Undo(false)));
    assert_eq!(app.project.drafts, [raw]);
    assert_eq!(app.editors[0].selection().as_deref(), Some("tea"));

    view(&mut app, Action::BodyOnly);
    let _ = app.update(M::DraftAction(Event::Undo(true)));
    assert_eq!(app.project.drafts, [raw.replace("tea", "coffee")]);
    assert_eq!(app.editors[0].selection().as_deref(), Some("coffee"));
}

#[test]
fn request_views_preserve_wire_text_and_body_edits_keep_hidden_headers() {
    use crate::message_view::Action::*;
    let mut app = sample();
    let headers = "POST /log HTTP/1.1\r\nHost: app.invalid\r\n\r\n";
    let raw = format!("{headers}{{\"title\":\"Café\"}}");
    app.create_draft(raw.clone(), Some(0));
    app.dirty = false;
    view(&mut app, Mode(crate::message_view::Mode::Pretty));
    assert_eq!(app.editors[0].text(), raw);
    view(&mut app, Mode(crate::message_view::Mode::Raw));
    assert_eq!(app.editors[0].text(), raw);
    view(&mut app, BodyOnly);
    assert_eq!(app.editors[0].text(), "{\"title\":\"Café\"}");
    assert!(!app.dirty);
    view(&mut app, Find("café".into()));
    view(&mut app, Case);
    assert!(app.drafts.pane.matches.ranges.is_empty());
    view(&mut app, Case);
    view(&mut app, Next(true));
    assert_eq!(app.editors[0].selection().as_deref(), Some("Café"));
    app.edit_draft(text_editor::Action::Edit(text_editor::Edit::Paste(
        "Tea".to_owned().into(),
    )));
    assert_eq!(app.project.drafts[app.draft], raw.replace("Café", "Tea"));
    view(&mut app, BodyOnly);
    let _ = app.update(M::DraftAction(Event::Undo(false)));
    assert_eq!(app.project.drafts[app.draft], raw);
    assert_eq!(app.editors[0].text(), raw);
    assert_eq!(app.draft_source(), Some(0));
    assert_eq!(app.project.entries[0].status, 200);
}

#[test]
fn hex_edits_are_undoable_and_invalid_utf8_never_replaces_the_request() {
    use crate::message_view::{Action, Mode};
    let mut app = App::default();
    app.create_draft("GET /café HTTP/1.1\r\n\r\n".into(), None);
    let before = app.project.drafts[0].clone();
    app.dirty = false;
    view(&mut app, Action::Mode(Mode::Hex));
    let edit = |app: &mut App, i, value: &str| {
        for action in [
            Event::Byte(i),
            Event::HexInput(value.into()),
            Event::ApplyByte,
        ] {
            let _ = app.update(M::DraftAction(action));
        }
    };
    edit(&mut app, 0, "FF");
    assert_eq!(app.project.drafts[0], before);
    assert!(!app.dirty);
    edit(&mut app, 5, "43");
    assert_eq!(app.project.drafts[0], before.replace("café", "Café"));
    assert!(app.dirty);
    view(&mut app, Action::Mode(Mode::Raw));
    assert_eq!(app.editors[0].text(), app.project.drafts[0]);
    let _ = app.update(M::DraftAction(Event::Undo(false)));
    assert_eq!(app.project.drafts[0], before);
    view(&mut app, Action::Mode(Mode::Hex));
    let _ = app.update(M::DraftAction(Event::Undo(true)));
    assert_eq!(app.project.drafts[0], before.replace("café", "Café"));
}

fn sample() -> App {
    let project = kibo::Project::from_har(
        br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://docs.invalid/a"},"response":{"status":200}},
        {"request":{"method":"GET","url":"https://docs.invalid/b"},"response":{"status":204}}
    ]}}"#,
    )
    .unwrap();
    let mut app = App {
        project,
        ..App::default()
    };
    app.create_draft("alpha".into(), Some(0));
    app.create_draft("beta".into(), None);
    app.create_draft("gamma".into(), Some(1));
    app
}

fn run(app: &mut App, c: C) {
    let _ = app.update(send(c));
}

#[test]
fn history_menu_follows_the_toolbar_button_instead_of_the_tab_pointer() {
    let mut app = sample();
    app.go(Tab::Repeater, 0);
    app.width = 1200.;
    app.height = 900.;
    app.zoom = 1.5;
    app.drafts.pointer = iced::Point::new(720., 19.);
    let button = iced::Rectangle {
        x: 230.,
        y: 110.,
        width: 56.,
        height: 26.,
    };
    let tab = app.active_tab_id();
    for bottom in [false, true] {
        app.drafts.strip.bottom = bottom;
        run(&mut app, C::HistoryAt(tab, button));
        assert_eq!(app.popup, Some(Popup::Draft(D::HistoryMenu)));
        assert_eq!(app.tab_menu_position(D::HistoryMenu), Some((230., 141.)));
        app.popup = None;
    }
    app.open_draft((app.draft + 1) % app.project.drafts.len());
    run(&mut app, C::HistoryAt(tab, button));
    assert!(app.popup.is_none());
}

fn group(app: &mut App) {
    run(app, C::NewGroup(true));
    run(app, C::SetText("Docs".into()));
    run(app, C::Check(0, true));
    run(app, C::Color(12));
    run(app, C::SaveGroup);
}

#[test]
fn close_tab_shortcuts_follow_visible_neighbors() {
    let mut app = sample();
    group(&mut app);
    run(&mut app, C::Toggle(0));
    app.create_draft("delta".into(), None);
    app.open_draft(2);
    assert_eq!(app.editors[0].text(), "beta");
    assert!(app.group(0).unwrap().collapsed);
    assert!(app.tab_shortcut("Close tabs to the left").is_none());
    let close = app.tab_shortcut("Close tabs to the right").unwrap();
    let _ = app.update(close);

    assert_eq!(app.project.drafts, ["alpha", "gamma", "beta"]);
    assert!(app.group(0).unwrap().collapsed);
    assert!(app.tab_shortcut("Close tabs to the left").is_none());
    assert!(app.tab_shortcut("Close tabs to the right").is_none());
    assert!(app.tab_shortcut("Close other tabs").is_none());
}

#[test]
fn restarting_inline_rename_preserves_the_uncommitted_title() {
    let mut app = sample();
    let target = app.draft;
    app.dirty = false;

    run(&mut app, C::Show(D::Rename));
    run(&mut app, C::SetText("  Review headers  ".into()));
    run(&mut app, C::Show(D::Rename));
    assert!(!app.dirty);
    assert!(app.project.draft_info[target].name.is_empty());

    let _ = app.update(M::CommitTabName);
    assert_eq!(app.tab_name(target), "Review headers");
    assert!(app.dirty);
    assert!(app.popup.is_none());
}

#[test]
fn groups_keep_sources_and_active_editor_across_reorder_and_save() {
    let mut app = sample();
    group(&mut app);
    assert_eq!(app.project.drafts, ["alpha", "gamma", "beta"]);
    assert_eq!(app.draft, 1);
    assert_eq!(app.editors[0].text(), "gamma");
    assert_eq!(app.draft_source(), Some(1));
    assert_eq!(app.group(0), app.group(1));
    assert!(app.group(2).is_none());
    run(&mut app, C::Show(D::Rename));
    run(&mut app, C::SetText("Review headers".into()));
    run(&mut app, C::CommitName);
    run(&mut app, C::Toggle(0));
    assert!(matches!(app.draft_step(true), M::Draft(2)));
    let folder = tempdir().unwrap();
    let path = folder.path().join("drafts.osrust");
    app.project.save(&path).unwrap();
    app.replace(kibo::Project::load(&path).unwrap(), "restored".into());
    assert!(app.group(0).unwrap().collapsed);
    assert_eq!(app.group(1).unwrap().color, 12);
    assert_eq!(app.draft, 2);
    assert_eq!(app.editors[0].text(), "beta");
    app.go(Tab::Repeater, 0);
    run(&mut app, C::Show(D::Search));
    run(&mut app, C::SetText("HeAdERs".into()));
    run(&mut app, C::Search);
    assert_eq!(app.draft, 1);
    assert_eq!(app.tab_name(1), "Review headers");
    assert!(!app.group(0).unwrap().collapsed);
    assert_eq!(app.draft_source(), Some(1));
    run(&mut app, C::Ungroup(0));
    assert_eq!(app.group_heads().count(), 0);
    assert_eq!(app.project.entries[1].status, 204);
}

#[test]
fn invalid_groups_do_not_change_tab_order_and_existing_groups_can_be_edited() {
    let mut app = sample();
    group(&mut app);
    let before = app.project.draft_info.clone();
    run(&mut app, C::NewGroup(false));
    for name in [" ", "dOCS", "Notes"] {
        run(&mut app, C::SetText(name.into()));
        run(&mut app, C::SaveGroup);
        assert!(!app.drafts.strip.error.is_empty());
        assert_eq!(app.project.draft_info, before);
    }
    run(&mut app, C::EditGroup(0));
    run(&mut app, C::SetText("Notes".into()));
    run(&mut app, C::CheckAll);
    run(&mut app, C::SaveGroup);
    assert_eq!(app.group(2).unwrap().name, "Notes");
    run(&mut app, C::Join(None));
    assert!(app.group(app.draft).is_none());
    assert_eq!(app.editors[0].text(), "gamma");
    run(&mut app, C::Join(Some(0)));
    assert_eq!(app.group(0), app.group(app.draft));
    assert_eq!(app.draft_source(), Some(1));
}

#[test]
fn batch_close_retains_hidden_groups_and_preserves_the_surviving_editor() {
    let mut app = sample();
    group(&mut app);
    run(&mut app, C::Toggle(0));
    assert_eq!(app.draft, 2);
    assert_eq!(app.editors[0].text(), "beta");
    app.create_socket_draft("message".into());
    run(&mut app, C::Close(Close::Left, 3));
    assert_eq!(app.project.drafts, ["alpha", "gamma", "message"]);
    assert_eq!(app.draft, 2);
    assert!(app.socket_tab());
    assert_eq!(app.editors[0].text(), "message");
    run(&mut app, C::Close(Close::Group, 0));
    assert_eq!(app.project.drafts, ["message"]);
    let _ = app.update(M::DraftAction(Event::Reopen));
    assert_eq!(app.draft_source(), Some(1));
    assert_eq!(app.editors[0].text(), "gamma");
    let previous_counter = app.project.draft_counter;
    run(&mut app, C::Close(Close::All, 0));
    assert_eq!(app.project.drafts, [""]);
    assert_eq!(app.project.draft_info.len(), 1);
    let blank = &app.project.draft_info[0];
    assert!(blank.number > previous_counter);
    assert!(blank.group.is_none() && blank.source.is_none() && !blank.websocket);
    assert_eq!(app.draft, 0);
    assert_eq!(app.editors[0].text(), "");
    let _ = app.update(M::DraftAction(Event::Reopen));
    assert!(app.socket_tab());
    assert_eq!(app.editors[0].text(), "message");
}

#[test]
fn closing_the_only_visible_group_leaves_a_blank_tab_without_unfolding_other_groups() {
    let mut app = sample();
    group(&mut app);
    run(&mut app, C::Toggle(0));
    run(&mut app, C::NewGroup(true));
    run(&mut app, C::SetText("Visible".into()));
    run(&mut app, C::SaveGroup);
    assert_eq!(app.group(app.draft).unwrap().name, "Visible");
    let _ = app.update(M::DraftAction(Event::Find("beta".into())));

    let visible = app.draft;
    run(&mut app, C::Close(Close::Group, visible));

    assert_eq!(app.project.drafts, ["alpha", "gamma", ""]);
    assert_eq!(app.draft, 2);
    assert!(!app.draft_hidden());
    assert!(!app.socket_tab());
    assert!(app.drafts.pane.query.is_empty());
    assert!(app.group(0).unwrap().collapsed);
    let _ = app.update(M::DraftAction(Event::Reopen));
    assert_eq!(app.editors[0].text(), "beta");
    assert!(app.group(app.draft).is_none());
}

#[test]
fn closing_the_last_folded_group_leaves_a_blank_http_tab_and_keeps_reopen_history() {
    let mut app = sample();
    let previous = app.project.drafts.clone();
    run(&mut app, C::NewGroup(true));
    run(&mut app, C::CheckAll);
    run(&mut app, C::SaveGroup);
    run(&mut app, C::Toggle(0));
    assert!(app.draft_hidden());

    run(&mut app, C::Show(D::GroupMenu(0)));
    run(&mut app, C::Close(Close::Group, 0));
    assert_eq!(app.project.drafts, [""]);
    assert!(!app.draft_hidden());
    assert!(!app.socket_tab());
    assert!(app.group(0).is_none());
    assert!(app.popup.is_none());

    for expected in previous.iter().rev() {
        let _ = app.update(M::DraftAction(Event::Reopen));
        assert_eq!(&app.project.drafts[app.draft], expected);
        assert!(app.group(app.draft).is_none());
    }
}

#[test]
fn close_more_than_twenty_can_be_cancelled_and_history_is_bounded() {
    let mut app = App::default();
    for i in 0..22 {
        app.create_draft(i.to_string(), None);
    }
    let _ = app.update(app.named_shortcut("Close all tabs"));
    assert_eq!(app.popup, Some(Popup::Draft(D::Confirm(Close::All, 21))));
    let _ = app.update(M::Dismiss);
    assert_eq!(app.project.drafts.len(), 22);
    let _ = app.update(app.named_shortcut("Close all tabs"));
    run(&mut app, C::Confirm);
    assert_eq!(app.project.drafts, [""]);
    assert_eq!(app.drafts.closed.len(), 20);
    let _ = app.update(M::DraftAction(Event::Reopen));
    assert_eq!(app.editors[0].text(), "0");
}

#[test]
fn close_all_reopens_ungrouped_tabs_before_members_of_folded_groups() {
    let mut app = sample();
    group(&mut app);
    run(&mut app, C::Toggle(0));
    app.create_draft("delta".into(), None);

    run(&mut app, C::Close(Close::All, 0));
    for expected in ["beta", "delta", "gamma", "alpha"] {
        let _ = app.update(M::DraftAction(Event::Reopen));
        assert_eq!(app.editors[0].text(), expected);
    }
}

#[test]
fn old_projects_and_invalid_sources_cannot_link_to_later_imports() {
    let folder = tempdir().unwrap();
    let path = folder.path().join("old.osrust");
    let mut p = kibo::Project::default();
    p.drafts.push("plain".into());
    p.save(&path).unwrap();
    assert!(kibo::Project::load(&path).unwrap().draft_info.is_empty());
    p.draft_info = vec![
        Info {
            source: Some(0),
            ..Default::default()
        };
        2
    ];
    p.save(&path).unwrap();
    let mut p = kibo::Project::load(&path).unwrap();
    assert_eq!(p.draft_info.len(), 1);
    p.entries = sample().project.entries;
    let mut app = App::default();
    app.replace(p, "Old".into());
    assert_eq!(app.draft_source(), None);
}

#[test]
fn folding_every_tab_hides_the_editor_until_a_group_is_opened() {
    let mut app = sample();
    run(&mut app, C::NewGroup(true));
    run(&mut app, C::CheckAll);
    run(&mut app, C::SaveGroup);
    run(&mut app, C::Toggle(0));
    assert!(app.draft_hidden());
    assert!(!app.messages_visible());
    assert!(matches!(app.draft_step(true), M::Ignore));
    assert!(matches!(app.named_shortcut("Close tab"), M::Ignore));
    let _ = app.view();
    run(&mut app, C::Toggle(0));
    assert!(app.messages_visible());
    assert_eq!(app.editors[0].text(), "gamma");
}

#[test]
fn repeater_live_http_send_history_navigation_overrides_and_logger_recording() {
    use super::runtime::OverrideChange;
    use kibo::repeater::settings::{FollowRedirects, SendMode};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    let srv = std::thread::spawn(move || {
        for idx in 1..=2 {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 2048];
            let _ = conn.read(&mut buf);
            let body = format!("reply-{idx}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(resp.as_bytes());
            let _ = conn.flush();
        }
    });

    let mut app = App::default();
    app.create_draft(
        "GET /first HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into(),
        None,
    );
    app.go(Tab::Repeater, 0);

    // Configure target + Override SNI checkbox
    run(&mut app, C::Show(D::Target));
    run(&mut app, C::SetText("127.0.0.1".into()));
    run(&mut app, C::TargetPort(port.to_string()));
    run(&mut app, C::TargetHttps(false));
    run(&mut app, C::TargetOverrideSni(true));
    run(&mut app, C::SaveTarget);
    assert!(app.project.draft_info[0].override_sni);

    // Send #1 via Event::Send
    let _ = app.update(M::DraftAction(Event::Send));
    for _ in 0..80 {
        let _ = app.update(M::DraftAction(Event::PumpRuntime));
        if app.active_live_response().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let (_, resp1) = app.active_live_response().expect("live response 1");
    assert!(resp1.contains("reply-1"));
    assert_eq!(app.project.entries.len(), 1);
    assert_eq!(
        app.project.entries[0]
            .annotation
            .as_ref()
            .map(|a| a.source_tool.as_str()),
        Some("Repeater")
    );

    // Edit request and send #2 via shortcut ("Send Repeater request")
    app.project.drafts[0] = "GET /second HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into();
    app.load_draft_view();
    let msg = app.named_shortcut("Send Repeater request");
    let _ = app.update(msg);
    for _ in 0..80 {
        let _ = app.update(M::DraftAction(Event::PumpRuntime));
        if app
            .active_live_response()
            .is_some_and(|(_, r)| r.contains("reply-2"))
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(app.active_live_response().unwrap().1.contains("reply-2"));
    assert_eq!(app.project.entries.len(), 2);

    // Navigate Back and Forward in per-tab send history
    let _ = app.update(M::DraftAction(Event::HistoryStep(false)));
    assert!(app.project.drafts[0].contains("/first"));
    assert!(app.active_live_response().unwrap().1.contains("reply-1"));
    let _ = app.update(M::DraftAction(Event::HistoryStep(true)));
    assert!(app.project.drafts[0].contains("/second"));
    assert!(app.active_live_response().unwrap().1.contains("reply-2"));

    // Per-tab settings override & restore defaults
    assert_eq!(
        app.effective_tab_settings(0).follow_redirects,
        FollowRedirects::Never
    );
    let _ = app.update(M::DraftAction(Event::TabOverride(
        OverrideChange::FollowRedirects(FollowRedirects::Always),
    )));
    assert_eq!(
        app.effective_tab_settings(0).follow_redirects,
        FollowRedirects::Always
    );
    let _ = app.update(M::DraftAction(Event::TabOverride(
        OverrideChange::RestoreDefaults,
    )));
    assert_eq!(
        app.effective_tab_settings(0).follow_redirects,
        FollowRedirects::Never
    );

    // Group send mode + UI view rendering of all Repeater popovers & Settings page
    app.create_draft("GET /two HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into(), None);
    run(&mut app, C::NewGroup(true));
    run(&mut app, C::CheckAll);
    run(&mut app, C::SaveGroup);
    let _ = app.update(M::DraftAction(Event::SetGroupSendMode(
        0,
        SendMode::Parallel,
    )));
    assert_eq!(app.group(0).unwrap().send_mode, SendMode::Parallel);
    assert_eq!(app.group(1).unwrap().send_mode, SendMode::Parallel);

    // Render all Repeater dialogs & Page::Repeater without panicking
    let _ = app.repeater();
    let _ = app.draft_dialog(D::TabSettings);
    let _ = app.draft_dialog(D::HttpVersion);
    let _ = app.draft_dialog(D::SendMenu);
    let _ = app.draft_dialog(D::HistoryMenu);
    let _ = app.draft_dialog(D::SelectSocket);
    let _ = app.update(crate::settings::Page::Repeater.open());
    let _ = app.settings_view();
    let _ = srv.join();
}

#[tokio::test]
async fn repeater_live_websocket_tab_ui_connect_send_and_edit_resend() {
    use super::websocket::WsAction;
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use sha1::{Digest, Sha1};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
    let port = listener.local_addr().expect("addr").port();
    let srv = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.expect("accept");
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut buf).await.expect("read hs");
            req.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8_lossy(&req);
        let key = text
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_owned())
            })
            .expect("ws key");
        let accept = BASE64.encode(
            Sha1::new()
                .chain_update(key.as_bytes())
                .chain_update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
                .finalize(),
        );
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        s.write_all(resp.as_bytes()).await.expect("write 101");

        let b0 = s.read_u8().await.expect("b0");
        let b1 = s.read_u8().await.expect("b1");
        let len = (b1 & 0x7f) as usize;
        let mut mask = [0u8; 4];
        s.read_exact(&mut mask).await.expect("mask");
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.expect("payload");
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        let mut reply = vec![b0, payload.len() as u8];
        reply.extend_from_slice(&payload);
        s.write_all(&reply).await.expect("echo");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    });

    let mut app = App::default();
    app.go(Tab::Repeater, 0);
    run(&mut app, C::NewSocket);
    run(&mut app, C::SetText(format!("ws://127.0.0.1:{port}/echo")));
    let _ = app.update(M::DraftAction(Event::Ws(
        WsAction::SaveAndConnectSocketTarget,
    )));

    // Wait for live WS connection
    for _ in 0..60 {
        let _ = app.update(M::DraftAction(Event::PumpRuntime));
        if app.active_ws_runtime().is_some_and(|w| w.connected) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(app.active_ws_runtime().is_some_and(|w| w.connected));

    // Send message from draft editor and receive echo
    app.project.drafts[app.draft] = "hello-ui-ws".into();
    app.load_draft_view();
    let _ = app.update(M::DraftAction(Event::Ws(WsAction::Send)));
    for _ in 0..60 {
        let _ = app.update(M::DraftAction(Event::PumpRuntime));
        if app
            .active_ws_runtime()
            .is_some_and(|w| w.tab.history().len() >= 2)
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let ws = app.active_ws_runtime().expect("ws runtime");
    assert!(ws.tab.history().len() >= 2);
    assert_eq!(ws.tab.selected_payload(), Some(b"hello-ui-ws".as_slice()));

    // Edit and resend copies selected frame back to editor
    app.project.drafts[app.draft] = "overwritten".into();
    let _ = app.update(M::DraftAction(Event::Ws(WsAction::EditAndResend)));
    assert_eq!(app.project.drafts[app.draft], "hello-ui-ws");

    // Render live WS editor UI
    let _ = app.repeater();
    let _ = app.update(M::DraftAction(Event::Ws(WsAction::ToggleConnect)));
    let _ = srv.await;
}

#[test]
fn target_ctrl_r_close_and_reopen_keeps_single_draft_a_without_duplicate() {
    use iced::keyboard::Modifiers;
    let project = kibo::Project {
        entries: sample().project.entries,
        ..Default::default()
    };
    let mut app = App {
        project,
        ..Default::default()
    };
    assert!(app.project.drafts.is_empty());
    let _ = app.update(M::Go(Tab::Target, 0));
    let selected = app.message_selection().expect("selected target row");
    let req_a = app.project.entries[selected].request.clone();

    let action = app.shortcut(crate::shortcuts::tests::press("r", Modifiers::empty()));
    let _ = app.update(action);
    assert_eq!(app.tab, Tab::Repeater);
    assert_eq!(app.project.drafts, [req_a.as_str()]);
    assert_eq!(app.draft_source(), Some(selected));
    let number = app.project.draft_info[0].number;

    // Close and immediately reopen: must restore single draft A without leaving a duplicate blank tab.
    run(&mut app, C::Close(Close::All, 0));
    assert_eq!(app.project.drafts, [""]);
    let _ = app.update(M::DraftAction(Event::Reopen));
    assert_eq!(app.project.drafts, [req_a.as_str()]);
    assert_eq!(app.project.draft_info[0].number, number);
    assert_eq!(app.draft_source(), Some(selected));
}

#[test]
fn first_renamed_tab_is_kept_and_move_plus_project_reload_preserve_tab_identity() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("workspace.osrust");
    let mut app = App {
        project: kibo::Project {
            entries: sample().project.entries,
            ..Default::default()
        },
        ..Default::default()
    };

    // Blank tab 1 that has been renamed or configured is kept when sending from Target (RepeaterFirstTabTest parity).
    let _ = app.update(M::NewDraft(String::new()));
    let _ = app.update(M::DraftAction(Event::Rename("Pinned".into())));
    let _ = app.update(M::Go(Tab::Target, 0));
    let _ = app.update(M::Traffic(traffic::Event::ToRepeater(0)));
    assert_eq!(app.project.drafts.len(), 2);
    assert_eq!(app.tab_name(0), "Pinned");
    assert_eq!(app.draft, 1);

    // Move tab 1 left to position 0: document identity (number, source, content) moves with it.
    let second_num = app.project.draft_info[1].number;
    let _ = app.update(M::DraftAction(Event::Move(false)));
    assert_eq!(app.draft, 0);
    assert_eq!(app.project.draft_info[0].number, second_num);
    assert_eq!(app.draft_source(), Some(0));
    assert_eq!(app.tab_name(1), "Pinned");

    // Save workspace and reload: numbering continues monotonically (RepeaterTabsTest parity) and identity holds.
    app.project.save(&path).unwrap();
    let loaded = kibo::Project::load(&path).unwrap();
    let mut restored = App::default();
    restored.replace(loaded, "Restored".into());
    assert_eq!(restored.project.draft_info[0].number, second_num);
    assert_eq!(restored.tab_name(1), "Pinned");
    let prev_counter = restored.project.draft_counter;
    let _ = restored.update(M::NewDraft("third".into()));
    assert!(restored.project.draft_info[2].number > prev_counter);
}

#[test]
fn repeater_cancel_holding_server_and_late_callback_after_new_request_keeps_b_active() {
    use super::runtime::RuntimeEvent;
    use kibo::{
        core::{http_message::HttpMessage, http_service::HttpService},
        repeater::http_engine::RepeaterResponse,
    };
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::mpsc,
        time::{Duration, Instant},
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    let (seen_a_tx, seen_a_rx) = mpsc::channel();
    let srv = std::thread::spawn(move || {
        // Request A: read request and hold socket without responding until client cancels/closes.
        let (mut conn_a, _) = listener.accept().expect("accept A");
        let _ = conn_a.set_read_timeout(Some(Duration::from_secs(3)));
        let mut buf = [0u8; 2048];
        let _ = conn_a.read(&mut buf);
        let _ = seen_a_tx.send(());
        let start = Instant::now();
        let saw_eof = loop {
            match conn_a.read(&mut buf) {
                Ok(0) | Err(_) => break true,
                Ok(_) if start.elapsed() > Duration::from_secs(3) => break false,
                Ok(_) => {}
            }
        };

        // Request B: reply normally with 200 OK body-B.
        let (mut conn_b, _) = listener.accept().expect("accept B");
        let _ = conn_b.read(&mut buf);
        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nbody-B";
        let _ = conn_b.write_all(resp.as_bytes());
        let _ = conn_b.flush();
        saw_eof
    });

    let mut app = App::default();
    app.create_draft(
        "GET /req-a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into(),
        None,
    );
    app.go(Tab::Repeater, 0);
    run(&mut app, C::Show(D::Target));
    run(&mut app, C::SetText("127.0.0.1".into()));
    run(&mut app, C::TargetPort(port.to_string()));
    run(&mut app, C::TargetHttps(false));
    run(&mut app, C::SaveTarget);

    // Start Request A and wait until the holding server has accepted it.
    let _ = app.update(M::DraftAction(Event::Send));
    let tab_id = app.active_tab_id();
    let send_a_id = app
        .active_http_runtime()
        .and_then(|rt| rt.active_send_id)
        .expect("active send id for A");
    assert!(app.active_http_runtime().is_some_and(|rt| rt.sending));
    seen_a_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("holding server saw request A");

    // Cancel A: Send must become usable immediately and status must show Cancelled.
    let _ = app.update(M::DraftAction(Event::Cancel));
    let rt = app.active_http_runtime().expect("tab runtime after cancel");
    assert!(!rt.sending);
    assert_eq!(rt.status, "Cancelled");
    assert_eq!(rt.active_send_id, None);
    assert!(rt.history.is_empty());

    // Immediately edit draft to B and send B while A's socket/thread may still be unwinding.
    app.project.drafts[0] = "GET /req-b HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into();
    app.load_draft_view();
    let _ = app.update(M::DraftAction(Event::Send));
    let send_b_id = app
        .active_http_runtime()
        .and_then(|rt| rt.active_send_id)
        .expect("active send id for B");
    assert_ne!(send_b_id, send_a_id);

    for _ in 0..100 {
        let _ = app.update(M::DraftAction(Event::PumpRuntime));
        if app.active_live_response().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let (_, resp_b) = app.active_live_response().expect("response for B");
    assert!(resp_b.contains("body-B"));
    assert_eq!(app.project.entries.len(), 1);
    assert_eq!(app.active_http_runtime().map(|r| r.history.len()), Some(1));

    // Simulate late A callbacks arriving AFTER B already completed.
    let svc: HttpService = format!("http://127.0.0.1:{port}").parse().expect("service");
    let late_rep_a = RepeaterResponse {
        response: HttpMessage::new(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nbody-A".to_vec()),
        final_service: svc.clone(),
        final_request: HttpMessage::new(b"GET /req-a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec()),
        used_http2: false,
        redirects_followed: 0,
        remote_ip: "127.0.0.1".to_owned(),
        elapsed_ms: 5,
        first_byte_ms: 5,
        note: String::new(),
    };
    {
        let mut q = app.drafts.runtime.queue.lock().expect("queue lock");
        q.push_back(RuntimeEvent::HttpStarted {
            tab_id,
            send_id: send_a_id,
        });
        q.push_back(RuntimeEvent::HttpFinished {
            tab_id,
            send_id: send_a_id,
            request_raw: b"GET /req-a HTTP/1.1\r\n\r\n".to_vec(),
            service: svc.clone(),
            result: Ok(late_rep_a),
        });
        q.push_back(RuntimeEvent::HttpFinished {
            tab_id,
            send_id: send_a_id,
            request_raw: b"GET /req-a HTTP/1.1\r\n\r\n".to_vec(),
            service: svc,
            result: Err("late failure after cancel".to_owned()),
        });
        q.push_back(RuntimeEvent::HttpStopWaiting {
            tab_id,
            send_id: send_a_id,
        });
    }
    let _ = app.update(M::DraftAction(Event::PumpRuntime));

    let (_, still_b) = app.active_live_response().expect("B stays active");
    assert!(still_b.contains("body-B"));
    assert!(!still_b.contains("body-A"));
    let rt_after = app.active_http_runtime().expect("tab runtime after late A");
    assert!(!rt_after.sending);
    assert_eq!(rt_after.status, "Done");
    assert_eq!(rt_after.history.len(), 1);
    assert_eq!(app.project.entries.len(), 1);

    let saw_eof = srv.join().expect("server thread");
    assert!(saw_eof, "Cancel must shut down the holding socket promptly");
}

#[test]
fn repeater_send_guard_blocks_duplicate_single_and_group_sends_in_flight() {
    use kibo::repeater::settings::SendMode;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    let count = Arc::new(AtomicUsize::new(0));
    let count_srv = Arc::clone(&count);
    let srv = std::thread::spawn(move || {
        // Expect 1 single send + 2 parallel group tabs = 3 total requests.
        for _ in 0..3 {
            let (mut conn, _) = listener.accept().expect("accept");
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let _ = conn.read(&mut buf);
                std::thread::sleep(Duration::from_millis(120));
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = conn.write_all(resp.as_bytes());
                let _ = conn.flush();
            });
            count_srv.fetch_add(1, Ordering::SeqCst);
        }
    });

    let mut app = App::default();
    app.create_draft("GET /one HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into(), None);
    app.go(Tab::Repeater, 0);
    run(&mut app, C::Show(D::Target));
    run(&mut app, C::SetText("127.0.0.1".into()));
    run(&mut app, C::TargetPort(port.to_string()));
    run(&mut app, C::TargetHttps(false));
    run(&mut app, C::SaveTarget);

    // Double Send while single request is in flight: only 1 request is dispatched.
    let _ = app.update(M::DraftAction(Event::Send));
    let first_id = app.active_http_runtime().and_then(|r| r.active_send_id);
    let _ = app.update(M::DraftAction(Event::Send));
    assert_eq!(
        app.active_http_runtime().and_then(|r| r.active_send_id),
        first_id
    );
    for _ in 0..100 {
        let _ = app.update(M::DraftAction(Event::PumpRuntime));
        if app
            .active_http_runtime()
            .is_some_and(|r| !r.sending && !r.history.is_empty())
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(app.active_http_runtime().map(|r| r.history.len()), Some(1));

    // Group parallel double Send across 2 tabs: only 1 send per tab (total count reaches 3).
    app.create_draft("GET /two HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into(), None);
    run(&mut app, C::Show(D::Target));
    run(&mut app, C::SetText("127.0.0.1".into()));
    run(&mut app, C::TargetPort(port.to_string()));
    run(&mut app, C::TargetHttps(false));
    run(&mut app, C::SaveTarget);

    run(&mut app, C::NewGroup(true));
    run(&mut app, C::CheckAll);
    run(&mut app, C::SaveGroup);
    let _ = app.update(M::DraftAction(Event::SetGroupSendMode(
        0,
        SendMode::Parallel,
    )));

    let _ = app.update(M::DraftAction(Event::Send));
    assert!(app.drafts.runtime.active_group.is_some());
    let _ = app.update(M::DraftAction(Event::Send));
    assert_eq!(app.status, "A group send is already running.");

    for _ in 0..120 {
        let _ = app.update(M::DraftAction(Event::PumpRuntime));
        let all_done =
            app.drafts.runtime.active_group.is_none() && !app.drafts.runtime.has_active_work();
        if all_done {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = srv.join();
    assert_eq!(count.load(Ordering::SeqCst), 3);
    assert_eq!(app.active_http_runtime().map(|r| r.history.len()), Some(1));
    let batch = app
        .drafts
        .runtime
        .last_batch_report
        .as_ref()
        .expect("live parallel GroupSend records RaceReport");
    assert_eq!(batch.summaries().len(), 1);
    assert_eq!(batch.summaries()[0].answered, 2);
}

#[test]
fn folded_group_preserves_order_around_external_tab_join_move_and_edit() {
    let mut app = App::default();
    app.create_draft("A".into(), None);
    app.create_draft("B".into(), None);
    app.create_draft("C".into(), None);
    app.go(Tab::Repeater, 0);

    // Initial state: Group G holds tabs A, B and C.
    run(&mut app, C::NewGroup(false));
    run(&mut app, C::SetText("G".into()));
    run(&mut app, C::Color(3));
    run(&mut app, C::CheckAll);
    run(&mut app, C::SaveGroup);
    assert_eq!(app.project.drafts, ["A", "B", "C"]);
    assert!(app.project.draft_info.iter().all(|i| {
        i.group
            .as_ref()
            .is_some_and(|g| g.name == "G" && !g.collapsed)
    }));

    // Fold G, then open standalone tab D outside G (03-grup.md Example).
    run(&mut app, C::Toggle(0));
    assert!(app.group(0).is_some_and(|g| g.collapsed));
    let _ = app.update(M::NewDraft("D".into()));
    assert_eq!(app.project.drafts, ["A", "B", "C", "D"]);
    assert_eq!(app.group(3), None);
    assert_eq!(app.draft, 3);

    // Moving standalone D left past folded G skips over G as one block without unfolding or joining G.
    let _ = app.update(M::DraftAction(Event::Move(false)));
    assert_eq!(app.project.drafts, ["D", "A", "B", "C"]);
    assert_eq!(app.group(0), None);
    assert!(app.group(1).is_some_and(|g| g.name == "G" && g.collapsed));
    assert_eq!(app.draft, 0);

    // Moving D back right steps across folded G again, leaving D separate at the end.
    let _ = app.update(M::DraftAction(Event::Move(true)));
    assert_eq!(app.project.drafts, ["A", "B", "C", "D"]);
    assert_eq!(app.group(3), None);

    // Editing a folded group preserves its collapsed state.
    run(&mut app, C::EditGroup(0));
    run(&mut app, C::Color(5));
    run(&mut app, C::SaveGroup);
    assert!(app.group(0).is_some_and(|g| g.color == 5 && g.collapsed));

    // Explicit Join appends tab E into folded G while keeping logical order [A, B, C, E] and D outside.
    let _ = app.update(M::NewDraft("E".into()));
    assert_eq!(app.draft, 4);
    run(&mut app, C::Join(Some(0)));
    assert_eq!(app.project.drafts, ["A", "B", "C", "E", "D"]);
    assert!(app.group(3).is_some_and(|g| g.name == "G" && g.collapsed));
    assert_eq!(app.group(4), None);

    // Unfold G: A, B, C, E remain ordered in G and D remains separate.
    run(&mut app, C::Toggle(0));
    assert!(app.group(0).is_some_and(|g| !g.collapsed));
    assert_eq!(app.project.drafts, ["A", "B", "C", "E", "D"]);
    assert_eq!(app.group(4), None);

    // Remove E from G and verify menus render without panicking.
    app.open_draft(3);
    run(&mut app, C::Join(None));
    assert_eq!(app.project.drafts, ["A", "B", "C", "E", "D"]);
    assert_eq!(app.group(3), None);
    let _ = app.draft_dialog(D::Menu(0));
    let _ = app.draft_dialog(D::GroupMenu(0));
    let _ = app.draft_dialog(D::Join);
}

#[test]
fn group_membership_color_order_collapse_and_send_mode_persist_across_reload() {
    use kibo::{core::http_mode::HttpMode, repeater::settings::SendMode};

    let dir = tempdir().unwrap();
    let path = dir.path().join("groups.osrust");

    let mut app = App::default();
    app.create_draft("A".into(), None);
    app.create_draft("B".into(), None);
    app.create_draft("standalone".into(), None);
    app.go(Tab::Repeater, 0);

    run(&mut app, C::NewGroup(false));
    run(&mut app, C::SetText("Auth".into()));
    run(&mut app, C::Color(9));
    run(&mut app, C::Check(0, true));
    run(&mut app, C::Check(1, true));
    run(&mut app, C::SaveGroup);
    let _ = app.update(M::DraftAction(Event::SetGroupSendMode(
        0,
        SendMode::Parallel,
    )));
    run(&mut app, C::Toggle(0));
    assert_eq!(
        app.draft, 2,
        "folding Auth selects nearest visible standalone tab"
    );

    // Verify SendMode titles across HTTP modes (GroupSendTest parity).
    assert_eq!(
        SendMode::Parallel.menu_label(HttpMode::Http1),
        "Send group in parallel (last-byte sync)"
    );
    assert_eq!(
        SendMode::Parallel.menu_label(HttpMode::Http2),
        "Send group in parallel (single-packet attack)"
    );
    assert_eq!(
        SendMode::Parallel.menu_label(HttpMode::Http2IgnoreAlpn),
        "Send group in parallel (single-packet attack)"
    );
    assert_eq!(
        SendMode::Parallel.menu_label(HttpMode::Auto),
        "Send group in parallel (start together)"
    );

    // Save project and restore into a new App instance.
    app.project.save(&path).unwrap();
    let loaded = kibo::Project::load(&path).unwrap();
    let mut restored = App::default();
    restored.replace(loaded, "Groups".into());

    assert_eq!(restored.project.drafts, ["A", "B", "standalone"]);
    assert_eq!(
        restored.draft, 2,
        "restoring keeps visible tab active while Auth is folded"
    );
    let g0 = restored.group(0).expect("restored Auth group on tab 0");
    assert_eq!(g0.name, "Auth");
    assert_eq!(g0.color, 9);
    assert!(g0.collapsed);
    assert_eq!(g0.send_mode, SendMode::Parallel);
    assert_eq!(restored.group(1), Some(g0));
    assert_eq!(restored.group(2), None);

    // Expanding restored Auth reveals A & B and preserves send_mode; Ungroup drops group block.
    run(&mut restored, C::Toggle(0));
    assert!(
        restored
            .group(0)
            .is_some_and(|g| !g.collapsed && g.send_mode == SendMode::Parallel)
    );
    run(&mut restored, C::Ungroup(0));
    assert_eq!(restored.group(0), None);
    assert_eq!(restored.group(1), None);
    assert_eq!(restored.project.drafts, ["A", "B", "standalone"]);
}

#[test]
fn repeater_tab_overrides_restore_defaults_and_boundary_validation_isolated_per_tab() {
    use super::runtime::OverrideChange;
    use crate::settings::Event as SE;
    use kibo::{
        core::http_mode::HttpMode,
        repeater::settings::{FollowRedirects, RepeaterSettings},
    };

    let dir = tempdir().unwrap();
    let path = dir.path().join("repeater-prefs.osrust");

    let mut app = App::default();
    app.create_draft("A".into(), None);
    app.create_draft("B".into(), None);

    // Set global defaults: stream timeout 30s and OnSite redirect policy.
    let _ = app.settings_event(SE::RepeaterSettings(RepeaterSettings {
        follow_redirects: FollowRedirects::OnSite,
        ..RepeaterSettings::default()
    }));
    let _ = app.settings_event(SE::RepeaterStreamDraft("30".into()));
    assert_eq!(app.project.repeater_settings.stream_timeout_secs, 30);

    // Tab A overrides timeout to 10s (and redirects/HTTP version), Tab B overrides timeout to 20s and H1Reuse.
    app.open_draft(0);
    run(&mut app, C::Show(D::TabSettings));
    assert_eq!(app.drafts.strip.tab_stream_draft, "30");
    let _ = app.update(M::DraftAction(Event::TabOverride(
        OverrideChange::StreamTimeout("10".into()),
    )));
    let _ = app.update(M::DraftAction(Event::TabOverride(
        OverrideChange::FollowRedirects(FollowRedirects::Always),
    )));
    let _ = app.update(M::DraftAction(Event::SetHttpMode(HttpMode::Http2)));

    // Invalid / out-of-range timeout on Tab A reports an error and preserves A's 10s override.
    let _ = app.update(M::DraftAction(Event::TabOverride(
        OverrideChange::StreamTimeout("86401".into()),
    )));
    assert!(!app.drafts.strip.error.is_empty());
    assert_eq!(app.effective_tab_settings(0).stream_timeout_secs, 10);

    let _ = app.update(M::DraftAction(Event::TabOverride(
        OverrideChange::StreamTimeout("10".into()),
    )));
    assert!(app.drafts.strip.error.is_empty());

    app.open_draft(1);
    run(&mut app, C::Show(D::TabSettings));
    assert!(app.drafts.strip.error.is_empty());
    let _ = app.update(M::DraftAction(Event::TabOverride(
        OverrideChange::StreamTimeout("20".into()),
    )));
    let _ = app.update(M::DraftAction(Event::TabOverride(OverrideChange::H1Reuse(
        true,
    ))));

    // Render Tab B settings dialog and Project Repeater settings page.
    let _ = app.draft_dialog(D::TabSettings);
    let _ = app.update(crate::settings::Page::Repeater.open());
    let _ = app.settings_view();

    // Restore global defaults on Tab A: A returns to 30s / OnSite while Tab B remains 20s / h1_reuse=true.
    app.go(Tab::Repeater, 0);
    app.open_draft(0);
    let _ = app.update(M::DraftAction(Event::TabOverride(
        OverrideChange::RestoreDefaults,
    )));
    assert_eq!(app.drafts.strip.tab_stream_draft, "30");
    assert!(app.drafts.strip.error.is_empty());
    assert!(app.project.draft_info[0].overrides.is_empty());

    let eff_a = app.effective_tab_settings(0);
    assert_eq!(eff_a.stream_timeout_secs, 30);
    assert_eq!(eff_a.follow_redirects, FollowRedirects::OnSite);

    let eff_b = app.effective_tab_settings(1);
    assert_eq!(eff_b.stream_timeout_secs, 20);
    assert!(eff_b.h1_reuse);
    assert_eq!(app.project.draft_info[1].overrides.override_count(), 2);

    // Changing global timeout later updates A (inheriting) while keeping B's 20s override.
    let _ = app.settings_event(SE::RepeaterStreamDraft("45".into()));
    assert_eq!(app.effective_tab_settings(0).stream_timeout_secs, 45);
    assert_eq!(app.effective_tab_settings(1).stream_timeout_secs, 20);

    // Project save/load preserves global settings and per-tab overrides/modes separately.
    app.project.save(&path).unwrap();
    let loaded = kibo::Project::load(&path).unwrap();
    let mut restored = App::default();
    restored.replace(loaded, "Prefs".into());
    assert_eq!(restored.project.repeater_settings.stream_timeout_secs, 45);
    assert_eq!(restored.tab_http_mode(0), HttpMode::Http2);
    assert_eq!(restored.effective_tab_settings(0).stream_timeout_secs, 45);
    assert_eq!(restored.effective_tab_settings(1).stream_timeout_secs, 20);
    assert!(restored.effective_tab_settings(1).h1_reuse);
}

#[tokio::test]
async fn websocket_closing_one_attached_tab_unsubscribes_only_that_tab_and_selects_frame() {
    use super::websocket::WsAction;
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use sha1::{Digest, Sha1};
    use std::net::TcpListener as StdTcpListener;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener as AsyncTcpListener, TcpStream as AsyncTcpStream};
    use tokio::sync::oneshot;

    // 1. Mock upstream WebSocket server that pushes one simulated server frame on signal.
    let ws_listener = AsyncTcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws");
    let ws_port = ws_listener.local_addr().expect("addr").port();
    let (push_tx, push_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let (mut sock, _) = ws_listener.accept().await.expect("accept ws");
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut buf).await.expect("read hs");
            req.extend_from_slice(&buf[..n]);
        }
        let key = String::from_utf8_lossy(&req)
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_owned())
            })
            .expect("sec-websocket-key");
        let accept = BASE64.encode(
            Sha1::new()
                .chain_update(key.as_bytes())
                .chain_update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
                .finalize(),
        );
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.expect("write 101");

        let _ = push_rx.await;
        let msg = b"single-simulated-frame";
        let mut frame = vec![0x81u8, msg.len() as u8];
        frame.extend_from_slice(msg);
        sock.write_all(&frame).await.expect("push frame");
        let _ = sock.flush().await;
        let _ = done_rx.await;
    });

    // 2. Start proxy listener inside App on an ephemeral loopback port.
    let probe = StdTcpListener::bind("127.0.0.1:0").expect("ephemeral port");
    let proxy_port = probe.local_addr().expect("addr").port();
    drop(probe);

    let mut app = App::default();
    app.test_proxy_listener(proxy_port, true);

    // 3. Open a live proxied WebSocket connection.
    let mut client = AsyncTcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("connect proxy");
    let hs = format!(
        "GET http://127.0.0.1:{ws_port}/stream HTTP/1.1\r\n\
         Host: 127.0.0.1:{ws_port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    client.write_all(hs.as_bytes()).await.expect("send hs");
    let mut hs_resp = Vec::new();
    let mut tmp = [0u8; 512];
    while !hs_resp.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = client.read(&mut tmp).await.expect("read 101");
        hs_resp.extend_from_slice(&tmp[..n]);
    }
    assert!(String::from_utf8_lossy(&hs_resp).contains("101"));

    let mut conn_id = None;
    for _ in 0..40 {
        if let Some(info) = app
            .settings
            .project_websockets()
            .into_iter()
            .find(|s| s.connected && s.url.contains(&format!(":{ws_port}/stream")))
        {
            conn_id = Some(info.id);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let conn_id = conn_id.expect("live proxy websocket registered in App");

    // 4. Open two WebSocket tabs and attach BOTH to the same live proxy connection.
    app.go(Tab::Repeater, 0);
    run(&mut app, C::NewSocket);
    app.project.ensure_draft_numbers();
    let tab1_id = app.active_tab_id();
    let _ = app.update(M::DraftAction(Event::Ws(WsAction::OpenSelectDialog)));
    let _ = app.update(M::DraftAction(Event::Ws(WsAction::SelectProxyRow(conn_id))));
    let _ = app.update(M::DraftAction(Event::Ws(WsAction::AttachSelectedProxy)));

    run(&mut app, C::NewSocket);
    app.project.ensure_draft_numbers();
    let tab2_id = app.active_tab_id();
    assert_ne!(tab1_id, tab2_id);
    let _ = app.update(M::DraftAction(Event::Ws(WsAction::OpenSelectDialog)));
    let _ = app.update(M::DraftAction(Event::Ws(WsAction::SelectProxyRow(conn_id))));
    let _ = app.update(M::DraftAction(Event::Ws(WsAction::AttachSelectedProxy)));

    for _ in 0..30 {
        let _ = app.update(M::DraftAction(Event::PumpRuntime));
        if app
            .drafts
            .runtime
            .ws
            .get(&tab1_id)
            .is_some_and(|w| w.connected)
            && app
                .drafts
                .runtime
                .ws
                .get(&tab2_id)
                .is_some_and(|w| w.connected)
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    assert!(app.drafts.runtime.ws[&tab1_id].connected);
    assert!(app.drafts.runtime.ws[&tab2_id].connected);

    // 5. Close Tab 1, then trigger one simulated frame from the shared proxy connection.
    run(&mut app, C::Close(Close::Current, 0));
    assert_eq!(app.project.drafts.len(), 1);
    assert!(!app.drafts.runtime.ws.contains_key(&tab1_id));
    assert!(app.drafts.runtime.ws[&tab2_id].connected);

    let _ = push_tx.send(());
    let mut client_buf = [0u8; 256];
    let _ = client.read(&mut client_buf).await;

    for _ in 0..50 {
        let _ = app.update(M::DraftAction(Event::PumpRuntime));
        if app.drafts.runtime.ws[&tab2_id].tab.history().len() >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Remaining Tab 2 received exactly one update and dropped Tab 1 does not receive callbacks.
    assert!(!app.drafts.runtime.ws.contains_key(&tab1_id));
    assert_eq!(app.drafts.runtime.ws.len(), 1);
    let ws2 = app.active_ws_runtime().expect("remaining ws2 runtime");
    assert_eq!(ws2.tab.history().len(), 1);
    assert_eq!(ws2.status, "Connected (attached to Proxy)");

    // Select the received frame -> inspect payload details in UTF-8 & Hex, delete & clear history.
    let _ = app.update(M::DraftAction(Event::Ws(WsAction::SelectRow(0))));
    let ws2 = app.active_ws_runtime().expect("ws2 selected");
    assert_eq!(
        ws2.tab.selected_payload(),
        Some(b"single-simulated-frame".as_slice())
    );
    assert_eq!(
        ws2.tab.viewer_text().as_deref(),
        Some("single-simulated-frame")
    );
    let _ = app.update(M::DraftAction(Event::Ws(WsAction::ViewerHex(true))));
    assert!(
        app.active_ws_runtime()
            .and_then(|w| w.tab.viewer_text())
            .is_some_and(|hex| hex.starts_with("73696E676C65"))
    );
    let _ = app.repeater();

    let _ = app.update(M::DraftAction(Event::Ws(WsAction::DeleteSelected)));
    assert_eq!(app.active_ws_runtime().unwrap().tab.history().len(), 0);

    app.test_proxy_listener(proxy_port, false);
    let _ = done_tx.send(());
    let _ = srv_task.await;
}

#[test]
fn ui_04_undo_bytes_boundary_and_utf8_preserves_draft_and_warns() {
    let mut app = App::default();
    app.create_draft(String::new(), None);
    let enc = app.request_encoding(app.draft);
    let cursor = app.editors[0].cursor();

    // 131,071 bytes => undo retained.
    let b_131071 = "a".repeat(UNDO_BYTES - 1);
    app.store_revision(b_131071.clone(), None, cursor, None, enc);
    assert_eq!(app.drafts.undo.len(), 1);
    assert_eq!(app.project.drafts[app.draft].len(), UNDO_BYTES - 1);

    // 131,072 bytes (exact limit, including 2-byte UTF-8 'é') => undo retained.
    let mut b_131072 = "a".repeat(UNDO_BYTES - 2);
    b_131072.push('é');
    assert_eq!(b_131072.len(), UNDO_BYTES);
    app.store_revision(b_131072.clone(), None, cursor, None, enc);
    assert_eq!(app.drafts.undo.len(), 2);
    assert_eq!(app.project.drafts[app.draft], b_131072);

    // 131,073 bytes (1 byte over limit) => draft preserved, undo cleared, clear warning status.
    let mut b_131073 = "a".repeat(UNDO_BYTES - 1);
    b_131073.push('é');
    assert_eq!(b_131073.len(), UNDO_BYTES + 1);
    app.store_revision(b_131073.clone(), None, cursor, None, enc);
    assert!(app.drafts.undo.is_empty());
    assert_eq!(app.project.drafts[app.draft], b_131073);
    assert!(app.status.contains("128 KiB"), "{}", app.status);
    assert!(app.status.contains("cleared"), "{}", app.status);

    // Switching to a small tab clears the global undo status; switching back restores it.
    app.create_draft("small".into(), None);
    assert!(!app.status.contains("128 KiB"), "{}", app.status);
    app.open_draft(0);
    assert!(app.status.contains("128 KiB"), "{}", app.status);
}

#[test]
fn ui_05_history_eviction_prompts_confirm_across_existing_history_cases() {
    for (existing, closing, expected_evicted, expect_confirm) in [
        (0, 5, 0, false),
        (19, 2, 1, true),
        (20, 1, 1, true),
        (15, 10, 5, true),
        (0, 25, 5, true),
    ] {
        let mut app = App::default();
        app.drafts.closed.clear();
        for i in 0..existing {
            app.drafts.closed.push((format!("old-{i}"), Info::default()));
        }
        // App::default() starts with 0 drafts; add `closing` tabs so Close::All closes `closing` tabs.
        for i in 0..closing {
            app.create_draft(format!("tab-{i}"), None);
        }
        assert_eq!(
            app.history_evicted_count(Close::All, 0),
            expected_evicted,
            "existing={existing} closing={closing}"
        );
        app.popup = None;
        run(&mut app, C::Close(Close::All, 0));
        if expect_confirm {
            assert_eq!(
                app.popup,
                Some(Popup::Draft(D::Confirm(Close::All, 0))),
                "existing={existing} closing={closing}"
            );
        } else {
            assert_eq!(app.popup, None, "existing={existing} closing={closing}");
        }
    }

    // Closing a single tab via Event::Close (× button / Close tab shortcut) with 20 closed items
    // must also ask for confirmation and preserve both tab and history when cancelled.
    let mut app = App::default();
    app.drafts.closed.clear();
    for i in 0..strip::HISTORY {
        app.drafts.closed.push((format!("old-{i}"), Info::default()));
    }
    app.create_draft("a".into(), None);
    app.create_draft("b".into(), None);
    let _ = app.update(M::DraftAction(Event::Close));
    assert_eq!(
        app.popup,
        Some(Popup::Draft(D::Confirm(Close::Current, 1)))
    );
    let _ = app.update(M::Dismiss);
    assert_eq!(app.project.drafts.len(), 2);
    assert_eq!(app.drafts.closed.len(), strip::HISTORY);
}
