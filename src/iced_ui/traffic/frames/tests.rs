use super::*;
use crate::{Tab, message_view::Mode};

#[test]
fn rust_history_uses_listener_port_url_and_stable_numbers() {
    let mut app = sample();
    app.project.entries[0].listener_port = Some(8081);
    app.project.entries[0].frames[1].listener_port = Some(8082);
    let mut ping = app.project.entries[0].frames[0].clone();
    ping.opcode = 9;
    ping.time = None;
    app.project.entries[0].frames.push(ping);
    assert_eq!(rows(&app), [(0, 0), (0, 1), (1, 0)]);
    let filter = Filter {
        term: r"EXAMPLE\.invalid/chat$".into(),
        regex: true,
        listener_port: " 8082 ".into(),
        port: "443".into(),
        ..Default::default()
    };
    app.frame_action(A::Draft(filter.clone()));
    app.frame_action(A::Apply(true));
    assert_eq!(
        app.traffic.frames.rows(&app.project, "", None, false),
        [(1, (0, 1))]
    );
    app.frame_action(A::Draft(Filter {
        listener_port: "8081".into(),
        ..filter.clone()
    }));
    app.frame_action(A::Apply(true));
    assert_eq!(rows(&app), [(0, 0)]);
    app.frame_action(A::Draft(Filter {
        listener_port: "65536".into(),
        ..filter.clone()
    }));
    app.frame_action(A::Apply(true));
    assert!(app.traffic.frames.error.is_some());
    assert_eq!(rows(&app), [(0, 0)]);
    app.frame_action(A::Draft(Filter {
        negative: true,
        listener_port: String::new(),
        port: String::new(),
        ..filter
    }));
    app.frame_action(A::Apply(true));
    assert_eq!(
        app.traffic.frames.rows(&app.project, "", None, false),
        [(2, (1, 0))]
    );
    app.frame_action(A::Draft(Filter {
        opcode: Some(9),
        ..Default::default()
    }));
    app.frame_action(A::Apply(true));
    assert_eq!(rows(&app), [(0, 2)]);
}

#[test]
fn detached_history_shares_arrivals_and_notes_but_keeps_its_own_filter_and_selection() {
    let mut app = sample();
    let _ = app.update(M::Traffic(E::Frame(0, 1)));
    let _ = app.update(M::OpenFrameWindow);
    let id = app.project_windows().next().unwrap();
    let event = |m| M::FrameWindow(id, Box::new(m));
    let _ = app.update(event(M::Search("other.invalid".into())));
    let _ = app.update(event(send(A::Open(Dialog::Filter))));
    drop(app.window_view(id));
    let _ = app.update(event(send(A::Draft(Filter {
        port: "8181".into(),
        ..Default::default()
    }))));
    let _ = app.update(event(send(A::Apply(true))));
    assert_eq!(app.project.websocket_history, Filter::default());
    assert!(app.search.is_empty());
    assert_eq!(app.traffic.frame, Some((0, 1)));
    let mut arrival = app.project.entries[1].frames[0].clone();
    arrival.data = "later".into();
    app.project.entries[1].frames.push(arrival);
    let _ = app.update(event(M::Traffic(E::FrameMenu((1, 1)))));
    assert_eq!(
        app.traffic.frame_windows[&id].selected(&app.project),
        [(1, 1)]
    );
    drop(app.window_view(id));
    let _ = app.update(event(frame_note((1, 1))));
    let _ = app.update(event(send(A::Note("checked".into()))));
    let _ = app.update(event(send(A::Save((1, 1)))));
    let _ = app.update(event(send(A::Details)));
    assert_eq!(notes(&app.project, (1, 1)), "checked");
    assert_eq!(app.traffic.frame, Some((0, 1)));
    assert!(!app.traffic.frames.details);
    drop(app.window_view(id));
    let _ = app.update(event(frame_note((1, 1))));
    let _ = app.update(M::Traffic(E::Frame(1, 0)));
    let _ = app.update(send(A::Open(Dialog::Remove { all: false })));
    let _ = app.update(send(A::Delete));
    assert_eq!(app.traffic.frame_windows[&id].popup, None);
    assert_eq!(notes(&app.project, (1, 0)), "checked");
    let _ = app.update(M::Close(id));
    assert!(app.project_windows().next().is_none());
    let _ = app.update(event(send(A::Reset)));
    assert!(app.traffic.frame_windows.is_empty());
}

#[test]
fn detached_ctrl_r_uses_the_window_selection_and_project_replacement_closes_it() {
    use iced::keyboard::{
        Event, Key, Location, Modifiers,
        key::{NativeCode, Physical},
    };
    let mut app = sample();
    let _ = app.update(M::Traffic(E::Frame(0, 0)));
    let _ = app.update(M::OpenFrameWindow);
    let id = app.project_windows().next().unwrap();
    let _ = app.update(M::FrameWindow(id, Box::new(M::Traffic(E::Frame(1, 0)))));
    let key = Key::Character("r".into());
    let _ = app.update(M::Key(
        id,
        Event::KeyPressed {
            modified_key: key.clone(),
            key,
            modifiers: Modifiers::COMMAND,
            physical_key: Physical::Unidentified(NativeCode::Unidentified),
            location: Location::Standard,
            repeat: false,
            text: None,
        },
    ));
    assert_eq!(app.project.drafts, ["hello chat"]);
    assert!(app.project.draft_info[0].websocket);
    app.replace(Project::default(), "Next project".into());
    assert!(app.project_windows().next().is_none());
}

#[test]
fn clearing_history_preserves_frames_received_while_confirmation_is_open() {
    let mut app = sample();
    app.frame_action(A::Open(Dialog::Remove { all: true }));
    let mut incoming = app.project.entries[0].frames[0].clone();
    incoming.data = "new arrival".into();
    app.project.entries[0].frames.push(incoming);
    app.frame_action(A::Delete);
    assert_eq!(rows(&app), [(0, 0)]);
    assert_eq!(app.project.frame((0, 0)).unwrap().data, "new arrival");
}

fn sample() -> App {
    let project=Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"wss://example.invalid/chat"},"response":{"status":101},"_webSocketMessages":[
            {"type":"send","opcode":1,"time":1700000000.5,"data":"Hello"},
            {"type":"receive","opcode":2,"data":"AQI="}]},
        {"request":{"method":"GET","url":"ws://other.invalid:8181/room"},"response":{"status":101},"_webSocketMessages":[
            {"type":"receive","opcode":1,"data":"hello chat"}]}
    ]}}"#).unwrap();
    let mut app = App {
        project,
        ..App::default()
    };
    app.go(Tab::Proxy, 2);
    app
}
fn rows(app: &App) -> Vec<FrameIndex> {
    let t = &app.traffic;
    t.frames
        .rows(&app.project, &app.search, t.frame_exchange, t.scope_only)
        .into_iter()
        .map(|(_, key)| key)
        .collect()
}

#[test]
fn simultaneous_connections_keep_arrival_numbers_across_column_sorts() {
    let mut app = sample();
    app.project.entries[0].frames[0].time = Some(1.);
    app.project.entries[1].frames[0].time = Some(2.);
    app.project.entries[0].frames[1].time = Some(3.);
    assert_eq!(rows(&app), [(0, 0), (1, 0), (0, 1)]);
    app.frame_action(A::Sort(F::Length));
    assert_eq!(
        app.traffic.frames.rows(&app.project, "", None, false),
        [(2, (0, 1)), (0, (0, 0)), (1, (1, 0))]
    );
    app.frame_action(A::Sort(F::Number));
    assert_eq!(app.frame_keys(), [(0, 0), (1, 0), (0, 1)]);
}

#[test]
fn quick_search_and_exchange_selection_survive_disabling_draft_filters() {
    let mut app = sample();
    assert_eq!(rows(&app), [(0, 0), (0, 1), (1, 0)]);
    app.frame_action(A::Open(Dialog::Filter));
    app.frame_action(A::Draft(Filter {
        term: "^hello".into(),
        regex: true,
        case: true,
        port: "8181".into(),
        ..Default::default()
    }));
    assert_eq!(rows(&app).len(), 3);
    app.frame_action(A::Apply(false));
    assert_eq!(rows(&app), [(1, 0)]);
    app.frame_action(A::Draft(Filter {
        term: "(".into(),
        regex: true,
        ..Default::default()
    }));
    app.frame_action(A::Apply(true));
    assert!(app.traffic.frames.error.is_some());
    assert_eq!(app.popup, Some(Popup::Frames(Dialog::Filter)));
    assert_eq!(rows(&app), [(1, 0)]);
    app.frame_action(A::Revert);
    assert_eq!(app.traffic.frames.draft, Filter::default());
    app.frame_action(A::Enabled(false));
    app.search = "HELLO".into();
    assert_eq!(rows(&app), [(0, 0), (1, 0)]);
    app.traffic.frame_exchange = Some(0);
    assert_eq!(rows(&app), [(0, 0)]);
    app.frame_action(A::Reset);
    assert_eq!(rows(&app).len(), 3);
}
#[test]
fn optional_frame_metadata_survives_har_and_sorts_numerically() {
    let mut app = sample();
    app.project.entries[0].listener_port = Some(8081);
    let frame = &mut app.project.entries[0].frames[0];
    frame.connection_id = Some(123);
    frame.listener_port = Some(8082);
    frame.edited = Some(true);
    app.frame_action(A::Sort(F::Id));
    assert_eq!(rows(&app), [(0, 1), (1, 0), (0, 0)]);
    app.frame_action(A::Sort(F::Listener));
    assert_eq!(rows(&app), [(1, 0), (0, 1), (0, 0)]);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("messages.har");
    app.project.export_har(&path, &[0, 1]).unwrap();
    let restored = Project::from_har(&std::fs::read(path).unwrap()).unwrap();
    let original = restored.frame((0, 0)).unwrap();
    assert_eq!(original.edited, Some(true));
    assert_eq!(original.connection_id, Some(123));
    assert_eq!(listener_port(&restored.entries[0], original), Some(8082));
    assert_eq!(
        listener_port(&restored.entries[0], restored.frame((0, 1)).unwrap()),
        Some(8081)
    );
}
#[test]
fn range_follows_the_sort_and_bulk_annotations_leave_other_fields_alone() {
    use iced::keyboard::Modifiers;
    use kibo::core::Highlight;
    let mut app = sample();
    app.frame_action(A::Sort(F::Length));
    app.select_frame((0, 1), false);
    app.dock.modifiers = Modifiers::SHIFT;
    app.select_frame((1, 0), false);
    app.dock.modifiers = Modifiers::COMMAND;
    app.select_frame((0, 0), false);
    app.select_frame((0, 1), true);
    assert_eq!(app.selected_frames(), [(0, 1), (1, 0)]);
    assert_eq!(
        app.frame_urls(),
        "wss://example.invalid/chat\nws://other.invalid:8181/room"
    );
    app.frame_action(A::Mark(Some(Highlight::Cyan)));
    app.frame_action(A::Open(Dialog::Note((0, 1))));
    app.frame_action(A::Note("Seen".into()));
    app.frame_action(A::Save((0, 1)));
    for key in [(0, 1), (1, 0)] {
        let r = app.project.frame_review(key).unwrap();
        assert_eq!(r.notes, "Seen");
        assert_eq!(r.highlight(), Some(Highlight::Cyan));
    }
    assert!(app.project.frame_review((0, 0)).is_none());
    let _ = app.update(M::Search("other.invalid".into()));
    assert_eq!(app.selected_frames(), [(1, 0)]);
    app.frame_action(A::Mark(None));
    assert_eq!(app.project.frame_review((1, 0)).unwrap().notes, "Seen");
    assert!(app.project.frame_review((0, 1)).unwrap().highlighted);
}

#[test]
fn delete_requires_confirmation_and_keeps_the_surviving_frame_notes() {
    let mut app = sample();
    let request = app.project.entries[0].request.clone();
    app.project.set_frame_review(
        (0, 1),
        FrameReview {
            notes: "binary".into(),
            ..Default::default()
        },
    );
    app.select_frame((0, 0), true);
    app.frame_action(A::Open(Dialog::Remove { all: false }));
    let _ = app.update(M::Dismiss);
    app.frame_action(A::Delete);
    assert_eq!(rows(&app).len(), 3);
    app.frame_action(A::Open(Dialog::Remove { all: false }));
    app.frame_action(A::Delete);
    assert_eq!(app.project.frame((0, 0)).unwrap().data, "AQI=");
    assert_eq!(notes(&app.project, (0, 0)), "binary");
    assert!(app.project.frame_review((0, 1)).is_none());
    app.search = "other.invalid".into();
    app.frame_action(A::Open(Dialog::Remove { all: true }));
    app.frame_action(A::Delete);
    assert!(app.project.entries.iter().all(|e| e.frames.is_empty()));
    assert!(app.project.frame_reviews.is_empty());
    assert_eq!(app.project.entries[0].request, request);
    assert!(app.dirty);
}

#[test]
fn websocket_text_selection_and_search_do_not_cross_messages() {
    use crate::edit_menu::Menu;
    use crate::message_view::Action as P;
    let mut app = sample();
    let _ = app.update(M::Traffic(E::Frame(0, 0)));
    let _ = app.update(M::Pane(false, P::Find("ell".into())));
    assert_eq!(app.panes[0].matches.ranges.len(), 1);
    let _ = app.update(M::Pane(false, P::Select(1..4)));
    assert_eq!(
        app.menu_text(Menu::Frame((0, 0)), false).as_deref(),
        Some("ell")
    );
    let _ = app.update(M::Traffic(E::Frame(0, 1)));
    assert_eq!(
        app.menu_text(Menu::Frame((0, 1)), false).as_deref(),
        Some("AQI=")
    );
    assert!(app.panes[0].matches.ranges.is_empty());
}

#[test]
fn sorting_and_annotation_filters_keep_frame_identity_and_har_clean() {
    let mut app = sample();
    let key = (0, 1);
    for a in [
        A::Open(Dialog::Note(key)),
        A::Note("Private annotation".into()),
        A::Highlight(Some(kibo::core::Highlight::Magenta)),
        A::Save(key),
        A::Sort(F::Length),
    ] {
        app.frame_action(a);
    }
    assert!(app.dirty);
    assert_eq!(rows(&app), [key, (0, 0), (1, 0)]);
    app.frame_action(A::Sort(F::Length));
    assert_eq!(rows(&app), [(1, 0), (0, 0), key]);
    app.frame_action(A::Draft(Filter {
        notes: true,
        highlighted: true,
        hide_out: true,
        opcode: Some(2),
        ..Default::default()
    }));
    app.frame_action(A::Apply(true));
    assert_eq!(rows(&app), [key]);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("saved.osrust");
    app.project.save(&path).unwrap();
    let mut project = Project::load(&path).unwrap();
    assert_eq!(notes(&project, key), "Private annotation");
    assert_eq!(
        project.frame_review(key).unwrap().highlight(),
        Some(kibo::core::Highlight::Magenta)
    );
    let har = temp.path().join("export.har");
    project.export_har(&har, &[0]).unwrap();
    let exported = std::fs::read_to_string(har).unwrap();
    assert!(!exported.contains("Private annotation"));
    assert_eq!(
        Project::from_har(exported.as_bytes())
            .unwrap()
            .frame(key)
            .unwrap()
            .data,
        "AQI="
    );
    assert!(project.set_frame_review(key, FrameReview::default()));
    assert!(project.frame_reviews.is_empty());
    assert!(!project.set_frame_review((5, 2), FrameReview::default()));
}

#[test]
fn frame_dialogs_and_layout_retain_at_least_one_column() {
    let mut app = sample();
    for (w, h) in [(850., 560.), (1280., 800.), (1920., 1080.)] {
        app.width = w;
        app.height = h;
        for dialog in [
            Dialog::Filter,
            Dialog::Columns,
            Dialog::Note((0, 0)),
            Dialog::Help,
        ] {
            app.frame_action(A::Open(dialog));
            drop(app.view());
        }
        for mode in [Mode::Pretty, Mode::Raw, Mode::Hex] {
            let _ = app.update(M::Pane(false, crate::message_view::Action::Mode(mode)));
            drop(app.view());
        }
    }
    for (_, field, _) in COLUMNS {
        app.frame_action(A::Show(field, false));
    }
    assert_eq!(app.traffic.frames.columns().count(), 1);
    app.frame_action(A::Restore);
    assert_eq!(app.traffic.frames.columns().count(), 10);
}

#[test]
fn stored_payload_modes_keep_unicode_and_bound_long_previews() {
    use crate::message_view::frame_preview;
    assert_eq!(frame_preview("é", Mode::Raw), ("é".to_owned(), false));
    assert!(
        frame_preview("é", Mode::Hex)
            .0
            .starts_with("00000000  c3 a9")
    );
    assert!(
        frame_preview(r#"{"key":"value"}"#, Mode::Pretty)
            .0
            .contains('\n')
    );
    assert!(frame_preview(&"界".repeat(180000), Mode::Raw).1);
}
#[test]
fn clipboard_uses_only_the_visible_frame() {
    let mut app = sample();
    let _ = app.update(M::Traffic(E::Frame(0, 1)));
    assert!(matches!(
        app.frame_shortcut(E::CopyFrame),
        M::Traffic(E::CopyFrame((0, 1)))
    ));
    app.search = "other.invalid".into();
    assert!(matches!(
        app.frame_shortcut(E::CopyFrame),
        M::Traffic(E::CopyFrame((1, 0)))
    ));
    app.search = "absent".into();
    assert!(matches!(app.frame_shortcut(E::CopyFrame), M::Ignore));
}
#[test]
fn archived_intercept_keeps_each_edit_and_ignores_stale_decisions() {
    use crate::traffic::intercept::{Action as I, FrameAction as F};
    use iced::widget::text_editor::{Action, Edit};
    let mut app = sample();
    let input = |id, action| M::Traffic(E::Intercept(I::Frame(id, action)));
    let _ = app.update(M::Traffic(E::Intercept(I::ReviewFrames(vec![
        (0, 0),
        (0, 1),
    ]))));
    assert!(app.intercept_page() && app.intercept_waiting());
    assert!(!app.traffic.intercept.enabled);
    drop(app.intercept_view());
    let _ = app.update(input(0, F::Edit));
    let _ = app.update(input(0, F::Input(Action::Edit(Edit::Insert('é')))));
    let _ = app.update(input(1, F::Select));
    let stale = app.named_shortcut("Drop intercepted message");
    let _ = app.update(input(0, F::Select));
    let _ = app.update(stale);
    let _ = app.update(input(0, F::Preview));
    let _ = app.update(app.named_shortcut("Forward all intercepted messages"));
    assert_eq!(app.project.drafts, ["éHello", "AQI="]);
    assert_eq!(app.project.entries[0].frames[0].data, "Hello");
    assert_eq!(app.project.draft_info[1].recorded_frame.unwrap().opcode, 2);
    assert!(app.intercept_page() && !app.intercept_waiting());
}

#[test]
fn archived_intercept_preserves_selection_and_drafts_across_protocols() {
    use crate::traffic::intercept::{Action as I, FrameAction as F};
    use iced::widget::text_editor::{Action, Edit};
    let mut app = sample();
    let event = |action| M::Traffic(E::Intercept(action));
    let _ = app.update(event(I::ReviewFrames(vec![(0, 0)])));
    let _ = app.update(event(I::Frame(0, F::Edit)));
    let _ = app.update(event(I::Frame(
        0,
        F::Input(Action::Edit(Edit::Insert('!'))),
    )));
    let stale = app.named_shortcut("Drop all intercepted messages");
    let _ = app.update(event(I::LoadHistory));
    let _ = app.update(stale);
    assert!(app.traffic.intercept.archived_editor().is_some());
    let _ = app.update(event(I::Select(0)));
    assert_eq!(app.message_selection(), Some(0));
    let _ = app.update(event(I::Frame(0, F::Select)));
    assert_eq!(app.message_selection(), None);
    drop(app.intercept_view());
    let _ = app.update(app.archived_shortcut("s", false).unwrap());
    assert_eq!(app.project.drafts, ["!Hello"]);
    assert_eq!(app.message_selection(), Some(0));
    assert_eq!(app.project.entries[0].frames[0].data, "Hello");
}

#[test]
fn archived_intercept_uses_one_table_and_returns_to_oldest_after_drop() {
    use crate::traffic::intercept::{Action as I, FrameAction as F};
    let mut app = sample();
    let event = |action| M::Traffic(E::Intercept(action));
    let _ = app.update(event(I::LoadHistory));
    let _ = app.update(event(I::Select(1)));
    let _ = app.update(event(I::ReviewFrames(vec![(0, 0), (0, 1)])));
    assert_eq!(app.message_selection(), Some(1));
    drop(app.intercept_view());
    let _ = app.update(event(I::Frame(1, F::Select)));
    let _ = app.update(app.named_shortcut("Drop intercepted message"));
    assert_eq!(app.message_selection(), Some(0));
    let _ = app.update(app.named_shortcut("Forward all intercepted messages"));
    assert!(!app.intercept_waiting());
    assert_eq!(app.project.drafts, ["Hello"]);
    assert_eq!(app.project.entries[0].frames.len(), 2);
}

#[test]
fn archived_intercept_skips_metadata_and_survives_history_removal() {
    use crate::traffic::intercept::Action as I;
    let mut app = sample();
    let frame = &mut app.project.entries[0].frames[0];
    frame.data.clear();
    frame.payload_bytes = Some(12);
    let _ = app.update(M::Traffic(E::Intercept(I::ReviewFrames(vec![
        (0, 0),
        (1, 0),
    ]))));
    app.project.entries[1].frames.clear();
    let _ = app.update(app.repeater_shortcut());
    assert_eq!(app.project.drafts, ["hello chat"]);
    assert_eq!(app.tab, Tab::Repeater);
    app.go(Tab::Proxy, 0);
    let _ = app.update(app.named_shortcut("Drop intercepted message"));
    assert!(!app.intercept_waiting());
    assert_eq!(app.project.drafts.len(), 1);
}

#[test]
fn saved_frame_opens_as_an_independent_local_message() {
    let mut app = sample();
    let _ = app.update(M::Traffic(E::Frame(0, 0)));
    let _ = app.update(app.named_shortcut("Send to Repeater"));
    assert_eq!(app.tab, Tab::Repeater);
    assert_eq!(app.project.drafts, ["Hello"]);
    assert!(app.project.draft_info[0].websocket);
    assert_eq!(app.draft_source(), None);
    let _ = app.update(M::Edit(
        0,
        iced::widget::text_editor::Action::Edit(iced::widget::text_editor::Edit::Insert('!')),
    ));
    assert_eq!(app.project.entries[0].frames[0].data, "Hello");
}

#[test]
fn repeater_uses_websocket_schemes_for_recorded_http_upgrades() {
    let project = Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://example.invalid:8443/chat?q=a%2Fb"},"response":{"status":101},"_webSocketMessages":[
            {"type":"receive","opcode":1,"data":"secure"}]},
        {"request":{"method":"GET","url":"http://other.invalid:8181/room"},"response":{"status":101},"_webSocketMessages":[
            {"type":"send","opcode":1,"data":"plain"}]}
    ]}}"#).unwrap();
    let mut app = App {
        project,
        ..App::default()
    };

    for (i, (scheme, target)) in [
        ("https", "wss://example.invalid:8443/chat?q=a%2Fb"),
        ("http", "ws://other.invalid:8181/room"),
    ]
    .into_iter()
    .enumerate()
    {
        let _ = app.update(M::Traffic(E::DraftFrame((i, 0))));
        assert_eq!(
            app.project.draft_info[i].socket_url.as_deref(),
            Some(target)
        );
        assert_eq!(app.project.entries[i].url.scheme(), scheme);
    }
    assert_eq!(app.project.drafts, ["secure", "plain"]);
}

#[test]
fn editing_a_repeater_websocket_url_leaves_the_capture_untouched() {
    use crate::drafts::{Command as C, Dialog, Event};
    let mut app = sample();
    let key = (0, 1);
    let _ = app.update(M::Traffic(E::DraftFrame(key)));
    let before = app.project.draft_info[0].recorded_frame;
    for command in [
        C::Show(Dialog::SocketTarget),
        C::SetText("ws://other.invalid:8181/room".into()),
        C::SaveSocketTarget,
    ] {
        let _ = app.update(M::DraftAction(Event::Strip(command)));
    }
    assert_eq!(
        app.project.draft_info[0].socket_url.as_deref(),
        Some("ws://other.invalid:8181/room")
    );
    assert_eq!(app.project.draft_info[0].recorded_frame, before);
    assert_eq!(app.project.drafts, ["AQI="]);
    assert_eq!(
        app.project.entries[0].url.as_str(),
        "wss://example.invalid/chat"
    );
    assert_eq!(app.project.frame(key).unwrap().data, "AQI=");
}

#[test]
fn repeater_duplicate_is_empty_and_does_not_inherit_recorded_frame_metadata() {
    let mut app = sample();
    let _ = app.update(M::Traffic(E::DraftFrame((0, 1))));
    let _ = app.update(M::DraftAction(crate::drafts::Event::Duplicate));
    let _ = app.update(M::DraftAction(crate::drafts::Event::Strip(
        crate::drafts::Command::NewSocket,
    )));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("repeater.osrust");
    app.project.save(&path).unwrap();
    let restored = Project::load(&path).unwrap();
    assert_eq!(restored.drafts, ["AQI=", "", ""]);
    let original = restored.draft_info[0].recorded_frame.as_ref().unwrap();
    assert_eq!(original.opcode, 2);
    assert_eq!(original.direction, kibo::websocket::Direction::Incoming);
    for info in &restored.draft_info[..2] {
        assert_eq!(
            info.socket_url.as_deref(),
            Some("wss://example.invalid/chat")
        );
    }
    assert!(restored.draft_info[1].websocket);
    assert!(restored.draft_info[1].recorded_frame.is_none());
    assert!(restored.draft_info[2].recorded_frame.is_none());
    assert!(restored.draft_info[2].socket_url.is_none());
    assert_eq!(restored.frame((0, 1)).unwrap().data, "AQI=");
}

#[test]
fn old_frame_highlights_default_to_yellow_and_clear_without_losing_notes() {
    let mut app = sample();
    let key = (0, 0);
    let legacy: FrameReview =
        serde_json::from_str(r#"{"notes":"Keep","highlighted":true}"#).unwrap();
    assert_eq!(legacy.highlight(), Some(kibo::core::Highlight::Yellow));
    assert!(app.project.set_frame_review(key, legacy));
    for a in [
        A::Open(Dialog::Note(key)),
        A::Highlight(None),
        A::Save(key),
        A::Draft(Filter {
            highlighted: true,
            ..Default::default()
        }),
        A::Apply(true),
    ] {
        app.frame_action(a);
    }
    assert!(rows(&app).is_empty());
    let review = app.project.frame_review(key).unwrap();
    assert_eq!(review.highlight(), None);
    assert_eq!(review.notes, "Keep");
}

#[test]
fn send_frame_uses_the_clicked_payload_or_visible_filtered_row() {
    use crate::edit_menu::Menu;
    let mut app = sample();
    let _ = app.update(M::Traffic(E::FrameMenu((0, 1))));
    assert_eq!(app.popup, Some(Popup::Editor(Menu::Frame((0, 1)))));
    let _ = app.update(app.named_shortcut("Send to Decoder"));
    assert!(app.popup.is_none());
    assert_eq!(app.tab, Tab::Decoder);
    assert!(app.project.decoder_hex);
    assert_eq!(app.project.decoder_input, "01 02");
    app.go(Tab::Proxy, 2);
    app.search = "absent".into();
    assert!(matches!(app.named_shortcut("Send to Comparer"), M::Ignore));
    app.search = "other.invalid".into();
    let _ = app.update(app.named_shortcut("Send to Comparer"));
    assert_eq!(app.tab, Tab::Comparer);
    assert_eq!(&*app.project.comparer_items[0].data, b"hello chat");
}

#[test]
fn send_from_repeater_reads_current_draft_or_requested_saved_side() {
    let mut app = sample();
    let response = app.project.entries[0].response.clone();
    app.create_draft("draft".into(), Some(0));
    use iced::widget::text_editor::{Action, Edit, Motion};
    app.edit_draft(Action::Move(Motion::End));
    app.edit_draft(Action::Edit(Edit::Insert('!')));
    app.edit_draft(Action::Select(Motion::Left));
    let _ = app.update(app.named_shortcut("Send request to Comparer"));
    assert_eq!(&*app.project.comparer_items[0].data, b"draft!");
    app.go(Tab::Repeater, 0);
    let _ = app.update(app.named_shortcut("Send response to Comparer"));
    assert_eq!(&*app.project.comparer_items[1].data, response.as_bytes());
    app.create_socket_draft("unsaved".into());
    app.traffic.active_response = true;
    assert!(matches!(
        app.named_shortcut("Send response to Comparer"),
        M::Ignore
    ));
    let _ = app.update(app.named_shortcut("Send to Decoder"));
    assert_eq!(app.project.decoder_input, "unsaved");
}
#[test]
fn settings_update_the_same_filter_as_history_and_survive_reopening() {
    let mut app = sample();
    let _ = app.update(M::Settings(crate::settings::Event::FrameDirection(
        Some(true),
        false,
    )));
    assert_eq!(rows(&app), [(0, 1), (1, 0)]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("frames.osrust");
    app.project.save(&path).unwrap();
    app.replace(Project::load(&path).unwrap(), "Saved".into());
    app.go(Tab::Proxy, 2);
    assert_eq!(rows(&app), [(0, 1), (1, 0)]);
    app.frame_action(A::Reset);
    assert_eq!(rows(&app).len(), 3);
}

#[test]
fn switching_connections_preserves_4096_binary_frame_length_and_full_payload_when_reselected() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use kibo::core::web_socket_message::{Op, preview_of};
    use kibo::websocket::PayloadEncoding;

    let mut app = sample();
    let binary_a: Vec<u8> = (0..4096).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect();
    let preview_a = preview_of(Op::Binary, &binary_a);
    assert_eq!(preview_a.len(), 123);

    {
        let frame_a = &mut app.project.entries[0].frames[1];
        frame_a.opcode = 2;
        frame_a.encoding = PayloadEncoding::Base64;
        frame_a.data = STANDARD.encode(&binary_a);
        frame_a.payload_bytes = Some(4096);
    }

    // Select Frame A on connection 0 first -> full 4096 bytes available for the active pane.
    let _ = app.update(M::Traffic(E::Frame(0, 1)));
    assert_eq!(app.traffic.frame, Some((0, 1)));
    assert_eq!(app.project.entries[0].frames[1].payload_len(), 4096);

    // Switch to connection 1 -> Frame B is selected and Frame A length metadata remains untouched.
    let _ = app.update(M::Traffic(E::FrameExchange(Some(1))));
    assert_eq!(rows(&app), [(1, 0)]);
    let _ = app.update(M::Traffic(E::Frame(1, 0)));
    assert_eq!(app.traffic.frame, Some((1, 0)));
    drop(app.view());

    // Switch back to connection 0 and re-select Frame A -> full 4096-byte payload is readable.
    let _ = app.update(M::Traffic(E::FrameExchange(Some(0))));
    assert_eq!(rows(&app), [(0, 0), (0, 1)]);
    let _ = app.update(M::Traffic(E::Frame(0, 1)));
    drop(app.view());

    assert_eq!(app.traffic.frame, Some((0, 1)));
    let frame_a = &app.project.entries[0].frames[1];
    assert_eq!(frame_a.payload_len(), 4096);
    assert_eq!(
        frame_a.encoding.bytes(&frame_a.data).as_ref(),
        binary_a.as_slice()
    );

    // Active pane loaded all 4096 bytes for the selected frame (tail of Base64 payload is searchable).
    let tail_b64 = frame_a.data[frame_a.data.len() - 16..].to_owned();
    let _ = app.update(M::Pane(false, crate::message_view::Action::Find(tail_b64)));
    assert!(!app.panes[0].matches.ranges.is_empty());
}

#[test]
fn selecting_w2_and_filtering_incoming_keeps_w2_detail_and_w1_data() {
    // Place W2 beyond the old 160-row cutoff.
    let mut frames_w1 = vec![r#"{"type":"receive","opcode":1,"data":"w1-frame-1"}"#.to_string()];
    for i in 0..170 {
        frames_w1.push(format!(
            r#"{{"type":"receive","opcode":1,"data":"w1-pad-{i}"}}"#
        ));
    }
    let har = format!(
        r#"{{"log":{{"entries":[
            {{"request":{{"method":"GET","url":"wss://w1.invalid/ws"}},"response":{{"status":101}},"_webSocketMessages":[{}]}},
            {{"request":{{"method":"GET","url":"wss://w2.invalid/ws"}},"response":{{"status":101}},"_webSocketMessages":[
                {{"type":"receive","opcode":1,"data":"w2-frame-1"}},
                {{"type":"send","opcode":1,"data":"w2-outgoing"}}
            ]}}
        ]}}}}"#,
        frames_w1.join(",")
    );
    let mut app = App {
        project: Project::from_har(har.as_bytes()).unwrap(),
        ..App::default()
    };
    app.project.entries[0].frames[0].connection_id = Some(1);
    app.project.entries[1].frames[0].connection_id = Some(2);
    app.project.entries[1].frames[1].connection_id = Some(2);
    app.go(Tab::Proxy, 2);

    // Select W2 incoming frame (1, 0).
    assert_eq!(app.frame_keys().len(), 173);
    let _ = app.update(M::Traffic(E::Frame(1, 0)));
    let _ = app.sync_panes();
    assert_eq!(app.selected_frames(), [(1, 0)]);

    // Filtering retains the selected frame even near the end of the list.
    app.frame_action(A::Draft(Filter {
        hide_out: true,
        ..Default::default()
    }));
    app.frame_action(A::Apply(true));
    let _ = app.sync_panes();
    assert_eq!(app.selected_frames(), [(1, 0)]);
    let _ = app.update(M::Pane(
        false,
        crate::message_view::Action::Find("w2-frame-1".into()),
    ));
    assert_eq!(app.panes[0].matches.ranges.len(), 1);
    assert_eq!(app.project.entries[0].frames.len(), 171);
    assert_eq!(app.project.entries[0].frames[0].data, "w1-frame-1");
}

#[test]
fn websocket_columns_resize_clamp_reset_and_clear_on_restore() {
    let mut app = App::default();
    let base = app.traffic.frames.total_width(1000.);
    app.frame_action(A::ResizeColumn(F::Url, Some(10.)));
    assert_eq!(app.traffic.frames.widths, [(F::Url, super::super::table::MIN_COL_WIDTH)]);
    app.frame_action(A::ResizeColumn(F::Url, Some(640.)));
    assert!(app.traffic.frames.total_width(1000.) > base);
    app.frame_action(A::ResizeColumn(F::Url, None));
    assert!(app.traffic.frames.widths.is_empty());
    app.frame_action(A::ResizeColumn(F::Notes, Some(400.)));
    app.frame_action(A::Restore);
    assert!(app.traffic.frames.widths.is_empty());
}

#[test]
fn websocket_rows_cache_reuses_rc_and_invalidates_on_change() {
    let mut app = crate::traffic::tests::sample();
    app.project.entries[0].frames.push(kibo::WebSocketFrame {
        direction: "outgoing".into(),
        opcode: 1,
        data: "hello".into(),
        ..Default::default()
    });
    let first = app.traffic.frames.rows_cached(&app.project, "", None, false);
    let second = app.traffic.frames.rows_cached(&app.project, "", None, false);
    assert!(std::rc::Rc::ptr_eq(&first, &second));
    assert_eq!(first.len(), 1);

    app.project.entries[0].frames.push(kibo::WebSocketFrame {
        direction: "incoming".into(),
        opcode: 1,
        data: "world".into(),
        ..Default::default()
    });
    let third = app.traffic.frames.rows_cached(&app.project, "", None, false);
    assert!(!std::rc::Rc::ptr_eq(&first, &third));
    assert_eq!(third.len(), 2);
}
