use super::*;
use crate::tests::finish;

fn archive() -> App {
    let mut project = Project::from_har(
        br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://docs.invalid/a"},"response":{"status":200}},
        {"request":{"method":"GET","url":"https://docs.invalid/b"},"response":{"status":200}}
    ]}}"#,
    )
    .unwrap();
    project.entries[0].request = "GET /a HTTP/1.1\r\nX-Label: One\r\n\r\nCafé [three]".into();
    project.entries[0].response = "HTTP/1.1 200 OK\nX-Label: Two\n\nFour".into();
    project.entries[1].response.clear();
    App {
        project,
        ..App::default()
    }
}

fn open(app: &mut App) -> window::Id {
    let previous: Vec<_> = app.project_windows().collect();
    let _ = app.update(M::OpenSearch);
    app.project_windows()
        .find(|id| !previous.contains(id))
        .unwrap()
}

fn query(app: &mut App, id: window::Id, term: &str) -> Vec<usize> {
    let _ = app.update(M::SearchWindow(id, E::Term(term.into())));
    finish(app, M::SearchWindow(id, E::Go));
    assert!(app.searches[&id].scan.is_none());
    app.searches[&id].results.clone()
}

#[test]
fn searches_only_enabled_sections_and_respects_case_and_scope() {
    let mut app = archive();
    let id = open(&mut app);
    for (i, term) in ["One", "Two", "CAFÉ [three]", "Four"].iter().enumerate() {
        assert_eq!(query(&mut app, id, term), [0]);
        let _ = app.update(M::SearchWindow(id, E::Set(OptionKey::Location(i), false)));
        assert!(query(&mut app, id, term).is_empty());
    }
    let _ = app.update(M::SearchWindow(id, E::Set(OptionKey::Negative, true)));
    assert_eq!(query(&mut app, id, "One"), [0, 1]);
    app.project
        .scope
        .add("https://docs.invalid/", false, false)
        .unwrap();
    app.project
        .scope
        .add("https://docs.invalid/b", true, false)
        .unwrap();
    for key in [OptionKey::Location(2), OptionKey::Scope, OptionKey::Case] {
        let _ = app.update(M::SearchWindow(id, E::Set(key, true)));
    }
    assert_eq!(query(&mut app, id, "CAFÉ"), [0]);
    assert!(query(&mut app, id, "Café").is_empty());
}

#[test]
fn invalid_regex_clears_results_and_empty_input_resets_the_window() {
    let mut app = archive();
    let id = open(&mut app);
    let _ = app.update(M::SearchWindow(id, E::Set(OptionKey::Regex, true)));
    assert!(query(&mut app, id, r"One\r\n\r\nCafé").is_empty());
    assert_eq!(query(&mut app, id, r"^Caf.\s"), [0]);
    let _ = app.update(M::SearchWindow(id, E::Select(0)));
    assert!(query(&mut app, id, "[").is_empty());
    assert!(app.searches[&id].selected.is_none());
    assert!(app.searches[&id].error.is_some());
    drop(app.window_view(id));
    assert!(query(&mut app, id, "").is_empty());
    assert!(app.searches[&id].error.is_none());
}

#[test]
fn windows_refresh_independently_and_close_on_project_switch() {
    let mut app = archive();
    let tab = app.tab;
    let a = open(&mut app);
    let b = open(&mut app);
    assert_ne!(
        app.searches[&a].panes[0].body_id(false),
        app.searches[&b].panes[0].body_id(false)
    );
    for id in [a, b] {
        assert_eq!(query(&mut app, id, "Four"), [0]);
    }
    let _ = app.update(M::SearchWindow(a, E::Set(OptionKey::Dynamic, true)));
    let _ = app.update(M::SearchWindow(b, E::Select(0)));
    app.project.entries.push(app.project.entries[0].clone());
    finish(&mut app, M::RefreshSearch);
    assert_eq!(app.searches[&a].results, [0, 2]);
    assert_eq!(app.searches[&b].results, [0]);
    assert_eq!(app.searches[&b].selected, Some(0));
    assert_eq!(app.tab, tab);
    drop(app.window_view(b));
    let _ = app.update(M::Close(b));
    assert_eq!(app.project_windows().collect::<Vec<_>>(), [a]);
    app.replace(Project::default(), "Next".into());
    let _ = app.update(M::SearchWindow(a, E::Go));
    assert!(app.searches.is_empty());
}

#[test]
fn large_archive_search_ignores_late_batches_and_matches_past_preview() {
    let mut app = archive();
    app.project
        .entries
        .resize(515, app.project.entries[0].clone());
    app.project.entries[514].response = format!("HTTP/1.1 200 OK\n\n{}tail", "x".repeat(1 << 20));
    let id = open(&mut app);
    let _ = app.update(M::SearchWindow(id, E::Term("One".into())));
    let _ = app.update(M::SearchWindow(id, E::Go));
    let late = app.searches[&id]
        .scan
        .as_ref()
        .unwrap()
        .job(&app.project)
        .unwrap()
        .run();
    let _ = app.update(M::SearchWindow(id, E::Term("tail".into())));
    let _ = app.update(M::SearchWindow(id, E::Go));
    finish(&mut app, M::SearchWindow(id, E::Completed(late)));
    assert!(app.searches[&id].results.is_empty());
    assert_eq!(query(&mut app, id, "tail"), [514]);
    assert_eq!(query(&mut app, id, "One").len(), 514);
    let _ = app.update(M::SearchWindow(id, E::Page(PAGE)));
    assert_eq!(app.searches[&id].offset, PAGE);
    drop(app.window_view(id));
}

#[test]
fn example_replacing_unfinished_merah_with_biru_shows_only_biru_and_clears_on_criteria_change() {
    let mut app = archive();
    app.project.entries[0].request =
        "GET /merah HTTP/1.1\r\nHost: docs.invalid\r\n\r\nmerah".into();
    app.project.entries[1].request = "GET /biru HTTP/1.1\r\nHost: docs.invalid\r\n\r\nbiru".into();
    let original_len = app.project.entries.len();

    let id = open(&mut app);
    let _ = app.update(M::SearchWindow(id, E::Term("merah".into())));
    let _ = app.update(M::SearchWindow(id, E::Go));
    let late_merah = app.searches[&id]
        .scan
        .as_ref()
        .unwrap()
        .job(&app.project)
        .unwrap()
        .run();

    // Replacing criteria with "biru" invalidates "merah" before Go, then running Go + delivering late "merah" keeps only "biru".
    let _ = app.update(M::SearchWindow(id, E::Term("biru".into())));
    assert!(app.searches[&id].results.is_empty());
    assert!(app.searches[&id].scan.is_none());

    finish(&mut app, M::SearchWindow(id, E::Go));
    let _ = app.update(M::SearchWindow(id, E::Completed(late_merah)));
    assert_eq!(app.searches[&id].results, [1]);

    // Toggling a section checkbox clears stale "biru" hits immediately and preserves source entries.
    let _ = app.update(M::SearchWindow(id, E::Set(OptionKey::Location(2), false)));
    assert!(app.searches[&id].results.is_empty());
    assert_eq!(app.project.entries.len(), original_len);
    drop(app.window_view(id));
}

#[test]
fn deep_regex_and_arrow_navigation_with_large_detail_pane_follow_selection() {
    let mut app = archive();
    app.project.entries[0].response = format!("HTTP/1.1 200 OK\n\n{}", "a".repeat(200_000));
    app.project.entries[1].response = "HTTP/1.1 200 OK\n\naaz".into();
    let id = open(&mut app);
    let _ = app.update(M::SearchWindow(id, E::Set(OptionKey::Regex, true)));

    // SearchWindowTest parity: (.|\n)*z counts as not found on 200k 'a' without stack overflow, and still matches "aaz".
    assert_eq!(query(&mut app, id, r"(.|\n)*z"), [1]);

    // Navigate request/response detail pair across results including large (>=64 KiB) worker-offloaded entry 0.
    let _ = app.update(M::SearchWindow(id, E::Set(OptionKey::Regex, false)));
    assert_eq!(query(&mut app, id, "HTTP/1.1"), [0, 1]);
    // Selecting large (>=64 KiB) entry 0 offloads detail formatting to workers::run via DocumentReady.
    finish(&mut app, M::SearchWindow(id, E::Select(0)));
    assert_eq!(app.searches[&id].selected, Some(0));
    let _ = app.update(M::SearchWindow(
        id,
        E::Pane(true, message_view::Action::SelectAll),
    ));
    assert!(
        app.searches[&id].panes[1]
            .inspector_selection()
            .is_some_and(|(idx, text)| idx == 0 && text.len() > 200_000)
    );

    // ArrowDown navigates to entry 1 and updates the Request/Response preview panes.
    let key_press = |named| iced::keyboard::Event::KeyPressed {
        key: iced::keyboard::Key::Named(named),
        modified_key: iced::keyboard::Key::Named(named),
        physical_key: iced::keyboard::key::Physical::Unidentified(
            iced::keyboard::key::NativeCode::Unidentified,
        ),
        location: iced::keyboard::Location::Standard,
        modifiers: iced::keyboard::Modifiers::empty(),
        text: None,
        repeat: false,
    };
    let _ = app.search_key(id, key_press(iced::keyboard::key::Named::ArrowDown));
    assert_eq!(app.searches[&id].selected, Some(1));
    let _ = app.update(M::SearchWindow(
        id,
        E::Pane(true, message_view::Action::Find("aaz".into())),
    ));
    assert_eq!(app.searches[&id].panes[1].matches.ranges.len(), 1);

    // ArrowUp navigates back to entry 0 and schedules its offloaded worker task.
    let up_task = app.search_key(id, key_press(iced::keyboard::key::Named::ArrowUp));
    assert_eq!(app.searches[&id].selected, Some(0));
    assert!(iced_runtime::task::into_stream(up_task).is_some());
    drop(app.window_view(id));
}
