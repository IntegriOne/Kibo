use super::organizer::{Action as A, Dialog as D};
use super::*;
use tempfile::tempdir;

fn organize(app: &mut App, action: A) {
    let _ = app.update(M::Traffic(E::Organize(action)));
}
fn send(app: &mut App, event: E) {
    let _ = app.update(M::Traffic(event));
}
fn folder(app: &mut App, dialog: D, name: &str) {
    organize(app, A::Open(dialog));
    organize(app, A::Name(name.into()));
    organize(app, A::Save);
}
fn saved() -> App {
    let mut app = tests::sample();
    send(&mut app, E::Bookmark(1));
    app.go(Tab::Logger, 0);
    send(&mut app, E::Bookmark(3));
    app.go(Tab::Organizer, 0);
    let _ = app.sync_panes();
    app
}

#[test]
fn collections_rename_move_and_empty_folders_survive_reopening() {
    let mut app = saved();
    folder(&mut app, D::New, "   Documents   ");
    assert_eq!(app.traffic.organizer.selected(), "Documents");
    assert!(app.filtered().is_empty());
    folder(&mut app, D::New, "Later");
    organize(&mut app, A::Choose("Inbox".into()));
    organize(&mut app, A::Open(D::Item(1)));
    organize(&mut app, A::Move(1, "Documents".into()));
    assert_eq!(app.filtered(), [3]);
    organize(&mut app, A::Search("doc".into()));
    assert_eq!(app.filtered(), [1]);
    folder(&mut app, D::Rename, "Review");
    assert_eq!(app.filtered(), [1]);
    let tmp = tempdir().unwrap();
    let path = tmp.path().join("review.osrust");
    app.project.save(&path).unwrap();
    let copy = Project::load(&path).unwrap();
    assert_eq!(copy.organizer_collections, ["Later", "Review"]);
    let a = copy.entries[1].annotation.as_ref().unwrap();
    assert_eq!(a.collection, "Review");
    assert_eq!(a.source_tool, "Target");
    assert!(!a.saved_at.is_empty());
    assert_eq!(
        copy.entries[3].annotation.as_ref().unwrap().source_tool,
        "Logger"
    );
}
#[test]
fn old_projects_and_blank_collection_names_use_inbox() {
    for json in [
        r#"{"caption":"old","notes":"x","status":"New","collection":""}"#,
        r#"{"notes":"x"}"#,
    ] {
        let a: kibo::Annotation = serde_json::from_str(json).unwrap();
        assert_eq!(organizer::collection(&a), "Inbox");
        assert_eq!(organizer::source(&a), "Import");
        assert_eq!(a.notes, "x");
    }
}
#[test]
fn organizer_contents_search_survives_collection_and_tool_navigation() {
    let mut app = saved();
    folder(&mut app, D::New, "Documents");
    organize(&mut app, A::Move(1, "Documents".into()));
    organize(&mut app, A::Choose("Inbox".into()));
    let _ = app.update(M::Search("q=1".into()));
    assert_eq!(app.filtered(), [3]);
    organize(&mut app, A::Search("Doc".into()));
    assert_eq!(app.traffic.organizer.selected(), "Documents");
    assert!(app.filtered().is_empty());
    organize(&mut app, A::Search("absent".into()));
    assert_eq!(app.traffic.organizer.selected(), "Inbox");
    assert_eq!(app.filtered(), [3]);
    app.go(Tab::Logger, 0);
    assert!(app.search.is_empty());
    let _ = app.update(M::Search("POST".into()));
    app.go(Tab::Organizer, 0);
    assert_eq!(app.search, "q=1");
}

#[test]
fn organizer_quick_search_is_separate_from_message_search() {
    use super::filter::Action as F;
    let mut app = saved();
    let entry = &mut app.project.entries[3];
    entry.response = "HTTP/1.1 204 OK\r\nX-Tag: sample-header\r\n\r\n".into();
    let saved = entry.annotation.as_mut().unwrap();
    saved.caption = "Review invoice".into();
    saved.notes = "Catatan ✓".into();
    for term in ["REVIEW INVOICE", "  CAtatan ✓ ", "q=1", "/A/B", "POST", "204"] {
        let _ = app.update(M::Search(term.into()));
        assert_eq!(app.filtered(), [3], "{term}");
    }
    for term in ["Inbox", "sample-header"] {
        let _ = app.update(M::Search(term.into()));
        assert!(app.filtered().is_empty(), "{term}");
    }
    let _ = app.update(M::Search("docs.invalid".into()));
    assert_eq!(app.filtered(), [3, 1]);
    let _ = app.update(M::Toggle(Popup::Filter));
    send(&mut app, E::Filter(F::Term("sample-header".into())));
    send(&mut app, E::Filter(F::Apply(true)));
    assert_eq!(app.filtered(), [3]);
    app.go(Tab::Logger, 0);
    assert_eq!(app.filtered().len(), 6);
    app.go(Tab::Organizer, 0);
    assert_eq!(app.filtered(), [3]);
}
#[test]
fn organizer_filter_cancel_revert_show_all_and_regex_errors_keep_groups_consistent() {
    use super::filter::{Action as F, Toggle as T};
    let mut app = saved();
    let mut expected_tools = app.organizer_tools();
    app.project.entries[1]
        .annotation
        .as_mut()
        .unwrap()
        .source_tool = "tARGET".into();
    app.project.entries[3]
        .annotation
        .as_mut()
        .unwrap()
        .source_tool = "Archive".into();
    // "tARGET" must reuse the existing Target entry. Only Archive is new.
    expected_tools.push("Archive".into());
    assert_eq!(app.organizer_tools(), expected_tools);
    let _ = app.update(M::Toggle(Popup::Filter));
    send(&mut app, E::Filter(F::Tool("Target".into(), false)));
    let _ = app.update(M::Dismiss);
    assert_eq!(app.filtered(), [3, 1]);
    let _ = app.update(M::Toggle(Popup::Filter));
    send(&mut app, E::Filter(F::Tool("Target".into(), false)));
    send(&mut app, E::Filter(F::Set(T::Regex, true)));
    send(&mut app, E::Filter(F::Term("[".into())));
    send(&mut app, E::Filter(F::Apply(true)));
    assert_eq!(app.popup, Some(Popup::Filter));
    assert_eq!(app.filtered(), [3, 1]);
    send(&mut app, E::Filter(F::Term(String::new())));
    send(&mut app, E::Filter(F::Apply(false)));
    assert_eq!(app.filtered(), [3]);
    send(&mut app, E::Filter(F::Revert));
    send(&mut app, E::Filter(F::Apply(true)));
    assert_eq!(app.filtered(), [3, 1]);
    let _ = app.update(M::Toggle(Popup::Filter));
    send(&mut app, E::Filter(F::Tool("Archive".into(), false)));
    send(&mut app, E::Filter(F::Set(T::Scope, true)));
    send(&mut app, E::Filter(F::Apply(false)));
    assert!(app.traffic.organizer.scope);
    assert!(!app.traffic.scope_only);
    send(&mut app, E::Filter(F::All(true)));
    send(&mut app, E::Filter(F::Apply(true)));
    assert!(!app.traffic.organizer.scope);
    assert_eq!(app.filtered(), [3, 1]);
}
#[test]
fn deleting_a_single_bookmark_requires_its_own_confirmation() {
    let mut app = saved();
    app.dirty = false;
    organize(&mut app, A::Open(D::Delete(1)));
    drop(app.view());
    organize(&mut app, A::Delete(3));
    let _ = app.update(M::Dismiss);
    organize(&mut app, A::Delete(1));
    assert!(!app.dirty);
    assert_eq!(app.filtered(), [3, 1]);
    organize(&mut app, A::Open(D::Delete(1)));
    organize(&mut app, A::Delete(1));
    assert!(app.dirty);
    assert_eq!(app.filtered(), [3]);
    assert_eq!(app.project.entries.len(), 6);
}

#[test]
fn invalid_folder_and_cancelled_clear_preserve_all_items() {
    let mut app = saved();
    app.dirty = false;
    for name in ["  ", "Inbox", "line\nbreak"] {
        folder(&mut app, D::New, name);
        assert!(app.project.organizer_collections.is_empty());
        assert_eq!(app.popup, Some(Popup::Organizer(D::New)));
    }
    organize(&mut app, A::Open(D::Clear));
    let _ = app.update(M::Dismiss);
    organize(&mut app, A::Clear);
    assert!(!app.dirty);
    assert_eq!(app.filtered(), [3, 1]);
    organize(&mut app, A::Open(D::Clear));
    organize(&mut app, A::Clear);
    assert!(app.filtered().is_empty());
    assert!(app.project.organizer_collections.is_empty());
    assert!(app.dirty);
    assert_eq!(app.project.entries.len(), 6);
}

#[test]
fn organizer_prevents_case_duplicates_deletes_empty_collection_and_exports() {
    let mut app = saved();
    folder(&mut app, D::New, "Audit");
    assert!(app.project.organizer_collections.iter().any(|c| c == "Audit"));

    // Case-insensitive duplicate & reserved "inbox" are rejected.
    folder(&mut app, D::New, "audit");
    assert_eq!(app.popup, Some(Popup::Organizer(D::New)));
    folder(&mut app, D::New, "inbox");
    assert_eq!(app.popup, Some(Popup::Organizer(D::New)));
    let _ = app.update(M::Dismiss);

    // Delete empty collection removes it and returns to Inbox.
    organize(&mut app, A::Choose("Audit".into()));
    organize(&mut app, A::Open(D::DeleteCollection));
    organize(&mut app, A::DeleteCollection);
    assert!(!app.project.organizer_collections.iter().any(|c| c == "Audit"));
    assert_eq!(app.traffic.organizer.selected(), "Inbox");

    // Exports produce non-empty JSON / CSV / Markdown.
    let json = app.export_collection(super::organizer::ExportFormat::Json);
    assert!(json.contains("source_kind"));
    let csv = app.export_collection(super::organizer::ExportFormat::Csv);
    assert!(csv.starts_with("collection,source_kind,"));
    let md = app.export_collection(super::organizer::ExportFormat::Markdown);
    assert!(md.starts_with("# Organizer Collection: Inbox"));
}
#[test]
fn status_and_tool_filters_only_narrow_the_selected_collection() {
    let mut app = saved();
    send(&mut app, E::Review(3, 1));
    use super::filter::{Action as F, Toggle};
    let _ = app.update(M::Toggle(Popup::Filter));
    send(&mut app, E::Filter(F::Set(Toggle::Review(1), false)));
    assert_eq!(app.filtered(), [3, 1]);
    send(&mut app, E::Filter(F::Apply(false)));
    assert_eq!(app.filtered(), [1]);
    send(&mut app, E::Filter(F::Tool("Target".into(), false)));
    assert_eq!(app.filtered(), [1]);
    send(&mut app, E::Filter(F::Apply(true)));
    assert!(app.filtered().is_empty());
    send(&mut app, E::Clear);
    assert_eq!(app.filtered(), [3, 1]);
    send(&mut app, E::Sort(Field::Source));
    assert_eq!(app.filtered(), [3, 1]);
    send(&mut app, E::Sort(Field::Source));
    assert_eq!(app.filtered(), [1, 3]);
    app.go(Tab::Logger, 0);
    assert_eq!(app.filtered(), [5, 4, 3, 2, 1, 0]);
}
#[test]
fn organizer_and_target_share_notes_without_replacing_review_or_source() {
    let mut app = saved();
    let insert = |i, ch| E::EditNote(i, text_editor::Action::Edit(text_editor::Edit::Insert(ch)));
    send(&mut app, E::Review(3, 3));
    send(&mut app, insert(3, 'A'));
    send(
        &mut app,
        E::EditNote(3, text_editor::Action::Edit(text_editor::Edit::Enter)),
    );
    send(&mut app, insert(3, 'B'));
    let value = app.project.entries[3].annotation.as_ref().unwrap();
    assert_eq!(value.notes.lines().collect::<Vec<_>>(), ["A", "B"]);
    assert_eq!(value.status, Review::Done);
    app.go(Tab::Target, 0);
    send(&mut app, E::Notes(true));
    send(&mut app, E::Bookmark(3));
    assert_eq!(
        app.project.entries[3]
            .annotation
            .as_ref()
            .unwrap()
            .source_tool,
        "Logger"
    );
    send(&mut app, E::Select(1));
    send(&mut app, insert(3, 'Z'));
    assert_eq!(
        app.project.entries[3]
            .annotation
            .as_ref()
            .unwrap()
            .notes
            .lines()
            .count(),
        2
    );
    assert!(
        !app.project.entries[3]
            .annotation
            .as_ref()
            .unwrap()
            .notes
            .contains('Z')
    );
}

#[test]
fn pausing_logger_skips_only_new_imports_and_reload_keeps_capture_indices() {
    let mut app = tests::sample();
    let tmp = tempdir().unwrap();
    let path = tmp.path().join("local.har");
    std::fs::write(&path,br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://example.invalid/new"},"response":{"status":203}}]}}"#).unwrap();
    send(&mut app, E::Logging(false));
    app.load_capture(&path).unwrap();
    app.load_capture(&path).unwrap();
    assert_eq!(app.filtered(), [5, 4, 3, 2, 1, 0]);
    assert_eq!(app.traffic.log.omitted(), 2);
    send(&mut app, E::Logging(true));
    app.load_capture(&path).unwrap();
    assert_eq!(app.filtered(), [8, 5, 4, 3, 2, 1, 0]);
    send(&mut app, E::Open(6));
    assert_eq!(app.popup, Some(Popup::Logger));
    app.go(Tab::Proxy, 1);
    assert_eq!(app.filtered().len(), 9);
    app.go(Tab::Logger, 0);
    send(&mut app, E::ReloadLog);
    assert_eq!(app.filtered(), [8, 7, 6, 5, 4, 3, 2, 1, 0]);
    assert_eq!(app.traffic.log.omitted(), 0);
}
#[test]
fn review_panels_and_dialogs_build_at_all_supported_sizes() {
    let mut app = saved();
    for (w, h) in [(850., 560.), (1280., 800.), (1920., 1080.)] {
        app.width = w;
        app.height = h;
        for p in [
            Popup::Organizer(D::New),
            Popup::Organizer(D::Item(3)),
            Popup::Organizer(D::Clear),
            Popup::Filter,
            Popup::TableLayout,
            Popup::Export,
            Popup::Logger,
        ] {
            app.popup = Some(p);
            drop(app.view());
        }
        for part in [
            Part::Collections,
            Part::Notes,
            Part::Rows,
            Part::Inspector,
            Part::Tree,
            Part::Issues,
        ] {
            for v in [Some(-200.), Some(5000.), None] {
                send(&mut app, E::Resize(part, v));
                assert!(app.history_width() >= 600.);
                assert!(app.rows_height(false) >= 32.);
                drop(app.view());
            }
        }
    }
}

#[test]
fn proxy_history_exports_the_chosen_rows_and_preserves_message_text() {
    let mut app = tests::sample();
    app.go(Tab::Proxy, 1);
    let tmp = tempdir().unwrap();
    let text = tmp.path().join("item-1.txt");
    let xml = tmp.path().join("items.xml");
    app.project.entries[0].request =
        "POST / HTTP/1.1\r\nHost: docs.invalid\r\n\r\n<&]]>✓\r\n".into();
    app.project.entries[0].response.clear();
    app.project.entries[0].status = 0;
    app.project.entries[3].response = "HTTP/1.1 200 OK\r\n\r\nzero\0byte".into();
    app.project.export_history_item(&text, 0).unwrap();
    assert_eq!(
        std::fs::read_to_string(&text).unwrap(),
        format!("{}\n\n", app.project.entries[0].request)
    );
    send(&mut app, E::Select(0));
    app.traffic.marked.insert(3);
    send(&mut app, E::SaveXml { selected: true });
    assert_eq!(app.popup, Some(Popup::SaveItems(false)));
    assert_eq!(app.traffic.xml_rows, [3, 0]);
    drop(app.view());
    let _ = app.update(M::Toggle(Popup::SaveItems(true)));
    assert_eq!(app.popup, Some(Popup::SaveItems(true)));
    for base64 in [false, true] {
        assert_eq!(
            app.project
                .export_history_xml(&xml, &app.traffic.xml_rows, base64)
                .unwrap(),
            2
        );
        let raw = std::fs::read_to_string(&xml).unwrap();
        assert_eq!(raw.contains("base64=\"false\""), !base64);
        assert!(raw.contains("<response base64=\"true\">"));
        let loaded = kibo::Project::from_items_xml(raw.as_bytes()).unwrap();
        assert_eq!(loaded.entries.len(), 2);
        for (saved, index) in loaded.entries.iter().zip([3, 0]) {
            assert_eq!(saved.request, app.project.entries[index].request);
            assert_eq!(saved.response, app.project.entries[index].response);
        }
    }
    let _ = app.update(M::Dismiss);
    let _ = app.update(M::Search("q=1".into()));
    send(&mut app, E::SaveXml { selected: false });
    assert_eq!(app.traffic.xml_rows, [5, 4, 3, 0]);
    app.project.entries.push(app.project.entries[0].clone());
    assert_eq!(app.traffic.xml_rows, [5, 4, 3, 0]);
    let before = std::fs::read(&xml).unwrap();
    assert!(
        app.project
            .export_history_xml(&xml, &[0, 999], false)
            .is_err()
    );
    assert_eq!(std::fs::read(&xml).unwrap(), before);
}

#[test]
fn logger_merges_updates_by_id_and_exports_single_final_row() {
    use super::table::Field;
    use kibo::{Entry, EntryUpsert, Project, core::http_message::HttpMessage};

    let mut app = App::default();
    app.go(Tab::Logger, 0);

    // Initial state: Transaction L arrives in waiting status (no response yet).
    let waiting = Entry {
        transaction_id: Some("L".into()),
        tool: Some("Repeater".into()),
        response_bytes: None,
        server_ip: None,
        listener_port: None,
        edited: Some(false),
        time: "2026-12-15T08:00:00Z".into(),
        duration_ms: None,
        method: "GET".into(),
        url: url::Url::parse("https://example.invalid/transactions/L").unwrap(),
        status: 0,
        request: "GET /transactions/L HTTP/1.1\r\nHost: example.invalid\r\n\r\n".into(),
        response: String::new(),
        original_request: None,
        original_response: None,
        original_http_encoding: None,
        http_encoding: Default::default(),
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    };
    assert_eq!(app.upsert_history_entry(waiting), EntryUpsert::Added(0));
    assert_eq!(app.project.entries.len(), 1);
    assert_eq!(app.filtered(), [0]);
    assert_eq!(Field::Tool.display(0, &app.project.entries[0]), "Repeater");
    assert_eq!(Field::Status.display(0, &app.project.entries[0]), "Waiting");
    send(&mut app, E::Select(0));
    assert_eq!(app.export_rows(true), [0]);

    // Action: Receive completion update for L, filter, and export selected/visible rows.
    let completed = Entry {
        transaction_id: Some("L".into()),
        tool: Some("Repeater".into()),
        response_bytes: Some(42),
        server_ip: Some("127.0.0.1".parse().unwrap()),
        listener_port: None,
        edited: Some(false),
        time: String::new(),
        duration_ms: Some(15.0),
        method: "GET".into(),
        url: url::Url::parse("https://example.invalid/transactions/L").unwrap(),
        status: 200,
        request: String::new(),
        response: "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal".into(),
        original_request: None,
        original_response: None,
        original_http_encoding: None,
        http_encoding: Default::default(),
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    };
    assert_eq!(app.upsert_history_entry(completed), EntryUpsert::Updated(0));
    assert_eq!(app.project.entries.len(), 1);
    assert_eq!(app.filtered(), [0]);
    assert_eq!(Field::Status.display(0, &app.project.entries[0]), "200");
    assert_eq!(Field::Tool.display(0, &app.project.entries[0]), "Repeater");
    assert_eq!(app.export_rows(true), [0]);

    // Filtering by 2xx matches the completed L without duplication.
    send(&mut app, E::Status(3));
    assert_eq!(app.filtered(), [0]);
    let selected_rows = app.export_rows(true);
    let filtered_rows = app.export_rows(false);
    assert_eq!(selected_rows, [0]);
    assert_eq!(filtered_rows, [0]);

    // Export CSV, XML, and HAR from the same selection and verify single final L.
    let tmp = tempdir().unwrap();
    let csv = app.project.csv(&selected_rows);
    let lines: Vec<_> = csv.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[1].contains("/transactions/L\",200,15"));

    let xml_path = tmp.path().join("logger.xml");
    assert_eq!(
        app.project
            .export_items_xml(&xml_path, &selected_rows)
            .unwrap(),
        1
    );
    let xml_loaded = Project::from_items_xml(&std::fs::read(&xml_path).unwrap()).unwrap();
    assert_eq!(xml_loaded.entries.len(), 1);
    assert_eq!(xml_loaded.entries[0].status, 200);
    assert!(xml_loaded.entries[0].response.ends_with("final"));

    let har_path = tmp.path().join("logger.har");
    assert_eq!(
        app.project.export_har(&har_path, &filtered_rows).unwrap(),
        1
    );
    let har_loaded = Project::from_har(&std::fs::read(&har_path).unwrap()).unwrap();
    assert_eq!(har_loaded.entries.len(), 1);
    assert_eq!(har_loaded.entries[0].status, 200);
    assert_eq!(
        HttpMessage::new(har_loaded.entries[0].recorded_http_bytes(true).into_owned()).body(),
        b"final"
    );
    drop(app.view());
}

#[test]
fn cross_tool_id_merge_preserves_notes_across_capture_imports() {
    use kibo::{Annotation, Entry, Project, Review, core::Highlight};

    let mut app = App::default();
    app.go(Tab::Logger, 0);

    let initial = Entry {
        transaction_id: Some("proxy:77".into()),
        tool: Some("Proxy".into()),
        response_bytes: None,
        server_ip: None,
        listener_port: Some(8080),
        edited: Some(false),
        time: "2026-12-15T08:05:00Z".into(),
        duration_ms: None,
        method: "POST".into(),
        url: url::Url::parse("https://api.invalid/submit").unwrap(),
        status: 0,
        request: "POST /submit HTTP/1.1\r\nHost: api.invalid\r\n\r\na=1".into(),
        response: String::new(),
        original_request: None,
        original_response: None,
        original_http_encoding: None,
        http_encoding: Default::default(),
        annotation: Some(Annotation {
            source_tool: "Proxy".into(),
            notes: "Keep operator note".into(),
            status: Review::InProgress,
            ..Default::default()
        }),
        highlight: Some(Highlight::Green),
        frames: Vec::new(),
    };
    app.upsert_history_entry(initial);

    let mut capture = Project::default();
    capture.entries.push(Entry {
        transaction_id: Some("proxy:77".into()),
        tool: Some("Proxy".into()),
        response_bytes: Some(2),
        server_ip: None,
        listener_port: Some(8080),
        edited: Some(false),
        time: String::new(),
        duration_ms: Some(9.2),
        method: "POST".into(),
        url: url::Url::parse("https://api.invalid/submit").unwrap(),
        status: 201,
        request: String::new(),
        response: "HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok".into(),
        original_request: None,
        original_response: None,
        original_http_encoding: None,
        http_encoding: Default::default(),
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    });
    let (added, updated) = app.project.merge_capture(capture);
    assert!(added.is_empty());
    assert_eq!(updated, [0]);
    assert_eq!(app.project.entries.len(), 1);
    assert_eq!(app.project.entries[0].status, 201);
    assert_eq!(
        app.project.entries[0].annotation.as_ref().unwrap().notes,
        "Keep operator note"
    );
    assert_eq!(app.project.entries[0].highlight, Some(Highlight::Green));
}

#[test]
fn organizer_move_preserves_notes_source_and_single_item_after_reopen() {
    let mut app = tests::sample();
    // Send item K (index 2) from Proxy to Organizer with review note & source.
    app.go(Tab::Proxy, 1);
    send(&mut app, E::Bookmark(2));
    app.go(Tab::Organizer, 0);
    let _ = app.sync_panes();

    folder(&mut app, D::New, "A");
    folder(&mut app, D::New, "B");
    organize(&mut app, A::Choose("Inbox".into()));
    organize(&mut app, A::Move(2, "A".into()));
    organize(&mut app, A::Choose("A".into()));
    let _ = app.sync_panes();

    // Edit note & review status while in collection A.
    send(&mut app, E::Review(2, 1));
    for ch in ['O', 'K'] {
        send(
            &mut app,
            E::EditNote(2, text_editor::Action::Edit(text_editor::Edit::Insert(ch))),
        );
    }
    assert_eq!(
        app.project.entries[2].annotation.as_ref().unwrap().notes,
        "OK"
    );
    assert_eq!(
        app.project.entries[2]
            .annotation
            .as_ref()
            .unwrap()
            .source_tool,
        "Proxy"
    );

    // Move K from collection A to B, change filter & sort order, then save & reopen.
    organize(&mut app, A::Move(2, "B".into()));
    assert!(app.traffic.notes.index.is_none());
    assert!(app.filtered().is_empty());

    // Change filter & sort order and verify annotations stay attached after resetting filter.
    send(&mut app, E::Sort(Field::Source));
    send(&mut app, E::NotesOnly(true));
    organize(&mut app, A::Choose("B".into()));
    assert_eq!(app.filtered(), [2]);
    send(&mut app, E::Clear);
    assert_eq!(app.filtered(), [2]);

    let tmp = tempdir().unwrap();
    let path = tmp.path().join("organizer.osrust");
    app.project.save(&path).unwrap();
    let reloaded = Project::load(&path).unwrap();
    app.replace(reloaded, "reopened".into());
    app.go(Tab::Organizer, 0);

    organize(&mut app, A::Choose("A".into()));
    assert!(app.filtered().is_empty());

    organize(&mut app, A::Choose("B".into()));
    assert_eq!(app.filtered(), [2]);
    let _ = app.sync_panes();
    assert_eq!(app.traffic.notes.index, Some(2));
    assert_eq!(app.traffic.notes.buffer.text(), "OK");

    let ann = app.project.entries[2].annotation.as_ref().unwrap();
    assert_eq!(ann.collection, "B");
    assert_eq!(ann.notes, "OK");
    assert_eq!(ann.source_tool, "Proxy");
    assert_eq!(ann.status, kibo::Review::InProgress);
    drop(app.view());
}

#[test]
fn organizer_intercept_copy_preserves_annotations_and_highlight_across_move() {
    use kibo::{Annotation, Review, core::Highlight};

    let mut app = tests::sample();
    let mut copy = app.project.entries[0].clone();
    copy.annotation = Some(Annotation {
        source_tool: "Proxy".into(),
        collection: "A".into(),
        status: Review::Postponed,
        notes: "Intercept copy note".into(),
        ..Default::default()
    });
    app.project.organizer_copies.push(copy);
    app.go(Tab::Organizer, 0);
    organize(&mut app, A::Choose("A".into()));
    assert!(app.traffic.organizer.showing_copies(Tab::Organizer));

    send(&mut app, E::Highlight(Some(Highlight::Cyan)));
    assert_eq!(app.selected_requests(), [0]);
    assert_eq!(
        app.project.organizer_copies[0].highlight,
        Some(Highlight::Cyan)
    );

    organize(&mut app, A::Move(0, "B".into()));
    organize(&mut app, A::Choose("B".into()));
    let moved = app.project.organizer_copies[0].annotation.as_ref().unwrap();
    assert_eq!(moved.collection, "B");
    assert_eq!(moved.notes, "Intercept copy note");
    assert_eq!(moved.source_tool, "Proxy");
    assert_eq!(moved.status, Review::Postponed);
    assert_eq!(
        app.project.organizer_copies[0].highlight,
        Some(Highlight::Cyan)
    );
}
