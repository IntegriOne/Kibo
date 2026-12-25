use super::*;
use iced::futures::StreamExt;
use tempfile::tempdir;

async fn complete_file_task(app: &mut App, mut task: Task<M>) {
    while let Some(mut stream) = iced_runtime::task::into_stream(task) {
        task = Task::none();
        while let Some(action) = stream.next().await {
            match action {
                iced_runtime::Action::Output(message) => {
                    task = Task::batch([task, app.update(message)]);
                }
                iced_runtime::Action::Window(iced_runtime::window::Action::Open(id, _, ready)) => {
                    ready.send(id).unwrap();
                }
                _ => {}
            }
        }
    }
}

pub(super) async fn advance(app: &mut App) {
    let task = app.update(M::Project(E::Next));
    complete_file_task(app, task).await;
}

#[tokio::test]
async fn chooser_browse_updates_only_the_file_field_and_cancel_preserves_it() {
    let dir = tempdir().unwrap();
    let original = dir.path().join("original.osrust");
    let picked = dir.path().join("picked.osrust");
    let mut app = App::default();
    app.choose_project(Some(&original));
    let task = app.browse_project(Mode::Open, std::future::ready(None));
    complete_file_task(&mut app, task).await;
    assert_eq!(app.projects.form.path().unwrap().unwrap(), original);

    let task = app.browse_project(Mode::Open, std::future::ready(Some(picked.clone())));
    assert_eq!(app.projects.form.path().unwrap().unwrap(), original);
    complete_file_task(&mut app, task).await;
    assert_eq!(app.projects.form.path().unwrap().unwrap(), picked);
    assert!(app.projects.current.is_none());
    assert_eq!(app.popup, Some(Popup::ChooseProject));
}

#[tokio::test]
async fn save_as_rejects_backup_destinations_without_touching_the_file() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("existing.osrust.bak");
    std::fs::write(&path, b"keep this backup").unwrap();
    let mut app = App {
        dirty: true,
        ..App::default()
    };

    let task = app.pick_project_save(std::future::ready(Some(path.clone())));
    complete_file_task(&mut app, task).await;
    assert!(app.status.contains(".osrust extension"));
    assert_eq!(std::fs::read(path).unwrap(), b"keep this backup");
    assert!(app.dirty);
    assert!(app.projects.current.is_none());

    let path = dir.path().join("saved.osrust");
    app.project.drafts.push("local draft".into());
    let task = app.pick_project_save(std::future::ready(Some(path.clone())));
    assert!(!path.exists());
    assert!(app.dirty);
    let _ = app.update(M::NewDraft("must not edit during save".into()));
    complete_file_task(&mut app, task).await;
    assert!(!app.dirty);
    assert_eq!(app.projects.current.as_deref(), Some(path.as_path()));
    assert_eq!(Project::load(&path).unwrap().drafts, ["local draft"]);
}

#[tokio::test]
async fn direct_open_loads_only_after_the_worker_and_preserves_dirty_work() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("restored.bak");
    std::fs::write(&path, include_bytes!("fixtures/workspace-v1.json")).unwrap();
    let mut app = App::default();
    app.project.drafts.push("unsaved".into());
    app.dirty = true;

    let task = app.pick_project_open(std::future::ready(Some(path.clone())));
    complete_file_task(&mut app, task).await;
    assert_eq!(app.popup, Some(Popup::ChooseProject));
    assert_eq!(app.project.drafts, ["unsaved"]);

    send(&mut app, E::Cancel);
    app.dirty = false;
    let task = app.pick_project_open(std::future::ready(Some(path)));
    assert_eq!(app.project.drafts, ["unsaved"]);
    complete_file_task(&mut app, task).await;
    assert_eq!(app.project.drafts, ["Résumé from the old workspace"]);
    assert!(app.dirty);
    assert!(app.projects.current.is_none());
}

#[tokio::test]
async fn cancelled_picker_and_failed_io_leave_the_current_project_unchanged() {
    let dir = tempdir().unwrap();
    let old = dir.path().join("current.osrust");
    let mut app = App::default();
    app.projects.record(&old);
    app.project.drafts.push("keep".into());
    let task = app.pick_project_open(std::future::ready(None));
    complete_file_task(&mut app, task).await;
    let bad = dir.path().join("invalid.osrust");
    std::fs::write(&bad, b"invalid project").unwrap();
    let task = app.pick_project_open(std::future::ready(Some(bad)));
    complete_file_task(&mut app, task).await;
    assert!(app.status.starts_with("Error:"));
    assert_eq!(app.project.drafts, ["keep"]);
    assert_eq!(app.projects.current.as_deref(), Some(old.as_path()));

    app.dirty = true;
    let dest = dir.path().join("missing-parent").join("save.osrust");
    let task = app.pick_project_save(std::future::ready(Some(dest.clone())));
    complete_file_task(&mut app, task).await;
    assert!(app.status.starts_with("Error:"));
    assert!(!dest.exists());
    assert!(app.dirty);
    assert_eq!(app.projects.current.as_deref(), Some(old.as_path()));
}

fn send(app: &mut App, event: E) {
    let _ = app.update(M::Project(event));
}

#[tokio::test]
async fn old_v1_project_restores_state_and_round_trips_without_modifying_the_original() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("old.osrust");
    let old = include_bytes!("fixtures/workspace-v1.json");
    std::fs::write(&path, old).unwrap();
    let mut app = App::default();
    app.choose_project(Some(&path));
    advance(&mut app).await;

    assert_eq!(app.projects.current.as_ref(), Some(&path));
    assert!(!app.dirty);
    assert!(app.popup.is_none());
    assert_eq!(app.project.entries.len(), 1);
    let row = &app.project.entries[0];
    assert_eq!(row.url.as_str(), "https://example.invalid/archive");
    let note = row.annotation.as_ref().unwrap();
    assert_eq!(note.notes, "Retain this note");
    assert_eq!(note.collection, "Inbox");
    assert!(row.frames.is_empty());
    assert!(app.project.draft_info.is_empty());
    assert_eq!(
        app.editors[0].text().trim_end(),
        "Résumé from the old workspace"
    );
    assert_eq!(app.projects.recent.entries[0].path, path);

    let saved = dir.path().join("saved.osrust");
    app.project.save(&saved).unwrap();
    let reopened = Project::load(&saved).unwrap();
    assert_eq!(reopened.drafts, ["Résumé from the old workspace"]);
    assert_eq!(
        reopened.entries[0].response,
        "HTTP/1.1 200 OK\r\n\r\nArchived"
    );
    assert_eq!(
        reopened.entries[0].annotation.as_ref().unwrap().notes,
        "Retain this note"
    );
    assert_eq!(std::fs::read(&path).unwrap(), old);
}

#[tokio::test]
async fn welcome_launches_workspace_and_respects_startup_and_pause_settings() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("π.osrust");
    let project = Project {
        drafts: vec!["Saved text".into()],
        ..Default::default()
    };
    project.create(&file).unwrap();
    let mut app = App::default();
    let _ = app.start_welcome();
    let old = app.main_window;
    assert!(app.projects.welcome);
    assert!(app.title().ends_with("Select project"));
    assert_eq!(app.projects.form.pause, app.settings.store.current.pause);
    drop(app.window_view(old));
    send(
        &mut app,
        E::File(Mode::Open, file.to_string_lossy().into_owned()),
    );
    send(&mut app, E::Pause(true));
    advance(&mut app).await;
    assert_ne!(app.main_window, old);
    assert!(!app.projects.welcome);
    assert_eq!(app.name, "π");
    assert!(app.paused);
    assert_eq!(app.tab, app.settings.store.current.startup.tab());
    assert_eq!(app.project.drafts[0], "Saved text");
    assert_eq!(app.projects.current.as_ref(), Some(&file));
    drop(app.window_view(app.main_window));
}

#[tokio::test]
async fn new_disk_project_links_name_to_path_and_never_overwrites() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("trial.osrust");
    let mut app = App::default();
    app.choose_project(None);
    send(&mut app, E::Select(Mode::New));
    assert!(app.projects.form.name.ends_with(".osrust"));
    send(
        &mut app,
        E::File(
            Mode::New,
            dir.path()
                .join("test.osrust")
                .to_string_lossy()
                .into_owned(),
        ),
    );
    assert_eq!(app.projects.form.name, "test.osrust");
    send(&mut app, E::Name("trial".into()));
    assert_eq!(app.projects.form.path().unwrap().unwrap(), file);
    let task = app.update(M::Project(E::Next));
    assert!(
        !file.exists(),
        "the chooser must not write on the UI thread"
    );
    assert_eq!(app.popup, Some(Popup::ChooseProject));
    complete_file_task(&mut app, task).await;
    assert_eq!(app.name, "trial");
    assert_eq!(app.projects.current.as_ref(), Some(&file));
    assert!(app.popup.is_none());
    let saved = std::fs::read(&file).unwrap();
    let another = Project {
        drafts: vec!["replacement".into()],
        ..Default::default()
    };
    assert!(another.create(&file).is_err());
    app.choose_project(None);
    send(
        &mut app,
        E::File(Mode::New, file.to_string_lossy().into_owned()),
    );
    let task = app.update(M::Project(E::Next));
    complete_file_task(&mut app, task).await;
    assert!(app.projects.form.error.contains("already exists"));
    assert_eq!(saved, std::fs::read(&file).unwrap());
    send(&mut app, E::Cancel);
    assert!(app.popup.is_none());
    assert_eq!(app.projects.current.as_ref(), Some(&file));
}

#[tokio::test]
async fn failed_or_cancelled_switch_never_replaces_open_project() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("broken.osrust");
    std::fs::write(&path, "{}").unwrap();
    let mut app = App {
        name: "Original".into(),
        ..Default::default()
    };
    app.project.drafts.push("Keep".into());
    app.dirty = true;
    app.choose_project(Some(&path));
    send(&mut app, E::Next);
    assert!(app.projects.form.error.contains("confirm"));
    send(&mut app, E::Discard(true));
    advance(&mut app).await;
    assert!(!app.projects.form.error.is_empty());
    assert_eq!(app.name, "Original");
    assert_eq!(app.project.drafts[0], "Keep");
    assert!(app.dirty);
    assert!(app.projects.recent.entries.is_empty());
    send(&mut app, E::Cancel);
    assert!(app.popup.is_none());
    let _ = app.update(M::File(crate::FileAction::New));
    assert!(!app.projects.form.discard);
    send(&mut app, E::Discard(true));
    send(&mut app, E::Next);
    assert!(!app.dirty);
    assert_eq!(app.name, "Temporary Project");
    assert!(app.projects.current.is_none());
    assert!(app.project.drafts.is_empty());
}

#[tokio::test]
async fn unsupported_project_version_preserves_the_bound_workspace() {
    let dir = tempdir().unwrap();
    let current = dir.path().join("current.osrust");
    let future = dir.path().join("future.osrust");
    let mut app = App::default();
    app.project.create(&current).unwrap();
    app.projects.record(&current);
    app.project.drafts.push("keep".into());
    app.dirty = true;
    let bytes = br#"{"version":2,"project":{"entries":[]}}"#;
    std::fs::write(&future, bytes).unwrap();
    app.choose_project(Some(&future));

    send(&mut app, E::Discard(true));
    advance(&mut app).await;

    assert!(
        app.projects
            .form
            .error
            .contains("Unsupported Rust project version")
    );
    assert_eq!(app.popup, Some(Popup::ChooseProject));
    assert_eq!(app.projects.current.as_ref(), Some(&current));
    assert_eq!(app.project.drafts, ["keep"]);
    assert!(app.dirty);
    assert_eq!(app.projects.recent.entries.len(), 1);
    assert_eq!(std::fs::read(&future).unwrap(), bytes);
}

#[tokio::test]
async fn rust_v7_archive_import_preserves_history_reviews_and_original_file() {
    // Generated by the legacy ProjectStore, LogEntry.writtenTo and WebSocketMessage.writtenTo.
    let bytes = include_bytes!("fixtures/rust-v7.otr1");
    let dir = tempdir().unwrap();
    let path = dir.path().join("archive.osuite.bak");
    std::fs::write(&path, bytes).unwrap();
    let mut app = App::default();
    app.project.drafts.push("keep".into());
    for base in [0, 2] {
        let task = app.import_capture(std::future::ready(Some(path.clone())));
        complete_file_task(&mut app, task).await;
        assert_eq!(app.project.entries.len(), base + 2, "{}", app.status);
        assert_eq!(
            app.status,
            "Imported 1 HTTP exchange and 2 WebSocket frames"
        );
        let visible = app.project.proxy_rows("", &Default::default());
        assert!(visible.contains(&base) && !visible.contains(&(base + 1)));
        let entry = &app.project.entries[base];
        assert_eq!(entry.url.as_str(), "https://archive.test:8443/path?q=1");
        assert_eq!(entry.listener_port, Some(8082));
        assert_eq!(entry.duration_ms, Some(23.0));
        assert_eq!(entry.annotation.as_ref().unwrap().notes, "Catatan \0 😀");
        assert_eq!(entry.highlight, Some(kibo::core::Highlight::Yellow));
        assert_eq!(
            entry.original_request.as_deref(),
            Some("GET /old HTTP/1.1\r\n\r\n")
        );
        assert!(entry.response.ends_with(&"Hello".repeat(500)));
        let ws = &app.project.entries[base + 1];
        assert!(ws.request.is_empty());
        assert_eq!(ws.frames.len(), 2);
        assert_eq!(ws.frames[0].direction, "send");
        assert_eq!(ws.frames[1].direction, "receive");
        assert_eq!(ws.frames[1].data, "test");
        assert_eq!(ws.frames[1].connection_id, Some(9));
        let copy = app.project.saved_message((base + 1, 1)).unwrap();
        assert_eq!(copy.review.notes, "note");
        assert_eq!(copy.review.highlight(), Some(kibo::core::Highlight::Blue));
    }
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let saved = dir.path().join("rust.osrust");
    app.project.save(&saved).unwrap();
    let restored = Project::load(&saved).unwrap();
    for row in [1, 3] {
        let review = restored.frame_review((row, 1)).unwrap();
        assert_eq!(review.notes, "note");
        assert_eq!(review.highlight(), Some(kibo::core::Highlight::Blue));
    }
    let mut corrupt = bytes.to_vec();
    corrupt[20] ^= 1;
    std::fs::write(&path, corrupt).unwrap();
    let task = app.import_capture(std::future::ready(Some(path.clone())));
    complete_file_task(&mut app, task).await;
    assert!(app.status.contains("checksum"), "{}", app.status);
    assert_eq!(app.project.entries.len(), 4);
    assert_eq!(app.project.drafts, ["keep"]);
}

#[tokio::test]
async fn imports_rust_saved_items_as_local_traffic_without_replacing_the_project() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("items.xml");
    std::fs::write(&path, br#"<?xml version="1.1"?>
<!DOCTYPE items [<!ELEMENT items (item*)>]>
<items exportTool="Open Suite" exportVersion="7">
  <item>
    <url><![CDATA[https://example.invalid/legacy]]></url>
    <host ip="">example.invalid</host><port>443</port><protocol>https</protocol>
    <method>GET</method><path>/legacy</path>
    <request base64="true"><![CDATA[R0VUIC9sZWdhY3kgSFRUUC8xLjENCkhvc3Q6IGV4YW1wbGUuaW52YWxpZA0KDQo=]]></request>
    <status>204</status>
    <response base64="true"><![CDATA[SFRUUC8xLjEgMjA0IE5vIENvbnRlbnQNCg0K]]></response>
    <comment><![CDATA[From Rust]]></comment>
  </item>
</items>"#).unwrap();
    let mut app = App::default();
    app.project.drafts.push("keep".into());
    let task = app.import_capture(std::future::ready(Some(path.clone())));
    assert!(app.project.entries.is_empty());
    assert!(!app.dirty);
    let _ = app.update(M::File(crate::FileAction::New));
    assert!(app.popup.is_none());
    complete_file_task(&mut app, task).await;
    assert_eq!(app.project.drafts, ["keep"]);
    assert!(app.dirty);
    assert_eq!(app.status, "Imported 1 exchange");
    let [entry] = app.project.entries.as_slice() else {
        panic!("expected one imported exchange");
    };
    assert_eq!(entry.url.path(), "/legacy");
    assert_eq!(entry.status, 204);
    assert_eq!(entry.response, "HTTP/1.1 204 No Content\r\n\r\n");

    let task = app.import_capture(std::future::ready(None));
    complete_file_task(&mut app, task).await;
    assert_eq!(app.status, "Imported 1 exchange");

    std::fs::write(&path, "invalid XML").unwrap();
    let task = app.import_capture(std::future::ready(Some(path)));
    complete_file_task(&mut app, task).await;
    assert!(app.status.starts_with("Error: "));
    assert_eq!(app.project.entries.len(), 1);
    assert_eq!(app.project.drafts, ["keep"]);
}

#[tokio::test]
async fn rust_project_formats_are_explained_without_replacing_the_workspace() {
    let dir = tempdir().unwrap();
    let current = dir.path().join("current.osrust");
    let mut app = App::default();
    app.project.create(&current).unwrap();
    app.projects.record(&current);
    app.project.drafts.push("keep this draft".into());
    app.dirty = true;

    for (filename, bytes, expected) in [
        ("legacy.osuite", &b"OTR1\0\0\0\x07"[..], "Legacy V7 archive"),
        (
            "legacy.osuite.bak",
            &b"OTR1\0\0\0\x07"[..],
            "Legacy V7 archive",
        ),
        ("old.otrap", &b"PK\x03\x04"[..], "legacy project archives"),
        (
            "misnamed.osrust",
            &b"OTR1\0\0\0\x07"[..],
            "Legacy V7 archive",
        ),
    ] {
        let file = dir.path().join(filename);
        std::fs::write(&file, bytes).unwrap();
        app.choose_project(Some(&file));
        send(&mut app, E::Discard(true));
        advance(&mut app).await;
        let error = &app.projects.form.error;
        assert!(error.contains(expected) && error.contains("HAR"), "{error}");
        assert_eq!(app.popup, Some(Popup::ChooseProject));
        assert_eq!(app.projects.current.as_ref(), Some(&current));
        assert_eq!(app.project.drafts, ["keep this draft"]);
        assert!(app.dirty);
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
    }
}

#[tokio::test]
async fn recents_are_bounded_deduplicated_and_use_sorted_row_identity() {
    let dir = tempdir().unwrap();
    let store = dir.path().join("recent.json");
    let mut app = App::default();
    app.projects.recent = recent::History::read(Some(store.clone()));
    for i in 0..23 {
        let file = dir.path().join(format!("trial {i:02}.osrust"));
        Project::default().create(&file).unwrap();
        app.projects.record(&file);
    }
    let file = dir.path().join("trial 06.osrust");
    app.projects.record(&file);
    assert_eq!(app.projects.recent.entries.len(), 20);
    assert_eq!(app.projects.recent.entries[0].path, file);
    std::fs::remove_file(dir.path().join("trial 05.osrust")).unwrap();
    app.projects.recent = recent::History::read(Some(store));
    assert_eq!(app.projects.recent.entries.len(), 19);
    app.choose_project(None);
    send(&mut app, E::Order(Sort::Name));
    let top = app.projects.recent.sorted(&app.projects.form)[0];
    assert_eq!(app.projects.recent.entries[top].name(), "trial 03.osrust");
    send(&mut app, E::Recent(top));
    assert_eq!(app.projects.form.mode, Mode::Open);
    advance(&mut app).await;
    assert_eq!(app.name, "trial 03");
}

#[tokio::test]
async fn proxy_intercept_save_commits_only_edited_rows_after_a_successful_write() {
    use crate::files::{ProjectFilePhase, SaveEvent};
    use crate::traffic::{
        Event,
        intercept::{Action as I, FrameAction as F, Menu},
    };
    use iced::widget::text_editor::{Action, Edit};

    let project = Project::from_har(
        br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://docs.invalid/chat"},"response":{"status":101},
         "_webSocketMessages":[{"type":"send","opcode":1,"data":"Hello"}]},
        {"request":{"method":"GET","url":"https://docs.invalid/next"},"response":{"status":200}}
    ]}}"#,
    )
    .unwrap();
    let mut app = App {
        project,
        ..App::default()
    };
    let old_request = app.project.entries[0].request.clone();
    let old_response = app.project.entries[0].response.clone();
    let total = app.project.entries.len();
    let run = |app: &mut App, a| {
        let _ = app.update(M::Traffic(Event::Intercept(a)));
    };
    run(&mut app, I::ReviewFrames(vec![(0, 0)]));
    run(&mut app, I::Frame(0, F::Edit));
    run(
        &mut app,
        I::Frame(0, F::Input(Action::Edit(Edit::Insert('!')))),
    );
    run(&mut app, I::LoadHistory);
    run(&mut app, I::Select(0));
    for (side, text) in [
        (false, "GET /copy HTTP/1.1\r\nHost: docs.invalid\r\n\r\n"),
        (true, "HTTP/1.1 204 No Content\r\nX-Saved: yes\r\n\r\n"),
    ] {
        if side {
            run(&mut app, I::ShowResponse)
        }
        run(&mut app, I::Edit);
        run(&mut app, I::Input(0, side, Action::SelectAll));
        run(
            &mut app,
            I::Input(0, side, Action::Edit(Edit::Paste(text.to_owned().into()))),
        );
    }
    let _ = app.review_intercept_edits();
    assert!(app.intercept_waiting() && app.message_selection().is_none());
    run(&mut app, I::Select(1));
    run(&mut app, I::ShowResponse);
    run(&mut app, I::Edit); // Untouched, must keep editor and selected side.
    let stale = app.named_shortcut("Drop all intercepted messages");
    let dir = tempdir().unwrap();
    let file = dir.path().join("edited.osrust");
    let bad = dir.path().join("directory.osrust");
    std::fs::create_dir(&bad).unwrap();
    for (path, choice) in [
        (&file, None),
        (&file, Some(false)),
        (&bad, Some(true)),
        (&file, Some(true)),
    ] {
        let task = app.pick_project_save(std::future::ready(Some(path.clone())));
        complete_file_task(&mut app, task).await;
        assert_eq!(app.popup, Some(Popup::Intercept(Menu::SaveEdits)));
        drop(app.view());
        let decision = choice.map_or(M::Dismiss, |include| {
            M::ProjectSave(SaveEvent::IncludeEdits(include))
        });
        let task = app.update(decision);
        assert!(app.has_intercept_edits() && app.project.drafts.is_empty());
        complete_file_task(&mut app, task).await;
        assert!(app.popup.is_none() && app.project_file_phase == ProjectFilePhase::Idle);
        if path == &bad {
            assert!(app.status.contains("Error"));
        } else if choice.is_none() {
            assert!(!file.exists());
        } else if choice == Some(false) {
            let saved = Project::load(&file).unwrap();
            assert_eq!(saved.entries.len(), total);
            assert!(saved.drafts.is_empty());
            assert!(app.status.contains("memory"));
        } else {
            break;
        }
        assert!(app.has_intercept_edits());
        assert_eq!(app.project.entries.len(), total);
        assert!(app.project.drafts.is_empty());
    }
    let saved = Project::load(&file).unwrap();
    assert_eq!(saved.entries.len(), total + 1);
    let copy = &saved.entries[total];
    assert_eq!(copy.url.path(), "/copy");
    assert_eq!(copy.status, 204);
    assert_eq!(saved.entries[0].request, old_request);
    assert_eq!(saved.entries[0].response, old_response);
    assert_eq!(saved.entries[0].frames[0].data, "Hello");
    assert_eq!(saved.drafts, ["!Hello"]);
    assert!(saved.draft_info[0].websocket);
    assert_eq!(saved.draft_info[0].number, 1);
    assert_eq!(app.project.drafts, saved.drafts);
    assert!(!app.has_intercept_edits() && !app.dirty);
    let _ = app.update(stale);
    assert_eq!(app.message_selection(), Some(1));
    assert!(app.intercept_response() && app.traffic.intercept.editor(1, true).is_some());
    let task = app.pick_project_save(std::future::ready(Some(file.clone())));
    complete_file_task(&mut app, task).await;
    let saved = Project::load(&file).unwrap();
    assert_eq!(saved.entries.len(), total + 1);
    assert_eq!(saved.drafts, ["!Hello"]);
}

#[test]
fn proxy_intercept_exit_review_returns_to_the_edited_side() {
    use crate::traffic::{Event, intercept::Action as I};
    use iced::widget::text_editor::{Action, Edit};
    let project = Project::from_har(
        br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"http://example.invalid/"},"response":{"status":200}}
    ]}}"#,
    )
    .unwrap();
    let mut app = App {
        project,
        ..App::default()
    };
    let event = |action| M::Traffic(Event::Intercept(action));
    let _ = app.update(event(I::LoadHistory));
    let _ = app.update(event(I::ShowResponse));
    let _ = app.update(event(I::Edit));
    assert!(!app.has_intercept_edits());
    let _ = app.update(event(I::Input(0, true, Action::Edit(Edit::Insert('!')))));
    let _ = app.update(event(I::ShowRequest));
    assert!(!app.dirty);
    app.go(crate::Tab::Dashboard, 0);
    let _ = app.update(M::Close(app.main_window));
    assert_eq!(app.popup, Some(Popup::Exit));
    drop(app.view());
    send(&mut app, E::ReviewIntercept);
    assert!(app.popup.is_none() && app.intercept_response());
    assert!(
        app.traffic
            .intercept
            .draft(0, true)
            .unwrap()
            .starts_with('!')
    );
    let _ = app.update(event(I::Revert));
    assert!(!app.has_intercept_edits());
}

#[tokio::test]
async fn proxy_intercept_switch_retains_websocket_edits_until_discard() {
    use crate::traffic::{
        Event,
        intercept::{Action as I, FrameAction as F},
    };
    use iced::widget::text_editor::{Action, Edit};
    let project = Project::from_har(
        br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"ws://example.invalid/chat"},"response":{"status":101},
         "_webSocketMessages":[{"type":"send","opcode":1,"data":"Hi"}]}
    ]}}"#,
    )
    .unwrap();
    let mut app = App {
        project,
        ..App::default()
    };
    let event = |action| M::Traffic(Event::Intercept(action));
    let _ = app.update(event(I::ReviewFrames(vec![(0, 0)])));
    let _ = app.update(event(I::Frame(0, F::Edit)));
    let _ = app.update(event(I::Frame(
        0,
        F::Input(Action::Edit(Edit::Insert('!'))),
    )));
    assert!(app.has_intercept_edits() && !app.dirty);
    let dir = tempdir().unwrap();
    let path = dir.path().join("new.osrust");
    let task = app.pick_project_open(std::future::ready(Some(path)));
    complete_file_task(&mut app, task).await;
    assert_eq!(app.popup, Some(Popup::ChooseProject));
    send(&mut app, E::Select(Mode::Temporary));
    advance(&mut app).await;
    assert!(app.projects.form.error.contains("Intercept"));
    drop(app.view());
    send(&mut app, E::ReviewIntercept);
    assert!(app.intercept_page() && app.has_intercept_edits());
    app.choose_project(None);
    send(&mut app, E::Discard(true));
    advance(&mut app).await;
    assert!(app.project.entries.is_empty());
    assert!(!app.has_intercept_edits() && !app.intercept_waiting());
}

#[test]
fn modal_decisions_block_workspace_shortcuts_and_cancel_is_lossless() {
    let mut app = App {
        dirty: true,
        ..Default::default()
    };
    let _ = app.update(M::Close(app.main_window));
    assert_eq!(app.popup, Some(Popup::Exit));
    let _ = app.update(M::Select(crate::Tab::Target));
    let _ = app.update(M::Toggle(Popup::Palette));
    assert_eq!(app.tab, crate::Tab::Dashboard);
    assert_eq!(app.popup, Some(Popup::Exit));
    drop(app.view());
    send(&mut app, E::Cancel);
    assert!(app.popup.is_none());
    assert!(app.dirty);
    for (w, h) in [(850., 560.), (1280., 800.), (1920., 1080.)] {
        app.width = w;
        app.height = h;
        app.choose_project(None);
        drop(app.view());
        send(&mut app, E::Cancel);
        for p in [Popup::About, Popup::Project] {
            app.popup = Some(p);
            drop(app.view());
        }
    }
}

#[test]
fn opening_truncated_otr1_copy_read_only_recovers_valid_records_with_warning_and_preserves_source()
{
    let dir = tempdir().unwrap();
    let copy = dir.path().join("damaged-copy.otr1");

    // Append a torn/incomplete trailing record frame to the legacy OTR1 fixture (valid entries remain intact).
    let mut damaged = include_bytes!("fixtures/rust-v7.otr1").to_vec();
    damaged.extend_from_slice(&500u32.to_be_bytes());
    damaged.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    damaged.push(kibo::core::project_store::ENTRY);
    damaged.extend_from_slice(b"partial-tail-bytes");
    std::fs::write(&copy, &damaged).unwrap();

    let mut app = App::default();
    let _ = app.update(M::ProjectOpen(crate::files::OpenEvent::Recover(
        copy.clone(),
    )));
    drop(app.view());

    assert_eq!(app.project.entries.len(), 2);
    assert_eq!(
        app.project.entries[0].url.as_str(),
        "https://archive.test:8443/path?q=1"
    );
    assert_eq!(app.project.entries[1].frames.len(), 2);
    assert!(app.status.contains("Recovered"), "{}", app.status);
    assert!(app.status.contains("truncated tail"), "{}", app.status);

    // Original damaged copy must stay untouched and no .sqlite3 file may be created.
    assert_eq!(std::fs::read(&copy).unwrap(), damaged);
    assert!(
        std::fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .path()
            .to_string_lossy()
            .ends_with(".sqlite3"))
    );
}

#[tokio::test]
async fn choosing_missing_recent_project_keeps_active_project_and_explains_failure() {
    let dir = tempdir().unwrap();
    let store = dir.path().join("recent.json");
    let a = dir.path().join("alpha.osrust");
    let b = dir.path().join("beta.osrust");

    Project {
        drafts: vec!["Active A".into()],
        ..Default::default()
    }
    .create(&a)
    .unwrap();
    Project {
        drafts: vec!["Missing B".into()],
        ..Default::default()
    }
    .create(&b)
    .unwrap();

    let mut app = App::default();
    app.projects.recent = recent::History::read(Some(store));

    // Open B first, then A so A is active and both are in the recent list.
    app.choose_project(Some(&b));
    advance(&mut app).await;
    app.choose_project(Some(&a));
    advance(&mut app).await;
    assert_eq!(app.projects.current.as_deref(), Some(a.as_path()));
    assert_eq!(app.name, "alpha");
    assert_eq!(app.project.drafts, ["Active A"]);
    assert_eq!(app.projects.recent.entries[0].path, a);

    // Delete B so selecting B from recents fails while opening.
    std::fs::remove_file(&b).unwrap();

    app.choose_project(None);
    let b_idx = app
        .projects
        .recent
        .entries
        .iter()
        .position(|e| e.path == b)
        .expect("B present in recent list");
    send(&mut app, E::Recent(b_idx));
    assert_eq!(app.projects.form.mode, Mode::Open);
    assert_eq!(app.projects.form.open_file, b.to_string_lossy());
    drop(app.window_view(app.main_window));

    advance(&mut app).await;
    drop(app.window_view(app.main_window));

    // Active project A must remain active and unchanged; error explains B.
    assert_eq!(app.projects.current.as_deref(), Some(a.as_path()));
    assert_eq!(app.project_file.as_deref(), Some(a.as_path()));
    assert_eq!(app.name, "alpha");
    assert_eq!(app.project.drafts, ["Active A"]);
    assert_eq!(app.popup, Some(Popup::ChooseProject));
    assert_eq!(app.projects.recent.entries[0].path, a);
    assert!(
        app.projects.form.error.contains("not found")
            && app.projects.form.error.contains("beta.osrust"),
        "{}",
        app.projects.form.error
    );
    assert!(
        app.status.starts_with("Error:") && app.status.contains("beta.osrust"),
        "{}",
        app.status
    );
    assert!(
        std::fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .path()
            .to_string_lossy()
            .ends_with(".sqlite3"))
    );
}

#[tokio::test]
async fn saving_revision_eight_while_editing_to_revision_nine_writes_eight_and_keeps_nine_dirty() {
    use crate::files::{ProjectFilePhase, SaveEvent};

    // Arrange: build workspace at revision 8
    let dir = tempdir().unwrap();
    let path = dir.path().join("revisions.osrust");
    let mut app = App::default();
    app.project.drafts.push("Revision 8".into());
    for _ in 0..8 {
        app.mark_dirty();
    }
    assert_eq!(app.project_revision, 8);
    assert!(app.dirty);

    // Act: begin saving revision 8 (separating snapshot creation from disk write)
    let _ = app.pick_project_save(std::future::ready(None));
    assert_eq!(app.project_file_phase, ProjectFilePhase::Picking);
    let write_task = app.project_save_event(SaveEvent::Picked(Some(path.clone())));
    assert_eq!(app.project_file_phase, ProjectFilePhase::Writing);

    // Mutate workspace to revision 9 before the revision 8 save completes
    app.project.drafts.push("Revision 9".into());
    app.mark_dirty();
    assert_eq!(app.project_revision, 9);

    complete_file_task(&mut app, write_task).await;

    // Assert: file holds revision 8, workspace holds revision 9 and remains marked dirty
    let saved_eight = Project::load(&path).unwrap();
    assert_eq!(saved_eight.drafts, ["Revision 8"]);
    assert_eq!(app.project.drafts, ["Revision 8", "Revision 9"]);
    assert!(app.dirty, "revision 9 must stay marked unsaved");
    assert!(app.title().ends_with(" *"));
    drop(app.view());

    // Failure during save must also preserve dirty state without modifying the file
    let bad = dir.path().join("directory.osrust");
    std::fs::create_dir(&bad).unwrap();
    let _ = app.pick_project_save(std::future::ready(None));
    let fail_task = app.project_save_event(SaveEvent::Picked(Some(bad)));
    complete_file_task(&mut app, fail_task).await;
    assert!(app.dirty);
    assert!(app.status.starts_with("Error: "));
    assert_eq!(Project::load(&path).unwrap().drafts, ["Revision 8"]);

    // Saving revision 9 with no newer edits clears dirty cleanly
    let _ = app.pick_project_save(std::future::ready(None));
    let clean_task = app.project_save_event(SaveEvent::Picked(Some(path.clone())));
    complete_file_task(&mut app, clean_task).await;
    assert!(!app.dirty);
    assert_eq!(
        Project::load(&path).unwrap().drafts,
        ["Revision 8", "Revision 9"]
    );
    assert!(
        std::fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .path()
            .to_string_lossy()
            .ends_with(".sqlite3"))
    );
}

#[tokio::test]
async fn opening_same_named_projects_checks_metadata_safely_and_never_executes_active_content() {
    use kibo::{
        core::{
            settings::{Preferences, Settings, Values},
            suite_context::SuiteContext,
        },
        state_io::{ALWAYS_TRUST, INSTALL_ID, TrustState},
    };
    use std::sync::Arc;

    // Arrange: two distinct files named "demo.osuite" (legacy) + two Rust files named "demo.osrust"
    let dir = tempdir().unwrap();
    let first_dir = dir.path().join("one");
    let second_dir = dir.path().join("two");
    std::fs::create_dir_all(&first_dir).unwrap();
    std::fs::create_dir_all(&second_dir).unwrap();

    let first_legacy = first_dir.join("demo.osuite");
    let second_legacy = second_dir.join("demo.osuite");
    std::fs::write(&first_legacy, b"OTR1\0\0\0\x07demo-1").unwrap();
    std::fs::write(&second_legacy, b"OTR1\0\0\0\x07demo-2").unwrap();

    let ctx = SuiteContext::new(Arc::new(Settings::new(Preferences::default()))).unwrap();
    ctx.settings.set_bool(ALWAYS_TRUST, false).unwrap();
    let trust = TrustState::default();

    // Act & Assert (per-document trust): approving first demo.osuite leaves second demo.osuite untrusted
    trust.trust_once(&first_legacy);
    assert!(trust.is_trusted(&ctx, Some(&first_legacy), &Values::new()));
    let mut second_meta = Values::new();
    second_meta.insert(INSTALL_ID.into(), "other-install".into());
    second_meta.insert("tasks.autostart".into(), "true".into());
    assert!(!trust.is_trusted(&ctx, Some(&second_legacy), &second_meta));

    // In Iced UI, opening second archive demo.osuite inspects only the signature cleanly
    let mut app = App::default();
    app.choose_project(Some(&second_legacy));
    advance(&mut app).await;
    assert!(app.projects.form.error.contains("Legacy V7 archive"));
    assert!(!app.paused && app.projects.current.is_none());

    // Opening a Rust project keeps automated tasks paused and runs no scripts/listeners
    let first_rust = first_dir.join("demo.osrust");
    let second_rust = second_dir.join("demo.osrust");
    Project {
        drafts: vec!["First demo".into()],
        ..Default::default()
    }
    .create(&first_rust)
    .unwrap();
    Project {
        drafts: vec!["Second demo".into()],
        ..Default::default()
    }
    .create(&second_rust)
    .unwrap();

    app.choose_project(Some(&first_rust));
    advance(&mut app).await;
    assert_eq!(app.project.drafts, ["First demo"]);

    app.choose_project(Some(&second_rust));
    send(&mut app, E::Pause(true));
    advance(&mut app).await;
    assert_eq!(app.project.drafts, ["Second demo"]);
    assert!(app.paused);
    assert_eq!(app.projects.current.as_deref(), Some(second_rust.as_path()));
    assert!(
        std::fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .path()
            .to_string_lossy()
            .ends_with(".sqlite3"))
    );
}


#[tokio::test]
async fn autosave_and_exit_persist_proxy_intruder_collaborator_organizer_and_tools() {
    use kibo::intruder::attack_file::{ColumnType, SavedAttack, SavedResult};
    use kibo::oast::interaction::Interaction as LiveInteraction;

    let dir = tempdir().unwrap();
    let path = dir.path().join("full-engagement.osrust");

    let mut app = App::default();
    Project::default().create(&path).unwrap();
    app.project_file = Some(path.clone());
    app.projects.record(&path);

    // 1. Proxy HTTP history + Organizer collection & copy
    let har = Project::from_har(
        br#"{"log":{"entries":[{"request":{"method":"POST","url":"https://target.example/api/login"},"response":{"status":200}}]}}"#,
    )
    .unwrap();
    let entry = har.entries[0].clone();
    app.project.entries.push(entry.clone());
    app.project.organizer_collections.push("Auth flows".into());
    app.project.organizer_copies.push(entry);

    // 2. Repeater draft
    app.project.drafts.push("GET /admin HTTP/1.1\r\nHost: target.example\r\n\r\n".into());

    // 3. Collaborator live interaction (polled during session)
    app.tools.collaborator.seed_live(vec![LiveInteraction::new(
        "dns",
        "abc123.oast.example",
        "203.0.113.10",
        "2026-12-25T03:00:00Z",
        "QUERY A abc123.oast.example",
        "NOERROR",
        "A",
    )]);

    // 4. Intruder retained attack result
    let saved_attack = SavedAttack {
        title: "Login fuzz".into(),
        extra_columns: vec!["Token".into()],
        extra_types: vec![ColumnType::String],
        results: vec![SavedResult {
            number: 1,
            payload: Some("admin".into()),
            service: None,
            request: None,
            response: None,
            status: 200,
            length: 42,
            millis: 15,
            sent_at: 1000,
            first_byte: 5,
            error: String::new(),
            extra: vec![],
            comment: "interesting".into(),
        }],
    };
    let retained = crate::tools::attack_results::Results::from_saved(
        1,
        "Login fuzz".into(),
        saved_attack,
        &app.settings.store.current,
    );
    app.attack_runs.retained.push(retained);
    app.mark_dirty();

    // Auto-save tick writes everything to disk and clears dirty
    let task = app.update(M::AutoSaveTick);
    complete_file_task(&mut app, task).await;
    assert!(!app.dirty, "auto-save must clear dirty when revision matches");

    // Reopen into a fresh App and verify all tool data is restored
    let reloaded = Project::load(&path).unwrap();
    let mut restored = App::default();
    restored.replace(reloaded, "full-engagement".into());
    assert_eq!(restored.project.entries.len(), 1);
    assert_eq!(restored.project.entries[0].url.as_str(), "https://target.example/api/login");
    assert_eq!(restored.project.organizer_collections, vec!["Auth flows"]);
    assert_eq!(restored.project.organizer_copies.len(), 1);
    assert_eq!(restored.project.drafts.len(), 1);
    assert_eq!(restored.project.interactions.len(), 1);
    assert_eq!(restored.project.interactions[0].full_id, "abc123.oast.example");
    assert_eq!(restored.attack_runs.retained.len(), 1);
    assert_eq!(restored.attack_runs.retained[0].title, "Login fuzz");
    assert_eq!(restored.attack_runs.retained[0].rows.len(), 1);
    assert_eq!(restored.attack_runs.retained[0].rows[0].comment, "interesting");

    // Second auto-save must not duplicate live Collaborator interactions
    app.project.drafts.push("GET /v2 HTTP/1.1\r\nHost: target.example\r\n\r\n".into());
    app.mark_dirty();
    let exit_task = app.finish_session();
    complete_file_task(&mut app, exit_task).await;
    let after_exit = Project::load(&path).unwrap();
    assert_eq!(after_exit.drafts.len(), 2, "finish_session must flush dirty disk project before exit");
    assert_eq!(after_exit.interactions.len(), 1, "live Collaborator interactions must not duplicate");
}

#[tokio::test]
async fn direct_save_writes_active_osrust_without_opening_picker() {
    use crate::files::{FileAction, ProjectFilePhase};

    let dir = tempdir().unwrap();
    let path = dir.path().join("direct.osrust");
    Project::default().create(&path).unwrap();

    let mut app = App::default();
    app.project_file = Some(path.clone());
    app.projects.record(&path);
    app.project.drafts.push("Direct save draft".into());
    app.mark_dirty();

    let task = app.update(M::File(FileAction::Save));
    assert_eq!(app.project_file_phase, ProjectFilePhase::Writing);
    complete_file_task(&mut app, task).await;

    assert!(!app.dirty);
    let saved = Project::load(&path).unwrap();
    assert_eq!(saved.drafts, vec!["Direct save draft"]);
}

#[tokio::test]
async fn project_profiles_seed_organizer_collections_and_persist_on_disk() {
    use kibo::core::ProjectProfile;

    let dir = tempdir().unwrap();
    let file = dir.path().join("bounty-target.osrust");
    let mut app = App::default();
    app.choose_project(None);
    send(
        &mut app,
        E::File(Mode::New, file.to_string_lossy().into_owned()),
    );
    send(&mut app, E::Profile(ProjectProfile::BugBounty));
    advance(&mut app).await;

    assert_eq!(app.project.profile, ProjectProfile::BugBounty);
    assert_eq!(
        app.project.organizer_collections,
        vec!["Recon", "JS & Assets", "Candidates", "Submitted"]
    );
    let reopened = Project::load(&file).unwrap();
    assert_eq!(reopened.profile, ProjectProfile::BugBounty);
    assert_eq!(
        reopened.organizer_collections,
        vec!["Recon", "JS & Assets", "Candidates", "Submitted"]
    );

    // Temporary project also respects the selected profile.
    app.choose_project(None);
    send(&mut app, E::Select(Mode::Temporary));
    send(&mut app, E::Profile(ProjectProfile::Pentester));
    advance(&mut app).await;
    assert_eq!(app.project.profile, ProjectProfile::Pentester);
    assert_eq!(
        app.project.organizer_collections,
        vec!["Auth", "IDOR", "Business Logic", "Confirmed", "Evidence"]
    );

    let sec = Project::with_profile(ProjectProfile::SecurityEngineer);
    assert_eq!(sec.profile, ProjectProfile::SecurityEngineer);
    assert_eq!(
        sec.organizer_collections,
        vec!["Regression", "API Security", "Release Review", "Fixed"]
    );

    let std = Project::with_profile(ProjectProfile::Standard);
    assert_eq!(std.profile, ProjectProfile::Standard);
    assert!(std.organizer_collections.is_empty());
}

#[tokio::test]
async fn switch_recent_auto_saves_dirty_disk_project_and_protects_dirty_temporary() {
    let dir = tempdir().unwrap();
    let alpha = dir.path().join("alpha.osrust");
    let beta = dir.path().join("beta.osrust");
    Project {
        drafts: vec!["Alpha initial".into()],
        ..Default::default()
    }
    .create(&alpha)
    .unwrap();
    Project {
        drafts: vec!["Beta saved".into()],
        ..Default::default()
    }
    .create(&beta)
    .unwrap();

    let mut app = App::default();
    // Open beta first, then alpha, so both are in recent history with alpha active.
    app.choose_project(Some(&beta));
    advance(&mut app).await;
    app.choose_project(Some(&alpha));
    advance(&mut app).await;
    assert_eq!(app.name, "alpha");
    assert_eq!(app.projects.current.as_deref(), Some(alpha.as_path()));

    // Modify alpha (dirty disk project) and 1-click switch to beta via menu event.
    app.project.drafts[0] = "Alpha edited before switch".into();
    app.mark_dirty();
    let beta_idx = app
        .projects
        .recent
        .entries
        .iter()
        .position(|e| e.path == beta)
        .unwrap();
    let task = app.update(M::Project(E::SwitchRecent(beta_idx)));
    complete_file_task(&mut app, task).await;

    // Switching auto-saved alpha to disk and loaded beta seamlessly.
    assert!(app.popup.is_none());
    assert_eq!(app.name, "beta");
    assert_eq!(app.project.drafts, vec!["Beta saved"]);
    assert_eq!(
        Project::load(&alpha).unwrap().drafts,
        vec!["Alpha edited before switch"]
    );

    // Clean switch back to alpha happens directly with zero modal.
    let alpha_idx = app
        .projects
        .recent
        .entries
        .iter()
        .position(|e| e.path == alpha)
        .unwrap();
    let task = app.update(M::Project(E::SwitchRecent(alpha_idx)));
    complete_file_task(&mut app, task).await;
    assert!(app.popup.is_none());
    assert_eq!(app.name, "alpha");

    // Switching away from a dirty Temporary Project opens the chooser instead of discarding.
    app.choose_project(None);
    advance(&mut app).await;
    assert_eq!(app.name, "Temporary Project");
    app.project.drafts.push("Unsaved temporary note".into());
    app.mark_dirty();
    let beta_idx = app
        .projects
        .recent
        .entries
        .iter()
        .position(|e| e.path == beta)
        .unwrap();
    let task = app.update(M::Project(E::SwitchRecent(beta_idx)));
    complete_file_task(&mut app, task).await;
    assert_eq!(app.popup, Some(Popup::ChooseProject));
    assert_eq!(app.projects.form.path().unwrap().unwrap(), beta);
    assert_eq!(app.project.drafts, vec!["Unsaved temporary note"]);
}
