use super::*;
use iced::futures::StreamExt;
use iced_runtime::Action;
use tempfile::tempdir;

async fn complete(app: &mut App, task: Task<M>) -> bool {
    let mut pending = vec![task];
    let mut exited = false;
    while let Some(task) = pending.pop() {
        if let Some(mut stream) = iced_runtime::task::into_stream(task) {
            while let Some(action) = stream.next().await {
                match action {
                    Action::Output(message) => pending.push(app.update(message)),
                    Action::Exit => exited = true,
                    _ => panic!("unexpected backup effect"),
                }
            }
        }
    }
    exited
}

fn send(app: &mut App, event: Event) {
    let _ = app.update(M::Backup(event));
}

#[tokio::test]
async fn schedule_is_opt_in_and_requires_a_disk_project_and_valid_interval() {
    let dir = tempdir().unwrap();
    let mut app = App::default();
    let _ = app.update(settings::Page::Backup.open());
    drop(app.settings_view());
    send(&mut app, Event::Now);
    assert!(!app.projects.backup.running);
    app.projects
        .record(&dir.path().join("missing/local.osrust"));
    let later = Instant::now() + Duration::from_secs(3600);
    send(&mut app, Event::Tick(later));
    assert!(!app.projects.backup.running);
    send(
        &mut app,
        Event::Options(Options {
            enabled: true,
            progress: true,
            ..Default::default()
        }),
    );
    send(&mut app, Event::Minutes("0".into()));
    send(&mut app, Event::Tick(later));
    assert!(!app.projects.backup.running);
    send(&mut app, Event::Minutes("1".into()));
    let start = app.projects.backup.started;
    send(&mut app, Event::Tick(start + Duration::from_secs(59)));
    assert!(!app.projects.backup.running);
    let task = app.update(M::Backup(Event::Tick(start + Duration::from_secs(60))));
    assert!(app.projects.backup.running);
    drop(app.settings_view());
    drop(app.view());
    app.popup = Some(Popup::Report);
    assert!(!complete(&mut app, task).await);
    assert!(!app.projects.backup.running);
    assert!(app.status.starts_with("Backup failed."));
    assert!(app.projects.backup.owned.is_none());
    assert_eq!(app.popup, Some(Popup::Report));
    send(&mut app, Event::Reset);
    assert!(!app.settings.store.backup.enabled);
}

#[test]
fn existing_and_externally_modified_files_are_preserved() {
    let dir = tempdir().unwrap();
    let p = dir.path().join("review.osrust");
    let mut project = Project::default();
    project.create(&p).unwrap();
    let old = dir.path().join("review.osrust.bak");
    std::fs::write(&old, b"old backup").unwrap();
    project.drafts.push("unsaved".into());
    let first = write_copy(&p, None, &project).unwrap();
    assert_eq!(std::fs::read(&old).unwrap(), b"old backup");
    assert!(Project::load(&p).unwrap().drafts.is_empty());
    assert_eq!(Project::load(&first.path).unwrap().drafts, ["unsaved"]);
    project.drafts.push("next".into());
    let next = write_copy(&p, Some(&first), &project).unwrap();
    assert_eq!(first.path, next.path);
    assert_eq!(Project::load(&next.path).unwrap().drafts.len(), 2);
    std::fs::write(&first.path, b"external edit").unwrap();
    let last = write_copy(&p, Some(&next), &project).unwrap();
    assert_ne!(last.path, next.path);
    assert_eq!(std::fs::read(&first.path).unwrap(), b"external edit");
}

#[tokio::test]
async fn cleanup_keeps_dirty_and_foreign_backups_and_waits_for_completion() {
    let dir = tempdir().unwrap();
    let mut app = App::default();
    let src = dir.path().join("project.osrust");
    app.project.create(&src).unwrap();
    app.projects.record(&src);
    app.settings.store.backup.cleanup = true;
    let copy = write_copy(&src, None, &app.project).unwrap();
    app.projects.backup.owned = Some(copy.clone());
    app.dirty = true;
    let exit = app.finish_session();
    assert!(complete(&mut app, exit).await);
    assert!(copy.path.exists());
    app.dirty = false;
    std::fs::write(&copy.path, b"changed").unwrap();
    let exit = app.finish_session();
    assert!(complete(&mut app, exit).await);
    assert!(copy.path.exists());
    let mut app = App::default();
    app.projects.record(&src);
    app.settings.store.backup.cleanup = true;
    let task = app.update(M::Backup(Event::Now));
    assert!(app.projects.backup.running);
    let _ = app.finish_session();
    assert!(app.projects.backup.exiting);
    assert!(complete(&mut app, task).await);
    assert!(app.projects.backup.notice.starts_with("Last backup at"));
    assert!(!dir.path().join("project.osrust.1.bak").exists());
    assert!(src.exists() && copy.path.exists());
}

#[tokio::test]
async fn stale_completion_cannot_claim_a_backup_for_another_project() {
    let dir = tempdir().unwrap();
    let mut app = App::default();
    let src = dir.path().join("a.osrust");
    app.project.create(&src).unwrap();
    app.projects.record(&src);
    let task = app.update(M::Backup(Event::Now));
    assert!(app.projects.backup.running);
    app.replace(Project::default(), "B".into());
    app.projects.record(&dir.path().join("b.osrust"));
    assert!(!complete(&mut app, task).await);
    assert!(dir.path().join("a.osrust.bak").exists());
    assert!(!app.projects.backup.running);
    assert!(app.projects.backup.owned.is_none());
}

#[tokio::test]
async fn opening_a_backup_recovers_drafts_without_binding_a_save_path() {
    let dir = tempdir().unwrap();
    let mut app = App::default();
    let source = dir.path().join("workspace.osrust");
    app.project.create(&source).unwrap();
    app.projects.record(&source);
    let source_bytes = std::fs::read(&source).unwrap();
    app.project.drafts.push("recover me".into());
    app.dirty = true;
    let task = app.update(M::Backup(Event::Now));
    assert!(app.projects.backup.running);
    app.popup = Some(Popup::Report);
    assert!(!complete(&mut app, task).await);
    assert!(!app.projects.backup.running);
    assert_eq!(app.popup, Some(Popup::Report));
    let path = app.projects.backup.owned.as_ref().unwrap().path.clone();
    let backup_bytes = std::fs::read(&path).unwrap();
    assert_eq!(std::fs::read(&source).unwrap(), source_bytes);
    app.choose_project(Some(&path));
    let _ = app.update(M::Project(E::Discard(true)));
    super::super::tests::advance(&mut app).await;
    assert!(app.projects.current.is_none());
    assert!(app.dirty);
    assert_eq!(app.project.drafts, ["recover me"]);
    assert!(app.name.starts_with("Recovered"));
    assert!(app.projects.recent.entries.iter().all(|e| e.path != path));
    let recovered = dir.path().join("recovered.osrust");
    app.project.save(&recovered).unwrap();
    assert_eq!(Project::load(&recovered).unwrap().drafts, ["recover me"]);
    assert_eq!(std::fs::read(&path).unwrap(), backup_bytes);
}

#[tokio::test]
async fn clean_shutdown_keeps_backup_if_the_saved_project_is_corrupt() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("project.osrust");
    let mut app = App::default();
    app.project.drafts.push("recover me".into());
    app.project.create(&path).unwrap();
    app.projects.record(&path);
    app.settings.store.backup.cleanup = true;
    let copy = write_copy(&path, None, &app.project).unwrap();
    app.projects.backup.owned = Some(copy.clone());
    std::fs::write(&path, b"truncated project").unwrap();

    let exit = app.finish_session();
    assert!(complete(&mut app, exit).await);

    assert_eq!(Project::load(&copy.path).unwrap().drafts, ["recover me"]);
    assert_eq!(std::fs::read(&path).unwrap(), b"truncated project");
}

#[tokio::test]
async fn clean_shutdown_keeps_backup_if_a_different_valid_project_replaced_the_source() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("project.osrust");
    let mut app = App::default();
    app.project.drafts.push("recover me".into());
    app.project.create(&path).unwrap();
    app.projects.record(&path);
    app.settings.store.backup.cleanup = true;
    let task = app.update(M::Backup(Event::Now));
    assert!(!complete(&mut app, task).await);
    let copy = app.projects.backup.owned.as_ref().unwrap().path.clone();

    Project::default().save(&path).unwrap();
    let exit = app.update(M::Window(Window::Exit));
    assert!(complete(&mut app, exit).await);
    assert_eq!(Project::load(&copy).unwrap().drafts, ["recover me"]);
    assert!(Project::load(&path).unwrap().drafts.is_empty());
}

#[test]
fn backup_options_are_local_and_old_settings_default_to_off() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(&path, br#"{"current":{},"presets":{}}"#).unwrap();
    let mut store = settings::Store::load(&path).unwrap();
    assert!(!store.backup.enabled);
    store.backup.enabled = true;
    store.backup.minutes = 13;
    store.save(&path).unwrap();
    let parsed = settings::Store::load(&path).unwrap();
    assert_eq!(parsed.backup.minutes, 13);
    assert!(parsed.backup.enabled);
    assert!(
        !serde_json::to_string(&parsed.current)
            .unwrap()
            .contains("backup")
    );
}
