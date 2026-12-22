use super::*;
use crate::Message;
use tempfile::tempdir;

#[test]
fn diagnostics_do_not_disclose_project_or_user_paths() {
    let mut app = App {
        name: "secret project".into(),
        status: "private path".into(),
        ..Default::default()
    };
    app.project.drafts.push("unsaved text".into());
    let _ = app.update(open(Dialog::Diagnostics));
    let text = &app.projects.help.diagnostics;
    for expected in ["Rust", "Iced", "Processors", "Display scale", "Window"] {
        assert!(text.contains(expected));
    }
    for private in ["secret project", "private path", "unsaved text"] {
        assert!(!text.contains(private));
    }
    drop(app.view());
    let _ = app.update(open(Dialog::Health));
    drop(app.view());
    assert!(app.projects.help.diagnostics.is_empty());
}

#[test]
fn cleanup_requires_new_confirmation_after_cancel_and_a_clean_workspace() {
    let mut app = App::default();
    let _ = app.update(open(Dialog::Clean));
    for text in ["", "clean", "CLEANING", "CLEAN"] {
        let _ = app.update(M::Help(Event::Confirm(text.into())));
        assert_eq!(app.clean_confirmed(), text == "CLEAN");
        drop(app.view());
    }
    app.dirty = true;
    assert!(!app.clean_confirmed());
    app.dirty = false;
    app.projects.backup.running = true;
    assert!(!app.clean_confirmed());
    app.projects.backup.running = false;
    let _ = app.update(M::Dismiss);
    assert!(!app.clean_confirmed());
    let _ = app.update(open(Dialog::Clean));
    assert!(!app.clean_confirmed());
}

#[test]
fn cleanup_checks_both_files_and_only_removes_the_rust_preferences() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("iced-settings.json");
    let history = dir.path().join("iced-recent.json");
    let project = dir.path().join("project.osrust");
    let backup = dir.path().join("project.osrust.bak");
    settings::Store::default().save(&file).unwrap();
    std::fs::write(&project, "local project").unwrap();
    std::fs::write(&backup, "local backup").unwrap();
    std::fs::write(&history, "unrecognized data").unwrap();
    assert!(clean_profile(&project).is_err());
    assert!(clean_profile(&file).is_err());
    assert!(file.exists() && history.exists());
    let entries = vec![recent::Entry {
        path: project.clone(),
        accessed: 123,
    }];
    std::fs::write(&history, serde_json::to_vec(&entries).unwrap()).unwrap();
    clean_profile(&file).unwrap();
    assert!(!file.exists() && !history.exists());
    assert_eq!(std::fs::read_to_string(&project).unwrap(), "local project");
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), "local backup");
}

#[test]
fn zoom_tracks_the_unscaled_client_area_after_resizing() {
    let mut app = App {
        width: 1920.,
        height: 1080.,
        ..Default::default()
    };
    let _ = app.update(Message::Scale(200));
    assert_eq!(app.zoom, 2.);
    assert_eq!(app.settings.store.current.zoom, 200);
    let _ = app.update(Message::Resized(
        app.main_window,
        iced::Size::new(425., 280.),
    ));
    assert_eq!((app.width, app.height), (850., 560.));
    assert!(app.width / app.zoom >= 839.99 && app.height / app.zoom >= 539.99);
    assert_eq!(app.settings.store.current.zoom, 200);
    let _ = app.update(Message::Toggle(Popup::Menu(crate::menubar::Menu::new(4))));
    drop(app.view());
    let _ = app.update(Message::Scale(100));
    assert!(app.popup.is_none());
    assert_eq!(app.zoom, 1.);
}
