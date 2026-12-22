use super::*;
use crate::tests::{TestLayout, renderer};
use iced::{
    Size,
    advanced::{clipboard, mouse, renderer::Headless},
};
use std::path::PathBuf;

fn click(app: &mut App, caption: &str) {
    let point = TestLayout::window(app, app.main_window).point(caption, 0);
    let mut render = renderer(FACE, iced::Pixels(16.));
    let mut ui = iced_runtime::UserInterface::build(
        app.window_view(app.main_window),
        Size::new(app.width / app.zoom, app.height / app.zoom),
        Default::default(),
        &mut render,
    );
    let mut messages = vec![];
    let _ = ui.update(
        &[
            iced::Event::Mouse(mouse::Event::CursorMoved { position: point }),
            iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ],
        mouse::Cursor::Available(point),
        &mut render,
        &mut clipboard::Null,
        &mut messages,
    );
    drop(ui);
    for message in messages {
        let _ = app.update(message);
    }
}

fn pick(app: &mut App, folder: &str) {
    click(app, "Add");
    assert_eq!(app.popup, Some(Popup::Extension(Dialog::Add)));
    let before = app.extensions.picker_id;
    click(app, "Select folder…");
    assert_ne!(before, app.extensions.picker_id);
    let _ = app.update(send(Event::Picked(
        Picker::Extension,
        app.extensions.picker_id,
        Some(PathBuf::from(folder)),
    )));
}

#[test]
fn installed_add_details_reorder_and_remove_through_real_controls() {
    let mut app = App {
        width: 1600.,
        ..App::default()
    };
    click(&mut app, "Extensions");
    assert_eq!(app.tab, Tab::Extensions);
    assert!(app.extensions.folders.is_empty());
    pick(&mut app, "extensions/Reading list");
    click(&mut app, "Add folder");
    assert_eq!(app.popup, None);
    assert_eq!(
        app.extensions.folders,
        [PathBuf::from("extensions/Reading list")]
    );
    pick(&mut app, "extensions/Reading list");
    click(&mut app, "Show in list");
    assert_eq!(app.extensions.folders.len(), 1);
    pick(&mut app, "extensions/Notes");
    click(&mut app, "Add folder");
    click(&mut app, "Up");
    assert_eq!(app.extensions.selected, Some(0));
    assert_eq!(folder_name(&app.extensions.folders[0]), "Notes");
    click(&mut app, "Down");
    assert_eq!(app.extensions.selected, Some(1));
    click(&mut app, "Reading list");
    assert_eq!(app.extensions.selected, Some(0));
    for (name, detail) in [
        ("Output", Detail::Output),
        ("Errors", Detail::Errors),
        ("Details", Detail::Details),
    ] {
        click(&mut app, name);
        assert_eq!(app.extensions.detail, detail);
    }
    click(&mut app, "Remove");
    assert_eq!(app.extensions.folders, [PathBuf::from("extensions/Notes")]);
    click(&mut app, "Remove");
    assert!(app.extensions.folders.is_empty());
    assert_eq!(app.extensions.selected, None);
    assert!(!app.dirty);
}

#[test]
fn cancel_or_late_picker_cannot_populate_a_different_dialog() {
    let mut app = App::default();
    app.go(Tab::Extensions, 0);
    click(&mut app, "Add");
    click(&mut app, "Select folder…");
    let old = app.extensions.picker_id;
    click(&mut app, "Cancel");
    assert_eq!(app.popup, None);
    click(&mut app, "Store");
    click(&mut app, "Add from folder…");
    assert_eq!(app.page(), 0);
    assert_eq!(app.popup, Some(Popup::Extension(Dialog::Add)));
    let _ = app.update(send(Event::Picked(
        Picker::Extension,
        old,
        Some("stale".into()),
    )));
    assert!(app.extensions.draft.is_none());
    click(&mut app, "Add folder");
    assert!(app.extensions.folders.is_empty());
    assert_eq!(app.popup, Some(Popup::Extension(Dialog::Add)));
    let _ = app.update(M::Dismiss);
    assert!(app.popup.is_none());
}

#[test]
fn search_and_reorder_never_move_or_remove_a_hidden_row() {
    let mut app = App::default();
    app.go(Tab::Extensions, 0);
    app.extensions.folders = ["Note A", "Résumé", "Note B"].map(PathBuf::from).to_vec();
    let mut apply = |event| {
        let _ = app.update(send(event));
    };
    apply(Event::Select(1));
    apply(Event::Search(" NOte ".into()));
    apply(Event::Remove);
    apply(Event::Select(2));
    apply(Event::Move(true));
    assert_eq!(
        app.extensions.folders,
        ["Note B", "Résumé", "Note A"].map(PathBuf::from)
    );
    assert_eq!(app.extensions.selected, Some(0));
    let _ = app.update(send(Event::Search("résu".into())));
    assert!(app.extensions.selected.is_none());
    let layout = TestLayout::window(&app, app.main_window);
    assert!(layout.has_exact("Résumé") && !layout.has_exact("Note A"));
    let _ = app.update(send(Event::Search("nothing".into())));
    assert!(TestLayout::window(&app, app.main_window).has_exact("No matching extensions."));
}

#[test]
fn folders_follow_the_session_not_project_files() {
    let mut app = App::default();
    app.go(Tab::Extensions, 0);
    let root = tempfile::tempdir().unwrap();
    let keep = root.path().join("keep.txt");
    std::fs::write(&keep, "unchanged").unwrap();
    pick(&mut app, root.path().to_str().unwrap());
    click(&mut app, "Add folder");
    click(&mut app, "Extensions settings");
    let _ = app.update(send(Event::Browse(Picker::DefaultDirectory)));
    let ticket = app.extensions.picker_id;
    let _ = app.update(send(Event::Picked(
        Picker::DefaultDirectory,
        ticket,
        Some(root.path().into()),
    )));
    app.replace(Default::default(), "Another project".into());
    assert_eq!(app.extensions.directory.as_deref(), Some(root.path()));
    assert_eq!(app.extensions.folders, [root.path()]);
    let _ = app.update(send(Event::ClearDirectory));
    assert!(app.extensions.directory.is_none());
    let _ = app.update(send(Event::Remove));
    assert_eq!(std::fs::read_to_string(&keep).unwrap(), "unchanged");
    assert_eq!(root.path().read_dir().unwrap().count(), 1);
    assert!(!app.dirty);
    assert!(App::default().extensions.folders.is_empty());
}

#[test]
fn extensions_pages_at_desktop_sizes() {
    for (width, height, dark) in [
        (1280., 800., false),
        (850., 560., false),
        (1400., 860., true),
    ] {
        let mut app = App {
            width,
            height,
            ..App::default()
        };
        app.settings.store.current.dark = dark;
        app.go(Tab::Extensions, 0);
        for (i, page) in PAGES.iter().enumerate() {
            click(&mut app, page);
            if i == SETTINGS {
                let id = app.settings.id.unwrap();
                assert!(TestLayout::window(&app, id).has_exact("Load behavior"));
                snapshot(&app, id, "settings");
            } else {
                assert_eq!(app.page(), i);
                snapshot(&app, app.main_window, page);
            }
        }
        click(&mut app, "Installed");
        pick(&mut app, "extensions/Notes");
        snapshot(&app, app.main_window, "add");
        click(&mut app, "Add folder");
        assert_eq!(app.extensions.selected, Some(0));
        snapshot(&app, app.main_window, "selected");
    }
}

fn snapshot(app: &App, id: iced::window::Id, page: &str) {
    if std::env::var_os("KIBO_EXT_UI_SCREENSHOTS").is_none() {
        return;
    }
    let mut render = renderer(FACE, iced::Pixels(16.));
    let size = if id == app.main_window {
        Size::new(app.width, app.height)
    } else {
        Size::new(app.settings.width, app.settings.height)
    };
    let mut tree = iced_runtime::UserInterface::build(
        app.window_view(id),
        size,
        Default::default(),
        &mut render,
    );
    tree.draw(
        &mut render,
        &app.settings.store.current.theme(),
        &Default::default(),
        mouse::Cursor::Unavailable,
    );
    let size = Size::new(size.width as u32, size.height as u32);
    let pixels = render.screenshot(size, 1., iced::Color::WHITE);
    ::image::save_buffer(
        format!("target/ext-{}-{page}.png", app.width),
        &pixels,
        size.width,
        size.height,
        ::image::ColorType::Rgba8,
    )
    .unwrap();
}
