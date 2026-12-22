use super::*;
use iced::{
    Event, Point, Size,
    keyboard::{Modifiers, key},
    mouse,
};
use iced_runtime::{UserInterface, core::clipboard, user_interface::Cache};
use tempfile::tempdir;

fn press(key: Key, modifiers: Modifiers) -> Event {
    Event::Keyboard(keyboard::Event::KeyPressed {
        key: key.clone(),
        modified_key: key,
        physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
        location: keyboard::Location::Standard,
        modifiers,
        text: None,
        repeat: false,
    })
}

#[test]
fn edit_records_without_running_actions_and_persists_the_conflict_resolution() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("profile.json");
    let mut app = App::default();
    app.settings.file = Some(file.clone());
    let _ = app.update(Page::Hotkeys.open());
    let id = app.settings.id.unwrap();
    let mut renderer = crate::tests::renderer(crate::FACE, iced::Pixels(16.));
    let mut cache = Cache::new();
    let mut input = |app: &mut App, events: &[Event]| {
        let mut ui = UserInterface::build(
            app.window_view(id),
            Size::new(1280., 800.),
            std::mem::take(&mut cache),
            &mut renderer,
        );
        let mut messages = vec![];
        let _ = ui.update(
            events,
            mouse::Cursor::Available(Point::new(510., 242.)),
            &mut renderer,
            &mut clipboard::Null,
            &mut messages,
        );
        cache = ui.into_cache();
        for message in messages {
            let _ = app.update(message);
        }
    };
    let click = [
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
        Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
    ];
    // Keep the double-click interval independent of text layout on a busy machine.
    input(&mut app, &[click.clone(), click].concat());
    assert_eq!(app.settings.hotkeys.selected, Some(0));
    assert!(app.settings.recording());
    input(
        &mut app,
        &[press(Key::Character("k".into()), Modifiers::empty())],
    );
    assert!(app.settings.hotkeys.edit.as_ref().unwrap().error);
    input(
        &mut app,
        &[press(Key::Character("k".into()), Modifiers::COMMAND)],
    );
    assert_eq!(app.settings.hotkeys.edit.as_ref().unwrap().key, "Ctrl+K");
    assert!(app.popup.is_none());
    assert!(!file.exists());
    input(
        &mut app,
        &[press(Key::Named(Named::Escape), Modifiers::empty())],
    );
    assert!(!app.settings.recording());
    assert_eq!(app.settings.id, Some(id));
    assert!(!file.exists());
    input(
        &mut app,
        &[press(Key::Named(Named::ArrowDown), Modifiers::empty())],
    );
    assert_eq!(app.settings.hotkeys.selected, Some(1));
    input(
        &mut app,
        &[press(Key::Named(Named::ArrowUp), Modifiers::empty())],
    );
    assert_eq!(app.settings.hotkeys.selected, Some(0));
    input(
        &mut app,
        &[press(Key::Named(Named::Enter), Modifiers::empty())],
    );
    assert!(app.settings.recording());
    input(
        &mut app,
        &[press(Key::Character("k".into()), Modifiers::COMMAND)],
    );
    input(
        &mut app,
        &[press(Key::Named(Named::Enter), Modifiers::empty())],
    );
    assert!(!app.settings.recording());
    let saved = Store::load(&file).unwrap().current;
    assert_eq!(saved.hotkeys.bound("Ctrl+K"), Some(&ACTIONS[0]));
    assert_eq!(saved.hotkeys.bound("Ctrl+R"), None);
    let _ = app.update(send(Input::Edit(0)));
    let _ = app.update(send(Input::Default));
    let _ = app.update(send(Input::Confirm));
    let saved = Store::load(&file).unwrap().current;
    assert_eq!(saved.hotkeys.bound("Ctrl+R"), Some(&ACTIONS[0]));
    assert_eq!(saved.hotkeys.bound("Ctrl+K"), None);
    let _ = app.update(send(Input::Edit(0)));
    let _ = app.update(send(Input::Clear));
    let _ = app.update(send(Input::Confirm));
    assert_eq!(
        Store::load(&file).unwrap().current.hotkeys.bound("Ctrl+R"),
        None
    );
    let _ = app.update(send(Input::Reset));
    assert_eq!(
        Store::load(&file).unwrap().current.hotkeys,
        Bindings::default()
    );
}

#[test]
fn filter_matches_name_category_and_assigned_key() {
    let mut state = PageState::default();
    let mut bindings = Bindings::default();
    assert!(
        state.filtered(&bindings).eq(ACTIONS.iter().enumerate()),
        "an empty filter should show every registered action in order"
    );
    bindings.validate().unwrap();
    bindings.assign(&ACTIONS[0], "Ctrl+Alt+F8".into());
    let visible = crate::platform::shortcut("Ctrl+Alt+F8");
    for q in [" to repeater ", "SEND", "ctrl+alt+f8", visible.as_ref()] {
        state.update(Input::Filter(q.into()), &mut bindings);
        assert_eq!(state.filtered(&bindings).next(), Some((0, &ACTIONS[0])));
    }
    state.update(Input::Filter("Ctrl+R".into()), &mut bindings);
    assert!(!state.filtered(&bindings).any(|(i, _)| i == 0));
    state.update(Input::Filter("delete line".into()), &mut bindings);
    assert_eq!(
        state.filtered(&bindings).next().unwrap().1,
        bindings.bound("Ctrl+D").unwrap()
    );
    state.update(Input::Filter("smart decode".into()), &mut bindings);
    assert_eq!(
        state.filtered(&bindings).next().unwrap().1,
        bindings.bound("Ctrl+D").unwrap()
    );
}

#[test]
fn malformed_unknown_and_duplicate_imports_are_rejected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("prefs.json");
    for data in [
        r#"{"Copy":"Ctrl+V"}"#,
        r#"{"Copy":"Alt+K"}"#,
        r#"{"Unknown":"Ctrl+Q"}"#,
        r#"{"Copy":"Ctrl+"}"#,
    ] {
        std::fs::write(&path, format!(r#"{{"hotkeys":{data}}}"#)).unwrap();
        assert!(Store::import(&path).is_err());
    }
}
