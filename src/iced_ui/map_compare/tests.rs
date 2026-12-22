use super::*;
#[test]
fn wizard_requires_selected_file_but_accepts_current_map() {
    let app = App::default();
    let id = window::Id::unique();
    let mut w = Wizard::default();
    let _ = w.update(id, E::File(true), &app.project);
    let _ = w.update(id, E::Next, &app.project);
    assert_eq!(w.step, 0);
    assert!(!w.error.is_empty());
    let _ = w.update(id, E::File(false), &app.project);
    let _ = w.update(id, E::Next, &app.project);
    assert_eq!(w.step, 1);
}

#[test]
fn back_preserves_choices_and_allows_retry_after_read_failure() {
    let mut app = App::default();
    app.go(Tab::Target, 0);
    let _ = app.update(M::CompareMaps);
    assert_eq!((app.tab, app.page()), (Tab::Target, 0));
    let id = *app.map_windows.keys().next().unwrap();
    let _ = app.window_view(id);
    for e in [
        E::Scoped(true),
        E::Next,
        E::Path("missing.har".into()),
        E::Next,
        E::Option(0, false),
        E::Next,
        E::Next,
        E::Loaded(Err("Cannot read map 2".into())),
    ] {
        let _ = app.update(M::Map(id, e));
    }
    let Window::Wizard(w) = &app.map_windows[&id] else {
        panic!()
    };
    assert!(!w.loading);
    assert_eq!(w.error, "Cannot read map 2");
    for _ in 0..2 {
        let _ = app.update(M::Map(id, E::Back));
    }
    let Window::Wizard(w) = &app.map_windows[&id] else {
        panic!()
    };
    assert_eq!(w.step, 1);
    assert!(w.error.is_empty());
    assert_eq!(w.sources[1].path, "missing.har");
    assert!(w.sources[0].scoped && !w.sources[1].scoped);
    assert!(!w.options.match_method);
}

#[test]
fn only_an_open_loading_wizard_can_create_results() {
    let mut app = App::default();
    let _ = app.open_map_wizard();
    let id = *app.map_windows.keys().next().unwrap();
    let maps = Maps::load(
        Default::default(),
        Arc::default(),
        Scope::default(),
        Options::default(),
    )
    .unwrap();
    let loaded = M::Map(id, E::Loaded(Ok(maps)));
    let _ = app.update(loaded.clone());
    assert!(matches!(app.map_windows[&id], Window::Wizard(_)));
    for _ in 0..4 {
        let _ = app.update(M::Map(id, E::Next));
    }
    let _ = app.update(loaded.clone());
    let (&result, window) = app.map_windows.iter().next().unwrap();
    assert_ne!(result, id);
    assert!(matches!(window, Window::Result(_)));
    let _ = app.update(M::Close(result));
    let _ = app.update(loaded);
    assert!(app.map_windows.is_empty());
}
