use super::*;
use serde_json::json;

fn project(paths: &[(&str, u16)]) -> Project {
    let entries = paths
        .iter()
        .map(|(path, status)| {
            json!({
                "request": {"method":"GET", "url":format!("https://example.invalid/{path}")},
                "response":{"status":status, "content":{"text":path}}
            })
        })
        .collect::<Vec<_>>();
    Project::from_har(&serde_json::to_vec(&json!({"log":{"entries":entries}})).unwrap()).unwrap()
}

fn comparison() -> Comparison {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("second.osrust");
    project(&[("new", 200), ("modified", 201), ("same", 200)])
        .save(&path)
        .unwrap();
    let a = project(&[
        ("modified", 500),
        ("same", 200),
        ("modified", 200),
        ("deleted", 404),
    ]);
    let file = Source {
        file: true,
        path: path.to_string_lossy().into_owned(),
        scoped: false,
    };
    let maps = Maps::load(
        [Source::default(), file],
        Arc::new(a.entries),
        a.scope,
        Options::default(),
    )
    .unwrap();
    Comparison::new(maps, &Preferences::default())
}

#[test]
fn wizard_compares_local_snapshots_without_mixing_source_indices() {
    use crate::tests::{TestLayout, finish};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("right.osrust");
    project(&[("B", 201), ("C", 202)]).save(&path).unwrap();
    let mut app = App {
        project: project(&[("A", 200), ("B", 200)]),
        ..Default::default()
    };
    let _ = app.update(M::CompareMaps);
    let id = *app.map_windows.keys().next().unwrap();
    for event in [
        E::Next,
        E::Path(path.display().to_string()),
        E::Next,
        E::Next,
    ] {
        let _ = app.update(M::Map(id, event));
    }
    let completed = crate::workers::diagnostics().jobs_completed;
    finish(&mut app, M::Map(id, E::Next));
    let (&result, Window::Result(r)) = app.map_windows.iter().next().unwrap() else {
        panic!("missing comparison result")
    };
    assert_eq!(r.sides[0].rows, [0, 1]);
    assert_eq!(r.sides[1].rows, [1, 2]);
    assert_eq!(r.data.entry(1, 0).unwrap().status, 200);
    assert_eq!(r.data.entry(1, 1).unwrap().status, 201);
    for (side, row, path) in [(0, 0, "/A"), (1, 2, "/C")] {
        finish(&mut app, M::Map(result, E::Select(side, row)));
        let Window::Result(r) = &app.map_windows[&result] else {
            unreachable!()
        };
        assert_eq!(r.sides[side].selected, Some(row));
        assert_eq!(r.sides[1 - side].selected, None);
        assert_eq!(r.data.entry(row, side).unwrap().url.path(), path);
        assert!(r.data.entry(row, 1 - side).is_none());
    }
    let layout = TestLayout::window(&app, result);
    for label in ["Modified: 1", "Deleted: 1", "Added: 1", "Unchanged: 0"] {
        layout.point(label, 0);
    }
    assert!(crate::workers::diagnostics().jobs_completed > completed);
    assert!(!app.dirty);
}

#[test]
fn hidden_equal_rows_explain_no_changes_instead_of_empty_input() {
    use crate::tests::{TestLayout, finish};
    for (paths, label) in [
        (vec![("B", 200)], "No differences between site maps"),
        (vec![], "No matching items"),
    ] {
        let mut app = App::default();
        if !paths.is_empty() {
            app.project = project(&paths);
        }
        let _ = app.update(M::CompareMaps);
        let id = *app.map_windows.keys().next().unwrap();
        for _ in 0..4 {
            finish(&mut app, M::Map(id, E::Next));
        }
        let result = *app.map_windows.keys().next().unwrap();
        finish(&mut app, M::Map(result, E::HideSame(true)));
        TestLayout::window(&app, result).point(label, 0);
    }
}

#[test]
fn paired_rows_use_latest_capture_and_clear_missing_details() {
    let mut r = comparison();
    assert_eq!(r.counts, [1, 1, 1, 1]);
    assert_eq!(r.sides[0].rows, [0, 1, 2]);
    assert_eq!(r.sides[1].rows, [0, 1, 3]);
    assert_eq!(r.data.rows[1].indices, [Some(2), Some(1)]);
    assert_eq!(r.sides.each_ref().map(|s| s.selected), [Some(1), Some(1)]);
    let _ = r.update(E::Pane(1, message_view::Action::SelectAll));
    assert!(r.sides[1].panes[1].selected_text("response").is_some());
    let _ = r.update(E::Select(0, 2));
    assert_eq!(r.sides[1].selected, None);
    assert!(r.sides[1].panes[1].selected_text("response").is_none());
    let _ = r.update(E::Select(1, 3));
    assert_eq!(r.sides[0].selected, None);
    assert_eq!(r.sides[1].selected, Some(3));
}

#[test]
fn independent_selection_and_request_view_survive_resync() {
    let mut r = comparison();
    let _ = r.update(E::Sync(false));
    let _ = r.update(E::Select(1, 0));
    let _ = r.update(E::Response(1, false));
    assert_eq!(r.sides[0].selected, Some(1));
    let _ = r.update(E::Sync(true));
    assert_eq!(r.sides[0].selected, Some(0));
    assert!(r.sides[0].response);
    assert!(!r.sides[1].response);
    let _ = r.update(E::HideSame(true));
    assert_eq!(r.sides[0].rows, [1, 2]);
    assert_eq!(r.sides[1].rows, [1, 3]);
    assert_eq!(r.counts, [1, 1, 1, 1]);
    let _ = r.key(
        keyboard::Key::Named(keyboard::key::Named::ArrowDown),
        keyboard::Modifiers::empty(),
    );
    assert_eq!(r.sides[0].selected, Some(2));
    assert_eq!(r.sides[1].selected, None);
    let _ = r.update(E::HideSame(false));
    assert_eq!(r.sides[1].rows.len(), 3);
}

#[test]
fn scrolling_reveals_the_selected_pair_in_both_tables() {
    let mut entries = project(&[("doc", 200); 80]).entries;
    for (i, e) in entries.iter_mut().enumerate() {
        e.url.set_path(&format!("/{i}"));
    }
    let data = Maps::load(
        Default::default(),
        Arc::new(entries),
        Scope::default(),
        Options::default(),
    )
    .unwrap();
    let mut r = Comparison::new(data, &Preferences::default());
    let _ = r.update(E::Resize(Some(0), Some(120.)));
    let _ = r.update(E::Select(0, 79));
    assert!(r.sides[0].scroll > r.sides[1].scroll);
    assert!(r.sides[1].scroll > 0.);
    let _ = r.update(E::HideSame(true));
    assert!(
        r.sides
            .iter()
            .all(|s| s.rows.is_empty() && s.selected.is_none() && s.scroll == 0.)
    );
}
