use super::*;
use kibo::Project;

fn sample() -> App {
    let mut app = crate::traffic::tests::sample();
    app.go(Tab::Proxy, 1);
    app
}

fn change(app: &mut App, action: Action) {
    let _ = app.update(send(action));
}

fn add(app: &mut App, name: &str, script: &'static str) {
    change(app, A::Open(None));
    change(app, A::Name(name.into()));
    change(app, A::Example(script));
    change(app, A::Save);
}

#[test]
fn column_examples_and_rust_defaults_read_captured_fields_without_executing_source() {
    let mut e = sample().project.entries.remove(0);
    e.request = "POST /one HTTP/1.1\r\nAccept: value\r\n\r\nAccept: body".into();
    e.response = "HTTP/1.1 201 Created\r\ncontent-type: text/plain\r\n\r\nHello".into();
    for &(name, expr) in EXAMPLES {
        assert!(Expression::parse(expr).is_ok(), "{name}")
    }
    let read = |e: &Entry, s: &str| Expression::parse(s).unwrap().read(e).display();
    assert_eq!(read(&e, EXAMPLES[0].1), "201");
    assert_eq!(read(&e, EXAMPLES[1].1), "text/plain");
    assert_eq!(read(&e, EXAMPLES[2].1), "value");
    assert_eq!(read(&e, EXAMPLES[8].1), "5");
    assert_eq!(read(&e, "return 42;"), "42");
    e.status = 0;
    assert_eq!(read(&e, EXAMPLES[0].1), "");
    assert_eq!(read(&e, EXAMPLES[1].1), "");
    assert_eq!(
        read(
            &e,
            "return requestResponse.response() == null ? 0 : requestResponse.response().statusCode();"
        ),
        "0"
    );
    for invalid in [
        "return requestResponse.nope();",
        "return 1 / 0;",
        "Thread.sleep(5000); return 1;",
        "return requestResponse.request().header(\"bad field\");",
    ] {
        assert!(Expression::parse(invalid).is_err());
    }
}

#[test]
fn custom_column_numeric_sort_keeps_row_ids_and_removal_reindexes_hidden_fields() {
    let mut app = sample();
    let tab = Tab::Proxy;
    let n = columns(tab).len();
    app.project.entries[0].response = "HTTP/1.1 200 OK\r\n\r\n1234567890".into();
    app.project.entries[1].response = "HTTP/1.1 200 OK\r\n\r\n12".into();
    add(&mut app, "One", EXAMPLES[0].1);
    add(&mut app, "Length in bytes", EXAMPLES[8].1);
    add(&mut app, "Other", EXAMPLES[2].1);
    change(&mut app, A::Move(n, true));
    let _ = app.update(M::Traffic(Event::ShowColumn(Field::Custom(2), false)));
    let _ = app.update(M::Traffic(Event::Sort(Field::Custom(1))));
    assert_eq!(app.filtered().last(), Some(&0));
    let _ = app.update(M::Traffic(Event::Sort(Field::Custom(1))));
    assert_eq!(&app.filtered()[..2], [0, 1]);
    change(&mut app, A::Open(Some(0)));
    change(&mut app, A::Remove);
    assert_eq!(app.project.history_columns.len(), 3);
    change(&mut app, A::Remove);
    let order = &app.traffic.order[tab as usize];
    assert_eq!(order.field, Field::Custom(0));
    assert_eq!(order.visible(tab).count(), n + 1);
    assert_eq!(order.visible(tab).last().unwrap().0, "Length in bytes");
    assert_eq!(&app.filtered()[..2], [0, 1]);
    let _ = app.update(M::Traffic(Event::ResetColumns));
    assert_eq!(app.traffic.order[tab as usize].visible(tab).count(), n);
    assert_eq!(app.project.history_columns.len(), 2);
}

#[test]
fn custom_columns_save_with_proxy_and_follow_project_changes_only() {
    let mut app = sample();
    add(&mut app, "  ", "return 1;");
    assert_eq!(app.popup, Some(Popup::CustomColumn));
    add(&mut app, "Host", "return 1;");
    assert!(!app.traffic.column_editor.error.is_empty());
    assert!(!app.dirty);
    add(&mut app, "Code", EXAMPLES[0].1);
    assert!(app.dirty);
    change(&mut app, A::Open(Some(0)));
    change(&mut app, A::Name("HTTP code".into()));
    change(&mut app, A::Save);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("columns.osrust");
    app.project.save(&file).unwrap();
    let mut reopened = Project::load(&file).unwrap();
    reopened.history_columns.push(HistoryColumn {
        name: "Foreign".into(),
        source: Some("return requestResponse.nope();".into()),
    });
    app.replace(reopened, "Saved".into());
    let order = &app.traffic.order[Tab::Proxy as usize];
    assert_eq!(order.custom[0].definition.name, "HTTP code");
    assert_eq!(
        order.custom[0].value(&app.project.entries[0]).display(),
        "201"
    );
    assert!(order.custom[1].expr.is_none());
    assert!(!app.dirty);
    app.go(Tab::Logger, 0);
    add(&mut app, "Session", "return 12;");
    assert!(!app.dirty);
    assert_eq!(app.project.history_columns.len(), 2);
    app.replace(Project::default(), "New".into());
    assert!(app.traffic.order.iter().all(|o| o.custom.is_empty()));
}

#[test]
fn replacing_columns_rebuilds_custom_sort_visibility_and_order() {
    let mut app = sample();
    let n = columns(Tab::Proxy).len();
    add(&mut app, "Published", EXAMPLES[0].1);
    add(&mut app, "Previous", EXAMPLES[1].1);
    change(&mut app, A::Move(n, true));
    let _ = app.update(M::Traffic(Event::ShowColumn(Field::Custom(1), false)));
    let _ = app.update(M::Traffic(Event::Sort(Field::Custom(0))));
    app.project.history_columns = vec![HistoryColumn {
        name: "New".into(),
        source: Some("return 42;".into()),
    }];
    app.restore_history_columns();
    let order = &app.traffic.order[Tab::Proxy as usize];
    assert_eq!(order.field, Field::Number);
    assert_eq!(order.all(Tab::Proxy).count(), n + 1);
    assert_eq!(order.visible(Tab::Proxy).last().unwrap().0, "New");
    assert_eq!(
        order.custom[0].value(&app.project.entries[0]).display(),
        "42"
    );
    app.project.history_columns.clear();
    app.restore_history_columns();
    let order = &app.traffic.order[Tab::Proxy as usize];
    assert!(
        order
            .all(Tab::Proxy)
            .all(|(_, field, _)| !matches!(field, Field::Custom(_)))
    );
    drop(app.view());
}
