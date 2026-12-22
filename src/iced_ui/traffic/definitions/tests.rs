use super::*;

fn fixture() -> App {
    let mut app = App::default();
    app.go(Tab::Target, 2);
    app.traffic.definitions.reference = read_catalog(
        br#"{
        "activeScanners":[{"name":"Review <tag>","id":"40012","cweId":79,"wascId":"8"}],
        "passiveScanners":[{"name":"Header","id":10020},{"name":"Unused","id":"6"}]
    }"#,
    )
    .unwrap();
    app.project.import_issues(br#"<issues>
        <issue><title>Review</title><zap_plugin_id>40012</zap_plugin_id><severity>Low</severity></issue>
        <issue><title>Review</title><zap_plugin_id>40012</zap_plugin_id><severity>High</severity></issue>
        <issue><title>Header</title><zap_plugin_id>10020</zap_plugin_id><severity>Medium</severity></issue>
        <issue><title>Note</title><severity>Low</severity></issue>
    </issues>"#).unwrap();
    app
}

#[test]
fn catalog_and_observations_coexist_with_numeric_and_severity_order() {
    let mut app = fixture();
    let state = &app.traffic.definitions;
    let rows = state.rows(app.issues());
    assert_eq!(
        rows.iter().map(|r| (r.id, r.level)).collect::<Vec<_>>(),
        [
            (Some(6), "Varies"),
            (Some(10020), "Medium"),
            (Some(40012), "High"),
            (None, "Varies")
        ]
    );
    assert!(rows[1].issue.background.contains("passive scan rule"));
    assert_eq!(rows[2].issue.title, "Review <tag>");
    assert_eq!(rows[2].issue.cwe, "CWE-79");
    assert_eq!(rows[2].issue.wasc, "WASC-8");
    assert!(weight("Information") < weight("Varies"));
    let _ = app.update(send(Action::Sort(Sort::Severity)));
    let state = &app.traffic.definitions;
    let rows = state.rows(app.issues());
    assert_eq!(rows[0].level, "High");
    assert_eq!(rows[1].level, "Medium");
    assert_eq!(rows[state.selected_index(&rows)].id, Some(6));
    app.reset_issue_selection();
    assert_eq!(app.traffic.definitions.reference.len(), 3);
    assert_eq!(app.project.findings_count(), 4);
    assert!(!app.dirty);
}

#[test]
fn invalid_catalog_ids_cannot_be_opened_as_links() {
    for input in [
        "-1",
        "0",
        "2/other",
        "https://example.invalid",
        "123?x",
        "4294967296",
        "+42",
    ] {
        assert!(number(input).is_none());
        let bytes = serde_json::to_vec(&serde_json::json!([{"name":"Title","id":input}])).unwrap();
        assert!(read_catalog(&bytes).is_err());
    }
    assert!(read_catalog(br#"{"scanners":[]}"#).is_err());
    assert!(read_catalog(br#"[{"id":1,"name":"A"},{"id":2}]"#).is_err());
    assert_eq!(number(" 0006 "), Some(6));
}

#[test]
fn keyboard_selection_and_copy_belong_to_the_definitions_tab() {
    use keyboard::{Event as KeyEvent, Key, Modifiers, key::Named};
    let mut app = fixture();
    let copy = crate::shortcuts::tests::press("c", Modifiers::empty());
    assert!(matches!(
        app.shortcut(copy.clone()),
        M::Traffic(Event::Definition(Action::Copy))
    ));
    let mut arrow = copy.clone();
    if let KeyEvent::KeyPressed { key, modifiers, .. } = &mut arrow {
        *key = Key::Named(Named::ArrowDown);
        *modifiers = Modifiers::empty();
    }
    let _ = app.update(M::Key(app.main_window, arrow));
    assert_eq!(app.traffic.definitions.selected, Some(1));
    let _ = app.update(send(Action::Move(false)));
    assert_eq!(app.traffic.definitions.selected, Some(2));
    app.go(Tab::Target, 0);
    assert!(!matches!(
        app.shortcut(copy),
        M::Traffic(Event::Definition(_))
    ));
}
