use kibo::{
    Annotation, Project,
    core::history_filter::{HistoryFilter, Mime, Status},
};

fn capture() -> Project {
    let mut project = Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://example.invalid/api/report.JSON?file=other.txt"},"response":{"status":200,"headers":[{"name":"content-type","value":"Application/problem+JSON; charset=UTF-8"}],"content":{"text":"case notes"}}},
        {"request":{"method":"GET","url":"https://example.invalid/api/missing.json"},"response":{"status":404,"headers":[{"name":"Content-Type","value":"application/json"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/api/wait.json"},"response":{"status":0}},
        {"request":{"method":"GET","url":"https://other.invalid/api/private.json"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"}],"content":{"text":"case notes"}}},
        {"request":{"method":"GET","url":"https://example.invalid/api/not-a-header.html"},"response":{"status":200,"content":{"text":"Content-Type: application/json"}}},
        {"request":{"method":"GET","url":"https://example.invalid/api/two-types.json"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"},{"name":"content-type","value":"text/html"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/api/icon.svg"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"image/svg+xml"}]}}
    ]}}"#).unwrap();
    for index in [0, 1, 3] {
        project.entries[index].annotation = Some(Annotation {
            notes: format!("Review {index}"),
            ..Default::default()
        });
    }
    project
}

#[test]
fn combines_scope_notes_status_mime_extensions_and_search_for_exports() {
    let mut project = capture();
    project
        .scope
        .add("https://example.invalid/api/", false, false)
        .unwrap();
    let mut filters = HistoryFilter {
        status: Status::Success,
        mime: Mime::Json,
        notes_only: true,
        include_extensions: ".JsOn, txt".into(),
        ..Default::default()
    };
    let rows = project.filter_history("case notes", true, true, &filters);
    assert_eq!(rows, [0]);
    let csv = project.csv(&rows);
    assert!(csv.contains("report.JSON"));
    assert!(!csv.contains("other.invalid"));
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("filtered.xml");
    assert_eq!(project.export_items_xml(&file, &rows).unwrap(), 1);
    assert_eq!(
        Project::load_capture(&file).unwrap().entries[0].url,
        project.entries[0].url
    );
    filters.exclude_extensions = "json".into();
    assert!(
        project
            .filter_history("case notes", true, true, &filters)
            .is_empty()
    );
    assert_eq!(project.entries.len(), 7);
}

#[test]
fn reads_only_recorded_response_headers_and_respects_special_statuses() {
    let project = capture();
    let mut filters = HistoryFilter {
        mime: Mime::Unknown,
        ..Default::default()
    };
    assert_eq!(project.filter_history("", false, false, &filters), [5, 4]);
    filters.mime = Mime::Image;
    assert_eq!(project.filter_history("", false, false, &filters), [6]);
    filters.mime = Mime::Any;
    filters.status = Status::NoResponse;
    assert_eq!(project.filter_history("", false, false, &filters), [2]);
    filters.status = Status::ClientError;
    assert_eq!(project.filter_history("", false, false, &filters), [1]);
    filters.hide_not_found = true;
    assert!(
        project
            .filter_history("", false, false, &filters)
            .is_empty()
    );
}

#[test]
fn separating_saved_filter_criteria_restores_all_statuses_from_ram_without_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let project = Project::from_har(
        br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://example.invalid/a"},"response":{"status":200}},
            {"request":{"method":"GET","url":"https://example.invalid/missing"},"response":{"status":404}},
            {"request":{"method":"GET","url":"https://example.invalid/b"},"response":{"status":200}}
        ]}}"#,
    )
    .unwrap();

    // Filter to 4xx (404): 1 row returns while 3 entries stay intact in RAM.
    let status_filter = HistoryFilter {
        status: Status::ClientError,
        ..Default::default()
    };
    assert_eq!(
        project.filter_history("", false, false, &status_filter),
        [1]
    );
    assert_eq!(project.entries.len(), 3);

    // Reset criteria -> all 3 rows return with zero SQLite files.
    assert_eq!(
        project.filter_history("", false, false, &HistoryFilter::default()),
        [2, 1, 0]
    );
    assert!(
        std::fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .path()
            .to_string_lossy()
            .ends_with(".sqlite3"))
    );
}
