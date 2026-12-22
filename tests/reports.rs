use kibo::{FindingsFormat, Issue, Project, audit::audit_headers};

#[path = "kibo/report/export_test.rs"]
mod export_test;
#[path = "kibo/report/report_test.rs"]
mod report_test;
#[path = "kibo/report/report_xml_well_formed_test.rs"]
mod report_xml_well_formed_test;

#[test]
fn imports_rust_findings_and_round_trips_without_running_a_scan() {
    let mut p = Project::default();
    p.import_issues(br#"<?xml version="1.0" encoding="UTF-8"?><issues><issue><title>Review &amp; check</title><severity>Low</severity><host>example.invalid</host><path>/</path><remediation>Review settings</remediation></issue></issues>"#).unwrap();
    assert_eq!(p.issues[0].title, "Review & check");
    assert_eq!(p.issues[0].remediation, "Review settings");
    assert!(p.import_issues(b"<unrelated/>").is_err());
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("review.osrust");
    p.save(&path).unwrap();
    assert_eq!(Project::load(&path).unwrap().issues[0].severity, "Low");
}

#[test]
fn csv_metadata_quotes_commas_and_blocks_formula_prefixes() {
    let p = Project::from_har(br#"{"log":{"entries":[{"request":{"method":" =1","url":"https://example.invalid/a,b"},"response":{"status":200,"content":{"text":"private body"}}}]}}"#).unwrap();
    let csv = p.csv(&[0]);
    assert!(csv.contains("\"' =1\""));
    assert!(csv.contains("\"https://example.invalid/a,b\""));
    assert!(!csv.contains("private body"));
}

#[test]
fn exports_imported_findings_and_local_observations_without_rendering_evidence_as_html() {
    let mut p = Project::from_har(br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://example.invalid/"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html"}]}}]}}"#).unwrap();
    p.issues.push(Issue {
        title: "Check <main> & notes".into(),
        evidence: "before\n<script>text</script>\0after".into(),
        remediation: "Review configuration".into(),
        ..Default::default()
    });
    p.header_audit = Some(audit_headers(&p.entries));
    let tmp = tempfile::tempdir().unwrap();

    let html = tmp.path().join("findings.html");
    assert_eq!(p.export_findings(&html, FindingsFormat::Html).unwrap(), 5);
    let html = std::fs::read_to_string(html).unwrap();
    assert!(html.contains("Check &lt;main&gt; &amp; notes"));
    assert!(html.contains("&lt;script&gt;text&lt;/script&gt;"));
    assert!(!html.contains("<script>"));
    assert!(html.contains("default-src 'none'"));
    assert!(html.contains("Captured headers only"));

    let xml = tmp.path().join("findings.xml");
    assert_eq!(p.export_findings(&xml, FindingsFormat::Xml).unwrap(), 5);
    let mut reopened = Project::default();
    reopened
        .import_issues(&std::fs::read(xml).unwrap())
        .unwrap();
    assert_eq!(reopened.issues.len(), 5);
    assert_eq!(reopened.issues[0].title, p.issues[0].title);
    assert_eq!(
        reopened.issues[0].evidence,
        "before\n<script>text</script>\u{fffd}after"
    );
    assert_eq!(reopened.issues[0].remediation, "Review configuration");
    assert!(
        reopened.issues[1..]
            .iter()
            .all(|issue| issue.confidence == "Captured headers only")
    );
}
