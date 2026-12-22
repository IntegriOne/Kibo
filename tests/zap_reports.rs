use kibo::{FindingsFormat, Issue, Project};

#[test]
fn imports_zap_instances_with_provenance_and_preserves_plaintext() {
    let mut project = Project::default();
    project
        .import_issues(b"<issues><issue><title>Earlier review</title></issue></issues>")
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("review.JSON");
    std::fs::write(&path, br#"{"@version":"test","site":[{"@name":"https://example.invalid:8443","alerts":[
        {"name":"Review response header","riskcode":"1","confidence":2,"cweid":"693","pluginid":"00123","wascid":15,"desc":"<p>Header review</p>","solution":"Set the recommended policy","instances":[
            {"uri":"https://example.invalid:8443/app?view=full","method":"GET","param":"view","evidence":"X-Example: & <tag>","attack":"ignored input"},
            {"uri":"/account","method":"HEAD","otherinfo":"Secondary observation"}
        ]},
        {"alert":"Site-level review","riskcode":"0","confidence":"0","cweid":0,"otherinfo":"Site note","instances":[]}
    ]}]}"#).unwrap();
    assert_eq!(project.import_findings_file(&path).unwrap(), 3);
    assert_eq!(project.issues[0].title, "Earlier review");
    let issue = &project.issues[1];
    assert_eq!(issue.source, "ZAP Traditional JSON");
    assert_eq!(issue.severity, "Low");
    assert_eq!(issue.confidence, "Medium");
    assert_eq!(issue.host, "https://example.invalid:8443");
    assert_eq!(issue.path, "/app?view=full");
    assert_eq!(issue.parameter, "view");
    assert_eq!(issue.cwe, "CWE-693");
    assert_eq!(issue.evidence, "X-Example: & <tag>");
    assert!(issue.detail.contains("GET"));
    assert_eq!(project.issues[2].path, "/account");
    assert!(project.issues[2].detail.contains("Secondary observation"));
    assert_eq!(project.issues[3].confidence, "False Positive");
    assert_eq!(project.issues[3].detail, "Site note");
    assert!(project.issues[3].cwe.is_empty());
    assert!(project.entries.is_empty());
    let html = dir.path().join("export.html");
    assert_eq!(
        project
            .export_findings(&html, FindingsFormat::Html)
            .unwrap(),
        4
    );
    let output = std::fs::read_to_string(html).unwrap();
    assert!(output.contains("&lt;p&gt;Header review&lt;/p&gt;"));
    assert!(output.contains("X-Example: &amp; &lt;tag&gt;"));
    assert!(!output.contains("ignored input"));
    let xml = dir.path().join("export.xml");
    project.export_findings(&xml, FindingsFormat::Xml).unwrap();
    let mut reopened = Project::default();
    assert_eq!(reopened.import_findings_file(&xml).unwrap(), 4);
    assert_eq!(reopened.issues[1].source, issue.source);
    for item in [issue, &reopened.issues[1], &reopened.issues[2]] {
        assert_eq!(item.zap_plugin_id, "123");
        assert_eq!(item.wasc, "WASC-15");
    }
    assert!(reopened.issues[3].zap_plugin_id.is_empty());
    let saved = dir.path().join("review.osrust");
    project.save(&saved).unwrap();
    assert_eq!(
        Project::load(&saved).unwrap().issues[1].source,
        issue.source
    );
}

#[test]
fn rejects_invalid_or_oversized_imports_without_appending_a_partial_report() {
    let mut project = Project::default();
    project.issues.push(Issue {
        title: "Keep".into(),
        ..Default::default()
    });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.json");
    for data in [br#"{"log":{"entries":[]}}"#.as_slice(), br#"{"@version":"test","site":[{"@name":"https://example.invalid","alerts":[{"name":"Good"},{"name":"Broken","instances":[{"uri":"file:///local"}]}]}]}"#] {
        std::fs::write(&path, data).unwrap();
        assert!(project.import_findings_file(&path).is_err());
        assert_eq!(project.issues.len(), 1);
    }
    let data = serde_json::json!({"@version":"test","site":[{"@name":"https://example.invalid","alerts":[{"name":"Oversized expanded finding","desc":"x".repeat(1024 * 1024), "instances": vec![serde_json::json!({"uri":"/a"}); 17]}]}]});
    std::fs::write(&path, data.to_string()).unwrap();
    assert!(project.import_findings_file(&path).is_err());
    assert_eq!(project.issues.len(), 1);
    std::fs::write(&path, br#"{"@version":"test","site":[]}"#).unwrap();
    assert_eq!(project.import_findings_file(&path).unwrap(), 0);
}
