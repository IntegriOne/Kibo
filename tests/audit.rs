use kibo::{Project, audit::audit_headers};

#[test]
fn reviews_captured_html_and_saves_observations_separately() {
    let mut p = Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://example.invalid/page?private=one"},"response":{"status":200,"headers":[{"name":"content-type","value":"Text/HTML; charset=utf-8"},{"name":"Strict-Transport-Security","value":"max-age=0"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/page?private=two"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/configured"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html"},{"name":"Content-Security-Policy","value":"default-src 'self'; frame-ancestors 'self'"},{"name":"X-Content-Type-Options","value":"nosniff"},{"name":"Strict-Transport-Security","value":"max-age=86400"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/api"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/redirect"},"response":{"status":301,"headers":[{"name":"Content-Type","value":"text/html"}]}}
    ]}}"#).unwrap();
    p.import_issues(b"<issues><issue><title>Imported</title></issue></issues>")
        .unwrap();
    let audit = audit_headers(&p.entries);
    assert_eq!(audit.checked_responses, 3);
    assert_eq!(audit.findings.len(), 4);
    assert!(
        audit
            .findings
            .iter()
            .all(|i| i.host == "https://example.invalid" && i.path == "/page")
    );
    assert!(
        audit
            .findings
            .iter()
            .any(|i| i.title.contains("Strict-Transport-Security"))
    );
    p.header_audit = Some(audit);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("checked.osrust");
    p.save(&path).unwrap();
    let restored = Project::load(&path).unwrap();
    assert_eq!(restored.header_audit.unwrap().findings.len(), 4);
    assert_eq!(restored.issues[0].title, "Imported");
}
