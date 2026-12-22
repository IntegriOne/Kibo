//! Deterministic scanner accuracy testbed (passive audit, secrets, logout guard).

use kibo::{
    Entry,
    engine::rust_scanner::{find_secrets_in_text, is_destructive_logout_url, passive_audit_entry},
};
use url::Url;

fn make_entry(url: &str, response: &str) -> Entry {
    Entry {
        transaction_id: None,
        tool: Some("Proxy".into()),
        http_encoding: Default::default(),
        original_http_encoding: None,
        response_bytes: Some(response.len()),
        server_ip: None,
        listener_port: Some(8080),
        edited: None,
        time: "2026-12-20T12:00:00Z".into(),
        duration_ms: Some(10.0),
        method: "GET".into(),
        url: Url::parse(url).expect("valid URL"),
        status: 200,
        request: format!("GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n"),
        response: response.into(),
        original_request: None,
        original_response: None,
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    }
}

#[test]
fn scanner_detects_seeded_findings_and_avoids_false_positives_on_clean_route() {
    let vulnerable = make_entry(
        "https://example.invalid/profile",
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html\r\n\
         Set-Cookie: session=abc123\r\n\
         Server: Apache/2.4.49\r\n\r\n\
         <html><script>const aws='AKIAQ7X9M2K4P8R6T3V1';</script></html>",
    );
    let vuln_issues = passive_audit_entry(&vulnerable);
    assert!(
        !vuln_issues.is_empty(),
        "vulnerable response missing headers and insecure cookie must raise findings"
    );
    let secrets = find_secrets_in_text(&vulnerable.response);
    assert!(
        !secrets.is_empty(),
        "seeded AWS access key literal must be detected"
    );

    let clean = make_entry(
        "https://example.invalid/clean",
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Security-Policy: default-src 'none'; base-uri 'none'\r\n\
         Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Permissions-Policy: geolocation=()\r\n\
         Set-Cookie: session=xyz; Secure; HttpOnly; SameSite=Strict\r\n\r\n\
         <html><body><h1>Welcome</h1></body></html>",
    );
    let clean_secrets = find_secrets_in_text(&clean.response);
    assert!(
        clean_secrets.is_empty(),
        "clean response must have zero secret matches, got: {clean_secrets:?}"
    );
    let clean_issues = passive_audit_entry(&clean);
    assert!(
        clean_issues.is_empty(),
        "hardened response must have zero passive findings, got: {:?}",
        clean_issues.iter().map(|i| i.details().title.as_str()).collect::<Vec<_>>()
    );
}

#[test]
fn crawler_skips_destructive_logout_urls() {
    assert!(is_destructive_logout_url("https://example.invalid/logout"));
    assert!(is_destructive_logout_url("https://example.invalid/auth/sign-out"));
    assert!(!is_destructive_logout_url("https://example.invalid/api/items"));
}
