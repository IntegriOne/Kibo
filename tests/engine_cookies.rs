use kibo::{Project, audit::audit_headers};

#[test]
fn reviews_cookie_flags_on_saved_redirects_and_api_responses() {
    let project = Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://example.invalid/sign-in?private=one"},"response":{"status":302,"headers":[{"name":"Set-Cookie","value":"session=fixture-private; SameSite=Lax; HttpOnly"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/sign-in?private=two"},"response":{"status":302,"headers":[{"name":"set-cookie","value":"other=fixture-private; SameSite=Lax; HTTPONLY"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/api"},"response":{"status":401,"headers":[{"name":"Content-Type","value":"application/json"},{"name":"Set-Cookie","value":"safe=fixture-private; Secure; HttpOnly; SameSite=Strict"},{"name":"Set-Cookie","value":"prefs=fixture-private; sEcUrE; SameSite=Strict; Expires=Wed, 01 Jan 2031 00:00:00 GMT"}]}},
        {"request":{"method":"GET","url":"http://example.invalid/plain"},"response":{"status":204,"headers":[{"name":"Set-Cookie","value":"prefs=fixture-private; HttpOnly; SameSite=Lax"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/no-cookie"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"application/json"}],"content":{"text":"Set-Cookie: ignored=value"}}},
        {"request":{"method":"GET","url":"https://example.invalid/invalid"},"response":{"status":200,"headers":[{"name":"Set-Cookie","value":"not a cookie=value"}]}}
    ]}}"#).unwrap();
    let audit = audit_headers(&project.entries);
    assert_eq!(audit.checked_responses, 4);
    assert_eq!(audit.findings.len(), 2);
    assert!(
        audit.findings.iter().any(|issue| {
            issue.path == "/sign-in" && issue.title == "Review cookie Secure flag"
        })
    );
    assert!(
        audit
            .findings
            .iter()
            .any(|issue| { issue.path == "/api" && issue.title == "Review cookie HttpOnly flag" })
    );
    for issue in audit.findings {
        assert_eq!(issue.severity, "Information");
        assert_eq!(issue.confidence, "Captured headers only");
        assert!(!issue.evidence.contains("fixture-private"));
        assert!(!issue.evidence.contains("session="));
        assert!(!issue.evidence.contains("prefs="));
    }
}

#[test]
fn malformed_and_protected_cookies_do_not_create_observations() {
    let project = Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://example.invalid/protected"},"response":{"status":200,"headers":[{"name":"Set-Cookie","value":"prefs=ok; sEcUrE=ignored; HTTPONLY; SameSite=Lax"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/folded"},"response":{"status":200,"headers":[{"name":"Set-Cookie","value":"first=value, second=value"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/continue"},"response":{"status":103,"headers":[{"name":"Set-Cookie","value":"cookie=value"}]}}
    ]}}"#).unwrap();
    let audit = audit_headers(&project.entries);
    assert_eq!(audit.checked_responses, 1);
    assert!(audit.findings.is_empty());
}
