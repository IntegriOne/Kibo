use kibo::{Project, audit::audit_headers};
use serde_json::json;

fn observations(cache_headers: &[&str], set_cookie: bool) -> Vec<String> {
    let mut headers = vec![json!({"name": "Content-Type", "value": "application/json"})];
    headers.extend(
        cache_headers
            .iter()
            .map(|value| json!({"name": "Cache-Control", "value": value})),
    );
    if set_cookie {
        headers.push(json!({"name": "Set-Cookie", "value": "prefs=nonpublic-cookie-fixture; Secure; HttpOnly; SameSite=Lax"}));
    }
    let capture = json!({"log": {"entries": [{
        "request": {"method": "GET", "url": "https://example.invalid/preferences"},
        "response": {"status": 200, "headers": headers}
    }]}});
    let project = Project::from_har(&serde_json::to_vec(&capture).unwrap()).unwrap();
    audit_headers(&project.entries)
        .findings
        .into_iter()
        .map(|issue| {
            assert_eq!(issue.severity, "Information");
            assert!(!issue.evidence.contains("nonpublic-cookie-fixture"));
            issue.title
        })
        .collect()
}

#[test]
fn flags_explicit_shared_cache_directives_on_responses_with_cookies() {
    for headers in [
        &["max-age=60, PUBLIC"][..],
        &["max-age=0", "s-maxage=60"],
        &[r#"custom="a,b", public"#],
        &[r#"custom="a\",b", public"#],
    ] {
        assert_eq!(
            observations(headers, true),
            ["Review Cache-Control for responses with cookies"],
            "{headers:?}"
        );
    }
}

#[test]
fn skips_restricted_or_ambiguous_cache_policies_and_responses_without_cookies() {
    for headers in [
        &["public", "no-store"][..],
        &[r#"public, private="Set-Cookie, X-Other""#],
        &[r#"custom="a, public, b""#],
        &[r#"public, custom="unterminated"#],
        &["s-maxage=0"],
        &["s-maxage=+60"],
        &["s-maxage=60", "s-maxage=0"],
        &["max-age=60"],
    ] {
        assert!(observations(headers, true).is_empty(), "{headers:?}");
    }
    assert!(observations(&["public"], false).is_empty());
}
