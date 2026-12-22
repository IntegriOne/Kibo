use kibo::{
    core::{http_message::HttpMessage, http_service::HttpService, log_entry::LogEntry},
    engine::{
        engine_login::{Observation, Outcome, judge},
        login_flow::{Template, asks_for_password, resolve},
        scan_auth::{
            Answer, Candidate, State, evaluate_simulated_check, is_auth_header, quoted,
            redact_secrets, shown,
        },
        session_guard::{SOURCE_POSITION, avoid_patterns, logout_guess},
    },
};
use regex::Regex;

fn entry(tool: &str, svc: &HttpService, raw: &str) -> LogEntry {
    LogEntry::new(
        tool,
        svc.clone(),
        Some(HttpMessage::new(raw.as_bytes().to_vec())),
    )
}

#[test]
fn session_headers_redaction_and_simulated_verdicts() {
    for name in [
        "Cookie",
        "Authorization",
        "X-Api-Key",
        "X-Auth-Token",
        "X-CSRF-Token",
        "X-XSRF-TOKEN",
        "apikey",
    ] {
        assert!(is_auth_header(name), "{name}");
    }
    for name in [
        "Accept",
        "User-Agent",
        "Proxy-Authorization",
        "Sec-Fetch-Site",
        "Content-Type",
        "Referer",
        "Host",
    ] {
        if name != "Proxy-Authorization" {
            assert!(!is_auth_header(name), "{name}");
        }
    }

    let resp = HttpMessage::new(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCookie: sid=topsecret\r\n\r\n{\"user\":\"alice\"}"
            .to_vec(),
    );
    let view = shown(&resp);
    assert!(!view.contains("topsecret"));
    assert!(view.contains("{\"user\":\"alice\"}"));
    assert_eq!(quoted("a\nb"), "\"a b\"");
    assert!(quoted(&"x".repeat(100)).len() < 70);

    let scrubbed = redact_secrets(
        "Authorization: Bearer tok-999\nCookie: sid=abc\nUser failed with pw-secret",
        &["pw-secret"],
    );
    assert!(!scrubbed.contains("tok-999"));
    assert!(!scrubbed.contains("sid=abc"));
    assert!(!scrubbed.contains("pw-secret"));

    // Empty, valid, expired, and server-error verdicts are distinguished cleanly.
    assert_eq!(
        evaluate_simulated_check("Alice", 0, "", "12:00", &[]).state,
        State::Unknown
    );
    assert_eq!(
        evaluate_simulated_check("Alice", 200, "Hello Alice", "12:01", &[]).state,
        State::In
    );
    let out = evaluate_simulated_check(
        "Alice",
        200,
        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=secret123\r\n\r\nPlease log in",
        "12:02",
        &["secret123"],
    );
    assert_eq!(out.state, State::Out);
    assert!(!out.explanation.contains("secret123"));
    assert_eq!(
        evaluate_simulated_check("Alice", 500, "oops", "12:03", &[]).state,
        State::Unknown
    );
}

#[test]
fn candidate_proof_and_login_flow_helpers_work_offline() {
    let app = HttpService::new("app.test", 443, true);
    let mut with = Vec::new();
    for i in 1..=3 {
        let mut e = entry(
            "audit",
            &app,
            &format!("GET /whoami HTTP/1.1\r\nHost: app.test\r\nCookie: sid=good{i}\r\n\r\n"),
        );
        e.meta.number = i;
        e.set_response(Some(HttpMessage::new(
            b"HTTP/1.1 200 OK\r\n\r\nSigned in: alice@app.test".to_vec(),
        )));
        with.push(e);
    }
    let mut without = entry(
        "audit",
        &app,
        "GET /whoami HTTP/1.1\r\nHost: app.test\r\n\r\n",
    );
    without.meta.number = 99;
    without.set_response(Some(HttpMessage::new(
        b"HTTP/1.1 200 OK\r\n\r\nGuest".to_vec(),
    )));

    let candidate = Candidate::from_entries(&with, &without).unwrap();
    assert!(candidate.review("alice@app.test").is_ok());
    assert!(candidate.review("Guest").is_err());

    assert!(asks_for_password(
        "<form><input name=u><INPUT TYPE='password' name=p></form>"
    ));
    assert!(!asks_for_password("<p>No password input here</p>"));
    assert_eq!(resolve(&app, "/a/b", "c?x=1").as_deref(), Some("/a/c?x=1"));
    assert!(resolve(&app, "/a/b", "https://other.test/z").is_none());

    let sites = vec!["https://app.test".to_owned()];
    let out_re = Regex::new(&format!("^(?:{})$", logout_guess("https://app.test"))).unwrap();
    assert!(out_re.is_match("https://app.test/user/Sign-Out?x=1"));
    assert!(!out_re.is_match("https://app.test/blog/about"));
    let avoid_re = Regex::new(&format!(
        "^(?:{})$",
        avoid_patterns("/account/delete", &sites)[0]
    ))
    .unwrap();
    assert!(avoid_re.is_match("https://app.test/account/delete?id=4"));
    assert!(!SOURCE_POSITION.is_empty());

    assert_eq!(judge(&[]), Outcome::NoRequests);
    let tpl = Template {
        service: app,
        page_path: Some("/login".into()),
        request_path: "/login".into(),
        json: false,
        from_history: false,
    };
    assert_eq!(tpl.page_url(), "https://app.test/login");
    assert_eq!(
        Answer::from_entry(&without).unwrap().judge("Guest").state,
        State::In
    );
    assert_eq!(
        Observation::from_saved_page("POST", 10, 200, "<form></form>", true).submitted,
        true
    );
}
