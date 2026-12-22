//! Source port of report.ReportTest.
use kibo::{
    core::{
        http_message::HttpMessage,
        issue::{Confidence, Issue, Severity},
    },
    report::report::{Messages, Options, chosen, html, xml},
};

fn issue(title: &str, severity: Severity, path: &str, evidence: &str) -> Issue {
    let body = format!(
        "{} before {evidence} after {}",
        "x".repeat(2000),
        "y".repeat(2000)
    );
    let mut d = Issue::builder(title);
    d.severity = severity;
    d.confidence = Confidence::Certain;
    d.service = Some("http://app.example/".parse().unwrap());
    d.path = path.into();
    d.detail = format!("Detail of {title}");
    d.background = format!("Background of {title}");
    d.remediation = format!("Fix {title}");
    d.references = "https://example.org/ref".into();
    d.cwe = 79;
    d.tags = vec!["OWASP_2021_A03".into()];
    d.evidence = evidence.into();
    d.request = Some(HttpMessage::new(
        format!("GET {path} HTTP/1.1\r\nHost: app.example\r\n\r\n").into_bytes(),
    ));
    d.response = Some(HttpMessage::new(
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}").into_bytes(),
    ));
    d.build()
}
#[test]
fn summary_contents_details_and_relevant_extract() {
    let findings = [
        issue("SQL injection", Severity::High, "/a", "syntax error"),
        issue("SQL injection", Severity::High, "/b", "syntax error"),
        issue("Cookie without flag", Severity::Low, "/", "Set-Cookie"),
    ];
    let page = html(&findings, &Options::default());
    for part in [
        ">Summary<",
        ">Contents<",
        "1. SQL injection",
        "There are 2 instances of this issue",
        "Issue background",
        "Issue remediation",
        "References",
        "Vulnerability classifications",
        "CWE-79: Improper",
        "OWASP Top 10 A03:2021 Injection",
        ">Issue detail<",
        ">Request<",
        ">Response<",
        "<mark>syntax error</mark>",
        "...[SNIP]...",
    ] {
        assert!(page.contains(part), "missing {part}");
    }
    assert!(!page.contains(&"x".repeat(600)));
    assert!(!page.contains("src=\"http") && !page.contains("<script"));
}
#[test]
fn choices_filter_issues_and_content() {
    let mut findings = [
        issue("SQL injection", Severity::High, "/a", "syntax error"),
        issue("Cookie without flag", Severity::Low, "/", "Set-Cookie"),
    ];
    findings[1].false_positive = true;
    let mut o = Options::default();
    assert_eq!(chosen(&findings, &o).len(), 1);
    o.false_positives = true;
    assert_eq!(chosen(&findings, &o).len(), 2);
    o.types = Some(["Cookie without flag".to_string()].into());
    let selected = chosen(&findings, &o);
    assert_eq!(selected.len(), 1);
    assert!(selected[0].false_positive);
    let o = Options {
        background: false,
        classifications: false,
        requests: Messages::None,
        responses: Messages::Full,
        response_limit: 100,
        ..Default::default()
    };
    let page = html(&findings[..1], &o);
    for part in [
        "Issue background",
        "Vulnerability classifications",
        ">Request<",
    ] {
        assert!(!page.contains(part));
    }
    assert!(page.contains(">Response<") && !page.contains(&"x".repeat(200)));
}
#[test]
fn credit_only_for_custom_checks() {
    let mut d = Issue::builder("Leaked key");
    d.severity = Severity::High;
    d.confidence = Confidence::Certain;
    d.service = Some("http://app.example/".parse().unwrap());
    d.path = "/a".into();
    d.detail = "d".into();
    d.check = Some("Leaked AWS key".into());
    let findings = [d.build()];
    let o = Options::default();
    let page = html(&findings, &o);
    assert!(page.contains("Raised by") && page.contains("custom check Leaked AWS key"));
    assert!(xml(&findings, &o).contains("<raisedBy>custom check Leaked AWS key</raisedBy>"));
    assert!(!html(&[issue("SQL injection", Severity::High, "/a", "x")], &o).contains("Raised by"));
}
#[test]
fn base64_or_plain_xml() {
    let mut o = Options::default();
    let data = xml(
        &[issue("SQL injection", Severity::High, "/a", "syntax error")],
        &o,
    );
    assert!(data.contains("<name>SQL injection</name>"));
    assert!(data.contains("<request base64=\"true\">R0VUIC9h"));
    o.base64 = false;
    assert!(
        xml(&[issue("x", Severity::Low, "/a", "e")], &o)
            .contains("<request base64=\"false\">GET /a HTTP/1.1")
    );
}
