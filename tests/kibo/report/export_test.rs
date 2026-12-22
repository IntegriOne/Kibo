//! Source port of report.ExportTest.
use kibo::{
    core::{
        http_message::HttpMessage,
        http_service::HttpService,
        issue::{Confidence, Issue, Severity},
        log_entry::LogEntry,
    },
    report::export::{csv, issues_html, issues_xml, traffic_csv, traffic_har},
};

fn sample() -> Issue {
    let mut d = Issue::builder("Reflected <XSS>");
    d.severity = Severity::High;
    d.confidence = Confidence::Certain;
    d.service = Some(HttpService::new("app.example.com", 443, true));
    d.path = "/search".into();
    d.param = Some("q".into());
    d.detail = "User input reflected unencoded.".into();
    d.remediation = "Encode on output.".into();
    d.evidence = "<script>alert(1)</script>".into();
    d.cwe = 79;
    d.build()
}
fn entry() -> LogEntry {
    let mut e = LogEntry::new(
        "proxy",
        HttpService::new("app.example.com", 443, true),
        Some(HttpMessage::new(
            b"GET /x?a=1 HTTP/1.1\r\nHost: app.example.com\r\n\r\n".to_vec(),
        )),
    );
    e.set_response(Some(HttpMessage::new(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nhi".to_vec(),
    )));
    e.meta.duration_millis = 42;
    e
}
#[test]
fn sites_follow_first_appearance() {
    let findings = [
        ("First at A", "a.example.com", true, "/one"),
        ("Only at B", "b.example.com", false, "/two"),
        ("Second at A", "a.example.com", true, "/three"),
    ]
    .map(|(title, host, tls, path)| {
        let mut d = Issue::builder(title);
        d.severity = Severity::High;
        d.confidence = Confidence::Certain;
        d.service = Some(HttpService::new(host, if tls { 443 } else { 80 }, tls));
        d.path = path.into();
        d.build()
    });
    let html = issues_html(&findings);
    assert!(html.contains("<h2>Sites</h2>"));
    assert!(html.contains(">https://a.example.com</h1>"));
    assert!(html.contains(">http://b.example.com</h1>"));
    let [first, second, other] =
        ["First at A", "Second at A", "Only at B"].map(|s| html.find(s).unwrap());
    assert!(first < second && second < other);
}
#[test]
fn one_site_needs_no_heading() {
    assert!(!issues_html(&[sample()]).contains("<h2>Sites</h2>"));
}
#[test]
fn html_escapes_markup() {
    let html = issues_html(&[sample()]);
    for part in ["Reflected &lt;XSS&gt;", "CWE-79", "Encode on output."] {
        assert!(html.contains(part), "{part}");
    }
    assert!(!html.contains("<script>alert(1)</script>"));
}
#[test]
fn xml_escapes_entities() {
    let xml = issues_xml(&[sample()]);
    assert!(xml.starts_with("<?xml"));
    assert!(xml.contains("<title>Reflected &lt;XSS&gt;</title>"));
    assert!(xml.contains("<cwe>79</cwe>"));
}
#[test]
fn custom_check_credit_is_optional() {
    let mut d = sample().details().clone();
    d.check = Some("Leaked AWS key".into());
    let issues = [d.build()];
    assert!(issues_html(&issues).contains("Raised by: custom check Leaked AWS key"));
    assert!(issues_xml(&issues).contains("<raisedBy>custom check Leaked AWS key</raisedBy>"));
    assert!(!issues_html(&[sample()]).contains("Raised by"));
}
#[test]
fn csv_has_header_and_one_line_per_entry() {
    let data = traffic_csv(&[entry(), entry()]);
    assert!(data.starts_with("number,time,tool,method,url"));
    assert_eq!(data.lines().count(), 3);
}
#[test]
fn csv_neutralizes_formulas_before_quoting() {
    assert_eq!(csv(Option::<&str>::None.unwrap_or_default()), "");
    for (input, expected) in [
        ("", ""),
        ("a\nb", "\"a\nb\""),
        ("=CMD('calc')", "'=CMD('calc')"),
        ("+1+1", "'+1+1"),
        ("-1+1", "'-1+1"),
        ("@SUM(A1:A2)", "'@SUM(A1:A2)"),
        ("\t=1+1", "'\t=1+1"),
        ("\r=1+1", "\"'\r=1+1\""),
        ("  =1+1", "'  =1+1"),
        ("=1,2\"3", "\"'=1,2\"\"3\""),
        (
            "https://app.example.com/search?q=1",
            "https://app.example.com/search?q=1",
        ),
    ] {
        assert_eq!(csv(input), expected, "{input:?}");
    }
    let e = LogEntry::new(
        "=HYPERLINK(\"http://evil\",\"click\")",
        HttpService::new("app.example.com", 443, true),
        Some(HttpMessage::new(
            b"GET /=1+1 HTTP/1.1\r\nHost: app.example.com\r\n\r\n".to_vec(),
        )),
    );
    let data = traffic_csv(&[e]);
    assert!(
        data.lines()
            .nth(1)
            .unwrap()
            .contains("\"'=HYPERLINK(\"\"http://evil\"\",\"\"click\"\")\"")
    );
}
#[test]
fn har_parses_with_response_status() {
    let value: serde_json::Value = serde_json::from_str(&traffic_har(&[entry()]).unwrap()).unwrap();
    let entries = value["log"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["response"]["status"], 200);
}
