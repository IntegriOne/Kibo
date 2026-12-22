//! Source port of report.ReportXmlWellFormedTest.
use kibo::{
    core::{
        http_message::HttpMessage,
        issue::{Confidence, Issue, Severity},
    },
    report::{
        export,
        report::{self, Messages, Options},
    },
};
use quick_xml::{Reader, events::Event};

fn binary_issue() -> Issue {
    let mut d = Issue::builder("Information disclosure");
    d.severity = Severity::Medium;
    d.confidence = Confidence::Certain;
    d.service = Some("http://app.example/".parse().unwrap());
    d.path = "/img".into();
    d.evidence = "leak\0\x01here".into();
    d.request = Some(HttpMessage::new(
        b"GET /img HTTP/1.1\r\nHost: app.example\r\n\r\n".to_vec(),
    ));
    d.response = Some(HttpMessage::new(
        b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\nPNG\0\x01\x02\x1b data".to_vec(),
    ));
    d.build()
}
fn assert_xml(xml: &str) {
    // A streaming reader alone can accept literal forbidden XML 1.0 controls.
    assert!(xml.chars().all(|c|matches!(c,'\t'|'\n'|'\r'|'\u{20}'..='\u{d7ff}'|'\u{e000}'..='\u{fffd}'|'\u{10000}'..='\u{10ffff}')));
    let mut reader = Reader::from_str(xml);
    let (mut depth, mut roots) = (0usize, 0);
    loop {
        match reader.read_event().unwrap() {
            Event::Start(_) => {
                if depth == 0 {
                    roots += 1;
                }
                depth += 1;
            }
            Event::Empty(_) if depth == 0 => roots += 1,
            Event::End(_) => depth = depth.checked_sub(1).unwrap(),
            Event::Eof => break,
            _ => {}
        }
    }
    assert_eq!((roots, depth), (1, 0));
}
#[test]
fn plain_messages_and_evidence_keep_report_xml_well_formed() {
    let o = Options {
        html: false,
        base64: false,
        responses: Messages::Full,
        ..Default::default()
    };
    assert_xml(&report::xml(&[binary_issue()], &o));
}
#[test]
fn compact_xml_handles_binary_evidence() {
    assert_xml(&export::issues_xml(&[binary_issue()]));
}
