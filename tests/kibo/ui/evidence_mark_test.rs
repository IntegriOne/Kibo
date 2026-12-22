//! Source port of ui.EvidenceMarkTest.
use kibo::{
    core::{http_service::HttpService, issue::Issue},
    issue_menu::{loose_regex, mark_evidence, mark_spans},
};

#[test]
fn evidence_is_found_as_it_stands_and_when_pretty_printing_spreads_it_out() {
    let evidence = "</p><scrIpt>alert(1);</scRipt><p>";
    let re = loose_regex(evidence).expect("valid loose regex");
    assert!(
        re.is_match("<h1>x</h1><p></p><scrIpt>alert(1);</scRipt><p></p>"),
        "in the raw text"
    );
    assert!(
        re.is_match("<p>\n    </p>\n    <scrIpt>\n      alert(1);\n    </scRipt>\n    <p>"),
        "in the pretty text"
    );
    assert!(
        !re.is_match("<script>alert(2);</script>"),
        "and not where it is not"
    );

    let escaped = loose_regex("a.b(c)").expect("escaped literals");
    assert!(escaped.is_match("xa.b(c)x"));
    assert!(!loose_regex("a.b").expect("dot literal").is_match("axb"));
}

#[test]
fn mark_evidence_and_spans_switch_to_selected_finding_ranges() {
    let mut first_d = Issue::builder("XSS first");
    first_d.service = Some(HttpService::new("app.test", 443, true));
    first_d.path = "/one".into();
    first_d.evidence = "<scrIpt>alert(1)</scRipt>".into();
    let mut first = first_d.build();
    first.attack = "q=<scrIpt>alert(1)</scRipt>".into();

    let mut second_d = Issue::builder("SQLi second");
    second_d.service = Some(HttpService::new("app.test", 443, true));
    second_d.path = "/two".into();
    second_d.evidence = "SQL syntax near 'admin'".into();
    let second = second_d.build();

    let first_marks = mark_evidence(&first);
    assert_eq!(first_marks.request, "q=<scrIpt>alert(1)</scRipt>");
    assert_eq!(first_marks.response, "<scrIpt>alert(1)</scRipt>");

    let second_marks = mark_evidence(&second);
    assert_eq!(second_marks.request, "SQL syntax near 'admin'");
    assert_eq!(second_marks.response, "SQL syntax near 'admin'");

    let resp1 = "HTTP/1.1 200 OK\r\n\r\n<div><scrIpt>\n  alert(1)\n</scRipt></div>";
    let spans1 = mark_spans(resp1, &[first_marks.response]);
    assert_eq!(spans1.len(), 1);
    assert!(resp1[spans1[0].clone()].contains("alert(1)"));

    let resp2 =
        "HTTP/1.1 500 Internal Server Error\r\n\r\nError: SQL syntax near 'admin' at line 1";
    let spans2 = mark_spans(resp2, &[second_marks.response]);
    assert_eq!(spans2.len(), 1);
    assert_eq!(&resp2[spans2[0].clone()], "SQL syntax near 'admin'");
}
