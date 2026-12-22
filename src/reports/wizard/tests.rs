use super::*;
use crate::Project;
use tempfile::tempdir;

fn project() -> Project {
    let mut p = Project::default();
    p.import_issues(br#"<issues exportTime="2026-06-01">
    <issue><name>Example &amp; markup</name><host>https://docs.invalid</host><path>/a</path>
    <severity>High</severity><confidence>Firm</confidence><raisedBy>importer</raisedBy>
    <issueDetail>Some &lt;script&gt;text&lt;/script&gt;</issueDetail><issueBackground>Explanation</issueBackground>
    <remediationBackground>Advice</remediationBackground><remediationDetail>Specific advice</remediationDetail>
    <references>Local reference</references><vulnerabilityClassifications>CWE-1</vulnerabilityClassifications>
    <evidence>note</evidence><requestresponse>
    <request base64="true">AP8B</request><response base64="false">hello &amp; note</response>
    </requestresponse></issue>
    <issue><title>Observation</title><severity>Information</severity><confidence>Captured headers only</confidence></issue>
    <issue><title>Removed</title><severity>Low</severity><confidence>False Positive</confidence></issue>
    </issues>"#).unwrap();
    p
}

#[test]
fn rust_attachments_and_labels_survive_project_and_xml_round_trips() {
    let mut p = project();
    let i = &p.issues[0];
    assert_eq!(i.title, "Example & markup");
    assert_eq!(i.attachment(false), Some(&[0, 255, 1][..]));
    assert_eq!(i.attachment(true), Some(&b"hello & note"[..]));
    assert_eq!(i.remediation_detail, "Specific advice");
    let dir = tempdir().unwrap();
    let file = dir.path().join("workspace.osrust");
    p.save(&file).unwrap();
    p = Project::load(&file).unwrap();
    assert_eq!(p.issues[0].attachment(false), Some(&[0, 255, 1][..]));
    let output = dir.path().join("out.xml");
    let mut plan = Plan::default();
    plan.options.html = false;
    plan.options.request_limit = 2;
    plan.options.responses = Messages::None;
    plan.options.references = false;
    plan.options.background = false;
    plan.remediation_detail = false;
    let result = plan.generate(&output, &p.issues).unwrap();
    assert_eq!(result.issues, 2);
    assert_eq!(result.bytes, output.metadata().unwrap().len());
    let xml = std::fs::read(&output).unwrap();
    let mut copy = Project::default();
    copy.import_issues(&xml).unwrap();
    let first = &copy.issues[0];
    assert_eq!(first.attachment(false), Some(&[0, 255][..]));
    assert!(first.attachment(true).is_none());
    assert!(
        first.references.is_empty()
            && first.background.is_empty()
            && first.remediation_detail.is_empty()
    );
    assert_eq!(first.classifications, "CWE-1");
    assert_eq!(first.raised_by, "importer");
    assert_eq!(copy.issues[1].confidence, "Captured headers only");
    assert!(plan.generate(&output, &p.issues).is_err());
    assert_eq!(std::fs::read(&output).unwrap(), xml);
}

#[test]
fn report_html_escapes_imported_text_and_respects_structure_and_selections() {
    let p = project();
    let dir = tempdir().unwrap();
    let output = dir.path().join("out.html");
    let mut plan = Plan::default();
    plan.options.title = "<script>title</script>".into();
    plan.options.organise = Organise::BySite;
    plan.options.summary_chart = false;
    plan.options.contents_levels = 1;
    plan.options.types = Some(["Example & markup".to_string()].into());
    assert_eq!(plan.generate(&output, &p.issues).unwrap().issues, 1);
    let page = std::fs::read_to_string(output).unwrap();
    assert!(page.contains("default-src 'none'") && page.contains("&lt;script&gt;title"));
    assert!(page.contains("1. https://docs.invalid") && page.contains("<mark>note</mark>"));
    assert!(page.contains("hello &amp;") && page.contains("Specific advice"));
    for omit in [
        "<script>",
        "<table class=\"chart\"",
        "href=\"#g0i0\"",
        "Observation",
        "Removed",
    ] {
        assert!(!page.contains(omit), "{omit}");
    }
}

#[test]
fn extract_respects_byte_cap_including_long_headers() {
    let mut data = b"header\r\n\r\n".to_vec();
    data.extend([b'a'; 900]);
    data.extend(b"note");
    data.extend([b'b'; 900]);
    for limit in [4, 10, 12, 100, 700] {
        let (head, start, end) = html::extract(&data, b"note", limit);
        assert!(head + end - start <= limit);
        if limit > 20 {
            assert!(data[start..end].windows(4).any(|w| w == b"note"));
        }
    }
}

#[test]
fn plain_xml_preserves_http_line_endings_and_escaped_text() {
    let mut p = project();
    let raw = &b"HTTP/1.1 200 OK\r\n\r\n<&>\xff"[..];
    p.issues[0].messages.as_mut().unwrap().response = Some(Attachment(raw.into()));
    let mut plan = Plan::default();
    plan.options.html = false;
    plan.options.base64 = false;
    plan.options.requests = Messages::None;
    let dir = tempdir().unwrap();
    let path = dir.path().join("plain.xml");
    plan.generate(&path, &p.issues).unwrap();
    let mut imported = Project::default();
    imported
        .import_issues(&std::fs::read(path).unwrap())
        .unwrap();
    assert_eq!(imported.issues[0].attachment(true), Some(raw));
    assert_eq!(imported.issues[0].attachment(false), None);
}

#[test]
fn invalid_attachment_fails_without_importing_partial_records() {
    let mut p = project();
    assert!(p.import_issues(br#"<issues><issue><name>Test</name></issue><issue><requestresponse><response base64="true">%%%</response></requestresponse></issue></issues>"#).is_err());
    assert_eq!(p.issues.len(), 3);
    let mut plan = Plan::default();
    plan.options.types = Some(Default::default());
    let dir = tempdir().unwrap();
    let path = dir.path().join("empty.html");
    assert!(plan.generate(&path, &p.issues).is_err());
    assert!(!path.exists());
}
