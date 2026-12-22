use base64::{Engine, prelude::BASE64_STANDARD};
use kibo::{
    Project,
    audit::audit_headers,
    site_diff::{Options, State, compare},
};

#[test]
fn opens_plain_and_base64_saved_items_for_passive_review() {
    let request = "GET /encoded HTTP/1.1\r\nHost: example.invalid\r\n\r\n";
    let response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nsecond";
    let xml = format!(
        r#"<?xml version="1.1"?>
<!DOCTYPE items [<!ELEMENT items (item*)>]>
<items exportTool="Open Suite">
  <item>
    <time>Sat Jan 01 00:00:00 UTC 2000</time><url><![CDATA[https://example.invalid/plain?a=1&b=2]]></url>
    <method><![CDATA[GET]]></method><status>200</status>
    <request base64="false"><![CDATA[GET /plain HTTP/1.1

]]></request>
    <response base64="false"><![CDATA[HTTP/1.1 200 OK
Content-Type: text/html

first ]]]]><![CDATA[> body]]></response>
    <comment><![CDATA[Review & retain]]></comment>
  </item>
  <item><url>https://example.invalid/encoded</url><status/>
    <request base64="true"><![CDATA[{}]]></request><response base64="true"><![CDATA[{}]]></response>
  </item>
</items>"#,
        BASE64_STANDARD.encode(request),
        BASE64_STANDARD.encode(response)
    );
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("items.XML");
    std::fs::write(&path, xml).unwrap();
    let project = Project::load_capture(&path).unwrap();
    assert_eq!(project.entries.len(), 2);
    assert_eq!(project.entries[0].url.query(), Some("a=1&b=2"));
    assert!(project.entries[0].response.ends_with("first ]]> body"));
    assert_eq!(
        project.entries[0].annotation.as_ref().unwrap().notes,
        "Review & retain"
    );
    assert_eq!(project.entries[1].request, request);
    assert_eq!(project.entries[1].response, response);
    assert_eq!(
        (
            project.entries[1].method.as_str(),
            project.entries[1].status
        ),
        ("GET", 200)
    );
    assert_eq!(audit_headers(&project.entries).checked_responses, 2);
    let mut changed = project.entries[0].clone();
    changed.response.push_str(" (changed)");
    assert_eq!(
        compare(&project.entries[..1], &[changed], Options::default())[0].state,
        State::Changed
    );
}

#[test]
fn rejects_findings_xml_and_reports_bad_saved_item_index() {
    assert!(Project::from_items_xml(b"<issues/>").is_err());
    let error = Project::from_items_xml(br#"<items><item><url>https://example.invalid/</url></item><item><url>https://example.invalid/second</url><response base64="true">???</response></item></items>"#).err().unwrap();
    assert_eq!(error.to_string(), "Saved item #2: invalid response base64");
}

#[test]
fn reimports_filtered_items_in_capture_order() {
    let mut project = Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://example.invalid/page.html?q=1&b=2"},"response":{"status":200,"headers":[{"name":"Content-Type","value":"text/html; charset=utf-8"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/skip"},"response":{"status":404}},
        {"request":{"method":"GET","url":"https://example.invalid/page.html?q=1&b=2"},"response":{"status":201}}
    ]}}"#).unwrap();
    project.entries[0].response.push_str("body \0néw");
    project.entries[0].annotation = Some(kibo::Annotation {
        notes: "Review <note> & text".into(),
        ..Default::default()
    });
    let rows = project.filter("page.html", false);
    assert_eq!(rows, [2, 0]);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("items.xml");
    assert_eq!(project.export_items_xml(&path, &rows).unwrap(), 2);
    let xml = std::fs::read_to_string(&path).unwrap();
    assert!(xml.contains("<request base64=\"true\">"));
    assert!(xml.contains("<extension>html</extension>"));
    assert!(xml.contains("<mimetype>text/html</mimetype>"));
    assert!(!xml.contains("<note>"));

    let saved = Project::load_capture(&path).unwrap();
    assert_eq!(saved.entries.len(), 2);
    assert_eq!(
        (saved.entries[0].status, saved.entries[1].status),
        (200, 201)
    );
    assert_eq!(saved.entries[0].request, project.entries[0].request);
    assert_eq!(saved.entries[0].response, project.entries[0].response);
    assert_eq!(
        saved.entries[0].annotation.as_ref().unwrap().notes,
        "Review <note> & text"
    );
    assert!(project.export_items_xml(&path, &[99]).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), xml);
}

#[test]
fn exports_sorted_subset_and_keeps_project_data_in_ram_without_sqlite() {
    let project = Project::from_har(
        br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://example.invalid/z-last"},"response":{"status":200,"content":{"text":"resp-a"}}},
            {"request":{"method":"POST","url":"https://example.invalid/a-first"},"response":{"status":201,"content":{"text":"resp-b"}}},
            {"request":{"method":"GET","url":"https://example.invalid/mid"},"response":{"status":404,"content":{"text":"not-found"}}}
        ]}}"#,
    )
    .unwrap();
    // Custom display order (sorted by URL ascending, filtered to 2 items) must be preserved in XML.
    let displayed_order = [1usize, 0usize];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sorted-items.xml");
    assert_eq!(
        project
            .export_history_xml(&path, &displayed_order, false)
            .unwrap(),
        2
    );

    let loaded = Project::load_capture(&path).unwrap();
    assert_eq!(loaded.entries.len(), 2);
    assert_eq!(loaded.entries[0].url.path(), "/a-first");
    assert_eq!(loaded.entries[1].url.path(), "/z-last");
    assert!(loaded.entries[0].response.contains("resp-b"));
    assert!(loaded.entries[1].response.contains("resp-a"));
    assert!(std::fs::read_dir(dir.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .path()
            .to_string_lossy()
            .ends_with(".sqlite3")
    }));
}
