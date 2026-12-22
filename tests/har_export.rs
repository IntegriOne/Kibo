use kibo::Project;
use serde_json::Value;

#[test]
fn har_exports_only_selected_exchanges_in_capture_order() {
    let mut project = Project::from_har(br#"{"log":{"entries":[
        {"startedDateTime":"2026-01-01T00:00:00Z","time":14.25,"request":{"method":"POST","url":"https://example.invalid/send?q=x%2By&q=other","httpVersion":"HTTP/2","headers":[{"name":"Content-Type","value":"text/plain; charset=UTF-8"}],"postData":{"text":"caf\u00e9\nX: body"}},"response":{"status":201,"statusText":"Created","httpVersion":"HTTP/2","headers":[{"name":"Set-Cookie","value":"a=1"},{"name":"Set-Cookie","value":"b=2"}]}},
        {"request":{"method":"GET","url":"https://example.invalid/skip"},"response":{"status":404}},
        {"request":{"method":"GET","url":"wss://example.invalid/chat"},"response":{"status":101},"_webSocketMessages":[{"type":"receive","time":2.5,"opcode":1,"data":"saved frame"}]}
    ]}}"#).unwrap();
    project.entries[0].annotation = Some(kibo::Annotation {
        notes: "private organizer note".into(),
        ..Default::default()
    });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("capture.har");
    assert_eq!(project.export_har(&path, &[2, 0, 2]).unwrap(), 2);
    let exported = std::fs::read(&path).unwrap();
    let json: Value = serde_json::from_slice(&exported).unwrap();
    assert_eq!(json["log"]["version"], "1.2");
    let entries = json["log"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["startedDateTime"], "2026-01-01T00:00:00Z");
    assert_eq!(entries[0]["request"]["queryString"][0]["value"], "x+y");
    assert_eq!(entries[0]["request"]["queryString"][1]["value"], "other");
    assert_eq!(entries[0]["request"]["httpVersion"], "HTTP/2");
    assert_eq!(entries[0]["request"]["postData"]["text"], "café\nX: body");
    assert_eq!(entries[0]["response"]["headers"][1]["value"], "b=2");
    assert_eq!(entries[0]["timings"]["wait"], 14.25);
    assert_eq!(entries[1]["startedDateTime"], "1970-01-01T00:00:00Z");
    assert_eq!(entries[1]["_webSocketMessages"][0]["data"], "saved frame");
    assert!(
        !String::from_utf8(exported)
            .unwrap()
            .contains("private organizer note")
    );
    let restored = Project::load_capture(&path).unwrap();
    assert_eq!(restored.entries[0].request, project.entries[0].request);
    assert_eq!(restored.entries[0].response, project.entries[0].response);
    assert_eq!(restored.entries[1].time, "");
    assert_eq!(restored.entries[1].duration_ms, None);
    assert_eq!(restored.entries[1].frames[0].data, "saved frame");
    assert!(project.export_har(&path, &[0, 999]).is_err());
    assert_eq!(Project::load_capture(&path).unwrap().entries.len(), 2);
}

#[test]
fn har_normalizes_rust_xml_timestamps_without_guessing_wire_body_sizes() {
    let project = Project::from_items_xml(br#"<items><item><time>Thu Jan 01 02:03:04 UTC 2026</time><url>https://example.invalid/</url><method>GET</method><status>200</status><request/><response>HTTP/1.1 200 OK
Content-Type: text/plain

body</response></item></items>"#).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("converted.har");
    project.export_har(&path, &[0]).unwrap();
    let json: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let row = &json["log"]["entries"][0];
    assert_eq!(row["startedDateTime"], "2026-01-01T02:03:04Z");
    assert_eq!(row["response"]["bodySize"], -1);
    assert_eq!(row["response"]["content"]["size"], 4);
    assert_eq!(row["response"]["content"]["text"], "body");
}
#[test]
fn proxy_metadata_round_trips_without_inventing_missing_fields() {
    let p=Project::from_har(br#"{"log":{"entries":[
        {"serverIPAddress":"[2001:db8::7]","_openSuiteListenerPort":8080,"_openSuiteEdited":true,
         "request":{"method":"GET","url":"https://example.invalid/"},"response":{"status":200}},
        {"request":{"method":"GET","url":"https://example.invalid/missing"},"response":{"status":200}}
    ]}}"#).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("saved.har");
    p.export_har(&file, &[0, 1]).unwrap();
    let saved = Project::load_capture(&file).unwrap();
    assert_eq!(
        saved.entries[0].server_ip.unwrap().to_string(),
        "2001:db8::7"
    );
    assert_eq!(saved.entries[0].edited, Some(true));
    assert_eq!(saved.entries[0].listener_port, Some(8080));
    assert_eq!(saved.entries[1].server_ip, None);
    assert_eq!(saved.entries[1].edited, None);
    assert_eq!(saved.entries[1].listener_port, None);
    let xml = dir.path().join("saved.xml");
    p.export_items_xml(&xml, &[0, 1]).unwrap();
    let saved = Project::load_capture(&xml).unwrap();
    assert_eq!(saved.entries[0].server_ip, p.entries[0].server_ip);
    assert_eq!(saved.entries[1].server_ip, None);
}
