use kibo::{Annotation, Project, Review};

#[test]
fn keeps_latest_per_endpoint_and_saves_organizer() {
    let mut p = Project::from_har(
        br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://example.invalid/"},"response":{"status":404}},
        {"request":{"method":"GET","url":"https://example.invalid/"},"response":{"status":200}},
        {"request":{"method":"POST","url":"https://example.invalid/"},"response":{"status":201}}
    ]}}"#,
    )
    .unwrap();
    assert_eq!(p.site_map()["https://example.invalid"].len(), 2);
    assert_eq!(p.site_map()["https://example.invalid"]["GET /"], 1);
    p.entries[1].annotation = Some(Annotation {
        notes: "needs review".into(),
        status: Review::Postponed,
        ..Default::default()
    });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("saved.osrust");
    p.save(&path).unwrap();
    let restored = Project::load(&path).unwrap();
    let note = restored.entries[1].annotation.as_ref().unwrap();
    assert_eq!(note.notes, "needs review");
    assert_eq!(note.status, Review::Postponed);
    assert_eq!(note.collection, "Inbox");
    assert_eq!(restored.filter("review", true), vec![1]);
    assert_eq!(restored.filter("example", false), vec![2, 1, 0]);
    assert_eq!(restored.filter("404", false), vec![0]);
    assert!(restored.filter("404", true).is_empty());
    std::fs::write(&path, r#"{"version":2,"project":{"entries":[]}}"#).unwrap();
    assert!(Project::load(&path).is_err());
}

#[test]
fn applies_saved_scope_to_history_and_site_map_without_deleting_traffic() {
    let mut project = Project::from_har(br#"{"log":{"entries":[
        {"request":{"method":"GET","url":"https://example.invalid/app?a=1"},"response":{"status":200}},
        {"request":{"method":"GET","url":"https://sub.example.invalid/app"},"response":{"status":200}},
        {"request":{"method":"GET","url":"https://example.invalid/app/private/page"},"response":{"status":200}},
        {"request":{"method":"GET","url":"https://example.invalid:8443/app"},"response":{"status":200}},
        {"request":{"method":"GET","url":"https://otherexample.invalid/app"},"response":{"status":200}},
        {"request":{"method":"GET","url":"http://example.invalid/app"},"response":{"status":200}},
        {"request":{"method":"GET","url":"https://example.invalid/application"},"response":{"status":200}}
    ]}}"#).unwrap();
    assert!(project.filter_scoped("", false, true).is_empty());
    project
        .scope
        .add("https://example.invalid/app", false, true)
        .unwrap();
    project
        .scope
        .add("https://example.invalid/app/private", true, false)
        .unwrap();
    for invalid in [
        "file:///app",
        "https://user@example.invalid/app",
        "https://example.invalid/app?q=1",
        "https://example.invalid/app#frag",
    ] {
        assert!(project.scope.add(invalid, false, false).is_err());
    }
    project.entries[1].annotation = Some(Annotation::default());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scoped.osrust");
    project.save(&path).unwrap();
    let restored = Project::load(&path).unwrap();
    assert_eq!(restored.filter_scoped("", false, true), vec![6, 1, 0]);
    assert_eq!(restored.filter_scoped("", true, true), vec![1]);
    let sites = restored.site_map_scoped(true);
    assert_eq!(sites.len(), 2);
    assert_eq!(sites["https://example.invalid"].len(), 2);
    assert_eq!(restored.filter("", false).len(), 7);
}

#[test]
fn organizer_items_bridge_serves_project_items_to_suite_context_and_mcp_server() {
    use kibo::core::{
        settings::{Preferences, Settings},
        suite_context::SuiteContext,
    };
    use kibo::mcp::mcp_server::{McpBridge, McpServer};
    use kibo::organizer::organizer_item::OrganizerItem;
    use serde_json::{Value, json};
    use std::collections::HashMap;
    use std::sync::{Arc, RwLock};

    let mut project = Project::from_har(
        br#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://app.example/public"},"response":{"status":200}},
            {"request":{"method":"POST","url":"https://app.example/transfer"},"response":{"status":200,"content":{"text":"secret-token"}}}
        ]}}"#,
    )
    .unwrap();
    project.entries[1].transaction_id = Some("tx-k".into());
    project.entries[1].tool = Some("Proxy".into());
    project.entries[1].annotation = Some(Annotation {
        source_tool: "Proxy".into(),
        caption: "K".into(),
        collection: "ReviewB".into(),
        status: Review::InProgress,
        notes: "Check CSRF".into(),
        ..Default::default()
    });

    // 1) Sync into SuiteContext::organizer for headless/context-only consumers.
    let ctx = Arc::new(SuiteContext::new(Arc::new(Settings::new(Preferences::default()))).unwrap());
    ctx.sync_organizer_from_project(&project);

    struct LiveBridge(RwLock<Project>);
    impl McpBridge for LiveBridge {
        fn organizer_items(&self) -> Option<Vec<OrganizerItem>> {
            Some(self.0.read().unwrap().organizer_items())
        }
    }

    let bridge = Arc::new(LiveBridge(RwLock::new(project)));
    let server =
        McpServer::new_offline(Arc::clone(&ctx), Arc::clone(&bridge) as Arc<dyn McpBridge>);
    let headers = HashMap::new();

    let call = |name: &str, args: Value| -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": args}
        })
        .to_string();
        let reply = server.dispatch(&req, &headers);
        assert_eq!(reply.status, 200);
        let payload: Value = serde_json::from_str(reply.body.as_deref().unwrap()).unwrap();
        payload["result"]["structuredContent"].clone()
    };

    let listed = call("get_organizer_items", json!({"offset": 0, "limit": 10}));
    let items = listed["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["caption"], "K");
    assert_eq!(items[0]["collection"], "ReviewB");
    assert_eq!(items[0]["sourceTool"], "Proxy");
    assert_eq!(items[0]["status"], "In progress");
    assert_eq!(items[0]["transactionId"], "tx-k");

    // Live mutation on Project immediately flows to MCP without duplicating rows.
    bridge.0.write().unwrap().entries[1]
        .annotation
        .as_mut()
        .unwrap()
        .collection = "Final".into();
    let detail = call("get_organizer_item", json!({"index": 0}));
    assert_eq!(detail["item"]["collection"], "Final");
    assert_eq!(detail["notes"], "Check CSRF");

    let matched = call(
        "get_organizer_items_regex",
        json!({"count": 10, "offset": 0, "regex": "secret-token"}),
    );
    assert_eq!(matched["items"].as_array().unwrap().len(), 1);
}

#[test]
fn streaming_project_handles_over_64mib_traffic_with_bounded_memory() {
    use kibo::core::streaming_store::StreamingProjectStore;
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("large.kiboproj");
    let mut store = StreamingProjectStore::open(&db_path).expect("open store");
    let big_body = "A".repeat(200 * 1024); // 200 KiB per entry
    let template = kibo::Entry {
        transaction_id: None,
        tool: Some("Proxy".into()),
        http_encoding: Default::default(),
        original_http_encoding: None,
        response_bytes: Some(big_body.len()),
        server_ip: None,
        listener_port: Some(8080),
        edited: None,
        time: "2026-12-20T12:00:00Z".into(),
        duration_ms: Some(12.5),
        method: "GET".into(),
        url: url::Url::parse("https://example.invalid/large").unwrap(),
        status: 200,
        request: "GET /large HTTP/1.1\r\nHost: example.invalid\r\n\r\n".into(),
        response: big_body,
        original_request: None,
        original_response: None,
        annotation: None,
        highlight: None,
        frames: Vec::new(),
    };
    // 360 * 200 KiB = ~72 MiB (> legacy 64 MiB single-JSON cap).
    let batch: Vec<_> = (0..18).map(|_| template.clone()).collect();
    for _ in 0..20 {
        store.append_batch(&batch).expect("append batch");
    }
    drop(store);

    let reopened = StreamingProjectStore::open(&db_path).expect("reopen store");
    assert_eq!(reopened.count().expect("count"), 360);
    let page = reopened.page_entries(300, 10).expect("page");
    assert_eq!(page.len(), 10);
    assert_eq!(page[0].status, 200);
    assert_eq!(page[0].response.len(), 200 * 1024);
}

#[test]
fn encrypted_project_round_trip_and_wrong_passphrase_rejection() {
    use kibo::core::project_crypto::{open_with_passphrase, seal_with_passphrase_iterations};
    let dir = tempfile::tempdir().unwrap();
    let enc_path = dir.path().join("secret.kiboenc");
    let plaintext = br#"{"project":"authorized-assessment","scope":["https://example.invalid/"]}"#;
    let sealed = seal_with_passphrase_iterations("strong-passphrase-2026", plaintext, 2_000)
        .expect("seal");
    std::fs::write(&enc_path, &sealed).expect("write");

    let on_disk = std::fs::read(&enc_path).expect("read");
    assert!(!on_disk.windows(plaintext.len()).any(|w| w == plaintext));
    assert_eq!(
        open_with_passphrase("strong-passphrase-2026", &on_disk).expect("decrypt"),
        plaintext
    );
    assert!(open_with_passphrase("wrong-passphrase", &on_disk).is_err());
    // File remains untouched after failed decrypt attempt.
    assert_eq!(std::fs::read(&enc_path).expect("re-read"), on_disk);
}
