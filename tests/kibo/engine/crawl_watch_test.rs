//! Source port of engine.CrawlWatchTest (safe local model, no browser process or CDP attach).
use kibo::engine::crawl_watch::{
    CrawlWatch, DWELL_MS, Page, choose, pages_in, seed_script, site_of,
};
use std::collections::{BTreeMap, HashMap};

#[test]
fn only_application_pages_are_picked_out_of_browser_tabs() {
    let json = r#"[
        {"id":"A","title":"Mapper","type":"other","url":"about:blank","webSocketDebuggerUrl":"ws://127.0.0.1:1/devtools/page/A"},
        {"id":"B","title":"Orders","type":"page","url":"http://app.test/orders","webSocketDebuggerUrl":"ws://127.0.0.1:1/devtools/page/B"},
        {"id":"C","title":"Toolbar","type":"browser_ui","url":"chrome://toolbar/","webSocketDebuggerUrl":"ws://127.0.0.1:1/devtools/page/C"},
        {"id":"D","title":"","type":"page","url":"data:,","webSocketDebuggerUrl":"ws://127.0.0.1:1/devtools/page/D"}
    ]"#;
    let pages = pages_in(json);
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0].id, "B");
    assert_eq!(pages[0].url, "http://app.test/orders");
    assert_eq!(pages[0].title, "Orders");
}

#[test]
fn malformed_or_non_list_answers_return_no_pages() {
    assert!(pages_in("not json").is_empty());
    assert!(pages_in(r#"{"error":"x"}"#).is_empty());
}

#[test]
fn view_stays_with_one_page_long_enough_to_be_read() {
    let pages = vec![
        Page {
            id: "a".into(),
            url: "http://app.test/a".into(),
            title: "A".into(),
        },
        Page {
            id: "b".into(),
            url: "http://app.test/b".into(),
            title: "B".into(),
        },
    ];
    let mut moved = HashMap::from([("a".to_owned(), 1000), ("b".to_owned(), 3000)]);

    assert_eq!(choose(None, 0, 3000, &pages, &moved).unwrap().id, "b");
    assert_eq!(
        choose(Some("a"), 2000, 3000, &pages, &moved).unwrap().id,
        "a"
    );
    assert_eq!(
        choose(Some("a"), 2000, 2000 + DWELL_MS, &pages, &moved)
            .unwrap()
            .id,
        "b"
    );

    let remaining = vec![pages[1].clone()];
    moved.remove("a");
    assert_eq!(
        choose(Some("a"), 2000, 2100, &remaining, &moved)
            .unwrap()
            .id,
        "b"
    );
    assert!(choose(Some("a"), 2000, 2100, &[], &HashMap::new()).is_none());
}

#[test]
fn watch_respects_watched_cadence_seed_script_and_stop() {
    let mut watch = CrawlWatch::default();
    assert!(watch.due(true, true));
    assert!(!watch.due(true, false));
    assert!(!watch.due(true, false));
    assert!(!watch.due(true, false));
    assert!(!watch.due(true, false));
    assert!(watch.due(true, false));
    watch.stop();
    assert!(!watch.due(true, true));

    let items = BTreeMap::from([
        ("local:token".to_owned(), "abc".to_owned()),
        ("session:sid".to_owned(), "xyz".to_owned()),
    ]);
    let js = seed_script(&items);
    assert!(js.contains("localStorage") && js.contains("sessionStorage"));
    assert_eq!(
        site_of("https://shop.example/items").as_deref(),
        Some("https://shop.example")
    );
}
