use crate::number_sorter::{NumberSorter, natural};
use kibo::{
    core::{
        http_message::HttpMessage,
        http_service::HttpService,
        log_entry::LogEntry,
        scan_task::{ScanTask, Type},
        scope_rules::{Rule, site_prefixes},
    },
    dashboard::crawl_graph::LatestModel,
    engine::session_guard::logout_guess,
};
use serde_json::json;
use std::{collections::HashSet, sync::Arc};

#[test]
fn a_table_counts_sort_as_numbers() {
    let mut col = [json!(10), json!(2), json!(""), json!(1), json!(16)];
    col.sort_by(natural);
    assert_eq!(col, [json!(""), json!(1), json!(2), json!(10), json!(16)]);

    let mut text = [json!("200"), json!("abc"), json!("99"), json!("1000")];
    text.sort_by(natural);
    assert_eq!(
        text,
        [json!("99"), json!("200"), json!("1000"), json!("abc")]
    );

    let sorter = NumberSorter::default();
    let mut rows = [json!(10), json!(2), json!(1)];
    rows.sort_by(|a, b| sorter.compare(0, a, b, None));
    assert_eq!(rows[1], json!(2));
}

#[test]
fn a_scan_knows_the_addresses_it_refuses() {
    let mut task = ScanTask::new(Type::LiveActive, "Crawl of 127.0.0.1", "Crawl");
    assert!(!task.refuses("https://owasp.org/"));

    let service = HttpService::new("127.0.0.1", 3000, false);
    let include: Vec<String> = site_prefixes(&service)
        .into_iter()
        .filter_map(|p| Rule::prefix(&p, false).and_then(|r| r.url_regex()))
        .collect();
    assert!(task.set_reach(&include, &[logout_guess("http://127.0.0.1:3000")]));

    assert!(!task.refuses("http://127.0.0.1:3000/"));
    assert!(!task.refuses("http://127.0.0.1:3000/#/login"));
    assert!(!task.refuses("http://127.0.0.1:3000/rest/products/search?q=apple"));
    assert!(task.refuses("https://owasp.org/"));
    assert!(task.refuses("http://127.0.0.1:4200/"));
    assert!(task.refuses("http://127.0.0.1:3000/user/logout"));
    assert!(task.refuses("http://127.0.0.1:3000/user/logout?next=/"));
    assert!(!task.refuses("about:blank"));

    assert!(task.bar(r"http://127\.0\.0\.1:3000/shop/.*"));
    assert!(task.refuses("http://127.0.0.1:3000/shop/a/b/a/b"));
}

#[test]
fn the_latest_requests_are_a_numbered_history_newest_first() {
    let svc = HttpService::new("127.0.0.1", 3000, false);
    let mut newest = Vec::new();
    for i in 0..40 {
        let cookie = if i % 2 == 0 { "Cookie: sid=1\r\n" } else { "" };
        let raw = format!("GET /p{i} HTTP/1.1\r\nHost: 127.0.0.1:3000\r\n{cookie}\r\n");
        let entry = LogEntry::new(
            "audit",
            svc.clone(),
            Some(HttpMessage::new(raw.into_bytes())),
        );
        newest.insert(0, Arc::new(entry));
    }

    let mut model = LatestModel::default();
    let session = HashSet::from([String::from("cookie")]);
    assert!(model.set(newest.clone(), session.clone()));
    assert_eq!(model.len(), 40);
    assert_eq!(LatestModel::HEADERS[0], "#");

    let first_num: u64 = model.row(0).unwrap()[0].parse().unwrap();
    let second_num: u64 = model.row(1).unwrap()[0].parse().unwrap();
    assert!(first_num > second_num);
    assert_eq!(model.row(0).unwrap()[3], "http://127.0.0.1:3000/p39");
    assert_eq!(model.row(39).unwrap()[3], "http://127.0.0.1:3000/p0");
    assert_eq!(model.row(1).unwrap()[5], "Sent");
    assert_eq!(model.row(0).unwrap()[5], "Not sent");
    assert!(!model.set(newest, session));
    assert!(model.row(99).is_none());
}
