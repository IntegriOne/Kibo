//! Source port of core.SiteProgressTest.
use kibo::core::{
    scan_task::{ScanTask, Type},
    site_progress::{SiteProgress, Status, without_repeats},
};

#[test]
fn an_address_given_twice_is_kept_once_in_the_order_given() {
    let out = without_repeats([
        "http://testphp.example/",
        "http://other.example/",
        "http://testphp.example/",
        " ",
        "http://third.example/",
    ]);
    assert_eq!(
        out,
        [
            "http://testphp.example/",
            "http://other.example/",
            "http://third.example/",
        ]
    );
}

#[test]
fn the_same_address_written_differently_is_still_the_same() {
    assert_eq!(
        without_repeats([
            "http://Site.Example",
            "HTTP://site.example/",
            "http://site.example:80/",
        ])
        .len(),
        1
    );
    assert_eq!(
        without_repeats(["https://site.example/", "https://site.example:443"]).len(),
        1
    );
}

#[test]
fn a_different_scheme_port_or_path_is_a_different_address() {
    assert_eq!(
        without_repeats([
            "http://site.example/",
            "https://site.example/",
            "http://site.example:8080/",
            "http://site.example/app",
        ])
        .len(),
        4
    );
}

#[test]
fn every_site_is_there_from_the_start_waiting() {
    let mut p = SiteProgress::default();
    p.add("http://a.example", Some("http://a.example/"));
    p.add("http://b.example", Some("http://b.example/"));
    p.add("http://a.example", Some("http://a.example/again"));
    assert_eq!(p.len(), 2);
    assert_eq!(p.get("http://b.example").unwrap().status, Status::Waiting);
    assert!(p.several());
}

#[test]
fn summary_lists_every_state_and_counts_add_up_to_the_sites() {
    let mut p = SiteProgress::default();
    for h in ["a", "b", "c", "d", "e"] {
        p.add(&format!("http://{h}.example"), None);
    }
    assert_eq!(p.summary(), "5 sites: 5 waiting");

    for h in ["a", "b", "c", "d", "e"] {
        p.set(&format!("http://{h}.example"), Status::Crawling, None);
    }
    assert_eq!(p.summary(), "5 sites: 5 crawling");

    p.set("http://a.example", Status::Auditing, None);
    p.set("http://b.example", Status::Failed, Some("refused"));
    p.set("http://c.example", Status::Failed, Some("refused"));
    p.set("http://e.example", Status::Queued, None);
    assert_eq!(
        p.summary(),
        "5 sites: 1 auditing, 1 crawling, 1 queued, 2 failed"
    );
    assert_eq!(p.summary_parts()[1], "2 failed");

    p.set("http://a.example", Status::Finished, None);
    p.set("http://d.example", Status::Finished, None);
    p.set("http://e.example", Status::Skipped, None);
    assert_eq!(p.summary(), "5 sites: 2 finished, 1 skipped, 2 failed");
}

#[test]
fn scan_where_every_site_failed_says_so() {
    let mut p = SiteProgress::default();
    p.add("http://a.example", None);
    p.add("http://b.example", None);
    p.set("http://a.example", Status::Failed, None);
    p.set("http://b.example", Status::Failed, None);
    assert_eq!(p.summary(), "2 sites: 2 failed");
}

#[test]
fn scan_of_one_site_has_no_summary_of_its_own() {
    let mut p = SiteProgress::default();
    p.add("http://a.example", None);
    p.set("http://a.example", Status::Crawling, None);
    assert_eq!(p.summary(), "");
}

#[test]
fn site_can_be_skipped_until_it_is_over() {
    let mut p = SiteProgress::default();
    p.add("http://a.example", None);
    p.add("http://b.example", None);
    p.set("http://a.example", Status::Finished, None);
    assert!(!p.skip("http://a.example"));
    assert!(p.skip("http://b.example"));
    let b = p.get("http://b.example").unwrap();
    assert!(b.skip_asked);
    assert_eq!(b.status, Status::Skipped);

    p.add("http://c.example", None);
    p.set("http://c.example", Status::Auditing, None);
    assert!(p.skip("http://c.example"));
    assert_eq!(p.get("http://c.example").unwrap().status, Status::Auditing);
}

#[test]
fn sites_are_kept_in_a_project_and_none_left_under_way() {
    let mut p = SiteProgress::default();
    p.add("http://a.example", Some("http://a.example/start"));
    p.add("http://b.example:8080", None);
    p.set(
        "http://a.example",
        Status::Failed,
        Some("connection\trefused"),
    );
    p.set_locations("http://b.example:8080", 42);
    p.set("http://b.example:8080", Status::Auditing, None);

    let mut q = SiteProgress::default();
    q.load(&p.save());
    assert_eq!(q.len(), 2);
    let a = q.get("http://a.example").unwrap();
    assert_eq!(a.status, Status::Failed);
    assert_eq!(a.note, "connection refused");
    assert_eq!(a.start, "http://a.example/start");
    let b = q.get("http://b.example:8080").unwrap();
    assert_eq!(b.status, Status::Stopped);
    assert_eq!(b.locations, 42);
    assert_eq!(b.host(), "b.example:8080");

    q.load("");
    assert_eq!(q.len(), 0);
}

#[test]
fn task_carries_its_sites_through_a_snapshot() {
    let mut task = ScanTask::new(Type::Audit, "t", "c");
    task.sites.add("http://a.example", None);
    task.sites.add("http://b.example", None);
    task.sites.set("http://a.example", Status::Finished, None);

    let back = ScanTask::from_snapshot(task.snapshot());
    assert_eq!(back.sites.len(), 2);
    assert_eq!(
        back.sites.get("http://a.example").unwrap().status,
        Status::Finished
    );
}
