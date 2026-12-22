use kibo::{
    Project,
    engine::{HeaderReview, review_html_response},
};

#[path = "kibo/core/classifications_test.rs"]
mod classifications_test;
#[path = "kibo/engine/crawl_watch_test.rs"]
mod crawl_watch_test;
#[path = "kibo/dashboard/live_view_test.rs"]
mod live_view_test;
#[path = "kibo/engine/login_store_test.rs"]
mod login_store_test;
#[path = "../src/ui/number_sorter.rs"]
pub mod number_sorter;
#[path = "kibo/engine/rule_progress_test.rs"]
mod rule_progress_test;
#[path = "kibo/engine/scan_auth_test.rs"]
mod scan_auth_test;
#[path = "kibo/engine/scan_config_store_test.rs"]
mod scan_config_store_test;
#[path = "kibo/core/scan_task_events_test.rs"]
mod scan_task_events_test;
#[path = "kibo/dashboard/scan_wizard_test.rs"]
mod scan_wizard_test;
#[path = "kibo/core/site_progress_test.rs"]
mod site_progress_test;
#[path = "kibo/core/task_schedule_test.rs"]
mod task_schedule_test;

#[test]
fn review_uses_enforced_framing_policy_and_never_includes_cookie_values() {
    let missing = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy-Report-Only: frame-ancestors 'none'\r\nSet-Cookie: synthetic=not-in-evidence; SameSite=None\r\n\r\n";
    let findings = review_html_response(true, missing).unwrap();
    assert!(findings.contains(&HeaderReview::FramingPolicy));
    assert!(findings.contains(&HeaderReview::CookieSameSite));
    assert!(
        findings
            .iter()
            .all(|item| !item.evidence().contains("not-in-evidence"))
    );
    let configured = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-Frame-Options: SAMEORIGIN\r\nSet-Cookie: synthetic=value; Secure; SameSite=None\r\n\r\n";
    let findings = review_html_response(true, configured).unwrap();
    assert!(!findings.contains(&HeaderReview::FramingPolicy));
    assert!(!findings.contains(&HeaderReview::CookieSameSite));
    let effective_policy = configured.replace(
        "X-Frame-Options: SAMEORIGIN",
        "X-Frame-Options: SAMEORIGIN\r\nContent-Security-Policy: frame-ancestors *",
    );
    assert!(
        review_html_response(true, &effective_policy)
            .unwrap()
            .contains(&HeaderReview::FramingPolicy)
    );
}

#[test]
fn stores_and_filters_local_collaborator_archives_without_replacing_the_workspace() {
    let mut p = Project::from_har(br#"{"log":{"entries":[{"request":{"method":"GET","url":"https://example.invalid/"},"response":{"status":200}}]}}"#).unwrap();
    assert_eq!(p.dashboard_summary().origins, 1);
    assert_eq!(p.import_interactions(br#"{"interactions":[{"protocol":"DNS","fullId":"example.invalid","queryType":"AAAA","timestamp":"2000-01-01T00:00:00Z"}]}"#).unwrap(), 1);
    assert!(p.interactions[0].matches("aaaa"));
    assert!(!p.interactions[0].matches("smtp"));
    assert!(
        p.import_interactions(br#"{"interactions":[{"protocol":"DNS"},{"protocol":" "}]}"#)
            .is_err()
    );
    assert_eq!(p.interactions.len(), 1);
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("local.osrust");
    p.save(&path).unwrap();
    let p = Project::load(&path).unwrap();
    assert_eq!(p.dashboard_summary().exchanges, 1);
    assert_eq!(p.interactions[0].full_id, "example.invalid");
}
