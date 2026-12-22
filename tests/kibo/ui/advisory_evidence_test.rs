//! Source port of ui.AdvisoryEvidenceTest.
use crate::advisory::{Advisory, COLLAPSED, Evidence, Layout};
use kibo::core::{
    http_service::HttpService,
    issue::{Issue, Severity},
};

fn render(places: usize, grouped: bool, expanded: bool) -> String {
    let mut d = Issue::builder("Reflected input");
    d.severity = Severity::Medium;
    d.service = Some(HttpService::new("a.test", 443, true));
    d.path = "/p0".into();
    d.evidence = "<b>seen</b>".into();
    let mut issue = d.build();
    for i in 1..places {
        issue.add_location(&format!("/p{i}"), Some(""));
    }
    Advisory::new(&issue, Layout::Full, Evidence { grouped, expanded }).render([0; 3], [240; 3])
}
#[test]
fn collapsed_counts_unlisted_locations() {
    let html = render(8, true, false);
    assert!(html.contains("Affected locations (8)"));
    assert_eq!(html.matches("<li>").count(), COLLAPSED);
    assert!(html.contains("and 3 more"));
    assert_eq!(html.matches("<h3>Evidence</h3>").count(), 1);
}
#[test]
fn expanded_lists_every_location() {
    let html = render(8, true, true);
    assert_eq!(html.matches("<li>").count(), 8);
    assert!(!html.contains(" more."));
}
#[test]
fn separate_locations_share_one_captured_sample() {
    let html = render(3, false, false);
    assert!(!html.contains("Affected locations"));
    for i in 1..=3 {
        assert!(html.contains(&format!("<h3>Evidence {i}</h3>")));
    }
    assert_eq!(html.matches("&lt;b&gt;seen&lt;/b&gt;").count(), 1);
}
#[test]
fn single_location_ignores_grouping() {
    assert_eq!(render(1, false, false), render(1, true, true));
}
