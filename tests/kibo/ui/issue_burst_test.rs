//! Source port of ui.IssueBurstTest.
use kibo::{
    coalescer::Coalescer,
    core::{
        http_service::HttpService,
        issue::{Confidence, Issue, Severity},
        settings::{Preferences, Settings},
        suite_context::{Event, SuiteContext},
    },
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

fn test_ctx() -> SuiteContext {
    SuiteContext::new(Arc::new(Settings::new(Preferences::default()))).unwrap()
}

fn finding(n: usize) -> Issue {
    let mut d = Issue::builder(format!("Finding {n}"));
    d.severity = Severity::Low;
    d.confidence = Confidence::Certain;
    d.service = Some(HttpService::new("example.com", 443, true));
    d.path = format!("/path/{n}");
    d.detail = "detail".into();
    d.background = "background".into();
    d.remediation = "remediation".into();
    d.build()
}

#[test]
fn burst_of_findings_collapses_into_few_rebuilds() {
    let ctx = test_ctx();
    let sub = ctx.subscribe();
    let mut coalescer = Coalescer::new(Arc::new(|_| {}), Duration::from_millis(250));
    let handle = coalescer.handle();

    let rebuilds = Arc::new(AtomicUsize::new(0));
    let t0 = Instant::now();
    for i in 0..500 {
        ctx.add_issue(finding(i));
    }
    sub.drain(
        |event| {
            if matches!(event, Event::IssueAdded(_) | Event::IssuesReloaded) {
                handle.request();
            }
        },
        || handle.request(),
    );
    coalescer.poll(t0, || {
        rebuilds.fetch_add(1, Ordering::Relaxed);
    });
    assert!(
        rebuilds.load(Ordering::Relaxed) <= 5,
        "a burst of 500 findings should coalesce into few rebuilds, got {}",
        rebuilds.load(Ordering::Relaxed)
    );
}

#[test]
fn lone_finding_is_shown_at_once() {
    let wakes = Arc::new(AtomicUsize::new(0));
    let wake_count = wakes.clone();
    let mut coalescer = Coalescer::new(
        Arc::new(move |_| {
            wake_count.fetch_add(1, Ordering::Relaxed);
        }),
        Duration::from_millis(250),
    );
    let ran = Arc::new(AtomicUsize::new(0));
    let t0 = Instant::now();
    coalescer.request();
    coalescer.poll(t0, || {
        ran.fetch_add(1, Ordering::Relaxed);
    });
    assert!(wakes.load(Ordering::Relaxed) >= 1);
    assert!(ran.load(Ordering::Relaxed) >= 1);
}

#[test]
fn thousand_findings_are_all_recorded() {
    let ctx = test_ctx();
    for i in 0..1000 {
        ctx.add_issue(finding(i));
    }
    assert_eq!(ctx.issues().len(), 1000);
}
