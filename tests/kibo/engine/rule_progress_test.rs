//! Source port of engine.RuleProgressTest.
use kibo::{
    core::{
        rule_progress::{self, Count, Rule, RuleProgress},
        scan_task::{ScanTask, Type},
    },
    engine::rule_feed::{RuleFeed, RuleSteps as FeedPage},
    gate::rule_steps::{self, RuleSteps},
};

const SITE: &str = "http://shop.test:8080";

fn rule_line(id: i32, kind: &str, state: char, skipped: bool, missed: bool, name: &str) -> String {
    format!(
        "{SITE}\t{id}\t{kind}\t{state}\t{}\t{}\t{name}",
        u8::from(skipped),
        u8::from(missed)
    )
}

fn answer(
    kept: &RuleSteps,
    rules: &str,
    after: usize,
    names: usize,
    addresses: usize,
    most: usize,
) -> FeedPage {
    let b = kept.after(after as i32, names as i32, addresses as i32, most as i32);
    FeedPage {
        names: (!b.names.is_empty()).then_some(b.names),
        addresses: (!b.addresses.is_empty()).then_some(b.addresses),
        steps: (!b.steps.is_empty()).then_some(b.steps),
        rules: (!rules.is_empty()).then(|| rules.to_owned()),
        next: b.next,
        more: b.more,
    }
}

#[test]
fn progress_line_is_read_as_a_rule_and_an_address() {
    let got = rule_steps::parse("Path Traversal: http://shop.test:8080/basket?id=7#top").unwrap();
    assert_eq!(got.0, "Path Traversal");
    assert_eq!(got.1, "http://shop.test:8080/basket");
    assert_eq!(
        rule_steps::parse("SQL Injection - MySQL: https://shop.test/a")
            .unwrap()
            .0,
        "SQL Injection - MySQL"
    );
    assert!(rule_steps::parse("host process finished").is_none());
}

#[test]
fn address_has_rules_started_on_it_out_of_those_that_apply() {
    let kept = RuleSteps::default();
    kept.started("Path Traversal", &format!("{SITE}/"));
    kept.started("Path Traversal", &format!("{SITE}/basket"));
    kept.started("SQL Injection", &format!("{SITE}/"));

    let rules = [
        rule_line(6, "A", 'C', false, false, "Path Traversal"),
        rule_line(40018, "A", 'R', false, false, "SQL Injection"),
        rule_line(
            40012,
            "A",
            'P',
            false,
            false,
            "Cross Site Scripting (Reflected)",
        ),
        rule_line(
            20015,
            "H",
            'P',
            false,
            false,
            "Heartbleed OpenSSL Vulnerability",
        ),
        rule_line(90019, "A", 'C', true, false, "Server Side Code Injection"),
    ]
    .join("\n");

    let mut progress = RuleProgress::default();
    let mut feed = RuleFeed::default();
    feed.take(&answer(&kept, &rules, 0, 0, 0, 1000), &mut progress);

    let root = format!("{SITE}/");
    let basket_q = format!("{SITE}/basket?id=7");
    let basket = format!("{SITE}/basket");
    assert_eq!(progress.count(&root).unwrap().percent(), 66);
    assert_eq!(Count { run: 0, total: 0 }.percent(), 0);
    assert_eq!(Count { run: 5, total: 3 }.percent(), 100);
    assert_eq!(progress.count(&root).unwrap().to_string(), "2 of 3");
    assert_eq!(progress.count(&basket_q).unwrap().to_string(), "1 of 3");
    assert_eq!(
        progress.waiting(&basket),
        ["SQL Injection", "Cross Site Scripting (Reflected)"]
    );
    assert!(progress.count("http://other.test/").is_none());
    assert_eq!(progress.skipped(&root), ["Server Side Code Injection"]);
    assert_eq!(progress.addresses(0), [root.clone(), basket]);
    assert!(!progress.count(&root).unwrap().done());
}

#[test]
fn steps_are_taken_in_batches_from_where_the_last_stopped() {
    let kept = RuleSteps::default();
    for r in 0..3 {
        for a in 0..5 {
            kept.started(&format!("Rule {r}"), &format!("{SITE}/page{a}"));
        }
    }
    let rules = [
        rule_line(1, "A", 'C', false, false, "Rule 0"),
        rule_line(2, "A", 'C', false, false, "Rule 1"),
        rule_line(3, "A", 'R', false, false, "Rule 2"),
    ]
    .join("\n");

    let mut progress = RuleProgress::default();
    let mut feed = RuleFeed::default();
    let mut rounds = 0usize;
    loop {
        let (cursor, names, addresses) = feed.cursor();
        let got = answer(&kept, &rules, cursor, names, addresses, 4);
        feed.take(&got, &mut progress);
        rounds += 1;
        if !got.more {
            break;
        }
    }
    assert_eq!(rounds, 4);
    assert_eq!(feed.cursor().0, 15);
    for a in 0..5 {
        assert_eq!(
            progress
                .count(&format!("{SITE}/page{a}"))
                .unwrap()
                .to_string(),
            "3 of 3"
        );
    }
    assert_eq!(progress.totals(), [5, 5]);
    assert_eq!(progress.site_totals(SITE), [5, 5]);
    let before = progress.version();
    let (cursor, names, addresses) = feed.cursor();
    feed.take(
        &answer(&kept, &rules, cursor, names, addresses, 4),
        &mut progress,
    );
    assert_eq!(progress.version(), before);
}

#[test]
fn missed_rule_counts_only_once_engine_reports_complete() {
    let mut p = RuleProgress::default();
    p.started("Rule B", &format!("{SITE}/a"));
    p.rules([
        Rule {
            site: SITE.into(),
            id: 1,
            name: "Rule A".into(),
            per_site: false,
            state: 'R',
            skipped: false,
            missed: true,
        },
        Rule {
            site: SITE.into(),
            id: 2,
            name: "Rule B".into(),
            per_site: false,
            state: 'R',
            skipped: false,
            missed: false,
        },
    ]);
    assert_eq!(p.count(&format!("{SITE}/a")).unwrap().to_string(), "1 of 2");
    p.rules([
        Rule {
            site: SITE.into(),
            id: 1,
            name: "Rule A".into(),
            per_site: false,
            state: 'C',
            skipped: false,
            missed: true,
        },
        Rule {
            site: SITE.into(),
            id: 2,
            name: "Rule B".into(),
            per_site: false,
            state: 'C',
            skipped: false,
            missed: false,
        },
    ]);
    assert_eq!(p.count(&format!("{SITE}/a")).unwrap().to_string(), "2 of 2");
}

#[test]
fn addresses_sites_and_full_record_cap_match_expectations() {
    assert_eq!(
        rule_progress::key("HTTP://Shop.Test:80/Basket?x=1"),
        "http://shop.test/Basket"
    );
    assert_eq!(
        rule_progress::key("https://shop.test:443"),
        "https://shop.test/"
    );
    assert_eq!(
        rule_progress::key("https://shop.test:8443/a#b"),
        "https://shop.test:8443/a"
    );
    assert_eq!(
        rule_progress::site("https://shop.test/a"),
        "https://shop.test:443"
    );
    assert_eq!(
        rule_progress::site("http://shop.test:8080"),
        "http://shop.test:8080"
    );

    let kept = RuleSteps::default();
    for i in 0..1024 {
        kept.started(&format!("Rule {i}"), &format!("{SITE}/"));
    }
    assert!(!kept.full());
    kept.started("One more", &format!("{SITE}/"));
    assert!(kept.full());
    assert_eq!(kept.count(), 1024);
}

#[test]
fn task_keeps_its_rule_figures_in_a_project_snapshot() {
    let mut task = ScanTask::new(Type::Audit, "t", "c");
    task.rules.started("Rule A", &format!("{SITE}/a"));
    task.rules.started("Rule B", &format!("{SITE}/a"));
    task.rules.started("Rule A", &format!("{SITE}/b"));
    task.rules.rules([
        Rule {
            site: SITE.into(),
            id: 1,
            name: "Rule A".into(),
            per_site: false,
            state: 'C',
            skipped: false,
            missed: false,
        },
        Rule {
            site: SITE.into(),
            id: 2,
            name: "Rule B".into(),
            per_site: false,
            state: 'R',
            skipped: false,
            missed: false,
        },
        Rule {
            site: SITE.into(),
            id: 3,
            name: "Site rule".into(),
            per_site: true,
            state: 'P',
            skipped: false,
            missed: false,
        },
    ]);

    let back = ScanTask::from_snapshot(task.snapshot());
    assert_eq!(
        back.rules.count(&format!("{SITE}/a")).unwrap().to_string(),
        "2 of 2"
    );
    assert_eq!(
        back.rules.count(&format!("{SITE}/b")).unwrap().to_string(),
        "1 of 2"
    );
    assert_eq!(back.rules.waiting(&format!("{SITE}/b")), ["Rule B"]);
    assert!(!ScanTask::new(Type::Audit, "u", "c").rules.known());
    assert!(
        !ScanTask::from_snapshot(ScanTask::new(Type::Audit, "v", "c").snapshot())
            .rules
            .known()
    );
}
