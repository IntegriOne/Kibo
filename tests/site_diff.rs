use kibo::core::scope::Scope;
use kibo::site_diff::{Options, State, compare, compare_scoped};
use kibo::{Entry, Project};
use serde_json::json;

fn exchange(method: &str, url: &str, status: u16, body: &str) -> Entry {
    let har = json!({"log":{"entries":[{
        "request": {"method": method, "url": url},
        "response": {"status": status, "content": {"text": body}}
    }]}});
    Project::from_har(&serde_json::to_vec(&har).unwrap())
        .unwrap()
        .entries
        .remove(0)
}

#[test]
fn snapshot_pairs_preserve_original_positions_on_both_sides() {
    let left = [
        exchange("GET", "https://demo.invalid/A", 201, "left only"),
        exchange("GET", "https://demo.invalid/B", 200, "before"),
    ];
    let right = [
        exchange("GET", "https://demo.invalid/B", 200, "after"),
        exchange("GET", "https://demo.invalid/C", 204, ""),
    ];
    let rows = compare(&left, &right, Options::default());
    assert_eq!(
        rows.iter()
            .map(|r| (r.state, r.indices))
            .collect::<Vec<_>>(),
        [
            (State::Removed, [Some(0), None]),
            (State::Changed, [Some(1), Some(0)]),
            (State::Added, [None, Some(1)]),
        ]
    );
    let same = compare(&left, &left, Options::default());
    assert_eq!(same.len(), 2);
    assert!(same.iter().all(|r| r.state == State::Unchanged));
}

#[test]
fn link_only_and_missing_requests_cannot_replace_a_snapshot_exchange() {
    let first = exchange("GET", "https://demo.invalid/B", 200, "saved");
    let mut link = exchange("GET", "https://demo.invalid/B", 0, "");
    link.tool = Some("link".into());
    let mut missing = exchange("GET", "https://demo.invalid/C", 200, "orphan");
    missing.request.clear();
    let before = [first.clone(), link, missing];
    let rows = compare(&before, &[first], Options::default());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].indices, [Some(0), Some(0)]);
    assert_eq!(rows[0].state, State::Unchanged);
}

#[test]
fn classifies_endpoints_using_latest_exchange_per_side() {
    let base = "https://example.invalid";
    let before = [
        exchange("GET", &format!("{base}/stable"), 503, "old"),
        exchange("GET", &format!("{base}/stable#fragment"), 200, "now"),
        exchange("GET", &format!("{base}/removed"), 200, ""),
        exchange("POST", &format!("{base}/changed?q=1"), 201, "created"),
    ];
    let after = [
        exchange("GET", &format!("{base}/stable"), 200, "now"),
        exchange("GET", &format!("{base}/added"), 200, ""),
        exchange("POST", &format!("{base}/changed?q=1"), 409, "conflict"),
    ];
    let rows = compare(&before, &after, Options::default());
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0].endpoint, "GET https://example.invalid/added");
    assert_eq!(
        (rows[0].state, rows[0].before_status, rows[0].after_status),
        (State::Added, None, Some(200))
    );
    assert_eq!(rows[1].state, State::Removed);
    assert_eq!(rows[2].state, State::Unchanged);
    assert_eq!(rows[3].endpoint, "POST https://example.invalid/changed?q=1");
    assert_eq!(
        (rows[3].state, rows[3].before_status, rows[3].after_status),
        (State::Changed, Some(201), Some(409))
    );
}

#[test]
fn can_pair_across_origins_and_ignore_query_and_whitespace() {
    let a = [exchange(
        "GET",
        "https://one.invalid/path?q=1",
        200,
        " a  b\n",
    )];
    let b = [exchange("GET", "https://two.invalid/path?q=2", 200, "a b")];
    let options = Options {
        match_origin: false,
        match_query: false,
        ..Options::default()
    };
    assert_eq!(compare(&a, &b, Options::default()).len(), 2);
    assert_eq!(compare(&a, &b, options)[0].state, State::Unchanged);
    assert_eq!(
        compare(
            &a,
            &b,
            Options {
                ignore_whitespace: false,
                ..options
            }
        )[0]
        .state,
        State::Changed
    );
}

#[test]
fn header_matching_is_opt_in_and_status_zero_is_not_a_response() {
    let url = "https://example.invalid/check";
    let a = [exchange("GET", url, 200, "ok")];
    let mut b = [exchange("GET", url, 200, "ok")];
    b[0].response = "HTTP/2 200 OK\r\nX-Review: checked\r\n\r\nok".into();
    assert_eq!(
        compare(&a, &b, Options::default())[0].state,
        State::Unchanged
    );
    assert_eq!(
        compare(
            &a,
            &b,
            Options {
                compare_headers: true,
                ..Options::default()
            }
        )[0]
        .state,
        State::Changed
    );
    b[0].status = 0;
    let row = &compare(
        &a,
        &b,
        Options {
            compare_status: false,
            compare_body: false,
            ..Options::default()
        },
    )[0];
    assert_eq!((row.state, row.after_status), (State::Changed, None));
}

#[test]
fn scope_filters_each_source_before_merging_matching_paths() {
    let entries = [
        exchange("GET", "https://one.invalid/path", 200, "first"),
        exchange("GET", "https://one.invalid/path", 201, "latest in scope"),
        exchange("GET", "https://two.invalid/path", 202, "outside"),
    ];
    let mut scope = Scope::default();
    scope.add("https://one.invalid/", false, false).unwrap();
    let options = Options {
        match_origin: false,
        ..Options::default()
    };
    for (scopes, indices) in [
        ([Some(&scope), None], [Some(1), Some(2)]),
        ([None, Some(&scope)], [Some(2), Some(1)]),
    ] {
        let rows = compare_scoped(&entries, &entries, options, scopes);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].indices, indices);
        assert_eq!(rows[0].state, State::Changed);
    }
}
