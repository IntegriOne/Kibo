use super::*;
use Event::*;

fn sample() -> Archive {
    let rows=Results::parse(b"Request,Payload,Status code,Time of day,Response received,Response completed,Error,Timeout,Length,Cookies,Comment\n\
        7,skipped,204,,12,30,false,false,10,secret,unused\n\
        7,,404,,2,8,false,false,5,,\n\
        3,,,,,,true,true,,,\n\
        1,,502,,3,45,true,false,21,,\n").unwrap();
    let mut a = Archive::default();
    a.load(rows);
    a
}

fn run(a: &mut Archive, events: impl IntoIterator<Item = Event>) -> Option<Popup> {
    let mut popup = None;
    for event in events {
        let _ = a.update(event, &mut popup, keyboard::Modifiers::empty());
    }
    popup
}

#[test]
fn stable_selection_sorting_and_annotations_use_csv_row_indices() {
    let mut a = sample();
    run(
        &mut a,
        [
            Select(1),
            Open(Dialog::Note),
            Comment("  Review Café  ".into()),
            Apply,
            Mark(Some(Highlight::Blue)),
            Sort(3),
        ],
    );
    assert_eq!(a.order, [2, 1, 3, 0]);
    assert_eq!(a.selected, Some(1));
    assert_eq!(comment(&a.annotations, 0), "");
    assert_eq!(a.copied(1), "7\t404\t2\tfalse\tfalse\t5\tReview Café");
    assert!(!a.copied(0).contains("secret"));
    run(
        &mut a,
        [
            Sort(3),
            Open(Dialog::Filter),
            Notes(true),
            Marked(true),
            Search("café$".into()),
            Regex(true),
            Apply,
        ],
    );
    assert_eq!(a.order, [1]);
    run(&mut a, [Mark(None)]);
    assert!(a.order.is_empty());
    assert_eq!(a.selected, None);
    run(&mut a, [Reset]);
    assert_eq!(a.order, [0, 3, 1, 2]);
    assert_eq!(comment(&a.annotations, 1), "Review Café");
    run(&mut a, [Open(Dialog::Clear)]);
    assert_eq!(a.len(), 4);
    run(&mut a, [Open(Dialog::Clear), Apply]);
    assert_eq!(a.len(), 0);
    assert!(a.annotations.is_empty());
}

#[test]
fn invalid_or_cancelled_filters_preserve_results_and_revert_reloads_applied_choices() {
    let mut a = sample();
    run(
        &mut a,
        [Open(Dialog::Filter), HideAll, Class(2, true), Apply],
    );
    assert_eq!(a.order, [1]);
    let dialog = run(
        &mut a,
        [
            Open(Dialog::Filter),
            ShowAll,
            Search("(".into()),
            Regex(true),
            Apply,
        ],
    );
    assert_eq!(dialog, Some(Popup::Archive(Dialog::Filter)));
    assert_eq!(a.order, [1]);
    run(&mut a, [Open(Dialog::Filter), HideAll, Revert, Apply]);
    assert_eq!(a.order, [1]);
    run(&mut a, [Open(Dialog::Filter), ShowAll, Apply, Failed(true)]);
    assert_eq!(a.order, [2, 3]);
    run(&mut a, [Status("502".into())]);
    assert_eq!(a.order, [3]);
    run(&mut a, [Status("bad".into())]);
    assert!(a.order.is_empty());
    run(&mut a, [Reset, Open(Dialog::Filter), HideAll, Apply]);
    assert!(a.order.is_empty());
    run(
        &mut a,
        [
            Reset,
            Open(Dialog::Filter),
            Search("404".into()),
            Negative(true),
            Apply,
        ],
    );
    assert_eq!(a.order, [0, 2, 3]);
}

#[test]
fn status_presence_filter_hides_rows_without_removing_them_from_export() {
    let mut a = sample();
    run(&mut a, [Select(2), Open(Dialog::Filter), WithStatus(true)]);
    assert_eq!(a.order, [0, 1, 2, 3]);

    run(&mut a, [Open(Dialog::Filter), WithStatus(true), Apply]);
    assert_eq!(a.order, [0, 1, 3]);
    assert!(!a.selection.contains(&2));
    assert_eq!(a.len(), 4);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("results.csv");
    a.export_csv(&path).unwrap();
    let (exported, _) = Results::load_review(&path).unwrap();
    assert_eq!(exported.rows.len(), 4);
    assert_eq!(exported.rows[2].status, None);

    run(&mut a, [Open(Dialog::Filter), ShowAll, Apply]);
    assert_eq!(a.order, [0, 1, 2, 3]);
}

#[test]
fn rows_past_the_old_limit_can_be_reached_sorted_and_filtered() {
    let mut a = Archive::default();
    a.load(Results {
        rows: (0..100_000)
            .map(|number| Metric {
                number,
                status: Some(if number == 99_999 { 204 } else { 200 }),
                first_byte_ms: None,
                completed_ms: None,
                length: None,
                error: false,
                timed_out: false,
            })
            .collect(),
    });
    run(&mut a, [Page(999)]);
    assert_eq!(a.displayed().last(), Some(&99_999));
    run(&mut a, [Select(99_999), Sort(0), Sort(0)]);
    assert_eq!(a.page, 0);
    assert_eq!(a.selected, Some(99_999));
    run(&mut a, [Select(99_900), Move(true)]);
    assert_eq!(a.page, 1);
    assert_eq!(a.selected, Some(99_899));
    run(&mut a, [Status("204".into())]);
    assert_eq!(a.displayed(), [99_999]);
    assert_eq!(a.selected, None);
}

#[test]
fn column_menu_keeps_one_column_and_removes_hidden_sorts() {
    let mut a = sample();
    run(&mut a, [Sort(3)]);
    for col in 0..HEADERS.len() {
        run(&mut a, [Column(col, false)]);
    }
    assert_eq!(a.sort, None);
    assert_eq!(a.columns.iter().filter(|&&v| v).count(), 1);
    run(&mut a, [Column(4, true), Defaults]);
    assert_eq!(a.columns, DEFAULT_COLUMNS);
}
#[test]
fn sorted_range_and_ctrl_toggle_use_the_visible_order_even_with_duplicate_numbers() {
    use keyboard::Modifiers as Mods;
    let mut a = sample();
    run(&mut a, [Sort(3), Select(2)]);
    let _ = a.update(Select(3), &mut None, Mods::SHIFT);
    assert_eq!(a.selection, BTreeSet::from([1, 2, 3]));
    let _ = a.update(Select(2), &mut None, Mods::COMMAND);
    assert_eq!(
        a.selected_text().unwrap(),
        format!("{}\n{}", a.copied(1), a.copied(3))
    );
    assert_eq!(
        run(&mut a, [RowMenu(3)]),
        Some(Popup::Archive(Dialog::RowMenu))
    );
    assert_eq!(a.selection, BTreeSet::from([1, 3]));
    run(
        &mut a,
        [
            RowMenu(3),
            Open(Dialog::Note),
            Comment("Review ✓".into()),
            Apply,
            Mark(Some(Highlight::Blue)),
        ],
    );
    for i in [1, 3] {
        assert_eq!(comment(&a.annotations, i), "Review ✓");
        assert_eq!(a.annotations[&i].mark, Some(Highlight::Blue));
    }
    assert!(!a.annotations.contains_key(&0));
    assert!(!a.annotations.contains_key(&2));
    run(&mut a, [Status("502".into()), Mark(None)]);
    assert_eq!(a.selection, BTreeSet::from([3]));
    assert_eq!(a.selected, Some(3));
    assert_eq!(a.annotations[&1].mark, Some(Highlight::Blue));
    assert_eq!(a.annotations[&3].mark, None);
    run(&mut a, [Reset, RowMenu(0)]);
    assert_eq!(a.selection, BTreeSet::from([0]));
}

#[test]
fn select_all_covers_filtered_rows_across_pages_without_duplicating_notes() {
    let mut a = sample();
    a.load(Results {
        rows: (0..302)
            .map(|number| Metric {
                number,
                status: Some(if number % 2 == 0 { 200 } else { 404 }),
                first_byte_ms: None,
                completed_ms: None,
                length: None,
                error: false,
                timed_out: false,
            })
            .collect(),
    });
    run(&mut a, [Status("200".into()), Page(1), SelectAll]);
    assert_eq!(a.selection.len(), 151);
    assert_eq!(a.selected, Some(200));
    assert_eq!(a.selected_text().unwrap().lines().count(), 151);
    run(
        &mut a,
        [Open(Dialog::Note), Comment("Shared".into()), Apply],
    );
    assert!(Arc::ptr_eq(
        &a.annotations[&0].text,
        &a.annotations[&300].text
    ));
    assert!(!a.annotations.contains_key(&1));
    run(&mut a, [Status("404".into())]);
    assert!(a.selection.is_empty());
    assert!(a.selected.is_none());
    run(&mut a, [Select(1)]);
    let _ = a.update(Boundary(true), &mut None, keyboard::Modifiers::SHIFT);
    assert_eq!(a.selection.len(), 151);
    assert_eq!(a.page, 1);
    let _ = a.update(Move(false), &mut None, keyboard::Modifiers::SHIFT);
    assert_eq!(a.selection.len(), 150);
    assert!(!a.selection.contains(&301));
}

#[test]
fn imported_comments_follow_row_identity_and_export_in_source_order() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("prior.csv");
    let output = dir.path().join("later.csv");
    let mut archive = sample();
    let stamps = [
        "00:00:01 1 Jan 2026",
        "23:59:59 31 Dec 2025",
        "08:50:10 15 Jan 2026",
        "10:15:00 1 Feb 2026",
    ];
    archive
        .data
        .export_review(&input, |i| (stamps[i], if i == 1 { "saved" } else { "" }))
        .unwrap();
    archive.open_csv(&input).unwrap();
    run(&mut archive, [Column(2, true), Sort(2)]);
    assert_eq!(archive.order, [1, 0, 2, 3]);
    assert!(archive.copied(1).contains(stamps[1]));
    run(
        &mut archive,
        [Status("404".into()), Select(1), Open(Dialog::Note)],
    );
    assert_eq!(archive.note, "saved");
    run(
        &mut archive,
        [Open(Dialog::Note), Comment("Revision ü".into()), Apply],
    );
    assert!(archive.open_csv(&dir.path().join("missing.csv")).is_err());
    assert_eq!(archive.order, [1]);
    archive.export_csv(&output).unwrap();
    let mut reopened = Archive::default();
    reopened.open_csv(&output).unwrap();
    assert_eq!(reopened.len(), 4);
    assert_eq!(reopened.time(0), stamps[0]);
    assert_eq!(comment(&reopened.annotations, 0), "");
    assert_eq!(comment(&reopened.annotations, 1), "Revision ü");
    assert_eq!(reopened.data.rows[1].status, Some(404));
}
