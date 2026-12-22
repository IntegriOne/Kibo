use kibo::intruder::{ResultFilter, Results};

const HEADER: &str = "Request,Payload,Status code,Time of day,Response received,Response completed,Error,Timeout,Length,Cookies,Comment,Custom";

#[test]
fn reads_only_metrics_from_saved_intruder_results() {
    let csv = format!(
        "{HEADER}\r\n1,\"text, with \"\"quotes\"\"\",200,,4,8,false,false,64,hidden,\"line one\nline two\",unused\r\n2,discarded,,,,,true,true,,,gone,\r\n"
    );
    let report = Results::parse(csv.as_bytes()).unwrap();
    assert_eq!(report.rows.len(), 2);
    assert_eq!(report.rows[0].number, 1);
    assert_eq!(report.rows[0].status, Some(200));
    assert_eq!(report.rows[0].length, Some(64));
    assert_eq!(report.rows[0].completed_ms, Some(8));
    assert!(report.rows[1].timed_out);
    assert_eq!(report.rows[1].status, None);
    assert!(!format!("{:?}", report.rows).contains("discarded"));
    assert_eq!(
        report
            .matching(ResultFilter {
                failed_only: true,
                status: None
            })
            .map(|row| row.number)
            .collect::<Vec<_>>(),
        [2]
    );
}

#[test]
fn rejects_bad_headers_and_invalid_metrics() {
    assert!(Results::parse(b"number,status\n1,200\n").is_err());
    let csv = format!("{HEADER}\n1,,200,,4,8,false,false,64,,,\nwrong,,,,,,false,false,,,,\n");
    assert!(Results::parse(csv.as_bytes()).is_err());
}

#[test]
fn review_export_keeps_times_multiline_comments_and_empty_metrics_without_private_columns() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.csv");
    let output = dir.path().join("out.csv");
    let source = format!(
        "{HEADER}\r\n7,discarded,204,09:24:47 9 Dec 2026,10,26,false,false,41,hidden,\"Café, \"\"saved\"\"\nline two\",custom_value\r\n7,,,,,,true,true,,other,=1+1,\r\n"
    );
    std::fs::write(&input, &source).unwrap();
    let (table, notes) = Results::load_review(&input).unwrap();
    assert_eq!(notes[0].time_of_day, "09:24:47 9 Dec 2026");
    assert_eq!(notes[0].comment, "Café, \"saved\"\nline two");
    let save = |path: &std::path::Path| {
        table.export_review(path, |i| (&notes[i].time_of_day, &notes[i].comment))
    };
    assert!(save(&input).is_err());
    assert_eq!(std::fs::read_to_string(&input).unwrap(), source);
    save(&output).unwrap();
    let text = std::fs::read_to_string(&output).unwrap();
    for removed in ["discarded", "hidden", "other", "custom_value"] {
        assert!(!text.contains(removed));
    }
    let (round, details) = Results::load_review(&output).unwrap();
    assert_eq!(round.rows.len(), 2);
    assert_eq!(round.rows[0].status, Some(204));
    assert_eq!(round.rows[1].status, None);
    assert!(round.rows[1].timed_out && round.rows[1].error);
    assert_eq!(details[0].time_of_day, notes[0].time_of_day);
    assert_eq!(details[0].comment, notes[0].comment);
    assert_eq!(details[1].comment, "'=1+1");
}

#[test]
fn oversized_annotations_cannot_leave_a_partial_or_unreadable_export() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("large.csv");
    let input = format!(
        "{HEADER}\n{}",
        "1,,200,,4,8,false,false,64,,,\n".repeat(129)
    );
    let table = Results::parse(input.as_bytes()).unwrap();
    let comment = "x".repeat(65536);
    assert!(table.export_review(&path, |_| ("", &comment)).is_err());
    assert!(!path.exists());
}
