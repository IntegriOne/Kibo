use kibo::core::scan_task::{ScanTask, Snapshot, Type};
use std::{
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn millis_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

#[test]
fn each_line_has_its_own_time_in_order() {
    let mut task = ScanTask::new(Type::Audit, "t", "c");
    let before = millis_now();
    task.log("one");
    thread::sleep(Duration::from_millis(15));
    task.log("two");

    let events: Vec<_> = task.events().cloned().collect();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].line, "two");
    assert!(events[0].at >= before);
    assert!(events[1].at > events[0].at);
}

#[test]
fn times_survive_a_saved_project() {
    let mut task = ScanTask::new(Type::Audit, "t", "c");
    task.log("one");
    thread::sleep(Duration::from_millis(15));
    task.log("two");

    let was: Vec<_> = task.events().cloned().collect();
    let back: Vec<_> = ScanTask::from_snapshot(task.snapshot())
        .events()
        .cloned()
        .collect();
    assert_eq!(back[0].at, was[0].at);
    assert_eq!(back[1].at, was[1].at);
}

#[test]
fn a_project_saved_without_times_gives_its_lines_the_tasks_start() {
    let mut task = ScanTask::new(Type::Audit, "t", "c");
    task.log("one");
    let mut snap: Snapshot = task.snapshot();
    snap.started_at = 12345;
    snap.log_at.clear();

    let restored = ScanTask::from_snapshot(snap);
    let events: Vec<_> = restored.events().cloned().collect();
    assert_eq!(events[0].at, 12345);
}

#[test]
fn the_log_keeps_its_newest_500_lines_and_their_times() {
    let mut task = ScanTask::new(Type::Audit, "t", "c");
    for i in 0..520 {
        task.log(format!("line {i}"));
    }

    let events: Vec<_> = task.events().cloned().collect();
    assert_eq!(events.len(), 500);
    assert_eq!(events[0].line, "line 20");
}
