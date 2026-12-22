use kibo::dashboard::activity::{Activity, EventLog};

#[test]
fn activity_log_keeps_only_recent_events_in_newest_first_order() {
    let mut log = EventLog::default();
    log.record(Activity::ProjectCreated);
    for count in 0..250 {
        log.record(Activity::TrafficImported(count));
    }
    log.record(Activity::FileActionFailed);
    let entries: Vec<_> = log.newest().map(|(_, event)| event).collect();
    assert_eq!(entries.len(), 200);
    assert_eq!(entries[0], Activity::FileActionFailed);
    assert_eq!(entries[1], Activity::TrafficImported(249));
    assert!(!entries.contains(&Activity::ProjectCreated));
    log.clear();
    assert_eq!(log.newest().count(), 0);
}
