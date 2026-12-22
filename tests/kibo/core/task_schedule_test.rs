//! Source port of core.TaskScheduleTest plus Dashboard 06 schedule and pool capacity checks.
use chrono::{NaiveDate, NaiveDateTime};
use kibo::core::{
    resource_pool::ResourcePool,
    scan_task::{ScanTask, State, Type},
    settings::Settings,
    suite_context::SuiteContext,
    task_schedule::{
        DAILY, Entry, KEY, PAUSE, RESUME, ScheduledAction, TaskScheduler, due, format, parse,
        poll_once, remaining,
    },
};
use std::sync::{Arc, Mutex};

fn dt(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> NaiveDateTime {
    NaiveDate::from_ymd_opt(y, m, d)
        .unwrap()
        .and_hms_opt(h, min, s)
        .unwrap()
}

#[test]
fn rows_are_read_from_the_stored_table_and_written_back_the_same() {
    let stored =
        "09:30\tDaily\tPause tasks\n2026-12-01 14:00\tOnce\thttps://example.test/\n\t\t\nbad";
    let entries = parse(stored);
    assert_eq!(entries.len(), 2, "blank and short rows dropped");
    assert!(entries[0].is_daily());
    assert!(!entries[1].is_daily());
    assert_eq!(
        format(&entries),
        "09:30\tDaily\tPause tasks\n2026-12-01 14:00\tOnce\thttps://example.test/"
    );
}

#[test]
fn a_row_falls_due_once_its_time_passes_and_only_then() {
    let entries = parse(
        "09:30\tDaily\tPause tasks\n2026-12-01 14:00\tOnce\tResume tasks\n25:99\tOnce\tPause tasks",
    );
    let a = dt(2026, 12, 1, 9, 29, 40);
    let b = dt(2026, 12, 1, 9, 30, 10);
    let first = due(&entries, a, b);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].task, PAUSE);

    let b_next = dt(2026, 12, 1, 9, 30, 40);
    assert!(due(&entries, b, b_next).is_empty(), "not twice");

    let afternoon = due(
        &entries,
        dt(2026, 12, 1, 13, 59, 50),
        dt(2026, 12, 1, 14, 0, 20),
    );
    assert_eq!(afternoon.len(), 1);
    assert_eq!(afternoon[0].task, RESUME);

    assert!(
        due(
            &entries,
            dt(2026, 12, 2, 13, 59, 50),
            dt(2026, 12, 2, 14, 0, 20)
        )
        .is_empty(),
        "not on another day"
    );
    assert_eq!(
        due(
            &entries,
            dt(2026, 12, 2, 23, 59, 50),
            dt(2026, 12, 3, 9, 30, 0)
        )
        .len(),
        1,
        "a daily row across midnight"
    );
}

#[test]
fn a_row_that_does_not_repeat_is_spent_once_it_has_run() {
    let entries = parse("09:30\tDaily\tPause tasks\n10:00\tOnce\tResume tasks");
    let left = remaining(&entries, &entries);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].repeat, DAILY);
}

#[test]
fn example_disabled_pause_schedule_at_0900_does_not_change_task_status_or_double_transition() {
    let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
    let task = ctx.add_task(ScanTask::new(Type::Audit, "Active scan", "Balanced"));
    ctx.settings
        .set(KEY, "09:00\tOnce\tPause tasks\tdisabled")
        .unwrap();

    let fired_first = poll_once(
        &ctx,
        dt(2026, 12, 1, 8, 59, 0),
        dt(2026, 12, 1, 9, 5, 0),
        |action| match action {
            ScheduledAction::PauseTasks => {
                ctx.pause_all_tasks();
            }
            ScheduledAction::ResumeTasks => {
                ctx.resume_all_tasks();
            }
            ScheduledAction::ScanTarget(_) => {}
        },
    );
    assert!(fired_first.is_empty());
    assert_eq!(task.lock().unwrap().state, State::Running);

    let fired_second = poll_once(
        &ctx,
        dt(2026, 12, 1, 9, 5, 0),
        dt(2026, 12, 1, 9, 30, 0),
        |_| panic!("disabled schedule must not trigger"),
    );
    assert!(fired_second.is_empty());
    assert_eq!(task.lock().unwrap().state, State::Running);

    // Re-enabling a Daily pause triggers once when crossing 09:00 and rejects duplicate transitions at 09:05.
    let mut live = vec![Entry::new("09:00", DAILY, PAUSE)];
    let mut scheduler = TaskScheduler::new(dt(2026, 12, 2, 8, 55, 0));
    let actions = scheduler.advance_to(&mut live, dt(2026, 12, 2, 9, 2, 0));
    assert_eq!(actions, vec![ScheduledAction::PauseTasks]);
    for action in actions {
        if action == ScheduledAction::PauseTasks {
            assert_eq!(ctx.pause_all_tasks(), 1);
        }
    }
    assert_eq!(task.lock().unwrap().state, State::Paused);
    assert!(
        scheduler
            .advance_to(&mut live, dt(2026, 12, 2, 9, 2, 0))
            .is_empty()
    );
}

#[test]
fn resource_pool_registry_tracks_shared_capacity_and_rebalances_on_update() {
    let ctx = SuiteContext::new(Arc::new(Settings::default())).unwrap();
    let mut custom = ResourcePool::new("Crawler pool");
    custom.limit_concurrent = true;
    custom.set_concurrent(5);
    let log_hits = Arc::new(Mutex::new(0usize));
    let listener_hits = Arc::clone(&log_hits);
    ctx.resource_pools.add_listener(Arc::new(move || {
        *listener_hits.lock().unwrap() += 1;
    }));

    ctx.resource_pools.add(custom);
    assert_eq!(ctx.resource_pools.acquire_task(10, "Crawler pool", 3), 3);
    assert_eq!(ctx.resource_pools.acquire_task(11, "Crawler pool", 4), 2);
    let cap = ctx.resource_pools.capacity_for("Crawler pool");
    assert_eq!(cap.limit, 5);
    assert_eq!(cap.used, 5);
    assert_eq!(cap.available, 0);
    assert_eq!(cap.running_tasks, 2);

    assert!(ctx.resource_pools.release_task(10));
    let after_release = ctx.resource_pools.capacity_for("Crawler pool");
    assert_eq!(after_release.used, 2);
    assert_eq!(after_release.available, 3);
    assert_eq!(after_release.running_tasks, 1);
    assert!(*log_hits.lock().unwrap() >= 3);
}
