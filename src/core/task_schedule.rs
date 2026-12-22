//! Scheduled pause, resume, and scan triggers from core.TaskSchedule.
//! Active scan execution is excluded in offline drafts; triggers emit callbacks or alerts only.

use super::suite_context::SuiteContext;
use chrono::{Duration as ChronoDuration, Local, NaiveDate, NaiveDateTime, NaiveTime};
use serde::{Deserialize, Serialize};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub const KEY: &str = "tasks.schedule";
pub const ONCE: &str = "Once";
pub const DAILY: &str = "Daily";
pub const PAUSE: &str = "Pause tasks";
pub const RESUME: &str = "Resume tasks";

const fn default_enabled() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    pub time: String,
    pub repeat: String,
    pub task: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

impl Default for Entry {
    fn default() -> Self {
        Self {
            time: String::new(),
            repeat: ONCE.to_owned(),
            task: String::new(),
            enabled: true,
        }
    }
}

impl Entry {
    #[must_use]
    pub fn new(
        time: impl Into<String>,
        repeat: impl Into<String>,
        task: impl Into<String>,
    ) -> Self {
        Self {
            time: time.into(),
            repeat: repeat.into(),
            task: task.into(),
            enabled: true,
        }
    }

    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub fn is_daily(&self) -> bool {
        self.repeat.trim().eq_ignore_ascii_case(DAILY)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduledAction {
    PauseTasks,
    ResumeTasks,
    ScanTarget(String),
}

fn parse_enabled_col(col: &str) -> bool {
    let trimmed = col.trim();
    !(trimmed.eq_ignore_ascii_case("disabled")
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed == "0"
        || trimmed.eq_ignore_ascii_case("off"))
}

/// Parses tab-separated schedule rows (`time\trepeat\ttask[\tenabled]`), skipping incomplete rows.
pub fn parse(stored: &str) -> Vec<Entry> {
    stored
        .lines()
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let time = cols.next()?.trim();
            let repeat = cols.next()?.trim();
            let task = cols.next()?.trim();
            if time.is_empty() || task.is_empty() {
                return None;
            }
            let enabled = cols.next().is_none_or(parse_enabled_col);
            Some(Entry {
                time: time.to_owned(),
                repeat: repeat.to_owned(),
                task: task.to_owned(),
                enabled,
            })
        })
        .collect()
}

/// Serializes schedule entries as newline-delimited TSV rows.
pub fn format(entries: &[Entry]) -> String {
    let mut lines = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.enabled {
            lines.push(format!("{}\t{}\t{}", entry.time, entry.repeat, entry.task));
        } else {
            lines.push(format!(
                "{}\t{}\t{}\tdisabled",
                entry.time, entry.repeat, entry.task
            ));
        }
    }
    lines.join("\n")
}

fn parse_hm(raw: &str) -> Option<NaiveTime> {
    let (h, m) = raw.trim().split_once(':')?;
    let hour = h.trim().parse::<u32>().ok()?;
    let minute = m.trim().parse::<u32>().ok()?;
    NaiveTime::from_hms_opt(hour, minute, 0)
}

fn parse_ymd_hm(raw: &str) -> Option<NaiveDateTime> {
    let (date_part, time_part) = raw.trim().split_once(' ')?;
    let date = NaiveDate::parse_from_str(date_part.trim(), "%Y-%m-%d").ok()?;
    let time = parse_hm(time_part)?;
    Some(date.and_time(time))
}

/// Resolves when an enabled `entry` falls on `day`, supporting `"H:MM"` / `"HH:MM"` and `"YYYY-MM-DD H:MM"`.
pub fn on_day(entry: &Entry, day: NaiveDate) -> Option<NaiveDateTime> {
    if !entry.enabled {
        return None;
    }
    if entry.time.contains('-') {
        let parsed = parse_ymd_hm(&entry.time)?;
        if entry.is_daily() {
            Some(day.and_time(parsed.time()))
        } else if parsed.date() == day {
            Some(parsed)
        } else {
            None
        }
    } else {
        let time = parse_hm(&entry.time)?;
        Some(day.and_time(time))
    }
}

/// Returns enabled entries scheduled strictly after `since` and no later than `now`.
pub fn due(entries: &[Entry], since: NaiveDateTime, now: NaiveDateTime) -> Vec<Entry> {
    if now <= since {
        return Vec::new();
    }
    let mut out = Vec::new();
    for entry in entries {
        if !entry.enabled {
            continue;
        }
        let mut day = since.date();
        let end = now.date();
        while day <= end {
            if let Some(at) = on_day(entry, day)
                && at > since
                && at <= now
            {
                out.push(entry.clone());
                break;
            }
            let Some(next_day) = day.checked_add_signed(ChronoDuration::days(1)) else {
                break;
            };
            day = next_day;
        }
    }
    out
}

/// Computes the earliest upcoming run timestamp (`> from`) among enabled entries.
pub fn next_run(entries: &[Entry], from: NaiveDateTime) -> Option<(Entry, NaiveDateTime)> {
    let mut earliest: Option<(Entry, NaiveDateTime)> = None;
    for entry in entries {
        if !entry.enabled {
            continue;
        }
        let candidate = if let Some(at) = on_day(entry, from.date())
            && at > from
        {
            Some(at)
        } else if entry.is_daily() || !entry.time.contains('-') {
            from.date()
                .checked_add_signed(ChronoDuration::days(1))
                .and_then(|next_day| on_day(entry, next_day))
                .filter(|&at| at > from)
        } else {
            parse_ymd_hm(&entry.time).filter(|&at| at > from)
        };
        if let Some(at) = candidate
            && earliest.as_ref().is_none_or(|(_, best)| at < *best)
        {
            earliest = Some((entry.clone(), at));
        }
    }
    earliest
}

/// Simulatable schedule clock preventing duplicate or out-of-order transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskScheduler {
    last_checked: NaiveDateTime,
}

impl TaskScheduler {
    #[must_use]
    pub fn new(initial_now: NaiveDateTime) -> Self {
        Self {
            last_checked: initial_now,
        }
    }

    pub fn last_checked(&self) -> NaiveDateTime {
        self.last_checked
    }

    pub fn next_occurrence(&self, entries: &[Entry]) -> Option<(Entry, NaiveDateTime)> {
        next_run(entries, self.last_checked)
    }

    /// Advances simulated time to `now`, emitting due actions once and consuming spent `Once` rows.
    pub fn advance_to(
        &mut self,
        entries: &mut Vec<Entry>,
        now: NaiveDateTime,
    ) -> Vec<ScheduledAction> {
        if now <= self.last_checked {
            return Vec::new();
        }
        let fired = due(entries, self.last_checked, now);
        self.last_checked = now;
        if fired.is_empty() {
            return Vec::new();
        }
        *entries = remaining(entries, &fired);
        fired.iter().map(action_for).collect()
    }
}

/// Removes non-repeating (`Once`) entries after they have run.
pub fn remaining(entries: &[Entry], ran: &[Entry]) -> Vec<Entry> {
    let mut out = entries.to_vec();
    for completed in ran {
        if !completed.is_daily()
            && let Some(pos) = out.iter().position(|candidate| candidate == completed)
        {
            out.remove(pos);
        }
    }
    out
}

/// Classifies the action represented by a schedule row.
pub fn action_for(entry: &Entry) -> ScheduledAction {
    let task = entry.task.trim();
    if task.eq_ignore_ascii_case(PAUSE) {
        ScheduledAction::PauseTasks
    } else if task.eq_ignore_ascii_case(RESUME) {
        ScheduledAction::ResumeTasks
    } else {
        let normalized = if task
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
            || task
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        {
            task.to_owned()
        } else {
            format!("https://{task}")
        };
        ScheduledAction::ScanTarget(normalized)
    }
}

/// Evaluates due entries against project settings and prunes spent one-shot rows.
pub fn poll_once(
    ctx: &SuiteContext,
    since: NaiveDateTime,
    now: NaiveDateTime,
    mut dispatch: impl FnMut(ScheduledAction),
) -> Vec<Entry> {
    let all = parse(&ctx.settings.get(KEY, ""));
    let fired = due(&all, since, now);
    for entry in &fired {
        ctx.alert(Some("Tasks"), &format!("Scheduled task: {}", entry.task));
        dispatch(action_for(entry));
    }
    let left = remaining(&all, &fired);
    if left.len() != all.len()
        && let Err(err) = ctx.settings.set(KEY, &format(&left))
    {
        ctx.alert(Some("Tasks"), &format!("Scheduled task save failed: {err}"));
    }
    fired
}

/// Cooperative background handle that stops cleanly when dropped.
pub struct ScheduleWorker {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ScheduleWorker {
    /// Starts checking the task schedule every 30 seconds until dropped or stopped.
    pub fn start(
        ctx: Arc<SuiteContext>,
        dispatch: impl Fn(ScheduledAction) + Send + Sync + 'static,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let signal = stop.clone();
        let handle = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Service,
            "task-schedule",
            move || {
                let mut last = Local::now().naive_local();
                while !signal.load(Ordering::Acquire) {
                    thread::park_timeout(Duration::from_secs(30));
                    if signal.load(Ordering::Acquire) {
                        break;
                    }
                    let now = Local::now().naive_local();
                    poll_once(&ctx, last, now, |action| dispatch(action));
                    last = now;
                }
            })
            .ok();
        Self { stop, handle }
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            handle.thread().unpark();
            let _ = handle.join();
        }
    }
}

impl Drop for ScheduleWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(y, m, d)
            .unwrap()
            .and_hms_opt(h, min, s)
            .unwrap()
    }

    #[test]
    fn disabled_pause_at_0900_does_not_trigger_or_double_transition_when_clock_advances() {
        let mut entries = vec![Entry::new("09:00", DAILY, PAUSE).with_enabled(false)];
        let mut scheduler = TaskScheduler::new(dt(2026, 12, 1, 8, 59, 0));
        assert!(scheduler.next_occurrence(&entries).is_none());

        assert!(
            scheduler
                .advance_to(&mut entries, dt(2026, 12, 1, 9, 5, 0))
                .is_empty()
        );
        assert!(
            scheduler
                .advance_to(&mut entries, dt(2026, 12, 1, 9, 30, 0))
                .is_empty()
        );
        assert_eq!(entries.len(), 1);
        assert!(!entries[0].enabled);
    }

    #[test]
    fn enabled_and_disabled_tsv_roundtrip_and_next_run_selection() {
        let entries = vec![
            Entry::new("09:00", DAILY, PAUSE).with_enabled(false),
            Entry::new("10:30", ONCE, RESUME),
        ];
        let encoded = format(&entries);
        assert_eq!(
            encoded,
            "09:00\tDaily\tPause tasks\tdisabled\n10:30\tOnce\tResume tasks"
        );
        let parsed = parse(&encoded);
        assert_eq!(parsed, entries);

        let (next, at) = next_run(&parsed, dt(2026, 12, 1, 8, 0, 0)).unwrap();
        assert_eq!(next.task, RESUME);
        assert_eq!(at, dt(2026, 12, 1, 10, 30, 0));

        let mut scheduler = TaskScheduler::new(dt(2026, 12, 1, 10, 0, 0));
        let mut live = parsed;
        assert_eq!(
            scheduler.advance_to(&mut live, dt(2026, 12, 1, 10, 35, 0)),
            vec![ScheduledAction::ResumeTasks]
        );
        // Same or repeated timestamp cannot trigger twice; spent Once row is removed while disabled Daily remains.
        assert!(
            scheduler
                .advance_to(&mut live, dt(2026, 12, 1, 10, 35, 0))
                .is_empty()
        );
        assert_eq!(
            live,
            vec![Entry::new("09:00", DAILY, PAUSE).with_enabled(false)]
        );
    }
}
