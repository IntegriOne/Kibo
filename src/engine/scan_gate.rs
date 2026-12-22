//! Local task pause bookkeeping from ScanGate.
//! The owner drives renewal from its timer. State changes are serialized
//! through &mut self, so a release cannot race a background writer.
use crate::core::http_service::HttpService;
use std::collections::{BTreeMap, HashMap, HashSet};

pub const LEASE_MS: i64 = 10_000;
pub const RENEW_MS: i64 = 3_000;
const NONE: &str = "N";

#[inline]
pub fn task_key(id: u64) -> i32 {
    i32::try_from(id).unwrap_or(i32::MAX)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PauseState {
    Running,
    Requested,
    Confirmed,
    Expired,
}

fn sanitize_label(label: Option<String>) -> Option<String> {
    let raw = label?;
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join("_");
    (!collapsed.is_empty()).then_some(collapsed)
}

pub fn sites_value<'a>(sites: impl IntoIterator<Item = &'a str>) -> String {
    let mut seen = HashSet::new();
    sites
        .into_iter()
        .filter_map(|s| s.parse::<HttpService>().ok())
        .map(|svc| format!("{}:{}", svc.host(), svc.port()))
        .filter(|site| seen.insert(site.clone()))
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hold {
    sites: String,
    scoped: bool,
    expires_ms: i64,
    label: Option<String>,
    confirmed: bool,
}
impl Hold {
    pub fn expires_ms(&self) -> i64 {
        self.expires_ms
    }
    pub fn sites(&self) -> &str {
        &self.sites
    }
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }
    pub fn is_scoped(&self) -> bool {
        self.scoped
    }
    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }
    pub fn is_expired(&self, now_ms: i64) -> bool {
        self.expires_ms <= now_ms
    }
    pub fn remaining_ms(&self, now_ms: i64) -> i64 {
        self.expires_ms.saturating_sub(now_ms).max(0)
    }
    pub fn expired_for_ms(&self, now_ms: i64) -> Option<i64> {
        self.is_expired(now_ms)
            .then(|| now_ms.saturating_sub(self.expires_ms))
    }
    pub fn state_at(&self, now_ms: i64) -> PauseState {
        if self.is_expired(now_ms) {
            PauseState::Expired
        } else if self.confirmed {
            PauseState::Confirmed
        } else {
            PauseState::Requested
        }
    }
    pub fn indicator(&self, now_ms: i64) -> String {
        let target = match self.label.as_deref() {
            Some(scan) if scan != NONE => format!("scan {scan}"),
            Some(_) => "pending scan".into(),
            None => format!("sites {}", self.sites),
        };
        match self.state_at(now_ms) {
            PauseState::Running => String::new(),
            PauseState::Requested => {
                format!(
                    "Pause requested ({target}; lease {} ms remaining)",
                    self.remaining_ms(now_ms)
                )
            }
            PauseState::Confirmed => {
                format!(
                    "Paused ({target}; lease {} ms remaining)",
                    self.remaining_ms(now_ms)
                )
            }
            PauseState::Expired => {
                let ago = self.expired_for_ms(now_ms).unwrap_or(0);
                format!("Pause lease expired ({target}; {ago} ms ago)")
            }
        }
    }
    pub fn value(&self) -> String {
        let mut text = format!("{} {}", self.expires_ms, self.sites);
        if let Some(label) = self.label.as_deref().filter(|s| !s.is_empty()) {
            text.push(' ');
            text.push_str(label);
        }
        text
    }
    fn renew(&mut self, now_ms: i64, label: Option<&String>) {
        self.expires_ms = now_ms.saturating_add(LEASE_MS);
        self.label = self
            .scoped
            .then(|| label.cloned().unwrap_or_else(|| NONE.to_owned()));
    }
}

#[derive(Clone, Debug, Default)]
pub struct ScanGate {
    held: BTreeMap<i32, Hold>,
    running: BTreeMap<i32, String>,
    next_renewal: Option<i64>,
}
impl ScanGate {
    pub fn running(&mut self, task: i32, label: Option<String>, now_ms: i64) {
        if let Some(label) = sanitize_label(label) {
            self.running.insert(task, label);
        } else {
            self.running.remove(&task);
        }
        if let Some(hold) = self.held.get_mut(&task) {
            hold.renew(now_ms, self.running.get(&task));
        }
    }
    pub fn hold<'a>(
        &mut self,
        task: i32,
        sites: impl IntoIterator<Item = &'a str>,
        version: u32,
        now_ms: i64,
    ) -> bool {
        let sites = sites_value(sites);
        if sites.is_empty() {
            return false;
        }
        let mut hold = Hold {
            sites,
            scoped: version >= 2,
            expires_ms: 0,
            label: None,
            confirmed: false,
        };
        hold.renew(now_ms, self.running.get(&task));
        self.held.insert(task, hold);
        self.next_renewal
            .get_or_insert(now_ms.saturating_add(RENEW_MS));
        true
    }
    pub fn confirm_hold(&mut self, task: i32, now_ms: i64) -> bool {
        let Some(hold) = self.held.get_mut(&task) else {
            return false;
        };
        hold.confirmed = true;
        hold.renew(now_ms, self.running.get(&task));
        self.next_renewal
            .get_or_insert(now_ms.saturating_add(RENEW_MS));
        true
    }
    pub fn release(&mut self, task: i32) -> Option<Hold> {
        let previous = self.held.remove(&task);
        if self.held.is_empty() {
            self.next_renewal = None;
        }
        previous
    }
    pub fn holding(&self, task: i32) -> bool {
        self.held.contains_key(&task)
    }
    pub fn is_confirmed(&self, task: i32, now_ms: i64) -> bool {
        self.pause_state(task, now_ms) == PauseState::Confirmed
    }
    pub fn pause_state(&self, task: i32, now_ms: i64) -> PauseState {
        self.held
            .get(&task)
            .map_or(PauseState::Running, |hold| hold.state_at(now_ms))
    }
    pub fn get(&self, task: i32) -> Option<&Hold> {
        self.held.get(&task)
    }
    pub fn next_renewal(&self) -> Option<i64> {
        self.next_renewal
    }
    pub fn renew_due(&mut self, now_ms: i64) -> bool {
        if self.next_renewal.is_none_or(|next| now_ms < next) {
            return false;
        }
        for (task, hold) in &mut self.held {
            hold.renew(now_ms, self.running.get(task));
        }
        self.next_renewal = Some(now_ms.saturating_add(RENEW_MS));
        true
    }
    /// Only older site-wide holds can conflict with a different task.
    pub fn held_by_other<'a>(
        &self,
        task: i32,
        sites: impl IntoIterator<Item = &'a str>,
    ) -> Option<i32> {
        let requested = sites_value(sites);
        let mine: HashSet<_> = requested.split_ascii_whitespace().collect();
        self.held.iter().find_map(|(&id, hold)| {
            (id != task
                && !hold.scoped
                && hold
                    .sites
                    .split_ascii_whitespace()
                    .any(|site| mine.contains(site)))
            .then_some(id)
        })
    }
    pub fn held_by_other_at<'a>(
        &self,
        task: i32,
        sites: impl IntoIterator<Item = &'a str>,
        now_ms: i64,
    ) -> Option<i32> {
        self.conflicting_tasks_at(task, sites, now_ms)
            .into_iter()
            .next()
    }
    pub fn conflicting_tasks_at<'a>(
        &self,
        task: i32,
        sites: impl IntoIterator<Item = &'a str>,
        now_ms: i64,
    ) -> Vec<i32> {
        let requested = sites_value(sites);
        let mine: HashSet<_> = requested.split_ascii_whitespace().collect();
        self.held
            .iter()
            .filter_map(|(&id, hold)| {
                (id != task
                    && !hold.scoped
                    && !hold.is_expired(now_ms)
                    && hold
                        .sites
                        .split_ascii_whitespace()
                        .any(|site| mine.contains(site)))
                .then_some(id)
            })
            .collect()
    }
    pub fn overlapping_labels(&self) -> Vec<(String, Vec<i32>)> {
        let mut by_label: HashMap<&str, Vec<i32>> = HashMap::new();
        for (&task, label) in &self.running {
            by_label.entry(label.as_str()).or_default().push(task);
        }
        let mut overlaps: Vec<_> = by_label
            .into_iter()
            .filter(|(_, tasks)| tasks.len() > 1)
            .map(|(label, tasks)| (label.to_owned(), tasks))
            .collect();
        overlaps.sort_by(|a, b| a.0.cmp(&b.0));
        overlaps
    }
    pub fn indicator_for(&self, task: i32, task_title: &str, now_ms: i64) -> Option<String> {
        let hold = self.held.get(&task)?;
        let overlapping = self
            .running
            .get(&task)
            .is_some_and(|label| self.running.iter().filter(|(_, l)| *l == label).count() > 1);
        let title = if overlapping {
            format!("{task_title} (#{task})")
        } else {
            task_title.to_owned()
        };
        Some(format!("{title}: {}", hold.indicator(now_ms)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_gate_tracks_leases_conflicts_and_expiry() {
        assert_eq!(
            sites_value([
                "http://app.test/a",
                "http://app.test:80/b",
                "https://api.test/x"
            ]),
            "app.test:80 api.test:443"
        );
        let mut gate = ScanGate::default();
        assert!(gate.hold(1, ["http://app.test/a"], 1, 1_000));
        assert_eq!(gate.pause_state(1, 1_500), PauseState::Requested);
        assert_eq!(
            gate.held_by_other_at(2, ["http://app.test/c"], 1_500),
            Some(1)
        );
        assert_eq!(
            gate.held_by_other_at(2, ["http://app.test/c"], 1_000 + LEASE_MS),
            None
        );
        assert_eq!(gate.pause_state(1, 1_000 + LEASE_MS), PauseState::Expired);
    }

    #[test]
    fn paused_and_finished_tasks_stay_isolated_across_lease_updates() {
        let mut gate = ScanGate::default();
        // Task 1 (A): running then held with scoped lease v2
        gate.running(1, Some("default".into()), 1_000);
        assert!(gate.hold(1, ["http://a.test/"], 2, 1_100));
        assert!(gate.confirm_hold(1, 1_200));
        assert_eq!(gate.pause_state(1, 1_200), PauseState::Confirmed);

        // Task 2 (B) already finished and has no hold; scoped A never conflicts with B
        assert_eq!(gate.held_by_other_at(2, ["http://a.test/"], 1_200), None);
        assert_eq!(gate.pause_state(2, 1_200), PauseState::Running);

        // Renewing or releasing A's hold does not affect B
        assert!(gate.renew_due(1_200 + RENEW_MS));
        assert_eq!(gate.pause_state(2, 1_200 + RENEW_MS), PauseState::Running);
        assert!(gate.release(1).is_some());
        assert_eq!(gate.pause_state(1, 1_200 + RENEW_MS), PauseState::Running);
        assert_eq!(gate.pause_state(2, 1_200 + RENEW_MS), PauseState::Running);
    }
}
