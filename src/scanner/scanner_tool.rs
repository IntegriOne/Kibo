//! Local rule review and policy catalogue from scanner.ScannerTool.

use super::active_scan_panel::ActiveScanPanel;
use crate::engine::rust_scanner::{RowProblem, RuleArchive, field};

pub const THRESHOLDS: [&str; 5] = ["DEFAULT", "OFF", "LOW", "MEDIUM", "HIGH"];

#[derive(Default)]
pub(super) struct ArchiveControls {
    pub(super) skipped: Vec<RowProblem>,
}

/// Service availability and catalogue state, separating missing engines from valid empty lists.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PolicyStatus {
    #[default]
    Unloaded,
    Unavailable(String),
    Empty,
    Loaded,
}

impl PolicyStatus {
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Empty | Self::Loaded)
    }

    pub fn label(&self) -> String {
        match self {
            Self::Unloaded => "Scan engine policy catalogue not loaded".to_owned(),
            Self::Unavailable(reason) => {
                if reason.is_empty() {
                    "Scan engine unavailable".to_owned()
                } else {
                    format!("Scan engine unavailable: {reason}")
                }
            }
            Self::Empty => "Scan engine available · 0 rules in catalogue".to_owned(),
            Self::Loaded => "Scan engine available".to_owned(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PolicyTab {
    #[default]
    Passive,
    Active,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: i32,
    pub original_id: String,
    pub name: String,
    pub quality: String,
    pub enabled: bool,
    pub threshold: String,
}

pub fn normalize_threshold(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    THRESHOLDS
        .iter()
        .copied()
        .find(|cand| cand.eq_ignore_ascii_case(trimmed))
}

#[derive(Default)]
pub struct ScannerTool {
    passive: ArchiveControls,
    status: PolicyStatus,
    rules: Vec<Rule>,
    filter: String,
    order: Option<(usize, bool)>,
    display_indices: Vec<usize>,
    focus_rule: Option<usize>,
    dirty: bool,
}

impl ScannerTool {
    pub const NAME: &'static str = "scanner";

    pub fn status(&self) -> &PolicyStatus {
        &self.status
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn filter(&self) -> &str {
        &self.filter
    }

    pub fn dirty(&self) -> bool {
        self.dirty
    }

    pub fn skipped(&self) -> &[RowProblem] {
        &self.passive.skipped
    }

    pub fn visible(&self) -> &[usize] {
        &self.display_indices
    }

    pub fn selected_index(&self) -> Option<usize> {
        self.focus_rule.filter(|&i| i < self.rules.len())
    }

    pub fn selected_rule(&self) -> Option<&Rule> {
        self.selected_index().and_then(|i| self.rules.get(i))
    }

    pub fn select(&mut self, index: Option<usize>) {
        self.focus_rule = index.filter(|&i| i < self.rules.len());
    }

    pub fn mark_unavailable(&mut self, reason: &str) {
        self.rules.clear();
        self.display_indices.clear();
        self.passive.skipped.clear();
        self.focus_rule = None;
        self.dirty = false;
        self.status = PolicyStatus::Unavailable(reason.trim().to_owned());
    }

    pub fn load_fixture_bytes(&mut self, bytes: &[u8]) {
        self.load_result(RuleArchive::parse(bytes));
    }

    pub fn load_result(&mut self, result: Result<RuleArchive, String>) {
        match result {
            Ok(archive) => self.load(archive),
            Err(reason) => self.mark_unavailable(&reason),
        }
    }

    pub fn load(&mut self, archive: RuleArchive) {
        self.rules = archive
            .rows
            .iter()
            .map(|row| {
                let read = |name| {
                    field(row, name)
                        .map(|s| s.trim().to_owned())
                        .unwrap_or_default()
                };
                let original_id = read("id");
                Rule {
                    id: original_id.trim().parse().unwrap_or(-1),
                    original_id,
                    name: read("name"),
                    quality: read("quality"),
                    enabled: read("enabled").eq_ignore_ascii_case("true"),
                    threshold: read("alertThreshold"),
                }
            })
            .collect();
        self.passive.skipped = archive.skipped;
        self.dirty = false;
        self.focus_rule = None;
        self.status = if self.rules.is_empty() {
            PolicyStatus::Empty
        } else {
            PolicyStatus::Loaded
        };
        self.rebuild_order();
    }

    pub fn set_filter(&mut self, query: &str) {
        self.filter = query.to_owned();
        self.rebuild_order();
    }

    pub fn clear_filter(&mut self) {
        self.filter.clear();
        self.rebuild_order();
    }

    pub fn sort_by(&mut self, column: usize) {
        self.order = Some(match self.order {
            Some((prev, desc)) if prev == column => (column, !desc),
            _ => (column, false),
        });
        self.rebuild_order();
    }

    pub fn set_enabled(&mut self, index: usize, enabled: bool) -> bool {
        let Some(rule) = self.rules.get_mut(index) else {
            return false;
        };
        if rule.enabled == enabled {
            return false;
        }
        rule.enabled = enabled;
        self.dirty = true;
        self.rebuild_order();
        true
    }

    pub fn set_threshold(&mut self, index: usize, threshold: &str) -> bool {
        let Some(norm) = normalize_threshold(threshold) else {
            return false;
        };
        let Some(rule) = self.rules.get_mut(index) else {
            return false;
        };
        if rule.threshold == norm {
            return false;
        }
        rule.threshold = norm.to_owned();
        self.dirty = true;
        self.rebuild_order();
        true
    }

    pub fn bulk_enabled(&mut self, enabled: bool) -> usize {
        let mut updated = 0usize;
        for &idx in &self.display_indices {
            if let Some(rule) = self.rules.get_mut(idx)
                && rule.enabled != enabled
            {
                rule.enabled = enabled;
                updated += 1;
            }
        }
        if updated > 0 {
            self.dirty = true;
            self.rebuild_order();
        }
        updated
    }

    pub fn bulk_threshold(&mut self, threshold: &str) -> usize {
        let Some(norm) = normalize_threshold(threshold) else {
            return 0;
        };
        let mut updated = 0usize;
        for &idx in &self.display_indices {
            if let Some(rule) = self.rules.get_mut(idx)
                && rule.threshold != norm
            {
                rule.threshold = norm.to_owned();
                updated += 1;
            }
        }
        if updated > 0 {
            self.dirty = true;
            self.rebuild_order();
        }
        updated
    }

    pub fn summary(&self) -> String {
        match &self.status {
            PolicyStatus::Unloaded | PolicyStatus::Unavailable(_) => self.status.label(),
            PolicyStatus::Empty => "0 of 0 rules enabled (empty catalogue)".to_owned(),
            PolicyStatus::Loaded => {
                let enabled = self.rules.iter().filter(|r| r.enabled).count();
                let total = self.rules.len();
                let shown = self.display_indices.len();
                let mut summary = format!("{enabled} of {total} rules enabled");
                if shown != total {
                    summary.push_str(&format!(", {shown} shown"));
                }
                summary
            }
        }
    }

    fn rebuild_order(&mut self) {
        let query = self.filter.trim().to_lowercase();
        let mut rows: Vec<_> = self
            .rules
            .iter()
            .enumerate()
            .filter_map(|(i, r)| {
                (query.is_empty()
                    || r.name.to_lowercase().contains(&query)
                    || r.quality.to_lowercase().contains(&query)
                    || r.original_id.to_lowercase().contains(&query))
                .then_some(i)
            })
            .collect();
        if let Some((column, descending)) = self.order {
            rows.sort_by(|&a, &b| {
                let (Some(a), Some(b)) = (self.rules.get(a), self.rules.get(b)) else {
                    return std::cmp::Ordering::Equal;
                };
                let order = match column {
                    0 => a.enabled.cmp(&b.enabled),
                    1 => a.id.cmp(&b.id),
                    2 => a.name.cmp(&b.name),
                    3 => a.quality.cmp(&b.quality),
                    _ => a.threshold.cmp(&b.threshold),
                };
                if descending { order.reverse() } else { order }
            });
        }
        self.display_indices = rows;
    }
}

/// Unified local policy catalogue separating global passive/active engine rules from per-task config.
#[derive(Default)]
pub struct PolicyCatalogue {
    pub tab: PolicyTab,
    pub passive: ScannerTool,
    pub active: ActiveScanPanel,
}

impl PolicyCatalogue {
    pub const SCOPE_NOTE: &'static str = "Global scanner policy catalogue (applies across scans; separate from per-task Scan configuration).";

    pub fn load_result(&mut self, tab: PolicyTab, result: Result<RuleArchive, String>) {
        match tab {
            PolicyTab::Passive => self.passive.load_result(result),
            PolicyTab::Active => self.active.load_result(result),
        }
    }

    pub fn active_status(&self) -> &PolicyStatus {
        match self.tab {
            PolicyTab::Passive => self.passive.status(),
            PolicyTab::Active => self.active.status(),
        }
    }

    pub fn active_summary(&self) -> String {
        match self.tab {
            PolicyTab::Passive => self.passive.summary(),
            PolicyTab::Active => self.active.summary(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scanner_tool_loads_passive_rules_filters_and_summarizes() {
        let archive = RuleArchive::parse(
            br#"{"scanners":[
                {"id":"10020","name":"Anti-clickjacking Header","enabled":"true","quality":"release","alertThreshold":"MEDIUM"},
                {"id":"10021","name":"X-Content-Type-Options","enabled":"false","quality":"release","alertThreshold":"OFF"}
            ]}"#,
        )
        .unwrap();
        let mut tool = ScannerTool::default();
        tool.load(archive);
        assert_eq!(tool.rules().len(), 2);
        assert_eq!(tool.visible().len(), 2);
        assert!(tool.summary().contains("1 of 2"));
    }

    #[test]
    fn switching_between_offline_and_empty_fixtures_differs_and_clears_selection() {
        let mut tool = ScannerTool::default();
        tool.load_fixture_bytes(
            br#"{"scanners":[
                {"id":"10020","name":"Anti-clickjacking Header","enabled":"true","quality":"release","alertThreshold":"MEDIUM"}
            ]}"#,
        );
        tool.select(Some(0));
        assert!(tool.selected_rule().is_some());

        tool.mark_unavailable("ZAP service offline");
        assert_eq!(
            tool.status(),
            &PolicyStatus::Unavailable("ZAP service offline".into())
        );
        assert!(!tool.status().is_available());
        assert_eq!(tool.selected_rule(), None);
        let offline_summary = tool.summary();

        tool.select(Some(0));
        assert_eq!(tool.selected_rule(), None);

        tool.load_fixture_bytes(br#"{"scanners":[]}"#);
        assert_eq!(tool.status(), &PolicyStatus::Empty);
        assert!(tool.status().is_available());
        assert_eq!(tool.selected_rule(), None);
        assert_ne!(offline_summary, tool.summary());
    }
}
