//! Read-only and local policy archive from scanner.ActiveScanPanel.

use super::scanner_tool::{ArchiveControls, PolicyStatus, normalize_threshold};
use crate::engine::rust_scanner::{RowProblem, RuleArchive, field};

pub const STRENGTHS: [&str; 5] = ["DEFAULT", "LOW", "MEDIUM", "HIGH", "INSANE"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub strength: String,
    pub threshold: String,
}

pub fn normalize_strength(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    STRENGTHS
        .iter()
        .copied()
        .find(|cand| cand.eq_ignore_ascii_case(trimmed))
}

#[derive(Default)]
pub struct ActiveScanPanel {
    source: ArchiveControls,
    status: PolicyStatus,
    rules: Vec<Rule>,
    filter: String,
    display_indices: Vec<usize>,
    selected: Option<usize>,
    dirty: bool,
}

impl ActiveScanPanel {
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

    pub fn visible(&self) -> &[usize] {
        &self.display_indices
    }

    pub fn skipped(&self) -> &[RowProblem] {
        &self.source.skipped
    }

    pub fn selected_index(&self) -> Option<usize> {
        self.selected.filter(|&i| i < self.rules.len())
    }

    pub fn selected_rule(&self) -> Option<&Rule> {
        self.selected_index().and_then(|i| self.rules.get(i))
    }

    pub fn select(&mut self, index: Option<usize>) {
        self.selected = index.filter(|&i| i < self.rules.len());
    }

    pub fn mark_unavailable(&mut self, reason: &str) {
        self.rules.clear();
        self.display_indices.clear();
        self.source.skipped.clear();
        self.selected = None;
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
                Rule {
                    id: read("id"),
                    name: read("name"),
                    enabled: read("enabled").eq_ignore_ascii_case("true"),
                    strength: read("attackStrength"),
                    threshold: read("alertThreshold"),
                }
            })
            .collect();
        self.selected = None;
        self.dirty = false;
        self.source.skipped = archive.skipped;
        self.status = if self.rules.is_empty() {
            PolicyStatus::Empty
        } else {
            PolicyStatus::Loaded
        };
        self.rebuild_filter();
    }

    pub fn set_filter(&mut self, query: &str) {
        self.filter = query.to_owned();
        self.rebuild_filter();
    }

    pub fn clear_filter(&mut self) {
        self.filter.clear();
        self.rebuild_filter();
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
        true
    }

    pub fn set_strength(&mut self, index: usize, strength: &str) -> bool {
        let Some(norm) = normalize_strength(strength) else {
            return false;
        };
        let Some(rule) = self.rules.get_mut(index) else {
            return false;
        };
        if rule.strength == norm {
            return false;
        }
        rule.strength = norm.to_owned();
        self.dirty = true;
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
        }
        updated
    }

    pub fn summary(&self) -> String {
        match &self.status {
            PolicyStatus::Unloaded | PolicyStatus::Unavailable(_) => self.status.label(),
            PolicyStatus::Empty | PolicyStatus::Loaded => {
                let enabled = self.rules.iter().filter(|rule| rule.enabled).count();
                let total = self.rules.len();
                let mut text = format!("{enabled} of {total} active rules enabled");
                if self.display_indices.len() != total {
                    text.push_str(&format!(", {} shown", self.display_indices.len()));
                }
                text
            }
        }
    }

    fn rebuild_filter(&mut self) {
        let query = self.filter.trim().to_lowercase();
        self.display_indices = self
            .rules
            .iter()
            .enumerate()
            .filter_map(|(i, rule)| {
                (query.is_empty()
                    || rule.name.to_lowercase().contains(&query)
                    || rule.id.to_lowercase().contains(&query))
                .then_some(i)
            })
            .collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_scan_panel_loads_rules_and_summarizes_enabled_count() {
        let archive = RuleArchive::parse(
            br#"{"scanners":[
                {"id":"40012","name":"XSS","enabled":"true","attackStrength":"MEDIUM","alertThreshold":"DEFAULT"},
                {"id":"40018","name":"SQLi","enabled":"false","attackStrength":"HIGH","alertThreshold":"LOW"}
            ]}"#,
        )
        .unwrap();
        let mut panel = ActiveScanPanel::default();
        panel.load(archive);
        assert_eq!(panel.rules().len(), 2);
        assert_eq!(panel.summary(), "1 of 2 active rules enabled");
    }

    #[test]
    fn active_panel_distinguishes_offline_and_empty_and_clears_selection() {
        let mut panel = ActiveScanPanel::default();
        panel.load_fixture_bytes(
            br#"{"scanners":[
                {"id":"40012","name":"XSS","enabled":"true","attackStrength":"MEDIUM","alertThreshold":"DEFAULT"}
            ]}"#,
        );
        panel.select(Some(0));
        assert!(panel.selected_rule().is_some());

        panel.mark_unavailable("Offline adapter");
        assert!(!panel.status().is_available());
        assert_eq!(panel.selected_rule(), None);

        panel.load_fixture_bytes(br#"{"scanners":[]}"#);
        assert_eq!(panel.status(), &PolicyStatus::Empty);
        assert!(panel.status().is_available());
        assert_eq!(panel.selected_rule(), None);
        assert_eq!(panel.summary(), "0 of 0 active rules enabled");
    }
}
