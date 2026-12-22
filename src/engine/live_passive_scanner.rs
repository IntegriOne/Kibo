//! Incremental review of saved passive alerts from LivePassiveScanner.
use super::{
    alert_feed::{AlertFeed, MalformedRow, SavedIndex},
    rust_scanner::{SavedAlerts, field},
};
use crate::core::issue::Issue;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub const SOURCE: &str = "Live audit";

#[derive(Default)]
pub struct Review {
    pub issues: Vec<Issue>,
    pub malformed: Vec<MalformedRow>,
    pub duplicates: usize,
    pub unmapped: usize,
    pub more: bool,
}

pub struct LivePassiveScanner {
    enabled: bool,
    archive_id: Option<String>,
    archive_version: Option<u32>,
    feed: AlertFeed,
    seen: HashSet<String>,
    last_id: Option<i64>,
}

impl Default for LivePassiveScanner {
    fn default() -> Self {
        Self {
            enabled: false,
            archive_id: None,
            archive_version: None,
            feed: AlertFeed::new(""),
            seen: HashSet::new(),
            last_id: None,
        }
    }
}

impl LivePassiveScanner {
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }
    pub fn has_more(&self) -> bool {
        self.feed.more()
    }
    pub fn seen_count(&self) -> usize {
        self.seen.len()
    }

    pub fn reset(&mut self) {
        self.seen.clear();
        self.archive_id = None;
        self.archive_version = None;
        self.last_id = None;
        self.feed = AlertFeed::new("");
    }

    /// Use a new archive ID when the input is replaced. Appending or deleting
    /// tail rows in the same snapshot preserves deduplication across pause/resume
    /// and page boundaries. The page budget yields between batches.
    pub fn review(
        &mut self,
        archive_id: &str,
        index: &SavedIndex,
        messages: &HashMap<String, Value>,
        page_budget: std::num::NonZeroUsize,
    ) -> Review {
        let mut result = Review::default();
        if !self.enabled {
            return result;
        }
        let top = index.records.last_key_value().map(|(&id, _)| id);
        let replaced = self.archive_id.as_deref() != Some(archive_id)
            || self.archive_version.is_some_and(|v| v != index.version);
        if replaced {
            self.reset();
            self.archive_id = Some(archive_id.to_owned());
            self.archive_version = Some(index.version);
        }
        self.last_id = top;
        let mut mapper = SavedAlerts::new(messages);
        for _ in 0..page_budget.get() {
            let page = self
                .feed
                .next_checked(index)
                .unwrap_or_else(|never| match never {});
            result.malformed.extend(page.malformed);
            for row in page.alerts {
                let alert_id = field(&row, "id")
                    .or_else(|| field(&row, "alertId"))
                    .map(|id| id.trim().to_owned())
                    .filter(|id| !id.is_empty());
                if let Some(id) = alert_id {
                    if !self.seen.insert(id) {
                        result.duplicates += 1;
                        continue;
                    }
                }
                if let Some(mut issue) = mapper.map_alert(&row) {
                    issue.set_source(SOURCE);
                    result.issues.push(issue);
                } else {
                    result.unmapped += 1;
                }
            }
            result.more = self.feed.more();
            if !result.more {
                break;
            }
        }
        result
    }

    /// Polls any `alert_feed::Archive` (including a live `ZapApiClient`) while preserving
    /// deduplication across pause/resume cycles.
    pub fn poll_live<A: super::alert_feed::Archive>(
        &mut self,
        archive: &A,
        messages: &HashMap<String, Value>,
        page_budget: std::num::NonZeroUsize,
    ) -> Result<Review, A::Error> {
        let mut result = Review::default();
        if !self.enabled {
            return Ok(result);
        }
        let mut mapper = SavedAlerts::new(messages);
        for _ in 0..page_budget.get() {
            let page = self.feed.next_checked(archive)?;
            result.malformed.extend(page.malformed);
            for row in page.alerts {
                let alert_id = field(&row, "id")
                    .or_else(|| field(&row, "alertId"))
                    .map(|id| id.trim().to_owned())
                    .filter(|id| !id.is_empty());
                if let Some(id) = alert_id {
                    if !self.seen.insert(id) {
                        result.duplicates += 1;
                        continue;
                    }
                }
                if let Some(mut issue) = mapper.map_alert(&row) {
                    issue.set_source(SOURCE);
                    result.issues.push(issue);
                } else {
                    result.unmapped += 1;
                }
            }
            result.more = self.feed.more();
            if !result.more {
                break;
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroUsize;

    #[test]
    fn live_passive_scanner_deduplicates_across_pause_and_resume() {
        let pz = NonZeroUsize::new(2).unwrap();
        let mut index = SavedIndex::from_json_str(
            3,
            pz,
            r#"[{"id":"1","url":"http://app.test/a","name":"Header Missing","risk":"Low","confidence":"Medium"}]"#,
        )
        .index;
        let msgs = HashMap::new();
        let mut scanner = LivePassiveScanner::default();
        assert!(scanner.review("run-1", &index, &msgs, pz).issues.is_empty());

        scanner.set_enabled(true);
        let first = scanner.review("run-1", &index, &msgs, pz);
        assert_eq!(first.issues.len(), 1);
        assert_eq!(scanner.seen_count(), 1);

        // Pause, add a second alert, resume -> only the new alert is emitted
        scanner.set_enabled(false);
        index.records.insert(
            2,
            serde_json::json!({"id":"2","url":"http://app.test/b","name":"Cookie Flag","risk":"Medium","confidence":"High"}),
        );
        scanner.set_enabled(true);
        let second = scanner.review("run-1", &index, &msgs, pz);
        assert_eq!(second.issues.len(), 1);
        assert_eq!(scanner.seen_count(), 2);
    }
}
