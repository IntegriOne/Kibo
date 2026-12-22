//! Read previously saved alert pages in order and filter to the requested site.
//! The caller supplies a local archive. This module has no external service client.
use crate::core::http_service::HttpService;
use serde_json::Value;

pub const NEEDS_GATE: u32 = 3;
const WHOLE: usize = 100_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedRow {
    pub position: i64,
    pub reason: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadReport {
    pub alerts: Vec<Value>,
    pub malformed: Vec<MalformedRow>,
}

pub struct IndexImport {
    pub index: SavedIndex,
    pub imported: usize,
    pub malformed: Vec<MalformedRow>,
}

pub struct Page {
    pub ids: Vec<i64>,
    pub last: i64,
    pub top: i64,
}
pub trait Archive {
    type Error;
    fn version(&self) -> u32;
    fn legacy(&self, base: &str, limit: usize) -> Result<Vec<Value>, Self::Error>;
    fn page_after(&self, last: i64, base: &str) -> Result<Page, Self::Error>;
    fn record(&self, id: i64) -> Result<Option<Value>, Self::Error>;
}
/// Local export indexed by its original alert numbers. Gaps in the index
/// need no placeholder records and cost no extra reads.
pub struct SavedIndex {
    pub version: u32,
    pub page_size: std::num::NonZeroUsize,
    pub records: std::collections::BTreeMap<i64, Value>,
}

impl SavedIndex {
    /// Adapt a JSON export (array, `{alerts: [...]}`, `{site: [{alerts: [...]}]}`, sparse
    /// ID-keyed object, or JSONL lines) to `SavedIndex`, preserving original alert IDs and gaps.
    pub fn from_json_str(
        version: u32,
        page_size: std::num::NonZeroUsize,
        raw: &str,
    ) -> IndexImport {
        let mut records = std::collections::BTreeMap::new();
        let mut malformed = Vec::new();
        let mut imported = 0usize;

        if let Ok(root) = serde_json::from_str::<Value>(raw) {
            match root {
                Value::Array(items) => {
                    ingest_list(items, &mut records, &mut malformed, &mut imported);
                }
                Value::Object(map) => {
                    if let Some(Value::Array(items)) = map.get("alerts") {
                        ingest_list(items.clone(), &mut records, &mut malformed, &mut imported);
                    } else if let Some(Value::Array(sites)) = map.get("site") {
                        for site in sites {
                            if let Some(Value::Array(items)) = site.get("alerts") {
                                ingest_list(
                                    items.clone(),
                                    &mut records,
                                    &mut malformed,
                                    &mut imported,
                                );
                            }
                        }
                    } else {
                        for (k, value) in map {
                            let Ok(id) = k.trim().parse::<i64>() else {
                                malformed.push(MalformedRow {
                                    position: -1,
                                    reason: "non-numeric alert id key",
                                });
                                continue;
                            };
                            if id < 0 {
                                malformed.push(MalformedRow {
                                    position: id,
                                    reason: "negative alert id",
                                });
                                continue;
                            }
                            if value.is_null() {
                                continue;
                            }
                            if !is_valid_alert_object(&value) {
                                malformed.push(MalformedRow {
                                    position: id,
                                    reason: "malformed alert object or url",
                                });
                                continue;
                            }
                            if records.insert(id, value).is_none() {
                                imported += 1;
                            }
                        }
                    }
                }
                _ => malformed.push(MalformedRow {
                    position: 0,
                    reason: "unsupported JSON export root",
                }),
            }
        } else {
            let mut next_fallback = 0i64;
            for (line_no, line) in raw.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
                    malformed.push(MalformedRow {
                        position: line_no as i64,
                        reason: "invalid JSON line",
                    });
                    continue;
                };
                if !ingest_item(
                    line_no,
                    value,
                    &mut next_fallback,
                    &mut records,
                    &mut malformed,
                ) {
                    continue;
                }
                imported += 1;
            }
        }

        IndexImport {
            index: Self {
                version,
                page_size,
                records,
            },
            imported,
            malformed,
        }
    }
}

fn is_valid_alert_object(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    !matches!(obj.get("url"), Some(url) if !url.is_null() && !url.is_string())
}

fn extract_id(value: &Value) -> Result<Option<i64>, &'static str> {
    let raw = value.get("id").or_else(|| value.get("alertId"));
    match raw {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(id) if id >= 0 => Ok(Some(id)),
            _ => Err("invalid or negative numeric alert id"),
        },
        Some(Value::String(s)) => match s.trim().parse::<i64>() {
            Ok(id) if id >= 0 => Ok(Some(id)),
            _ => Err("unparseable alert id string"),
        },
        _ => Err("unsupported alert id type"),
    }
}

fn ingest_item(
    pos: usize,
    value: Value,
    next_fallback: &mut i64,
    records: &mut std::collections::BTreeMap<i64, Value>,
    malformed: &mut Vec<MalformedRow>,
) -> bool {
    if value.is_null() {
        return false;
    }
    if !is_valid_alert_object(&value) {
        malformed.push(MalformedRow {
            position: pos as i64,
            reason: "malformed alert object or url",
        });
        return false;
    }
    let id = match extract_id(&value) {
        Ok(Some(id)) => {
            *next_fallback = (*next_fallback).max(id.saturating_add(1));
            id
        }
        Ok(None) => {
            let assigned = *next_fallback;
            *next_fallback = assigned.saturating_add(1);
            assigned
        }
        Err(reason) => {
            malformed.push(MalformedRow {
                position: pos as i64,
                reason,
            });
            return false;
        }
    };
    if records.contains_key(&id) {
        malformed.push(MalformedRow {
            position: id,
            reason: "duplicate alert id",
        });
        return false;
    }
    records.insert(id, value);
    true
}

fn ingest_list(
    items: Vec<Value>,
    records: &mut std::collections::BTreeMap<i64, Value>,
    malformed: &mut Vec<MalformedRow>,
    imported: &mut usize,
) {
    let mut next_fallback = 0i64;
    for (idx, item) in items.into_iter().enumerate() {
        if ingest_item(idx, item, &mut next_fallback, records, malformed) {
            *imported += 1;
        }
    }
}
impl Archive for SavedIndex {
    type Error = std::convert::Infallible;
    fn version(&self) -> u32 {
        self.version
    }
    fn legacy(&self, base: &str, limit: usize) -> Result<Vec<Value>, Self::Error> {
        let filter = AlertFeed::new(base);
        Ok(self
            .records
            .values()
            .filter(|r| !r.is_null() && filter.accepts(r))
            .take(limit)
            .cloned()
            .collect())
    }
    fn page_after(&self, last: i64, _base: &str) -> Result<Page, Self::Error> {
        use std::ops::Bound::{Excluded, Unbounded};
        let top = self.records.last_key_value().map_or(-1, |(&id, _)| id);
        let ids: Vec<_> = self
            .records
            .range((Excluded(last), Unbounded))
            .take(self.page_size.get())
            .map(|(&id, _)| id)
            .collect();
        Ok(Page {
            last: ids.last().copied().unwrap_or(last),
            top,
            ids,
        })
    }
    fn record(&self, id: i64) -> Result<Option<Value>, Self::Error> {
        Ok(self.records.get(&id).cloned())
    }
}
enum Filter {
    All,
    Site(HttpService),
    Prefix,
}
pub struct AlertFeed {
    base: String,
    filter: Filter,
    last: i64,
    more: bool,
}
impl AlertFeed {
    pub fn new(base: impl Into<String>) -> Self {
        let base = base.into();
        let filter = match base.parse::<HttpService>() {
            Err(_) => Filter::All,
            Ok(site) if names_site(&base) => Filter::Site(site),
            Ok(_) => Filter::Prefix,
        };
        Self {
            base,
            filter,
            last: -1,
            more: false,
        }
    }
    pub fn more(&self) -> bool {
        self.more
    }
    pub fn on_site(&self, url: Option<&str>) -> bool {
        match &self.filter {
            Filter::All => true,
            Filter::Site(site) => {
                url.and_then(|s| s.parse::<HttpService>().ok()).as_ref() == Some(site)
            }
            Filter::Prefix => url.is_some_and(|s| s.starts_with(&self.base)),
        }
    }
    fn accepts(&self, record: &Value) -> bool {
        self.on_site(record.get("url").and_then(Value::as_str))
    }
    /// Advance only after every record in a page has been read. A missing
    /// record is a deletion, while an I/O error must leave this page retryable.
    pub fn next<A: Archive>(&mut self, archive: &A) -> Result<Vec<Value>, A::Error> {
        Ok(self.next_checked(archive)?.alerts)
    }

    /// Like [`Self::next`], while also reporting malformed rows in the archive page without
    /// advancing `last` if any `archive` read returns `Err`.
    pub fn next_checked<A: Archive>(&mut self, archive: &A) -> Result<ReadReport, A::Error> {
        self.more = false;
        let mut malformed = Vec::new();
        if archive.version() < NEEDS_GATE {
            let rows = archive.legacy(&self.base, WHOLE)?;
            let mut accepted = Vec::new();
            for (pos, row) in rows.into_iter().take(WHOLE).enumerate() {
                if row.is_null() {
                    continue;
                }
                if !is_valid_alert_object(&row) {
                    malformed.push(MalformedRow {
                        position: pos as i64,
                        reason: "malformed alert object or url",
                    });
                    continue;
                }
                if self.accepts(&row) {
                    accepted.push(row);
                }
            }
            return Ok(ReadReport {
                alerts: accepted,
                malformed,
            });
        }
        let mut cursor = self.last;
        let mut page = archive.page_after(cursor, &self.base)?;
        if page.top < cursor {
            cursor = -1;
            page = archive.page_after(cursor, &self.base)?;
        }
        let mut records = vec![];
        for id in page.ids {
            if let Some(alert) = archive.record(id)? {
                if alert.is_null() {
                    continue;
                }
                if !is_valid_alert_object(&alert) {
                    malformed.push(MalformedRow {
                        position: id,
                        reason: "malformed alert object or url",
                    });
                    continue;
                }
                if self.accepts(&alert) {
                    records.push(alert);
                }
            }
        }
        self.more = page.last > cursor && page.last < page.top;
        self.last = cursor.max(page.last);
        Ok(ReadReport {
            alerts: records,
            malformed,
        })
    }
}
fn names_site(address: &str) -> bool {
    let authority = address.split_once("://").map_or(address, |(_, tail)| tail);
    authority
        .split_once('/')
        .is_none_or(|(_, tail)| tail.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;
    use std::num::NonZeroUsize;

    struct MockArchive {
        version: u32,
        page_size: usize,
        alerts: RefCell<std::collections::BTreeMap<i64, Value>>,
        fail_on_id: RefCell<Option<i64>>,
    }

    impl MockArchive {
        fn new(version: u32, page_size: usize) -> Self {
            Self {
                version,
                page_size: page_size.max(1),
                alerts: RefCell::new(std::collections::BTreeMap::new()),
                fail_on_id: RefCell::new(None),
            }
        }

        fn insert(&self, id: i64, url: &str) {
            self.alerts
                .borrow_mut()
                .insert(id, json!({ "id": id, "url": url, "name": "Finding" }));
        }
    }

    impl Archive for MockArchive {
        type Error = &'static str;

        fn version(&self) -> u32 {
            self.version
        }

        fn legacy(&self, _base: &str, limit: usize) -> Result<Vec<Value>, Self::Error> {
            Ok(self.alerts.borrow().values().take(limit).cloned().collect())
        }

        fn page_after(&self, last: i64, _base: &str) -> Result<Page, Self::Error> {
            use std::ops::Bound::{Excluded, Unbounded};
            let map = self.alerts.borrow();
            let top = map.last_key_value().map_or(-1, |(&id, _)| id);
            let ids: Vec<i64> = map
                .range((Excluded(last), Unbounded))
                .take(self.page_size)
                .map(|(&id, _)| id)
                .collect();
            Ok(Page {
                last: ids.last().copied().unwrap_or(last),
                top,
                ids,
            })
        }

        fn record(&self, id: i64) -> Result<Option<Value>, Self::Error> {
            if *self.fail_on_id.borrow() == Some(id) {
                return Err("transient read failure");
            }
            Ok(self.alerts.borrow().get(&id).cloned())
        }
    }

    #[test]
    fn malformed_json_and_out_of_order_ids_are_handled_safely() {
        let pz = NonZeroUsize::new(2).unwrap();
        let raw = r#"[
            {"id": 7, "url": "http://app.test/7"},
            {"id": -1, "url": "http://app.test/bad"},
            "not-an-object",
            {"id": 2, "url": "http://app.test/2"},
            {"id": 7, "url": "http://app.test/dup"},
            {"id": 0, "url": "http://app.test/0"}
        ]"#;
        let imported = SavedIndex::from_json_str(NEEDS_GATE, pz, raw);
        assert_eq!(imported.imported, 3);
        assert_eq!(imported.malformed.len(), 3);
        let keys: Vec<i64> = imported.index.records.keys().copied().collect();
        assert_eq!(keys, vec![0, 2, 7]);

        let jsonl = "{\"id\": 9, \"url\": \"http://app.test/9\"}\n{broken\n{\"id\": 4, \"url\": \"http://app.test/4\"}\n";
        let line_import = SavedIndex::from_json_str(NEEDS_GATE, pz, jsonl);
        assert_eq!(line_import.imported, 2);
        assert_eq!(line_import.malformed.len(), 1);
        assert_eq!(
            line_import
                .index
                .records
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![4, 9]
        );
    }

    #[test]
    fn pagination_deletions_and_site_filter_match_rust_contract() {
        let pz = NonZeroUsize::new(3).unwrap();
        let raw = r#"[
            {"id": 0, "url": "http://10.0.0.1/admin"},
            {"id": 1, "url": "http://10.0.0.10/admin"},
            {"id": 2, "url": "http://10.0.0.1:8080/admin"},
            {"id": 3, "url": "http://10.0.0.1:80/admin"},
            {"id": 4, "url": "http://10.0.0.1/admin/users/1"}
        ]"#;
        let mut import = SavedIndex::from_json_str(NEEDS_GATE, pz, raw);
        // Simulate deletion of id 1 after listing
        import.index.records.remove(&1);

        let mut site_feed = AlertFeed::new("http://10.0.0.1");
        let mut got = Vec::new();
        loop {
            let batch = site_feed.next(&import.index).unwrap();
            got.extend(batch.into_iter().map(|v| v["id"].as_i64().unwrap()));
            if !site_feed.more() {
                break;
            }
        }
        assert_eq!(got, vec![0, 3, 4]);

        let mut prefix_feed = AlertFeed::new("http://10.0.0.1/admin/users");
        let mut prefix_got = Vec::new();
        loop {
            let batch = prefix_feed.next(&import.index).unwrap();
            prefix_got.extend(batch.into_iter().map(|v| v["id"].as_i64().unwrap()));
            if !prefix_feed.more() {
                break;
            }
        }
        assert_eq!(prefix_got, vec![4]);
    }

    #[test]
    fn cursor_resets_on_restart_and_failed_page_retries_in_full() {
        let archive = MockArchive::new(NEEDS_GATE, 3);
        archive.insert(0, "http://app.test/0");
        archive.insert(1, "http://app.test/1");
        archive.insert(2, "http://app.test/2");

        let mut feed = AlertFeed::new("");
        *archive.fail_on_id.borrow_mut() = Some(1);
        assert!(feed.next(&archive).is_err());

        // Clear failure: entire page (0, 1, 2) must be re-read because cursor did not advance.
        *archive.fail_on_id.borrow_mut() = None;
        let page1 = feed.next(&archive).unwrap();
        assert_eq!(
            page1
                .iter()
                .map(|v| v["id"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        assert!(!feed.more());

        // Engine restarts with smaller top -> cursor resets to -1
        archive.alerts.borrow_mut().clear();
        archive.insert(0, "http://app.test/new");
        let restarted = feed.next(&archive).unwrap();
        assert_eq!(restarted.len(), 1);
        assert_eq!(restarted[0]["url"], "http://app.test/new");
    }

    #[test]
    fn legacy_gate_reads_whole_listing_and_filters_site() {
        let archive = MockArchive::new(NEEDS_GATE - 1, 10);
        archive.insert(0, "http://10.0.0.1/a");
        archive.insert(1, "http://10.0.0.10/b");
        let mut feed = AlertFeed::new("http://10.0.0.1");
        let first = feed.next(&archive).unwrap();
        assert!(!feed.more());
        assert_eq!(first.len(), 1);
        assert_eq!(first[0]["id"], 0);
    }
}
