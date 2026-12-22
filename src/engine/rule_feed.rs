//! Local decoder for recorded rule-progress pages from engine.RuleFeed.
use crate::core::rule_progress::{self, RuleProgress};
use serde::{Deserialize, Deserializer};
use std::collections::BTreeMap;

pub const NEEDS_GATE: u32 = 4;
const ROUNDS: usize = 40;

fn null_or_default<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct RuleSteps {
    pub names: Option<String>,
    pub addresses: Option<String>,
    pub steps: Option<String>,
    pub rules: Option<String>,
    #[serde(deserialize_with = "null_or_default")]
    pub next: usize,
    #[serde(deserialize_with = "null_or_default")]
    pub more: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MalformedRecord {
    pub cursor: usize,
    pub reason: &'static str,
    pub sample: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullReport {
    pub consumed: usize,
    pub malformed: Vec<MalformedRecord>,
}

pub trait RuleArchive {
    type Error;
    fn version(&self) -> u32;
    fn steps(
        &mut self,
        task: &str,
        next: usize,
        names: usize,
        addresses: usize,
    ) -> Result<RuleSteps, Self::Error>;
}

/// Offline progress archive loaded from exported JSON pages (`[RuleSteps, ...]` or a single
/// object) supporting sparse/older exports with missing or null fields.
#[derive(Clone, Debug, Default)]
pub struct SavedRuleArchive {
    pub version: u32,
    pub pages: BTreeMap<usize, RuleSteps>,
}

impl SavedRuleArchive {
    pub fn from_json_str(
        version: u32,
        json: &str,
    ) -> Result<(Self, Vec<MalformedRecord>), serde_json::Error> {
        let root: serde_json::Value = serde_json::from_str(json)?;
        let mut archive = Self {
            version,
            pages: BTreeMap::new(),
        };
        let mut malformed = Vec::new();
        let items = match root {
            serde_json::Value::Array(items) => items,
            other => vec![other],
        };
        let mut cursor = 0usize;
        for (idx, item) in items.into_iter().enumerate() {
            match serde_json::from_value::<RuleSteps>(item) {
                Ok(page) => {
                    let next = page.next;
                    archive.pages.insert(cursor, page);
                    cursor = if next > cursor { next } else { cursor + 1 };
                }
                Err(err) => {
                    malformed.push(MalformedRecord {
                        cursor: idx,
                        reason: "malformed rule-progress page",
                        sample: err.to_string(),
                    });
                }
            }
        }
        Ok((archive, malformed))
    }
}

impl RuleArchive for SavedRuleArchive {
    type Error = &'static str;

    fn version(&self) -> u32 {
        self.version
    }

    fn steps(
        &mut self,
        _task: &str,
        next: usize,
        _names: usize,
        _addresses: usize,
    ) -> Result<RuleSteps, Self::Error> {
        self.pages
            .get(&next)
            .cloned()
            .ok_or("no rule-progress page at requested cursor")
    }
}

#[derive(Default)]
pub struct RuleFeed {
    names: Vec<String>,
    addresses: Vec<String>,
    next: usize,
}
impl RuleFeed {
    /// Decode a complete local progress export before merging anything into the task.
    pub fn merge_export(json: &str, previous: &str, origins: &[String]) -> Result<String, String> {
        let (mut archive, bad) =
            SavedRuleArchive::from_json_str(NEEDS_GATE, json).map_err(|e| e.to_string())?;
        if archive.pages.is_empty() || !bad.is_empty() {
            return Err("Invalid rule progress export".into());
        }
        let mut progress = RuleProgress::default();
        let mut feed = Self::default();
        for page in archive.pages.values_mut() {
            let (_, malformed) = feed.take_checked(page, &mut progress);
            if !malformed.is_empty() {
                return Err("Invalid rule or address in progress export".into());
            }
        }
        if !progress.known()
            || archive
                .pages
                .values()
                .next_back()
                .is_some_and(|page| page.more)
        {
            return Err("Incomplete rule progress export".into());
        }
        let export = progress.save();
        let mut merged = RuleProgress::default();
        merged.load(previous);
        for line in export.lines() {
            if let Some(row) = line
                .strip_prefix("A\t")
                .or_else(|| line.strip_prefix("R\t"))
            {
                let url = row.split('\t').next().unwrap_or_default();
                if !origins.contains(&rule_progress::site(url)) {
                    return Err("Rule progress belongs to another site".into());
                }
            }
        }
        merged.load(&export);
        Ok(merged.save())
    }

    pub fn cursor(&self) -> (usize, usize, usize) {
        (self.next, self.names.len(), self.addresses.len())
    }
    pub fn pull_archive<A: RuleArchive>(
        &mut self,
        archive: &mut A,
        task: &str,
        into: &mut RuleProgress,
    ) -> Result<PullReport, A::Error> {
        let version = archive.version();
        if version < NEEDS_GATE || task.trim().is_empty() {
            return Ok(PullReport {
                consumed: 0,
                malformed: Vec::new(),
            });
        }
        let mut consumed = 0;
        let mut malformed = Vec::new();
        for _ in 0..ROUNDS {
            let (next, names, addresses) = self.cursor();
            let page = archive.steps(task, next, names, addresses)?;
            let (_, mut page_issues) = self.take_checked(&page, into);
            malformed.append(&mut page_issues);
            consumed += 1;
            if !page.more {
                break;
            }
        }
        Ok(PullReport {
            consumed,
            malformed,
        })
    }
    /// Consume at most forty pages in one UI update. A later call continues
    /// at the first unread page even if the archive reader returned an error.
    pub fn pull<E>(
        &mut self,
        version: u32,
        task: &str,
        into: &mut RuleProgress,
        mut read: impl FnMut(&str, usize, usize, usize) -> Result<RuleSteps, E>,
    ) -> Result<usize, E> {
        if version < NEEDS_GATE || task.trim().is_empty() {
            return Ok(0);
        }
        let mut consumed = 0;
        for _ in 0..ROUNDS {
            let (next, names, addresses) = self.cursor();
            let page = read(task, next, names, addresses)?;
            self.take(&page, into);
            consumed += 1;
            if !page.more {
                break;
            }
        }
        Ok(consumed)
    }
    pub fn take(&mut self, page: &RuleSteps, into: &mut RuleProgress) -> usize {
        self.take_checked(page, into).0
    }
    pub fn take_checked(
        &mut self,
        page: &RuleSteps,
        into: &mut RuleProgress,
    ) -> (usize, Vec<MalformedRecord>) {
        let page_cursor = self.next;
        let mut malformed = Vec::new();
        if let Some(names) = &page.names {
            self.names.extend(names.lines().map(str::to_owned));
        }
        if let Some(addresses) = &page.addresses {
            self.addresses.extend(addresses.lines().map(str::to_owned));
        }
        for run in page.steps.as_deref().unwrap_or_default().split(';') {
            if run.is_empty() {
                continue;
            }
            let Some((rule, addresses)) = run.split_once(':') else {
                malformed.push(MalformedRecord {
                    cursor: page_cursor,
                    reason: "step run missing ':' separator",
                    sample: run.to_owned(),
                });
                continue;
            };
            let Ok(rule_idx) = rule.parse::<usize>() else {
                malformed.push(MalformedRecord {
                    cursor: page_cursor,
                    reason: "invalid rule index",
                    sample: run.to_owned(),
                });
                continue;
            };
            let Some(name) = self.names.get(rule_idx) else {
                malformed.push(MalformedRecord {
                    cursor: page_cursor,
                    reason: "rule index out of range",
                    sample: run.to_owned(),
                });
                continue;
            };
            for address in addresses.split(',') {
                if address.is_empty() {
                    continue;
                }
                let Ok(index) = address.parse::<i32>() else {
                    malformed.push(MalformedRecord {
                        cursor: page_cursor,
                        reason: "invalid address index",
                        sample: address.to_owned(),
                    });
                    break;
                };
                match usize::try_from(index)
                    .ok()
                    .and_then(|i| self.addresses.get(i))
                {
                    Some(url) => into.started(name, url),
                    None => malformed.push(MalformedRecord {
                        cursor: page_cursor,
                        reason: "address index out of range",
                        sample: address.to_owned(),
                    }),
                }
            }
        }
        let mut rules = Vec::new();
        for line in page.rules.as_deref().unwrap_or_default().lines() {
            if line.trim().is_empty() {
                continue;
            }
            match rule_progress::rule(line) {
                Some(parsed) => rules.push(parsed),
                None => malformed.push(MalformedRecord {
                    cursor: page_cursor,
                    reason: "malformed rule summary line",
                    sample: line.to_owned(),
                }),
            }
        }
        if !rules.is_empty() {
            into.rules(rules);
        }
        self.next = page.next;
        (self.next, malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_fields_and_older_gate_are_handled_safely() {
        let json = r#"[
            {"names": null, "addresses": null, "steps": null, "rules": null, "next": null, "more": null}
        ]"#;
        let (mut archive, malformed) = SavedRuleArchive::from_json_str(NEEDS_GATE, json).unwrap();
        assert!(malformed.is_empty());

        let mut feed = RuleFeed::default();
        let mut progress = RuleProgress::default();
        let report = feed
            .pull_archive(&mut archive, "scan-1", &mut progress)
            .unwrap();
        assert_eq!(report.consumed, 1);
        assert!(report.malformed.is_empty());
        assert_eq!(feed.cursor(), (0, 0, 0));

        // Gate older than NEEDS_GATE or blank task does not read anything
        let mut old_archive = SavedRuleArchive {
            version: NEEDS_GATE - 1,
            pages: BTreeMap::new(),
        };
        let old_report = feed
            .pull_archive(&mut old_archive, "scan-1", &mut progress)
            .unwrap();
        assert_eq!(old_report.consumed, 0);
        let blank_report = feed
            .pull_archive(&mut archive, "   ", &mut progress)
            .unwrap();
        assert_eq!(blank_report.consumed, 0);
    }

    #[test]
    fn multi_page_archive_preserves_index_consistency_and_records_malformed_runs() {
        let json = r#"[
            {
                "names": "SQLi\nXSS",
                "addresses": "http://app.test/a\nhttp://app.test/b",
                "steps": "0:0,1;bad_run;99:0;1:99",
                "next": 1,
                "more": true
            },
            {
                "names": "SSRF",
                "addresses": "http://app.test/c",
                "steps": "2:0,2;1:1",
                "next": 2,
                "more": false
            }
        ]"#;
        let (mut archive, parse_malformed) =
            SavedRuleArchive::from_json_str(NEEDS_GATE, json).unwrap();
        assert!(parse_malformed.is_empty());

        let mut feed = RuleFeed::default();
        let mut progress = RuleProgress::default();
        let report = feed
            .pull_archive(&mut archive, "scan-1", &mut progress)
            .unwrap();
        assert_eq!(report.consumed, 2);
        assert_eq!(feed.cursor(), (2, 3, 3));
        // bad_run (missing ':'), 99:0 (rule out of range), 1:99 (address out of range)
        assert_eq!(report.malformed.len(), 3);
    }

    #[test]
    fn duplicate_page_cursor_is_bounded_by_rounds() {
        let mut feed = RuleFeed::default();
        let mut progress = RuleProgress::default();
        let consumed = feed
            .pull(NEEDS_GATE, "scan-1", &mut progress, |_, next, _, _| {
                Ok::<_, &'static str>(RuleSteps {
                    names: None,
                    addresses: None,
                    steps: None,
                    rules: None,
                    next,
                    more: true,
                })
            })
            .unwrap();
        assert_eq!(consumed, ROUNDS);
    }
}
