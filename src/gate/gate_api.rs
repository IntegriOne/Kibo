//! The three GateApi views over saved project data. No server or live engine.
use super::{gate_rules, rule_watch::ArchiveWatches};
use crate::{
    core::rule_progress::Rule,
    engine::{alert_feed::Page as AlertPage, rule_feed::RuleSteps as RulePage},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fmt,
    ops::Bound::{Excluded, Unbounded},
};

pub const PREFIX: &str = "opensuitegate";
const ALERT_LIMIT: i32 = 2000;
const STEP_LIMIT: i32 = 50_000;
const HISTORY_LIMIT: usize = 500;

#[derive(Debug, PartialEq, Eq)]
pub enum ViewError {
    UnknownView,
    Parameter(&'static str),
    MissingScan(i32),
}
impl fmt::Display for ViewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownView => f.write_str("Unknown archive view"),
            Self::Parameter(key) => write!(f, "Missing or invalid integer for {key}"),
            Self::MissingScan(id) => write!(f, "No saved progress for scan {id}"),
        }
    }
}
impl std::error::Error for ViewError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessagePage {
    pub messages: Vec<Value>,
    pub next: i32,
    pub skipped: usize,
    pub more: bool,
}

fn number(params: &Value, key: &'static str, fallback: Option<i32>) -> Result<i32, ViewError> {
    let invalid = ViewError::Parameter(key);
    match params.get(key) {
        None | Some(Value::Null) => fallback.ok_or(invalid),
        Some(Value::String(s)) if s.trim().is_empty() => fallback.ok_or(invalid),
        Some(Value::String(s)) => s.trim().parse().map_err(|_| invalid),
        Some(Value::Number(n)) => n
            .as_i64()
            .and_then(|v| i32::try_from(v).ok())
            .ok_or(invalid),
        _ => Err(invalid),
    }
}

fn flag(enabled: bool) -> &'static str {
    if enabled { "1" } else { "0" }
}

/// The history map contains saved message objects. A null/invalid record still
/// occupies an ID so it can count against the page size and the skipped count.
#[derive(Default)]
pub struct GateApi {
    pub alert_urls: BTreeMap<i32, Option<String>>,
    pub history: BTreeMap<i32, Value>,
    pub watches: ArchiveWatches,
    pub rules: BTreeMap<i32, Vec<Rule>>,
}

impl GateApi {
    pub fn alert_ids(&self, params: &Value) -> Result<AlertPage, ViewError> {
        let newer = self.alert_newer(params)?;
        Ok(AlertPage {
            ids: newer.ids.into_iter().map(i64::from).collect(),
            last: i64::from(newer.last),
            top: i64::from(newer.top),
        })
    }

    fn alert_newer(&self, params: &Value) -> Result<gate_rules::Newer, ViewError> {
        let after = number(params, "after", None)?;
        let count = number(params, "count", Some(ALERT_LIMIT))?;
        let base = params
            .get("baseurl")
            .and_then(Value::as_str)
            .unwrap_or_default();
        Ok(gate_rules::newer(
            self.alert_urls.keys().copied(),
            after,
            count,
            |id| {
                base.is_empty()
                    || self
                        .alert_urls
                        .get(&id)
                        .and_then(Option::as_deref)
                        .is_some_and(|url| url.starts_with(base))
            },
        ))
    }

    pub fn view(&self, name: &str, params: &Value) -> Result<Value, ViewError> {
        match name {
            "alertIds" => {
                let page = self.alert_newer(params)?;
                Ok(
                    json!({"ids":page.id_list(), "last":page.last.to_string(), "top":page.top.to_string()}),
                )
            }
            "ruleSteps" => {
                let page = self.rule_page(params)?;
                Ok(json!({
                    "rules":page.rules, "steps":page.steps, "names":page.names,
                    "addresses":page.addresses,"next":page.next.to_string(),"more":flag(page.more)
                }))
            }
            "messages" => {
                let page = self.message_page(params)?;
                let mut out = page.messages;
                out.push(json!({"mark":{
                    "next":page.next.to_string(),
                    "skipped":page.skipped.to_string(),
                    "more":flag(page.more)
                }}));
                Ok(Value::Array(out))
            }
            _ => Err(ViewError::UnknownView),
        }
    }

    /// Keep native numeric cursors for the Rust archive reader. The original
    /// API represents those cursors as strings only at the JSON boundary.
    pub fn rule_page(&self, params: &Value) -> Result<RulePage, ViewError> {
        let scan = number(params, "scanId", None)?;
        let after = number(params, "after", Some(0))?;
        let names = number(params, "names", Some(0))?;
        let addresses = number(params, "addresses", Some(0))?;
        if after < 0 {
            return Err(ViewError::Parameter("after"));
        }
        if names < 0 {
            return Err(ViewError::Parameter("names"));
        }
        if addresses < 0 {
            return Err(ViewError::Parameter("addresses"));
        }
        let watch = self.watches.get(scan).ok_or(ViewError::MissingScan(scan))?;
        let batch = watch.steps.after(after, names, addresses, STEP_LIMIT);
        let rows = self.rules.get(&scan).map_or(&[][..], Vec::as_slice);
        Ok(RulePage {
            rules: Some(watch.rules(rows)),
            steps: Some(batch.steps),
            names: Some(batch.names),
            addresses: Some(batch.addresses),
            next: batch.next,
            more: batch.more,
        })
    }

    pub fn message_page(&self, params: &Value) -> Result<MessagePage, ViewError> {
        let after = number(params, "after", Some(0))?;
        let count = number(params, "count", Some(0))?;
        let limit = if count <= 0 {
            HISTORY_LIMIT
        } else {
            count as usize
        };
        Ok(self.messages(after, limit))
    }

    fn messages(&self, after: i32, limit: usize) -> MessagePage {
        let mut next = after;
        let mut skipped = 0usize;
        let mut out = Vec::new();
        let mut rows = self.history.range((Excluded(after), Unbounded));
        for (&id, row) in rows.by_ref().take(limit) {
            next = id;
            if row.is_object() {
                out.push(row.clone());
            } else {
                skipped += 1;
            }
        }
        let more = rows.next().is_some();
        MessagePage {
            messages: out,
            next,
            skipped,
            more,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_api_pages_alerts_and_skips_null_history_entries_cleanly() {
        let mut api = GateApi::default();
        api.alert_urls.insert(1, Some("http://app.test/a".into()));
        api.alert_urls.insert(2, Some("http://other.test/b".into()));
        api.alert_urls.insert(3, Some("http://app.test/c".into()));

        let page = api
            .alert_ids(&json!({"after": 0, "baseurl": "http://app.test"}))
            .unwrap();
        assert_eq!(page.ids, vec![1, 3]);
        assert_eq!(page.last, 3);
        assert_eq!(page.top, 3);
        assert!(api.alert_ids(&json!({})).is_err());

        api.history.insert(1, json!({"id": 1}));
        api.history.insert(2, Value::Null);
        api.history.insert(3, json!({"id": 3}));
        let msg_page = api.messages(0, 2);
        assert_eq!(msg_page.messages.len(), 1);
        assert_eq!(msg_page.skipped, 1);
        assert_eq!(msg_page.next, 2);
        assert!(msg_page.more);
    }
}
