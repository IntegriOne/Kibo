//! Request-paired site map comparison engine from opensuite.target.SiteMapDiff.

use crate::core::log_entry::LogEntry;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffState {
    Same = 0,
    Modified = 1,
    Deleted = 2,
    Added = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiffOptions {
    pub match_method: bool,
    pub match_query: bool,
    pub match_host: bool,
    pub compare_status: bool,
    pub compare_headers: bool,
    pub compare_body: bool,
    pub ignore_whitespace: bool,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            match_method: true,
            match_query: true,
            match_host: true,
            compare_status: true,
            compare_headers: false,
            compare_body: true,
            ignore_whitespace: true,
        }
    }
}

#[derive(Clone)]
pub struct DiffRow {
    pub key: String,
    pub one: Option<LogEntry>,
    pub two: Option<LogEntry>,
    pub state: DiffState,
}

pub fn entry_key(entry: &LogEntry, opts: DiffOptions) -> String {
    let mut out = String::new();
    if opts.match_method && entry.has_request() {
        out.push_str(&entry.request_info().method);
        out.push(' ');
    }
    if opts.match_host {
        out.push_str(&entry.meta.service.url());
    }
    if opts.match_query {
        out.push_str(entry.path_and_query());
    } else {
        out.push_str(&entry.request_info().path);
    }
    out
}

pub fn compare(one: &[LogEntry], two: &[LogEntry], opts: DiffOptions) -> Vec<DiffRow> {
    let (keys_a, map_a) = index(one, opts);
    let (keys_b, map_b) = index(two, opts);

    let mut out = Vec::with_capacity(keys_a.len() + keys_b.len());
    for key in &keys_a {
        let Some(left) = map_a.get(key) else {
            continue;
        };
        if let Some(right) = map_b.get(key) {
            let state = if same_response(left, right, opts) {
                DiffState::Same
            } else {
                DiffState::Modified
            };
            out.push(DiffRow {
                key: key.clone(),
                one: Some((*left).clone()),
                two: Some((*right).clone()),
                state,
            });
        } else {
            out.push(DiffRow {
                key: key.clone(),
                one: Some((*left).clone()),
                two: None,
                state: DiffState::Deleted,
            });
        }
    }
    for key in &keys_b {
        if !map_a.contains_key(key)
            && let Some(right) = map_b.get(key)
        {
            out.push(DiffRow {
                key: key.clone(),
                one: None,
                two: Some((*right).clone()),
                state: DiffState::Added,
            });
        }
    }
    out
}

pub fn same_response(x: &LogEntry, y: &LogEntry, opts: DiffOptions) -> bool {
    let a = x.response().ok().flatten();
    let b = y.response().ok().flatten();
    match (a, b) {
        (None, None) => true,
        (None, Some(_)) | (Some(_), None) => false,
        (Some(ra), Some(rb)) => {
            if opts.compare_status && ra.status_code() != rb.status_code() {
                return false;
            }
            if opts.compare_headers && !tidy_equal(&ra.header_text(), &rb.header_text(), opts) {
                return false;
            }
            if opts.compare_body && !tidy_equal(&ra.body_text(), &rb.body_text(), opts) {
                return false;
            }
            true
        }
    }
}

pub fn counts(rows: &[DiffRow]) -> [usize; 4] {
    let mut totals = [0usize; 4];
    for row in rows {
        totals[row.state as usize] += 1;
    }
    totals
}

fn index(items: &[LogEntry], opts: DiffOptions) -> (Vec<String>, HashMap<String, &LogEntry>) {
    let mut keys = Vec::new();
    let mut map = HashMap::new();
    for entry in items {
        if !entry.has_request() || entry.meta.tool == "link" {
            continue;
        }
        let key = entry_key(entry, opts);
        if !map.contains_key(&key) {
            keys.push(key.clone());
        }
        map.insert(key, entry);
    }
    (keys, map)
}

fn tidy_equal(left: &str, right: &str, opts: DiffOptions) -> bool {
    if !opts.ignore_whitespace {
        return left == right;
    }
    left.split_whitespace().eq(right.split_whitespace())
}
