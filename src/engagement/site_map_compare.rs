//! Access-control comparison logic across two session snapshots
//! from engagement.SiteMapCompare.

use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionSide {
    pub present: bool,
    pub status: u16,
    pub length: usize,
}

impl SessionSide {
    pub const ABSENT: Self = Self {
        present: false,
        status: 0,
        length: 0,
    };

    pub const fn of(status: u16, length: usize) -> Self {
        Self {
            present: true,
            status,
            length,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    OnlyFirst,
    OnlySecond,
    Different,
    Similar,
}

impl Verdict {
    pub const fn label(self) -> &'static str {
        match self {
            Self::OnlyFirst => "only in session 1",
            Self::OnlySecond => "only in session 2",
            Self::Different => "different",
            Self::Similar => "similar",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareRow {
    pub method: String,
    pub url: String,
    pub first: SessionSide,
    pub second: SessionSide,
    pub verdict: Verdict,
}

impl CompareRow {
    pub const fn access_control_concern(&self) -> bool {
        matches!(self.verdict, Verdict::Similar)
            && self.second.present
            && self.second.status >= 200
            && self.second.status < 300
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareItem {
    pub method: String,
    pub url: String,
    pub status: u16,
    pub length: usize,
}

pub fn compare(
    first_session: &[CompareItem],
    second_session: &[CompareItem],
    length_tolerance: f64,
) -> Vec<CompareRow> {
    let first_map = index(first_session);
    let second_map = index(second_session);

    let mut keys = Vec::new();
    let mut seen = HashSet::with_capacity(first_map.len().saturating_add(second_map.len()));
    for item in first_session {
        let key = item_key(item);
        if first_map.contains_key(&key) && seen.insert(key.clone()) {
            keys.push(key);
        }
    }
    for item in second_session {
        let key = item_key(item);
        if !first_map.contains_key(&key) && seen.insert(key.clone()) {
            keys.push(key);
        }
    }

    let mut rows = Vec::with_capacity(keys.len());
    for key in keys {
        let a = first_map.get(&key).copied();
        let b = second_map.get(&key).copied();
        let Some(any) = a.or(b) else {
            continue;
        };
        let first = a.map_or(SessionSide::ABSENT, |item| {
            SessionSide::of(item.status, item.length)
        });
        let second = b.map_or(SessionSide::ABSENT, |item| {
            SessionSide::of(item.status, item.length)
        });
        let verdict = classify(first, second, length_tolerance);
        rows.push(CompareRow {
            method: any.method.clone(),
            url: any.url.clone(),
            first,
            second,
            verdict,
        });
    }
    rows
}

fn item_key(item: &CompareItem) -> String {
    format!("{} {}", item.method, item.url)
}

fn index(items: &[CompareItem]) -> BTreeMap<String, &CompareItem> {
    let mut map = BTreeMap::new();
    for item in items {
        map.entry(item_key(item)).or_insert(item);
    }
    map
}

fn classify(first: SessionSide, second: SessionSide, tol: f64) -> Verdict {
    if !second.present {
        return Verdict::OnlyFirst;
    }
    if !first.present {
        return Verdict::OnlySecond;
    }
    let same_class = first.status / 100 == second.status / 100;
    let max_len = first.length.max(second.length);
    let diff = first.length.abs_diff(second.length) as f64;
    let same_length = max_len == 0 || diff <= tol * (max_len as f64);
    if same_class && same_length {
        Verdict::Similar
    } else {
        Verdict::Different
    }
}
