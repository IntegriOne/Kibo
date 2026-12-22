//! Pause record interpretation and history paging from gate.GateRules.

pub fn is_scan_label(label: &str) -> bool {
    matches!(label, "J" | "N")
        || label
            .strip_prefix(['S', 'A'])
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MalformedHold {
    MissingExpiry,
    InvalidExpiry,
    MissingSite,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HoldRecord<'a> {
    Valid {
        expires_ms: i64,
        sites: Vec<&'a str>,
        scans: Vec<&'a str>,
        legacy_site_wide: bool,
    },
    Expired {
        expires_ms: i64,
        sites: Vec<&'a str>,
        scans: Vec<&'a str>,
        legacy_site_wide: bool,
    },
    Malformed(MalformedHold),
}

pub fn inspect_record(text: &str, now: i64) -> HoldRecord<'_> {
    let parts: Vec<_> = text.split_ascii_whitespace().collect();
    let Some((first, rest)) = parts.split_first() else {
        return HoldRecord::Malformed(MalformedHold::MissingExpiry);
    };
    let Ok(expires_ms) = first.parse::<i64>() else {
        return HoldRecord::Malformed(MalformedHold::InvalidExpiry);
    };
    let mut sites = Vec::new();
    let mut scans = Vec::new();
    for &token in rest {
        if is_scan_label(token) {
            scans.push(token);
        } else {
            sites.push(token);
        }
    }
    if sites.is_empty() {
        return HoldRecord::Malformed(MalformedHold::MissingSite);
    }
    let legacy_site_wide = scans.is_empty();
    if expires_ms > now {
        HoldRecord::Valid {
            expires_ms,
            sites,
            scans,
            legacy_site_wide,
        }
    } else {
        HoldRecord::Expired {
            expires_ms,
            sites,
            scans,
            legacy_site_wide,
        }
    }
}

pub fn is_legacy_site_wide(parts: &[&str]) -> bool {
    let Some((first, rest)) = parts.split_first() else {
        return false;
    };
    first.parse::<i64>().is_ok()
        && rest.iter().any(|value| !is_scan_label(value))
        && scans_of(parts).is_empty()
}

/// A saved pause applies strictly before the expiry time. Old project records
/// contain only the expiry and sites, with no task labels.
pub fn holds(parts: &[&str], site: &str, now: i64) -> bool {
    let Some((expires, rest)) = parts.split_first() else {
        return false;
    };
    expires.parse::<i64>().is_ok_and(|end| end > now)
        && rest
            .iter()
            .any(|value| !is_scan_label(value) && value.eq_ignore_ascii_case(site))
}

pub fn scans_of<'a>(parts: &[&'a str]) -> Vec<&'a str> {
    parts
        .iter()
        .skip(1)
        .copied()
        .filter(|label| is_scan_label(label))
        .collect()
}

pub fn crawl_thread(thread: Option<&str>, id: &str) -> bool {
    thread.is_some_and(|name| {
        name.strip_prefix("ZAP-SpiderInitThread-") == Some(id)
            || name
                .strip_prefix("ZAP-SpiderThreadPool-")
                .and_then(|v| v.strip_prefix(id))
                .is_some_and(|rest| rest.starts_with('-'))
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Newer {
    pub ids: Vec<i32>,
    pub last: i32,
    pub top: i32,
}

impl Newer {
    pub fn id_list(&self) -> String {
        let mut out = String::new();
        for id in &self.ids {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(&id.to_string());
        }
        out
    }
}

/// Advance past rejected archive rows too. Otherwise a filter that matches
/// nothing would keep rereading the same records on every refresh.
pub fn newer(
    all: impl IntoIterator<Item = i32>,
    after: i32,
    most: i32,
    mut wanted: impl FnMut(i32) -> bool,
) -> Newer {
    let mut result = Newer {
        ids: Vec::new(),
        last: after,
        top: -1,
    };
    let mut rows = Vec::new();
    for id in all {
        result.top = result.top.max(id);
        if id > after {
            rows.push(id);
        }
    }
    rows.sort_unstable();
    rows.dedup();
    for id in rows {
        if most > 0 && result.ids.len() >= most as usize {
            break;
        }
        if wanted(id) {
            result.ids.push(id);
        }
        result.last = id;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hold_record_validates_expiry_sites_and_scan_labels() {
        assert_eq!(
            inspect_record("", 10),
            HoldRecord::Malformed(MalformedHold::MissingExpiry)
        );
        assert_eq!(
            inspect_record("abc https://a.test", 10),
            HoldRecord::Malformed(MalformedHold::InvalidExpiry)
        );
        assert_eq!(
            inspect_record("100 S1 A2", 10),
            HoldRecord::Malformed(MalformedHold::MissingSite)
        );
        assert_eq!(
            inspect_record("100 https://a.test", 50),
            HoldRecord::Valid {
                expires_ms: 100,
                sites: vec!["https://a.test"],
                scans: vec![],
                legacy_site_wide: true,
            }
        );
        assert!(holds(
            &["100", "https://A.test", "S1"],
            "https://a.test",
            50
        ));
        assert!(!holds(
            &["100", "https://a.test", "S1"],
            "https://a.test",
            100
        ));
    }

    #[test]
    fn newer_sorts_deduplicates_caps_and_advances_past_filtered_ids() {
        let n = newer([7, 2, 9, 0, 4, 7], 2, 0, |_| true);
        assert_eq!(n.ids, vec![4, 7, 9]);
        assert_eq!(n.id_list(), "4,7,9");
        assert_eq!(n.last, 9);
        assert_eq!(n.top, 9);

        let capped = newer([1, 2, 3, 4], 0, 2, |id| id % 2 == 0);
        assert_eq!(capped.ids, vec![2, 4]);
        assert_eq!(capped.last, 4);
        assert_eq!(capped.top, 4);
    }
}
