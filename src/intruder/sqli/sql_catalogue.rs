//! Bundled SQL injection probe catalogue (from `intruder.sqli.SqlCatalogue`).

use crate::intruder::sqli::{dbms::Dbms, probe::Probe, probe_file, technique::Technique};
use std::collections::HashSet;
use std::sync::OnceLock;

const GENERIC_ID: &str = "generic";

const BUNDLED_FILES: &[(&str, &str)] = &[
    (
        "generic",
        include_str!("wordlists/generic.txt"),
    ),
    (
        "mysql",
        include_str!("wordlists/mysql.txt"),
    ),
    (
        "oracle",
        include_str!("wordlists/oracle.txt"),
    ),
    (
        "postgresql",
        include_str!("wordlists/postgresql.txt"),
    ),
    (
        "sqlserver",
        include_str!("wordlists/sqlserver.txt"),
    ),
    (
        "sqlite",
        include_str!("wordlists/sqlite.txt"),
    ),
];

/// Named list entry in the "Add from list..." chooser.
#[derive(Debug, Clone)]
pub struct NamedList {
    pub name: String,
    pub probes: Vec<Probe>,
}

impl NamedList {
    pub fn items(&self, limit: usize) -> Vec<String> {
        if limit == 0 {
            return Vec::new();
        }
        let take = limit.min(self.probes.len());
        let mut pairs: HashSet<&str> = HashSet::new();
        for p in &self.probes[..take] {
            if p.role.is_some() {
                pairs.insert(p.pair.as_str());
            }
        }
        let mut out = Vec::new();
        for (i, p) in self.probes.iter().enumerate() {
            if i < take || (p.role.is_some() && pairs.contains(p.pair.as_str())) {
                out.push(p.text.clone());
            }
        }
        out
    }
}

/// Bundled catalogue of SQL injection detection probes across supported DBMSs.
#[derive(Debug, Clone, Default)]
pub struct SqlCatalogue {
    databases: Vec<Dbms>,
}

impl SqlCatalogue {
    pub fn standard() -> &'static Self {
        static STANDARD: OnceLock<SqlCatalogue> = OnceLock::new();
        STANDARD.get_or_init(|| {
            let mut databases = Vec::new();
            for &(id, content) in BUNDLED_FILES {
                if let Ok(db) = probe_file::parse(id, content) {
                    databases.push(db);
                }
            }
            Self { databases }
        })
    }

    pub fn from_databases(databases: Vec<Dbms>) -> Self {
        Self { databases }
    }

    pub fn databases(&self) -> &[Dbms] {
        &self.databases
    }

    pub fn lists(&self) -> Vec<NamedList> {
        let Some(generic) = self.databases.iter().find(|d| d.id == GENERIC_ID) else {
            return Vec::new();
        };
        let mut others: Vec<&Dbms> = self
            .databases
            .iter()
            .filter(|d| d.id != GENERIC_ID)
            .collect();
        others.sort_by(|a, b| {
            a.title
                .to_lowercase()
                .cmp(&b.title.to_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut out = Vec::new();
        out.push(make_named_list("any database", &generic.probes));

        let mut everything = generic.probes.clone();
        for db in others {
            let mut combined = generic.probes.clone();
            combined.extend(db.probes.iter().cloned());
            out.push(make_named_list(&db.title, &combined));
            everything.extend(db.probes.iter().cloned());
        }
        out.push(make_named_list("all databases", &everything));
        out
    }

    pub fn probes_for(&self, payload: &str) -> Vec<&Probe> {
        let mut out = Vec::new();
        for db in &self.databases {
            for p in &db.probes {
                if p.text == payload {
                    out.push(p);
                }
            }
        }
        out
    }
}

fn make_named_list(what: &str, probes: &[Probe]) -> NamedList {
    let mut sorted = probes.to_vec();
    sorted.sort_by_key(|p| p.priority);
    let mut once = Vec::new();
    let mut seen = HashSet::new();
    let mut waits = 0usize;
    let mut max_delay = 0u32;

    for p in sorted {
        if !seen.insert(p.text.clone()) {
            continue;
        }
        if p.technique == Technique::Time {
            waits += 1;
            max_delay = max_delay.max(p.delay_seconds);
        }
        once.push(p);
    }

    let detail = if waits > 0 {
        format!("{} payloads, {} wait {} s", once.len(), waits, max_delay)
    } else {
        format!("{} payloads", once.len())
    };
    NamedList {
        name: format!("SQL injection for {what} ({detail})"),
        probes: once,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_sqli_catalogue_loads_all_databases() {
        let cat = SqlCatalogue::standard();
        assert!(cat.databases().len() >= 6);
        let lists = cat.lists();
        assert!(lists.len() >= 6);
        assert!(!lists[0].items(10).is_empty());
    }
}
