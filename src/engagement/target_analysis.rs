//! Attack-surface counts for distinct URLs and non-cookie/header parameters
//! from engagement.TargetAnalysis.

use crate::core::{
    log_entry::{LogEntry, lock as lock_entry},
    message_store::Entry,
    param::ParamType,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnalyzedUrl {
    pub method: String,
    pub url: String,
    pub parameters: BTreeSet<String>,
}

impl AnalyzedUrl {
    pub fn dynamic(&self) -> bool {
        !self.parameters.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnalyzedParameter {
    pub name: String,
    pub types: BTreeSet<&'static str>,
    pub urls: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetAnalysis {
    urls: BTreeMap<String, AnalyzedUrl>,
    parameters: BTreeMap<String, AnalyzedParameter>,
}

impl TargetAnalysis {
    pub fn from_entries(entries: &[Entry]) -> Self {
        let mut out = Self::default();
        for entry in entries {
            if let Ok(guard) = lock_entry(entry) {
                out.add_log_entry(&guard);
            }
        }
        out
    }

    pub fn from_log_entries<'a>(entries: impl IntoIterator<Item = &'a LogEntry>) -> Self {
        let mut out = Self::default();
        for entry in entries {
            out.add_log_entry(entry);
        }
        out
    }

    pub fn add_log_entry(&mut self, entry: &LogEntry) {
        let Ok(Some(req)) = entry.request() else {
            return;
        };
        let req_path = req.path();
        let path_part = if req_path.is_empty() { "/" } else { &req_path };
        let full_url = format!("{}{path_part}", entry.meta.service.url());
        let method = req.method();
        let url_key = format!("{method} {full_url}");

        let url_rec = self.urls.entry(url_key).or_insert_with(|| AnalyzedUrl {
            method,
            url: full_url.clone(),
            parameters: BTreeSet::new(),
        });

        for param in req.parameters() {
            if matches!(param.kind, ParamType::Cookie | ParamType::Header) {
                continue;
            }
            let type_label = param.type_label();
            url_rec.parameters.insert(param.name.clone());
            let param_rec = self
                .parameters
                .entry(param.name.clone())
                .or_insert_with(|| AnalyzedParameter {
                    name: param.name,
                    types: BTreeSet::new(),
                    urls: BTreeSet::new(),
                });
            param_rec.types.insert(type_label);
            param_rec.urls.insert(full_url.clone());
        }
    }

    pub fn dynamic_urls(&self) -> Vec<&AnalyzedUrl> {
        self.urls.values().filter(|u| u.dynamic()).collect()
    }

    pub fn static_urls(&self) -> Vec<&AnalyzedUrl> {
        self.urls.values().filter(|u| !u.dynamic()).collect()
    }

    pub fn parameters(&self) -> Vec<&AnalyzedParameter> {
        self.parameters.values().collect()
    }

    pub fn url_count(&self) -> usize {
        self.urls.len()
    }

    pub fn parameter_instances(&self) -> usize {
        self.urls.values().map(|u| u.parameters.len()).sum()
    }
}
