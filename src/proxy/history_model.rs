//! Filtered proxy HTTP history table model from proxy.HistoryModel.

use crate::core::{
    log_entry::{LogEntry, lock as lock_entry},
    message_store::Entry,
};
use chrono::{DateTime, Local, TimeZone};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub const COLUMNS: &[&str] = &[
    "#",
    "Host",
    "Method",
    "URL",
    "Params",
    "Edited",
    "Status code",
    "Length",
    "MIME type",
    "Extension",
    "Title",
    "Notes",
    "TLS",
    "IP",
    "Time",
    "Cookies",
    "Start response timer",
    "Listener port",
];

pub type EntryPredicate = Arc<dyn Fn(&LogEntry) -> bool + Send + Sync>;

pub struct HistoryModel {
    tool_filter: Option<String>,
    all: Vec<Entry>,
    shown: Vec<Entry>,
    filter: EntryPredicate,
}

impl Default for HistoryModel {
    fn default() -> Self {
        Self::new(Some("proxy"))
    }
}

impl HistoryModel {
    pub fn new(tool_filter: Option<&str>) -> Self {
        Self {
            tool_filter: tool_filter.map(str::to_string),
            all: Vec::new(),
            shown: Vec::new(),
            filter: Arc::new(|_| true),
        }
    }

    pub fn set_filter(&mut self, filter: Option<EntryPredicate>) {
        self.filter = filter.unwrap_or_else(|| Arc::new(|_| true));
        self.reapply();
    }

    pub fn add(&mut self, entry: Entry) -> bool {
        let Ok(guard) = lock_entry(&entry) else {
            return false;
        };
        if let Some(ref tool) = self.tool_filter {
            if guard.meta.tool != *tool {
                return false;
            }
        }
        let matches = (self.filter)(&guard);
        drop(guard);
        self.all.push(Arc::clone(&entry));
        if matches {
            self.shown.push(entry);
            return true;
        }
        false
    }

    pub fn updated(&mut self, entry: &Entry) -> bool {
        if self.shown.iter().any(|e| Arc::ptr_eq(e, entry)) {
            return true;
        }
        if let Ok(guard) = lock_entry(entry) {
            if (self.filter)(&guard) && self.all.iter().any(|e| Arc::ptr_eq(e, entry)) {
                drop(guard);
                self.reapply();
                return true;
            }
        }
        false
    }

    pub fn reapply(&mut self) {
        self.shown.clear();
        for entry in &self.all {
            if let Ok(guard) = lock_entry(entry) {
                if (self.filter)(&guard) {
                    self.shown.push(Arc::clone(entry));
                }
            }
        }
    }

    pub fn reload(&mut self, entries: &[Entry]) {
        self.all.clear();
        for entry in entries {
            if let Some(ref tool) = self.tool_filter {
                if let Ok(guard) = lock_entry(entry) {
                    if guard.meta.tool != *tool {
                        continue;
                    }
                }
            }
            self.all.push(Arc::clone(entry));
        }
        self.reapply();
    }

    pub fn clear(&mut self) {
        self.all.clear();
        self.shown.clear();
    }

    pub fn remove(&mut self, entry: &Entry) {
        self.all.retain(|e| !Arc::ptr_eq(e, entry));
        self.reapply();
    }

    pub fn len(&self) -> usize {
        self.shown.len()
    }

    pub fn is_empty(&self) -> bool {
        self.shown.is_empty()
    }

    pub fn at(&self, row: usize) -> Option<&Entry> {
        self.shown.get(row)
    }

    pub fn shown(&self) -> &[Entry] {
        &self.shown
    }

    pub fn cell_text(&self, row: usize, col: usize) -> String {
        let Some(entry) = self.shown.get(row) else {
            return String::new();
        };
        let Ok(e) = lock_entry(entry) else {
            return String::new();
        };
        let req = e.request_info();
        let resp = e.response_info();
        match col {
            0 => e.meta.number.to_string(),
            1 => e.meta.service.url(),
            2 => req.method.clone(),
            3 => e.path_and_query().to_string(),
            4 => if req.has_parameters { "Yes" } else { "" }.to_string(),
            5 => if e.meta.edited { "Yes" } else { "" }.to_string(),
            6 => {
                if resp.status == 0 {
                    String::new()
                } else {
                    resp.status.to_string()
                }
            }
            7 => {
                let len = e.response_len();
                if len == 0 {
                    String::new()
                } else {
                    len.to_string()
                }
            }
            8 => resp.mime.clone(),
            9 => req.extension.clone(),
            10 => resp.title.clone(),
            11 => e.meta.notes.clone(),
            12 => if e.meta.service.is_secure() {
                "Yes"
            } else {
                ""
            }
            .to_string(),
            13 => e.meta.remote_ip.clone(),
            14 => format_time(e.meta.time),
            15 => resp.cookies.clone(),
            16 => {
                if e.meta.duration_millis <= 0 {
                    String::new()
                } else {
                    e.meta.duration_millis.to_string()
                }
            }
            17 => {
                if e.meta.listener_port == 0 {
                    String::new()
                } else {
                    e.meta.listener_port.to_string()
                }
            }
            _ => String::new(),
        }
    }
}

fn format_time(time: SystemTime) -> String {
    let ms = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64;
    let Some(utc) = DateTime::from_timestamp_millis(ms) else {
        return String::new();
    };
    let local = Local.from_utc_datetime(&utc.naive_utc());
    local.format("%H:%M:%S %d %b %Y").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{http_message::HttpMessage, http_service::HttpService, log_entry::LogEntry};
    use std::sync::{Mutex, RwLock};

    fn make_proxy_entry(tool: &str, host: &str, path: &str, status: i32, number: u32) -> Entry {
        let mut entry = LogEntry::new(
            tool,
            HttpService::new(host, 443, true),
            Some(HttpMessage::new(
                format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
            )),
        );
        entry.meta.number = number;
        entry.set_response(Some(HttpMessage::new(
            format!("HTTP/1.1 {status} OK\r\nContent-Type: text/plain\r\n\r\nbody-{number}")
                .into_bytes(),
        )));
        Arc::new(Mutex::new(entry))
    }

    #[test]
    fn history_model_filters_clears_view_without_mutating_entries_and_reloads() {
        let mut model = HistoryModel::default();
        let a = make_proxy_entry("proxy", "a.example.invalid", "/first", 200, 1);
        let b = make_proxy_entry("proxy", "b.example.invalid", "/second", 404, 2);
        let repeater = make_proxy_entry("repeater", "b.example.invalid", "/rep", 200, 3);

        assert!(model.add(Arc::clone(&a)));
        assert!(model.add(Arc::clone(&b)));
        assert!(!model.add(Arc::clone(&repeater)));
        assert_eq!(model.len(), 2);
        assert_eq!(model.cell_text(1, 0), "2");
        assert_eq!(model.cell_text(1, 3), "/second");
        assert_eq!(model.cell_text(1, 6), "404");

        // Filtering hides non-matching entries without deleting them from `all`.
        model.set_filter(Some(Arc::new(|e| {
            e.meta.service.host() == "b.example.invalid"
        })));
        assert_eq!(model.len(), 1);
        assert_eq!(model.cell_text(0, 0), "2");

        model.set_filter(None);
        assert_eq!(model.len(), 2);

        // Clearing the table model clears view rows without erasing original Entry data.
        model.clear();
        assert!(model.is_empty());
        assert_eq!(lock_entry(&a).unwrap().meta.number, 1);
        assert_eq!(lock_entry(&b).unwrap().meta.number, 2);

        model.reload(&[a, b, repeater]);
        assert_eq!(model.len(), 2);
    }

    #[test]
    fn scope_predicate_updates_stay_consistent_across_threads() {
        // Rust counterpart of HistoryScopeThreadTest: concurrent scope changes and model reads/reapply.
        let allowed_host = Arc::new(RwLock::new(String::from("in.example.invalid")));
        let entries: Vec<Entry> = (0u32..120)
            .map(|i| {
                let host = if i % 2 == 0 {
                    "in.example.invalid"
                } else {
                    "other.example.invalid"
                };
                make_proxy_entry("proxy", host, &format!("/item/{i}"), 200, i + 1)
            })
            .collect();

        let shared_model = Arc::new(RwLock::new(HistoryModel::default()));
        {
            let mut m = shared_model.write().unwrap();
            m.reload(&entries);
            let scope = Arc::clone(&allowed_host);
            m.set_filter(Some(Arc::new(move |e| {
                e.meta.service.host() == *scope.read().unwrap()
            })));
            assert_eq!(m.len(), 60);
        }

        std::thread::scope(|s| {
            let scope = Arc::clone(&allowed_host);
            let model_writer = Arc::clone(&shared_model);
            s.spawn(move || {
                for step in 0..40 {
                    *scope.write().unwrap() = if step % 2 == 0 {
                        "other.example.invalid".into()
                    } else {
                        "in.example.invalid".into()
                    };
                    model_writer.write().unwrap().reapply();
                }
            });
            let model_reader = Arc::clone(&shared_model);
            s.spawn(move || {
                for _ in 0..40 {
                    let m = model_reader.read().unwrap();
                    assert_eq!(m.len(), 60);
                    let _ = m.cell_text(0, 1);
                    let _ = m.cell_text(59, 3);
                }
            });
        });
    }
}
