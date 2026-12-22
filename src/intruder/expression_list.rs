//! Local line editor from `intruder.ExpressionList`.
use std::{collections::BTreeSet, io, path::Path};

use crate::intruder::simple_list_generator::read_payload_file;

#[derive(Default, Debug, Clone)]
pub struct ExpressionList {
    rows: Vec<String>,
    selected: BTreeSet<usize>,
    entry: String,
    load_error: Option<String>,
}

impl ExpressionList {
    pub fn new(items: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let mut list = Self::default();
        list.set(items);
        list
    }

    pub fn set(&mut self, items: impl IntoIterator<Item = impl Into<String>>) {
        self.rows = items.into_iter().map(Into::into).collect();
        self.selected.clear();
        self.load_error = None;
    }

    pub fn items(&self) -> Vec<String> {
        self.rows
            .iter()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect()
    }

    pub fn add(&mut self, item: impl Into<String>) {
        let item = item.into();
        if !item.is_empty() {
            self.rows.push(item);
        }
    }

    pub fn set_entry(&mut self, entry: impl Into<String>) {
        self.entry = entry.into();
    }

    pub fn add_entry(&mut self) {
        let text = self.entry.trim_matches(|ch: char| ch <= ' ');
        if !text.is_empty() {
            self.rows.push(text.to_owned());
            self.entry.clear();
        }
    }

    pub fn paste(&mut self, text: &str) {
        for line in text.split(['\r', '\n']).filter(|s| !s.is_empty()) {
            self.rows.push(line.to_owned());
        }
    }

    pub fn load(&mut self, path: &Path) -> io::Result<()> {
        match read_payload_file(path) {
            Ok(lines) => {
                self.load_error = None;
                for line in lines.into_iter().filter(|l| !l.is_empty()) {
                    self.rows.push(line);
                }
                Ok(())
            }
            Err(err) => {
                self.load_error = Some(err.clone());
                Err(io::Error::other(err))
            }
        }
    }

    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    pub fn select(&mut self, index: Option<usize>) {
        self.selected.clear();
        if let Some(i) = index.filter(|&i| i < self.rows.len()) {
            self.selected.insert(i);
        }
    }

    pub fn remove_selected(&mut self) {
        let mut indices = self.selected.iter().copied().peekable();
        let mut index = 0;
        self.rows.retain(|_| {
            let remove = indices.next_if_eq(&index).is_some();
            index += 1;
            !remove
        });
        self.selected.clear();
    }
}
