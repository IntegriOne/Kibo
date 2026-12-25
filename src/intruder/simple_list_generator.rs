//! Simple list payload generator (from `intruder.SimpleListGenerator`).

use crate::intruder::{
    list_choices::ListChoice,
    payload_generator::{CAP, PayloadGenerator},
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

/// Maximum bytes streamed from a simple-list payload file to prevent OOM on giant files.
const MAX_PAYLOAD_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Decode payload list bytes as UTF-8 (stripping an optional UTF-8 BOM) with ISO-8859-1 fallback.
pub fn decode_payload_bytes(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(text) => text.strip_prefix('\u{feff}').unwrap_or(text).to_string(),
        Err(_) => crate::core::bytes::latin1(raw),
    }
}

/// Read payload lines from a file on disk (UTF-8 with Latin-1 fallback), capped at `CAP` lines
/// and `MAX_PAYLOAD_FILE_BYTES` bytes.
pub fn read_payload_file(path: &Path) -> Result<Vec<String>, String> {
    let file = std::fs::File::open(path)
        .map_err(|err| format!("Could not read {}: {err}", path.display()))?;
    let mut reader = BufReader::new(file.take(MAX_PAYLOAD_FILE_BYTES));
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let mut first_line = true;
    while out.len() < CAP {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|err| format!("Could not read {}: {err}", path.display()))?;
        if n == 0 {
            break;
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        let line = match std::str::from_utf8(&buf) {
            Ok(text) => {
                if first_line {
                    text.strip_prefix('\u{feff}').unwrap_or(text).to_string()
                } else {
                    text.to_string()
                }
            }
            Err(_) => crate::core::bytes::latin1(&buf),
        };
        first_line = false;
        out.push(line);
    }
    Ok(out)
}

/// Hand-built list of payload strings with file load, deduplication, and built-in list presets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SimpleListGenerator {
    pub items: Vec<String>,
    pub entry_text: String,
    pub custom_lists_dir: Option<PathBuf>,
    pub note: String,
}

impl SimpleListGenerator {
    pub fn add_item(&mut self, item: impl Into<String>) {
        let s = item.into();
        if !s.is_empty() && self.items.len() < CAP {
            self.items.push(s);
        }
    }

    pub fn deduplicate(&mut self) {
        let mut seen = HashSet::new();
        self.items.retain(|item| seen.insert(item.clone()));
    }

    pub fn load_from_lines<'a, I>(&mut self, lines: I)
    where
        I: IntoIterator<Item = &'a str>,
    {
        for line in lines {
            if self.items.len() >= CAP {
                break;
            }
            self.items.push(line.to_string());
        }
    }

    /// Append lines loaded from a payload file, recording empty-file status cleanly.
    pub fn apply_loaded_lines(&mut self, lines: Vec<String>) {
        if lines.is_empty() {
            self.note = "Loaded 0 payloads (empty file).".to_string();
            return;
        }
        let before = self.items.len();
        for line in lines {
            if self.items.len() >= CAP {
                break;
            }
            self.items.push(line);
        }
        let added = self.items.len() - before;
        if self.items.len() >= CAP && added > 0 {
            self.note = format!("Loaded {added} payloads (list capped at {CAP}).");
        } else {
            self.note.clear();
        }
    }

    pub fn clear(&mut self) {
        self.items.clear();
        self.note.clear();
    }

    pub fn apply_choice(&mut self, choice: &ListChoice, max_items: usize) -> Result<(), String> {
        if !choice.adds() {
            return Ok(());
        }
        let added = choice.load(max_items)?;
        let mut have: HashSet<String> = self.items.iter().cloned().collect();
        for item in added {
            if self.items.len() >= CAP {
                break;
            }
            if have.insert(item.clone()) {
                self.items.push(item);
            }
        }
        if choice.warns {
            self.note =
                "SQL injection detection payloads added — inspect response anomalies and timings."
                    .to_string();
        }
        Ok(())
    }
}

impl PayloadGenerator for SimpleListGenerator {
    fn label(&self) -> &'static str {
        "simple list"
    }

    fn count(&self) -> Option<usize> {
        Some(self.items.len().min(CAP))
    }

    fn generate(&self) -> Vec<String> {
        self.items.iter().take(CAP).cloned().collect()
    }
}
