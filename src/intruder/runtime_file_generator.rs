//! Runtime file payload generator (from `intruder.RuntimeFileGenerator`).

use crate::intruder::payload_generator::{CAP, PayloadGenerator};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

/// Streams payload lines from a file on disk at attack time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeFileGenerator {
    pub path: Option<PathBuf>,
    pub line_count: Option<usize>,
    pub status: String,
}

impl Default for RuntimeFileGenerator {
    fn default() -> Self {
        Self {
            path: None,
            line_count: None,
            status: "No file selected".to_string(),
        }
    }
}

fn read_lossy_lines(file: std::fs::File, limit: Option<usize>) -> std::io::Result<Vec<String>> {
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut out = Vec::new();
    loop {
        if limit.is_some_and(|cap| out.len() >= cap) {
            break;
        }
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        out.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Ok(out)
}

fn count_lossy_lines(file: std::fs::File) -> std::io::Result<usize> {
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut count = 0usize;
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        count = count.saturating_add(1);
    }
    Ok(count)
}

impl RuntimeFileGenerator {
    /// Inspect `path` and count its lines without blocking caller coordination logic.
    pub fn inspect_file(path: PathBuf) -> Self {
        match std::fs::File::open(&path).and_then(count_lossy_lines) {
            Ok(count) => {
                let status = if count > CAP {
                    format!("{count} lines (using first {CAP})")
                } else {
                    format!("{count} lines")
                };
                Self {
                    path: Some(path),
                    line_count: Some(count),
                    status,
                }
            }
            Err(err) => Self {
                path: Some(path),
                line_count: None,
                status: format!("Could not read file: {err}"),
            },
        }
    }

    pub fn set_file(&mut self, path: PathBuf) {
        *self = Self::inspect_file(path);
    }
}

impl PayloadGenerator for RuntimeFileGenerator {
    fn label(&self) -> &'static str {
        "runtime file"
    }

    fn count(&self) -> Option<usize> {
        self.line_count.map(|n| n.min(CAP))
    }

    fn generate(&self) -> Vec<String> {
        let Some(ref path) = self.path else {
            return Vec::new();
        };
        let Ok(file) = std::fs::File::open(path) else {
            return Vec::new();
        };
        read_lossy_lines(file, Some(CAP)).unwrap_or_default()
    }
}
