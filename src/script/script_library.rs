//! Listing and reading existing local script sources from script.ScriptLibrary.
use std::{collections::BTreeMap, fs, path::PathBuf, time::UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub file: PathBuf,
    pub modified: i64,
    pub size: u64,
}
pub struct ScriptLibrary {
    dir: PathBuf,
}

pub(crate) fn rust_hash(s: &str) -> i32 {
    s.encode_utf16().fold(0i32, |hash, c| {
        hash.wrapping_mul(31).wrapping_add(i32::from(c))
    })
}

impl ScriptLibrary {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }
    pub fn entries(&self) -> Vec<Entry> {
        let Ok(dir) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut entries: Vec<_> = dir
            .flatten()
            .filter_map(|entry| {
                let file = entry.path();
                let name = file
                    .file_name()?
                    .to_str()?
                    .strip_suffix(".java")?
                    .to_owned();
                let meta = entry.metadata().ok()?;
                if !meta.is_file() {
                    return None;
                }
                let modified = match meta.modified().ok()?.duration_since(UNIX_EPOCH) {
                    Ok(d) => d.as_millis() as i64,
                    Err(e) => -(e.duration().as_millis() as i64),
                };
                Some(Entry {
                    name,
                    file,
                    modified,
                    size: meta.len(),
                })
            })
            .collect();
        entries.sort_by(|a, b| a.name.encode_utf16().cmp(b.name.encode_utf16()));
        entries
    }
    pub fn scripts(&self) -> BTreeMap<String, String> {
        self.entries()
            .into_iter()
            .filter_map(|e| Some((e.name, fs::read_to_string(e.file).ok()?)))
            .collect()
    }
    pub fn stamp(&self) -> i64 {
        let mut hash = 17i64;
        for e in self.entries() {
            for value in [i64::from(rust_hash(&e.name)), e.modified, e.size as i64] {
                hash = hash.wrapping_mul(31).wrapping_add(value);
            }
        }
        hash
    }
}
