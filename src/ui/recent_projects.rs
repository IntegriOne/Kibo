//! Startup history in the TSV format used by ui.RecentProjects.
use crate::core::{Result, save_local};
use std::{
    fmt::Write,
    fs,
    path::{self, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX: usize = 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub file: PathBuf,
    pub last_accessed: i64,
}

fn store(home: &Path) -> PathBuf {
    home.join(".kibo").join("recent-projects.tsv")
}

pub fn escape(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => result.push_str("\\\\"),
            '\t' => result.push_str("\\t"),
            '\r' => result.push_str("\\r"),
            '\n' => result.push_str("\\n"),
            other => result.push(other),
        }
    }
    result
}
pub fn unescape(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            result.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => result.push('\t'),
            Some('r') => result.push('\r'),
            Some('n') => result.push('\n'),
            Some('\\') | None => result.push('\\'),
            Some(unknown) => {
                result.push('\\');
                result.push(unknown);
            }
        }
    }
    result
}

pub fn base_name(file: &Path) -> String {
    file.file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}
pub fn load(home: &Path) -> Vec<Entry> {
    let Ok(text) = fs::read_to_string(store(home)) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| {
            let mut fields = line.splitn(3, '\t');
            fields.next()?;
            let file = PathBuf::from(unescape(fields.next()?));
            let last_accessed = fields.next()?.parse().ok()?;
            if !file.is_file() {
                return None;
            }
            let name = file.file_name()?.to_string_lossy().into_owned();
            Some(Entry {
                name,
                file,
                last_accessed,
            })
        })
        .collect()
}

/// Record the absolute path without resolving symlinks, preserving the name
/// the user chose in the file picker.
pub fn record(home: &Path, name: &str, file: &Path) -> Result<()> {
    let file = path::absolute(file)?;
    let mut entries = load(home);
    entries.retain(|e| path::absolute(&e.file).is_ok_and(|p| p != file));
    let shown = file
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(name)
        .to_owned();
    let last_accessed = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    entries.insert(
        0,
        Entry {
            name: shown,
            file,
            last_accessed,
        },
    );
    let mut text = String::new();
    for entry in entries.into_iter().take(MAX) {
        let file = path::absolute(entry.file)?;
        let value = file.to_str().ok_or("project path is not UTF-8")?;
        writeln!(
            text,
            "{}\t{}\t{}",
            escape(&entry.name),
            escape(value),
            entry.last_accessed
        )?;
    }
    let path = store(home);
    fs::create_dir_all(home.join(".kibo"))?;
    save_local(&path, text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn escaping_a_field_and_reading_it_back_gives_the_same_text() {
        for s in [
            "plain",
            "a\tb",
            "a\nb",
            "a\r\nb",
            "C:\\temp\\new",
            "a\\tb",
            "ends\\",
            "",
        ] {
            assert_eq!(unescape(&escape(s)), s, "round trip for {s:?}");
        }
        let escaped = escape("a\tb\nc\rd");
        assert!(!escaped.contains(['\t', '\n', '\r']));
    }

    #[test]
    fn recent_projects_record_load_deduplicates_and_filters_missing() {
        let dir = tempdir().unwrap();
        let nested = dir.path().join("sub dir");
        fs::create_dir_all(&nested).unwrap();
        let first = nested.join("first.osuite");
        let second = dir.path().join("second.osuite");
        let missing = dir.path().join("missing.osuite");
        for f in [&first, &second, &missing] {
            fs::write(f, b"x").unwrap();
        }
        record(dir.path(), "a", &missing).unwrap();
        record(dir.path(), "b", &first).unwrap();
        record(dir.path(), "c", &second).unwrap();
        record(dir.path(), "b", &first).unwrap();
        fs::remove_file(&missing).unwrap();

        let got = load(dir.path());
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].file, first);
        assert_eq!(got[0].name, "first.osuite");
        assert_eq!(got[1].file, second);
        assert_eq!(base_name(&first), "first");
    }
}
