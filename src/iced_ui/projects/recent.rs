//! Recent Rust project paths live outside the workspace and preference exports.
use super::*;
use serde::{Deserialize, Serialize};

const MAX: usize = 20;
#[derive(Deserialize, Serialize)]
pub(super) struct Entry {
    pub path: PathBuf,
    pub accessed: i64,
}
impl Entry {
    pub fn name(&self) -> &str {
        self.path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
    }
    pub fn date(&self) -> String {
        chrono::DateTime::from_timestamp_millis(self.accessed)
            .map(|v| {
                v.with_timezone(&chrono::Local)
                    .format("%d/%m/%Y")
                    .to_string()
            })
            .unwrap_or_default()
    }
}

#[derive(Default)]
pub(super) struct History {
    pub entries: Vec<Entry>,
    pub file: Option<PathBuf>,
}
impl History {
    pub fn read(file: Option<PathBuf>) -> Self {
        let Some(path) = file else {
            return Self::default();
        };
        let mut entries: Vec<Entry> = if path.exists() {
            let Some(values) = kibo::read_local(&path)
                .ok()
                .and_then(|data| serde_json::from_slice(crate::platform::without_bom(&data)).ok())
            else {
                // Never replace an unreadable list with a partial history.
                return Self::default();
            };
            values
        } else {
            Vec::new()
        };
        entries.retain(|e| e.path.is_absolute() && e.path.is_file());
        entries.truncate(MAX);
        Self {
            entries,
            file: Some(path),
        }
    }
    pub fn remember(&mut self, path: PathBuf) -> kibo::Result<()> {
        self.entries.retain(|e| e.path != path && e.path.is_file());
        self.entries.insert(
            0,
            Entry {
                path,
                accessed: chrono::Local::now().timestamp_millis(),
            },
        );
        self.entries.truncate(MAX);
        if let Some(file) = &self.file {
            if let Some(parent) = file.parent() {
                std::fs::create_dir_all(parent)?;
            }
            kibo::save_local(file, &serde_json::to_vec(&self.entries)?)?;
        }
        Ok(())
    }
    pub fn sorted(&self, form: &Form) -> Vec<usize> {
        let mut indices = (0..self.entries.len()).collect::<Vec<_>>();
        indices.sort_by(|&a, &b| {
            let (a, b) = (&self.entries[a], &self.entries[b]);
            let ordering = match form.sort {
                Sort::Name => a.name().to_lowercase().cmp(&b.name().to_lowercase()),
                Sort::File => a.path.cmp(&b.path),
                Sort::Accessed => a.accessed.cmp(&b.accessed),
            };
            if form.ascending {
                ordering
            } else {
                ordering.reverse()
            }
        });
        indices
    }
}
