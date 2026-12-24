//! Paths are derived from the user's home and an opaque project identifier.
//! The installation directory and the project's own directory stay untouched.
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub(crate) struct Home {
    pub root: PathBuf,
    pub id: String,
    pub temp_web_id: String,
    pub is_temporary: bool,
    pub project: PathBuf,
    pub agents: PathBuf,
    pub sessions: PathBuf,
    pub legacy: PathBuf,
}

static NEXT_TEMP_WEB_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl Home {
    pub fn for_project(path: Option<&Path>) -> Option<Self> {
        Some(Self::new(std::env::home_dir()?.join(".kibo"), path))
    }

    pub fn new(root: PathBuf, path: Option<&Path>) -> Self {
        let mut digest = Sha256::new();
        if let Some(path) = path {
            digest.update(b"project/");
            digest.update(path.as_os_str().as_encoded_bytes());
        } else {
            digest.update(b"temporary");
        }
        let id = hex::encode(digest.finalize());
        let temp_seq = NEXT_TEMP_WEB_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temp_web_id = format!("{temp_seq}");
        let agents = root.join("agents");
        let project = root.join("projects").join(&id);
        // Chat history, notes and writing skills belong to the local user.
        let sessions = agents.join("sessions/chats.json");
        let legacy = root.join("chats").join(format!("{id}.json"));
        Self {
            root,
            id,
            temp_web_id,
            is_temporary: path.is_none(),
            project,
            agents,
            sessions,
            legacy,
        }
    }

    /// Resolves target memory directory scoped uniquely to this project or temporary instance.
    pub fn target_memory_root(&self) -> PathBuf {
        if !self.is_temporary {
            self.project.join("target_memory")
        } else {
            self.root
                .join("target_memory")
                .join(format!("temp-{}-{}", std::process::id(), self.temp_web_id))
        }
    }

    /// Resolves global Kibo web memory directory (`~/.kibo/web_memory/`) shared
    /// across saved and temporary projects (targets remain isolated by `target_key`).
    pub fn web_memory_root(&self, _project_file: Option<&Path>) -> PathBuf {
        self.root.join("web_memory")
    }

    pub fn prepare(&self) -> io::Result<()> {
        directory(&self.root)?;
        for folder in ["agents", "projects", "target_memory", "web_memory", "logs", "cache"] {
            directory(&self.root.join(folder))?;
        }
        directory(&self.project)?;
        directory(&self.target_memory_root())?;
        for folder in ["skills", "memory", "sessions"] {
            directory(&self.agents.join(folder))?;
        }
        for folder in ["pending", "goals", "providers"] {
            directory(&self.agents.join(folder))?;
        }
        let config = self.root.join("config.toml");
        if !config.try_exists()? {
            let mut file = tempfile::NamedTempFile::new_in(&self.root)?;
            file.write_all(b"# Kibo local data\nstorage_version = 1\n")?;
            match file.persist_noclobber(&config) {
                Err(e) if e.error.kind() != io::ErrorKind::AlreadyExists => return Err(e.error),
                _ => {}
            }
        }
        Ok(())
    }

    pub fn pending(&self) -> PathBuf {
        self.agents.join("pending/skills.json")
    }

    /// Enumerate old managed namespaces, including projects never opened after upgrading.
    pub(super) fn legacy_sources(&self) -> io::Result<Vec<LegacySource>> {
        let mut ids = std::collections::BTreeSet::new();
        for base in [
            self.root.join("projects"),
            self.root.join("chats"),
            self.agents.join("pending"),
        ] {
            if !base.try_exists()? {
                continue;
            }
            if !regular(&base.symlink_metadata()?) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            for entry in fs::read_dir(&base)? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(id) = name.to_str().and_then(|s| s.split('.').next()) else {
                    continue;
                };
                if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    ids.insert(id.to_owned());
                }
            }
        }
        let temporary = Self::new(self.root.clone(), None).id;
        ids.insert(temporary.clone());
        let mut sources = Vec::new();
        for id in ids {
            let project = self.root.join("projects").join(&id);
            for path in [
                &project,
                &project.join("sessions"),
                &project.join("memory"),
                &project.join("skills"),
            ] {
                if path.try_exists()? && !regular(&path.symlink_metadata()?) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            let sessions = if id == temporary {
                self.agents.join("sessions/temporary.json")
            } else {
                project.join("sessions/chats.json")
            };
            sources.push(LegacySource {
                database: if id == temporary {
                    self.agents.join("sessions/temporary-sessions.db")
                } else {
                    project.join("sessions/sessions.db")
                },
                sessions,
                legacy: self.root.join("chats").join(format!("{id}.json")),
                pending: self.agents.join("pending").join(format!("{id}.json")),
                project,
            });
        }
        Ok(sources)
    }

    pub fn goals(&self) -> PathBuf {
        self.agents.join("goals").join(format!("{}.json", self.id))
    }
}

pub(super) struct LegacySource {
    pub project: PathBuf,
    pub sessions: PathBuf,
    pub database: PathBuf,
    pub legacy: PathBuf,
    pub pending: PathBuf,
}

pub fn regular(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    !meta.is_symlink()
}

pub fn directory(path: &Path) -> io::Result<()> {
    match fs::create_dir(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let meta = path.symlink_metadata()?;
    if !regular(&meta) || !meta.is_dir() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

pub fn read_text(path: &Path, limit: usize) -> io::Result<String> {
    let meta = path.symlink_metadata()?;
    if !regular(&meta) || !meta.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut text = String::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_string(&mut text)?;
    if text.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(text)
}

pub fn atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;
    Ok(())
}
