//! Per-user destinations for files explicitly saved from the desktop.
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
pub(crate) struct Folder(&'static str);

pub(crate) const PROJECTS: Folder = Folder("projects");
pub(crate) const REPORTS: Folder = Folder("reports");
pub(crate) const INTRUDER: Folder = Folder("intruder");
pub(crate) const PROXY: Folder = Folder("proxy");
pub(crate) const REPEATER: Folder = Folder("repeater");
pub(crate) const SEQUENCER: Folder = Folder("sequencer");
pub(crate) const CHAT: Folder = Folder("chat");
pub(crate) const EXPORTS: Folder = Folder("exports");

const FOLDERS: &[Folder] = &[
    PROJECTS, REPORTS, INTRUDER, PROXY, REPEATER, SEQUENCER, CHAT, EXPORTS,
];

pub(crate) fn profile() -> Option<PathBuf> {
    // HOME can point to a shell-specific directory on Windows. Match the MSI.
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(key)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::home_dir().filter(|p| p.is_absolute()))
}

pub(crate) fn initialize() {
    if let Some(home) = profile() {
        for folder in FOLDERS {
            // A blocked destination must not prevent startup or the other exports.
            let _ = folder.create(&home);
        }
    }
}

impl Folder {
    fn create(self, home: &Path) -> std::io::Result<PathBuf> {
        let dir = home.join("kibo").join(self.0);
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(&dir)?;
        Ok(dir)
    }

    pub(crate) fn directory(self) -> Option<PathBuf> {
        let home = profile()?;
        self.create(&home).ok()
    }

    pub(crate) fn dialog(self) -> rfd::FileDialog {
        let dialog = rfd::FileDialog::new();
        match self.directory() {
            Some(dir) => dialog.set_directory(dir),
            None => dialog,
        }
    }

    pub(crate) fn async_dialog(self) -> rfd::AsyncFileDialog {
        let dialog = rfd::AsyncFileDialog::new();
        match self.directory() {
            Some(dir) => dialog.set_directory(dir),
            None => dialog,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_private_folders_and_preserves_existing_results() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("kibo");
        for folder in FOLDERS {
            let path = folder.create(home.path()).unwrap();
            assert_eq!(path.parent(), Some(root.as_path()));
            assert!(path.is_dir());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
            }
        }
        let file = root.join("intruder/results.csv");
        std::fs::write(&file, "existing").unwrap();
        INTRUDER.create(home.path()).unwrap();
        assert_eq!(std::fs::read_to_string(file).unwrap(), "existing");
    }

    #[test]
    fn kibo_does_not_move_or_reuse_legacy_results() {
        let home = tempfile::tempdir().unwrap();
        let legacy = home.path().join("opensuite/projects");
        std::fs::create_dir_all(&legacy).unwrap();
        let file = legacy.join("existing.osrust");
        std::fs::write(&file, b"unchanged").unwrap();
        let projects = PROJECTS.create(home.path()).unwrap();
        assert_eq!(projects, home.path().join("kibo/projects"));
        assert!(!projects.join("existing.osrust").exists());
        assert_eq!(std::fs::read(file).unwrap(), b"unchanged");
    }

    #[test]
    fn conflicting_file_is_left_untouched() {
        let home = tempfile::tempdir().unwrap();
        let conflict = home.path().join("kibo");
        std::fs::write(&conflict, "keep").unwrap();
        assert!(PROJECTS.create(home.path()).is_err());
        assert_eq!(std::fs::read_to_string(conflict).unwrap(), "keep");
    }
}
