//! Timer and copy options from ui.AutoBackup.
use crate::core::{project_options, settings::Settings};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub const AUTO: &str = "backup.auto";
pub const MINUTES: &str = "backup.minutes";
pub const IN_SCOPE: &str = "backup.inScopeOnly";
pub const PROGRESS: &str = "backup.progress";
pub const DELETE_ON_EXIT: &str = "backup.deleteOnExit";

pub fn file_for(project: &Path) -> PathBuf {
    let mut file = project.as_os_str().to_owned();
    file.push(".bak");
    file.into()
}

pub fn due(settings: &Settings, on_disk: bool, elapsed: Duration) -> bool {
    let minutes = settings.get_int(MINUTES, 30).max(1) as u64;
    on_disk && settings.get_bool(AUTO, false) && elapsed >= Duration::from_secs(minutes * 60)
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub in_scope_only: bool,
    pub keep_audit_bodies: bool,
    pub body_cap_bytes: usize,
}

/// The project owner supplies the same serialized save operation as Save As.
/// Progress callbacks post to the desktop event queue.
pub trait ProjectBackup: Send + Sync {
    fn settings(&self) -> &Settings;
    fn project_file(&self) -> Option<PathBuf>;
    fn save_copy(&self, project: &Path, target: &Path, options: Options) -> io::Result<()>;
    fn progress(&self, target: Option<&Path>);
    fn report_error(&self, message: &str);
}

pub fn back_up(project: &dyn ProjectBackup) -> io::Result<Option<PathBuf>> {
    let Some(source) = project.project_file() else {
        return Ok(None);
    };
    let target = file_for(&source);
    let settings = project.settings();
    let options = Options {
        in_scope_only: settings.get_bool(IN_SCOPE, false),
        keep_audit_bodies: project_options::keep_audit_bodies(settings),
        body_cap_bytes: project_options::body_cap_bytes(settings),
    };
    let show = settings.get_bool(PROGRESS, false);
    if show {
        project.progress(Some(&target));
    }
    let saved = project.save_copy(&source, &target, options);
    if show {
        project.progress(None);
    }
    saved?;
    Ok(Some(target))
}

#[derive(Default)]
pub struct AutoBackup {
    timer: Option<(Sender<()>, JoinHandle<()>)>,
}
impl AutoBackup {
    pub fn start(&mut self, project: Arc<dyn ProjectBackup>) -> io::Result<()> {
        if self.timer.is_some() {
            return Ok(());
        }
        let (stop, rx) = mpsc::channel();
        let handle = crate::core::resource_pool::spawn_managed(
            crate::core::resource_pool::ThreadClass::Service,
            "auto-backup",
            move || {
                let mut last = Instant::now();
                while let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_secs(20))
                {
                    if !due(
                        project.settings(),
                        project.project_file().is_some(),
                        last.elapsed(),
                    ) {
                        continue;
                    }
                    last = Instant::now();
                    if let Err(error) = back_up(project.as_ref()) {
                        project.report_error(&format!("Automatic backup failed: {error}"));
                    }
                }
            })?;
        self.timer = Some((stop, handle));
        Ok(())
    }
    pub fn stop(&mut self) -> io::Result<()> {
        if let Some((stop, worker)) = self.timer.take() {
            let _ = stop.send(());
            worker
                .join()
                .map_err(|_| io::Error::other("backup worker panicked"))?;
        }
        Ok(())
    }
    /// Only call after the current project has been saved successfully.
    pub fn on_clean_exit(&mut self, project: &dyn ProjectBackup) -> io::Result<()> {
        self.stop()?;
        if !project.settings().get_bool(DELETE_ON_EXIT, false) {
            return Ok(());
        }
        let Some(path) = project.project_file() else {
            return Ok(());
        };
        match fs::remove_file(file_for(&path)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}
impl Drop for AutoBackup {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::settings::Preferences;
    use tempfile::tempdir;

    #[test]
    fn backup_due_only_for_disk_project_when_enabled_after_interval() {
        let settings = Settings::new(Preferences::default());
        assert!(!due(&settings, true, Duration::from_secs(100 * 60)));

        settings.set_bool(AUTO, true).unwrap();
        settings.set_int(MINUTES, 10).unwrap();
        assert!(!due(&settings, false, Duration::from_secs(100 * 60)));
        assert!(!due(&settings, true, Duration::from_secs(9 * 60)));
        assert!(due(&settings, true, Duration::from_secs(10 * 60)));

        settings.set_int(MINUTES, 0).unwrap();
        assert!(!due(&settings, true, Duration::from_secs(30)));
        assert!(due(&settings, true, Duration::from_secs(60)));
    }

    #[test]
    fn backup_file_sits_beside_project_with_bak_extension() {
        assert_eq!(
            file_for(Path::new("/work/acme.osuite")),
            PathBuf::from("/work/acme.osuite.bak")
        );
    }

    #[test]
    fn backup_writes_beside_source_without_sqlite() {
        struct LocalBackup {
            settings: Settings,
            project: PathBuf,
        }
        impl ProjectBackup for LocalBackup {
            fn settings(&self) -> &Settings {
                &self.settings
            }
            fn project_file(&self) -> Option<PathBuf> {
                Some(self.project.clone())
            }
            fn save_copy(
                &self,
                _project: &Path,
                target: &Path,
                _options: Options,
            ) -> io::Result<()> {
                fs::write(target, b"backup-payload")
            }
            fn progress(&self, _target: Option<&Path>) {}
            fn report_error(&self, _message: &str) {}
        }

        let dir = tempdir().unwrap();
        let src = dir.path().join("acme.osuite");
        fs::write(&src, b"original").unwrap();
        let owner = LocalBackup {
            settings: Settings::new(Preferences::default()),
            project: src.clone(),
        };

        let written = back_up(&owner).unwrap().unwrap();
        assert_eq!(written, dir.path().join("acme.osuite.bak"));
        assert_eq!(fs::read(&written).unwrap(), b"backup-payload");
        assert!(
            fs::read_dir(dir.path()).unwrap().all(|e| !e
                .unwrap()
                .path()
                .to_string_lossy()
                .ends_with(".sqlite3"))
        );
    }
}
