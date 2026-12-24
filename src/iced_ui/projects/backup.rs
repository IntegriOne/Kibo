//! Snapshot the active Rust workspace on Iced's timer. Never write to the source.
use super::*;
use iced::{
    Subscription,
    time::{Duration, Instant},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    pub enabled: bool,
    pub minutes: u32,
    pub scoped: bool,
    pub progress: bool,
    pub cleanup: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            enabled: false,
            minutes: 30,
            scoped: false,
            progress: false,
            cleanup: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Backup {
    path: PathBuf,
    digest: [u8; 32],
}

impl Backup {
    fn inspect(path: PathBuf) -> kibo::Result<Self> {
        if !path.symlink_metadata()?.is_file() {
            return Err("Backup is not a regular file.".into());
        }
        let digest = Sha256::digest(kibo::read_local(&path)?).into();
        Ok(Self { path, digest })
    }

    fn unchanged(&self) -> bool {
        Self::inspect(self.path.clone()).is_ok_and(|b| b.digest == self.digest)
    }
}

fn write_copy(
    source: &Path,
    previous: Option<&Backup>,
    snapshot: &Project,
) -> kibo::Result<Backup> {
    if let Some(old) = previous.filter(|b| b.unchanged()) {
        snapshot.save(&old.path)?;
        return Backup::inspect(old.path.clone());
    }
    // A file from another session or changed by another app belongs to the user.
    for index in 0..1000 {
        let mut name = source.as_os_str().to_owned();
        if index != 0 {
            name.push(format!(".{index}"));
        }
        name.push(".bak");
        let path = PathBuf::from(name);
        if path.try_exists()? {
            continue;
        }
        snapshot.create(&path)?;
        return Backup::inspect(path);
    }
    Err("Could not find a free backup filename.".into())
}

#[derive(Clone, Debug)]
pub enum Event {
    Options(Options),
    Reset,
    Minutes(String),
    Tick(Instant),
    Now,
    Finished(Result<Backup, String>),
}

pub struct State {
    started: Instant,
    owned: Option<Backup>,
    pub notice: String,
    pub invalid_minutes: Option<String>,
    pub running: bool,
    pub exiting: bool,
    changed: bool,
}
impl Default for State {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            owned: None,
            notice: String::new(),
            invalid_minutes: None,
            running: false,
            exiting: false,
            changed: false,
        }
    }
}

impl State {
    pub(super) fn change_project(&mut self) {
        *self = Self {
            running: self.running,
            changed: self.running,
            ..Self::default()
        };
    }

    fn due(&self, opts: Options, now: Instant) -> bool {
        opts.enabled
            && self.invalid_minutes.is_none()
            && !self.running
            && now.saturating_duration_since(self.started)
                >= Duration::from_secs(u64::from(opts.minutes.max(1)) * 60)
    }
}

impl super::State {
    pub(crate) fn on_disk(&self) -> bool {
        self.current.is_some()
    }
}

impl App {
    pub(crate) fn record_opened_project(&mut self, path: &Path) {
        if path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("bak"))
        {
            self.name = format!("Recovered - {}", self.name);
            self.mark_dirty();
        } else {
            self.projects.record(path);
        }
    }

    pub(crate) fn backup_timer(&self) -> Subscription<M> {
        let b = &self.projects.backup;
        if self.settings.store.backup.enabled
            && self.projects.current.is_some()
            && b.invalid_minutes.is_none()
        {
            iced::time::every(Duration::from_secs(20)).map(|now| M::Backup(Event::Tick(now)))
        } else {
            Subscription::none()
        }
    }

    pub(crate) fn backup_event(&mut self, event: Event) -> Task<M> {
        let opts = &mut self.settings.store.backup;
        let b = &mut self.projects.backup;
        if let Event::Finished(result) = event {
            if !b.running {
                return Task::none();
            }
            b.running = false;
            if !b.changed {
                match result {
                    Ok(copy) => {
                        b.notice = format!(
                            "Last backup at {}  ·  {}",
                            chrono::Local::now().format("%H:%M:%S"),
                            copy.path.display()
                        );
                        b.owned = Some(copy);
                    }
                    Err(e) => {
                        b.notice = format!("Backup failed. {e}");
                        self.status.clone_from(&b.notice);
                        self.events.record(Activity::FileActionFailed);
                    }
                }
            }
            if b.exiting {
                return self.finish_session();
            }
            return Task::none();
        }
        let Some(path) = self.projects.current.as_ref() else {
            return Task::none();
        };
        if b.running || b.exiting {
            return Task::none();
        }
        match event {
            Event::Reset => {
                b.invalid_minutes = None;
                *opts = Options::default();
                self.settings.persist();
            }
            Event::Options(next) => {
                if next.enabled != opts.enabled {
                    b.started = Instant::now();
                }
                *opts = next;
                self.settings.persist();
            }
            Event::Minutes(text) => match text.parse::<u32>() {
                Ok(n @ 1..=99999) => {
                    opts.minutes = n;
                    b.invalid_minutes = None;
                    b.started = Instant::now();
                    self.settings.persist();
                }
                _ => b.invalid_minutes = Some(text),
            },
            Event::Tick(t) if !b.due(*opts, t) => (),
            Event::Now | Event::Tick(_) => {
                let scoped = opts.scoped;
                let prior = b.owned.clone();
                let source = path.clone();
                b.started = Instant::now();
                b.running = true;
                b.changed = false;
                if !scoped && self.dirty {
                    self.sync_intruder_project();
                }
                let mut snapshot = manage::Options::backup(&self.project, scoped);
                if !scoped {
                    if self.dirty {
                        snapshot.proxy_history = self.traffic.proxy_history.clone();
                        snapshot.tasks.clone_from(&self.tasks);
                    }
                    snapshot.intruder_results = self.snapshot_intruder_results();
                    self.merge_live_collaborator_into(&mut snapshot);
                    self.capture_dashboard_view(&mut snapshot);
                }
                return Task::perform(
                    async move {
                        kibo::core::resource_pool::spawn_blocking_managed(
                            kibo::core::resource_pool::ThreadClass::Io,
                            "ui-backup-write",
                            move || {
                            write_copy(&source, prior.as_ref(), &snapshot)
                                .map_err(|e| e.to_string())
                        })
                        .await
                        .map_err(|e| e.to_string())?
                    },
                    |result| M::Backup(Event::Finished(result)),
                );
            }
            Event::Finished(_) => unreachable!(),
        }
        Task::none()
    }

    pub(crate) fn finish_session(&mut self) -> Task<M> {
        self.stop_auto_scan();
        self.settings.close_engine_status();
        if self.auto_saving {
            self.auto_save_exiting = true;
            return Task::none();
        }
        if self.auto_save_target().is_some() {
            let _ = self.collect_listener_history();
            if self.dirty {
                return self.run_auto_save(true);
            }
        }
        let b = &mut self.projects.backup;
        if b.running {
            b.exiting = true;
            return Task::none();
        }
        if self.settings.store.backup.cleanup
            && !self.dirty
            && let Some(source) = &self.projects.current
            && let Some(copy) = &b.owned
        {
            b.exiting = true;
            let (source, copy) = (source.clone(), copy.clone());
            return Task::future(async move {
                // Only remove a redundant copy. A readable but different source
                // may have been replaced externally; keep scoped copies if they differ too.
                let _ = kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "ui-backup-prune",
                    move || {
                    if Backup::inspect(source).is_ok_and(|saved| saved.digest == copy.digest)
                        && copy.unchanged()
                    {
                        let _ = std::fs::remove_file(&copy.path);
                    }
                    kibo::proxy::embedded_browser::shutdown();
                })
                .await;
            })
            .then(|()| iced::exit());
        }
        kibo::proxy::embedded_browser::shutdown();
        iced::exit()
    }
}

#[cfg(test)]
mod tests;
