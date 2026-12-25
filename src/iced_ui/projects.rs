//! Project chooser shared by the initial window and the Project menu.
pub(crate) mod backup;
pub(crate) mod help;
mod info;
mod manage;
mod recent;
#[cfg(test)]
mod tests;
mod view;

use super::{Activity, App, Message as M, Popup, Project, View, Window, settings};
use iced::{Task, keyboard, window};
use rfd::AsyncFileDialog;
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};

pub(super) fn open_dialog() -> AsyncFileDialog {
    crate::outputs::PROJECTS
        .async_dialog()
        .set_title("Open project or recover from a backup")
        .add_filter(
            "Projects and backups",
            &["osrust", "bak", "osuite", "otrap"],
        )
}

pub(super) fn load_project(path: &Path) -> kibo::Result<Project> {
    Project::load(path).map_err(|error| {
        let mut header = [0; 4];
        match std::fs::File::open(path) {
            Ok(mut file) => {
                if file.read_exact(&mut header).is_ok() {
                    // Inspect only signatures. The legacy store and ZIP archives can contain objects.
                    let kind = match &header {
                        b"OTR1" => return "Legacy V7 archive. Use Import traffic to read V7 HTTP and WebSocket history directly. Settings and tool state are not migrated. For other versions, export HAR or traffic XML first.".into(),
                        b"PK\x03\x04" => "ZIP archives (including legacy project archives) cannot be opened as Rust projects.",
                        _ => return error,
                    };
                    return format!("{kind} Export traffic as HAR from Logger or use Save items in Target to export XML, then select Import traffic in Kibo. This does not migrate the whole project.").into();
                }
                error
            }
            Err(open_err) if open_err.kind() == std::io::ErrorKind::NotFound => {
                format!("Project file not found: {}", path.display()).into()
            }
            Err(open_err) => format!("Could not open {}: {open_err}", path.display()).into(),
        }
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Temporary,
    New,
    Open,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sort {
    Name,
    File,
    #[default]
    Accessed,
}
#[derive(Clone, Debug)]
pub enum Event {
    Manage(manage::Action),
    Select(Mode),
    #[cfg_attr(not(test), allow(dead_code))]
    Profile(kibo::core::ProjectProfile),
    Name(String),
    File(Mode, String),
    Browse(Mode),
    Browsed(Mode, Option<PathBuf>),
    Recent(usize),
    SwitchRecent(usize),
    Order(Sort),
    Pause(bool),
    Discard(bool),
    ReviewIntercept,
    Next,
    Cancel,
    Exit,
}
use Event as E;

#[derive(Default)]
struct Form {
    mode: Mode,
    profile: kibo::core::ProjectProfile,
    name: String,
    new_file: String,
    open_file: String,
    pause: bool,
    discard: bool,
    error: String,
    sort: Sort,
    ascending: bool,
}
impl Form {
    fn select(&mut self, mode: Mode) {
        self.mode = mode;
        if mode == Mode::New && self.new_file.trim().is_empty() {
            let name = chrono::Local::now()
                .format("project-%Y%m%d-%H%M%S.osrust")
                .to_string();
            self.new_file = crate::outputs::PROJECTS
                .directory()
                .or_else(std::env::home_dir)
                .unwrap_or_default()
                .join(&name)
                .to_string_lossy()
                .into_owned();
            self.name = name;
        }
    }

    fn set_name(&mut self, name: String) {
        self.select(Mode::New);
        self.name = name;
        let safe = self
            .name
            .trim()
            .replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_");
        if !safe.is_empty() && safe != "." && safe != ".." {
            self.new_file = Path::new(&self.new_file)
                .with_file_name(safe)
                .to_string_lossy()
                .into_owned();
        }
    }

    fn set_file(&mut self, mode: Mode, file: String) {
        self.mode = mode;
        if mode == Mode::New {
            self.name = Path::new(file.trim())
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            self.new_file = file;
        } else {
            self.open_file = file;
        }
    }

    fn browse_dialog(&mut self, mode: Mode) -> AsyncFileDialog {
        if mode == Mode::Open {
            return open_dialog();
        }
        self.select(Mode::New);
        let mut dialog = AsyncFileDialog::new()
            .add_filter("Kibo", &["osrust"])
            .set_title("Choose a file for the new project")
            .set_file_name(&self.name);
        if let Some(parent) = Path::new(&self.new_file)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            dialog = dialog.set_directory(parent);
        }
        dialog
    }

    fn path(&self) -> kibo::Result<Option<PathBuf>> {
        let file = match self.mode {
            Mode::Temporary => return Ok(None),
            Mode::Open => self.open_file.trim(),
            Mode::New => {
                if matches!(self.name.trim(), "" | "." | "..") {
                    return Err("Enter a project name.".into());
                }
                self.new_file.trim()
            }
        };
        if file.is_empty() {
            return Err("Choose a project file.".into());
        }
        let mut path = std::path::absolute(file)?;
        if self.mode == Mode::New {
            if path.extension().is_none() {
                path.set_extension("osrust");
            }
            if !path
                .extension()
                .is_some_and(|v| v.eq_ignore_ascii_case("osrust"))
            {
                return Err("Use the .osrust extension for a Rust project.".into());
            }
        }
        Ok(Some(path))
    }
}

#[derive(Default)]
pub(super) struct State {
    pub welcome: bool,
    pub welcome_width: f32,
    form: Form,
    recent: recent::History,
    current: Option<PathBuf>,
    pub(super) pending_switch: Option<PathBuf>,
    manage: manage::Dialog,
    pub backup: backup::State,
    pub help: help::State,
}
impl State {
    pub(super) fn show_start_error(&mut self, error: String) {
        self.form.error = error;
    }

    pub fn load_recent(&mut self) {
        self.recent = recent::History::read(
            settings::Store::path().map(|p| p.with_file_name("iced-recent.json")),
        );
    }

    pub(super) fn is_current_recent(&self, index: usize) -> bool {
        self.recent
            .entries
            .get(index)
            .is_some_and(|e| self.current.as_deref() == Some(e.path.as_path()))
    }

    pub(super) fn recent_switch_entries(&self) -> Vec<(usize, String)> {
        let mut counts = std::collections::HashMap::<String, usize>::new();
        let stems: Vec<String> = self
            .recent
            .entries
            .iter()
            .map(|entry| {
                let stem = entry
                    .path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| entry.name())
                    .to_owned();
                *counts.entry(stem.to_lowercase()).or_default() += 1;
                stem
            })
            .collect();
        self.recent
            .entries
            .iter()
            .zip(stems)
            .enumerate()
            .map(|(i, (entry, stem))| {
                let duplicate = counts.get(&stem.to_lowercase()).copied().unwrap_or(0) > 1;
                let label = if duplicate {
                    if let Some(parent) = entry
                        .path
                        .parent()
                        .and_then(|p| p.file_name())
                        .and_then(|s| s.to_str())
                        .filter(|s| !s.is_empty())
                    {
                        format!("{stem} ({parent})")
                    } else {
                        stem
                    }
                } else {
                    stem
                };
                (i, label)
            })
            .collect()
    }
    pub fn clear_form(&mut self) {
        self.form = Form::default();
        self.current = None;
        self.pending_switch = None;
        self.backup.change_project();
        self.manage = Default::default();
        self.help = Default::default();
        self.welcome = false;
    }
    pub fn record(&mut self, path: &Path) {
        let path = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
        if self.current.as_ref() != Some(&path) {
            self.backup.change_project();
        }
        self.current = Some(path.clone());
        // An unavailable preferences folder must not turn a successful project save into a failure.
        let _ = self.recent.remember(path);
    }
    pub fn save_dialog(&self) -> AsyncFileDialog {
        let mut dlg = crate::outputs::PROJECTS
            .async_dialog()
            .set_title("Save plaintext project — may contain sensitive data")
            .add_filter("Kibo", &["osrust"]);
        if let Some(path) = &self.current {
            if let Some(parent) = path.parent() {
                dlg = dlg.set_directory(parent);
            }
            if let Some(file) = path.file_name() {
                dlg = dlg.set_file_name(file.to_string_lossy());
            }
        } else {
            dlg = dlg.set_file_name("workspace.osrust");
        }
        dlg
    }
}

impl App {
    pub(super) fn start_welcome(&mut self) -> Task<M> {
        let (id, open) = window::open(window::Settings {
            size: iced::Size::new(920., 555.),
            min_size: Some(iced::Size::new(800., 480.)),
            position: window::Position::Centered,
            icon: super::icon(),
            exit_on_close_request: false,
            ..Default::default()
        });
        self.main_window = id;
        self.projects.welcome = true;
        self.projects.welcome_width = 920.;
        self.projects.form.pause = self.settings.store.current.pause;
        open.map(|_| M::Ignore)
    }

    pub(super) fn choose_project(&mut self, path: Option<&Path>) {
        let mut form = Form {
            pause: self.settings.store.current.pause,
            ..Default::default()
        };
        if let Some(path) = path {
            form.set_file(Mode::Open, path.to_string_lossy().into_owned());
        }
        self.projects.form = form;
        self.popup = Some(Popup::ChooseProject);
    }

    // Gate shortcuts and edits while a project decision covers the workspace.
    pub(super) fn project_modal(&mut self, message: &M) -> Option<Task<M>> {
        let choosing = self.projects.welcome || self.popup == Some(Popup::ChooseProject);
        if !choosing && self.popup != Some(Popup::Exit) {
            return None;
        }
        match message {
            M::Key(id, keyboard::Event::KeyPressed { key, modifiers, .. })
                if *id == self.main_window =>
            {
                use keyboard::{Key, key::Named};
                let action = match key.as_ref() {
                    Key::Named(Named::Escape) => E::Cancel,
                    Key::Named(Named::Enter) if choosing => E::Next,
                    Key::Character("o") if choosing && modifiers.command() => E::Browse(Mode::Open),
                    _ => return Some(Task::none()),
                };
                Some(self.update(M::Project(action)))
            }
            M::Project(_)
            | M::ProjectOpen(_)
            | M::Close(_)
            | M::Resized(..)
            | M::Window(Window::Exit)
            | M::Settings(_)
            | M::SearchWindow(..)
            | M::RefreshSearch
            | M::Map(..)
            | M::Comparison(..) => None,
            _ => Some(Task::none()),
        }
    }

    fn browse_project(
        &mut self,
        mode: Mode,
        picker: impl Future<Output = Option<PathBuf>> + Send + 'static,
    ) -> Task<M> {
        use super::files::ProjectFilePhase as Phase;
        if self.project_file_phase != Phase::Idle || mode == Mode::Temporary {
            return Task::none();
        }
        self.project_file_phase = Phase::PickingFromChooser(mode);
        Task::perform(picker, move |path| M::Project(E::Browsed(mode, path)))
    }

    pub(super) fn project_event(&mut self, event: Event) -> Task<M> {
        if let E::Browsed(mode, path) = event {
            use super::files::ProjectFilePhase as Phase;
            if self.project_file_phase == Phase::PickingFromChooser(mode) {
                self.project_file_phase = Phase::Idle;
                if let Some(path) = path {
                    self.projects
                        .form
                        .set_file(mode, path.to_string_lossy().into_owned());
                }
            }
            return Task::none();
        }
        if self.popup == Some(Popup::Exit) {
            match event {
                E::Exit => return self.finish_session(),
                E::ReviewIntercept => return self.review_intercept_edits(),
                E::Cancel => self.popup = None,
                _ => {}
            }
            return Task::none();
        }
        if let E::Manage(action) = event {
            return self.manage_project(action);
        }
        if let E::SwitchRecent(index) = event {
            return self.switch_recent_project(index);
        }
        if !self.projects.welcome && self.popup != Some(Popup::ChooseProject) {
            return Task::none();
        }
        let form = &mut self.projects.form;
        form.error.clear();
        match event {
            E::Cancel => {
                if self.projects.welcome {
                    kibo::proxy::embedded_browser::shutdown();
                    return iced::exit();
                }
                self.popup = None;
                self.projects.form = Form::default();
            }
            E::Exit | E::Manage(_) | E::Browsed(..) | E::SwitchRecent(_) => {}
            E::Select(mode) => form.select(mode),
            E::Profile(profile) => {
                form.profile = profile;
                if form.mode == Mode::Open {
                    form.select(Mode::New);
                }
            }
            E::Name(name) => form.set_name(name),
            E::File(mode, file) => form.set_file(mode, file),
            E::Browse(mode) => {
                if mode == Mode::Temporary {
                    return Task::none();
                }
                let dialog = form.browse_dialog(mode);
                return self.browse_project(mode, async move {
                    let file = if mode == Mode::Open {
                        dialog.pick_file().await
                    } else {
                        dialog.save_file().await
                    };
                    file.map(|file| file.path().to_owned())
                });
            }
            E::Recent(i) => {
                if let Some(entry) = self.projects.recent.entries.get(i) {
                    form.set_file(Mode::Open, entry.path.to_string_lossy().into_owned());
                }
            }
            E::Order(sort) => {
                form.ascending = form.sort != sort || !form.ascending;
                form.sort = sort;
            }
            E::Pause(pause) => form.pause = pause,
            E::Discard(discard) => form.discard = discard,
            E::ReviewIntercept => return self.review_intercept_edits(),
            E::Next => match self.start_project() {
                Ok(task) => return task,
                Err(e) => {
                    self.projects.form.error = e.to_string();
                    self.events.record(Activity::FileActionFailed);
                }
            },
        }
        Task::none()
    }

    fn start_project(&mut self) -> kibo::Result<Task<M>> {
        use super::files::{ProjectFilePhase, ProjectLoad};
        if self.project_file_phase != ProjectFilePhase::Idle {
            return Ok(Task::none());
        }
        let form = &self.projects.form;
        if !form.discard && self.has_intercept_edits() {
            return Err(
                "Review your edits in Intercept or confirm that they can be discarded.".into(),
            );
        }
        if self.dirty && !form.discard {
            return Err(
                "Save the current project first or confirm that its changes can be discarded."
                    .into(),
            );
        }
        Ok(match form.path()? {
            None => self.finish_project_start(Project::with_profile(form.profile), None, false, None),
            Some(path) if form.mode == Mode::Open => {
                self.load_disk_project(path, ProjectLoad::FromChooser { pause: form.pause })
            }
            Some(path) => self.load_disk_project(path, ProjectLoad::Create(form.profile)),
        })
    }

    fn switch_recent_project(&mut self, index: usize) -> Task<M> {
        use super::files::{ProjectFilePhase, ProjectLoad};
        if self.project_file_phase != ProjectFilePhase::Idle || self.auto_saving {
            return Task::none();
        }
        let Some(target) = self
            .projects
            .recent
            .entries
            .get(index)
            .map(|e| e.path.clone())
        else {
            return Task::none();
        };
        if self.projects.current.as_deref() == Some(target.as_path()) {
            self.popup = None;
            self.status = format!("Already open: {}", self.name);
            return Task::none();
        }
        if self.has_intercept_edits() {
            self.choose_project(Some(&target));
            return Task::none();
        }
        if self.dirty {
            if self.auto_save_target().is_some() {
                self.popup = None;
                self.projects.pending_switch = Some(target);
                self.status = "Saving current project before switching…".into();
                return self.run_auto_save(false);
            }
            self.choose_project(Some(&target));
            return Task::none();
        }
        self.popup = None;
        self.load_disk_project(target, ProjectLoad::Direct)
    }

    pub(super) fn finish_project_start(
        &mut self,
        mut project: Project,
        path: Option<PathBuf>,
        opening: bool,
        pause: Option<bool>,
    ) -> Task<M> {
        let welcome = self.projects.welcome;
        let name = path.as_ref().and_then(|p| p.file_stem()).map_or_else(
            || "Temporary Project".to_owned(),
            |s| s.to_string_lossy().into_owned(),
        );
        let old = self.main_window;
        let close_results = Task::batch(self.project_windows().map(window::close));
        // Legacy files inherit the user's preferences, never the previous project's rules.
        if path.is_some() && project.proxy_interception.is_none() {
            project.proxy_interception = Some(self.settings.interception_defaults());
        }
        self.replace(project, name);
        self.project_file = path.clone();
        if let Some(path) = path {
            self.record_opened_project(&path);
        }
        if let Some(pause) = pause {
            self.paused = pause;
            self.sync_paused_state(pause);
        }
        let activity = if opening {
            Activity::ProjectOpened
        } else {
            Activity::ProjectCreated
        };
        self.status = activity.to_string();
        self.events.record(activity);
        if welcome {
            // Switch from the decorated chooser to the regular workspace window.
            self.open_workspace().chain(window::close(old))
        } else {
            close_results
        }
    }
}
