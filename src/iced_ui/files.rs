use super::*;
use kibo::{Result, proxy::archive_queue::EditedCopies};
use rfd::FileDialog;
use std::{
    fmt,
    future::Future,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Debug)]
pub enum SaveEvent {
    Picked(Option<PathBuf>),
    IncludeEdits(bool),
    Finished {
        result: std::result::Result<PathBuf, String>,
        revision: u64,
        copies: Arc<EditedCopies>,
    },
}

struct SaveSnapshot {
    revision: u64,
    project: Project,
    copies: Arc<EditedCopies>,
}

#[derive(Clone, Debug)]
pub enum OpenEvent {
    Picked(Option<PathBuf>),
    Recover(PathBuf),
    Finished(std::result::Result<OpenedProject, String>),
}

#[derive(Clone)]
pub struct OpenedProject(PathBuf, Arc<Project>);

impl fmt::Debug for OpenedProject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedProject").finish_non_exhaustive()
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) enum ProjectFilePhase {
    #[default]
    Idle,
    Picking,
    ConfirmEdits(PathBuf),
    Writing,
    PickingOpen,
    PickingFromChooser(projects::Mode),
    Loading(ProjectLoad),
    ImportingTraffic,
    LoadingSettings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProjectLoad {
    Direct,
    FromChooser { pause: bool },
    Create(kibo::core::ProjectProfile),
}

fn save_destination(path: &Path) -> Result<PathBuf> {
    let mut path = std::path::absolute(path)?;
    if path.extension().is_none() {
        path.set_extension("osrust");
    }
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("osrust"))
    {
        return Err("Use the .osrust extension for a Rust project.".into());
    }
    Ok(path)
}

fn write_snapshot_task(path: PathBuf, mut snapshot: SaveSnapshot) -> Task<Message> {
    let copies = Arc::clone(&snapshot.copies);
    let revision = snapshot.revision;
    Task::perform(
        async move {
            kibo::core::resource_pool::spawn_blocking_managed(
                kibo::core::resource_pool::ThreadClass::Io,
                "ui-files-save-snapshot",
                move || {
                // Drop the full file snapshot on the worker, including on failure.
                (*snapshot.copies).clone().apply(&mut snapshot.project);
                snapshot
                    .project
                    .save(&path)
                    .map(|()| path)
                    .map_err(|err| err.to_string())
            })
            .await
            .map_err(|err| format!("Could not save project: {err}"))?
        },
        move |result| {
            Message::ProjectSave(SaveEvent::Finished {
                result,
                revision,
                copies: Arc::clone(&copies),
            })
        },
    )
}

#[derive(Clone, Copy, Debug)]
pub enum FileAction {
    New,
    Open,
    Save,
    SaveAs,
    Traffic,
    Issues,
    Interactions,
    Results,
    ExportResults,
    AttackOpenSaved,
    AttackSaveConfig,
    AttackLoadConfig,

    Csv,
    SelectedCsv,
    Xml,
    Har,
    SelectedXml,
    SelectedHar,
    HistoryItem(usize),
    HistoryXml(bool),
}

impl App {
    pub(super) fn replace(&mut self, project: Project, name: String) {
        let mut next = Self {
            main_window: self.main_window,
            // The responsiveness monitor belongs to the UI thread across projects.
            freeze_watch: self.freeze_watch.take(),
            projects: std::mem::take(&mut self.projects),
            tab: self.settings.store.current.startup.tab(),
            settings: std::mem::take(&mut self.settings),
            extensions: std::mem::take(&mut self.extensions),
            decoder: std::mem::take(&mut self.decoder),
            comparer: comparer::Shelf::restored(
                &project.comparer_items,
                project.comparer_selected,
                project.comparer_counter,
                self.comparer.sync,
            ),
            project,
            name,
            events: std::mem::take(&mut self.events),
            width: self.width,
            height: self.height,
            zoom: self.zoom,
            ..Default::default()
        };
        next.decoder.restore(&mut next.project);
        next.settings.restore_interception(&next.project);
        next.traffic.proxy_history = next.project.proxy_history.clone();
        next.traffic.intercept.enabled = self.traffic.intercept.enabled;
        next.settings
            .begin_listener_project(&next.project, next.traffic.intercept.enabled);
        self.stop_auto_scan();
        self.traffic
            .intercept
            .finish_project_captures(&mut next.events);
        next.restore_frame_filter();
        next.restore_history_columns();
        next.settings.reset_match_view();
        next.settings.close_project_settings();
        next.projects.clear_form();
        next.restore_intruder();
        next.restore_intruder_results();
        next.notify_extensions_project_switched();
        if !next.project.tasks.is_empty() {
            next.tasks.clone_from(&next.project.tasks);
        } else if next.project.task_counter == 0 {
            next.tasks = vec![kibo::core::scan_task::DashboardTask::default()];
        } else {
            next.tasks.clear();
        }
        next.selected_task = next.tasks.first().map(|t| t.id);
        next.restore_dashboard_view();
        let running_pools: Vec<(u64, String)> = next
            .tasks
            .iter()
            .filter(|t| !t.finished && !t.paused && !t.passive_review)
            .map(|t| (t.id, t.effective_pool_name().to_owned()))
            .collect();
        for (tid, pool_name) in running_pools {
            let pool = next.pool_by_name(&pool_name);
            next.resource_allocator.acquire(tid, &pool, 1);
        }
        next.draft = next.nearest_draft(0);
        if let Some(text) = next.project.drafts.get(next.draft) {
            next.editors[0] = text_editor::Content::with_text(text);
        }
        next.apply_preferences(None);
        next.ensure_repeater_start_tab();
        if !next.paused && next.settings.running_ports().next().is_some() {
            next.activate_live_passive_for_proxy();
        }
        *self = next;
    }

    #[cfg(test)]
    pub(super) fn load_capture(&mut self, path: &Path) -> Result<()> {
        self.apply_capture(Project::load_capture(path)?);
        Ok(())
    }

    pub(super) fn recover_capture_readonly(&mut self, path: &Path) -> Result<()> {
        let (project, report, warnings) = Project::recover_capture(path)?;
        self.apply_capture(project);
        if let Some(summary) = report.warning_summary() {
            self.status = summary;
        } else if let Some(first) = warnings.first() {
            self.status.clone_from(first);
        }
        Ok(())
    }

    fn apply_capture(&mut self, data: Project) {
        let frames = data.entries.iter().map(|e| e.frames.len()).sum::<usize>();
        let http = data.entries.iter().filter(|e| !e.websocket_only()).count();
        let (added, updated) = self.project.merge_capture(data);
        let n = added.len();
        for idx in &updated {
            self.traffic.index.update_row(*idx, &self.project);
        }
        if n > 0 || !updated.is_empty() {
            self.reset_issue_selection();
            if n > 0 {
                self.archive_added(added.clone());
                self.queue_local_history(added);
            }
            self.mark_dirty();
        }
        self.events.record(Activity::TrafficImported(n));
        let exchanges = if http == 1 { "exchange" } else { "exchanges" };
        self.status = if frames > 0 {
            let unit = if frames == 1 { "frame" } else { "frames" };
            format!("Imported {http} HTTP {exchanges} and {frames} WebSocket {unit}")
        } else {
            format!("Imported {http} {exchanges}")
        };
        self.traffic.inspect = None;
        if self.tab == Tab::Intruder && n > 0 {
            // A request sent to Intruder opens in a new attack tab.
            if let Some(entry) = self.project.entries.get(self.project.entries.len() - n) {
                let url = entry.url.clone();
                let request = entry.request.clone();
                let append = self.settings.store.current.intruder_auto_place_append;
                let service = url
                    .origin()
                    .ascii_serialization()
                    .parse::<kibo::core::http_service::HttpService>()
                    .unwrap_or_else(|_| kibo::core::http_service::HttpService::new("", 80, false));
                self.tools
                    .workspace
                    .open_request(&service, &request, append);
            }
        } else if self.intercept_page() && self.traffic.intercept.enabled {
            self.traffic.active_response = false;
        } else {
            self.go(Tab::Logger, 0);
        }
    }

    pub(super) fn import_capture(
        &mut self,
        picker: impl Future<Output = Option<PathBuf>> + Send + 'static,
    ) -> Task<Message> {
        if self.project_file_phase != ProjectFilePhase::Idle {
            return Task::none();
        }
        self.project_file_phase = ProjectFilePhase::ImportingTraffic;
        Task::perform(
            async move {
                let Some(path) = picker.await else {
                    return Ok(None);
                };
                kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "ui-files-load-capture",
                    move || {
                    let data = Project::load_capture(&path).map_err(|err| err.to_string())?;
                    Ok(Some(OpenedProject(path, Arc::new(data))))
                })
                .await
                .map_err(|err| err.to_string())?
            },
            Message::TrafficImport,
        )
    }

    pub(super) fn traffic_import_finished(
        &mut self,
        result: std::result::Result<Option<OpenedProject>, String>,
    ) {
        if self.project_file_phase != ProjectFilePhase::ImportingTraffic {
            return;
        }
        self.project_file_phase = ProjectFilePhase::Idle;
        match result {
            Ok(Some(OpenedProject(_, capture))) => {
                self.apply_capture(Arc::unwrap_or_clone(capture))
            }
            Ok(None) => {}
            Err(err) => {
                self.events.record(Activity::FileActionFailed);
                self.status = format!("Error: {err}");
            }
        }
    }

    pub(super) fn pick_project_save(
        &mut self,
        picker: impl Future<Output = Option<PathBuf>> + Send + 'static,
    ) -> Task<Message> {
        if self.project_file_phase != ProjectFilePhase::Idle {
            return Task::none();
        }
        self.project_file_phase = ProjectFilePhase::Picking;
        Task::perform(picker, |path| Message::ProjectSave(SaveEvent::Picked(path)))
    }

    pub(super) fn project_save_event(&mut self, event: SaveEvent) -> Task<Message> {
        match event {
            SaveEvent::Picked(path) if self.project_file_phase == ProjectFilePhase::Picking => {
                self.project_file_phase = ProjectFilePhase::Idle;
                let Some(path) = path else {
                    return Task::none();
                };
                let path = match save_destination(&path) {
                    Ok(path) => path,
                    Err(err) => {
                        self.events.record(Activity::FileActionFailed);
                        self.status = format!("Error: {err}");
                        return Task::none();
                    }
                };
                if self.has_archived_intercept_edits() {
                    self.project_file_phase = ProjectFilePhase::ConfirmEdits(path);
                    self.popup = Some(Popup::Intercept(traffic::intercept::Menu::SaveEdits));
                    return Task::none();
                }
                return self.write_project(path, false);
            }
            SaveEvent::IncludeEdits(include) => {
                let ProjectFilePhase::ConfirmEdits(path) = &mut self.project_file_phase else {
                    return Task::none();
                };
                let path = std::mem::take(path);
                self.popup = None;
                if include && let Some(target) = self.pending_archive_input() {
                    self.project_file_phase = ProjectFilePhase::Idle;
                    return self.review_archive_input(target);
                }
                return self.write_project(path, include);
            }
            SaveEvent::Finished {
                result,
                revision,
                copies,
            } if self.project_file_phase == ProjectFilePhase::Writing => {
                self.project_file_phase = ProjectFilePhase::Idle;
                match result {
                    Ok(path) => {
                        let count = copies.http.len() + copies.frames.len();
                        if count > 0 {
                            self.commit_intercept_edits(Arc::unwrap_or_clone(copies));
                        }
                        self.name = path
                            .file_stem()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned();
                        self.project_file = Some(path.clone());
                        // A temporary workspace becomes a disk project only after a successful save.
                        if self.project.proxy_interception.is_none() {
                            self.settings.capture_interception(&mut self.project);
                            self.settings.restore_interception(&self.project);
                        }
                        self.projects.record(&path);
                        let clean_revision = self.project_revision == revision;
                        if clean_revision {
                            self.dirty = false;
                        }
                        self.events.record(Activity::ProjectSaved);
                        self.status = if !clean_revision {
                            "Saved earlier snapshot; newer edits remain unsaved.".into()
                        } else if self.live_intercept_edit_count() > 0 {
                            "Project saved. Live Intercept edits remain in memory. Use Save item to keep a copy.".into()
                        } else if self.has_archived_intercept_edits() {
                            "Project saved. Pending Intercept edits remain in memory only.".into()
                        } else if count > 0 {
                            format!("Project saved with {count} edited Intercept rows.")
                        } else {
                            Activity::ProjectSaved.to_string()
                        };
                        let chat = self.chat.project_saved(&path);
                        return Task::batch([self.collect_listener_history(), chat]);
                    }
                    Err(err) => {
                        self.events.record(Activity::FileActionFailed);
                        self.status = format!("Error: {err}");
                    }
                }
            }
            _ => {}
        }
        Task::none()
    }

    pub(crate) fn capture_dashboard_view(&self, project: &mut Project) {
        use kibo::core::scan_task::{SavedDashboardView, SavedTaskFilters};
        let mut view = SavedDashboardView {
            selected_task: self.selected_task,
            page: self.pages[Tab::Dashboard as usize],
            ..Default::default()
        };
        for task in &self.tasks {
            let state = self.task_ui_state.get(&task.id);
            let searches = state
                .into_iter()
                .flat_map(|state| &state.searches)
                .filter(|(_, query)| !query.is_empty())
                .map(|(&page, query)| (page, query.clone()))
                .collect();
            let filters = SavedTaskFilters {
                site: self.site_for_task(Some(task)),
                searches,
                errors_only: self.task_errors_only(task.id),
            };
            if filters.site.is_some() || filters.errors_only || !filters.searches.is_empty() {
                view.filters.insert(task.id, filters);
            }
        }
        let is_default = view.selected_task == self.tasks.first().map(|t| t.id)
            && view.page == 0
            && view.filters.is_empty();
        project.dashboard_view = if is_default { None } else { Some(view) };
    }

    fn restore_dashboard_view(&mut self) {
        let Some(view) = self.project.dashboard_view.take() else {
            return;
        };
        let pages = Tab::Dashboard.pages().len();
        if let Some(id) = view
            .selected_task
            .filter(|&id| self.task_by_id(id).is_some())
        {
            self.selected_task = Some(id);
        }
        let page = if view.page < pages { view.page } else { 0 };
        self.pages[Tab::Dashboard as usize] = page;
        for (id, filters) in view.filters {
            if self.task_by_id(id).is_none() {
                continue;
            }
            self.task_ui_state.insert(
                id,
                TaskUiState {
                    selected_site: filters
                        .site
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(kibo::core::rule_progress::site),
                    errors_only: filters.errors_only,
                    searches: filters
                        .searches
                        .into_iter()
                        .filter(|(p, _)| *p < pages)
                        .collect(),
                    ..Default::default()
                },
            );
        }
        if let Some(state) = self
            .selected_task
            .and_then(|id| self.task_ui_state.get(&id))
        {
            self.selected_site.clone_from(&state.selected_site);
            self.errors_only = state.errors_only;
            if self.tab == Tab::Dashboard {
                self.search = state.searches.get(&page).cloned().unwrap_or_default();
            }
        }
    }

    /// Merge live Collaborator session interactions into `project.interactions`
    /// without duplicating entries already archived in the project.
    pub(crate) fn merge_live_collaborator_into(&self, project: &mut Project) {
        let live = self.tools.collaborator.live();
        if live.is_empty() {
            return;
        }
        let mut seen: std::collections::HashSet<(String, String, String, String, String)> = project
            .interactions
            .iter()
            .map(|i| {
                (
                    i.protocol.clone(),
                    i.full_id.clone(),
                    i.remote_address.clone(),
                    i.timestamp.clone(),
                    i.raw_request.clone(),
                )
            })
            .collect();
        for item in live {
            let key = (
                item.protocol.clone(),
                item.full_id.clone(),
                item.remote_address.clone(),
                item.timestamp.clone(),
                item.raw_request.clone(),
            );
            if seen.insert(key) {
                project.interactions.push(kibo::collaborator::Interaction {
                    protocol: item.protocol.clone(),
                    full_id: item.full_id.clone(),
                    remote_address: item.remote_address.clone(),
                    timestamp: item.timestamp.clone(),
                    raw_request: item.raw_request.clone(),
                    raw_response: item.raw_response.clone(),
                    query_type: item.query_type.clone(),
                });
            }
        }
    }

    fn prepare_save_snapshot(&mut self, include: bool) -> SaveSnapshot {
        self.sync_intruder_project();
        let revision = self.project_revision;
        let mut project = self.project.clone();
        project.proxy_history = self.traffic.proxy_history.clone();
        project.tasks.clone_from(&self.tasks);
        project.intruder_results = self.snapshot_intruder_results();
        self.merge_live_collaborator_into(&mut project);
        self.settings.capture_interception(&mut project);
        self.capture_dashboard_view(&mut project);
        let copies = Arc::new(if include {
            self.stage_intercept_edits()
        } else {
            EditedCopies::default()
        });
        SaveSnapshot {
            revision,
            project,
            copies,
        }
    }

    /// Active `.osrust` disk project path eligible for direct save and auto-save.
    /// Excludes Temporary Projects (`None`) and recovered `.bak` files.
    pub(crate) fn auto_save_target(&self) -> Option<PathBuf> {
        self.project_file.as_ref().and_then(|path| {
            path.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("osrust"))
                .then(|| path.clone())
        })
    }

    pub(crate) fn auto_save_timer(&self) -> iced::Subscription<Message> {
        if self.auto_save_target().is_some()
            && self.dirty
            && !self.auto_saving
            && self.project_file_phase == ProjectFilePhase::Idle
        {
            iced::time::every(std::time::Duration::from_secs(10)).map(|_| Message::AutoSaveTick)
        } else {
            iced::Subscription::none()
        }
    }

    pub(crate) fn run_auto_save(&mut self, exiting: bool) -> Task<Message> {
        let Some(path) = self.auto_save_target() else {
            return Task::none();
        };
        if self.auto_saving || self.project_file_phase != ProjectFilePhase::Idle {
            if exiting && self.auto_saving {
                self.auto_save_exiting = true;
            }
            return Task::none();
        }
        if !self.dirty {
            return Task::none();
        }
        let history = self.collect_listener_history();
        let snapshot = self.prepare_save_snapshot(false);
        let revision = snapshot.revision;
        self.auto_saving = true;
        if exiting {
            self.auto_save_exiting = true;
        }
        let save_path = path.clone();
        let save = Task::perform(
            async move {
                kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "ui-project-autosave",
                    move || {
                        snapshot
                            .project
                            .save(&save_path)
                            .map_err(|err| err.to_string())
                    },
                )
                .await
                .map_err(|err| format!("Could not auto-save project: {err}"))?
            },
            move |result| Message::AutoSaveFinished {
                path: path.clone(),
                revision,
                result,
            },
        );
        Task::batch([save, history])
    }

    pub(crate) fn auto_save_finished(
        &mut self,
        path: PathBuf,
        revision: u64,
        result: std::result::Result<(), String>,
    ) -> Task<Message> {
        self.auto_saving = false;
        let same_project = self.project_file.as_deref() == Some(path.as_path());
        let ok = result.is_ok();
        if same_project {
            match result {
                Ok(()) => {
                    if self.project_revision == revision {
                        self.dirty = false;
                    }
                }
                Err(err) => {
                    self.events.record(Activity::FileActionFailed);
                    self.status = format!("Auto-save failed: {err}");
                }
            }
        }
        if self.auto_save_exiting {
            self.auto_save_exiting = false;
            if ok || !same_project {
                return self.finish_session();
            }
        }
        if let Some(target) = self.projects.pending_switch.take()
            && (ok || !same_project)
        {
            return self.load_disk_project(target, ProjectLoad::Direct);
        }
        Task::none()
    }

    pub(super) fn save_direct_or_confirm(&mut self, path: PathBuf) -> Task<Message> {
        if self.project_file_phase != ProjectFilePhase::Idle {
            return Task::none();
        }
        if self.has_archived_intercept_edits() {
            self.project_file_phase = ProjectFilePhase::ConfirmEdits(path);
            self.popup = Some(Popup::Intercept(traffic::intercept::Menu::SaveEdits));
            return Task::none();
        }
        self.write_project(path, false)
    }

    fn write_project(&mut self, path: PathBuf, include: bool) -> Task<Message> {
        // Listener ticks pause while the file picker is open.
        let history = self.collect_listener_history();
        self.status = "Saving project…".into();
        let snapshot = self.prepare_save_snapshot(include);
        self.project_file_phase = ProjectFilePhase::Writing;
        let save = write_snapshot_task(path, snapshot);
        Task::batch([save, history])
    }

    pub(super) fn pick_project_open(
        &mut self,
        picker: impl Future<Output = Option<PathBuf>> + Send + 'static,
    ) -> Task<Message> {
        if self.project_file_phase != ProjectFilePhase::Idle {
            return Task::none();
        }
        self.project_file_phase = ProjectFilePhase::PickingOpen;
        Task::perform(picker, |path| Message::ProjectOpen(OpenEvent::Picked(path)))
    }

    pub(super) fn load_disk_project(&mut self, path: PathBuf, mode: ProjectLoad) -> Task<Message> {
        self.project_file_phase = ProjectFilePhase::Loading(mode);
        let defaults = self.settings.interception_defaults();
        self.status = if matches!(mode, ProjectLoad::Create(_)) {
            "Creating project…"
        } else {
            "Opening project…"
        }
        .into();
        Task::perform(
            async move {
                kibo::core::resource_pool::spawn_blocking_managed(
                    kibo::core::resource_pool::ThreadClass::Io,
                    "ui-files-open-project",
                    move || {
                    let project = if let ProjectLoad::Create(profile) = mode {
                        if path.try_exists().map_err(|err| err.to_string())? {
                            return Err("That file already exists. Choose another name or open it as an existing project.".into());
                        }
                        let mut project = Project::with_profile(profile);
                        project.proxy_interception = Some(defaults);
                        project.create(&path).map_err(|err| err.to_string())?;
                        project
                    } else {
                        projects::load_project(&path).map_err(|err| err.to_string())?
                    };
                    Ok(OpenedProject(path, Arc::new(project)))
                })
                .await.map_err(|err| format!("Project worker failed: {err}"))?
            },
            |result| Message::ProjectOpen(OpenEvent::Finished(result)),
        )
    }

    pub(super) fn project_open_event(&mut self, event: OpenEvent) -> Task<Message> {
        match event {
            OpenEvent::Picked(path) if self.project_file_phase == ProjectFilePhase::PickingOpen => {
                self.project_file_phase = ProjectFilePhase::Idle;
                let Some(path) = path else {
                    return Task::none();
                };
                if self.dirty || self.has_intercept_edits() {
                    self.choose_project(Some(&path));
                    return Task::none();
                }
                return self.load_disk_project(path, ProjectLoad::Direct);
            }
            OpenEvent::Finished(result) => {
                let ProjectFilePhase::Loading(mode) = self.project_file_phase else {
                    return Task::none();
                };
                self.project_file_phase = ProjectFilePhase::Idle;
                match result {
                    Ok(OpenedProject(path, project)) => {
                        let pause = match mode {
                            ProjectLoad::FromChooser { pause } => Some(pause),
                            _ => None,
                        };
                        return self.finish_project_start(
                            Arc::unwrap_or_clone(project),
                            Some(path),
                            !matches!(mode, ProjectLoad::Create(_)),
                            pause,
                        );
                    }
                    Err(err) => {
                        self.events.record(Activity::FileActionFailed);
                        self.status = format!("Error: {err}");
                        if mode != ProjectLoad::Direct {
                            self.projects.show_start_error(err);
                        }
                    }
                }
            }
            OpenEvent::Recover(path) if self.project_file_phase == ProjectFilePhase::Idle => {
                if let Err(err) = self.recover_capture_readonly(&path) {
                    self.events.record(Activity::FileActionFailed);
                    self.status = format!("Error: {err}");
                    self.projects.show_start_error(err.to_string());
                } else {
                    self.projects.welcome = false;
                    if self.popup == Some(Popup::ChooseProject) {
                        self.popup = None;
                    }
                }
            }
            _ => {}
        }
        Task::none()
    }

    pub(super) fn is_export_action(act: FileAction) -> bool {
        matches!(
            act,
            FileAction::HistoryItem(_)
                | FileAction::HistoryXml(_)
                | FileAction::Csv
                | FileAction::SelectedCsv
                | FileAction::Xml
                | FileAction::SelectedXml
                | FileAction::Har
                | FileAction::SelectedHar
        )
    }

    fn export_snapshot(&mut self, act: FileAction) -> Result<Vec<(usize, kibo::Entry)>> {
        use FileAction::*;
        let rows = match act {
            HistoryItem(index) => vec![index],
            HistoryXml(_) => {
                let rows = std::mem::take(&mut self.traffic.xml_rows);
                if rows.is_empty() {
                    return Err("There are no items to save.".into());
                }
                rows
            }
            Csv | SelectedCsv | Xml | Har | SelectedXml | SelectedHar => {
                let selected = matches!(act, SelectedCsv | SelectedXml | SelectedHar);
                let rows = self.export_rows(selected);
                if selected && rows.is_empty() {
                    return Err("Select an exchange first".into());
                }
                rows
            }
            _ => return Err("Unsupported export action".into()),
        };
        let mut items = Vec::with_capacity(rows.len());
        for id in rows {
            let entry = self
                .project
                .entries
                .get(id)
                .ok_or("Invalid exchange selection")?
                .clone();
            items.push((id, entry));
        }
        Ok(items)
    }

    pub(super) fn export_file_action(&mut self, act: FileAction) -> Task<Message> {
        use FileAction::*;
        let items = match self.export_snapshot(act) {
            Ok(items) => items,
            Err(err) => {
                self.events.record(Activity::FileActionFailed);
                self.status = format!("Error: {err}");
                return Task::none();
            }
        };
        let suggested = match act {
            Csv | SelectedCsv => "traffic.csv".to_owned(),
            HistoryItem(index) => format!("item-{}.txt", index + 1),
            Xml | SelectedXml | HistoryXml(_) => "items.xml".to_owned(),
            Har | SelectedHar => "traffic.har".to_owned(),
            _ => return Task::none(),
        };
        let Some(path) = crate::outputs::PROXY
            .dialog()
            .set_title("Save plaintext file — may contain sensitive data")
            .set_file_name(suggested)
            .save_file()
        else {
            return Task::none();
        };
        self.dispatch_export_task(items, act, path)
    }

    #[cfg(test)]
    pub(super) fn export_file_to_path(&mut self, act: FileAction, path: PathBuf) -> Task<Message> {
        let items = match self.export_snapshot(act) {
            Ok(items) => items,
            Err(err) => {
                self.events.record(Activity::FileActionFailed);
                self.status = format!("Error: {err}");
                return Task::none();
            }
        };
        self.dispatch_export_task(items, act, path)
    }

    fn dispatch_export_task(
        &self,
        items: Vec<(usize, kibo::Entry)>,
        act: FileAction,
        path: PathBuf,
    ) -> Task<Message> {
        Task::perform(
            async move {
                crate::workers::run(move || execute_export(items, act, path))
                    .await
                    .map_err(str::to_owned)?
            },
            Message::ExportFinished,
        )
    }

    pub(super) fn file(&mut self, act: FileAction) -> Result<()> {
        use FileAction::*;
        if matches!(act, New) {
            self.choose_project(None);
            return Ok(());
        }
        let dlg = FileDialog::new();
        let save = |name: &str| {
            crate::outputs::INTRUDER
                .dialog()
                .set_title("Save plaintext file — may contain sensitive data")
                .set_file_name(name)
                .save_file()
        };
        let path = match act {
            New | Open | Save | SaveAs | Traffic | AttackOpenSaved | Csv | SelectedCsv
            | HistoryItem(_) | Xml | SelectedXml | HistoryXml(_) | Har | SelectedHar => {
                unreachable!()
            }
            AttackSaveConfig => save("intruder-attack-config.properties"),
            AttackLoadConfig => dlg
                .add_filter("Intruder attack config", &["properties", "json"])
                .pick_file(),
            Issues => dlg
                .add_filter("Kibo XML or ZAP JSON", &["xml", "json"])
                .pick_file(),
            Interactions => dlg.add_filter("Saved interactions", &["json"]).pick_file(),
            Results => dlg.add_filter("Results", &["csv"]).pick_file(),

            ExportResults => save("results.csv"),
        };
        let Some(path) = path else { return Ok(()) };
        let activity = match act {
            New | Open | Save | SaveAs | Traffic | AttackOpenSaved | Csv | SelectedCsv
            | HistoryItem(_) | Xml | SelectedXml | HistoryXml(_) | Har | SelectedHar => {
                unreachable!()
            }
            AttackSaveConfig => {
                let text = self.tools.workspace.config_text();
                kibo::save_local(&path, text.as_bytes())?;
                self.status = format!("Saved attack configuration to {}", path.display());
                return Ok(());
            }
            AttackLoadConfig => {
                let raw = kibo::read_local(&path)?;
                let Ok(text) = std::str::from_utf8(&raw) else {
                    return Err("Attack configuration file contains invalid UTF-8.".into());
                };
                let report = self.tools.workspace.apply_config_report(text);
                if report.applied {
                    self.mark_dirty();
                    self.go(Tab::Intruder, 0);
                    self.status = match report.warning() {
                        Some(warn) => {
                            format!(
                                "Loaded attack configuration from {} ({warn})",
                                path.display()
                            )
                        }
                        None => format!("Loaded attack configuration from {}", path.display()),
                    };
                    return Ok(());
                }
                return Err("File does not contain a valid Intruder attack configuration.".into());
            }
            Issues => {
                let n = self.project.import_findings_file(&path)?;
                if n > 0 {
                    self.reset_issue_selection();
                }
                self.mark_dirty_if(n > 0);
                self.go(Tab::Target, 2);
                Activity::FindingsImported(n)
            }
            Interactions => {
                let n = self
                    .project
                    .import_interactions(&kibo::read_local(&path)?)?;
                self.mark_dirty_if(n > 0);
                self.go(Tab::Collaborator, 0);
                Activity::InteractionsImported(n)
            }
            Results => {
                self.tools.archive.open_csv(&path)?;
                self.tools.workspace.results = true;
                self.go(Tab::Intruder, 0);
                Activity::IntruderResultsOpened(self.tools.archive.len())
            }

            ExportResults => {
                self.tools.archive.export_csv(&path)?;
                self.status = format!(
                    "Saved {} results to {}",
                    self.tools.archive.len(),
                    path.display()
                );
                return Ok(());
            }
        };
        self.events.record(activity);
        self.status = activity.to_string();
        Ok(())
    }
}

fn execute_export(
    items: Vec<(usize, kibo::Entry)>,
    act: FileAction,
    path: PathBuf,
) -> std::result::Result<String, String> {
    use FileAction::*;
    let ids: Vec<usize> = items.iter().map(|(id, _)| *id).collect();
    match act {
        HistoryItem(_) => {
            let [(_, entry)] = items.as_slice() else {
                return Err("Invalid exchange selection".into());
            };
            let snapshot = Project {
                entries: vec![entry.clone()],
                ..Project::default()
            };
            snapshot
                .export_history_item(&path, 0)
                .map_err(|e| e.to_string())?;
            Ok(format!("Saved item #{} to {}", ids[0] + 1, path.display()))
        }
        HistoryXml(base64) => {
            let snapshot = Project {
                entries: items.into_iter().map(|(_, e)| e).collect(),
                ..Project::default()
            };
            let order: Vec<usize> = (0..snapshot.entries.len()).collect();
            let count = snapshot
                .export_history_xml(&path, &order, base64)
                .map_err(|e| e.to_string())?;
            Ok(format!("Saved {count} items to {}", path.display()))
        }
        Csv | SelectedCsv => {
            let pairs: Vec<(usize, &kibo::Entry)> = items.iter().map(|(id, e)| (*id, e)).collect();
            let data = Project::csv_rows(&pairs);
            kibo::save_local(&path, data.as_bytes()).map_err(|e| e.to_string())?;
            Ok(if pairs.is_empty() {
                format!("Saved empty CSV (0 items) to {}", path.display())
            } else {
                format!("Saved {} items to {}", pairs.len(), path.display())
            })
        }
        Xml | SelectedXml => {
            let snapshot = Project {
                entries: items.into_iter().map(|(_, e)| e).collect(),
                ..Project::default()
            };
            let order: Vec<usize> = (0..snapshot.entries.len()).collect();
            let count = if matches!(act, SelectedXml) {
                snapshot.export_history_xml(&path, &order, true)
            } else {
                snapshot.export_items_xml(&path, &order)
            }
            .map_err(|e| e.to_string())?;
            Ok(if count == 0 {
                format!("Saved empty XML (0 items) to {}", path.display())
            } else {
                format!("Saved {count} items to {}", path.display())
            })
        }
        Har | SelectedHar => {
            let snapshot = Project {
                entries: items.into_iter().map(|(_, e)| e).collect(),
                ..Project::default()
            };
            let order: Vec<usize> = (0..snapshot.entries.len()).collect();
            let count = if matches!(act, SelectedHar) {
                snapshot.export_har_ordered(&path, &order)
            } else {
                snapshot.export_har(&path, &order)
            }
            .map_err(|e| e.to_string())?;
            Ok(if count == 0 {
                format!("Saved empty HAR (0 items) to {}", path.display())
            } else {
                format!("Saved {count} items to {}", path.display())
            })
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced::futures::StreamExt;
    use tempfile::tempdir;

    #[test]
    fn project_switch_preserves_the_window_watchdog() {
        let dir = tempdir().unwrap();
        let mut app = App::default();
        app.freeze_watch =
            Some(kibo::core::freeze_watch::FreezeWatch::start(dir.path().to_owned()).unwrap());
        for name in ["first", "second"] {
            app.replace(Project::default(), name.into());
            assert!(app.freeze_watch.as_ref().unwrap().heartbeat().is_some());
        }
    }

    #[test]
    fn dashboard_view_and_timed_events_survive_an_actual_workspace_save() {
        use kibo::core::scan_task::DashboardTask;
        let mut app = App::default();
        app.tasks.push(DashboardTask {
            id: 2,
            ..Default::default()
        });
        app.tasks[0].push_log("first error on https://alpha.invalid/");
        app.tasks[1].push_log("second event");
        app.sync_tasks_to_project();
        app.go(Tab::Dashboard, 3);
        let _ = app.update(Message::Task(TaskEvent::SelectSite(Some(
            "https://alpha.invalid".into(),
        ))));
        let _ = app.update(Message::ErrorsOnly(true));
        let _ = app.update(Message::Search("first".into()));
        let _ = app.update(Message::Task(TaskEvent::Select(2)));
        app.go(Tab::Dashboard, 5);
        let _ = app.update(Message::Search("second".into()));
        let temp = tempdir().unwrap();
        let path = temp.path().join("dashboard.osrust");
        let mut snapshot = app.prepare_save_snapshot(false);
        snapshot
            .project
            .dashboard_view
            .as_mut()
            .unwrap()
            .filters
            .insert(99, Default::default());
        snapshot.project.save(&path).unwrap();
        let mut reopened = App::default();
        reopened.replace(Project::load(&path).unwrap(), "restored".into());
        assert_eq!(reopened.selected_task, Some(2));
        assert_eq!(reopened.pages[Tab::Dashboard as usize], 5);
        assert!(!reopened.task_ui_state.contains_key(&99));
        assert!(!reopened.errors_only);
        reopened.go(Tab::Dashboard, 5);
        assert_eq!(reopened.search, "second");
        let _ = reopened.update(Message::Task(TaskEvent::Select(1)));
        assert!(reopened.errors_only);
        assert!(reopened.search.is_empty());
        assert_eq!(
            reopened.normalized_selected_site().as_deref(),
            Some("https://alpha.invalid:443")
        );
        reopened.go(Tab::Dashboard, 3);
        assert_eq!(reopened.search, "first");
        assert_eq!(reopened.tasks[0].logs, app.tasks[0].logs);
        let stamp = reopened.tasks[0].logs[0].local_label();
        assert!(!stamp.is_empty() && !stamp.contains("UTC"));
        let layout = crate::tests::TestLayout::window(&reopened, reopened.main_window);
        layout.point(&stamp, 0);
    }

    async fn finish_export(app: &mut App, task: Task<Message>) {
        let mut stream = iced_runtime::task::into_stream(task).expect("export worker task");
        let Some(iced_runtime::Action::Output(msg @ Message::ExportFinished(_))) =
            stream.next().await
        else {
            panic!("expected ExportFinished message from worker pool");
        };
        let _ = app.update(msg);
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn sorted_selection_preserves_display_order_and_entry_ids_on_worker_pool() {
        let mut app = App {
            project: Project::from_har(
                br#"{"log":{"entries":[
                    {"request":{"method":"GET","url":"https://app.test/A"},"response":{"status":200}},
                    {"request":{"method":"GET","url":"https://app.test/B"},"response":{"status":201}},
                    {"request":{"method":"GET","url":"https://app.test/C"},"response":{"status":202}}
                ]}}"#,
            )
            .unwrap(),
            ..App::default()
        };
        app.go(Tab::Logger, 0);
        // Logger default display order is newest-first: C(2), B(1), A(0).
        if app.filtered() != [2, 1, 0] {
            let _ = app.update(Message::Traffic(traffic::Event::Sort(
                traffic::Field::Number,
            )));
        }
        assert_eq!(app.filtered(), [2, 1, 0]);

        // Select C (2) and A (0) via UI multi-selection modifiers.
        let _ = app.update(Message::Traffic(traffic::Event::Select(2)));
        let _ = app.update(Message::Dock(crate::traffic::dock::Event::Modifiers(
            iced::keyboard::Modifiers::COMMAND,
        )));
        let _ = app.update(Message::Traffic(traffic::Event::Select(0)));
        assert_eq!(app.export_rows(true), [2, 0]);

        let dir = tempdir().unwrap();
        let csv_path = dir.path().join("sel.csv");
        let task = app.export_file_to_path(FileAction::SelectedCsv, csv_path.clone());
        finish_export(&mut app, task).await;
        let csv_text = std::fs::read_to_string(&csv_path).unwrap();
        let lines: Vec<_> = csv_text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[1].starts_with("3,") && lines[1].contains("/C"));
        assert!(lines[2].starts_with("1,") && lines[2].contains("/A"));

        let xml_path = dir.path().join("sel.xml");
        let task = app.export_file_to_path(FileAction::SelectedXml, xml_path.clone());
        finish_export(&mut app, task).await;
        let xml_loaded = Project::from_items_xml(&std::fs::read(&xml_path).unwrap()).unwrap();
        assert_eq!(
            xml_loaded
                .entries
                .iter()
                .map(|e| e.url.path())
                .collect::<Vec<_>>(),
            ["/C", "/A"]
        );

        let har_path = dir.path().join("sel.har");
        let task = app.export_file_to_path(FileAction::SelectedHar, har_path.clone());
        finish_export(&mut app, task).await;
        let har_loaded = Project::load_capture(&har_path).unwrap();
        assert_eq!(
            har_loaded
                .entries
                .iter()
                .map(|e| e.url.path())
                .collect::<Vec<_>>(),
            ["/C", "/A"]
        );
    }

    #[tokio::test]
    async fn empty_matching_export_succeeds_while_write_failure_records_error() {
        let mut app = App::default();
        app.go(Tab::Logger, 0);
        let dir = tempdir().unwrap();

        let empty_csv = dir.path().join("empty.csv");
        let task = app.export_file_to_path(FileAction::Csv, empty_csv.clone());
        finish_export(&mut app, task).await;
        assert!(app.status.contains("empty CSV"));
        assert_eq!(
            std::fs::read_to_string(&empty_csv).unwrap(),
            "number,time,method,url,status,duration_ms\r\n"
        );
        assert!(
            !app.events
                .newest()
                .any(|(_, ev)| ev == Activity::FileActionFailed)
        );

        // Attempting to export into a non-existent directory must report a clear write failure.
        let missing_dir = dir.path().join("does-not-exist").join("fail.xml");
        let task = app.export_file_to_path(FileAction::Xml, missing_dir);
        finish_export(&mut app, task).await;
        assert!(app.status.starts_with("Export write failed:"));
        assert!(
            app.events
                .newest()
                .any(|(_, ev)| ev == Activity::FileActionFailed)
        );
    }
}
