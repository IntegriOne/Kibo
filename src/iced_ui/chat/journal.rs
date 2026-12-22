//! Opt-in local text conversations. Credentials, attached project snapshots, tool
//! sessions, in-flight replies and consent are deliberately absent from the disk schema.
use super::*;
use super::{home::Home, library::store::Catalog};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};

const MAX_FILE: u64 = 16 * 1024 * 1024;
const SAVE_ERROR: &str = "Cannot save local chats. Check storage and permissions.";
const LOAD_ERROR: &str = "Could not read local chats. Saving is disabled to preserve the file.";

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Record {
    pub title: String,
    pub archived: bool,
    pub keep: bool,
    pub offset: usize,
    pub summary: String,
    pub cleared: usize,
    pub automatic: bool,
    pub plan: plan::Plan,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub goal_meter: Option<orchestrator::GoalMeter>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub reported_input: u64,
    pub reported_output: u64,
    pub cost_usd: Option<f64>,
    pub library: library::Library,
}

#[derive(Default)]
pub(super) struct Journal {
    pub search: String,
    pub extra_rows: usize,
    pub has_more: bool,
    pub loading_older: Option<Arc<()>>,
    pub db_error: Option<&'static str>,
    pub archived: bool,
    pub renaming: Option<String>,
    pub error: Option<&'static str>,
    pub(super) path: Option<PathBuf>,
    loading: Option<Arc<()>>,
    saving: Option<Arc<()>>,
    dirty: bool,
    has_file: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Saved {
    #[serde(default)]
    sqlite_id: Option<i64>,
    provider: String,
    record: Record,
    turns: Vec<Exchange>,
}

#[derive(Clone)]
pub(crate) enum Event {
    #[cfg(test)]
    TestHome(Home),
    Loaded(Arc<()>, Result<Arc<Workspace>, &'static str>),
    Saved(Arc<()>, Result<(), &'static str>),
    Filter(String),
    #[allow(dead_code)]
    ShowArchive(bool),
    Archive,
    Rename,
    Title(String),
    CommitTitle,
    Keep(bool),
    Retry,
    Revise(usize),
    Regenerate(usize),
    NewText,
}

fn event(e: Event) -> M {
    msg(Action::Journal(e))
}

pub(crate) struct Workspace {
    rows: Vec<Saved>,
    history_error: Option<&'static str>,
    migration_error: Option<&'static str>,
    catalog: Arc<Catalog>,
    workflow: Option<super::pentest::PersistedWorkflow>,
    workflow_error: Option<&'static str>,
    home: Home,
}

fn import_local_data(home: &Home) -> Result<(), &'static str> {
    let marker = home.agents.join(".global-chats-v1");
    if marker.try_exists().map_err(|_| LOAD_ERROR)? {
        return Ok(());
    }
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(home.agents.join(".global-import.lock"))
        .map_err(|_| SAVE_ERROR)?;
    lock.try_lock().map_err(|_| SAVE_ERROR)?;
    let sources = home.legacy_sources().map_err(|_| LOAD_ERROR)?;
    let chats = sessions_db::legacy::import(home, &sources);
    let notes = super::notes::migrate(home, &sources);
    let skills_marker = home.agents.join(".global-skills-v1");
    if !skills_marker.try_exists().map_err(|_| LOAD_ERROR)? {
        let prior = Catalog::load(home)?;
        let mut catalog = prior.clone();
        for source in &sources {
            let mut old = Catalog::legacy(source)?;
            if source.legacy.try_exists().map_err(|_| LOAD_ERROR)?
                && !source.project.join("sessions/legacy-imported").exists()
            {
                for row in read(&source.legacy)? {
                    old.absorb(&row.record.library)?;
                }
            }
            catalog.merge_legacy(old);
        }
        if catalog != prior {
            catalog.save(home, &prior)?;
        }
        home::atomic(&skills_marker, b"1").map_err(|_| SAVE_ERROR)?;
    }
    chats.map_err(|_| LOAD_ERROR)?;
    notes?;
    home::atomic(&marker, b"1").map_err(|_| SAVE_ERROR)
}

fn open_workspace(home: Home) -> Result<Workspace, &'static str> {
    home.prepare().map_err(|_| SAVE_ERROR)?;
    let migration_error = import_local_data(&home).err().map(|_| {
        "Some older local data could not be imported. Original files were preserved. Reopen Kibo to retry."
    });
    let mut catalog = Catalog::load(&home)?;
    let time = chrono::Local::now().timestamp();
    let prior = catalog.clone();
    catalog.expire(time);
    if prior != catalog {
        catalog.save(&home, &prior)?;
    }
    let (workflow, workflow_error) = match super::pentest::PersistedWorkflow::load(&home) {
        Ok(wf) => (wf, None),
        Err(err) => (None, Some(err)),
    };
    let mut history_error = None;
    let rows = read(&home.sessions).unwrap_or_else(|error| {
        history_error = Some(error);
        Vec::new()
    });
    Ok(Workspace {
        rows,
        history_error,
        migration_error,
        catalog: Arc::new(catalog),
        workflow,
        workflow_error,
        home,
    })
}

fn read(path: &Path) -> Result<Vec<Saved>, &'static str> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(LOAD_ERROR),
    };
    let mut data = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut data)
        .map_err(|_| LOAD_ERROR)?;
    if data.len() as u64 > MAX_FILE {
        return Err(LOAD_ERROR);
    }
    let rows: Vec<Saved> = serde_json::from_slice(&data).map_err(|_| LOAD_ERROR)?;
    if rows.iter().any(|s| {
        s.record.offset > s.turns.len()
            || s.record.cleared > s.record.offset
            || !Provider::ALL.iter().any(|p| p.to_string() == s.provider)
    }) {
        return Err(LOAD_ERROR);
    }
    Ok(rows)
}

fn write(path: &Path, rows: &[Saved]) -> Result<(), &'static str> {
    if rows.is_empty() {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(SAVE_ERROR),
            _ => Ok(()),
        };
    }
    let dir = path.parent().ok_or(SAVE_ERROR)?;
    std::fs::create_dir_all(dir).map_err(|_| SAVE_ERROR)?;
    let mut file = tempfile::NamedTempFile::new_in(dir).map_err(|_| SAVE_ERROR)?;
    let data = serde_json::to_vec(rows).map_err(|_| SAVE_ERROR)?;
    if data.len() as u64 > MAX_FILE {
        return Err("Local chats exceed 16 MiB. Export and unpin older chats.");
    }
    file.write_all(&data)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|_| SAVE_ERROR)?;
    file.persist(path).map_err(|_| SAVE_ERROR)?;
    Ok(())
}

impl Saved {
    fn restore(&self) -> Option<Session> {
        let provider = Provider::ALL
            .into_iter()
            .find(|p| p.to_string() == self.provider)?;
        let mut s = Session::new(provider.profile());
        s.tools_enabled = false;
        s.record = self.record.clone();
        s.freeze_goal_usage();
        s.record.library.curate();
        for goal in &mut s.record.plan.goals {
            goal.align_briefs();
        }
        s.reconnecting = true;
        s.path = subscription::locate(provider)
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        s.turns = self.turns.clone();
        s.sync_rendered();
        s.status = "Restored locally. Reconnect to your provider before sending.".into();
        Some(s)
    }
}

impl Session {
    pub(super) fn plain(&self) -> bool {
        !self.tools_enabled
            && self.agent_turns.is_empty()
            && self.snapshot.is_none()
            && !self.private_history
    }
    pub(super) fn render_latest(&mut self) {
        self.first_rendered = self.turns.len().saturating_sub(TRANSCRIPT_PAGE_SIZE);
        self.rendered.clear();
        self.sync_rendered();
    }
    pub(super) fn render_earlier(&mut self) {
        let start = self.first_rendered.saturating_sub(TRANSCRIPT_PAGE_SIZE);
        let earlier = self.turns[start..self.first_rendered]
            .iter()
            .map(RenderedExchange::from);
        self.rendered.splice(..0, earlier);
        self.first_rendered = start;
    }
    pub(super) fn sync_rendered(&mut self) {
        self.first_rendered = self.first_rendered.min(self.turns.len());
        let visible = &self.turns[self.first_rendered..];
        self.rendered.truncate(visible.len());
        self.rendered.extend(
            visible[self.rendered.len()..]
                .iter()
                .map(RenderedExchange::from),
        );
    }
    fn snapshot_for_disk(&self) -> Option<Saved> {
        if !self.record.keep || !self.plain() {
            return None;
        }
        Some(Saved {
            sqlite_id: self.db_id,
            provider: self.profile.provider.to_string(),
            record: self.record.clone(),
            turns: self.turns.clone(),
        })
    }
}

impl State {
    pub(super) fn load_chats(&mut self, project: Option<&Path>) -> Task<M> {
        if cfg!(test) || self.journal.loading.is_some() || self.journal.path.is_some() {
            return Task::none();
        }
        let Some(home) = Home::for_project(project) else {
            self.journal.error = Some(LOAD_ERROR);
            return Task::none();
        };
        self.load_home(home)
    }

    pub(crate) fn project_saved(&mut self, path: &Path) -> Task<M> {
        if self.storage.home.is_none() && !self.loading() {
            return Task::none();
        }
        let Some(base) = self
            .storage
            .home
            .as_ref()
            .map(|h| h.root.clone())
            .or_else(|| std::env::home_dir().map(|d| d.join(".kibo")))
        else {
            return Task::none();
        };
        let next = Home::new(base, Some(path));
        if self.storage.home.as_ref().is_some_and(|h| h.id == next.id) {
            return Task::none();
        }
        // Keep project-bound runtime state out of the new workspace. The same
        // local chat catalog is available immediately after the reload.
        self.journal = Journal::default();
        self.storage = Default::default();
        self.workflow = Default::default();
        self.notes = Default::default();
        self.saved_sessions.clear();
        self.session_filter = super::sessions_db::SessionFilter::All;
        self.install_library(Arc::new(Catalog::default()));
        let active_profile = self
            .sessions
            .get(self.index)
            .map(|s| s.profile.clone())
            .unwrap_or_else(|| Provider::OpenAI.profile());
        let active_path = self
            .sessions
            .get(self.index)
            .map(|s| s.path.clone())
            .unwrap_or_default();
        let mut fresh = Session::new(active_profile);
        fresh.path = active_path;
        self.sessions = vec![fresh];
        self.index = 0;
        self.load_home(next)
    }

    pub(super) fn load_home(&mut self, home: Home) -> Task<M> {
        let id = Arc::new(());
        self.journal.loading = Some(id.clone());
        Task::perform(
            crate::workers::run(move || open_workspace(home)),
            move |r| event(Event::Loaded(id.clone(), r.and_then(|v| v).map(Arc::new))),
        )
    }

    pub(super) fn loading(&self) -> bool {
        self.journal.loading.is_some()
    }

    pub(super) fn persist(&mut self) -> Task<M> {
        if self.journal.loading.is_some() || self.journal.saving.is_some() {
            self.journal.dirty = true;
            return Task::none();
        }
        let Some(path) = self.journal.path.clone() else {
            return Task::none();
        };
        if self.journal.error.is_some() {
            return Task::none();
        }
        if self
            .sessions
            .iter()
            .any(|s| s.record.keep && s.private_history)
        {
            self.journal.error =
                Some("Saving paused. Turn off local saving on the sensitive chat before retrying.");
            return Task::none();
        }
        let rows: Vec<_> = self
            .sessions
            .iter()
            .filter_map(Session::snapshot_for_disk)
            .collect();
        if rows.is_empty() && !self.journal.has_file {
            return Task::none();
        }
        self.journal.has_file = !rows.is_empty();
        let id = Arc::new(());
        self.journal.saving = Some(id.clone());
        Task::perform(crate::workers::run(move || write(&path, &rows)), move |r| {
            event(Event::Saved(id.clone(), r.and_then(|v| v)))
        })
    }

    pub(super) fn journal_event(&mut self, e: Event) -> Task<M> {
        let s = &mut self.sessions[self.index];
        match e {
            #[cfg(test)]
            Event::TestHome(home) => return self.load_home(home),
            Event::Loaded(id, result)
                if self
                    .journal
                    .loading
                    .as_ref()
                    .is_some_and(|token| Arc::ptr_eq(token, &id)) =>
            {
                self.journal.loading = None;
                match result {
                    Ok(workspace) => {
                        self.journal.error = workspace.history_error;
                        self.journal.path = workspace
                            .history_error
                            .is_none()
                            .then(|| workspace.home.sessions.clone());
                        self.storage.home = Some(workspace.home.clone());
                        self.orchestrator.load_from_home(&workspace.home);
                        if !cfg!(test)
                            && let Ok(Some((prof, has_key, cli_path))) =
                                super::provider_store::load_active_profile(&workspace.home)
                            && let Some(active) = self.sessions.get_mut(self.index)
                            && active.turns.is_empty()
                            && active.profile.key.is_empty()
                        {
                            let is_cli = prof.provider.cli().is_some();
                            active.profile = prof;
                            if !cli_path.is_empty() {
                                active.path = cli_path;
                            }
                            active.status = if is_cli {
                                "Restored saved CLI provider settings.".into()
                            } else if has_key {
                                "Restored saved provider settings (key saved).".into()
                            } else {
                                "Restored saved provider settings (missing API key).".into()
                            };
                        }
                        self.refresh_saved_sessions();
                        if workspace.migration_error.is_some() {
                            self.journal.db_error = workspace.migration_error;
                        }
                        self.journal.has_file = !workspace.rows.is_empty();
                        let (deleted_legacy, loaded_conn) =
                            match super::sessions_db::open(&workspace.home) {
                                Ok(c) => (super::sessions_db::deleted_legacy_keys(&c), Some(c)),
                                Err(_) => (std::collections::BTreeSet::new(), None),
                            };
                        let mut claimed_db_ids = std::collections::BTreeSet::new();
                        for (row_index, saved_row) in workspace.rows.iter().enumerate() {
                            let turn_pairs: Vec<(&str, &str)> = saved_row
                                .turns
                                .iter()
                                .map(|t| (t.input.as_str(), t.output.as_str()))
                                .collect();
                            let lkey = super::sessions_db::legacy_key_for_row(
                                row_index,
                                &saved_row.provider,
                                &saved_row.record.title,
                                saved_row.record.archived,
                                &turn_pairs,
                            );
                            if deleted_legacy.contains(&lkey) {
                                continue;
                            }
                            let Some(mut restored) = saved_row.restore() else {
                                continue;
                            };
                            // Sidebar pagination, search and archive filters cannot decide identity.
                            if let Some(conn) = loaded_conn.as_ref() {
                                let id = saved_row
                                    .sqlite_id
                                    .or_else(|| sessions_db::legacy_id(conn, &lkey));
                                if let Some(id) = id {
                                    let Ok(Some(db_sess)) = sessions_db::load_session(conn, id)
                                    else {
                                        // A deleted SQLite row must not be recreated from a stale mirror.
                                        continue;
                                    };
                                    if db_sess.tools_enabled || !claimed_db_ids.insert(id) {
                                        continue;
                                    }
                                    restored.db_id = Some(id);
                                    restored.record.title = db_sess.title;
                                    restored.record.archived = db_sess.archived;
                                    restored.record.summary = db_sess.summary;
                                    restored.record.offset =
                                        db_sess.offset.min(restored.turns.len());
                                    restored.record.cleared =
                                        db_sess.cleared.min(restored.record.offset);
                                    if restored.record.cleared < restored.turns.len() {
                                        restored.resume_header = sessions_db::build_resume_header(
                                            None,
                                            &db_sess.status,
                                            &restored.record.summary,
                                            &[],
                                            None,
                                        );
                                    }
                                }
                            }
                            self.sessions.push(restored);
                        }
                        self.install_library(workspace.catalog.clone());
                        self.workflow.error = workspace.workflow_error;
                        self.workflow.load_blocked = workspace.workflow_error.is_some();
                        self.workflow.pending_clear = false;
                        self.workflow.has_file =
                            workspace.workflow.is_some() || workspace.workflow_error.is_some();
                        self.workflow.saved = workspace.workflow.clone();
                        if let Some(wf) = &workspace.workflow
                            && wf.goals.last().is_some_and(|g| !g.ended())
                            && let Some(target) = self.sessions.iter_mut().find(|s| {
                                s.tools_enabled && !s.record.keep && s.record.plan.goals.is_empty()
                            })
                        {
                            target.record.plan.goals = wf.goals.clone();
                            target.evidence_ledger = wf.ledger.clone();
                            target.strict_verify = wf.strict_verify;
                            target.autonomy_policy = wf.autonomy;
                            target.workflow_store = wf.workflow_store.clone();
                            target.phase_guard.set_phase(target.workflow_store.phase);
                            target.workflow_active = true;
                        }
                    }
                    Err(error) => {
                        self.journal.path = None;
                        self.journal.error = Some(error)
                    }
                }
                if !std::mem::take(&mut self.journal.dirty) {
                    return Task::none();
                }
            }
            Event::Saved(id, result)
                if self
                    .journal
                    .saving
                    .as_ref()
                    .is_some_and(|token| Arc::ptr_eq(token, &id)) =>
            {
                self.journal.saving = None;
                self.journal.error = result.err();
                if !std::mem::take(&mut self.journal.dirty) {
                    return Task::none();
                }
            }
            Event::Retry if self.journal.path.is_some() => {
                self.journal.has_file = true;
                self.journal.error = None;
            }
            Event::Filter(text) => {
                self.journal.search = text;
                self.journal.extra_rows = 0;
                self.refresh_saved_sessions();
                return Self::newest_history();
            }
            Event::ShowArchive(on) => {
                self.journal.archived = on;
                return Task::none();
            }
            Event::Archive => {
                let archived = !s.record.archived;
                if let Some(id) = s.db_id {
                    let Some(home) = self.storage.home.as_ref() else {
                        return Task::none();
                    };
                    if sessions_db::open(home)
                        .and_then(|conn| sessions_db::set_archived(&conn, id, archived))
                        .is_err()
                    {
                        self.journal.db_error = Some("Could not change the archive status.");
                        return Task::none();
                    }
                }
                s.record.archived = archived;
                let save_text = s.record.keep;
                self.refresh_saved_sessions();
                if !save_text {
                    return Task::none();
                }
            }
            Event::Rename => {
                self.journal.renaming = Some(s.name());
                return Task::none();
            }
            Event::Title(text) => {
                self.journal.renaming = Some(text.chars().take(100).collect());
                return Task::none();
            }
            Event::CommitTitle => {
                let Some(title) = self.journal.renaming.as_deref() else {
                    return Task::none();
                };
                let secrets = [s.profile.key.as_str()];
                let title = sessions_db::redact_text_with_secrets(title.trim(), &secrets);
                if let Some(id) = s.db_id {
                    let Some(home) = self.storage.home.as_ref() else {
                        return Task::none();
                    };
                    let effective = if title.is_empty() {
                        let first = s
                            .turns
                            .first()
                            .map(|turn| turn.input.as_str())
                            .unwrap_or_default();
                        sessions_db::automatic_title(first, &secrets)
                    } else {
                        title.clone()
                    };
                    if sessions_db::open(home)
                        .and_then(|conn| sessions_db::rename_session(&conn, id, &effective))
                        .is_err()
                    {
                        self.journal.db_error = Some("Could not rename this chat.");
                        return Task::none();
                    }
                }
                self.journal.renaming = None;
                s.record.title = title;
                let save_text = s.record.keep;
                self.refresh_saved_sessions();
                if !save_text {
                    return Task::none();
                }
            }
            Event::Keep(true)
                if s.plain()
                    && s.turns.iter().any(|t| {
                        s.contains_key(&t.input)
                            || s.contains_key(&t.output)
                            || library::sensitive(&t.input)
                            || library::sensitive(&t.output)
                    }) =>
            {
                s.status =
                    "This conversation may contain sensitive data. Local saving is off.".into();
                return Task::none();
            }
            Event::Keep(on) if !on || s.plain() => {
                s.record.keep = on;
                if on {
                    self.persist_session_db(self.index, None);
                }
            }
            Event::Revise(_) | Event::Regenerate(_) | Event::NewText => {
                let mut next = Session::new(s.profile.provider.profile());
                next.tools_enabled = false;
                next.profile.url = s.profile.url.clone();
                next.profile.format = s.profile.format;
                next.profile.key = s.profile.key.clone();
                next.profile.output = s.profile.output.clone();
                next.profile.context = s.profile.context.clone();
                next.profile.temperature = s.profile.temperature.clone();
                next.profile.stream = s.profile.stream;
                next.profile.model = s.profile.model.clone();
                next.models = iced::widget::combo_box::State::new(s.models.options().to_vec());
                next.path = s.path.clone();
                if let Event::Revise(i) | Event::Regenerate(i) = e {
                    if !s.plain() || s.pending.is_some() || i >= s.turns.len() {
                        return Task::none();
                    }
                    // A new branch must obtain its own subscription consent.
                    next.reconnecting = s.reconnecting;
                    if next.profile.provider.cli().is_some() {
                        next.reset_models();
                        next.status = "Allow CLI access for this branch before sending.".into();
                    }
                    next.turns = s.turns[..i].to_vec();
                    next.editor = text_editor::Content::with_text(&s.turns[i].input);
                    next.sync_rendered();
                    if i >= s.record.offset {
                        next.record.summary = s.record.summary.clone();
                        next.record.offset = s.record.offset;
                        next.record.cleared = s.record.cleared;
                    }
                }
                self.sessions.push(next);
                self.index = self.sessions.len() - 1;
                self.attach_library();
                self.journal.renaming = None;
                self.page = Page::Chat;
                return Task::none();
            }
            _ => return Task::none(),
        }
        self.persist()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_plain_history_survives_and_no_credentials_or_approvals() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chats.json");
        let mut s = Session::new(Provider::OpenAI.profile());
        s.tools_enabled = false;
        s.profile.key = Zeroizing::new("session-only".into());
        s.record.title = "Document notes".into();
        assert!(s.snapshot_for_disk().is_none());
        s.record.keep = true;
        write(&path, &[s.snapshot_for_disk().unwrap()]).unwrap();
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("session-only")
        );
        let session = read(&path).unwrap()[0].restore().unwrap();
        assert_eq!(session.name(), "Document notes");
        assert!(
            session.profile.key.is_empty()
                && session.login.is_none()
                && session.approved_tools.is_empty()
        );
        s.private_history = true;
        assert!(s.snapshot_for_disk().is_none());
        write(&path, &[]).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn finished_goal_preserves_its_usage_across_saved_chat_restore() {
        let mut s = Session::new(Provider::Custom.profile());
        s.tools_enabled = false;
        s.record.keep = true;
        s.record.reported_input = 100;
        s.record.plan.command("Write a note").unwrap();
        s.mark_goal_started();
        s.record.reported_output = 20;
        s.record.input_tokens = 5;
        s.record.plan.command("complete Verified").unwrap();
        s.freeze_goal_usage();
        s.record.reported_output += 200;
        s.record.cost_usd = Some(1.0);
        let bytes = serde_json::to_vec(&s.snapshot_for_disk().unwrap()).unwrap();
        let saved: Saved = serde_json::from_slice(&bytes).unwrap();
        let restored = saved.restore().unwrap();
        let snap = restored.activity_snapshot(&Default::default()).unwrap();
        assert_eq!(snap.goal_reported_tokens, 20);
        assert_eq!(snap.goal_estimated_tokens, 5);
        assert_eq!(snap.goal_cost_usd, None);
        assert_eq!(snap.session_reported_tokens, 320);
        assert_eq!(snap.session_cost_usd, Some(1.0));

        // Records saved before goal metering must not inherit all session tokens.
        let mut legacy = serde_json::to_value(&saved).unwrap();
        legacy["record"]
            .as_object_mut()
            .unwrap()
            .remove("goal_meter");
        let old: Saved = serde_json::from_value(legacy).unwrap();
        let restored = old.restore().unwrap();
        let snap = restored.activity_snapshot(&Default::default()).unwrap();
        assert!(!snap.goal_usage_known);
        assert_eq!(snap.session_reported_tokens, 320);
    }

    #[test]
    fn saved_goal_resumes_with_its_checklist_and_compaction_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.json");
        let mut s = Session::new(Provider::Custom.profile());
        s.tools_enabled = false;
        s.record.keep = true;
        s.record.automatic = false;
        for cmd in [
            "Write release notes",
            "decision Keep English headings",
            "add Proofread",
        ] {
            s.record.plan.command(cmd).unwrap();
        }
        s.profile.context = "1024".into();
        s.editor = text_editor::Content::with_text("Write release notes");
        s.update(Progress::Reply(Ok(Reply::Text("A paragraph. ".repeat(80)))));
        assert_eq!(s.record.offset, 1);
        write(&path, &[s.snapshot_for_disk().unwrap()]).unwrap();
        let saved = read(&path).unwrap().remove(0);
        let restored = saved.restore().unwrap();
        let goal = restored.record.plan.active().unwrap();
        assert_eq!(goal.title, "Write release notes");
        assert_eq!(goal.decisions, ["Keep English headings"]);
        assert_eq!(goal.tasks, [("Proofread".to_owned(), false)]);
        assert_eq!(restored.record.offset, 1);
        assert_eq!(restored.turns.len(), 1);
        assert_eq!(restored.record.summary, s.record.summary);
        assert!(restored.reconnecting);
    }
}
