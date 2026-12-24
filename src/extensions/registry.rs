//! Runtime registry for installed v1 extensions.
//!
//! The registry is intentionally separate from the built-in `Tab` enum. Tabs
//! are identified by the stable pair `(extension id, tab.id)`, and every
//! activation or reload candidate consumes a new monotonic generation number.

use super::folder::FolderSnapshot;
use super::manifest::Manifest;
use super::supervisor::{MAX_ACTIVE_WORKERS, WorkerErrorKind, WorkerHandle};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_DIAGNOSTICS: usize = 100;
pub const MAX_DIAGNOSTIC_BYTES: usize = 1024;

const BUILTIN_TITLES: [&str; 15] = [
    "Dashboard",
    "Target",
    "Proxy",
    "Intruder",
    "Repeater",
    "Collaborator",
    "Sequencer",
    "Decoder",
    "Comparer",
    "Logger",
    "Organizer",
    "Extensions",
    "MCP",
    "Discover",
    "Chat",
];

/// Stable identity of one extension tab.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtensionKey {
    pub id: String,
    pub tab_id: String,
}

impl ExtensionKey {
    pub fn new(id: impl Into<String>, tab_id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            tab_id: tab_id.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Unloaded,
    Loading,
    Active,
    Stopping,
    Failed,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unloaded => "Not loaded",
            Self::Loading => "Loading…",
            Self::Active => "Loaded",
            Self::Stopping => "Stopping…",
            Self::Failed => "Failed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub unix_ms: u64,
    pub kind: String,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct EntryView {
    pub key: ExtensionKey,
    pub manifest: Manifest,
    pub folder: PathBuf,
    pub digest: [u8; 32],
    pub digest_hex: String,
    pub status: Status,
    pub generation: u64,
    pub value: i32,
    pub busy: bool,
    pub reloading: Option<u64>,
    pub error: Option<String>,
    pub diagnostics: Vec<Diagnostic>,
}

impl EntryView {
    pub fn is_active(&self) -> bool {
        self.status == Status::Active
    }

    pub fn tab_title(&self) -> &str {
        &self.manifest.tab.title
    }

    pub fn tab_label(&self) -> &str {
        &self.manifest.tab.label
    }
}

#[derive(Clone, Debug)]
pub struct ActiveTab {
    pub key: ExtensionKey,
    pub title: String,
    pub manifest: Manifest,
    pub generation: u64,
    pub value: i32,
    pub busy: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    DuplicateId(String),
    DuplicateTab(String),
    TabTitleConflict(String),
    WorkerLimit(usize),
    ReloadLimit,
    Changed(String),
    ChangedIdentity,
    NotFound,
    NotActive,
    Busy,
    UnknownEvent(u8),
    Cancelled,
    Stale,
    Worker(String),
}

impl RegistryError {
    pub fn message(&self) -> String {
        match self {
            Self::DuplicateId(id) => format!("An extension with ID `{id}` is already listed."),
            Self::DuplicateTab(tab) => format!("Tab ID `{tab}` is already used by another extension."),
            Self::TabTitleConflict(title) => {
                format!("Tab title `{title}` conflicts with another tab.")
            }
            Self::WorkerLimit(limit) => {
                format!("At most {limit} extension workers can be active at once.")
            }
            Self::ReloadLimit => "Another reload is already in progress.".into(),
            Self::Changed(why) => why.clone(),
            Self::ChangedIdentity => {
                "The folder now declares a different extension or tab identity. Remove it and add the folder again.".into()
            }
            Self::NotFound => "The extension is not in the registry.".into(),
            Self::NotActive => "The extension is not loaded.".into(),
            Self::Busy => "The extension is busy.".into(),
            Self::UnknownEvent(event) => format!("Event {event} is not declared by this extension."),
            Self::Cancelled => "The operation was cancelled.".into(),
            Self::Stale => "The response belongs to an older generation.".into(),
            Self::Worker(message) => message.clone(),
        }
    }
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for RegistryError {}

struct StopSignal {
    done: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

impl StopSignal {
    fn new() -> Self {
        Self {
            done: std::sync::atomic::AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        }
    }

    fn finish(&self) {
        self.done.store(true, std::sync::atomic::Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            if self.done.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }
}

impl std::fmt::Debug for StopSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StopSignal")
    }
}

#[derive(Clone, Debug)]
pub struct LoadTicket {
    pub key: ExtensionKey,
    pub generation: u64,
    signal: Arc<StopSignal>,
}

#[derive(Clone, Debug)]
pub struct ReloadTicket {
    pub key: ExtensionKey,
    pub generation: u64,
    pub previous_generation: u64,
}

#[derive(Clone, Debug)]
pub struct UpdateTicket {
    pub key: ExtensionKey,
    pub generation: u64,
    pub event: u8,
    pub current: i32,
}

struct Entry {
    key: ExtensionKey,
    manifest: Manifest,
    folder: PathBuf,
    digest: [u8; 32],
    status: Status,
    generation: u64,
    value: i32,
    worker: Option<WorkerHandle>,
    busy: bool,
    reloading: Option<u64>,
    remove_requested: bool,
    error: Option<String>,
    diagnostics: VecDeque<Diagnostic>,
    stop_signal: Arc<StopSignal>,
}

impl Entry {
    fn view(&self) -> EntryView {
        EntryView {
            key: self.key.clone(),
            manifest: self.manifest.clone(),
            folder: self.folder.clone(),
            digest: self.digest,
            digest_hex: super::folder::hex_bytes(&self.digest),
            status: self.status,
            generation: self.generation,
            value: self.value,
            busy: self.busy,
            reloading: self.reloading,
            error: self.error.clone(),
            diagnostics: self.diagnostics.iter().cloned().collect(),
        }
    }

    fn push_diagnostic(&mut self, kind: &str, message: &str) {
        if self.diagnostics.len() >= MAX_DIAGNOSTICS {
            self.diagnostics.pop_front();
        }
        self.diagnostics.push_back(Diagnostic {
            unix_ms: unix_ms(),
            kind: kind.to_string(),
            message: bounded_message(message),
        });
    }
}

struct ReloadReservation {
    key: ExtensionKey,
    generation: u64,
}

struct Inner {
    next_generation: u64,
    order: Vec<ExtensionKey>,
    entries: BTreeMap<ExtensionKey, Entry>,
    reload_candidate: Option<ReloadReservation>,
}

/// Session registry for extension rows and active tabs.
pub struct ExtensionRegistry {
    inner: Mutex<Inner>,
    program: Option<PathBuf>,
}

impl Default for ExtensionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtensionRegistry {
    pub fn new() -> Self {
        Self::with_program(None)
    }

    pub fn with_program(program: Option<PathBuf>) -> Self {
        Self {
            inner: Mutex::new(Inner {
                next_generation: 1,
                order: Vec::new(),
                entries: BTreeMap::new(),
                reload_candidate: None,
            }),
            program,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Add a reviewed folder to the session registry without starting it.
    /// Conflicts are checked against built-in tab titles and existing rows.
    pub fn install(&self, snapshot: &FolderSnapshot) -> Result<ExtensionKey, RegistryError> {
        let key = key_for(&snapshot.manifest);
        let mut inner = self.lock();
        validate_new_entry(&inner, snapshot, None)?;
        inner.entries.insert(
            key.clone(),
            Entry {
                key: key.clone(),
                manifest: snapshot.manifest.clone(),
                folder: snapshot.folder.clone(),
                digest: snapshot.digest,
                status: Status::Unloaded,
                generation: 0,
                value: 0,
                worker: None,
                busy: false,
                reloading: None,
                remove_requested: false,
                error: None,
                diagnostics: VecDeque::new(),
                stop_signal: Arc::new(StopSignal::new()),
            },
        );
        inner.order.push(key.clone());
        Ok(key)
    }

    pub fn entries(&self) -> Vec<EntryView> {
        let inner = self.lock();
        inner
            .order
            .iter()
            .filter_map(|key| inner.entries.get(key).map(Entry::view))
            .collect()
    }

    pub fn entry(&self, key: &ExtensionKey) -> Option<EntryView> {
        self.lock().entries.get(key).map(Entry::view)
    }

    pub fn active_tabs(&self) -> Vec<ActiveTab> {
        let inner = self.lock();
        inner
            .order
            .iter()
            .filter_map(|key| inner.entries.get(key))
            .filter(|entry| entry.status == Status::Active && entry.worker.is_some())
            .map(|entry| ActiveTab {
                key: entry.key.clone(),
                title: entry.manifest.tab.title.clone(),
                manifest: entry.manifest.clone(),
                generation: entry.generation,
                value: entry.value,
                busy: entry.busy,
            })
            .collect()
    }

    pub fn active_tab(&self, key: &ExtensionKey) -> Option<ActiveTab> {
        self.active_tabs().into_iter().find(|tab| &tab.key == key)
    }

    /// Move an installed row one position up or down in the session list.
    pub fn move_entry(&self, key: &ExtensionKey, up: bool) -> bool {
        let mut inner = self.lock();
        let Some(i) = inner.order.iter().position(|k| k == key) else {
            return false;
        };
        let j = if up {
            i.checked_sub(1)
        } else if i + 1 < inner.order.len() {
            Some(i + 1)
        } else {
            None
        };
        let Some(j) = j else {
            return false;
        };
        inner.order.swap(i, j);
        true
    }

    fn allocate_generation(inner: &mut Inner) -> Result<u64, RegistryError> {
        let generation = inner.next_generation;
        inner.next_generation = generation
            .checked_add(1)
            .ok_or(RegistryError::Stale)?;
        Ok(generation)
    }

    fn occupying_workers(inner: &Inner) -> usize {
        inner
            .entries
            .values()
            .filter(|entry| {
                matches!(entry.status, Status::Loading | Status::Active | Status::Stopping)
            })
            .count()
    }

    /// Reserve a worker slot and a fresh generation for an explicit Load.
    pub fn begin_load(
        self: &Arc<Self>,
        key: &ExtensionKey,
        snapshot: &FolderSnapshot,
    ) -> Result<LoadTicket, RegistryError> {
        let mut inner = self.lock();
        let entry = inner.entries.get(key).ok_or(RegistryError::NotFound)?;
        if snapshot.manifest.id != entry.key.id
            || snapshot.manifest.tab.id != entry.key.tab_id
            || snapshot.digest != entry.digest
        {
            return Err(RegistryError::Changed(
                "The reviewed folder no longer matches the approved digest. Inspect it again."
                    .into(),
            ));
        }
        match entry.status {
            Status::Unloaded | Status::Failed => {}
            Status::Loading | Status::Active | Status::Stopping => {
                return Err(RegistryError::Busy);
            }
        }
        if Self::occupying_workers(&inner) >= MAX_ACTIVE_WORKERS {
            return Err(RegistryError::WorkerLimit(MAX_ACTIVE_WORKERS));
        }
        let generation = Self::allocate_generation(&mut inner)?;
        let signal = Arc::new(StopSignal::new());
        let entry = inner.entries.get_mut(key).expect("checked above");
        entry.status = Status::Loading;
        entry.generation = generation;
        entry.error = None;
        entry.remove_requested = false;
        entry.busy = false;
        entry.reloading = None;
        entry.stop_signal = Arc::clone(&signal);
        entry.push_diagnostic("load", "Loading approved snapshot");
        Ok(LoadTicket {
            key: key.clone(),
            generation,
            signal,
        })
    }

    async fn launch_worker(
        &self,
        generation: u64,
        snapshot: &FolderSnapshot,
    ) -> Result<(WorkerHandle, i32), super::supervisor::WorkerError> {
        match &self.program {
            Some(program) => {
                WorkerHandle::launch_with_program(program, generation, snapshot).await
            }
            None => WorkerHandle::launch(generation, snapshot).await,
        }
    }

    /// Finish a previously reserved Load off the UI thread.
    pub async fn perform_load(
        self: &Arc<Self>,
        ticket: LoadTicket,
        snapshot: FolderSnapshot,
    ) -> Result<(), RegistryError> {
        let launched = self.launch_worker(ticket.generation, &snapshot).await;
        let mut stale_handle = None;
        let result = match launched {
            Ok((handle, initial)) => {
                let mut inner = self.lock();
                let current = inner.entries.get_mut(&ticket.key).is_some_and(|entry| {
                    entry.generation == ticket.generation
                        && entry.status == Status::Loading
                        && !entry.remove_requested
                });
                if current {
                    let entry = inner
                        .entries
                        .get_mut(&ticket.key)
                        .expect("current entry exists");
                    entry.status = Status::Active;
                    entry.worker = Some(handle);
                    entry.value = initial;
                    entry.error = None;
                    entry.manifest = snapshot.manifest.clone();
                    entry.digest = snapshot.digest;
                    entry.folder = snapshot.folder.clone();
                    entry.push_diagnostic("load", "Worker ready");
                    Ok(())
                } else {
                    drop(inner);
                    stale_handle = Some(handle);
                    Err(RegistryError::Cancelled)
                }
            }
            Err(error) => {
                let message = error.describe();
                let kind = match error.kind {
                    WorkerErrorKind::Timeout => "load-timeout",
                    WorkerErrorKind::Exited => "load-exited",
                    _ => "load-error",
                };
                let mut inner = self.lock();
                let current = inner.entries.get_mut(&ticket.key).is_some_and(|entry| {
                    entry.generation == ticket.generation && entry.status == Status::Loading
                });
                if current {
                    let entry = inner
                        .entries
                        .get_mut(&ticket.key)
                        .expect("current entry exists");
                    entry.status = Status::Failed;
                    entry.worker = None;
                    entry.busy = false;
                    entry.error = Some(message.clone());
                    entry.push_diagnostic(kind, &message);
                }
                Err(RegistryError::Worker(message))
            }
        };
        if let Some(handle) = stale_handle {
            handle.cancel().await;
        }
        ticket.signal.finish();
        result
    }

    /// Reserve one host update for an active extension. Repeated clicks while
    /// the worker is busy return `Busy`.
    pub fn begin_update(
        self: &Arc<Self>,
        key: &ExtensionKey,
        event: u8,
    ) -> Result<UpdateTicket, RegistryError> {
        let mut inner = self.lock();
        let entry = inner.entries.get_mut(key).ok_or(RegistryError::NotFound)?;
        if entry.status != Status::Active || entry.worker.is_none() {
            return Err(RegistryError::NotActive);
        }
        if entry.busy || entry.reloading.is_some() {
            return Err(RegistryError::Busy);
        }
        if !entry
            .manifest
            .tab
            .actions
            .iter()
            .any(|action| action.event == event)
        {
            return Err(RegistryError::UnknownEvent(event));
        }
        entry.busy = true;
        Ok(UpdateTicket {
            key: key.clone(),
            generation: entry.generation,
            event,
            current: entry.value,
        })
    }

    /// Complete a reserved Update. Recoverable guest errors keep the worker
    /// active; fatal errors remove the tab and mark the row Failed.
    pub async fn perform_update(
        self: &Arc<Self>,
        ticket: UpdateTicket,
    ) -> Result<i32, RegistryError> {
        let worker = {
            let inner = self.lock();
            let entry = inner.entries.get(&ticket.key).ok_or(RegistryError::Stale)?;
            if !entry.busy || entry.generation != ticket.generation {
                return Err(RegistryError::Stale);
            }
            entry.worker.clone().ok_or(RegistryError::NotActive)?
        };
        let outcome = worker.update(ticket.event, ticket.current).await;
        let mut inner = self.lock();
        let Some(entry) = inner.entries.get_mut(&ticket.key) else {
            return Err(RegistryError::Stale);
        };
        if !entry.busy || entry.generation != ticket.generation {
            return Err(RegistryError::Stale);
        }
        entry.busy = false;
        match outcome {
            Ok(value) => {
                entry.value = value;
                entry.error = None;
                entry.push_diagnostic("update", &format!("Event {} -> {value}", ticket.event));
                Ok(value)
            }
            Err(error) => {
                let message = error.describe();
                if error.is_recoverable_guest() {
                    entry.error = Some(message.clone());
                    entry.push_diagnostic("update-error", &message);
                    Err(RegistryError::Worker(message))
                } else {
                    let kind = if error.kind == WorkerErrorKind::Timeout {
                        "update-timeout"
                    } else {
                        "update-error"
                    };
                    entry.status = Status::Failed;
                    entry.worker = None;
                    entry.error = Some(message.clone());
                    entry.push_diagnostic(kind, &message);
                    Err(RegistryError::Worker(message))
                }
            }
        }
    }

    /// Reserve the single reload candidate slot while the active worker stays
    /// untouched until the candidate has passed validation and init.
    pub fn begin_reload(
        self: &Arc<Self>,
        key: &ExtensionKey,
        snapshot: &FolderSnapshot,
    ) -> Result<ReloadTicket, RegistryError> {
        let mut inner = self.lock();
        let entry = inner.entries.get(key).ok_or(RegistryError::NotFound)?;
        if entry.status != Status::Active || entry.worker.is_none() {
            return Err(RegistryError::NotActive);
        }
        if entry.busy {
            return Err(RegistryError::Busy);
        }
        if inner.reload_candidate.is_some() || entry.reloading.is_some() {
            return Err(RegistryError::ReloadLimit);
        }
        if snapshot.manifest.id != entry.key.id || snapshot.manifest.tab.id != entry.key.tab_id {
            return Err(RegistryError::ChangedIdentity);
        }
        validate_title_conflict(&inner, snapshot, Some(key))?;
        let generation = Self::allocate_generation(&mut inner)?;
        inner.reload_candidate = Some(ReloadReservation {
            key: key.clone(),
            generation,
        });
        let entry = inner.entries.get_mut(key).expect("checked above");
        entry.reloading = Some(generation);
        entry.error = None;
        entry.push_diagnostic(
            "reload",
            &format!("Validating candidate generation {generation}"),
        );
        Ok(ReloadTicket {
            key: key.clone(),
            generation,
            previous_generation: entry.generation,
        })
    }

    fn clear_reload_reservation(inner: &mut Inner, key: &ExtensionKey, generation: u64) {
        if inner.reload_candidate.as_ref().is_some_and(|r| {
            r.key == *key && r.generation == generation
        }) {
            inner.reload_candidate = None;
        }
        if let Some(entry) = inner.entries.get_mut(key)
            && entry.reloading == Some(generation)
        {
            entry.reloading = None;
        }
    }

    /// Validate and swap a reload candidate. The active UI and value remain
    /// intact when the candidate fails.
    pub async fn perform_reload(
        self: &Arc<Self>,
        ticket: ReloadTicket,
        snapshot: FolderSnapshot,
    ) -> Result<(), RegistryError> {
        let launched = self.launch_worker(ticket.generation, &snapshot).await;
        let mut stale_handle = None;
        let mut old_worker = None;
        let result = match launched {
            Ok((handle, _initial)) => {
                let mut inner = self.lock();
                let current = inner.entries.get(&ticket.key).is_some_and(|entry| {
                    entry.status == Status::Active
                        && entry.generation == ticket.previous_generation
                        && entry.reloading == Some(ticket.generation)
                        && !entry.busy
                });
                if current {
                    let entry = inner
                        .entries
                        .get_mut(&ticket.key)
                        .expect("current entry exists");
                    old_worker = entry.worker.replace(handle);
                    entry.manifest = snapshot.manifest.clone();
                    entry.folder = snapshot.folder.clone();
                    entry.digest = snapshot.digest;
                    entry.generation = ticket.generation;
                    entry.reloading = None;
                    entry.error = None;
                    entry.push_diagnostic("reload", "Candidate worker ready; swapped");
                    if let Some(reservation) = &inner.reload_candidate
                        && reservation.key == ticket.key
                        && reservation.generation == ticket.generation
                    {
                        inner.reload_candidate = None;
                    }
                    Ok(())
                } else {
                    drop(inner);
                    Self::clear_reload_locked(self, &ticket.key, ticket.generation);
                    stale_handle = Some(handle);
                    Err(RegistryError::Cancelled)
                }
            }
            Err(error) => {
                let message = error.describe();
                let mut inner = self.lock();
                let current = inner.entries.get(&ticket.key).is_some_and(|entry| {
                    entry.status == Status::Active
                        && entry.generation == ticket.previous_generation
                        && entry.reloading == Some(ticket.generation)
                });
                if current {
                    let entry = inner
                        .entries
                        .get_mut(&ticket.key)
                        .expect("current entry exists");
                    entry.reloading = None;
                    entry.error = Some(message.clone());
                    entry.push_diagnostic("reload-error", &message);
                    Self::clear_reload_reservation(&mut inner, &ticket.key, ticket.generation);
                }
                Err(RegistryError::Worker(message))
            }
        };
        if let Some(handle) = stale_handle {
            handle.cancel().await;
        }
        if let Some(worker) = old_worker {
            let stop = worker.shutdown().await;
            if let Err(error) = stop {
                let mut inner = self.lock();
                if let Some(entry) = inner.entries.get_mut(&ticket.key) {
                    let message = format!("Previous worker: {}", error.describe());
                    entry.push_diagnostic("stop-error", &message);
                }
            }
        }
        result
    }

    fn clear_reload_locked(&self, key: &ExtensionKey, generation: u64) {
        let mut inner = self.lock();
        Self::clear_reload_reservation(&mut inner, key, generation);
    }

    fn cancel_reservation_for(inner: &mut Inner, key: &ExtensionKey) {
        if let Some(reservation) = &inner.reload_candidate
            && reservation.key == *key
        {
            let generation = reservation.generation;
            inner.reload_candidate = None;
            if let Some(entry) = inner.entries.get_mut(key)
                && entry.reloading == Some(generation)
            {
                entry.reloading = None;
            }
        }
    }

    /// Stop the worker and close its tab while keeping the installed row.
    pub async fn disable(self: &Arc<Self>, key: &ExtensionKey) -> Result<(), RegistryError> {
        let worker = {
            let mut inner = self.lock();
            Self::cancel_reservation_for(&mut inner, key);
            let entry = inner.entries.get_mut(key).ok_or(RegistryError::NotFound)?;
            match entry.status {
                Status::Unloaded | Status::Failed => {
                    entry.status = Status::Unloaded;
                    entry.error = None;
                    entry.value = 0;
                    entry.busy = false;
                    entry.worker = None;
                    return Ok(());
                }
                Status::Loading => {
                    entry.status = Status::Unloaded;
                    entry.error = None;
                    entry.value = 0;
                    entry.busy = false;
                    entry.push_diagnostic("stop", "Load cancelled");
                    return Ok(());
                }
                Status::Stopping => return Err(RegistryError::Busy),
                Status::Active => {
                    let worker = entry.worker.take();
                    entry.status = Status::Stopping;
                    entry.busy = false;
                    entry.reloading = None;
                    entry.push_diagnostic("stop", "Stopping worker");
                    worker
                }
            }
        };
        let stop = match worker {
            Some(worker) => Some(worker.shutdown().await),
            None => None,
        };
        let mut inner = self.lock();
        let Some(entry) = inner.entries.get_mut(key) else {
            return Ok(());
        };
        match stop {
            Some(Err(error)) => {
                let message = error.describe();
                entry.error = Some(message.clone());
                entry.push_diagnostic("stop-error", &message);
                Err(RegistryError::Worker(message))
            }
            _ => {
                entry.status = Status::Unloaded;
                entry.worker = None;
                entry.value = 0;
                entry.error = None;
                Ok(())
            }
        }
    }

    /// Stop the worker, wait for it to finish, then remove the registry row.
    pub async fn remove(self: &Arc<Self>, key: &ExtensionKey) -> Result<(), RegistryError> {
        let (worker, wait_signal, was_loading) = {
            let mut inner = self.lock();
            Self::cancel_reservation_for(&mut inner, key);
            let entry = inner.entries.get_mut(key).ok_or(RegistryError::NotFound)?;
            match entry.status {
                Status::Active => {
                    let worker = entry.worker.take();
                    entry.status = Status::Stopping;
                    entry.busy = false;
                    entry.reloading = None;
                    entry.remove_requested = true;
                    entry.push_diagnostic("stop", "Removing extension");
                    (worker, None, false)
                }
                Status::Loading => {
                    entry.status = Status::Stopping;
                    entry.remove_requested = true;
                    entry.busy = false;
                    entry.push_diagnostic("stop", "Cancelling load before removal");
                    (None, Some(Arc::clone(&entry.stop_signal)), true)
                }
                Status::Stopping => {
                    entry.remove_requested = true;
                    let signal = if entry.worker.is_some() || entry.stop_signal.done.load(std::sync::atomic::Ordering::SeqCst) {
                        None
                    } else {
                        Some(Arc::clone(&entry.stop_signal))
                    };
                    (None, signal, false)
                }
                Status::Unloaded | Status::Failed => {
                    inner.entries.remove(key);
                    inner.order.retain(|k| k != key);
                    return Ok(());
                }
            }
        };
        if let Some(signal) = wait_signal {
            signal.wait().await;
        }
        if let Some(worker) = worker {
            let stop = worker.shutdown().await;
            if let Err(error) = stop {
                let message = error.describe();
                let mut inner = self.lock();
                if let Some(entry) = inner.entries.get_mut(key) {
                    entry.error = Some(message.clone());
                    entry.push_diagnostic("stop-error", &message);
                }
                let _ = was_loading;
                return Err(RegistryError::Worker(message));
            }
        }
        let mut inner = self.lock();
        if let Some(entry) = inner.entries.get_mut(key)
            && entry.status == Status::Stopping
            && entry.worker.is_some()
        {
            // Another caller is already stopping this worker.
            return Ok(());
        }
        inner.entries.remove(key);
        inner.order.retain(|k| k != key);
        Ok(())
    }

    /// Cancel all workers while leaving rows intact, used when the app exits.
    pub async fn shutdown_all(self: &Arc<Self>) {
        let workers: Vec<(ExtensionKey, Option<WorkerHandle>)> = {
            let mut inner = self.lock();
            inner.reload_candidate = None;
            inner
                .entries
                .iter_mut()
                .map(|(key, entry)| {
                    entry.reloading = None;
                    let worker = entry.worker.take();
                    if entry.status == Status::Active {
                        entry.status = Status::Stopping;
                    }
                    (key.clone(), worker)
                })
                .collect()
        };
        for (key, worker) in workers {
            if let Some(worker) = worker {
                let _ = worker.shutdown().await;
            }
            let mut inner = self.lock();
            if let Some(entry) = inner.entries.get_mut(&key) {
                entry.status = Status::Unloaded;
                entry.value = 0;
                entry.busy = false;
            }
        }
    }
}

fn key_for(manifest: &Manifest) -> ExtensionKey {
    ExtensionKey::new(manifest.id.clone(), manifest.tab.id.clone())
}

fn normalized_title(title: &str) -> String {
    title.trim().to_lowercase()
}

fn title_conflict(inner: &Inner, snapshot: &FolderSnapshot, exclude: Option<&ExtensionKey>) -> bool {
    let candidate = normalized_title(&snapshot.manifest.tab.title);
    if BUILTIN_TITLES
        .iter()
        .any(|title| normalized_title(title) == candidate)
    {
        return true;
    }
    inner.entries.iter().any(|(key, entry)| {
        Some(key) != exclude && normalized_title(&entry.manifest.tab.title) == candidate
    })
}

fn validate_title_conflict(
    inner: &Inner,
    snapshot: &FolderSnapshot,
    exclude: Option<&ExtensionKey>,
) -> Result<(), RegistryError> {
    if title_conflict(inner, snapshot, exclude) {
        return Err(RegistryError::TabTitleConflict(
            snapshot.manifest.tab.title.clone(),
        ));
    }
    Ok(())
}

fn validate_new_entry(
    inner: &Inner,
    snapshot: &FolderSnapshot,
    exclude: Option<&ExtensionKey>,
) -> Result<(), RegistryError> {
    let key = key_for(&snapshot.manifest);
    if let Some(entry) = inner.entries.get(&key)
        && Some(&key) != exclude
    {
        let _ = entry;
        return Err(RegistryError::DuplicateId(snapshot.manifest.id.clone()));
    }
    if inner.entries.iter().any(|(other_key, entry)| {
        Some(other_key) != exclude
            && entry.manifest.id == snapshot.manifest.id
            && entry.key != key
    }) {
        return Err(RegistryError::DuplicateId(snapshot.manifest.id.clone()));
    }
    if inner.entries.iter().any(|(other_key, entry)| {
        Some(other_key) != exclude && entry.manifest.tab.id == snapshot.manifest.tab.id
    }) {
        return Err(RegistryError::DuplicateTab(
            snapshot.manifest.tab.id.clone(),
        ));
    }
    validate_title_conflict(inner, snapshot, exclude)?;
    Ok(())
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn bounded_message(message: &str) -> String {
    if message.len() <= MAX_DIAGNOSTIC_BYTES {
        return message.to_string();
    }
    let mut end = MAX_DIAGNOSTIC_BYTES;
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    message[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::folder::{self, FolderState};
    use std::fs;
    use std::path::Path;

    const MANIFEST: &[u8] = include_bytes!("../../examples/extensions/review-counter/manifest.json");

    fn wasm_adds_one() -> Vec<u8> {
        wat::parse_str(
            r#"(module
                (func (export "kibo_init") (result i32) i32.const 5)
                (func (export "kibo_update") (param i32 i32) (result i32)
                    local.get 1 i32.const 1 i32.add))"#,
        )
        .unwrap()
    }

    fn snapshot(folder: &Path, manifest: &[u8], wasm: &[u8]) -> FolderSnapshot {
        let _ = fs::remove_dir_all(folder);
        fs::create_dir_all(folder).unwrap();
        fs::write(folder.join(folder::MANIFEST_NAME), manifest).unwrap();
        fs::write(folder.join(folder::MODULE_NAME), wasm).unwrap();
        let report = folder::inspect(folder);
        assert_eq!(report.state, FolderState::Ready, "{}", report.message);
        report.snapshot.unwrap()
    }

    fn manifest_with(id: &str, tab_id: &str, title: &str) -> Vec<u8> {
        let text = String::from_utf8(MANIFEST.to_vec())
            .unwrap()
            .replace("local.counter", id)
            .replace("\"id\": \"reviews\"", &format!("\"id\": \"{tab_id}\""))
            .replace("\"title\": \"Reviews\"", &format!("\"title\": \"{title}\""));
        text.into_bytes()
    }

    #[test]
    fn rejects_duplicate_identity_tab_and_title_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let registry = ExtensionRegistry::new();
        let first = snapshot(&dir.path().join("a"), MANIFEST, &wasm_adds_one());
        let key = registry.install(&first).unwrap();
        assert_eq!(key.id, "local.counter");
        assert_eq!(key.tab_id, "reviews");

        let dup_id = snapshot(
            &dir.path().join("b"),
            &manifest_with("local.counter", "other", "Other"),
            &wasm_adds_one(),
        );
        assert_eq!(
            registry.install(&dup_id).unwrap_err(),
            RegistryError::DuplicateId("local.counter".into())
        );

        let dup_tab = snapshot(
            &dir.path().join("c"),
            &manifest_with("local.second", "reviews", "Second"),
            &wasm_adds_one(),
        );
        assert_eq!(
            registry.install(&dup_tab).unwrap_err(),
            RegistryError::DuplicateTab("reviews".into())
        );

        let dup_title = snapshot(
            &dir.path().join("d"),
            &manifest_with("local.third", "third", "  reviews "),
            &wasm_adds_one(),
        );
        assert_eq!(
            registry.install(&dup_title).unwrap_err(),
            RegistryError::TabTitleConflict("reviews".into())
        );

        let builtin = snapshot(
            &dir.path().join("e"),
            &manifest_with("local.fourth", "fourth", "PROXY"),
            &wasm_adds_one(),
        );
        assert_eq!(
            registry.install(&builtin).unwrap_err(),
            RegistryError::TabTitleConflict("PROXY".into())
        );

        let good = snapshot(
            &dir.path().join("f"),
            &manifest_with("local.fifth", "fifth", "Café"),
            &wasm_adds_one(),
        );
        registry.install(&good).unwrap();
        let case_dup = snapshot(
            &dir.path().join("g"),
            &manifest_with("local.sixth", "sixth", "CAFÉ"),
            &wasm_adds_one(),
        );
        assert_eq!(
            registry.install(&case_dup).unwrap_err(),
            RegistryError::TabTitleConflict("CAFÉ".into())
        );
    }

    #[tokio::test]
    async fn enforces_worker_limit_and_monotonic_generations_without_spawning() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(ExtensionRegistry::new());
        let mut first_key = None;
        let mut first_snapshot = None;
        for i in 0..MAX_ACTIVE_WORKERS {
            let snap = snapshot(
                &dir.path().join(format!("{i}")),
                &manifest_with(
                    &format!("local.ext{i}"),
                    &format!("tab{i}"),
                    &format!("Panel {i}"),
                ),
                &wasm_adds_one(),
            );
            let key = registry.install(&snap).unwrap();
            let ticket = registry.begin_load(&key, &snap).unwrap();
            assert_eq!(ticket.generation as usize, i + 1);
            if i == 0 {
                first_key = Some(key);
                first_snapshot = Some(snap);
            }
        }
        let extra = snapshot(
            &dir.path().join("extra"),
            &manifest_with("local.extra", "extra-tab", "Extra"),
            &wasm_adds_one(),
        );
        let extra_key = registry.install(&extra).unwrap();
        assert_eq!(
            registry.begin_load(&extra_key, &extra).unwrap_err(),
            RegistryError::WorkerLimit(MAX_ACTIVE_WORKERS)
        );
        // Cancelling a Loading slot frees capacity; generation keeps rising.
        let first_key = first_key.unwrap();
        registry.disable(&first_key).await.unwrap();
        let ticket = registry.begin_load(&extra_key, &extra).unwrap();
        assert_eq!(ticket.generation as usize, MAX_ACTIVE_WORKERS + 1);
        registry.disable(&extra_key).await.unwrap();
        assert_eq!(
            registry.begin_load(&first_key, &first_snapshot.unwrap()).unwrap().generation
                as usize,
            MAX_ACTIVE_WORKERS + 2
        );
    }

    #[test]
    fn diagnostics_are_bounded_and_control_free() {
        let dir = tempfile::tempdir().unwrap();
        let snap = snapshot(dir.path(), MANIFEST, &wasm_adds_one());
        let registry = ExtensionRegistry::new();
        let key = registry.install(&snap).unwrap();
        {
            let mut inner = registry.lock();
            let entry = inner.entries.get_mut(&key).unwrap();
            for i in 0..(MAX_DIAGNOSTICS + 25) {
                entry.push_diagnostic("test", &format!("entry {i} {}", "x".repeat(2000)));
            }
            assert_eq!(entry.diagnostics.len(), MAX_DIAGNOSTICS);
            assert!(
                entry
                    .diagnostics
                    .iter()
                    .all(|d| d.message.len() <= MAX_DIAGNOSTIC_BYTES)
            );
            assert!(entry.diagnostics.back().unwrap().message.starts_with("entry 124"));
            assert!(
                bounded_message(&format!("a{}", "é".repeat(MAX_DIAGNOSTIC_BYTES)))
                    .len()
                    <= MAX_DIAGNOSTIC_BYTES
            );
        }
        assert_eq!(registry.move_entry(&key, true), false);
        assert_eq!(registry.move_entry(&key, false), false);
    }
}
