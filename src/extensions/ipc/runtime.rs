//! Out-of-process IPC extension lifecycle manager with crash isolation, backpressure,
//! UI render coalescing, capability enforcement, infinite-loop protection, and fail-open hooks.
use super::manifest::{API_VERSION, ExtensionManifest, Permission};
use super::protocol::{
    ExtIssue, ExtOrganizerItem, ExtRepeaterRequest, HostAction, HttpExchangeEvent, HttpHookParams,
    HttpHookResult, InitParams, ProjectSwitchedEvent, RpcInbound, RpcOutbound, RpcResponseOutbound,
    UiAppendTableRowsParams, UiEventParams, UiRenderParams,
};
use super::ui_tree::{MAX_TABLE_ROWS, UiNode};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
    mpsc::{self, Receiver, SyncSender, TrySendError},
};
use std::thread;
use std::time::Duration;

/// Bounded per-extension outbound queue (Host -> Extension) to prevent OOM if an extension stalls.
const OUTBOUND_QUEUE_CAP: usize = 256;
/// Bounded per-extension inbound action queue (Extension -> Host) to protect the UI thread.
const INBOUND_ACTION_CAP: usize = 512;
/// Bounded per-extension Output / Errors ring buffer size.
const MAX_LOG_LINES: usize = 500;
/// Maximum single JSON-RPC line length accepted from stdout (2 MiB).
const MAX_IPC_LINE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtensionStatus {
    Stopped,
    Running,
    Crashed(String),
}

impl ExtensionStatus {
    pub fn label(&self) -> String {
        match self {
            Self::Stopped => "Stopped".to_owned(),
            Self::Running => "Running".to_owned(),
            Self::Crashed(reason) => format!("Crashed ({reason})"),
        }
    }

    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running)
    }
}

/// Active server-driven UI surface owned by an extension.
#[derive(Clone, Debug)]
pub struct ExtensionUiSurface {
    pub surface_id: String,
    pub title: String,
    pub root: UiNode,
    pub revision: u64,
}

enum PendingUiUpdate {
    Replace(UiRenderParams),
    AppendRows(UiAppendTableRowsParams),
}

struct SharedState {
    status: ExtensionStatus,
    output: VecDeque<String>,
    errors: VecDeque<String>,
    dropped_outbound: u64,
    dropped_inbound: u64,
    /// Coalesced UI updates per surface: a new `Replace` supersedes prior pending updates
    /// so UI floods collapse to the latest snapshot before Iced renders a frame.
    pending_ui: HashMap<String, Vec<PendingUiUpdate>>,
    actions: VecDeque<HostAction>,
    pending_hooks: HashMap<u64, mpsc::Sender<Result<Value, String>>>,
}

impl SharedState {
    fn new() -> Self {
        Self {
            status: ExtensionStatus::Running,
            output: VecDeque::new(),
            errors: VecDeque::new(),
            dropped_outbound: 0,
            dropped_inbound: 0,
            pending_ui: HashMap::new(),
            actions: VecDeque::new(),
            pending_hooks: HashMap::new(),
        }
    }

    fn push_output(&mut self, line: String) {
        if self.output.len() >= MAX_LOG_LINES {
            self.output.pop_front();
        }
        self.output.push_back(line);
    }

    fn push_error(&mut self, line: String) {
        if self.errors.len() >= MAX_LOG_LINES {
            self.errors.pop_front();
        }
        self.errors.push_back(line);
    }

    fn push_action(&mut self, action: HostAction) {
        if self.actions.len() >= INBOUND_ACTION_CAP {
            self.actions.pop_front();
            self.dropped_inbound = self.dropped_inbound.saturating_add(1);
        }
        self.actions.push_back(action);
    }

    fn enqueue_ui_render(&mut self, params: UiRenderParams) {
        // Coalesce: drop stale unrendered frames for this surface so latest state wins.
        self.pending_ui.insert(
            params.surface_id.clone(),
            vec![PendingUiUpdate::Replace(params)],
        );
    }

    fn enqueue_ui_append(&mut self, params: UiAppendTableRowsParams) {
        let entry = self
            .pending_ui
            .entry(params.surface_id.clone())
            .or_default();
        if entry.len() < 128 {
            entry.push(PendingUiUpdate::AppendRows(params));
        } else {
            self.dropped_inbound = self.dropped_inbound.saturating_add(1);
        }
    }
}

pub struct ExtensionInstance {
    pub manifest: ExtensionManifest,
    pub folder: PathBuf,
    pub surfaces: BTreeMap<String, ExtensionUiSurface>,
    child: Option<Child>,
    outbound: Option<SyncSender<String>>,
    shared: Arc<Mutex<SharedState>>,
    next_rpc_id: AtomicU64,
}

impl ExtensionInstance {
    fn spawn(
        folder: PathBuf,
        manifest: ExtensionManifest,
        project_name: &str,
        project_profile: &str,
        saved_state: Value,
    ) -> Result<Self, String> {
        let (mut child, fallback_note) = spawn_with_fallback(&manifest, &folder)?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Extension stdin unavailable".to_owned())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Extension stdout unavailable".to_owned())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "Extension stderr unavailable".to_owned())?;

        let shared = Arc::new(Mutex::new(SharedState::new()));
        if let Some(note) = fallback_note
            && let Ok(mut st) = shared.lock()
        {
            st.push_output(note);
        }
        let (tx, rx) = mpsc::sync_channel::<String>(OUTBOUND_QUEUE_CAP);

        // Writer thread: drains bounded outbound channel to child stdin.
        let writer_shared = Arc::clone(&shared);
        thread::spawn(move || writer_loop(stdin, rx, writer_shared));

        // Stdout reader thread: parses NDJSON JSON-RPC messages with capability enforcement.
        let stdout_shared = Arc::clone(&shared);
        let stdout_manifest = manifest.clone();
        let reply_tx = tx.clone();
        thread::spawn(move || reader_loop(stdout, stdout_manifest, stdout_shared, reply_tx));

        // Stderr reader thread: captures diagnostics into bounded Errors ring buffer.
        let stderr_shared = Arc::clone(&shared);
        thread::spawn(move || stderr_loop(stderr, stderr_shared));

        let instance = Self {
            manifest,
            folder,
            surfaces: BTreeMap::new(),
            child: Some(child),
            outbound: Some(tx),
            shared,
            next_rpc_id: AtomicU64::new(1),
        };

        // Send initial kibo.init handshake immediately.
        let init = InitParams {
            api_version: API_VERSION,
            kibo_version: env!("CARGO_PKG_VERSION").to_owned(),
            extension_id: instance.manifest.id.clone(),
            project_name: project_name.to_owned(),
            project_profile: project_profile.to_owned(),
            saved_state,
        };
        instance.send_notification("kibo.init", json!(init));
        Ok(instance)
    }

    pub fn status(&self) -> ExtensionStatus {
        self.shared
            .lock()
            .map(|s| s.status.clone())
            .unwrap_or(ExtensionStatus::Stopped)
    }

    pub fn output_text(&self) -> String {
        self.shared
            .lock()
            .map(|s| s.output.iter().cloned().collect::<Vec<_>>().join("\n"))
            .unwrap_or_default()
    }

    pub fn errors_text(&self) -> String {
        self.shared
            .lock()
            .map(|s| s.errors.iter().cloned().collect::<Vec<_>>().join("\n"))
            .unwrap_or_default()
    }

    pub fn clear_output(&self) {
        if let Ok(mut s) = self.shared.lock() {
            s.output.clear();
        }
    }

    pub fn clear_errors(&self) {
        if let Ok(mut s) = self.shared.lock() {
            s.errors.clear();
        }
    }

    pub fn dropped_counts(&self) -> (u64, u64) {
        self.shared
            .lock()
            .map(|s| (s.dropped_outbound, s.dropped_inbound))
            .unwrap_or((0, 0))
    }

    pub fn send_notification(&self, method: &str, params: Value) {
        let Some(tx) = &self.outbound else { return };
        let msg = RpcOutbound::notification(method, params);
        let Ok(line) = serde_json::to_string(&msg) else {
            return;
        };
        match tx.try_send(line) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                if let Ok(mut state) = self.shared.lock() {
                    state.dropped_outbound = state.dropped_outbound.saturating_add(1);
                    if state.dropped_outbound == 1 || state.dropped_outbound % 50 == 0 {
                        let dropped = state.dropped_outbound;
                        state.push_error(format!(
                            "[host] Backpressure: extension '{}' input queue full ({dropped} events dropped)",
                            self.manifest.id
                        ));
                    }
                }
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    pub fn reply_rpc(&self, rpc_id: Value, result: Result<Value, (i32, String)>) {
        let Some(tx) = &self.outbound else { return };
        let resp = match result {
            Ok(val) => RpcResponseOutbound::ok(rpc_id, val),
            Err((code, msg)) => RpcResponseOutbound::err(rpc_id, code, msg),
        };
        if let Ok(line) = serde_json::to_string(&resp) {
            let _ = tx.try_send(line);
        }
    }

    /// Invoke a synchronous HTTP hook with strict fail-open timeout.
    pub fn invoke_http_hook(&self, params: HttpHookParams) -> Result<HttpHookResult, String> {
        if !self.manifest.has_permission(Permission::HttpModify) {
            return Err("Extension does not declare 'http_modify' permission".to_owned());
        }
        let Some(tx) = &self.outbound else {
            return Err("Extension is not running".to_owned());
        };
        let req_id = self.next_rpc_id.fetch_add(1, Ordering::Relaxed);
        let (resp_tx, resp_rx) = mpsc::channel();
        {
            let Ok(mut state) = self.shared.lock() else {
                return Err("Extension state lock poisoned".to_owned());
            };
            if !state.status.is_running() {
                return Err(format!("Extension is {}", state.status.label()));
            }
            state.pending_hooks.insert(req_id, resp_tx);
        }

        let outbound = RpcOutbound::request(json!(req_id), "hook.http_request", json!(params));
        let line = serde_json::to_string(&outbound)
            .map_err(|err| format!("Failed to encode hook request: {err}"))?;
        if tx.try_send(line).is_err() {
            if let Ok(mut state) = self.shared.lock() {
                state.pending_hooks.remove(&req_id);
            }
            return Err("Extension input queue full or closed (fail-open)".to_owned());
        }

        let timeout = Duration::from_millis(self.manifest.hook_timeout_ms);
        match resp_rx.recv_timeout(timeout) {
            Ok(Ok(val)) => serde_json::from_value::<HttpHookResult>(val)
                .map_err(|err| format!("Invalid hook.http_request response: {err}")),
            Ok(Err(err)) => Err(err),
            Err(_) => {
                if let Ok(mut state) = self.shared.lock() {
                    state.pending_hooks.remove(&req_id);
                    state.push_error(format!(
                        "[host] hook.http_request timed out after {}ms (fail-open)",
                        self.manifest.hook_timeout_ms
                    ));
                }
                Err(format!(
                    "hook.http_request timed out after {}ms",
                    self.manifest.hook_timeout_ms
                ))
            }
        }
    }

    /// Check child process health and drain coalesced UI updates + host actions.
    fn poll(&mut self) -> Vec<HostAction> {
        // Reap exited child process without blocking.
        if let Some(child) = &mut self.child {
            match child.try_wait() {
                Ok(Some(exit)) => {
                    self.outbound = None;
                    if let Ok(mut state) = self.shared.lock() {
                        if state.status.is_running() {
                            let reason = match exit.code() {
                                Some(code) => format!("exit code {code}"),
                                None => "terminated by signal".to_owned(),
                            };
                            state.status = ExtensionStatus::Crashed(reason.clone());
                            state.push_error(format!(
                                "[host] Extension '{}' exited unexpectedly ({reason})",
                                self.manifest.id
                            ));
                        }
                        for (_, waiter) in state.pending_hooks.drain() {
                            let _ = waiter.send(Err("Extension process exited".to_owned()));
                        }
                    }
                    self.child = None;
                }
                Ok(None) => {}
                Err(err) => {
                    if let Ok(mut state) = self.shared.lock() {
                        state.push_error(format!("[host] Failed to query process status: {err}"));
                    }
                }
            }
        }

        let (pending_ui, mut actions) = {
            let Ok(mut state) = self.shared.lock() else {
                return Vec::new();
            };
            let ui = std::mem::take(&mut state.pending_ui);
            let acts: Vec<HostAction> = state.actions.drain(..).collect();
            (ui, acts)
        };

        for (surface_id, updates) in pending_ui {
            for update in updates {
                match update {
                    PendingUiUpdate::Replace(mut render) => {
                        render.root.sanitize();
                        let rev = self
                            .surfaces
                            .get(&surface_id)
                            .map_or(1, |s| s.revision.saturating_add(1));
                        let title = if render.title.trim().is_empty() {
                            self.manifest.name.clone()
                        } else {
                            render.title
                        };
                        self.surfaces.insert(
                            surface_id.clone(),
                            ExtensionUiSurface {
                                surface_id: surface_id.clone(),
                                title,
                                root: render.root,
                                revision: rev,
                            },
                        );
                    }
                    PendingUiUpdate::AppendRows(append) => {
                        if let Some(surface) = self.surfaces.get_mut(&surface_id) {
                            let cap = append.max_rows.unwrap_or(MAX_TABLE_ROWS);
                            if surface
                                .root
                                .append_table_rows(&append.table_id, append.rows, cap)
                            {
                                surface.revision = surface.revision.saturating_add(1);
                            }
                        }
                    }
                }
            }
            actions.push(HostAction::UiUpdated { surface_id });
        }

        actions
    }

    /// Cleanly terminate and reap the child process so zero zombie processes remain.
    pub fn shutdown(&mut self) {
        if let Ok(mut state) = self.shared.lock() {
            state.status = ExtensionStatus::Stopped;
            for (_, waiter) in state.pending_hooks.drain() {
                let _ = waiter.send(Err("Extension stopped".to_owned()));
            }
        }
        // Dropping `outbound` closes stdin and signals graceful EOF to the child.
        self.outbound = None;
        if let Some(mut child) = self.child.take() {
            // Brief grace window for cooperative exit before force kill.
            for _ in 0..10 {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ExtensionInstance {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Manages all loaded out-of-process IPC extensions for the Kibo desktop session.
#[derive(Default)]
pub struct ExtensionHost {
    instances: BTreeMap<String, ExtensionInstance>,
    /// Map canonicalized/normalized folder path -> extension id.
    by_folder: HashMap<PathBuf, String>,
}

impl ExtensionHost {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load_folder(
        &mut self,
        folder: &Path,
        project_name: &str,
        project_profile: &str,
        saved_state: Value,
    ) -> Result<String, String> {
        let (manifest, _) = ExtensionManifest::load_from_dir(folder)?;
        let id = manifest.id.clone();

        // Replace existing instance with same id cleanly (no zombie processes).
        if let Some(mut old) = self.instances.remove(&id) {
            self.by_folder.remove(&old.folder);
            old.shutdown();
        }

        let instance = ExtensionInstance::spawn(
            folder.to_path_buf(),
            manifest,
            project_name,
            project_profile,
            saved_state,
        )?;
        self.by_folder.insert(folder.to_path_buf(), id.clone());
        self.instances.insert(id.clone(), instance);
        Ok(id)
    }

    pub fn unload(&mut self, id: &str) -> bool {
        if let Some(mut instance) = self.instances.remove(id) {
            self.by_folder.remove(&instance.folder);
            instance.shutdown();
            true
        } else {
            false
        }
    }

    pub fn unload_folder(&mut self, folder: &Path) -> bool {
        if let Some(id) = self.by_folder.remove(folder) {
            self.unload(&id)
        } else {
            false
        }
    }

    pub fn restart(
        &mut self,
        id: &str,
        project_name: &str,
        project_profile: &str,
        saved_state: Value,
    ) -> Result<String, String> {
        let folder = self
            .instances
            .get(id)
            .map(|inst| inst.folder.clone())
            .ok_or_else(|| format!("Extension '{id}' is not loaded"))?;
        self.unload(id);
        self.load_folder(&folder, project_name, project_profile, saved_state)
    }

    pub fn get(&self, id: &str) -> Option<&ExtensionInstance> {
        self.instances.get(id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut ExtensionInstance> {
        self.instances.get_mut(id)
    }

    pub fn id_for_folder(&self, folder: &Path) -> Option<&str> {
        self.by_folder.get(folder).map(String::as_str)
    }

    pub fn get_by_folder(&self, folder: &Path) -> Option<&ExtensionInstance> {
        let id = self.by_folder.get(folder)?;
        self.instances.get(id)
    }

    pub fn get_by_folder_mut(&mut self, folder: &Path) -> Option<&mut ExtensionInstance> {
        let id = self.by_folder.get(folder)?.clone();
        self.instances.get_mut(&id)
    }

    pub fn has_running(&self) -> bool {
        self.instances.values().any(|i| i.status().is_running())
    }

    pub fn running_count(&self) -> usize {
        self.instances
            .values()
            .filter(|i| i.status().is_running())
            .count()
    }

    pub fn ids(&self) -> Vec<String> {
        self.instances.keys().cloned().collect()
    }

    /// Poll all instances for coalesced UI updates, actions, and crash detection.
    pub fn poll_all(&mut self) -> Vec<(String, HostAction)> {
        let mut out = Vec::new();
        for (id, inst) in &mut self.instances {
            for action in inst.poll() {
                out.push((id.clone(), action));
            }
        }
        out
    }

    /// Dispatch a single completed HTTP exchange to a specific running extension
    /// (used for on-demand "Scan existing history"), honoring permissions, filters, and loop guard.
    pub fn dispatch_http_to(&self, id: &str, event: &HttpExchangeEvent) -> bool {
        let Some(inst) = self.instances.get(id) else {
            return false;
        };
        if !inst.status().is_running() {
            return false;
        }
        let has_read = inst.manifest.has_permission(Permission::HttpRead);
        if !has_read
            || !inst
                .manifest
                .subscriptions
                .subscribes_to("http_completed", has_read)
            || !inst.manifest.subscriptions.matches_http(
                &event.method,
                &event.content_type,
                event.in_scope,
                &event.source_tool,
                id,
            )
        {
            return false;
        }
        inst.send_notification("event.http_completed", json!(event));
        true
    }

    /// Dispatch a completed HTTP exchange to all running extensions whose permissions,
    /// subscription filters, and infinite-loop guard allow it.
    pub fn dispatch_http_completed(&self, event: &HttpExchangeEvent) {
        let payload = json!(event);
        for (id, inst) in &self.instances {
            if !inst.status().is_running() {
                continue;
            }
            let has_read = inst.manifest.has_permission(Permission::HttpRead);
            if !has_read {
                continue;
            }
            if !inst
                .manifest
                .subscriptions
                .subscribes_to("http_completed", has_read)
            {
                continue;
            }
            if !inst.manifest.subscriptions.matches_http(
                &event.method,
                &event.content_type,
                event.in_scope,
                &event.source_tool,
                id,
            ) {
                continue;
            }
            inst.send_notification("event.http_completed", payload.clone());
        }
    }

    /// Notify all running extensions that the active Kibo project changed.
    pub fn dispatch_project_switched(
        &self,
        project_name: &str,
        project_profile: &str,
        saved_states: &BTreeMap<String, Value>,
    ) {
        for (id, inst) in &self.instances {
            if !inst.status().is_running() {
                continue;
            }
            let saved_state = saved_states.get(id).cloned().unwrap_or(Value::Null);
            let event = ProjectSwitchedEvent {
                project_name: project_name.to_owned(),
                project_profile: project_profile.to_owned(),
                saved_state,
            };
            inst.send_notification("event.project_switched", json!(event));
        }
    }

    /// Dispatch a UI interaction from Kibo's native Iced renderer to the target extension,
    /// applying optimistic local input/toggle state updates immediately for responsive UX.
    pub fn dispatch_ui_event(&mut self, id: &str, event: UiEventParams) {
        let Some(inst) = self.instances.get_mut(id) else {
            return;
        };
        if let Some(surface) = inst.surfaces.get_mut(&event.surface_id) {
            if let Some(val) = event.value.as_deref() {
                surface.root.set_input_value(&event.action_id, val);
            }
            if let Some(checked) = event.checked {
                surface.root.set_bool_value(&event.action_id, checked);
            }
        }
        inst.send_notification("ui.event", json!(event));
    }

    pub fn reply_rpc(&self, id: &str, rpc_id: Value, result: Result<Value, (i32, String)>) {
        if let Some(inst) = self.instances.get(id) {
            inst.reply_rpc(rpc_id, result);
        }
    }

    pub fn shutdown_all(&mut self) {
        for (_, mut inst) in std::mem::take(&mut self.instances) {
            inst.shutdown();
        }
        self.by_folder.clear();
    }
}

fn writer_loop(mut stdin: std::process::ChildStdin, rx: Receiver<String>, shared: Arc<Mutex<SharedState>>) {
    while let Ok(line) = rx.recv() {
        if stdin.write_all(line.as_bytes()).is_err()
            || stdin.write_all(b"\n").is_err()
            || stdin.flush().is_err()
        {
            if let Ok(mut state) = shared.lock()
                && state.status.is_running()
            {
                state.push_error("[host] Stdin pipe closed while writing IPC message".to_owned());
            }
            break;
        }
    }
}

fn spawn_with_fallback(
    manifest: &ExtensionManifest,
    folder: &Path,
) -> Result<(Child, Option<String>), String> {
    let build_cmd = |program: &str, prefix_args: &[&str]| {
        let mut cmd = Command::new(program);
        cmd.args(prefix_args)
            .args(&manifest.args)
            .current_dir(folder)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("KIBO_API_VERSION", API_VERSION.to_string())
            .env("KIBO_EXTENSION_ID", &manifest.id)
            .env("KIBO_EXTENSION_DIR", folder)
            .env("PYTHONUTF8", "1")
            .env("PYTHONIOENCODING", "utf-8");
        for (k, v) in &manifest.env {
            cmd.env(k, v);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        cmd
    };

    match build_cmd(&manifest.command, &[]).spawn() {
        Ok(child) => Ok((child, None)),
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound
                && manifest.command.eq_ignore_ascii_case("python3") =>
        {
            // Cross-platform convenience (especially Windows where `python` or `py -3` is installed).
            for (alt, prefix) in [("python", &[][..]), ("py", &["-3"][..])] {
                if let Ok(child) = build_cmd(alt, prefix).spawn() {
                    return Ok((
                        child,
                        Some(format!(
                            "[host] 'python3' not found on PATH; launched using '{alt}' fallback."
                        )),
                    ));
                }
            }
            Err(format!(
                "Failed to launch '{}' (tried 'python' and 'py -3' fallbacks) for extension '{}': {err}",
                manifest.command, manifest.name
            ))
        }
        Err(err) => Err(format!(
            "Failed to launch '{}' for extension '{}': {err}",
            manifest.command, manifest.name
        )),
    }
}

fn stderr_loop(stderr: std::process::ChildStderr, shared: Arc<Mutex<SharedState>>) {
    let mut reader = BufReader::new(stderr);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        match reader.read_until(b'\n', &mut raw) {
            Ok(0) => break,
            Ok(_) => {
                let text = String::from_utf8_lossy(&raw)
                    .trim_end_matches(['\r', '\n'])
                    .to_owned();
                if let Ok(mut state) = shared.lock() {
                    state.push_error(text);
                }
            }
            Err(_) => break,
        }
    }
}

fn reader_loop(
    stdout: std::process::ChildStdout,
    manifest: ExtensionManifest,
    shared: Arc<Mutex<SharedState>>,
    reply_tx: SyncSender<String>,
) {
    let mut reader = BufReader::new(stdout);
    let mut raw = Vec::new();
    loop {
        raw.clear();
        match reader.read_until(b'\n', &mut raw) {
            Ok(0) => break, // EOF
            Ok(n) if n > MAX_IPC_LINE_BYTES => {
                if let Ok(mut state) = shared.lock() {
                    state.push_error(format!(
                        "[host] Dropped oversized IPC message ({n} bytes > {MAX_IPC_LINE_BYTES})"
                    ));
                }
                continue;
            }
            Ok(_) => {}
            Err(err) => {
                if let Ok(mut state) = shared.lock() {
                    state.push_error(format!("[host] Stdout read error: {err}"));
                }
                break;
            }
        }
        let line_str = String::from_utf8_lossy(&raw);
        let trimmed = line_str.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: RpcInbound = match serde_json::from_str(trimmed) {
            Ok(msg) => msg,
            Err(_) => {
                // Non-JSON stdout lines are treated as diagnostic Output rather than crashing the protocol.
                if let Ok(mut state) = shared.lock() {
                    state.push_output(trimmed.to_owned());
                }
                continue;
            }
        };

        // Case 1: Response to a host-initiated request (e.g. `hook.http_request`).
        if parsed.method.is_none() {
            if let Some(id_num) = parsed.id.as_ref().and_then(Value::as_u64) {
                let waiter = shared
                    .lock()
                    .ok()
                    .and_then(|mut s| s.pending_hooks.remove(&id_num));
                if let Some(waiter) = waiter {
                    let res = if let Some(err) = parsed.error {
                        Err(err.message)
                    } else {
                        Ok(parsed.result.unwrap_or(Value::Null))
                    };
                    let _ = waiter.send(res);
                }
            }
            continue;
        }

        let Some(method) = parsed.method.as_deref() else {
            continue;
        };
        handle_inbound_method(method, parsed.id, parsed.params, &manifest, &shared, &reply_tx);
    }
}

fn check_perm(
    manifest: &ExtensionManifest,
    perm: Permission,
    method: &str,
    rpc_id: Option<&Value>,
    shared: &Arc<Mutex<SharedState>>,
    reply_tx: &SyncSender<String>,
) -> bool {
    if manifest.has_permission(perm) {
        return true;
    }
    if let Ok(mut state) = shared.lock() {
        state.push_error(format!(
            "[host] Permission denied for '{method}': manifest must declare '{}'",
            perm.label()
        ));
        state.push_action(HostAction::PermissionDenied {
            method: method.to_owned(),
            required: perm,
        });
    }
    if let Some(id) = rpc_id {
        let resp = RpcResponseOutbound::err(
            id.clone(),
            -32001,
            format!("Permission '{}' is required for '{method}'", perm.label()),
        );
        if let Ok(line) = serde_json::to_string(&resp) {
            let _ = reply_tx.try_send(line);
        }
    }
    false
}

fn handle_inbound_method(
    method: &str,
    rpc_id: Option<Value>,
    params: Value,
    manifest: &ExtensionManifest,
    shared: &Arc<Mutex<SharedState>>,
    reply_tx: &SyncSender<String>,
) {
    match method {
        "log.output" => {
            let line = params
                .get("message")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| params.to_string());
            if let Ok(mut state) = shared.lock() {
                state.push_output(line);
            }
        }
        "log.error" => {
            let line = params
                .get("message")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| params.to_string());
            if let Ok(mut state) = shared.lock() {
                state.push_error(line);
            }
        }
        "ui.render" => {
            if !check_perm(manifest, Permission::UiTab, method, rpc_id.as_ref(), shared, reply_tx) {
                return;
            }
            match serde_json::from_value::<UiRenderParams>(params) {
                Ok(render) => {
                    if let Ok(mut state) = shared.lock() {
                        state.enqueue_ui_render(render);
                    }
                }
                Err(err) => {
                    if let Ok(mut state) = shared.lock() {
                        state.push_error(format!("[host] Invalid ui.render payload: {err}"));
                    }
                }
            }
        }
        "ui.append_table_rows" => {
            if !check_perm(manifest, Permission::UiTab, method, rpc_id.as_ref(), shared, reply_tx) {
                return;
            }
            match serde_json::from_value::<UiAppendTableRowsParams>(params) {
                Ok(append) => {
                    if let Ok(mut state) = shared.lock() {
                        state.enqueue_ui_append(append);
                    }
                }
                Err(err) => {
                    if let Ok(mut state) = shared.lock() {
                        state.push_error(format!(
                            "[host] Invalid ui.append_table_rows payload: {err}"
                        ));
                    }
                }
            }
        }
        "ui.toast" => {
            let level = params
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("info")
                .to_owned();
            let message = params
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if !message.is_empty()
                && let Ok(mut state) = shared.lock()
            {
                state.push_action(HostAction::UiToast { level, message });
            }
        }
        "issues.add" => {
            if !check_perm(
                manifest,
                Permission::IssuesWrite,
                method,
                rpc_id.as_ref(),
                shared,
                reply_tx,
            ) {
                return;
            }
            match serde_json::from_value::<ExtIssue>(params) {
                Ok(issue) => {
                    if let Ok(mut state) = shared.lock() {
                        state.push_action(HostAction::AddIssue(issue));
                    }
                }
                Err(err) => {
                    if let Ok(mut state) = shared.lock() {
                        state.push_error(format!("[host] Invalid issues.add payload: {err}"));
                    }
                }
            }
        }
        "organizer.add" => {
            if !check_perm(
                manifest,
                Permission::OrganizerWrite,
                method,
                rpc_id.as_ref(),
                shared,
                reply_tx,
            ) {
                return;
            }
            match serde_json::from_value::<ExtOrganizerItem>(params) {
                Ok(item) => {
                    if let Ok(mut state) = shared.lock() {
                        state.push_action(HostAction::AddOrganizerItem(item));
                    }
                }
                Err(err) => {
                    if let Ok(mut state) = shared.lock() {
                        state.push_error(format!("[host] Invalid organizer.add payload: {err}"));
                    }
                }
            }
        }
        "repeater.send" => {
            if !check_perm(
                manifest,
                Permission::RepeaterSend,
                method,
                rpc_id.as_ref(),
                shared,
                reply_tx,
            ) {
                return;
            }
            match serde_json::from_value::<ExtRepeaterRequest>(params) {
                Ok(req) => {
                    if let Ok(mut state) = shared.lock() {
                        state.push_action(HostAction::SendToRepeater(req));
                    }
                }
                Err(err) => {
                    if let Ok(mut state) = shared.lock() {
                        state.push_error(format!("[host] Invalid repeater.send payload: {err}"));
                    }
                }
            }
        }
        "project.set_state" => {
            if !check_perm(
                manifest,
                Permission::ProjectState,
                method,
                rpc_id.as_ref(),
                shared,
                reply_tx,
            ) {
                return;
            }
            let value = params.get("value").cloned().unwrap_or(params);
            if let Ok(mut state) = shared.lock() {
                state.push_action(HostAction::SetProjectState { value });
            }
        }
        "project.get_state" => {
            if !check_perm(
                manifest,
                Permission::ProjectState,
                method,
                rpc_id.as_ref(),
                shared,
                reply_tx,
            ) {
                return;
            }
            if let Some(id) = rpc_id
                && let Ok(mut state) = shared.lock()
            {
                state.push_action(HostAction::GetProjectState { rpc_id: id });
            }
        }
        "exchange.get_body" => {
            if !check_perm(
                manifest,
                Permission::HttpRead,
                method,
                rpc_id.as_ref(),
                shared,
                reply_tx,
            ) {
                return;
            }
            if let Some(id) = rpc_id {
                let index = params
                    .get("index")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let side = params
                    .get("side")
                    .and_then(Value::as_str)
                    .unwrap_or("response")
                    .to_owned();
                if let Ok(mut state) = shared.lock() {
                    state.push_action(HostAction::GetExchangeBody {
                        rpc_id: id,
                        index,
                        side,
                    });
                }
            }
        }
        other => {
            if let Ok(mut state) = shared.lock() {
                state.push_error(format!("[host] Unknown IPC method '{other}'"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::ipc::ui_tree::UiEventKind;
    use std::time::Instant;

    fn wait_until<F>(timeout: Duration, mut cond: F) -> bool
    where
        F: FnMut() -> bool,
    {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if cond() {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        false
    }

    fn write_py_ext(dir: &Path, manifest_json: &str, script: &str) {
        std::fs::write(dir.join("extension.json"), manifest_json).unwrap();
        std::fs::write(dir.join("main.py"), script).unwrap();
    }

    #[test]
    fn subscription_filter_blocks_self_traffic_and_filters_scope_method_mime() {
        let filter = super::super::manifest::SubscriptionFilter {
            in_scope_only: true,
            methods: vec!["POST".into(), "PUT".into()],
            mime_types: vec!["json".into()],
            events: vec!["http_completed".into()],
            include_self_traffic: false,
        };
        assert!(!filter.matches_http("POST", "application/json", true, "ext:my-ext", "my-ext"));
        assert!(filter.matches_http("POST", "application/json", true, "Proxy", "my-ext"));
        assert!(!filter.matches_http("GET", "application/json", true, "Proxy", "my-ext"));
        assert!(!filter.matches_http("POST", "text/html", true, "Proxy", "my-ext"));
        assert!(!filter.matches_http("POST", "application/json", false, "Proxy", "my-ext"));
    }

    #[test]
    fn ui_render_coalesces_floods_and_appends_table_rows() {
        let dir = tempfile::tempdir().unwrap();
        write_py_ext(
            dir.path(),
            r#"{
              "api_version": 1,
              "id": "flood-test",
              "name": "Flood Test",
              "command": "python3",
              "args": ["-u", "main.py"],
              "permissions": ["ui_tab", "http_read"]
            }"#,
            r#"
import json, sys

def send(method, params):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": method, "params": params}) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "kibo.init":
        for i in range(25):
            send("ui.render", {
                "surface_id": "main",
                "title": "Flood Test",
                "root": {
                    "type": "column",
                    "children": [
                        {"type": "text", "value": f"frame-{i}"},
                        {"type": "table", "id": "findings", "columns": [{"id": "url", "label": "URL"}], "rows": []}
                    ]
                }
            })
        send("ui.append_table_rows", {
            "surface_id": "main",
            "table_id": "findings",
            "rows": [{"id": "r1", "cells": ["https://example.test/api"]}]
        })
"#,
        );

        let mut host = ExtensionHost::new();
        let id = host
            .load_folder(dir.path(), "Demo", "bug_bounty", Value::Null)
            .unwrap();

        let got_final = wait_until(Duration::from_secs(3), || {
            let _ = host.poll_all();
            host.get(&id)
                .and_then(|i| i.surfaces.get("main"))
                .is_some_and(|s| match &s.root {
                    UiNode::Column { children, .. } => matches!(
                        children.as_slice(),
                        [
                            UiNode::Text { value, .. },
                            UiNode::Table { rows, .. }
                        ] if value == "frame-24" && rows.len() == 1
                    ),
                    _ => false,
                })
        });
        assert!(got_final, "expected coalesced frame-24 with 1 appended row");
        host.unload(&id);
    }

    #[test]
    fn capability_enforcement_blocks_undeclared_permissions() {
        let dir = tempfile::tempdir().unwrap();
        write_py_ext(
            dir.path(),
            r#"{
              "api_version": 1,
              "id": "no-perms",
              "name": "No Perms",
              "command": "python3",
              "args": ["-u", "main.py"],
              "permissions": ["ui_tab"]
            }"#,
            r#"
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "kibo.init":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "method": "issues.add",
            "params": {"title": "Unauthorized Issue", "severity": "high"}
        }) + "\n")
        sys.stdout.flush()
"#,
        );

        let mut host = ExtensionHost::new();
        let id = host
            .load_folder(dir.path(), "Demo", "standard", Value::Null)
            .unwrap();
        let mut denied = false;
        let ok = wait_until(Duration::from_secs(3), || {
            for (_, action) in host.poll_all() {
                if matches!(
                    action,
                    HostAction::PermissionDenied {
                        required: Permission::IssuesWrite,
                        ..
                    }
                ) {
                    denied = true;
                }
            }
            denied
        });
        assert!(ok, "expected PermissionDenied for issues.add");
        assert!(host.get(&id).unwrap().errors_text().contains("issues_write"));
        host.unload(&id);
    }

    #[test]
    fn crash_isolation_captures_stderr_and_allows_clean_restart() {
        let dir = tempfile::tempdir().unwrap();
        write_py_ext(
            dir.path(),
            r#"{
              "api_version": 1,
              "id": "crasher",
              "name": "Crasher",
              "command": "python3",
              "args": ["-u", "main.py"],
              "permissions": ["ui_tab"]
            }"#,
            r#"
import sys
sys.stderr.write("boom: simulated crash\n")
sys.stderr.flush()
sys.exit(42)
"#,
        );

        let mut host = ExtensionHost::new();
        let id = host
            .load_folder(dir.path(), "Demo", "standard", Value::Null)
            .unwrap();
        let crashed = wait_until(Duration::from_secs(3), || {
            let _ = host.poll_all();
            matches!(host.get(&id).map(|i| i.status()), Some(ExtensionStatus::Crashed(_)))
        });
        assert!(crashed, "expected extension to transition to Crashed");
        let errs = host.get(&id).unwrap().errors_text();
        assert!(errs.contains("boom: simulated crash"), "stderr={errs}");

        // Overwrite with a healthy script and restart cleanly.
        std::fs::write(
            dir.path().join("main.py"),
            r#"
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "kibo.init":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"log.output","params":{"message":"back-online"}})+"\n")
        sys.stdout.flush()
"#,
        )
        .unwrap();
        host.restart(&id, "Demo", "standard", Value::Null).unwrap();
        let online = wait_until(Duration::from_secs(3), || {
            let _ = host.poll_all();
            host.get(&id).unwrap().output_text().contains("back-online")
        });
        assert!(online);
        assert!(host.get(&id).unwrap().status().is_running());
        host.unload(&id);
    }

    #[test]
    fn sync_http_hook_times_out_fail_open_and_succeeds_when_responsive() {
        let dir = tempfile::tempdir().unwrap();
        write_py_ext(
            dir.path(),
            r#"{
              "api_version": 1,
              "id": "hook-ext",
              "name": "Hook Ext",
              "command": "python3",
              "args": ["-u", "main.py"],
              "permissions": ["http_modify"],
              "hook_timeout_ms": 350
            }"#,
            r#"
import json, sys, time
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "kibo.init":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "method": "log.output", "params": {"message": "hook-ready"}}) + "\n")
        sys.stdout.flush()
    elif msg.get("method") == "hook.http_request":
        url = msg["params"]["url"]
        if "slow" in url:
            time.sleep(1.2)
            continue
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"action": "modify", "headers": [["X-Kibo-Ext", "ok"]]}
        }) + "\n")
        sys.stdout.flush()
"#,
        );

        let mut host = ExtensionHost::new();
        let id = host
            .load_folder(dir.path(), "Demo", "standard", Value::Null)
            .unwrap();
        let ready = wait_until(Duration::from_secs(5), || {
            let _ = host.poll_all();
            host.get(&id).unwrap().output_text().contains("hook-ready")
        });
        assert!(ready, "expected python hook extension to finish booting before invoking hook");
        let inst = host.get(&id).unwrap();

        let fast = inst
            .invoke_http_hook(HttpHookParams {
                url: "https://example.test/fast".into(),
                method: "GET".into(),
                headers: vec![],
                body: String::new(),
            })
            .unwrap();
        assert_eq!(fast.action, "modify");
        assert_eq!(
            fast.headers,
            Some(vec![("X-Kibo-Ext".into(), "ok".into())])
        );

        let slow = inst.invoke_http_hook(HttpHookParams {
            url: "https://example.test/slow".into(),
            method: "GET".into(),
            headers: vec![],
            body: String::new(),
        });
        assert!(slow.is_err(), "expected fail-open timeout error");
        assert!(inst.errors_text().contains("timed out"));
        host.unload(&id);
    }

    #[test]
    fn example_header_auditor_end_to_end_processes_traffic_and_ui_events() {
        let example_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("sdk/examples/header_auditor_py");
        if !example_dir.join("extension.json").is_file() {
            return;
        }
        let mut host = ExtensionHost::new();
        let id = host
            .load_folder(&example_dir, "BugBountyTarget", "bug_bounty", Value::Null)
            .unwrap();

        // Wait for initial UI render
        assert!(wait_until(Duration::from_secs(3), || {
            let _ = host.poll_all();
            host.get(&id)
                .is_some_and(|i| i.surfaces.contains_key("main"))
        }));

        // Dispatch a response missing security headers
        host.dispatch_http_completed(&HttpExchangeEvent {
            index: 0,
            transaction_id: Some("tx-1".into()),
            method: "GET".into(),
            url: "https://target.example/login".into(),
            host: "target.example".into(),
            path: "/login".into(),
            status: 200,
            content_type: "text/html".into(),
            response_bytes: 512,
            in_scope: true,
            source_tool: "Proxy".into(),
            request_headers: vec![("Host".into(), "target.example".into())],
            response_headers: vec![("Content-Type".into(), "text/html".into())],
            request_preview: "GET /login HTTP/1.1\r\nHost: target.example\r\n\r\n".into(),
            response_preview: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>hi</h1>".into(),
        });

        let mut reported_issue = false;
        assert!(wait_until(Duration::from_secs(3), || {
            for (_, action) in host.poll_all() {
                if matches!(action, HostAction::AddIssue(_)) {
                    reported_issue = true;
                }
            }
            reported_issue
        }));

        // Click "clear" button via ui.event
        host.dispatch_ui_event(
            &id,
            UiEventParams {
                surface_id: "main".into(),
                action_id: "clear".into(),
                kind: UiEventKind::Click,
                value: None,
                checked: None,
                row_id: None,
            },
        );
        let mut got_toast = false;
        assert!(wait_until(Duration::from_secs(3), || {
            for (_, action) in host.poll_all() {
                if matches!(action, HostAction::UiToast { .. }) {
                    got_toast = true;
                }
            }
            got_toast
        }));

        host.unload(&id);
    }

    #[test]
    fn example_secret_hunter_detects_jwt_and_sends_to_repeater_and_organizer() {
        let example_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("sdk/examples/secret_hunter_py");
        if !example_dir.join("extension.json").is_file() {
            return;
        }
        let mut host = ExtensionHost::new();
        let id = host
            .load_folder(&example_dir, "PentestApp", "pentester", Value::Null)
            .unwrap();

        assert!(wait_until(Duration::from_secs(3), || {
            let _ = host.poll_all();
            host.get(&id).is_some_and(|i| i.surfaces.contains_key("main"))
        }));

        let fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        host.dispatch_http_completed(&HttpExchangeEvent {
            index: 7,
            transaction_id: Some("tx-7".into()),
            method: "GET".into(),
            url: "https://api.target.test/v1/session".into(),
            host: "api.target.test".into(),
            path: "/v1/session".into(),
            status: 200,
            content_type: "application/json".into(),
            response_bytes: 256,
            in_scope: true,
            source_tool: "Proxy".into(),
            request_headers: vec![("Host".into(), "api.target.test".into())],
            response_headers: vec![("Content-Type".into(), "application/json".into())],
            request_preview: "GET /v1/session HTTP/1.1\r\nHost: api.target.test\r\n\r\n".into(),
            response_preview: format!("{{\"token\":\"{fake_jwt}\"}}"),
        });

        let mut got_issue = false;
        let mut got_state = false;
        assert!(wait_until(Duration::from_secs(3), || {
            for (_, action) in host.poll_all() {
                match action {
                    HostAction::AddIssue(i) if i.title.contains("JWT") => got_issue = true,
                    HostAction::SetProjectState { .. } => got_state = true,
                    _ => {}
                }
            }
            got_issue && got_state
        }));

        host.dispatch_ui_event(
            &id,
            UiEventParams {
                surface_id: "main".into(),
                action_id: "send_repeater".into(),
                kind: UiEventKind::Click,
                value: None,
                checked: None,
                row_id: None,
            },
        );
        host.dispatch_ui_event(
            &id,
            UiEventParams {
                surface_id: "main".into(),
                action_id: "save_organizer".into(),
                kind: UiEventKind::Click,
                value: None,
                checked: None,
                row_id: None,
            },
        );

        let mut got_repeater = false;
        let mut got_organizer = false;
        assert!(wait_until(Duration::from_secs(3), || {
            for (_, action) in host.poll_all() {
                match action {
                    HostAction::SendToRepeater(_) => got_repeater = true,
                    HostAction::AddOrganizerItem(_) => got_organizer = true,
                    _ => {}
                }
            }
            got_repeater && got_organizer
        }));

        host.unload(&id);
    }

    #[test]
    fn example_api_mapper_node_streams_rows_via_delta_append() {
        if Command::new("node").arg("--version").output().is_err() {
            return;
        }
        let example_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("sdk/examples/api_mapper_node");
        if !example_dir.join("extension.json").is_file() {
            return;
        }
        let mut host = ExtensionHost::new();
        let id = host
            .load_folder(&example_dir, "ApiAudit", "security_engineer", Value::Null)
            .unwrap();

        assert!(wait_until(Duration::from_secs(3), || {
            let _ = host.poll_all();
            host.get(&id).is_some_and(|i| i.surfaces.contains_key("main"))
        }));

        host.dispatch_http_completed(&HttpExchangeEvent {
            index: 1,
            transaction_id: None,
            method: "POST".into(),
            url: "https://api.demo.test/v2/users?org=acme&active=true".into(),
            host: "api.demo.test".into(),
            path: "/v2/users".into(),
            status: 201,
            content_type: "application/json; charset=utf-8".into(),
            response_bytes: 128,
            in_scope: true,
            source_tool: "Proxy".into(),
            request_headers: vec![],
            response_headers: vec![("Content-Type".into(), "application/json".into())],
            request_preview: String::new(),
            response_preview: "{\"id\":1}".into(),
        });

        let has_row = wait_until(Duration::from_secs(3), || {
            let _ = host.poll_all();
            host.get(&id)
                .and_then(|i| i.surfaces.get("main"))
                .is_some_and(|s| format!("{:?}", s.root).contains("/v2/users"))
        });
        assert!(has_row, "expected delta-appended /v2/users row in Node.js API Mapper");
        host.unload(&id);
    }

    #[test]
    fn non_utf8_stdout_does_not_break_ipc_reader() {
        let dir = tempfile::tempdir().unwrap();
        write_py_ext(
            dir.path(),
            r#"{
              "api_version": 1,
              "id": "binary-noise",
              "name": "Binary Noise",
              "command": "python3",
              "args": ["-u", "main.py"],
              "permissions": ["ui_tab"]
            }"#,
            r#"
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "kibo.init":
        sys.stdout.buffer.write(bytes([0xff, 0xfe]) + b"invalid-utf8-line\n")
        sys.stdout.buffer.flush()
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"log.output","params":{"message":"still-alive"}}) + "\n")
        sys.stdout.flush()
"#,
        );
        let mut host = ExtensionHost::new();
        let id = host.load_folder(dir.path(), "Demo", "standard", Value::Null).unwrap();
        let ok = wait_until(Duration::from_secs(3), || {
            let _ = host.poll_all();
            host.get(&id).unwrap().output_text().contains("still-alive")
        });
        assert!(ok, "reader_loop should survive invalid UTF-8 bytes and continue parsing JSON-RPC");
        host.unload(&id);
    }
}
