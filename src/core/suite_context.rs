//! Shared project data and UI events from core.SuiteContext.
//! No network clients, worker launchers or live routing in this draft.
use super::{
    Result,
    alert::Alert,
    http_message::HttpMessage,
    http_mode::HttpMode,
    http_service::HttpService,
    issue::Issue,
    log_entry::LogEntry,
    message_store::{self, Entry, MessageStore},
    scan_task::{ScanTask, Snapshot, Type},
    scope_rules::Scope,
    settings::Settings,
    stored_scope::StoredScope,
    tool_module::ToolModule,
    traffic_log::TrafficLog,
    web_socket_store::{self, Frame, WebSocketStore},
};
use crate::organizer::organizer_store::OrganizerStore;
use indexmap::IndexMap;
use serde_json::Value;
use std::{
    collections::HashMap,
    io,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
};

pub const DROP_OUT_OF_SCOPE: &str = "scope.dropOutOfScope";
pub const DROP_MODE: &str = "scope.outOfScope.mode";
pub const DROP_CUSTOM: &str = "scope.outOfScope.custom";
pub const STREAMING: &str = "http.streaming.scope";

fn lock<T: ?Sized>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}
pub type Task = Arc<Mutex<ScanTask>>;
pub type Tool = Arc<Mutex<dyn ToolModule<SuiteContext, dyn MessageSink>>>;

#[derive(Clone, Default)]
pub struct Exchange {
    pub service: Option<HttpService>,
    pub request: Option<Arc<HttpMessage>>,
    pub response: Option<Arc<HttpMessage>>,
    pub caption: Option<String>,
    pub mode: Option<HttpMode>,
}
/// Destinations are local views. A frame can fall back to its stored handshake.
pub trait MessageSink: Send + Sync {
    fn receive(&self, message: Exchange);
    fn receive_frame(&self, _frame: Frame, handshake: Exchange) {
        self.receive(handshake);
    }
    fn single_item(&self) -> bool {
        false
    }
}

#[derive(Clone)]
pub enum Event {
    ProjectFile(Option<PathBuf>),
    Alert(Alert),
    AlertsCleared,
    ScopeChanged,
    SiteChanged(Entry),
    SiteSeen(Entry),
    SiteReloaded(Arc<[Entry]>),
    IssueAdded(Arc<Issue>),
    IssueUpdated(Arc<Issue>),
    IssuesReloaded,
    TaskChanged(Task),
    TasksReloaded,
    SentTo(String),
    ToolCount(String, usize),
}
#[derive(Default)]
struct Bus {
    next: AtomicU64,
    listeners: Mutex<HashMap<u64, Listener>>,
}
struct Listener {
    sender: mpsc::SyncSender<Event>,
    stale: Arc<AtomicBool>,
}
/// Dropping a view also detaches its event queue.
pub struct Subscription {
    bus: Weak<Bus>,
    id: u64,
    events: mpsc::Receiver<Event>,
    stale: Arc<AtomicBool>,
}
impl Subscription {
    /// A slow view can rebuild from current project state instead of retaining
    /// an unlimited number of historical snapshots.
    pub fn drain(&self, mut apply: impl FnMut(Event), reload: impl FnOnce()) {
        for event in self.events.try_iter().take(512) {
            apply(event);
        }
        if self.stale.swap(false, Ordering::AcqRel) {
            reload();
        }
    }
}
impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(bus) = self.bus.upgrade() {
            lock(&bus.listeners).remove(&self.id);
        }
    }
}
impl Bus {
    fn subscribe(self: &Arc<Self>) -> Subscription {
        let (sender, events) = mpsc::sync_channel(512);
        let stale = Arc::new(AtomicBool::new(false));
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        lock(&self.listeners).insert(
            id,
            Listener {
                sender,
                stale: stale.clone(),
            },
        );
        Subscription {
            bus: Arc::downgrade(self),
            id,
            events,
            stale,
        }
    }
    fn publish(&self, event: Event) {
        lock(&self.listeners).retain(|_, sink| {
            if sink.stale.load(Ordering::Acquire) {
                return true;
            }
            match sink.sender.try_send(event.clone()) {
                Ok(()) => true,
                Err(mpsc::TrySendError::Full(_)) => {
                    sink.stale.store(true, Ordering::Release);
                    true
                }
                Err(mpsc::TrySendError::Disconnected(_)) => false,
            }
        });
    }
}

#[derive(Default)]
struct Changes(AtomicU64);
impl Changes {
    fn touch(&self) {
        self.0.fetch_add(1, Ordering::Release);
    }
}
impl message_store::Listener for Changes {
    fn entry_added(&self, _entry: &Entry) {
        self.touch();
    }
    fn entry_updated(&self, _entry: &Entry) {
        self.touch();
    }
    fn entry_removed(&self, _entry: &Entry) {
        self.touch();
    }
}
impl web_socket_store::Listener for Changes {
    fn message_added(&self, _frame: &Frame) {
        self.touch();
    }
    fn message_removed(&self, _frame: &Frame) {
        self.touch();
    }
}

#[derive(Default)]
pub struct ProjectState {
    pub proxy_port: Option<u16>,
    pub ca_spki: String,
    pub browser_binary: PathBuf,
    project_file: Option<PathBuf>,
}

#[derive(Default)]
struct Alerts {
    entries: Mutex<Vec<Alert>>,
    bus: Arc<Bus>,
}
impl Alerts {
    fn raise(&self, tool: Option<&str>, message: &str) {
        let mut entries = lock(&self.entries);
        let tool = tool.unwrap_or("suite");
        let event = if let Some(previous) = entries
            .last_mut()
            .filter(|a| a.tool == tool && a.message == message)
        {
            previous.repeats = previous.repeats.saturating_add(1);
            previous.clone()
        } else {
            let next = Alert::new(Some(tool), Some(message));
            entries.push(next.clone());
            next
        };
        self.bus.publish(Event::Alert(event));
    }
}

pub struct SuiteContext {
    pub settings: Arc<Settings>,
    pub store: Mutex<MessageStore>,
    pub ws_store: Mutex<WebSocketStore>,
    pub traffic_log: Arc<TrafficLog>,
    pub organizer: Mutex<OrganizerStore>,
    pub state: Mutex<ProjectState>,
    restoring: AtomicBool,
    changes: Arc<Changes>,
    bus: Arc<Bus>,
    alerts: Arc<Alerts>,
    scope: Mutex<Arc<Scope>>,
    pub drop_scope: StoredScope,
    pub streaming: StoredScope,
    issues: Mutex<IndexMap<String, Arc<Issue>>>,
    tasks: Mutex<Vec<Task>>,
    pub resource_pools: super::resource_pool::ResourcePoolRegistry,
    sinks: Mutex<IndexMap<String, Arc<dyn MessageSink>>>,
    tools: Mutex<Vec<Tool>>,
    held: Mutex<HashMap<String, Value>>,
}
impl SuiteContext {
    pub fn new(settings: Arc<Settings>) -> io::Result<Self> {
        let changes = Arc::new(Changes::default());
        let bus = Arc::new(Bus::default());
        let alerts = Arc::new(Alerts {
            bus: bus.clone(),
            entries: Mutex::default(),
        });
        let reporter = alerts.clone();
        let traffic_log = Arc::new(TrafficLog::new(
            settings.clone(),
            Arc::new(move |msg| reporter.raise(Some("suite"), msg)),
        )?);
        let mut history = MessageStore::default();
        history.add_listener(changes.clone());
        history.add_listener(traffic_log.clone());
        let mut frames = WebSocketStore::default();
        frames.add_listener(changes.clone());
        let mut organizer = OrganizerStore::default();
        let edit = changes.clone();
        organizer.add_listener(move || edit.touch());
        Ok(Self {
            drop_scope: StoredScope::new(settings.clone(), DROP_CUSTOM),
            streaming: StoredScope::new(settings.clone(), STREAMING),
            settings,
            store: Mutex::new(history),
            ws_store: Mutex::new(frames),
            traffic_log,
            organizer: Mutex::new(organizer),
            state: Mutex::default(),
            restoring: AtomicBool::new(false),
            changes,
            bus,
            alerts,
            scope: Mutex::default(),
            issues: Mutex::default(),
            tasks: Mutex::default(),
            resource_pools: super::resource_pool::ResourcePoolRegistry::default(),
            sinks: Mutex::default(),
            tools: Mutex::default(),
            held: Mutex::default(),
        })
    }
    pub fn subscribe(&self) -> Subscription {
        self.bus.subscribe()
    }
    pub fn touch(&self) {
        self.changes.touch();
    }
    pub fn change_stamp(&self) -> u64 {
        self.changes.0.load(Ordering::Acquire)
    }
    pub fn sync_organizer_from_project(&self, project: &crate::Project) {
        project.sync_organizer_store(&mut lock(&self.organizer));
    }

    pub fn project_file(&self) -> Option<PathBuf> {
        lock(&self.state).project_file.clone()
    }
    pub fn set_project_file(&self, file: Option<PathBuf>) {
        lock(&self.state).project_file = file.clone();
        self.bus.publish(Event::ProjectFile(file));
    }
    pub fn restoring(&self) -> bool {
        self.restoring.load(Ordering::Acquire)
    }
    pub fn set_restoring(&self, value: bool) {
        self.restoring.store(value, Ordering::Release);
    }
    pub fn scope(&self) -> Arc<Scope> {
        lock(&self.scope).clone()
    }
    pub fn replace_scope(&self, scope: Scope) {
        *lock(&self.scope) = Arc::new(scope);
        self.scope_changed();
    }
    pub fn scope_changed(&self) {
        self.touch();
        self.bus.publish(Event::ScopeChanged);
    }
    pub fn save_drop_scope(&self, drop: &Scope, streaming: &Scope) -> Result<()> {
        self.drop_scope.save(drop)?;
        self.streaming.save(streaming)?;
        self.scope_changed();
        Ok(())
    }
    pub fn drop_reason(
        &self,
        service: &HttpService,
        request: Option<&HttpMessage>,
    ) -> Option<&'static str> {
        if !self.settings.get_bool(DROP_OUT_OF_SCOPE, false) {
            return None;
        }
        let scope = if self.settings.get(DROP_MODE, "suite") == "custom" {
            self.drop_scope.scope()
        } else {
            self.scope()
        };
        let path = request.map(HttpMessage::path).unwrap_or_else(|| "/".into());
        (!scope.contains(service, &path))
            .then_some("dropped: out of scope (Settings > Project > Scope)")
    }
    pub fn is_streaming(&self, service: &HttpService, path: &str) -> bool {
        let rules = self.streaming.scope();
        !rules.is_empty() && rules.contains(service, path)
    }
    pub fn record(
        &self,
        tool: &str,
        service: HttpService,
        request: Option<HttpMessage>,
    ) -> io::Result<Entry> {
        self.record_for_task(None, tool, service, request)
    }

    pub fn record_for_task(
        &self,
        task: Option<u64>,
        tool: &str,
        service: HttpService,
        request: Option<HttpMessage>,
    ) -> io::Result<Entry> {
        let mut log = LogEntry::new(tool, service, request);
        log.meta.dashboard_task = task;
        let entry = Arc::new(Mutex::new(log));
        lock(&self.store).add(entry.clone())?;
        Ok(entry)
    }
    pub fn site_map_changed(&self, entry: Entry) {
        self.bus.publish(Event::SiteChanged(entry));
    }
    pub fn site_map_seen(&self, entry: Entry) {
        self.bus.publish(Event::SiteSeen(entry));
    }
    pub fn site_map_reloaded(&self, entries: Vec<Entry>) {
        self.bus.publish(Event::SiteReloaded(entries.into()));
    }
    pub fn alert(&self, tool: Option<&str>, message: &str) {
        self.alerts.raise(tool, message);
    }
    pub fn alerts(&self) -> Vec<Alert> {
        lock(&self.alerts.entries).clone()
    }
    pub fn clear_alerts(&self) {
        let mut alerts = lock(&self.alerts.entries);
        alerts.clear();
        self.bus.publish(Event::AlertsCleared);
    }

    /// Publish immutable snapshots, including when a repeated finding gains a location.
    pub fn add_issue(&self, incoming: Issue) -> bool {
        let key = incoming.dedupe_key();
        let mut issues = lock(&self.issues);
        if let Some(current) = issues.get_mut(&key) {
            // An unchanged duplicate must not invalidate the editor's snapshot.
            let mut candidate = None;
            let entry = if let Some(unique) = Arc::get_mut(current) {
                unique
            } else {
                candidate.insert((**current).clone())
            };
            let changed = entry.merge_revision(&incoming);
            if changed {
                if let Some(updated) = candidate {
                    *current = Arc::new(updated);
                }
                self.touch();
                self.bus.publish(Event::IssueUpdated(current.clone()));
            }
            false
        } else {
            let issue = Arc::new(incoming);
            issues.insert(key, issue.clone());
            self.touch();
            self.bus.publish(Event::IssueAdded(issue));
            true
        }
    }
    pub fn existing_issue(&self, issue: &Issue) -> Option<Arc<Issue>> {
        lock(&self.issues).get(&issue.dedupe_key()).cloned()
    }
    pub fn issues(&self) -> Vec<Arc<Issue>> {
        lock(&self.issues).values().cloned().collect()
    }
    pub fn count_issues_where(&self, predicate: impl Fn(&Issue) -> bool) -> usize {
        self.issues().iter().filter(|i| predicate(i)).count()
    }
    pub fn remove_issues_where(&self, predicate: impl Fn(&Issue) -> bool) -> usize {
        // An editor may update or replace an issue while the predicate runs.
        // Remove only the same version the predicate actually examined.
        let selected: HashMap<_, _> = self
            .issues()
            .into_iter()
            .filter(|i| predicate(i))
            .map(|i| (i.dedupe_key(), i))
            .collect();
        if selected.is_empty() {
            return 0;
        }
        let mut items = lock(&self.issues);
        let old = items.len();
        items.retain(|k, current| !selected.get(k).is_some_and(|i| Arc::ptr_eq(current, i)));
        let count = old - items.len();
        if count > 0 {
            self.touch();
            self.bus.publish(Event::IssuesReloaded);
        }
        count
    }
    pub fn review_issue(
        &self,
        original: &Arc<Issue>,
        comment: String,
        false_positive: bool,
    ) -> bool {
        let mut items = lock(&self.issues);
        let Some(current) = items.get_mut(&original.dedupe_key()) else {
            return false;
        };
        if !Arc::ptr_eq(current, original) {
            return false;
        }
        if current.comment == comment && current.false_positive == false_positive {
            return true;
        }
        let edited = Arc::make_mut(current);
        edited.comment = comment;
        edited.false_positive = false_positive;
        edited.bump_revision();
        self.touch();
        self.bus.publish(Event::IssueUpdated(current.clone()));
        true
    }
    /// Revises a finding's severity while preserving its identity, evidence, and attribution.
    pub fn revise_issue_severity(
        &self,
        original: &Arc<Issue>,
        severity: super::issue::Severity,
    ) -> bool {
        let mut items = lock(&self.issues);
        let Some(current) = items.get_mut(&original.dedupe_key()) else {
            return false;
        };
        if !Arc::ptr_eq(current, original) {
            return false;
        }
        let edited = Arc::make_mut(current);
        if !edited.set_severity(severity) {
            return false;
        }
        self.touch();
        self.bus.publish(Event::IssueUpdated(current.clone()));
        true
    }
    /// Synchronizes findings held in `SuiteContext` into `project.issues`,
    /// preserving identity, evidence, classifications, and attribution (`(added, updated)`).
    pub fn sync_issues_to_project(&self, project: &mut super::Project) -> (usize, usize) {
        let mut added = 0;
        let mut updated = 0;
        for issue in self.issues() {
            let (is_new, _) = project.upsert_issue(issue.to_report_issue());
            if is_new {
                added += 1;
            } else {
                updated += 1;
            }
        }
        (added, updated)
    }
    pub fn restore_issues(&self, saved: impl IntoIterator<Item = Issue>) {
        let mut replacement = IndexMap::new();
        for issue in saved {
            replacement
                .entry(issue.dedupe_key())
                .or_insert_with(|| Arc::new(issue));
        }
        *lock(&self.issues) = replacement;
        self.bus.publish(Event::IssuesReloaded);
    }
    pub fn add_task(&self, task: ScanTask) -> Task {
        let task = Arc::new(Mutex::new(task));
        lock(&self.tasks).push(task.clone());
        self.task_changed(&task);
        task
    }
    pub fn remove_task(&self, task: &Task) -> bool {
        let mut tasks = lock(&self.tasks);
        let Some(i) = tasks.iter().position(|t| Arc::ptr_eq(task, t)) else {
            return false;
        };
        tasks.remove(i);
        drop(tasks);
        self.task_changed(task);
        true
    }
    pub fn tasks(&self) -> Vec<Task> {
        lock(&self.tasks).clone()
    }

    pub fn pause_all_tasks(&self) -> usize {
        self.set_all_active_tasks_state(crate::core::scan_task::State::Paused, "Task paused")
    }

    pub fn resume_all_tasks(&self) -> usize {
        self.set_all_active_tasks_state(crate::core::scan_task::State::Running, "Task resumed")
    }

    fn set_all_active_tasks_state(
        &self,
        next: crate::core::scan_task::State,
        log_line: &str,
    ) -> usize {
        let mut updated = Vec::new();
        for task in self.tasks() {
            let changed = {
                let mut guard = lock(&task);
                if guard.state == crate::core::scan_task::State::Finished || guard.state == next {
                    false
                } else {
                    guard.state = next;
                    guard.log(log_line);
                    true
                }
            };
            if changed {
                updated.push(task);
            }
        }
        let count = updated.len();
        for task in updated {
            self.task_changed(&task);
        }
        count
    }
    pub fn task_changed(&self, task: &Task) {
        self.touch();
        self.bus.publish(Event::TaskChanged(task.clone()));
    }
    pub fn task_snapshots(&self) -> Vec<Snapshot> {
        self.tasks()
            .into_iter()
            .filter_map(|task| {
                let task = lock(&task);
                (task.kind != Type::LivePassive).then(|| task.snapshot())
            })
            .collect()
    }
    /// Project restoration is serialized on the UI thread. Do not hold the
    /// shared collection lock while acquiring an individual task lock.
    pub fn restore_tasks(&self, saved: impl IntoIterator<Item = Snapshot>) {
        let restored: Vec<Task> = saved
            .into_iter()
            .filter(|s| s.kind != Type::LivePassive)
            .map(|s| Arc::new(Mutex::new(ScanTask::from_snapshot(s))))
            .collect();
        loop {
            let current = self.tasks();
            let mut retained: Vec<_> = current
                .iter()
                .filter(|task| lock(task).kind == Type::LivePassive)
                .cloned()
                .collect();
            let mut tasks = lock(&self.tasks);
            if current.len() != tasks.len()
                || !current
                    .iter()
                    .zip(tasks.iter())
                    .all(|(a, b)| Arc::ptr_eq(a, b))
            {
                continue;
            }
            retained.extend(restored.iter().cloned());
            *tasks = retained;
            break;
        }
        self.bus.publish(Event::TasksReloaded);
        for task in restored {
            self.task_changed(&task);
        }
    }
    pub fn register_tool(&self, tool: Tool) {
        let mut tools = lock(&self.tools);
        if !tools.iter().any(|old| Arc::ptr_eq(old, &tool)) {
            tools.push(tool);
        }
    }
    pub fn unregister_tool(&self, tool: &Tool) {
        lock(&self.tools).retain(|old| !Arc::ptr_eq(old, tool));
    }
    pub fn tools(&self) -> Vec<Tool> {
        lock(&self.tools).clone()
    }
    pub fn hold_tool_state(&self, name: &str, value: Value) {
        if !value.is_null() {
            lock(&self.held).insert(name.to_owned(), value);
        }
    }
    pub fn take_held_tool_state(&self, name: &str) -> Option<Value> {
        lock(&self.held).remove(name)
    }
    pub fn register_sink(&self, name: &str, sink: Arc<dyn MessageSink>) {
        let previous = lock(&self.sinks).insert(name.to_owned(), sink);
        drop(previous);
    }
    pub fn unregister_sink(&self, name: &str) {
        let previous = lock(&self.sinks).shift_remove(name);
        drop(previous);
    }
    /// Unloading a plugin must leave a newer registration of the same name intact.
    pub fn unregister_owned_sink(&self, name: &str, owner: &Arc<dyn MessageSink>) {
        let mut sinks = lock(&self.sinks);
        if sinks.get(name).is_some_and(|sink| Arc::ptr_eq(sink, owner)) {
            sinks.shift_remove(name);
        }
    }
    pub fn has_sink(&self, name: &str) -> bool {
        lock(&self.sinks).contains_key(name)
    }
    fn sink(&self, name: &str) -> Option<Arc<dyn MessageSink>> {
        lock(&self.sinks).get(name).cloned()
    }
    pub fn sink_takes_single_item(&self, name: &str) -> bool {
        self.sink(name).is_some_and(|s| s.single_item())
    }
    pub fn sink_names(&self) -> Vec<String> {
        lock(&self.sinks)
            .keys()
            .filter(|s| s.as_str() != "scanner")
            .cloned()
            .collect()
    }
    pub fn send_to(&self, name: &str, mut exchange: Exchange) {
        if let Some(view) = self.sink(name) {
            if view.single_item() && exchange.request.is_some() {
                exchange.response = None;
            }
            view.receive(exchange);
        }
        self.bus.publish(Event::SentTo(name.into()));
    }
    pub fn send_frame(&self, name: &str, frame: Frame, handshake: Exchange) {
        if let Some(view) = self.sink(name) {
            view.receive_frame(frame, handshake);
        }
        self.bus.publish(Event::SentTo(name.into()));
    }
    pub fn set_tool_count(&self, name: &str, count: i32) {
        self.bus
            .publish(Event::ToolCount(name.into(), count.max(0) as usize));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    struct DummyTool(&'static str);
    impl ToolModule<SuiteContext, dyn MessageSink> for DummyTool {
        fn name(&self) -> &str {
            self.0
        }
        fn tabs(&mut self) -> Vec<crate::core::tool_module::Tab> {
            Vec::new()
        }
    }

    fn test_ctx() -> SuiteContext {
        SuiteContext::new(Arc::new(Settings::new(
            crate::core::settings::Preferences::default(),
        )))
        .unwrap()
    }

    struct CountingSink(Arc<AtomicUsize>);
    impl MessageSink for CountingSink {
        fn receive(&self, _message: Exchange) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn tool_registry_deduplicates_unregisters_and_supports_concurrent_snapshot_iteration() {
        let ctx = test_ctx();
        let a: Tool = Arc::new(Mutex::new(DummyTool("a")));
        let b: Tool = Arc::new(Mutex::new(DummyTool("b")));
        ctx.register_tool(Arc::clone(&a));
        ctx.register_tool(Arc::clone(&a));
        assert_eq!(ctx.tools().len(), 1);

        ctx.register_tool(Arc::clone(&b));
        assert_eq!(ctx.tools().len(), 2);
        ctx.unregister_tool(&a);
        assert_eq!(ctx.tools().len(), 1);
        assert_eq!(lock(&ctx.tools()[0]).name(), "b");
        ctx.unregister_tool(&a);
        assert_eq!(ctx.tools().len(), 1);

        // Concurrent snapshot walking while another thread registers/unregisters
        let ctx = Arc::new(ctx);
        let walker_ctx = Arc::clone(&ctx);
        let walker = thread::spawn(move || {
            for _ in 0..500 {
                for t in walker_ctx.tools() {
                    assert!(!lock(&t).name().is_empty());
                }
            }
        });
        for _ in 0..500 {
            let t: Tool = Arc::new(Mutex::new(DummyTool("tmp")));
            ctx.register_tool(Arc::clone(&t));
            ctx.unregister_tool(&t);
        }
        walker.join().unwrap();
    }

    #[test]
    fn sinks_keep_order_deduplicate_and_detach_cleanly() {
        let ctx = test_ctx();
        let hits = Arc::new(AtomicUsize::new(0));
        let sink: Arc<dyn MessageSink> = Arc::new(CountingSink(Arc::clone(&hits)));
        ctx.register_sink("first", Arc::clone(&sink));
        ctx.register_sink("second", Arc::clone(&sink));
        ctx.register_sink("first", Arc::clone(&sink));
        assert_eq!(ctx.sink_names(), vec!["first", "second"]);
        assert!(ctx.has_sink("first"));

        ctx.send_to("first", Exchange::default());
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        ctx.unregister_sink("first");
        assert!(!ctx.has_sink("first"));
        ctx.send_to("first", Exchange::default());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn held_tool_state_and_subscription_notifications_behave_consistently() {
        let ctx = test_ctx();
        assert!(ctx.take_held_tool_state("late").is_none());
        ctx.hold_tool_state("late", json!({"k": 1}));
        ctx.hold_tool_state("ignored", Value::Null);
        assert_eq!(ctx.take_held_tool_state("late"), Some(json!({"k": 1})));
        assert!(ctx.take_held_tool_state("late").is_none());
        assert!(ctx.take_held_tool_state("ignored").is_none());

        let sub = ctx.subscribe();
        ctx.scope_changed();
        let mut count = 0usize;
        sub.drain(
            |ev| {
                if matches!(ev, Event::ScopeChanged) {
                    count += 1;
                }
            },
            || {},
        );
        assert_eq!(count, 1);

        // Dropping subscription detaches listener
        drop(sub);
        ctx.scope_changed();
    }

    #[test]
    fn issue_attribution_deduplicates_but_records_every_finder() {
        let ctx = test_ctx();
        let svc = HttpService::new("example.com", 443, true);
        let finding = |source: &str| {
            let mut d = Issue::builder("SQL injection");
            d.severity = super::super::issue::Severity::High;
            d.confidence = super::super::issue::Confidence::Certain;
            d.service = Some(svc.clone());
            d.path = "/login".into();
            d.param = Some("user".into());
            d.detail = "detail".into();
            d.evidence = "SELECT * FROM users".into();
            let mut issue = d.build();
            issue.set_source(source);
            issue
        };

        assert!(ctx.add_issue(finding("Live audit")));
        assert!(!ctx.add_issue(finding("Scan 2")));
        assert!(!ctx.add_issue(finding("Scan 5")));

        let issues = ctx.issues();
        assert_eq!(issues.len(), 1);
        let held = &issues[0];
        assert!(held.found_by("Live audit"));
        assert!(held.found_by("Scan 2"));
        assert!(held.found_by("Scan 5"));
        assert!(!held.found_by("Scan 9"));
        assert_eq!(held.details().evidence, "SELECT * FROM users");
        assert!(held.is_revision());
        assert!(held.revision() > 1);
    }

    #[test]
    fn issue_check_distinguishes_checks_and_merges_site_revisions() {
        let ctx = test_ctx();
        let svc = HttpService::new("example.com", 443, true);
        let make = |title: &str,
                    check: Option<&str>,
                    path: &str,
                    dedupe: super::super::issue::Dedupe,
                    source: &str| {
            let mut d = Issue::builder(title);
            d.severity = super::super::issue::Severity::Medium;
            d.confidence = super::super::issue::Confidence::Firm;
            d.service = Some(svc.clone());
            d.path = path.into();
            d.detail = "detail".into();
            d.dedupe = dedupe;
            d.check = check.map(str::to_string);
            let mut issue = d.build();
            issue.set_source(source);
            issue
        };

        assert_eq!(
            make("T", None, "/a", super::super::issue::Dedupe::Path, "Scan 1").dedupe_key(),
            "T https://example.com:443 /a"
        );
        assert!(ctx.add_issue(make(
            "Debug header",
            None,
            "/a",
            super::super::issue::Dedupe::Path,
            "Scan 1"
        )));
        assert!(ctx.add_issue(make(
            "Debug header",
            Some("check A"),
            "/a",
            super::super::issue::Dedupe::Path,
            "Scan 1"
        )));
        assert!(ctx.add_issue(make(
            "Debug header",
            Some("check B"),
            "/a",
            super::super::issue::Dedupe::Path,
            "Scan 1"
        )));
        assert_eq!(ctx.issues().len(), 3);

        let site_ctx = test_ctx();
        let first = make(
            "Debug header",
            Some("check A"),
            "/a",
            super::super::issue::Dedupe::Site,
            "Scan 1",
        );
        let again = make(
            "Debug header",
            Some("check A"),
            "/b",
            super::super::issue::Dedupe::Site,
            "Scan 2",
        );
        assert!(site_ctx.add_issue(first));
        assert!(!site_ctx.add_issue(again));
        let stored = site_ctx.issues();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].location_count(), 2);
        assert_eq!(stored[0].locations(), vec!["/a", "/b"]);
        assert!(stored[0].found_by("Scan 1"));
        assert!(stored[0].found_by("Scan 2"));
        assert_eq!(stored[0].details().detail, "detail");
        assert!(stored[0].is_revision());

        let saved = serde_json::to_string(&*stored[0]).unwrap();
        let reloaded: Issue = serde_json::from_str(&saved).unwrap();
        assert_eq!(reloaded.details().check.as_deref(), Some("check A"));
        assert_eq!(reloaded.revision(), stored[0].revision());
    }

    #[test]
    fn revising_severity_and_syncing_to_project_keeps_single_entry_evidence_and_attribution() {
        let ctx = test_ctx();
        let svc = HttpService::new("example.com", 443, true);
        let mut d = Issue::builder("Open redirect");
        d.severity = super::super::issue::Severity::Low;
        d.confidence = super::super::issue::Confidence::Firm;
        d.service = Some(svc);
        d.path = "/next".into();
        d.evidence = "Location: https://evil.example".into();
        d.cwe = 601;
        let mut finding = d.build();
        finding.set_source("Active scanner");

        assert!(ctx.add_issue(finding));
        let initial = ctx.issues()[0].clone();
        assert!(ctx.revise_issue_severity(&initial, super::super::issue::Severity::High));

        let mut project = super::super::Project::default();
        assert_eq!(ctx.sync_issues_to_project(&mut project), (1, 0));
        assert_eq!(ctx.sync_issues_to_project(&mut project), (0, 1));
        assert_eq!(project.issues.len(), 1);
        let item = &project.issues[0];
        assert_eq!(item.severity, "High");
        assert_eq!(item.reported_severity.as_deref(), Some("Low"));
        assert_eq!(item.evidence, "Location: https://evil.example");
        assert_eq!(item.source, "Active scanner");
        assert!(item.is_found_by("Active scanner"));
        assert!(item.is_revision());
    }
}
