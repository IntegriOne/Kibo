//! Non-modal Settings window and shared navigation for Ctrl+K.
pub(crate) mod accent;
mod hotkeys;
mod matching;
mod preferences;
mod project;
mod rust_editor;
pub(crate) use project::Action as ProjectAction;
pub(crate) use project::LoadResult as ProjectSettingsLoadResult;
mod proxy;
mod table;
#[cfg(test)]
mod tests;
mod title_actions;
use table::Table;
mod view;
use super::{Activity, App, Message as M, Tab, View, widgets::*};
use iced::{Color, Task, widget::operation, window};
pub(super) use preferences::Change;
pub(super) use preferences::NewTab;
pub(super) use preferences::OutOfScopeAction;
pub(super) use preferences::Preferences;
pub(super) use preferences::Store;
pub(super) use preferences::TitleAction;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Filter {
    #[default]
    All,
    User,
    Project,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Tools,
    Project,
    Network,
    Interface,
    Suite,
}

impl Group {
    fn label(self) -> &'static str {
        match self {
            Self::Tools => "Tools",
            Self::Project => "Project",
            Self::Network => "Network",
            Self::Interface => "User interface",
            Self::Suite => "Kibo",
        }
    }
}

pub(super) fn route(tab: Tab, page: usize) -> Option<M> {
    Some(
        match (tab, page) {
            (Tab::Proxy, 4) => Page::Proxy,
            (Tab::Sequencer, 2) => Page::Sequencer,
            (Tab::Extensions, crate::extensions::SETTINGS) => Page::Extensions,
            _ => return None,
        }
        .open(),
    )
}

macro_rules! pages{
    ($($key:ident, $category:expr, $label:literal, $kind:ident;)+)=>{
        #[derive(Debug,Clone,Copy,PartialEq,Eq)]
        pub enum Page{$($key),+}
        impl Page{
            pub const ALL:&'static [Page]=&[$(Self::$key),+];
            fn group(self)->Option<Group>{match self{$(Self::$key=>$category),+}}
            fn label(self)->&'static str{match self{$(Self::$key=>$label),+}}
            fn kind(self)->Filter{match self{$(Self::$key=>Filter::$kind),+}}
        }
    }
}

pages! {
    Proxy,Some(Group::Tools),"Proxy",All;
    Intruder,Some(Group::Tools),"Intruder",All;
    Repeater,Some(Group::Tools),"Repeater",All;
    Sequencer,Some(Group::Tools),"Sequencer",All;
    Comparer,Some(Group::Tools),"Comparer",User;
    Browser,Some(Group::Tools),"Browser",All;
    Scanner,Some(Group::Tools),"Scanner policies",All;
    Extensions,Some(Group::Tools),"Extensions",User;
    Scope,Some(Group::Project),"Scope",Project;
    Collaborator,Some(Group::Project),"Collaborator",Project;
    Tasks,Some(Group::Project),"Tasks",Project;
    Backup,Some(Group::Project),"Automatic backup",All;
    Logging,Some(Group::Project),"Logging",Project;
    Sessions,None,"Sessions",Project;
    Connections,Some(Group::Network),"Connections",Project;
    Dns,Some(Group::Network),"DNS",All;
    Tls,Some(Group::Network),"TLS",All;
    Http,Some(Group::Network),"HTTP",Project;
    SidePanel,Some(Group::Interface),"Side panel",User;
    Editor,Some(Group::Interface),"Message editor",User;
    Hotkeys,Some(Group::Interface),"Hotkeys",User;
    Display,Some(Group::Interface),"Display",User;
    Updates,Some(Group::Suite),"Updates",User;
    Performance,Some(Group::Suite),"Performance",User;
    Temporary,Some(Group::Suite),"Temporary files location",User;
    Startup,Some(Group::Suite),"Startup behavior",User;
    Shutdown,Some(Group::Suite),"Shutdown behavior",User;
    Library,None,"Configuration library",User;
}

impl Page {
    pub fn path(self) -> String {
        self.group().map_or_else(
            || self.label().into(),
            |group| format!("{} > {}", group.label(), self.label()),
        )
    }
    fn matches(self, query: &str, filter: Filter) -> bool {
        let mut path = self.path().to_lowercase();
        if self == Page::Proxy && filter != Filter::Project {
            path.push_str(" default proxy interception state startup always enable disable restore previous state intercept queue timeout wait forward drop");
        }
        if self == Page::Proxy && filter != Filter::User {
            path.push_str(
                " proxy history logging websocket history client to server server to client in scope listeners binding tls ca certificate redirect interception rules http history http match and replace rules websocket match and replace rules response modification unhide hidden fields secure flag tls pass-through passthrough miscellaneous connection close keep-alive http/1.0 web interface error messages accept-encoding unpack gzip deflate compression websocket strip sec-websocket-extensions permessage-deflate subprotocol",
            );
        }
        if self == Page::Connections {
            path.push_str(" proxy upstream socks http timeouts timeout seconds connect normal read open-ended responses");
        }
        if self == Page::Browser {
            path.push_str(" chromium chrome brave embedded proxied browser spki sandbox gpu logging profile data folder relax security clear");
        }
        if self == Page::Http {
            path.push_str(" proxy keep alive keep-alive http/1 connection reuse streaming responses text/event-stream sse response handling unpack gzip deflate");
        }
        if self == Page::Display {
            path.push_str(" appearance light dark theme accent colour color hex scaling text size zoom title bar actions merge system tables zebra stripe issues grouped ungrouped evidence expand");
        }
        if self == Page::Sequencer {
            path.push_str(" manual load token handling analysis pad base64 count transitions fips monobit poker runs spectral correlation compression chi-square");
        }
        if self == Page::Extensions {
            path.push_str(" extension folder startup load behavior reload update");
        }
        if self == Page::Intruder {
            path.push_str(" side panel layout auto placement replace append new tab configuration copy first last closing results windows running background finished save memory predefined payload lists custom directory");
        }
        if self == Page::Editor {
            path.push_str(" request response views pretty raw hex render hide headers collapse query params body cookies attributes show wrap text order syntax highlighting line numbers endings search character sets charset encoding utf-8 bytes");
        }
        if self == Page::SidePanel {
            path.push_str(" inspector dock left right auto collapsed layout widgets selection expand show wrap order");
        }
        if self == Page::Repeater {
            path.push_str(" connections http/1 http/2 reuse alpn override message modification content-length unpack gzip deflate brotli normalise line endings crlf strip connection redirects follow never on-site in-scope always cookies protocol streaming responses timeout");
        }
        if self == Page::Scanner {
            path.push_str(" scanner policy policies catalogue catalog passive active rules threshold strength offline empty fixture");
        }
        (filter == Filter::All || self.kind() == Filter::All || self.kind() == filter)
            && query
                .to_lowercase()
                .split_whitespace()
                .all(|term| path.contains(term))
    }
    pub fn open(self) -> M {
        M::Settings(Event::Open(self))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TlsPtFeedbackKind {
    Info,
    Conflict,
}

#[derive(Debug, Clone)]
pub enum TlsPassThroughAction {
    Input(String),
    Add,
    Edit(usize),
    CancelEdit,
    Paste,
    Pasted(Option<String>),
    Remove(usize),
    AutoAdd(bool),
}

#[derive(Debug, Clone)]
pub enum UpstreamProxyAction {
    Toggle(usize, bool),
    Edit(usize),
    CancelEdit,
    Move(usize, bool),
    Remove(usize),
    Pattern(String),
    Kind(kibo::core::upstream_proxy::ProxyType),
    Host(String),
    Port(String),
    User(String),
    Pass(String),
    Add,
}

#[derive(Clone, Debug)]
pub(super) struct UpstreamDraft {
    pub(super) kind: kibo::core::upstream_proxy::ProxyType,
    pub(super) host_pattern: String,
    pub(super) host: String,
    pub(super) port: String,
    pub(super) user: String,
    pub(super) pass: String,
}

impl Default for UpstreamDraft {
    fn default() -> Self {
        Self {
            kind: kibo::core::upstream_proxy::ProxyType::Http,
            host_pattern: String::new(),
            host: String::new(),
            port: "8080".into(),
            user: String::new(),
            pass: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum PoolDraftEvent {
    Name(String),
    LimitConcurrent(bool),
    Concurrent(String),
    DelayOn(bool),
    DelayMs(String),
    DelayMode(kibo::core::resource_pool::DelayMode),
    IncrementMs(String),
    ThrottleOn(bool),
    Throttle429(bool),
    Throttle503(bool),
    ThrottleOther(String),
    Save,
    Cancel,
}

#[derive(Debug, Clone)]
pub(super) struct PoolEditorDraft {
    pub(super) editing_index: Option<usize>,
    pub(super) name: String,
    pub(super) limit_concurrent: bool,
    pub(super) concurrent_text: String,
    pub(super) delay_on: bool,
    pub(super) delay_ms_text: String,
    pub(super) delay_mode: kibo::core::resource_pool::DelayMode,
    pub(super) increment_ms_text: String,
    pub(super) throttle_on: bool,
    pub(super) throttle_429: bool,
    pub(super) throttle_503: bool,
    pub(super) throttle_other: String,
}

impl PoolEditorDraft {
    fn from_pool(
        editing_index: Option<usize>,
        pool: &kibo::core::resource_pool::ResourcePool,
    ) -> Self {
        Self {
            editing_index,
            name: pool.name.clone(),
            limit_concurrent: pool.limit_concurrent,
            concurrent_text: pool.concurrent.to_string(),
            delay_on: pool.delay_on,
            delay_ms_text: pool.delay_ms.to_string(),
            delay_mode: pool.delay_mode,
            increment_ms_text: pool.increment_ms.to_string(),
            throttle_on: pool.throttle_on,
            throttle_429: pool.throttle_429,
            throttle_503: pool.throttle_503,
            throttle_other: pool.throttle_other.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ScannerPolicyEvent {
    Tab(kibo::scanner::scanner_tool::PolicyTab),
    PickFile,
    LoadFile(PathBuf),
    #[cfg(test)]
    LoadFixtureBytes {
        tab: kibo::scanner::scanner_tool::PolicyTab,
        bytes: Vec<u8>,
    },
    #[cfg(test)]
    SimulateOffline {
        tab: kibo::scanner::scanner_tool::PolicyTab,
        reason: String,
    },
    Loaded {
        token: u64,
        tab: kibo::scanner::scanner_tool::PolicyTab,
        result: Result<kibo::engine::rust_scanner::RuleArchive, String>,
    },
    Filter(String),
    ClearFilter,
    Sort(usize),
    Select(Option<usize>),
    ToggleRule(usize, bool),
    SetThreshold(usize, String),
    SetStrength(usize, String),
    BulkEnable(bool),
    BulkThreshold(String),
    ProbeLocalEngine,
    EngineStatusLoaded {
        token: u64,
        probe: kibo::engine::rust_scanner::EngineProbe,
    },
    CloseEngineStatus,
}

#[derive(Debug, Clone)]
pub enum Event {
    Proxy(proxy::Action),
    Replace(matching::Action),
    Scanner(ScannerPolicyEvent),
    ResponseMod(kibo::proxy::local_listener::ResponseModifiers),
    TlsPassThrough(TlsPassThroughAction),
    UpstreamProxy(UpstreamProxyAction),
    Open(Page),
    Select(Page),
    Search(String),
    Filter(Filter),
    Fold(Group),
    Expand(bool),
    Change(Change),
    HeaderInput(usize, String),
    AddHeader(usize),
    Accent(accent::Input),
    Hotkey(hotkeys::Input),
    Manage,
    Import,
    Export,
    ExportRustUser,
    Defaults,
    Name(String),
    SavePreset,
    LoadPreset(String),
    DeletePreset(String),
    ScopeFile(bool),
    ProjectSettings(ProjectAction),
    HistoryFilter,
    FrameDirection(Option<bool>, bool),
    ProxyLogging(kibo::core::history_filter::ProxyLogging),
    ProxyHttp(kibo::proxy::local_listener::HttpOptions),
    RepeaterSettings(kibo::repeater::settings::RepeaterSettings),
    RepeaterStreamDraft(String),
    NewTasksAutostart(bool),
    SelectPool(usize),
    NewPool,
    EditPool(usize),
    DeletePool(usize),
    PoolDraft(PoolDraftEvent),
    ScheduleTime(String),
    ScheduleDaily(bool),
    ScheduleTask(String),
    AddSchedule,
    ToggleSchedule(usize, bool),
    RemoveSchedule(usize),
    DnsMode(&'static str),
    DnsHost(String),
    DnsAddress(String),
    SaveDns,
    RemoveDns(String),
    TimeoutDraft([String; 3]),
    ApplyTimeouts,
    PickIntruderListsDir,
    PickBrowserDataDir,
    PickBrowserLogDir,
    ClearBrowserData,
    ConfirmClearBrowserData,
    CancelClearBrowserData,
    FocusMain(Tab, usize),
}

pub(super) struct Settings {
    pub id: Option<window::Id>,
    pub(crate) width: f32,
    pub(crate) height: f32,
    pub(crate) pointer: iced::Point,
    page: Page,
    proxy: proxy::State,
    tls_pt_input: String,
    tls_pt_editing: Option<usize>,
    pub(super) tls_pt_feedback: Option<(TlsPtFeedbackKind, String)>,
    header_inputs: [String; 2],
    upstream_draft: UpstreamDraft,
    upstream_editing: Option<usize>,
    confirm_clear_browser: bool,
    dns_draft: [String; 2],
    timeout_draft: Option<[String; 3]>,
    repeater_stream_draft: Option<String>,
    selected_pool: usize,
    pool_editor: Option<PoolEditorDraft>,
    schedule_time_draft: String,
    schedule_repeat_daily: bool,
    schedule_task_draft: String,
    focused_table: Option<Table>,
    matching: matching::State,
    pub(super) scanner: kibo::scanner::scanner_tool::PolicyCatalogue,
    scanner_token: u64,
    pub(super) scanner_busy: bool,
    pub(super) engine_session: kibo::engine::rust_scanner::EngineSession,
    engine_token: u64,
    pub(super) engine_busy: bool,
    project_dialog: Option<project::Dialog>,
    hotkeys: hotkeys::PageState,
    accent: Option<accent::Picker>,
    search: String,
    filter: Filter,
    expanded: [bool; 6],
    pub store: Store,
    file: Option<PathBuf>,
    notice: String,
    pub(super) manage: bool,
    name: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            id: None,
            width: 1280.,
            height: 800.,
            pointer: iced::Point::ORIGIN,
            page: Page::Proxy,
            proxy: Default::default(),
            tls_pt_input: String::new(),
            tls_pt_editing: None,
            tls_pt_feedback: None,
            header_inputs: Default::default(),
            upstream_draft: UpstreamDraft::default(),
            upstream_editing: None,
            confirm_clear_browser: false,
            dns_draft: Default::default(),
            timeout_draft: None,
            repeater_stream_draft: None,
            selected_pool: 0,
            pool_editor: None,
            schedule_time_draft: "09:00".into(),
            schedule_repeat_daily: false,
            schedule_task_draft: kibo::core::task_schedule::PAUSE.into(),
            focused_table: None,
            matching: Default::default(),
            scanner: Default::default(),
            scanner_token: 0,
            scanner_busy: false,
            engine_session: Default::default(),
            engine_token: 0,
            engine_busy: false,
            project_dialog: None,
            hotkeys: Default::default(),
            accent: None,
            search: String::new(),
            filter: Filter::All,
            expanded: [true, false, false, false, false, false],
            store: Store::default(),
            file: None,
            notice: String::new(),
            manage: false,
            name: String::new(),
        }
    }
}

impl Settings {
    pub(super) fn close_engine_status(&mut self) {
        self.engine_session.close();
    }

    pub(super) fn merged_title(&self) -> bool {
        cfg!(windows) && self.store.current.merge_title
    }

    pub(super) fn select(&mut self, page: Page) {
        self.accent = None;
        if page != Page::Hotkeys || self.recording() {
            self.close_hotkeys();
        }
        self.close_proxy_dialog();
        self.dns_draft = Default::default();
        self.timeout_draft = None;
        self.repeater_stream_draft = None;
        self.pool_editor = None;
        self.tls_pt_editing = None;
        self.tls_pt_feedback = None;
        self.upstream_editing = None;
        self.confirm_clear_browser = false;
        self.page = page;
        if let Some(group) = page.group() {
            self.expanded[group as usize] = true;
        }
        self.notice.clear();
        self.manage = false;
    }
    fn refilter(&mut self) {
        self.expanded.fill(true);
        if !self.page.matches(&self.search, self.filter)
            && let Some(&first) = Page::ALL
                .iter()
                .find(|page| page.matches(&self.search, self.filter))
        {
            self.select(first);
        }
    }
    pub(super) fn persist(&mut self) {
        if let Some(path) = &self.file {
            if let Err(e) = self.store.save(path) {
                self.notice =
                    format!("Changes apply to this session. Could not save settings. {e}");
            }
        } else {
            self.notice = "User settings are available for this session only.".into();
        }
    }
}

impl App {
    pub(super) fn load_settings(&mut self) {
        self.settings.file = Store::path();
        if let Some(path) = &self.settings.file
            && path.exists()
        {
            match Store::load(path) {
                Ok(store) => self.settings.store = store,
                Err(_) => {
                    self.settings.file = None;
                    self.status =
                        "Could not read user settings. Using defaults for this session.".into();
                }
            }
        }
        self.apply_preferences(None);
        self.tab = self.settings.store.current.startup.tab();
    }

    pub(super) fn fit_scale(&mut self) {
        let requested = self.settings.store.current.zoom as f32 / 100.;
        let available = (self.width / 840.).min(self.height / 540.).max(1.);
        self.zoom = requested.min(available);
    }

    pub(super) fn set_text_size(&mut self, percent: u16) -> Task<M> {
        self.settings_event(Event::Change(Change::Zoom(percent)))
    }

    pub(super) fn apply_preferences(&mut self, old: Option<&Preferences>) {
        self.fit_scale();
        let p = &self.settings.store.current;
        self.comparer.sync = p.sync;
        if old.is_none() {
            self.paused = p.pause;
        }
        self.traffic.configure(p, old);
        self.drafts.configure(p, old);
        self.tools.workspace.configure(p, old);
        for (side, pane) in self.panes.iter_mut().enumerate() {
            pane.configure(side, p, old);
        }
        for view in self.map_windows.values_mut() {
            view.configure(p, old);
        }
        for search in self.searches.values_mut() {
            search.configure(p, old, &self.project);
        }
        for window in self.attack_runs.windows.values_mut() {
            window.request_pane.configure(0, p, old);
            window.response_pane.configure(1, p, old);
        }
        if old.is_none_or(|o| o.pretty != p.pretty) {
            self.load_draft_view();
        } else {
            self.find_draft(None);
        }
    }

    #[cfg(test)]
    pub(super) fn test_proxy_listener(&mut self, port: u16, running: bool) {
        self.settings.store.proxy.listeners[0].port = port;
        let _ = self.settings_event(Event::Proxy(proxy::Action::Running(0, running)));
    }

    pub(super) fn settings_event(&mut self, event: Event) -> Task<M> {
        let from_menu = matches!(self.popup, Some(crate::Popup::Menu(_)));
        if from_menu {
            self.popup = None;
            self.settings.notice.clear();
        }
        self.settings.manage = false;
        let s = &mut self.settings;
        s.focused_table = match event {
            Event::Proxy(proxy::Action::Select(_)) => Some(Table::Listeners),
            Event::Proxy(proxy::Action::SelectRule(side, _)) => Some(Table::Rules(side)),
            Event::Replace(matching::Action::Select(kind, _, in_settings)) => {
                Some(Table::Match(kind, in_settings))
            }
            _ => None,
        };
        // A drag can emit many colour updates. Keep them in the dialog until Apply.
        if let Event::Accent(input) = event {
            let opening = matches!(input, accent::Input::Open);
            if let Some(value) = s.picker_input(input) {
                return self.settings_event(Event::Change(Change::Accent(value)));
            }
            if opening {
                return operation::focus("accent-hex").chain(operation::select_all("accent-hex"));
            }
            return Task::none();
        }
        let old = s.store.current.clone();
        match event {
            Event::Replace(matching::Action::ImportPrompt) => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Import HTTP and WebSocket rules")
                            .add_filter("Rust Proxy rules", &["properties"])
                            .pick_file()
                            .await
                            .map(|f| f.path().to_owned())
                    },
                    |picked| match picked {
                        Some(path) => {
                            M::Settings(Event::Replace(matching::Action::ImportFile(path)))
                        }
                        None => M::Ignore,
                    },
                );
            }
            Event::Replace(matching::Action::ExportPrompt) => {
                return Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .set_title("Export HTTP and WebSocket rules")
                            .add_filter("Rust Proxy rules", &["properties"])
                            .set_file_name("kibo-proxy-rules.properties")
                            .save_file()
                            .await
                            .map(|f| f.path().to_owned())
                    },
                    |picked| match picked {
                        Some(path) => {
                            M::Settings(Event::Replace(matching::Action::ExportFile(path)))
                        }
                        None => M::Ignore,
                    },
                );
            }
            Event::Replace(matching::Action::ImportFile(path)) => {
                let res = kibo::read_local(&path)
                    .map_err(|e| format!("Could not read rules file: {e}"))
                    .and_then(|bytes| {
                        let text = String::from_utf8(bytes)
                            .map_err(|_| "Rules file is not valid UTF-8.".to_string())?;
                        kibo::proxy::match_replace_rule::MatchRules::from_properties(&text)
                    });
                match res {
                    Ok(rules) => {
                        let count = rules.http.len() + rules.websocket.len();
                        self.project.match_rules = rules;
                        s.reset_match_view();
                        s.sync_proxy_runtime(&self.project);
                        let msg = format!(
                            "Imported {count} HTTP and WebSocket rule(s) from {}.",
                            path.display()
                        );
                        s.notice = msg.clone();
                        self.status = msg;
                        self.mark_dirty();
                    }
                    Err(err) => {
                        self.events.record(Activity::FileActionFailed);
                        s.notice = format!("Could not import rules: {err}");
                        self.status = s.notice.clone();
                    }
                }
                return Task::none();
            }
            Event::Replace(matching::Action::ExportFile(path)) => {
                let text = self.project.match_rules.to_properties();
                match kibo::save_local(&path, text.as_bytes()) {
                    Ok(()) => {
                        let count = self.project.match_rules.http.len()
                            + self.project.match_rules.websocket.len();
                        let msg = format!(
                            "Exported {count} HTTP and WebSocket rule(s) to {}.",
                            path.display()
                        );
                        s.notice = msg.clone();
                        self.status = msg;
                    }
                    Err(err) => {
                        self.events.record(Activity::FileActionFailed);
                        s.notice = format!("Could not export rules: {err}");
                        self.status = s.notice.clone();
                    }
                }
                return Task::none();
            }
            Event::Replace(action) => {
                let start = self.project.entries.len();
                let changed = s.matching.update(&mut self.project, action);
                s.sync_proxy_runtime(&self.project);
                self.mark_dirty_if(changed);
                let end = self.project.entries.len();
                if end > start {
                    self.archive_added(start..end);
                    self.reset_issue_selection();
                    self.status = format!("Saved edited copy as HTTP history #{end}");
                    return Task::batch([self.refresh_searches(), self.sync_panes()]);
                }
                return Task::none();
            }
            Event::ResponseMod(modifiers) => {
                if self.project.response_modifiers != modifiers {
                    let strip_changed = self.project.response_modifiers.strip_security_headers
                        != modifiers.strip_security_headers;
                    self.project.response_modifiers = modifiers;
                    s.sync_proxy_runtime(&self.project);
                    if strip_changed {
                        let activity = Activity::ResponseSecurityHeaders {
                            stripped: modifiers.strip_security_headers,
                        };
                        self.status = activity.to_string();
                        self.events.record(activity);
                    }
                    self.mark_dirty();
                }
                return Task::none();
            }
            Event::TlsPassThrough(action) => {
                use kibo::proxy::tls_pass_through;
                s.notice.clear();
                match action {
                    TlsPassThroughAction::Input(v) => {
                        s.tls_pt_input = v;
                        s.tls_pt_feedback = None;
                    }
                    TlsPassThroughAction::Edit(i) => {
                        if let Some(existing) = self.project.tls_passthrough.get(i).cloned() {
                            s.tls_pt_input = existing.clone();
                            s.tls_pt_editing = Some(i);
                            s.set_tls_pt_feedback(
                                TlsPtFeedbackKind::Info,
                                format!(
                                    "Editing TLS pass-through entry {existing}. Update to save or Cancel to keep entries unchanged."
                                ),
                            );
                        }
                    }
                    TlsPassThroughAction::CancelEdit => {
                        let editing_host = s
                            .tls_pt_editing
                            .and_then(|i| self.project.tls_passthrough.get(i).cloned());
                        s.tls_pt_input.clear();
                        s.tls_pt_editing = None;
                        let msg = match editing_host {
                            Some(host) => format!(
                                "Cancelled editing {host}; existing TLS pass-through entries kept unchanged."
                            ),
                            None => {
                                "Cancelled TLS pass-through edit; existing entries kept unchanged."
                                    .into()
                            }
                        };
                        s.set_tls_pt_feedback(TlsPtFeedbackKind::Info, msg);
                    }
                    TlsPassThroughAction::Paste => {
                        return iced::clipboard::read().map(|text| {
                            M::Settings(Event::TlsPassThrough(TlsPassThroughAction::Pasted(text)))
                        });
                    }
                    TlsPassThroughAction::Pasted(text) => {
                        let raw = text.unwrap_or_default();
                        let mut added = 0usize;
                        let mut duplicates = 0usize;
                        let mut invalid = 0usize;
                        for line in raw.lines() {
                            if line.trim().is_empty() {
                                continue;
                            }
                            match tls_pass_through::normalise_entry(line) {
                                Ok(norm) => {
                                    if self
                                        .project
                                        .tls_passthrough
                                        .iter()
                                        .any(|e| tls_pass_through::same_entry(e, &norm))
                                    {
                                        duplicates += 1;
                                    } else {
                                        self.project.tls_passthrough.push(norm);
                                        added += 1;
                                    }
                                }
                                Err(_) => invalid += 1,
                            }
                        }
                        if added > 0 {
                            s.sync_proxy_runtime(&self.project);
                            let mut parts = vec![format!(
                                "Added {added} TLS pass-through host(s) from clipboard"
                            )];
                            if duplicates > 0 {
                                parts.push(format!("skipped {duplicates} duplicate(s)"));
                            }
                            if invalid > 0 {
                                parts.push(format!("ignored {invalid} invalid line(s)"));
                            }
                            s.set_tls_pt_feedback(
                                TlsPtFeedbackKind::Info,
                                format!("{}.", parts.join(", ")),
                            );
                            self.mark_dirty();
                        } else if duplicates > 0 {
                            s.set_tls_pt_feedback(
                                TlsPtFeedbackKind::Conflict,
                                format!(
                                    "Duplicate entries: {duplicates} clipboard host(s) already exist in TLS pass-through."
                                ),
                            );
                        } else {
                            s.set_tls_pt_feedback(
                                TlsPtFeedbackKind::Conflict,
                                "Clipboard had no new valid TLS pass-through hosts.".into(),
                            );
                        }
                    }
                    TlsPassThroughAction::Add => {
                        match tls_pass_through::normalise_entry(&s.tls_pt_input) {
                            Err(err) => {
                                s.set_tls_pt_feedback(TlsPtFeedbackKind::Conflict, err.into());
                            }
                            Ok(norm) => {
                                if let Some(idx) = s.tls_pt_editing {
                                    if idx >= self.project.tls_passthrough.len() {
                                        s.tls_pt_editing = None;
                                        s.set_tls_pt_feedback(
                                            TlsPtFeedbackKind::Conflict,
                                            "Selected TLS pass-through entry no longer exists; no entries were changed.".into(),
                                        );
                                    } else if let Some(existing) = self
                                        .project
                                        .tls_passthrough
                                        .iter()
                                        .enumerate()
                                        .find(|&(j, e)| {
                                            j != idx && tls_pass_through::same_entry(e, &norm)
                                        })
                                        .map(|(_, e)| e.clone())
                                    {
                                        s.set_tls_pt_feedback(
                                            TlsPtFeedbackKind::Conflict,
                                            format!(
                                                "Duplicate entry: {norm} matches existing entry {existing} in TLS pass-through; no entries were replaced."
                                            ),
                                        );
                                    } else {
                                        let previous = self.project.tls_passthrough[idx].clone();
                                        let changed = previous != norm;
                                        if changed {
                                            self.project.tls_passthrough[idx] = norm.clone();
                                            s.sync_proxy_runtime(&self.project);
                                        }
                                        s.tls_pt_input.clear();
                                        s.tls_pt_editing = None;
                                        let msg = if changed {
                                            format!(
                                                "Saved TLS pass-through change: {previous} → {norm}."
                                            )
                                        } else {
                                            format!("Saved {norm} in TLS pass-through (unchanged).")
                                        };
                                        s.set_tls_pt_feedback(TlsPtFeedbackKind::Info, msg);
                                        if changed {
                                            self.mark_dirty();
                                        }
                                    }
                                } else if let Some(existing) = self
                                    .project
                                    .tls_passthrough
                                    .iter()
                                    .find(|e| tls_pass_through::same_entry(e, &norm))
                                    .cloned()
                                {
                                    s.set_tls_pt_feedback(
                                        TlsPtFeedbackKind::Conflict,
                                        format!(
                                            "Duplicate entry: {norm} matches existing entry {existing} in TLS pass-through."
                                        ),
                                    );
                                } else {
                                    self.project.tls_passthrough.push(norm.clone());
                                    s.tls_pt_input.clear();
                                    s.sync_proxy_runtime(&self.project);
                                    s.set_tls_pt_feedback(
                                        TlsPtFeedbackKind::Info,
                                        format!("Saved {norm} to TLS pass-through."),
                                    );
                                    self.mark_dirty();
                                }
                            }
                        }
                    }
                    TlsPassThroughAction::Remove(i) => {
                        if i < self.project.tls_passthrough.len() {
                            let removed = self.project.tls_passthrough.remove(i);
                            if s.tls_pt_editing == Some(i) {
                                s.tls_pt_editing = None;
                                s.tls_pt_input.clear();
                            } else if let Some(ed) = &mut s.tls_pt_editing
                                && *ed > i
                            {
                                *ed -= 1;
                            }
                            s.sync_proxy_runtime(&self.project);
                            s.set_tls_pt_feedback(
                                TlsPtFeedbackKind::Info,
                                format!("Removed {removed} from TLS pass-through."),
                            );
                            self.mark_dirty();
                        }
                    }
                    TlsPassThroughAction::AutoAdd(on) => {
                        if self.project.tls_passthrough_auto_add != on {
                            self.project.tls_passthrough_auto_add = on;
                            s.sync_proxy_runtime(&self.project);
                            s.set_tls_pt_feedback(
                                TlsPtFeedbackKind::Info,
                                if on {
                                    "Enabled automatic TLS pass-through on client TLS failures."
                                } else {
                                    "Disabled automatic TLS pass-through on client TLS failures."
                                }
                                .into(),
                            );
                            self.mark_dirty();
                        }
                    }
                }
                return Task::none();
            }
            Event::UpstreamProxy(action) => {
                use kibo::core::upstream_proxy::UpstreamProxy;
                s.notice.clear();
                match action {
                    UpstreamProxyAction::Toggle(i, on) => {
                        if let Some(rule) = self.project.upstream_proxies.get_mut(i) {
                            rule.enabled = on;
                            s.sync_proxy_runtime(&self.project);
                            self.mark_dirty();
                        }
                    }
                    UpstreamProxyAction::Edit(i) => {
                        if let Some(rule) = self.project.upstream_proxies.get(i) {
                            s.upstream_draft = UpstreamDraft {
                                kind: rule.kind,
                                host_pattern: rule.host_pattern.clone(),
                                host: rule.host.clone(),
                                port: rule.port.to_string(),
                                user: rule.user.clone(),
                                pass: rule.pass.clone(),
                            };
                            s.upstream_editing = Some(i);
                        }
                    }
                    UpstreamProxyAction::CancelEdit => {
                        s.upstream_draft = UpstreamDraft::default();
                        s.upstream_editing = None;
                    }
                    UpstreamProxyAction::Move(i, up) => {
                        let len = self.project.upstream_proxies.len();
                        let j = if up { i.saturating_sub(1) } else { i + 1 };
                        if i < len && j < len && i != j {
                            self.project.upstream_proxies.swap(i, j);
                            if s.upstream_editing == Some(i) {
                                s.upstream_editing = Some(j);
                            } else if s.upstream_editing == Some(j) {
                                s.upstream_editing = Some(i);
                            }
                            s.sync_proxy_runtime(&self.project);
                            self.mark_dirty();
                        }
                    }
                    UpstreamProxyAction::Remove(i) => {
                        if i < self.project.upstream_proxies.len() {
                            self.project.upstream_proxies.remove(i);
                            if s.upstream_editing == Some(i) {
                                s.upstream_editing = None;
                                s.upstream_draft = UpstreamDraft::default();
                            } else if let Some(ed) = &mut s.upstream_editing
                                && *ed > i
                            {
                                *ed -= 1;
                            }
                            s.sync_proxy_runtime(&self.project);
                            self.mark_dirty();
                        }
                    }
                    UpstreamProxyAction::Pattern(v) => s.upstream_draft.host_pattern = v,
                    UpstreamProxyAction::Kind(k) => s.upstream_draft.kind = k,
                    UpstreamProxyAction::Host(v) => s.upstream_draft.host = v,
                    UpstreamProxyAction::Port(v) => s.upstream_draft.port = v,
                    UpstreamProxyAction::User(v) => s.upstream_draft.user = v,
                    UpstreamProxyAction::Pass(v) => s.upstream_draft.pass = v,
                    UpstreamProxyAction::Add => {
                        let host = s.upstream_draft.host.trim().to_string();
                        let port = s
                            .upstream_draft
                            .port
                            .trim()
                            .parse::<u16>()
                            .ok()
                            .filter(|&p| p != 0);
                        let Some(port) = port else {
                            s.notice = "Enter a valid upstream proxy port (1 to 65535).".into();
                            return Task::none();
                        };
                        let candidate = UpstreamProxy {
                            enabled: s
                                .upstream_editing
                                .and_then(|i| self.project.upstream_proxies.get(i))
                                .is_none_or(|r| r.enabled),
                            kind: s.upstream_draft.kind,
                            host,
                            port,
                            user: s.upstream_draft.user.trim().to_string(),
                            pass: s.upstream_draft.pass.clone(),
                            host_pattern: s.upstream_draft.host_pattern.trim().to_string(),
                        };
                        if let Err(err) = candidate.validate() {
                            s.notice = err.into();
                        } else if let Some(idx) = s.upstream_editing {
                            if idx < self.project.upstream_proxies.len() {
                                self.project.upstream_proxies[idx] = candidate;
                                s.upstream_editing = None;
                                s.upstream_draft = UpstreamDraft::default();
                                s.sync_proxy_runtime(&self.project);
                                self.mark_dirty();
                            } else {
                                s.upstream_editing = None;
                                s.notice = "Selected upstream proxy rule no longer exists.".into();
                            }
                        } else {
                            self.project.upstream_proxies.push(candidate);
                            s.upstream_draft = UpstreamDraft::default();
                            s.sync_proxy_runtime(&self.project);
                            self.mark_dirty();
                        }
                    }
                }
                return Task::none();
            }
            Event::Proxy(proxy::Action::LoadBundle) => return s.proxy.load_bundle(),
            Event::Proxy(action) => {
                let enabling = matches!(action, proxy::Action::EnableListeners);
                let starting = matches!(
                    action,
                    proxy::Action::EnableListeners
                        | proxy::Action::Running(_, true)
                        | proxy::Action::RetryFailed
                        | proxy::Action::Save
                );
                let changing = matches!(
                    action,
                    proxy::Action::Running(_, false)
                        | proxy::Action::StopAll
                        | proxy::Action::Save
                        | proxy::Action::ConfirmRemove(_)
                );
                let rules_changed = s.changes_interception(&action);
                s.proxy_action(action, &self.project);
                let changed = if rules_changed && self.project.proxy_interception.is_some() {
                    s.capture_interception(&mut self.project)
                } else {
                    false
                };
                if rules_changed && self.traffic.intercept.enabled {
                    s.sync_local_intercept(true, &self.project);
                }
                s.record_listener_events(&mut self.events);
                if starting && self.settings.running_ports().next().is_some() {
                    self.activate_live_passive_for_proxy();
                }
                if changed {
                    crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                }
                if changing {
                    return self.collect_listener_history();
                }
                if enabling && self.settings.running_ports().next().is_none() {
                    let error = self.settings.notice.clone();
                    let task = self.settings_event(Event::Open(Page::Proxy));
                    self.settings.notice = error;
                    return task;
                }
                return Task::none();
            }
            Event::Open(page) => {
                self.popup = None;
                s.search.clear();
                s.filter = Filter::All;
                if s.id.is_none() {
                    s.expanded.fill(false);
                }
                s.select(page);
                if let Some(id) = s.id {
                    return Task::batch([
                        window::minimize(id, false),
                        window::gain_focus(id),
                        reset_scroll(),
                    ]);
                }
                s.width = self.width.clamp(900., 1425.);
                s.height = self.height.clamp(600., 900.);
                let (id, task) = window::open(window::Settings {
                    size: iced::Size::new(s.width, s.height),
                    min_size: Some(iced::Size::new(900., 600.)),
                    icon: super::icon(),
                    position: window::Position::Centered,
                    exit_on_close_request: false,
                    ..Default::default()
                });
                s.id = Some(id);
                return task
                    .map(|_| M::Ignore)
                    .chain(operation::focus("settings-search"));
            }
            Event::Select(page) => {
                s.select(page);
                return reset_scroll();
            }
            Event::Filter(filter) => {
                s.filter = filter;
                s.refilter();
                return reset_scroll();
            }
            Event::Search(query) => {
                s.search = query;
                s.refilter();
                return reset_scroll();
            }
            Event::PickIntruderListsDir => {
                return Task::perform(
                    async {
                        kibo::core::resource_pool::spawn_blocking_managed(
                            kibo::core::resource_pool::ThreadClass::Io,
                            "ui-settings-pick-intruder-lists",
                            || {
                            rfd::FileDialog::new()
                                .set_title("Select predefined payload lists directory")
                                .pick_folder()
                        })
                        .await
                        .ok()
                        .flatten()
                    },
                    |picked| match picked {
                        Some(dir) => M::Settings(Event::Change(Change::IntruderListsDir(
                            dir.to_string_lossy().into_owned(),
                        ))),
                        None => M::Ignore,
                    },
                );
            }
            Event::PickBrowserDataDir => {
                return Task::perform(
                    async {
                        kibo::core::resource_pool::spawn_blocking_managed(
                            kibo::core::resource_pool::ThreadClass::Io,
                            "ui-settings-pick-browser-data",
                            || {
                            rfd::FileDialog::new()
                                .set_title("Select browser data folder")
                                .pick_folder()
                        })
                        .await
                        .ok()
                        .flatten()
                    },
                    |picked| match picked {
                        Some(dir) => M::Settings(Event::Change(Change::BrowserDataFolder(
                            dir.to_string_lossy().into_owned(),
                        ))),
                        None => M::Ignore,
                    },
                );
            }
            Event::PickBrowserLogDir => {
                return Task::perform(
                    async {
                        kibo::core::resource_pool::spawn_blocking_managed(
                            kibo::core::resource_pool::ThreadClass::Io,
                            "ui-settings-pick-browser-log",
                            || {
                            rfd::FileDialog::new()
                                .set_title("Select browser log folder")
                                .pick_folder()
                        })
                        .await
                        .ok()
                        .flatten()
                    },
                    |picked| match picked {
                        Some(dir) => M::Settings(Event::Change(Change::BrowserLogFolder(
                            dir.to_string_lossy().into_owned(),
                        ))),
                        None => M::Ignore,
                    },
                );
            }
            Event::ClearBrowserData => {
                s.confirm_clear_browser = true;
                return Task::none();
            }
            Event::CancelClearBrowserData => {
                s.confirm_clear_browser = false;
                return Task::none();
            }
            Event::ConfirmClearBrowserData => {
                s.confirm_clear_browser = false;
                let cfg = s.store.current.browser_settings();
                let dir = kibo::proxy::browser_flags::data_folder(&cfg);
                s.notice = match kibo::proxy::embedded_browser::clear_profile_data(&dir) {
                    Ok(()) => format!("Cleared browser data at {}.", dir.display()),
                    Err(e) => e,
                };
                return Task::none();
            }
            Event::Fold(group) => s.expanded[group as usize] ^= true,
            Event::Expand(expand) => s.expanded.fill(expand),
            Event::Name(value) => {
                s.name = value;
                s.notice.clear();
            }
            Event::Manage => s.manage = true,
            Event::Hotkey(input) => {
                let move_row = matches!(
                    input,
                    hotkeys::Input::Filter(_) | hotkeys::Input::Navigate(_)
                );
                s.hotkeys.update(input, &mut s.store.current.hotkeys);
                if move_row {
                    return s.hotkeys.scroll_to_selection(&s.store.current.hotkeys);
                }
            }
            Event::Accent(_) => unreachable!("handled before copying preferences"),
            Event::HeaderInput(side, value) => {
                s.header_inputs[side] = value;
                s.notice.clear();
            }
            Event::AddHeader(side) => {
                if s.store.current.hidden_headers[side].add(&s.header_inputs[side]) {
                    s.header_inputs[side].clear();
                    s.notice.clear();
                } else {
                    s.notice = "Enter a valid header name that is not already listed.".into();
                }
            }
            Event::Change(change) => {
                let memory_changed = matches!(change, Change::Memory(_));
                if let Change::ResetHeaders(side) | Change::ClearHeaders(side) = &change {
                    s.header_inputs[*side].clear();
                }
                change.apply(&mut s.store.current);
                s.notice.clear();
                if memory_changed {
                    self.refresh_memory();
                }
            }
            Event::FrameDirection(direction, on) => {
                self.set_frame_direction(direction, on);
                return Task::none();
            }
            Event::DnsHost(value) => s.dns_draft[0] = value,
            Event::DnsAddress(value) => s.dns_draft[1] = value,
            Event::DnsMode(value) => {
                let mode = if matches!(value, "ipv4" | "ipv6") {
                    value
                } else {
                    ""
                };
                if self.project.dns.mode != mode {
                    self.project.dns.mode = mode.into();
                    self.mark_dirty();
                }
            }
            Event::SaveDns => {
                let [host, address] = &s.dns_draft;
                match self.project.dns.set_override(host, address) {
                    Ok(()) => {
                        s.notice.clear();
                        s.dns_draft = Default::default();
                        self.mark_dirty();
                    }
                    Err(error) => s.notice = error.to_string(),
                }
            }
            Event::RemoveDns(host) => {
                if self.project.dns.overrides.remove(&host).is_some() {
                    self.mark_dirty();
                }
            }
            Event::TimeoutDraft(values) => {
                s.timeout_draft = Some(values);
                s.notice.clear();
                return Task::none();
            }
            Event::ApplyTimeouts => {
                use kibo::proxy::local_listener::{HttpOptions, Timeouts};
                let http = self.project.proxy_http;
                let Timeouts {
                    connect,
                    normal,
                    open_ended,
                } = http.timeouts;
                let initial = [connect, normal, open_ended].map(|n| n.to_string());
                let values = s.timeout_draft.as_ref().unwrap_or(&initial);
                match kibo::core::network_config::parse_three_timeouts([
                    values[0].as_str(),
                    values[1].as_str(),
                    values[2].as_str(),
                ]) {
                    Ok([connect, normal, open_ended]) => {
                        let options = HttpOptions {
                            timeouts: Timeouts {
                                connect,
                                normal,
                                open_ended,
                            },
                            ..http
                        };
                        s.timeout_draft = None;
                        s.notice.clear();
                        if self.project.proxy_http != options {
                            self.project.proxy_http = options;
                            s.set_listener_http(options);
                            self.mark_dirty();
                        }
                    }
                    Err(msg) => {
                        s.notice = msg.into();
                    }
                }
                return Task::none();
            }
            Event::ProxyHttp(options) => {
                s.timeout_draft = None;
                if self.project.proxy_http != options {
                    self.project.proxy_http = options;
                    s.set_listener_http(options);
                    self.mark_dirty();
                }
                return Task::none();
            }
            Event::RepeaterSettings(next) => {
                s.repeater_stream_draft = None;
                if self.project.repeater_settings != next {
                    self.project.repeater_settings = next;
                    self.mark_dirty();
                }
                return Task::none();
            }
            Event::RepeaterStreamDraft(raw) => {
                s.repeater_stream_draft = Some(raw.clone());
                if let Ok(secs) = raw.trim().parse::<u32>()
                    && secs <= 86_400
                {
                    if self.project.repeater_settings.stream_timeout_secs != secs {
                        self.project.repeater_settings.stream_timeout_secs = secs;
                        crate::record_dirty(&mut self.dirty, &mut self.project_revision);
                    }
                    s.notice.clear();
                } else {
                    s.notice = "Enter a streaming timeout from 0 to 86400 seconds.".into();
                }
                return Task::none();
            }
            Event::NewTasksAutostart(paused) => {
                self.new_tasks_paused = paused;
                s.notice.clear();
                return Task::none();
            }
            Event::SelectPool(index) => {
                if index < self.project.resource_pools.len() {
                    s.selected_pool = index;
                }
                return Task::none();
            }
            Event::NewPool => {
                s.pool_editor = Some(PoolEditorDraft::from_pool(
                    None,
                    &kibo::core::resource_pool::ResourcePool::new("Custom pool"),
                ));
                s.notice.clear();
                return Task::none();
            }
            Event::EditPool(index) => {
                if let Some(pool) = self.project.resource_pools.get(index) {
                    s.selected_pool = index;
                    s.pool_editor = Some(PoolEditorDraft::from_pool(Some(index), pool));
                    s.notice.clear();
                }
                return Task::none();
            }
            Event::DeletePool(index) => {
                if let Some(pool) = self.project.resource_pools.get(index) {
                    if pool.name == kibo::core::resource_pool::DEFAULT_NAME {
                        s.notice = "Cannot delete the default resource pool.".into();
                        return Task::none();
                    }
                    let removed_name = pool.name.clone();
                    self.project.resource_pools.remove(index);
                    for task in &mut self.tasks {
                        if task.pool_name == removed_name {
                            task.pool_name = kibo::core::resource_pool::DEFAULT_NAME.into();
                        }
                    }
                    self.resource_allocator.release_pool(&removed_name);
                    self.rebalance_resource_pools();
                    self.settings.selected_pool = self
                        .settings
                        .selected_pool
                        .min(self.project.resource_pools.len().saturating_sub(1));
                    self.settings.pool_editor = None;
                    if !self.project.tasks.is_empty() {
                        self.sync_tasks_to_project();
                    }
                    self.mark_dirty();
                    self.settings.notice = format!("Deleted resource pool '{removed_name}'.");
                }
                return Task::none();
            }
            Event::PoolDraft(draft_event) => {
                use PoolDraftEvent as P;
                match draft_event {
                    P::Cancel => {
                        s.pool_editor = None;
                    }
                    P::Save => {
                        let Some(draft) = s.pool_editor.take() else {
                            return Task::none();
                        };
                        let fallback_conc = kibo::core::resource_pool::cpu_min_threads();
                        let conc = draft
                            .concurrent_text
                            .trim()
                            .parse::<u32>()
                            .unwrap_or(fallback_conc)
                            .max(1);
                        let delay_ms = draft.delay_ms_text.trim().parse::<u32>().unwrap_or(0);
                        let increment_ms =
                            draft.increment_ms_text.trim().parse::<u32>().unwrap_or(0);
                        let base_name = if draft.name.trim().is_empty() {
                            "Resource pool"
                        } else {
                            draft.name.trim()
                        };
                        let mut pool = kibo::core::resource_pool::ResourcePool {
                            name: base_name.to_owned(),
                            limit_concurrent: draft.limit_concurrent,
                            concurrent: conc,
                            delay_on: draft.delay_on,
                            delay_ms,
                            delay_mode: draft.delay_mode,
                            increment_ms,
                            throttle_on: draft.throttle_on,
                            throttle_429: draft.throttle_429,
                            throttle_503: draft.throttle_503,
                            throttle_other: draft.throttle_other.trim().to_owned(),
                        };
                        if let Some(idx) = draft.editing_index
                            && let Some(existing) = self.project.resource_pools.get_mut(idx)
                        {
                            if existing.name == kibo::core::resource_pool::DEFAULT_NAME {
                                pool.name = kibo::core::resource_pool::DEFAULT_NAME.to_owned();
                            }
                            *existing = pool.clone();
                        } else {
                            let mut candidate = base_name.to_owned();
                            let mut suffix = 2u32;
                            while self
                                .project
                                .resource_pools
                                .iter()
                                .any(|p| p.name == candidate)
                            {
                                candidate = format!("{base_name} {suffix}");
                                suffix += 1;
                            }
                            pool.name = candidate;
                            self.project.resource_pools.push(pool.clone());
                            self.settings.selected_pool =
                                self.project.resource_pools.len().saturating_sub(1);
                        }
                        self.rebalance_resource_pools();
                        self.mark_dirty();
                        self.settings.notice = format!("Saved resource pool '{}'.", pool.name);
                    }
                    other => {
                        if let Some(draft) = &mut s.pool_editor {
                            match other {
                                P::Name(v) => draft.name = v,
                                P::LimitConcurrent(v) => draft.limit_concurrent = v,
                                P::Concurrent(v) => draft.concurrent_text = v,
                                P::DelayOn(v) => draft.delay_on = v,
                                P::DelayMs(v) => draft.delay_ms_text = v,
                                P::DelayMode(m) => draft.delay_mode = m,
                                P::IncrementMs(v) => draft.increment_ms_text = v,
                                P::ThrottleOn(v) => draft.throttle_on = v,
                                P::Throttle429(v) => draft.throttle_429 = v,
                                P::Throttle503(v) => draft.throttle_503 = v,
                                P::ThrottleOther(v) => draft.throttle_other = v,
                                P::Save | P::Cancel => {}
                            }
                        }
                    }
                }
                return Task::none();
            }
            Event::ScheduleTime(time) => {
                s.schedule_time_draft = time;
                return Task::none();
            }
            Event::ScheduleDaily(daily) => {
                s.schedule_repeat_daily = daily;
                return Task::none();
            }
            Event::ScheduleTask(task) => {
                s.schedule_task_draft = task;
                return Task::none();
            }
            Event::AddSchedule => {
                use kibo::core::task_schedule;
                let time = s.schedule_time_draft.trim().to_owned();
                let task = s.schedule_task_draft.trim().to_owned();
                if time.is_empty() || task.is_empty() {
                    s.notice = "Enter a schedule time and task action.".into();
                    return Task::none();
                }
                let repeat = if s.schedule_repeat_daily {
                    task_schedule::DAILY
                } else {
                    task_schedule::ONCE
                };
                let entry = task_schedule::Entry::new(time, repeat, task);
                let probe_day = chrono::Local::now().naive_local().date();
                let valid = if entry.time.contains('-') && !entry.is_daily() {
                    chrono::NaiveDateTime::parse_from_str(entry.time.trim(), "%Y-%m-%d %H:%M")
                        .is_ok()
                        || task_schedule::next_run(
                            std::slice::from_ref(&entry),
                            self.task_scheduler.last_checked(),
                        )
                        .is_some()
                } else {
                    task_schedule::on_day(&entry, probe_day).is_some()
                };
                if !valid {
                    s.notice = "Use HH:MM or YYYY-MM-DD HH:MM for schedule time.".into();
                    return Task::none();
                }
                self.project.task_schedules.push(entry);
                self.mark_dirty();
                self.settings.notice.clear();
                return Task::none();
            }
            Event::ToggleSchedule(idx, enabled) => {
                if let Some(entry) = self.project.task_schedules.get_mut(idx)
                    && entry.enabled != enabled
                {
                    entry.enabled = enabled;
                    self.mark_dirty();
                }
                return Task::none();
            }
            Event::RemoveSchedule(idx) => {
                if idx < self.project.task_schedules.len() {
                    self.project.task_schedules.remove(idx);
                    self.mark_dirty();
                }
                return Task::none();
            }
            Event::ProxyLogging(mode) => {
                if self.project.proxy_logging != mode {
                    let task = self.collect_listener_history();
                    self.apply_proxy_logging(mode);
                    return task;
                }
                return Task::none();
            }
            Event::Scanner(ev) => {
                use ScannerPolicyEvent as S;
                use kibo::scanner::scanner_tool::PolicyTab;
                match ev {
                    S::Tab(tab) => s.scanner.tab = tab,
                    S::PickFile => {
                        return Task::perform(
                            async {
                                rfd::AsyncFileDialog::new()
                                    .set_title("Load local scanner policy fixture")
                                    .add_filter("Scanner rule JSON", &["json"])
                                    .pick_file()
                                    .await
                                    .map(|f| f.path().to_owned())
                            },
                            |picked| match picked {
                                Some(path) => {
                                    M::Settings(Event::Scanner(ScannerPolicyEvent::LoadFile(path)))
                                }
                                None => M::Ignore,
                            },
                        );
                    }
                    S::LoadFile(path) => {
                        s.scanner_token = s.scanner_token.saturating_add(1);
                        let token = s.scanner_token;
                        let tab = s.scanner.tab;
                        s.scanner_busy = true;
                        return Task::perform(
                            crate::workers::run(move || {
                                kibo::read_local(&path)
                                    .map_err(|e| format!("Could not read policy fixture: {e}"))
                                    .and_then(|bytes| {
                                        kibo::engine::rust_scanner::RuleArchive::parse(&bytes)
                                    })
                            }),
                            move |result| {
                                M::Settings(Event::Scanner(ScannerPolicyEvent::Loaded {
                                    token,
                                    tab,
                                    result: match result {
                                        Ok(inner) => inner,
                                        Err(err) => Err(err.to_owned()),
                                    },
                                }))
                            },
                        );
                    }
                    #[cfg(test)]
                    S::LoadFixtureBytes { tab, bytes } => {
                        s.scanner_token = s.scanner_token.saturating_add(1);
                        let token = s.scanner_token;
                        s.scanner_busy = true;
                        return Task::perform(
                            crate::workers::run(move || {
                                kibo::engine::rust_scanner::RuleArchive::parse(&bytes)
                            }),
                            move |result| {
                                M::Settings(Event::Scanner(ScannerPolicyEvent::Loaded {
                                    token,
                                    tab,
                                    result: match result {
                                        Ok(inner) => inner,
                                        Err(err) => Err(err.to_owned()),
                                    },
                                }))
                            },
                        );
                    }
                    #[cfg(test)]
                    S::SimulateOffline { tab, reason } => {
                        s.scanner_token = s.scanner_token.saturating_add(1);
                        s.scanner_busy = false;
                        s.scanner.tab = tab;
                        s.scanner.load_result(tab, Err(reason));
                    }
                    S::Loaded { token, tab, result } => {
                        if token != s.scanner_token {
                            return Task::none();
                        }
                        s.scanner_busy = false;
                        s.scanner.load_result(tab, result);
                    }
                    S::Filter(q) => match s.scanner.tab {
                        PolicyTab::Passive => s.scanner.passive.set_filter(&q),
                        PolicyTab::Active => s.scanner.active.set_filter(&q),
                    },
                    S::ClearFilter => match s.scanner.tab {
                        PolicyTab::Passive => s.scanner.passive.clear_filter(),
                        PolicyTab::Active => s.scanner.active.clear_filter(),
                    },
                    S::Sort(col) => {
                        if s.scanner.tab == PolicyTab::Passive {
                            s.scanner.passive.sort_by(col);
                        }
                    }
                    S::Select(idx) => match s.scanner.tab {
                        PolicyTab::Passive => s.scanner.passive.select(idx),
                        PolicyTab::Active => s.scanner.active.select(idx),
                    },
                    S::ToggleRule(idx, on) => match s.scanner.tab {
                        PolicyTab::Passive => {
                            let _ = s.scanner.passive.set_enabled(idx, on);
                        }
                        PolicyTab::Active => {
                            let _ = s.scanner.active.set_enabled(idx, on);
                        }
                    },
                    S::SetThreshold(idx, thr) => match s.scanner.tab {
                        PolicyTab::Passive => {
                            let _ = s.scanner.passive.set_threshold(idx, &thr);
                        }
                        PolicyTab::Active => {
                            let _ = s.scanner.active.set_threshold(idx, &thr);
                        }
                    },
                    S::SetStrength(idx, strength) => {
                        if s.scanner.tab == PolicyTab::Active {
                            let _ = s.scanner.active.set_strength(idx, &strength);
                        }
                    }
                    S::BulkEnable(on) => match s.scanner.tab {
                        PolicyTab::Passive => {
                            let _ = s.scanner.passive.bulk_enabled(on);
                        }
                        PolicyTab::Active => {
                            let _ = s.scanner.active.bulk_enabled(on);
                        }
                    },
                    S::BulkThreshold(thr) => {
                        if s.scanner.tab == PolicyTab::Passive {
                            let _ = s.scanner.passive.bulk_threshold(&thr);
                        }
                    }
                    S::ProbeLocalEngine => {
                        s.engine_token = s.engine_token.saturating_add(1);
                        let token = s.engine_token;
                        let ext_zap = (!self.auto_scan.external_zap_url.trim().is_empty())
                            .then(|| self.auto_scan.external_zap_url.trim().to_owned());
                        let zap_key = self
                            .tasks
                            .first()
                            .and_then(|_| None::<String>)
                            .unwrap_or_default();
                        s.engine_busy = true;
                        return Task::perform(
                            crate::workers::run(move || {
                                use kibo::engine::rust_scanner::{
                                    EngineAdapter, RealEngineAdapter,
                                };
                                RealEngineAdapter::new(ext_zap, zap_key).probe()
                            }),
                            move |result| match result {
                                Ok(probe) => M::Settings(Event::Scanner(S::EngineStatusLoaded {
                                    token,
                                    probe,
                                })),
                                Err(err) => M::Settings(Event::Scanner(S::EngineStatusLoaded {
                                    token,
                                    probe: kibo::engine::rust_scanner::EngineProbe::Error(
                                        err.to_owned(),
                                    ),
                                })),
                            },
                        );
                    }
                    S::EngineStatusLoaded { token, probe } => {
                        if token != s.engine_token {
                            return Task::none();
                        }
                        s.engine_busy = false;
                        s.engine_session.apply_probe(probe);
                    }
                    S::CloseEngineStatus => {
                        s.engine_session.close();
                    }
                }
                return Task::none();
            }
            Event::HistoryFilter => {
                let focus = self.settings_event(Event::FocusMain(Tab::Proxy, 1));
                self.open_history_filter();
                self.popup = Some(crate::Popup::Filter);
                return focus;
            }
            Event::FocusMain(tab, page) => {
                if tab == Tab::Intruder {
                    self.tools.workspace.results = true;
                }
                self.go(tab, page);
                return Task::batch([
                    window::minimize(self.main_window, false),
                    window::gain_focus(self.main_window),
                ]);
            }
            Event::Defaults => {
                s.store.current = Preferences::default();
                s.notice = "Restored user defaults.".into();
            }
            Event::ExportRustUser => {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("Rust user settings", &["properties"])
                    .set_file_name("kibo-user-settings.properties")
                    .save_file()
                {
                    let msg = match self.export_rust_user_properties(&path) {
                        Ok(()) => "Saved editor, Inspector, Intercept startup, and task schedule settings.".into(),
                        Err(e) => format!("Could not export user settings. {e}"),
                    };
                    self.settings.notice = msg;
                }
            }
            Event::Export => {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("User settings", &["json"])
                    .set_file_name("kibo-settings.json")
                    .save_file()
                {
                    s.notice = match Store::export(&s.store.current, &path) {
                        Ok(()) => "User settings exported.".into(),
                        Err(e) => format!("Could not export settings. {e}"),
                    };
                }
            }
            Event::Import => {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("User settings", &["json", "properties"])
                    .add_filter("Rust user settings", &["properties"])
                    .pick_file()
                {
                    let last = self.settings.store.proxy.last_intercept;
                    let result = if path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("properties"))
                    {
                        self.import_rust_user_properties(&path, false)
                    } else {
                        Store::import(&path).map(|p| {
                            self.settings.store.current = p;
                            "User settings loaded.".into()
                        })
                    };
                    self.settings.notice =
                        result.unwrap_or_else(|e| format!("Could not load settings. {e}"));
                    // The remembered switch is local state, outside named presets.
                    if old == self.settings.store.current
                        && last != self.settings.store.proxy.last_intercept
                    {
                        self.settings.persist();
                    }
                }
            }
            Event::ProjectSettings(action) => {
                return self.project_settings_action(action, from_menu);
            }
            Event::ScopeFile(save) => {
                let result = if save {
                    let Some(path) = rfd::FileDialog::new()
                        .set_file_name("kibo-scope.json")
                        .save_file()
                    else {
                        return Task::none();
                    };
                    serde_json::to_vec_pretty(&self.project.scope)
                        .map_err(Into::into)
                        .and_then(|data| kibo::save_local(&path, &data))
                } else {
                    let Some(path) = rfd::FileDialog::new()
                        .add_filter("Project scope", &["json"])
                        .pick_file()
                    else {
                        return Task::none();
                    };
                    kibo::read_local(&path).and_then(|data| self.merge_scope(&data))
                };
                self.settings.notice = match result {
                    Ok(()) => if save {
                        "Project scope exported."
                    } else {
                        "Project scope merged."
                    }
                    .into(),
                    Err(e) => format!("Scope file error. {e}"),
                };
                if from_menu {
                    self.status.clone_from(&self.settings.notice);
                }
                return Task::none();
            }
            Event::SavePreset => {
                let name = s.name.trim();
                if name.is_empty()
                    || name.chars().count() > 80
                    || s.store.presets.contains_key(name)
                {
                    s.notice = "Choose a unique name of 1 to 80 characters.".into();
                    return Task::none();
                }
                s.store.presets.insert(name.into(), s.store.current.clone());
                s.name.clear();
                s.notice = "Saved current preferences.".into();
                s.persist();
            }
            Event::LoadPreset(name) => {
                if let Some(p) = s.store.presets.get(&name) {
                    s.store.current = p.clone();
                    s.notice = format!("Applied {name}");
                }
            }
            Event::DeletePreset(name) => {
                s.store.presets.remove(&name);
                s.notice = "Preset removed.".into();
                s.persist();
            }
        }
        if old != self.settings.store.current {
            if self.traffic.intercept.enabled
                && old.intercept_wait != self.settings.store.current.intercept_wait
            {
                self.settings.sync_local_intercept(true, &self.project);
            }
            self.apply_preferences(Some(&old));
            self.settings.persist();
        }
        if cfg!(windows)
            && old.merge_title != self.settings.store.current.merge_title
            && !self.projects.welcome
        {
            return window::toggle_decorations(self.main_window);
        }
        if from_menu && !self.settings.notice.is_empty() {
            self.status.clone_from(&self.settings.notice);
        }
        Task::none()
    }

    pub(crate) fn export_rust_user_properties(&self, path: &Path) -> kibo::Result<()> {
        rust_editor::save_with_tasks(
            path,
            &self.settings.store,
            &self.project.task_schedules,
            self.new_tasks_paused,
        )
    }

    pub(crate) fn import_rust_user_properties(
        &mut self,
        path: &Path,
        trusted: bool,
    ) -> kibo::Result<String> {
        let (mut message, task_props) =
            rust_editor::load_with_tasks(path, &mut self.settings.store)?;
        if let Some(paused) = task_props.new_tasks_paused
            && (trusted || paused)
        {
            self.new_tasks_paused = paused;
        }
        if let Some(mut schedules) = task_props.task_schedules {
            let had_enabled = schedules.iter().any(|entry| entry.enabled);
            if !trusted {
                for entry in &mut schedules {
                    entry.enabled = false;
                }
                if had_enabled {
                    message.push_str(
                        " Imported schedules are disabled until reviewed in Settings > Tasks.",
                    );
                }
            }
            self.project.task_schedules = schedules;
            self.mark_dirty();
        }
        Ok(message)
    }

    fn merge_scope(&mut self, data: &[u8]) -> kibo::Result<()> {
        use kibo::core::scope::Scope;
        let incoming: Scope = serde_json::from_slice(data)?;
        let mut merged = Scope::default();
        for rule in self.project.scope.rules().iter().chain(incoming.rules()) {
            merged.put(None, rule.clone())?;
        }
        if merged.rules() != self.project.scope.rules() {
            self.mark_dirty();
            self.project.scope = merged;
            self.reset_scope_editor();
        }
        Ok(())
    }
}

fn reset_scroll() -> Task<M> {
    operation::snap_to("settings-page", operation::RelativeOffset::START)
}
