#![cfg_attr(all(target_os = "windows", not(test)), windows_subsystem = "windows")]
mod chat;
mod comparer;
mod decoder;
mod discover;
mod drafts;
mod edit_menu;
mod extensions;
mod files;
mod frame_audit;
mod frames;
#[path = "../ui/hotkey_actions.rs"]
mod hotkey_actions;
mod map_compare;
mod menubar;
mod message_view;
mod outputs;
mod palette;
mod platform;
mod projects;
mod report;
#[path = "../desktop_resources.rs"]
mod resources;
mod search;
mod settings;
mod shell;
mod shortcuts;
#[cfg(test)]
mod tests;
mod tools;
mod traffic;
mod widgets;
mod workers;

use files::FileAction;
use iced::{Element, Subscription, Task, keyboard, widget::text_editor, window};
use kibo::{
    Project,
    dashboard::activity::{Activity, EventLog},
};
use projects::help;
use tools::Tools;
use traffic::Traffic;
use traffic::dock;
use widgets::*;

type View<'a> = Element<'a, Message>;

fn icon() -> Option<window::Icon> {
    static ICON: std::sync::LazyLock<Option<window::Icon>> = std::sync::LazyLock::new(|| {
        let png = image::load_from_memory(include_bytes!("../../assets/kibo_128.png"))
            .ok()?
            .to_rgba8();
        window::icon::from_rgba(png.into_raw(), 128, 128).ok()
    });
    ICON.clone()
}

fn user_home() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from)
}

/// Optional headless stdio MCP mode (`kibo --mcp-stdio <project.osrust> [--allow-http]`).
/// Hydrates saved HTTP/WS history, scanner issues, Organizer, scope, and
/// upstream proxies from the project and serves JSON-RPC over stdin/stdout.
fn maybe_run_mcp_stdio() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    let idx = args.iter().position(|a| a == "--mcp-stdio")?;
    let allow_http = args.iter().any(|a| a == "--allow-http");
    let project_path = match args.get(idx + 1) {
        Some(p) if !p.starts_with("--") => std::path::PathBuf::from(p),
        _ => {
            eprintln!("usage: kibo --mcp-stdio <project.osrust> [--allow-http]");
            return Some(2);
        }
    };
    let project = match kibo::Project::load(&project_path) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("failed to load project {}: {err}", project_path.display());
            return Some(1);
        }
    };
    let settings = std::sync::Arc::new(kibo::core::settings::Settings::default());
    let ctx = match kibo::core::suite_context::SuiteContext::new(settings) {
        Ok(c) => std::sync::Arc::new(c),
        Err(err) => {
            eprintln!("failed to initialize SuiteContext: {err}");
            return Some(1);
        }
    };
    kibo::mcp::mcp_server::hydrate_context_from_project(&ctx, &project);
    let bridge = std::sync::Arc::new(tools::mcp::bridge::DesktopMcpBridge::new(
        std::sync::Arc::clone(&ctx),
        project.scope.clone(),
    ));
    bridge.set_upstream_proxies(project.upstream_proxies.clone());
    bridge.set_organizer_items(project.organizer_items());
    bridge.set_allow_active_http(allow_http);
    let server = kibo::mcp::mcp_server::McpServer::new_offline(
        ctx,
        bridge as std::sync::Arc<dyn kibo::mcp::mcp_server::McpBridge>,
    );
    let headers = std::collections::HashMap::new();
    use std::io::{BufRead, Write};
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = server.dispatch(&line, &headers);
        if let Some(body) = reply.body {
            if writeln!(stdout, "{body}").is_err() || stdout.flush().is_err() {
                break;
            }
        }
    }
    Some(0)
}

fn main() -> iced::Result {
    // Chromium-style single-binary worker dispatch before initializing Iced or UI pools.
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("--extension-worker"))
    {
        std::process::exit(kibo::extensions::worker::worker_main());
    }
    if let Some(code) = kibo::intruder::sandbox::maybe_run_worker_host() {
        std::process::exit(code);
    }
    if let Some(code) = maybe_run_mcp_stdio() {
        std::process::exit(code);
    }
    outputs::initialize();
    iced_winit::set_frame_handler(frames::event);
    kibo::core::debug::install_uncaught_handler();
    let _workers = workers::initialize();
    iced::daemon(App::boot, App::update, App::window_view)
        .executor::<workers::DesktopExecutor>()
        // The window pacer already schedules redraws. Waiting on VSync again
        // can miss refresh slots on Windows. ICED_PRESENT_MODE can override it.
        .settings(iced::Settings {
            vsync: !cfg!(target_os = "windows"),
            ..Default::default()
        })
        .title(|app: &App, id| {
            if app.settings.id == Some(id) {
                return String::from("Settings");
            }
            if let Some(view) = app.map_windows.get(&id) {
                return view.title().into();
            }
            if app.traffic.site_window.as_ref().is_some_and(|w| w.id == id) {
                return String::from("Site map");
            }
            if app.traffic.frame_windows.contains_key(&id) {
                return String::from("WebSockets history");
            }
            if app.searches.contains_key(&id) {
                return String::from("Search");
            }
            if let Some(result) = app.tools.sequence.windows.get(&id) {
                return result.title.clone();
            }
            if let Some(window) = app.attack_runs.windows.get(&id) {
                return window.title.clone();
            }
            if let Some(win) = app.detached_tasks.get(&id) {
                return app.task_window_title(win.task_id);
            }
            app.comparisons
                .get(&id)
                .map_or_else(|| app.title(), |c| c.title.clone())
        })
        .subscription(App::subscription)
        .theme(|app: &App, _| app.settings.store.current.theme())
        .default_font(FACE)
        .scale_factor(|app, id| {
            if id == app.main_window && !app.projects.welcome {
                app.zoom
            } else {
                1.
            }
        })
        .run()
}

impl App {
    fn boot() -> (Self, Task<Message>) {
        if std::env::args_os().any(|arg| arg == "--frame-audit") {
            return Self::boot_frame_audit();
        }
        let mut app = Self::default();
        app.load_settings();
        app.tools.mcp.restore(app.settings.store.mcp);
        if let Some(err) = app.tools.mcp.error_message() {
            app.status = format!("MCP server error: {err}");
        }
        app.init_suite();
        if let Some(home) = user_home() {
            kibo::core::debug::keep_errors_on_disk(&home);
            if std::env::args_os().any(|arg| arg == "--debug") {
                kibo::core::debug::enable(&home, app.zoom);
            }
            app.freeze_watch =
                kibo::core::freeze_watch::FreezeWatch::start(home.join(".kibo")).ok();
        }
        app.settings.init_persistent_ca();
        app.traffic.intercept.enabled = app.settings.intercept_at_startup();
        if app.traffic.intercept.enabled {
            app.settings.remember_intercept(true);
        }
        app.projects.load_recent();
        let temporary = std::env::args_os().any(|arg| arg == "--temporary");
        let task = if temporary {
            app.open_workspace()
        } else {
            app.start_welcome()
        };
        (app, task)
    }

    /// Builds the shared suite context and session manager once so runtime
    /// tools send through the session hook and record exchanges in the traffic
    /// log (`SuiteContext`, `ctx.sessions()`).
    fn init_suite(&mut self) {
        let settings = std::sync::Arc::new(kibo::core::settings::Settings::default());
        let Ok(context) =
            kibo::core::suite_context::SuiteContext::new(std::sync::Arc::clone(&settings))
        else {
            return;
        };
        self.sessions = Some(std::sync::Arc::new(
            kibo::session::session_manager::SharedSessionManager::new(
                kibo::session::session_manager::SessionManager::default(),
                Some(settings),
            ),
        ));
        let context = std::sync::Arc::new(context);
        self.tools.mcp.attach_context(std::sync::Arc::clone(&context));
        self.suite = Some(context);
    }

    fn open_workspace(&mut self) -> Task<Message> {
        self.refresh_memory();
        self.settings.sync_proxy_runtime(&self.project);
        self.settings
            .sync_local_intercept(self.traffic.intercept.enabled, &self.project);
        self.settings.restore_listeners();
        self.settings.record_listener_events(&mut self.events);
        // Restoring listeners must respect the pause choice made in the project chooser.
        if !self.paused && self.settings.running_ports().next().is_some() {
            self.activate_live_passive_for_proxy();
        }
        self.show_workspace()
    }

    fn show_workspace(&mut self) -> Task<Message> {
        // Iced applies the app scale to the requested inner size. Keep the
        // outer workspace footprint stable when restoring a saved text size.
        #[cfg(target_os = "windows")]
        let platform_specific = window::settings::PlatformSpecific {
            undecorated_shadow: true,
            corner_preference: window::settings::platform::CornerPreference::Round,
            ..Default::default()
        };
        #[cfg(target_os = "linux")]
        let platform_specific = window::settings::PlatformSpecific {
            application_id: String::from("kibo"),
            ..Default::default()
        };
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        let platform_specific = window::settings::PlatformSpecific::default();

        let (main_window, open) = window::open(window::Settings {
            size: iced::Size::new(self.width / self.zoom, self.height / self.zoom),
            min_size: Some(iced::Size::new(850., 560.)),
            position: window::Position::SpecificWith(|_, screen| {
                iced::Point::new(
                    ((screen.width - 1280.) / 2.).max(0.),
                    ((screen.height - 800.) / 2.).max(0.),
                )
            }),
            icon: icon(),
            resizable: true,
            decorations: !self.settings.merged_title(),
            exit_on_close_request: false,
            platform_specific,
            ..Default::default()
        });
        self.main_window = main_window;
        self.maximized = false;
        open.map(|_| Message::Ignore)
            .chain(window::is_maximized(main_window).map(|m| Message::Window(Window::Maximized(m))))
            .chain(self.reveal_tool_tab())
    }
    fn window_view(&self, id: window::Id) -> View<'_> {
        let start = std::time::Instant::now();
        let content = if id == self.main_window && self.projects.welcome {
            self.project_chooser()
        } else if id == self.main_window
            && self
                .frame_audit
                .as_ref()
                .is_some_and(|a| a.setting.is_some())
        {
            iced::widget::column![
                self.settings_view(),
                iced::widget::text(&self.status).size(12)
            ]
            .height(iced::Fill)
            .into()
        } else if id == self.main_window {
            self.view()
        } else if self.settings.id == Some(id) {
            self.settings_view()
        } else if let Some(view) = self.map_windows.get(&id) {
            view.view(id)
        } else if let Some(view) = self.traffic.site_window.as_ref().filter(|w| w.id == id) {
            view.view(self)
        } else if let Some(history) = self.traffic.frame_windows.get(&id) {
            history.view(self, id)
        } else if let Some(search) = self.searches.get(&id) {
            search.view(&self.project)
        } else if self.attack_runs.windows.contains_key(&id) {
            return shortcuts::wrap(
                self.attack_window_view(id),
                id,
                &self.settings.store.current.hotkeys,
                false,
                false,
                None,
                None,
            );
        } else if let Some(result) = self.tools.sequence.windows.get(&id) {
            result.view(id)
        } else if let Some(win) = self.detached_tasks.get(&id) {
            return self.detached_task_view(id, win);
        } else if let Some(c) = self.comparisons.get(&id) {
            c.view(id, self.settings.store.current.dark)
        } else {
            iced::widget::space().into()
        };
        let view = shortcuts::wrap(
            self.project_overlay(id, self.scope_overlay(id, content)),
            id,
            &self.settings.store.current.hotkeys,
            id == self.main_window
                && matches!(
                    self.popup,
                    Some(
                        Popup::Draft(drafts::Dialog::Rename)
                            | Popup::ReviewName
                            | Popup::RenameTask(_)
                    )
                ),
            self.settings.project_settings_open(id)
                || (self.settings.id == Some(id) && self.settings.recording())
                || (id == self.main_window
                    && matches!(
                        self.popup,
                        Some(
                            Popup::Editor(_)
                                | Popup::Extension(_)
                                | Popup::DecoderHelp
                                | Popup::Decoded
                                | Popup::Menu(_)
                                | Popup::Intercept(traffic::intercept::Menu::LiveContext(_))
                        )
                    )),
            (id == self.main_window
                && self.popup.is_none()
                && !self.scope_modal(id)
                && !self.settings.project_settings_open(id)
                && !self.projects.welcome)
                .then_some(self),
            if id == self.main_window {
                self.shortcut_editor()
            } else {
                None
            },
        );
        if id == self.main_window {
            workers::record_view(start);
        }
        view
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TopTab {
    Builtin(Tab),
    Extension(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Tab {
    #[default]
    Dashboard,
    Target,
    Proxy,
    Intruder,
    Repeater,
    Collaborator,
    Sequencer,
    Decoder,
    Comparer,
    Logger,
    Organizer,
    Extensions,
    Mcp,
    Discover,
    Chat,
}
impl Tab {
    const ALL: [Self; 15] = [
        Self::Dashboard,
        Self::Target,
        Self::Proxy,
        Self::Intruder,
        Self::Repeater,
        Self::Collaborator,
        Self::Sequencer,
        Self::Decoder,
        Self::Comparer,
        Self::Logger,
        Self::Organizer,
        Self::Extensions,
        Self::Mcp,
        Self::Discover,
        Self::Chat,
    ];
    fn label(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::Target => "Target",
            Self::Proxy => "Proxy",
            Self::Intruder => "Intruder",
            Self::Repeater => "Repeater",
            Self::Collaborator => "Collaborator",
            Self::Sequencer => "Sequencer",
            Self::Decoder => "Decoder",
            Self::Comparer => "Comparer",
            Self::Logger => "Logger",
            Self::Organizer => "Organizer",
            Self::Extensions => "Extensions",
            Self::Mcp => "MCP",
            Self::Discover => "Discover",
            Self::Chat => "Agents",
        }
    }
    fn pages(self) -> &'static [&'static str] {
        match self {
            Self::Dashboard => &[
                "Summary",
                "Audit items",
                "Issues",
                "Event log",
                "Logger",
                "Audit log",
                "Live crawl view",
            ],
            Self::Target => &["Site map", "Scope", "Issues"],
            Self::Proxy => &[
                "Intercept",
                "HTTP history",
                "WebSockets history",
                "Match and replace",
                "Proxy settings",
            ],
            Self::Intruder | Self::Collaborator => &["1"],
            Self::Sequencer => &["Live capture", "Manual load", "Sequencer settings"],
            Self::Extensions => extensions::PAGES,
            Self::Discover => &["Getting started", "Roadmap"],
            _ => &[],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Popup {
    Help(help::Dialog),
    Extension(extensions::Dialog),
    Dock(dock::Dialog),
    Menu(menubar::Menu),
    Palette,
    About,
    ChooseProject,
    RenameProject,
    CopyProject,
    Report,
    Exit,
    Browser,
    ShowInBrowser,
    OutOfScopePrompt,
    Task,
    Live,
    Configuration,
    TaskFilter,
    TaskActions,
    RenameTask(u64),
    SiteMenu,
    ReviewMenu(usize),
    ReviewName,
    ReviewSearch,
    Archive(tools::archive::Dialog),
    Filter,
    Organizer(traffic::OrganizerDialog),
    Frames(traffic::FrameDialog),
    Draft(drafts::Dialog),
    Editor(edit_menu::Menu),
    HistoryNote(usize),
    HistoryHelp,
    Intercept(traffic::intercept::Menu),
    DecoderHelp,
    Decoded,
    Export,
    SaveItems(bool),
    TableLayout,
    CustomColumn,
    Logger,
    Message(bool),
    MessageOptions(bool),
    Project,
}
#[derive(Clone, Copy, Debug)]
enum Window {
    Minimize,
    Maximize,
    Maximized(bool),
    Exit,
    Drag,
    Resize(window::Direction),
}

#[derive(Clone, Debug)]
enum Message {
    Select(Tab),
    TabDragStart(TopTab),
    TabDragHover(TopTab),
    TabDragEnd,
    Extension(extensions::Event),
    ScrollTabs(f32),
    Mcp(tools::mcp::Event),
    Page(usize),
    Go(Tab, usize),
    Toggle(Popup),
    Dismiss,
    CommitTabName,
    ContextPoint(window::Id, iced::Point),
    EditMenu(edit_menu::Command),
    MenuFocus(menubar::Menu),
    Window(Window),
    Resized(window::Id, iced::Size),
    Key(window::Id, keyboard::Event),
    Hotkey(window::Id, Box<Message>),
    Close(window::Id),
    Comparer(comparer::Event),
    Decoder(decoder::Event),
    Comparison(window::Id, comparer::WindowEvent),
    SettingsPointer(iced::Point),
    CompareMaps,
    Map(window::Id, map_compare::Event),
    OpenSearch,
    OpenSiteWindow,
    SiteWindow(window::Id, Box<Message>),
    OpenFrameWindow,
    FrameWindow(window::Id, Box<Message>),
    SearchWindow(window::Id, search::Event),
    RefreshSearch,
    File(FileAction),
    ProjectSave(files::SaveEvent),
    AutoSaveTick,
    AutoSaveFinished {
        path: std::path::PathBuf,
        revision: u64,
        result: std::result::Result<(), String>,
    },
    ProjectSettingsSaved(String),
    ProjectSettingsLoaded(settings::ProjectSettingsLoadResult),
    ProjectOpen(files::OpenEvent),
    TrafficImport(std::result::Result<Option<files::OpenedProject>, String>),
    Project(projects::Event),
    Help(help::Event),
    Scale(u16),
    Backup(projects::backup::Event),
    Report(report::Event),
    Settings(settings::Event),
    OpenListener(u16),
    OpenListenerCertificate(u16),
    LaunchProxiedBrowser(u16),
    LaunchProxiedUrl(u16, String),
    PromptInstallBrowser,
    ConfirmInstallBrowser,
    DismissInstallBrowser,
    CancelInstallBrowser,
    CloseBrowserSession,
    CloseOsBrowserSession(u64),
    PumpBrowserEvents,
    BrowserNotification {
        session_id: kibo::spider::cdp::BrowserSessionId,
        method: String,
        detail: String,
    },
    OutOfScopePrompt {
        stop: Option<bool>,
        remember: Option<bool>,
    },
    ListenerTick,
    DiagnosticBeat,
    AuditFrame,
    HistoryBatch(u64, Result<traffic::index::Batch, &'static str>),
    DocumentReady(
        usize,
        u64,
        usize,
        Result<message_view::Prepared, &'static str>,
    ),
    InspectorReady(u64, Result<traffic::PreparedFields, &'static str>),
    ExportFinished(std::result::Result<String, String>),
    SavedAttackLoaded(
        std::path::PathBuf,
        std::result::Result<kibo::intruder::attack_file::SavedAttack, String>,
    ),
    Palette(String),
    Guide,
    Resource(discover::Resource),
    Search(String),
    TaskSearch(String),
    Pause,
    Review,
    Traffic(traffic::Event),
    Pane(bool, message_view::Action),
    Tool(tools::Event),
    AttackRun(iced::window::Id, tools::attack_results::Event),
    AttackPump,
    IntruderToRepeater,
    IntruderCopyConfig(Option<usize>),
    ReopenAttack(usize),
    Archive(tools::archive::Event),
    Sequence(tools::sequence::Action),
    Chat(chat::Action),
    ChatDockAnimTick,
    Copy(String),
    ClearEvents,
    Dock(dock::Event),
    ErrorsOnly(bool),
    Edit(usize, text_editor::Action),
    NewDraft(String),
    Draft(usize),
    DraftPointer(iced::Point),
    DraftAction(drafts::Event),
    FindDraft,
    TaskFilter(u8),
    Task(TaskEvent),
    Wizard(WizardEvent),
    Session(SessionEvent),
    ScanSeedChanged(String),
    ScanModeSelected(kibo::engine::rust_scanner::ScanMode),
    ScanExternalUrlChanged(String),
    #[cfg(test)]
    StartAutoScan,
    TogglePauseAutoScan,
    CancelAutoScan,
    AutoScanPump,
    PassiveAuditFinished {
        epoch: u64,
        checked: usize,
        issues: PassiveBatch,
    },
    Ignore,
}

#[derive(Clone)]
pub(crate) struct PassiveBatch(pub(crate) Vec<kibo::Issue>);

impl std::fmt::Debug for PassiveBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PassiveBatch").field(&self.0.len()).finish()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DecodedPageImage {
    pub(crate) size: [usize; 2],
    pub(crate) rgba: Vec<u8>,
    pub(crate) raw_image: std::sync::Arc<kibo::dashboard::page_image::ColorImage>,
}

#[derive(Clone, Debug)]
pub(crate) struct StoredPageShot {
    pub(crate) url: String,
    pub(crate) title: String,
    pub(crate) css_width: usize,
    pub(crate) pages: usize,
    pub(crate) live: bool,
    pub(crate) png: Vec<u8>,
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub(crate) struct TaskUiState {
    pub(crate) selected_site: Option<String>,
    searches: std::collections::HashMap<usize, String>,
    pub(crate) errors_only: bool,
    // Row positions change on every insertion and filter update.
    selected_event: Option<(String, String)>,
    cleared_at: Option<std::time::SystemTime>,
    pub(crate) selected_issue: Option<usize>,
    pub(crate) selected_audit_row: Option<usize>,
}

#[derive(Clone, Debug)]
pub(crate) enum TaskEvent {
    Select(u64),
    SelectSite(Option<String>),
    SelectTaskSite(u64, Option<String>),
    ImportRuleProgress(u64),
    RuleProgressReady(u64, u64, Result<String, String>),
    SelectLogEvent(u64, String, String),
    SelectAuditRow(u64, usize),
    ClearTaskLog(u64),
    DetachedSearch(window::Id, usize, String),
    DetachedErrors(window::Id, bool),
    DetachedFinding(window::Id, traffic::issues::Action),
    DetachedHistory(window::Id, usize),
    DetachedOffset(window::Id, usize),
    DetachedSort(window::Id, traffic::Field),
    DetachedDialog(window::Id, Box<Message>),
    AdvanceSchedule(chrono::NaiveDateTime),
    SkipSite(u64, String),
    ChooseGraphFace(kibo::dashboard::crawl_graph::Face),
    StorePageShot {
        task_id: u64,
        site: Option<String>,
        url: String,
        title: String,
        pages: usize,
        png: Vec<u8>,
        live: bool,
    },
    PageImageReady {
        token: u64,
        task_id: u64,
        site: Option<String>,
        url: String,
        title: String,
        pages: usize,
        live: bool,
        css_width: usize,
        result: Option<DecodedPageImage>,
    },
    TogglePause(u64),
    ToggleFacet(usize),
    OpenActions(u64),
    Detach(u64),
    Reattach(window::Id),
    ReattachTask(u64),
    FocusDetached(u64),
    StartRename(u64),
    RenameDraft(String),
    CommitRename(u64),
    InlineRename(u64, String),
    Delete(u64),
    DetachedPage(window::Id, usize),
    LiveTitle(String),
    LiveKind(bool),
    LiveToolProxy(bool),
    LiveToolRepeater(bool),
    LiveToolIntruder(bool),
    LiveScope(u8),
    LiveCustomScope(String),
    LiveConfig(String),
    LiveDedupe(bool),
    LivePool(String),
    CreateLiveTask,
}

#[derive(Clone, Debug)]
pub(crate) enum WizardEvent {
    ChooseKind(kibo::dashboard::new_scan_wizard::ScanKind),
    Step(kibo::dashboard::new_scan_wizard::WizardStep),
    BaseUrlChanged(String),
    EndpointSearch(String),
    PickApiFile,
    #[cfg(test)]
    LoadApiText(String, String),
    ApiParsed(Result<kibo::dashboard::api_details_panel::ApiDetailsPanel, String>),
    ClearApiDefinition,
    SelectPreset(String),
    MaxDepth(String),
    MaxLocations(String),
    MaxRequests(String),
    CrawlTimeout(String),
    AuditTimeout(String),
    LoadSavedPreset(String),
    PresetNameInput(String),
    RequestSavePreset,
    ConfirmReplacePreset,
    CancelReplacePreset,
    Isolated(bool),
    PerSite(bool),
    ResourcePool(String),
    Cancel,
    Confirm,
}

#[derive(Clone)]
pub(crate) struct ScanWizardUi {
    pub(crate) draft: kibo::dashboard::new_scan_wizard::NewScanWizard,
    pub(crate) endpoint_search: String,
    pub(crate) preset_name_input: String,
    pub(crate) saved_presets: Vec<String>,
    pub(crate) selected_preset: Option<String>,
    pub(crate) store_dir: Option<std::path::PathBuf>,
    pub(crate) error: Option<String>,
    pub(crate) notice: Option<String>,
}

impl Default for ScanWizardUi {
    fn default() -> Self {
        let mut draft = kibo::dashboard::new_scan_wizard::NewScanWizard::default();
        draft.choose_kind(kibo::dashboard::new_scan_wizard::ScanKind::CrawlAndAudit);
        draft.web_config.select_preset("Balanced");
        draft.api_config.select_preset("Balanced");
        Self {
            draft,
            endpoint_search: String::new(),
            preset_name_input: String::new(),
            saved_presets: Vec::new(),
            selected_preset: None,
            store_dir: None,
            error: None,
            notice: None,
        }
    }
}

#[derive(Clone)]
pub(crate) enum SessionEvent {
    ProfileLabel(String),
    Owner(String),
    LoggedInText(String),
    StatusCode(String),
    ResponseBody(String),
    CheckedAt(String),
    Secrets(String),
    AssignProfile(u64),
    RunSimulatedCheck(u64),
    SimulatedResult(
        u64,
        std::sync::Arc<()>,
        Result<kibo::engine::scan_auth::SessionCheckOutcome, String>,
    ),
}

impl std::fmt::Debug for SessionEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionEvent([REDACTED])")
    }
}

#[derive(zeroize::ZeroizeOnDrop)]
pub(crate) struct SessionCheckForm {
    pub(crate) profile_label: String,
    pub(crate) owner: String,
    pub(crate) logged_in_text: String,
    pub(crate) status_input: String,
    pub(crate) response_input: String,
    pub(crate) checked_at: String,
    pub(crate) secrets_input: String,
    pub(crate) error: Option<String>,
}

impl Default for SessionCheckForm {
    fn default() -> Self {
        Self {
            profile_label: String::new(),
            owner: String::new(),
            logged_in_text: String::new(),
            status_input: "200".into(),
            response_input: String::new(),
            checked_at: String::new(),
            secrets_input: String::new(),
            error: None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DetachedTaskWindow {
    pub(crate) task_id: u64,
    pub(crate) page: usize,
    pub(crate) title_draft: String,
    findings: traffic::issues::Browser,
    history_row: Option<usize>,
    offset: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct LiveTaskForm {
    pub(crate) spec: kibo::core::scan_task::LiveTaskSpec,
    pub(crate) scope_mode: u8,
    pub(crate) custom_scope: String,
    pub(crate) error: Option<String>,
}

impl Default for LiveTaskForm {
    fn default() -> Self {
        Self {
            spec: kibo::core::scan_task::LiveTaskSpec::default(),
            scope_mode: 0,
            custom_scope: String::new(),
            error: None,
        }
    }
}

pub(crate) enum BrowserInstallPhase {
    Idle,
    Confirm {
        port: Option<u16>,
        url: Option<String>,
    },
    Downloading {
        port: Option<u16>,
        url: Option<String>,
        step: String,
        fraction: f32,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    },
}

pub(crate) struct AutoScanState {
    locations: std::collections::HashMap<String, std::collections::HashSet<String>>,
    pub(crate) task_id: Option<u64>,
    pub(crate) run_id: Option<u64>,
    pub(crate) seed_url: String,
    pub(crate) mode: kibo::engine::rust_scanner::ScanMode,
    pub(crate) external_zap_url: String,
    pub(crate) handle: Option<kibo::engine::rust_scanner::LiveScanHandle>,
    pub(crate) progress: Option<kibo::engine::rust_scanner::ScanProgress>,
    pub(crate) error: Option<String>,
    pub(crate) logs: Vec<String>,
}

impl Default for AutoScanState {
    fn default() -> Self {
        Self {
            locations: Default::default(),
            task_id: None,
            run_id: None,
            seed_url: String::new(),
            mode: kibo::engine::rust_scanner::ScanMode::CrawlAndAudit,
            external_zap_url: String::new(),
            handle: None,
            progress: None,
            error: None,
            logs: Vec::new(),
        }
    }
}

impl AutoScanState {
    pub(crate) fn is_running(&self) -> bool {
        self.handle.is_some()
    }

    pub(crate) fn is_paused(&self) -> bool {
        self.handle
            .as_ref()
            .is_some_and(kibo::engine::rust_scanner::LiveScanHandle::is_paused)
    }
}

enum BrowserInstallUpdate {
    Progress { step: String, fraction: f32 },
    Finished(Result<(), String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChatDockMode {
    Full,
    Docked,
    Hidden,
}

#[derive(Debug, Clone, Copy)]
struct ChatDockAnim {
    from_frac: f32,
    to_frac: f32,
    started: std::time::Instant,
    duration: std::time::Duration,
}

impl ChatDockAnim {
    const DURATION_MS: u64 = 280;

    fn progress_at(&self, now: std::time::Instant) -> f32 {
        let dur = self.duration.as_secs_f32();
        if dur <= 0.0 {
            return 1.0;
        }
        (now.saturating_duration_since(self.started).as_secs_f32() / dur).clamp(0.0, 1.0)
    }

    fn eased_at(&self, now: std::time::Instant) -> f32 {
        let t = self.progress_at(now);
        // Smooth cubic ease-out: fast start, gentle deceleration into the slot.
        1.0 - (1.0 - t).powi(3)
    }

    fn frac_at(&self, now: std::time::Instant) -> f32 {
        let e = self.eased_at(now);
        (self.from_frac + (self.to_frac - self.from_frac) * e).clamp(0.0, 1.0)
    }

    fn is_done(&self, now: std::time::Instant) -> bool {
        self.progress_at(now) >= 1.0
    }
}

struct App {
    frame_audit: Option<frame_audit::Audit>,
    settings: settings::Settings,
    freeze_watch: Option<kibo::core::freeze_watch::FreezeWatch>,
    /// The shared suite context (traffic log, stores) and session manager the
    /// runtime tools use, built once at boot (`ctx.sessions()`, `ctx.trafficLog()`).
    suite: Option<std::sync::Arc<kibo::core::suite_context::SuiteContext>>,
    sessions: Option<std::sync::Arc<kibo::session::session_manager::SharedSessionManager>>,
    main_window: window::Id,
    maximized: bool,
    comparer: comparer::Shelf,
    extensions: extensions::State,
    decoder: decoder::Pipeline,
    comparisons: std::collections::HashMap<window::Id, comparer::Comparison>,
    searches: std::collections::HashMap<window::Id, search::Window>,
    map_windows: std::collections::HashMap<window::Id, map_compare::Window>,
    projects: projects::State,
    project_file_phase: files::ProjectFilePhase,
    auto_saving: bool,
    auto_save_exiting: bool,
    report: Option<Box<report::Wizard>>,
    project: Project,
    name: String,
    dirty: bool,
    project_revision: u64,
    project_epoch: u64,
    tab: Tab,
    active_extension_tab: Option<String>,
    tab_order: Vec<TopTab>,
    dragging_tab: Option<TopTab>,
    pages: [usize; Tab::ALL.len()],
    status: String,
    events: EventLog,
    dock: dock::State,
    chat_dock_anim: Option<ChatDockAnim>,
    errors_only: bool,
    popup: Option<Popup>,
    show_in_browser_url: String,
    browser_window: kibo::spider::cdp::BrowserWindowTracker,
    browser_events_rx:
        Option<std::sync::mpsc::Receiver<(kibo::spider::cdp::BrowserSessionId, String, String)>>,
    os_browser_sessions: Vec<kibo::proxy::embedded_browser::BrowserSessionInfo>,
    browser_install: BrowserInstallPhase,
    browser_install_rx: Option<std::sync::mpsc::Receiver<BrowserInstallUpdate>>,
    last_browser_error: Option<String>,
    out_of_scope_remember: bool,
    context_point: iced::Point,
    palette: String,
    palette_index: usize,
    zoom: f32,
    width: f32,
    height: f32,
    search: String,
    task_search: String,
    paused: bool,
    task_filter: u8,
    task_facets: [bool; 5],
    tasks: Vec<kibo::core::scan_task::DashboardTask>,
    selected_task: Option<u64>,
    selected_site: Option<String>,
    task_ui_state: std::collections::HashMap<u64, TaskUiState>,
    resource_allocator: kibo::core::resource_pool::ResourceAllocator,
    task_scheduler: kibo::core::task_schedule::TaskScheduler,
    scan_gate: kibo::engine::scan_gate::ScanGate,
    new_tasks_paused: bool,
    crawl_graph: kibo::dashboard::crawl_graph::CrawlGraph,
    rule_import: Option<(u64, u64)>,
    page_image_gen: u64,
    page_decode_failed: bool,
    page_image_handle: Option<iced::widget::image::Handle>,
    site_shots: std::collections::HashMap<(u64, Option<String>), std::sync::Arc<StoredPageShot>>,
    action_task: Option<u64>,
    task_rename: String,
    live_task_form: LiveTaskForm,
    scan_wizard: ScanWizardUi,
    session_form: SessionCheckForm,
    session_runs: std::collections::HashMap<u64, std::sync::Arc<()>>,
    detached_tasks: std::collections::HashMap<window::Id, DetachedTaskWindow>,
    auto_scan: AutoScanState,
    traffic: Traffic,
    panes: [message_view::Pane; 2],
    chat: chat::State,
    tools: Tools,
    attack_runs: tools::attack_results::AttackRuns,
    /// An attack waiting to start once the current update finishes.
    pending_attack: Option<kibo::intruder::AttackTab>,
    /// The file the project was saved to, when it has one.
    pub(crate) project_file: Option<std::path::PathBuf>,
    draft: usize,
    drafts: drafts::Tabs,
    editors: [text_editor::Content; 2],
}

fn next_project_epoch() -> u64 {
    static NEXT_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT_EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl Default for App {
    fn default() -> Self {
        Self {
            frame_audit: None,
            settings: Default::default(),
            freeze_watch: None,
            suite: None,
            sessions: None,
            main_window: window::Id::unique(),
            maximized: false,
            comparer: Default::default(),
            extensions: Default::default(),
            decoder: Default::default(),
            comparisons: Default::default(),
            searches: Default::default(),
            map_windows: Default::default(),
            projects: Default::default(),
            project_file_phase: Default::default(),
            auto_saving: false,
            auto_save_exiting: false,
            report: None,
            project: Project::default(),
            name: "Temporary Project".into(),
            dirty: false,
            project_revision: 0,
            project_epoch: next_project_epoch(),
            tab: Tab::Dashboard,
            active_extension_tab: None,
            tab_order: Tab::ALL.into_iter().map(TopTab::Builtin).collect(),
            dragging_tab: None,
            pages: [0; Tab::ALL.len()],
            status: String::new(),
            events: EventLog::default(),
            dock: dock::State::default(),
            chat_dock_anim: None,
            errors_only: false,
            popup: None,
            show_in_browser_url: String::new(),
            browser_window: kibo::spider::cdp::BrowserWindowTracker::default(),
            browser_events_rx: None,
            os_browser_sessions: Vec::new(),
            browser_install: BrowserInstallPhase::Idle,
            browser_install_rx: None,
            last_browser_error: None,
            out_of_scope_remember: false,
            context_point: iced::Point::ORIGIN,
            palette: String::new(),
            palette_index: 0,
            zoom: 1.,
            width: 1280.,
            height: 800.,
            search: String::new(),
            task_search: String::new(),
            paused: false,
            task_filter: 0,
            task_facets: [true; 5],
            tasks: vec![kibo::core::scan_task::DashboardTask::default()],
            selected_task: Some(1),
            selected_site: None,
            task_ui_state: std::collections::HashMap::new(),
            resource_allocator: kibo::core::resource_pool::ResourceAllocator::default(),
            task_scheduler: kibo::core::task_schedule::TaskScheduler::new(
                chrono::Local::now().naive_local(),
            ),
            scan_gate: kibo::engine::scan_gate::ScanGate::default(),
            new_tasks_paused: false,
            crawl_graph: kibo::dashboard::crawl_graph::CrawlGraph::default(),
            rule_import: None,
            page_image_gen: 0,
            page_decode_failed: false,
            page_image_handle: None,
            site_shots: std::collections::HashMap::new(),
            action_task: None,
            task_rename: String::new(),
            live_task_form: LiveTaskForm::default(),
            scan_wizard: ScanWizardUi::default(),
            session_form: SessionCheckForm::default(),
            session_runs: Default::default(),
            detached_tasks: Default::default(),
            auto_scan: AutoScanState::default(),
            traffic: Traffic::default(),
            panes: Default::default(),
            chat: Default::default(),
            tools: Tools::default(),
            attack_runs: Default::default(),
            pending_attack: None,
            project_file: None,
            draft: 0,
            drafts: Default::default(),
            editors: Default::default(),
        }
    }
}

pub(crate) fn record_dirty(dirty: &mut bool, revision: &mut u64) {
    *dirty = true;
    *revision = revision.wrapping_add(1);
}

impl App {
    fn title(&self) -> String {
        if self.projects.welcome {
            return format!("Kibo {} - Select project", env!("CARGO_PKG_VERSION"));
        }
        format!(
            "Kibo {} - {}{}",
            env!("CARGO_PKG_VERSION"),
            self.name,
            if self.dirty { " *" } else { "" }
        )
    }
    pub(crate) fn mark_dirty(&mut self) {
        self.traffic.index.invalidate();
        if let Some(view) = &mut self.traffic.site_window {
            view.invalidate();
        }
        record_dirty(&mut self.dirty, &mut self.project_revision);
    }

    pub(crate) fn mark_dirty_if(&mut self, changed: bool) {
        if changed {
            self.mark_dirty();
        }
    }

    fn page(&self) -> usize {
        self.pages[self.tab as usize]
    }
    pub(crate) fn sync_extension_tabs(&mut self) {
        let active_exts = self.extensions.top_level_tabs();
        self.tab_order.retain(|item| match item {
            TopTab::Builtin(_) => true,
            TopTab::Extension(id) => active_exts.iter().any(|(eid, _)| eid == id),
        });
        for (ext_id, _) in &active_exts {
            let entry = TopTab::Extension(ext_id.clone());
            if !self.tab_order.contains(&entry) {
                self.tab_order.push(entry);
            }
        }
        if let Some(active_id) = &self.active_extension_tab
            && !active_exts.iter().any(|(eid, _)| eid == active_id)
        {
            self.active_extension_tab = None;
        }
        if let Some(TopTab::Extension(drag_id)) = &self.dragging_tab
            && !active_exts.iter().any(|(eid, _)| eid == drag_id)
        {
            self.dragging_tab = None;
        }
    }

    fn move_top_tab(&mut self, dragged: &TopTab, target: &TopTab) {
        if dragged == target {
            return;
        }
        let Some(from) = self.tab_order.iter().position(|t| t == dragged) else {
            return;
        };
        let Some(to) = self.tab_order.iter().position(|t| t == target) else {
            return;
        };
        if from != to {
            let item = self.tab_order.remove(from);
            self.tab_order.insert(to, item);
        }
    }

    fn go(&mut self, tab: Tab, page: usize) {
        self.active_extension_tab = None;
        if self.intercept_page() {
            self.traffic.intercept.pending_paste = None;
        }
        if self.tab == Tab::Repeater && tab != Tab::Repeater {
            self.cancel_draft_paste();
        }
        if self.tab == Tab::Decoder && tab != Tab::Decoder {
            self.decoder.cancel_paste();
        }
        if tab != Tab::Logger {
            self.traffic.inspect = None;
        }
        if self.tab == Tab::Dashboard
            && tab != Tab::Dashboard
            && let Some(id) = self.selected_task
        {
            let issue = self.dashboard_issue_selection();
            self.task_ui_state.entry(id).or_default().selected_issue = issue;
        }
        if self.tab != Tab::Dashboard && tab == Tab::Dashboard {
            let issue = self
                .selected_task
                .and_then(|id| self.task_ui_state.get(&id))
                .and_then(|state| state.selected_issue);
            self.restore_dashboard_issue(issue);
        }
        self.reset_history_selection();
        self.switch_history_search(tab);
        if tab == Tab::Collaborator || self.tab == Tab::Collaborator {
            self.reset_interaction_rows(tab);
        }
        if tab == Tab::Dashboard {
            self.search = self
                .active_selected_task()
                .and_then(|task| self.task_ui_state.get(&task.id))
                .and_then(|state| state.searches.get(&page))
                .cloned()
                .unwrap_or_default();
        }
        if tab == Tab::Chat && self.tab != Tab::Chat {
            self.chat.previous = self.tab;
        }
        self.tab = tab;
        self.pages[tab as usize] = page;
        self.traffic.offset = 0;
        self.reset_table_scroll();
        self.popup = None;
        self.ensure_repeater_start_tab();
        if self.tab == Tab::Dashboard {
            self.sync_crawl_graph_activity();
        }
    }
    fn reveal_tool_tab(&self) -> Task<Message> {
        use iced::widget::operation;
        let x = match self.tab {
            Tab::Dashboard | Tab::Target => 0.,
            Tab::Extensions | Tab::Mcp | Tab::Discover | Tab::Chat => 1.,
            tab => tab as usize as f32 / (Tab::ALL.len() - 1) as f32,
        };
        operation::snap_to("tool-tabs", operation::RelativeOffset { x, y: 0. })
    }

    fn chat_dock_mode(tab: Tab, dock: bool) -> ChatDockMode {
        if tab == Tab::Chat {
            ChatDockMode::Full
        } else if dock {
            ChatDockMode::Docked
        } else {
            ChatDockMode::Hidden
        }
    }

    fn chat_dock_target_width(width: f32) -> f32 {
        (width * 0.32).clamp(360., 520.).min(width.max(1.))
    }

    fn chat_dock_target_frac(width: f32) -> f32 {
        let w = width.max(1.0);
        (Self::chat_dock_target_width(w) / w).clamp(0.15, 0.85)
    }

    fn chat_dock_width_for(&self, width: f32) -> Option<f32> {
        if let Some(anim) = self.chat_dock_anim {
            let frac = anim.frac_at(std::time::Instant::now());
            return Some((width * frac).clamp(0.0, width));
        }
        if self.chat.dock && self.tab != Tab::Chat {
            Some(Self::chat_dock_target_width(width))
        } else {
            None
        }
    }

    fn tick_chat_dock_anim(&mut self) {
        if let Some(anim) = self.chat_dock_anim
            && anim.is_done(std::time::Instant::now())
        {
            self.chat_dock_anim = None;
        }
    }

    fn sync_chat_dock_anim(&mut self, prev_tab: Tab, prev_dock: bool) {
        let prev_mode = Self::chat_dock_mode(prev_tab, prev_dock);
        let next_mode = Self::chat_dock_mode(self.tab, self.chat.dock);
        if prev_mode == next_mode {
            return;
        }
        // Only animate split-view transitions involving the docked chat pane
        // (Full <-> Docked and Hidden <-> Docked); keep plain Full <-> Hidden tab clicks instant.
        let should_animate = matches!(
            (prev_mode, next_mode),
            (ChatDockMode::Full, ChatDockMode::Docked)
                | (ChatDockMode::Docked, ChatDockMode::Full)
                | (ChatDockMode::Hidden, ChatDockMode::Docked)
                | (ChatDockMode::Docked, ChatDockMode::Hidden)
        );
        if !should_animate {
            self.chat_dock_anim = None;
            return;
        }
        let now = std::time::Instant::now();
        let dock_frac = Self::chat_dock_target_frac(self.width);
        let mode_frac = |mode: ChatDockMode| match mode {
            ChatDockMode::Full => 1.0,
            ChatDockMode::Docked => dock_frac,
            ChatDockMode::Hidden => 0.0,
        };
        let from_frac = self
            .chat_dock_anim
            .map_or_else(|| mode_frac(prev_mode), |a| a.frac_at(now));
        let to_frac = mode_frac(next_mode);
        self.chat_dock_anim = Some(ChatDockAnim {
            from_frac,
            to_frac,
            started: now,
            duration: std::time::Duration::from_millis(ChatDockAnim::DURATION_MS),
        });
    }

    fn subscription(&self) -> Subscription<Message> {
        if self.frame_audit.is_some() {
            return Subscription::batch([
                window::frames().map(|_| Message::AuditFrame),
                window::close_requests().map(Message::Close),
                window::resize_events().map(|(id, size)| Message::Resized(id, size)),
            ]);
        }
        let freeze = if self.freeze_watch.is_some() {
            iced::time::every(std::time::Duration::from_millis(
                kibo::core::freeze_watch::BEAT_MS,
            ))
            .map(|_| Message::DiagnosticBeat)
        } else {
            Subscription::none()
        };
        Subscription::batch([
            self.chat_notice_timer(),
            if self.chat_dock_anim.is_some() {
                window::frames().map(|_| Message::ChatDockAnimTick)
            } else {
                Subscription::none()
            },
            self.search_subscription(),
            self.listener_subscription(),
            self.repeater_subscription(),
            self.browser_subscription(),
            self.auto_scan_subscription(),
            self.tasks_schedule_subscription(),
            self.tools.mcp.subscription(self.tab == Tab::Mcp),
            self.extensions.subscription(),
            self.live_capture_subscription(),
            // The Collaborator panel pulls session arrivals and status on a
            // timer while a registration or poll loop is up (legacy uses
            // listener callbacks with invokeLater).
            if self.tools.collaborator.session.is_running() || self.tools.collaborator.registering {
                iced::time::every(std::time::Duration::from_secs(1))
                    .map(|_| Message::Tool(tools::Event::Collab(tools::collaborator::Event::Tick)))
            } else {
                Subscription::none()
            },
            self.attack_runs.subscription(),
            self.footer_subscription(),
            self.auto_save_timer(),
            self.backup_timer(),
            freeze,
            if self.dragging_tab.is_some() {
                iced::event::listen_with(|event, _, _| match event {
                    iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
                        iced::mouse::Button::Left,
                    )) => Some(Message::TabDragEnd),
                    _ => None,
                })
            } else {
                Subscription::none()
            },
            window::close_requests().map(Message::Close),
            window::resize_events().map(|(id, size)| Message::Resized(id, size)),
        ])
    }
    fn update(&mut self, message: Message) -> Task<Message> {
        let start = std::time::Instant::now();
        let _beat = self.freeze_watch.as_ref().and_then(|fw| fw.heartbeat());
        let selection = self.selected_task;
        let configuring = self.popup == Some(Popup::Configuration);
        let prev_tab = self.tab;
        let prev_dock = self.chat.dock;
        let task = match message {
            Message::Decoder(
                event @ (decoder::Event::Ready(..)
                | decoder::Event::Copied(..)
                | decoder::Event::Converted(..)),
            ) => self.decoder_event(event),
            Message::AuditFrame => self.advance_frame_audit(),
            Message::ChatDockAnimTick => {
                self.tick_chat_dock_anim();
                Task::none()
            }
            Message::DiagnosticBeat => Task::none(),
            Message::DocumentReady(side, token, columns, result) => {
                let outcome = match side {
                    0 | 1 => self.panes[side].prepared(token, columns, result),
                    _ => self.prepared_live_pane(side, token, columns, result),
                };
                if let Err(error) = outcome {
                    self.status = error.into();
                }
                Task::none()
            }
            Message::InspectorReady(token, result) => {
                if let Err(error) = self.inspector_prepared(token, result) {
                    self.status = error.into();
                }
                Task::none()
            }
            Message::SiteWindow(id, event) => {
                if let Some(view) = self.traffic.site_window.as_mut().filter(|w| w.id == id) {
                    view.update(*event, &self.project, &mut self.status)
                } else {
                    Task::none()
                }
            }
            Message::HistoryBatch(id, result) => self.accept_history_batch(id, result),
            other => self.update_inner(other),
        };
        self.sync_chat_dock_anim(prev_tab, prev_dock);
        let open = self.popup == Some(Popup::Configuration);
        if selection != self.selected_task || configuring != open {
            // The fixture and secret input are private to this editing session.
            self.session_form = SessionCheckForm::default();
            if open && let Some(task) = self.active_selected_task() {
                let label = task.session.profile_label.clone().unwrap_or_default();
                let owner = task.session.owner.clone().unwrap_or_default();
                self.session_form.profile_label = label;
                self.session_form.owner = owner;
            }
        }
        let task = match self.decoder.schedule(&self.project) {
            Some(work) => Task::batch([task, work]),
            None => task,
        };
        let extra = match (
            self.try_schedule_history_batch(),
            self.try_schedule_inspector(),
        ) {
            (None, None) => None,
            (Some(a), None) | (None, Some(a)) => Some(a),
            (Some(a), Some(b)) => Some(Task::batch([a, b])),
        };
        let next = match extra {
            Some(batch) => Task::batch([task, batch]),
            None => task,
        };
        let next = if !self.projects.backup.exiting
            && let Some(view) = &mut self.traffic.site_window
            && let Some(batch) = view.schedule(&self.project)
        {
            Task::batch([next, batch])
        } else {
            next
        };
        workers::record_update(start);
        next
    }

    fn update_inner(&mut self, message: Message) -> Task<Message> {
        // Completion and timer events must reach the project even with a dialog open.
        if let Message::Chat(event @ (chat::Action::Update(..) | chat::Action::NoticeTick)) =
            message
        {
            return self.chat_event(event);
        }
        if let Message::Backup(event) = message {
            return self.backup_event(event);
        }
        if self.projects.backup.exiting {
            return Task::none();
        }
        if let Message::DraftAction(drafts::Event::ExportFinished(result)) = message {
            self.export_saved_finished(result);
            return Task::none();
        }
        if let Message::DraftAction(drafts::Event::HistoryExportFinished(result)) = message {
            self.history_export_finished(result);
            return Task::none();
        }
        if let Message::DraftAction(drafts::Event::PumpRuntime) = message {
            return self.pump_repeater_runtime();
        }
        if let Message::ProjectSettingsSaved(notice) = message {
            self.project_notice(notice);
            return Task::none();
        }
        if let Message::ProjectSettingsLoaded(result) = message {
            self.project_settings_loaded(result);
            return Task::none();
        }
        if let Message::Sequence(
            action @ (tools::sequence::Action::Finished(_)
            | tools::sequence::Action::Cancel(_)
            | tools::sequence::Action::Redo(_)
            | tools::sequence::Action::Tab(..)
            | tools::sequence::Action::Select(..)
            | tools::sequence::Action::Copy(_)
            | tools::sequence::Action::CopyTokens(_)
            | tools::sequence::Action::SaveTokens(_)
            | tools::sequence::Action::ExportReport(_)
            | tools::sequence::Action::LiveTick),
        ) = message
        {
            return self.sequence_action(action);
        }
        if let Message::Mcp(event @ tools::mcp::Event::Stopped) = message {
            let task = self.tools.mcp.update(event);
            if let Some(err) = self.tools.mcp.error_message() {
                self.status = format!("MCP server error: {err}");
            }
            return task;
        }
        // Keep edits and project switches out of a file transaction.
        if matches!(
            self.project_file_phase,
            files::ProjectFilePhase::ConfirmEdits(_)
        ) && matches!(
            &message,
            Message::Dismiss
                | Message::Close(_)
                | Message::Key(
                    _,
                    iced::keyboard::Event::KeyPressed {
                        key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
                        ..
                    }
                )
        ) {
            self.project_file_phase = files::ProjectFilePhase::Idle;
            self.popup = None;
            return Task::none();
        }
        if self.project_file_phase != files::ProjectFilePhase::Idle
            && !matches!(
                message,
                Message::ProjectSave(_)
                    | Message::AutoSaveFinished { .. }
                    | Message::ProjectOpen(_)
                    | Message::TrafficImport(_)
                    | Message::Project(projects::Event::Browsed(..))
                    | Message::Resized(..)
            )
        {
            return Task::none();
        }
        if let Message::ListenerTick = message {
            return self.drain_listener_history(512);
        }
        if let Message::PassiveAuditFinished {
            epoch,
            checked,
            issues,
        } = message
        {
            return self.finish_live_passive_audit(epoch, checked, issues.0);
        }
        if let Some(task) = self.project_modal(&message) {
            return task;
        }
        if self.popup == Some(Popup::Report)
            && let Some(task) = self.report_modal(&message)
        {
            return task;
        }
        if let Message::Pane(response, action @ message_view::Action::Scroll { .. }) = message {
            // A background pane can scroll or resize without gaining keyboard focus.
            let pane = &mut self.panes[usize::from(response)];
            return pane.handle(response, action);
        }
        let selection_changed = matches!(message, Message::Edit(0, _) | Message::Pane(..));
        let refresh = match &message {
            // Navigation in the settings window doesn't change workspace data.
            Message::Settings(
                settings::Event::Open(_)
                | settings::Event::Select(_)
                | settings::Event::Search(_)
                | settings::Event::Filter(_)
                | settings::Event::Fold(_)
                | settings::Event::Expand(_),
            )
            | Message::Tool(tools::Event::InteractionScroll(_)) => false,
            Message::Resized(id, _) if self.settings.id == Some(*id) => false,
            Message::Traffic(
                traffic::Event::TableScroll(_)
                | traffic::Event::TreeScroll(_)
                | traffic::Event::FrameScroll(_),
            ) => false,
            Message::FrameWindow(_, event)
                if matches!(**event, Message::Traffic(traffic::Event::FrameScroll(_))) =>
            {
                false
            }
            Message::Traffic(traffic::Event::Intercept(
                traffic::intercept::Action::Scroll(_) | traffic::intercept::Action::ColumnWidths(_),
            )) => false,
            Message::ScrollTabs(_)
            | Message::Extension(_)
            | Message::Mcp(_)
            | Message::AttackRun(..)
            | Message::AttackPump
            | Message::SearchWindow(..)
            | Message::OpenSearch
            | Message::RefreshSearch
            | Message::Dock(..)
            | Message::Report(_)
            | Message::Decoder(_)
            | Message::Comparer(_)
            | Message::Sequence(_)
            | Message::Map(..)
            | Message::Comparison(..)
            | Message::Key(..)
            | Message::Close(_) => false,
            Message::Pane(_, action) => action.changes_layout(),
            Message::Ignore
            | Message::MenuFocus(_)
            | Message::Toggle(_)
            | Message::ContextPoint(..)
            | Message::Dismiss
            | Message::Edit(..)
            | Message::SettingsPointer(_)
            | Message::DraftPointer(_) => false,
            _ => true,
        };
        let old_width = self.width / self.zoom;
        let previous_draft = (self.tab, self.draft, self.project.drafts.len());
        let previous_event = self.events.newest().next();
        let mut task = self.apply(message);
        if self.popup != Some(Popup::Intercept(traffic::intercept::Menu::RecordIssue)) {
            self.traffic.intercept.issue = None;
        }
        if self.tab != previous_draft.0 || self.width / self.zoom != old_width {
            task = Task::batch([task, self.reveal_tool_tab()]);
        }
        if self.dock.panel == Some(dock::Panel::Log)
            && self.events.newest().next() != previous_event
        {
            task = Task::batch([task, dock::reset_scroll("dock-log")]);
        }
        if self.tab == Tab::Repeater
            && previous_draft != (self.tab, self.draft, self.project.drafts.len())
        {
            task = Task::batch([task, self.scroll_to_draft()]);
        }
        let task = if refresh {
            Task::batch([task, self.sync_panes(), self.sync_frame_windows()])
        } else {
            task
        };
        if refresh || selection_changed {
            self.sync_inspector_selection();
        }
        // An attack starts after the update, so its window opens from a clean state.
        if let Some(tab) = self.pending_attack.take() {
            return Task::batch([task, self.launch_attack(tab)]);
        }
        task
    }

    fn apply(&mut self, message: Message) -> Task<Message> {
        use Message as M;
        match message {
            M::Map(id, event) => return self.map_event(id, event),
            M::CompareMaps => return self.open_map_wizard(),
            M::OpenSearch => return self.open_search(),
            M::OpenSiteWindow => return self.open_site_window(),
            M::OpenFrameWindow => return self.open_frame_window(),
            M::FrameWindow(id, event) => return self.frame_window_event(id, *event),
            M::SearchWindow(id, event) => return self.search_event(id, event),
            M::RefreshSearch => return self.refresh_searches(),
            M::Extension(event) => return self.extension_event(event),
            M::Mcp(event) => {
                self.tools.mcp.sync_project(
                    &self.project.scope,
                    &self.project.upstream_proxies,
                    self.project.organizer_items(),
                );
                let task = self.tools.mcp.update(event);
                if self.settings.store.mcp != self.tools.mcp.startup {
                    self.settings.store.mcp = self.tools.mcp.startup;
                    self.settings.persist();
                }
                if let Some(intercept) = self.tools.mcp.take_pending_intercept() {
                    self.traffic.intercept.enabled = intercept;
                }
                if let Some(running) = self.tools.mcp.take_pending_task_running() {
                    self.paused = !running;
                }
                if let Some(err) = self.tools.mcp.error_message() {
                    self.status = format!("MCP server error: {err}");
                }
                let pending_calls = self.tools.mcp.drain_pending_agent_calls();
                if pending_calls.is_empty() {
                    return task;
                }
                let mut tasks = vec![task];
                for call in pending_calls {
                    tasks.push(self.execute_mcp_agent_tool(call));
                }
                return Task::batch(tasks);
            }
            M::AttackRun(id, event) => return self.attack_event(id, event),
            M::AttackPump => {
                let a = self.pump_attacks();
                let w = self.poll_engine_waits();
                return Task::batch([a, w]);
            }
            M::IntruderToRepeater => {
                self.popup = None;
                return self.intruder_to_repeater();
            }
            M::IntruderCopyConfig(to) => {
                self.popup = None;
                self.copy_intruder_config(to);
                self.mark_dirty();
            }
            M::ReopenAttack(index) => {
                self.popup = None;
                return self.reopen_retained_attack(index);
            }
            M::ScrollTabs(x) => {
                return iced::widget::operation::scroll_by(
                    "tool-tabs",
                    iced::widget::operation::AbsoluteOffset { x, y: 0. },
                );
            }
            M::Select(tab) => {
                self.go(tab, self.pages[tab as usize]);
                if tab == Tab::Chat {
                    return self.chat.load_chats(self.project_file.as_deref());
                }
            }
            M::TabDragStart(top_tab) => {
                self.dragging_tab = Some(top_tab.clone());
                match top_tab {
                    TopTab::Builtin(tab) => {
                        self.go(tab, self.pages[tab as usize]);
                        if tab == Tab::Chat {
                            return self.chat.load_chats(self.project_file.as_deref());
                        }
                    }
                    TopTab::Extension(ext_id) => {
                        self.active_extension_tab = Some(ext_id);
                    }
                }
            }
            M::TabDragHover(target) => {
                if let Some(dragged) = self.dragging_tab.clone() {
                    self.move_top_tab(&dragged, &target);
                }
            }
            M::TabDragEnd => {
                self.dragging_tab = None;
            }
            M::Page(page) => self.go(self.tab, page),
            M::Go(tab, page) => {
                self.go(tab, page);
                if tab == Tab::Chat {
                    return self.chat.load_chats(self.project_file.as_deref());
                }
            }
            M::Project(event) => return self.project_event(event),
            M::Help(event) => return self.help_event(event),
            M::Scale(percent) => {
                self.popup = None;
                return self.set_text_size(percent);
            }
            M::Dock(event) => return self.dock_event(event),
            M::Backup(event) => return self.backup_event(event),
            M::Report(event) => return self.report_event(event),
            M::Window(Window::Exit) => {
                if self.projects.welcome
                    || !(self.dirty
                        || self.settings.store.current.confirm_exit
                        || self.has_intercept_edits())
                {
                    return self.finish_session();
                }
                self.popup = Some(Popup::Exit);
            }
            M::Window(action) => {
                let id = self.main_window;
                return match action {
                    Window::Minimize => window::minimize(id, true),
                    Window::Maximize => window::toggle_maximize(id)
                        .chain(window::is_maximized(id).map(|m| M::Window(Window::Maximized(m)))),
                    Window::Maximized(max) => {
                        self.maximized = max;
                        Task::none()
                    }
                    Window::Drag => window::drag(id),
                    Window::Resize(dir) => window::drag_resize(id, dir),
                    Window::Exit => Task::none(),
                };
            }
            M::Hotkey(id, command) => {
                if id == self.main_window
                    && self.popup.is_none()
                    && !self.projects.welcome
                    && !self.scope_modal(id)
                    && !self.settings.project_settings_open(id)
                {
                    return self.update(*command);
                }
            }
            M::Key(id, event) => {
                if self.settings.project_settings_open(id) {
                    if matches!(
                        event,
                        keyboard::Event::KeyPressed {
                            key: keyboard::Key::Named(keyboard::key::Named::Escape),
                            ..
                        }
                    ) {
                        self.settings.close_project_settings();
                    }
                    return Task::none();
                }
                if self.scope_modal(id) {
                    if matches!(
                        event,
                        keyboard::Event::KeyPressed {
                            key: keyboard::Key::Named(keyboard::key::Named::Escape),
                            ..
                        }
                    ) {
                        self.close_scope_modal(id);
                    }
                    return Task::none();
                }
                if id == self.main_window
                    && let Some(action) = self.menu_key(&event)
                {
                    return self.update(action);
                }
                if let Some(task) = self.proxy_table_key(id, &event) {
                    return task;
                }
                if self.settings.id == Some(id) && self.settings.picking_accent() {
                    return self.settings_accent_key(&event);
                }
                if self.settings.id == Some(id)
                    && let Some(action) = self.settings.hotkey_input(&event)
                {
                    return self.update(action);
                }
                if self.map_windows.contains_key(&id) {
                    return self.map_key(id, event);
                }
                if self.traffic.frame_windows.contains_key(&id) {
                    return self.frame_window_key(id, event);
                }
                if self.searches.contains_key(&id) {
                    return self.search_key(id, event);
                }
                if self.attack_runs.windows.contains_key(&id)
                    && matches!(
                        event,
                        keyboard::Event::KeyPressed {
                            key: keyboard::Key::Named(keyboard::key::Named::Escape),
                            ..
                        }
                    )
                {
                    return self.attack_event(id, tools::attack_results::Event::OverlayClose);
                }
                if self.settings.id == Some(id)
                    && matches!(
                        event,
                        keyboard::Event::KeyPressed {
                            key: keyboard::Key::Named(keyboard::key::Named::Escape),
                            ..
                        }
                    )
                {
                    if self.settings.close_proxy_dialog() {
                        return Task::none();
                    }
                    if self.settings.manage {
                        self.settings.manage = false;
                        return Task::none();
                    }
                    return self.apply(M::Close(id));
                }
                if id == self.main_window {
                    if self.tab == Tab::Proxy
                        && self.page() == 3
                        && self.settings.handle_match_key(&event)
                    {
                        return Task::none();
                    }
                    if matches!(
                        self.popup,
                        Some(
                            Popup::Editor(_)
                                | Popup::Decoded
                                | Popup::Intercept(traffic::intercept::Menu::LiveContext(_))
                        )
                    ) {
                        return self.update(self.edit_key(&event));
                    }
                    if matches!(
                        self.popup,
                        Some(Popup::Palette | Popup::Draft(drafts::Dialog::Search))
                    ) && let keyboard::Event::KeyPressed {
                        key: keyboard::Key::Named(key),
                        ..
                    } = event
                    {
                        use keyboard::key::Named::{ArrowDown, ArrowUp};
                        if matches!(key, ArrowUp | ArrowDown) {
                            return if self.popup == Some(Popup::Palette) {
                                self.move_command(key == ArrowDown)
                            } else {
                                self.move_tab_search(key == ArrowDown)
                            };
                        }
                    }
                    if let Some(task) = self.inspector_form_key(&event) {
                        return task;
                    }
                    return self.update(self.shortcut(event));
                }
            }
            M::Close(id) => {
                if self.settings.project_settings_open(id) {
                    self.settings.close_project_settings();
                    return Task::none();
                }
                if self.attack_runs.windows.contains_key(&id) {
                    return self.attack_window_close(id);
                }
                self.close_scope_modal(id);
                if id == self.main_window {
                    return self.apply(M::Window(Window::Exit));
                }
                if self.settings.id == Some(id) {
                    self.settings.cancel_accent();
                    self.settings.close_hotkeys();
                    self.settings.close_proxy_dialog();
                    self.settings.close_engine_status();
                    self.settings.id = None;
                }
                self.tools.sequence.windows.remove(&id);
                self.map_windows.remove(&id);
                self.comparisons.remove(&id);
                self.traffic.frame_windows.remove(&id);
                if self
                    .traffic
                    .site_window
                    .as_ref()
                    .is_some_and(|w| w.id == id)
                {
                    self.traffic.site_window = None;
                }
                self.searches.remove(&id);
                if self.detached_tasks.contains_key(&id) {
                    return self.task_event(TaskEvent::Reattach(id));
                }
                return window::close(id);
            }
            M::Decoder(event) => return self.decoder_event(event),
            M::Comparer(event) => return self.comparer_event(event),
            M::Comparison(id, event) => {
                if let Some(result) = self.comparisons.get_mut(&id) {
                    return result.update(event);
                }
            }
            M::Resized(id, size) => {
                if self.settings.id == Some(id) {
                    self.settings.width = size.width;
                    self.settings.height = size.height;
                    return Task::none();
                }
                if let Some(view) = self.map_windows.get_mut(&id) {
                    return view.resize(size);
                }
                if let Some(view) = self.traffic.site_window.as_mut().filter(|w| w.id == id) {
                    return view.update(M::Resized(id, size), &self.project, &mut self.status);
                }
                if let Some(history) = self.traffic.frame_windows.get_mut(&id) {
                    history.size = size;
                    return history.sync(&self.project, self.zoom);
                }
                if let Some(search) = self.searches.get_mut(&id) {
                    return search.resize(size, &self.project);
                }
                if let Some(window) = self.attack_runs.windows.get_mut(&id) {
                    window.sync_panes((size.width / 2.).max(240.));
                    return Task::none();
                }
                if id != self.main_window {
                    return Task::none();
                }
                if self.projects.welcome {
                    self.projects.welcome_width = size.width;
                    return Task::none();
                }
                // Resize events are in Iced logical units, including our zoom.
                self.width = (size.width * self.zoom).round();
                self.height = (size.height * self.zoom).round();
                self.fit_scale();
                return window::is_maximized(self.main_window)
                    .map(|m| M::Window(Window::Maximized(m)));
            }
            M::OpenListener(port) | M::OpenListenerCertificate(port) => {
                self.popup = None;
                let mut url = match self.settings.listener_page_url(port) {
                    Ok(url) => url,
                    Err(reason) => {
                        self.status = reason.into();
                        return Task::none();
                    }
                };
                if matches!(message, M::OpenListenerCertificate(_)) {
                    url.push_str("/cert/der");
                }
                self.status = match open::that(&url) {
                    Ok(()) => format!("Opened {url}"),
                    Err(e) => format!("Could not open {url}. {e}"),
                };
            }
            M::LaunchProxiedBrowser(port) => {
                self.popup = None;
                self.launch_proxied_browser(port, None);
            }
            M::LaunchProxiedUrl(port, url) => {
                self.popup = None;
                self.launch_proxied_browser(port, Some(url));
            }
            M::PromptInstallBrowser => {
                self.browser_install = BrowserInstallPhase::Confirm {
                    port: self.settings.running_ports().next(),
                    url: None,
                };
                self.popup = Some(Popup::Browser);
            }
            M::ConfirmInstallBrowser => {
                if let BrowserInstallPhase::Confirm { port, url } =
                    std::mem::replace(&mut self.browser_install, BrowserInstallPhase::Idle)
                {
                    self.start_browser_install(port, url);
                }
            }
            M::DismissInstallBrowser => {
                self.browser_install = BrowserInstallPhase::Idle;
            }
            M::CancelInstallBrowser => {
                if let BrowserInstallPhase::Downloading {
                    cancelled, step, ..
                } = &mut self.browser_install
                {
                    cancelled.store(true, std::sync::atomic::Ordering::Release);
                    *step = "Cancelling".to_string();
                    self.status = "Cancelling browser download…".into();
                }
            }
            M::CloseBrowserSession => {
                self.close_browser_session();
            }
            M::CloseOsBrowserSession(os_session_id) => {
                self.close_os_browser_session(os_session_id);
            }
            M::PumpBrowserEvents => {
                return self.pump_browser_events();
            }
            M::BrowserNotification {
                session_id,
                method,
                detail,
            } => {
                if self.browser_window.handle_notification(
                    session_id,
                    &method,
                    serde_json::Value::String(detail.clone()),
                ) {
                    self.status = if detail.is_empty() {
                        format!("Browser #{session_id}: {method}")
                    } else {
                        format!("Browser #{session_id}: {method} ({detail})")
                    };
                }
            }
            M::OutOfScopePrompt { stop, remember } => {
                if let Some(val) = remember {
                    self.out_of_scope_remember = val;
                    return Task::none();
                }
                if let Some(should_stop) = stop {
                    self.popup = None;
                    if self.out_of_scope_remember {
                        let choice = if should_stop {
                            settings::OutOfScopeAction::Stop
                        } else {
                            settings::OutOfScopeAction::DoNothing
                        };
                        self.settings.store.current.out_of_scope_action = choice;
                        self.settings.persist();
                    }
                    if should_stop {
                        let task = self.collect_listener_history();
                        self.apply_proxy_logging(kibo::core::history_filter::ProxyLogging::InScope);
                        self.status = "Stopped logging out-of-scope Proxy items.".into();
                        return task;
                    }
                }
            }
            M::Settings(event) => return self.settings_event(event),
            M::CommitTabName => {
                return match self.popup {
                    Some(Popup::ReviewName) => self.apply(M::Tool(tools::Event::Review(
                        tools::intruder::Event::Commit,
                    ))),
                    Some(Popup::Draft(drafts::Dialog::Rename)) => {
                        self.draft_event(drafts::Event::Strip(drafts::Command::CommitName))
                    }
                    _ => Task::none(),
                };
            }
            M::Dismiss => {
                self.drafts.decoded.clear();
                if self.popup == Some(Popup::Task) {
                    self.scan_wizard.draft.cancel();
                }
                self.popup = None;
            }
            M::ContextPoint(id, point) => {
                if id == self.main_window {
                    self.context_point = point;
                }
            }
            M::EditMenu(command) => return self.edit_command(command),
            M::MenuFocus(menu) => {
                if matches!(self.popup, Some(Popup::Menu(_))) {
                    self.popup = Some(Popup::Menu(menu));
                }
            }
            M::Toggle(p) => {
                if p == Popup::Filter && self.popup != Some(p) {
                    self.open_history_filter();
                }
                if p == Popup::Task && self.popup != Some(Popup::Task) {
                    if self.auto_scan.seed_url.trim().is_empty() {
                        self.auto_scan.seed_url = self
                            .project
                            .entries
                            .first()
                            .map(kibo::core::Entry::origin)
                            .unwrap_or_default();
                    }
                    self.open_scan_wizard();
                }
                if let Popup::Editor(menu) = p {
                    if !matches!(menu, edit_menu::Menu::Archive(..)) {
                        self.traffic.active_response = matches!(menu, edit_menu::Menu::Saved(true));
                    }
                } else if let Popup::Message(response) = p {
                    self.traffic.active_response = response;
                }
                self.popup = if self.popup == Some(p) { None } else { Some(p) };
                if let Some(Popup::Editor(
                    edit_menu::Menu::Decoder(i) | edit_menu::Menu::DecoderConvert(i, _),
                )) = self.popup
                {
                    return iced::widget::operation::focus(format!("decoder-{i}"));
                }
                if self.popup == Some(Popup::Editor(edit_menu::Menu::Draft)) {
                    return iced::widget::operation::focus("draft-editor");
                }
                if matches!(
                    self.popup,
                    Some(Popup::Editor(edit_menu::Menu::Archive(..)))
                ) {
                    return iced::widget::operation::focus("intercept-copy");
                }
                if matches!(self.popup, Some(Popup::RenameProject | Popup::CopyProject)) {
                    return self.begin_manage();
                }
                if self.popup == Some(Popup::Palette) {
                    self.palette.clear();
                    self.palette_index = 0;
                    return iced::widget::operation::focus("palette");
                }
            }
            M::Palette(s) => {
                self.palette = s;
                self.palette_index = 0;
                return iced::widget::operation::snap_to(
                    "command-list",
                    iced::widget::operation::RelativeOffset::START,
                );
            }
            M::Resource(resource) => {
                if matches!(self.popup, Some(Popup::Menu(_))) {
                    self.popup = None;
                }
                return resource.open(self);
            }
            M::Guide => return iced::widget::operation::snap_to_end("discover"),
            M::TaskSearch(q) => self.task_search = q,
            M::Search(q) => {
                if self.tab == Tab::Collaborator {
                    self.search = q;
                    return self.filter_interaction_rows();
                }
                if self.tab == Tab::Proxy && self.page() == 1 {
                    self.traffic.proxy_history.off = false;
                    self.sync_proxy_filter();
                }
                self.reset_history_selection();
                if self.tab == Tab::Dashboard {
                    self.set_task_query(self.page(), q);
                } else {
                    self.search = q;
                }
                self.traffic.offset = 0;
            }
            M::TaskFilter(filter) => {
                self.task_filter = filter;
                self.popup = None;
            }
            M::ScanSeedChanged(value) => {
                self.auto_scan.seed_url = value.clone();
                self.scan_wizard.draft.urls_text = value;
                self.auto_scan.error = None;
                self.scan_wizard.error = None;
            }
            M::ScanModeSelected(mode) => {
                self.auto_scan.mode = mode;
                let kind = match mode {
                    kibo::engine::rust_scanner::ScanMode::CrawlOnly => {
                        kibo::dashboard::new_scan_wizard::ScanKind::Crawl
                    }
                    kibo::engine::rust_scanner::ScanMode::ActiveAuditOnly => {
                        kibo::dashboard::new_scan_wizard::ScanKind::ApiOnly
                    }
                    kibo::engine::rust_scanner::ScanMode::CrawlAndAudit => {
                        kibo::dashboard::new_scan_wizard::ScanKind::CrawlAndAudit
                    }
                };
                self.scan_wizard.draft.choose_kind(kind);
            }
            M::ScanExternalUrlChanged(value) => {
                self.auto_scan.external_zap_url = value;
                self.auto_scan.error = None;
            }
            #[cfg(test)]
            M::StartAutoScan => {
                let config_snapshot = self.scan_wizard.draft.active_config_panel().config();
                self.start_auto_scan_with_config(Some(config_snapshot));
            }
            M::TogglePauseAutoScan => {
                if let Some(handle) = &self.auto_scan.handle {
                    let next = !handle.is_paused();
                    handle.set_paused(next);
                    if let Some(tid) = self.auto_scan.task_id {
                        if let Some(task) = self.task_by_id_mut(tid)
                            && !task.finished
                        {
                            task.paused = next;
                            task.push_log(if next { "Task paused" } else { "Task resumed" });
                        }
                        self.gate_sync_pause(tid, next);
                    }
                    self.status = if next {
                        "Automated scan paused.".into()
                    } else {
                        "Automated scan resumed.".into()
                    };
                }
            }
            M::CancelAutoScan => {
                if let Some(handle) = &self.auto_scan.handle {
                    handle.cancel();
                    self.status = "Stopping automated scan…".into();
                }
            }
            M::AutoScanPump => return self.pump_auto_scan(),
            M::PassiveAuditFinished {
                epoch,
                checked,
                issues,
            } => return self.finish_live_passive_audit(epoch, checked, issues.0),
            M::Task(event) => return self.task_event(event),
            M::Wizard(event) => return self.wizard_event(event),
            M::Session(event) => return self.session_event(event),
            M::Pause => {
                self.paused = !self.paused;
                self.sync_paused_state(self.paused);
            }
            M::Review => {
                if !self.paused && !self.project.entries.is_empty() {
                    let mut audit = kibo::audit::audit_headers(&self.project.entries);
                    let time = chrono::Local::now().to_rfc3339();
                    for issue in &mut audit.findings {
                        issue.time.clone_from(&time);
                        issue.source = "Header review".into();
                    }
                    let activity = Activity::HeaderReview {
                        reviewed: audit.checked_responses,
                        observations: audit.findings.len(),
                    };
                    self.status = activity.to_string();
                    self.events.record(activity);
                    self.project.header_audit = Some(audit);
                    self.reset_issue_selection();
                    self.mark_dirty();
                    self.go(Tab::Dashboard, 0);
                }
            }
            M::ProjectSave(event) => return self.project_save_event(event),
            M::AutoSaveTick => return self.run_auto_save(false),
            M::AutoSaveFinished {
                path,
                revision,
                result,
            } => return self.auto_save_finished(path, revision, result),
            M::ProjectOpen(event) => return self.project_open_event(event),
            M::TrafficImport(result) => self.traffic_import_finished(result),
            M::File(FileAction::Open) => {
                self.popup = None;
                return self.pick_project_open(async {
                    projects::open_dialog()
                        .pick_file()
                        .await
                        .map(|file| file.path().to_owned())
                });
            }
            M::File(FileAction::Save) => {
                self.popup = None;
                if let Some(path) = self.auto_save_target() {
                    return self.save_direct_or_confirm(path);
                }
                let dialog = self.projects.save_dialog();
                return self.pick_project_save(async move {
                    dialog.save_file().await.map(|file| file.path().to_owned())
                });
            }
            M::File(FileAction::SaveAs) => {
                self.popup = None;
                let dialog = self.projects.save_dialog();
                return self.pick_project_save(async move {
                    dialog.save_file().await.map(|file| file.path().to_owned())
                });
            }
            M::File(FileAction::Traffic) => {
                self.popup = None;
                return self.import_capture(async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Import saved traffic")
                        .add_filter(
                            "Traffic archives",
                            &["har", "json", "xml", "osuite", "otrap", "bak"],
                        )
                        .add_filter("Legacy archive traffic (V7)", &["osuite", "otrap", "bak"])
                        .pick_file()
                        .await
                        .map(|file| file.path().to_owned())
                });
            }
            M::File(FileAction::AttackOpenSaved) => {
                self.popup = None;
                return tools::attack_results::open_saved(self);
            }
            M::File(file) if Self::is_export_action(file) => {
                self.popup = None;
                return self.export_file_action(file);
            }
            M::File(file) => {
                self.popup = None;
                let windows: Vec<_> = self.project_windows().collect();
                if let Err(err) = self.file(file) {
                    self.events.record(Activity::FileActionFailed);
                    self.status = format!("Error: {err}");
                }
                return Task::batch(
                    windows
                        .into_iter()
                        .filter(|id| !self.project_windows().any(|open| open == *id))
                        .map(window::close),
                );
            }
            M::ExportFinished(result) => match result {
                Ok(status) => self.status = status,
                Err(err) => {
                    self.events.record(Activity::FileActionFailed);
                    self.status = format!("Export write failed: {err}");
                }
            },
            M::SavedAttackLoaded(path, result) => {
                return tools::attack_results::open_saved_result(self, &path, result);
            }
            M::Edit(0, action) => self.edit_draft(action),
            M::Edit(i, action) => {
                let changed = action.is_edit();
                if changed && self.tools.sequence.preview {
                    return Task::none();
                }
                self.editors[i].perform(action);
                if changed {
                    self.edited_samples();
                }
            }
            M::NewDraft(text) => self.create_draft(text, None),
            M::SettingsPointer(point) => self.settings.pointer = point,
            M::DraftPointer(point) => self.drafts.pointer = point,
            M::Draft(i) if i == self.draft && self.popup.is_none() => {}
            M::Draft(i) => self.open_draft(i),
            M::DraftAction(event) => return self.draft_event(event),
            M::FindDraft => {
                return iced::widget::operation::focus("draft-query")
                    .chain(iced::widget::operation::select_all("draft-query"));
            }
            M::Copy(s) => {
                self.popup = None;
                return iced::clipboard::write(s);
            }
            M::ClearEvents => {
                self.events.clear();
            }
            M::ErrorsOnly(yes) => self.errors_only = yes,
            M::Pane(response, action) => {
                self.traffic.active_response = response;
                if self.is_draft_pane(response) {
                    return self.draft_pane_action(action);
                }
                return self.panes[usize::from(response)].handle(response, action);
            }
            M::Traffic(event) => return self.traffic_event(event),
            M::Chat(event) => return self.chat_event(event),
            M::Sequence(action) => return self.sequence_action(action),
            M::Archive(event) => {
                return self
                    .tools
                    .archive
                    .update(event, &mut self.popup, self.dock.modifiers);
            }
            M::Tool(event) => {
                use tools::{Event::Review, intruder::Event};
                let dialog = match event {
                    Review(Event::Menu(i)) => Some(Popup::ReviewMenu(i)),
                    Review(Event::Rename(_)) => Some(Popup::ReviewName),
                    Review(Event::TabSearch) => Some(Popup::ReviewSearch),
                    _ => None,
                };
                let reveal = matches!(
                    event,
                    Review(
                        Event::Select(_)
                            | Event::FindTab
                            | Event::New
                            | Event::Duplicate(_)
                            | Event::Close(_)
                            | Event::Commit
                            | Event::Bottom
                            | Event::Results(false)
                    )
                );
                if matches!(event, Review(_)) && !matches!(event, Review(Event::Name(_))) {
                    self.popup = None;
                }
                if matches!(event, Review(Event::New | Event::Results(_)))
                    && self.tab != Tab::Intruder
                {
                    self.go(Tab::Intruder, 0);
                }
                let tool_task = self.tool_event(event);
                if let Some(dialog) = dialog {
                    self.popup = Some(dialog);
                    let field = match dialog {
                        Popup::ReviewName => TAB_NAME,
                        Popup::ReviewSearch => "review-name",
                        _ => return tool_task,
                    };
                    return Task::batch([
                        tool_task,
                        iced::widget::operation::focus(field)
                            .chain(iced::widget::operation::select_all(field)),
                    ]);
                }
                if reveal {
                    return Task::batch([tool_task, self.tools.workspace.reveal_tab()]);
                }
                return tool_task;
            }
            M::Ignore
            | M::ListenerTick
            | M::DiagnosticBeat
            | M::AuditFrame
            | M::HistoryBatch(..)
            | M::SiteWindow(..)
            | M::DocumentReady(..)
            | M::InspectorReady(..)
            | M::ProjectSettingsSaved(_)
            | M::ProjectSettingsLoaded(_) | M::ChatDockAnimTick => {}
        }
        Task::none()
    }

    pub(crate) fn browser_profile_summary(&self) -> String {
        if self.settings.store.current.browser_store_data {
            let dir = kibo::proxy::browser_flags::data_folder(
                &self.settings.store.current.browser_settings(),
            );
            format!("Persistent · {}", dir.display())
        } else {
            "Temporary · isolated temp profile (removed when closed; persistent data kept)"
                .to_string()
        }
    }

    pub(crate) fn refresh_os_browser_sessions(&mut self) {
        let updated = kibo::proxy::embedded_browser::sessions();
        for info in &updated {
            if !info.running
                && let Some(err) = &info.startup_error
                && self.last_browser_error.as_deref() != Some(err.as_str())
            {
                self.last_browser_error = Some(err.clone());
                self.status = err.clone();
            }
        }
        self.os_browser_sessions = updated;
    }

    pub(crate) fn launch_proxied_browser(&mut self, port: u16, url: Option<String>) {
        if self.settings.listener_url(port).is_none() {
            self.status = format!("Listener on port {port} is no longer running.");
            return;
        }
        let spki = match self.settings.spki_fingerprint() {
            Ok(pin) => pin,
            Err(e) => {
                self.status = format!("Could not prepare CA fingerprint: {e}");
                return;
            }
        };
        let cfg = self.settings.store.current.browser_settings();
        let target = url.clone().unwrap_or_else(|| {
            if self.project.proxy_http.disable_web_interface {
                "about:blank".into()
            } else {
                "http://opensuite/".into()
            }
        });
        self.status = match kibo::proxy::embedded_browser::launch_proxied_session(
            port, &spki, &cfg, &target,
        ) {
            Ok(info) => {
                self.last_browser_error = None;
                let id = self.open_bridged_browser_session(std::sync::Arc::new(
                    kibo::spider::cdp::NoopCdpTransport,
                ));
                let name = info
                    .binary
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                let kind = info.profile_kind.label();
                let profile_path = info.profile_dir.display().to_string();
                self.refresh_os_browser_sessions();
                format!(
                    "Launched proxied browser ({name}) via 127.0.0.1:{port} (session #{id}, {kind} profile: {profile_path})"
                )
            }
            Err(e)
                if e == kibo::proxy::embedded_browser::NO_BROWSER
                    && kibo::proxy::browser_installer::supported() =>
            {
                self.last_browser_error = Some(e.clone());
                self.browser_install = BrowserInstallPhase::Confirm {
                    port: Some(port),
                    url,
                };
                self.popup = Some(Popup::Browser);
                e
            }
            Err(e) => {
                self.last_browser_error = Some(e.clone());
                e
            }
        };
    }

    fn start_browser_install(&mut self, port: Option<u16>, url: Option<String>) {
        use kibo::proxy::browser_installer::{
            BrowserDownloadBackend, PLATFORMS, SystemBrowserInstaller, current_build,
        };
        let Some(build) = current_build() else {
            let msg = format!("The bundled browser supports {PLATFORMS} only.");
            self.last_browser_error = Some(msg.clone());
            self.status = msg;
            return;
        };
        let target_dir =
            kibo::proxy::embedded_browser::install_dir(&kibo::proxy::embedded_browser::home_dir());
        let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_worker = std::sync::Arc::clone(&cancelled);
        let (tx, rx) = std::sync::mpsc::channel();
        self.browser_install_rx = Some(rx);
        self.browser_install = BrowserInstallPhase::Downloading {
            port,
            url,
            step: "Starting".to_string(),
            fraction: 0.0,
            cancelled,
        };
        self.status = "Downloading Kibo's browser…".into();
        if kibo::core::resource_pool::spawn_managed(
            kibo::core::resource_pool::ThreadClass::Io,
            "browser-download",
            move || {
                let installer = SystemBrowserInstaller::default();
                let mut cb = |what: &str, done: i64, total: i64| {
                    let step = if total > 0 {
                        format!("{what}: {} of {} MB", done / 1_000_000, total / 1_000_000)
                    } else {
                        what.to_string()
                    };
                    let fraction = if total > 0 {
                        (done as f32 / total as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let _ = tx.send(BrowserInstallUpdate::Progress { step, fraction });
                };
                let result = installer
                    .install_to(&target_dir, build, &mut cb, &cancel_worker)
                    .map_err(|e| e.to_string());
                let _ = tx.send(BrowserInstallUpdate::Finished(result));
            })
            .is_err()
        {
            self.browser_install = BrowserInstallPhase::Idle;
            self.browser_install_rx = None;
            self.status = "Could not start browser download thread.".into();
        }
    }

    pub(crate) fn close_os_browser_session(&mut self, os_session_id: u64) {
        let closed = kibo::proxy::embedded_browser::close_session(os_session_id);
        self.refresh_os_browser_sessions();
        if !self.os_browser_sessions.iter().any(|s| s.running) {
            self.browser_events_rx = None;
            let _ = self.browser_window.close_session();
        }
        if let Some(info) = closed {
            self.status = match info.profile_kind {
                kibo::proxy::embedded_browser::ProfileKind::Temporary => format!(
                    "Closed browser #{} and removed temporary profile {}.",
                    info.session_id,
                    info.profile_dir.display()
                ),
                kibo::proxy::embedded_browser::ProfileKind::Persistent => format!(
                    "Closed browser #{} (kept persistent profile at {}).",
                    info.session_id,
                    info.profile_dir.display()
                ),
            };
        }
    }

    pub(crate) fn open_bridged_browser_session(
        &mut self,
        transport: std::sync::Arc<dyn kibo::spider::cdp::CdpTransport>,
    ) -> kibo::spider::cdp::BrowserSessionId {
        let (tx, rx) = std::sync::mpsc::channel();
        self.browser_events_rx = Some(rx);
        self.open_browser_session(
            transport,
            Some(std::sync::Arc::new(move |sid, method, params| {
                let _ = tx.send((sid, method.to_owned(), params.to_string()));
            })),
        )
    }

    pub(crate) fn open_browser_session(
        &mut self,
        transport: std::sync::Arc<dyn kibo::spider::cdp::CdpTransport>,
        listener: Option<kibo::spider::cdp::CdpSessionEventListener>,
    ) -> kibo::spider::cdp::BrowserSessionId {
        self.browser_window
            .open_session(transport, listener)
            .session_id()
    }

    pub(crate) fn close_browser_session(&mut self) {
        self.browser_events_rx = None;
        let cdp_id = self.browser_window.close_session();
        let running_ids: Vec<u64> = self
            .os_browser_sessions
            .iter()
            .filter(|s| s.running)
            .map(|s| s.session_id)
            .collect();
        for os_id in &running_ids {
            let _ = kibo::proxy::embedded_browser::close_session(*os_id);
        }
        self.refresh_os_browser_sessions();
        if let Some(id) = cdp_id {
            self.status = if running_ids.is_empty() {
                format!("Closed browser session #{id} (subscriptions released).")
            } else {
                format!(
                    "Closed browser session #{id} and {} running browser process(es).",
                    running_ids.len()
                )
            };
        }
    }

    fn browser_subscription(&self) -> Subscription<Message> {
        let active = self.browser_window.connection_state()
            == kibo::spider::cdp::ConnectionState::Connected
            || self.os_browser_sessions.iter().any(|s| s.running)
            || matches!(
                self.browser_install,
                BrowserInstallPhase::Downloading { .. }
            );
        if !active {
            return Subscription::none();
        }
        iced::time::every(std::time::Duration::from_millis(250)).map(|_| Message::PumpBrowserEvents)
    }

    fn pump_browser_events(&mut self) -> Task<Message> {
        self.refresh_os_browser_sessions();
        if let Some(rx) = &self.browser_install_rx {
            let mut latest_progress: Option<(String, f32)> = None;
            let mut finished: Option<Result<(), String>> = None;
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    BrowserInstallUpdate::Progress { step, fraction } => {
                        latest_progress = Some((step, fraction));
                    }
                    BrowserInstallUpdate::Finished(res) => {
                        finished = Some(res);
                    }
                }
            }
            if let Some((new_step, new_frac)) = latest_progress
                && let BrowserInstallPhase::Downloading { step, fraction, .. } =
                    &mut self.browser_install
            {
                *step = new_step;
                *fraction = new_frac;
            }
            if let Some(res) = finished {
                self.browser_install_rx = None;
                let (port, url, was_cancelled) =
                    match std::mem::replace(&mut self.browser_install, BrowserInstallPhase::Idle) {
                        BrowserInstallPhase::Downloading {
                            port,
                            url,
                            cancelled,
                            ..
                        } => (
                            port,
                            url,
                            cancelled.load(std::sync::atomic::Ordering::Acquire),
                        ),
                        _ => (None, None, false),
                    };
                if was_cancelled {
                    self.status = "Browser download cancelled.".into();
                } else {
                    match res {
                        Ok(()) => {
                            self.last_browser_error = None;
                            self.status = "Downloaded Kibo's browser.".into();
                            if let Some(port) = port {
                                self.launch_proxied_browser(port, url);
                            }
                        }
                        Err(e) => {
                            let msg = format!("Could not download Kibo's browser: {e}");
                            self.last_browser_error = Some(msg.clone());
                            self.status = msg;
                        }
                    }
                }
            }
        }

        let Some(rx) = &self.browser_events_rx else {
            return Task::none();
        };
        let mut tasks = Vec::new();
        while let Ok((session_id, method, detail)) = rx.try_recv() {
            tasks.push(Task::done(Message::BrowserNotification {
                session_id,
                method,
                detail,
            }));
        }
        if tasks.is_empty() {
            Task::none()
        } else {
            Task::batch(tasks)
        }
    }

    fn auto_scan_subscription(&self) -> Subscription<Message> {
        if self.auto_scan.is_running() {
            return iced::time::every(std::time::Duration::from_millis(120))
                .map(|_| Message::AutoScanPump);
        }
        if self.scan_gate.next_renewal().is_some() {
            return iced::time::every(std::time::Duration::from_millis(1000))
                .map(|_| Message::AutoScanPump);
        }
        Subscription::none()
    }

    fn tasks_schedule_subscription(&self) -> Subscription<Message> {
        if !self.project.task_schedules.iter().any(|e| e.enabled) {
            return Subscription::none();
        }
        iced::time::every(std::time::Duration::from_secs(30)).map(|_| {
            Message::Task(TaskEvent::AdvanceSchedule(
                chrono::Local::now().naive_local(),
            ))
        })
    }

    pub(crate) fn gate_clock_ms() -> i64 {
        i64::try_from(Self::page_clock_ms()).unwrap_or(i64::MAX)
    }

    fn task_sites(&self, task_id: u64) -> Vec<String> {
        let Some(task) = self.task_by_id(task_id) else {
            return Vec::new();
        };
        let sp = task.site_progress();
        let mut out: Vec<String> = sp.all().iter().map(|s| s.site.clone()).collect();
        if out.is_empty() && !task.scope.trim().is_empty() {
            for part in task
                .scope
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.push(kibo::core::rule_progress::site(part));
            }
        }
        out
    }

    fn gate_sync_pause(&mut self, task_id: u64, paused: bool) {
        if self.task_by_id(task_id).is_some_and(|t| t.finished) {
            return;
        }
        let key = kibo::engine::scan_gate::task_key(task_id);
        let now_ms = Self::gate_clock_ms();
        if paused {
            let sites = self.task_sites(task_id);
            let refs: Vec<&str> = sites.iter().map(String::as_str).collect();
            let _ = self.scan_gate.hold(key, refs, 2, now_ms);
        } else {
            self.scan_gate.release(key);
        }
    }

    pub(crate) fn stop_auto_scan(&mut self) {
        self.auto_scan.run_id = None;
        if let Some(tid) = self.auto_scan.task_id {
            self.scan_gate
                .release(kibo::engine::scan_gate::task_key(tid));
        }
        if let Some(handle) = self.auto_scan.handle.take() {
            handle.cancel();
        }
    }

    pub(crate) fn start_auto_scan_with_config(
        &mut self,
        scan_config: Option<kibo::engine::scan_config::ScanConfig>,
    ) {
        if self.auto_scan.handle.is_some() {
            self.auto_scan.error = Some("An automated scan is already running.".into());
            return;
        }
        let mut config = kibo::engine::rust_scanner::LiveScanConfig::new(
            self.auto_scan.seed_url.trim(),
            self.auto_scan.mode,
        );
        let seed_jar =
            kibo::engine::rust_scanner::seed_cookie_jar_from_entries(&self.project.entries);
        let proxy_cookie_count = seed_jar.len();
        config.seed_cookies = seed_jar;
        self.refresh_os_browser_sessions();
        config.cdp_ports = self
            .os_browser_sessions
            .iter()
            .filter(|s| {
                s.running && s.profile_kind == kibo::proxy::embedded_browser::ProfileKind::Temporary
            })
            .filter_map(|s| kibo::engine::crawl_watch::port_of_profile(&s.profile_dir))
            .collect();
        config.launch_headless_browser = true;
        let ext = self.auto_scan.external_zap_url.trim();
        if !ext.is_empty() {
            config.zap_url = Some(ext.to_owned());
        }
        let pool_name = if self.scan_wizard.draft.resource_pool_name.trim().is_empty() {
            self.project.resource_pools.first().map_or_else(
                || kibo::core::resource_pool::DEFAULT_NAME.to_owned(),
                |p| p.name.clone(),
            )
        } else {
            self.scan_wizard.draft.resource_pool_name.trim().to_owned()
        };
        let pool = self.pool_by_name(&pool_name);
        let id = self.allocate_task_id();
        let wanted = kibo::core::resource_pool::cpu_max_threads().min(pool.effective_concurrent());
        let granted = if self.new_tasks_paused {
            0
        } else {
            self.resource_allocator.acquire(id, &pool, wanted)
        };
        config.max_concurrency = Some(granted.max(1) as usize);
        config.request_delay_ms = if pool.delay_on {
            u64::from(pool.delay_ms)
        } else {
            0
        };
        config.resource_pool = Some(pool.clone());
        config.scan_config = scan_config.clone();
        match kibo::engine::rust_scanner::LiveScanHandle::start(config) {
            Ok(handle) => {
                if self.new_tasks_paused {
                    handle.set_paused(true);
                }
                let run_id = handle.run_id();
                self.auto_scan.run_id = Some(run_id);
                let start_msg = format!(
                    "Starting {} ({proxy_cookie_count} proxy cookie(s))",
                    self.auto_scan.mode.label()
                );
                let (cfg_label, cfg_props) = match scan_config {
                    Some(cfg) => {
                        let name = if cfg.name.trim().is_empty() {
                            self.auto_scan.mode.label().to_owned()
                        } else {
                            format!("{} ({})", self.auto_scan.mode.label(), cfg.name.trim())
                        };
                        let props = cfg.properties(&cfg.name);
                        (name, props)
                    }
                    None => (self.auto_scan.mode.label().to_owned(), Default::default()),
                };
                let mut dash_task = kibo::core::scan_task::DashboardTask {
                    id,
                    kind: match self.auto_scan.mode {
                        kibo::engine::rust_scanner::ScanMode::CrawlOnly => {
                            kibo::core::scan_task::Type::LiveActive
                        }
                        kibo::engine::rust_scanner::ScanMode::CrawlAndAudit
                        | kibo::engine::rust_scanner::ScanMode::ActiveAuditOnly => {
                            kibo::core::scan_task::Type::Audit
                        }
                    },
                    title: "Automated crawl & scan".into(),
                    configuration: cfg_label,
                    scope: self.auto_scan.seed_url.trim().into(),
                    pool_name: pool_name.clone(),
                    paused: self.new_tasks_paused,
                    finished: false,
                    passive_review: false,
                    live_spec: None,
                    requests: 0,
                    locations: 0,
                    issues_found: 0,
                    progress_percent: 0,
                    detail: start_msg.clone(),
                    error: None,
                    logs: Vec::new(),
                    config_properties: cfg_props,
                    session: Default::default(),
                    sites_saved: String::new(),
                    rules_saved: String::new(),
                    skip_asked_sites: Default::default(),
                };
                dash_task.push_log(start_msg.clone());
                let seed_clean = self.auto_scan.seed_url.trim().to_owned();
                let urls: Vec<String> = self
                    .scan_wizard
                    .draft
                    .target_urls()
                    .into_iter()
                    .map(|u| u.trim().to_owned())
                    .filter(|u| !u.is_empty())
                    .collect();
                let site_seeds = if urls.is_empty() {
                    vec![seed_clean.clone()]
                } else {
                    urls
                };
                dash_task.with_site_progress(|sp| {
                    for u in &site_seeds {
                        let origin = kibo::core::rule_progress::site(u);
                        sp.add(&origin, Some(u.as_str()));
                    }
                    let primary = kibo::core::rule_progress::site(&seed_clean);
                    sp.set(
                        &primary,
                        kibo::core::site_progress::Status::Crawling,
                        Some("Crawling"),
                    );
                });
                self.tasks.push(dash_task);
                self.sync_tasks_to_project();
                self.switch_selected_task(Some(id));
                self.selected_site = None;
                self.crawl_graph.select_target(Some(id), None);
                self.sync_crawl_graph_activity();
                self.mark_dirty();
                self.auto_scan.task_id = Some(id);
                self.auto_scan.error = None;
                self.auto_scan.logs.clear();
                self.auto_scan.locations.clear();
                self.auto_scan.progress = Some(kibo::engine::rust_scanner::ScanProgress {
                    phase: kibo::engine::rust_scanner::ScanPhase::Starting,
                    percent: 0,
                    urls_found: 0,
                    issues_found: 0,
                    message: start_msg,
                });
                self.auto_scan.handle = Some(handle);
                let gate_key = kibo::engine::scan_gate::task_key(id);
                self.scan_gate
                    .running(gate_key, Some(pool_name), Self::gate_clock_ms());
                if self.new_tasks_paused {
                    self.gate_sync_pause(id, true);
                }
                let ext_clean = self.auto_scan.external_zap_url.trim();
                let engine_name = if ext_clean.is_empty() {
                    "rust_scanner"
                } else {
                    "rust_scanner (external)"
                };
                let endpoint = if ext_clean.is_empty() {
                    format!(
                        "in-process://rust_scanner ({})",
                        self.auto_scan.seed_url.trim()
                    )
                } else {
                    ext_clean.to_owned()
                };
                self.settings
                    .engine_session
                    .track_live_scan(endpoint, engine_name, || {});
                self.popup = None;
                self.status = format!(
                    "Started {} on dedicated thread.",
                    self.auto_scan.mode.label()
                );
                self.go(Tab::Dashboard, 0);
            }
            Err(err) => {
                self.resource_allocator.release(id);
                self.auto_scan.error = Some(err.clone());
                self.settings.engine_session.mark_live_scan_failed(&err);
                self.scan_wizard.error = Some(err.clone());
                self.status = err;
            }
        }
    }

    pub(crate) fn wizard_store(&self) -> kibo::engine::scan_config_store::ScanConfigStore {
        if let Some(dir) = &self.scan_wizard.store_dir {
            kibo::engine::scan_config_store::ScanConfigStore::new(dir.clone())
        } else {
            let home = user_home().unwrap_or_else(|| std::path::PathBuf::from("."));
            kibo::engine::scan_config_store::ScanConfigStore::for_home(&home)
        }
    }

    pub(crate) fn open_scan_wizard(&mut self) {
        let seed = self.auto_scan.seed_url.clone();
        let mode = self.auto_scan.mode;
        let kind = match mode {
            kibo::engine::rust_scanner::ScanMode::CrawlOnly => {
                kibo::dashboard::new_scan_wizard::ScanKind::Crawl
            }
            kibo::engine::rust_scanner::ScanMode::ActiveAuditOnly => {
                kibo::dashboard::new_scan_wizard::ScanKind::ApiOnly
            }
            kibo::engine::rust_scanner::ScanMode::CrawlAndAudit => {
                kibo::dashboard::new_scan_wizard::ScanKind::CrawlAndAudit
            }
        };
        let store = self.wizard_store();
        let mut draft = kibo::dashboard::new_scan_wizard::NewScanWizard::default();
        draft.choose_kind(kind);
        draft.urls_text = seed;
        draft.web_config.select_preset("Balanced");
        draft.api_config.select_preset("Balanced");
        draft.resource_pool_name = self
            .project
            .resource_pools
            .first()
            .map_or_else(|| "Default resource pool".into(), |p| p.name.clone());
        let saved = store.names().unwrap_or_default();
        let dir = self.scan_wizard.store_dir.take();
        self.scan_wizard = ScanWizardUi {
            draft,
            endpoint_search: String::new(),
            preset_name_input: String::new(),
            saved_presets: saved,
            selected_preset: None,
            store_dir: dir,
            error: None,
            notice: None,
        };
    }

    fn wizard_event(&mut self, event: WizardEvent) -> Task<Message> {
        use kibo::dashboard::scan_config_panel::SaveOutcome;
        match event {
            WizardEvent::ChooseKind(kind) => {
                self.scan_wizard.draft.choose_kind(kind);
                self.auto_scan.mode = kind.scan_mode();
                self.scan_wizard.error = None;
            }
            WizardEvent::Step(step) => {
                self.scan_wizard.draft.select_step(step);
                self.scan_wizard.error = None;
            }
            WizardEvent::BaseUrlChanged(base) => {
                self.scan_wizard.draft.api_definition.set_base_url(&base);
                self.scan_wizard.error = None;
            }
            WizardEvent::EndpointSearch(q) => {
                self.scan_wizard.endpoint_search = q;
            }
            WizardEvent::PickApiFile => {
                return Task::perform(
                    async move {
                        let picked = rfd::AsyncFileDialog::new()
                            .set_title("Load OpenAPI, Swagger or WSDL definition")
                            .add_filter("API definitions", &["json", "wsdl", "xml"])
                            .pick_file()
                            .await?;
                        let path = picked.path().to_owned();
                        workers::run(move || {
                            let mut panel =
                                kibo::dashboard::api_definition_panel::ApiDefinitionPanel::default(
                                );
                            panel.load_file(&path).map_err(|e| e.to_string())?;
                            panel
                                .details()
                                .cloned()
                                .ok_or_else(|| "Empty API definition.".to_owned())
                        })
                        .await
                        .ok()?
                        .ok()
                    },
                    |maybe| match maybe {
                        Some(details) => Message::Wizard(WizardEvent::ApiParsed(Ok(details))),
                        None => Message::Ignore,
                    },
                );
            }
            #[cfg(test)]
            WizardEvent::LoadApiText(source, body) => {
                return Task::perform(
                    async move {
                        workers::run(move || {
                            kibo::dashboard::api_definition_panel::parse(&body, &source)
                                .map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|err| Err(err.to_owned()))
                    },
                    |res| Message::Wizard(WizardEvent::ApiParsed(res)),
                );
            }
            WizardEvent::ApiParsed(Ok(details)) => {
                let first_seed = {
                    self.scan_wizard.draft.api_definition.apply_details(details);
                    self.scan_wizard
                        .draft
                        .api_definition
                        .seed_urls()
                        .into_iter()
                        .next()
                };
                self.scan_wizard
                    .draft
                    .choose_kind(kibo::dashboard::new_scan_wizard::ScanKind::ApiOnly);
                self.auto_scan.mode = kibo::engine::rust_scanner::ScanMode::ActiveAuditOnly;
                if let Some(seed) = first_seed {
                    self.auto_scan.seed_url = seed;
                }
                self.scan_wizard
                    .draft
                    .select_step(kibo::dashboard::new_scan_wizard::WizardStep::ApiDetails);
                self.scan_wizard.notice =
                    Some(self.scan_wizard.draft.api_definition.status_summary());
                self.scan_wizard.error = None;
            }
            WizardEvent::ApiParsed(Err(err)) => {
                self.scan_wizard.error = Some(err);
            }
            WizardEvent::ClearApiDefinition => {
                self.scan_wizard.draft.api_definition.clear();
                self.scan_wizard.notice = None;
            }
            WizardEvent::SelectPreset(name) => {
                self.scan_wizard
                    .draft
                    .active_config_panel_mut()
                    .select_preset(&name);
                self.scan_wizard.error = None;
            }
            WizardEvent::MaxDepth(v) => {
                self.scan_wizard.draft.active_config_panel_mut().max_depth = v;
            }
            WizardEvent::MaxLocations(v) => {
                self.scan_wizard
                    .draft
                    .active_config_panel_mut()
                    .max_locations = v;
            }
            WizardEvent::MaxRequests(v) => {
                self.scan_wizard
                    .draft
                    .active_config_panel_mut()
                    .max_requests = v;
            }
            WizardEvent::CrawlTimeout(v) => {
                self.scan_wizard.draft.active_config_panel_mut().crawl[1] = v;
            }
            WizardEvent::AuditTimeout(v) => {
                self.scan_wizard.draft.active_config_panel_mut().audit[1] = v;
            }
            WizardEvent::LoadSavedPreset(name) => {
                let store = self.wizard_store();
                match self
                    .scan_wizard
                    .draft
                    .active_config_panel_mut()
                    .load_from_store(&store, &name)
                {
                    Ok(()) => {
                        self.scan_wizard.selected_preset = Some(name.clone());
                        self.scan_wizard.preset_name_input = name.clone();
                        self.scan_wizard.notice =
                            Some(format!("Loaded preset \"{name}\" into wizard draft."));
                        self.scan_wizard.error = None;
                    }
                    Err(err) => {
                        self.scan_wizard.error = Some(err);
                    }
                }
            }
            WizardEvent::PresetNameInput(name) => {
                self.scan_wizard.preset_name_input = name;
                self.scan_wizard.error = None;
            }
            WizardEvent::RequestSavePreset => {
                let store = self.wizard_store();
                let name = self.scan_wizard.preset_name_input.clone();
                match self
                    .scan_wizard
                    .draft
                    .active_config_panel_mut()
                    .request_save(&store, &name)
                {
                    SaveOutcome::Saved(saved_name) => {
                        self.scan_wizard.saved_presets = store.names().unwrap_or_default();
                        self.scan_wizard.selected_preset = Some(saved_name.clone());
                        self.scan_wizard.notice =
                            Some(format!("Saved configuration \"{saved_name}\"."));
                        self.scan_wizard.error = None;
                    }
                    SaveOutcome::NeedsReplaceConfirmation(target) => {
                        self.scan_wizard.notice = Some(format!(
                            "Confirm replacing saved configuration \"{target}\"."
                        ));
                        self.scan_wizard.error = None;
                    }
                    SaveOutcome::Error(err) => {
                        self.scan_wizard.error = Some(err);
                    }
                }
            }
            WizardEvent::ConfirmReplacePreset => {
                let store = self.wizard_store();
                match self
                    .scan_wizard
                    .draft
                    .active_config_panel_mut()
                    .confirm_replace(&store)
                {
                    Ok(saved_name) => {
                        self.scan_wizard.saved_presets = store.names().unwrap_or_default();
                        self.scan_wizard.selected_preset = Some(saved_name.clone());
                        self.scan_wizard.notice =
                            Some(format!("Replaced saved configuration \"{saved_name}\"."));
                        self.scan_wizard.error = None;
                    }
                    Err(err) => {
                        self.scan_wizard.error = Some(err);
                    }
                }
            }
            WizardEvent::CancelReplacePreset => {
                self.scan_wizard
                    .draft
                    .active_config_panel_mut()
                    .cancel_replace();
                self.scan_wizard.notice = Some("Cancelled replacing saved preset.".into());
            }
            WizardEvent::Isolated(on) => {
                self.scan_wizard.draft.isolated = on;
            }
            WizardEvent::PerSite(on) => {
                self.scan_wizard.draft.per_site = on;
            }
            WizardEvent::ResourcePool(name) => {
                self.scan_wizard.draft.resource_pool_name = name;
            }
            WizardEvent::Cancel => {
                self.scan_wizard.draft.cancel();
                self.scan_wizard.error = None;
                self.scan_wizard.notice = None;
                self.popup = None;
            }
            WizardEvent::Confirm => match self.scan_wizard.draft.confirm() {
                Ok(confirmed) => {
                    if let Some(first_url) = confirmed.target_urls.first() {
                        self.auto_scan.seed_url.clone_from(first_url);
                    }
                    self.auto_scan.mode = confirmed.mode;
                    self.start_auto_scan_with_config(Some(confirmed.config));
                }
                Err(err) => {
                    self.scan_wizard.error = Some(err);
                }
            },
        }
        Task::none()
    }

    fn session_event(&mut self, event: SessionEvent) -> Task<Message> {
        match event {
            SessionEvent::ProfileLabel(v) => {
                self.session_form.profile_label = v;
                self.session_form.error = None;
            }
            SessionEvent::Owner(v) => {
                self.session_form.owner = v;
                self.session_form.error = None;
            }
            SessionEvent::LoggedInText(v) => {
                self.session_form.logged_in_text = v;
                self.session_form.error = None;
            }
            SessionEvent::StatusCode(v) => {
                self.session_form.status_input = v;
                self.session_form.error = None;
            }
            SessionEvent::ResponseBody(v) => {
                self.session_form.response_input = v;
                self.session_form.error = None;
            }
            SessionEvent::CheckedAt(v) => {
                self.session_form.checked_at = v;
                self.session_form.error = None;
            }
            SessionEvent::Secrets(v) => {
                self.session_form.secrets_input = v;
            }
            SessionEvent::AssignProfile(id) => {
                let label = self.session_form.profile_label.trim().to_owned();
                let owner = self.session_form.owner.trim().to_owned();
                if label.is_empty() && owner.is_empty() {
                    self.session_form.error =
                        Some("Enter a profile label or session owner.".into());
                    return Task::none();
                }
                let secret_refs: Vec<_> = self
                    .session_form
                    .secrets_input
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                let safe_label = kibo::engine::scan_auth::redact_secrets(&label, &secret_refs);
                let safe_owner = (!owner.is_empty())
                    .then(|| kibo::engine::scan_auth::redact_secrets(&owner, &secret_refs));
                let Some(task) = self.tasks.iter_mut().find(|task| task.id == id) else {
                    return Task::none();
                };
                self.session_runs.remove(&id);
                task.session
                    .assign_profile(&safe_label, safe_owner.as_deref(), &[]);
                task.push_log(format!(
                    "Assigned session identity {}",
                    task.session.owner_display()
                ));
                self.session_form.profile_label = safe_label;
                self.session_form.owner = safe_owner.unwrap_or_default();
                self.session_form.error = None;
                self.sync_tasks_to_project();
                self.mark_dirty();
            }
            SessionEvent::RunSimulatedCheck(id) => {
                if self.task_by_id(id).is_none() {
                    return Task::none();
                }
                self.session_runs.remove(&id);
                let raw_status = self.session_form.status_input.trim();
                let status_code = match raw_status.parse::<u16>() {
                    Ok(code @ 100..=599) if raw_status.len() == 3 => code,
                    _ if raw_status.is_empty() => 0,
                    _ => {
                        self.session_form.error =
                            Some("Enter an HTTP status from 100 to 599.".into());
                        return Task::none();
                    }
                };
                let checked_at = self.session_form.checked_at.trim();
                let checked_at = if checked_at.is_empty() {
                    chrono::Local::now()
                        .format("%Y-%m-%dT%H:%M:%S%:z")
                        .to_string()
                } else {
                    checked_at.to_owned()
                };
                let logged_in_text =
                    zeroize::Zeroizing::new(self.session_form.logged_in_text.clone());
                let response_raw =
                    zeroize::Zeroizing::new(self.session_form.response_input.clone());
                let secrets = zeroize::Zeroizing::new(self.session_form.secrets_input.clone());
                // Only the latest run for this task in this project can publish.
                let run = std::sync::Arc::new(());
                self.session_runs.insert(id, run.clone());
                self.session_form.error = None;
                return Task::perform(
                    async move {
                        workers::run(move || {
                            let refs: Vec<_> = secrets
                                .lines()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .collect();
                            kibo::engine::scan_auth::evaluate_simulated_check(
                                &logged_in_text,
                                status_code,
                                &response_raw,
                                &checked_at,
                                &refs,
                            )
                        })
                        .await
                        .map_err(str::to_owned)
                    },
                    move |res| {
                        Message::Session(SessionEvent::SimulatedResult(id, run.clone(), res))
                    },
                );
            }
            SessionEvent::SimulatedResult(id, run, result) => {
                if !self
                    .session_runs
                    .get(&id)
                    .is_some_and(|current| std::sync::Arc::ptr_eq(current, &run))
                {
                    return Task::none();
                }
                self.session_runs.remove(&id);
                let selected = self
                    .active_selected_task()
                    .is_some_and(|task| task.id == id);
                let outcome = match result {
                    Ok(outcome) => outcome,
                    Err(_) => {
                        if selected {
                            self.session_form.error =
                                Some("The session check could not finish.".into());
                        }
                        return Task::none();
                    }
                };
                let Some(task) = self.task_by_id_mut(id) else {
                    return Task::none();
                };
                // The worker used the secrets captured at submission. Do not
                // consult a possibly different task's current form here.
                task.session.apply_outcome(&outcome, &[]);
                task.push_log(format!(
                    "Session status: {} ({}) at {}",
                    task.session.status.label(),
                    task.session.detail,
                    outcome.checked_at
                ));
                if selected {
                    self.status = task.session.summary_line();
                    self.session_form.error = outcome.error;
                }
                self.sync_tasks_to_project();
                self.mark_dirty();
            }
        }
        Task::none()
    }

    fn record_dashboard_entries(&mut self, task_id: Option<u64>, entries: Vec<kibo::Entry>) {
        use kibo::core::rule_progress;
        let Some(task) = self.tasks.iter_mut().find(|task| Some(task.id) == task_id) else {
            for entry in entries {
                self.project.upsert_entry(entry);
            }
            return;
        };
        let mut changed = std::collections::HashSet::new();
        for mut entry in entries {
            task.attribute_entry(&mut entry, task.requests);
            let origin = rule_progress::site(entry.url.as_str());
            let key = rule_progress::key(entry.url.as_str());
            if self
                .auto_scan
                .locations
                .entry(origin.clone())
                .or_default()
                .insert(key)
            {
                changed.insert(origin);
            }
            if !self.project.upsert_entry(entry).is_updated() {
                task.requests = task.requests.saturating_add(1);
            }
        }
        if !changed.is_empty() {
            task.with_site_progress(|progress| {
                for origin in changed {
                    progress.add(&origin, Some(&origin));
                    let count = self.auto_scan.locations[&origin].len();
                    progress.set_locations(&origin, count.try_into().unwrap_or(u32::MAX));
                }
            });
        }
    }

    pub(crate) fn pump_auto_scan(&mut self) -> Task<Message> {
        use kibo::engine::rust_scanner::{ScanPhase, ScanUpdate};
        let now_ms = Self::gate_clock_ms();
        let _ = self.scan_gate.renew_due(now_ms);
        let Some(handle) = self.auto_scan.handle.take() else {
            return Task::none();
        };
        let mut updates = Vec::new();
        while let Ok(ev) = handle.receiver.try_recv() {
            updates.push(ev);
        }
        let mut done_phase = None;
        let mut task_changed = false;
        let mut issues_changed = false;
        let mut saw_issues_batch = false;
        let mut frame_changed = false;
        let scan_task_id = self.auto_scan.task_id;
        let task_tag = scan_task_id.map(|id| format!("Scan {id}"));

        for ev in updates {
            match ev {
                ScanUpdate::Progress(progress) => {
                    task_changed = true;
                    self.status = progress.message.clone();
                    let attributed = task_tag.as_deref().map(|tag| {
                        self.project
                            .issues
                            .iter()
                            .filter(|i| i.is_found_by(tag))
                            .count()
                    });
                    if let Some(task) = scan_task_id.and_then(|id| self.task_by_id_mut(id)) {
                        task.progress_percent = progress.percent;
                        task.locations = progress.urls_found as u64;
                        task.issues_found = attributed.unwrap_or(progress.issues_found);
                        task.detail.clone_from(&progress.message);
                        let seed = task
                            .scope
                            .split(',')
                            .next()
                            .unwrap_or_default()
                            .trim()
                            .to_owned();
                        task.with_site_progress(|sp| {
                            if sp.is_empty() && !seed.trim().is_empty() {
                                let origin = kibo::core::rule_progress::site(seed.trim());
                                sp.add(&origin, Some(seed.trim()));
                            }
                            let next_status = match progress.phase {
                                ScanPhase::Starting | ScanPhase::Crawling => {
                                    kibo::core::site_progress::Status::Crawling
                                }
                                ScanPhase::Auditing => kibo::core::site_progress::Status::Auditing,
                                ScanPhase::Finished => kibo::core::site_progress::Status::Finished,
                                ScanPhase::Failed => kibo::core::site_progress::Status::Failed,
                                ScanPhase::Cancelled => kibo::core::site_progress::Status::Stopped,
                            };
                            if !seed.trim().is_empty() {
                                let origin = kibo::core::rule_progress::site(seed.trim());
                                if sp.get(&origin).is_some_and(|site| !site.status.is_over()) {
                                    let skipped = progress.phase == ScanPhase::Cancelled
                                        && sp.get(&origin).is_some_and(|s| s.skip_asked);
                                    if skipped {
                                        sp.set(
                                            &origin,
                                            kibo::core::site_progress::Status::Skipped,
                                            Some("Skipped by user"),
                                        );
                                    } else {
                                        sp.set(&origin, next_status, Some(&progress.message));
                                    }
                                }
                            }
                        });
                    }
                    self.auto_scan.progress = Some(progress);
                }
                ScanUpdate::Log(line) => {
                    if let Some(task) = scan_task_id.and_then(|id| self.task_by_id_mut(id)) {
                        task_changed = true;
                        task.push_log(line.clone());
                    }
                    if self.auto_scan.logs.len() >= 200 {
                        self.auto_scan.logs.remove(0);
                    }
                    self.auto_scan
                        .logs
                        .push(kibo::engine::scan_auth::redact_secrets(&line, &[]));
                }
                ScanUpdate::Entries(batch) => {
                    task_changed |= !batch.is_empty();
                    self.record_dashboard_entries(scan_task_id, batch);
                }
                ScanUpdate::Issues(batch) => {
                    saw_issues_batch = true;
                    for issue in batch {
                        let mut report = issue.to_report_issue();
                        if let Some(tag) = task_tag.as_deref() {
                            report.add_found_by(tag);
                        }
                        let (added_new, idx) = self.project.upsert_issue(report);
                        if added_new || task_tag.is_none() || self.project.issues[idx].is_revision()
                        {
                            issues_changed = true;
                        }
                    }
                    if let (Some(id), Some(tag)) = (scan_task_id, task_tag.as_deref()) {
                        let count = self
                            .project
                            .issues
                            .iter()
                            .filter(|i| i.is_found_by(tag))
                            .count();
                        if let Some(task) = self.task_by_id_mut(id) {
                            task.issues_found = count;
                            task_changed = true;
                        }
                    }
                }
                ScanUpdate::PageShot(shot) => {
                    if let Some(tid) = scan_task_id {
                        let stored = StoredPageShot {
                            url: shot.url,
                            title: shot.title,
                            css_width: shot.css_width,
                            pages: shot.pages,
                            live: shot.live,
                            png: shot.png,
                        };
                        frame_changed |= self.store_page_shot(tid, shot.site.as_deref(), stored);
                    }
                }
                ScanUpdate::RuleProgress { run_id, saved } => {
                    if self.auto_scan.run_id == Some(run_id)
                        && let Some(task) = scan_task_id.and_then(|id| self.task_by_id_mut(id))
                        && !task.finished
                    {
                        let mut rp = task.rule_progress();
                        rp.load(&saved);
                        task.rules_saved = rp.save();
                        task_changed = true;
                    }
                }
                ScanUpdate::Paused(paused) => {
                    if let Some(tid) = scan_task_id
                        && self.task_by_id(tid).is_some_and(|t| !t.finished)
                    {
                        let key = kibo::engine::scan_gate::task_key(tid);
                        if paused {
                            if !self.scan_gate.confirm_hold(key, now_ms) {
                                self.gate_sync_pause(tid, true);
                                let _ = self.scan_gate.confirm_hold(key, now_ms);
                            }
                        } else {
                            self.scan_gate.release(key);
                        }
                        task_changed = true;
                    }
                }
                ScanUpdate::Done(phase) => {
                    done_phase = Some(phase);
                }
            }
        }

        let selected = self.active_selected_task().map(|t| t.id) == scan_task_id;
        if task_changed || issues_changed || done_phase.is_some() {
            self.mark_dirty();
            if done_phase.is_none() {
                self.sync_tasks_to_project();
                if selected {
                    self.sync_crawl_graph_activity();
                }
            }
        }
        if issues_changed && selected && self.tab == Tab::Dashboard {
            self.reset_issue_selection();
        }

        if let Some(phase) = done_phase {
            handle.join();
            self.auto_scan.run_id = None;
            if let Some(tid) = scan_task_id {
                self.scan_gate
                    .release(kibo::engine::scan_gate::task_key(tid));
            }
            let attributed = task_tag.as_deref().map(|tag| {
                self.project
                    .issues
                    .iter()
                    .filter(|i| i.is_found_by(tag))
                    .count()
            });
            let (urls, issues) = self
                .auto_scan
                .progress
                .as_ref()
                .map_or((0, 0), |p| (p.urls_found, p.issues_found));
            let issues = match attributed {
                Some(count) if saw_issues_batch || count > 0 => count,
                _ => issues,
            };
            let err_msg = (phase == ScanPhase::Failed)
                .then(|| self.auto_scan.progress.as_ref().map(|p| p.message.clone()))
                .flatten();
            if let Some(task) = scan_task_id.and_then(|id| self.task_by_id_mut(id)) {
                task.finished = true;
                task.paused = false;
                task.issues_found = issues;
                if phase == ScanPhase::Failed {
                    task.error.clone_from(&err_msg);
                } else if phase == ScanPhase::Finished {
                    task.progress_percent = 100;
                }
                let terminal = match phase {
                    ScanPhase::Failed => kibo::core::site_progress::Status::Failed,
                    ScanPhase::Cancelled => kibo::core::site_progress::Status::Stopped,
                    _ => kibo::core::site_progress::Status::Finished,
                };
                task.with_site_progress(|sp| {
                    let targets: Vec<String> = sp
                        .all()
                        .iter()
                        .filter(|s| !s.status.is_over())
                        .map(|s| s.site.clone())
                        .collect();
                    for s in targets {
                        if phase == ScanPhase::Cancelled
                            && sp.get(&s).is_some_and(|site| site.skip_asked)
                        {
                            sp.set(
                                &s,
                                kibo::core::site_progress::Status::Skipped,
                                Some("Skipped by user"),
                            );
                        } else {
                            sp.set(&s, terminal, err_msg.as_deref());
                        }
                    }
                });
            }
            if let Some(id) = scan_task_id {
                self.resource_allocator.release(id);
            }
            if selected {
                self.sync_crawl_graph_activity();
            }
            self.sync_tasks_to_project();
            if phase == ScanPhase::Failed {
                let reason = err_msg
                    .clone()
                    .unwrap_or_else(|| "Scan engine failed".into());
                self.settings.engine_session.mark_live_scan_failed(reason);
                self.auto_scan.error = err_msg;
                self.events.record(Activity::AutoScanFailed);
            } else {
                self.settings.engine_session.close();
                self.events.record(Activity::AutoScan { urls, issues });
            }
        } else {
            self.auto_scan.handle = Some(handle);
        }
        let wait_task = self.poll_engine_waits();
        if frame_changed {
            return Task::batch([self.reload_active_target_page(), wait_task]);
        }
        wait_task
    }

    pub(crate) fn allocate_task_id(&mut self) -> u64 {
        let max_id = self
            .tasks
            .iter()
            .map(|t| t.id)
            .max()
            .unwrap_or(0)
            .max(self.project.task_counter);
        let next = max_id.saturating_add(1);
        self.project.task_counter = next;
        next
    }

    pub(crate) fn sync_tasks_to_project(&mut self) {
        let max_id = self.tasks.iter().map(|t| t.id).max().unwrap_or(0);
        self.project.task_counter = self.project.task_counter.max(max_id).max(1);
        self.project.tasks = self.tasks.clone();
    }

    pub(crate) fn task_by_id(&self, id: u64) -> Option<&kibo::core::scan_task::DashboardTask> {
        self.tasks.iter().find(|t| t.id == id)
    }

    pub(crate) fn task_by_id_mut(
        &mut self,
        id: u64,
    ) -> Option<&mut kibo::core::scan_task::DashboardTask> {
        self.tasks.iter_mut().find(|t| t.id == id)
    }

    pub(crate) fn active_selected_task(&self) -> Option<&kibo::core::scan_task::DashboardTask> {
        self.selected_task
            .and_then(|id| self.task_by_id(id))
            .or_else(|| self.tasks.first())
    }

    pub(crate) fn task_window_title(&self, task_id: u64) -> String {
        match self.task_by_id(task_id) {
            Some(task) => format!("{}. {}", task.id, task.title),
            None => format!("Task {task_id}"),
        }
    }

    pub(crate) fn is_task_detached(&self, task_id: u64) -> bool {
        self.detached_tasks.values().any(|w| w.task_id == task_id)
    }

    pub(crate) fn detached_window_for(&self, task_id: u64) -> Option<window::Id> {
        self.detached_tasks
            .iter()
            .find_map(|(&wid, w)| (w.task_id == task_id).then_some(wid))
    }

    pub(crate) fn pool_by_name(&self, name: &str) -> kibo::core::resource_pool::ResourcePool {
        self.project
            .resource_pools
            .iter()
            .find(|pool| pool.name == name)
            .or_else(|| self.project.resource_pools.first())
            .cloned()
            .unwrap_or_else(kibo::core::resource_pool::ResourcePool::default_pool)
    }

    pub(crate) fn pool_capacity(&self, pool_name: &str) -> kibo::core::resource_pool::PoolCapacity {
        let pool = self.pool_by_name(pool_name);
        self.resource_allocator.capacity(&pool)
    }

    pub(crate) fn next_scheduled_run(
        &self,
    ) -> Option<(kibo::core::task_schedule::Entry, chrono::NaiveDateTime)> {
        self.task_scheduler
            .next_occurrence(&self.project.task_schedules)
    }

    pub(crate) fn rebalance_resource_pools(&mut self) {
        let pools = self.project.resource_pools.clone();
        for pool in &pools {
            self.resource_allocator.rebalance_pool(pool);
        }
    }

    pub(crate) fn sync_all_tasks_paused(&mut self, paused: bool) {
        self.paused = paused;
        let mut updates = Vec::new();
        for task in &mut self.tasks {
            if !task.finished && task.paused != paused {
                task.paused = paused;
                task.push_log(if paused {
                    "Task paused"
                } else {
                    "Task resumed"
                });
                if !task.passive_review {
                    updates.push((task.id, task.effective_pool_name().to_owned()));
                }
            }
        }
        if let Some(handle) = &self.auto_scan.handle {
            handle.set_paused(paused);
        }
        for (task_id, pool_name) in updates {
            self.gate_sync_pause(task_id, paused);
            if paused {
                self.resource_allocator.release(task_id);
            } else {
                let pool = self.pool_by_name(&pool_name);
                let wanted = if self.auto_scan.task_id == Some(task_id) {
                    4u32.min(pool.effective_concurrent())
                } else {
                    1
                };
                self.resource_allocator.acquire(task_id, &pool, wanted);
            }
        }
        if !self.project.tasks.is_empty() {
            self.sync_tasks_to_project();
        }
    }

    pub(crate) fn activate_live_passive_for_proxy(&mut self) {
        self.paused = false;
        let mut changed = false;
        if let Some(task) = self.tasks.iter_mut().find(|t| t.passive_review) {
            if task.paused || task.finished {
                task.paused = false;
                task.finished = false;
                task.push_log("Live passive scanner activated for Proxy traffic");
                changed = true;
            } else if task.logs.is_empty() {
                task.push_log("Live passive scanner active for Proxy traffic");
                changed = true;
            }
        } else {
            let next_id = self
                .tasks
                .iter()
                .map(|t| t.id)
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            let mut task = kibo::core::scan_task::DashboardTask {
                id: next_id,
                ..Default::default()
            };
            task.push_log("Live passive scanner activated for Proxy traffic");
            self.tasks.insert(0, task);
            if self.selected_task.is_none() {
                self.selected_task = Some(next_id);
            }
            changed = true;
        }
        if changed && !self.project.tasks.is_empty() {
            self.sync_tasks_to_project();
        }
    }

    pub(crate) fn live_passive_enabled(&self) -> bool {
        if self.paused {
            return false;
        }
        self.tasks
            .iter()
            .find(|t| t.passive_review)
            .map_or(true, |t| !t.paused && !t.finished)
    }

    pub(crate) fn schedule_live_passive_audit(&mut self, batch: Vec<kibo::Entry>) -> Task<Message> {
        let mut host_tasks = Vec::new();
        if !self.project.scope.rules().is_empty() {
            for e in &batch {
                if self.project.scope.contains(&e.url)
                    && let Some(host) = e.url.host_str()
                {
                    host_tasks.push(self.on_in_scope_host_observed(host));
                }
            }
        }
        let candidates: Vec<kibo::Entry> = batch
            .into_iter()
            .filter(|e| !e.response.is_empty() && matches!(e.url.scheme(), "http" | "https"))
            .collect();
        if candidates.is_empty() {
            return if host_tasks.is_empty() {
                Task::none()
            } else {
                Task::batch(host_tasks)
            };
        }
        let epoch = self.project_epoch;
        let checked = candidates.len();
        let audit_task = Task::perform(
            crate::workers::run(move || {
                PassiveBatch(
                    kibo::engine::rust_scanner::passive_audit_entries(&candidates)
                        .into_iter()
                        .map(|issue| issue.to_report_issue())
                        .collect(),
                )
            }),
            move |result| Message::PassiveAuditFinished {
                epoch,
                checked,
                issues: result.unwrap_or_else(|_| PassiveBatch(Vec::new())),
            },
        );
        if host_tasks.is_empty() {
            audit_task
        } else {
            host_tasks.push(audit_task);
            Task::batch(host_tasks)
        }
    }

    pub(crate) fn finish_live_passive_audit(
        &mut self,
        epoch: u64,
        checked: usize,
        issues: Vec<kibo::Issue>,
    ) -> Task<Message> {
        if epoch != self.project_epoch {
            return Task::none();
        }
        let passive_id = self
            .tasks
            .iter()
            .find(|t| t.passive_review)
            .map(|t| t.id)
            .unwrap_or(1);
        let tag = format!("task:{passive_id}");
        let time = chrono::Local::now().to_rfc3339();
        let mut issues_changed = false;
        let mut newly_added: Vec<(String, String, String)> = Vec::new();
        for mut report in issues {
            if report.time.is_empty() {
                report.time.clone_from(&time);
            }
            report.add_found_by(&tag);
            let meta = (
                report.title.clone(),
                report.severity.clone(),
                report.host.clone(),
            );
            let (added_new, idx) = self.project.upsert_issue(report);
            if added_new {
                newly_added.push(meta);
            }
            if added_new || self.project.issues[idx].is_revision() {
                issues_changed = true;
            }
        }
        let found_count = self
            .project
            .issues
            .iter()
            .filter(|i| i.is_found_by(&tag))
            .count();
        if let Some(task) = self.tasks.iter_mut().find(|t| t.passive_review) {
            task.requests = task.requests.saturating_add(checked as u64);
            task.issues_found = found_count;
        }
        if issues_changed {
            self.reset_issue_selection();
            crate::record_dirty(&mut self.dirty, &mut self.project_revision);
        }
        if !self.project.tasks.is_empty() {
            self.sync_tasks_to_project();
        }
        if !newly_added.is_empty() {
            return self.on_live_passive_issues_recorded(&newly_added);
        }
        Task::none()
    }

    pub(crate) fn sync_paused_state(&mut self, paused: bool) {
        let mut changed = false;
        for task in &mut self.tasks {
            if task.passive_review && !task.finished && task.paused != paused {
                task.paused = paused;
                task.push_log(if paused {
                    "Task paused"
                } else {
                    "Task resumed"
                });
                changed = true;
            }
        }
        if changed && !self.project.tasks.is_empty() {
            self.sync_tasks_to_project();
        }
    }

    pub(crate) fn task_matches_filter(&self, task: &kibo::core::scan_task::DashboardTask) -> bool {
        use kibo::core::scan_task::State;
        let query = self.task_search.trim().to_lowercase();
        let state = task.state();
        let state_idx = match state {
            State::Running => 0,
            State::Paused => 1,
            State::Finished => 2,
        };
        if !self.task_facets[state_idx] || !self.task_facets[if task.is_live() { 3 } else { 4 }] {
            return false;
        }
        let reviewed = if task.passive_review {
            self.project.header_audit.is_some()
        } else {
            task.finished
        };
        if self.task_filter != 0 && (self.task_filter == 1) != reviewed {
            return false;
        }
        if query.is_empty() {
            return true;
        }
        format!(
            "{}. {} {} {} {}",
            task.id,
            task.title,
            task.configuration,
            task.scope,
            state.label()
        )
        .to_lowercase()
        .contains(&query)
    }

    pub(crate) fn rename_task_by_id(&mut self, id: u64, new_title: &str) -> bool {
        let trimmed = new_title.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Some(task) = self.task_by_id_mut(id) else {
            return false;
        };
        if task.title == trimmed {
            return true;
        }
        task.title = trimmed.to_owned();
        task.push_log(format!("Renamed task to {trimmed}"));
        for win in self.detached_tasks.values_mut() {
            if win.task_id == id {
                win.title_draft = trimmed.to_owned();
            }
        }
        self.sync_tasks_to_project();
        self.mark_dirty();
        true
    }

    pub(crate) fn normalized_selected_site(&self) -> Option<String> {
        self.selected_site
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(kibo::core::rule_progress::site)
    }

    pub(crate) fn issue_matches_active_dashboard_task(&self, issue: &kibo::Issue) -> bool {
        let origin = self.normalized_selected_site();
        self.active_selected_task()
            .is_some_and(|task| task.matches_issue(issue, origin.as_deref()))
    }

    pub(crate) fn switch_selected_task(&mut self, next: Option<u64>) -> bool {
        if self.selected_task == next {
            return false;
        }
        if let Some(prev) = self.selected_task {
            let selected_issue = self.dashboard_issue_selection();
            let state = self.task_ui_state.entry(prev).or_default();
            state.selected_site.clone_from(&self.selected_site);
            state.errors_only = self.errors_only;
            if self.tab == Tab::Dashboard {
                state.selected_issue = selected_issue;
            }
        }
        self.selected_task = next;
        let restored = next
            .and_then(|id| self.task_ui_state.get(&id).cloned())
            .unwrap_or_default();
        self.selected_site = restored.selected_site;
        if self.tab == Tab::Dashboard {
            self.traffic.offset = 0;
            self.reset_table_scroll();
            let page = self.page();
            self.search = restored.searches.get(&page).cloned().unwrap_or_default();
        }
        self.errors_only = restored.errors_only;
        if self.tab == Tab::Dashboard {
            self.restore_dashboard_issue(restored.selected_issue);
            self.reset_history_selection();
        }
        self.page_image_gen = 0;
        self.page_image_handle = None;
        true
    }

    fn task_site_counts(
        &self,
        task: &kibo::core::scan_task::DashboardTask,
        sites: &[kibo::core::site_progress::Site],
    ) -> std::collections::HashMap<String, (usize, usize)> {
        use kibo::core::rule_progress::site;
        let mut counts = std::collections::HashMap::<String, (usize, usize)>::new();
        for entry in &self.project.entries {
            if task.matches_entry(entry, None) {
                counts.entry(site(entry.url.as_str())).or_default().0 += 1;
            }
        }
        for issue in self
            .issues()
            .filter(|issue| task.matches_issue(issue, None))
        {
            if issue.host.contains("://") {
                counts.entry(site(&issue.host)).or_default().1 += 1;
            } else {
                // A legacy finding without a scheme may have more than one candidate.
                let mut candidates = sites
                    .iter()
                    .map(|s| site(&s.site))
                    .filter(|origin| task.matches_issue(issue, Some(origin)));
                if let Some(origin) = candidates.next()
                    && candidates.next().is_none()
                {
                    counts.entry(origin).or_default().1 += 1;
                }
            }
        }
        counts
    }

    fn site_for_task(&self, task: Option<&kibo::core::scan_task::DashboardTask>) -> Option<String> {
        let id = task?.id;
        if self.selected_task == Some(id) {
            self.normalized_selected_site()
        } else {
            self.task_ui_state.get(&id)?.selected_site.clone()
        }
    }

    fn set_task_query(&mut self, page: usize, query: String) {
        if let Some(id) = self.active_selected_task().map(|t| t.id) {
            let state = self.task_ui_state.entry(id).or_default();
            state.searches.insert(page, query.clone());
        }
        self.search = query;
    }

    fn task_query(&self, id: u64, page: usize) -> &str {
        if self.tab == Tab::Dashboard && self.selected_task == Some(id) && self.page() == page {
            return &self.search;
        }
        self.task_ui_state
            .get(&id)
            .and_then(|state| state.searches.get(&page))
            .map_or("", String::as_str)
    }

    fn task_errors_only(&self, id: u64) -> bool {
        if self.selected_task == Some(id) {
            self.errors_only
        } else {
            self.task_ui_state
                .get(&id)
                .is_some_and(|state| state.errors_only)
        }
    }

    pub(crate) fn sync_crawl_graph_activity(&mut self) {
        use kibo::core::{
            http_message::HttpMessage, http_service::HttpService, log_entry::LogEntry,
            rule_progress,
        };
        let Some(task) = self.active_selected_task().cloned() else {
            self.crawl_graph.select_target(None, None);
            return;
        };
        let mut site = self.normalized_selected_site();
        let sp = task.site_progress();
        if let Some(ref s) = site
            && !sp.is_empty()
            && !sp
                .all()
                .iter()
                .any(|item| rule_progress::site(&item.site) == *s)
        {
            site = None;
            self.selected_site = None;
        }
        if !self.crawl_graph.matches_target(task.id, site.as_deref()) {
            self.page_image_gen = 0;
            self.page_image_handle = None;
            self.page_decode_failed = false;
            self.crawl_graph
                .select_target(Some(task.id), site.as_deref());
        }
        if task.finished
            && !self.crawl_graph.page_is_saved()
            && let Some(page) = self.crawl_graph.current_page().cloned()
        {
            self.crawl_graph
                .set_saved_page_for(task.id, site.as_deref(), None, page);
        }
        let one = site.as_deref().and_then(|s| {
            sp.all()
                .into_iter()
                .find(|item| rule_progress::site(&item.site) == s)
        });
        let stage = if let Some(s) = one {
            if task.paused && !s.status.is_over() {
                "Paused".to_owned()
            } else {
                s.status.label().to_owned()
            }
        } else if task.finished {
            if task.detail.is_empty() {
                "Finished".to_owned()
            } else {
                task.detail.clone()
            }
        } else if task.paused {
            "Paused".to_owned()
        } else {
            let summary = sp.summary();
            if !summary.is_empty() {
                summary
            } else if !task.detail.is_empty() {
                task.detail.clone()
            } else {
                match task.kind {
                    kibo::core::scan_task::Type::LivePassive => "Running".to_owned(),
                    kibo::core::scan_task::Type::LiveActive => "Crawling".to_owned(),
                    kibo::core::scan_task::Type::Audit => "Auditing".to_owned(),
                }
            }
        };
        let found = match one {
            Some(s) => format!(
                "{}: {}, {} {}",
                s.host(),
                s.status.label(),
                s.locations,
                if s.locations == 1 {
                    "location"
                } else {
                    "locations"
                }
            ),
            None => format!("{} locations, {} requests", task.locations, task.requests),
        };
        let mut site_tree: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        let mut latest = Vec::new();
        for (idx, entry) in self.project.entries.iter().enumerate().rev() {
            if !task.matches_entry(entry, site.as_deref()) {
                continue;
            }
            if entry.url.host_str().is_some() {
                let paths = site_tree
                    .entry(rule_progress::site(entry.url.as_str()))
                    .or_default();
                let path = entry.url.path().to_owned();
                if paths.len() < 32 && !paths.contains(&path) {
                    paths.push(path);
                }
            }
            if latest.len() < 64 {
                if let Ok(svc) = entry.url.as_str().parse::<HttpService>() {
                    let mut log = LogEntry::new(
                        entry.tool.as_deref().unwrap_or("crawl"),
                        svc,
                        Some(HttpMessage::new(entry.request.as_bytes().to_vec())),
                    );
                    // Preserve the request instant across site switches and redraws.
                    log.meta.time = kibo::core::log_entry::local_instant(&entry.time)
                        .map(std::time::SystemTime::from)
                        .unwrap_or(std::time::UNIX_EPOCH);
                    log.meta.dashboard_task = Some(task.id);
                    log.meta.number = (idx + 1) as u32;
                    if !entry.response.is_empty() {
                        log.set_response(Some(HttpMessage::new(
                            entry.response.as_bytes().to_vec(),
                        )));
                    }
                    latest.push(std::sync::Arc::new(log));
                }
            }
        }
        let headers: std::collections::HashSet<String> =
            task.session.header_names.iter().cloned().collect();
        self.crawl_graph.set_activity_for(
            task.id,
            site.as_deref(),
            stage,
            task.session.summary_line(),
            found,
            latest,
            headers,
        );
        self.crawl_graph
            .set_sites_for(task.id, site.as_deref(), site_tree.into_iter().collect());
    }

    // The URL is authoritative even for frames received without a site tag.
    fn store_page_shot(&mut self, task_id: u64, site: Option<&str>, shot: StoredPageShot) -> bool {
        use kibo::core::rule_progress;
        let Some(url_site) = kibo::engine::crawl_watch::site_of(&shot.url) else {
            return false;
        };
        let origin = rule_progress::site(&url_site);
        if self.task_by_id(task_id).is_none()
            || site
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_some_and(|s| rule_progress::site(s) != origin)
        {
            return false;
        }
        let shot = std::sync::Arc::new(shot);
        self.site_shots
            .insert((task_id, Some(origin.clone())), shot.clone());
        self.site_shots.insert((task_id, None), shot);
        self.active_selected_task()
            .is_some_and(|task| task.id == task_id)
            && self
                .normalized_selected_site()
                .is_none_or(|selected| selected == origin)
    }

    fn page_clock_ms() -> u64 {
        static START: std::sync::LazyLock<std::time::Instant> =
            std::sync::LazyLock::new(std::time::Instant::now);
        START.elapsed().as_millis() as u64
    }

    fn reload_active_target_page(&mut self) -> Task<Message> {
        self.page_decode_failed = false;
        let Some(task_id) = self.active_selected_task().map(|task| task.id) else {
            self.page_image_handle = None;
            return Task::none();
        };
        let site = self.normalized_selected_site();
        let Some(shot) = self.site_shots.get(&(task_id, site.clone())).cloned() else {
            return Task::none();
        };
        // A project replacement can reuse both task IDs and site names.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let token = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.page_image_gen = token;
        let room = ((self.width / self.zoom.max(0.5)) - 420.0)
            .max(320.0)
            .round() as usize;
        let scale = f64::from(self.zoom.max(1.0));
        let delay = if shot.live {
            self.crawl_graph
                .page_delay_ms(&shot.url, Self::page_clock_ms())
        } else {
            0
        };
        let source = shot.clone();
        Task::perform(
            async move {
                if delay > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
                workers::run(move || {
                    decode_and_scale_page_shot(&source.png, source.css_width, room, scale)
                })
                .await
            },
            move |result| {
                Message::Task(TaskEvent::PageImageReady {
                    token,
                    task_id,
                    site: site.clone(),
                    url: shot.url.clone(),
                    title: shot.title.clone(),
                    pages: shot.pages,
                    live: shot.live,
                    css_width: shot.css_width,
                    result: result.ok().flatten(),
                })
            },
        )
    }

    fn task_event(&mut self, event: TaskEvent) -> Task<Message> {
        match event {
            TaskEvent::Select(id) => {
                if self.task_by_id(id).is_some() {
                    let changed = self.switch_selected_task(Some(id));
                    self.sync_crawl_graph_activity();
                    if changed {
                        return self.reload_active_target_page();
                    }
                }
            }
            TaskEvent::SelectTaskSite(id, site) => {
                if self.selected_task != Some(id)
                    && let Some(window) = self.detached_window_for(id)
                {
                    let next = site.as_deref().map(kibo::core::rule_progress::site);
                    let state = self.task_ui_state.entry(id).or_default();
                    if state.selected_site != next {
                        state.selected_site = next;
                        state.selected_event = None;
                        state.selected_audit_row = None;
                        state.selected_issue = None;
                        if let Some(win) = self.detached_tasks.get_mut(&window) {
                            win.history_row = None;
                            win.offset = 0;
                            win.findings = Default::default();
                        }
                    }
                    return Task::none();
                }
                if self.task_by_id(id).is_some() {
                    let changed = self.switch_selected_task(Some(id));
                    if changed {
                        self.sync_crawl_graph_activity();
                    }
                    if changed
                        && self.normalized_selected_site()
                            == site.as_deref().map(kibo::core::rule_progress::site)
                    {
                        return self.reload_active_target_page();
                    }
                    return self.task_event(TaskEvent::SelectSite(site));
                }
            }
            TaskEvent::ImportRuleProgress(id) => {
                let Some(task) = self.task_by_id(id) else {
                    return Task::none();
                };
                let previous = task.rules_saved.clone();
                let origins: Vec<_> = task
                    .site_progress()
                    .all()
                    .iter()
                    .map(|s| kibo::core::rule_progress::site(&s.site))
                    .collect();
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
                let token = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.rule_import = Some((id, token));
                return Task::perform(
                    async move {
                        let Some(file) = rfd::AsyncFileDialog::new()
                            .set_title("Import rule progress")
                            .add_filter("Rule progress", &["json"])
                            .pick_file()
                            .await
                        else {
                            return Message::Ignore;
                        };
                        let result = workers::run(move || {
                            let data = kibo::read_local(file.path()).map_err(|e| e.to_string())?;
                            let json = std::str::from_utf8(&data).map_err(|e| e.to_string())?;
                            kibo::engine::rule_feed::RuleFeed::merge_export(
                                json, &previous, &origins,
                            )
                        })
                        .await
                        .unwrap_or_else(|err| Err(err.to_owned()));
                        Message::Task(TaskEvent::RuleProgressReady(id, token, result))
                    },
                    std::convert::identity,
                );
            }
            TaskEvent::RuleProgressReady(id, token, result) => {
                if self.rule_import != Some((id, token)) {
                    return Task::none();
                }
                self.rule_import = None;
                let Some(task) = self.task_by_id_mut(id) else {
                    return Task::none();
                };
                match result {
                    Ok(saved) => {
                        task.rules_saved = saved;
                        self.sync_tasks_to_project();
                        self.mark_dirty();
                        self.status = format!("Rule progress updated for task {id}");
                    }
                    Err(message) => self.status = message,
                }
            }
            TaskEvent::SelectSite(site) => {
                let next = site
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(kibo::core::rule_progress::site);
                if self.normalized_selected_site() != next {
                    self.selected_site = next;
                    self.reset_history_selection();
                    self.reset_issue_selection();
                    if let Some(id) = self.selected_task {
                        if let Some(state) = self.task_ui_state.get_mut(&id) {
                            state.selected_event = None;
                            state.selected_audit_row = None;
                            state.selected_issue = None;
                        }
                        if let Some(win) =
                            self.detached_tasks.values_mut().find(|w| w.task_id == id)
                        {
                            win.history_row = None;
                            win.offset = 0;
                            win.findings = Default::default();
                        }
                    }
                    self.traffic.offset = 0;
                    self.reset_table_scroll();
                    self.page_image_gen = 0;
                    self.page_image_handle = None;
                    self.sync_crawl_graph_activity();
                    return self.reload_active_target_page();
                }
            }
            TaskEvent::SelectLogEvent(id, time, line) => {
                if self.selected_task == Some(id) || self.is_task_detached(id) {
                    self.task_ui_state.entry(id).or_default().selected_event = Some((time, line));
                }
            }
            TaskEvent::SelectAuditRow(id, index) => {
                if (self.selected_task == Some(id) || self.is_task_detached(id))
                    && let Some(task) = self.task_by_id(id)
                    && self.issues().nth(index).is_some_and(|issue| {
                        task.matches_issue(issue, self.site_for_task(Some(task)).as_deref())
                    })
                {
                    self.task_ui_state.entry(id).or_default().selected_audit_row = Some(index);
                }
            }
            TaskEvent::ClearTaskLog(id) => {
                if self.selected_task != Some(id) && !self.is_task_detached(id) {
                    return Task::none();
                }
                let Some(task) = self.task_by_id_mut(id) else {
                    return Task::none();
                };
                let changed = !task.logs.is_empty();
                task.logs.clear();
                let state = self.task_ui_state.entry(id).or_default();
                state.selected_event = None;
                state.cleared_at = Some(std::time::SystemTime::now());
                if changed {
                    self.sync_tasks_to_project();
                    self.mark_dirty();
                }
            }
            TaskEvent::AdvanceSchedule(now) => {
                use kibo::core::task_schedule::ScheduledAction;
                let before = self.project.task_schedules.clone();
                let actions = self
                    .task_scheduler
                    .advance_to(&mut self.project.task_schedules, now);
                for action in actions {
                    match action {
                        ScheduledAction::PauseTasks => {
                            self.sync_all_tasks_paused(true);
                            self.status = "Scheduled pause applied.".into();
                        }
                        ScheduledAction::ResumeTasks => {
                            self.sync_all_tasks_paused(false);
                            self.status = "Scheduled resume applied.".into();
                        }
                        ScheduledAction::ScanTarget(target) => {
                            self.auto_scan.seed_url = target;
                            self.open_scan_wizard();
                            let cfg = self.scan_wizard.draft.active_config_panel().config();
                            self.start_auto_scan_with_config(Some(cfg));
                        }
                    }
                }
                if self.project.task_schedules != before {
                    self.mark_dirty();
                }
                return self.on_schedule_tick_blueprints(now);
            }
            TaskEvent::DetachedSearch(window, page, query) => {
                if let Some(win) = self
                    .detached_tasks
                    .get_mut(&window)
                    .filter(|w| w.page == page)
                {
                    let id = win.task_id;
                    win.offset = 0;
                    let state = self.task_ui_state.entry(id).or_default();
                    state.searches.insert(page, query.clone());
                    if self.tab == Tab::Dashboard
                        && self.selected_task == Some(id)
                        && self.page() == page
                    {
                        self.search = query;
                    }
                }
            }
            TaskEvent::DetachedErrors(window, yes) => {
                if let Some(win) = self.detached_tasks.get(&window) {
                    let id = win.task_id;
                    self.task_ui_state.entry(id).or_default().errors_only = yes;
                    if self.selected_task == Some(id) {
                        self.errors_only = yes;
                    }
                }
            }
            TaskEvent::DetachedFinding(window, action) => {
                let Some(win) = self.detached_tasks.get(&window) else {
                    return Task::none();
                };
                let id = win.task_id;
                if let traffic::issues::Action::Select(i) | traffic::issues::Action::Expand(i) =
                    action
                    && !self.task_by_id(id).is_some_and(|task| {
                        self.issues().nth(i).is_some_and(|issue| {
                            task.matches_issue(issue, self.site_for_task(Some(task)).as_deref())
                        })
                    })
                {
                    return Task::none();
                }
                if win.page == 0 && matches!(action, traffic::issues::Action::Select(_)) {
                    let _ = self.task_event(TaskEvent::DetachedPage(window, 2));
                    let _ = self.task_event(TaskEvent::DetachedSearch(window, 2, String::new()));
                }
                if let Some(win) = self.detached_tasks.get_mut(&window) {
                    return win.findings.update(action);
                }
            }
            TaskEvent::DetachedSort(window, field) => {
                if let Some(win) = self.detached_tasks.get_mut(&window) {
                    win.offset = 0;
                    self.sort_dashboard_history(field);
                }
            }
            TaskEvent::DetachedDialog(window, message) => {
                if let Some(win) = self.detached_tasks.get(&window) {
                    let (id, page) = (win.task_id, win.page);
                    let select = self.task_event(TaskEvent::Select(id));
                    self.go(Tab::Dashboard, page);
                    return Task::batch([select, self.update_inner(*message)]);
                }
            }
            TaskEvent::DetachedOffset(window, offset) => {
                if let Some(win) = self.detached_tasks.get_mut(&window) {
                    win.offset = offset;
                }
            }
            TaskEvent::DetachedHistory(window, index) => {
                if let Some(win) = self.detached_tasks.get_mut(&window) {
                    win.history_row = Some(index);
                }
            }
            TaskEvent::SkipSite(task_id, site) => {
                let skipped = self.task_by_id_mut(task_id).is_some_and(|task| {
                    if task.finished {
                        return false;
                    }
                    let origin = kibo::core::rule_progress::site(&site);
                    let ok = task.with_site_progress(|sp| sp.skip(&origin) || sp.skip(&site));
                    if ok {
                        task.push_log(format!("Skip requested for {origin} by the user"));
                    }
                    ok
                });
                if skipped {
                    if self.auto_scan.task_id == Some(task_id)
                        && let Some(handle) = &self.auto_scan.handle
                        && self.task_by_id(task_id).is_some_and(|t| {
                            t.site_progress()
                                .all()
                                .iter()
                                .all(|s| s.status.is_over() || s.skip_asked)
                        })
                    {
                        handle.cancel();
                    }
                    self.sync_crawl_graph_activity();
                    self.sync_tasks_to_project();
                    self.mark_dirty();
                }
            }
            TaskEvent::ChooseGraphFace(face) => {
                self.crawl_graph.choose_face(Some(face));
            }
            TaskEvent::StorePageShot {
                task_id,
                site,
                url,
                title,
                pages,
                png,
                live,
            } => {
                let shot = StoredPageShot {
                    url,
                    title,
                    css_width: 0,
                    pages,
                    live,
                    png,
                };
                if self.store_page_shot(task_id, site.as_deref(), shot) {
                    return self.reload_active_target_page();
                }
            }
            TaskEvent::PageImageReady {
                token,
                task_id,
                site,
                url,
                title,
                pages,
                live,
                css_width,
                result,
            } => {
                if token == 0
                    || token != self.page_image_gen
                    || self.active_selected_task().map(|t| t.id) != Some(task_id)
                    || self.normalized_selected_site() != site
                {
                    return Task::none();
                }
                self.page_image_gen = 0;
                self.page_decode_failed = result.is_none();
                let Some(decoded) = result else {
                    return Task::none();
                };
                let [w, h] = decoded.size;
                let page = kibo::dashboard::crawl_graph::Page {
                    image: decoded.raw_image,
                    fitted: None,
                    css_width: if css_width > 0 { css_width } else { w },
                    url,
                    title,
                    pages,
                };
                // A final image can arrive after the task completion message.
                let applied = if live && self.task_by_id(task_id).is_some_and(|task| !task.finished)
                {
                    self.crawl_graph.set_page_for(
                        task_id,
                        site.as_deref(),
                        None,
                        page,
                        Self::page_clock_ms(),
                    )
                } else {
                    self.crawl_graph
                        .set_saved_page_for(task_id, site.as_deref(), None, page)
                };
                if applied {
                    self.page_image_handle = Some(iced::widget::image::Handle::from_rgba(
                        w as u32,
                        h as u32,
                        decoded.rgba,
                    ));
                }
            }
            TaskEvent::TogglePause(id) => {
                if self.auto_scan.task_id == Some(id)
                    && let Some(handle) = &self.auto_scan.handle
                {
                    let next = !handle.is_paused();
                    handle.set_paused(next);
                    let pool_name = self
                        .task_by_id(id)
                        .map(|t| t.effective_pool_name().to_owned());
                    if let Some(task) = self.task_by_id_mut(id)
                        && !task.finished
                    {
                        task.paused = next;
                        task.push_log(if next { "Task paused" } else { "Task resumed" });
                    }
                    self.gate_sync_pause(id, next);
                    if next {
                        self.resource_allocator.release(id);
                    } else if let Some(pool_name) = pool_name {
                        let pool = self.pool_by_name(&pool_name);
                        self.resource_allocator.acquire(
                            id,
                            &pool,
                            4u32.min(pool.effective_concurrent()),
                        );
                    }
                    self.status = if next {
                        "Automated scan paused.".into()
                    } else {
                        "Automated scan resumed.".into()
                    };
                    if !self.project.tasks.is_empty() {
                        self.sync_tasks_to_project();
                    }
                    return Task::none();
                }
                let mut is_passive_review = false;
                let mut next_paused = None;
                let mut pool_name = None;
                if let Some(task) = self.task_by_id_mut(id)
                    && !task.finished
                {
                    task.paused = !task.paused;
                    task.push_log(if task.paused {
                        "Task paused"
                    } else {
                        "Task resumed"
                    });
                    is_passive_review = task.passive_review;
                    next_paused = Some(task.paused);
                    pool_name = Some(task.effective_pool_name().to_owned());
                }
                if let Some(paused) = next_paused {
                    self.gate_sync_pause(id, paused);
                    if paused {
                        self.resource_allocator.release(id);
                    } else if !is_passive_review && let Some(pool_name) = pool_name {
                        let pool = self.pool_by_name(&pool_name);
                        self.resource_allocator.acquire(id, &pool, 1);
                    }
                }
                if is_passive_review && let Some(p) = next_paused {
                    self.paused = p;
                }
                if !self.project.tasks.is_empty() {
                    self.sync_tasks_to_project();
                }
            }
            TaskEvent::ToggleFacet(idx) => {
                if let Some(slot) = self.task_facets.get_mut(idx) {
                    *slot = !*slot;
                }
            }
            TaskEvent::OpenActions(id) => {
                self.action_task = Some(id);
                self.popup = if self.popup == Some(Popup::TaskActions) {
                    None
                } else {
                    Some(Popup::TaskActions)
                };
            }
            TaskEvent::Detach(id) => {
                self.popup = None;
                if let Some(existing) = self.detached_window_for(id) {
                    return Task::batch([
                        self.task_event(TaskEvent::Select(id)),
                        window::gain_focus(existing),
                    ]);
                }
                let Some(task) = self.task_by_id(id).cloned() else {
                    return Task::none();
                };
                let select = self.task_event(TaskEvent::Select(id));
                let (win_id, open) = window::open(window::Settings {
                    size: iced::Size::new(1040., 680.),
                    min_size: Some(iced::Size::new(720., 480.)),
                    position: window::Position::Centered,
                    icon: icon(),
                    exit_on_close_request: false,
                    ..Default::default()
                });
                self.detached_tasks.insert(
                    win_id,
                    DetachedTaskWindow {
                        task_id: id,
                        page: self.page().min(5),
                        title_draft: task.title,
                        findings: self.traffic.findings.clone(),
                        history_row: None,
                        offset: 0,
                    },
                );
                return Task::batch([select, open.map(|_| Message::Ignore)]);
            }
            TaskEvent::Reattach(win_id) => {
                if let Some(win) = self.detached_tasks.remove(&win_id) {
                    let select = self.task_event(TaskEvent::Select(win.task_id));
                    self.go(Tab::Dashboard, win.page);
                    self.traffic.findings = win.findings;
                    if matches!(win.page, 1 | 4) && win.history_row.is_some() {
                        self.traffic.selected = win.history_row;
                        self.traffic.offset = win.offset;
                    }
                    return Task::batch([select, window::close(win_id)]);
                }
            }
            TaskEvent::ReattachTask(task_id) => {
                if let Some(win_id) = self.detached_window_for(task_id) {
                    self.popup = None;
                    return self.task_event(TaskEvent::Reattach(win_id));
                }
            }
            TaskEvent::FocusDetached(task_id) => {
                self.popup = None;
                if let Some(win_id) = self.detached_window_for(task_id) {
                    return window::gain_focus(win_id);
                }
            }
            TaskEvent::StartRename(id) => {
                if let Some(task) = self.task_by_id(id) {
                    self.task_rename = task.title.clone();
                    self.popup = Some(Popup::RenameTask(id));
                    return iced::widget::operation::focus("rename-task");
                }
            }
            TaskEvent::RenameDraft(s) => {
                self.task_rename = s;
            }
            TaskEvent::CommitRename(id) => {
                let candidate = self.task_rename.clone();
                if self.rename_task_by_id(id, &candidate) {
                    self.popup = None;
                    self.status = format!("Renamed task {id}.");
                }
            }
            TaskEvent::InlineRename(id, s) => {
                for win in self.detached_tasks.values_mut() {
                    if win.task_id == id {
                        win.title_draft.clone_from(&s);
                    }
                }
                if !s.trim().is_empty() {
                    self.rename_task_by_id(id, &s);
                }
            }
            TaskEvent::Delete(id) => {
                self.popup = None;
                if self.auto_scan.task_id == Some(id) {
                    self.stop_auto_scan();
                    self.auto_scan.task_id = None;
                    self.auto_scan.progress = None;
                    self.auto_scan.error = None;
                }
                self.session_runs.remove(&id);
                self.resource_allocator.release(id);
                self.scan_gate
                    .release(kibo::engine::scan_gate::task_key(id));
                self.tasks.retain(|t| t.id != id);
                self.site_shots.retain(|(tid, _), _| *tid != id);
                let changed = self.selected_task == Some(id)
                    && self.switch_selected_task(self.tasks.first().map(|t| t.id));
                self.task_ui_state.remove(&id);
                self.sync_crawl_graph_activity();
                if self.action_task == Some(id) {
                    self.action_task = None;
                }
                self.sync_tasks_to_project();
                self.mark_dirty();
                let reload = if changed {
                    self.reload_active_target_page()
                } else {
                    Task::none()
                };
                if let Some(win_id) = self.detached_window_for(id) {
                    self.detached_tasks.remove(&win_id);
                    return Task::batch([reload, window::close(win_id)]);
                }
                return reload;
            }
            TaskEvent::DetachedPage(win_id, page) => {
                if let Some(win) = self.detached_tasks.get_mut(&win_id) {
                    win.page = page.min(5);
                    win.offset = 0;
                }
            }
            TaskEvent::LiveTitle(s) => {
                self.live_task_form.spec.title = s;
                self.live_task_form.error = None;
            }
            TaskEvent::LiveKind(passive_crawl) => {
                self.live_task_form.spec.passive_crawl = passive_crawl;
                if self.live_task_form.spec.title == "Live audit"
                    || self.live_task_form.spec.title == "Live passive crawl"
                {
                    self.live_task_form.spec.title = if passive_crawl {
                        "Live passive crawl".into()
                    } else {
                        "Live audit".into()
                    };
                }
                if self.live_task_form.spec.configuration == "Audit checks - passive"
                    || self.live_task_form.spec.configuration == "Live passive crawl"
                {
                    self.live_task_form.spec.configuration = if passive_crawl {
                        "Live passive crawl".into()
                    } else {
                        "Audit checks - passive".into()
                    };
                }
                self.live_task_form.error = None;
            }
            TaskEvent::LiveToolProxy(on) => {
                self.live_task_form.spec.proxy = on;
                self.live_task_form.error = None;
            }
            TaskEvent::LiveToolRepeater(on) => {
                self.live_task_form.spec.repeater = on;
                self.live_task_form.error = None;
            }
            TaskEvent::LiveToolIntruder(on) => {
                self.live_task_form.spec.intruder = on;
                self.live_task_form.error = None;
            }
            TaskEvent::LiveScope(mode) => {
                self.live_task_form.scope_mode = mode;
                self.live_task_form.error = None;
            }
            TaskEvent::LiveCustomScope(s) => {
                self.live_task_form.custom_scope = s;
                self.live_task_form.error = None;
            }
            TaskEvent::LiveConfig(s) => {
                self.live_task_form.spec.configuration = s;
                self.live_task_form.error = None;
            }
            TaskEvent::LiveDedupe(on) => {
                self.live_task_form.spec.dedupe = on;
            }
            TaskEvent::LivePool(s) => {
                self.live_task_form.spec.pool_name = s;
            }
            TaskEvent::CreateLiveTask => {
                let mut spec = self.live_task_form.spec.clone();
                if !(spec.proxy || spec.repeater || spec.intruder) {
                    self.live_task_form.error = Some("Select at least one tool to monitor.".into());
                    return Task::none();
                }
                if self.live_task_form.scope_mode == 2
                    && self.live_task_form.custom_scope.trim().is_empty()
                {
                    self.live_task_form.error =
                        Some("Add at least one URL prefix to the custom scope.".into());
                    return Task::none();
                }
                spec.scope = match self.live_task_form.scope_mode {
                    1 => "Suite scope".into(),
                    2 => self.live_task_form.custom_scope.trim().to_owned(),
                    _ => "Everything".into(),
                };
                if spec.pool_name.trim().is_empty() {
                    spec.pool_name = self
                        .project
                        .resource_pools
                        .first()
                        .map_or_else(|| "Default resource pool".into(), |p| p.name.clone());
                }
                let default_title = if spec.passive_crawl {
                    "Live passive crawl"
                } else {
                    "Live audit"
                };
                let title = if spec.title.trim().is_empty() {
                    default_title.to_owned()
                } else {
                    spec.title.trim().to_owned()
                };
                spec.title.clone_from(&title);
                let kind = if spec.passive_crawl {
                    kibo::core::scan_task::Type::LiveActive
                } else {
                    kibo::core::scan_task::Type::LivePassive
                };
                let id = self.allocate_task_id();
                let pool = self.pool_by_name(&spec.pool_name);
                if !self.new_tasks_paused {
                    self.resource_allocator.acquire(id, &pool, 1);
                }
                let mut task = kibo::core::scan_task::DashboardTask {
                    id,
                    kind,
                    title: title.clone(),
                    configuration: if spec.configuration.trim().is_empty() {
                        default_title.into()
                    } else {
                        spec.configuration.trim().to_owned()
                    },
                    scope: spec.scope.clone(),
                    pool_name: spec.pool_name.clone(),
                    paused: self.new_tasks_paused,
                    finished: false,
                    passive_review: false,
                    live_spec: Some(spec.clone()),
                    requests: 0,
                    locations: 0,
                    issues_found: 0,
                    progress_percent: 0,
                    detail: format!("{default_title} active"),
                    error: None,
                    logs: Vec::new(),
                    config_properties: Default::default(),
                    session: Default::default(),
                    sites_saved: String::new(),
                    rules_saved: String::new(),
                    skip_asked_sites: Default::default(),
                };
                task.push_log(format!("{default_title} started. {title}"));
                if spec.dedupe {
                    task.push_log("Ignoring duplicate items based on URL and parameter names");
                }
                task.push_log(format!("Resource pool: {}", spec.pool_name));
                self.tasks.push(task);
                self.sync_tasks_to_project();
                self.switch_selected_task(Some(id));
                self.selected_site = None;
                self.sync_crawl_graph_activity();
                self.live_task_form = LiveTaskForm::default();
                self.popup = None;
                self.mark_dirty();
                self.status = format!("Created live task {id}. {title}");
                self.go(Tab::Dashboard, 0);
            }
        }
        Task::none()
    }

    pub(crate) fn stage_show_response(&mut self, real_url: Option<String>, response_raw: Vec<u8>) {
        self.show_in_browser_url = self.settings.stage_show(real_url, response_raw);
        self.popup = Some(Popup::ShowInBrowser);
    }

    pub(crate) fn on_scope_include_added(&mut self) {
        use kibo::core::history_filter::ProxyLogging;
        if self.project.proxy_logging != ProxyLogging::All {
            return;
        }
        match self.settings.store.current.out_of_scope_action {
            settings::OutOfScopeAction::Stop => {
                self.apply_proxy_logging(ProxyLogging::InScope);
                self.status = "Stopped logging out-of-scope Proxy items.".into();
            }
            settings::OutOfScopeAction::Ask => {
                if self.settings.running_ports().next().is_some() || self.tab == Tab::Proxy {
                    self.out_of_scope_remember = false;
                    self.popup = Some(Popup::OutOfScopePrompt);
                }
            }
            settings::OutOfScopeAction::DoNothing => {}
        }
    }
}

fn decode_and_scale_page_shot(
    png: &[u8],
    css_width: usize,
    room: usize,
    scale: f64,
) -> Option<DecodedPageImage> {
    use kibo::dashboard::page_image::{PageImage, color_image_to_rgba8, decode_png, fit_size};
    let raw = std::sync::Arc::new(decode_png(png)?);
    let effective_css = if css_width > 0 {
        css_width
    } else {
        raw.size[0]
    };
    let fit = fit_size(raw.size, effective_css, room.max(320), scale.max(1.0));
    let mut scaler = PageImage::default();
    let scaled = scaler.scaled(&raw, fit)?;
    Some(DecodedPageImage {
        size: scaled.size,
        rgba: color_image_to_rgba8(&scaled),
        raw_image: raw,
    })
}

#[cfg(test)]
mod dock_transition_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn full_to_docked_animates_chat_shrinking_from_left_to_right() {
        let mut app = App::default();
        app.width = 1280.0;
        app.go(Tab::Chat, 0);
        assert!(app.chat_dock_anim.is_none());

        // Simulate agent calling set_http_to_repeater (Tab::Chat -> Tab::Repeater + dock = true)
        let prev_tab = app.tab;
        let prev_dock = app.chat.dock;
        app.go(Tab::Repeater, 0);
        app.chat.dock = true;
        app.sync_chat_dock_anim(prev_tab, prev_dock);

        let anim = app.chat_dock_anim.expect("should start smooth dock transition");
        assert!((anim.from_frac - 1.0).abs() < 1e-4);
        let expected_to = App::chat_dock_target_frac(1280.0);
        assert!((anim.to_frac - expected_to).abs() < 1e-4);

        // Ease-out cubic curve at midpoint should be > 0.5 of the way to target.
        let mid = anim.frac_at(anim.started + Duration::from_millis(ChatDockAnim::DURATION_MS / 2));
        assert!(mid < 1.0 && mid > expected_to);
        let end = anim.frac_at(anim.started + Duration::from_millis(ChatDockAnim::DURATION_MS));
        assert!((end - expected_to).abs() < 1e-4);
    }

    #[test]
    fn toggle_dock_and_midflight_reversal_preserve_continuity() {
        let mut app = App::default();
        app.width = 1280.0;
        app.go(Tab::Repeater, 0);
        app.chat.dock = false;

        // Open dock (Hidden -> Docked) via update(Message::Chat(Action::Dock))
        let _ = app.update(Message::Chat(chat::Action::Dock));
        assert!(app.chat.dock);
        let anim_in = app.chat_dock_anim.expect("opening dock should animate");
        assert!((anim_in.from_frac - 0.0).abs() < 1e-4);
        assert!(anim_in.to_frac > 0.25);

        // Simulate halfway through open, then immediately close dock (Docked -> Hidden)
        if let Some(a) = app.chat_dock_anim.as_mut() {
            a.started = Instant::now() - Duration::from_millis(ChatDockAnim::DURATION_MS / 2);
        }
        let mid_frac = app.chat_dock_anim.unwrap().frac_at(Instant::now());
        let _ = app.update(Message::Chat(chat::Action::Dock));
        assert!(!app.chat.dock);
        let anim_out = app.chat_dock_anim.expect("closing dock should animate");
        assert!((anim_out.from_frac - mid_frac).abs() < 0.05);
        assert!((anim_out.to_frac - 0.0).abs() < 1e-4);
    }

    #[test]
    fn plain_tab_switch_from_chat_without_dock_stays_instant() {
        let mut app = App::default();
        app.go(Tab::Chat, 0);
        app.chat.dock = false;
        let _ = app.update(Message::Select(Tab::Target));
        assert!(app.chat_dock_anim.is_none());
    }
}
