//! Only user preferences and named presets belong here. Project
//! data and captured messages never enter the per-user preferences file.
use super::*;
use kibo::core::header_visibility::HeaderVisibility;
use kibo::proxy::local_listener::InterceptWait;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Debug, Copy, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Accent {
    #[default]
    #[serde(alias = "Blue")]
    Sand,
    Teal,
    Purple,
    Red,
    Amber,
    Custom([u8; 3]),
}

impl Accent {
    pub fn hex(self) -> String {
        let [r, g, b, _] = self.color().into_rgba8();
        format!("#{r:02X}{g:02X}{b:02X}")
    }

    pub fn hex_for(self, dark: bool) -> String {
        let [r, g, b, _] = self.color_for(dark).into_rgba8();
        format!("#{r:02X}{g:02X}{b:02X}")
    }

    pub fn from_rgb(rgb: [u8; 3]) -> Self {
        if rgb == [0xEE, 0xDE, 0xC5] || rgb == [0x4A, 0x33, 0x21] {
            Self::Sand
        } else {
            Self::Custom(rgb)
        }
    }
    pub fn color(self) -> Color {
        match self {
            Self::Sand => ACCENT,
            Self::Teal => Color::from_rgb8(0, 109, 102),
            Self::Purple => Color::from_rgb8(106, 68, 163),
            Self::Red => Color::from_rgb8(170, 46, 60),
            Self::Custom([r, g, b]) => Color::from_rgb8(r, g, b),
            Self::Amber => Color::from_rgb8(147, 87, 10),
        }
    }
    pub fn color_for(self, dark: bool) -> Color {
        match self {
            Self::Sand => {
                if dark {
                    ACCENT
                } else {
                    ACCENT_LIGHT
                }
            }
            other => other.color(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TitleAction {
    Browser,
    Palette,
    Search,
}

impl TitleAction {
    pub const ALL: [Self; 3] = [Self::Browser, Self::Palette, Self::Search];
    pub fn icon(self) -> (&'static str, &'static str) {
        match self {
            Self::Browser => ("\u{e774}", "◎"),
            Self::Palette => ("", ">_"),
            Self::Search => ("\u{e721}", "⌕"),
        }
    }
}
impl std::fmt::Display for TitleAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Browser => "Open browser",
            Self::Palette => "Open command palette",
            Self::Search => "Open search window",
        })
    }
}

/// What a new Intruder tab starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum NewTab {
    #[default]
    Default,
    FirstTab,
    LastTab,
}

/// What to do about out-of-scope Proxy history logging when a target is added to scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OutOfScopeAction {
    Stop,
    #[default]
    Ask,
    DoNothing,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    pub title_actions: Vec<TitleAction>,
    pub hotkeys: crate::shortcuts::Bindings,
    pub dark: bool,
    pub accent: Accent,
    pub zoom: u16,
    pub merge_title: bool,
    pub group_evidence: bool,
    pub expand_evidence: bool,
    pub zebra: bool,
    pub memory: bool,
    pub sync: bool,
    pub editor_size: u8,
    pub highlight: [bool; 2],
    pub editor_views: [crate::message_view::EditorViews; 2],
    pub body_charset: crate::message_view::BodyCharset,
    pub hidden_headers: [HeaderVisibility; 2],
    pub pretty: bool,
    pub wrap: bool,
    pub endings: bool,
    pub line_numbers: bool,
    pub hide_decoded_on_hover: bool,
    pub case_sensitive: bool,
    pub regex: bool,
    pub auto_scroll: bool,
    pub inspector_left: bool,
    pub inspector_collapsed: bool,
    pub intruder_left: bool,
    pub intruder_collapsed: bool,
    pub hide_intruder_intro: bool,
    /// What a new Intruder tab starts with.
    pub intruder_new_tab: NewTab,
    /// Whether Auto § wraps each value or puts an empty position after it.
    pub intruder_auto_place_append: bool,
    /// Closing a running attack: 0 background, 1 delete, 2 ask.
    pub intruder_close_running: u8,
    /// Closing a finished attack: 0 save, 1 memory, 2 delete, 3 ask.
    pub intruder_close_finished: u8,
    /// Whether predefined payload lists come from a custom directory.
    pub intruder_lists_custom: bool,
    /// That directory, when Intruder loads lists from one.
    pub intruder_lists_dir: String,
    /// Set once "Don't show this again" is chosen on the Payloads introduction.
    pub hide_intruder_payloads_intro: bool,
    pub hide_repeater_intro: bool,
    pub visible: [bool; 7],
    pub expanded: [bool; 7],
    pub inspector_wrap: [bool; 7],
    pub order: [usize; 7],
    pub pause: bool,
    pub startup: Start,
    pub intercept_start: proxy::InterceptStart,
    pub intercept_wait: InterceptWait,
    pub out_of_scope_action: OutOfScopeAction,
    pub browser_store_data: bool,
    pub browser_data_folder: String,
    pub browser_no_sandbox: bool,
    pub browser_gpu: bool,
    pub browser_log: bool,
    pub browser_log_folder: String,
    pub browser_relax_security: bool,
    /// Collaborator server URL; empty selects the public defaults.
    pub collaborator_server: String,
    /// Optional auth token for a self-hosted Collaborator server.
    pub collaborator_token: String,
    /// Where interactions are polled from when not the server itself.
    pub collaborator_polling: String,
    /// Fetch the Collaborator polling endpoint over plain HTTP.
    pub collaborator_poll_http: bool,
    /// Collaborator entirely off (the legacy suite's `oast.mode` = none).
    pub collaborator_disabled: bool,
    pub confirm_exit: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Start {
    #[default]
    Dashboard,
    Target,
    Proxy,
    Logger,
    Organizer,
    Discover,
}

impl Start {
    pub const ALL: [Self; 6] = [
        Self::Dashboard,
        Self::Target,
        Self::Proxy,
        Self::Logger,
        Self::Organizer,
        Self::Discover,
    ];
    pub fn tab(self) -> Tab {
        match self {
            Self::Dashboard => Tab::Dashboard,
            Self::Target => Tab::Target,
            Self::Proxy => Tab::Proxy,
            Self::Logger => Tab::Logger,
            Self::Organizer => Tab::Organizer,
            Self::Discover => Tab::Discover,
        }
    }
}

impl std::fmt::Display for Start {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.tab().label())
    }
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            hotkeys: Default::default(),
            title_actions: vec![TitleAction::Browser, TitleAction::Palette],
            dark: false,
            accent: Accent::Sand,
            zoom: 100,
            merge_title: cfg!(windows),
            group_evidence: true,
            expand_evidence: false,
            zebra: true,
            memory: true,
            sync: false,
            editor_size: 14,
            highlight: [true; 2],
            editor_views: Default::default(),
            body_charset: Default::default(),
            hidden_headers: [
                HeaderVisibility::defaults(false),
                HeaderVisibility::defaults(true),
            ],
            pretty: true,
            wrap: true,
            endings: false,
            line_numbers: true,
            hide_decoded_on_hover: false,
            case_sensitive: false,
            regex: false,
            auto_scroll: false,
            inspector_left: false,
            inspector_collapsed: false,
            intruder_left: false,
            intruder_new_tab: NewTab::default(),
            intruder_auto_place_append: false,
            intruder_close_running: 2,
            intruder_close_finished: 3,
            intruder_lists_custom: false,
            intruder_lists_dir: String::new(),
            hide_intruder_payloads_intro: false,
            intruder_collapsed: false,
            hide_intruder_intro: false,
            hide_repeater_intro: false,
            visible: [true; 7],
            expanded: [true, false, false, false, false, false, false],
            inspector_wrap: [true, false, false, false, false, false, false],
            order: [0, 1, 2, 3, 4, 5, 6],
            pause: false,
            startup: Start::Dashboard,
            intercept_start: proxy::InterceptStart::Never,
            intercept_wait: InterceptWait::UntilDecision,
            out_of_scope_action: OutOfScopeAction::Ask,
            browser_store_data: true,
            browser_data_folder: String::new(),
            browser_no_sandbox: false,
            browser_gpu: true,
            browser_log: false,
            browser_log_folder: String::new(),
            browser_relax_security: true,
            collaborator_server: String::new(),
            collaborator_token: String::new(),
            collaborator_polling: String::new(),
            collaborator_poll_http: false,
            collaborator_disabled: false,
            confirm_exit: false,
        }
    }
}

impl Preferences {
    pub(super) fn validate(&self) -> kibo::Result<()> {
        self.hotkeys.validate()?;
        if !crate::message_view::BodyCharset::supports(&self.body_charset.name) {
            return Err("Unsupported message editor character set".into());
        }
        if self
            .hidden_headers
            .iter()
            .flat_map(|h| &h.names)
            .any(|n| !HeaderVisibility::valid_name(n))
        {
            return Err("Invalid header name in message editor settings".into());
        }
        if self.title_actions.len() > TitleAction::ALL.len()
            || self
                .title_actions
                .iter()
                .enumerate()
                .any(|(i, a)| self.title_actions[..i].contains(a))
        {
            return Err("Invalid title bar actions".into());
        }
        let mut order = self.order;
        order.sort_unstable();
        if order != [0, 1, 2, 3, 4, 5, 6]
            || !(80..=200).contains(&self.zoom)
            || !(10..=22).contains(&self.editor_size)
        {
            return Err("Invalid display size or Inspector order".into());
        }
        Ok(())
    }

    pub fn browser_settings(&self) -> kibo::core::settings::Settings {
        use kibo::proxy::browser_flags;
        let cfg = kibo::core::settings::Settings::default();
        let _ = cfg.set_bool(browser_flags::STORE_DATA, self.browser_store_data);
        let _ = cfg.set(browser_flags::DATA_FOLDER, &self.browser_data_folder);
        let _ = cfg.set_bool(browser_flags::NO_SANDBOX, self.browser_no_sandbox);
        let _ = cfg.set_bool(browser_flags::GPU, self.browser_gpu);
        let _ = cfg.set_bool(browser_flags::LOG, self.browser_log);
        let _ = cfg.set(browser_flags::LOG_FOLDER, &self.browser_log_folder);
        let _ = cfg.set_bool(browser_flags::RELAX_KEY, self.browser_relax_security);
        cfg
    }

    pub fn theme(&self) -> iced::Theme {
        let mut palette = if self.dark {
            iced::Theme::Dark
        } else {
            iced::Theme::Light
        }
        .palette();
        palette.background = if self.dark { DARK_BG } else { BG };
        palette.text = if self.dark { DARK_INK } else { INK };
        palette.primary = self.accent.color_for(self.dark);
        iced::Theme::custom(
            format!(
                "Kibo {:?} {}",
                self.accent,
                if self.dark { "Dark" } else { "Light" }
            ),
            palette,
        )
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Store {
    pub(crate) proxy: super::proxy::Config,
    // Local listener settings belong to this device, outside projects and imported presets.
    pub(crate) mcp: crate::tools::mcp::Startup,
    // Disk backup permissions stay local and outside imported presets.
    pub backup: crate::projects::backup::Options,
    pub current: Preferences,
    pub presets: BTreeMap<String, Preferences>,
}

fn valid_preset_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty() && trimmed == name && trimmed.chars().count() <= 80
}

fn parse_object(bytes: &[u8]) -> kibo::Result<serde_json::Value> {
    let value: serde_json::Value = serde_json::from_slice(crate::platform::without_bom(bytes))?;
    if !value.is_object() {
        return Err("Expected a JSON configuration object".into());
    }
    Ok(value)
}

// Old profiles always stored the reload flag. Strip only retired settings
// before strict deserialization so unrelated unknown fields still fail.
fn migrate_preferences(value: &mut serde_json::Value) {
    let Some(prefs) = value.as_object_mut() else {
        return;
    };
    prefs.remove("reload_extensions");
    if let Some(keys) = prefs
        .get_mut("hotkeys")
        .and_then(serde_json::Value::as_object_mut)
    {
        for name in [
            "Go to Extensions > Installed",
            "Go to Extensions > Custom checks",
            "Delete custom scan checks",
            "Duplicate custom scan checks",
            "Edit custom scan check",
            "Send to Custom scan checks editor",
        ] {
            keys.remove(name);
        }
    }
}

impl Store {
    pub fn path() -> Option<PathBuf> {
        crate::platform::settings_path()
    }

    pub fn validate(&self) -> kibo::Result<()> {
        if !(1..=99999).contains(&self.backup.minutes) {
            return Err("Invalid automatic backup interval".into());
        }
        self.current.validate()?;
        for (name, p) in &self.presets {
            if !valid_preset_name(name) {
                return Err("Invalid configuration name".into());
            }
            p.validate()?;
        }
        Ok(())
    }

    pub fn load(path: &Path) -> kibo::Result<Self> {
        let mut value = parse_object(&kibo::read_local(path)?)?;
        if let Some(current) = value.get_mut("current") {
            migrate_preferences(current);
        }
        if let Some(presets) = value
            .get_mut("presets")
            .and_then(serde_json::Value::as_object_mut)
        {
            for prefs in presets.values_mut() {
                migrate_preferences(prefs);
            }
        }
        let mut data: Self = serde_json::from_value(value)?;
        data.proxy.migrate_listener_startup();
        if let Some(start) = data.proxy.legacy_intercept_start.take() {
            data.current.intercept_start = start;
        }
        data.validate()?;
        Ok(data)
    }

    pub fn save(&self, path: &Path) -> kibo::Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut user;
        let settings = if self.proxy.project_interception_active() {
            user = self.clone();
            user.proxy.restore_user_interception();
            &user
        } else {
            self
        };
        kibo::save_local(path, &serde_json::to_vec_pretty(settings)?)
    }

    pub fn export(prefs: &Preferences, path: &Path) -> kibo::Result<()> {
        prefs.validate()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        kibo::save_local(path, &serde_json::to_vec_pretty(prefs)?)
    }

    pub fn import(path: &Path) -> kibo::Result<Preferences> {
        let mut value = parse_object(&kibo::read_local(path)?)?;
        migrate_preferences(&mut value);
        let prefs: Preferences = serde_json::from_value(value)?;
        prefs.validate()?;
        Ok(prefs)
    }
}

#[derive(Clone, Debug)]
pub enum Change {
    AddTitle(TitleAction),
    RemoveTitle(TitleAction),
    MoveTitle(usize, usize),
    ResetTitle,
    Dark(bool),
    Accent(Accent),
    Zoom(u16),
    MergeTitle(bool),
    GroupEvidence(bool),
    ExpandEvidence(bool),
    Zebra(bool),
    Memory(bool),
    Sync(bool),
    EditorSize(u8),
    Highlight(usize, bool),
    EditorView(usize, crate::message_view::ViewChange),
    CharsetMode(crate::message_view::CharsetMode),
    CharsetName(String),
    ResetCharset,
    HideHeaders(usize, bool),
    RemoveHeader(usize, String),
    ClearHeaders(usize),
    ResetHeaders(usize),
    Pretty(bool),
    Wrap(bool),
    Endings(bool),
    LineNumbers(bool),
    HideDecodedOnHover(bool),
    Case(bool),
    Regex(bool),
    AutoScroll(bool),
    Left(bool),
    InspectorCollapsed(bool),
    ResetSidePanel,
    ResetInspector,
    ResetEditorDisplay,
    ResetEditorSearch,
    IntruderLeft(bool),
    IntruderCollapsed(bool),
    ResetIntruderLayout,
    ResetIntruderAutoPlace,
    ResetIntruderNewTab,
    ResetIntruderClose,
    ResetIntruderLists,
    IntruderNewTab(NewTab),
    IntruderAutoPlace(bool),
    IntruderCloseRunning(u8),
    IntruderCloseFinished(u8),
    IntruderListsCustom(bool),
    IntruderListsDir(String),
    HidePayloadsIntro(bool),
    Visible(usize, bool),
    Expanded(usize, bool),
    InspectorWrap(usize, bool),
    Move(usize, usize),
    Pause(bool),
    Startup(Start),
    InterceptStartup(proxy::InterceptStart),
    InterceptWaiting(InterceptWait),
    OutOfScopeAction(OutOfScopeAction),
    BrowserStoreData(bool),
    BrowserDataFolder(String),
    BrowserNoSandbox(bool),
    BrowserGpu(bool),
    BrowserLog(bool),
    BrowserLogFolder(String),
    BrowserRelaxSecurity(bool),
    ResetBrowserData,
    ResetBrowserRunning,
    ResetBrowserLogging,
    ResetBrowserTesting,
    ConfirmExit(bool),
    CollaboratorServer(String),
    CollaboratorToken(String),
    CollaboratorPolling(String),
    CollaboratorPollHttp(bool),
    CollaboratorDisabled(bool),
}

impl Change {
    pub fn apply(&self, p: &mut Preferences) {
        use Change::*;
        match self {
            AddTitle(action) => {
                if !p.title_actions.contains(action) {
                    p.title_actions.push(*action);
                }
            }
            RemoveTitle(action) => p.title_actions.retain(|v| v != action),
            MoveTitle(from, to) => {
                if *from < p.title_actions.len() && *to < p.title_actions.len() {
                    let removed = p.title_actions.remove(*from);
                    p.title_actions.insert(*to, removed);
                }
            }
            ResetTitle => p.title_actions = Preferences::default().title_actions,
            Dark(v) => p.dark = *v,
            Accent(v) => p.accent = *v,
            Zoom(v) => p.zoom = v.clamp(&80, &200).to_owned(),
            MergeTitle(v) => p.merge_title = *v,
            GroupEvidence(v) => p.group_evidence = *v,
            ExpandEvidence(v) => p.expand_evidence = *v,
            Zebra(v) => p.zebra = *v,
            Memory(v) => p.memory = *v,
            Sync(v) => p.sync = *v,
            EditorSize(v) => p.editor_size = (*v).clamp(10, 22),
            Highlight(i, v) => {
                if let Some(slot) = p.highlight.get_mut(*i) {
                    *slot = *v;
                }
            }
            EditorView(side, action) => {
                if let Some(views) = p.editor_views.get_mut(*side) {
                    views.change(*side == 1, *action);
                }
            }
            HideHeaders(side, on) => p.hidden_headers[*side].enabled = *on,
            CharsetMode(mode) => p.body_charset.mode = *mode,
            CharsetName(name) => {
                if crate::message_view::BodyCharset::supports(name) {
                    p.body_charset.name.clone_from(name);
                    p.body_charset.mode = crate::message_view::CharsetMode::Specific;
                }
            }
            ResetCharset => p.body_charset = Default::default(),
            RemoveHeader(side, name) => p.hidden_headers[*side].names.retain(|n| n != name),
            ClearHeaders(side) => p.hidden_headers[*side].names.clear(),
            ResetHeaders(side) => p.hidden_headers[*side] = HeaderVisibility::defaults(*side == 1),
            Pretty(v) => p.pretty = *v,
            Wrap(v) => p.wrap = *v,
            Endings(v) => p.endings = *v,
            LineNumbers(v) => p.line_numbers = *v,
            HideDecodedOnHover(v) => p.hide_decoded_on_hover = *v,
            Case(v) => p.case_sensitive = *v,
            Regex(v) => p.regex = *v,
            AutoScroll(v) => p.auto_scroll = *v,
            Left(v) => p.inspector_left = *v,
            InspectorCollapsed(v) => p.inspector_collapsed = *v,
            ResetSidePanel => {
                let defaults = Preferences::default();
                p.inspector_left = defaults.inspector_left;
                p.inspector_collapsed = defaults.inspector_collapsed;
            }
            ResetInspector => {
                let defaults = Preferences::default();
                p.visible = defaults.visible;
                p.expanded = defaults.expanded;
                p.inspector_wrap = defaults.inspector_wrap;
                p.order = defaults.order;
            }
            ResetEditorDisplay => {
                let defaults = Preferences::default();
                p.highlight = defaults.highlight;
                p.pretty = defaults.pretty;
                p.hide_decoded_on_hover = defaults.hide_decoded_on_hover;
                p.line_numbers = defaults.line_numbers;
                p.wrap = defaults.wrap;
                p.endings = defaults.endings;
            }
            ResetEditorSearch => {
                let defaults = Preferences::default();
                p.case_sensitive = defaults.case_sensitive;
                p.regex = defaults.regex;
                p.auto_scroll = defaults.auto_scroll;
            }
            IntruderLeft(v) => p.intruder_left = *v,
            IntruderNewTab(v) => p.intruder_new_tab = *v,
            IntruderAutoPlace(v) => p.intruder_auto_place_append = *v,
            IntruderCloseRunning(v) => p.intruder_close_running = (*v).min(2),
            IntruderCloseFinished(v) => p.intruder_close_finished = (*v).min(3),
            IntruderListsCustom(v) => p.intruder_lists_custom = *v,
            IntruderListsDir(v) => {
                p.intruder_lists_dir = v.clone();
                if !v.trim().is_empty() {
                    p.intruder_lists_custom = true;
                }
            }
            HidePayloadsIntro(v) => p.hide_intruder_payloads_intro = *v,
            IntruderCollapsed(v) => p.intruder_collapsed = *v,
            ResetIntruderLayout => {
                p.intruder_left = false;
                p.intruder_collapsed = false;
            }
            ResetIntruderAutoPlace => p.intruder_auto_place_append = false,
            ResetIntruderNewTab => p.intruder_new_tab = NewTab::Default,
            ResetIntruderClose => {
                p.intruder_close_running = 2;
                p.intruder_close_finished = 3;
            }
            ResetIntruderLists => {
                p.intruder_lists_custom = false;
                p.intruder_lists_dir.clear();
            }
            Visible(i, v) => {
                if let Some(slot) = p.visible.get_mut(*i) {
                    *slot = *v;
                }
            }
            Expanded(i, v) => {
                if let Some(slot) = p.expanded.get_mut(*i) {
                    *slot = *v;
                }
            }
            InspectorWrap(i, v) => {
                if let Some(slot) = p.inspector_wrap.get_mut(*i) {
                    *slot = *v;
                }
            }
            Move(a, b) => {
                if *a < p.order.len() && *b < p.order.len() {
                    p.order.swap(*a, *b);
                }
            }
            Pause(v) => p.pause = *v,
            Startup(v) => p.startup = *v,
            InterceptStartup(v) => p.intercept_start = *v,
            InterceptWaiting(v) => p.intercept_wait = *v,
            OutOfScopeAction(v) => p.out_of_scope_action = *v,
            BrowserStoreData(v) => p.browser_store_data = *v,
            BrowserDataFolder(v) => p.browser_data_folder = v.clone(),
            BrowserNoSandbox(v) => p.browser_no_sandbox = *v,
            BrowserGpu(v) => p.browser_gpu = *v,
            BrowserLog(v) => p.browser_log = *v,
            BrowserLogFolder(v) => p.browser_log_folder = v.clone(),
            BrowserRelaxSecurity(v) => p.browser_relax_security = *v,
            ResetBrowserData => {
                p.browser_store_data = true;
                p.browser_data_folder.clear();
            }
            ResetBrowserRunning => {
                p.browser_no_sandbox = false;
                p.browser_gpu = true;
            }
            ResetBrowserLogging => {
                p.browser_log = false;
                p.browser_log_folder.clear();
            }
            ResetBrowserTesting => p.browser_relax_security = true,
            ConfirmExit(v) => p.confirm_exit = *v,
            CollaboratorServer(v) => p.collaborator_server = v.clone(),
            CollaboratorToken(v) => p.collaborator_token = v.clone(),
            CollaboratorPolling(v) => p.collaborator_polling = v.clone(),
            CollaboratorPollHttp(v) => p.collaborator_poll_http = *v,
            CollaboratorDisabled(v) => p.collaborator_disabled = *v,
        }
    }
}

impl Preferences {
    /// Collaborator registration options from the saved settings
    /// (The original implementation reads `oast.server`, `oast.token`, `oast.polling`, `oast.pollHttp`).
    pub fn collaborator_options(&self) -> kibo::oast::collaborator::CollaboratorOptions {
        kibo::oast::collaborator::CollaboratorOptions {
            server: self.collaborator_server.clone(),
            token: self.collaborator_token.clone(),
            polling: self.collaborator_polling.clone(),
            poll_http: self.collaborator_poll_http,
            disabled: self.collaborator_disabled,
        }
    }
}
