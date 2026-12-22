//! Settings > Tools > Intruder panel (from `intruder.IntruderSettingsPanel`).

pub const THREADS_KEY: &str = "intruder.threads";
pub const THROTTLE_KEY: &str = "intruder.throttleMs";
pub const REDIRECTS_KEY: &str = "intruder.followRedirects";
pub const SIDE_POSITION: &str = "intruder.side.position";
pub const SIDE_MODE: &str = "intruder.side.mode";
pub const AUTO_PLACE: &str = "intruder.autoPlace";
pub const NEW_TAB: &str = "intruder.newTab";
pub const CLOSE_RUNNING: &str = "intruder.close.running";
pub const CLOSE_FINISHED: &str = "intruder.close.finished";
pub const LISTS: &str = "intruder.lists";
pub const LISTS_DIR: &str = "intruder.lists.dir";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SidePosition {
    Left,
    #[default]
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SideMode {
    #[default]
    Auto,
    Collapsed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutoPlaceMode {
    #[default]
    Replace,
    Append,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NewTabConfig {
    #[default]
    Default,
    FirstTab,
    LastTab,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CloseRunningBehavior {
    Background,
    Delete,
    #[default]
    Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CloseFinishedBehavior {
    Save,
    Memory,
    Delete,
    #[default]
    Ask,
}

/// Global Intruder tool settings.
#[derive(Debug, Clone, Default)]
pub struct IntruderSettingsPanel {
    pub side_position: SidePosition,
    pub side_mode: SideMode,
    pub auto_place: AutoPlaceMode,
    pub new_tab: NewTabConfig,
    pub close_running: CloseRunningBehavior,
    pub close_finished: CloseFinishedBehavior,
    pub use_custom_lists: bool,
    pub custom_lists_dir: String,
}

impl IntruderSettingsPanel {}
