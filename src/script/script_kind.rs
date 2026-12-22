//! Script library metadata from script.ScriptKind.
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ScriptKind {
    #[default]
    Filter,
    CustomAction,
    ScanCheck,
    TableColumn,
}
impl ScriptKind {
    pub const ALL: [Self; 4] = [
        Self::Filter,
        Self::CustomAction,
        Self::ScanCheck,
        Self::TableColumn,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::Filter => "Filter",
            Self::CustomAction => "Custom action",
            Self::ScanCheck => "Custom scan check",
            Self::TableColumn => "Custom column",
        }
    }
    pub fn signature(self) -> &'static str {
        match self {
            Self::Filter => {
                "boolean matches(HttpRequestResponse requestResponse, Utilities utilities)"
            }
            Self::CustomAction => {
                "void action(HttpRequestResponse requestResponse, Utilities utilities)"
            }
            Self::ScanCheck => "List<Issue> check(HttpRequestResponse base, Utilities utilities)",
            Self::TableColumn => {
                "Object column(HttpRequestResponse requestResponse, Utilities utilities)"
            }
        }
    }
    pub fn entry(self) -> &'static str {
        match self {
            Self::Filter => "matches",
            Self::CustomAction => "action",
            Self::ScanCheck => "check",
            Self::TableColumn => "column",
        }
    }
    pub fn prefix(self) -> char {
        match self {
            Self::Filter => 'F',
            Self::CustomAction => 'S',
            Self::ScanCheck => 'K',
            Self::TableColumn => 'T',
        }
    }
    pub fn interface(self) -> &'static str {
        match self {
            Self::Filter => "FilterFn",
            Self::CustomAction => "CustomActionFn",
            Self::ScanCheck => "CheckFn",
            Self::TableColumn => "TableColumnFn",
        }
    }
    pub fn runnable(self) -> bool {
        !self.interface().is_empty()
    }
    pub fn of(label: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|kind| {
                kind.label().eq_ignore_ascii_case(label)
                    || kind.dir().replace('-', "_").eq_ignore_ascii_case(label)
            })
            .unwrap_or_default()
    }
    pub fn dir(self) -> &'static str {
        match self {
            Self::Filter => "filter",
            Self::CustomAction => "custom-action",
            Self::ScanCheck => "scan-check",
            Self::TableColumn => "table-column",
        }
    }
    pub fn directory(self, root: &Path) -> PathBuf {
        root.join(self.dir())
    }
    pub fn root(home: &Path) -> PathBuf {
        home.join(".kibo").join("scripts")
    }
}
