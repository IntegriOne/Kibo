//! Out-of-process multi-language IPC extension runtime and server-driven UI protocol.
pub mod manifest;
pub mod protocol;
pub mod runtime;
pub mod ui_tree;

pub use manifest::{API_VERSION, ExtensionManifest, Permission, SubscriptionFilter};
pub use protocol::{
    ExtIssue, ExtOrganizerItem, ExtRepeaterRequest, HostAction, HttpExchangeEvent, HttpHookParams,
    HttpHookResult, InitParams, ProjectSwitchedEvent, UiEventParams,
};
pub use runtime::{ExtensionHost, ExtensionStatus, ExtensionUiSurface};
pub use ui_tree::{BadgeTone, KeyValueItem, TableColumn, TableRow, UiEventKind, UiNode};
