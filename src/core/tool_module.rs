//! Lifecycle and contributions from core.ToolModule.
use serde_json::Value;
use std::sync::Arc;

pub struct Tab {
    pub title: String,
}
pub struct Menu {
    pub title: String,
}
/// The shell provides its own context and message sink contract. A tool
/// implements only the optional hooks it supports.
pub trait ToolModule<Context, Sink: ?Sized>: Send {
    fn name(&self) -> &str;
    fn tabs(&mut self) -> Vec<Tab>;
    fn menus(&mut self) -> Vec<Menu> {
        Vec::new()
    }
    fn always_tabbed(&self) -> bool {
        false
    }
    fn sink(&self) -> Option<Arc<Sink>> {
        None
    }
    fn init(&mut self, _ctx: &Context) {}
    fn shutdown(&mut self) {}
    fn save_state(&self) -> Option<Value> {
        None
    }
    fn restore_state(&mut self, _state: Value) {}
}
