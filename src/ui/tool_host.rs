//! Shell lifecycle events from ui.ToolHost.
use crate::core::tool_module::ToolModule;

/// The UI thread registers and unregisters a runtime tool in the suite context
/// together with its tabs and menus. Ownership prevents a second registration.
pub trait ToolHost<Context, Sink: ?Sized> {
    type Handle;
    fn tool_added(&mut self, module: Box<dyn ToolModule<Context, Sink>>) -> Self::Handle;
    fn tool_removed(&mut self, handle: Self::Handle);
}
