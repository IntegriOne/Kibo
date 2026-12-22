//! Canonical tool and engagement sink registration order from ui.Bootstrap.
use crate::core::{
    suite_context::{MessageSink, SuiteContext},
    tool_module::ToolModule,
};
use std::sync::Arc;

pub const TOOL_TAB_ORDER: &[&str] = &[
    "dashboard",
    "target",
    "proxy",
    "scanner",
    "intruder",
    "repeater",
    "collaborator",
    "sequencer",
    "decoder",
    "comparer",
    "logger",
    "organizer",
    "mcp",
    "discover",
];

pub const ENGAGEMENT_SINKS: &[&str] = &[
    "find references",
    "find comments",
    "find scripts",
    "analyse target",
    "compare site maps",
    "CSRF PoC",
    "clickjacking PoC",
    "content discovery",
    "session macro",
];

pub type SinkFactory = Arc<dyn Fn(&str) -> Option<Arc<dyn MessageSink>> + Send + Sync>;

/// Registers all supplied tool modules in the canonical order and wires available engagement sinks.
pub fn register_tools(
    ctx: &SuiteContext,
    tools: impl IntoIterator<Item = Box<dyn ToolModule<SuiteContext, dyn MessageSink>>>,
    engagement_factory: Option<SinkFactory>,
) -> Vec<Box<dyn ToolModule<SuiteContext, dyn MessageSink>>> {
    let mut registered = Vec::new();
    for mut tool in tools {
        tool.init(ctx);
        if let Some(sink) = tool.sink() {
            ctx.register_sink(tool.name(), sink);
        }
        registered.push(tool);
    }
    if let Some(factory) = engagement_factory {
        for &sink_name in ENGAGEMENT_SINKS {
            if let Some(sink) = factory(sink_name) {
                ctx.register_sink(sink_name, sink);
            }
        }
    }
    registered
}
