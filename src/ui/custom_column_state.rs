//! Portable column definitions from ui.CustomColumnState.
//! Local approvals live outside the project document.
use crate::{
    core::{Result, settings::Settings},
    script::{
        enabled_scripts::{self, EnabledScripts},
        script_kind::ScriptKind,
    },
};
use serde::{Deserialize, Serialize};

pub use crate::core::HistoryColumn as Def;
#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomColumnState {
    columns: Vec<Def>,
}

fn pin_name(source: &str) -> String {
    format!("Applied column {}", &enabled_scripts::pin(source)[..16])
}
impl CustomColumnState {
    pub fn new(columns: Vec<Def>) -> Self {
        Self { columns }
    }
    pub fn columns(&self) -> &[Def] {
        &self.columns
    }
    pub fn is_empty(&self) -> bool {
        self.columns.is_empty()
    }
    pub fn may_run(source: Option<&str>, local: &Settings) -> bool {
        let pins = EnabledScripts::new(local, ScriptKind::TableColumn);
        source.is_some_and(|s| pins.is_enabled(&pin_name(s), s))
    }
    /// Called only on the runnable subset when saving locally. Never pin
    /// definitions read from a file just because that file was saved again.
    pub(super) fn pin(&self, local: &Settings) -> Result<()> {
        let mut pins = EnabledScripts::new(local, ScriptKind::TableColumn);
        for source in self.columns.iter().filter_map(|c| c.source.as_deref()) {
            let name = pin_name(source);
            if !pins.is_enabled(&name, source) {
                pins.enable(&name, source)?;
            }
        }
        Ok(())
    }
}
