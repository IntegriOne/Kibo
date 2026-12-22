//! Shared base-list storage for transforming payload generators (from `intruder.AbstractGenerator`).

use serde::{Deserialize, Serialize};

/// Stores the base values extracted from marked payload positions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeneratorBase {
    pub items: Vec<String>,
}

impl GeneratorBase {
    pub fn set(&mut self, items: Vec<String>) {
        self.items = items;
    }

    pub fn items(&self) -> &[String] {
        &self.items
    }
}
