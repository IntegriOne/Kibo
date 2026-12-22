//! Null payloads generator (from `intruder.NullPayloadsGenerator`).

use crate::intruder::payload_generator::{CAP, PayloadGenerator};
use serde::{Deserialize, Serialize};

/// Generates empty payloads either a fixed number of times or up to `CAP` when indefinite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NullPayloadsGenerator {
    pub indefinite: bool,
    pub count_text: String,
}

impl Default for NullPayloadsGenerator {
    fn default() -> Self {
        Self {
            indefinite: false,
            count_text: "100".to_string(),
        }
    }
}

impl NullPayloadsGenerator {
    fn fixed_count(&self) -> usize {
        self.count_text.trim().parse::<usize>().unwrap_or(0)
    }
}

impl PayloadGenerator for NullPayloadsGenerator {
    fn label(&self) -> &'static str {
        "null payloads"
    }

    fn count(&self) -> Option<usize> {
        if self.indefinite {
            None
        } else {
            Some(self.fixed_count().min(CAP))
        }
    }

    fn generate(&self) -> Vec<String> {
        let n = if self.indefinite {
            CAP
        } else {
            self.fixed_count().min(CAP)
        };
        vec![String::new(); n]
    }
}
