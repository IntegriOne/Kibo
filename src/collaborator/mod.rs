//! Offline review of previously recorded interaction logs. No callbacks or remote services.

pub mod collaborator_tool;

use crate::{Project, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Interaction {
    pub protocol: String,
    #[serde(default)]
    pub full_id: String,
    #[serde(default)]
    pub remote_address: String,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub raw_request: String,
    #[serde(default)]
    pub raw_response: String,
    #[serde(default)]
    pub query_type: String,
}

impl Interaction {
    pub fn matches(&self, lowercase_query: &str) -> bool {
        lowercase_query.is_empty()
            || [
                &self.protocol,
                &self.full_id,
                &self.remote_address,
                &self.timestamp,
                &self.query_type,
            ]
            .into_iter()
            .any(|field| field.to_lowercase().contains(lowercase_query))
    }
}

#[derive(Deserialize)]
struct Archive {
    interactions: Vec<Interaction>,
}

impl Project {
    pub fn import_interactions(&mut self, json: &[u8]) -> Result<usize> {
        let Archive { interactions } = serde_json::from_slice(json)?;
        if let Some(index) = interactions
            .iter()
            .position(|row| row.protocol.trim().is_empty())
        {
            return Err(format!("Interaction #{} has no protocol", index + 1).into());
        }
        let count = interactions.len();
        self.interactions.extend(interactions);
        Ok(count)
    }
}
