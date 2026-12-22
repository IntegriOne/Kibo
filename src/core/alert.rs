//! A timestamped entry in the local event log (core.Alert).
use serde::{Deserialize, Serialize};
use std::time::SystemTime;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Alert {
    pub time: SystemTime,
    pub tool: String,
    pub message: String,
    pub repeats: u32,
}

impl Alert {
    pub fn new(tool: Option<&str>, message: Option<&str>) -> Self {
        Self {
            time: SystemTime::now(),
            tool: tool.unwrap_or("suite").into(),
            message: message.unwrap_or_default().into(),
            repeats: 1,
        }
    }
}
