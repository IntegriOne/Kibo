//! Action output and staged replacement from script.RunResult.
use crate::core::http_message::HttpMessage;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    Failed,
    Timeout,
    Stopped,
}

pub struct RunResult {
    pub status: Status,
    pub log: Vec<String>,
    pub log_cut: bool,
    pub error: Option<String>,
    pub millis: u64,
    pub new_request: Option<HttpMessage>,
}
impl RunResult {
    pub fn failed(status: Status, error: impl Into<String>) -> Self {
        Self {
            status,
            log: Vec::new(),
            log_cut: false,
            error: Some(error.into()),
            millis: 0,
            new_request: None,
        }
    }
}
