//! One saved response record from race.Outcome.
use crate::core::{http_message::HttpMessage, http_service::HttpService};

/// Archived HttpClient.Result fields. A failed capture can still hold partial response bytes.
#[derive(Clone)]
pub struct CapturedResult {
    pub response: Option<HttpMessage>,
    pub remote_ip: String,
    pub millis: i64,
    pub sent_at: i64,
    pub first_byte_millis: i64,
    pub error: String,
    pub note: String,
    pub redirects_followed: i32,
    pub interim: Option<Vec<u8>>,
    pub final_service: Option<HttpService>,
    pub final_request: Option<HttpMessage>,
}

impl Default for CapturedResult {
    fn default() -> Self {
        Self {
            response: None,
            remote_ip: String::new(),
            millis: 0,
            sent_at: 0,
            first_byte_millis: -1,
            error: String::new(),
            note: String::new(),
            redirects_followed: 0,
            interim: None,
            final_service: None,
            final_request: None,
        }
    }
}

impl CapturedResult {
    pub fn ok(&self) -> bool {
        self.error.is_empty() && self.response.is_some()
    }
}

#[derive(Clone, Default)]
pub struct Outcome {
    pub round: i32,
    pub index: i32,
    pub label: String,
    pub result: Option<CapturedResult>,
    pub error: String,
    /// Arrival rank in the recorded data, or zero for no reply.
    pub order: i32,
    pub millis: i64,
}

/// Outcome classification distinguishing missing, valid, and failed attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeStatus {
    Empty,
    Answered,
    Failed,
}

impl Outcome {
    pub fn answered(&self) -> bool {
        self.result.as_ref().is_some_and(CapturedResult::ok)
    }

    pub fn failure_message(&self) -> Option<&str> {
        if !self.error.is_empty() {
            Some(&self.error)
        } else if let Some(ref res) = self.result
            && !res.error.is_empty()
        {
            Some(&res.error)
        } else {
            None
        }
    }

    pub fn status(&self) -> OutcomeStatus {
        if self.answered() {
            OutcomeStatus::Answered
        } else if self.failure_message().is_some() {
            OutcomeStatus::Failed
        } else {
            OutcomeStatus::Empty
        }
    }

    /// Measured response duration in milliseconds, or `None` when the attempt failed or has no answer.
    pub fn measured_millis(&self) -> Option<i64> {
        self.answered().then_some(self.millis.max(0))
    }
}
