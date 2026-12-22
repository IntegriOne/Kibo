//! Single-request transport trait for race rounds (from `race.Sender`).

use crate::core::{http_message::HttpMessage, http_service::HttpService};
use crate::race::{outcome::CapturedResult, race_request::RaceSendOptions};

/// Sends one HTTP request and returns its captured response/timing record.
pub trait Sender: Send + Sync {
    fn send(
        &self,
        service: &HttpService,
        request: &HttpMessage,
        options: &RaceSendOptions,
    ) -> CapturedResult;
}
