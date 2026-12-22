//! Batch sender trait for single-connection grouped race sends (from `race.BatchSender`).

use crate::race::{race_request::RaceRequest, round::Round};

/// Sends a whole group of requests on a single connection when supported (e.g. HTTP/2 single-packet).
/// Returning `None` before writing anything allows `RaceRunner` to fall back to per-request release.
pub trait BatchSender: Send + Sync {
    fn send(
        &self,
        round_number: i32,
        requests: &[RaceRequest],
        answer_millis: u64,
    ) -> Option<Round>;

    fn cancel(&self) {}

    fn refusal(&self) -> String {
        String::new()
    }
}
