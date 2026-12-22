//! Release strategy abstraction for synchronizing race requests (from `race.ReleaseStrategy`).

use crate::race::{
    hold::Hold, last_byte_release::LastByteRelease, race_request::HttpMode, rendezvous::Rendezvous,
    start_together::StartTogether,
};
use std::sync::Arc;

/// Strategy controlling how a request waits at a `Rendezvous` and releases onto the wire.
pub trait ReleaseStrategy: Send + Sync {
    fn id(&self) -> &'static str;
    fn title(&self) -> &'static str;
    fn help(&self) -> &'static str;
    fn supports(&self, mode: HttpMode) -> bool;

    fn measures_release(&self) -> bool {
        true
    }

    fn hold(&self, rendezvous: Arc<Rendezvous>, index: usize) -> Hold;
}

/// Returns all built-in release strategies in UI display order.
pub fn all_strategies() -> Vec<Box<dyn ReleaseStrategy>> {
    vec![
        Box::new(LastByteRelease::default()),
        Box::new(StartTogether::default()),
    ]
}
