//! Per-request hold primitives (from `race.Hold`).

use std::io::Write;
use std::sync::Arc;

/// Custom request writer hook allowing a strategy to split or hold back bytes before flush.
pub type RequestWriter = Arc<dyn Fn(&mut dyn Write, &[u8]) -> std::io::Result<()> + Send + Sync>;

/// Pre-connection gate allowing a strategy to synchronize request start times.
pub type StartGate = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

/// Synchronisation handle given to one request of a race round.
#[derive(Clone, Default)]
pub struct Hold {
    pub writer: Option<RequestWriter>,
    pub gate: Option<StartGate>,
}

impl Hold {
    pub fn none() -> Self {
        Self::default()
    }
}
