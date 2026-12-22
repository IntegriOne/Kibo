//! Start-together release strategy (from `race.StartTogether`).

use crate::race::{
    hold::{Hold, StartGate},
    race_request::HttpMode,
    release_strategy::ReleaseStrategy,
    rendezvous::Rendezvous,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Parks every request at a pre-connect `StartGate` so all threads begin connecting simultaneously.
#[derive(Debug, Clone, Copy, Default)]
pub struct StartTogether;

impl ReleaseStrategy for StartTogether {
    fn id(&self) -> &'static str {
        "start-together"
    }

    fn title(&self) -> &'static str {
        "Start together"
    }

    fn help(&self) -> &'static str {
        "Starts all requests at the same moment, then each connects and sends. Works for HTTP/1 and HTTP/2, but is not a single packet."
    }

    fn supports(&self, _mode: HttpMode) -> bool {
        true
    }

    fn measures_release(&self) -> bool {
        false
    }

    fn hold(&self, rendezvous: Arc<Rendezvous>, index: usize) -> Hold {
        let used = Arc::new(AtomicBool::new(false));
        let gate: StartGate = Arc::new(move || {
            if used.swap(true, Ordering::AcqRel) {
                return Ok(());
            }
            rendezvous
                .park(index, Box::new(|| {}))
                .map_err(|_| "cancelled".to_string())
        });

        Hold {
            writer: None,
            gate: Some(gate),
        }
    }
}
