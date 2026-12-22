//! Synchronization gate invoked before a grouped operation starts (core.StartGate).

/// Blocks until a coordinated start releases or is cancelled.
/// Returns `true` when released cleanly, or `false` if interrupted/cancelled.
pub trait StartGate: Send + Sync {
    fn await_start(&self) -> bool;
}

impl<F> StartGate for F
where
    F: Fn() -> bool + Send + Sync,
{
    fn await_start(&self) -> bool {
        self()
    }
}

/// Immediately-open gate for unthrottled callers.
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenGate;

impl StartGate for OpenGate {
    fn await_start(&self) -> bool {
        true
    }
}
