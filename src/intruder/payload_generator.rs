//! Payload generator trait & shared cap (from `intruder.PayloadGenerator`).

/// Hard cap on how many payloads a single generator materialises.
pub const CAP: usize = 100_000;

/// Source of payload strings for one Intruder payload set.
pub trait PayloadGenerator: Send + Sync {
    fn label(&self) -> &'static str;
    fn generate(&self) -> Vec<String>;
    /// Payload count, or `None` when unbounded/unknown.
    fn count(&self) -> Option<usize>;

    fn set_base(&mut self, _base: Vec<String>) {}
}
