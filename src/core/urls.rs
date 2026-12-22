//! Resolve references in saved HTTP messages (core.Urls).
use url::{ParseError, Url};

/// Query-only and fragment-only references retain the base path.
/// An empty reference drops the fragment and keeps the base query.
pub fn resolve(base: &Url, reference: &str) -> Result<Url, ParseError> {
    base.join(reference)
}
