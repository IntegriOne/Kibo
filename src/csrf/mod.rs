//! Passive checks of explicit cookie policy. Cookies are never replayed or logged by this module.

pub mod csrf_poc;

pub(crate) fn same_site_needs_review(same_site: Option<&str>, secure: bool) -> bool {
    match same_site {
        Some(value)
            if value.eq_ignore_ascii_case("Lax") || value.eq_ignore_ascii_case("Strict") =>
        {
            false
        }
        Some(value) if value.eq_ignore_ascii_case("None") => !secure,
        _ => true,
    }
}
