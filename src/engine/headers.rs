use super::{cache::CachePolicy, cookies::CookieReview, is_token};
use crate::clickjack::{enforced_frame_ancestors, restrictive_x_frame_options};

#[derive(Default)]
pub(super) struct ObservedHeaders {
    pub csp: bool,
    pub nosniff: bool,
    pub hsts: bool,
    pub framing_policy: bool,
    pub html_document: bool,
    pub cookies: CookieReview,
    pub cache: CachePolicy,
}

pub(super) fn parse_response(response: &str) -> Option<ObservedHeaders> {
    let mut lines = response.lines();
    let mut status_line = lines.next()?.split_ascii_whitespace();
    status_line.next()?.strip_prefix("HTTP/")?;
    let status = status_line.next()?.parse::<u16>().ok()?;
    if !(200..=599).contains(&status) {
        return None;
    }

    let mut observed = ObservedHeaders::default();
    let mut html = None;
    let mut ambiguous_mime = false;
    let mut frame_ancestors = None;
    let mut x_frame_options = None;
    for line in lines {
        if line.is_empty() {
            observed.framing_policy = frame_ancestors.or(x_frame_options).unwrap_or(false);
            observed.html_document =
                !ambiguous_mime && html == Some(true) && matches!(status, 200..=203 | 207..=299);
            return Some(observed);
        }
        let (name, value) = line.split_once(':')?;
        if !is_token(name) {
            return None;
        }
        let value = value.trim();
        if name.eq_ignore_ascii_case("Content-Type") {
            ambiguous_mime |= html.is_some();
            let mime = value.split(';').next().unwrap_or_default().trim();
            html = Some(
                mime.eq_ignore_ascii_case("text/html")
                    || mime.eq_ignore_ascii_case("application/xhtml+xml"),
            );
        } else if name.eq_ignore_ascii_case("Content-Security-Policy") {
            observed.csp |= !value.is_empty();
            if let Some(restrictive) = enforced_frame_ancestors(value) {
                frame_ancestors = Some(frame_ancestors.unwrap_or(false) || restrictive);
            }
        } else if name.eq_ignore_ascii_case("X-Frame-Options") {
            x_frame_options = Some(x_frame_options.is_none() && restrictive_x_frame_options(value));
        } else if name.eq_ignore_ascii_case("Set-Cookie") {
            observed.cookies.observe(value);
        } else if name.eq_ignore_ascii_case("Cache-Control") {
            observed.cache.observe(value);
        } else if name.eq_ignore_ascii_case("X-Content-Type-Options") {
            observed.nosniff |= value.eq_ignore_ascii_case("nosniff");
        } else if name.eq_ignore_ascii_case("Strict-Transport-Security") {
            // Presence of a positive max-age is a review heuristic, not full HSTS validation.
            observed.hsts |= value
                .split(';')
                .filter_map(|directive| directive.split_once('='))
                .any(|(name, value)| {
                    name.trim().eq_ignore_ascii_case("max-age")
                        && value
                            .trim()
                            .trim_matches('"')
                            .parse::<u64>()
                            .is_ok_and(|seconds| seconds > 0)
                });
        }
    }
    None
}
