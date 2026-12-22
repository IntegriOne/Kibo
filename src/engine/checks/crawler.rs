//! Crawler safety heuristics extracted from `engine::rust_scanner`.

/// Guard against session-destroying endpoints so real browser cookies captured
/// from the Proxy remain authenticated throughout the automated crawl.
pub fn is_destructive_logout_url(raw_url: &str) -> bool {
    let lower = raw_url.to_ascii_lowercase();
    let path_and_query = lower.split('#').next().unwrap_or(&lower);
    let path = path_and_query.split('?').next().unwrap_or(path_and_query);
    if path.split('/').any(|seg| {
        matches!(
            seg,
            "logout" | "log-out" | "signout" | "sign-out" | "logoff" | "disconnect"
        )
    }) {
        return true;
    }
    if let Some((_, query)) = path_and_query.split_once('?') {
        return query.split('&').any(|pair| {
            matches!(
                pair,
                "logout=1" | "logout=true" | "action=logout" | "op=logout"
            )
        });
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_logout_variants_and_preserves_normal_routes() {
        assert!(is_destructive_logout_url("https://example.invalid/logout"));
        assert!(is_destructive_logout_url("https://example.invalid/auth/sign-out?next=/"));
        assert!(is_destructive_logout_url("https://example.invalid/app?action=logout#top"));
        assert!(!is_destructive_logout_url("https://example.invalid/api/profile"));
    }
}
