//! Passive framing-policy review, never renders or embeds captured pages.

pub mod clickjack_poc;

pub(crate) fn enforced_frame_ancestors(value: &str) -> Option<bool> {
    // Each policy is evaluated separately. Within a policy only the first directive applies.
    value.split(',').fold(None, |result, policy| {
        let frame = policy.split(';').find_map(|directive| {
            let mut tokens = directive.split_ascii_whitespace();
            if !tokens.next()?.eq_ignore_ascii_case("frame-ancestors") {
                return None;
            }
            let mut restricted = false;
            for source in tokens {
                if source == "*" {
                    return Some(false);
                }
                restricted |= source.eq_ignore_ascii_case("'none'")
                    || source.eq_ignore_ascii_case("'self'")
                    || source.split_once("://").is_some_and(|(scheme, host)| {
                        matches!(scheme, "https" | "http") && !host.is_empty() && host != "*"
                    });
            }
            Some(restricted)
        });
        match (result, frame) {
            (Some(a), Some(b)) => Some(a || b),
            (a, b) => a.or(b),
        }
    })
}

pub(crate) fn restrictive_x_frame_options(value: &str) -> bool {
    value.eq_ignore_ascii_case("DENY") || value.eq_ignore_ascii_case("SAMEORIGIN")
}
