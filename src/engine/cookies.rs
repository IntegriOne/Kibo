use crate::csrf::same_site_needs_review;

#[derive(Default)]
pub(super) struct CookieReview {
    pub present: bool,
    pub missing_secure: bool,
    pub missing_http_only: bool,
    pub same_site_needs_review: bool,
}

impl CookieReview {
    pub(super) fn observe(&mut self, value: &str) {
        let mut parts = value.split(';');
        let Some((name, value)) = parts.next().and_then(|pair| pair.split_once('=')) else {
            return;
        };
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(value);
        // Only inspect recognizable cookie pairs, not combined or malformed fields.
        if !super::is_token(name.trim())
            || !value
                .bytes()
                .all(|b| matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
        {
            return;
        }
        let mut secure = false;
        let mut http_only = false;
        let mut same_site = None;
        for part in parts {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            let name = name.trim();
            if name.eq_ignore_ascii_case("Secure") {
                secure = true;
            } else if name.eq_ignore_ascii_case("HttpOnly") {
                http_only = true;
            } else if name.eq_ignore_ascii_case("SameSite") {
                same_site = Some(value.trim());
            }
        }
        self.present = true;
        self.missing_secure |= !secure;
        self.missing_http_only |= !http_only;
        self.same_site_needs_review |= same_site_needs_review(same_site, secure);
    }
}
