//! Passive checks on captured HTTP responses. This module has no I/O or networking.

pub mod alert_feed;
mod cache;
pub mod checks;
mod cookies;
pub mod crawl_watch;
pub mod engine_guardian;
pub mod engine_login;
mod headers;
pub mod live_passive_scanner;
pub mod login_flow;
pub mod login_store;
pub mod loop_check;
pub mod rule_feed;
pub mod rust_scanner;
pub mod scan_auth;
pub mod scan_config;
pub mod scan_config_store;
pub mod scan_gate;
pub mod session_guard;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum HeaderReview {
    ContentSecurityPolicy,
    NoSniff,
    StrictTransportSecurity,
    FramingPolicy,
    CookieSameSite,
    CookieSecure,
    CookieHttpOnly,
    SharedCacheWithCookie,
}

impl HeaderReview {
    pub fn header(self) -> &'static str {
        match self {
            Self::ContentSecurityPolicy => "Content-Security-Policy",
            Self::NoSniff => "X-Content-Type-Options",
            Self::StrictTransportSecurity => "Strict-Transport-Security",
            Self::FramingPolicy => "framing policy",
            Self::CookieSameSite => "cookie SameSite policy",
            Self::CookieSecure => "cookie Secure flag",
            Self::CookieHttpOnly => "cookie HttpOnly flag",
            Self::SharedCacheWithCookie => "Cache-Control for responses with cookies",
        }
    }

    pub fn evidence(self) -> &'static str {
        match self {
            Self::ContentSecurityPolicy => {
                "No nonempty Content-Security-Policy header was recorded."
            }
            Self::NoSniff => "No X-Content-Type-Options: nosniff header was recorded.",
            Self::StrictTransportSecurity => {
                "No Strict-Transport-Security header with a positive max-age was recorded."
            }
            Self::FramingPolicy => {
                "No recognized restrictive framing policy was recorded. This does not test whether a browser can frame the page."
            }
            Self::CookieSameSite => {
                "At least one recorded Set-Cookie lacks a recognized explicit SameSite policy or specifies SameSite=None without Secure. Cookie values are not included."
            }
            Self::CookieSecure => {
                "At least one cookie recorded over HTTPS lacks the Secure flag. Cookie names and values are not included."
            }
            Self::CookieHttpOnly => {
                "At least one recorded cookie lacks the HttpOnly flag. Cookie names and values are not included."
            }
            Self::SharedCacheWithCookie => {
                "The response sets a cookie and records Cache-Control: public or a positive s-maxage without a private or no-store directive. Actual cache behavior was not tested."
            }
        }
    }

    pub fn recommendation(self) -> &'static str {
        match self {
            Self::ContentSecurityPolicy => {
                "Review the page's resource loading and deploy an appropriate Content-Security-Policy."
            }
            Self::NoSniff => {
                "Verify response MIME types before setting X-Content-Type-Options: nosniff."
            }
            Self::StrictTransportSecurity => {
                "Review HTTPS coverage before enabling or changing Strict-Transport-Security."
            }
            Self::FramingPolicy => {
                "Define who may embed the page. Review the enforced frame-ancestors directive and any X-Frame-Options fallback."
            }
            Self::CookieSameSite => {
                "Review which cookies need cross-site use and set an explicit SameSite policy. Use application-level CSRF defenses where needed."
            }
            Self::CookieSecure => "Set Secure on cookies intended for HTTPS-only use.",
            Self::CookieHttpOnly => {
                "Set HttpOnly on session cookies and other cookies that do not require script access."
            }
            Self::SharedCacheWithCookie => {
                "Check whether this response is intended for shared caches. For user-specific responses, use private or no-store according to the application's storage policy."
            }
        }
    }
}

/// Returns `None` when the capture does not contain an inspectable successful HTML response.
/// An empty result means these checks found no review items, not that the response is secure.
pub fn review_html_response(https: bool, response: &str) -> Option<Vec<HeaderReview>> {
    let headers = headers::parse_response(response)?;
    headers.html_document.then(|| reviews(https, headers))
}

pub(crate) fn review_captured_response(
    https: bool,
    method: &str,
    response: &str,
) -> Option<Vec<HeaderReview>> {
    let mut headers = headers::parse_response(response)?;
    headers.html_document &= !method.eq_ignore_ascii_case("HEAD");
    (headers.html_document || headers.cookies.present).then(|| reviews(https, headers))
}

fn reviews(https: bool, headers: headers::ObservedHeaders) -> Vec<HeaderReview> {
    let mut items = Vec::new();
    if headers.html_document {
        if !headers.csp {
            items.push(HeaderReview::ContentSecurityPolicy);
        }
        if !headers.nosniff {
            items.push(HeaderReview::NoSniff);
        }
        if https && !headers.hsts {
            items.push(HeaderReview::StrictTransportSecurity);
        }
        if !headers.framing_policy {
            items.push(HeaderReview::FramingPolicy);
        }
    }
    if headers.cookies.same_site_needs_review {
        items.push(HeaderReview::CookieSameSite);
    }
    if https && headers.cookies.missing_secure {
        items.push(HeaderReview::CookieSecure);
    }
    if headers.cookies.missing_http_only {
        items.push(HeaderReview::CookieHttpOnly);
    }
    if headers.cookies.present && headers.cache.explicitly_shared() {
        items.push(HeaderReview::SharedCacheWithCookie);
    }
    items
}

fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
