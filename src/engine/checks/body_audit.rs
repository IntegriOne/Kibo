//! Extra passive HTML body reviews: mixed content, password-form transport,
//! autocomplete, missing SRI, exposed source maps, and email leakage.
//!
//! Header/cookie/cache reviews live in `engine::{headers, cookies, cache}`;
//! this module only inspects the response body.

use crate::core::issue::{Confidence, Severity};
use regex::Regex;
use std::sync::OnceLock;

pub struct BodyFinding {
    pub title: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub cwe: i32,
    pub detail: String,
    pub evidence: String,
    pub remediation: &'static str,
}

fn regexes() -> &'static (Regex, Regex, Regex, Regex, Regex, Regex) {
    static RE: OnceLock<(Regex, Regex, Regex, Regex, Regex, Regex)> = OnceLock::new();
    RE.get_or_init(|| {
        (
            // Insecure subresource references on HTTPS pages (w3.org namespaces
            // are filtered out in code because `regex` has no look-around).
            Regex::new(r##"(?i)<(?:script|img|iframe|source|video|audio|embed|link)\b[^>]*?\b(?:src|href)=["']http://[^"']+"##)
                .expect("valid static regex literal"),
            // Password inputs (attribute order agnostic).
            Regex::new(r##"(?i)<input\b[^>]*type=["']password["'][^>]*>"##)
                .expect("valid static regex literal"),
            // Script tags with a remote src (SRI check).
            Regex::new(r##"(?i)<script\b[^>]*\bsrc=["']https?://[^"']+["'][^>]*>"##)
                .expect("valid static regex literal"),
            // Source map references in JS/HTML.
            Regex::new(r#"(?i)sourceMappingURL=([^\s*'"\\]+\.map)"#)
                .expect("valid static regex literal"),
            // HTML comment bodies (email searched inside in code).
            Regex::new(r"(?s)<!--(.*?)-->").expect("valid static regex literal"),
            // Email addresses.
            Regex::new(r"([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})")
                .expect("valid static regex literal"),
        )
    })
}

fn src_host(tag: &str) -> Option<String> {
    let start = tag.to_ascii_lowercase().find("src=")? + 4;
    let quote = tag.as_bytes().get(start).copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = &tag[start + 1..];
    let end = rest.find(quote as char)?;
    let url = &rest[..end];
    let after_scheme = url.split_once("://")?.1;
    Some(
        after_scheme
            .split(['/', ':', '?', '#'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase(),
    )
}

fn tag_has(tag_lower: &str, attr: &str) -> bool {
    tag_lower.contains(attr)
}

fn truncate(evidence: &str) -> String {
    evidence.chars().take(120).collect()
}

/// Reviews one HTML/JS response body. `https` is the page scheme and
/// `page_host` the lowercase host of the scanned URL.
pub fn audit_body(https: bool, page_host: &str, body: &str) -> Vec<BodyFinding> {
    let (mixed_content_re, password_re, script_re, source_map_re, comment_re, email_re) =
        regexes();
    let mut out: Vec<BodyFinding> = Vec::new();
    let push = |finding: BodyFinding, out: &mut Vec<BodyFinding>| {
        if !out.iter().any(|f| f.title == finding.title) && out.len() < 8 {
            out.push(finding);
        }
    };

    if https {
        let insecure = mixed_content_re
            .find_iter(body)
            .find(|m| !m.as_str().to_ascii_lowercase().contains("www.w3.org"));
        if let Some(matched) = insecure {
            push(
                BodyFinding {
                    title: "Mixed content (HTTP resource on HTTPS page)",
                    severity: Severity::Medium,
                    confidence: Confidence::Firm,
                    cwe: 311,
                    detail: "The HTTPS page loads scripts, media, or frames over plain HTTP, allowing interception and downgrade of the resource.".to_owned(),
                    evidence: truncate(matched.as_str()),
                    remediation: "Load every subresource over HTTPS or upgrade-insecure-requests via CSP.",
                },
                &mut out,
            );
        }
    } else {
        if let Some(caps) = password_re.captures(body) {
            let tag = caps[0].to_owned();
            let tag_lower = tag.to_ascii_lowercase();
            let autocomplete_off = tag_lower.contains("autocomplete=\"off\"")
                || tag_lower.contains("autocomplete='off'");
            push(
                BodyFinding {
                    title: "Password field submitted over plain HTTP",
                    severity: Severity::High,
                    confidence: Confidence::Certain,
                    cwe: 319,
                    detail: "The page is served over HTTP and contains a password input, so credentials can be intercepted in transit.".to_owned(),
                    evidence: truncate(&tag),
                    remediation: "Serve the login form and submit it over HTTPS exclusively (HSTS helps enforce this).",
                },
                &mut out,
            );
            if !tag_lower.contains("autocomplete") && !autocomplete_off {
                push(
                    BodyFinding {
                        title: "Password field allows autocomplete",
                        severity: Severity::Information,
                        confidence: Confidence::Firm,
                        cwe: 525,
                        detail: "The password input on the HTTP page does not set autocomplete=\"off\"; shared machines may retain credentials.".to_owned(),
                        evidence: truncate(&tag),
                        remediation: "Set autocomplete=\"new-password\" on sensitive password fields.",
                    },
                    &mut out,
                );
            }
        }
    }

    let page_host = page_host.trim_matches(['[', ']']).to_ascii_lowercase();
    for caps in script_re.captures_iter(body).take(24) {
        let tag = caps[0].to_owned();
        let Some(host) = src_host(&tag) else {
            continue;
        };
        if host == page_host || page_host.is_empty() {
            continue;
        }
        if !tag_has(&tag.to_ascii_lowercase(), "integrity=") {
            push(
                BodyFinding {
                    title: "Cross-origin script without subresource integrity (SRI)",
                    severity: Severity::Low,
                    confidence: Confidence::Firm,
                    cwe: 353,
                    detail: format!("A script from third-party host `{host}` is loaded without an `integrity` attribute; a CDN compromise executes code on this page."),
                    evidence: truncate(&tag),
                    remediation: "Add an `integrity` hash (SRI) to every cross-origin script, or self-host the asset.",
                },
                &mut out,
            );
            break;
        }
    }

    if let Some(caps) = source_map_re.captures(body) {
        push(
            BodyFinding {
                title: "Source map referenced in delivered code",
                severity: Severity::Information,
                confidence: Confidence::Firm,
                cwe: 540,
                detail: "The response references a `.map` source map, which may expose original source code, comments, and internal paths if served publicly.".to_owned(),
                evidence: truncate(&format!("sourceMappingURL={}", &caps[1])),
                remediation: "Strip sourceMappingURL comments from production bundles and serve `.map` files only in internal builds.",
            },
            &mut out,
        );
    }

    if let Some(leak) = comment_re
        .captures_iter(body)
        .find_map(|caps| email_re.captures(&caps[1]).map(|email| (caps[1].to_owned(), email[1].to_owned())))
    {
        push(
            BodyFinding {
                title: "Email address disclosed in HTML comment",
                severity: Severity::Information,
                confidence: Confidence::Firm,
                cwe: 200,
                detail: "An email address inside an HTML comment leaks a likely internal contact to automated harvesters.".to_owned(),
                evidence: truncate(&format!("email={}", leak.1)),
                remediation: "Remove personal or internal addresses from comments and client-side markup.",
            },
            &mut out,
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_mixed_content_only_on_https_pages() {
        let body = r#"<img src="http://cdn.example.net/pixel.gif">"#;
        assert!(audit_body(true, "site.test", body).iter().any(|f| f.title.contains("Mixed content")));
        assert!(!audit_body(false, "site.test", body).iter().any(|f| f.title.contains("Mixed content")));
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg"></svg>"#;
        assert!(!audit_body(true, "site.test", svg).iter().any(|f| f.title.contains("Mixed content")));
    }

    #[test]
    fn flags_http_password_form_with_and_without_autocomplete() {
        let plain = r#"<form action="/login"><input type="password" name="pw"></form>"#;
        let findings = audit_body(false, "site.test", plain);
        assert!(findings.iter().any(|f| f.title.contains("plain HTTP")));
        assert!(findings.iter().any(|f| f.title.contains("autocomplete")));
        let off = r#"<input type="password" autocomplete="off">"#;
        let findings = audit_body(false, "site.test", off);
        assert!(findings.iter().any(|f| f.title.contains("plain HTTP")));
        assert!(!findings.iter().any(|f| f.title.contains("autocomplete")));
        assert!(audit_body(true, "site.test", plain).is_empty(), "HTTPS page has no transport finding");
    }

    #[test]
    fn flags_cross_origin_script_without_integrity() {
        let no_sri = r#"<script src="https://cdn.example.net/lib.js"></script>"#;
        let findings = audit_body(true, "site.test", no_sri);
        assert!(findings.iter().any(|f| f.title.contains("SRI")));
        let with_sri = r#"<script src="https://cdn.example.net/lib.js" integrity="sha384-abc"></script>"#;
        assert!(!audit_body(true, "site.test", with_sri).iter().any(|f| f.title.contains("SRI")));
        let same_origin = r#"<script src="https://site.test/lib.js"></script>"#;
        assert!(!audit_body(true, "site.test", same_origin).iter().any(|f| f.title.contains("SRI")));
    }

    #[test]
    fn flags_source_map_reference_and_comment_email() {
        let map = "//# sourceMappingURL=app.min.js.map";
        assert!(audit_body(true, "site.test", map).iter().any(|f| f.title.contains("Source map")));
        let mail = "<!-- contact: dev.admin@corp.example -->
<div>ok</div>";
        let findings = audit_body(true, "site.test", mail);
        assert!(findings.iter().any(|f| f.title.contains("Email address")));
        assert!(findings.iter().any(|f| f.evidence.contains("dev.admin@corp.example")));
        let visible = "<div>sales@corp.example</div>";
        assert!(!audit_body(true, "site.test", visible).iter().any(|f| f.title.contains("Email address")));
    }
}
