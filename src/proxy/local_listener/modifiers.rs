//! Live response modifications and shared runtime proxy configuration.
use crate::core::{bytes, http_message::HttpMessage, scope::Scope, upstream_proxy::UpstreamProxy};
use crate::proxy::match_replace_rule::MatchRules;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

/// Legacy-compatible Proxy response modification switches (`ProxyServer.applyResponseModification` +
/// `stripSecurityResponseHeaders`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseModifiers {
    pub unhide_hidden_fields: bool,
    pub highlight_unhidden: bool,
    pub enable_disabled_fields: bool,
    pub remove_length_limits: bool,
    pub remove_js_validation: bool,
    pub remove_all_java_script: bool,
    pub remove_object_tags: bool,
    pub https_links_to_http: bool,
    pub remove_secure_flag: bool,
    pub strip_security_headers: bool,
}

const SECURITY_RESPONSE_HEADERS: &[&str] = &[
    "Content-Security-Policy",
    "Content-Security-Policy-Report-Only",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-XSS-Protection",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Resource-Policy",
    "X-WebKit-CSP",
];

static RE_HTTPS_LINKS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)((?:href|src|action)\s*=\s*["']?)https://"#).unwrap());
static RE_HIDDEN_DOUBLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)type\s*=\s*"hidden""#).unwrap());
static RE_HIDDEN_SINGLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)type\s*=\s*'hidden'"#).unwrap());
static RE_HIDDEN_BARE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\btype\s*=\s*hidden\b"#).unwrap());
static RE_DISABLED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\s+disabled(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]*))?"#).unwrap()
});
static RE_MAXLENGTH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\s+maxlength\s*=\s*["']?\d+["']?"#).unwrap());
static RE_ONSUBMIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\s+onsubmit\s*=\s*(?:"[^"]*"|'[^']*')"#).unwrap());
static RE_OBJECT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)<object\b.*?</object>"#).unwrap());
static RE_EMBED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)<embed\b[^>]*>"#).unwrap());
static RE_SCRIPT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)<script\b.*?</script>"#).unwrap());
static RE_EVENT_HANDLER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*')"#).unwrap());

impl ResponseModifiers {
    pub fn any_enabled(&self) -> bool {
        self.unhide_hidden_fields
            || self.enable_disabled_fields
            || self.remove_length_limits
            || self.remove_js_validation
            || self.remove_all_java_script
            || self.remove_object_tags
            || self.https_links_to_http
            || self.remove_secure_flag
            || self.strip_security_headers
    }

    /// Apply configured response modifications in-place. Returns `true` if bytes changed.
    pub fn apply(&self, response: &mut HttpMessage) -> bool {
        if !self.any_enabled() {
            return false;
        }
        let mut modified = false;

        if self.remove_secure_flag {
            let cookies = response.headers("Set-Cookie");
            let mut changed = false;
            let mut rewritten = Vec::with_capacity(cookies.len());
            for cookie in cookies {
                let mut kept = Vec::new();
                for (idx, part) in cookie.split(';').enumerate() {
                    if idx > 0 && part.trim().eq_ignore_ascii_case("secure") {
                        changed = true;
                        continue;
                    }
                    kept.push(part);
                }
                rewritten.push(kept.join(";"));
            }
            if changed {
                response.remove_header("Set-Cookie");
                let mut head = response
                    .header_text()
                    .trim_end_matches(['\r', '\n'])
                    .to_string();
                for cookie in rewritten {
                    head.push_str("\r\nSet-Cookie: ");
                    head.push_str(&cookie);
                }
                head.push_str("\r\n\r\n");
                let mut raw = bytes::bytes(&head);
                raw.extend_from_slice(response.body());
                response.set_raw(raw);
                modified = true;
            }
        }

        if self.strip_security_headers {
            for header in SECURITY_RESPONSE_HEADERS {
                if response.has_header(header) {
                    response.remove_header(header);
                    modified = true;
                }
            }
        }

        let html_mods = self.unhide_hidden_fields
            || self.enable_disabled_fields
            || self.remove_length_limits
            || self.remove_js_validation
            || self.remove_all_java_script
            || self.remove_object_tags
            || self.https_links_to_http;

        if html_mods && response.mime_type() == "HTML" && !response.has_header("Content-Encoding") {
            let mut body = response.body_text();
            if self.https_links_to_http {
                body = RE_HTTPS_LINKS
                    .replace_all(&body, "${1}http://")
                    .into_owned();
            }
            if self.unhide_hidden_fields {
                if self.highlight_unhidden {
                    body = RE_HIDDEN_DOUBLE
                        .replace_all(
                            &body,
                            r#"type="text" style="border:2px solid #e8590c;background:#fff4e6" title="hidden field""#,
                        )
                        .into_owned();
                    body = RE_HIDDEN_SINGLE
                        .replace_all(
                            &body,
                            r#"type='text' style='border:2px solid #e8590c;background:#fff4e6' title='hidden field'"#,
                        )
                        .into_owned();
                    body = RE_HIDDEN_BARE
                        .replace_all(
                            &body,
                            r#"type=text style="border:2px solid #e8590c;background:#fff4e6" title="hidden field""#,
                        )
                        .into_owned();
                } else {
                    body = RE_HIDDEN_DOUBLE
                        .replace_all(&body, r#"type="text""#)
                        .into_owned();
                    body = RE_HIDDEN_SINGLE
                        .replace_all(&body, r#"type='text'"#)
                        .into_owned();
                    body = RE_HIDDEN_BARE.replace_all(&body, "type=text").into_owned();
                }
            }
            if self.enable_disabled_fields {
                body = RE_DISABLED.replace_all(&body, "").into_owned();
            }
            if self.remove_length_limits {
                body = RE_MAXLENGTH.replace_all(&body, "").into_owned();
            }
            if self.remove_js_validation {
                body = RE_ONSUBMIT.replace_all(&body, "").into_owned();
            }
            if self.remove_object_tags {
                body = RE_OBJECT.replace_all(&body, "").into_owned();
                body = RE_EMBED.replace_all(&body, "").into_owned();
            }
            if self.remove_all_java_script {
                body = RE_SCRIPT.replace_all(&body, "").into_owned();
                body = RE_EVENT_HANDLER.replace_all(&body, "").into_owned();
            }
            let new_bytes = bytes::bytes(&body);
            if new_bytes != response.body() {
                response.set_body(&new_bytes);
                if !response.has_header("Transfer-Encoding") {
                    response.set_header("Content-Length", &response.body().len().to_string());
                }
                modified = true;
            }
        }

        modified
    }
}

/// Shared live proxy configuration synchronized from the active project into running listeners.
#[derive(Clone)]
pub struct LiveConfig {
    pub match_rules: MatchRules,
    pub scope: Scope,
    pub response_modifiers: ResponseModifiers,
    pub tls_passthrough: Vec<String>,
    pub tls_passthrough_auto_add: bool,
    pub upstream_proxies: Vec<UpstreamProxy>,
    pub strip_proxy_headers: bool,
}

impl Default for LiveConfig {
    fn default() -> Self {
        Self {
            match_rules: MatchRules::default(),
            scope: Scope::default(),
            response_modifiers: ResponseModifiers::default(),
            tls_passthrough: Vec::new(),
            tls_passthrough_auto_add: false,
            upstream_proxies: Vec::new(),
            strip_proxy_headers: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn html_response(extra_headers: &str, body: &str) -> HttpMessage {
        HttpMessage::new(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{extra_headers}Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes(),
        )
    }

    #[test]
    fn default_modifiers_are_noop_and_preserve_raw_bytes() {
        let mut msg = html_response(
            "X-Frame-Options: DENY\r\nSet-Cookie: sid=1; Secure\r\n",
            "<input type=\"hidden\" name=\"t\">",
        );
        let original = msg.raw().to_vec();

        assert!(!ResponseModifiers::default().apply(&mut msg));
        assert_eq!(msg.raw(), original.as_slice());
    }

    #[test]
    fn all_modifiers_transform_headers_cookies_and_html_and_skip_encoded_or_chunked_side_effects() {
        let mut msg = html_response(
            "Content-Security-Policy: default-src 'self'\r\nStrict-Transport-Security: max-age=10\r\nX-Frame-Options: DENY\r\nSet-Cookie: sid=1; Secure; HttpOnly\r\nSet-Cookie: theme=light\r\n",
            "<form onsubmit=\"return chk()\"><input type=\"hidden\" name=\"csrf\" maxlength=\"10\" disabled><a href=\"https://ex.test/p\">go</a><object><param></object><embed src=\"x\"><script>alert(1)</script><button onclick=\"x()\">ok</button></form>",
        );
        let mods = ResponseModifiers {
            unhide_hidden_fields: true,
            highlight_unhidden: true,
            enable_disabled_fields: true,
            remove_length_limits: true,
            remove_js_validation: true,
            remove_all_java_script: true,
            remove_object_tags: true,
            https_links_to_http: true,
            remove_secure_flag: true,
            strip_security_headers: true,
        };

        assert!(mods.apply(&mut msg));
        assert!(msg.header("Content-Security-Policy").is_none());
        assert!(msg.header("Strict-Transport-Security").is_none());
        assert!(msg.header("X-Frame-Options").is_none());
        let cookies = msg.headers("Set-Cookie");
        assert_eq!(cookies, vec!["sid=1; HttpOnly", "theme=light"]);
        let text = msg.body_text();
        assert!(text.contains("type=\"text\"") && text.contains("hidden field"));
        assert!(!text.contains("disabled") && !text.contains("maxlength"));
        assert!(!text.contains("onsubmit") && !text.contains("<script"));
        assert!(!text.contains("onclick") && !text.contains("<object") && !text.contains("<embed"));
        assert!(text.contains("href=\"http://ex.test/p\""));

        // Boundary 1: encoded HTML body is untouched while security headers are stripped
        let mut gzip_html = html_response(
            "Content-Encoding: gzip\r\nX-Frame-Options: SAMEORIGIN\r\n",
            "<input type=\"hidden\">",
        );
        assert!(mods.apply(&mut gzip_html));
        assert!(gzip_html.header("X-Frame-Options").is_none());
        assert_eq!(gzip_html.body_text(), "<input type=\"hidden\">");

        // Boundary 2: chunked HTML avoids injecting Content-Length
        let chunked_body = "<input type=\"hidden\" name=\"k\">";
        let mut chunked = HttpMessage::new(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n{chunked_body}"
            )
            .into_bytes(),
        );
        assert!(mods.apply(&mut chunked));
        assert!(chunked.header("Content-Length").is_none());
    }
}
