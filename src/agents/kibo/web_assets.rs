//! Pure HTML/JS asset extraction and SSRF/policy URL classification for [`super::web_memory`].
//!
//! No filesystem or network I/O happens here (except optional DNS resolution in
//! [`classify_fetch_url_with_dns`] when guarding CDN fetches against SSRF).

use super::recon_probe;
use regex::Regex;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::LazyLock;
use url::Url;

static SCRIPT_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script\s*>")
        .expect("valid script tag regex")
});

static LINK_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<link\b([^>]*)/?>")
        .expect("valid link tag regex")
});

static ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#)
        .expect("valid attribute regex")
});

static SOURCE_MAP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(?://[#@]\s*sourceMappingURL=|/\*[#@]\s*sourceMappingURL=)([^\s*]+)")
        .expect("valid sourceMappingURL regex")
});

/// Result of classifying a candidate external asset URL before fetching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchUrlClass {
    /// Same host as the engagement target (allowed including localhost/lab targets).
    SameHost,
    /// Third-party / CDN script host (allowed only when `include_cdn = true`).
    Cdn,
    /// Blocked by policy or SSRF guard with the status tag persisted on `WebRef`.
    Rejected { status: &'static str, reason: String },
}

/// One external script/modulepreload/chunk reference extracted from HTML or JS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredRef {
    pub url: String,
    pub host_scope: &'static str,
    pub discovery: &'static str,
}

/// Output of [`extract_html_scripts`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HtmlExtraction {
    /// Inline `<script>` bodies in 1-based document order.
    pub inline_scripts: Vec<String>,
    /// Resolved external `<script src=...>` and `<link rel="modulepreload">` refs.
    pub external_refs: Vec<DiscoveredRef>,
}

/// Returns `true` for loopback, private, link-local, unspecified, multicast, or
/// IPv4-mapped IPv6 variants of those ranges.
pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_reserved_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_reserved_v4(mapped);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

fn is_private_or_reserved_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        // CGNAT 100.64.0.0/10
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

/// Result of resolving and validating a URL once (eliminates DNS rebinding TOCTOU).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchUrlResolved {
    Allowed {
        host_scope: &'static str,
        addrs: Vec<SocketAddr>,
    },
    Rejected {
        status: &'static str,
        reason: String,
    },
}

/// Resolves DNS once, validates every IP against SSRF rules (for CDN hosts), and
/// returns the exact `SocketAddr` list to pin when connecting.
pub fn resolve_and_classify_fetch_url(
    target_host: &str,
    raw_url: &str,
    include_cdn: bool,
) -> FetchUrlResolved {
    let Ok(url) = Url::parse(raw_url.trim()) else {
        return FetchUrlResolved::Rejected {
            status: "skipped_policy",
            reason: "Invalid URL".into(),
        };
    };
    if !matches!(url.scheme(), "http" | "https") {
        return FetchUrlResolved::Rejected {
            status: "skipped_policy",
            reason: format!("Unsupported scheme '{}'", url.scheme()),
        };
    }
    if !url.username().is_empty() || url.password().is_some() {
        return FetchUrlResolved::Rejected {
            status: "skipped_policy",
            reason: "URL with userinfo is disallowed".into(),
        };
    }
    let Some(host) = url.host_str() else {
        return FetchUrlResolved::Rejected {
            status: "skipped_policy",
            reason: "Missing host".into(),
        };
    };
    let host_lc = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let target_lc = target_host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    let is_same_host = host_lc == target_lc && !target_lc.is_empty();
    let port = url.port_or_known_default().unwrap_or(0);

    if !is_same_host {
        if !include_cdn {
            return FetchUrlResolved::Rejected {
                status: "skipped_policy",
                reason: "External CDN fetch disabled (include_cdn=false)".into(),
            };
        }
        if !matches!(port, 80 | 443) {
            return FetchUrlResolved::Rejected {
                status: "skipped_policy",
                reason: format!("Disallowed CDN port {port}"),
            };
        }
        if host_lc == "localhost" || host_lc.ends_with(".localhost") || host_lc.ends_with(".local") {
            return FetchUrlResolved::Rejected {
                status: "skipped_ssrf",
                reason: "Localhost/local CDN hostname blocked".into(),
            };
        }
    }

    if let Ok(ip) = host_lc.parse::<IpAddr>() {
        if !is_same_host && is_private_or_reserved_ip(ip) {
            return FetchUrlResolved::Rejected {
                status: "skipped_ssrf",
                reason: format!("Private/reserved CDN IP {ip} blocked"),
            };
        }
        return FetchUrlResolved::Allowed {
            host_scope: if is_same_host { "same_host" } else { "cdn" },
            addrs: vec![SocketAddr::new(ip, port)],
        };
    }

    let addrs: Vec<SocketAddr> = match (host_lc.as_str(), port).to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(_) => {
            return FetchUrlResolved::Rejected {
                status: "failed",
                reason: "DNS resolution failed".into(),
            };
        }
    };
    if addrs.is_empty() {
        return FetchUrlResolved::Rejected {
            status: "failed",
            reason: "DNS returned no addresses".into(),
        };
    }
    if !is_same_host {
        for addr in &addrs {
            if is_private_or_reserved_ip(addr.ip()) {
                return FetchUrlResolved::Rejected {
                    status: "skipped_ssrf",
                    reason: format!("CDN host resolved to private/reserved IP {}", addr.ip()),
                };
            }
        }
    }
    FetchUrlResolved::Allowed {
        host_scope: if is_same_host { "same_host" } else { "cdn" },
        addrs,
    }
}

/// Pure URL classifier without DNS resolution (suitable for unit tests and dry runs).
pub fn classify_fetch_url(target_host: &str, raw_url: &str, include_cdn: bool) -> FetchUrlClass {
    classify_fetch_url_inner(target_host, raw_url, include_cdn, false)
}

/// URL classifier that also resolves hostnames to block CDN hosts pointing at
/// loopback/private/link-local IPs (SSRF guard).
pub fn classify_fetch_url_with_dns(
    target_host: &str,
    raw_url: &str,
    include_cdn: bool,
) -> FetchUrlClass {
    classify_fetch_url_inner(target_host, raw_url, include_cdn, true)
}

fn classify_fetch_url_inner(
    target_host: &str,
    raw_url: &str,
    include_cdn: bool,
    resolve_dns: bool,
) -> FetchUrlClass {
    let Ok(url) = Url::parse(raw_url.trim()) else {
        return FetchUrlClass::Rejected {
            status: "skipped_policy",
            reason: "Invalid URL".into(),
        };
    };
    if !matches!(url.scheme(), "http" | "https") {
        return FetchUrlClass::Rejected {
            status: "skipped_policy",
            reason: format!("Unsupported scheme '{}'", url.scheme()),
        };
    }
    if !url.username().is_empty() || url.password().is_some() {
        return FetchUrlClass::Rejected {
            status: "skipped_policy",
            reason: "URL with userinfo is disallowed".into(),
        };
    }
    let Some(host) = url.host_str() else {
        return FetchUrlClass::Rejected {
            status: "skipped_policy",
            reason: "Missing host".into(),
        };
    };
    let host_lc = host.trim_matches(['[', ']']).to_ascii_lowercase();
    let target_lc = target_host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if host_lc == target_lc && !target_lc.is_empty() {
        return FetchUrlClass::SameHost;
    }
    if !include_cdn {
        return FetchUrlClass::Rejected {
            status: "skipped_policy",
            reason: "External CDN fetch disabled (include_cdn=false)".into(),
        };
    }
    let port = url.port_or_known_default().unwrap_or(0);
    if !matches!(port, 80 | 443) {
        return FetchUrlClass::Rejected {
            status: "skipped_policy",
            reason: format!("Disallowed CDN port {port}"),
        };
    }
    if host_lc == "localhost" || host_lc.ends_with(".localhost") || host_lc.ends_with(".local") {
        return FetchUrlClass::Rejected {
            status: "skipped_ssrf",
            reason: "Localhost/local CDN hostname blocked".into(),
        };
    }
    if let Ok(ip) = host_lc.parse::<IpAddr>() {
        if is_private_or_reserved_ip(ip) {
            return FetchUrlClass::Rejected {
                status: "skipped_ssrf",
                reason: format!("Private/reserved CDN IP {ip} blocked"),
            };
        }
        return FetchUrlClass::Cdn;
    }
    if resolve_dns {
        let Ok(addrs) = (host_lc.as_str(), port).to_socket_addrs() else {
            return FetchUrlClass::Rejected {
                status: "failed",
                reason: "DNS resolution failed".into(),
            };
        };
        let mut saw_any = false;
        for addr in addrs {
            saw_any = true;
            if is_private_or_reserved_ip(addr.ip()) {
                return FetchUrlClass::Rejected {
                    status: "skipped_ssrf",
                    reason: format!("CDN host resolved to private/reserved IP {}", addr.ip()),
                };
            }
        }
        if !saw_any {
            return FetchUrlClass::Rejected {
                status: "failed",
                reason: "DNS returned no addresses".into(),
            };
        }
    }
    FetchUrlClass::Cdn
}

/// Returns `true` when content-type or leading bytes look like HTML.
pub fn is_html_response(content_type: Option<&str>, body: &[u8]) -> bool {
    if let Some(ct) = content_type {
        let ct_lc = ct.to_ascii_lowercase();
        if ct_lc.contains("text/html") || ct_lc.contains("application/xhtml+xml") {
            return true;
        }
    }
    let head = body.get(..body.len().min(512)).unwrap_or(body);
    let trimmed = String::from_utf8_lossy(head);
    let s = trimmed.trim_start().to_ascii_lowercase();
    s.starts_with("<!doctype html") || s.starts_with("<html")
}

/// Returns `true` when content-type or URL path indicates JavaScript.
pub fn is_js_response(content_type: Option<&str>, url: &str) -> bool {
    if let Some(ct) = content_type {
        let ct_lc = ct.to_ascii_lowercase();
        if ct_lc.contains("javascript") || ct_lc.contains("ecmascript") {
            return true;
        }
    }
    let path = Url::parse(url)
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_else(|_| url.split(['?', '#']).next().unwrap_or("").to_ascii_lowercase());
    path.ends_with(".js") || path.ends_with(".mjs") || path.ends_with(".cjs")
}

/// Returns `true` when content-type or URL path indicates a source map.
pub fn is_source_map_response(content_type: Option<&str>, url: &str) -> bool {
    let path = Url::parse(url)
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_else(|_| url.split(['?', '#']).next().unwrap_or("").to_ascii_lowercase());
    if path.ends_with(".map") {
        return true;
    }
    content_type.is_some_and(|ct| ct.to_ascii_lowercase().contains("json") && path.contains(".js.map"))
}

fn parse_attrs(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for cap in ATTR_RE.captures_iter(raw) {
        let key = cap.get(1).map(|m| m.as_str().to_ascii_lowercase()).unwrap_or_default();
        let val = cap
            .get(2)
            .or_else(|| cap.get(3))
            .or_else(|| cap.get(4))
            .map(|m| m.as_str().trim().to_owned())
            .unwrap_or_default();
        if !key.is_empty() {
            out.push((key, val));
        }
    }
    out
}

fn attr_value<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn is_executable_script_type(script_type: Option<&str>) -> bool {
    let Some(raw) = script_type else {
        return true;
    };
    let clean = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    clean.is_empty()
        || clean == "module"
        || clean.contains("javascript")
        || clean.contains("ecmascript")
}

fn resolve_http_url(base: Option<&Url>, raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let resolved = if let Some(b) = base {
        b.join(trimmed).ok()?
    } else {
        Url::parse(trimmed).ok()?
    };
    if matches!(resolved.scheme(), "http" | "https") {
        Some(resolved)
    } else {
        None
    }
}

fn host_scope_for(target_host: &str, url: &Url) -> &'static str {
    let host = url
        .host_str()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    let target = target_host
        .trim()
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if !target.is_empty() && host == target {
        "same_host"
    } else {
        "cdn"
    }
}

/// Extracts inline `<script>` bodies, external `<script src=...>`, and
/// `<link rel="modulepreload">` / `<link rel="preload" as="script">` references.
pub fn extract_html_scripts(html: &str, page_url: &str, target_host: &str) -> HtmlExtraction {
    let base = Url::parse(page_url).ok();
    let mut out = HtmlExtraction::default();
    let mut seen_refs: BTreeSet<(String, &'static str)> = BTreeSet::new();

    for cap in SCRIPT_TAG_RE.captures_iter(html) {
        let attr_str = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let body = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        let attrs = parse_attrs(attr_str);
        // Skip legacy `nomodule` scripts only when explicitly marked? We keep them unless
        // their type is non-JS, but check the bare boolean attribute cleanly for awareness.
        let _is_nomodule = attr_str
            .split_whitespace()
            .any(|tok| tok.eq_ignore_ascii_case("nomodule"));
        if !is_executable_script_type(attr_value(&attrs, "type")) {
            continue;
        }
        if let Some(src) = attr_value(&attrs, "src").filter(|s| !s.is_empty()) {
            if let Some(resolved) = resolve_http_url(base.as_ref(), src) {
                let url_str = resolved.to_string();
                if seen_refs.insert((url_str.clone(), "script_src")) {
                    out.external_refs.push(DiscoveredRef {
                        host_scope: host_scope_for(target_host, &resolved),
                        url: url_str,
                        discovery: "script_src",
                    });
                }
            }
        } else if !body.trim().is_empty() {
            out.inline_scripts.push(body.to_owned());
        }
    }

    for cap in LINK_TAG_RE.captures_iter(html) {
        let attr_str = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let attrs = parse_attrs(attr_str);
        let rel = attr_value(&attrs, "rel")
            .unwrap_or("")
            .to_ascii_lowercase();
        let as_attr = attr_value(&attrs, "as")
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_modulepreload = rel.split_whitespace().any(|t| t == "modulepreload")
            || (rel.split_whitespace().any(|t| t == "preload") && as_attr == "script");
        if !is_modulepreload {
            continue;
        }
        if let Some(href) = attr_value(&attrs, "href").filter(|s| !s.is_empty())
            && let Some(resolved) = resolve_http_url(base.as_ref(), href)
        {
            let url_str = resolved.to_string();
            if seen_refs.insert((url_str.clone(), "modulepreload")) {
                out.external_refs.push(DiscoveredRef {
                    host_scope: host_scope_for(target_host, &resolved),
                    url: url_str,
                    discovery: "modulepreload",
                });
            }
        }
    }

    out
}

/// Extracts `sourceMappingURL` targets resolved against `base_url`.
pub fn extract_source_map_urls(script: &str, base_url: &str) -> Vec<String> {
    let base = Url::parse(base_url).ok();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for cap in SOURCE_MAP_RE.captures_iter(script) {
        let raw = cap.get(1).map(|m| m.as_str().trim()).unwrap_or("");
        if raw.is_empty() || raw.to_ascii_lowercase().starts_with("data:") {
            continue;
        }
        if let Some(resolved) = resolve_http_url(base.as_ref(), raw) {
            let s = resolved.to_string();
            if seen.insert(s.clone()) {
                out.push(s);
            }
        }
    }
    out
}

/// Extracts nested script/chunk URLs referenced inside a JS bundle.
pub fn extract_nested_script_urls(script: &str, base_url: &str) -> Vec<String> {
    let base = Url::parse(base_url).ok();
    let extracted = recon_probe::extract_from_script(script);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in extracted.scripts {
        if let Some(resolved) = resolve_http_url(base.as_ref(), &raw) {
            let s = resolved.to_string();
            if seen.insert(s.clone()) {
                out.push(s);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_blocks_ssrf_schemes_userinfo_and_non_standard_cdn_ports() {
        assert_eq!(
            classify_fetch_url("app.test", "http://app.test:8080/assets/a.js", false),
            FetchUrlClass::SameHost
        );
        assert_eq!(
            classify_fetch_url("app.test", "https://cdn.example.com/lib.js", true),
            FetchUrlClass::Cdn
        );
        assert!(matches!(
            classify_fetch_url("app.test", "https://cdn.example.com/lib.js", false),
            FetchUrlClass::Rejected { status: "skipped_policy", .. }
        ));
        for bad_ip in [
            "http://127.0.0.1/a.js",
            "http://10.0.0.5/a.js",
            "http://172.16.1.1/a.js",
            "http://192.168.1.1/a.js",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]/a.js",
            "http://[::ffff:127.0.0.1]/a.js",
            "http://localhost/a.js",
        ] {
            assert!(
                matches!(
                    classify_fetch_url("app.test", bad_ip, true),
                    FetchUrlClass::Rejected { status: "skipped_ssrf", .. }
                ),
                "expected ssrf block for {bad_ip}"
            );
        }
        assert!(matches!(
            classify_fetch_url("app.test", "https://cdn.example.com:8443/a.js", true),
            FetchUrlClass::Rejected { status: "skipped_policy", .. }
        ));
        assert!(matches!(
            classify_fetch_url("app.test", "file:///etc/passwd", true),
            FetchUrlClass::Rejected { status: "skipped_policy", .. }
        ));
        assert!(matches!(
            classify_fetch_url("app.test", "https://user:pass@cdn.example.com/a.js", true),
            FetchUrlClass::Rejected { status: "skipped_policy", .. }
        ));
    }

    #[test]
    fn html_extractor_captures_inline_external_modulepreload_and_skips_json() {
        let html = r#"
        <!doctype html>
        <html>
          <head>
            <link rel="modulepreload" href="/assets/chunk.js">
            <link rel="preload" as="script" href="//cdn.example.com/pre.js">
            <script type="application/json">{"ignored":true}</script>
            <script src="/assets/app.js"></script>
            <script src="https://cdn.example.com/lib.js" type="module"></script>
          </head>
          <body>
            <script>window.__APP__ = "/api/checkout";</script>
          </body>
        </html>
        "#;
        let ex = extract_html_scripts(html, "https://shop.test/home", "shop.test");
        assert_eq!(ex.inline_scripts.len(), 1);
        assert!(ex.inline_scripts[0].contains("/api/checkout"));
        assert!(ex.external_refs.iter().any(|r| r.url == "https://shop.test/assets/app.js" && r.host_scope == "same_host" && r.discovery == "script_src"));
        assert!(ex.external_refs.iter().any(|r| r.url == "https://cdn.example.com/lib.js" && r.host_scope == "cdn" && r.discovery == "script_src"));
        assert!(ex.external_refs.iter().any(|r| r.url == "https://shop.test/assets/chunk.js" && r.discovery == "modulepreload"));
        assert!(ex.external_refs.iter().any(|r| r.url == "https://cdn.example.com/pre.js" && r.discovery == "modulepreload"));
    }

    #[test]
    fn source_map_extractor_skips_data_urls_and_resolves_relative() {
        let js = "console.log(1);\n//# sourceMappingURL=app.js.map\n//# sourceMappingURL=data:application/json;base64,abc\n";
        let maps = extract_source_map_urls(js, "https://shop.test/assets/app.js");
        assert_eq!(maps, vec!["https://shop.test/assets/app.js.map"]);
    }
}
