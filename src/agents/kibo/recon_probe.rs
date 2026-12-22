//! Mechanical pre-recon helpers: soft-404 baseline & drift detection, HTML/JS/
//! Next.js/robots/sitemap/OpenAPI route extraction, trailing-slash redirect
//! checking, and gentle-burst defaults (<= 4 concurrent probes).
//!
//! Modeled on OpenHack's `assets/recon_probe.py`.

use super::bug_matrix::TargetTestMatrix;
use super::coverage::KiboCoverageFrontier;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

/// Gentle default burst cap to avoid hanging small/single-process targets.
pub const GENTLE_DISCOVERY_BURST: usize = 4;

static HTML_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:href|src|action)\s*=\s*["']([^"'#]+)["']"#).expect("valid regex")
});
static QUOTED_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'](/[a-zA-Z0-9_\-./{}:$\[\]@]+)["']"#).expect("valid regex")
});
static NEXT_BUILD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""buildId"\s*:\s*"([A-Za-z0-9_-]{8,})"|/_next/static/([A-Za-z0-9_-]{8,})/_(?:build|ssg)Manifest\.js"#)
        .expect("valid regex")
});
static NEXT_CHUNK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'](static/chunks/[A-Za-z0-9_\-./\[\]@%()]+\.js)["']"#).expect("valid regex")
});
static PARAM_SEG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\$\{[^}]*\}|\{[^}]+\}|\[[^\]]*\]|:[A-Za-z_]+"#).expect("valid regex")
});
static STATIC_EXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\.(?:png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|css|map|mp[34]|pdf|zip)$"#)
        .expect("valid regex")
});
static SITEMAP_LOC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?is)<loc>\s*([^<\s]+)\s*</loc>"#).expect("valid regex"));

/// Coarse response shape used to recognize soft-404 pages without storing full bodies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseSignature {
    pub status: u16,
    pub length_bucket: usize,
    pub content_type: String,
    pub body_head_hash: String,
}

impl ResponseSignature {
    pub fn from_response(status: u16, content_type: &str, body: &[u8]) -> Self {
        let head = &body[..body.len().min(2048)];
        let mut hasher = Sha256::new();
        hasher.update(head);
        let ct = content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        // Bucket lengths to 64-byte slices so minor dynamic timestamps/request IDs don't break baselines.
        Self {
            status,
            length_bucket: body.len() / 64,
            content_type: ct,
            body_head_hash: hex::encode(&hasher.finalize()[..6]),
        }
    }
}

/// Tracks soft-404 baseline signatures per URL prefix and supports on-the-spot
/// drift re-calibration when a target's error page shape changes mid-run.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SoftNotFoundDetector {
    pub global_baseline: Vec<ResponseSignature>,
    pub per_prefix: BTreeMap<String, Vec<ResponseSignature>>,
}

impl SoftNotFoundDetector {
    pub fn record_global(&mut self, sig: ResponseSignature) {
        if !self.global_baseline.contains(&sig) {
            self.global_baseline.push(sig);
        }
    }

    pub fn record_prefix(&mut self, prefix: &str, sig: ResponseSignature) {
        let key = normalize_prefix(prefix);
        let list = self.per_prefix.entry(key).or_default();
        if !list.contains(&sig) {
            list.push(sig);
        }
    }

    /// True if the response is definitely a hard/soft 404 from known baselines.
    pub fn is_not_found(&self, prefix: &str, sig: &ResponseSignature) -> bool {
        if matches!(sig.status, 404 | 410) || sig.status >= 501 {
            return true;
        }
        if self.global_baseline.contains(sig) {
            return true;
        }
        let key = normalize_prefix(prefix);
        self.per_prefix
            .get(&key)
            .is_some_and(|list| list.contains(sig))
    }

    /// True when the response shares a baseline status code with a *new* shape,
    /// signaling the caller to send one fresh random control probe on the spot.
    pub fn needs_drift_check(&self, prefix: &str, sig: &ResponseSignature) -> bool {
        if self.is_not_found(prefix, sig) {
            return false;
        }
        let key = normalize_prefix(prefix);
        let same_status_prefix = self
            .per_prefix
            .get(&key)
            .is_some_and(|list| list.iter().any(|known| known.status == sig.status));
        let same_status_global = self
            .global_baseline
            .iter()
            .any(|known| known.status == sig.status);
        same_status_prefix || same_status_global
    }

    /// Records the result of an on-the-spot random drift check. Returns `true`
    /// when the candidate matched the fresh control probe (and was added as soft-404).
    pub fn apply_drift_probe(
        &mut self,
        prefix: &str,
        candidate: &ResponseSignature,
        fresh_control: &ResponseSignature,
    ) -> bool {
        if candidate == fresh_control {
            self.record_prefix(prefix, candidate.clone());
            true
        } else {
            false
        }
    }

    /// Generates a deterministic-looking random probe path for baseline calibration.
    pub fn random_probe_path(prefix: &str) -> String {
        let mut buf = [0u8; 5];
        let _ = getrandom::fill(&mut buf);
        let p = normalize_prefix(prefix);
        if p == "/" {
            format!("/kibo-probe-{}", hex::encode(buf))
        } else {
            format!("{p}/kibo-probe-{}", hex::encode(buf))
        }
    }
}

pub fn normalize_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// True only when a redirect solely adds or strips a trailing slash on the same path.
pub fn is_trailing_slash_redirect(request_path: &str, location: &str) -> bool {
    let req_bare = request_path.split('?').next().unwrap_or(request_path);
    let loc_path = if let Ok(u) = url::Url::parse(location) {
        u.path().to_owned()
    } else {
        location.split('?').next().unwrap_or(location).to_owned()
    };
    !loc_path.is_empty()
        && loc_path != req_bare
        && loc_path.trim_end_matches('/') == req_bare.trim_end_matches('/')
}

/// Extracted route discovery batch from HTML/JS/manifests.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExtractedAssets {
    pub pages: BTreeSet<String>,
    pub scripts: BTreeSet<String>,
    pub unverified_paths: BTreeSet<String>,
    pub parameterized_routes: BTreeSet<String>,
}

fn normalize_discovered_path(raw: &str) -> Option<String> {
    let clean = raw.split('#').next().unwrap_or("").trim();
    if !clean.starts_with('/') || clean.starts_with("//") || clean == "/" {
        return None;
    }
    let path_only = clean.split('?').next().unwrap_or(clean);
    if STATIC_EXT_RE.is_match(path_only) {
        return None;
    }
    let normalized = PARAM_SEG_RE.replace_all(path_only, "{id}").trim_end_matches('.').to_owned();
    if normalized.is_empty() || normalized == "/{id}" || normalized == "/{id}/{id}" {
        return None;
    }
    Some(normalized)
}

/// Parses HTML markup for same-origin links, scripts, Next.js build manifests,
/// and quoted route paths.
pub fn extract_from_html(base_origin: &str, html: &str) -> ExtractedAssets {
    let mut out = ExtractedAssets::default();
    let base_url = url::Url::parse(base_origin).ok();
    for cap in HTML_ATTR_RE.captures_iter(html) {
        let Some(raw) = cap.get(1).map(|m| m.as_str().trim()) else {
            continue;
        };
        let same_site = match &base_url {
            Some(base) => base.join(raw).ok().filter(|u| {
                matches!(u.scheme(), "http" | "https") && u.origin() == base.origin()
            }),
            None => None,
        };
        let Some(url) = same_site else {
            continue;
        };
        let path = url.path();
        if path.ends_with(".js") || (path.contains("/_next/static/") && path.ends_with(".js")) {
            out.scripts.insert(path.to_owned());
        } else if !STATIC_EXT_RE.is_match(path) {
            out.pages.insert(path.to_owned());
        }
    }
    merge_extracted(&mut out, extract_from_script(html));
    out
}

/// Parses JavaScript bundles for quoted API/page routes, Next.js build manifests,
/// and lazy-loaded webpack chunk names.
pub fn extract_from_script(script: &str) -> ExtractedAssets {
    let mut out = ExtractedAssets::default();
    for cap in QUOTED_PATH_RE.captures_iter(script) {
        let raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        if raw.starts_with("/_next/") || raw.starts_with("/static/chunks/") {
            continue;
        }
        let Some(norm) = normalize_discovered_path(raw) else {
            continue;
        };
        if norm.contains("{id}") {
            out.parameterized_routes.insert(norm);
        } else {
            out.unverified_paths.insert(norm);
        }
    }
    for cap in NEXT_BUILD_RE.captures_iter(script) {
        if let Some(build_id) = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()) {
            out.scripts
                .insert(format!("/_next/static/{build_id}/_buildManifest.js"));
        }
    }
    for cap in NEXT_CHUNK_RE.captures_iter(script) {
        if let Some(chunk) = cap.get(1).map(|m| m.as_str()) {
            out.scripts.insert(format!("/_next/{chunk}"));
            if let Some(rest) = chunk
                .strip_prefix("static/chunks/app/")
                .or_else(|| chunk.strip_prefix("static/chunks/pages/"))
                && let Some((route_part, _)) = rest.rsplit_once('/')
            {
                let cleaned = format!("/{route_part}");
                if let Some(norm) = normalize_discovered_path(&cleaned) {
                    out.unverified_paths.insert(norm);
                }
            }
        }
    }
    out
}

/// Extracts disallowed/allowed paths and sitemap references from `robots.txt`.
pub fn extract_robots_paths(base_origin: &str, text: &str) -> ExtractedAssets {
    let mut out = ExtractedAssets::default();
    let base_url = url::Url::parse(base_origin).ok();
    for line in text.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower
            .strip_prefix("disallow:")
            .or_else(|| lower.strip_prefix("allow:"))
        {
            let value = trimmed[trimmed.len() - rest.len()..].trim();
            if value.starts_with('/') && !value.contains('*') {
                out.pages.insert(value.to_owned());
            }
        } else if let Some(rest) = lower.strip_prefix("sitemap:") {
            let value = trimmed[trimmed.len() - rest.len()..].trim();
            if let Some(base) = &base_url
                && let Ok(u) = base.join(value)
                && u.origin() == base.origin()
            {
                out.pages.insert(u.path().to_owned());
            }
        }
    }
    out
}

/// Extracts same-origin `<loc>` URLs from XML sitemaps.
pub fn extract_sitemap_paths(base_origin: &str, xml: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(base) = url::Url::parse(base_origin).ok() else {
        return out;
    };
    for cap in SITEMAP_LOC_RE.captures_iter(xml) {
        let raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        if let Ok(u) = base.join(raw)
            && u.origin() == base.origin()
        {
            out.insert(u.path().to_owned());
        }
    }
    out
}

/// Extracts `(METHOD, path)` pairs from an OpenAPI / Swagger JSON document.
pub fn extract_openapi_routes(json_text: &str) -> Vec<(String, String)> {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(json_text) else {
        return Vec::new();
    };
    let base = doc
        .get("basePath")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim_end_matches('/');
    let Some(paths) = doc.get("paths").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (raw_path, ops) in paths {
        let route = format!("{base}{raw_path}");
        let norm = PARAM_SEG_RE.replace_all(&route, "{id}").into_owned();
        if let Some(map) = ops.as_object() {
            let mut found = false;
            for verb in ["get", "post", "put", "patch", "delete", "options"] {
                if map.contains_key(verb) {
                    out.push((verb.to_ascii_uppercase(), norm.clone()));
                    found = true;
                }
            }
            if !found {
                out.push(("GET".to_owned(), norm));
            }
        }
    }
    out
}

pub fn merge_extracted(dst: &mut ExtractedAssets, src: ExtractedAssets) {
    dst.pages.extend(src.pages);
    dst.scripts.extend(src.scripts);
    dst.unverified_paths.extend(src.unverified_paths);
    dst.parameterized_routes.extend(src.parameterized_routes);
}

/// Feeds discovered routes directly into the planner frontier and target test
/// matrix without spending LLM tokens on coarse crawling.
pub fn ingest_discovered_routes(
    origin: &str,
    routes: &[(String, String)],
    frontier: &mut KiboCoverageFrontier,
    matrix: &mut TargetTestMatrix,
    now_ts: u64,
) -> (usize, usize) {
    let origin = origin.trim_end_matches('/');
    let mut frontier_added = 0usize;
    let mut matrix_added = 0usize;
    for (method, path) in routes {
        let clean_path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        let url = format!("{origin}{clean_path}");
        let priority = if clean_path.contains("/api/")
            || clean_path.contains("admin")
            || clean_path.contains("checkout")
            || clean_path.contains("auth")
        {
            7
        } else {
            4
        };
        if frontier.push(url, priority) {
            frontier_added += 1;
        }
        matrix_added += matrix.seed_endpoint(method, &clean_path, "", None, now_ts);
    }
    (frontier_added, matrix_added)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soft_not_found_detects_baseline_and_drift() {
        let mut detector = SoftNotFoundDetector::default();
        let base = ResponseSignature::from_response(200, "text/html; charset=utf-8", b"<html>Not Found Page</html>");
        detector.record_prefix("/api", base.clone());
        assert!(detector.is_not_found("/api", &base));

        let drifted = ResponseSignature::from_response(200, "text/html", b"<html>Warm Not Found v2</html>");
        assert!(!detector.is_not_found("/api", &drifted));
        assert!(detector.needs_drift_check("/api", &drifted));
        assert!(detector.apply_drift_probe("/api", &drifted, &drifted));
        assert!(detector.is_not_found("/api", &drifted));
    }

    #[test]
    fn extractors_parse_html_js_next_robots_sitemap_and_openapi() {
        let html = r#"
            <a href="/dashboard">Dash</a>
            <a href="https://evil.example/out">External</a>
            <script src="/_next/static/abc12345/_buildManifest.js"></script>
            <script>fetch("/api/users/${id}"); const chunk="static/chunks/app/admin/settings/page-123.js";</script>
        "#;
        let assets = extract_from_html("https://qa.local", html);
        assert!(assets.pages.contains("/dashboard"));
        assert!(!assets.pages.iter().any(|p| p.contains("evil")));
        assert!(assets.scripts.contains("/_next/static/abc12345/_buildManifest.js"));
        assert!(assets.parameterized_routes.contains("/api/users/{id}"));
        assert!(assets.unverified_paths.contains("/admin/settings"));

        let robots = "Disallow: /internal/debug\nSitemap: https://qa.local/sitemap.xml\n";
        let r = extract_robots_paths("https://qa.local", robots);
        assert!(r.pages.contains("/internal/debug"));
        assert!(r.pages.contains("/sitemap.xml"));

        let sm = "<urlset><url><loc>https://qa.local/orders</loc></url><url><loc>https://other.test/x</loc></url></urlset>";
        let s = extract_sitemap_paths("https://qa.local", sm);
        assert!(s.contains("/orders"));
        assert_eq!(s.len(), 1);

        let openapi = r#"{"basePath":"/api","paths":{"/items/{itemId}":{"get":{},"delete":{}}}}"#;
        let routes = extract_openapi_routes(openapi);
        assert!(routes.contains(&("GET".into(), "/api/items/{id}".into())));
        assert!(routes.contains(&("DELETE".into(), "/api/items/{id}".into())));

        assert!(is_trailing_slash_redirect("/admin", "/admin/"));
        assert!(!is_trailing_slash_redirect("/admin", "/login"));
    }
}
