//! SecretFinder rules, entropy/placeholder filtering, and response eligibility checks.

use crate::core::{
    http_message::HttpMessage,
    issue::{Confidence, Severity},
};
use base64::{Engine as _, engine::general_purpose};
use regex::Regex;
use serde_json::Value;
use std::{collections::HashSet, sync::OnceLock};
use url::Url;

const MAX_SCAN_BODY_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretMatch {
    pub rule: &'static str,
    pub masked: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub cwe: i32,
}

pub fn should_scan_for_secrets(url: &Url, resp: &HttpMessage) -> bool {
    let lower_path = url.path().to_ascii_lowercase();
    if [
        ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff", ".woff",
        ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".zip", ".gz", ".tar", ".mp4", ".mp3", ".webm",
        ".wasm",
    ]
    .iter()
    .any(|ext| lower_path.ends_with(ext))
    {
        return false;
    }
    let ctype = resp
        .header("Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    ![
        "image/",
        "font/",
        "audio/",
        "video/",
        "application/font",
        "application/wasm",
        "application/pdf",
        "application/zip",
        "application/octet-stream",
    ]
    .iter()
    .any(|prefix| ctype.starts_with(prefix) || ctype.contains(prefix))
}

/// Strips inline `<svg>...</svg>`, `data:...;base64,...` URIs, and huge unbroken base64
/// asset chunks (outside 3-segment JWT tokens) so SVG paths, encoded images, and bundled
/// JS assets never produce false-positive SecretFinder hits.
pub fn sanitize_body_for_secrets(raw: &str) -> String {
    static SANITIZE_RE: OnceLock<(Regex, Regex, Regex)> = OnceLock::new();
    let (svg_re, data_uri_re, blob_re) = SANITIZE_RE.get_or_init(|| {
        (
            Regex::new(r"(?is)<svg\b[^>]*>.*?</svg>").expect("valid static regex literal"),
            Regex::new(r"(?i)data:[a-z0-9.+/-]+(?:/[a-z0-9.+_-]+)?;base64,[A-Za-z0-9+/=\s]{16,}")
                .expect("valid static regex literal"),
            Regex::new(r"[A-Za-z0-9+/=]{240,}").expect("valid static regex literal"),
        )
    });
    let no_svg = svg_re.replace_all(raw, " ");
    let no_data_uri = data_uri_re.replace_all(&no_svg, " ");
    let mut cleaned = blob_re
        .replace_all(&no_data_uri, " ")
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    if cleaned.len() > MAX_SCAN_BODY_BYTES {
        cleaned.truncate(cleaned.floor_char_boundary(MAX_SCAN_BODY_BYTES));
    }
    cleaned
}

fn shannon_entropy(text: &str) -> f64 {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_likely_placeholder(candidate: &str) -> bool {
    let trimmed = candidate.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.len() < 10 || lower.contains("${") || lower.contains("{{") {
        return true;
    }
    if [
        "example",
        "placeholder",
        "your_api_key",
        "your-api-key",
        "your_token",
        "changeme",
        "replace_me",
        "undefined",
        "null",
        "xxxxxx",
        "000000",
        "123456",
        "abcdefabcdef",
        "0123456789abcdef",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return true;
    }
    let first = lower.as_bytes()[0];
    lower.bytes().all(|b| b == first)
}

fn is_valid_jwt(token: &str) -> bool {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if header.len() < 8 || payload.len() < 8 || sig.len() < 8 {
        return false;
    }
    let decoded = general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .or_else(|_| general_purpose::URL_SAFE.decode(header));
    let Ok(bytes) = decoded else {
        return false;
    };
    let Ok(json) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    json.as_object()
        .is_some_and(|obj| obj.contains_key("alg") && obj.get("alg").is_some_and(Value::is_string))
}

fn mask_secret(secret: &str) -> String {
    let trimmed = secret.trim();
    let count = trimmed.chars().count();
    if count <= 16 {
        return format!("{trimmed} (len={count})");
    }
    let head: String = trimmed.chars().take(6).collect();
    let tail: String = trimmed
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}…{tail} (len={count})")
}

pub fn find_secrets_in_text(raw_body: &str) -> Vec<SecretMatch> {
    struct Rule {
        name: &'static str,
        regex: Regex,
        severity: Severity,
        confidence: Confidence,
        cwe: i32,
        min_entropy: f64,
        jwt_check: bool,
    }

    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    let rules = RULES.get_or_init(|| {
        [
            ("Google API Key", r"\b(AIza[0-9A-Za-z\-_]{35})\b", Severity::Medium, Confidence::Firm, 798, 2.5, false),
            ("Google OAuth Token", r"\b(ya29\.[0-9A-Za-z\-_]{20,200})\b", Severity::High, Confidence::Firm, 798, 3.0, false),
            ("Google OAuth Client ID", r"\b([0-9]{6,20}-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com)\b", Severity::Low, Confidence::Firm, 200, 2.5, false),
            ("Google reCAPTCHA Key", r"\b(6L[0-9A-Za-z\-_]{38})\b", Severity::Information, Confidence::Firm, 200, 2.5, false),
            ("Firebase Server Key", r"\b(AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140})\b", Severity::High, Confidence::Firm, 798, 3.2, false),
            ("AWS Access Key ID", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", Severity::High, Confidence::Firm, 798, 2.5, false),
            ("AWS Secret Access Key", r#"(?i)(?:aws[_-]?secret(?:[_-]?access)?[_-]?key|secret[_-]?access[_-]?key)\s*[:=]\s*["']([0-9a-zA-Z/+]{40})["']"#, Severity::High, Confidence::Firm, 798, 3.2, false),
            ("Amazon MWS Auth Token", r"\b(amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b", Severity::High, Confidence::Firm, 798, 2.5, false),
            ("Amazon S3 Bucket URL", r"(?i)\b([a-z0-9][a-z0-9.\-_]{1,62}\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com)\b", Severity::Information, Confidence::Firm, 200, 2.0, false),
            ("Facebook Access Token", r"\b(EAACEdEose0cBA[0-9A-Za-z]{16,})\b", Severity::High, Confidence::Firm, 798, 3.0, false),
            ("Mailgun API Key", r"\b(key-[0-9a-zA-Z]{32})\b", Severity::High, Confidence::Firm, 798, 3.0, false),
            ("Twilio Key / SID", r"\b((?:SK|AC|AP)[0-9a-fA-F]{32})\b", Severity::Medium, Confidence::Firm, 798, 2.5, false),
            ("PayPal Braintree Token", r"\b(access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32})\b", Severity::High, Confidence::Firm, 798, 2.8, false),
            ("Square OAuth Secret", r"\b(sq0csp-[0-9A-Za-z\-_]{43})\b", Severity::High, Confidence::Firm, 798, 3.0, false),
            ("Square Access Token", r"\b(sq0atp-[0-9A-Za-z\-_]{22}|EAAA[a-zA-Z0-9]{60})\b", Severity::High, Confidence::Firm, 798, 3.0, false),
            ("Stripe Live API Key", r"\b([rs]k_live_[0-9a-zA-Z]{24,})\b", Severity::High, Confidence::Certain, 798, 3.0, false),
            ("GitHub Token", r"\b((?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,82})\b", Severity::High, Confidence::Certain, 798, 3.0, false),
            ("GitHub Auth URL", r"https?://([a-zA-Z0-9_-]{1,64}:[a-zA-Z0-9_\-]{8,128}@github\.com)\b", Severity::High, Confidence::Certain, 798, 2.5, false),
            ("GitHub/Social Token Assignment", r#"(?i)(?:github[_-]?(?:token|secret|auth)|twitter[_-]?(?:access_)?token|instagram[_-]?token)\s*[:=]\s*["']([0-9a-fA-F]{40}|[1-9][0-9]+-[0-9A-Za-z]{40}|[0-9a-fA-F]{7}\.[0-9a-fA-F]{32})["']"#, Severity::Medium, Confidence::Firm, 798, 2.8, false),
            ("GCP Service Account Key ID", r#"(?i)(?:gcp|google|service_account|private_key_id)[^"'\n]{0,40}["']([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[A-Za-z0-9_]{21}--[A-Za-z0-9_]{8})["']"#, Severity::Medium, Confidence::Firm, 798, 2.5, false),
            ("Private Key Block", r"(-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)", Severity::High, Confidence::Certain, 321, 0.0, false),
            ("Authorization Bearer / Basic", r#"(?i)\bauthorization\s*[:=]\s*["']?(?:bearer|basic)\s+([A-Za-z0-9_\-\.=:+/]{16,200})["']?"#, Severity::Medium, Confidence::Firm, 798, 2.8, false),
            ("API Key / Secret Assignment", r#"(?i)\b(?:api[_-]?key|apikey|x-api-key|client[_-]?secret|access[_-]?token)\s*[:=]\s*["']([A-Za-z0-9_\-\.+/=]{16,160})["']"#, Severity::Medium, Confidence::Tentative, 798, 3.0, false),
            ("JSON Web Token", r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b", Severity::Low, Confidence::Firm, 200, 2.8, true),
        ]
        .into_iter()
        .filter_map(|(name, pat, severity, confidence, cwe, min_entropy, jwt_check)| {
            Regex::new(pat).ok().map(|regex| Rule {
                name,
                regex,
                severity,
                confidence,
                cwe,
                min_entropy,
                jwt_check,
            })
        })
        .collect()
    });

    let sanitized = sanitize_body_for_secrets(raw_body);
    let mut seen = HashSet::new();
    let mut hits = Vec::new();
    for rule in rules {
        for caps in rule.regex.captures_iter(&sanitized) {
            let Some(val) = caps.get(1).map(|m| m.as_str()) else {
                continue;
            };
            if is_likely_placeholder(val) {
                continue;
            }
            if rule.min_entropy > 0.0 && shannon_entropy(val) < rule.min_entropy {
                continue;
            }
            if rule.jwt_check && !is_valid_jwt(val) {
                continue;
            }
            let masked = mask_secret(val);
            if seen.insert((rule.name, masked.clone())) {
                hits.push(SecretMatch {
                    rule: rule.name,
                    masked,
                    severity: rule.severity,
                    confidence: rule.confidence,
                    cwe: rule.cwe,
                });
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_placeholders_and_detects_real_like_tokens() {
        assert!(find_secrets_in_text("const k = 'AKIAIOSFODNN7EXAMPLE';").is_empty());
        let hits = find_secrets_in_text("const k = 'AKIAQ7X9M2K4P8R6T3V1';");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "AWS Access Key ID");
    }
}
