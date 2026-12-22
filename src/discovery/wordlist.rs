//! Wordlist candidate expansion for Content Discovery (from `discovery.Wordlist`).

use std::collections::BTreeSet;

/// Built-in fallback path list used when no custom wordlist is supplied.
pub const DEFAULT_PATHS: &[&str] = &[
    "admin",
    "administrator",
    "api",
    "api/v1",
    "api/v2",
    "assets",
    "backup",
    "config",
    "console",
    "dashboard",
    "debug",
    "docs",
    "env",
    ".env",
    ".git/HEAD",
    "graphql",
    "health",
    "healthz",
    "index.html",
    "info",
    "login",
    "logout",
    "metrics",
    "openapi.json",
    "phpinfo.php",
    "robots.txt",
    "sitemap.xml",
    "status",
    "swagger-ui.html",
    "swagger.json",
    "uploads",
    "users",
    "version",
    "well-known",
    ".well-known/security.txt",
];

/// Expands raw wordlist lines and optional extensions into unique leading-slash request paths.
pub fn candidates<S1, S2>(lines: &[S1], extensions: &[S2]) -> Vec<String>
where
    S1: AsRef<str>,
    S2: AsRef<str>,
{
    let mut clean_exts: Vec<String> = Vec::new();
    for raw_ext in extensions {
        let trimmed = raw_ext.as_ref().trim().trim_start_matches('.');
        if !trimmed.is_empty() {
            clean_exts.push(format!(".{trimmed}"));
        }
    }

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<String> = Vec::new();

    for raw_line in lines {
        let word = raw_line.as_ref().trim();
        if word.is_empty() || word.starts_with('#') {
            continue;
        }
        let normalized = if word.starts_with('/') {
            word.to_string()
        } else {
            format!("/{word}")
        };
        if seen.insert(normalized.clone()) {
            out.push(normalized.clone());
        }
        let last_segment = normalized.rsplit('/').next().unwrap_or("");
        if !last_segment.contains('.') {
            for ext in &clean_exts {
                let with_ext = format!("{normalized}{ext}");
                if seen.insert(with_ext.clone()) {
                    out.push(with_ext);
                }
            }
        }
    }

    out
}

/// Returns the default candidate paths when no extensions are appended.
pub fn default_candidates() -> Vec<String> {
    candidates(DEFAULT_PATHS, &[] as &[&str])
}
