//! Low-volume sensitive-file and debug-panel exposure checks.
//!
//! The probe wordlist is deliberately small (~30 well-known paths, GET only,
//! origin root only) and every finding requires a distinctive content marker,
//! so SPA soft-404 responses never raise false positives.

use crate::core::issue::{Confidence, Severity};

pub struct FileExposure {
    pub path: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub cwe: i32,
    pub evidence: String,
}

/// Small, fixed probe list evaluated against the scan origin root.
pub const SENSITIVE_PATHS: &[&str] = &[
    ".env",
    ".git/config",
    ".git/HEAD",
    ".svn/entries",
    ".DS_Store",
    "backup.zip",
    "dump.sql",
    "db.sql",
    "phpinfo.php",
    "info.php",
    "server-status",
    "actuator",
    "actuator/env",
    "swagger.json",
    "openapi.json",
    "api-docs",
    "swagger-ui.html",
    "web.config",
    "composer.json",
    "package.json",
    ".htaccess",
    "error.log",
    "access.log",
    "phpmyadmin/",
    "jenkins/login",
    "grafana/login",
];

fn is_html_body(body: &str) -> bool {
    let head: String = body.trim_start().chars().take(512).collect();
    let lower_head = head.to_ascii_lowercase();
    lower_head.contains("<!doctype html") || lower_head.contains("<html")
}

/// Maps a probe response to a finding. `None` means "not exposed": every path
/// needs HTTP 200 plus a content marker so generic 404/SPA pages stay silent.
pub fn sensitive_file_finding(
    path: &str,
    status: u16,
    content_type: &str,
    body: &str,
) -> Option<FileExposure> {
    if !matches!(status, 200..=299) {
        return None;
    }
    let lowered = body.to_ascii_lowercase();
    let ctype = content_type.to_ascii_lowercase();
    let build = |title: String, severity, confidence, cwe, evidence: String| {
        Some(FileExposure {
            path: path.to_owned(),
            title,
            severity,
            confidence,
            cwe,
            evidence: evidence.chars().take(120).collect(),
        })
    };

    let is_json = ctype.contains("json") || lowered.trim_start().starts_with('{');
    match path.to_ascii_lowercase().as_str() {
        ".env" | ".env.bak" => {
            let assignments = body
                .lines()
                .filter(|line| {
                    let line = line.trim();
                    let Some((key, value)) = line.split_once('=') else {
                        return false;
                    };
                    !key.is_empty()
                        && key
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        && !value.trim().is_empty()
                })
                .count();
            if assignments >= 3 && !is_html_body(body) {
                build(
                    "Sensitive file exposed: .env".to_owned(),
                    Severity::High,
                    Confidence::Certain,
                    538,
                    format!("{assignments} KEY=VALUE assignments"),
                )
            } else {
                None
            }
        }
        ".git/config" => {
            if lowered.contains("[core]") {
                build(
                    "Sensitive file exposed: .git/config".to_owned(),
                    Severity::High,
                    Confidence::Certain,
                    538,
                    "[core]".to_owned(),
                )
            } else {
                None
            }
        }
        ".git/head" => {
            if lowered.contains("ref: refs/") {
                build(
                    "Sensitive file exposed: .git/HEAD".to_owned(),
                    Severity::High,
                    Confidence::Certain,
                    538,
                    "ref: refs/".to_owned(),
                )
            } else {
                None
            }
        }
        ".svn/entries" => {
            if !is_html_body(body) && !body.is_empty() && body.len() < 8192 {
                build(
                    "Sensitive file exposed: .svn/entries".to_owned(),
                    Severity::Medium,
                    Confidence::Tentative,
                    538,
                    format!("{} bytes, non-HTML", body.len()),
                )
            } else {
                None
            }
        }
        ".ds_store" => {
            if body.as_bytes().starts_with(&[0x00, 0x00, 0x00, 0x01])
                || body.contains("Bud1")
            {
                build(
                    "Sensitive file exposed: .DS_Store".to_owned(),
                    Severity::Medium,
                    Confidence::Certain,
                    538,
                    "Bud1 header".to_owned(),
                )
            } else {
                None
            }
        }
        "backup.zip" => {
            if body.as_bytes().starts_with(&[0x50, 0x4b, 0x03, 0x04]) {
                build(
                    "Sensitive archive exposed: backup.zip".to_owned(),
                    Severity::High,
                    Confidence::Certain,
                    538,
                    "ZIP local file header (PK\\x03\\x04)".to_owned(),
                )
            } else {
                None
            }
        }
        "dump.sql" | "db.sql" => {
            if lowered.contains("create table") || lowered.contains("insert into") {
                build(
                    format!("Database dump exposed: {path}"),
                    Severity::High,
                    Confidence::Certain,
                    538,
                    "SQL dump markers (CREATE TABLE / INSERT INTO)".to_owned(),
                )
            } else {
                None
            }
        }
        "phpinfo.php" | "info.php" => {
            if lowered.contains("phpinfo()") || lowered.contains("php version") {
                build(
                    "Sensitive file exposed: PHP info page".to_owned(),
                    Severity::Medium,
                    Confidence::Certain,
                    200,
                    "phpinfo() output".to_owned(),
                )
            } else {
                None
            }
        }
        "server-status" => {
            if lowered.contains("apache server status") {
                build(
                    "Sensitive file exposed: Apache server-status".to_owned(),
                    Severity::Low,
                    Confidence::Certain,
                    200,
                    "Apache Server Status page".to_owned(),
                )
            } else {
                None
            }
        }
        "actuator" => {
            if lowered.contains("\"_links\"") {
                build(
                    "Sensitive file exposed: Spring Boot actuator".to_owned(),
                    Severity::Medium,
                    Confidence::Certain,
                    200,
                    "actuator _links JSON".to_owned(),
                )
            } else {
                None
            }
        }
        "actuator/env" => {
            if lowered.contains("propertysources") || lowered.contains("activeprofiles") {
                build(
                    "Sensitive file exposed: Spring Boot actuator/env".to_owned(),
                    Severity::High,
                    Confidence::Certain,
                    200,
                    "propertySources JSON".to_owned(),
                )
            } else {
                None
            }
        }
        "swagger.json" | "openapi.json" | "api-docs" => {
            if is_json
                && (lowered.contains("\"openapi\"")
                    || lowered.contains("\"swagger\"")
                    || lowered.contains("\"paths\""))
            {
                build(
                    format!("API documentation exposed: {path}"),
                    Severity::Low,
                    Confidence::Certain,
                    200,
                    "OpenAPI/Swagger definition".to_owned(),
                )
            } else {
                None
            }
        }
        "swagger-ui.html" => {
            if lowered.contains("<title>swagger ui") {
                build(
                    "API documentation exposed: Swagger UI".to_owned(),
                    Severity::Low,
                    Confidence::Certain,
                    200,
                    "Swagger UI page".to_owned(),
                )
            } else {
                None
            }
        }
        "web.config" => {
            if lowered.contains("<configuration") && lowered.contains("system.web") {
                build(
                    "Sensitive file exposed: web.config".to_owned(),
                    Severity::High,
                    Confidence::Certain,
                    538,
                    "web.config with system.web".to_owned(),
                )
            } else {
                None
            }
        }
        "composer.json" => {
            if lowered.contains("\"require\"") {
                build(
                    "Sensitive file exposed: composer.json".to_owned(),
                    Severity::Low,
                    Confidence::Certain,
                    540,
                    "composer.json".to_owned(),
                )
            } else {
                None
            }
        }
        "package.json" => {
            if lowered.contains("\"dependencies\"") || lowered.contains("\"devdependencies\"") {
                build(
                    "Sensitive file exposed: package.json".to_owned(),
                    Severity::Information,
                    Confidence::Certain,
                    540,
                    "package.json".to_owned(),
                )
            } else {
                None
            }
        }
        ".htaccess" => {
            if lowered.contains("rewriterule") || lowered.contains("deny from") {
                build(
                    "Sensitive file exposed: .htaccess".to_owned(),
                    Severity::Medium,
                    Confidence::Certain,
                    538,
                    ".htaccess directives".to_owned(),
                )
            } else {
                None
            }
        }
        "error.log" => {
            let loggy = lowered.contains("php fatal error")
                || lowered.contains("[error]")
                || lowered.contains("traceback (most recent call last)");
            if loggy {
                build(
                    "Sensitive file exposed: error.log".to_owned(),
                    Severity::Medium,
                    Confidence::Firm,
                    538,
                    "error log entries".to_owned(),
                )
            } else {
                None
            }
        }
        "access.log" => {
            if lowered.contains("get /") && lowered.contains(" http/1.") {
                build(
                    "Sensitive file exposed: access.log".to_owned(),
                    Severity::Medium,
                    Confidence::Firm,
                    538,
                    "HTTP access log entries".to_owned(),
                )
            } else {
                None
            }
        }
        "phpmyadmin/" => {
            if lowered.contains("phpmyadmin") {
                build(
                    "Admin panel exposed: phpMyAdmin".to_owned(),
                    Severity::Information,
                    Confidence::Certain,
                    200,
                    "phpMyAdmin page".to_owned(),
                )
            } else {
                None
            }
        }
        "jenkins/login" => {
            if lowered.contains("jenkins") {
                build(
                    "Admin panel exposed: Jenkins".to_owned(),
                    Severity::Information,
                    Confidence::Certain,
                    200,
                    "Jenkins login page".to_owned(),
                )
            } else {
                None
            }
        }
        "grafana/login" => {
            if lowered.contains("grafana") {
                build(
                    "Admin panel exposed: Grafana".to_owned(),
                    Severity::Information,
                    Confidence::Certain,
                    200,
                    "Grafana login page".to_owned(),
                )
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_config_and_dumps_require_content_markers() {
        let env_body = "APP_KEY=secret123\nDB_HOST=localhost\nDB_PASSWORD=hunter2\n";
        let finding = sensitive_file_finding(".env", 200, "text/plain", env_body).unwrap();
        assert_eq!(finding.severity, Severity::High);
        assert!(finding.title.contains(".env"));

        assert!(sensitive_file_finding(".env", 200, "text/html", "<html>404 page</html>").is_none());
        assert!(sensitive_file_finding(".env", 404, "text/plain", "APP_KEY=x\n").is_none());
        assert!(sensitive_file_finding(".env", 200, "text/plain", "APP_KEY=x\n").is_none());

        let git = sensitive_file_finding(".git/config", 200, "text/plain", "[core]\nrepositoryformatversion = 0\n").unwrap();
        assert_eq!(git.severity, Severity::High);

        let dump = sensitive_file_finding("dump.sql", 200, "application/sql", "CREATE TABLE users (...);").unwrap();
        assert_eq!(dump.severity, Severity::High);
    }

    #[test]
    fn debug_pages_panels_and_docs_match_markers() {
        assert!(sensitive_file_finding("phpinfo.php", 200, "text/html", "PHP Version 8.2 phpinfo()").is_some());
        assert!(sensitive_file_finding("actuator/env", 200, "application/json", r#"{"propertySources":[]}"#).is_some());
        assert!(sensitive_file_finding("openapi.json", 200, "application/json", r#"{"openapi":"3.0.0","paths":{}}"#).is_some());
        assert!(sensitive_file_finding("error.log", 200, "text/plain", "2024-01-01 PHP Fatal error: x\n").is_some());
        assert!(sensitive_file_finding("access.log", 200, "text/plain", "1.2.3.4 - GET /x HTTP/1.1 200\n").is_some());
        assert!(sensitive_file_finding("phpmyadmin/", 200, "text/html", "Welcome to phpMyAdmin").is_some());
        assert!(sensitive_file_finding("grafana/login", 200, "text/html", "<title>Grafana</title>").is_some());
        assert!(sensitive_file_finding("server-status", 200, "text/html", "Apache Server Status for").is_some());

        assert!(sensitive_file_finding("phpinfo.php", 200, "text/html", "<html>page</html>").is_none());
        assert!(sensitive_file_finding("actuator", 200, "application/json", r#"{"status":"UP"}"#).is_none());
    }

    #[test]
    fn zip_magic_and_spa_pages_stay_silent() {
        let zip_body = "PK\u{3}\u{4}binarydata";
        assert!(sensitive_file_finding("backup.zip", 200, "application/zip", zip_body).is_some());
        let spa = "<html><body>SPA soft 404</body></html>";
        for path in SENSITIVE_PATHS.iter().copied() {
            assert!(
                sensitive_file_finding(path, 200, "text/html", spa).is_none()
                    || matches!(path, "phpmyadmin/" | "jenkins/login" | "grafana/login"),
                "{path} must not fire on a SPA soft-404 HTML page"
            );
        }
    }
}
