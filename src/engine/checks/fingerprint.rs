//! Technology fingerprinting from response headers, cookies, and body markers.
//!
//! Pure detection only: each rule maps a distinctive header, cookie name, or
//! body marker to one technology so crawl results feed the alerts stream and
//! later CVE-version matching.

use crate::core::http_message::HttpMessage;
use regex::Regex;
use std::sync::OnceLock;

const MAX_TECHNOLOGIES: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Technology {
    pub name: String,
    pub category: &'static str,
    pub evidence: String,
}

struct HeaderRule {
    name: &'static str,
    category: &'static str,
    header: &'static str,
    needle: &'static str,
}

const HEADER_RULES: &[HeaderRule] = &[
    HeaderRule { name: "PHP", category: "Server language", header: "X-Powered-By", needle: "php" },
    HeaderRule { name: "Express", category: "Framework", header: "X-Powered-By", needle: "express" },
    HeaderRule { name: "ASP.NET", category: "Framework", header: "X-Powered-By", needle: "asp.net" },
    HeaderRule { name: "ASP.NET", category: "Framework", header: "X-AspNet-Version", needle: "" },
    HeaderRule { name: "Next.js", category: "Framework", header: "X-Powered-By", needle: "next.js" },
    HeaderRule { name: "Django", category: "Framework", header: "X-Generator", needle: "django" },
    HeaderRule { name: "Drupal", category: "CMS", header: "X-Generator", needle: "drupal" },
    HeaderRule { name: "Joomla", category: "CMS", header: "X-Generator", needle: "joomla" },
    HeaderRule { name: "WordPress", category: "CMS", header: "X-Generator", needle: "wordpress" },
    HeaderRule { name: "Cloudflare", category: "WAF/CDN", header: "Cf-Ray", needle: "" },
    HeaderRule { name: "Cloudflare", category: "WAF/CDN", header: "Server", needle: "cloudflare" },
    HeaderRule { name: "Fastly", category: "WAF/CDN", header: "X-Served-By", needle: "cache-" },
    HeaderRule { name: "Amazon CloudFront", category: "WAF/CDN", header: "X-Amz-Cf-Id", needle: "" },
    HeaderRule { name: "Imperva Incapsula", category: "WAF/CDN", header: "X-Iinfo", needle: "" },
    HeaderRule { name: "Sucuri", category: "WAF/CDN", header: "X-Sucuri-Id", needle: "" },
    HeaderRule { name: "Akamai", category: "WAF/CDN", header: "Server", needle: "akamai" },
    HeaderRule { name: "Vercel", category: "Platform", header: "X-Vercel-Id", needle: "" },
    HeaderRule { name: "Nginx", category: "Server software", header: "Server", needle: "nginx" },
    HeaderRule { name: "Apache", category: "Server software", header: "Server", needle: "apache" },
    HeaderRule { name: "Microsoft IIS", category: "Server software", header: "Server", needle: "iis" },
    HeaderRule { name: "LiteSpeed", category: "Server software", header: "Server", needle: "litespeed" },
];

const COOKIE_RULES: &[(&str, &str, &str)] = &[
    ("PHP", "Server language", "phpsessid"),
    ("Java Servlet", "Server language", "jsessionid"),
    ("ASP.NET", "Framework", "asp.net_sessionid"),
    ("Django", "Framework", "csrftoken"),
    ("Laravel", "Framework", "laravel_session"),
    ("Laravel", "Framework", "xsrf-token"),
];

const BODY_RULES: &[(&str, &str, &str)] = &[
    ("WordPress", "CMS", "wp-content/"),
    ("WordPress", "CMS", "wp-includes/"),
    ("WordPress", "CMS", "wp-json"),
    ("Drupal", "CMS", "drupal.js"),
    ("Joomla", "CMS", "/media/system/js/"),
    ("React", "Frontend", "data-reactroot"),
    ("Next.js", "Framework", "__next_data__"),
    ("Nuxt", "Framework", "__nuxt__"),
    ("Vue.js", "Frontend", "data-v-app"),
];

fn body_regexes() -> &'static [(Regex, &'static str, &'static str, usize)] {
    static REGEXES: OnceLock<Vec<(Regex, &'static str, &'static str, usize)>> = OnceLock::new();
    REGEXES.get_or_init(|| {
        [
            (
                Regex::new(r#"(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{3,60})"#)
                    .expect("valid static regex literal"),
                "Generator",
                "Software",
                1,
            ),
            (
                Regex::new(r#"(?i)ng-version=["']([^"']+)["']"#).expect("valid static regex literal"),
                "Angular",
                "Frontend",
                1,
            ),
            (
                Regex::new(r"(?i)jquery[-.]([0-9]+(?:\.[0-9]+){1,2})(?:\.min)?\.js")
                    .expect("valid static regex literal"),
                "jQuery",
                "Frontend library",
                1,
            ),
            (
                Regex::new(r"(?i)bootstrap[.-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.min)?\.(?:js|css)")
                    .expect("valid static regex literal"),
                "Bootstrap",
                "Frontend library",
                1,
            ),
            (
                Regex::new(r"(?i)wp-content/themes/([A-Za-z0-9_.-]+)/").expect("valid static regex literal"),
                "WordPress theme",
                "CMS component",
                1,
            ),
            (
                Regex::new(r"(?i)wp-content/plugins/([A-Za-z0-9_.-]+)/").expect("valid static regex literal"),
                "WordPress plugin",
                "CMS component",
                4,
            ),
        ]
        .into_iter()
        .collect()
    })
}

/// Detects technologies from response headers, cookies, and body markers.
/// Results are capped at `MAX_TECHNOLOGIES` per response.
pub fn detect_technologies(resp: &HttpMessage, body: &str) -> Vec<Technology> {
    let mut out: Vec<Technology> = Vec::new();
    let push = |name: String, category: &'static str, evidence: String, out: &mut Vec<Technology>| {
        let known = out
            .iter()
            .any(|t| t.name.eq_ignore_ascii_case(&name) || t.name.contains(&name));
        if !known && out.len() < MAX_TECHNOLOGIES {
            out.push(Technology { name, category, evidence });
        }
    };

    for rule in HEADER_RULES {
        let mut values: Vec<String> = resp
            .headers(rule.header)
            .into_iter()
            .map(|v| v.trim().to_ascii_lowercase())
            .collect();
        values.sort_unstable();
        for value in values {
            if rule.needle.is_empty() || value.contains(rule.needle) {
                push(
                    rule.name.to_owned(),
                    rule.category,
                    truncate(&format!("{}: {}", rule.header, value)),
                    &mut out,
                );
                break;
            }
        }
    }

    for cookie in resp.headers("Set-Cookie") {
        let cookie_name = cookie
            .split('=')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        for (name, category, needle) in COOKIE_RULES {
            if cookie_name.starts_with(needle) {
                push((*name).to_owned(), category, format!("Set-Cookie: {cookie_name}"), &mut out);
            }
        }
    }

    let body_lower = body.to_ascii_lowercase();
    for (name, category, needle) in BODY_RULES {
        if body_lower.contains(needle) {
            push((*name).to_owned(), category, format!("body contains {needle:?}"), &mut out);
        }
    }

    for (regex, name, category, cap) in body_regexes() {
        for captures in regex.captures_iter(body).take(*cap) {
            let value = captures[1].trim();
            if value.len() < 2 || value.len() > 60 {
                continue;
            }
            let full = if *name == "Generator" {
                value.to_owned()
            } else {
                format!("{name}: {value}")
            };
            let part = truncate(&full);
            push(full, category, part, &mut out);
        }
    }

    out
}

fn truncate(evidence: &str) -> String {
    evidence.chars().take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp_with(headers: &[(&str, &str)], cookies: &[&str]) -> HttpMessage {
        let mut raw = String::from("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n");
        for (name, value) in headers {
            raw.push_str(&format!("{name}: {value}\r\n"));
        }
        for cookie in cookies {
            raw.push_str(&format!("Set-Cookie: {cookie}\r\n"));
        }
        raw.push_str("\r\n");
        HttpMessage::new(raw.into_bytes())
    }

    fn names(techs: &[Technology]) -> Vec<String> {
        techs.iter().map(|t| t.name.clone()).collect()
    }

    #[test]
    fn detects_server_framework_and_cms_from_headers_and_body() {
        let resp = resp_with(
            &[("X-Powered-By", "PHP/8.2.1"), ("Server", "cloudflare")],
            &["PHPSESSID=abc123", "laravel_session=xyz"],
        );
        let techs = detect_technologies(&resp, "<div>wp-content/themes/twentyfourtwenty/</div>");
        let names = names(&techs);
        assert!(names.contains(&"PHP".to_owned()), "{names:?}");
        assert!(names.contains(&"Cloudflare".to_owned()), "{names:?}");
        assert!(names.contains(&"Laravel".to_owned()), "{names:?}");
        assert!(names.contains(&"WordPress".to_owned()), "{names:?}");
        assert!(
            names
                .iter()
                .any(|n| n.starts_with("WordPress theme:"))
                ,
            "{names:?}"
        );
    }

    #[test]
    fn detects_versioned_libraries_and_generator_meta() {
        let resp = resp_with(&[], &[]);
        let body = r#"<script src="/js/jquery-3.6.0.min.js"></script>
<meta name="generator" content="Drupal 10">
<div ng-version="17.1.0"></div>
<script src="/css/bootstrap-5.3.2.min.css"></script>"#;
        let techs = detect_technologies(&resp, body);
        let names = names(&techs);
        assert!(names.iter().any(|n| n.starts_with("jQuery: 3.6.0")), "{names:?}");
        assert!(names.iter().any(|n| n == "Drupal 10"), "{names:?}");
        assert!(names.iter().any(|n| n.starts_with("Angular: 17")), "{names:?}");
        assert!(names.iter().any(|n| n.starts_with("Bootstrap: 5.3.2")), "{names:?}");
    }

    #[test]
    fn detects_waf_and_frontend_markers_without_duplicates() {
        let resp = resp_with(
            &[("Cf-Ray", "abc"), ("X-Served-By", "cache-iad"), ("X-Amz-Cf-Id", "x")],
            &[],
        );
        let body = "<div data-reactroot></div><div data-v-app></div>__NEXT_DATA__";
        let techs = detect_technologies(&resp, body);
        let names = names(&techs);
        assert!(names.contains(&"Cloudflare".to_owned()), "{names:?}");
        assert!(names.contains(&"Fastly".to_owned()), "{names:?}");
        assert!(names.contains(&"Amazon CloudFront".to_owned()), "{names:?}");
        assert!(names.contains(&"React".to_owned()), "{names:?}");
        assert!(names.contains(&"Vue.js".to_owned()), "{names:?}");
        assert!(names.contains(&"Next.js".to_owned()), "{names:?}");
        assert_eq!(names.len(), names.iter().map(|n| n.to_ascii_lowercase()).collect::<std::collections::BTreeSet<_>>().len(), "no duplicates: {names:?}");
    }
}
