//! Page descriptions and same-origin URL resolution for saved login pages.
use crate::core::http_service::HttpService;
use scraper::{Html, Selector};
use std::sync::OnceLock;
use url::Url;

/// The preview keeps a path, never a request body, password or session header.
#[derive(Clone)]
pub struct Template {
    pub service: HttpService,
    pub page_path: Option<String>,
    pub request_path: String,
    pub json: bool,
    pub from_history: bool,
}

impl Template {
    pub fn page_url(&self) -> String {
        let path = self
            .page_path
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.request_path);
        format!("{}{}", self.service.url(), path_only(path))
    }
    pub fn describe(&self) -> String {
        let note = if self.from_history {
            "login observed in the proxy history"
        } else {
            "login form detected in the saved page"
        };
        format!("{} ({note})", self.page_url())
    }
}

/// Check the markup of a supplied document without reading input values.
pub fn asks_for_password(html: &str) -> bool {
    if html.is_empty() {
        return false;
    }
    static INPUT: OnceLock<Selector> = OnceLock::new();
    let selector =
        INPUT.get_or_init(|| Selector::parse("input[type]").expect("valid input selector"));
    Html::parse_document(html).select(selector).any(|node| {
        node.value()
            .attr("type")
            .is_some_and(|kind| kind.eq_ignore_ascii_case("password"))
    })
}

pub fn path_only(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or_default()
}

fn path_and_query(url: &Url) -> String {
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    match url.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_owned(),
    }
}

pub fn path_of(url: &str) -> String {
    Url::parse(url)
        .map(|url| path_and_query(&url))
        .unwrap_or_else(|_| "/".into())
}

/// Resolve a link in a local page preview. Discard cross-origin references,
/// credentials embedded in URLs and fragments.
pub fn resolve(service: &HttpService, from_path: &str, href: &str) -> Option<String> {
    let mut base = Url::parse(&service.url()).ok()?;
    if !matches!(base.scheme(), "http" | "https") {
        return None;
    }
    base.set_path(path_only(from_path));
    let resolved = base.join(href.trim()).ok()?;
    if resolved.origin() != base.origin()
        || !resolved.username().is_empty()
        || resolved.password().is_some()
    {
        return None;
    }
    Some(path_and_query(&resolved))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_flow_detects_password_inputs_redacts_query_and_resolves_same_origin() {
        assert!(asks_for_password(
            "<form><input TYPE='PASSWORD' name='p'></form>"
        ));
        assert!(!asks_for_password(
            "<form><input type='text' name='q'></form>"
        ));
        assert!(!asks_for_password(""));

        let svc = HttpService::new("app.example", 443, true);
        let tpl = Template {
            service: svc.clone(),
            page_path: Some("/login?secret=1#top".into()),
            request_path: "/submit".into(),
            json: false,
            from_history: true,
        };
        assert_eq!(tpl.page_url(), "https://app.example/login");
        assert!(tpl.describe().contains("proxy history"));

        assert_eq!(
            resolve(&svc, "/auth/login", "../dashboard?tab=1#sec").as_deref(),
            Some("/dashboard?tab=1")
        );
        assert!(resolve(&svc, "/auth/login", "https://evil.example/steal").is_none());
        assert!(resolve(&svc, "/auth/login", "https://u:p@app.example/x").is_none());
    }
}
