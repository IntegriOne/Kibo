//! Shared request/response export and site-map actions from ui.MessageActions.
use crate::core::{
    http_message::HttpMessage,
    http_service::HttpService,
    log_entry::lock,
    message_store::Entry,
    suite_context::SuiteContext,
};
use regex::{Regex, RegexBuilder};
use std::{
    collections::HashSet,
    fmt::Write as _,
    io,
    sync::OnceLock,
};
use url::Url;

/// Formats a bash `curl` command reproducing `request` against `service`.
pub fn curl(service: Option<&HttpService>, request: &HttpMessage) -> String {
    let mut out = format!("curl -i -s -k -X {} ", request.method());
    for line in request.header_lines() {
        let Some((name, _)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            continue;
        }
        let escaped = line.replace('\'', "'\\''");
        let _ = write!(out, "-H '{escaped}' ");
    }
    if !request.body().is_empty() {
        let escaped = request.body_text().replace('\'', "'\\''");
        let _ = write!(out, "--data-raw '{escaped}' ");
    }
    let origin = service.map(HttpService::url).unwrap_or_default();
    let _ = write!(out, "'{}{}'", origin, request.request_target());
    out
}

fn link_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        RegexBuilder::new(r#"(?:href|src|action)\s*=\s*["']([^"'#>\s]+)"#)
            .case_insensitive(true)
            .build()
            .expect("valid link extraction regex")
    })
}

/// Extracts unique HTTP(S) and relative URLs referenced in `response`, resolved against `base`.
pub fn links_in(response: &HttpMessage, base: &str) -> String {
    let body = response.body_text();
    let base_url = Url::parse(base).ok();
    let mut seen = HashSet::new();
    let mut ordered = Vec::new();
    for caps in link_regex().captures_iter(&body) {
        let raw = caps.get(1).map(|m| m.as_str().trim()).unwrap_or_default();
        if raw.is_empty() {
            continue;
        }
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with("javascript:")
            || lower.starts_with("data:")
            || lower.starts_with("mailto:")
            || lower.starts_with("tel:")
        {
            continue;
        }
        let resolved = match &base_url {
            Some(base) => base
                .join(raw)
                .map(|u| u.to_string())
                .unwrap_or_else(|_| raw.to_owned()),
            None => raw.to_owned(),
        };
        if seen.insert(resolved.clone()) {
            ordered.push(resolved);
        }
    }
    ordered.join("\n")
}

/// Validates whether a request can be opened directly in the desktop browser (GET only).
pub fn browser_request_url(service: Option<&HttpService>, request: &HttpMessage) -> Result<String, String> {
    let method = request.method();
    if !method.eq_ignore_ascii_case("GET") {
        return Err(format!(
            "Only GET requests can be opened in a browser. This request uses {method}."
        ));
    }
    let origin = service.map(HttpService::url).unwrap_or_default();
    Ok(format!("{origin}{}", request.request_target()))
}

/// Records an exchange snapshot in local history and broadcasts site-map notification.
pub fn add_to_site_map(
    ctx: &SuiteContext,
    service: HttpService,
    request: HttpMessage,
    response: Option<HttpMessage>,
) -> io::Result<Entry> {
    let entry = ctx.record("proxy", service, Some(request))?;
    if let Some(resp) = response {
        let mut item = lock(&entry)?;
        item.set_response(Some(resp))?;
    }
    ctx.site_map_changed(entry.clone());
    Ok(entry)
}
