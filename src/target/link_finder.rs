//! Pure HTML link extractor for passive site-map population
//! from opensuite.target.LinkFinder.

use crate::core::urls;
use std::collections::HashSet;
use url::Url;

pub const MAX_CHARS: usize = 1_000_000;
pub const MAX_LINKS: usize = 500;

/// Extracts up to `MAX_LINKS` resolved `http`/`https` links from `html` in document order.
pub fn links(base_url: &str, html: &str) -> Vec<String> {
    if base_url.is_empty() || html.is_empty() {
        return Vec::new();
    }
    let truncated = if html.len() > MAX_CHARS {
        &html[..html.floor_char_boundary(MAX_CHARS)]
    } else {
        html
    };
    let Ok(base) = Url::parse(base_url) else {
        return Vec::new();
    };

    let mut seen = HashSet::new();
    let mut ordered = Vec::new();
    let bytes = truncated.as_bytes();
    let lower = truncated.to_ascii_lowercase();
    let mut pos = 0usize;

    while pos < bytes.len() && ordered.len() < MAX_LINKS {
        let Some((next_pos, raw_val)) = next_attr_value(truncated, &lower, pos) else {
            break;
        };
        pos = next_pos;
        if let Some(resolved) = resolve_url(&base, raw_val)
            && seen.insert(resolved.clone())
        {
            ordered.push(resolved);
        }
    }
    ordered
}

pub fn resolve_url(base: &Url, value: &str) -> Option<String> {
    let cleaned = value
        .replace(['\t', '\r', '\n'], "")
        .trim()
        .replace("&amp;", "&");
    if cleaned.is_empty() || cleaned.starts_with('#') {
        return None;
    }
    let lower = cleaned.to_ascii_lowercase();
    if ["javascript:", "mailto:", "data:", "tel:", "about:", "blob:"]
        .iter()
        .any(|scheme| lower.starts_with(scheme))
    {
        return None;
    }

    let before_fragment = cleaned
        .split_once('#')
        .map_or(cleaned.as_str(), |(head, _)| head);
    let encoded_spaces = before_fragment.replace(' ', "%20");
    let resolved = urls::resolve(base, &encoded_spaces).ok()?;
    let scheme = resolved.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = resolved.host_str()?.to_ascii_lowercase();
    let port = resolved.port();
    let default_port = match port {
        None => true,
        Some(p) => (scheme == "https" && p == 443) || (scheme == "http" && p == 80),
    };
    let port_part = match port {
        Some(p) if !default_port => format!(":{p}"),
        _ => String::new(),
    };
    let raw_path = resolved.path();
    let path_part = if raw_path.is_empty() { "/" } else { raw_path };
    let query_part = resolved
        .query()
        .map_or_else(String::new, |q| format!("?{q}"));

    Some(format!(
        "{scheme}://{host}{port_part}{path_part}{query_part}"
    ))
}

pub fn path_on<'a>(origin: &str, url: &'a str) -> Option<&'a str> {
    if origin.is_empty() || url.is_empty() {
        return None;
    }
    let trimmed_origin = origin.strip_suffix('/').unwrap_or(origin);
    if url.len() <= trimmed_origin.len() {
        return None;
    }
    let prefix = url.get(..trimmed_origin.len())?;
    if !prefix.eq_ignore_ascii_case(trimmed_origin) {
        return None;
    }
    let tail = &url[trimmed_origin.len()..];
    tail.starts_with('/').then_some(tail)
}

fn next_attr_value<'a>(orig: &'a str, lower: &str, from: usize) -> Option<(usize, &'a str)> {
    let bytes = lower.as_bytes();
    let mut cursor = from;
    while cursor < bytes.len() {
        let candidate = ["href", "src", "action"]
            .into_iter()
            .filter_map(|name| lower[cursor..].find(name).map(|rel| (cursor + rel, name)))
            .min_by_key(|(pos, _)| *pos);
        let (attr_start, name) = candidate?;
        let after_name = attr_start + name.len();
        let valid_lead = attr_start == 0
            || matches!(
                bytes[attr_start - 1],
                b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\''
            );
        if !valid_lead {
            cursor = after_name;
            continue;
        }
        let mut i = after_name;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            cursor = after_name;
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let quote = bytes[i];
        if quote == b'"' || quote == b'\'' {
            let val_start = i + 1;
            if let Some(rel_end) = orig[val_start..].find(quote as char) {
                let val_end = val_start + rel_end;
                return Some((val_end + 1, &orig[val_start..val_end]));
            }
            return None;
        }
        let val_start = i;
        let mut val_end = val_start;
        while val_end < bytes.len()
            && !bytes[val_end].is_ascii_whitespace()
            && bytes[val_end] != b'"'
            && bytes[val_end] != b'\''
            && bytes[val_end] != b'>'
        {
            val_end += 1;
        }
        if val_end > val_start {
            return Some((val_end, &orig[val_start..val_end]));
        }
        cursor = val_end.max(after_name);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_attributes_in_document_order_without_following_links() {
        let html = r#"<a href="/x">x</a><img src='img/y.png'><form action=../post>
            <script src=//cdn.example.net/s.js></script>"#;
        assert_eq!(
            links("http://example.com/a/page.html", html),
            [
                "http://example.com/x",
                "http://example.com/a/img/y.png",
                "http://example.com/post",
                "http://cdn.example.net/s.js",
            ]
        );
    }

    #[test]
    fn query_only_links_keep_path_and_ignore_non_web_schemes_and_repeats() {
        let html = r#"<a href='?page=2&amp;x=3#top'><a href='?page=2&amp;x=3'>
            <a href='#here'><a href='javascript:void(0)'><img src='data:image/png,abc'>
            <div data-nosrc='/no' xhref='/no2'><a href='mailto:a@example.com'>"#;
        assert_eq!(
            links("https://example.com:443/products?old=1", html),
            ["https://example.com/products?page=2&x=3"]
        );
    }
}
