use crate::{Result, core::write_local};
use std::path::Path;

pub mod group_send;
pub mod http_engine;
pub mod settings;
pub mod web_socket_tab;
pub mod ws_client;

/// Combine a Repeater target and an origin-form request target for the clipboard.
pub fn copy_request_url(origin: &str, request: &str) -> Option<String> {
    let base = url::Url::parse(origin).ok()?;
    if !matches!(base.scheme(), "http" | "https")
        || base.host().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.path() != "/"
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return None;
    }
    let mut parts = request.lines().next()?.split_ascii_whitespace();
    let (_, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if !target.starts_with('/')
        || target
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '\\' | '#'))
        || !version.starts_with("HTTP/")
        || parts.next().is_some()
    {
        return None;
    }
    Some(format!("{}{target}", base.origin().ascii_serialization()))
}

/// Validate the host and port fields for a local HTTP draft target.
pub fn configured_origin(host: &str, port: &str, https: bool) -> Option<String> {
    let host = host.trim();
    if host.is_empty()
        || host.len() > 8192
        || host.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    let port = port.trim();
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port.parse::<std::num::NonZeroU16>().ok()?;
    let host = if let Ok(address) = host.parse::<std::net::Ipv6Addr>() {
        url::Host::Ipv6(address)
    } else {
        url::Host::parse(host).ok()?
    };
    let scheme = if https { "https" } else { "http" };
    let url = url::Url::parse(&format!("{scheme}://{host}:{port}")).ok()?;
    Some(url.origin().ascii_serialization())
}

/// Build a local GET draft and its target origin from a pasted HTTP address.
pub fn request_from_address(text: &str) -> Option<(String, String)> {
    let text = text.trim();
    if text.is_empty()
        || text.len() > 8192
        || text
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
    {
        return None;
    }
    let input = if text.contains("://") {
        std::borrow::Cow::Borrowed(text)
    } else {
        format!("http://{text}").into()
    };
    let (_, authority) = input.split_once("://")?;
    if authority.split(['/', '?', '#']).next()?.is_empty() {
        return None;
    }
    let url = url::Url::parse(&input).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let host = url.host_str()?;
    let authority = url
        .port()
        .map_or_else(|| host.to_owned(), |p| format!("{host}:{p}"));
    let mut request_path = url.path().to_owned();
    if let Some(query) = url.query() {
        request_path.push('?');
        request_path.push_str(query);
    }
    Some((
        format!("GET {request_path} HTTP/1.1\r\nHost: {authority}\r\n\r\n"),
        url.origin().ascii_serialization(),
    ))
}

#[cfg(test)]
mod tests {
    use super::{configured_origin, copy_request_url, request_from_address};

    #[test]
    fn configured_target_accepts_only_a_host_and_nonzero_port() {
        assert_eq!(
            configured_origin("::1", "8443", true).as_deref(),
            Some("https://[::1]:8443")
        );
        assert_eq!(
            configured_origin("Docs.invalid", "80", false).as_deref(),
            Some("http://docs.invalid")
        );
        for (host, port) in [
            ("docs.invalid/path", "80"),
            ("name@docs.invalid", "80"),
            ("docs.invalid:443", "80"),
            ("docs.invalid", "0"),
            ("docs.invalid", "65536"),
        ] {
            assert_eq!(configured_origin(host, port, false), None);
        }
    }

    #[test]
    fn copied_url_keeps_its_origin_and_requires_an_origin_form_request() {
        let origin = "https://docs.invalid:8443";
        assert_eq!(
            copy_request_url(origin, "GET //example.invalid/a?q=a%20b HTTP/1.1\r\n").as_deref(),
            Some("https://docs.invalid:8443//example.invalid/a?q=a%20b")
        );
        assert!(copy_request_url(origin, "OPTIONS * HTTP/1.1\r\n").is_none());
        assert!(copy_request_url(origin, "HTTP/1.1 200 OK\r\n").is_none());
        assert!(copy_request_url("https://user@docs.invalid", "GET / HTTP/1.1").is_none());
    }

    #[test]
    fn pasted_address_builds_a_plain_get_without_fragment_or_default_port() {
        let (request, origin) = request_from_address("docs.invalid:80#local").unwrap();
        assert_eq!(request, "GET / HTTP/1.1\r\nHost: docs.invalid\r\n\r\n");
        assert_eq!(origin, "http://docs.invalid");
        let (request, origin) = request_from_address("https://[::1]:8443/a%20b?x=1#local").unwrap();
        assert_eq!(
            request,
            "GET /a%20b?x=1 HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n"
        );
        assert_eq!(origin, "https://[::1]:8443");
    }

    #[test]
    fn pasted_address_rejects_non_http_credentials_and_embedded_whitespace() {
        for value in [
            "",
            "ftp://docs.invalid",
            "https://user:pass@docs.invalid",
            "https:///docs.invalid",
            "docs.invalid\r\nOther: value",
        ] {
            assert!(request_from_address(value).is_none(), "{value:?}");
        }
    }
}

/// Export the recorded text as stored, without touching an existing file.
pub fn export_recorded_exchange(path: &Path, request: &str, response: &str) -> Result<()> {
    export_recorded_bytes(path, request.as_bytes(), response.as_bytes())
}

pub fn export_recorded_bytes(path: &Path, request: &[u8], response: &[u8]) -> Result<()> {
    let path = std::path::absolute(path)?;
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
            || path
                .components()
                .skip(1)
                .any(|part| part.as_os_str().to_string_lossy().contains(':'))
        {
            return Err("Choose a local file, not a network, device, or stream path.".into());
        }
    }
    write_local(&path, true, |out| {
        out.write_all(request)?;
        if !response.is_empty() {
            if !request.is_empty() {
                out.write_all(b"\n\n")?;
            }
            out.write_all(response)?;
        }
        Ok(())
    })
}
