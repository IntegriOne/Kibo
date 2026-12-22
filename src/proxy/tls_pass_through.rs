//! TLS pass-through destination matching from proxy.TlsPassThrough.

use crate::core::{Result, settings::Settings};
use std::net::Ipv6Addr;

pub const LIST_KEY: &str = "proxy.tls.passthrough";
pub const AUTO_ADD_KEY: &str = "proxy.tls.passthrough.autoadd";

/// Returns all non-empty TLS pass-through entries stored in settings.
pub fn entries(settings: &Settings) -> Vec<String> {
    settings
        .get(LIST_KEY, "")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// Replaces the stored TLS pass-through list in settings.
pub fn set_entries(settings: &Settings, entries: &[String]) -> Result<()> {
    settings.set(LIST_KEY, &entries.join("\n"))
}

/// Returns whether failed client TLS handshakes automatically add hosts.
pub fn auto_add(settings: &Settings) -> bool {
    settings.get_bool(AUTO_ADD_KEY, false)
}

/// Adds a normalised entry unless an equivalent one is already present.
pub fn add(settings: &Settings, entry: &str) -> Result<bool> {
    let Ok(norm) = normalise_entry(entry) else {
        return Ok(false);
    };
    let mut current = entries(settings);
    if current.iter().any(|item| same_entry(item, &norm)) {
        return Ok(false);
    }
    current.push(norm);
    set_entries(settings, &current)?;
    Ok(true)
}

fn strip_url_framing(entry: &str) -> &str {
    let mut s = entry.trim();
    if let Some((_, rest)) = s.split_once("://") {
        s = rest;
    }
    if let Some((authority, _)) = s.split_once(['/', '?', '#']) {
        s = authority;
    }
    if let Some((_, host_port)) = s.rsplit_once('@') {
        s = host_port;
    }
    s.trim()
}

fn parse_bracketed_ipv6(host: &str) -> Option<Ipv6Addr> {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .and_then(|inner| inner.parse::<Ipv6Addr>().ok())
}

fn split_host_port(raw: &str) -> std::result::Result<(String, Option<u16>), &'static str> {
    let s = strip_url_framing(raw);
    if s.is_empty() {
        return Err("Enter a hostname or wildcard such as *.example.com.");
    }
    if let Ok(ip) = s.parse::<Ipv6Addr>() {
        return Ok((format!("[{ip}]"), None));
    }

    let (host_part, port) = if let Some(colon) = s.rfind(':') {
        let after_bracket = s.rfind(']').is_none_or(|rb| colon > rb);
        if after_bracket {
            let h = s[..colon].trim();
            if h.is_empty() {
                return Err("Enter a hostname before ':port'.");
            }
            let p_str = s[colon + 1..].trim();
            if p_str.is_empty() {
                return Err("Enter a port from 1 to 65535 after ':'.");
            }
            let port = p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or("Enter a valid port from 1 to 65535.")?;
            (h, Some(port))
        } else {
            (s, None)
        }
    } else {
        (s, None)
    };

    if host_part.chars().any(char::is_whitespace) {
        return Err("Hostnames cannot contain spaces.");
    }
    if let Some(rest) = host_part.strip_prefix('[') {
        let Some(inner) = rest.strip_suffix(']') else {
            return Err("Close the IPv6 literal with ']'.");
        };
        if inner.is_empty() {
            return Err("Enter a valid host or IPv6 literal.");
        }
        if let Ok(ip) = inner.parse::<Ipv6Addr>() {
            return Ok((format!("[{ip}]"), port));
        }
        return Ok((host_part.to_string(), port));
    }
    if host_part.contains([':', '[', ']']) {
        return Err("Wrap IPv6 literals in brackets, for example [::1]:443.");
    }
    Ok((host_part.to_string(), port))
}

fn format_host_port(host: &str, port: Option<u16>) -> String {
    match port {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

/// Validates and normalises a user-supplied host or `host:port` entry.
pub fn normalise_entry(entry: &str) -> std::result::Result<String, &'static str> {
    let (host, port) = split_host_port(entry)?;
    Ok(format_host_port(&host, port))
}

/// Reduces a pasted URL or host/port entry to its canonical host and optional port.
pub fn normalise(entry: &str) -> String {
    match normalise_entry(entry) {
        Ok(norm) => norm,
        Err(_) => strip_url_framing(entry).to_string(),
    }
}

/// Returns `true` when two entries represent the same normalised host and port.
pub fn same_entry(a: &str, b: &str) -> bool {
    let na = normalise(a);
    let nb = normalise(b);
    !na.is_empty() && na.eq_ignore_ascii_case(&nb)
}

/// Returns `true` when any entry covers the given destination host and port.
pub fn matches_any(entries: &[String], host: &str, port: u16) -> bool {
    entries.iter().any(|entry| matches_entry(entry, host, port))
}

/// Returns `true` when one entry covers the given destination host and port.
pub fn matches_entry(entry: &str, host: &str, port: u16) -> bool {
    if host.is_empty() {
        return false;
    }
    let Ok((pattern, entry_port)) = split_host_port(entry) else {
        return false;
    };
    if let Some(expected_port) = entry_port
        && expected_port != port
    {
        return false;
    }

    if let Some(p_ip) = parse_bracketed_ipv6(&pattern) {
        let h_ip = host
            .parse::<Ipv6Addr>()
            .ok()
            .or_else(|| parse_bracketed_ipv6(host));
        if let Some(h_ip) = h_ip {
            return p_ip == h_ip;
        }
    }

    let h = host.to_ascii_lowercase();
    let p = pattern.to_ascii_lowercase();
    if let Some(bare) = p.strip_prefix("*.")
        && h == bare
    {
        return true;
    }
    wildcard_match(p.as_bytes(), h.as_bytes())
}

fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;

    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            mark = t;
        } else if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if let Some(s) = star {
            p = s + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }

    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_port_and_wildcards_like_rust() {
        assert!(matches_entry("api.example.com", "API.example.com", 443));
        assert!(matches_entry("api.example.com", "api.example.com", 8443));
        assert!(matches_entry(
            "api.example.com:8443",
            "api.example.com",
            8443
        ));
        assert!(!matches_entry(
            "api.example.com:8443",
            "api.example.com",
            443
        ));
        assert!(!matches_entry("api.example.com", "xapi.example.com", 443));
        assert!(!matches_entry("", "api.example.com", 443));

        assert!(matches_entry("*.example.com", "a.b.example.com", 443));
        assert!(matches_entry("*.example.com", "example.com", 443));
        assert!(!matches_entry("*.example.com", "badexample.com", 443));
        assert!(matches_entry("cdn*.example.*", "cdn42.example.net", 443));
        assert!(matches_entry("*", "anything.test", 1));
    }

    #[test]
    fn settings_add_tidies_url_and_prevents_case_duplicates() {
        let s = Settings::default();
        assert!(entries(&s).is_empty());
        assert!(add(&s, " https://Pinned.example.com:8443/path ").unwrap());
        assert!(!add(&s, "pinned.example.com:8443").unwrap());
        assert!(!add(&s, "   ").unwrap());
        assert_eq!(entries(&s), vec!["Pinned.example.com:8443"]);
        assert!(matches_any(&entries(&s), "pinned.example.com", 8443));
        assert!(!matches_any(&entries(&s), "other.example.com", 8443));
    }

    #[test]
    fn normalise_entry_handles_ports_ipv6_and_rejects_invalid_values() {
        assert_eq!(
            normalise_entry(" https://Demo.invalid : 0443/login?a=1#frag ").unwrap(),
            "Demo.invalid:443"
        );
        assert!(same_entry("Demo.invalid:443", "demo.invalid:0443"));
        assert!(!same_entry("Demo.invalid:443", "demo.invalid"));
        assert_eq!(normalise_entry("0:0:0:0:0:0:0:1").unwrap(), "[::1]");
        assert_eq!(
            normalise_entry("[0:0:0:0:0:0:0:1]:08443").unwrap(),
            "[::1]:8443"
        );
        assert!(matches_entry("[::1]:443", "::1", 443));
        assert!(matches_entry("::1", "[::1]", 8443));

        assert!(normalise_entry("").is_err());
        assert!(normalise_entry(":443").is_err());
        assert!(normalise_entry("demo.invalid:").is_err());
        assert!(normalise_entry("demo.invalid:0").is_err());
        assert!(normalise_entry("demo.invalid:70000").is_err());
        assert!(normalise_entry("demo.invalid:abc").is_err());
        assert!(normalise_entry("demo invalid.com").is_err());
    }
}
