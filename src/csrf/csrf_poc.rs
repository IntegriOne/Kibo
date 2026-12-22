//! CSRF HTML PoC generator (from `csrf.CsrfPoc`).

use crate::core::{http_message::HttpMessage, http_service::HttpService};

/// Encoding style for generated HTML CSRF PoC forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CsrfEncoding {
    #[default]
    UrlEncoded,
    Multipart,
    TextPlain,
}

impl CsrfEncoding {
    pub fn content_type(self) -> &'static str {
        match self {
            Self::UrlEncoded => "application/x-www-form-urlencoded",
            Self::Multipart => "multipart/form-data",
            Self::TextPlain => "text/plain",
        }
    }
}

/// Options controlling CSRF PoC HTML generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrfOptions {
    pub auto_submit: bool,
    pub encoding: CsrfEncoding,
}

impl Default for CsrfOptions {
    fn default() -> Self {
        Self {
            auto_submit: false,
            encoding: CsrfEncoding::UrlEncoded,
        }
    }
}

/// Builds a standalone HTML form test page for the given HTTP request and service.
pub fn generate(service: &HttpService, request: &HttpMessage, options: &CsrfOptions) -> String {
    let raw = String::from_utf8_lossy(request.raw());
    let (head, body) = split_head_body(&raw);
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("GET / HTTP/1.1");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let path = parts.next().unwrap_or("/");

    let form_method = if method == "GET" { "GET" } else { "POST" };
    let action_url = build_action_url(service, path);
    let inputs = extract_inputs(&method, path, body);

    let mut html = String::from(
        "<!doctype html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<title>CSRF PoC</title>\n</head>\n<body>\n",
    );
    html.push_str(&format!(
        "<form id=\"csrf\" action=\"{}\" method=\"{}\" enctype=\"{}\">\n",
        escape_html(&action_url),
        form_method,
        options.encoding.content_type()
    ));

    for (name, value) in inputs {
        html.push_str(&format!(
            "  <input type=\"hidden\" name=\"{}\" value=\"{}\">\n",
            escape_html(&name),
            escape_html(&value)
        ));
    }

    html.push_str("  <input type=\"submit\" value=\"Submit request\">\n</form>\n");
    if options.auto_submit {
        html.push_str("<script>document.getElementById('csrf').submit();</script>\n");
    }
    html.push_str("</body>\n</html>\n");
    html
}

fn build_action_url(service: &HttpService, path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_string();
    }
    let scheme = if service.is_secure() { "https" } else { "http" };
    let default_port = if service.is_secure() { 443 } else { 80 };
    let normalized_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    if service.port() == default_port {
        format!("{scheme}://{}{normalized_path}", service.host())
    } else {
        format!(
            "{scheme}://{}:{}{normalized_path}",
            service.host(),
            service.port()
        )
    }
}

fn split_head_body(raw: &str) -> (&str, &str) {
    if let Some(pos) = raw.find("\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = raw.find("\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, "")
    }
}

fn extract_inputs(method: &str, path: &str, body: &str) -> Vec<(String, String)> {
    let source = if method == "GET" {
        path.split_once('?').map_or("", |(_, q)| q)
    } else {
        body
    };
    parse_kv_pairs(source)
}

fn parse_kv_pairs(encoded: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in encoded.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.push((decode_component(k), decode_component(v)));
    }
    out
}

fn decode_component(s: &str) -> String {
    let replaced = s.replace('+', " ");
    percent_encoding::percent_decode_str(&replaced)
        .decode_utf8_lossy()
        .into_owned()
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrf_poc_escapes_inputs_and_supports_auto_submit() {
        let svc = HttpService::new("app.example", 443, true);
        let req = HttpMessage::new(
            b"POST /transfer HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nto=bob&note=%22%3Cscript%3E"
                .to_vec(),
        );
        let html = generate(
            &svc,
            &req,
            &CsrfOptions {
                auto_submit: true,
                encoding: CsrfEncoding::UrlEncoded,
            },
        );
        assert!(html.contains("https://app.example/transfer"));
        assert!(html.contains("method=\"POST\""));
        assert!(html.contains("name=\"to\""));
        assert!(html.contains("value=\"bob\""));
        assert!(html.contains("&quot;&lt;script&gt;"));
        assert!(html.contains("submit()"));
    }
}
