//! Stdio-to-Streamable-HTTP bridge for MCP clients from mcp.McpStdio.
//!
//! Validates loopback endpoints (`http://127.0.0.1:<port>/mcp`) and 43-character
//! Base64URL bearer tokens, and translates line-delimited JSON-RPC messages over
//! plain HTTP/1.1 or an injected transport function for headless testing.

use super::mcp_server::{protocol_version, requires_name, routed_name};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};
use url::Url;

const MAX_STDIO_HEADERS: usize = 128;
const MAX_STDIO_BODY_BYTES: usize = 32 * 1024 * 1024;

pub struct StdioHttpResponse {
    pub status: u16,
    pub content_type: String,
    pub body: String,
}

pub fn validate_endpoint(raw: &str) -> Result<Url, String> {
    let endpoint =
        Url::parse(raw).map_err(|_| "Expected http://127.0.0.1:<port>/mcp.".to_string())?;
    let port = endpoint
        .port()
        .ok_or_else(|| "Expected http://127.0.0.1:<port>/mcp.".to_string())?;
    if endpoint.scheme() != "http"
        || endpoint.host_str() != Some("127.0.0.1")
        || !(1..=65535).contains(&port)
        || endpoint.path() != "/mcp"
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        return Err("Expected http://127.0.0.1:<port>/mcp.".to_string());
    }
    Ok(endpoint)
}

pub fn validate_token(token: &str) -> Result<(), String> {
    let valid = token.len() == 43
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !valid {
        return Err("Use the MCP token from Kibo.".to_string());
    }
    Ok(())
}

pub fn build_headers(line: &str, token: &str) -> Vec<(String, String)> {
    let mut headers = vec![
        ("Authorization".to_string(), format!("Bearer {token}")),
        ("Content-Type".to_string(), "application/json".to_string()),
        (
            "Accept".to_string(),
            "application/json, text/event-stream".to_string(),
        ),
    ];
    if let Ok(message) = serde_json::from_str::<Value>(line) {
        if let Some(version) = protocol_version(&message) {
            let method = message
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if !version.contains(['\r', '\n']) && !method.contains(['\r', '\n']) {
                headers.push(("MCP-Protocol-Version".to_string(), version.to_string()));
                headers.push(("Mcp-Method".to_string(), method.to_string()));
            }
            if requires_name(method) {
                if let Some(name) = routed_name(&message) {
                    let encoded = STANDARD.encode(name.as_bytes());
                    headers.push(("Mcp-Name".to_string(), format!("=?base64?{encoded}?=")));
                }
            }
        }
    }
    headers
}

pub fn relay_with(
    mut reader: impl BufRead,
    mut writer: impl Write,
    token: &str,
    mut transport: impl FnMut(&[(String, String)], &str) -> io::Result<StdioHttpResponse>,
) -> io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let headers = build_headers(trimmed, token);
        let response = transport(&headers, trimmed)?;
        if response.status == 202 {
            continue;
        }
        let rpc_error = matches!(response.status, 400 | 404)
            && response
                .content_type
                .to_ascii_lowercase()
                .starts_with("application/json");
        if response.status != 200 && !rpc_error {
            return Err(io::Error::other(format!(
                "The local MCP endpoint returned HTTP {}.",
                response.status
            )));
        }
        let single_line = response.body.replace(['\r', '\n'], "");
        writer.write_all(single_line.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
    }
    Ok(())
}

pub fn relay_loopback(
    reader: impl BufRead,
    writer: impl Write,
    endpoint: &Url,
    token: &str,
) -> io::Result<()> {
    let port = endpoint
        .port()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing port"))?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    relay_with(reader, writer, token, |headers, body| {
        post_loopback(addr, port, headers, body)
    })
}

fn post_loopback(
    addr: SocketAddr,
    port: u16,
    headers: &[(String, String)],
    body: &str,
) -> io::Result<StdioHttpResponse> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    let payload = body.as_bytes();
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    for (name, val) in headers {
        req.push_str(&format!("{name}: {val}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    stream.write_all(payload)?;
    stream.flush()?;

    let mut buf = BufReader::new(stream);
    let mut status_line = String::new();
    if buf.read_line(&mut status_line)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty HTTP response",
        ));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status line"))?;

    let mut content_type = String::new();
    let mut content_len: Option<usize> = None;
    let mut header_count = 0usize;
    loop {
        let mut line = String::new();
        if buf.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_STDIO_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many HTTP response headers",
            ));
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-type") {
                content_type = v.trim().to_string();
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            }
        }
    }

    let mut raw_body = Vec::new();
    if let Some(len) = content_len {
        if len > MAX_STDIO_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response body exceeds maximum allowed size",
            ));
        }
        let mut take = buf.take(len as u64);
        take.read_to_end(&mut raw_body)?;
    } else {
        let mut take = buf.take((MAX_STDIO_BODY_BYTES as u64) + 1);
        take.read_to_end(&mut raw_body)?;
        if raw_body.len() > MAX_STDIO_BODY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response body exceeds maximum allowed size",
            ));
        }
    }
    let body = String::from_utf8(raw_body)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

    Ok(StdioHttpResponse {
        status,
        content_type,
        body,
    })
}

pub fn run_cli(args: &[String], token_env: Option<&str>) -> Result<(), String> {
    if args.len() != 1 {
        return Err("Supply the MCP endpoint shown in Kibo.".to_string());
    }
    let endpoint = validate_endpoint(&args[0])?;
    let token = token_env.unwrap_or_default();
    validate_token(token)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    relay_loopback(stdin.lock(), stdout.lock(), &endpoint, token).map_err(|e| e.to_string())
}
