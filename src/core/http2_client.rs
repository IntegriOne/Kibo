//! Message conversion for saved HTTP/2 exchanges and HTTP/1.1 fallback responses.
use super::{
    bytes,
    http_client::{self, BodyState, DecodeError, HEADER_LIMIT, Limits},
    http_message::HttpMessage,
    http_mode::HttpMode,
    http_service::HttpService,
};
use std::io;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Version {
    Http11,
    Http2,
}
impl Version {
    fn label(self) -> &'static str {
        match self {
            Self::Http11 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
        }
    }
}
pub struct RequestView<'a> {
    pub url: String,
    pub method: String,
    pub version: Version,
    pub headers: Vec<(String, String)>,
    pub body: &'a [u8],
}
fn valid_field(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || b"!#$%&'*+-.^_|~\x60".contains(&ch))
        && !value
            .bytes()
            .any(|ch| ch == 127 || (ch < 32 && ch != b'\t'))
}

fn format_service_url(service: &HttpService) -> String {
    let host = service.host();
    let bracketed;
    let display_host = if host.contains(':') && !host.starts_with('[') {
        bracketed = format!("[{host}]");
        bracketed.as_str()
    } else {
        host
    };
    if service.is_default_port() {
        format!("{}://{display_host}", service.protocol())
    } else {
        format!("{}://{display_host}:{}", service.protocol(), service.port())
    }
}

/// Project the editable message into the fields shown by the protocol inspector.
/// Preserve duplicate fields and the exact request body.
pub fn request_view<'a>(
    service: &HttpService,
    message: &'a HttpMessage,
    mode: HttpMode,
    strip_connection: bool,
) -> RequestView<'a> {
    let version = match mode {
        HttpMode::Http1 => Version::Http11,
        _ => Version::Http2,
    };
    let mut path = message.path();
    if path.is_empty() {
        path.push('/');
    }
    let query = message.query();
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query);
    }
    let mut method = message.method();
    if method.is_empty() {
        method = "GET".into();
    }
    let mut headers = Vec::new();
    for line in message.header_lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if !valid_field(name, value) {
            continue;
        }
        match name.to_ascii_lowercase().as_str() {
            "host" | "content-length" | "transfer-encoding" | "upgrade" | "keep-alive" => continue,
            "connection" if strip_connection => continue,
            _ => headers.push((name.to_owned(), value.to_owned())),
        }
    }
    RequestView {
        url: format!("{}{path}", format_service_url(service)),
        method,
        version,
        headers,
        body: message.body(),
    }
}

pub struct RecordedResponse {
    pub message: HttpMessage,
    pub state: BodyState,
    pub decode_error: Option<DecodeError>,
    pub note: Option<String>,
}

/// Accept ordered, already decoded header fields. Pseudo-headers are represented
/// separately by the status line in the desktop message editor.
pub fn recorded_response<'a>(
    version: Version,
    status: u16,
    fields: impl IntoIterator<Item = (&'a str, &'a str)>,
    data: &[u8],
    limits: Limits,
    unpack: bool,
) -> io::Result<RecordedResponse> {
    if !(100..=999).contains(&status) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid response status.",
        ));
    }
    let mut raw = format!("{} {status}\r\n", version.label()).into_bytes();
    for (name, value) in fields {
        if name.is_empty() || name.starts_with(':') {
            continue;
        }
        if !valid_field(name, value) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid response header.",
            ));
        }
        let available = HEADER_LIMIT.saturating_sub(raw.len() + 6);
        if name.len().saturating_add(value.len()) > available {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP headers exceed 512 KiB.",
            ));
        }
        raw.extend_from_slice(name.as_bytes());
        raw.extend_from_slice(b": ");
        raw.extend(bytes::bytes(value));
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\n");
    let retained = data.len().min(limits.body);
    raw.extend_from_slice(&data[..retained]);
    let mut message = HttpMessage::new(raw);
    let (state, note) = if retained == data.len() {
        (BodyState::Complete, None)
    } else {
        (
            BodyState::LimitReached,
            Some(http_client::limit_reached_note(limits.body)),
        )
    };
    let decode_error = if unpack && state == BodyState::Complete {
        http_client::unpack(&mut message, limits.unpack).err()
    } else {
        None
    };
    Ok(RecordedResponse {
        message,
        state,
        decode_error,
        note,
    })
}

/// Sends a single HTTP/2 request live using `LiveH2WireOpener` (`h2` over TLS+ALPN or `h2c` TCP).
pub fn send_http2(
    service: &HttpService,
    request: &HttpMessage,
    connect_timeout_ms: u64,
    read_timeout_ms: u64,
    require_alpn_h2: bool,
) -> Result<HttpMessage, String> {
    use crate::race::h2::h2_race;
    use crate::race::single_packet_h2::{H2WireOpener, LiveH2WireOpener};

    let opener = LiveH2WireOpener;
    let mut wire = opener.open(
        service,
        connect_timeout_ms,
        read_timeout_ms,
        require_alpn_h2,
    )?;
    let batch = h2_race::send_all(
        wire.as_mut(),
        service,
        std::slice::from_ref(request),
        None,
        0,
        read_timeout_ms.max(1000),
    );
    wire.close();
    match batch {
        Ok(b) => {
            let first = b
                .sent
                .into_iter()
                .next()
                .ok_or_else(|| "empty HTTP/2 response batch".to_owned())?;
            if !first.error.is_empty() {
                return Err(first.error);
            }
            first
                .result
                .and_then(|r| r.response)
                .ok_or_else(|| "HTTP/2 stream returned no response".to_owned())
        }
        Err(err) => Err(format!("HTTP/2 send failed: {err:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn request_view_and_recorded_response_preserve_headers_and_strip_hop_by_hop() {
        let svc = HttpService::new("api.example", 8443, true);
        let req = HttpMessage::new(
            b"POST /items?a=1 HTTP/1.1\r\nHost: api.example:8443\r\nConnection: keep-alive\r\nX-Custom: v1\r\nX-Custom: v2\r\n\r\nbody"
                .to_vec(),
        );
        let view = request_view(&svc, &req, HttpMode::Http2, true);
        assert_eq!(view.url, "https://api.example:8443/items?a=1");
        assert_eq!(view.method, "POST");
        assert_eq!(view.version, Version::Http2);
        assert_eq!(
            view.headers,
            vec![
                ("X-Custom".into(), "v1".into()),
                ("X-Custom".into(), "v2".into())
            ]
        );
        assert_eq!(view.body, b"body");

        let rec = recorded_response(
            Version::Http2,
            200,
            [(":status", "200"), ("x-ok", "1")],
            b"hello",
            Limits::for_budget(1 << 20),
            false,
        )
        .unwrap();
        assert_eq!(rec.message.status_code(), 200);
        assert_eq!(rec.message.header("x-ok").as_deref(), Some("1"));
        assert_eq!(rec.message.body(), b"hello");
    }

    #[test]
    fn send_http2_completes_h2c_exchange_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut preface = [0u8; 24];
            conn.read_exact(&mut preface).unwrap();
            // Send server SETTINGS
            conn.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
            let sid;
            loop {
                let mut h = [0u8; 9];
                conn.read_exact(&mut h).unwrap();
                let len = ((h[0] as usize) << 16) | ((h[1] as usize) << 8) | (h[2] as usize);
                let mut payload = vec![0u8; len];
                if len > 0 {
                    conn.read_exact(&mut payload).unwrap();
                }
                let stream_id = u32::from_be_bytes([h[5] & 0x7f, h[6], h[7], h[8]]);
                if h[3] == 4 && (h[4] & 1) == 0 {
                    conn.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).unwrap();
                } else if (h[3] == 1 || h[3] == 0) && (h[4] & 1) != 0 {
                    sid = stream_id;
                    break;
                }
            }
            // Reply :status 200 (0x88) with END_HEADERS | END_STREAM
            let mut frame = vec![0, 0, 1, 1, 5];
            frame.extend_from_slice(&sid.to_be_bytes());
            frame.push(0x88);
            conn.write_all(&frame).unwrap();
            conn.flush().unwrap();
        });

        let svc = HttpService::new("127.0.0.1", port, false);
        let req = HttpMessage::new(b"GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec());
        let resp = send_http2(&svc, &req, 2000, 2000, false).unwrap();
        assert_eq!(resp.status_code(), 200);
        drop(srv.join());
    }
}
