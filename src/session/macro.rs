//! Offline summaries of recorded steps from session.Macro.
use super::{cookie_jar::CookieJar, extraction::Extraction};
use crate::core::{
    http_client::send_http1_with_redirects, http_message::HttpMessage, http_service::HttpService,
};
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize};
use std::{fmt, time::Duration};

fn null_or_default<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Macro {
    #[serde(deserialize_with = "null_or_default")]
    pub name: String,
    #[serde(deserialize_with = "null_or_default")]
    pub items: Vec<Item>,
    #[serde(deserialize_with = "null_or_default")]
    pub extractions: Vec<Extraction>,
}

impl Macro {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    pub fn display_name(&self) -> &str {
        if self.name.trim().is_empty() {
            "(unnamed macro)"
        } else {
            &self.name
        }
    }

    /// Replays every item in order over HTTP/1.x (following redirects), updating `jar`
    /// between steps and returning extracted values (last response wins on name clash).
    pub fn run(
        &self,
        jar: &CookieJar,
        recorder: Option<&mut dyn FnMut(&HttpService, &HttpMessage, &HttpMessage)>,
    ) -> IndexMap<String, String> {
        self.run_with_sender(jar, recorder, |svc, req| {
            send_http1_with_redirects(
                svc,
                req,
                Duration::from_secs(10),
                Duration::from_secs(30),
                "always",
                true,
                10,
            )
            .map(|(resp, _, _)| resp)
        })
    }

    /// Replays every item using a custom HTTP sender (e.g. for local testing or custom transport).
    pub fn run_with_sender<F>(
        &self,
        jar: &CookieJar,
        mut recorder: Option<&mut dyn FnMut(&HttpService, &HttpMessage, &HttpMessage)>,
        mut send: F,
    ) -> IndexMap<String, String>
    where
        F: FnMut(&HttpService, &HttpMessage) -> Result<HttpMessage, String>,
    {
        let mut out = IndexMap::new();
        for item in &self.items {
            let svc = item.service();
            let mut req = item.request_message();
            let existing = req.header("Cookie");
            if let Some(merged) = jar.header_for(&svc, Some(&req), existing.as_deref()) {
                if !merged.is_empty() {
                    req.set_header("Cookie", &merged);
                }
            }
            let Ok(resp) = send(&svc, &req) else {
                continue;
            };
            jar.update_from(&svc, &resp);
            for ex in &self.extractions {
                if let Some(val) = ex.extract(&resp, jar) {
                    out.insert(ex.name.clone(), val);
                }
            }
            if let Some(rec) = recorder.as_deref_mut() {
                rec(&svc, &req, &resp);
            }
        }
        out
    }
}

impl fmt::Display for Macro {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

/// A display row for a saved request. Headers, query parameters, fragments,
/// embedded credentials and bodies are omitted from the archive summary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Item {
    #[serde(deserialize_with = "read_host")]
    pub host: String,
    #[serde(deserialize_with = "null_or_default")]
    pub port: u16,
    #[serde(deserialize_with = "null_or_default")]
    pub secure: bool,
    #[serde(deserialize_with = "read_method")]
    pub method: String,
    #[serde(deserialize_with = "read_path")]
    path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_request: Vec<u8>,
}

fn strip_scheme(raw: &str) -> Option<&str> {
    if raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("http://") {
        Some(&raw[7..])
    } else if raw.len() >= 8 && raw[..8].eq_ignore_ascii_case("https://") {
        Some(&raw[8..])
    } else {
        None
    }
}

fn sanitize_host(raw: &str) -> String {
    let first_line = raw.split(['\r', '\n']).next().unwrap_or_default().trim();
    let without_scheme = strip_scheme(first_line).unwrap_or(first_line);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_part = authority.rsplit('@').next().unwrap_or_default();
    host_part.trim().to_owned()
}

fn format_host_for_url(host: &str) -> String {
    if !host.starts_with('[') && host.matches(':').count() > 1 {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn sanitize_method(raw: &str) -> String {
    raw.split(['\r', '\n', '?', '#'])
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned()
}

fn summary_path(path: &str) -> &str {
    let line = path.split(['\r', '\n']).next().unwrap_or_default().trim();
    let candidate = if let Some(rest) = strip_scheme(line) {
        let after_authority = rest.split(['?', '#']).next().unwrap_or_default();
        match after_authority.find('/') {
            Some(idx) => &after_authority[idx..],
            None => "/",
        }
    } else {
        line
    };
    if candidate.starts_with('/') {
        let clean = candidate
            .split(['?', '#'])
            .next()
            .unwrap_or("/")
            .split_whitespace()
            .next()
            .unwrap_or("/");
        if clean.is_empty() { "/" } else { clean }
    } else if candidate == "*" {
        "*"
    } else {
        "/"
    }
}

fn read_host<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let host: String = null_or_default(deserializer)?;
    Ok(sanitize_host(&host))
}

fn read_method<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let method: String = null_or_default(deserializer)?;
    Ok(sanitize_method(&method))
}

fn read_path<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let path: String = null_or_default(deserializer)?;
    Ok(summary_path(&path).to_owned())
}

impl Item {
    pub fn new(
        host: impl AsRef<str>,
        port: u16,
        secure: bool,
        method: impl AsRef<str>,
        path: impl AsRef<str>,
    ) -> Self {
        Self {
            host: sanitize_host(host.as_ref()),
            port,
            secure,
            method: sanitize_method(method.as_ref()),
            path: summary_path(path.as_ref()).to_owned(),
            raw_request: Vec::new(),
        }
    }

    pub fn from_message(service: &HttpService, message: &HttpMessage) -> Self {
        Self::new(
            service.host(),
            service.port(),
            service.is_secure(),
            message.method(),
            message.path(),
        )
    }

    pub fn from_replayable(service: &HttpService, message: &HttpMessage) -> Self {
        let mut item = Self::from_message(service, message);
        item.raw_request = message.raw().to_vec();
        item
    }

    pub fn request_message(&self) -> HttpMessage {
        if !self.raw_request.is_empty() {
            return HttpMessage::new(self.raw_request.clone());
        }
        let method = if self.method.is_empty() {
            "GET"
        } else {
            self.method.as_str()
        };
        let host = if self.port == 0
            || (self.secure && self.port == 443)
            || (!self.secure && self.port == 80)
        {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        HttpMessage::new(
            format!(
                "{method} {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n",
                self.path()
            )
            .into_bytes(),
        )
    }

    pub fn path(&self) -> &str {
        summary_path(&self.path)
    }

    pub fn service(&self) -> HttpService {
        HttpService::new(sanitize_host(&self.host), self.port, self.secure)
    }

    pub fn url(&self) -> String {
        let clean_host = format_host_for_url(&sanitize_host(&self.host));
        let svc = HttpService::new(clean_host, self.port, self.secure);
        format!("{}{}", svc.url(), self.path())
    }
}

impl fmt::Display for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", sanitize_method(&self.method), self.url())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::extraction::Source;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn macro_replays_steps_carries_cookies_and_extracts_values_live() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            for _ in 0..2 {
                let (mut conn, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let n = conn.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("POST /login ") {
                    let _ = conn.write_all(
                        b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=fresh123; Path=/\r\nContent-Length: 2\r\n\r\nok",
                    );
                } else if req.starts_with("GET /csrf ") && req.contains("sid=fresh123") {
                    let _ =
                        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\ncsrf=t9999");
                } else {
                    let _ =
                        conn.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
                }
            }
        });

        let svc = HttpService::new("127.0.0.1", port, false);
        let mut m = Macro::new("login");
        m.items.push(Item::from_replayable(
            &svc,
            &HttpMessage::new(
                b"POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n".to_vec(),
            ),
        ));
        m.items.push(Item::from_replayable(
            &svc,
            &HttpMessage::new(b"GET /csrf HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec()),
        ));
        m.extractions
            .push(Extraction::new("csrf", Source::Regex, "csrf=([a-z0-9]+)"));

        let jar = CookieJar::default();
        let mut recorded = 0usize;
        let mut rec = |_: &HttpService, _: &HttpMessage, _: &HttpMessage| {
            recorded += 1;
        };
        let extracted = m.run(&jar, Some(&mut rec));
        assert_eq!(recorded, 2);
        assert_eq!(extracted.get("csrf").map(String::as_str), Some("t9999"));
        drop(srv.join());
    }
}
