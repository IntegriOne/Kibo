//! Reconstruct a portable HAR from the text the workspace actually stores.

use crate::{
    Entry, Project, Result, WebSocketFrame,
    core::{http_text::response_parts, save_local_with},
};
use chrono::{DateTime, NaiveDateTime};
use serde::{Serialize, Serializer};
use std::{borrow::Cow, path::Path};
use url::{Position, Url};

#[derive(Serialize)]
struct NameValue<T> {
    name: T,
    value: T,
}

#[derive(Clone, Copy)]
struct Headers<'a>(&'a str);

impl<'a> Headers<'a> {
    fn iter(self) -> impl Iterator<Item = NameValue<&'a str>> {
        self.0.lines().filter_map(|line| {
            // HTTP/2 pseudo-headers already use a leading colon in imported captures.
            let start = usize::from(line.starts_with(':'));
            let colon = start + line[start..].find(':')?;
            let (name, value) = line.split_at(colon);
            (!name.trim().is_empty()).then_some(NameValue {
                name: name.trim(),
                value: value[1..].trim(),
            })
        })
    }

    fn get(self, name: &str) -> &'a str {
        self.iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map_or("", |h| h.value)
    }
}

impl Serialize for Headers<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

struct Query<'a>(&'a Url);

impl Serialize for Query<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(
            self.0
                .query_pairs()
                .map(|(name, value)| NameValue { name, value }),
        )
    }
}

fn message(text: &str) -> (&str, Headers<'_>, &str) {
    let start = text.lines().next().unwrap_or_default();
    let (head, body) = response_parts(text);
    (start, Headers(head), body)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Message<'a> {
    http_version: &'a str,
    headers: Headers<'a>,
    cookies: [(); 0],
    headers_size: i8,
    body_size: i8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Body<'a> {
    mime_type: &'a str,
    text: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Request<'a> {
    method: &'a str,
    url: &'a str,
    query_string: Query<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    post_data: Option<Body<'a>>,
    #[serde(flatten)]
    message: Message<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Response<'a> {
    status: u16,
    status_text: &'a str,
    #[serde(rename = "redirectURL")]
    redirect_url: &'a str,
    content: Body<'a>,
    #[serde(flatten)]
    message: Message<'a>,
}

#[derive(Serialize)]
struct Cache {}

#[derive(Serialize)]
struct Timings {
    send: u8,
    wait: f64,
    receive: u8,
    comment: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Exchange<'a> {
    #[serde(
        rename = "_openSuiteResponseBytes",
        skip_serializing_if = "Option::is_none"
    )]
    response_bytes: Option<usize>,
    #[serde(rename = "serverIPAddress", skip_serializing_if = "Option::is_none")]
    server_ip: Option<std::net::IpAddr>,
    #[serde(
        rename = "_openSuiteListenerPort",
        skip_serializing_if = "Option::is_none"
    )]
    listener_port: Option<u16>,
    #[serde(rename = "_openSuiteEdited", skip_serializing_if = "Option::is_none")]
    edited: Option<bool>,
    started_date_time: Cow<'a, str>,
    time: f64,
    request: Request<'a>,
    response: Response<'a>,
    cache: Cache,
    timings: Timings,
    #[serde(
        rename = "_openSuiteOriginalTime",
        skip_serializing_if = "Option::is_none"
    )]
    original_time: Option<&'a str>,
    #[serde(
        rename = "_openSuiteDurationUnknown",
        skip_serializing_if = "Option::is_none"
    )]
    duration_unknown: Option<bool>,
    #[serde(rename = "_webSocketMessages", skip_serializing_if = "<[_]>::is_empty")]
    frames: &'a [WebSocketFrame],
}

fn timestamp(original: &str) -> Cow<'_, str> {
    if DateTime::parse_from_rfc3339(original).is_ok() {
        return Cow::Borrowed(original);
    }
    // Legacy Save items uses a fixed English UTC date, with no fractional seconds.
    let legacy = NaiveDateTime::parse_from_str(original, "%a %b %d %H:%M:%S UTC %Y");
    legacy
        .map(|time| {
            Cow::Owned(
                time.and_utc()
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            )
        })
        .unwrap_or(Cow::Borrowed("1970-01-01T00:00:00Z"))
}

fn exchange(entry: &Entry) -> Exchange<'_> {
    let (start, headers, body) = message(&entry.request);
    let version = start
        .split_ascii_whitespace()
        .next_back()
        .filter(|word| word.starts_with("HTTP/"))
        .unwrap_or_default();
    let request = Request {
        method: &entry.method,
        url: &entry.url[..Position::AfterQuery],
        query_string: Query(&entry.url),
        post_data: (!body.is_empty()).then(|| Body {
            mime_type: headers.get("content-type"),
            text: body,
            size: None,
        }),
        message: Message {
            http_version: version,
            headers,
            cookies: [],
            headers_size: -1,
            body_size: -1,
        },
    };

    let (start, headers, body) = message(&entry.response);
    let mut words = start.splitn(3, ' ');
    let version = words
        .next()
        .filter(|word| word.starts_with("HTTP/"))
        .unwrap_or_default();
    let reason =
        if !version.is_empty() && words.next().is_some_and(|word| word.parse::<u16>().is_ok()) {
            words.next().unwrap_or_default().trim()
        } else {
            ""
        };
    let location = if (300..400).contains(&entry.status) {
        headers.get("location")
    } else {
        ""
    };
    let response = Response {
        status: entry.status,
        status_text: reason,
        redirect_url: location,
        content: Body {
            size: Some(body.len()),
            mime_type: headers.get("content-type"),
            text: body,
        },
        message: Message {
            http_version: version,
            headers,
            cookies: [],
            headers_size: -1,
            body_size: if entry.status == 304 { 0 } else { -1 },
        },
    };
    let date = timestamp(&entry.time);
    let duration = entry.duration_ms.filter(|ms| ms.is_finite() && *ms >= 0.0);
    let total = duration.unwrap_or(0.0);
    Exchange {
        original_time: (date != entry.time).then_some(entry.time.as_str()),
        started_date_time: date,
        duration_unknown: duration.is_none().then_some(true),
        time: total,
        request,
        response,
        cache: Cache {},
        timings: Timings {
            send: 0,
            wait: total,
            receive: 0,
            comment: "Only total duration is available. Phase timings are placeholders.",
        },
        server_ip: entry.server_ip,
        response_bytes: entry.response_bytes,
        listener_port: entry.listener_port,
        edited: entry.edited,
        frames: &entry.frames,
    }
}

impl Project {
    fn write_har_indices(&self, path: &Path, indices: &[usize]) -> Result<usize> {
        save_local_with(path, |out| {
            write!(
                out,
                "{{\"log\":{{\"version\":\"1.2\",\"creator\":{{\"name\":\"Kibo\",\"version\":\"{}\"}},\"entries\":[",
                env!("CARGO_PKG_VERSION")
            )?;
            for (n, &index) in indices.iter().enumerate() {
                let entry = self
                    .entries
                    .get(index)
                    .ok_or("Invalid exchange selection")?;
                if !matches!(entry.url.scheme(), "http" | "https" | "ws" | "wss") {
                    return Err(
                        format!("Exchange #{} has an unsupported URL scheme", index + 1).into(),
                    );
                }
                out.write_all(if n == 0 { b"\n" } else { b",\n" })?;
                serde_json::to_writer(&mut *out, &exchange(entry))?;
            }
            out.write_all(b"\n]}}\n")?;
            Ok(())
        })?;
        Ok(indices.len())
    }

    pub fn export_har(&self, path: &Path, indices: &[usize]) -> Result<usize> {
        let mut indices = indices.to_vec();
        indices.sort_unstable();
        indices.dedup();
        self.write_har_indices(path, &indices)
    }

    /// Exports selected exchanges while preserving the caller's display order.
    pub fn export_har_ordered(&self, path: &Path, indices: &[usize]) -> Result<usize> {
        let mut seen = std::collections::HashSet::with_capacity(indices.len());
        let ordered: Vec<usize> = indices
            .iter()
            .copied()
            .filter(|id| seen.insert(*id))
            .collect();
        self.write_har_indices(path, &ordered)
    }
}
