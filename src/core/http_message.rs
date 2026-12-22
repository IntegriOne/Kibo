//! Byte-backed editor and parser for stored exchanges (core.HttpMessage).
//! All positions are offsets in the captured bytes, never UTF-8 string indices.

use super::{
    bytes,
    param::{Param, ParamType},
};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    ops::{ControlFlow, Range},
    sync::OnceLock,
};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HttpMessage {
    raw: Vec<u8>,
    #[serde(skip)]
    offset: OnceLock<usize>,
}

fn separator(raw: &[u8]) -> Option<(usize, usize)> {
    bytes::index_of(raw, bytes::CRLF2)
        .map(|i| (i, 4))
        .or_else(|| bytes::index_of(raw, b"\n\n").map(|i| (i, 2)))
}

fn trim(mut v: &[u8]) -> &[u8] {
    while v.first().is_some_and(|&b| b <= 32) {
        v = &v[1..];
    }
    while v.last().is_some_and(|&b| b <= 32) {
        v = &v[..v.len() - 1];
    }
    v
}

fn header_value<'a>(line: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    if line.get(name.len()) == Some(&b':') && line[..name.len()].eq_ignore_ascii_case(name) {
        Some(trim(&line[name.len() + 1..]))
    } else {
        None
    }
}

fn media_type(header: &str) -> String {
    header
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_lowercase()
}

impl HttpMessage {
    pub fn new(raw: Vec<u8>) -> Self {
        Self {
            raw,
            offset: OnceLock::new(),
        }
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn set_raw(&mut self, raw: Vec<u8>) {
        *self = Self::new(raw);
    }
    pub fn len(&self) -> usize {
        self.raw.len()
    }
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }
    pub fn body_offset(&self) -> usize {
        *self
            .offset
            .get_or_init(|| separator(&self.raw).map_or(self.len(), |(i, n)| i + n))
    }
    pub fn body(&self) -> &[u8] {
        &self.raw[self.body_offset()..]
    }
    pub fn header_text(&self) -> String {
        bytes::latin1(&self.raw[..self.body_offset()])
    }
    pub fn body_text(&self) -> String {
        bytes::latin1(self.body())
    }

    fn lines(&self) -> impl Iterator<Item = &[u8]> {
        self.raw[..self.body_offset()]
            .split_inclusive(|&b| b == b'\n')
            .map(|line| {
                if let Some(content) = line.strip_suffix(b"\n") {
                    content.strip_suffix(b"\r").unwrap_or(content)
                } else {
                    line
                }
            })
    }
    fn first(&self) -> &[u8] {
        self.lines().next().unwrap_or_default()
    }
    pub fn start_line(&self) -> String {
        bytes::latin1(self.first())
    }
    fn fields(&self) -> impl Iterator<Item = &[u8]> {
        self.lines().skip(1).take_while(|l| !l.is_empty())
    }
    pub fn header_lines(&self) -> Vec<String> {
        self.fields().map(bytes::latin1).collect()
    }
    pub fn header(&self, name: &str) -> Option<String> {
        let name = bytes::bytes(name);
        self.fields()
            .find_map(|line| header_value(line, &name))
            .map(bytes::latin1)
    }
    pub fn has_header(&self, name: &str) -> bool {
        let name = bytes::bytes(name);
        self.fields()
            .any(|line| header_value(line, &name).is_some())
    }
    pub fn headers(&self, name: &str) -> Vec<String> {
        let name = bytes::bytes(name);
        self.fields()
            .filter_map(|line| header_value(line, &name))
            .map(bytes::latin1)
            .collect()
    }
    pub fn set_header(&mut self, name: &str, value: &str) {
        self.rewrite(name, Some(value));
    }
    pub fn remove_header(&mut self, name: &str) {
        self.rewrite(name, None);
    }
    fn rewrite(&mut self, name: &str, value: Option<&str>) {
        let mut replacement = value.map(|v| bytes::bytes(&format!("{name}: {v}\r\n")));
        let name = bytes::bytes(name);
        let mut raw = Vec::with_capacity(self.len());
        for (i, line) in self.lines().take_while(|l| !l.is_empty()).enumerate() {
            if i > 0 && header_value(line, &name).is_some() {
                if let Some(field) = replacement.take() {
                    raw.extend(field);
                }
            } else {
                raw.extend_from_slice(line);
                raw.extend_from_slice(bytes::CRLF);
            }
        }
        if let Some(field) = replacement {
            raw.extend(field);
        }
        raw.extend_from_slice(bytes::CRLF);
        raw.extend_from_slice(self.body());
        self.set_raw(raw);
    }
    pub fn set_body(&mut self, body: &[u8]) {
        self.raw.truncate(self.body_offset());
        self.raw.extend_from_slice(body);
        self.offset.take();
    }
    pub fn update_content_length(&mut self) {
        if !self.body().is_empty() || self.has_header("Content-Length") {
            self.set_header("Content-Length", &self.body().len().to_string());
        }
    }
    pub fn is_request(&self) -> bool {
        !self
            .first()
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"HTTP/"))
    }
    fn target_range(&self) -> Option<Range<usize>> {
        let line = self.first();
        let start = line.iter().position(|&b| b == b' ')? + 1;
        let size = line[start..]
            .iter()
            .position(|&b| b == b' ')
            .unwrap_or(line.len() - start);
        Some(start..start + size)
    }
    pub fn method(&self) -> String {
        self.target_range()
            .map(|r| bytes::latin1(&self.raw[..r.start - 1]))
            .unwrap_or_default()
    }
    pub fn request_target(&self) -> String {
        self.target_range()
            .map(|r| bytes::latin1(&self.raw[r]))
            .unwrap_or_default()
    }
    pub fn path(&self) -> String {
        let target = self.request_target();
        let path = if let Some(rest) = target
            .strip_prefix("http://")
            .or_else(|| target.strip_prefix("https://"))
        {
            rest.find('/').map_or("/", |i| &rest[i..])
        } else {
            &target
        };
        path.split('?').next().unwrap_or_default().into()
    }
    pub fn query(&self) -> String {
        self.request_target()
            .split_once('?')
            .map(|(_, q)| q.to_owned())
            .unwrap_or_default()
    }
    pub fn set_request_target(&mut self, target: &str) {
        if let Some(r) = self.target_range() {
            self.replace_first(r, target);
        }
    }
    pub fn set_method(&mut self, method: &str) {
        if let Some(r) = self.target_range() {
            self.replace_first(0..r.start - 1, method);
        }
    }
    fn replace_first(&mut self, r: Range<usize>, value: &str) {
        // The original lineEnd points at LF, dropping the first CR when rewriting.
        let end = self.first().len();
        let rest = self
            .raw
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(self.len());
        self.set_raw(bytes::concat(&[
            &self.raw[..r.start],
            &bytes::bytes(value),
            &self.raw[r.end..end],
            &self.raw[rest..],
        ]));
    }
    pub fn file_extension(&self) -> String {
        let path = self.path();
        path.rsplit('/')
            .next()
            .and_then(|name| name.rsplit_once('.'))
            .map(|(_, s)| s)
            .filter(|s| s.len() <= 8 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
            .unwrap_or_default()
            .to_ascii_lowercase()
    }
    fn status(&self) -> Option<(u16, String)> {
        let line = self.first().strip_prefix(b"HTTP/")?;
        let i = line
            .iter()
            .position(|b| !b.is_ascii_digit() && *b != b'.')?;
        if i == 0 || !line[i].is_ascii_whitespace() {
            return None;
        }
        let rest = line[i..].trim_ascii_start();
        let code = rest.get(..3)?;
        if !code.iter().all(u8::is_ascii_digit) {
            return None;
        }
        Some((
            bytes::latin1(code).parse().ok()?,
            bytes::latin1(rest[3..].trim_ascii_start()),
        ))
    }
    pub fn status_code(&self) -> u16 {
        self.status().map_or(0, |s| s.0)
    }
    pub fn status_text(&self) -> String {
        self.status().map(|s| s.1).unwrap_or_default()
    }
    pub fn content_type(&self) -> String {
        media_type(&self.header("Content-Type").unwrap_or_default())
    }
    pub fn charset_name(&self) -> String {
        self.header("Content-Type")
            .as_deref()
            .and_then(content_charset)
            .unwrap_or_default()
    }
    pub fn mime_type(&self) -> &'static str {
        let ct = self.content_type();
        if ct.is_empty() {
            if self.body().is_empty() {
                return "";
            }
            return if bytes::is_printable_text(self.body(), 256) {
                "other text"
            } else {
                "other binary"
            };
        }
        if ct.contains("html") {
            "HTML"
        } else if ct.contains("javascript") || ct.contains("ecmascript") {
            "script"
        } else if ct.contains("json") {
            "JSON"
        } else if ct.contains("xml") {
            "XML"
        } else if ct.starts_with("image/") {
            "images"
        } else if ct.starts_with("audio/") || ct.starts_with("video/") {
            "sound"
        } else if ct.contains("css") {
            "CSS"
        } else if ct.starts_with("text/") {
            "other text"
        } else {
            "other binary"
        }
    }
    pub fn html_title(&self) -> String {
        if self.mime_type() != "HTML" {
            return String::new();
        }
        title_from_html(self.body(), usize::MAX).unwrap_or_default()
    }

    pub fn parameters(&self) -> Vec<Param> {
        let mut out = Vec::new();
        let _ = self.scan_parameters(&mut ParamOutput::All(&mut out));
        out
    }

    pub fn has_parameters(&self) -> bool {
        self.scan_parameters(&mut ParamOutput::Presence).is_break()
    }

    /// Format this HTTP request as a bash `curl` command targeting `full_url`.
    pub fn to_curl(&self, full_url: &str) -> String {
        use std::fmt::Write as _;
        let method = self.method();
        let method = if method.is_empty() { "GET" } else { &method };
        let mut out = format!("curl -i -s -k -X '{}' ", method.replace('\'', "'\\''"));
        for line in self.header_lines() {
            let Some((name, _)) = line.split_once(':') else {
                continue;
            };
            if name.trim().eq_ignore_ascii_case("content-length") {
                continue;
            }
            let escaped = line.replace('\'', "'\\''");
            let _ = write!(out, "-H '{escaped}' ");
        }
        if !self.body().is_empty() {
            let escaped = self.body_text().replace('\'', "'\\''");
            let _ = write!(out, "--data-raw '{escaped}' ");
        }
        let escaped_url = full_url.replace('\'', "'\\''");
        let _ = write!(out, "'{escaped_url}'");
        out
    }

    fn scan_parameters(&self, out: &mut ParamOutput<'_>) -> ControlFlow<()> {
        if !self.is_request() {
            return ControlFlow::Continue(());
        }
        if let Some(target) = self.target_range() {
            if let Some(q) = self.raw[target.clone()].iter().position(|&b| b == b'?') {
                let start = target.start + q + 1;
                pairs(
                    &self.raw[start..target.end],
                    start,
                    ParamType::Url,
                    b'&',
                    out,
                )?;
            }
        }
        if let Some(cookie) = self.fields().find_map(|line| header_value(line, b"Cookie")) {
            let offset = cookie.as_ptr() as usize - self.raw.as_ptr() as usize;
            pairs(cookie, offset, ParamType::Cookie, b';', out)?;
        }
        scan_body_parameters(
            &self.header("Content-Type").unwrap_or_default(),
            self.body(),
            self.body_offset(),
            out,
        )
    }
}

impl fmt::Display for HttpMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_request() {
            write!(f, "{} {}", self.method(), self.request_target())
        } else {
            f.write_str(&self.start_line())
        }
    }
}

pub fn content_charset(content_type: &str) -> Option<String> {
    content_type
        .split(';')
        .find_map(|s| attribute(s, "charset"))
}

fn attribute(part: &str, name: &str) -> Option<String> {
    let (key, value) = part.trim().split_once('=')?;
    if !key.trim_end().eq_ignore_ascii_case(name) {
        return None;
    }
    let v = value.trim();
    Some(
        v.strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(v)
            .into(),
    )
}

/// An empty title is known only if the full body was searched or a title closed.
pub(crate) fn title_from_html(body: &[u8], limit: usize) -> Option<String> {
    const CLOSE: &[u8] = b"</title";
    let complete = body.len() <= limit;
    let scanned = &body[..body.len().min(limit)];
    let title = (|| {
        let open = bytes::index_of_ignore_case(scanned, b"<title", 0)?;
        let gt = bytes::index_of_from(scanned, b">", open as isize)?;
        let end = bytes::index_of_ignore_case(scanned, CLOSE, (gt + 1) as isize)?;
        if !complete
            && !scanned[end + CLOSE.len()..]
                .trim_ascii_start()
                .starts_with(b">")
        {
            return None;
        }
        Some(
            bytes::latin1(trim(&scanned[gt + 1..end]))
                .split_ascii_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
        )
    })();
    title.or_else(|| complete.then(String::new))
}

/// Detect a body parameter without copying the body or constructing a `Param`.
pub(crate) fn body_has_parameters(content_type: &str, body: &[u8]) -> bool {
    scan_body_parameters(content_type, body, 0, &mut ParamOutput::Presence).is_break()
}

pub(crate) fn visit_body_parameter_names(
    content_type: &str,
    body: &[u8],
    mut visit: impl FnMut(&[u8]) -> ControlFlow<()>,
) {
    let _ = scan_body_parameters(content_type, body, 0, &mut ParamOutput::Names(&mut visit));
}

/// Visit JSON/XML scalars and plain multipart fields without retaining their values.
pub(crate) fn visit_structured_values(
    content_type: &str,
    body: &[u8],
    mut visit: impl FnMut(&[u8]) -> ControlFlow<()>,
) {
    let ct = media_type(content_type);
    let mut out = ParamOutput::Values(&mut visit);
    if ct.starts_with("multipart/") {
        if ct == "multipart/form-data"
            && let Some(delimiter) = multipart_delimiter(content_type)
        {
            let _ = multipart(body, 0, &delimiter, &mut out);
        }
        return;
    }
    if is_json(&ct, body) {
        let _ = Json {
            body,
            base: 0,
            pos: 0,
        }
        .value(b"", 0, &mut out);
    } else if ct.contains("xml") {
        let _ = xml(body, 0, &mut out);
    }
}

pub(crate) fn visit_cookie_names(
    cookie: &[u8],
    visit: &mut impl FnMut(&[u8]) -> ControlFlow<()>,
) -> ControlFlow<()> {
    pairs(
        cookie,
        0,
        ParamType::Cookie,
        b';',
        &mut ParamOutput::Names(visit),
    )
}

pub(crate) fn visit_cookie_values(
    cookie: &[u8],
    visit: &mut impl FnMut(&[u8]) -> ControlFlow<()>,
) -> ControlFlow<()> {
    pairs(
        cookie,
        0,
        ParamType::Cookie,
        b';',
        &mut ParamOutput::Values(visit),
    )
}

enum ParamOutput<'a> {
    All(&'a mut Vec<Param>),
    Presence,
    Names(&'a mut dyn FnMut(&[u8]) -> ControlFlow<()>),
    Values(&'a mut dyn FnMut(&[u8]) -> ControlFlow<()>),
}

impl ParamOutput<'_> {
    // Only full enumeration materializes parameter values.
    fn push(
        &mut self,
        name: Option<&[u8]>,
        value: Option<&[u8]>,
        make: impl FnOnce() -> Param,
    ) -> ControlFlow<()> {
        match self {
            Self::All(out) => out.push(make()),
            Self::Presence => return ControlFlow::Break(()),
            Self::Names(visit) => return name.map_or(ControlFlow::Continue(()), visit),
            Self::Values(visit) => return value.map_or(ControlFlow::Continue(()), visit),
        }
        ControlFlow::Continue(())
    }

    fn scalar(
        &mut self,
        kind: ParamType,
        name: &[u8],
        value: &[u8],
        start: usize,
    ) -> ControlFlow<()> {
        self.push(Some(name), Some(value), || Param {
            kind,
            name: bytes::latin1(name),
            value: bytes::latin1(value),
            name_range: start..start,
            value_range: start..start + value.len(),
        })
    }
}

fn is_json(content_type: &str, body: &[u8]) -> bool {
    content_type.contains("json")
        || (content_type.is_empty() && matches!(trim(body).first(), Some(b'{' | b'[')))
}

fn scan_body_parameters(
    content_type: &str,
    body: &[u8],
    base: usize,
    out: &mut ParamOutput<'_>,
) -> ControlFlow<()> {
    let ct = media_type(content_type);
    if ct.contains("x-www-form-urlencoded") {
        pairs(body, base, ParamType::Body, b'&', out)?;
    } else if is_json(&ct, body) {
        Json { body, base, pos: 0 }.value(b"", 0, out)?;
    } else if ct.contains("xml") {
        xml(body, base, out)?;
    } else if ct.contains("multipart/") {
        if let Some(delimiter) = multipart_delimiter(content_type) {
            multipart(body, base, &delimiter, out)?;
        }
    } else if ct.is_empty() && body.contains(&b'=') {
        pairs(body, base, ParamType::Body, b'&', out)?;
    }
    ControlFlow::Continue(())
}

fn pairs(
    data: &[u8],
    base: usize,
    kind: ParamType,
    sep: u8,
    out: &mut ParamOutput<'_>,
) -> ControlFlow<()> {
    let mut offset = base;
    for pair in data.split(|&b| b == sep) {
        let lead = pair.iter().take_while(|&&b| b == b' ').count();
        let start = offset + lead;
        offset += pair.len() + 1;
        if pair.iter().all(|b| matches!(*b,9..=13|28..=32)) {
            continue;
        }
        let (name, value, has_eq) = if let Some(eq) = pair.iter().position(|&b| b == b'=') {
            (&pair[lead..eq], &pair[eq + 1..], true)
        } else {
            (trim(pair), &[][..], false)
        };
        let end = start + name.len();
        let vs = end + usize::from(has_eq);
        let explicit_value = (has_eq && !trim(name).is_empty()).then_some(value);
        out.push(has_eq.then_some(name), explicit_value, || Param {
            name: bytes::latin1(name),
            value: bytes::latin1(value),
            kind,
            name_range: start..end,
            value_range: vs..vs + value.len(),
        })?;
    }
    ControlFlow::Continue(())
}

// Advisory parsing deliberately retains source spelling, escapes and duplicate keys.
struct Json<'a> {
    body: &'a [u8],
    base: usize,
    pos: usize,
}
impl Json<'_> {
    fn skip(&mut self) {
        while matches!(self.body.get(self.pos), Some(b' ' | b'\r' | b'\t' | b'\n')) {
            self.pos += 1;
        }
    }
    fn consume(&mut self, byte: u8) -> bool {
        if self.body.get(self.pos) == Some(&byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn string(&mut self) -> Range<usize> {
        self.pos += 1;
        let start = self.pos;
        while let Some(&c) = self.body.get(self.pos) {
            if c == b'"' {
                break;
            }
            if c == b'\\' && self.pos + 1 < self.body.len() {
                self.pos += 1;
            }
            self.pos += 1;
        }
        let end = self.pos;
        self.consume(b'"');
        start..end
    }
    fn value(&mut self, name: &[u8], depth: usize, out: &mut ParamOutput<'_>) -> ControlFlow<()> {
        if depth > 200 {
            return ControlFlow::Continue(());
        }
        self.skip();
        let Some(&c) = self.body.get(self.pos) else {
            return ControlFlow::Continue(());
        };
        if c == b'{' || c == b'[' {
            self.pos += 1;
            let end = if c == b'{' { b'}' } else { b']' };
            loop {
                self.skip();
                if self.consume(end) || self.pos == self.body.len() {
                    break;
                }
                let key = if c == b'{' {
                    if self.body[self.pos] != b'"' {
                        break;
                    }
                    let span = self.string();
                    self.skip();
                    self.consume(b':');
                    &self.body[span]
                } else {
                    name
                };
                self.value(key, depth + 1, out)?;
                self.skip();
                if !self.consume(b',') {
                    self.consume(end);
                    break;
                }
            }
        } else {
            let span = if c == b'"' {
                self.string()
            } else {
                let start = self.pos;
                while self
                    .body
                    .get(self.pos)
                    .is_some_and(|b| b"-+.eE0123456789truefalsn".contains(b))
                {
                    self.pos += 1;
                }
                if start == self.pos {
                    self.pos += 1;
                    return ControlFlow::Continue(());
                }
                start..self.pos
            };
            out.scalar(
                ParamType::Json,
                name,
                &self.body[span.clone()],
                self.base + span.start,
            )?;
        }
        ControlFlow::Continue(())
    }
}

fn xml_space(b: u8) -> bool {
    matches!(b,9..=13|28..=32)
}

fn xml(body: &[u8], base: usize, out: &mut ParamOutput<'_>) -> ControlFlow<()> {
    let mut pos = 0;
    while let Some(start) = bytes::index_of_from(body, b"<", pos as isize) {
        let rest = &body[start..];
        let special: &[u8] = if rest.starts_with(b"<!--") {
            b"-->"
        } else if rest.starts_with(b"<![CDATA[") {
            b"]]>"
        } else if rest.starts_with(b"<?") {
            b"?>"
        } else if rest.starts_with(b"<!") || rest.starts_with(b"</") {
            b">"
        } else {
            b""
        };
        if !special.is_empty() {
            let Some(end) = bytes::index_of(rest, special) else {
                break;
            };
            pos = start + end + special.len();
            continue;
        }
        let Some(gt) = bytes::index_of(rest, b">") else {
            break;
        };
        let tag = &rest[..gt];
        let inner = trim(&tag[1..]);
        let name = inner.split(|&b| xml_space(b)).next().unwrap_or_default();
        xml_attributes(tag, base + start, out)?;
        pos = start + gt + 1;
        if inner.ends_with(b"/") {
            continue;
        }
        let end = bytes::index_of_from(body, b"<", pos as isize).unwrap_or(body.len());
        while pos < end && xml_space(body[pos]) {
            pos += 1;
        }
        let mut stop = end;
        while stop > pos && xml_space(body[stop - 1]) {
            stop -= 1;
        }
        if stop > pos {
            out.scalar(ParamType::Xml, name, &body[pos..stop], base + pos)?;
        }
        pos = end;
    }
    ControlFlow::Continue(())
}

fn xml_attributes(tag: &[u8], base: usize, out: &mut ParamOutput<'_>) -> ControlFlow<()> {
    let Some(mut pos) = tag.iter().position(|&b| xml_space(b)) else {
        return ControlFlow::Continue(());
    };
    while let Some(eq) = bytes::index_of_from(tag, b"=", pos as isize) {
        let mut end = eq;
        while end > pos && xml_space(tag[end - 1]) {
            end -= 1;
        }
        let mut start = end;
        while start > pos && !xml_space(tag[start - 1]) && !b"</\"'".contains(&tag[start - 1]) {
            start -= 1;
        }
        pos = eq + 1;
        while pos < tag.len() && xml_space(tag[pos]) {
            pos += 1;
        }
        let Some(&quote) = tag.get(pos) else { break };
        if !matches!(quote, b'\'' | b'"') {
            continue;
        }
        pos += 1;
        let Some(size) = tag[pos..].iter().position(|&b| b == quote) else {
            break;
        };
        if start < end {
            out.scalar(
                ParamType::Xml,
                &tag[start..end],
                &tag[pos..pos + size],
                base + pos,
            )?;
        }
        pos += size + 1;
    }
    ControlFlow::Continue(())
}

fn multipart_delimiter(content_type: &str) -> Option<Vec<u8>> {
    content_type
        .rsplit(';')
        .find_map(|s| attribute(s, "boundary"))
        // Bound the delimiter search on live request bodies (RFC 2046 §5.1.1).
        .filter(|s| (1..=70).contains(&s.len()) && s.bytes().all(|b| matches!(b, 32..=126)))
        .map(|boundary| format!("--{boundary}").into_bytes())
}

fn multipart_attributes(disposition: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut quoted = false;
    let mut escaped = false;
    disposition
        .split(move |&byte| {
            if escaped {
                escaped = false;
            } else if quoted && byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = !quoted;
            } else if !quoted && byte == b';' {
                return true;
            }
            false
        })
        .skip(1)
        .filter_map(|field| {
            let eq = field.iter().position(|&byte| byte == b'=')?;
            Some((field[..eq].trim_ascii(), field[eq + 1..].trim_ascii()))
        })
}

fn multipart_field_name(disposition: &[u8]) -> Option<&[u8]> {
    multipart_attributes(disposition).find_map(|(key, value)| {
        if !key.eq_ignore_ascii_case(b"name") {
            return None;
        }
        match value.strip_prefix(b"\"") {
            Some(quoted) => quoted.strip_suffix(b"\""),
            None => Some(value),
        }
    })
}

// Delimiters occupy a whole line; a marker inside field or file data is not a delimiter.
fn multipart_delimiters<'a>(
    body: &'a [u8],
    delimiter: &'a [u8],
) -> impl Iterator<Item = (usize, Option<usize>)> + 'a {
    let mut offset = 0;
    body.split_inclusive(|&b| b == b'\n')
        .filter_map(move |line| {
            let start = offset;
            offset += line.len();
            let rest = line.strip_prefix(delimiter)?;
            let closing = rest.strip_prefix(b"--");
            let rest = closing.unwrap_or(rest);
            let padding = match rest
                .strip_suffix(b"\r\n")
                .or_else(|| rest.strip_suffix(b"\n"))
            {
                Some(padding) => padding,
                None if closing.is_some() => rest,
                None => return None,
            };
            padding
                .iter()
                .all(|&b| matches!(b, b' ' | b'\t'))
                .then_some((start, closing.is_none().then_some(offset)))
        })
}

fn plain_multipart_field(headers: &[u8], disposition: &[u8], value: &[u8]) -> bool {
    let kind = disposition.split(|&b| b == b';').next().unwrap_or_default();
    if !kind.trim_ascii().eq_ignore_ascii_case(b"form-data")
        || multipart_attributes(disposition).any(|(key, _)| {
            key.eq_ignore_ascii_case(b"filename") || key.eq_ignore_ascii_case(b"filename*")
        })
    {
        return false;
    }
    let lines = headers.split(|&b| b == b'\n');
    let mut content_types = lines
        .clone()
        .filter_map(|line| header_value(line, b"Content-Type"));
    if content_types.next().is_some_and(|content_type| {
        !content_type
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii()
            .eq_ignore_ascii_case(b"text/plain")
    }) || content_types.next().is_some()
    {
        return false;
    }
    // Reject folded or encoded parts rather than accidentally treating them as text fields.
    !lines.clone().any(|line| {
        matches!(line.first(), Some(b' ' | b'\t'))
            || header_value(line, b"Content-Encoding").is_some()
            || header_value(line, b"Content-Transfer-Encoding").is_some()
    }) && std::str::from_utf8(value).is_ok_and(|text| {
        text.chars()
            .all(|ch| !ch.is_control() || matches!(ch, '\r' | '\n' | '\t'))
    })
}

fn multipart(
    body: &[u8],
    base: usize,
    delimiter: &[u8],
    out: &mut ParamOutput<'_>,
) -> ControlFlow<()> {
    let only_values = matches!(out, ParamOutput::Values(_));
    let mut delimiters = multipart_delimiters(body, delimiter);
    let mut current = delimiters.next();
    while let Some((_, Some(start))) = current {
        current = delimiters.next();
        if only_values && current.is_none() {
            break;
        }
        let part = &body[start..current.map_or(body.len(), |(end, _)| end)];
        let separator = bytes::index_of(part, b"\r\n\r\n")
            .map(|i| (i, 4))
            .into_iter()
            .chain(bytes::index_of(part, b"\n\n").map(|i| (i, 2)))
            .min();
        let Some((end, sep)) = separator else {
            continue;
        };
        let headers = &part[..end];
        let mut dispositions = headers
            .split(|&b| b == b'\n')
            .filter_map(|line| header_value(line, b"Content-Disposition"));
        let Some(disposition) = dispositions.next() else {
            continue;
        };
        let Some(name) = multipart_field_name(disposition).filter(|s| !s.is_empty()) else {
            continue;
        };
        let offset = end + sep;
        let mut stop = part.len();
        while stop > offset && matches!(part[stop - 1], b'\n' | b'\r') {
            stop -= 1;
        }
        let value = &part[offset..stop];
        if !only_values
            || (dispositions.next().is_none() && plain_multipart_field(headers, disposition, value))
        {
            out.scalar(ParamType::Multipart, name, value, base + start + offset)?;
        }
    }
    ControlFlow::Continue(())
}
