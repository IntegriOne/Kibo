//! HTTP fields and reversible selection transforms for message editors.
use super::{bytes, http_message::HttpMessage, param::ParamType};
use crate::{convert, decoder::transforms::Transforms};
mod fields;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
pub use fields::{Change, Group, decoded_value, set_protocol};

pub type Rows = Vec<(String, String)>;

#[derive(Default)]
pub struct RequestFields {
    pub protocol: String,
    pub form: bool,
    pub attributes: Rows,
    pub query: Rows,
    pub body: Rows,
    pub cookies: Rows,
    pub headers: Rows,
}

impl RequestFields {
    pub fn parse(request: &str) -> Self {
        if request.is_empty() {
            return Self::default();
        }
        let m = HttpMessage::new(request.as_bytes().to_vec());
        let mut fields = Self {
            protocol: request
                .lines()
                .next()
                .and_then(|s| s.split_ascii_whitespace().nth(2))
                .filter(|s| s.starts_with("HTTP/"))
                .unwrap_or_default()
                .to_owned(),
            form: m.header("Content-Type").is_some_and(|s| {
                s.split(';').next().is_some_and(|t| {
                    t.trim()
                        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                })
            }),
            attributes: vec![
                ("Method".into(), display(m.method())),
                ("Path".into(), display(m.path())),
            ],
            headers: headers(request),
            ..Self::default()
        };
        for p in m.parameters() {
            fields.form |= p.kind == ParamType::Body;
            let rows = match p.kind {
                ParamType::Url => &mut fields.query,
                ParamType::Cookie => &mut fields.cookies,
                ParamType::Header => continue,
                ParamType::Body | ParamType::Xml | ParamType::Json | ParamType::Multipart => {
                    &mut fields.body
                }
            };
            rows.push((display(p.name), display(p.value)));
        }
        fields
    }
}

pub fn headers(message: &str) -> Rows {
    message
        .lines()
        .skip(1)
        .take_while(|s| !s.is_empty())
        .map(|line| {
            let (key, value) = line.split_once(':').unwrap_or((line, ""));
            (key.trim().to_owned(), value.trim().to_owned())
        })
        .collect()
}

// HttpMessage uses a reversible byte-to-Latin-1 mapping. The Iced editor holds UTF-8.
fn display(raw: String) -> String {
    if raw.is_ascii() {
        return raw;
    }
    String::from_utf8(bytes::bytes(&raw)).unwrap_or(raw)
}

// Convert %uXXXX runs to UTF-8 alongside the ordinary percent escapes.
// A decoded percent sign must stay literal until the next decoding step.
pub fn url_text(input: &str) -> Option<String> {
    let transforms = Transforms::default();
    let mut output = String::new();
    let mut tail = input;
    loop {
        let end = tail
            .as_bytes()
            .windows(2)
            .position(|w| w.eq_ignore_ascii_case(b"%u"))
            .unwrap_or(tail.len());
        let bytes = transforms.decode("url", &tail.as_bytes()[..end]).ok()?;
        output.push_str(&String::from_utf8(bytes).unwrap_or_else(|e| bytes::latin1(e.as_bytes())));
        tail = &tail[end..];
        if tail.is_empty() {
            return Some(output);
        }
        let mut units = Vec::new();
        while tail.starts_with("%u") || tail.starts_with("%U") {
            units.push(u16::from_str_radix(tail.get(2..6)?, 16).ok()?);
            tail = &tail[6..];
        }
        output.push_str(&String::from_utf16(&units).ok()?);
    }
}

/// Spell out non-printing characters for display only. Clipboard and editor
/// operations always use the original text, including its line endings.
pub fn selection_display(text: &str) -> std::borrow::Cow<'_, str> {
    use std::{borrow::Cow, fmt::Write};
    if !text.chars().any(char::is_control) {
        return Cow::Borrowed(text);
    }
    let mut shown = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\r' => shown.push_str("\\r"),
            '\n' => shown.push_str("\\n"),
            '\t' => shown.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(shown, "\\x{:02x}", c as u32);
            }
            c => shown.push(c),
        }
    }
    Cow::Owned(shown)
}

fn selection_sample(selection: &str) -> Option<&str> {
    let s = selection.trim();
    // Swing counts UTF-16 units. Stop counting as soon as the limit is exceeded.
    (3..=4096)
        .contains(&s.encode_utf16().take(4097).count())
        .then_some(s)
}

fn base64_preview(s: &str) -> Option<(Codec, String)> {
    if s.len() < 8 {
        return None;
    }
    let codec = if s.contains(['-', '_']) {
        Codec::Base64Url
    } else {
        Codec::Base64
    };
    let decoded = codec.decode(s)?;
    (!decoded.is_empty()
        && decoded
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')))
    .then_some((codec, decoded))
}

/// The hover tip decodes one layer. Unlike the form decoder in the editable
/// Selection widget, the legacy tip keeps literal plus signs.
pub fn hover_decode(selection: &str) -> Option<String> {
    let s = selection_sample(selection)?;
    if has_percent_escape(s) {
        let decoded = if s.contains('+') {
            url_text(&s.replace('+', "%2B"))
        } else {
            url_text(s)
        };
        return Some(decoded.unwrap_or_else(|| convert::url_decode(s)));
    }
    if s.contains('&')
        && s.contains(';')
        && let Some(decoded) = Codec::Html.decode(s)
    {
        return Some(decoded);
    }
    base64_preview(s).map(|(_, decoded)| decoded)
}

fn has_percent_escape(s: &str) -> bool {
    s.as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && w[1..].iter().all(u8::is_ascii_hexdigit))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Url,
    Html,
    Base64,
    Base64Url,
}
impl std::fmt::Display for Codec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Url => "URL encoding",
            Self::Html => "HTML encoding",
            Self::Base64 => "Base64",
            Self::Base64Url => "Base64 URL",
        })
    }
}

impl Codec {
    pub fn detect(input: &str) -> Self {
        let Some(s) = selection_sample(input) else {
            return Self::Url;
        };
        if let Some((codec, _)) = base64_preview(s) {
            return codec;
        }
        if !has_percent_escape(s)
            && s.contains('&')
            && s.contains(';')
            && Self::Html.decode(s).is_some()
        {
            return Self::Html;
        }
        Self::Url
    }

    pub fn decode(self, text: &str) -> Option<String> {
        let value = match self {
            Self::Url => {
                url_text(text).unwrap_or_else(|| convert::url_decode(&text.replace('+', " ")))
            }
            Self::Html => html_escape::decode_html_entities(text).into_owned(),
            Self::Base64 | Self::Base64Url => {
                let engine = match (self == Self::Base64Url, text.ends_with('=')) {
                    (true, true) => URL_SAFE,
                    (true, false) => URL_SAFE_NO_PAD,
                    (false, true) => STANDARD,
                    (false, false) => STANDARD_NO_PAD,
                };
                let bytes = engine.decode(text).ok()?;
                String::from_utf8(bytes).ok()?
            }
        };
        (value != text).then_some(value)
    }

    pub fn encode(self, text: &str) -> String {
        match self {
            Self::Url => convert::url_encode_key(text),
            Self::Html => convert::html_encode_key(text),
            Self::Base64 => STANDARD.encode(text),
            Self::Base64Url => URL_SAFE_NO_PAD.encode(text),
        }
    }
}

/// Match the original automatic preview depth. A user can still add steps by hand.
pub fn selection_chain(input: &str) -> Vec<Codec> {
    let mut steps = Vec::new();
    let mut value = std::borrow::Cow::Borrowed(input);
    while steps.len() < 4 {
        let codec = Codec::detect(&value);
        let Some(next) = codec.decode(&value) else {
            break;
        };
        steps.push(codec);
        value = std::borrow::Cow::Owned(next);
    }
    if steps.is_empty() {
        steps.push(Codec::Url);
    }
    steps
}

pub fn encode_selection(steps: &[Codec], text: String) -> String {
    steps.iter().rev().fold(text, |value, c| c.encode(&value))
}
