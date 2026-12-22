//! Shared message decoding from script.api.Messages.
use crate::core::{bytes, http_message::HttpMessage};
use encoding_rs::{Encoding, UTF_8};

pub fn headers(message: &HttpMessage) -> Vec<String> {
    message.header_lines()
}

enum Charset {
    Latin1,
    Ascii,
    Utf16 { little: bool, bom: bool },
    Other(&'static Encoding),
}
fn charset(label: &str) -> Charset {
    known_charset(label).unwrap_or(Charset::Other(UTF_8))
}

fn known_charset(label: &str) -> Option<Charset> {
    let label = label.trim().to_ascii_lowercase();
    Some(match label.as_str() {
        "iso-8859-1" | "iso_8859-1" | "iso8859_1" | "iso8859-1" | "latin1" | "latin-1" => {
            Charset::Latin1
        }
        "ascii" | "us-ascii" => Charset::Ascii,
        "utf-16" | "utf16" => Charset::Utf16 {
            little: false,
            bom: true,
        },
        "utf-16le" | "utf_16le" => Charset::Utf16 {
            little: true,
            bom: false,
        },
        "utf-16be" | "utf_16be" => Charset::Utf16 {
            little: false,
            bom: false,
        },
        _ => Charset::Other(Encoding::for_label(label.as_bytes())?),
    })
}

/// Decode the editor's one-character-per-byte representation only if all
/// bytes are valid. A bad declaration must leave the original view intact.
pub fn decode_editor_text(stored: &str, label: &str) -> Option<String> {
    let charset = known_charset(label)?;
    if matches!(charset, Charset::Latin1 | Charset::Ascii)
        || !stored.chars().all(|ch| ch <= '\u{ff}')
    {
        return None;
    }
    let data = bytes::bytes(stored);
    let (codec, input) = match charset {
        Charset::Utf16 { little, bom } => utf16_input(&data, little, bom),
        Charset::Other(codec) => (codec, data.as_slice()),
        _ => return None,
    };
    let text = codec.decode_without_bom_handling_and_without_replacement(input)?;
    (text != stored).then(|| text.into_owned())
}

/// A reversible conversion between an HTTP entity's stored bytes and editable
/// Unicode text. Keep the byte order of a generic UTF-16 declaration on save.
#[derive(Clone)]
pub struct EditorCharset {
    label: String,
    bom: &'static [u8],
}

impl EditorCharset {
    /// Select a codec for newly entered text. Existing UTF-16 data goes through
    /// open() instead so its original byte order and BOM survive a round trip.
    pub fn for_text(label: &str) -> Option<Self> {
        known_charset(label)?;
        Some(Self {
            label: label.trim().to_owned(),
            bom: &[],
        })
    }

    pub fn latin1() -> Self {
        Self {
            label: "ISO-8859-1".into(),
            bom: &[],
        }
    }

    pub fn open(stored: &str, label: &str) -> Option<(Self, String)> {
        let charset = known_charset(label)?;
        let bytes = bytes::bytes(stored);
        let (label, bom): (&str, &'static [u8]) = match charset {
            Charset::Utf16 { bom: true, .. } if bytes.starts_with(&[0xff, 0xfe]) => {
                ("UTF-16LE", &[0xff, 0xfe])
            }
            Charset::Utf16 { bom: true, .. } if bytes.starts_with(&[0xfe, 0xff]) => {
                ("UTF-16BE", &[0xfe, 0xff])
            }
            Charset::Utf16 { bom: true, .. } => ("UTF-16BE", &[]),
            _ => (label, &[]),
        };
        let codec = Self {
            label: label.to_owned(),
            bom,
        };
        let text = decode_text(bytes.get(bom.len()..)?, label);
        // This also rejects malformed sequences, lossy aliases and strings
        // that were not a one-character-per-byte representation to begin with.
        (codec.store(&text)? == stored).then_some((codec, text))
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn store(&self, text: &str) -> Option<String> {
        if self.label.eq_ignore_ascii_case("iso-8859-1") {
            return text
                .chars()
                .all(|ch| ch <= '\u{ff}')
                .then(|| text.to_owned());
        }
        if self.label.eq_ignore_ascii_case("utf-8") || self.label.eq_ignore_ascii_case("utf8") {
            return Some(bytes::latin1(text.as_bytes()));
        }
        let encoded = encode_text(text, &self.label);
        if decode_text(&encoded, &self.label) != text {
            return None;
        }
        let mut stored = bytes::latin1(self.bom);
        stored.push_str(&bytes::latin1(&encoded));
        Some(stored)
    }
}

fn utf16_input(data: &[u8], little: bool, bom: bool) -> (&'static Encoding, &[u8]) {
    use encoding_rs::{UTF_16BE, UTF_16LE};
    match data {
        [0xff, 0xfe, rest @ ..] if bom => (UTF_16LE, rest),
        [0xfe, 0xff, rest @ ..] if bom => (UTF_16BE, rest),
        _ if little => (UTF_16LE, data),
        _ => (UTF_16BE, data),
    }
}

pub fn body_text(message: &HttpMessage) -> String {
    decode_text(message.body(), &message.charset_name())
}

/// Decode bytes using an HTTP charset label, with UTF-8 as the fallback.
pub fn decode_text(body: &[u8], label: &str) -> String {
    match charset(label) {
        Charset::Latin1 => bytes::latin1(body),
        Charset::Ascii => body
            .iter()
            .map(|&b| {
                if b.is_ascii() {
                    char::from(b)
                } else {
                    char::REPLACEMENT_CHARACTER
                }
            })
            .collect(),
        Charset::Utf16 { little, bom } => {
            let (codec, data) = utf16_input(body, little, bom);
            codec.decode_without_bom_handling(data).0.into_owned()
        }
        Charset::Other(codec) => codec.decode_without_bom_handling(body).0.into_owned(),
    }
}

pub fn encode_body(message: &HttpMessage, text: &str) -> Vec<u8> {
    encode_text(text, &message.charset_name())
}

/// A selection can cross the empty line between the HTTP head and entity.
/// Only the entity follows Content-Type. Preserve the head's byte mapping.
pub fn encode_http_selection(
    head: &str,
    body: &str,
    encoding: bytes::PayloadEncoding,
    body_charset: Option<&str>,
) -> Vec<u8> {
    let mut out = match encoding {
        bytes::PayloadEncoding::Latin1 => encoding.bytes(head).into_owned(),
        _ => head.as_bytes().to_vec(),
    };
    if !body.is_empty() {
        match body_charset {
            Some(label) => out.extend(encode_text(body, label)),
            None => out.extend_from_slice(body.as_bytes()),
        }
    }
    out
}

/// Encode text using an HTTP charset label, with UTF-8 as the fallback.
pub fn encode_text(text: &str, label: &str) -> Vec<u8> {
    match charset(label) {
        Charset::Latin1 => bytes::bytes(text),
        Charset::Ascii => text
            .chars()
            .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
            .collect(),
        Charset::Utf16 { little, bom } => {
            let mut out = Vec::new();
            if bom && !text.is_empty() {
                out.extend([0xfe, 0xff]);
            }
            for unit in text.encode_utf16() {
                out.extend(if little {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                });
            }
            out
        }
        Charset::Other(codec) => {
            let (encoded, _, lossy) = codec.encode(text);
            if !lossy {
                return encoded.into_owned();
            }
            // The original implementation replaces unmappable characters with '?' instead of an HTML entity.
            let mut out = Vec::new();
            let mut buf = [0; 4];
            for ch in text.chars() {
                let (value, _, unmapped) = codec.encode(ch.encode_utf8(&mut buf));
                if unmapped {
                    out.push(b'?');
                } else {
                    out.extend_from_slice(&value);
                }
            }
            out
        }
    }
}
