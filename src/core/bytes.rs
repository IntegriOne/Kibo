//! Raw byte utilities from core.Bytes.

pub const CRLF: &[u8; 2] = b"\r\n";
pub const CRLF2: &[u8; 4] = b"\r\n\r\n";

fn find(
    data: &[u8],
    pattern: &[u8],
    from: isize,
    matches: impl Fn(&[u8], &[u8]) -> bool,
) -> Option<usize> {
    if pattern.is_empty() {
        return None;
    }
    let start = from.max(0) as usize;
    data.get(start..)?
        .windows(pattern.len())
        .position(|window| matches(window, pattern))
        .map(|i| start + i)
}

pub fn index_of(data: &[u8], pattern: &[u8]) -> Option<usize> {
    index_of_from(data, pattern, 0)
}

pub fn index_of_from(data: &[u8], pattern: &[u8], from: isize) -> Option<usize> {
    find(data, pattern, from, |a, b| a == b)
}

pub fn index_of_ignore_case(data: &[u8], pattern: &[u8], from: isize) -> Option<usize> {
    find(data, pattern, from, <[u8]>::eq_ignore_ascii_case)
}

pub fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// Clamp both endpoints and return an empty slice for a reversed range.
pub fn slice(data: &[u8], from: isize, to: isize) -> &[u8] {
    let clamp = |v: isize| (v.max(0) as usize).min(data.len());
    let start = clamp(from);
    &data[start..clamp(to).max(start)]
}

/// One Unicode scalar per input byte, including bytes in the C1 control range.
pub fn latin1(data: &[u8]) -> String {
    data.iter().copied().map(char::from).collect()
}

/// Match the original ISO-8859-1 replacement for characters outside Latin-1.
pub fn bytes(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect()
}

pub fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
}

pub fn is_printable_text(data: &[u8], limit: usize) -> bool {
    data.iter()
        .take(limit)
        .all(|&b| matches!(b, b'\t' | b'\n' | b'\r' | 32..=126))
}

pub fn to_hex(data: &[u8]) -> String {
    hex::encode(data)
}

/// Encoding used to store captured bytes in a project's text field.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum PayloadEncoding {
    #[default]
    Utf8,
    Latin1,
    Base64,
}

impl PayloadEncoding {
    pub fn is_utf8(&self) -> bool {
        *self == Self::Utf8
    }

    pub fn decode(bytes: Vec<u8>) -> (String, Self) {
        match String::from_utf8(bytes) {
            Ok(text) => (text, Self::Utf8),
            Err(error) => (crate::core::bytes::latin1(error.as_bytes()), Self::Latin1),
        }
    }

    /// Recover captured bytes before opening a text draft. Use UTF-8 only if
    /// it round-trips, otherwise keep the reversible byte-per-character view.
    pub fn editor_copy(self, raw: &str) -> (String, Self) {
        if self == Self::Utf8 || (self == Self::Latin1 && raw.is_ascii()) {
            return (raw.to_owned(), Self::Utf8);
        }
        Self::decode(self.bytes(raw).into_owned())
    }

    /// Count the stored bytes without copying the message for each table row.
    pub fn byte_len(self, text: &str) -> usize {
        match self {
            Self::Latin1 if text.chars().all(|ch| ch <= '\u{ff}') => text.chars().count(),
            Self::Base64 => self.bytes(text).len(),
            _ => text.len(),
        }
    }

    pub fn bytes(self, text: &str) -> std::borrow::Cow<'_, [u8]> {
        match self {
            Self::Latin1 if text.chars().all(|ch| ch <= '\u{ff}') => {
                crate::core::bytes::bytes(text).into()
            }
            Self::Base64 => {
                use base64::{Engine, prelude::BASE64_STANDARD};
                BASE64_STANDARD
                    .decode(text)
                    .map(std::borrow::Cow::Owned)
                    .unwrap_or_else(|_| text.as_bytes().into())
            }
            _ => text.as_bytes().into(),
        }
    }
}
