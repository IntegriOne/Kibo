//! Single-layer detection on raw bytes, in legacy Decoder priority order.
use super::{
    Codec, LIMIT, codec_error,
    transforms::{Failure, Transforms, whitespace},
};
use crate::Result;

fn has_entity(data: &[u8]) -> bool {
    data.iter().enumerate().any(|(i, &byte)| {
        if byte != b'&' {
            return false;
        }
        let tail = &data[i + 1..data.len().min(i + 13)];
        let Some(end) = tail.iter().position(|&b| b == b';') else {
            return false;
        };
        match &tail[..end] {
            [b'#', b'x' | b'X', digits @ ..] => {
                !digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit)
            }
            [b'#', digits @ ..] => !digits.is_empty() && digits.iter().all(u8::is_ascii_digit),
            name => (2..=10).contains(&name.len()) && name.iter().all(u8::is_ascii_alphabetic),
        }
    })
}

type Detection = std::result::Result<Option<(Codec, Vec<u8>)>, Failure>;

fn has_unicode_or_hex_escape(data: &[u8]) -> bool {
    let mut i = 0;
    while i + 3 < data.len() {
        if data[i] == b'\\' {
            if data[i + 1] == b'x'
                && data[i + 2].is_ascii_hexdigit()
                && data[i + 3].is_ascii_hexdigit()
            {
                return true;
            }
            if data[i + 1] == b'u'
                && i + 5 < data.len()
                && data[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit)
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_grouped_bits(data: &[u8]) -> bool {
    let mut saw_group = false;
    let mut saw_sep = false;
    for part in data.split(|&b| whitespace(b)) {
        if part.is_empty() {
            saw_sep = true;
            continue;
        }
        if part.len() != 8 || !part.iter().all(|&b| b == b'0' || b == b'1') {
            return false;
        }
        if saw_group {
            saw_sep = true;
        }
        saw_group = true;
    }
    saw_group && (saw_sep || data.iter().filter(|&&b| !whitespace(b)).count() >= 16)
}

fn looks_like_base32(data: &[u8]) -> bool {
    let mut count = 0usize;
    let mut has_signal = false;
    for &b in data.iter().filter(|&&b| !whitespace(b)) {
        count += 1;
        if b == b'=' || (b'2'..=b'7').contains(&b) {
            has_signal = true;
        }
        if !matches!(b, b'A'..=b'Z' | b'2'..=b'7' | b'=') {
            return false;
        }
    }
    has_signal && count >= 8 && count.is_multiple_of(8)
}

fn looks_like_quoted_printable(data: &[u8]) -> bool {
    data.windows(3).any(|w| {
        w[0] == b'='
            && (w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit())
            && !w[1].is_ascii_lowercase()
            && !w[2].is_ascii_lowercase()
    })
}

impl Transforms {
    /// The original implementation permits unpadded groups of four even if they resemble a word.
    pub(super) fn detect(&self, data: &[u8]) -> Detection {
        self.detect_layer(data, true)
    }

    fn detect_layer(&self, data: &[u8], allow_ambiguous: bool) -> Detection {
        if data.len() > LIMIT {
            return Err(Failure::Invalid("Decoder input exceeds 4 MiB".into()));
        }
        let decode = |codec: Codec| self.decode(codec.name(), data);
        if data.starts_with(&[31, 139]) {
            let bytes = decode(Codec::Gzip)?;
            return Ok((bytes != data).then_some((Codec::Gzip, bytes)));
        }
        if data.len() >= 2
            && data[0] == 0x78
            && matches!(data[1], 0x01 | 0x5E | 0x9C | 0xDA)
            && let Ok(bytes) = decode(Codec::Deflate)
            && bytes != data
        {
            return Ok(Some((Codec::Deflate, bytes)));
        }
        if data
            .windows(3)
            .any(|w| w[0] == b'%' && w[1..].iter().all(u8::is_ascii_hexdigit))
        {
            return Ok(Some((Codec::Url, decode(Codec::Url)?)));
        }
        if has_unicode_or_hex_escape(data) {
            let codec = if data
                .windows(6)
                .any(|w| w[0] == b'\\' && w[1] == b'u' && w[2..].iter().all(u8::is_ascii_hexdigit))
            {
                Codec::UnicodeEscape
            } else {
                Codec::HexEscape
            };
            if let Ok(bytes) = decode(codec)
                && bytes != data
            {
                return Ok(Some((codec, bytes)));
            }
        }
        if has_entity(data) {
            let bytes = decode(Codec::Html)?;
            if bytes != data {
                return Ok(Some((Codec::Html, bytes)));
            }
        }
        if !allow_ambiguous
            && is_grouped_bits(data)
            && let Ok(bytes) = decode(Codec::Binary)
            && bytes != data
        {
            return Ok(Some((Codec::Binary, bytes)));
        }
        if !allow_ambiguous
            && looks_like_base32(data)
            && data.iter().rev().take_while(|&&b| b == b'=').count() >= 3
            && let Ok(bytes) = decode(Codec::Base32)
            && bytes != data
            && crate::core::bytes::is_printable_text(&bytes, bytes.len())
        {
            return Ok(Some((Codec::Base32, bytes)));
        }
        let mut count = 0;
        let mut signal = false;
        let mut valid = true;
        for &b in data.iter().filter(|&&b| !whitespace(b)) {
            count += 1;
            signal |= matches!(b, b'+' | b'/' | b'=' | b'_');
            if !b.is_ascii_alphanumeric() && !matches!(b, b'+' | b'/' | b'-' | b'_' | b'=') {
                valid = false;
                break;
            }
        }
        if valid && count > 0 && count % 4 == 0 {
            let bytes = decode(Codec::Base64)?;
            if bytes != data
                && (allow_ambiguous
                    || signal
                    || crate::core::bytes::is_printable_text(&bytes, bytes.len()))
            {
                return Ok(Some((Codec::Base64, bytes)));
            }
        }
        if !allow_ambiguous
            && looks_like_base32(data)
            && let Ok(bytes) = decode(Codec::Base32)
            && bytes != data
            && crate::core::bytes::is_printable_text(&bytes, bytes.len())
        {
            return Ok(Some((Codec::Base32, bytes)));
        }
        if !allow_ambiguous
            && looks_like_quoted_printable(data)
            && let Ok(bytes) = decode(Codec::QuotedPrintable)
            && bytes != data
            && crate::core::bytes::is_printable_text(&bytes, bytes.len())
        {
            return Ok(Some((Codec::QuotedPrintable, bytes)));
        }
        if !data.is_empty()
            && data.len().is_multiple_of(2)
            && data.iter().all(u8::is_ascii_hexdigit)
        {
            return Ok(Some((Codec::Hex, decode(Codec::Hex)?)));
        }
        Ok(None)
    }
}

/// Decode one recognizable layer. Avoid interpreting ordinary words as Base64.
///
/// # Errors
/// Returns the underlying codec error for a malformed or oversized layer.
pub fn smart_decode(input: &[u8]) -> Result<Option<(Codec, Vec<u8>)>> {
    Transforms::default()
        .detect_layer(input, false)
        .map_err(codec_error)
}
