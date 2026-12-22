//! Byte transformations for decoder.Transforms. Text views use Latin-1.
use super::{LIMIT, brotli_encoder};
use base64::{
    Engine, alphabet,
    engine::general_purpose::{GeneralPurpose, STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use flate2::{
    Compression, Decompress, FlushDecompress, Status,
    read::{DeflateEncoder, GzEncoder, MultiGzDecoder, ZlibEncoder},
};
use sha2::Digest;
use std::{
    collections::HashMap,
    fmt,
    io::{self, Read, Write},
    sync::LazyLock,
};

static BASE64_LENIENT: LazyLock<GeneralPurpose> = LazyLock::new(|| {
    GeneralPurpose::new(
        &alphabet::STANDARD,
        base64::engine::general_purpose::PAD.with_decode_allow_trailing_bits(true),
    )
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Kind {
    Decode,
    Encode,
    Hash,
}
pub const TRANSFORMS: &[&str] = &[
    "plain",
    "url",
    "html",
    "base64",
    "base64url",
    "base32",
    "base32hex",
    "base58",
    "ascii85",
    "quoted-printable",
    "unicode escape",
    "hex escape",
    "json string",
    "ascii hex",
    "hex",
    "octal",
    "decimal",
    "binary",
    "rot13",
    "rot47",
    "reverse",
    "gzip",
    "deflate",
    "raw deflate",
    "brotli",
    "lz4",
    "lzw",
];
/// All operations available in the Decoder panel's `Decode as ...` picker.
pub const DECODE_PANEL_ITEMS: &[&str] = &[
    "plain",
    "url",
    "url escapes",
    "form urlencoded",
    "jwt",
    "unix timestamp",
    "html",
    "base64",
    "base64url",
    "base32",
    "base32hex",
    "base58",
    "ascii85",
    "quoted-printable",
    "unicode escape",
    "hex escape",
    "json string",
    "ascii hex",
    "hex",
    "octal",
    "decimal",
    "binary",
    "rot13",
    "rot47",
    "reverse",
    "gzip",
    "deflate",
    "raw deflate",
    "brotli",
    "lz4",
    "lzw",
];
/// All operations available in the Decoder panel's `Encode as ...` picker.
pub const ENCODE_PANEL_ITEMS: &[&str] = &[
    "plain",
    "url",
    "url key",
    "url all",
    "url double",
    "url key (Unicode)",
    "url all (Unicode)",
    "html",
    "html key",
    "html decimal",
    "html hex",
    "base64",
    "base64 (no pad)",
    "base64url",
    "powershell b64",
    "base32",
    "base32hex",
    "base58",
    "ascii85",
    "quoted-printable",
    "unicode escape",
    "unicode all",
    "hex escape",
    "json string",
    "sql char",
    "ascii hex",
    "hex",
    "octal",
    "decimal",
    "binary",
    "rot13",
    "rot47",
    "reverse",
    "gzip",
    "deflate",
    "raw deflate",
    "brotli",
    "lz4",
    "lzw",
];
pub const HASHES: &[&str] = &[
    "MD2",
    "MD5",
    "SHA-1",
    "SHA-224",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHA-512/224",
    "SHA-512/256",
    "SHA3-224",
    "SHA3-256",
    "SHA3-384",
    "SHA3-512",
    "CRC32",
    "Adler-32",
    "FNV-1a-32",
    "FNV-1a-64",
];
impl Kind {
    pub fn prompt(self) -> &'static str {
        match self {
            Self::Decode => "Decode as ...",
            Self::Encode => "Encode as ...",
            Self::Hash => "Hash ...",
        }
    }
    /// Additional formats for in-place edits, separate from the reversible panel list.
    pub fn selection_extras(self) -> &'static [&'static str] {
        match self {
            Self::Decode => &["url escapes", "jwt", "unix timestamp", "form urlencoded"],
            Self::Encode => &[
                "url key",
                "url all",
                "url double",
                "url key (Unicode)",
                "url all (Unicode)",
                "html key",
                "html decimal",
                "html hex",
                "base64 (no pad)",
                "unicode all",
                "sql char",
                "powershell b64",
            ],
            Self::Hash => &[],
        }
    }
    pub fn items(self) -> &'static [&'static str] {
        if self == Self::Hash {
            HASHES
        } else {
            TRANSFORMS
        }
    }
    /// Full zero-allocation list shown in Decoder panels and selection menus,
    /// including pentest extras (`jwt`, `unix timestamp`, `sql char`, etc.).
    #[inline]
    pub fn panel_items(self) -> &'static [&'static str] {
        match self {
            Self::Decode => DECODE_PANEL_ITEMS,
            Self::Encode => ENCODE_PANEL_ITEMS,
            Self::Hash => HASHES,
        }
    }
    /// Resolve a canonical static operation name for this [`Kind`].
    #[inline]
    pub fn find_op(self, name: &str) -> Option<&'static str> {
        self.panel_items().iter().copied().find(|&item| item == name)
    }
}

#[derive(Debug)]
pub enum Failure {
    Invalid(String),
    Limit(usize),
    Stream(io::Error),
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(s) => f.write_str(s),
            Self::Limit(bytes) => write!(f, "decompressed data exceeds the {bytes} byte limit"),
            Self::Stream(e) => write!(f, "{e}"),
        }
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Stream(error) => Some(error),
            Self::Invalid(_) | Self::Limit(_) => None,
        }
    }
}
impl From<io::Error> for Failure {
    fn from(err: io::Error) -> Self {
        Self::Stream(err)
    }
}
type Output = Result<Vec<u8>, Failure>;
use Failure::Invalid;

/// Set an explicit limit from settings, or use the memory-based legacy default.
pub fn unpack_limit(configured: usize, memory_budget: usize) -> usize {
    if configured > 0 {
        configured.min(i32::MAX as usize)
    } else {
        (memory_budget / 8).clamp(16 << 20, 512 << 20)
    }
}
#[derive(Debug, Clone, Copy)]
pub struct Transforms {
    /// Optional stricter decompressed byte budget, capped at the Decoder limit.
    pub limit: usize,
}
impl Default for Transforms {
    fn default() -> Self {
        Self { limit: LIMIT }
    }
}
impl Transforms {
    pub fn apply(&self, kind: Kind, name: &str, data: &[u8]) -> Output {
        let name = name.trim();
        match kind {
            Kind::Decode => self.decode(name, data),
            Kind::Encode => encode(name, data),
            Kind::Hash => digest(name, data),
        }
    }
    pub fn decode(&self, name: &str, data: &[u8]) -> Output {
        match name.trim() {
            "plain" => Ok(data.to_vec()),
            "url" => url_decode(data, false),
            "url escapes" => url_decode(data, true),
            "form urlencoded" => form_urlencoded_decode(data),
            "jwt" => jwt_decode(data),
            "unix timestamp" => unix_timestamp_decode(data),
            "html" => html_decode(data),
            "base64" | "base64url" | "base64 (no pad)" => base64_decode(data),
            "base32" => base32_decode(data, BASE32_STD),
            "base32hex" => base32_decode(data, BASE32_HEX),
            "base58" => base58_decode(data),
            "ascii85" => ascii85_decode(data),
            "quoted-printable" => quoted_printable_decode(data),
            "unicode escape" | "unicode all" => escape_decode(data, false),
            "hex escape" => hex_escape_decode(data),
            "json string" => escape_decode(data, true),
            "ascii hex" | "hex" => from_base(data, 16, 2),
            "octal" => from_base(data, 8, 3),
            "decimal" => decimal_decode(data),
            "binary" => from_base(data, 2, 8),
            "rot13" => Ok(rot13(data)),
            "rot47" => Ok(rot47(data)),
            "reverse" => Ok(data.iter().rev().copied().collect()),
            "gzip" => self.read_limited(MultiGzDecoder::new(data)),
            "deflate" => match self.inflate(data, true) {
                Err(Failure::Invalid(_)) => self.inflate(data, false),
                other => other,
            },
            "raw deflate" => self.inflate(data, false),
            // The reader accepts the large-window extension by default. Its
            // reserved first octet is outside standard Brotli (RFC 7932).
            "brotli" if data.first() == Some(&0x11) => {
                Err(Invalid("large-window Brotli is not supported".into()))
            }
            "brotli" => self
                .read_limited(brotli::Decompressor::new(data, 8192))
                .map_err(|e| match e {
                    Failure::Stream(_) => Invalid("invalid brotli data".into()),
                    other => other,
                }),
            "lz4" => lz4_decode(data, self.limit.min(LIMIT)),
            "lzw" => lzw_decode(data, self.limit.min(LIMIT)),
            _ => Err(Invalid(format!("unknown decoder {name}"))),
        }
    }

    fn read_limited(&self, mut reader: impl Read) -> Output {
        let limit = self.limit.min(LIMIT);
        let mut out = Vec::new();
        let mut chunk = [0; 8192];
        loop {
            // Probe one extra byte at the boundary. Never append it to the result.
            let remaining = limit - out.len();
            let size = chunk.len().min(remaining + 1);
            match reader.read(&mut chunk[..size]) {
                Ok(0) => return Ok(out),
                Ok(n) if n > remaining => return Err(Failure::Limit(limit)),
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
    fn inflate(&self, data: &[u8], wrapped: bool) -> Output {
        let limit = self.limit.min(LIMIT);
        let invalid = || Invalid("invalid deflate data".into());
        let mut decoder = Decompress::new(wrapped);
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let offset = usize::try_from(decoder.total_in())
                .map_err(|_| Invalid("deflate input offset overflow".into()))?;
            let previous = usize::try_from(decoder.total_out())
                .map_err(|_| Failure::Limit(limit))?;
            let size = buf.len().min((limit.saturating_sub(previous)).saturating_add(1));
            let input_slice = data.get(offset..).ok_or_else(invalid)?;
            let status = decoder
                .decompress(input_slice, &mut buf[..size], FlushDecompress::None)
                .map_err(|_| invalid())?;
            let total = usize::try_from(decoder.total_out()).map_err(|_| Failure::Limit(limit))?;
            if total > limit {
                return Err(Failure::Limit(limit));
            }
            out.extend_from_slice(&buf[..total.saturating_sub(previous)]);
            if status == Status::StreamEnd {
                return Ok(out);
            }
            let new_offset = usize::try_from(decoder.total_in())
                .map_err(|_| Invalid("deflate input offset overflow".into()))?;
            if offset == new_offset && previous == total {
                return Err(invalid());
            }
        }
    }

    /// Only suggest one layer, in the original precedence order. A malformed or
    /// oversized stream does not count as a successful guess.
    pub fn guess(&self, data: &[u8]) -> Option<&'static str> {
        self.detect(data)
            .ok()
            .flatten()
            .map(|(codec, _)| codec.name())
    }
}
fn digest(name: &str, data: &[u8]) -> Output {
    Ok(match name.to_ascii_uppercase().as_str() {
        "MD2" => md2::Md2::digest(data).to_vec(),
        "MD5" => md5::Md5::digest(data).to_vec(),
        "SHA-1" | "SHA1" | "SHA" => sha1::Sha1::digest(data).to_vec(),
        "SHA-224" => sha2::Sha224::digest(data).to_vec(),
        "SHA-256" => sha2::Sha256::digest(data).to_vec(),
        "SHA-384" => sha2::Sha384::digest(data).to_vec(),
        "SHA-512" => sha2::Sha512::digest(data).to_vec(),
        "SHA-512/224" => sha2::Sha512_224::digest(data).to_vec(),
        "SHA-512/256" => sha2::Sha512_256::digest(data).to_vec(),
        "SHA3-224" => sha3::Sha3_224::digest(data).to_vec(),
        "SHA3-256" => sha3::Sha3_256::digest(data).to_vec(),
        "SHA3-384" => sha3::Sha3_384::digest(data).to_vec(),
        "SHA3-512" => sha3::Sha3_512::digest(data).to_vec(),
        "CRC32" => crc32_ieee(data).to_be_bytes().to_vec(),
        "ADLER-32" | "ADLER32" => adler32(data).to_be_bytes().to_vec(),
        "FNV-1A-32" => fnv1a_32(data).to_be_bytes().to_vec(),
        "FNV-1A-64" => fnv1a_64(data).to_be_bytes().to_vec(),
        _ => return Err(Invalid(format!("unknown digest {name}"))),
    })
}
pub fn encode(name: &str, data: &[u8]) -> Output {
    let mut out = Vec::new();
    match name {
        "url" => {
            out.reserve(data.len());
            for &b in data {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    out.push(b);
                } else {
                    write!(out, "%{b:02X}")?;
                }
            }
        }
        "url double" => {
            let first = encode("url", data)?;
            return encode("url", &first);
        }
        "html" | "html key" => {
            out.reserve(data.len());
            for &b in data {
                match b {
                    b'&' => out.extend_from_slice(b"&amp;"),
                    b'<' => out.extend_from_slice(b"&lt;"),
                    b'>' => out.extend_from_slice(b"&gt;"),
                    b'"' => out.extend_from_slice(b"&quot;"),
                    b'\'' => out.extend_from_slice(b"&#39;"),
                    9 | 10 | 13 | 32..=126 => out.push(b),
                    _ if name == "html key" => out.push(b),
                    _ => write!(out, "&#{b};")?,
                }
            }
        }
        "base64" => out = STANDARD.encode(data).into_bytes(),
        "base64 (no pad)" => out = STANDARD_NO_PAD.encode(data).into_bytes(),
        "base64url" => out = URL_SAFE_NO_PAD.encode(data).into_bytes(),
        "powershell b64" => {
            let mut utf16le = Vec::with_capacity(data.len().saturating_mul(2));
            for &b in data {
                utf16le.extend_from_slice(&u16::from(b).to_le_bytes());
            }
            out = STANDARD.encode(utf16le).into_bytes();
        }
        "base32" => out = base32_encode(data, BASE32_STD),
        "base32hex" => out = base32_encode(data, BASE32_HEX),
        "base58" => out = base58_encode(data),
        "ascii85" => out = ascii85_encode(data),
        "quoted-printable" => out = quoted_printable_encode(data),
        "unicode escape" => out = unicode_escape_encode(data, false),
        "unicode all" => out = unicode_escape_encode(data, true),
        "hex escape" => {
            out.reserve(data.len().saturating_mul(4));
            for &b in data {
                write!(out, "\\x{b:02x}")?;
            }
        }
        "json string" => out = json_string_encode(data),
        "sql char" => {
            out.reserve(data.len().saturating_mul(4).saturating_add(6));
            out.extend_from_slice(b"CHAR(");
            for (i, &b) in data.iter().enumerate() {
                if i != 0 {
                    out.push(b',');
                }
                write!(out, "{b}")?;
            }
            out.push(b')');
        }
        "url key" | "url all" | "url key (Unicode)" | "url all (Unicode)" => {
            let key_only = name.starts_with("url key");
            let unicode = name.ends_with("(Unicode)");
            out.reserve(data.len().saturating_mul(3));
            for &b in data {
                if key_only
                    && (32..127).contains(&b)
                    && !crate::convert::URL_KEY_CHARS.contains(char::from(b))
                {
                    out.push(b);
                } else if unicode {
                    write!(out, "%u{b:04x}")?;
                } else {
                    write!(out, "%{b:02x}")?;
                }
            }
        }
        "html decimal" | "html hex" => {
            out.reserve(data.len().saturating_mul(5));
            for &b in data {
                if name == "html hex" {
                    write!(out, "&#x{b:x};")?;
                } else {
                    write!(out, "&#{b};")?;
                }
            }
        }
        "ascii hex" => out = hex::encode(data).into_bytes(),
        "hex" => out = spaced_hex(data).into_bytes(),
        "decimal" => {
            out.reserve(data.len().saturating_mul(4));
            for (i, &b) in data.iter().enumerate() {
                if i != 0 {
                    out.push(b' ');
                }
                write!(out, "{b}")?;
            }
        }
        "binary" | "octal" => {
            let stride = if name == "octal" { 4 } else { 9 };
            out.reserve(data.len().saturating_mul(stride));
            for (i, b) in data.iter().enumerate() {
                if i != 0 {
                    out.push(b' ');
                }
                if name == "octal" {
                    write!(out, "{b:03o}")?;
                } else {
                    write!(out, "{b:08b}")?;
                }
            }
        }
        "rot13" => out = rot13(data),
        "rot47" => out = rot47(data),
        "reverse" => out = data.iter().rev().copied().collect(),
        "gzip" => {
            GzEncoder::new(data, Compression::default()).read_to_end(&mut out)?;
        }
        "deflate" => {
            ZlibEncoder::new(data, Compression::default()).read_to_end(&mut out)?;
        }
        "raw deflate" => {
            DeflateEncoder::new(data, Compression::default()).read_to_end(&mut out)?;
        }
        "brotli" => out = brotli_encoder::encode(data),
        "lz4" => out = lz4_flex::block::compress_prepend_size(data),
        "lzw" => out = lzw_encode(data),
        "plain" => out.extend_from_slice(data),
        _ => return Err(Invalid(format!("unknown encoder {name}"))),
    }
    Ok(out)
}

pub(super) fn whitespace(b: u8) -> bool {
    matches!(b,9..=13|28..=32)
}
fn base64_decode(data: &[u8]) -> Output {
    let mut compact = Vec::with_capacity(data.len());
    for &b in data {
        match b {
            b'-' => compact.push(b'+'),
            b'_' => compact.push(b'/'),
            b'+' | b'/' | b'=' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => compact.push(b),
            _ if whitespace(b) => {}
            _ => {
                return Err(Invalid(format!(
                    "'{}' is not a base64 character",
                    char::from(b)
                )));
            }
        }
    }
    while compact.len() % 4 != 0 {
        compact.push(b'=');
    }
    BASE64_LENIENT
        .decode(compact)
        .map_err(|_| Invalid("not a whole number of base64 groups".into()))
}
fn nibble(b: u8) -> Option<u8> {
    char::from(b).to_digit(16).map(|n| n as u8)
}
fn escaped_unit(data: &[u8]) -> Option<u16> {
    let [b'%', b'u' | b'U', digits @ ..] = data else {
        return None;
    };
    digits
        .get(..4)?
        .iter()
        .try_fold(0u16, |code, &b| Some((code << 4) | u16::from(nibble(b)?)))
}

// The editor's escape mode accepts UTF-16 %u sequences and leaves '+' literal.
// Ordinary URL decoding handles form '+' and raw %HH bytes without UTF-8 conversion.
fn url_decode(data: &[u8], escapes: bool) -> Output {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'+' if !escapes => out.push(b' '),
            b'%' if escapes && matches!(data.get(i + 1), Some(b'u' | b'U')) => {
                let invalid = || Invalid(format!("invalid Unicode escape at offset {i}"));
                let unit = escaped_unit(&data[i..]).ok_or_else(invalid)?;
                let next = if (0xd800..=0xdbff).contains(&unit) {
                    let tail = data.get(i + 6..).ok_or_else(invalid)?;
                    Some(escaped_unit(tail).ok_or_else(invalid)?)
                } else {
                    None
                };
                let mut chars = char::decode_utf16(std::iter::once(unit).chain(next));
                let ch = chars.next().and_then(Result::ok).ok_or_else(invalid)?;
                if let Ok(byte) = u8::try_from(u32::from(ch)) {
                    out.push(byte);
                } else {
                    out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                }
                i += if next.is_some() { 11 } else { 5 };
            }
            b'%' => {
                if i + 2 >= data.len() {
                    return Err(Invalid(format!("truncated %-escape at offset {i}")));
                }
                let Some((hi, lo)) = nibble(data[i + 1]).zip(nibble(data[i + 2])) else {
                    return Err(Invalid(format!("invalid %-escape at offset {i}")));
                };
                out.push(hi << 4 | lo);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    Ok(out)
}

fn entity(body: &[u8]) -> Option<u32> {
    if let Some(num) = body.strip_prefix(b"#") {
        let (digits, radix) = match num {
            [b'x' | b'X', digits @ ..] => (digits, 16),
            _ => (num, 10),
        };
        let code = u32::from_str_radix(std::str::from_utf8(digits).ok()?, radix).ok()?;
        return Some(code);
    }
    Some(match body {
        b"amp" => 38,
        b"lt" => 60,
        b"gt" => 62,
        b"quot" => 34,
        b"apos" => 39,
        b"nbsp" => 160,
        b"copy" => 169,
        b"reg" => 174,
        b"trade" => 8482,
        b"hellip" => 8230,
        b"mdash" => 8212,
        b"ndash" => 8211,
        b"lsquo" => 8216,
        b"rsquo" => 8217,
        b"ldquo" => 8220,
        b"rdquo" => 8221,
        b"laquo" => 171,
        b"raquo" => 187,
        b"euro" => 8364,
        b"pound" => 163,
        b"cent" => 162,
        b"yen" => 165,
        b"sect" => 167,
        b"para" => 182,
        b"middot" => 183,
        b"bull" => 8226,
        b"dagger" => 8224,
        b"times" => 215,
        b"divide" => 247,
        b"deg" => 176,
        b"plusmn" => 177,
        b"micro" => 181,
        b"frac12" => 189,
        b"frac14" => 188,
        b"frac34" => 190,
        b"sup2" => 178,
        b"sup3" => 179,
        b"szlig" => 223,
        b"agrave" => 224,
        b"aacute" => 225,
        b"eacute" => 233,
        b"egrave" => 232,
        b"ccedil" => 231,
        b"ntilde" => 241,
        b"uuml" => 252,
        b"ouml" => 246,
        b"auml" => 228,
        b"euml" => 235,
        b"AMP" => 38,
        b"LT" => 60,
        b"GT" => 62,
        b"QUOT" => 34,
        b"COPY" => 169,
        b"REG" => 174,
        b"TRADE" => 8482,
        b"Dagger" => 8225,
        b"Agrave" => 192,
        b"Aacute" => 193,
        b"Eacute" => 201,
        b"Egrave" => 200,
        b"Ccedil" => 199,
        b"Ntilde" => 209,
        b"Uuml" => 220,
        b"Ouml" => 214,
        b"Auml" => 196,
        b"Euml" => 203,
        _ => return None,
    })
}
fn html_decode(data: &[u8]) -> Output {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'&' {
            let tail = &data[i + 1..data.len().min(i + 13)];
            if let Some(end) = tail.iter().position(|&b| b == b';')
                && let Some(cp) = entity(&tail[..end])
            {
                match cp {
                    0..=255 => out.push(cp as u8),
                    _ => {
                        let ch = char::from_u32(cp).ok_or_else(|| {
                            Invalid(format!("invalid HTML code point at offset {i}"))
                        })?;
                        out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                }
                i += end + 2;
                continue;
            }
        }
        out.push(data[i]);
        i += 1;
    }
    Ok(out)
}
fn from_base(mut data: &[u8], radix: u32, width: usize) -> Output {
    while data.first().is_some_and(|&b| b <= 32) {
        data = &data[1..];
    }
    while data.last().is_some_and(|&b| b <= 32) {
        data = &data[..data.len() - 1];
    }
    let parse = |part: &[u8]| {
        if part.len() > width {
            return Err(Invalid(format!(
                "group of {} digits exceeds {width} digits",
                part.len()
            )));
        }
        let text = std::str::from_utf8(part)
            .map_err(|_| Invalid(format!("invalid base {radix} group")))?;
        u8::from_str_radix(text, radix)
            .map_err(|_| Invalid(format!("'{text}' is not a valid base {radix} byte")))
    };
    if data.iter().any(|&b| whitespace(b)) {
        return data
            .split(|&b| matches!(b, 9..=13 | 32))
            .filter(|part| !part.is_empty())
            .map(parse)
            .collect();
    }
    if !data.len().is_multiple_of(width) {
        return Err(Invalid(format!(
            "expected a multiple of {width} digits, got {}",
            data.len()
        )));
    }
    data.chunks_exact(width).map(parse).collect()
}
pub fn spaced_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(data.len().saturating_mul(3));
    for &b in data {
        if !text.is_empty() {
            text.push(' ');
        }
        text.push(HEX[(b >> 4) as usize] as char);
        text.push(HEX[(b & 15) as usize] as char);
    }
    text
}
pub fn loose_hex(text: &str) -> Vec<u8> {
    let mut digits = text.bytes().filter_map(nibble);
    let mut out = Vec::new();
    while let (Some(hi), Some(lo)) = (digits.next(), digits.next()) {
        out.push(hi << 4 | lo);
    }
    out
}

// ---------------------------------------------------------------------------
// Extended pentest codecs & checksums (pure safe Rust, zero extra crates)
// ---------------------------------------------------------------------------

const BASE32_STD: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE32_HEX: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
const BASE58_BTC: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base32_encode(data: &[u8], alphabet: &[u8; 32]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(data.len().div_ceil(5).saturating_mul(8));
    let mut buffer: u64 = 0;
    let mut bits: usize = 0;
    for &b in data {
        buffer = (buffer << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(alphabet[((buffer >> bits) & 0x1F) as usize]);
        }
    }
    if bits > 0 {
        out.push(alphabet[((buffer << (5 - bits)) & 0x1F) as usize]);
    }
    while !out.len().is_multiple_of(8) {
        out.push(b'=');
    }
    out
}

fn base32_decode(data: &[u8], alphabet: &[u8; 32]) -> Output {
    let mut out = Vec::with_capacity(data.len().saturating_mul(5) / 8);
    let mut buffer: u64 = 0;
    let mut bits: usize = 0;
    let mut seen_pad = false;
    for &raw in data {
        if whitespace(raw) {
            continue;
        }
        if raw == b'=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return Err(Invalid("unexpected character after base32 padding".into()));
        }
        let upper = raw.to_ascii_uppercase();
        let Some(val) = alphabet.iter().position(|&c| c == upper) else {
            return Err(Invalid(format!(
                "'{}' is not a base32 character",
                char::from(raw)
            )));
        };
        buffer = (buffer << 5) | val as u64;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn base58_encode(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits = Vec::with_capacity(data.len().saturating_mul(138) / 100 + 1);
    for &b in &data[zeros..] {
        let mut carry = usize::from(b);
        for d in &mut digits {
            carry += usize::from(*d) * 256;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = Vec::with_capacity(zeros + digits.len());
    out.resize(zeros, BASE58_BTC[0]);
    for &d in digits.iter().rev() {
        out.push(BASE58_BTC[usize::from(d)]);
    }
    out
}

fn base58_decode(data: &[u8]) -> Output {
    let compact: Vec<u8> = data.iter().copied().filter(|&b| !whitespace(b)).collect();
    if compact.is_empty() {
        return Ok(Vec::new());
    }
    let zeros = compact.iter().take_while(|&&b| b == BASE58_BTC[0]).count();
    let mut bytes = Vec::with_capacity(compact.len());
    for &ch in &compact[zeros..] {
        let Some(val) = BASE58_BTC.iter().position(|&c| c == ch) else {
            return Err(Invalid(format!(
                "'{}' is not a base58 character",
                char::from(ch)
            )));
        };
        let mut carry = val;
        for b in &mut bytes {
            carry += usize::from(*b) * 58;
            *b = (carry & 0xFF) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xFF) as u8);
            carry >>= 8;
        }
    }
    let mut out = Vec::with_capacity(zeros + bytes.len());
    out.resize(zeros, 0);
    out.extend(bytes.into_iter().rev());
    Ok(out)
}

fn ascii85_encode(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(data.len().div_ceil(4).saturating_mul(5));
    for chunk in data.chunks(4) {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        let mut value = u32::from_be_bytes(word);
        if chunk.len() == 4 && value == 0 {
            out.push(b'z');
            continue;
        }
        let mut digits = [0u8; 5];
        for d in digits.iter_mut().rev() {
            *d = (value % 85) as u8 + b'!';
            value /= 85;
        }
        out.extend_from_slice(&digits[..chunk.len() + 1]);
    }
    out
}

fn ascii85_decode(mut data: &[u8]) -> Output {
    while data.first().is_some_and(|&b| whitespace(b)) {
        data = &data[1..];
    }
    while data.last().is_some_and(|&b| whitespace(b)) {
        data = &data[..data.len() - 1];
    }
    if let Some(stripped) = data.strip_prefix(b"<~") {
        data = stripped.strip_suffix(b"~>").unwrap_or(stripped);
    }
    let mut out = Vec::with_capacity(data.len().saturating_mul(4) / 5 + 4);
    let mut group = [0u8; 5];
    let mut count = 0usize;
    for &b in data {
        if whitespace(b) {
            continue;
        }
        if b == b'z' {
            if count != 0 {
                return Err(Invalid("misplaced 'z' inside ascii85 group".into()));
            }
            out.extend_from_slice(&[0; 4]);
            continue;
        }
        if !(b'!'..=b'u').contains(&b) {
            return Err(Invalid(format!(
                "'{}' is not an ascii85 character",
                char::from(b)
            )));
        }
        group[count] = b - b'!';
        count += 1;
        if count == 5 {
            let mut val: u64 = 0;
            for d in group {
                val = val * 85 + u64::from(d);
            }
            let word = u32::try_from(val).map_err(|_| Invalid("ascii85 group overflow".into()))?;
            out.extend_from_slice(&word.to_be_bytes());
            count = 0;
        }
    }
    if count == 1 {
        return Err(Invalid("truncated 1-character ascii85 group".into()));
    }
    if count > 1 {
        for slot in &mut group[count..] {
            *slot = 84;
        }
        let mut val: u64 = 0;
        for d in group {
            val = val * 85 + u64::from(d);
        }
        let word = u32::try_from(val).map_err(|_| Invalid("ascii85 group overflow".into()))?;
        let bytes = word.to_be_bytes();
        out.extend_from_slice(&bytes[..count - 1]);
    }
    Ok(out)
}

fn quoted_printable_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().saturating_mul(2));
    for (i, &b) in data.iter().enumerate() {
        let is_trailing_ws = (b == b' ' || b == b'\t')
            && (i + 1 == data.len() || matches!(data[i + 1], b'\r' | b'\n'));
        if b == b'=' || is_trailing_ws || !(matches!(b, b'\t' | b'\r' | b'\n' | 32..=126)) {
            let _ = write!(out, "={b:02X}");
        } else {
            out.push(b);
        }
    }
    out
}

fn quoted_printable_decode(data: &[u8]) -> Output {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'=' {
            if data.get(i + 1) == Some(&b'\r') && data.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
            if data.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if let (Some(&hi_b), Some(&lo_b)) = (data.get(i + 1), data.get(i + 2))
                && let (Some(hi), Some(lo)) = (nibble(hi_b), nibble(lo_b))
            {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            return Err(Invalid(format!("invalid quoted-printable escape at offset {i}")));
        }
        out.push(data[i]);
        i += 1;
    }
    Ok(out)
}

fn decimal_decode(data: &[u8]) -> Output {
    let mut out = Vec::new();
    for part in data
        .split(|&b| whitespace(b) || b == b',' || b == b';')
        .filter(|p| !p.is_empty())
    {
        let text =
            std::str::from_utf8(part).map_err(|_| Invalid("invalid decimal byte token".into()))?;
        let byte = text
            .parse::<u8>()
            .map_err(|_| Invalid(format!("'{text}' is not a decimal byte (0..=255)")))?;
        out.push(byte);
    }
    Ok(out)
}

fn unicode_escape_encode(data: &[u8], all: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().saturating_mul(6));
    for &b in data {
        if !all && matches!(b, 32..=126) && b != b'\\' {
            out.push(b);
        } else {
            let _ = write!(out, "\\u{b:04x}");
        }
    }
    out
}

fn json_string_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().saturating_add(8));
    out.push(b'"');
    for &b in data {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            32..=126 => out.push(b),
            _ => {
                let _ = write!(out, "\\u{b:04x}");
            }
        }
    }
    out.push(b'"');
    out
}

fn hex_escape_decode(data: &[u8]) -> Output {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'\\' && data.get(i + 1) == Some(&b'x') {
            if let (Some(&hi_b), Some(&lo_b)) = (data.get(i + 2), data.get(i + 3))
                && let (Some(hi), Some(lo)) = (nibble(hi_b), nibble(lo_b))
            {
                out.push((hi << 4) | lo);
                i += 4;
                continue;
            }
            return Err(Invalid(format!("invalid \\x escape at offset {i}")));
        }
        out.push(data[i]);
        i += 1;
    }
    Ok(out)
}

fn parse_u4(slice: Option<&[u8]>) -> Option<u16> {
    let digits = slice?.get(..4)?;
    digits
        .iter()
        .try_fold(0u16, |acc, &b| Some((acc << 4) | u16::from(nibble(b)?)))
}

fn escape_decode(mut data: &[u8], strip_quotes: bool) -> Output {
    if strip_quotes
        && data.len() >= 2
        && data.first() == Some(&b'"')
        && data.last() == Some(&b'"')
    {
        data = &data[1..data.len() - 1];
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] != b'\\' {
            out.push(data[i]);
            i += 1;
            continue;
        }
        let Some(&next) = data.get(i + 1) else {
            return Err(Invalid(format!("trailing backslash at offset {i}")));
        };
        match next {
            b'\\' => out.push(b'\\'),
            b'"' => out.push(b'"'),
            b'\'' => out.push(b'\''),
            b'/' => out.push(b'/'),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0C),
            b'x' => {
                let Some(hi) = data.get(i + 2).copied().and_then(nibble) else {
                    return Err(Invalid(format!("invalid \\x escape at offset {i}")));
                };
                let Some(lo) = data.get(i + 3).copied().and_then(nibble) else {
                    return Err(Invalid(format!("invalid \\x escape at offset {i}")));
                };
                out.push((hi << 4) | lo);
                i += 4;
                continue;
            }
            b'u' => {
                let invalid = || Invalid(format!("invalid \\u escape at offset {i}"));
                let unit = parse_u4(data.get(i + 2..)).ok_or_else(invalid)?;
                let second = if (0xD800..=0xDBFF).contains(&unit)
                    && data.get(i + 6) == Some(&b'\\')
                    && data.get(i + 7) == Some(&b'u')
                {
                    Some(parse_u4(data.get(i + 8..)).ok_or_else(invalid)?)
                } else {
                    None
                };
                let ch = char::decode_utf16(std::iter::once(unit).chain(second))
                    .next()
                    .and_then(Result::ok)
                    .ok_or_else(invalid)?;
                if let Ok(byte) = u8::try_from(u32::from(ch)) {
                    out.push(byte);
                } else {
                    out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                }
                i += if second.is_some() { 12 } else { 6 };
                continue;
            }
            other => {
                out.push(b'\\');
                out.push(other);
            }
        }
        i += 2;
    }
    Ok(out)
}

fn rot13(data: &[u8]) -> Vec<u8> {
    data.iter()
        .map(|&b| match b {
            b'A'..=b'Z' => b'A' + (b - b'A' + 13) % 26,
            b'a'..=b'z' => b'a' + (b - b'a' + 13) % 26,
            _ => b,
        })
        .collect()
}

fn rot47(data: &[u8]) -> Vec<u8> {
    data.iter()
        .map(|&b| {
            if (33..=126).contains(&b) {
                33 + (b - 33 + 47) % 94
            } else {
                b
            }
        })
        .collect()
}

fn lz4_decode(data: &[u8], limit: usize) -> Output {
    if data.len() < 4 {
        return Err(Invalid("invalid lz4 data".into()));
    }
    let declared = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if declared > limit {
        return Err(Failure::Limit(limit));
    }
    let out = lz4_flex::block::decompress_size_prepended(data)
        .map_err(|_| Invalid("invalid lz4 data".into()))?;
    if out.len() > limit {
        return Err(Failure::Limit(limit));
    }
    Ok(out)
}

const LZW_MAX_CODE: u16 = 4096;

fn lzw_encode(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut dict: HashMap<u32, u16> = HashMap::with_capacity(512);
    let mut next_code: u16 = 256;
    let mut codes = Vec::with_capacity(data.len());
    let mut prefix = u16::from(data[0]);
    for &b in &data[1..] {
        let key = (u32::from(prefix) << 8) | u32::from(b);
        if let Some(&code) = dict.get(&key) {
            prefix = code;
        } else {
            codes.push(prefix);
            if next_code < LZW_MAX_CODE {
                dict.insert(key, next_code);
                next_code += 1;
            } else {
                dict.clear();
                next_code = 256;
            }
            prefix = u16::from(b);
        }
    }
    codes.push(prefix);
    let mut out = Vec::with_capacity(codes.len().saturating_mul(12).div_ceil(8));
    let mut pair = codes.chunks_exact(2);
    for chunk in pair.by_ref() {
        let (a, b) = (chunk[0], chunk[1]);
        out.push((a >> 4) as u8);
        out.push((((a & 0x0F) << 4) | (b >> 8)) as u8);
        out.push((b & 0xFF) as u8);
    }
    if let Some(&last) = pair.remainder().first() {
        out.push((last >> 4) as u8);
        out.push(((last & 0x0F) << 4) as u8);
    }
    out
}

fn lzw_decode(data: &[u8], limit: usize) -> Output {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if data.len() % 3 == 1 {
        return Err(Invalid("invalid lzw stream length".into()));
    }
    let mut codes = Vec::with_capacity(data.len().saturating_mul(2) / 3 + 1);
    let mut i = 0;
    while i + 2 < data.len() {
        let a = (u16::from(data[i]) << 4) | u16::from(data[i + 1] >> 4);
        let b = (u16::from(data[i + 1] & 0x0F) << 8) | u16::from(data[i + 2]);
        codes.push(a);
        codes.push(b);
        i += 3;
    }
    if i + 1 < data.len() {
        let a = (u16::from(data[i]) << 4) | u16::from(data[i + 1] >> 4);
        codes.push(a);
    }
    let mut dict: Vec<Vec<u8>> = (0..=255u8).map(|b| vec![b]).collect();
    let mut out = Vec::new();
    let Some(&first_code) = codes.first() else {
        return Ok(out);
    };
    let Some(first_entry) = dict.get(usize::from(first_code)).cloned() else {
        return Err(Invalid("invalid initial lzw code".into()));
    };
    if first_entry.len() > limit {
        return Err(Failure::Limit(limit));
    }
    out.extend_from_slice(&first_entry);
    let mut prev = first_entry;
    for &code in &codes[1..] {
        let entry = if let Some(found) = dict.get(usize::from(code)) {
            found.clone()
        } else if usize::from(code) == dict.len() {
            let mut constructed = prev.clone();
            if let Some(&first) = prev.first() {
                constructed.push(first);
            }
            constructed
        } else {
            return Err(Invalid("corrupt lzw code".into()));
        };
        if out.len().saturating_add(entry.len()) > limit {
            return Err(Failure::Limit(limit));
        }
        out.extend_from_slice(&entry);
        if dict.len() < usize::from(LZW_MAX_CODE) {
            let mut new_entry = prev;
            if let Some(&first) = entry.first() {
                new_entry.push(first);
            }
            dict.push(new_entry);
        } else {
            dict.truncate(256);
        }
        prev = entry;
    }
    Ok(out)
}

fn form_urlencoded_decode(data: &[u8]) -> Output {
    let mut out = Vec::with_capacity(data.len().saturating_add(16));
    let mut first = true;
    for pair in data.split(|&b| b == b'&').filter(|p| !p.is_empty()) {
        if !first {
            out.push(b'\n');
        }
        first = false;
        if let Some(eq) = pair.iter().position(|&b| b == b'=') {
            let key = url_decode(&pair[..eq], false)?;
            let val = url_decode(&pair[eq + 1..], false)?;
            out.extend_from_slice(&key);
            out.extend_from_slice(b" = ");
            out.extend_from_slice(&val);
        } else {
            out.extend_from_slice(&url_decode(pair, false)?);
        }
    }
    Ok(out)
}

fn jwt_decode(data: &[u8]) -> Output {
    let text = std::str::from_utf8(data)
        .map_err(|_| Invalid("JWT must be valid UTF-8/ASCII".into()))?
        .trim();
    let mut parts = text.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Invalid("expected 3 dot-separated JWT segments".into()));
    };
    let header = base64_decode(header_b64.as_bytes())?;
    let payload = base64_decode(payload_b64.as_bytes())?;
    let sig_bytes = if sig_b64.is_empty() {
        Vec::new()
    } else {
        base64_decode(sig_b64.as_bytes()).unwrap_or_else(|_| sig_b64.as_bytes().to_vec())
    };
    let pretty = |raw: &[u8]| -> String {
        serde_json::from_slice::<serde_json::Value>(raw)
            .ok()
            .and_then(|v| serde_json::to_string_pretty(&v).ok())
            .unwrap_or_else(|| crate::core::bytes::latin1(raw))
    };
    let mut warnings = String::new();
    if let Ok(hdr_json) = serde_json::from_slice::<serde_json::Value>(&header)
        && hdr_json
            .get("alg")
            .and_then(|v| v.as_str())
            .is_some_and(|a| a.eq_ignore_ascii_case("none"))
    {
        warnings.push_str("\nWARNING: alg=none (unsigned JWT)\n");
    }
    let formatted = format!(
        "=== HEADER ===\n{}\n\n=== PAYLOAD ===\n{}\n\n=== SIGNATURE ({} bytes) ===\n{}{}",
        pretty(&header),
        pretty(&payload),
        sig_bytes.len(),
        hex::encode(&sig_bytes),
        warnings
    );
    Ok(formatted.into_bytes())
}

fn unix_timestamp_decode(data: &[u8]) -> Output {
    let text = std::str::from_utf8(data)
        .map_err(|_| Invalid("timestamp must be ASCII digits".into()))?
        .trim();
    let value = text
        .parse::<i64>()
        .map_err(|_| Invalid("invalid Unix timestamp integer".into()))?;
    let (secs, nanos, unit) = if text.len() >= 13 && value.unsigned_abs() >= 1_000_000_000_000 {
        let s = value.div_euclid(1_000);
        let ms = value.rem_euclid(1_000) as u32;
        (s, ms * 1_000_000, "milliseconds")
    } else {
        (value, 0u32, "seconds")
    };
    let dt = chrono::DateTime::from_timestamp(secs, nanos)
        .ok_or_else(|| Invalid("Unix timestamp out of range".into()))?;
    Ok(format!("{} (input: {value} {unit})", dt.to_rfc3339()).into_bytes())
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5_u32;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_message_digest_vectors() {
        let vectors = [
            ("MD2", "da853b0d3f88d99b30283a69e6ded6bb"),
            ("MD5", "900150983cd24fb0d6963f7d28e17f72"),
            ("SHA-1", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "SHA-224",
                "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
            ),
            (
                "SHA-256",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                "SHA-384",
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                "SHA-512",
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
            (
                "SHA-512/224",
                "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",
            ),
            (
                "SHA-512/256",
                "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
            ),
            (
                "SHA3-224",
                "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
            ),
            (
                "SHA3-256",
                "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            ),
            (
                "SHA3-384",
                "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
            ),
            (
                "SHA3-512",
                "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
            ),
            ("CRC32", "352441c2"),
            ("Adler-32", "024d0127"),
            ("FNV-1a-32", "1a47e90b"),
            ("FNV-1a-64", "e71fa2190541574b"),
        ];
        assert_eq!(vectors.len(), HASHES.len());
        for (name, expected) in vectors {
            assert!(HASHES.contains(&name));
            assert_eq!(
                hex::encode(
                    Transforms::default()
                        .apply(Kind::Hash, name, b"abc")
                        .unwrap()
                ),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn rust_compressed_vectors() {
        // JDK 21 GZIPOutputStream and DeflaterOutputStream, and BrotliEncoder.
        for (raw, gzip, deflate, brotli) in [
            (
                b"".as_slice(),
                "1f8b08000000000000ff03000000000000000000",
                "789c030000000001",
                "3b",
            ),
            (
                b"hello hello hello world world",
                "1f8b08000000000000ffcb48cdc9c957c84022cbf38b7252202400ee081d781d000000",
                "789ccb48cdc9c957c84022cbf38b7252202400a47c0b0d",
                "0b0e000000b2635dd7bfebbaaeebfc5838c6ca8a95780a9062416e96f206",
            ),
            (
                &[0, 255, 128, 13, 10],
                "1f8b08000000000000ff63f8dfc0cb05003f7d69ac05000000",
                "789c63f8dfc0cb050005a50197",
                "0b020000009471e7d73ccff33ccff33c4fe6799ee7799ee7791e2d500960c907",
            ),
        ] {
            for (name, packed) in [("gzip", gzip), ("deflate", deflate), ("brotli", brotli)] {
                let bytes = hex::decode(packed).unwrap();
                assert_eq!(
                    Transforms::default().decode(name, &bytes).unwrap(),
                    raw,
                    "{name}"
                );
                assert_eq!(hex::encode(encode(name, raw).unwrap()), packed, "{name}");
            }
        }
    }

    #[test]
    fn malformed_streams_stop_without_mutating_the_input() {
        let transforms = Transforms::default();
        for name in ["gzip", "deflate", "brotli"] {
            let mut packed = encode(name, b"hello world").unwrap();
            packed.truncate(packed.len() / 2);
            assert!(transforms.decode(name, &packed).is_err(), "{name}");
            assert!(transforms.decode(name, &[]).is_err(), "{name}");
        }
    }

    #[test]
    fn output_limit_is_inclusive_and_covers_every_compression_format() {
        let transforms = Transforms { limit: 8192 };
        for name in ["gzip", "deflate", "brotli"] {
            let exact = encode(name, &[42; 8192]).unwrap();
            assert_eq!(transforms.decode(name, &exact).unwrap(), [42; 8192]);
            let over = encode(name, &[42; 8193]).unwrap();
            assert!(
                matches!(transforms.decode(name, &over), Err(Failure::Limit(8192))),
                "{name}"
            );
        }
        let raw = flate2::read::DeflateEncoder::new(&b"raw deflate"[..], Compression::default());
        let mut stream = Vec::new();
        raw.take(128).read_to_end(&mut stream).unwrap();
        assert_eq!(
            transforms.decode("deflate", &stream).unwrap(),
            b"raw deflate"
        );
        let half = encode("gzip", &[0; 4097]).unwrap();
        assert!(matches!(
            transforms.decode("gzip", &[&half[..], &half[..]].concat()),
            Err(Failure::Limit(8192))
        ));
    }

    #[test]
    fn numeric_groups_and_binary_round_trips_use_bytes() {
        let raw: Vec<u8> = (0..=255).collect();
        let transforms = Transforms::default();
        for &name in TRANSFORMS {
            let encoded = encode(name, &raw).unwrap();
            assert_eq!(transforms.decode(name, &encoded).unwrap(), raw, "{name}");
        }
        for (name, input) in [
            ("ascii hex", "4142"),
            ("hex", "41 42"),
            ("binary", "01000001 01000010"),
            ("octal", "101102"),
        ] {
            assert_eq!(transforms.decode(name, input.as_bytes()).unwrap(), b"AB");
        }
        for (name, input) in [
            ("hex", "0"),
            ("octal", "400"),
            ("binary", "00000002"),
            ("url", "abc%"),
            ("url", "%zz"),
            ("base64", "@@@"),
        ] {
            assert!(matches!(
                transforms.decode(name, input.as_bytes()),
                Err(Failure::Invalid(_))
            ));
        }
    }

    #[test]
    fn selection_modes_preserve_bytes_and_decode_one_unicode_escape_at_a_time() {
        let decoder = Transforms::default();
        for (name, expected) in [
            ("url", "A~%20%FF"),
            ("url key", "A%7e%20%ff"),
            ("url all", "%41%7e%20%ff"),
            ("url key (Unicode)", "A%u007e%u0020%u00ff"),
            ("url all (Unicode)", "%u0041%u007e%u0020%u00ff"),
        ] {
            let encoded = encode(name, b"A~ \xff").unwrap();
            assert_eq!(encoded, expected.as_bytes());
            assert_eq!(decoder.decode("url escapes", &encoded).unwrap(), b"A~ \xff");
        }
        assert_eq!(
            decoder
                .decode("url escapes", b"%u002541+%uD83D%uDE00")
                .unwrap(),
            "%41+\u{1f600}".as_bytes()
        );
        for bad in [
            b"%u123".as_slice(),
            b"%uZZZZ",
            b"%uD800",
            b"%uDC00",
            b"%uD800%u0041",
        ] {
            assert!(decoder.decode("url escapes", bad).is_err());
        }
        assert_eq!(encode("html key", b"A<&\xff").unwrap(), b"A&lt;&amp;\xff");
        assert_eq!(encode("html decimal", b"A\xff").unwrap(), b"&#65;&#255;");
        assert_eq!(encode("html hex", b"A\xff").unwrap(), b"&#x41;&#xff;");
        assert_eq!(encode("base64url", &[251, 255]).unwrap(), b"-_8");
        assert_eq!(
            crate::convert::html_decode("&12345678901\u{1f600}&amp;"),
            "&12345678901\u{1f600}&"
        );
    }

    #[test]
    fn invalid_code_points_and_nonstandard_windows_are_rejected() {
        let decoder = Transforms::default();
        for data in [b"x&#xD800;y".as_slice(), b"x&#1114112;y"] {
            assert!(matches!(
                decoder.decode("html", data),
                Err(Failure::Invalid(_))
            ));
        }
        assert!(
            matches!(decoder.decode("brotli", &[0x11]), Err(Failure::Invalid(message)) if message.contains("large-window"))
        );
    }

    #[test]
    fn hard_limit_cannot_be_disabled_by_a_custom_setting() {
        let packed = encode("gzip", &vec![0; LIMIT + 1]).unwrap();
        let decoder = Transforms { limit: usize::MAX };
        assert!(matches!(
            decoder.decode("gzip", &packed),
            Err(Failure::Limit(LIMIT))
        ));
        assert_eq!(decoder.guess(&packed), None);
    }

    #[test]
    fn extended_codecs_round_trip_and_extras_decode_cleanly() {
        let transforms = Transforms::default();
        let jwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.";
        let decoded_jwt = String::from_utf8(transforms.decode("jwt", jwt.as_bytes()).unwrap()).unwrap();
        assert!(decoded_jwt.contains("admin"));
        assert!(decoded_jwt.contains("alg=none"));

        let ts = String::from_utf8(transforms.decode("unix timestamp", b"1700000000").unwrap()).unwrap();
        assert!(ts.starts_with("2023-11-14T22:13:20"));

        let ts_ms =
            String::from_utf8(transforms.decode("unix timestamp", b"1700000000123").unwrap()).unwrap();
        assert!(ts_ms.contains("milliseconds"));

        let form =
            String::from_utf8(transforms.decode("form urlencoded", b"a=1&b=hello+world%21").unwrap())
                .unwrap();
        assert_eq!(form, "a = 1\nb = hello world!");

        assert_eq!(
            String::from_utf8(encode("sql char", b"AB").unwrap()).unwrap(),
            "CHAR(65,66)"
        );
        assert_eq!(
            String::from_utf8(encode("url double", b"<").unwrap()).unwrap(),
            "%253C"
        );
        assert_eq!(
            String::from_utf8(encode("base64 (no pad)", b"a").unwrap()).unwrap(),
            "YQ"
        );
        assert_eq!(
            String::from_utf8(encode("powershell b64", b"hi").unwrap()).unwrap(),
            "aABpAA=="
        );

        let limited = Transforms { limit: 16 };
        let big_lz4 = encode("lz4", &[0u8; 64]).unwrap();
        assert!(matches!(limited.decode("lz4", &big_lz4), Err(Failure::Limit(16))));
        let big_lzw = encode("lzw", &[0u8; 64]).unwrap();
        assert!(matches!(limited.decode("lzw", &big_lzw), Err(Failure::Limit(16))));
        assert!(transforms.decode("base58", b"0OIl").is_err());
        assert!(transforms.decode("decimal", b"256").is_err());
        assert!(transforms.decode("ascii85", b"z1").is_err());
    }
}
