//! Byte-oriented Decoder API shared by local editors and codec callers.
use crate::Result;
use transforms::{Failure, Kind, Transforms};

mod brotli_encoder;
/// Stateful, byte-preserving conversion chains.
pub mod decoder_tool;
mod smart;
pub mod transforms;
pub use smart::smart_decode;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Codec {
    #[default]
    Base64,
    Base64Url,
    Base32,
    Base32Hex,
    Base58,
    Ascii85,
    Url,
    Html,
    QuotedPrintable,
    UnicodeEscape,
    HexEscape,
    JsonString,
    Hex,
    Octal,
    Decimal,
    Binary,
    Rot13,
    Rot47,
    Reverse,
    Gzip,
    Deflate,
    RawDeflate,
    Brotli,
    Lz4,
    Lzw,
}

impl Codec {
    pub const ALL: &[Self] = &[
        Self::Base64,
        Self::Base64Url,
        Self::Base32,
        Self::Base32Hex,
        Self::Base58,
        Self::Ascii85,
        Self::Url,
        Self::Html,
        Self::QuotedPrintable,
        Self::UnicodeEscape,
        Self::HexEscape,
        Self::JsonString,
        Self::Hex,
        Self::Octal,
        Self::Decimal,
        Self::Binary,
        Self::Rot13,
        Self::Rot47,
        Self::Reverse,
        Self::Gzip,
        Self::Deflate,
        Self::RawDeflate,
        Self::Brotli,
        Self::Lz4,
        Self::Lzw,
    ];
}

/// Maximum decompressed bytes per operation.
pub const LIMIT: usize = 4 * 1024 * 1024;

impl Codec {
    fn name(self) -> &'static str {
        match self {
            Self::Base64 => "base64",
            Self::Base64Url => "base64url",
            Self::Base32 => "base32",
            Self::Base32Hex => "base32hex",
            Self::Base58 => "base58",
            Self::Ascii85 => "ascii85",
            Self::Url => "url",
            Self::Html => "html",
            Self::QuotedPrintable => "quoted-printable",
            Self::UnicodeEscape => "unicode escape",
            Self::HexEscape => "hex escape",
            Self::JsonString => "json string",
            Self::Hex => "ascii hex",
            Self::Octal => "octal",
            Self::Decimal => "decimal",
            Self::Binary => "binary",
            Self::Rot13 => "rot13",
            Self::Rot47 => "rot47",
            Self::Reverse => "reverse",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::RawDeflate => "raw deflate",
            Self::Brotli => "brotli",
            Self::Lz4 => "lz4",
            Self::Lzw => "lzw",
        }
    }
}

fn codec_error(error: Failure) -> Box<dyn std::error::Error> {
    // Preserve the legacy diagnostic at the public codec boundary.
    match error {
        Failure::Limit(LIMIT) => "Decompressed data exceeds 4 MiB".into(),
        other => Box::new(other),
    }
}

/// Convert one byte buffer with the same codecs as Decoder panels.
///
/// # Errors
/// Reports malformed input, stream failures or a size limit violation.
pub fn transform(kind: Codec, encode: bool, input: &[u8]) -> Result<Vec<u8>> {
    if input.len() > LIMIT {
        return Err("Decoder input exceeds 4 MiB".into());
    }
    let action = if encode { Kind::Encode } else { Kind::Decode };
    let output = Transforms::default()
        .apply(action, kind.name(), input)
        .map_err(codec_error)?;
    if output.len() > LIMIT {
        return Err("Result exceeds 4 MiB".into());
    }
    Ok(output)
}
