//! Size-limited decoding of saved responses from script.BodyDecoder.
use crate::core::http_message::HttpMessage;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use std::{borrow::Cow, io::Read};

pub struct Decoded<'a> {
    pub message: Cow<'a, HttpMessage>,
    pub too_large: bool,
}

enum Failure {
    Invalid,
    TooLarge,
}

fn limited(reader: impl Read, max: usize) -> Result<Vec<u8>, Failure> {
    let mut plain = Vec::new();
    reader
        .take((max as u64).saturating_add(1))
        .read_to_end(&mut plain)
        .map_err(|_| Failure::Invalid)?;
    if plain.len() > max {
        return Err(Failure::TooLarge);
    }
    Ok(plain)
}

fn unpack(encoding: &str, body: &[u8], max: usize) -> Result<Option<Vec<u8>>, Failure> {
    let mut decoded: Option<Vec<u8>> = None;
    for part in encoding.rsplit(',') {
        let data = decoded.as_deref().unwrap_or(body);
        let layer = match part.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => continue,
            "gzip" | "x-gzip" => limited(MultiGzDecoder::new(data), max)?,
            "deflate" => match limited(ZlibDecoder::new(data), max) {
                Err(Failure::Invalid) => limited(DeflateDecoder::new(data), max)?,
                result => result?,
            },
            "br" => limited(brotli::Decompressor::new(data, 8192), max)?,
            _ => return Ok(None),
        };
        decoded = Some(layer);
    }
    Ok(decoded)
}

pub fn decode(response: &HttpMessage, max: usize) -> Decoded<'_> {
    let body = response.body();
    let unchanged = |too_large| Decoded {
        message: Cow::Borrowed(response),
        too_large,
    };
    if body.is_empty() {
        return unchanged(false);
    }
    let Some(encoding) = response.header("Content-Encoding") else {
        return unchanged(body.len() > max);
    };
    match unpack(&encoding, body, max) {
        Ok(Some(data)) => {
            let mut copy = HttpMessage::new(response.raw()[..response.body_offset()].to_vec());
            copy.remove_header("Content-Encoding");
            copy.set_body(&data);
            copy.set_header("Content-Length", &data.len().to_string());
            Decoded {
                message: Cow::Owned(copy),
                too_large: false,
            }
        }
        Err(Failure::TooLarge) => unchanged(true),
        Ok(None) | Err(Failure::Invalid) => unchanged(body.len() > max),
    }
}
