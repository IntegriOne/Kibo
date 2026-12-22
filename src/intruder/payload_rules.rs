//! Pure payload transformation functions (from `intruder.PayloadRules`).

use crate::core::bytes::{bytes, latin1};
use crate::intruder::payload_processor::apply_case;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use std::fmt::Write as _;

pub const CASES: &[&str] = &[
    "To lower case",
    "To upper case",
    "To Propername",
    "To ProperName",
];

pub const ENCODINGS: &[&str] = &[
    "URL-encode key characters",
    "URL-encode all characters",
    "URL-encode all characters (Unicode)",
    "HTML-encode key characters",
    "HTML-encode all characters",
    "HTML-encode all characters (numeric entities)",
    "HTML-encode all characters (hex entities)",
    "Base64-encode",
    "Encode as ASCII hex",
    "Convert to JavaScript constructed string",
    "Convert to Microsoft SQL Server constructed string",
    "Convert to Oracle constructed string",
    "Convert to MySQL constructed string",
];

pub const DECODINGS: &[&str] = &[
    "URL-decode",
    "HTML-decode",
    "Base64-decode",
    "Decode as ASCII hex",
];

/// Every digest this suite offers, in name order as the reference lists them.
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
];

pub const RAW_MODES: &[&str] = &[
    "Append preprocessed payload",
    "Prepend preprocessed payload",
];

const URL_KEY: &str = " \"#$%&+,/:;<=>?@[\\]^`{|}";

pub fn substring(s: &str, from: usize, length: usize) -> String {
    s.chars().skip(from).take(length).collect()
}

pub fn reverse_substring(s: &str, from: usize, length: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    let end = chars.len().saturating_sub(from);
    let start = end.saturating_sub(length);
    chars[start..end].iter().collect()
}

/// Resolve a case-rule label from either `CASES` (`"To ..."`) or `CASE_OPTIONS` (`"to ..."`),
/// preserving the case distinction between `"Propername"` and `"ProperName"`.
pub fn case_index(option: &str) -> Option<usize> {
    let tail = option
        .strip_prefix("To ")
        .or_else(|| option.strip_prefix("to "))?;
    match tail {
        "lower case" => Some(0),
        "upper case" => Some(1),
        "Propername" => Some(2),
        "ProperName" => Some(3),
        _ => None,
    }
}

pub fn modify_case(s: &str, option: &str) -> String {
    if let Some(idx) = case_index(option) {
        apply_case(s, idx + 1)
    } else {
        s.to_string()
    }
}

pub fn match_replace(s: &str, pattern: &str, replacement: &str) -> String {
    if pattern.is_empty() {
        return s.to_string();
    }
    match crate::intruder::cached_regex(pattern, true, false) {
        Some(re) => re.replace_all(s, regex::NoExpand(replacement)).into_owned(),
        None => s.to_string(),
    }
}

pub fn encode(s: &str, how: &str) -> String {
    match how {
        "URL-encode key characters" => {
            let mut out = String::with_capacity(s.len().saturating_mul(2));
            let mut utf8 = [0u8; 4];
            for ch in s.chars() {
                if let Ok(b) = u8::try_from(ch as u32) {
                    if b < 0x20 || b > 0x7e || URL_KEY.contains(ch) {
                        let _ = write!(out, "%{b:02x}");
                    } else {
                        out.push(ch);
                    }
                } else {
                    for &b in ch.encode_utf8(&mut utf8).as_bytes() {
                        let _ = write!(out, "%{b:02x}");
                    }
                }
            }
            out
        }
        "URL-encode all characters" => {
            let mut out = String::with_capacity(s.len().saturating_mul(3));
            let mut utf8 = [0u8; 4];
            for ch in s.chars() {
                if let Ok(b) = u8::try_from(ch as u32) {
                    let _ = write!(out, "%{b:02x}");
                } else {
                    for &b in ch.encode_utf8(&mut utf8).as_bytes() {
                        let _ = write!(out, "%{b:02x}");
                    }
                }
            }
            out
        }
        "URL-encode all characters (Unicode)" => {
            let mut out = String::with_capacity(s.len().saturating_mul(6));
            for ch in s.chars() {
                let _ = write!(out, "%u{:04x}", ch as u32);
            }
            out
        }
        "HTML-encode key characters" => {
            let mut out = String::with_capacity(s.len().saturating_mul(2));
            for ch in s.chars() {
                match named_entity(ch) {
                    Some(ent) => out.push_str(ent),
                    None => out.push(ch),
                }
            }
            out
        }
        "HTML-encode all characters" => {
            let mut out = String::with_capacity(s.len().saturating_mul(5));
            for ch in s.chars() {
                match named_entity(ch) {
                    Some(ent) => out.push_str(ent),
                    None => {
                        let _ = write!(out, "&#x{:x};", ch as u32);
                    }
                }
            }
            out
        }
        "HTML-encode all characters (numeric entities)" => {
            let mut out = String::with_capacity(s.len().saturating_mul(5));
            for ch in s.chars() {
                let _ = write!(out, "&#{};", ch as u32);
            }
            out
        }
        "HTML-encode all characters (hex entities)" => {
            let mut out = String::with_capacity(s.len().saturating_mul(5));
            for ch in s.chars() {
                let _ = write!(out, "&#x{:x};", ch as u32);
            }
            out
        }
        "Base64-encode" => BASE64.encode(bytes(s)),
        "Encode as ASCII hex" => hex::encode(bytes(s)),
        "Convert to JavaScript constructed string" => {
            format!("String.fromCharCode({})", char_codes(s, ","))
        }
        "Convert to Microsoft SQL Server constructed string" => each_char_fn(s, "CHAR(", ")", "+"),
        "Convert to Oracle constructed string" => each_char_fn(s, "CHR(", ")", "||"),
        "Convert to MySQL constructed string" => format!("CHAR({})", char_codes(s, ",")),
        _ => s.to_string(),
    }
}

pub fn decode(s: &str, how: &str) -> String {
    match how {
        "URL-decode" => url_decode_strict(s).unwrap_or_else(|| s.to_string()),
        "Base64-decode" => BASE64
            .decode(s.trim())
            .map(|raw| latin1(&raw))
            .unwrap_or_else(|_| s.to_string()),
        "Decode as ASCII hex" => {
            let compact: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            hex::decode(&compact)
                .map(|raw| latin1(&raw))
                .unwrap_or_else(|_| s.to_string())
        }
        "HTML-decode" => html_decode_legacy(s),
        _ => s.to_string(),
    }
}

pub fn hash(s: &str, algorithm: &str) -> String {
    let data = bytes(s);
    match algorithm.to_ascii_uppercase().as_str() {
        "MD2" => hex::encode(md2::Md2::digest(&data)),
        "MD5" => hex::encode(Md5::digest(&data)),
        "SHA" | "SHA-1" => hex::encode(Sha1::digest(&data)),
        "SHA-224" => hex::encode(Sha224::digest(&data)),
        "SHA-256" => hex::encode(Sha256::digest(&data)),
        "SHA-384" => hex::encode(Sha384::digest(&data)),
        "SHA-512" => hex::encode(Sha512::digest(&data)),
        "SHA-512/224" => hex::encode(Sha512_224::digest(&data)),
        "SHA-512/256" => hex::encode(Sha512_256::digest(&data)),
        "SHA3-224" => hex::encode(Sha3_224::digest(&data)),
        "SHA3-256" => hex::encode(Sha3_256::digest(&data)),
        "SHA3-384" => hex::encode(Sha3_384::digest(&data)),
        "SHA3-512" => hex::encode(Sha3_512::digest(&data)),
        _ => s.to_string(),
    }
}

pub fn replace_each<F>(s: &str, regex: &str, mut supplier: F) -> String
where
    F: FnMut() -> Option<String>,
{
    if regex.is_empty() {
        return s.to_string();
    }
    let Some(re) = crate::intruder::cached_regex(regex, true, false) else {
        return s.to_string();
    };
    let mut out = String::with_capacity(s.len());
    let mut last = 0usize;
    for mat in re.find_iter(s) {
        let Some(val) = supplier() else {
            return s.to_string();
        };
        out.push_str(&s[last..mat.start()]);
        out.push_str(&val);
        last = mat.end();
    }
    out.push_str(&s[last..]);
    out
}

fn named_entity(ch: char) -> Option<&'static str> {
    match ch {
        '<' => Some("&lt;"),
        '>' => Some("&gt;"),
        '&' => Some("&amp;"),
        '"' => Some("&quot;"),
        '\'' => Some("&apos;"),
        _ => None,
    }
}

fn url_decode_strict(s: &str) -> Option<String> {
    let raw = bytes(s);
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let hi = (*raw.get(i + 1)? as char).to_digit(16)?;
                let lo = (*raw.get(i + 2)? as char).to_digit(16)?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Some(latin1(&out))
}

fn html_decode_legacy(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let raw = s.as_bytes();
    while i < raw.len() {
        if raw[i] == b'&'
            && let Some(rel) = s[i + 1..].find(';')
        {
            let ent = &s[i + 1..i + 1 + rel];
            let decoded = match ent {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{00A0}'),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    u32::from_str_radix(&ent[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                i += rel + 2;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap_or_default();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn char_codes(s: &str, sep: &str) -> String {
    s.chars()
        .map(|c| (c as u32).to_string())
        .collect::<Vec<_>>()
        .join(sep)
}

fn each_char_fn(s: &str, prefix: &str, suffix: &str, sep: &str) -> String {
    s.chars()
        .map(|c| format!("{prefix}{}{suffix}", c as u32))
        .collect::<Vec<_>>()
        .join(sep)
}
