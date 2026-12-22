//! Inline "Convert selection" transforms from ui.Convert.
//! Bytes map losslessly via ISO-8859-1 so binary round-trips stay exact.

use crate::core::bytes::{bytes as latin1_bytes, latin1};
use base64::{Engine as _, engine::general_purpose};
use std::fmt::Write as _;

pub(crate) const URL_KEY_CHARS: &str = " \"<>#%{}|\\^~[]`&=+?;/:@$,'";

pub fn url_decode(input: &str) -> String {
    let raw = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 5 < raw.len()
            && matches!(raw[i + 1], b'u' | b'U')
            && raw[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit)
            && let Some(hex) = std::str::from_utf8(&raw[i + 2..i + 6]).ok()
            && let Ok(code) = u32::from_str_radix(hex, 16)
            && let Some(ch) = char::from_u32(code)
        {
            out.push(ch);
            i += 6;
            continue;
        }
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && raw[i + 1..i + 3].iter().all(u8::is_ascii_hexdigit)
            && let Some(hex) = std::str::from_utf8(&raw[i + 1..i + 3]).ok()
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            out.push(char::from(byte));
            i += 3;
            continue;
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn url_encode_key(input: &str) -> String {
    url_encode(input, true, false)
}

pub fn url_encode_all(input: &str) -> String {
    url_encode(input, false, false)
}

pub fn url_encode_key_u(input: &str) -> String {
    url_encode(input, true, true)
}

pub fn url_encode_all_u(input: &str) -> String {
    url_encode(input, false, true)
}

fn url_encode(input: &str, key_only: bool, unicode: bool) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    if unicode {
        for ch in input.chars() {
            let code = ch as u32;
            if key_only && (0x20..0x7F).contains(&code) && !URL_KEY_CHARS.contains(ch) {
                out.push(ch);
            } else if code <= 0xFFFF {
                let _ = write!(out, "%u{code:04x}");
            } else {
                let mut units = [0u16; 2];
                for u in ch.encode_utf16(&mut units) {
                    let _ = write!(out, "%u{u:04x}");
                }
            }
        }
    } else {
        for &byte in input.as_bytes() {
            let ch = char::from(byte);
            if key_only && (0x20..0x7F).contains(&byte) && !URL_KEY_CHARS.contains(ch) {
                out.push(ch);
            } else {
                let _ = write!(out, "%{byte:02x}");
            }
        }
    }
    out
}

pub fn html_encode_key(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn html_encode_all(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 6);
    for ch in input.chars() {
        let mut units = [0u16; 2];
        for u in ch.encode_utf16(&mut units) {
            let _ = write!(out, "&#{u};");
        }
    }
    out
}

pub fn html_encode_hex(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 6);
    for ch in input.chars() {
        let mut units = [0u16; 2];
        for u in ch.encode_utf16(&mut units) {
            let _ = write!(out, "&#x{u:x};");
        }
    }
    out
}

pub fn html_decode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if !input[i..].starts_with('&') {
            let Some(ch) = input[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let search_end = (i + 13).min(input.len());
        let semi = input.as_bytes()[i..search_end]
            .iter()
            .position(|&b| b == b';')
            .map(|rel| i + rel);
        if let Some(semi_pos) = semi
            && let Some(decoded) = decode_entity(&input[i + 1..semi_pos])
        {
            out.push_str(&decoded);
            i = semi_pos + 1;
            continue;
        }
        out.push('&');
        i += 1;
    }
    out
}

fn decode_entity(entity: &str) -> Option<String> {
    if let Some(hex) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        let code = u32::from_str_radix(hex, 16).ok()?;
        return char::from_u32(code).map(|c| c.to_string());
    }
    if let Some(dec) = entity.strip_prefix('#') {
        let code = dec.parse::<u32>().ok()?;
        return char::from_u32(code).map(|c| c.to_string());
    }
    Some(
        match entity {
            "lt" => "<",
            "gt" => ">",
            "amp" => "&",
            "quot" => "\"",
            "apos" => "'",
            "nbsp" => "\u{00a0}",
            "copy" => "©",
            "reg" => "®",
            _ => return None,
        }
        .to_owned(),
    )
}

pub fn base64_encode(input: &str) -> String {
    general_purpose::STANDARD.encode(latin1_bytes(input))
}

pub fn base64_decode(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let decoded = if compact.contains('=') {
        general_purpose::STANDARD.decode(compact.as_bytes())
    } else {
        general_purpose::STANDARD_NO_PAD.decode(compact.as_bytes())
    };
    decoded.ok().map(|bytes| latin1(&bytes))
}

pub fn base64_url_encode(input: &str) -> String {
    general_purpose::URL_SAFE_NO_PAD.encode(latin1_bytes(input))
}

pub fn base64_url_decode(input: &str) -> Option<String> {
    general_purpose::URL_SAFE_NO_PAD
        .decode(input.trim().as_bytes())
        .or_else(|_| general_purpose::URL_SAFE.decode(input.trim().as_bytes()))
        .ok()
        .map(|bytes| latin1(&bytes))
}

pub fn construct_js(input: &str) -> String {
    format!("String.fromCharCode({})", codes_csv(input))
}

pub fn construct_mysql(input: &str) -> String {
    format!("CHAR({})", codes_csv(input))
}

pub fn construct_mssql(input: &str) -> String {
    join_codes(input, "CHAR(", ")", "+")
}

pub fn construct_oracle(input: &str) -> String {
    join_codes(input, "CHR(", ")", "||")
}

fn codes_csv(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 4);
    for (i, u) in input.encode_utf16().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{u}");
    }
    out
}

fn join_codes(input: &str, prefix: &str, suffix: &str, sep: &str) -> String {
    let per_unit = prefix.len() + suffix.len() + sep.len() + 3;
    let mut out = String::with_capacity(input.len() * per_unit);
    for (i, u) in input.encode_utf16().enumerate() {
        if i > 0 {
            out.push_str(sep);
        }
        let _ = write!(out, "{prefix}{u}{suffix}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_html_base64_and_construct_string_roundtrips() {
        assert_eq!(url_encode_key("a b&c"), "a%20b%26c");
        assert_eq!(url_encode_all("ab"), "%61%62");
        assert_eq!(url_encode_key_u("a "), "a%u0020");
        assert_eq!(url_encode_all_u("A"), "%u0041");
        assert_eq!(url_decode("a%20%u0041%+1%u+123"), "a A%+1%u+123");

        assert_eq!(html_encode_key("<a&'\"b>"), "&lt;a&amp;&#39;&quot;b&gt;");
        assert_eq!(html_encode_all("A"), "&#65;");
        assert_eq!(html_encode_hex("A"), "&#x41;");
        assert_eq!(html_decode("&lt;&#65;&#x42;&copy;&bad;"), "<AB©&bad;");

        assert_eq!(base64_encode("Hello"), "SGVsbG8=");
        assert_eq!(base64_decode("SGVsbG8=").as_deref(), Some("Hello"));
        assert_eq!(base64_decode("SGVsbG8").as_deref(), Some("Hello"));
        assert_eq!(base64_url_encode("a?b>"), "YT9iPg");
        assert_eq!(base64_url_decode("YT9iPg").as_deref(), Some("a?b>"));

        assert_eq!(construct_js("ab"), "String.fromCharCode(97,98)");
        assert_eq!(construct_mysql("ab"), "CHAR(97,98)");
        assert_eq!(construct_mssql("ab"), "CHAR(97)+CHAR(98)");
        assert_eq!(construct_oracle("ab"), "CHR(97)||CHR(98)");
    }
}
