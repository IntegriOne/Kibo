//! Whole-request edits. Only publish the new document after the conversion succeeds.
use super::{FORM, HttpMessage, Kind, boundary_of, bytes, convert, kind_of, new_boundary};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestChange {
    Method,
    Body(Kind),
}

impl RequestChange {
    pub fn apply(self, raw: &str) -> Result<String, &'static str> {
        let mut message = HttpMessage::new(raw.as_bytes().to_vec());
        if !message.is_request()
            || message.method().is_empty()
            || message.request_target().is_empty()
        {
            return Err("Select a valid HTTP request.");
        }
        if message.has_header("Transfer-Encoding")
            || message
                .header("Content-Encoding")
                .is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
        {
            return Err("Decode the request body before changing the request.");
        }
        match self {
            Self::Method => toggle_method(&mut message)?,
            Self::Body(kind) => convert_body(&mut message, kind)?,
        }
        std::str::from_utf8(message.raw())
            .map(str::to_owned)
            .map_err(|_| "The result contains non-UTF-8 bytes. Request unchanged.")
    }
}

fn convert_body(message: &mut HttpMessage, target: Kind) -> Result<(), &'static str> {
    if message.body().is_empty() {
        return Err("The request body is empty.");
    }
    let source = kind_of(message);
    let header = message.header("Content-Type").unwrap_or_default();
    if source == Kind::Form
        && !header.is_empty()
        && !header
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case(FORM)
    {
        return Err("Expected a URL-encoded form, multipart form or JSON object.");
    }
    if source == target {
        return Err("The request already uses this body encoding.");
    }
    if source == Kind::Multipart {
        let boundary = boundary_of(&header).ok_or("Missing multipart boundary.")?;
        let end = format!("--{boundary}--");
        let body = message.body_text();
        if !body.lines().any(|line| line == end)
            || body.lines().any(|line| {
                let lower = line.to_ascii_lowercase();
                lower.starts_with("content-disposition:") && lower.contains("filename")
            })
        {
            return Err("Only complete multipart forms without file uploads can be converted.");
        }
    }
    let boundary = if target == Kind::Multipart {
        new_boundary()
    } else {
        String::new()
    };
    convert(message, target, &boundary)
        .then_some(())
        .ok_or("Could not read the request body. Check its format and Content-Type.")
}

fn toggle_method(message: &mut HttpMessage) -> Result<(), &'static str> {
    let mut target = message.request_target();
    if message.method().eq_ignore_ascii_case("GET") {
        if !message.body().is_empty() {
            return Err("Changing this GET would overwrite its existing body.");
        }
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));
        message.set_method("POST");
        message.set_request_target(path);
        message.set_header("Content-Type", FORM);
        message.set_body(&bytes::bytes(query));
        message.update_content_length();
    } else {
        if !message.body().is_empty() {
            if kind_of(message) != Kind::Form {
                convert_body(message, Kind::Form)?;
            }
            let body = message.body_text();
            if body.contains('#') || body.bytes().any(|b| b.is_ascii_control() || b == b' ') {
                return Err("URL-encode the body before moving it into the request URL.");
            }
            if !target.contains('?') {
                target.push('?');
            } else if !target.ends_with(['?', '&']) {
                target.push('&');
            }
            target.push_str(&body);
        }
        message.set_method("GET");
        message.set_request_target(&target);
        message.set_body(&[]);
        message.remove_header("Content-Type");
        message.remove_header("Content-Length");
    }
    Ok(())
}
