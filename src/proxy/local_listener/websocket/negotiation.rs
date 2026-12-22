//! Preserve client preferences on the wire. Only accept answers compatible
//! with an offer actually sent to the local service.
use hyper::{HeaderMap, header};
use std::collections::HashSet;

pub(super) struct Offers<'a> {
    protocols: HashSet<&'a str>,
    deflate: Vec<(&'a str, Deflate)>,
}

impl<'a> Offers<'a> {
    pub fn read(headers: &'a HeaderMap, strip_extensions: bool) -> Option<Self> {
        let mut protocols = HashSet::new();
        for value in headers.get_all(header::SEC_WEBSOCKET_PROTOCOL) {
            for token in value.to_str().ok()?.split(',').map(str::trim) {
                // Protocol names use the HTTP token grammar and are case sensitive.
                if header::HeaderName::from_bytes(token.as_bytes()).is_err()
                    || !protocols.insert(token)
                {
                    return None;
                }
            }
        }
        let mut deflate = Vec::new();
        if !strip_extensions {
            for value in headers.get_all(header::SEC_WEBSOCKET_EXTENSIONS) {
                let value = value.to_str().ok()?;
                // Another extension can have a quoted parameter containing a
                // comma. It must not create a second offer inside that string.
                let mut quoted = false;
                let mut escaped = false;
                let items = value.split(|c| {
                    if escaped {
                        escaped = false;
                    } else if quoted && c == '\\' {
                        escaped = true;
                    } else if c == '"' {
                        quoted = !quoted;
                    }
                    c == ',' && !quoted
                });
                for item in items.map(str::trim) {
                    if let Some(params) = Deflate::parse(item, true) {
                        deflate.push((item, params));
                    }
                }
            }
        }
        Some(Self { protocols, deflate })
    }

    pub fn extensions(&self) -> Option<String> {
        (!self.deflate.is_empty()).then(|| {
            self.deflate
                .iter()
                .map(|(offer, _)| *offer)
                .collect::<Vec<_>>()
                .join(", ")
        })
    }

    pub fn accepts(&self, response: &HeaderMap) -> bool {
        let mut protocols = response.get_all(header::SEC_WEBSOCKET_PROTOCOL).iter();
        if let Some(selected) = protocols.next()
            && (protocols.next().is_some()
                || !selected.to_str().is_ok_and(|s| self.protocols.contains(s)))
        {
            return false;
        }
        let mut extensions = response.get_all(header::SEC_WEBSOCKET_EXTENSIONS).iter();
        let Some(value) = extensions.next() else {
            return true;
        };
        let Some(answer) = value.to_str().ok().and_then(|s| Deflate::parse(s, false)) else {
            return false;
        };
        extensions.next().is_none() && self.deflate.iter().any(|(_, offer)| offer.accepts(&answer))
    }
}

#[derive(Default)]
struct Deflate {
    server_reset: bool,
    server_bits: Option<u8>,
    client_bits: Option<u8>,
}

impl Deflate {
    fn parse(text: &str, offer: bool) -> Option<Self> {
        let mut fields = text.split(';').map(str::trim);
        if fields.next()? != "permessage-deflate" {
            return None;
        }
        let mut result = Self::default();
        let mut client_reset = false;
        for field in fields {
            let (name, value) = match field.split_once('=') {
                Some((name, value)) => {
                    let value = value.trim();
                    let value = value
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .unwrap_or(value);
                    let bits = value.parse::<u8>().ok()?;
                    if !(8..=15).contains(&bits) || value != bits.to_string() {
                        return None;
                    }
                    (name.trim(), Some(bits))
                }
                None => (field, None),
            };
            match (name, value) {
                ("client_no_context_takeover", None) if !client_reset => client_reset = true,
                ("server_no_context_takeover", None) if !result.server_reset => {
                    result.server_reset = true
                }
                ("server_max_window_bits", Some(n)) if result.server_bits.is_none() => {
                    result.server_bits = Some(n)
                }
                ("client_max_window_bits", n)
                    if result.client_bits.is_none() && (offer || n.is_some()) =>
                {
                    result.client_bits = Some(n.unwrap_or(15))
                }
                _ => return None,
            }
        }
        Some(result)
    }

    fn accepts(&self, answer: &Self) -> bool {
        (!self.server_reset || answer.server_reset)
            && self
                .server_bits
                .is_none_or(|max| answer.server_bits.is_some_and(|n| n <= max))
            && (answer.client_bits.is_none() || self.client_bits.is_some())
    }
}
