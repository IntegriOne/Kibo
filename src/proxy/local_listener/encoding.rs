//! Content coding negotiation for the fixed local HTTP service.
use crate::{core::http_client::decode_body, proxy::proxy_server::supported_encodings};
use hyper::{HeaderMap, body::Bytes, header};

pub(super) fn filter_accept(headers: &mut HeaderMap) {
    let mut retained = Vec::new();
    for value in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(value) = value.to_str() else { continue };
        let supported = supported_encodings(value);
        if !supported.is_empty() {
            retained.push(supported);
        }
    }
    headers.remove(header::ACCEPT_ENCODING);
    if !retained.is_empty()
        && let Ok(value) = retained.join(", ").parse()
    {
        headers.insert(header::ACCEPT_ENCODING, value);
    }
}

/// Decode only entire representations. Keep the original bytes and all coding
/// headers together if a layer is unsupported, invalid, or over the limit.
pub(super) async fn unpack(headers: &mut HeaderMap, body: Bytes, max: usize) -> Bytes {
    if body.is_empty()
        || !headers.contains_key(header::CONTENT_ENCODING)
        || headers.contains_key(header::CONTENT_RANGE)
        || headers.get_all(header::CACHE_CONTROL).iter().any(|value| {
            value.to_str().is_ok_and(|s| {
                s.split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("no-transform"))
            })
        })
    {
        return body;
    }
    let mut layers = Vec::new();
    for value in headers.get_all(header::CONTENT_ENCODING) {
        let Ok(value) = value.to_str() else {
            return body;
        };
        for layer in value.split(',') {
            let name = layer.trim().to_ascii_lowercase();
            if layers.len() >= 4
                || !matches!(
                    name.as_str(),
                    "gzip" | "x-gzip" | "deflate" | "br" | "identity"
                )
            {
                return body;
            }
            layers.push(name);
        }
    }
    // Each listener has one I/O thread. Do not run decompression on it.
    let compressed = body.clone();
    let decoded = crate::core::resource_pool::spawn_blocking_managed(
        crate::core::resource_pool::ThreadClass::Cpu,
        "proxy-decode-body",
        move || decode_body(&layers.join(","), &compressed, max),
    )
    .await;
    if let Ok(Ok(Some(plain))) = decoded {
        headers.remove(header::CONTENT_ENCODING);
        headers.remove(header::CONTENT_LENGTH);
        return Bytes::from(plain);
    }
    body
}
