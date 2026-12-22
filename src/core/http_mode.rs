//! Stored protocol preference from core.HttpMode.
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpMode {
    #[default]
    #[serde(rename = "HTTP_1")]
    Http1,
    #[serde(rename = "HTTP_2")]
    Http2,
    #[serde(rename = "HTTP_2_IGNORE_ALPN")]
    Http2IgnoreAlpn,
    #[serde(rename = "AUTO")]
    Auto,
}

impl fmt::Display for HttpMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Http1 => "HTTP/1",
            Self::Http2 => "HTTP/2",
            Self::Http2IgnoreAlpn => "HTTP/2 (no ALPN)",
            Self::Auto => "auto",
        })
    }
}
