//! The Message editor character set applies to HTTP entities, never headers,
//! compressed data, WebSocket frames or the Hex view.
use kibo::{
    core::bytes::{self, PayloadEncoding},
    script::api::messages::EditorCharset,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum CharsetMode {
    #[default]
    Auto,
    Platform,
    Raw,
    Specific,
}

impl CharsetMode {
    pub const ALL: [Self; 4] = [Self::Auto, Self::Platform, Self::Raw, Self::Specific];

    pub fn key(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Platform => "platform",
            Self::Raw => "raw",
            Self::Specific => "specific",
        }
    }
}

impl std::fmt::Display for CharsetMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Auto => "Recognize automatically from message headers",
            Self::Platform => "Use the platform default (UTF-8)",
            Self::Raw => "Display as raw bytes",
            Self::Specific => "Use a specific character set",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct BodyCharset {
    pub mode: CharsetMode,
    pub name: String,
}

impl Default for BodyCharset {
    fn default() -> Self {
        Self {
            mode: CharsetMode::Auto,
            name: "UTF-8".into(),
        }
    }
}

impl BodyCharset {
    /// Inspector fields from a stored message use the same entity decoding
    /// as the text preview. An open draft already contains display text.
    pub(crate) fn display_http<'a>(&self, raw: &'a str, encoding: PayloadEncoding) -> Cow<'a, str> {
        match super::document::decoded_http(raw, usize::MAX, encoding, self) {
            Some((text, _, _)) => Cow::Owned(text),
            None => Cow::Borrowed(raw),
        }
    }

    pub fn choices(&self) -> Vec<String> {
        let mut labels: Vec<_> = [
            "UTF-8",
            "ISO-8859-1",
            "US-ASCII",
            "UTF-16",
            "UTF-16BE",
            "UTF-16LE",
            "Big5",
            "EUC-JP",
            "EUC-KR",
            "GB18030",
            "GBK",
            "IBM866",
            "ISO-2022-JP",
            "ISO-8859-2",
            "ISO-8859-3",
            "ISO-8859-4",
            "ISO-8859-5",
            "ISO-8859-6",
            "ISO-8859-7",
            "ISO-8859-8",
            "ISO-8859-8-I",
            "ISO-8859-10",
            "ISO-8859-13",
            "ISO-8859-14",
            "ISO-8859-15",
            "ISO-8859-16",
            "KOI8-R",
            "KOI8-U",
            "Shift_JIS",
            "windows-874",
            "windows-1250",
            "windows-1251",
            "windows-1252",
            "windows-1253",
            "windows-1254",
            "windows-1255",
            "windows-1256",
            "windows-1257",
            "windows-1258",
        ]
        .into_iter()
        .filter(|name| Self::supports(name))
        .map(str::to_owned)
        .collect();
        if let Some(item) = labels
            .iter_mut()
            .find(|s| s.eq_ignore_ascii_case(&self.name))
        {
            item.clone_from(&self.name);
        } else {
            labels.push(self.name.clone());
        }
        labels
    }

    pub fn supports(name: &str) -> bool {
        name.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            && EditorCharset::for_text(name).is_some()
    }

    pub fn open(
        &self,
        headers: &str,
        body: &str,
        encoding: PayloadEncoding,
    ) -> Option<(EditorCharset, String)> {
        if headers.is_empty() || super::document::compressed(headers) {
            return None;
        }
        let label = match self.mode {
            CharsetMode::Auto => {
                if encoding != PayloadEncoding::Latin1 {
                    return None;
                }
                Cow::Owned(super::entity_charset(headers)?)
            }
            CharsetMode::Platform => Cow::Borrowed("UTF-8"),
            CharsetMode::Raw => Cow::Borrowed("ISO-8859-1"),
            CharsetMode::Specific => Cow::Borrowed(self.name.as_str()),
        };
        let stored = match encoding {
            PayloadEncoding::Latin1 => Cow::Borrowed(body),
            PayloadEncoding::Utf8 => Cow::Owned(bytes::latin1(body.as_bytes())),
            PayloadEncoding::Base64 => return None,
        };
        EditorCharset::open(&stored, &label)
    }
}
