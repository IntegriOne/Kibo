//! A field in a saved HTTP message (core.Param).
use serde::{Deserialize, Serialize};
use std::{fmt, ops::Range};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ParamType {
    Url,
    Body,
    Cookie,
    Multipart,
    Xml,
    Json,
    Header,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub value: String,
    pub kind: ParamType,
    /// Half-open byte offsets in the original message.
    pub name_range: Range<usize>,
    pub value_range: Range<usize>,
}

impl Param {
    pub fn type_label(&self) -> &'static str {
        match self.kind {
            ParamType::Url => "URL param",
            ParamType::Body => "body param",
            ParamType::Cookie => "cookie",
            ParamType::Multipart => "multipart param",
            ParamType::Xml => "XML parameter",
            ParamType::Json => "JSON parameter",
            ParamType::Header => "HTTP header",
        }
    }
}

impl fmt::Display for Param {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.type_label(), self.name)
    }
}
