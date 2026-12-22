//! Report wizard output for stored findings. Imported labels are deliberately
//! preserved (for example, "Captured headers only" is not a confidence rating).
mod html;
#[cfg(test)]
mod tests;

use super::Issue;
pub use crate::report::report::{DEFAULT_TITLE, Messages, Options, Organise};
use crate::{
    Result,
    core::{bytes, write_local, xml::escaped_text as escape},
};
use base64::{Engine, prelude::BASE64_STANDARD, write::EncoderWriter};
use serde::{Deserialize, Serialize};
use std::{io::Write, path::Path, sync::Arc};

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Attachments {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<Attachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<Attachment>,
}

#[derive(Default, Serialize, Deserialize)]
struct WireMessage {
    #[serde(default, rename = "@base64")]
    base64: bool,
    #[serde(default, rename = "$text")]
    text: String,
}

/// Project JSON stores the original bytes as Base64. Legacy XML uses Latin-1.
#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "WireMessage", into = "WireMessage")]
pub struct Attachment(Arc<[u8]>);
impl From<Vec<u8>> for Attachment {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes.into())
    }
}
impl Attachment {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}
impl TryFrom<WireMessage> for Attachment {
    type Error = base64::DecodeError;
    fn try_from(mut m: WireMessage) -> std::result::Result<Self, Self::Error> {
        let data = if m.base64 {
            m.text.retain(|c| !c.is_ascii_whitespace());
            BASE64_STANDARD.decode(m.text)?
        } else if m.text.chars().all(|c| c as u32 <= 255) {
            bytes::bytes(&m.text)
        } else {
            m.text.into_bytes()
        };
        Ok(Self(data.into()))
    }
}
impl From<Attachment> for WireMessage {
    fn from(m: Attachment) -> Self {
        Self {
            base64: true,
            text: BASE64_STANDARD.encode(m.0),
        }
    }
}

#[derive(Clone)]
pub struct Plan {
    pub options: Options,
    pub remediation_detail: bool,
}
impl Default for Plan {
    fn default() -> Self {
        Self {
            options: Options::default(),
            remediation_detail: true,
        }
    }
}

impl Issue {
    pub fn attachment(&self, response: bool) -> Option<&[u8]> {
        let pair = self.messages.as_ref()?;
        (if response {
            pair.response.as_ref()
        } else {
            pair.request.as_ref()
        })
        .map(Attachment::bytes)
    }
    pub fn false_positive(&self) -> bool {
        [&self.severity, &self.confidence]
            .iter()
            .any(|s| s.trim().eq_ignore_ascii_case("false positive"))
    }
    pub fn report_rank(&self) -> usize {
        if self.false_positive() {
            return 99;
        }
        let sev = match self.severity.trim().to_ascii_lowercase().as_str() {
            "critical" => 0,
            "high" => 1,
            "medium" => 2,
            "low" => 3,
            "information" | "informational" | "info" => 4,
            _ => 5,
        };
        let conf = match self.confidence.trim().to_ascii_lowercase().as_str() {
            "certain" | "confirmed" => 0,
            "firm" | "high" => 1,
            "tentative" | "medium" => 2,
            "low" => 3,
            _ => 4,
        };
        sev * 5 + conf
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Written {
    pub issues: usize,
    pub bytes: u64,
}

impl Plan {
    pub fn includes(&self, i: &Issue) -> bool {
        (self.options.false_positives || !i.false_positive())
            && self
                .options
                .types
                .as_ref()
                .is_none_or(|set| set.contains(&i.title))
    }
    pub fn generate(&self, path: &Path, issues: &[Issue]) -> Result<Written> {
        let mut selected = issues
            .iter()
            .filter(|i| self.includes(i))
            .collect::<Vec<_>>();
        selected.sort_by_cached_key(|&i| (i.report_rank(), i.title.as_str()));
        if selected.is_empty() {
            return Err("Select at least one issue to report.".into());
        }
        let mut size = 0;
        write_local(path, true, |out| {
            let mut counted = Counter { out, total: 0 };
            if self.options.html {
                html::render(&mut counted, self, &selected)?;
            } else {
                xml(&mut counted, self, &selected)?;
            }
            size = counted.total;
            Ok(())
        })?;
        Ok(Written {
            issues: selected.len(),
            bytes: size,
        })
    }
}
struct Counter<'a> {
    out: &'a mut dyn Write,
    total: u64,
}
impl Write for Counter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.out.write(buf)?;
        self.total += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

fn capped(data: &[u8], limit: usize) -> &[u8] {
    if limit == 0 {
        data
    } else {
        &data[..data.len().min(limit)]
    }
}

fn xml(out: &mut dyn Write, plan: &Plan, issues: &[&Issue]) -> Result<()> {
    let o = &plan.options;
    writeln!(
        out,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<issues exportTime="{}">"#,
        chrono::Local::now().to_rfc3339()
    )?;
    for i in issues {
        writeln!(out, "  <issue>")?;
        let time = crate::core::log_entry::report_time(&i.time);
        for (tag, value, include) in [
            ("name", &i.title, true),
            ("time", &time, true),
            ("host", &i.host, true),
            ("path", &i.path, true),
            ("parameter", &i.parameter, true),
            ("source", &i.source, true),
            ("raisedBy", &i.raised_by, true),
            ("severity", &i.severity, true),
            ("confidence", &i.confidence, true),
            ("issueBackground", &i.background, o.background),
            ("remediationBackground", &i.remediation, o.remediation),
            ("issueDetail", &i.detail, o.detail),
            (
                "remediationDetail",
                &i.remediation_detail,
                plan.remediation_detail,
            ),
            ("references", &i.references, o.references),
            ("cwe", &i.cwe, o.classifications),
            (
                "vulnerabilityClassifications",
                &i.classifications,
                o.classifications,
            ),
            ("evidence", &i.evidence, true),
        ] {
            if include && !value.is_empty() {
                writeln!(out, "    <{tag}>{}</{tag}>", escape(value))?;
            }
        }
        let mut opened = false;
        for (name, response, mode, limit) in [
            ("request", false, o.requests, o.request_limit),
            ("response", true, o.responses, o.response_limit),
        ] {
            let Some(raw) = i.attachment(response).filter(|_| mode != Messages::None) else {
                continue;
            };
            if !opened {
                writeln!(out, "    <requestresponse>")?;
                opened = true;
            }
            write!(out, "      <{name} base64=\"{}\">", o.base64)?;
            let data = capped(raw, limit);
            if o.base64 {
                let mut encoder = EncoderWriter::new(&mut *out, &BASE64_STANDARD);
                encoder.write_all(data)?;
                encoder.finish()?;
            } else {
                // XML parsers normalize literal CRLF to LF before decoding references.
                write!(
                    out,
                    "{}",
                    escape(&bytes::latin1(data)).replace('\r', "&#13;")
                )?;
            }
            writeln!(out, "</{name}>")?;
        }
        if opened {
            writeln!(out, "    </requestresponse>")?;
        }
        writeln!(out, "  </issue>")?;
    }
    writeln!(out, "</issues>")?;
    Ok(())
}
