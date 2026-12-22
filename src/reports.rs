use super::{Project, Result, core::xml::escaped_text, read_local, save_local};
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::path::Path;

pub mod wizard;
mod zap;

fn default_revision() -> u64 {
    1
}

fn is_initial_revision(revision: &u64) -> bool {
    *revision <= 1
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Issue {
    #[serde(alias = "name")]
    pub title: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub time: String,
    /// A local review may change the displayed severity. Retain the original
    /// label in the project so "As reported" also works after reopening.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_severity: Option<String>,
    #[serde(
        default = "default_revision",
        skip_serializing_if = "is_initial_revision"
    )]
    pub revision: u64,
    pub severity: String,
    pub confidence: String,
    pub host: String,
    pub path: String,
    pub parameter: String,
    pub cwe: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub zap_plugin_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub wasc: String,
    #[serde(alias = "issueDetail")]
    pub detail: String,
    #[serde(alias = "issueBackground")]
    pub background: String,
    #[serde(alias = "remediationBackground")]
    pub remediation: String,
    #[serde(alias = "remediationDetail", skip_serializing_if = "String::is_empty")]
    pub remediation_detail: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub references: String,
    #[serde(
        alias = "vulnerabilityClassifications",
        skip_serializing_if = "String::is_empty"
    )]
    pub classifications: String,
    #[serde(alias = "raisedBy", skip_serializing_if = "String::is_empty")]
    pub raised_by: String,
    #[serde(rename = "requestresponse", skip_serializing_if = "Option::is_none")]
    pub messages: Option<wizard::Attachments>,
    pub evidence: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub attack: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub found_by: Vec<String>,
}

impl Default for Issue {
    fn default() -> Self {
        Self {
            title: String::new(),
            time: String::new(),
            reported_severity: None,
            revision: 1,
            severity: String::new(),
            confidence: String::new(),
            host: String::new(),
            path: String::new(),
            parameter: String::new(),
            cwe: String::new(),
            zap_plugin_id: String::new(),
            wasc: String::new(),
            detail: String::new(),
            background: String::new(),
            remediation: String::new(),
            remediation_detail: String::new(),
            references: String::new(),
            classifications: String::new(),
            raised_by: String::new(),
            messages: None,
            evidence: String::new(),
            attack: String::new(),
            source: String::new(),
            found_by: Vec::new(),
        }
    }
}

impl Issue {
    pub fn revision(&self) -> u64 {
        self.revision.max(1)
    }

    pub fn is_revision(&self) -> bool {
        self.revision() > 1
    }

    pub fn identity_key(&self) -> (&str, &str, &str, &str, &str) {
        (
            &self.title,
            &self.host,
            &self.path,
            &self.parameter,
            &self.raised_by,
        )
    }

    pub fn add_found_by(&mut self, source: &str) -> bool {
        if self.found_by.is_empty() && !self.source.is_empty() {
            self.found_by.push(self.source.clone());
        }
        let s = source.trim();
        if s.is_empty() || self.found_by.iter().any(|existing| existing == s) {
            return false;
        }
        self.found_by.push(s.to_owned());
        true
    }

    pub fn is_found_by(&self, source: &str) -> bool {
        let s = source.trim();
        !s.is_empty() && (self.source == s || self.found_by.iter().any(|existing| existing == s))
    }

    /// Updates severity while preserving original `reported_severity`, evidence, and attribution.
    pub fn set_severity(&mut self, next: &str) -> bool {
        let next = next.trim();
        if next.is_empty() || self.severity == next {
            return false;
        }
        let initial = self
            .reported_severity
            .get_or_insert_with(|| self.severity.clone());
        let restored = !next.eq_ignore_ascii_case("false positive") && initial == next;
        self.severity = next.to_owned();
        if restored {
            self.reported_severity = None;
        }
        self.revision = self.revision().saturating_add(1);
        true
    }

    pub fn restore_reported_severity(&mut self) -> bool {
        let Some(value) = self.reported_severity.take() else {
            return false;
        };
        if self.severity == value {
            return false;
        }
        self.severity = value;
        self.revision = self.revision().saturating_add(1);
        true
    }

    /// Merges a revised version of the same finding without erasing evidence or attribution.
    pub fn merge_revision(&mut self, incoming: &Self) -> bool {
        let mut changed = false;
        if !incoming.source.is_empty() {
            if self.source.is_empty() {
                self.source = incoming.source.clone();
                changed = true;
            }
            changed |= self.add_found_by(&incoming.source);
        }
        for s in &incoming.found_by {
            changed |= self.add_found_by(s);
        }
        if self.evidence.is_empty() && !incoming.evidence.is_empty() {
            self.evidence = incoming.evidence.clone();
            changed = true;
        }
        if self.attack.is_empty() && !incoming.attack.is_empty() {
            self.attack = incoming.attack.clone();
            changed = true;
        }
        if self.messages.is_none() && incoming.messages.is_some() {
            self.messages = incoming.messages.clone();
            changed = true;
        }
        if self.detail.is_empty() && !incoming.detail.is_empty() {
            self.detail = incoming.detail.clone();
            changed = true;
        }
        if self.background.is_empty() && !incoming.background.is_empty() {
            self.background = incoming.background.clone();
            changed = true;
        }
        if self.remediation.is_empty() && !incoming.remediation.is_empty() {
            self.remediation = incoming.remediation.clone();
            changed = true;
        }
        if self.cwe.is_empty() && !incoming.cwe.is_empty() {
            self.cwe = incoming.cwe.clone();
            changed = true;
        }
        if self.wasc.is_empty() && !incoming.wasc.is_empty() {
            self.wasc = incoming.wasc.clone();
            changed = true;
        }
        if self.classifications.is_empty() && !incoming.classifications.is_empty() {
            self.classifications = incoming.classifications.clone();
            changed = true;
        }
        if self.references.is_empty() && !incoming.references.is_empty() {
            self.references = incoming.references.clone();
            changed = true;
        }
        if !incoming.severity.is_empty()
            && self.severity != incoming.severity
            && !self.false_positive()
        {
            self.reported_severity
                .get_or_insert_with(|| self.severity.clone());
            self.severity = incoming.severity.clone();
            changed = true;
        }
        if changed {
            self.revision = self.revision().saturating_add(1);
        }
        changed
    }

    fn fields<'a>(&'a self, time: &'a str) -> [(&'static str, &'static str, &'a str); 20] {
        [
            ("title", "Title", &self.title),
            ("time", "Time", time),
            ("source", "Source", &self.source),
            ("severity", "Severity", &self.severity),
            ("confidence", "Confidence", &self.confidence),
            ("host", "Host", &self.host),
            ("path", "Path", &self.path),
            ("parameter", "Parameter", &self.parameter),
            ("cwe", "CWE", &self.cwe),
            ("zap_plugin_id", "ZAP type index", &self.zap_plugin_id),
            ("wasc", "WASC", &self.wasc),
            ("detail", "Detail", &self.detail),
            ("background", "Background", &self.background),
            ("remediation", "Remediation", &self.remediation),
            ("evidence", "Evidence", &self.evidence),
            ("attack", "Attack", &self.attack),
            (
                "remediationDetail",
                "Remediation detail",
                &self.remediation_detail,
            ),
            ("references", "References", &self.references),
            (
                "vulnerabilityClassifications",
                "Classifications",
                &self.classifications,
            ),
            ("raisedBy", "Raised by", &self.raised_by),
        ]
    }
}

#[derive(Clone, Copy)]
pub enum FindingsFormat {
    Html,
    Xml,
}

const HTML_HEADER: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kibo Findings</title>
<style>
body{font:16px system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#172335;background:#f5f7fb}
article{padding:0.8rem 1.2rem;margin:1rem 0;background:#fff;border:1px solid #cbd5e1;border-radius:.5rem;break-inside:avoid}
dt{font-weight:bold}dd{margin:0 0 .6rem;white-space:pre-wrap;overflow-wrap:anywhere}
</style></head><body><h1>Kibo Findings</h1>
"#;

#[derive(Deserialize)]
enum Report {
    #[serde(rename = "issues")]
    Issues {
        #[serde(default)]
        issue: Vec<Issue>,
    },
}

fn cell(value: &str) -> String {
    let prefix = if value
        .trim_start_matches(' ')
        .starts_with(['=', '+', '-', '@', '\t', '\r', '\n'])
    {
        "'"
    } else {
        ""
    };
    format!("\"{prefix}{}\"", value.replace('"', "\"\""))
}

impl Project {
    pub fn findings_count(&self) -> usize {
        self.issues.len()
            + self
                .header_audit
                .as_ref()
                .map_or(0, |audit| audit.findings.len())
    }

    pub fn export_findings(&self, path: &Path, format: FindingsFormat) -> Result<usize> {
        let count = self.findings_count();
        let mut out = match format {
            FindingsFormat::Html => format!(
                "{HTML_HEADER}<p>{count} findings and observations. Passive observations are not confirmed vulnerabilities.</p>\n"
            ),
            FindingsFormat::Xml => {
                String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<issues>\n")
            }
        };
        let observed = self.header_audit.iter().flat_map(|audit| &audit.findings);
        for issue in self.issues.iter().chain(observed) {
            let time = crate::core::log_entry::report_time(&issue.time);
            match format {
                FindingsFormat::Html => {
                    writeln!(out, "<article><h2>{}</h2><dl>", escaped_text(&issue.title))?;
                    for (_, label, value) in issue
                        .fields(&time)
                        .into_iter()
                        .skip(1)
                        .filter(|(_, _, v)| !v.is_empty())
                    {
                        writeln!(out, "<dt>{label}</dt><dd>{}</dd>", escaped_text(value))?;
                    }
                    out.push_str("</dl></article>\n");
                }
                FindingsFormat::Xml => {
                    out.push_str("  <issue>\n");
                    for (tag, _, value) in issue.fields(&time) {
                        if value.is_empty() && matches!(tag, "zap_plugin_id" | "wasc" | "attack") {
                            continue;
                        }
                        writeln!(out, "    <{tag}>{}</{tag}>", escaped_text(value))?;
                    }
                    out.push_str("  </issue>\n");
                }
            }
        }
        out.push_str(match format {
            FindingsFormat::Html => "</body></html>\n",
            FindingsFormat::Xml => "</issues>\n",
        });
        save_local(path, out.as_bytes())?;
        Ok(count)
    }

    pub fn import_issues(&mut self, xml: &[u8]) -> Result<()> {
        let Report::Issues { issue } = quick_xml::de::from_reader(xml)?;
        self.issues.extend(issue);
        Ok(())
    }

    pub fn import_findings_file(&mut self, path: &Path) -> Result<usize> {
        let extension = path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or_default();
        if !extension.eq_ignore_ascii_case("json") && !extension.eq_ignore_ascii_case("xml") {
            return Err("Choose a Kibo XML or ZAP Traditional JSON findings report".into());
        }
        let before = self.issues.len();
        let data = read_local(path)?;
        if extension.eq_ignore_ascii_case("json") {
            let imported = zap::parse(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&data))?;
            self.issues.extend(imported);
        } else {
            self.import_issues(&data)?;
        }
        Ok(self.issues.len() - before)
    }

    /// Formats arbitrary `(id, entry)` pairs as CSV preserving row order and 1-based IDs.
    pub fn csv_rows(rows: &[(usize, &crate::Entry)]) -> String {
        let mut out = String::from("number,time,method,url,status,duration_ms\r\n");
        for &(i, e) in rows {
            write!(
                out,
                "{},{},{},{},{},{}\r\n",
                i + 1,
                cell(&crate::core::log_entry::report_time(&e.time)),
                cell(&e.method),
                cell(e.url.as_str()),
                e.status,
                e.duration_ms.map(|v| v.to_string()).unwrap_or_default()
            )
            .unwrap();
        }
        out
    }

    pub fn csv(&self, indices: &[usize]) -> String {
        let rows: Vec<_> = indices
            .iter()
            .filter_map(|&i| self.entries.get(i).map(|e| (i, e)))
            .collect();
        Self::csv_rows(&rows)
    }
}
