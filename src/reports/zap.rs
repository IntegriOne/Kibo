//! Read-only adapter for ZAP's Traditional JSON report, not for its runtime API.

use crate::{Issue, Result};
use serde::Deserialize;
use url::{Position, Url};

const MAX_FINDINGS: usize = 10_000;
const MAX_EXPANDED_TEXT: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct Report {
    #[serde(rename = "@version")]
    _version: String,
    site: Vec<Site>,
}

#[derive(Deserialize)]
struct Site {
    #[serde(rename = "@name")]
    address: String,
    alerts: Vec<Alert>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Alert {
    name: String,
    alert: String,
    riskcode: Option<Code>,
    confidence: Option<Code>,
    cweid: Option<Code>,
    pluginid: Option<Code>,
    wascid: Option<Code>,
    desc: String,
    solution: String,
    otherinfo: String,
    instances: Vec<Instance>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Instance {
    uri: String,
    method: String,
    param: String,
    otherinfo: String,
    evidence: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Code {
    Number(i32),
    Text(String),
}

impl Code {
    fn number(&self) -> Option<i32> {
        match self {
            Self::Number(n) => Some(*n),
            Self::Text(text) => text.trim().parse().ok(),
        }
    }
}

fn label(code: &Option<Code>, labels: &[&str]) -> String {
    code.as_ref()
        .and_then(Code::number)
        .and_then(|n| usize::try_from(n).ok())
        .and_then(|n| labels.get(n))
        .copied()
        .unwrap_or("Unknown")
        .into()
}

fn http_url(url: Url) -> Result<Url> {
    if matches!(url.scheme(), "http" | "https") && url.has_host() {
        Ok(url)
    } else {
        Err("ZAP findings must refer to HTTP(S) addresses".into())
    }
}

pub(super) fn parse(data: &[u8]) -> Result<Vec<Issue>> {
    let report: Report = serde_json::from_slice(data)
        .map_err(|e| format!("Invalid ZAP Traditional JSON report: {e}"))?;
    let mut issues = Vec::new();
    let mut remaining = MAX_EXPANDED_TEXT;
    for site in report.site {
        let base = http_url(Url::parse(&site.address).map_err(|_| "Invalid ZAP site address")?)?;
        for alert in site.alerts {
            let title = if alert.name.trim().is_empty() {
                alert.alert.trim()
            } else {
                alert.name.trim()
            };
            if title.is_empty() {
                return Err("ZAP report contains an alert without a name".into());
            }
            let severity = label(&alert.riskcode, &["Informational", "Low", "Medium", "High"]);
            let confidence = label(
                &alert.confidence,
                &["False Positive", "Low", "Medium", "High", "Confirmed"],
            );
            let positive =
                |code: &Option<Code>| code.as_ref().and_then(Code::number).filter(|&n| n > 0);
            let cwe = positive(&alert.cweid).map_or_else(String::new, |n| format!("CWE-{n}"));
            let wasc = positive(&alert.wascid).map_or_else(String::new, |n| format!("WASC-{n}"));
            let plugin = positive(&alert.pluginid).map_or_else(String::new, |n| n.to_string());
            // Retain site-level alerts that have no individual request instance.
            let fallback = Instance::default();
            let instances = if alert.instances.is_empty() {
                std::slice::from_ref(&fallback)
            } else {
                &alert.instances
            };
            for instance in instances {
                if issues.len() >= MAX_FINDINGS {
                    return Err("ZAP report exceeds 10,000 findings".into());
                }
                let uri = instance.uri.trim();
                let resolved = if uri.is_empty() {
                    None
                } else {
                    Some(http_url(
                        base.join(uri).map_err(|_| "Invalid ZAP instance address")?,
                    )?)
                };
                let url = resolved.as_ref().unwrap_or(&base);
                let host = url.origin().ascii_serialization();
                let path = &url[Position::BeforePath..Position::AfterQuery];
                let source = "ZAP Traditional JSON";
                let otherinfo = if instance.otherinfo.is_empty() {
                    &alert.otherinfo
                } else {
                    &instance.otherinfo
                };
                // Bound repetition of shared alert descriptions before cloning them per instance.
                let size = [
                    title,
                    &severity,
                    &confidence,
                    &host,
                    path,
                    &instance.param,
                    &cwe,
                    &wasc,
                    &plugin,
                    &instance.method,
                    otherinfo,
                    &alert.desc,
                    &alert.solution,
                    &instance.evidence,
                    source,
                    "Method: \n",
                ]
                .into_iter()
                .map(str::len)
                .sum::<usize>();
                remaining = remaining
                    .checked_sub(size)
                    .ok_or("ZAP report expands past 16 MiB of findings text")?;
                let detail = if instance.method.trim().is_empty() {
                    otherinfo.clone()
                } else if otherinfo.is_empty() {
                    format!("Method: {}", instance.method)
                } else {
                    format!("Method: {}\n{otherinfo}", instance.method)
                };
                issues.push(Issue {
                    title: title.into(),
                    severity: severity.clone(),
                    confidence: confidence.clone(),
                    host,
                    path: path.into(),
                    parameter: instance.param.clone(),
                    cwe: cwe.clone(),
                    wasc: wasc.clone(),
                    zap_plugin_id: plugin.clone(),
                    detail,
                    background: alert.desc.clone(),
                    remediation: alert.solution.clone(),
                    evidence: instance.evidence.clone(),
                    source: source.into(),
                    ..Issue::default()
                });
            }
        }
    }
    Ok(issues)
}
