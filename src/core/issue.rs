//! Saved findings, review metadata and grouping from core.Issue.
use super::{http_message::HttpMessage, http_service::HttpService};
use serde::{Deserialize, Serialize};
use std::{fmt, time::SystemTime};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    High,
    Medium,
    Low,
    #[default]
    Information,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
            Self::Information => "Information",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence {
    Certain,
    #[default]
    Firm,
    Tentative,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Self::Certain => "Certain",
            Self::Firm => "Firm",
            Self::Tentative => "Tentative",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dedupe {
    Site,
    #[default]
    Path,
    Param,
}

fn default_revision() -> u64 {
    1
}

/// Set these fields before calling build. The resulting identity is read-only.
#[derive(Clone, Serialize, Deserialize)]
pub struct IssueDetails {
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub service: Option<HttpService>,
    pub path: String,
    pub param: Option<String>,
    pub detail: String,
    pub background: String,
    pub remediation: String,
    pub request: Option<HttpMessage>,
    pub response: Option<HttpMessage>,
    pub module_id: i32,
    pub cwe: i32,
    pub wasc: i32,
    pub tags: Vec<String>,
    pub references: String,
    pub evidence: String,
    pub dedupe: Dedupe,
    pub check: Option<String>,
}

impl Default for IssueDetails {
    fn default() -> Self {
        Self {
            title: String::new(),
            severity: Severity::Information,
            confidence: Confidence::Firm,
            service: None,
            path: "/".into(),
            param: None,
            detail: String::new(),
            background: String::new(),
            remediation: String::new(),
            request: None,
            response: None,
            module_id: -1,
            cwe: -1,
            wasc: -1,
            tags: Vec::new(),
            references: String::new(),
            evidence: String::new(),
            dedupe: Dedupe::Path,
            check: None,
        }
    }
}

impl IssueDetails {
    pub fn build(self) -> Issue {
        Issue {
            details: self,
            time: SystemTime::now(),
            source: String::new(),
            comment: String::new(),
            attack: String::new(),
            false_positive: false,
            other_locations: Vec::new(),
            found_by: Vec::new(),
            revision: 1,
            reported_severity: None,
        }
    }
    /// The original constructor grouped by parameter. The builder groups by path.
    pub fn build_legacy(self) -> Issue {
        Self {
            dedupe: Dedupe::Param,
            ..self
        }
        .build()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Issue {
    details: IssueDetails,
    pub time: SystemTime,
    #[serde(default)]
    source: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub attack: String,
    #[serde(default)]
    pub false_positive: bool,
    #[serde(default)]
    other_locations: Vec<String>,
    #[serde(default)]
    found_by: Vec<String>,
    #[serde(default = "default_revision")]
    revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reported_severity: Option<Severity>,
}

fn location(path: &str, param: Option<&str>) -> String {
    let path = if path.is_empty() { "/" } else { path };
    match param {
        Some(p) if !p.is_empty() => format!("{path} [{p}]"),
        _ => path.into(),
    }
}

impl Issue {
    pub fn builder(title: impl Into<String>) -> IssueDetails {
        IssueDetails {
            title: title.into(),
            ..Default::default()
        }
    }
    pub fn details(&self) -> &IssueDetails {
        &self.details
    }
    pub fn host(&self) -> &str {
        self.details.service.as_ref().map_or("", HttpService::host)
    }
    pub fn source(&self) -> &str {
        &self.source
    }
    pub fn set_source(&mut self, source: &str) {
        self.add_found_by(source);
        source.clone_into(&mut self.source);
    }
    pub fn severity_label(&self) -> &'static str {
        if self.false_positive {
            "False positive"
        } else {
            self.details.severity.label()
        }
    }
    pub fn revision(&self) -> u64 {
        self.revision.max(1)
    }
    pub fn is_revision(&self) -> bool {
        self.revision() > 1
    }
    pub fn reported_severity(&self) -> Severity {
        self.reported_severity.unwrap_or(self.details.severity)
    }
    pub fn bump_revision(&mut self) {
        self.revision = self.revision().saturating_add(1);
    }
    /// Revises severity while preserving identity, evidence, request/response, and attribution.
    pub fn set_severity(&mut self, severity: Severity) -> bool {
        if self.details.severity == severity {
            return false;
        }
        let initial = self.reported_severity.get_or_insert(self.details.severity);
        let restored = !self.false_positive && *initial == severity;
        self.details.severity = severity;
        if restored {
            self.reported_severity = None;
        }
        self.bump_revision();
        true
    }
    /// Revises confidence while preserving identity, evidence, and attribution.
    pub fn set_confidence(&mut self, confidence: Confidence) -> bool {
        if self.details.confidence == confidence {
            return false;
        }
        self.details.confidence = confidence;
        self.bump_revision();
        true
    }
    /// Updates CWE, WASC, tags, or references while preserving evidence and attribution.
    pub fn update_classification(
        &mut self,
        cwe: Option<i32>,
        wasc: Option<i32>,
        tags: Option<&[String]>,
        references: Option<&str>,
    ) -> bool {
        let mut changed = false;
        if let Some(id) = cwe
            && self.details.cwe != id
        {
            self.details.cwe = id;
            changed = true;
        }
        if let Some(id) = wasc
            && self.details.wasc != id
        {
            self.details.wasc = id;
            changed = true;
        }
        if let Some(new_tags) = tags {
            for tag in new_tags {
                if !self.details.tags.contains(tag) {
                    self.details.tags.push(tag.clone());
                    changed = true;
                }
            }
        }
        if let Some(refs) = references {
            for line in refs.lines().map(str::trim).filter(|line| !line.is_empty()) {
                let already = self
                    .details
                    .references
                    .lines()
                    .any(|existing| existing.trim() == line);
                if !already {
                    if !self.details.references.is_empty()
                        && !self.details.references.ends_with('\n')
                    {
                        self.details.references.push('\n');
                    }
                    self.details.references.push_str(line);
                    changed = true;
                }
            }
        }
        if changed {
            self.bump_revision();
        }
        changed
    }
    /// Merges a repeat sighting or updated revision into this finding without
    /// duplicating the row or dropping existing evidence and attribution.
    pub fn merge_revision(&mut self, incoming: &Self) -> bool {
        let mut changed = false;
        changed |= self.add_location(&incoming.details.path, incoming.details.param.as_deref());
        for loc in &incoming.other_locations {
            if let Some((path, rest)) = loc.split_once(" [") {
                let param = rest.strip_suffix(']');
                changed |= self.add_location(path, param);
            } else {
                changed |= self.add_location(loc, None);
            }
        }
        for source in incoming.sources() {
            changed |= self.add_found_by(source);
        }
        if self.details.evidence.is_empty() && !incoming.details.evidence.is_empty() {
            self.details.evidence = incoming.details.evidence.clone();
            changed = true;
        }
        if self.attack.is_empty() && !incoming.attack.is_empty() {
            self.attack = incoming.attack.clone();
            changed = true;
        }
        if self.details.detail.is_empty() && !incoming.details.detail.is_empty() {
            self.details.detail = incoming.details.detail.clone();
            changed = true;
        }
        if self.details.background.is_empty() && !incoming.details.background.is_empty() {
            self.details.background = incoming.details.background.clone();
            changed = true;
        }
        if self.details.remediation.is_empty() && !incoming.details.remediation.is_empty() {
            self.details.remediation = incoming.details.remediation.clone();
            changed = true;
        }
        if self.details.request.is_none() && incoming.details.request.is_some() {
            self.details.request = incoming.details.request.clone();
            changed = true;
        }
        if self.details.response.is_none() && incoming.details.response.is_some() {
            self.details.response = incoming.details.response.clone();
            changed = true;
        }
        let cwe =
            (self.details.cwe <= 0 && incoming.details.cwe > 0).then_some(incoming.details.cwe);
        let wasc =
            (self.details.wasc <= 0 && incoming.details.wasc > 0).then_some(incoming.details.wasc);
        let refs = (!incoming.details.references.is_empty())
            .then_some(incoming.details.references.as_str());
        let class_changed = self.update_classification(
            cwe,
            wasc,
            (!incoming.details.tags.is_empty()).then_some(incoming.details.tags.as_slice()),
            refs,
        );
        // Bump revision when locations, attribution, evidence, or classification changed above.
        if changed && !class_changed {
            self.bump_revision();
        }
        changed || class_changed
    }
    /// Projects this scanner finding into a report/project `Issue`, preserving
    /// evidence, classifications, attribution, reported severity, and revision.
    pub fn to_report_issue(&self) -> crate::reports::Issue {
        let d = &self.details;
        let classes = crate::core::classifications::of(self)
            .into_iter()
            .map(|entry| entry.label)
            .collect::<Vec<_>>()
            .join("\n");
        let refs = crate::core::classifications::references(self).join("\n");
        let messages = (d.request.is_some() || d.response.is_some()).then(|| {
            crate::issue_report::Attachments {
                request: d.request.as_ref().map(|m| m.raw().to_vec().into()),
                response: d.response.as_ref().map(|m| m.raw().to_vec().into()),
            }
        });
        let found_by: Vec<String> = self.sources().map(str::to_owned).collect();
        let raised_by = d
            .check
            .as_deref()
            .filter(|c| !c.is_empty())
            .map(|c| format!("custom check {c}"))
            .unwrap_or_else(|| found_by.join(", "));
        crate::reports::Issue {
            title: d.title.clone(),
            time: chrono::DateTime::<chrono::Local>::from(self.time).to_rfc3339(),
            reported_severity: self.reported_severity.map(|s| s.label().to_owned()),
            revision: self.revision(),
            severity: self.severity_label().to_owned(),
            confidence: d.confidence.label().to_owned(),
            host: d
                .service
                .as_ref()
                .map_or_else(String::new, HttpService::url),
            path: d.path.clone(),
            parameter: d.param.clone().unwrap_or_default(),
            cwe: (d.cwe > 0).then(|| d.cwe.to_string()).unwrap_or_default(),
            zap_plugin_id: (d.module_id >= 0)
                .then(|| d.module_id.to_string())
                .unwrap_or_default(),
            wasc: (d.wasc > 0).then(|| d.wasc.to_string()).unwrap_or_default(),
            detail: d.detail.clone(),
            background: d.background.clone(),
            remediation: d.remediation.clone(),
            remediation_detail: String::new(),
            references: refs,
            classifications: classes,
            raised_by,
            messages,
            evidence: d.evidence.clone(),
            attack: self.attack.clone(),
            source: self.source.clone(),
            found_by,
        }
    }
    fn primary(&self) -> String {
        location(&self.details.path, self.details.param.as_deref())
    }
    pub fn locations(&self) -> Vec<String> {
        std::iter::once(self.primary())
            .chain(self.other_locations.iter().cloned())
            .collect()
    }
    pub fn location_count(&self) -> usize {
        1 + self.other_locations.len()
    }
    pub fn add_location(&mut self, path: &str, param: Option<&str>) -> bool {
        let label = location(path, param);
        if label == self.primary() || self.other_locations.contains(&label) {
            return false;
        }
        self.other_locations.push(label);
        true
    }
    pub fn sources(&self) -> impl Iterator<Item = &str> {
        // Older snapshots only stored the source.
        let first =
            (self.found_by.is_empty() && !self.source.is_empty()).then_some(self.source.as_str());
        first
            .into_iter()
            .chain(self.found_by.iter().map(String::as_str))
    }
    pub fn found_by(&self, source: &str) -> bool {
        self.sources().any(|s| s == source)
    }
    pub fn add_found_by(&mut self, source: &str) -> bool {
        if self.found_by.is_empty() && !self.source.is_empty() {
            self.found_by.push(self.source.clone());
        }
        if source.is_empty() || self.found_by(source) {
            return false;
        }
        self.found_by.push(source.into());
        true
    }
    pub fn rank(&self) -> u8 {
        if self.false_positive {
            return 13;
        }
        let ranks = match self.details.severity {
            Severity::High => [1, 2, 4],
            Severity::Medium => [3, 5, 7],
            Severity::Low => [6, 8, 9],
            Severity::Information => [10, 11, 12],
        };
        match self.details.confidence {
            Confidence::Certain => ranks[0],
            Confidence::Firm => ranks[1],
            Confidence::Tentative => ranks[2],
        }
    }
    pub fn dedupe_key(&self) -> String {
        use std::fmt::Write;
        let d = &self.details;
        let mut key = format!("{} ", d.title);
        if let Some(s) = &d.service {
            let _ = write!(key, "{}://{}:{}", s.protocol(), s.host(), s.port());
        }
        if d.dedupe != Dedupe::Site {
            let _ = write!(key, " {}", d.path);
        }
        if d.dedupe == Dedupe::Param {
            let _ = write!(key, " {}", d.param.as_deref().unwrap_or_default());
        }
        if let Some(name) = &d.check {
            let _ = write!(key, " #{name}");
        }
        key
    }
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(service) = &self.details.service {
            write!(f, "{service}")?;
        }
        f.write_str(&self.details.path)?;
        if let Some(param) = &self.details.param {
            write!(f, "  [{param}]")?;
        }
        if !self.other_locations.is_empty() {
            write!(f, "  (+{} more)", self.other_locations.len())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changing_severity_keeps_single_entry_evidence_attribution_and_bumps_revision() {
        let svc = HttpService::new("example.invalid", 443, true);
        let mut details = Issue::builder("XSS");
        details.severity = Severity::Medium;
        details.confidence = Confidence::Firm;
        details.service = Some(svc);
        details.path = "/search".into();
        details.param = Some("q".into());
        details.evidence = "<script>alert(1)</script>".into();
        details.cwe = 79;
        let mut f = details.build();
        f.set_source("Live audit");

        assert_eq!(f.revision(), 1);
        assert!(!f.is_revision());
        let original_key = f.dedupe_key();

        assert!(f.set_severity(Severity::High));
        assert!(f.is_revision());
        assert_eq!(f.revision(), 2);
        assert_eq!(f.dedupe_key(), original_key);
        assert_eq!(f.severity_label(), "High");
        assert_eq!(f.reported_severity(), Severity::Medium);
        assert_eq!(f.details().evidence, "<script>alert(1)</script>");
        assert_eq!(f.source(), "Live audit");
        assert!(f.found_by("Live audit"));
    }

    #[test]
    fn classification_update_preserves_evidence_and_attribution() {
        let mut details = Issue::builder("Header issue");
        details.severity = Severity::Low;
        details.confidence = Confidence::Certain;
        details.path = "/login".into();
        details.evidence = "Set-Cookie: sid=1".into();
        details.check = Some("cookie-flags".into());
        let mut f = details.build();
        f.set_source("Passive scanner");

        assert!(f.update_classification(
            Some(614),
            Some(13),
            Some(&["OWASP_2021_A05".to_string()]),
            Some("https://cwe.mitre.org/data/definitions/614.html"),
        ));
        assert!(f.is_revision());
        assert_eq!(f.revision(), 2);
        assert_eq!(f.details().cwe, 614);
        assert_eq!(f.details().wasc, 13);
        assert_eq!(f.details().evidence, "Set-Cookie: sid=1");
        assert_eq!(f.source(), "Passive scanner");
        assert!(f.found_by("Passive scanner"));
        let report = f.to_report_issue();
        assert_eq!(report.revision(), 2);
        assert!(report.is_found_by("Passive scanner"));
        assert!(report.classifications.contains("CWE-614"));
    }
}
