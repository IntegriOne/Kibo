//! Project findings recorded by hand, following ui.ManualIssue.
use super::{
    Project,
    issue::{Confidence, Severity},
};
use crate::{Issue, issue_report::Attachments};

/// Take ownership of the evidence when the form opens. A pending message can
/// leave the queue long before the user finishes describing the finding.
pub struct ManualIssue {
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub evidence: String,
    payload: Issue,
}

impl ManualIssue {
    pub fn new(url: &url::Url, request: Vec<u8>, response: Option<Vec<u8>>) -> Self {
        Self {
            title: String::new(),
            severity: Severity::Medium,
            confidence: Confidence::Firm,
            evidence: String::new(),
            payload: Issue {
                host: url.origin().ascii_serialization(),
                path: url.path().to_owned(),
                source: "Manual".into(),
                raised_by: "Manual".into(),
                messages: Some(Attachments {
                    request: Some(request.into()),
                    response: response.filter(|bytes| !bytes.is_empty()).map(Into::into),
                }),
                ..Issue::default()
            },
        }
    }

    #[must_use]
    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = evidence.into();
        self
    }

    pub fn location(&self) -> String {
        format!("{}{}", self.payload.host, self.payload.path)
    }

    pub fn has_response(&self) -> bool {
        self.payload.attachment(true).is_some()
    }

    pub fn record(&self, project: &mut Project, detail: &str) -> Result<(), &'static str> {
        let title = self.title.trim();
        if title.is_empty() {
            return Err("Enter an issue title.");
        }
        // Dedupe.PATH groups by title, service and path, ignoring query values.
        if project.issues.iter().any(|issue| {
            issue.title == title
                && issue.host == self.payload.host
                && issue.path == self.payload.path
        }) {
            return Err("An issue with this title already exists at this path.");
        }
        project.issues.push(Issue {
            title: title.into(),
            time: chrono::Local::now().to_rfc3339(),
            severity: self.severity.to_string(),
            confidence: self.confidence.to_string(),
            detail: detail.trim().into(),
            evidence: self.evidence.trim().into(),
            ..self.payload.clone()
        });
        Ok(())
    }
}
