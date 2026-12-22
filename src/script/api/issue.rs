//! Finding values from script.api.Issue.
pub use crate::core::issue::{Confidence, Dedupe, Severity};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    title: String,
    severity: Severity,
    confidence: Confidence,
    dedupe: Dedupe,
    detail: String,
    remediation: String,
    evidence: String,
    param: Option<String>,
}

impl Issue {
    pub fn new(title: &str, severity: Severity) -> Result<Self, &'static str> {
        let title = title.trim();
        if title.is_empty() {
            return Err("an issue needs a title");
        }
        Ok(Self {
            title: title.into(),
            severity,
            confidence: Confidence::Firm,
            dedupe: Dedupe::Path,
            detail: String::new(),
            remediation: String::new(),
            evidence: String::new(),
            param: None,
        })
    }
    pub fn title(&self) -> &str {
        &self.title
    }
    pub fn severity(&self) -> Severity {
        self.severity
    }
    pub fn confidence(&self) -> Confidence {
        self.confidence
    }
    pub fn dedupe(&self) -> Dedupe {
        self.dedupe
    }
    pub fn detail(&self) -> &str {
        &self.detail
    }
    pub fn remediation(&self) -> &str {
        &self.remediation
    }
    pub fn evidence(&self) -> &str {
        &self.evidence
    }
    pub fn param(&self) -> Option<&str> {
        self.param.as_deref()
    }
    #[must_use]
    pub fn with_confidence(self, confidence: Confidence) -> Self {
        Self { confidence, ..self }
    }
    #[must_use]
    pub fn with_dedupe(self, dedupe: Dedupe) -> Self {
        Self { dedupe, ..self }
    }
    #[must_use]
    pub fn with_detail(self, detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            ..self
        }
    }
    #[must_use]
    pub fn with_remediation(self, remediation: impl Into<String>) -> Self {
        Self {
            remediation: remediation.into(),
            ..self
        }
    }
    #[must_use]
    pub fn with_evidence(self, evidence: impl Into<String>) -> Self {
        Self {
            evidence: evidence.into(),
            ..self
        }
    }
    #[must_use]
    pub fn with_param(self, param: Option<String>) -> Self {
        Self { param, ..self }
    }
}
