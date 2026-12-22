//! Local finding entry from ui.ManualIssue.
use crate::core::{
    http_message::HttpMessage,
    http_service::HttpService,
    issue::{Confidence, Dedupe, Issue, Severity},
};

pub struct ManualIssue {
    pub title: String,
    pub detail: String,
    pub evidence: String,
    pub severity: Severity,
    pub confidence: Confidence,
    service: Option<HttpService>,
    request: Option<HttpMessage>,
    response: Option<HttpMessage>,
}
pub enum Decision {
    Editing,
    Cancel,
    Record(Issue),
}
impl ManualIssue {
    /// Snapshot the exchange when the dialog opens, independently of later editor changes.
    pub fn new(
        service: Option<&HttpService>,
        request: Option<&HttpMessage>,
        response: Option<&HttpMessage>,
    ) -> Self {
        Self {
            title: String::new(),
            detail: String::new(),
            evidence: String::new(),
            severity: Severity::Medium,
            confidence: Confidence::Firm,
            service: service.cloned(),
            request: request.cloned(),
            response: response.cloned(),
        }
    }
    pub fn record(&self) -> Option<Issue> {
        let title = self.title.trim();
        if title.is_empty() {
            return None;
        }
        let mut d = Issue::builder(title);
        d.service = self.service.clone();
        d.severity = self.severity;
        d.confidence = self.confidence;
        d.detail = self.detail.trim().to_owned();
        d.evidence = self.evidence.trim().to_owned();
        d.dedupe = Dedupe::Path;
        if let Some(request) = &self.request {
            d.path = request.path();
            d.request = Some(request.clone());
        }
        d.response = self.response.clone();
        let mut issue = d.build();
        issue.set_source("Manual");
        Some(issue)
    }
}
