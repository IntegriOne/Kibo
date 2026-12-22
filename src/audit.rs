use crate::{Entry, Issue, engine::review_captured_response};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Serialize, Deserialize)]
pub struct HeaderAudit {
    pub checked_responses: usize,
    pub findings: Vec<Issue>,
}

pub fn audit_headers(entries: &[Entry]) -> HeaderAudit {
    let mut audit = HeaderAudit {
        checked_responses: 0,
        findings: Vec::new(),
    };
    let mut seen = HashSet::new();
    for entry in entries.iter().rev() {
        let https = match entry.url.scheme() {
            "https" => true,
            "http" => false,
            _ => continue,
        };
        let Some(reviews) = review_captured_response(https, &entry.method, &entry.response) else {
            continue;
        };
        audit.checked_responses += 1;
        if reviews.is_empty() {
            continue;
        }
        let origin = entry.origin();
        let path = entry.url.path();
        for rule in reviews {
            if !seen.insert((origin.clone(), path, rule)) {
                continue;
            }
            audit.findings.push(Issue {
                title: format!("Review {}", rule.header()),
                severity: "Information".into(),
                confidence: "Captured headers only".into(),
                host: origin.clone(),
                path: path.into(),
                evidence: rule.evidence().into(),
                remediation: rule.recommendation().into(),
                source: "Header review".into(),
                ..Issue::default()
            });
        }
    }
    audit
}
