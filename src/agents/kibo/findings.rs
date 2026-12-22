//! KiboFinding lifecycle (modeled on reference/ARTEX `agent/finding_fingerprint.go`,
//! `agent/finding_workflow.go`, `agent/finding_recorder.go`).
//!
//! A finding enters as a *proposal* backed by evidence, gets fingerprinted so
//! the same issue observed twice dedups instead of multiplying, then flows
//! through verification and triage. False positives, duplicates, and ignored
//! findings are excluded from report counts the way Kibo's report status rules
//! handle them.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KiboSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl KiboSeverity {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "info" | "information" | "informational" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" | "med" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" | "crit" => Some(Self::Critical),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PocMode {
    /// Findings only promote to `Verified` when both attack and control runs pass.
    #[default]
    Required,
    /// Unproven findings remain visible as `Proposed` with the PoC failure reason attached.
    Attach,
    /// Skip mechanical dual-run PoC checks.
    Off,
}

impl PocMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "required" | "strict" => Some(Self::Required),
            "attach" | "optional" => Some(Self::Attach),
            "off" | "none" | "disabled" => Some(Self::Off),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PocStatus {
    Proven,
    Unproven,
    Off,
}

/// Mechanical dual-run proof-of-concept verification record (`attack` vs `control`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PocVerification {
    pub status: PocStatus,
    #[serde(default)]
    pub mode: PocMode,
    pub attack_request: String,
    pub attack_response_digest: String,
    pub control_request: String,
    pub control_response_digest: String,
    pub diff_summary: String,
    pub reason: String,
}

/// Evaluates whether a dual-run replay (`attack` vs `control`) proves a finding.
/// Confirmed (`Proven`) strictly requires `attack_hit == true` AND `control_hit == false`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_dual_run_poc(
    mode: PocMode,
    attack_request: impl Into<String>,
    attack_response_digest: impl Into<String>,
    attack_hit: bool,
    control_request: impl Into<String>,
    control_response_digest: impl Into<String>,
    control_hit: bool,
    diff_summary: impl Into<String>,
) -> PocVerification {
    let attack_req = crate::agents::automation::redact_secrets_unbounded(&attack_request.into(), "");
    let control_req = crate::agents::automation::redact_secrets_unbounded(&control_request.into(), "");
    let diff = crate::agents::automation::redact_secrets_unbounded(&diff_summary.into(), "");
    let (status, reason) = if mode == PocMode::Off {
        (PocStatus::Off, "PoC verification disabled (mode=off).".to_owned())
    } else if attack_req.trim().is_empty() || control_req.trim().is_empty() {
        (
            PocStatus::Unproven,
            "Dual-run PoC requires both non-empty attack and control requests.".to_owned(),
        )
    } else if attack_hit && !control_hit {
        (
            PocStatus::Proven,
            "POC-CONFIRMED: attack triggered expected indicator while control did not.".to_owned(),
        )
    } else if !attack_hit {
        (
            PocStatus::Unproven,
            "Attack replay did not reproduce the expected vulnerability indicator.".to_owned(),
        )
    } else {
        (
            PocStatus::Unproven,
            "Control replay also triggered the same indicator (likely false positive or weak marker)."
                .to_owned(),
        )
    };
    PocVerification {
        status,
        mode,
        attack_request: attack_req,
        attack_response_digest: attack_response_digest.into(),
        control_request: control_req,
        control_response_digest: control_response_digest.into(),
        diff_summary: diff,
        reason,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KiboFindingStatus {
    /// Proposed by the agent, not yet verified.
    Proposed,
    /// Reviewers disagreed on validity/severity, or PoC is inconclusive.
    Uncertain,
    /// Verified with evidence (replay, diff, OOB interaction).
    Verified,
    /// Accepted for the report.
    Accepted,
    /// Excluded from reports.
    FalsePositive,
    Duplicate,
    Ignored,
}

impl KiboFindingStatus {
    /// Kibo report rules: positives are proposed/verified/accepted only.
    pub fn counts_toward_report(self) -> bool {
        matches!(self, Self::Proposed | Self::Verified | Self::Accepted)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboFinding {
    pub id: u64,
    pub title: String,
    pub severity: KiboSeverity,
    pub host: String,
    pub path: String,
    pub evidence: String,
    pub status: KiboFindingStatus,
    /// How many independent observations collapsed into this finding.
    pub observations: usize,
    pub fingerprint: String,
    pub recorded_at: i64,
    #[serde(default)]
    pub poc: Option<PocVerification>,
    #[serde(default)]
    pub poc_warnings: Vec<String>,
}

/// Stable content fingerprint (Kibo `finding_fingerprint.go`): normalized
/// host + path + title, so near-duplicate records collapse.
pub fn fingerprint(host: &str, path: &str, title: &str) -> String {
    let norm = |s: &str| {
        s.trim()
            .to_ascii_lowercase()
            .split('/')
            .filter(|seg| !(seg.is_empty() || seg.parse::<u64>().is_ok()))
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut hasher = Sha256::new();
    hasher.update(normalize_host(host).as_bytes());
    hasher.update([0]);
    hasher.update(norm(path).as_bytes());
    hasher.update([0]);
    hasher.update(norm(title).as_bytes());
    hex::encode(&hasher.finalize()[..12])
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .to_ascii_lowercase()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split(['/', ':'])
        .next()
        .unwrap_or("")
        .to_owned()
}

/// Deduplicating finding workflow (Kibo `finding_workflow.go`).
#[derive(Clone, Debug, Default)]
pub struct KiboFindingWorkflow {
    findings: Vec<KiboFinding>,
    by_fingerprint: std::collections::BTreeMap<String, usize>,
    next_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KiboRecordOutcome {
    /// New finding registered at `id`.
    Created(u64),
    /// Collapsed into existing finding `id` (duplicate observation).
    Duplicate(u64),
    /// Explicitly ignored or previously excluded finding stayed excluded.
    Excluded(u64),
}

impl KiboFindingWorkflow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a proposed finding; duplicates collapse into the original record.
    pub fn record(
        &mut self,
        title: impl Into<String>,
        severity: KiboSeverity,
        host: &str,
        path: &str,
        evidence: impl Into<String>,
        now_ts: i64,
    ) -> KiboRecordOutcome {
        let title = title.into();
        let fp = fingerprint(host, path, &title);
        if let Some(&idx) = self.by_fingerprint.get(&fp) {
            let f = &mut self.findings[idx];
            f.observations += 1;
            return if f.status.counts_toward_report() {
                KiboRecordOutcome::Duplicate(f.id)
            } else {
                KiboRecordOutcome::Excluded(f.id)
            };
        }
        let id = self.next_id;
        self.next_id += 1;
        self.by_fingerprint.insert(fp.clone(), self.findings.len());
        self.findings.push(KiboFinding {
            id,
            title,
            severity,
            host: normalize_host(host),
            path: path.trim().to_owned(),
            evidence: crate::agents::automation::redact_secrets_unbounded(&evidence.into(), ""),
            status: KiboFindingStatus::Proposed,
            observations: 1,
            fingerprint: fp,
            recorded_at: now_ts,
            poc: None,
            poc_warnings: Vec::new(),
        });
        KiboRecordOutcome::Created(id)
    }

    pub fn findings(&self) -> &[KiboFinding] {
        &self.findings
    }

    pub fn get(&self, id: u64) -> Option<&KiboFinding> {
        self.findings.iter().find(|f| f.id == id)
    }

    fn get_mut(&mut self, id: u64) -> Option<&mut KiboFinding> {
        self.findings.iter_mut().find(|f| f.id == id)
    }

    /// Marks a finding verified only when structural evidence is present and no
    /// required dual-run PoC is marked `Unproven`.
    pub fn verify(&mut self, id: u64) -> bool {
        let Some(f) = self.get_mut(id) else {
            return false;
        };
        if f.evidence.trim().is_empty() {
            return false;
        }
        if f.poc
            .as_ref()
            .is_some_and(|p| p.mode == PocMode::Required && p.status == PocStatus::Unproven)
        {
            return false;
        }
        f.status = KiboFindingStatus::Verified;
        true
    }

    /// Attaches a dual-run PoC verification record (`attack` vs `control`) and
    /// promotes `Proposed`/`Uncertain` → `Verified` only when proven (or when
    /// `mode == PocMode::Off`). Unproven findings in `Required` mode move to
    /// `Uncertain` so they never inflate confirmed report counts.
    pub fn verify_with_poc(&mut self, id: u64, poc: PocVerification, warnings: Vec<String>) -> bool {
        let Some(f) = self.get_mut(id) else {
            return false;
        };
        let next_status = match (poc.mode, poc.status) {
            (_, PocStatus::Proven) => KiboFindingStatus::Verified,
            (PocMode::Off, _) => KiboFindingStatus::Verified,
            (PocMode::Required, PocStatus::Unproven) => KiboFindingStatus::Uncertain,
            (PocMode::Attach, PocStatus::Unproven) | (_, PocStatus::Off) => f.status,
        };
        f.poc = Some(poc);
        f.poc_warnings = warnings;
        f.status = next_status;
        true
    }

    /// Applies a 3-agent council decision (status + floor-adjusted severity).
    /// Refuses promotion to `Verified`/`Accepted` when evidence is empty.
    pub fn apply_council(&mut self, id: u64, status: KiboFindingStatus, severity: KiboSeverity) -> bool {
        let Some(f) = self.get_mut(id) else {
            return false;
        };
        if matches!(status, KiboFindingStatus::Verified | KiboFindingStatus::Accepted)
            && f.evidence.trim().is_empty()
        {
            return false;
        }
        f.status = status;
        f.severity = severity;
        true
    }

    /// Findings whose PoC check is unproven or council verdict is uncertain.
    pub fn unproven(&self) -> Vec<&KiboFinding> {
        self.findings
            .iter()
            .filter(|f| {
                f.status == KiboFindingStatus::Uncertain
                    || f.poc.as_ref().is_some_and(|p| p.status == PocStatus::Unproven)
            })
            .collect()
    }

    /// Triage transitions: accept, mark false positive, ignore, or unmark.
    pub fn triage(&mut self, id: u64, status: KiboFindingStatus) -> bool {
        matches!(
            status,
            KiboFindingStatus::Accepted
                | KiboFindingStatus::FalsePositive
                | KiboFindingStatus::Ignored
                | KiboFindingStatus::Proposed
        ) && self.set_status(id, status)
    }

    fn set_status(&mut self, id: u64, status: KiboFindingStatus) -> bool {
        if let Some(f) = self.get_mut(id) {
            f.status = status;
            true
        } else {
            false
        }
    }

    /// Reportable findings: positive statuses only, sorted by severity (desc).
    pub fn reportable(&self) -> Vec<&KiboFinding> {
        let mut out: Vec<&KiboFinding> = self
            .findings
            .iter()
            .filter(|f| f.status.counts_toward_report())
            .collect();
        out.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(&b.id)));
        out
    }

    /// Bounded Markdown digest for prompts.
    pub fn prompt_digest(&self) -> String {
        use std::fmt::Write;
        let all = self.reportable();
        let mut out = format!("Findings ({} reportable):\n", all.len());
        for f in all.iter().take(24) {
            let _ = writeln!(
                out,
                "- [{}] {} at {}{} (status {:?}, {} observation(s))",
                f.severity.label(),
                f.title,
                f.host,
                f.path,
                f.status,
                f.observations,
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_normalizes_host_path_and_title() {
        let a = fingerprint(
            "https://QA.local:8443",
            "/api/v2/login",
            "SQL injection in login",
        );
        let b = fingerprint("qa.local", "api/v2/login/123", "sql injection in login");
        assert_eq!(a, b);
        let c = fingerprint("other.test", "/api/v2/login", "SQL injection in login");
        assert_ne!(a, c);
    }

    #[test]
    fn duplicates_collapse_and_excluded_stay_excluded() {
        let mut wf = KiboFindingWorkflow::new();
        let first = wf.record(
            "CORS wildcard",
            KiboSeverity::Medium,
            "qa.local",
            "/api",
            "ACAO: *",
            10,
        );
        assert!(matches!(first, KiboRecordOutcome::Created(0)));
        let dup = wf.record(
            "CORS  wildcard",
            KiboSeverity::Medium,
            "https://qa.local/",
            "/api",
            "ACAO: * again",
            11,
        );
        assert_eq!(dup, KiboRecordOutcome::Duplicate(0));
        assert_eq!(wf.get(0).expect("finding").observations, 2);

        wf.triage(0, KiboFindingStatus::FalsePositive);
        let again = wf.record(
            "CORS wildcard",
            KiboSeverity::Medium,
            "qa.local",
            "/api",
            "third sight",
            12,
        );
        assert_eq!(again, KiboRecordOutcome::Excluded(0));
        assert_eq!(wf.get(0).expect("finding").observations, 3);
        assert!(wf.reportable().is_empty());
    }

    #[test]
    fn verify_and_reportable_sort_by_severity() {
        let mut wf = KiboFindingWorkflow::new();
        wf.record("Low one", KiboSeverity::Low, "h.test", "/a", "e", 1);
        wf.record(
            "Critical one",
            KiboSeverity::Critical,
            "h.test",
            "/b",
            "e",
            2,
        );
        wf.record("High one", KiboSeverity::High, "h.test", "/c", "e", 3);
        assert!(wf.verify(1));
        assert!(!wf.verify(99));
        wf.triage(2, KiboFindingStatus::Accepted);
        let order: Vec<&str> = wf.reportable().iter().map(|f| f.title.as_str()).collect();
        assert_eq!(order, ["Critical one", "High one", "Low one"]);
        assert!(
            wf.reportable()
                .iter()
                .all(|f| f.status.counts_toward_report())
        );
        let digest = wf.prompt_digest();
        assert!(digest.contains("Critical one"));
    }

    #[test]
    fn dual_run_poc_requires_attack_hit_and_control_miss() {
        let mut wf = KiboFindingWorkflow::new();
        wf.record("IDOR read", KiboSeverity::High, "qa.local", "/api/orders/2", "data", 1);

        // Both attack and control hit -> unproven, moved to Uncertain under Required mode.
        let weak = evaluate_dual_run_poc(
            PocMode::Required,
            "GET /api/orders/2",
            "h1",
            true,
            "GET /api/orders/1",
            "h2",
            true,
            "both returned marker",
        );
        assert_eq!(weak.status, PocStatus::Unproven);
        wf.verify_with_poc(0, weak, Vec::new());
        assert_eq!(wf.get(0).expect("f").status, KiboFindingStatus::Uncertain);
        assert_eq!(wf.unproven().len(), 1);

        // Attack hit + control miss -> Proven -> Verified.
        let strong = evaluate_dual_run_poc(
            PocMode::Required,
            "GET /api/orders/2",
            "h1",
            true,
            "GET /api/orders/2 (anon)",
            "h3",
            false,
            "attack=200 vs control=403",
        );
        assert_eq!(strong.status, PocStatus::Proven);
        wf.verify_with_poc(0, strong, vec!["review external host".into()]);
        assert_eq!(wf.get(0).expect("f").status, KiboFindingStatus::Verified);
        assert!(wf.unproven().is_empty());
        assert_eq!(wf.get(0).expect("f").poc_warnings.len(), 1);
    }

    #[test]
    fn verify_and_council_reject_empty_evidence_and_redact_secrets() {
        let mut wf = KiboFindingWorkflow::new();
        wf.record("Empty ev", KiboSeverity::High, "qa.local", "/x", "   ", 1);
        assert!(!wf.verify(0), "empty evidence must not promote to Verified");
        assert!(
            !wf.apply_council(0, KiboFindingStatus::Verified, KiboSeverity::High),
            "council must not verify empty evidence"
        );
        assert!(
            !wf.apply_council(0, KiboFindingStatus::Accepted, KiboSeverity::High),
            "council must not accept empty evidence"
        );

        let missing_req = evaluate_dual_run_poc(
            PocMode::Required,
            "",
            "h1",
            true,
            "GET /control",
            "h2",
            false,
            "missing attack request",
        );
        assert_eq!(missing_req.status, PocStatus::Unproven);

        wf.record(
            "Leak test",
            KiboSeverity::Medium,
            "qa.local",
            "/leak",
            "Authorization: Bearer super_secret_token_123",
            2,
        );
        let stored_ev = &wf.get(1).expect("leak finding").evidence;
        assert!(
            !stored_ev.contains("super_secret_token_123"),
            "finding evidence must redact secrets: {stored_ev}"
        );
    }
}
