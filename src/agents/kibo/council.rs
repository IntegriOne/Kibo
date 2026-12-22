//! 3-Agent Verification Council (Advocate + Skeptic + Judge) with raise-only
//! CWE/BugClass severity floors.
//!
//! Modeled on OpenHack's `confirmationGap()` (`scanner.ts`) and `severity.py`:
//! a candidate finding is only confirmed when both independent Advocate and
//! Skeptic passes agree it is validated AND all three roles agree on the final
//! severity (after applying the raise-only BugClass severity floor).

use super::bug_matrix::{BugClass, apply_severity_floor};
use super::findings::{KiboFinding, KiboFindingStatus, KiboSeverity};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CouncilRole {
    Advocate,
    Skeptic,
    Judge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CouncilVerdictKind {
    Validated,
    Rejected,
    Uncertain,
}

impl CouncilVerdictKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "validated" | "confirmed" | "verified" | "valid" => Some(Self::Validated),
            "rejected" | "false_positive" | "fp" | "refuted" | "invalid" => Some(Self::Rejected),
            "uncertain" | "inconclusive" | "pending" => Some(Self::Uncertain),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CouncilAssessment {
    pub role: CouncilRole,
    pub verdict: CouncilVerdictKind,
    pub severity: KiboSeverity,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CouncilDecision {
    pub status: KiboFindingStatus,
    pub final_severity: KiboSeverity,
    pub floor_note: Option<String>,
    pub confirmation_gap: Option<String>,
    pub summary: String,
}

/// Evaluates Advocate, Skeptic, and Judge assessments using OpenHack's strict
/// confirmation rules plus a raise-only [`BugClass`] severity floor.
pub fn evaluate_council(
    advocate: &CouncilAssessment,
    skeptic: &CouncilAssessment,
    judge: &CouncilAssessment,
    bug_class: Option<BugClass>,
    allow_low_confirmation: bool,
) -> CouncilDecision {
    let apply = |sev: KiboSeverity| match bug_class {
        Some(bc) => apply_severity_floor(sev, bc),
        None => (sev, None),
    };
    let (adv_sev, _) = apply(advocate.severity);
    let (sk_sev, _) = apply(skeptic.severity);
    let (judge_sev, floor_note) = apply(judge.severity);

    let confirmation_gap = if judge.verdict == CouncilVerdictKind::Validated {
        if advocate.verdict != CouncilVerdictKind::Validated
            || skeptic.verdict != CouncilVerdictKind::Validated
        {
            Some("independent Advocate and Skeptic passes disagree on validity".to_owned())
        } else if adv_sev != sk_sev || sk_sev != judge_sev {
            Some(format!(
                "reviewers disagree on severity (advocate={}, skeptic={}, judge={})",
                adv_sev.label(),
                sk_sev.label(),
                judge_sev.label()
            ))
        } else if !allow_low_confirmation && judge_sev <= KiboSeverity::Low {
            Some("all reviewers rated impact as Low/Info".to_owned())
        } else {
            None
        }
    } else {
        None
    };

    let status = match (&confirmation_gap, judge.verdict) {
        (Some(_), _) => KiboFindingStatus::Uncertain,
        (None, CouncilVerdictKind::Validated) => KiboFindingStatus::Verified,
        (None, CouncilVerdictKind::Rejected) => KiboFindingStatus::FalsePositive,
        (None, CouncilVerdictKind::Uncertain) => KiboFindingStatus::Uncertain,
    };

    let mut summary = format!(
        "Advocate: {:?} ({}) — {}\nSkeptic: {:?} ({}) — {}\nJudge: {:?} ({}) — {}",
        advocate.verdict,
        adv_sev.label(),
        advocate.reason.trim(),
        skeptic.verdict,
        sk_sev.label(),
        skeptic.reason.trim(),
        judge.verdict,
        judge_sev.label(),
        judge.reason.trim(),
    );
    if let Some(note) = &floor_note {
        summary.push_str(&format!("\nSeverity floor: {note}"));
    }
    if let Some(gap) = &confirmation_gap {
        summary.push_str(&format!("\nConfirmation withheld: {gap}."));
    }

    CouncilDecision {
        status,
        final_severity: judge_sev,
        floor_note,
        confirmation_gap,
        summary,
    }
}

/// Structured prompts for running Advocate and Skeptic in parallel subagents
/// (within `MAX_SUBAGENTS_PER_TURN`) followed by Judge synthesis.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CouncilPromptPack {
    pub finding_id: u64,
    pub advocate_prompt: String,
    pub skeptic_prompt: String,
    pub judge_prompt_template: String,
}

pub fn build_council_prompts(finding: &KiboFinding, bug_class: Option<BugClass>) -> CouncilPromptPack {
    let class_line = bug_class
        .map(|bc| format!("BugClass: {} ({})", bc.label(), bc.id()))
        .unwrap_or_else(|| "BugClass: unspecified".to_owned());
    let context = format!(
        "Finding #{id}: {title}\nSeverity: {sev}\n{class_line}\nTarget: {host}{path}\nEvidence:\n{ev}",
        id = finding.id,
        title = finding.title,
        sev = finding.severity.label(),
        host = finding.host,
        path = finding.path,
        ev = finding.evidence,
    );
    CouncilPromptPack {
        finding_id: finding.id,
        advocate_prompt: format!(
            "You are the independent ADVOCATE reviewer. Build the strongest honest evidence-backed case for this candidate. Check attacker control, reachability, missing guards, and concrete impact. Return verdict (validated|rejected|uncertain), severity (info|low|medium|high|critical), and concise reason.\n\n{context}"
        ),
        skeptic_prompt: format!(
            "You are the independent SKEPTIC reviewer. Actively try to disprove this candidate. Check authentication/authorization guards, framework escaping, non-exploitability, false-positive patterns, and missing control proof. Return verdict (validated|rejected|uncertain), severity (info|low|medium|high|critical), and concise reason.\n\n{context}"
        ),
        judge_prompt_template: format!(
            "You are the independent JUDGE reviewer. Re-check the cited evidence alongside the Advocate and Skeptic assessments. Never rubber-stamp either side; keep unresolved claims uncertain. Return verdict (validated|rejected|uncertain), severity (info|low|medium|high|critical), and concise reason.\n\n{context}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assess(role: CouncilRole, verdict: CouncilVerdictKind, severity: KiboSeverity, reason: &str) -> CouncilAssessment {
        CouncilAssessment {
            role,
            verdict,
            severity,
            reason: reason.to_owned(),
        }
    }

    #[test]
    fn council_confirms_only_on_unanimous_validity_and_severity_with_floor() {
        let adv = assess(CouncilRole::Advocate, CouncilVerdictKind::Validated, KiboSeverity::Medium, "owner B read owner A record");
        let sk = assess(CouncilRole::Skeptic, CouncilVerdictKind::Validated, KiboSeverity::Medium, "no ownership filter found");
        let judge = assess(CouncilRole::Judge, CouncilVerdictKind::Validated, KiboSeverity::Medium, "confirmed cross-tenant read");

        // IDOR floor raises Medium -> High across all three consistently.
        let decision = evaluate_council(&adv, &sk, &judge, Some(BugClass::IdorBola), false);
        assert_eq!(decision.status, KiboFindingStatus::Verified);
        assert_eq!(decision.final_severity, KiboSeverity::High);
        assert!(decision.floor_note.is_some());
        assert!(decision.confirmation_gap.is_none());

        // Skeptic rejection withholds confirmation -> Uncertain.
        let sk_no = assess(CouncilRole::Skeptic, CouncilVerdictKind::Rejected, KiboSeverity::High, "auth check exists");
        let split = evaluate_council(&adv, &sk_no, &judge, Some(BugClass::IdorBola), false);
        assert_eq!(split.status, KiboFindingStatus::Uncertain);
        assert!(split.confirmation_gap.is_some());

        // Severity disagreement withholds confirmation -> Uncertain.
        let judge_crit = assess(CouncilRole::Judge, CouncilVerdictKind::Validated, KiboSeverity::Critical, "admin leak");
        let sev_split = evaluate_council(&adv, &sk, &judge_crit, Some(BugClass::IdorBola), false);
        assert_eq!(sev_split.status, KiboFindingStatus::Uncertain);
        assert!(sev_split.confirmation_gap.as_deref().unwrap_or("").contains("severity"));
    }

    #[test]
    fn council_rejects_and_builds_prompts() {
        let adv = assess(CouncilRole::Advocate, CouncilVerdictKind::Uncertain, KiboSeverity::Low, "weak");
        let sk = assess(CouncilRole::Skeptic, CouncilVerdictKind::Rejected, KiboSeverity::Low, "escaped");
        let judge = assess(CouncilRole::Judge, CouncilVerdictKind::Rejected, KiboSeverity::Low, "not exploitable");
        let decision = evaluate_council(&adv, &sk, &judge, Some(BugClass::XssReflected), false);
        assert_eq!(decision.status, KiboFindingStatus::FalsePositive);

        let finding = KiboFinding {
            id: 1,
            title: "Reflected XSS".into(),
            severity: KiboSeverity::Medium,
            host: "qa.local".into(),
            path: "/search".into(),
            evidence: "<b>raw</b>".into(),
            status: KiboFindingStatus::Proposed,
            observations: 1,
            fingerprint: "abc".into(),
            recorded_at: 0,
            poc: None,
            poc_warnings: Vec::new(),
        };
        let pack = build_council_prompts(&finding, Some(BugClass::XssReflected));
        assert!(pack.advocate_prompt.contains("ADVOCATE"));
        assert!(pack.skeptic_prompt.contains("SKEPTIC"));
        assert!(pack.judge_prompt_template.contains("JUDGE"));
    }
}
