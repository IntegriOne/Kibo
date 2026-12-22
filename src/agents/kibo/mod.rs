//! Kibo autonomous pentest agent architecture (`agents::kibo`).
//!
//! Kibo runs autonomous engagements with three cooperating roles:
//!
//! - **MainAgent** — the thin human-interface orchestrator. It observes with
//!   read tools and steers the system by injecting hints (→ planner) or direct
//!   high-priority intents. It never runs the autonomous loop itself.
//! - **Planner** — the *only* component that generates intents autonomously.
//!   It reads operator hints, unmet goals, open hypotheses, and the coverage
//!   frontier, and stops when all goals are satisfied instead of inventing work.
//! - **KiboWorker** — claims one intent per run, executes it round by round under
//!   budgets and policy gates, records facts/findings with provenance, and
//!   settles with a wrap-up report when the budget runs out.
//!
//! This module is the deterministic framework of that architecture in Rust —
//! ledgers, state machines, gates, and budgets — while LLM calls stay in the
//! existing harness (`agents::runtime`, `iced_ui::chat`). Components:
//!
//! | Kibo component | Role |
//! |---|---|
//! | [`task`] | `KiboBrief`, `KiboClock` (phased wall-clock), `KiboRunInfo`, `KiboCancelCause` |
//! | [`terminal`] | `KiboTerminalReason`, `KiboRunTrace`, settlement rendering |
//! | [`budget`] | `KiboBudget` (turns/calls/tokens/deadline), `KiboCadenceBudget` |
//! | [`gates`] | `KiboConstraintSet`, `KiboDiscoveryGate`, `KiboTargetGate` |
//! | [`facts`] | `KiboFactStore` with mandatory provenance and scope binding |
//! | [`findings`] | fingerprint dedup + triage (`KiboFindingWorkflow`) |
//! | [`coverage`] | `KiboCoverageLedger` + `KiboCoverageFrontier` + graph digest |
//! | [`goals`] | `KiboGoalSpec` + decomposition contract + `KiboGoals` state |
//! | [`hypothesis`] | `KiboHypothesisLedger` (claims: open/supported/refuted) |
//! | [`intents`] | `KiboIntentQueue` with duplicate detection |
//! | [`planner`] | hints, control (pause/stop), `plan_next`, `KiboProgress` |
//! | [`worker`] | `KiboWorker` run state machine |
//! | [`failloop`] | identical-failure circuit breaker |
//! | [`noise`] | `KiboNoiseProfile` + `KiboAntiPoll` |
//! | [`egress`] | `KiboEgressLog` (denied outbound targets) |
//! | [`untrusted`] | `KiboUntrustedBoundary` nonce framing + `KiboDataEnvelope` |
//! | [`catalog`] | `KiboToolRag` relevance ranking over the Kibo tool catalog |
//! | [`wrapup`] | `KiboWrapupReport` settlement builder |
//!
//! The chat harness composes them through [`KiboAgent`].

pub mod budget;
pub mod bug_matrix;
pub mod catalog;
pub mod council;
pub mod js_call_graph;
pub mod coverage;
pub mod egress;
pub mod facts;
pub mod failloop;
pub mod findings;
pub mod gates;
pub mod goals;
pub mod harness;
pub mod hypothesis;
pub mod intents;
pub mod journal;
pub mod marker;
pub mod noise;
pub mod planner;
pub mod recon_probe;
pub mod source_map;
pub mod target_graph;
pub mod target_memory;
pub mod task;
pub mod terminal;
pub mod untrusted;
pub mod web_assets;
pub mod web_index;
pub mod web_memory;
pub mod worker;
pub mod wrapup;

pub use budget::{
    AdaptiveConcurrency, KiboBudget, KiboBudgetBlock, KiboCadenceBudget, ModelPrice,
    estimate_cost_microusd, lookup_model_price,
};
pub use bug_matrix::{
    BUG_CATALOG, BugCategory, BugClass, BugDescriptor, EndpointTestEntry, MatrixSummary,
    TargetTestMatrix, TestIdentity, TestStatus, apply_severity_floor, min_severity_for,
    suggest_bug_classes,
};
pub use catalog::{KiboToolRag, KiboToolUsage};
pub use council::{
    CouncilAssessment, CouncilDecision, CouncilPromptPack, CouncilRole, CouncilVerdictKind,
    build_council_prompts, evaluate_council,
};
pub use coverage::{KiboCoverageFrontier, KiboCoverageLedger};
pub use egress::{KiboEgressDenial, KiboEgressLog};
pub use facts::{KiboFact, KiboFactKind, KiboFactStore, KiboProvenance};
pub use failloop::{FailLoop, FailLoopVerdict, IDENTICAL_FAIL_LIMIT};
pub use findings::{
    KiboFinding, KiboFindingStatus, KiboFindingWorkflow, KiboRecordOutcome, KiboSeverity,
    PocMode, PocStatus, PocVerification, evaluate_dual_run_poc, fingerprint,
};
pub use gates::{
    KiboConstraint, KiboConstraintKind, KiboConstraintSet, KiboDiscoveryGate, KiboGateDecision,
    KiboTargetGate,
};
pub use goals::{KiboDecompositionError, KiboGoalNode, KiboGoalSpec, KiboGoalStatus, KiboGoals};
pub use harness::{
    KiboAdmission, KiboFactOutcome, KiboLoopHarness, KiboRoundAdmission, KiboRunSettlement,
    KiboRunStart,
};
pub use hypothesis::{KiboHypothesis, KiboHypothesisLedger, KiboHypothesisStatus};
pub use intents::{
    DEFAULT_MAX_PENDING, KiboIntent, KiboIntentOrigin, KiboIntentQueue, KiboIntentStatus,
    intent_fingerprint,
};
pub use journal::{
    KiboJournalDiff, KiboJournalEntry, KiboJournalError, KiboJournalEvent, KiboRunJournal,
    genesis_hash, sha256_hex,
};
pub use marker::{DEFAULT_MARKER_HEADER, EngagementMarker, poc_warnings};
pub use noise::{KiboAntiPoll, KiboNoiseProfile};
pub use planner::{
    GENTLE_DISCOVERY_RULE, GRANULAR_RULE, KiboHint, KiboHintInbox, KiboPlanContext,
    KiboPlanDecision, KiboPlannerControl, KiboProgress, LEADS_RULE, chaining_intent_decision,
    enqueue_new_routes_intents,
};
pub use recon_probe::{
    ExtractedAssets, GENTLE_DISCOVERY_BURST, ResponseSignature, SoftNotFoundDetector,
    extract_from_html, extract_from_script, extract_openapi_routes, extract_robots_paths,
    extract_sitemap_paths, ingest_discovered_routes, is_trailing_slash_redirect,
};
pub use source_map::{
    CodeEvidence, FileRiskHint, MappedRoute, SourceSnapshot, canonicalize_evidence,
    extract_routes, score_files_for_bug_classes, seed_matrix_from_source,
};
pub use target_graph::{
    ConnectedNode, DEFAULT_TRACE_DEPTH, GraphCoverage, GraphEdge, GraphNode, GraphOutline,
    GraphSearchQuery, GraphSearchResult, MAX_ATTRS_PER_ITEM, MAX_FIELD_LEN, MAX_GRAPH_EDGES,
    MAX_GRAPH_NODES, MAX_TRACE_DEPTH, TargetGraph, TraceDirection, TraceEdge, TraceResult,
    UpsertStatus,
};
pub use target_memory::{
    MAX_TARGET_MEMORY_BYTES, TARGET_MEMORY_SCHEMA_VERSION, TargetFact, TargetFactKind,
    TargetMemory, TargetMemoryHit, TargetMemorySummary,
};
pub use task::{KiboBrief, KiboCancelCause, KiboClock, KiboPhase, KiboRunInfo};
pub use web_assets::{
    DiscoveredRef, FetchUrlClass, FetchUrlResolved, HtmlExtraction, classify_fetch_url,
    classify_fetch_url_with_dns, extract_html_scripts, extract_nested_script_urls,
    extract_source_map_urls, is_html_response, is_js_response, is_private_or_reserved_ip,
    is_source_map_response, resolve_and_classify_fetch_url,
};
pub use js_call_graph::{
    CallResolution, JsCallGraph, JsCallSite, JsSymbol, extract_js_call_graph,
};
pub use web_index::{
    IndexSyncStats, WEB_INDEX_FILENAME, WEB_INDEX_SCHEMA_VERSION,
};
pub use web_memory::{
    BlobRef, FetchAssetsParams, MAX_WEB_ASSETS_PER_TARGET, MAX_WEB_BLOB_BYTES,
    MAX_WEB_EXCHANGES_PER_TARGET, MAX_WEB_FETCH_ASSETS_PER_CALL, MAX_WEB_FETCH_CONCURRENCY,
    MAX_WEB_FETCH_DEPTH, MAX_WEB_MANIFEST_BYTES, MAX_WEB_REFS_PER_TARGET, MAX_WEB_TARGET_BYTES,
    WEB_SCHEMA_VERSION, WebAsset, WebExchange, WebManifest, WebRef,
};
pub use terminal::{
    KiboDisposition, KiboRunTrace, KiboTerminalReason, KiboTerminalSummary, Usage,
    terminal_markdown,
};
pub use untrusted::{Channel, KIBO_UNTRUSTED_REMINDER, KiboDataEnvelope, KiboUntrustedBoundary};
pub use worker::{KiboRoundBlock, KiboRoundGrant, KiboWorker, KiboWorkerOutcome};
pub use wrapup::{KiboCompletionStatus, KiboWrapupReport, build_wrapup, intent_status_for};

/// Extracts the host from a URL-ish target string (`scheme://host:port/path`,
/// bare host, or `host:port`). Lowercased; empty when nothing parses.
pub fn host_of(target: &str) -> String {
    let trimmed = target.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let host_port = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let authority = host_port
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(host_port);
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else if authority.matches(':').count() >= 2 {
        // Unbracketed IPv6 literal (e.g., "::1" or "2001:db8::1").
        authority
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// The assembled Kibo agent: every ledger and gate for one task, plus the
/// three roles' inboxes. The chat harness owns the LLM; this owns the state.
pub struct KiboAgent {
    pub brief: KiboBrief,
    pub clock: KiboClock,
    pub goals: KiboGoals,
    pub constraints: KiboConstraintSet,
    pub hints: KiboHintInbox,
    pub control: KiboPlannerControl,
    pub intents: KiboIntentQueue,
    pub frontier: KiboCoverageFrontier,
    pub ledger: KiboCoverageLedger,
    pub facts: KiboFactStore,
    pub findings: KiboFindingWorkflow,
    pub hypotheses: KiboHypothesisLedger,
    pub egress: KiboEgressLog,
    pub antipoll: KiboAntiPoll,
    pub boundary: KiboUntrustedBoundary,
    pub rag: KiboToolRag,
    pub journal: KiboRunJournal,
    /// Optional header tagging authorized agent traffic for target SOC visibility.
    pub marker: Option<EngagementMarker>,
    /// Literal user-supplied secrets (test passwords, tokens) redacted from traces/exports.
    pub known_secrets: Vec<String>,
    /// Tracks whether the final multi-step attack chaining pass has already been launched.
    pub chaining_launched: bool,
}

impl KiboAgent {
    /// Assembles a run for one task brief with the given wall-clock budget.
    /// Constraints stated in the brief are registered as allow/deny boundaries:
    /// "only …" / "passive …" phrasings bound what is allowed, everything else
    /// is a denial.
    pub fn new(brief: KiboBrief, started_at: i64, total_secs: i64, wrapup_ratio: f64) -> Self {
        let brief_constraints = brief.constraints.clone();
        let mut agent = Self {
            clock: KiboClock::new(started_at, total_secs, wrapup_ratio),
            goals: KiboGoals::new(),
            constraints: KiboConstraintSet::default(),
            hints: KiboHintInbox::default(),
            control: KiboPlannerControl::default(),
            intents: KiboIntentQueue::new(DEFAULT_MAX_PENDING),
            frontier: KiboCoverageFrontier::new(),
            ledger: KiboCoverageLedger::new(),
            facts: KiboFactStore::new(facts::DEFAULT_MAX_FACTS),
            findings: KiboFindingWorkflow::new(),
            hypotheses: KiboHypothesisLedger::new(hypothesis::DEFAULT_MAX_HYPOTHESES),
            egress: KiboEgressLog::new(egress::DEFAULT_MAX_DENIALS),
            antipoll: KiboAntiPoll::new(noise::DEFAULT_MAX_POLLS),
            boundary: KiboUntrustedBoundary::default(),
            rag: KiboToolRag::new(),
            journal: KiboRunJournal::new(),
            marker: None,
            known_secrets: Vec::new(),
            chaining_launched: false,
            brief,
        };
        for constraint in &brief_constraints {
            let lower = constraint.to_ascii_lowercase();
            let kind = if lower.starts_with("only ") || lower.starts_with("passive ") {
                KiboConstraintKind::Allow
            } else {
                KiboConstraintKind::Deny
            };
            agent.constraints.register(kind, constraint.clone());
        }
        agent
    }

    /// Runs one deterministic planning round over the current state.
    pub fn plan_next(&mut self) -> KiboPlanDecision {
        let mut ctx = KiboPlanContext {
            goals: &self.goals,
            hypotheses: &self.hypotheses,
            frontier: &mut self.frontier,
            intents: &self.intents,
            control: &self.control,
        };
        let decision = planner::plan_next(&mut ctx);
        if matches!(decision, KiboPlanDecision::Idle { .. })
            && !self.control.paused
            && !self.control.stop_requested
            && let Some(chain) = planner::chaining_intent_decision(
                self.findings.reportable().len(),
                self.chaining_launched,
                self.goals.unmet().first().map(|g| g.id),
            )
        {
            self.chaining_launched = true;
            return chain;
        }
        decision
    }

    /// True once the run should stop planning and settle (deadline or all goals met).
    pub fn should_settle(&self, now_ts: i64) -> bool {
        self.clock.deadline_exceeded(now_ts) || self.goals.all_satisfied()
    }

    /// Bounded system-prompt section describing the live Kibo run state:
    /// phase/status, binding constraints, goals, facts, findings, hypotheses,
    /// frontier, and egress denials. The harness injects this so the model
    /// plans from the ledgers instead of re-deriving them.
    pub fn prompt_section(&self, now_ts: i64) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let _ = writeln!(out, "Run state: {}", self.status_line(now_ts));
        let _ = writeln!(out, "Rules: {GRANULAR_RULE} {LEADS_RULE} {GENTLE_DISCOVERY_RULE}");
        if let Some(m) = &self.marker
            && m.enabled
        {
            let _ = writeln!(out, "Engagement marker header active: `{}: {}`", m.header_name, m.value);
        }
        if !self.brief.constraints.is_empty() {
            let _ = writeln!(
                out,
                "Operator constraints (binding): {}",
                self.brief.constraints.join("; ")
            );
        }
        for c in &self.constraints.constraints {
            let _ = writeln!(
                out,
                "KiboConstraint [{}]: {}",
                match c.kind {
                    KiboConstraintKind::Allow => "allow",
                    KiboConstraintKind::Deny => "deny",
                },
                c.text
            );
        }
        let _ = write!(out, "\n{}", self.goals.prompt_section());
        let digest = self.facts.prompt_digest("shared", 8);
        if !digest.ends_with(":\n") && !digest.contains("of 0") {
            let _ = write!(out, "\n{digest}");
        }
        let findings_digest = self.findings.prompt_digest();
        if !findings_digest.starts_with("Findings (0 reportable)") {
            let _ = write!(out, "\n{findings_digest}");
        }
        if !self.hypotheses.is_empty() {
            let _ = write!(out, "\n{}", self.hypotheses.prompt_digest(4));
        }
        if !self.ledger.is_empty() {
            let _ = write!(out, "\n{}", self.ledger.graph_digest(6));
        }
        let frontier: Vec<String> = {
            let mut pending = self
                .frontier
                .peek_candidates(3)
                .iter()
                .map(|s| (*s).to_owned())
                .collect::<Vec<_>>();
            pending.sort();
            pending
        };
        if !frontier.is_empty() {
            let _ = writeln!(out, "Frontier candidates: {}.", frontier.join(" | "));
        }
        if self.egress.total() > 0 {
            let _ = writeln!(
                out,
                "Avoid re-targeting denied hosts ({} denial(s)):",
                self.egress.total()
            );
            let _ = write!(out, "{}", self.egress.summary_lines(4));
        }
        out
    }

    /// Settlement summary for wrap-up injection once the run budget ends.
    pub fn settlement_brief(&self, now_ts: i64, reason_label: &str) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let _ = writeln!(out, "[Kibo settlement — run ended: {reason_label}]");
        let _ = writeln!(out, "{}", self.status_line(now_ts));
        let unmet: Vec<String> = self
            .goals
            .unmet()
            .iter()
            .map(|g| format!("#{} {}", g.id, g.spec.text))
            .collect();
        if unmet.is_empty() {
            let _ = writeln!(out, "All registered goals are met or waived.");
        } else {
            let _ = writeln!(out, "Unmet goals: {}.", unmet.join("; "));
        }
        let _ = writeln!(
            out,
            "Verified so far: {} reportable finding(s), {} fact(s), {} route(s) observed, {} frontier candidate(s) left.",
            self.findings.reportable().len(),
            self.facts.len(),
            self.ledger.total_routes(),
            self.frontier.pending(),
        );
        let findings_digest = self.findings.prompt_digest();
        if !findings_digest.starts_with("Findings (0 reportable)") {
            let _ = write!(out, "{}", findings_digest);
        }
        out
    }

    /// Operator-facing run status line (task clock + progress).
    pub fn status_line(&self, now_ts: i64) -> String {
        let progress = KiboProgress::compute(&self.goals, &self.intents, &self.frontier);
        let goals_unmet = progress.goals_total.saturating_sub(progress.goals_met);
        format!(
            "[phase {:?} | {}s elapsed / {}s] {} completed, {} pending intent(s), {} goal(s) unmet, {} frontier candidate(s)",
            self.clock.phase(now_ts),
            self.clock.elapsed_secs(now_ts),
            self.clock.total_secs,
            progress.intents_completed,
            progress.intents_pending,
            goals_unmet,
            progress.frontier_pending,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use goals::KiboGoalSpec;

    #[test]
    fn host_of_extracts_lowercase_host_from_all_shapes() {
        assert_eq!(host_of("https://QA.local:8443/login?x=1"), "qa.local");
        assert_eq!(host_of("http://app.qa.local/path"), "app.qa.local");
        assert_eq!(host_of("qa.local"), "qa.local");
        assert_eq!(host_of("127.0.0.1:8080"), "127.0.0.1");
        assert_eq!(host_of("user@host.test/path"), "host.test");
        assert_eq!(host_of("https://App.Example.com./api"), "app.example.com");
        assert_eq!(host_of("http://[::1]:8080/api"), "::1");
        assert_eq!(host_of("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(host_of("2001:db8::1"), "2001:db8::1");
        assert_ne!(host_of("api.example.com"), host_of("app.example.com"));
        assert_ne!(host_of("www.example.com"), host_of("example.com"));
        assert_eq!(host_of("   "), "");
    }

    #[test]
    fn assembled_agent_plans_then_settles_when_goals_satisfied() {
        let mut agent = KiboAgent::new(
            KiboBrief::new(7, "Assess qa.local web app").with_description("authorized target"),
            1000,
            600,
            0.1,
        );
        agent
            .goals
            .register(&[KiboGoalSpec {
                text: "Show stored XSS persists on profile".into(),
                vulnclass: "xss".into(),
            }])
            .expect("goal");
        agent.frontier.push("https://qa.local/profile", 5);

        let decision = agent.plan_next();
        let KiboPlanDecision::LaunchIntent {
            objective, goal_id, ..
        } = decision
        else {
            panic!("expected launch");
        };
        assert!(objective.contains("qa.local/profile"));
        assert_eq!(goal_id, Some(0));

        let intent_id = agent
            .intents
            .enqueue(objective, 5, KiboIntentOrigin::Planner, goal_id, 1001)
            .expect("queued");
        assert_eq!(agent.intents.claim_next(), Some(intent_id));
        assert!(!agent.should_settle(1001));

        // Goals satisfied → settle even before the deadline.
        agent.goals.mark(0, KiboGoalStatus::Met, "verified");
        assert!(agent.should_settle(1001));
        assert!(matches!(agent.plan_next(), KiboPlanDecision::Idle { .. }));
        assert!(agent.status_line(1100).contains("phase Explore"));
        assert!(agent.status_line(1350).contains("phase Verify"));
    }

    #[test]
    fn wrapup_phase_and_deadline_drive_settlement() {
        let agent = KiboAgent::new(KiboBrief::new(1, "goal"), 0, 100, 0.1);
        // Ratio slice is 10s but the reserved minimum (30) holds, capped at half.
        assert_eq!(agent.clock.wrapup_secs(), 30);
        assert_eq!(agent.clock.phase(60), KiboPhase::Verify);
        assert_eq!(agent.clock.phase(75), KiboPhase::Wrapup);
        assert!(agent.should_settle(100));
        assert!(!agent.should_settle(99));
    }

    #[test]
    fn prompt_section_and_settlement_reflect_ledgers() {
        let mut agent = KiboAgent::new(
            KiboBrief::new(3, "Assess qa.local").with_description("authorized"),
            1000,
            600,
            0.1,
        );
        agent
            .brief
            .add_constraint("only test qa.local")
            .expect("constraint");
        // Re-assemble so brief constraints register as binding KiboConstraintSet entries.
        agent.constraints.register(
            crate::agents::kibo::gates::KiboConstraintKind::Allow,
            "only test qa.local",
        );
        agent
            .goals
            .register(&[KiboGoalSpec {
                text: "Show stored XSS persists".into(),
                vulnclass: "xss".into(),
            }])
            .expect("goal");
        agent.frontier.push("https://qa.local/admin", 5);
        agent.ledger.observe("qa.local", "GET", "/profile");
        agent
            .facts
            .record(
                facts::KiboFactKind::Endpoint,
                "qa.local",
                "/profile accepts html",
                facts::KiboProvenance {
                    worker: "worker".to_owned(),
                    tool: Some("send_repeater".into()),
                    intent_id: None,
                    recorded_at: 1005,
                },
                "shared",
            )
            .expect("fact");
        agent
            .egress
            .record("evil.example", "send_http1_request", "outside scope", 1010);

        let prompt = agent.prompt_section(1100);
        assert!(prompt.contains("Run state:"));
        assert!(prompt.contains("Operator constraints (binding)"));
        assert!(prompt.contains("Show stored XSS persists"));
        assert!(prompt.contains("Frontier candidates"));
        assert!(prompt.contains("evil.example"));
        assert!(prompt.contains("qa.local"));

        let settlement = agent.settlement_brief(1500, "max_turns");
        assert!(settlement.contains("[Kibo settlement"));
        assert!(settlement.contains("Unmet goals"));
        assert!(settlement.contains("1 fact(s)"));
    }
}
