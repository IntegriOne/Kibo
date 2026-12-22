//! Hermes-inspired SKILL.md workflow blueprint configuration and event/schedule trigger tracking
//! integrated directly into Kibo's live Proxy passive scanner, TaskScheduler, and Chat UI.

use super::runtime::AutonomyPolicy;
use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlueprintTrigger {
    #[default]
    Manual,
    /// Fires when live Proxy passive scanner or active scan records a new High-severity in-scope issue.
    OnIssueHigh,
    /// Fires when live Proxy passive scanner or active scan records a new Medium or High in-scope issue.
    OnIssueMedium,
    /// Fires when Proxy captures traffic for a new in-scope host/origin not seen yet in this session.
    OnNewInScopeHost,
    /// Fires on a daily/one-shot schedule (`HH:MM` or `YYYY-MM-DD HH:MM`) via `TaskScheduler`.
    Schedule(String),
}

impl BlueprintTrigger {
    pub fn label(&self) -> String {
        match self {
            Self::Manual => "manual".to_owned(),
            Self::OnIssueHigh => "on_issue_high".to_owned(),
            Self::OnIssueMedium => "on_issue_medium".to_owned(),
            Self::OnNewInScopeHost => "on_new_in_scope_host".to_owned(),
            Self::Schedule(spec) => format!("schedule(\"{spec}\")"),
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "manual" => Some(Self::Manual),
            "on_issue_high" | "issue_high" => Some(Self::OnIssueHigh),
            "on_issue_medium" | "issue_medium" => Some(Self::OnIssueMedium),
            "on_new_in_scope_host" | "new_host" => Some(Self::OnNewInScopeHost),
            _ => {
                if let Some(inner) = trimmed
                    .strip_prefix("schedule(")
                    .and_then(|s| s.strip_suffix(')'))
                {
                    let spec = inner.trim().trim_matches('"').trim_matches('\'');
                    if !spec.is_empty() {
                        return Some(Self::Schedule(spec.to_owned()));
                    }
                }
                if let Some(spec) = trimmed.strip_prefix("schedule:") {
                    let spec = spec.trim().trim_matches('"').trim_matches('\'');
                    if !spec.is_empty() {
                        return Some(Self::Schedule(spec.to_owned()));
                    }
                }
                None
            }
        }
    }

    pub fn matches_issue_severity(&self, severity: &str) -> bool {
        let lower = severity.trim().to_ascii_lowercase();
        match self {
            Self::OnIssueHigh => lower == "high" || lower == "critical",
            Self::OnIssueMedium => matches!(lower.as_str(), "high" | "critical" | "medium"),
            _ => false,
        }
    }

    /// Evaluates whether a `Schedule` trigger is due between `(since, now]` using Kibo's
    /// `core::task_schedule` parser (`HH:MM` daily or `YYYY-MM-DD HH:MM`).
    pub fn is_schedule_due(&self, since: NaiveDateTime, now: NaiveDateTime) -> bool {
        let Self::Schedule(spec) = self else {
            return false;
        };
        let repeat = if spec.contains('-') {
            crate::core::task_schedule::ONCE
        } else {
            crate::core::task_schedule::DAILY
        };
        let entry = crate::core::task_schedule::Entry::new(spec.clone(), repeat, "Run blueprint");
        !crate::core::task_schedule::due(&[entry], since, now).is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BlueprintConfig {
    pub trigger: BlueprintTrigger,
    pub autonomy: AutonomyPolicy,
    pub max_rounds: usize,
    pub run_budget_secs: u64,
    pub strict_verify: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_format: Option<String>,
    /// Disabled by default so imported skills never auto-fire without explicit user opt-in.
    pub enabled: bool,
}

impl Default for BlueprintConfig {
    fn default() -> Self {
        Self {
            trigger: BlueprintTrigger::Manual,
            autonomy: AutonomyPolicy::InScopeAuto,
            max_rounds: 24,
            run_budget_secs: 600,
            strict_verify: true,
            export_format: None,
            enabled: false,
        }
    }
}

impl BlueprintConfig {
    pub fn clamped(mut self) -> Self {
        self.max_rounds = self.max_rounds.clamp(1, 64);
        self.run_budget_secs = self.run_budget_secs.clamp(30, 3600);
        if let Some(ref fmt) = self.export_format {
            let lower = fmt.trim().to_ascii_lowercase();
            self.export_format = match lower.as_str() {
                "json" | "html" | "markdown" | "md" => Some(lower),
                _ => None,
            };
        }
        self
    }
}

/// Parses an optional YAML `blueprint:` section from `SKILL.md` frontmatter.
pub fn parse_blueprint_frontmatter(frontmatter: &str) -> Option<BlueprintConfig> {
    let mut in_blueprint = false;
    let mut found_any = false;
    let mut cfg = BlueprintConfig::default();

    for line in frontmatter.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            if trimmed == "blueprint:" {
                in_blueprint = true;
                found_any = true;
            } else {
                in_blueprint = false;
            }
            continue;
        }
        if !in_blueprint {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"').trim_matches('\'');
        match key {
            "trigger" => {
                if let Some(t) = BlueprintTrigger::parse_str(val) {
                    cfg.trigger = t;
                }
            }
            "autonomy" => {
                if let Ok(policy) = AutonomyPolicy::from_str(val) {
                    cfg.autonomy = policy;
                }
            }
            "max_rounds" => {
                if let Ok(n) = val.parse::<usize>() {
                    cfg.max_rounds = n;
                }
            }
            "run_budget_secs" => {
                if let Ok(n) = val.parse::<u64>() {
                    cfg.run_budget_secs = n;
                }
            }
            "strict_verify" => {
                if let Ok(b) = val.parse::<bool>() {
                    cfg.strict_verify = b;
                }
            }
            "export_format" => {
                if !val.is_empty() {
                    cfg.export_format = Some(val.to_owned());
                }
            }
            "enabled" => {
                if let Ok(b) = val.parse::<bool>() {
                    cfg.enabled = b;
                }
            }
            _ => {}
        }
    }

    found_any.then(|| cfg.clamped())
}

/// Renders `blueprint:` YAML block suitable for `SKILL.md` frontmatter.
pub fn format_blueprint_frontmatter(bp: &BlueprintConfig) -> String {
    let mut out = format!(
        "blueprint:\n  trigger: {}\n  autonomy: {}\n  max_rounds: {}\n  run_budget_secs: {}\n  strict_verify: {}\n  enabled: {}\n",
        bp.trigger.label(),
        bp.autonomy.slug(),
        bp.max_rounds,
        bp.run_budget_secs,
        bp.strict_verify,
        bp.enabled,
    );
    if let Some(ref fmt) = bp.export_format {
        out.push_str(&format!("  export_format: {fmt}\n"));
    }
    out
}

#[derive(Clone, Copy)]
pub struct BuiltinBlueprint {
    pub name: &'static str,
    pub summary: &'static str,
    pub trigger: &'static str,
    pub autonomy: AutonomyPolicy,
    pub max_rounds: usize,
    pub run_budget_secs: u64,
    pub strict_verify: bool,
    pub body: &'static str,
}

impl BuiltinBlueprint {
    pub fn config(&self) -> BlueprintConfig {
        BlueprintConfig {
            trigger: BlueprintTrigger::parse_str(self.trigger).unwrap_or(BlueprintTrigger::Manual),
            autonomy: self.autonomy,
            max_rounds: self.max_rounds,
            run_budget_secs: self.run_budget_secs,
            strict_verify: self.strict_verify,
            export_format: Some("json".to_owned()),
            enabled: false,
        }
    }
}

const BUILTIN_BLUEPRINTS: &[BuiltinBlueprint] = &[
    BuiltinBlueprint {
        name: "auto-verify-passive-high",
        summary: "Auto-verify new High passive findings from live Proxy via Repeater + Comparer.",
        trigger: "on_issue_high",
        autonomy: AutonomyPolicy::InScopeAuto,
        max_rounds: 16,
        run_budget_secs: 300,
        strict_verify: true,
        body: "Automatically triggered on a new in-scope High passive finding:\n\
1. Call `get_scope` and `get_scanner_issues` to confirm the target host is in scope and read full finding evidence via `get_scanner_issue`.\n\
2. Stage a minimal non-destructive verification request in Repeater (`create_repeater` / `create_repeater_tab`) and send it (`send_repeater`).\n\
3. Compare baseline vs probe response via `comparer_diff`.\n\
4. Call `update_issue` to confirm confidence or mark false positive, and bookmark proof via `add_to_organizer`.",
    },
    BuiltinBlueprint {
        name: "auto-triage-new-host",
        summary: "Map endpoints and run crawl_only discovery when a new in-scope host appears in Proxy.",
        trigger: "on_new_in_scope_host",
        autonomy: AutonomyPolicy::InScopeAuto,
        max_rounds: 18,
        run_budget_secs: 360,
        strict_verify: true,
        body: "Automatically triggered when a new in-scope host is observed in Proxy:\n\
1. Confirm scope (`get_scope`) and inventory observed routes (`get_site_map`, `get_http_traffics`).\n\
2. Run a bounded crawl (`start_scan` with `mode=\"crawl_only\"`, `wait_until_done=true`).\n\
3. Summarize high-value auth, API, and parameterized endpoints and record them in Organizer (`add_to_organizer`).",
    },
    BuiltinBlueprint {
        name: "scheduled-regression-audit",
        summary: "Scheduled daily regression security crawl & audit on authorized in-scope targets.",
        trigger: "schedule(\"02:00\")",
        autonomy: AutonomyPolicy::InScopeAuto,
        max_rounds: 24,
        run_budget_secs: 600,
        strict_verify: true,
        body: "Scheduled security regression workflow:\n\
1. Inspect `get_scope` and `get_scanner_policies`.\n\
2. Launch `start_scan(mode=\"crawl_and_audit\", wait_until_done=true)` against authorized in-scope targets.\n\
3. Inspect `get_scanner_issues`, verify new High/Medium issues via Repeater, and summarize deltas cleanly.",
    },
];

pub fn builtin_blueprints() -> &'static [BuiltinBlueprint] {
    BUILTIN_BLUEPRINTS
}

/// Deduplicates and rate-limits automatic blueprint triggers so live traffic cannot cause trigger storms.
#[derive(Clone, Debug, Default)]
pub struct BlueprintTriggerTracker {
    last_fired: HashMap<(String, String), i64>,
    cooldown_secs: i64,
}

impl BlueprintTriggerTracker {
    pub fn new(cooldown_secs: i64) -> Self {
        Self {
            last_fired: HashMap::new(),
            cooldown_secs: cooldown_secs.max(10),
        }
    }

    /// Returns `true` and records firing timestamp if `(blueprint_name, trigger_key)` is outside cooldown.
    pub fn should_fire(&mut self, blueprint_name: &str, trigger_key: &str, now_ts: i64) -> bool {
        let key = (blueprint_name.to_owned(), trigger_key.to_owned());
        if let Some(&prev) = self.last_fired.get(&key)
            && now_ts.saturating_sub(prev) < self.cooldown_secs
        {
            return false;
        }
        self.last_fired.insert(key, now_ts);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    #[test]
    fn frontmatter_blueprint_roundtrip_and_schedule_matching() {
        let raw = "\
name: auto-verify-passive-high
blueprint:
  trigger: schedule(\"02:30\")
  autonomy: in_scope_auto
  max_rounds: 20
  run_budget_secs: 450
  strict_verify: true
  export_format: json
  enabled: true
description: test";
        let parsed = parse_blueprint_frontmatter(raw).expect("blueprint parsed");
        assert_eq!(parsed.trigger, BlueprintTrigger::Schedule("02:30".into()));
        assert_eq!(parsed.autonomy, AutonomyPolicy::InScopeAuto);
        assert_eq!(parsed.max_rounds, 20);
        assert_eq!(parsed.run_budget_secs, 450);
        assert!(parsed.strict_verify);
        assert!(parsed.enabled);
        assert_eq!(parsed.export_format.as_deref(), Some("json"));

        let rendered = format_blueprint_frontmatter(&parsed);
        let reparsed = parse_blueprint_frontmatter(&rendered).expect("reparsed");
        assert_eq!(reparsed, parsed);

        let day = NaiveDate::from_ymd_opt(2026, 12, 17).expect("date");
        let before = day.and_hms_opt(2, 29, 0).expect("before");
        let after = day.and_hms_opt(2, 31, 0).expect("after");
        assert!(parsed.trigger.is_schedule_due(before, after));
        assert!(
            !parsed
                .trigger
                .is_schedule_due(after, day.and_hms_opt(2, 35, 0).expect("later"))
        );
    }

    #[test]
    fn trigger_tracker_enforces_cooldown_and_severity_matching() {
        assert!(BlueprintTrigger::OnIssueHigh.matches_issue_severity("High"));
        assert!(!BlueprintTrigger::OnIssueHigh.matches_issue_severity("Medium"));
        assert!(BlueprintTrigger::OnIssueMedium.matches_issue_severity("Medium"));

        let mut tracker = BlueprintTriggerTracker::new(120);
        assert!(tracker.should_fire("auto-verify-passive-high", "xss@127.0.0.1", 1000));
        assert!(!tracker.should_fire("auto-verify-passive-high", "xss@127.0.0.1", 1050));
        assert!(tracker.should_fire("auto-verify-passive-high", "xss@127.0.0.1", 1121));
    }
}
