//! Policy gates (modeled on reference/ARTEX `agent/gate_constant.go`, `agent/discovery_gate.go`,
//! `agent/constraints.go`, `agent/sandbox_target_gate_test.go`).
//!
//! Kibo bounds every autonomous action twice: operator-registered
//! [`KiboConstraint`]s (allow/deny rules extracted from the task brief) are evaluated
//! before any tool runs, and a [`KiboDiscoveryGate`] caps unbounded discovery
//! activity so exploration cannot dominate a run. Both return a [`KiboGateDecision`]
//! with the reason recorded in the worker trace and egress denial log.

use serde::{Deserialize, Serialize};

/// Operator-stated operational boundary (Kibo `constraints.go`):
/// a *rule about behavior*, never a goal or an attack step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboConstraint {
    pub kind: KiboConstraintKind,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KiboConstraintKind {
    /// Explicitly allowed / bounded scope (e.g. "passive recon only").
    Allow,
    /// Forbidden operation (e.g. "no brute forcing"). Ambiguity resolves to deny.
    Deny,
}

/// Evaluates operator constraints against a proposed activity description.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KiboConstraintSet {
    pub constraints: Vec<KiboConstraint>,
}

impl KiboConstraintSet {
    /// Registers a constraint. When unsure of the kind, Kibo defaults to deny
    /// (more conservative).
    pub fn register(&mut self, kind: KiboConstraintKind, text: impl Into<String>) {
        let text = text.into();
        if !text.trim().is_empty() {
            self.constraints.push(KiboConstraint { kind, text });
        }
    }

    /// Extracts "no <X>" / "do not <X>" / "never <X>" phrasings as deny constraints.
    pub fn register_deny_phrase(&mut self, sentence: &str) {
        let lower = sentence.to_ascii_lowercase();
        for marker in ["no ", "do not ", "don't ", "never "] {
            if let Some(idx) = lower.find(marker) {
                let rest = sentence[idx + marker.len()..].trim();
                if !rest.is_empty() {
                    self.register(KiboConstraintKind::Deny, rest.trim_end_matches('.'));
                    return;
                }
            }
        }
    }

    /// Returns `Err(reason)` when a deny constraint matches the activity or an
    /// allow constraint excludes it. Only explicit constraints are consulted —
    /// nothing is invented. The constraint's most distinctive (longest) token
    /// stands in for the whole rule.
    pub fn evaluate(&self, activity: &str) -> Result<(), String> {
        let hay = activity.to_ascii_lowercase();
        for c in &self.constraints {
            let needle = c.text.to_ascii_lowercase();
            let marker = needle
                .split_whitespace()
                .filter(|w| w.len() > 3)
                .max_by_key(|w| w.len())
                .unwrap_or(needle.as_str());
            let hits = !marker.is_empty() && hay.contains(marker);
            match c.kind {
                KiboConstraintKind::Deny if hits => {
                    return Err(format!("operator constraint forbids this: \"{}\"", c.text));
                }
                KiboConstraintKind::Allow if !hits => {
                    return Err(format!(
                        "activity is outside the allowed boundary \"{}\"",
                        c.text
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KiboGateDecision {
    Allow,
    Deny(String),
}

/// Bounded discovery activity (Kibo `discovery_gate.go`).
///
/// Discovery operations (crawls, enumerations, wide lists) are capped per run
/// and per host so the agent spends its budget verifying instead of enumerating.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboDiscoveryGate {
    pub max_total: usize,
    pub max_per_host: usize,
    used_total: usize,
    used_per_host: std::collections::BTreeMap<String, usize>,
}

impl KiboDiscoveryGate {
    pub fn new(max_total: usize, max_per_host: usize) -> Self {
        Self {
            max_total: max_total.max(1),
            max_per_host: max_per_host.max(1),
            used_total: 0,
            used_per_host: Default::default(),
        }
    }

    pub fn used_total(&self) -> usize {
        self.used_total
    }

    pub fn used_per_host(&self, host: &str) -> usize {
        self.used_per_host.get(host).copied().unwrap_or(0)
    }

    /// Admission check without consuming: `Err` carries the operator-facing reason.
    pub fn check(&self, host: &str) -> Result<(), String> {
        if self.used_total >= self.max_total {
            return Err(format!(
                "discovery gate: total discovery operations exhausted ({}/{})",
                self.used_total, self.max_total
            ));
        }
        let used = self.used_per_host(host);
        if used >= self.max_per_host {
            return Err(format!(
                "discovery gate: discovery operations for '{host}' exhausted ({used}/{})",
                self.max_per_host
            ));
        }
        Ok(())
    }

    pub fn admit(&mut self, host: &str) -> Result<(), String> {
        self.check(host)?;
        self.used_total += 1;
        *self.used_per_host.entry(host.to_owned()).or_insert(0) += 1;
        Ok(())
    }
}

/// Target admission against the authorized scope (Kibo sandbox target gates).
///
/// The scope predicate is supplied by the caller so this gate stays reusable —
/// Kibo wires it to `Project::scope`; Kibo wires it to the task asset scope.
pub struct KiboTargetGate {
    scope_has_rules: bool,
    scope_contains: Box<dyn Fn(&str) -> bool + Send + Sync>,
}

impl KiboTargetGate {
    pub fn new(
        scope_has_rules: bool,
        scope_contains: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            scope_has_rules,
            scope_contains: Box::new(scope_contains),
        }
    }

    pub fn from_hosts<S: AsRef<str>>(hosts: &[S]) -> Self {
        let set: std::collections::BTreeSet<String> = hosts
            .iter()
            .map(|h| h.as_ref().trim().to_ascii_lowercase())
            .collect();
        Self::new(!set.is_empty(), move |target| {
            let lower = target.trim().to_ascii_lowercase();
            let host = super::host_of(&lower);
            set.contains(host.as_str())
        })
    }

    pub fn check(&self, target: &str) -> KiboGateDecision {
        if !self.scope_has_rules {
            return KiboGateDecision::Deny(
                "target gate: authorized scope is empty; register scope before autonomous actions"
                    .to_owned(),
            );
        }
        if (self.scope_contains)(target) {
            KiboGateDecision::Allow
        } else {
            KiboGateDecision::Deny(format!(
                "target gate: '{target}' is outside the authorized scope"
            ))
        }
    }
}

impl std::fmt::Debug for KiboTargetGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KiboTargetGate")
            .field("scope_has_rules", &self.scope_has_rules)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constraint_set_deny_phrase_and_evaluation() {
        let mut cs = KiboConstraintSet::default();
        assert_eq!(cs.constraints.len(), 0);
        cs.register_deny_phrase("The operator said: no brute forcing.");
        cs.register(KiboConstraintKind::Allow, "only test qa.local");
        cs.register(KiboConstraintKind::Deny, ""); // empty ignored
        assert_eq!(cs.constraints.len(), 2);

        assert!(cs.evaluate("run brute forcing against qa.local").is_err());
        assert!(cs.evaluate("crawl qa.local pages").is_ok());
        assert!(cs.evaluate("probe evil.example admin panel").is_err());
        assert!(cs.evaluate("brute forcing").is_err());
    }

    #[test]
    fn discovery_gate_caps_total_and_per_host() {
        let mut gate = KiboDiscoveryGate::new(3, 2);
        assert!(gate.admit("a.test").is_ok());
        assert!(gate.admit("a.test").is_ok());
        assert!(gate.admit("a.test").is_err());
        assert!(gate.admit("b.test").is_ok());
        assert!(gate.admit("b.test").is_err());
        assert!(gate.check("c.test").is_err()); // total exhausted at 3
        assert_eq!(gate.used_total(), 3);
    }

    #[test]
    fn target_gate_requires_scope_and_blocks_outside_hosts() {
        let empty = KiboTargetGate::new(false, |_| true);
        assert!(matches!(
            empty.check("https://x.test"),
            KiboGateDecision::Deny(_)
        ));

        let gate = KiboTargetGate::from_hosts(&["qa.local", "app.qa.local"]);
        assert!(matches!(
            gate.check("https://qa.local/login"),
            KiboGateDecision::Allow
        ));
        assert!(matches!(
            gate.check("http://app.qa.local:8080/x"),
            KiboGateDecision::Allow
        ));
        assert!(matches!(
            gate.check("https://evil.example/"),
            KiboGateDecision::Deny(msg) if msg.contains("outside the authorized scope")
        ));
    }
}
