//! Goals and decomposition contract (modeled on reference/ARTEX `agent/goals.go`).
//!
//! A goal is a *final deliverable / verifiable result* — never recon,
//! verification processes, or attack steps. The decomposer registers goals via a
//! structured tool call; this module holds the record types, the status state
//! machine (unmet → met / waived), and the contract errors Kibo returns when
//! the model fails to submit a structured call.

use serde::{Deserialize, Serialize};

/// One decomposed objective (Kibo `KiboGoalSpec`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboGoalSpec {
    pub text: String,
    /// Vulnerability class when the goal maps to one; empty for
    /// information-gathering / business-logic goals.
    #[serde(default)]
    pub vulnclass: String,
}

/// Decomposition contract failures, mirroring Kibo's sentinel errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KiboDecompositionError {
    /// No LLM provider configured.
    NoProvider,
    /// The task goal text was empty.
    EmptyInput,
    /// The model never produced a structured `set_goals` tool call, even after
    /// the single strict retry.
    ContractAfterRetry,
}

impl KiboDecompositionError {
    pub fn message(self) -> String {
        match self {
            Self::NoProvider => "goal decomposition failed: no LLM provider configured".to_owned(),
            Self::EmptyInput => "goal decomposition requires a non-empty task goal".to_owned(),
            Self::ContractAfterRetry => {
                "goal decomposition did not produce a structured set_goals tool call after retry"
                    .to_owned()
            }
        }
    }
}

/// Validates a decomposed goal against Kibo's contract: non-empty text, and
/// not a forbidden recon/attack-step shape. Returns `Err(reason)` when invalid.
pub fn validate_goal_spec(spec: &KiboGoalSpec) -> Result<(), &'static str> {
    let text = spec.text.trim();
    if text.is_empty() {
        return Err("goal text must not be empty");
    }
    if text.chars().count() > 400 {
        return Err("goal text is too long to be a single verifiable deliverable");
    }
    // Forbidden-as-goal markers from the Kibo decomposition principles: process
    // words describe *how*, not a *result*.
    let lower = text.to_ascii_lowercase();
    const FORBIDDEN: [&str; 8] = [
        "recon",
        "information gathering",
        "endpoint scanning",
        "verify that",
        "attack step",
        "enumerate ",
        "crawl ",
        "exploit ",
    ];
    if FORBIDDEN.iter().any(|m| lower.starts_with(m)) {
        return Err(
            "recon/attack/process steps are forbidden as goals; state the final deliverable",
        );
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KiboGoalStatus {
    Unmet,
    Met,
    Waived,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboGoalNode {
    pub id: u64,
    pub spec: KiboGoalSpec,
    pub status: KiboGoalStatus,
    pub note: String,
}

/// Goal bookkeeping for one task.
#[derive(Clone, Debug, Default)]
pub struct KiboGoals {
    goals: Vec<KiboGoalNode>,
    next_id: u64,
}

impl KiboGoals {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers goals, validating each spec; skips invalid specs and returns
    /// the ids of the accepted ones. Mirrors Kibo's `set_goals` contract of
    /// "at least one non-empty goal".
    pub fn register(&mut self, specs: &[KiboGoalSpec]) -> Result<Vec<u64>, KiboDecompositionError> {
        if specs.is_empty() {
            return Err(KiboDecompositionError::ContractAfterRetry);
        }
        let mut ids = Vec::new();
        for spec in specs {
            if validate_goal_spec(spec).is_ok() {
                let id = self.next_id;
                self.next_id += 1;
                self.goals.push(KiboGoalNode {
                    id,
                    spec: KiboGoalSpec {
                        text: spec.text.trim().to_owned(),
                        vulnclass: spec.vulnclass.trim().to_owned(),
                    },
                    status: KiboGoalStatus::Unmet,
                    note: String::new(),
                });
                ids.push(id);
            }
        }
        if ids.is_empty() {
            return Err(KiboDecompositionError::ContractAfterRetry);
        }
        Ok(ids)
    }

    pub fn goals(&self) -> &[KiboGoalNode] {
        &self.goals
    }

    pub fn len(&self) -> usize {
        self.goals.len()
    }

    pub fn is_empty(&self) -> bool {
        self.goals.is_empty()
    }

    pub fn mark(&mut self, id: u64, status: KiboGoalStatus, note: impl Into<String>) -> bool {
        if let Some(g) = self.goals.iter_mut().find(|g| g.id == id) {
            g.status = status;
            g.note = note.into();
            true
        } else {
            false
        }
    }

    pub fn unmet(&self) -> Vec<&KiboGoalNode> {
        self.goals
            .iter()
            .filter(|g| g.status == KiboGoalStatus::Unmet)
            .collect()
    }

    /// True when every goal is met or waived (Kibo: when all task goals are
    /// met, new intents require judging whether a *new result* is implied).
    pub fn all_satisfied(&self) -> bool {
        !self.goals.is_empty() && self.goals.iter().all(|g| g.status != KiboGoalStatus::Unmet)
    }

    /// Prompt section listing unmet goals for the planner.
    pub fn prompt_section(&self) -> String {
        use std::fmt::Write;
        if self.goals.is_empty() {
            return "Goals: none registered.\n".to_owned();
        }
        let mut out = String::from("Goals:\n");
        for g in &self.goals {
            let _ = writeln!(
                out,
                "- #{} [{}] {}{}",
                g.id,
                match g.status {
                    KiboGoalStatus::Unmet => "unmet",
                    KiboGoalStatus::Met => "met",
                    KiboGoalStatus::Waived => "waived",
                },
                g.spec.text,
                if g.note.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", g.note)
                },
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_rejects_empty_process_shaped_and_overlong_goals() {
        assert!(
            validate_goal_spec(&KiboGoalSpec {
                text: "  ".into(),
                vulnclass: String::new()
            })
            .is_err()
        );
        assert!(
            validate_goal_spec(&KiboGoalSpec {
                text: "recon the perimeter".into(),
                vulnclass: String::new()
            })
            .is_err()
        );
        assert!(
            validate_goal_spec(&KiboGoalSpec {
                text: "crawl the whole site deeply".into(),
                vulnclass: String::new()
            })
            .is_err()
        );
        assert!(
            validate_goal_spec(&KiboGoalSpec {
                text: "enumerate admin accounts".into(),
                vulnclass: String::new()
            })
            .is_err()
        );
        let overlong = "x".repeat(401);
        assert!(
            validate_goal_spec(&KiboGoalSpec {
                text: overlong,
                vulnclass: String::new()
            })
            .is_err()
        );
        assert!(
            validate_goal_spec(&KiboGoalSpec {
                text: "Demonstrate account takeover on qa.local admin".into(),
                vulnclass: "auth".into(),
            })
            .is_ok()
        );
    }

    #[test]
    fn register_contract_and_satisfaction() {
        let mut goals = KiboGoals::new();
        assert_eq!(
            goals.register(&[]),
            Err(KiboDecompositionError::ContractAfterRetry)
        );
        let ids = goals
            .register(&[
                KiboGoalSpec {
                    text: "Show stored XSS persists on the profile page".into(),
                    vulnclass: "xss".into(),
                },
                KiboGoalSpec {
                    text: "  ".into(),
                    vulnclass: String::new(),
                }, // skipped
                KiboGoalSpec {
                    text: "Prove IDOR exposes other users' invoices".into(),
                    vulnclass: "access_control".into(),
                },
            ])
            .expect("registered");
        assert_eq!(ids.len(), 2);
        assert!(!goals.all_satisfied());
        goals.mark(ids[0], KiboGoalStatus::Met, "payload persisted");
        assert!(!goals.all_satisfied());
        goals.mark(ids[1], KiboGoalStatus::Waived, "out of authorized scope");
        assert!(goals.all_satisfied());
        assert!(goals.unmet().is_empty());
        let section = goals.prompt_section();
        assert!(section.contains("met"));
        assert!(section.contains("waived"));
    }

    #[test]
    fn decomposition_error_messages_are_operator_facing() {
        assert!(
            KiboDecompositionError::NoProvider
                .message()
                .contains("no LLM provider")
        );
        assert!(
            KiboDecompositionError::EmptyInput
                .message()
                .contains("non-empty")
        );
        assert!(
            KiboDecompositionError::ContractAfterRetry
                .message()
                .contains("after retry")
        );
    }
}
