//! Response signature grouping for race rounds (from `race.RaceAnalysis`).

use crate::race::{
    outcome::{CapturedResult, Outcome},
    round::Round,
    signature::Signature,
};
use std::collections::HashMap;

/// Outcomes sharing the same signature, ordered largest group first with stable tie-breaking.
#[derive(Clone)]
pub struct Group {
    pub key: String,
    pub label: String,
    pub outcomes: Vec<Outcome>,
}

impl Group {
    pub fn count(&self) -> usize {
        self.outcomes.len()
    }
}

/// Groups all outcomes of `round` according to `signature`.
pub fn groups(round: &Round, signature: &dyn Signature) -> Vec<Group> {
    let mut by_key: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<Group> = Vec::new();

    for outcome in &round.outcomes {
        let fallback;
        let result_ref = match outcome
            .result
            .as_ref()
            .filter(|r| r.ok() || !r.error.is_empty())
        {
            Some(r) => Some(r),
            None => {
                fallback = CapturedResult {
                    error: outcome.error.clone(),
                    ..CapturedResult::default()
                };
                Some(&fallback)
            }
        };

        let key = signature.key(result_ref);
        if let Some(&idx) = by_key.get(&key) {
            out[idx].outcomes.push(outcome.clone());
        } else {
            let label = signature.label(result_ref);
            let idx = out.len();
            by_key.insert(key.clone(), idx);
            out.push(Group {
                key,
                label,
                outcomes: vec![outcome.clone()],
            });
        }
    }

    out.sort_by(|a, b| b.count().cmp(&a.count()));
    out
}
