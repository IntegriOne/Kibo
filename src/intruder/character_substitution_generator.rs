//! Character substitution (leet) payload generator (from `intruder.CharacterSubstitutionGenerator`).

use crate::intruder::{
    abstract_generator::GeneratorBase,
    payload_generator::{CAP, PayloadGenerator},
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const DEFAULTS: &[(&str, &str)] = &[
    ("a", "4"),
    ("b", "8"),
    ("e", "3"),
    ("g", "6"),
    ("i", "1"),
    ("o", "0"),
    ("s", "5"),
    ("t", "7"),
    ("z", "2"),
];

/// Generates character-substitution variants of each base item using `from -> to` rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CharacterSubstitutionGenerator {
    pub rules: Vec<(String, String)>,
    pub base: GeneratorBase,
}

impl Default for CharacterSubstitutionGenerator {
    fn default() -> Self {
        Self {
            rules: DEFAULTS
                .iter()
                .map(|&(f, t)| (f.to_string(), t.to_string()))
                .collect(),
            base: GeneratorBase::default(),
        }
    }
}

impl CharacterSubstitutionGenerator {
    fn rule_map(&self) -> HashMap<char, char> {
        let mut map = HashMap::new();
        for (from, to) in &self.rules {
            if let (Some(f), Some(t)) = (from.chars().next(), to.chars().next()) {
                map.insert(f, t);
            }
        }
        map
    }
}

impl PayloadGenerator for CharacterSubstitutionGenerator {
    fn label(&self) -> &'static str {
        "character substitution"
    }

    fn set_base(&mut self, base: Vec<String>) {
        self.base.set(base);
    }

    fn count(&self) -> Option<usize> {
        let rules = self.rule_map();
        let mut total = 0usize;
        for item in self.base.items() {
            let subs = item.chars().filter(|c| rules.contains_key(c)).count();
            let variants = 1usize.checked_shl(subs.min(20) as u32).unwrap_or(CAP);
            total = total.saturating_add(variants);
            if total >= CAP {
                return Some(CAP);
            }
        }
        Some(total)
    }

    fn generate(&self) -> Vec<String> {
        let rules = self.rule_map();
        let mut seen = HashSet::new();
        let mut out = Vec::new();

        for item in self.base.items() {
            let chars: Vec<char> = item.chars().collect();
            let positions: Vec<usize> = chars
                .iter()
                .enumerate()
                .filter_map(|(i, c)| rules.contains_key(c).then_some(i))
                .collect();
            let k = positions.len().min(20);
            let limit = 1usize << k;

            for mask in 0..limit {
                if out.len() >= CAP {
                    return out;
                }
                let mut variant = chars.clone();
                for (bit, &pos) in positions.iter().take(k).enumerate() {
                    if (mask & (1usize << bit)) != 0 {
                        if let Some(&rep) = rules.get(&chars[pos]) {
                            variant[pos] = rep;
                        }
                    }
                }
                let s: String = variant.into_iter().collect();
                if seen.insert(s.clone()) {
                    out.push(s);
                }
            }
        }
        out
    }
}
