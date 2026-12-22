//! Case substitution payload generator (from `intruder.CaseSubstitutionGenerator`).

use crate::intruder::{
    abstract_generator::GeneratorBase,
    payload_generator::{CAP, PayloadGenerator},
    payload_processor::apply_case,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Generates case variants of each base item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseSubstitutionGenerator {
    pub no_change: bool,
    pub lower: bool,
    pub upper: bool,
    pub proper_first: bool,
    pub proper_words: bool,
    pub base: GeneratorBase,
}

impl Default for CaseSubstitutionGenerator {
    fn default() -> Self {
        Self {
            no_change: true,
            lower: false,
            upper: false,
            proper_first: false,
            proper_words: false,
            base: GeneratorBase::default(),
        }
    }
}

impl CaseSubstitutionGenerator {
    fn modes(&self) -> Vec<usize> {
        let mut m = Vec::new();
        if self.no_change {
            m.push(0);
        }
        if self.lower {
            m.push(1);
        }
        if self.upper {
            m.push(2);
        }
        if self.proper_first {
            m.push(3);
        }
        if self.proper_words {
            m.push(4);
        }
        m
    }
}

impl PayloadGenerator for CaseSubstitutionGenerator {
    fn label(&self) -> &'static str {
        "case substitution"
    }

    fn set_base(&mut self, base: Vec<String>) {
        self.base.set(base);
    }

    fn count(&self) -> Option<usize> {
        let modes = self.modes().len().max(1);
        Some(self.base.items().len().saturating_mul(modes).min(CAP))
    }

    fn generate(&self) -> Vec<String> {
        let modes = self.modes();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for item in self.base.items() {
            for &mode in &modes {
                let variant = apply_case(item, mode);
                if seen.insert(variant.clone()) {
                    out.push(variant);
                    if out.len() >= CAP {
                        return out;
                    }
                }
            }
        }
        out
    }
}
