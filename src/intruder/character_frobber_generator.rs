//! Character frobber payload generator (from `intruder.CharacterFrobberGenerator`).

use crate::intruder::{
    abstract_generator::GeneratorBase,
    payload_generator::{CAP, PayloadGenerator},
};
use serde::{Deserialize, Serialize};

/// Increments one character code at a time across a token to identify significant positions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CharacterFrobberGenerator {
    pub from_string: bool,
    pub literal: String,
    pub base: GeneratorBase,
}

impl CharacterFrobberGenerator {
    fn sources(&self) -> Vec<String> {
        if self.from_string {
            vec![self.literal.clone()]
        } else {
            self.base.items().to_vec()
        }
    }

    /// Generates one variant per character in `value` with its code incremented mod 256.
    pub fn frob(value: &str) -> Vec<String> {
        let chars: Vec<char> = value.chars().collect();
        let mut out = Vec::with_capacity(chars.len());
        for idx in 0..chars.len() {
            let mut copy = chars.clone();
            copy[idx] = char::from(((copy[idx] as u32).wrapping_add(1) & 0xFF) as u8);
            out.push(copy.into_iter().collect());
        }
        out
    }
}

impl PayloadGenerator for CharacterFrobberGenerator {
    fn label(&self) -> &'static str {
        "character frobber"
    }

    fn set_base(&mut self, base: Vec<String>) {
        self.base.set(base);
    }

    fn count(&self) -> Option<usize> {
        let mut total = 0usize;
        for s in self.sources() {
            total = total.saturating_add(s.chars().count());
            if total >= CAP {
                return Some(CAP);
            }
        }
        Some(total)
    }

    fn generate(&self) -> Vec<String> {
        let mut out = Vec::new();
        for s in self.sources() {
            for f in Self::frob(&s) {
                if out.len() >= CAP {
                    return out;
                }
                out.push(f);
            }
        }
        out
    }
}
