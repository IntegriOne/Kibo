//! Character-blocks payload generator (from `intruder.CharacterBlocksGenerator`).

use crate::intruder::payload_generator::{CAP, PayloadGenerator};
use serde::{Deserialize, Serialize};

pub const MAX_BLOCK: usize = 1_000_000;

/// Generates repeated character blocks from `min` to `max` length in `step` increments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CharacterBlocksGenerator {
    pub base: String,
    pub min_text: String,
    pub max_text: String,
    pub step_text: String,
}

impl Default for CharacterBlocksGenerator {
    fn default() -> Self {
        Self {
            base: "A".to_string(),
            min_text: "100".to_string(),
            max_text: "1000".to_string(),
            step_text: "100".to_string(),
        }
    }
}

impl CharacterBlocksGenerator {
    fn parse_bounds(&self) -> Option<(usize, usize, usize)> {
        let min = self.min_text.trim().parse::<i64>().unwrap_or(0);
        let max = self.max_text.trim().parse::<i64>().unwrap_or(0);
        let step = self.step_text.trim().parse::<i64>().unwrap_or(0);
        if min < 0 || max < min || step <= 0 {
            return None;
        }
        Some((min as usize, max as usize, step as usize))
    }

    pub fn blocks(base: &str, min: usize, max: usize, step: usize, cap: usize) -> Vec<String> {
        let base_chars = base.chars().count();
        if base_chars == 0 || max < min || step == 0 || cap == 0 || min > MAX_BLOCK {
            return Vec::new();
        }
        let hi = max.min(MAX_BLOCK);
        let expected = ((hi - min) / step).saturating_add(1).min(cap);
        let mut out = Vec::with_capacity(expected);
        let mut len = min;
        while len <= hi && out.len() < cap {
            let full = len / base_chars;
            let rem = len % base_chars;
            let mut s = String::with_capacity(
                base.len()
                    .saturating_mul(full)
                    .saturating_add(rem.saturating_mul(4)),
            );
            for _ in 0..full {
                s.push_str(base);
            }
            if rem > 0 {
                s.extend(base.chars().take(rem));
            }
            out.push(s);
            match len.checked_add(step) {
                Some(next) => len = next,
                None => break,
            }
        }
        out
    }
}

impl PayloadGenerator for CharacterBlocksGenerator {
    fn label(&self) -> &'static str {
        "character blocks"
    }

    fn count(&self) -> Option<usize> {
        let Some((min, max, step)) = self.parse_bounds() else {
            return Some(0);
        };
        if self.base.is_empty() || min > MAX_BLOCK {
            return Some(0);
        }
        let hi = max.min(MAX_BLOCK);
        let count = ((hi - min) / step).saturating_add(1).min(CAP);
        Some(count)
    }

    fn generate(&self) -> Vec<String> {
        let Some((min, max, step)) = self.parse_bounds() else {
            return Vec::new();
        };
        Self::blocks(&self.base, min, max, step, CAP)
    }
}
