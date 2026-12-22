//! Custom iterator payload generator (from `intruder.CustomIteratorGenerator`).

use crate::intruder::payload_generator::{CAP, PayloadGenerator};
use serde::{Deserialize, Serialize};

pub const POSITIONS: usize = 8;

/// Combines items from up to 8 positions, each followed by an optional separator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomIteratorGenerator {
    pub items: [String; POSITIONS],
    pub separators: [String; POSITIONS],
    pub active_position: usize,
}

impl Default for CustomIteratorGenerator {
    fn default() -> Self {
        Self {
            items: std::array::from_fn(|_| String::new()),
            separators: std::array::from_fn(|_| String::new()),
            active_position: 0,
        }
    }
}

impl CustomIteratorGenerator {
    fn lists(&self) -> Vec<Vec<String>> {
        self.items
            .iter()
            .map(|text| {
                text.split("\r\n")
                    .flat_map(|part| part.split(['\r', '\n']))
                    .filter(|line| !line.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .collect()
    }

    pub fn combine(positions: &[Vec<String>], separators: &[String], cap: usize) -> Vec<String> {
        let mut used = Vec::new();
        let mut seps = Vec::new();
        for (i, list) in positions.iter().enumerate() {
            if list.is_empty() {
                continue;
            }
            used.push(list);
            seps.push(separators.get(i).map(String::as_str).unwrap_or(""));
        }

        if used.is_empty() || cap == 0 {
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut idx = vec![0usize; used.len()];
        while out.len() < cap {
            let mut combined = String::new();
            for (p, list) in used.iter().enumerate() {
                combined.push_str(&list[idx[p]]);
                combined.push_str(seps[p]);
            }
            out.push(combined);

            let mut p = used.len();
            while p > 0 {
                p -= 1;
                idx[p] += 1;
                if idx[p] < used[p].len() {
                    break;
                }
                idx[p] = 0;
                if p == 0 {
                    return out;
                }
            }
        }
        out
    }
}

impl PayloadGenerator for CustomIteratorGenerator {
    fn label(&self) -> &'static str {
        "custom iterator"
    }

    fn count(&self) -> Option<usize> {
        let mut product = 1usize;
        let mut any = false;
        for list in self.lists() {
            if list.is_empty() {
                continue;
            }
            any = true;
            product = product.saturating_mul(list.len()).min(CAP);
        }
        Some(if any { product } else { 0 })
    }

    fn generate(&self) -> Vec<String> {
        Self::combine(&self.lists(), &self.separators, CAP)
    }
}
