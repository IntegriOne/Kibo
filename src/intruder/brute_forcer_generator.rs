//! Brute-force odometer payload generator (from `intruder.BruteForcerGenerator`).

use crate::intruder::payload_generator::{CAP, PayloadGenerator};
use serde::{Deserialize, Serialize};

/// Generates all strings over a character set from `min_len` to `max_len`, capped at `CAP`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BruteForcerGenerator {
    pub charset: String,
    pub min_len_text: String,
    pub max_len_text: String,
}

impl Default for BruteForcerGenerator {
    fn default() -> Self {
        Self {
            charset: "abcdefghijklmnopqrstuvwxyz0123456789".to_string(),
            min_len_text: "1".to_string(),
            max_len_text: "3".to_string(),
        }
    }
}

impl BruteForcerGenerator {
    pub fn new(charset: impl Into<String>, min_len: usize, max_len: usize) -> Self {
        Self {
            charset: charset.into(),
            min_len_text: min_len.to_string(),
            max_len_text: max_len.to_string(),
        }
    }

    fn bounds(&self) -> (usize, usize) {
        let lo = match self.min_len_text.trim().parse::<i64>() {
            Ok(v) => v.max(0) as usize,
            Err(_) => 1,
        };
        let hi = match self.max_len_text.trim().parse::<i64>() {
            Ok(v) => v.max(0) as usize,
            Err(_) => lo,
        }
        .max(lo);
        (lo, hi)
    }

    /// Generates odometer combinations for `charset` from `min_len` to `max_len`, capped at `cap`.
    pub fn generate_range(
        charset: &str,
        min_len: usize,
        max_len: usize,
        cap: usize,
    ) -> Vec<String> {
        let chars: Vec<char> = charset.chars().collect();
        if chars.is_empty() || max_len < min_len || cap == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let base = chars.len();

        for len in min_len..=max_len {
            if out.len() >= cap {
                break;
            }
            if len == 0 {
                out.push(String::new());
                continue;
            }
            if base == 1 {
                let mut s = String::with_capacity(len.saturating_mul(chars[0].len_utf8()));
                s.extend(std::iter::repeat_n(chars[0], len));
                out.push(s);
                continue;
            }
            let mut idx = vec![0usize; len];
            loop {
                if out.len() >= cap {
                    return out;
                }
                let s: String = idx.iter().map(|&i| chars[i]).collect();
                out.push(s);

                let mut pos = len;
                while pos > 0 {
                    pos -= 1;
                    idx[pos] += 1;
                    if idx[pos] < base {
                        break;
                    }
                    idx[pos] = 0;
                    if pos == 0 {
                        break;
                    }
                }
                if pos == 0 && idx[0] == 0 {
                    break;
                }
            }
        }
        out
    }
}

impl PayloadGenerator for BruteForcerGenerator {
    fn label(&self) -> &'static str {
        "brute forcer"
    }

    fn count(&self) -> Option<usize> {
        let base = self.charset.chars().count();
        if base == 0 {
            return Some(0);
        }
        let (lo, hi) = self.bounds();
        if base == 1 {
            return Some(hi.saturating_sub(lo).saturating_add(1).min(CAP));
        }
        let mut total: u128 = 0;
        let cap = CAP as u128;
        for len in lo..=hi {
            let mut p: u128 = 1;
            for _ in 0..len {
                p = p.saturating_mul(base as u128);
                if p >= cap {
                    return Some(CAP);
                }
            }
            total = total.saturating_add(p);
            if total >= cap {
                return Some(CAP);
            }
        }
        Some(total as usize)
    }

    fn generate(&self) -> Vec<String> {
        let (lo, hi) = self.bounds();
        Self::generate_range(&self.charset, lo, hi, CAP)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn odometer_generates_expected_order_and_respects_cap() {
        let out = BruteForcerGenerator::generate_range("ab", 1, 2, 100);
        assert_eq!(out, vec!["a", "b", "aa", "ab", "ba", "bb"]);
        let capped = BruteForcerGenerator::generate_range("abc", 1, 4, 5);
        assert_eq!(capped.len(), 5);
    }
}
