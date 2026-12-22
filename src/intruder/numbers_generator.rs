//! Numeric payload generator (from `intruder.NumbersGenerator`).

use crate::intruder::payload_generator::{CAP, PayloadGenerator};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static RNG_SEQ: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

/// Generates sequential or random numbers in decimal or hexadecimal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NumbersGenerator {
    pub from_text: String,
    pub to_text: String,
    pub step_text: String,
    pub random: bool,
    pub hex: bool,
}

impl Default for NumbersGenerator {
    fn default() -> Self {
        Self {
            from_text: "1".to_string(),
            to_text: "100".to_string(),
            step_text: "1".to_string(),
            random: false,
            hex: false,
        }
    }
}

impl NumbersGenerator {
    fn parse_f64(text: &str, default: f64) -> f64 {
        text.trim().parse::<f64>().unwrap_or(default)
    }

    fn format_num(&self, value: f64, whole: bool) -> String {
        if self.hex {
            format!("{:x}", value as i64)
        } else if whole {
            format!("{}", value as i64)
        } else if value.fract() == 0.0 && value.is_finite() {
            format!("{value:.1}")
        } else {
            format!("{value}")
        }
    }
}

impl PayloadGenerator for NumbersGenerator {
    fn label(&self) -> &'static str {
        "numbers"
    }

    fn count(&self) -> Option<usize> {
        let f = Self::parse_f64(&self.from_text, 0.0);
        let t = Self::parse_f64(&self.to_text, 0.0);
        let s = Self::parse_f64(&self.step_text, 1.0).abs();
        if s == 0.0 || !f.is_finite() || !t.is_finite() || !s.is_finite() {
            return Some(0);
        }
        let n = ((t - f).abs() / s).floor() + 1.0;
        if !(n > 0.0) {
            return Some(0);
        }
        Some((n.min(CAP as f64)) as usize)
    }

    fn generate(&self) -> Vec<String> {
        let f = Self::parse_f64(&self.from_text, 0.0);
        let t = Self::parse_f64(&self.to_text, 0.0);
        let s = Self::parse_f64(&self.step_text, 1.0).abs();
        if s == 0.0 {
            return Vec::new();
        }
        let n = self.count().unwrap_or(0);
        let whole = f.fract() == 0.0 && t.fract() == 0.0 && s.fract() == 0.0;
        let mut out = Vec::with_capacity(n);

        if self.random {
            let lo = f.min(t);
            let hi = f.max(t);
            let seq = RNG_SEQ.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
            let mut state = (SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64)
                ^ seq
                | 1;
            for _ in 0..n {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let unit = ((state >> 11) as f64) / ((1u64 << 53) as f64);
                let v = lo + unit * (hi - lo);
                out.push(self.format_num(if whole { v.round_ties_even() } else { v }, whole));
            }
        } else {
            let dir = if t >= f { 1.0 } else { -1.0 };
            for i in 0..n {
                out.push(self.format_num(f + dir * s * (i as f64), whole));
            }
        }
        out
    }
}
