//! Bit-flipper payload generator (from `intruder.BitFlipperGenerator`).

use crate::intruder::{
    abstract_generator::GeneratorBase,
    payload_generator::{CAP, PayloadGenerator},
};
use serde::{Deserialize, Serialize};

/// Flips each selected bit in every byte of a literal or ASCII-hex value.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BitFlipperGenerator {
    pub from_string: bool,
    pub literal: String,
    pub as_hex: bool,
    pub bits: [bool; 8],
    pub base: GeneratorBase,
}

impl Default for BitFlipperGenerator {
    fn default() -> Self {
        Self {
            from_string: false,
            literal: String::new(),
            as_hex: false,
            bits: [true; 8],
            base: GeneratorBase::default(),
        }
    }
}

impl BitFlipperGenerator {
    fn sources(&self) -> Vec<String> {
        if self.from_string {
            vec![self.literal.clone()]
        } else {
            self.base.items().to_vec()
        }
    }

    fn mask(&self) -> u8 {
        let mut m = 0u8;
        for (i, &on) in self.bits.iter().enumerate() {
            if on {
                m |= 1u8 << i;
            }
        }
        m
    }

    /// Produces one variant per selected bit of each byte in `value`.
    pub fn flip(value: &str, hex_mode: bool, mask: u8) -> Vec<String> {
        let mut out = Vec::new();
        let data: Vec<u8> = if hex_mode {
            let Ok(bytes) = hex::decode(value.trim()) else {
                return out;
            };
            bytes
        } else {
            crate::core::bytes::bytes(value)
        };

        for idx in 0..data.len() {
            for bit in 0..8 {
                if (mask & (1u8 << bit)) == 0 {
                    continue;
                }
                let mut mutated = data.clone();
                mutated[idx] ^= 1u8 << bit;
                if hex_mode {
                    out.push(hex::encode(&mutated));
                } else {
                    out.push(crate::core::bytes::latin1(&mutated));
                }
            }
        }
        out
    }
}

impl PayloadGenerator for BitFlipperGenerator {
    fn label(&self) -> &'static str {
        "bit flipper"
    }

    fn set_base(&mut self, base: Vec<String>) {
        self.base.set(base);
    }

    fn count(&self) -> Option<usize> {
        let per_byte = self.mask().count_ones() as usize;
        let mut total = 0usize;
        for s in self.sources() {
            let bytes = if self.as_hex {
                s.trim().len() / 2
            } else {
                s.chars().count()
            };
            total = total.saturating_add(bytes.saturating_mul(per_byte));
            if total >= CAP {
                return Some(CAP);
            }
        }
        Some(total)
    }

    fn generate(&self) -> Vec<String> {
        let mask = self.mask();
        let mut out = Vec::new();
        for s in self.sources() {
            for variant in Self::flip(&s, self.as_hex, mask) {
                if out.len() >= CAP {
                    return out;
                }
                out.push(variant);
            }
        }
        out
    }
}
