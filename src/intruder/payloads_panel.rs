//! Payloads configuration tab (from `intruder.PayloadsPanel`).

use crate::intruder::{attack_type::AttackType, payload_set::PayloadSet};
use serde::{Deserialize, Serialize};

pub const MAX_SETS: usize = 8;

/// Manages up to `MAX_SETS` payload sets and displays live payload/request counts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadsPanel {
    pub sets: Vec<PayloadSet>,
    pub selected_set: usize,
    pub attack_type: AttackType,
    pub positions: usize,
    pub active_set_count: usize,
}

impl Default for PayloadsPanel {
    fn default() -> Self {
        Self::new()
    }
}

impl PayloadsPanel {
    pub fn new() -> Self {
        let sets = (0..MAX_SETS).map(|_| PayloadSet::new()).collect();
        Self {
            sets,
            selected_set: 0,
            attack_type: AttackType::Sniper,
            positions: 0,
            active_set_count: 1,
        }
    }

    pub fn set_attack(&mut self, attack_type: AttackType, positions: usize) {
        self.attack_type = attack_type;
        self.positions = positions;
        self.active_set_count = attack_type.set_count(positions).clamp(1, MAX_SETS);
        self.selected_set = self.selected_set.min(self.active_set_count - 1);
    }

    pub fn set_base(&mut self, base: Vec<String>) {
        for set in &mut self.sets {
            set.set_base(base.clone());
        }
    }

    /// Materialises processed payloads for each active set in position order.
    pub fn materialize_sets(&self, base_values: &[String]) -> Vec<Vec<String>> {
        let mut out = Vec::with_capacity(self.active_set_count);
        for i in 0..self.active_set_count {
            let base = base_values.get(i).map(String::as_str).unwrap_or("");
            out.push(self.sets[i].payloads(base));
        }
        out
    }

    /// Total requests implied by the active sets for `positions`, or `None` if an active set is unknown/indefinite.
    pub fn request_count_for(&self, positions: usize) -> Option<u64> {
        if positions == 0 {
            return Some(0);
        }
        let active = self.active_set_count.max(1).min(self.sets.len());
        let mut sizes = Vec::with_capacity(active);
        for i in 0..active {
            sizes.push(self.sets[i].count()?);
        }
        Some(self.attack_type.request_count(positions, &sizes))
    }

    pub fn total_request_count(&self) -> Option<u64> {
        self.request_count_for(self.positions)
    }
}
