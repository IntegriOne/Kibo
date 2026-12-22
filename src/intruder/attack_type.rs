//! Intruder attack strategies (from `intruder.AttackType`).

use serde::{Deserialize, Serialize};

/// The four Intruder attack types and how they consume payload sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AttackType {
    #[default]
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

impl AttackType {
    pub const ALL: [Self; 4] = [
        Self::Sniper,
        Self::BatteringRam,
        Self::Pitchfork,
        Self::ClusterBomb,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Sniper => "Sniper attack",
            Self::BatteringRam => "Battering ram attack",
            Self::Pitchfork => "Pitchfork attack",
            Self::ClusterBomb => "Cluster bomb attack",
        }
    }

    /// Number of payload sets required for `positions` injection points.
    pub fn set_count(self, positions: usize) -> usize {
        match self {
            Self::Pitchfork | Self::ClusterBomb => positions.max(1),
            Self::Sniper | Self::BatteringRam => 1,
        }
    }

    /// Computes the total request count for `positions` and the given per-set sizes,
    /// saturating at `u64::MAX` on overflow.
    pub fn request_count(self, positions: usize, sizes: &[usize]) -> u64 {
        if sizes.is_empty() || positions == 0 {
            return 0;
        }
        match self {
            Self::Sniper => (positions as u64).saturating_mul(sizes[0] as u64),
            Self::BatteringRam => sizes[0] as u64,
            Self::Pitchfork => (0..positions)
                .filter_map(|i| sizes.get(i).copied())
                .min()
                .map(|m| m as u64)
                .unwrap_or(0),
            Self::ClusterBomb => {
                let mut product: u64 = 1;
                let mut overflow = false;
                for i in 0..positions {
                    let Some(&sz) = sizes.get(i) else {
                        return 0;
                    };
                    if sz == 0 {
                        return 0;
                    }
                    match product.checked_mul(sz as u64) {
                        Some(next) => product = next,
                        None => overflow = true,
                    }
                }
                if overflow { u64::MAX } else { product }
            }
        }
    }
}

impl std::fmt::Display for AttackType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}
