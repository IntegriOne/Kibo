//! Resource budgets (modeled on reference/ARTEX `agent/budget.go`, `agent/noa_budget.go`,
//! cadence tests). A run is capped on turns, tool calls, tokens, and wall-clock
//! time; every admission goes through [`KiboBudget::admit`] so a run always knows
//! which dimension ran out. [`KiboCadenceBudget`] bounds events per rolling window.

use serde::{Deserialize, Serialize};

/// Fallback USD pricing per 1M tokens for common models.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModelPrice {
    pub input_per_mtok_usd: f64,
    pub cached_input_per_mtok_usd: f64,
    pub output_per_mtok_usd: f64,
}

const FALLBACK_PRICES: &[(&str, ModelPrice)] = &[
    ("gpt-5-mini", ModelPrice { input_per_mtok_usd: 0.25, cached_input_per_mtok_usd: 0.025, output_per_mtok_usd: 2.0 }),
    ("gpt-5", ModelPrice { input_per_mtok_usd: 1.25, cached_input_per_mtok_usd: 0.125, output_per_mtok_usd: 10.0 }),
    ("gpt-4o-mini", ModelPrice { input_per_mtok_usd: 0.15, cached_input_per_mtok_usd: 0.075, output_per_mtok_usd: 0.60 }),
    ("gpt-4o", ModelPrice { input_per_mtok_usd: 2.50, cached_input_per_mtok_usd: 1.25, output_per_mtok_usd: 10.0 }),
    ("gpt-6-sol", ModelPrice { input_per_mtok_usd: 4.00, cached_input_per_mtok_usd: 0.40, output_per_mtok_usd: 20.0 }),
    ("claude-sonnet-4", ModelPrice { input_per_mtok_usd: 3.00, cached_input_per_mtok_usd: 0.30, output_per_mtok_usd: 15.0 }),
    ("claude-opus-4", ModelPrice { input_per_mtok_usd: 15.00, cached_input_per_mtok_usd: 1.50, output_per_mtok_usd: 75.0 }),
    ("claude-haiku-4", ModelPrice { input_per_mtok_usd: 0.80, cached_input_per_mtok_usd: 0.08, output_per_mtok_usd: 4.00 }),
    ("deepseek-chat", ModelPrice { input_per_mtok_usd: 0.27, cached_input_per_mtok_usd: 0.07, output_per_mtok_usd: 1.10 }),
    ("deepseek-reasoner", ModelPrice { input_per_mtok_usd: 0.55, cached_input_per_mtok_usd: 0.14, output_per_mtok_usd: 2.19 }),
    ("us.amazon.ergo-1.0", ModelPrice { input_per_mtok_usd: 1.10, cached_input_per_mtok_usd: 0.033, output_per_mtok_usd: 3.30 }),
];

/// Looks up model pricing using exact match, then longest hyphen-separated prefix
/// fallback (matching OpenHack's `morphPrices()` convention). Returns `None` for
/// unknown models so callers show `costUnknown` instead of a fake `$0.00`.
pub fn lookup_model_price(model: &str) -> Option<ModelPrice> {
    let clean = model.trim().to_ascii_lowercase();
    if clean.is_empty() {
        return None;
    }
    if let Some((_, p)) = FALLBACK_PRICES.iter().find(|(id, _)| *id == clean) {
        return Some(*p);
    }
    let mut candidate = clean.as_str();
    while let Some(pos) = candidate.rfind('-') {
        candidate = &candidate[..pos];
        if let Some((_, p)) = FALLBACK_PRICES.iter().find(|(id, _)| *id == candidate) {
            return Some(*p);
        }
    }
    None
}

/// Converts token counts into micro-USD (1 USD = 1_000_000 micro-USD).
pub fn estimate_cost_microusd(price: ModelPrice, input: u64, cached_input: u64, output: u64) -> u64 {
    let uncached = input.saturating_sub(cached_input) as f64;
    let usd = (uncached * price.input_per_mtok_usd
        + cached_input as f64 * price.cached_input_per_mtok_usd
        + output as f64 * price.output_per_mtok_usd)
        / 1_000_000.0;
    if usd.is_finite() && usd > 0.0 {
        (usd * 1_000_000.0).round() as u64
    } else {
        0
    }
}

/// Adaptive concurrency controller inspired by OpenHack's `scanner.ts`:
/// halves slots on HTTP 429/rate-limit, grows back by +1 after 3 calm successes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveConcurrency {
    ceiling: usize,
    current: usize,
    calm_successes: usize,
}

impl AdaptiveConcurrency {
    pub fn new(ceiling: usize) -> Self {
        let cap = ceiling.max(1);
        Self {
            ceiling: cap,
            current: cap,
            calm_successes: 0,
        }
    }

    pub fn slots(&self) -> usize {
        self.current
    }

    pub fn on_rate_limit(&mut self) -> usize {
        self.current = (self.current / 2).max(1);
        self.calm_successes = 0;
        self.current
    }

    pub fn on_success(&mut self) -> usize {
        self.calm_successes += 1;
        if self.calm_successes >= 3 && self.current < self.ceiling {
            self.current += 1;
            self.calm_successes = 0;
        }
        self.current
    }
}

/// Which budget dimension blocked an admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KiboBudgetBlock {
    Turns,
    ToolCalls,
    Tokens,
    Spend,
    Deadline,
}

impl KiboBudgetBlock {
    pub fn label(self) -> &'static str {
        match self {
            Self::Turns => "turn budget",
            Self::ToolCalls => "tool-call budget",
            Self::Tokens => "token budget",
            Self::Spend => "spend limit",
            Self::Deadline => "wall-clock deadline",
        }
    }

    /// Kibo maps turn/time/spend caps to exhausted/paused intents, not failures.
    pub fn maps_to_timeout(self) -> bool {
        matches!(self, Self::Turns | Self::Deadline | Self::Spend)
    }
}

/// Multi-dimension run budget (Kibo `budget.go`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboBudget {
    pub max_turns: usize,
    pub turns_used: usize,
    pub max_tool_calls: usize,
    pub tool_calls_used: usize,
    pub max_tokens: u64,
    pub tokens_used: u64,
    /// Hard spend cap in micro-USD (`0` = uncapped). Ignored when `cost_known == false`.
    #[serde(default)]
    pub max_cost_microusd: u64,
    #[serde(default)]
    pub cost_microusd_used: u64,
    #[serde(default = "default_cost_known")]
    pub cost_known: bool,
    pub started_at: i64,
    pub max_duration_secs: i64,
}

fn default_cost_known() -> bool {
    true
}

impl KiboBudget {
    /// Sensible defaults matching Kibo's per-run worker caps.
    pub fn new(started_at: i64) -> Self {
        Self {
            max_turns: 10,
            turns_used: 0,
            max_tool_calls: 40,
            tool_calls_used: 0,
            max_tokens: 0, // 0 = uncapped
            tokens_used: 0,
            max_cost_microusd: 0,
            cost_microusd_used: 0,
            cost_known: true,
            started_at,
            max_duration_secs: 300,
        }
    }

    pub fn with_limits(
        mut self,
        max_turns: usize,
        max_tool_calls: usize,
        max_duration_secs: i64,
    ) -> Self {
        self.max_turns = max_turns.max(1);
        self.max_tool_calls = max_tool_calls.max(1);
        self.max_duration_secs = max_duration_secs.max(1);
        self
    }

    /// Returns `Err(blocked_dimension)` when any cap is already exhausted or the
    /// deadline has passed; `Ok(())` admits one more turn of work.
    pub fn admit(&self, now_ts: i64) -> Result<(), KiboBudgetBlock> {
        if self.turns_used >= self.max_turns {
            return Err(KiboBudgetBlock::Turns);
        }
        if self.tool_calls_used >= self.max_tool_calls {
            return Err(KiboBudgetBlock::ToolCalls);
        }
        if self.max_tokens > 0 && self.tokens_used >= self.max_tokens {
            return Err(KiboBudgetBlock::Tokens);
        }
        // Enforce spend cap whenever the accumulated known lower bound already reaches it,
        // even if a later turn used an unpriced model (`cost_known == false`).
        if self.max_cost_microusd > 0 && self.cost_microusd_used >= self.max_cost_microusd {
            return Err(KiboBudgetBlock::Spend);
        }
        if now_ts - self.started_at >= self.max_duration_secs {
            return Err(KiboBudgetBlock::Deadline);
        }
        Ok(())
    }

    pub fn consume_turn(&mut self) {
        self.turns_used = self.turns_used.saturating_add(1);
    }

    pub fn consume_tool_calls(&mut self, n: usize) {
        self.tool_calls_used = self.tool_calls_used.saturating_add(n);
    }

    pub fn consume_tokens(&mut self, n: u64) {
        self.tokens_used = self.tokens_used.saturating_add(n);
    }

    pub fn with_spend_limit_usd(mut self, max_usd: f64) -> Self {
        self.max_cost_microusd = if max_usd.is_finite() && max_usd > 0.0 {
            (max_usd * 1_000_000.0).round() as u64
        } else {
            0
        };
        self
    }

    /// Accounts usage cost using provider-supplied USD or fallback price table.
    /// Marks `cost_known = false` when neither is available (so `$0.00` is never faked).
    pub fn consume_cost_usage(
        &mut self,
        model: &str,
        input: u64,
        cached_input: u64,
        output: u64,
        provider_cost_usd: Option<f64>,
    ) {
        if let Some(usd) = provider_cost_usd.filter(|v| v.is_finite() && *v >= 0.0) {
            self.cost_microusd_used = self
                .cost_microusd_used
                .saturating_add((usd * 1_000_000.0).round() as u64);
        } else if let Some(price) = lookup_model_price(model) {
            self.cost_microusd_used = self
                .cost_microusd_used
                .saturating_add(estimate_cost_microusd(price, input, cached_input, output));
        } else {
            self.cost_known = false;
        }
    }

    pub fn formatted_cost(&self) -> String {
        if !self.cost_known {
            "unknown".to_owned()
        } else {
            format!("${:.4}", self.cost_microusd_used as f64 / 1_000_000.0)
        }
    }

    /// First dimension that will block the next admission, if any.
    pub fn blocking(&self, now_ts: i64) -> Option<KiboBudgetBlock> {
        self.admit(now_ts).err()
    }

    /// True once usage crosses 80% of the binding cap — the wrap-up notice point.
    pub fn near_wrapup(&self, now_ts: i64) -> bool {
        let turn_frac = if self.max_turns == 0 {
            0.0
        } else {
            self.turns_used as f64 / self.max_turns as f64
        };
        let call_frac = if self.max_tool_calls == 0 {
            0.0
        } else {
            self.tool_calls_used as f64 / self.max_tool_calls as f64
        };
        let token_frac = if self.max_tokens == 0 {
            0.0
        } else {
            self.tokens_used as f64 / self.max_tokens as f64
        };
        let time_frac = if self.max_duration_secs <= 0 {
            0.0
        } else {
            (now_ts - self.started_at).max(0) as f64 / self.max_duration_secs as f64
        };
        turn_frac >= 0.8 || call_frac >= 0.8 || token_frac >= 0.8 || time_frac >= 0.8
    }

    pub fn remaining_turns(&self) -> usize {
        self.max_turns.saturating_sub(self.turns_used)
    }
}

/// Rolling-window event limiter (Kibo cadence budget tests: bound bursts of
/// planner rounds or worker ops per time window).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KiboCadenceBudget {
    pub window_secs: i64,
    pub max_events: usize,
    events: Vec<i64>,
}

impl KiboCadenceBudget {
    pub fn new(window_secs: i64, max_events: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            max_events: max_events.max(1),
            events: Vec::new(),
        }
    }

    /// Returns `true` and records the event when the window still has capacity.
    pub fn admit(&mut self, now_ts: i64) -> bool {
        self.prune(now_ts);
        if self.events.len() >= self.max_events {
            return false;
        }
        self.events.push(now_ts);
        true
    }

    pub fn used(&self, now_ts: i64) -> usize {
        let cutoff = now_ts - self.window_secs;
        self.events.iter().filter(|&&t| t > cutoff).count()
    }

    fn prune(&mut self, now_ts: i64) {
        let cutoff = now_ts - self.window_secs;
        self.events.retain(|&t| t > cutoff);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_admits_then_blocks_each_dimension() {
        let mut b = KiboBudget::new(1000).with_limits(3, 5, 120);
        assert!(b.admit(1000).is_ok());
        b.consume_turn();
        b.consume_tool_calls(4);
        assert!(b.admit(1001).is_ok());
        b.consume_tool_calls(1);
        assert_eq!(b.admit(1001), Err(KiboBudgetBlock::ToolCalls));
        assert_eq!(b.blocking(1001), Some(KiboBudgetBlock::ToolCalls));
        assert!(b.near_wrapup(1001));

        let mut t = KiboBudget::new(1000).with_limits(2, 10, 3600);
        t.consume_turn();
        t.consume_turn();
        assert_eq!(t.admit(1000), Err(KiboBudgetBlock::Turns));
        assert!(KiboBudgetBlock::Turns.maps_to_timeout());

        let mut tok = KiboBudget::new(1000).with_limits(10, 10, 3600);
        tok.max_tokens = 1000;
        tok.consume_tokens(1000);
        assert_eq!(tok.admit(1000), Err(KiboBudgetBlock::Tokens));

        let time = KiboBudget::new(1000).with_limits(10, 10, 60);
        assert_eq!(time.admit(1060), Err(KiboBudgetBlock::Deadline));
        assert!(!time.near_wrapup(1030));
        assert!(time.near_wrapup(1050));
    }

    #[test]
    fn cadence_budget_bounds_bursts_per_window() {
        let mut c = KiboCadenceBudget::new(60, 3);
        assert!(c.admit(10));
        assert!(c.admit(20));
        assert!(c.admit(30));
        assert!(!c.admit(31));
        // Window (10, 70]: only 20 and 30 are inside.
        assert_eq!(c.used(70), 2);
        // Old events age out of the window and free capacity.
        assert!(c.admit(71));
        assert_eq!(c.used(72), 3);
    }

    #[test]
    fn model_pricing_fallback_spend_cap_and_adaptive_concurrency() {
        assert!(lookup_model_price("gpt-5-mini-2026-01").is_some());
        assert!(lookup_model_price("claude-sonnet-4-6").is_some());
        assert!(lookup_model_price("unknown-private-model").is_none());

        let mut b = KiboBudget::new(1000).with_spend_limit_usd(0.01);
        b.consume_cost_usage("gpt-6-sol", 10_000, 0, 1_000, None);
        assert_eq!(b.admit(1001), Err(KiboBudgetBlock::Spend));
        assert!(b.formatted_cost().starts_with('$'));

        let mut u = KiboBudget::new(1000).with_spend_limit_usd(0.01);
        u.consume_cost_usage("totally-custom-local", 50_000, 0, 50_000, None);
        assert!(!u.cost_known);
        assert_eq!(u.formatted_cost(), "unknown");
        assert!(u.admit(1001).is_ok()); // spend cap disabled when cost unknown

        let mut ac = AdaptiveConcurrency::new(8);
        assert_eq!(ac.on_rate_limit(), 4);
        assert_eq!(ac.on_success(), 4);
        assert_eq!(ac.on_success(), 4);
        assert_eq!(ac.on_success(), 5);
    }
}
