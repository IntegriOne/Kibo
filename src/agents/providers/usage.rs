//! Metering supplied by the provider. Missing counts remain unknown.
use serde_json::Value;
#[derive(Default, Clone, Copy, Debug)]
pub struct Usage {
    pub input: Option<u64>,
    pub cached_input: Option<u64>,
    pub output: Option<u64>,
    pub cost_usd: Option<f64>,
}
impl Usage {
    pub(super) fn observe(&mut self, doc: &Value) {
        let Some(u) = doc
            .get("usage")
            .or_else(|| doc.pointer("/response/usage"))
            .or_else(|| doc.pointer("/message/usage"))
        else {
            return;
        };
        // Message streams may split input and cumulative output across events.
        let count = |a: &str, b: &str| {
            u[a].as_u64()
                .or_else(|| u[b].as_u64())
                .filter(|n| *n <= 1_000_000_000)
        };
        self.input = count("input_tokens", "prompt_tokens").or(self.input);
        self.cached_input = u
            .pointer("/input_tokens_details/cached_tokens")
            .or_else(|| u.pointer("/prompt_tokens_details/cached_tokens"))
            .or_else(|| u.get("cache_read_input_tokens"))
            .and_then(Value::as_u64)
            .filter(|n| *n <= 1_000_000_000)
            .or(self.cached_input);
        self.output = count("output_tokens", "completion_tokens").or(self.output);
        self.cost_usd = u["cost_usd"]
            .as_f64()
            .filter(|v| (0.0..=1_000_000.0).contains(v))
            .or(self.cost_usd);
    }

    /// Returns provider-reported cost, or computes a fallback estimate from
    /// [`crate::agents::kibo::budget::lookup_model_price`]. Returns `None` when
    /// model pricing is unknown or no token counts were reported (never fabricates `$0.00`).
    pub fn resolved_cost_usd(&self, model: &str) -> Option<f64> {
        if let Some(usd) = self.cost_usd {
            return Some(usd);
        }
        if self.input.is_none() && self.cached_input.is_none() && self.output.is_none() {
            return None;
        }
        let price = crate::agents::kibo::budget::lookup_model_price(model)?;
        let micro = crate::agents::kibo::budget::estimate_cost_microusd(
            price,
            self.input.unwrap_or(0),
            self.cached_input.unwrap_or(0),
            self.output.unwrap_or(0),
        );
        Some(micro as f64 / 1_000_000.0)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn usage_handles_split_cumulative_stream_events_and_missing_fields() {
        let mut usage = Usage::default();
        usage.observe(&json!({"message":{"usage":{"input_tokens":24,"output_tokens":1}}}));
        usage.observe(&json!({"usage":{"output_tokens":16}}));
        usage.observe(&json!({"delta":"end"}));
        assert_eq!((usage.input, usage.output), (Some(24), Some(16)));
        assert_eq!(usage.cost_usd, None);
        usage.observe(
            &json!({"response":{"usage":{"input_tokens":31,"output_tokens":18,"cost_usd":0.004}}}),
        );
        assert_eq!(usage.cost_usd, Some(0.004));
        assert_eq!(usage.input, Some(31));
    }
}
