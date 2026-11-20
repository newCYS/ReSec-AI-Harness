//! Token and cost accounting across models and providers.
//!
//! # Invariants
//! - "Token/cost accounting incl. cached tokens; unknown price => unknown total (never invent)."
//! - Unknown, non-finite, negative, or missing rates must yield `None` (unknown total) when
//!   checked cost calculation is requested, rather than fabricating a $0.00 charge.
//! - Token additions/subtractions are saturating across all buckets (`input`, `output`,
//!   `cache_read`, `cache_write`, `total_tokens`) to avoid wrapping and underbilling.

use resec_types::JsNumber;

use crate::types::{Model, ModelCost, Usage, UsageCost};

// Re-export cache pricing primitives so consumers can access everything from `resec_ai::usage`.
pub use crate::cache_pricing::{
    get_anthropic_cache_costs, get_anthropic_cache_write_cost,
    has_standard_anthropic_cache_pricing, AnthropicCacheCreationUsage, AnthropicCacheDuration,
    ANTHROPIC_CACHE_READ_COST_MULTIPLIER, ANTHROPIC_FIVE_MINUTE_CACHE_WRITE_COST_MULTIPLIER,
    ANTHROPIC_ONE_HOUR_CACHE_WRITE_COST_MULTIPLIER,
};

// Aliases for idiomatic Rust access
pub use crate::cache_pricing::{
    get_anthropic_cache_costs as anthropic_cache_costs,
    get_anthropic_cache_write_cost as anthropic_cache_write_cost,
    has_standard_anthropic_cache_pricing as is_standard_anthropic_cache_pricing,
    AnthropicCacheCreationUsage as CacheCreationUsage, AnthropicCacheDuration as CacheDuration,
    ANTHROPIC_CACHE_READ_COST_MULTIPLIER as CACHE_READ_COST_MULTIPLIER,
    ANTHROPIC_FIVE_MINUTE_CACHE_WRITE_COST_MULTIPLIER as FIVE_MINUTE_CACHE_WRITE_COST_MULTIPLIER,
    ANTHROPIC_ONE_HOUR_CACHE_WRITE_COST_MULTIPLIER as ONE_HOUR_CACHE_WRITE_COST_MULTIPLIER,
};

/// Sentinel rate denoting unknown or unconfigured pricing (-1.0 $/million tokens).
pub const UNKNOWN_RATE: f64 = -1.0;

/// Return a [`ModelCost`] where all rates are marked explicitly unknown.
#[must_use]
pub fn unknown_model_cost() -> ModelCost {
    ModelCost {
        input: JsNumber::from(UNKNOWN_RATE),
        output: JsNumber::from(UNKNOWN_RATE),
        cache_read: JsNumber::from(UNKNOWN_RATE),
        cache_write: JsNumber::from(UNKNOWN_RATE),
    }
}

/// Optional overrides for cost calculation (e.g. custom cache-write rate determined by duration).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CostOverrides {
    pub cache_write: Option<f64>,
}

/// Final token usage captured for provider request timing and diagnostic logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimingUsage {
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
}

impl From<&Usage> for TimingUsage {
    fn from(usage: &Usage) -> Self {
        Self {
            input: usage.input,
            output: usage.output,
            cache_read: usage.cache_read,
            cache_write: usage.cache_write,
        }
    }
}

impl TimingUsage {
    /// Format usage as a JSON object with camelCase fields for request timing logs.
    #[must_use]
    pub fn fields(&self) -> serde_json::Value {
        serde_json::json!({
            "input": self.input,
            "output": self.output,
            "cacheRead": self.cache_read,
            "cacheWrite": self.cache_write,
        })
    }
}

// -----------------------------------------------------------------------------
// Token Accounting
// -----------------------------------------------------------------------------

/// Compute total billed tokens across all streams and cache traffic.
#[must_use]
pub fn usage_total_tokens(usage: &Usage) -> u64 {
    usage
        .input
        .saturating_add(usage.output)
        .saturating_add(usage.cache_read)
        .saturating_add(usage.cache_write)
}

/// Compute active context occupancy tokens (non-cached input + cache read + cache write).
#[must_use]
pub fn context_tokens(usage: &Usage) -> u64 {
    usage
        .input
        .saturating_add(usage.cache_read)
        .saturating_add(usage.cache_write)
}

/// Saturating addition of one usage record into another.
pub fn add_usage(total: &mut Usage, delta: &Usage) {
    total.input = total.input.saturating_add(delta.input);
    total.output = total.output.saturating_add(delta.output);
    total.cache_read = total.cache_read.saturating_add(delta.cache_read);
    total.cache_write = total.cache_write.saturating_add(delta.cache_write);
    total.total_tokens = total.total_tokens.saturating_add(delta.total_tokens);

    total.cost.input = add_cost_values(total.cost.input, delta.cost.input);
    total.cost.output = add_cost_values(total.cost.output, delta.cost.output);
    total.cost.cache_read = add_cost_values(total.cost.cache_read, delta.cost.cache_read);
    total.cost.cache_write = add_cost_values(total.cost.cache_write, delta.cost.cache_write);
    total.cost.total = add_cost_values(total.cost.total, delta.cost.total);
}

/// Saturating subtraction of one usage record from another (e.g. for rollback/amendments).
pub fn sub_usage(total: &mut Usage, delta: &Usage) {
    total.input = total.input.saturating_sub(delta.input);
    total.output = total.output.saturating_sub(delta.output);
    total.cache_read = total.cache_read.saturating_sub(delta.cache_read);
    total.cache_write = total.cache_write.saturating_sub(delta.cache_write);
    total.total_tokens = total.total_tokens.saturating_sub(delta.total_tokens);

    total.cost.input = sub_cost_values(total.cost.input, delta.cost.input);
    total.cost.output = sub_cost_values(total.cost.output, delta.cost.output);
    total.cost.cache_read = sub_cost_values(total.cost.cache_read, delta.cost.cache_read);
    total.cost.cache_write = sub_cost_values(total.cost.cache_write, delta.cost.cache_write);
    total.cost.total = sub_cost_values(total.cost.total, delta.cost.total);
}

/// Attribute child billable work to parent assistant usage while restoring the parent's
/// active model context token count (`total_tokens`).
pub fn attribute_child_usage(parent_usage: &mut Usage, child_usage: &Usage) {
    let parent_context = if parent_usage.total_tokens > 0 {
        parent_usage.total_tokens
    } else {
        context_tokens(parent_usage)
    };
    add_usage(parent_usage, child_usage);
    parent_usage.total_tokens = parent_context;
}

#[must_use]
fn add_cost_values(a: JsNumber, b: JsNumber) -> JsNumber {
    JsNumber::from(a.as_f64() + b.as_f64())
}

#[must_use]
fn sub_cost_values(a: JsNumber, b: JsNumber) -> JsNumber {
    let diff = a.as_f64() - b.as_f64();
    JsNumber::from(if diff < 0.0 { 0.0 } else { diff })
}

// -----------------------------------------------------------------------------
// Rate Validation & Cost Accounting
// -----------------------------------------------------------------------------

/// Check if a pricing rate is known, finite, and non-negative.
#[must_use]
pub fn is_valid_rate(rate: f64) -> bool {
    rate.is_finite() && rate >= 0.0
}

/// Check if all components of a [`ModelCost`] are known and valid.
#[must_use]
pub fn is_cost_known(cost: &ModelCost) -> bool {
    is_valid_rate(cost.input.as_f64())
        && is_valid_rate(cost.output.as_f64())
        && is_valid_rate(cost.cache_read.as_f64())
        && is_valid_rate(cost.cache_write.as_f64())
}

/// Check if a model has known, valid pricing rates.
#[must_use]
pub fn is_pricing_known(model: &Model) -> bool {
    is_cost_known(&model.cost)
}

/// Calculate usage cost strictly: if pricing rates are unknown, negative, non-finite,
/// or missing (`None`), returns `None`. Never invents a fabricated cost or $0.00.
#[must_use]
pub fn calculate_cost_from_rates(
    rates: Option<&ModelCost>,
    usage: &Usage,
    overrides: Option<&CostOverrides>,
) -> Option<UsageCost> {
    let cost = rates?;
    if !is_cost_known(cost) {
        return None;
    }

    let cache_write_rate = if let Some(ow) = overrides.and_then(|o| o.cache_write) {
        if !is_valid_rate(ow) {
            return None;
        }
        ow
    } else {
        cost.cache_write.as_f64()
    };

    #[allow(clippy::cast_precision_loss)]
    let input = (cost.input.as_f64() / 1_000_000.0) * usage.input as f64;
    #[allow(clippy::cast_precision_loss)]
    let output = (cost.output.as_f64() / 1_000_000.0) * usage.output as f64;
    #[allow(clippy::cast_precision_loss)]
    let cache_read = (cost.cache_read.as_f64() / 1_000_000.0) * usage.cache_read as f64;
    #[allow(clippy::cast_precision_loss)]
    let cache_write = (cache_write_rate / 1_000_000.0) * usage.cache_write as f64;
    let total = input + output + cache_read + cache_write;

    Some(UsageCost {
        input: JsNumber::from(input),
        output: JsNumber::from(output),
        cache_read: JsNumber::from(cache_read),
        cache_write: JsNumber::from(cache_write),
        total: JsNumber::from(total),
    })
}

/// Calculate usage cost strictly for a [`Model`].
/// Returns `None` if the model's pricing rates are unknown or invalid.
#[must_use]
pub fn calculate_cost_checked(
    model: &Model,
    usage: &Usage,
    overrides: Option<&CostOverrides>,
) -> Option<UsageCost> {
    calculate_cost_from_rates(Some(&model.cost), usage, overrides)
}

/// Compute cost values unconditionally for wire compatibility.
/// If rates are unknown/invalid, zeroed component costs are returned.
#[must_use]
pub fn calculate_cost_values(
    model: &Model,
    usage: &Usage,
    overrides: Option<&CostOverrides>,
) -> UsageCost {
    calculate_cost_checked(model, usage, overrides).unwrap_or_default()
}

/// Compute and write the cost breakdown in place on `usage.cost`.
pub fn calculate_cost(model: &Model, usage: &mut Usage, overrides: Option<&CostOverrides>) {
    usage.cost = calculate_cost_values(model, usage, overrides);
}

/// Apportion an authoritative total cost reported directly by a wire endpoint
/// (e.g. `OpenRouter` or downstream proxy) across input, output, cache-read, and cache-write.
///
/// If catalog-derived component costs exist, scales them proportionally.
/// Otherwise, apportions proportionally to token counts.
pub fn apportion_reported_cost(usage: &mut Usage, reported_total_usd: f64) {
    if !is_valid_rate(reported_total_usd) {
        return;
    }

    #[allow(clippy::cast_precision_loss)]
    if usage.cost.total.as_f64() > 0.0 {
        let scale = reported_total_usd / usage.cost.total.as_f64();
        usage.cost.input = (usage.cost.input.as_f64() * scale).into();
        usage.cost.output = (usage.cost.output.as_f64() * scale).into();
        usage.cost.cache_read = (usage.cost.cache_read.as_f64() * scale).into();
        usage.cost.cache_write = (usage.cost.cache_write.as_f64() * scale).into();
    } else if usage.total_tokens > 0 {
        let total_tokens = usage.total_tokens as f64;
        usage.cost.input = (reported_total_usd * usage.input as f64 / total_tokens).into();
        usage.cost.output = (reported_total_usd * usage.output as f64 / total_tokens).into();
        usage.cost.cache_read =
            (reported_total_usd * usage.cache_read as f64 / total_tokens).into();
        usage.cost.cache_write =
            (reported_total_usd * usage.cache_write as f64 / total_tokens).into();
    }
    usage.cost.total = reported_total_usd.into();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ModelCost, ModelInput};
    use resec_types::JsNumber;

    fn sample_model(cost: ModelCost) -> Model {
        Model {
            id: "test-model".into(),
            name: "Test Model".into(),
            api: "openai-completions".into(),
            provider: "test-provider".into(),
            base_url: "http://localhost".into(),
            reasoning: false,
            thinking_level_map: None,
            input: vec![ModelInput::Text],
            cost,
            context_window: 128_000,
            max_tokens: 8192,
            max_tokens_explicit: false,
            featured: None,
            headers: None,
            compat: None,
        }
    }

    #[test]
    fn token_accounting_totals_and_context() {
        let usage = Usage {
            input: 1000,
            output: 200,
            cache_read: 300,
            cache_write: 50,
            total_tokens: 0,
            cost: UsageCost::default(),
        };

        assert_eq!(usage_total_tokens(&usage), 1550);
        assert_eq!(context_tokens(&usage), 1350);
    }

    #[test]
    fn timing_usage_converts_and_formats_json() {
        let usage = Usage {
            input: 100,
            output: 20,
            cache_read: 30,
            cache_write: 10,
            total_tokens: 160,
            cost: UsageCost::default(),
        };

        let timing = TimingUsage::from(&usage);
        assert_eq!(timing.input, 100);
        assert_eq!(timing.output, 20);
        assert_eq!(timing.cache_read, 30);
        assert_eq!(timing.cache_write, 10);

        let json = timing.fields();
        assert_eq!(json["input"], 100);
        assert_eq!(json["output"], 20);
        assert_eq!(json["cacheRead"], 30);
        assert_eq!(json["cacheWrite"], 10);
    }

    #[test]
    fn add_and_sub_usage_saturates_tokens_and_adds_costs() {
        let mut base = Usage {
            input: 1000,
            output: 200,
            cache_read: 100,
            cache_write: 50,
            total_tokens: 1350,
            cost: UsageCost {
                input: JsNumber::from(0.01),
                output: JsNumber::from(0.02),
                cache_read: JsNumber::from(0.001),
                cache_write: JsNumber::from(0.002),
                total: JsNumber::from(0.033),
            },
        };

        let delta = Usage {
            input: 500,
            output: 100,
            cache_read: 50,
            cache_write: 25,
            total_tokens: 675,
            cost: UsageCost {
                input: JsNumber::from(0.005),
                output: JsNumber::from(0.01),
                cache_read: JsNumber::from(0.0005),
                cache_write: JsNumber::from(0.001),
                total: JsNumber::from(0.0165),
            },
        };

        add_usage(&mut base, &delta);
        assert_eq!(base.input, 1500);
        assert_eq!(base.output, 300);
        assert_eq!(base.cache_read, 150);
        assert_eq!(base.cache_write, 75);
        assert_eq!(base.total_tokens, 2025);
        assert!((base.cost.total.as_f64() - 0.0495).abs() < 1e-9);

        sub_usage(&mut base, &delta);
        assert_eq!(base.input, 1000);
        assert_eq!(base.output, 200);
        assert_eq!(base.cache_read, 100);
        assert_eq!(base.cache_write, 50);
        assert_eq!(base.total_tokens, 1350);
        assert!((base.cost.total.as_f64() - 0.033).abs() < 1e-9);
    }

    #[test]
    fn attribute_child_usage_preserves_parent_context() {
        // Case 1: parent.total_tokens > 0 is already recorded/frozen (e.g. 23_032 while input + cache is 22_607)
        let mut parent = Usage {
            input: 2690,
            output: 500,
            cache_read: 19_917,
            cache_write: 0,
            total_tokens: 23_032,
            cost: UsageCost::default(),
        };

        let child = Usage {
            input: 800,
            output: 200,
            cache_read: 0,
            cache_write: 0,
            total_tokens: 1000,
            cost: UsageCost::default(),
        };

        attribute_child_usage(&mut parent, &child);
        // Billable work folded
        assert_eq!(parent.input, 3490);
        assert_eq!(parent.output, 700);
        // Parent context occupancy preserved exactly
        assert_eq!(parent.total_tokens, 23_032);

        // Case 2: parent.total_tokens == 0 falls back to context_tokens
        let mut parent_fallback = Usage {
            input: 2000,
            output: 500,
            cache_read: 400,
            cache_write: 100,
            total_tokens: 0,
            cost: UsageCost::default(),
        };
        attribute_child_usage(&mut parent_fallback, &child);
        assert_eq!(parent_fallback.input, 2800);
        assert_eq!(parent_fallback.output, 700);
        assert_eq!(parent_fallback.total_tokens, 2500);
    }

    #[test]
    fn unknown_price_yields_none_never_invents_zero() {
        // Missing rates
        let no_rates = calculate_cost_from_rates(None, &Usage::default(), None);
        assert_eq!(no_rates, None);

        // Explicit unknown rates (-1.0)
        let unknown_model = sample_model(unknown_model_cost());
        assert!(!is_pricing_known(&unknown_model));
        let unknown_result = calculate_cost_checked(&unknown_model, &Usage::default(), None);
        assert_eq!(unknown_result, None);

        // Negative rate
        let negative_cost = ModelCost {
            input: JsNumber::from(-0.5),
            output: JsNumber::from(2.0),
            cache_read: JsNumber::from(0.1),
            cache_write: JsNumber::from(0.5),
        };
        let negative_model = sample_model(negative_cost);
        assert_eq!(
            calculate_cost_checked(&negative_model, &Usage::default(), None),
            None
        );

        // NaN rate
        let nan_cost = ModelCost {
            input: JsNumber::from(f64::NAN),
            output: JsNumber::from(2.0),
            cache_read: JsNumber::from(0.1),
            cache_write: JsNumber::from(0.5),
        };
        let nan_model = sample_model(nan_cost);
        assert_eq!(
            calculate_cost_checked(&nan_model, &Usage::default(), None),
            None
        );

        // Invalid override
        let valid_cost = ModelCost {
            input: JsNumber::from(10.0),
            output: JsNumber::from(30.0),
            cache_read: JsNumber::from(1.0),
            cache_write: JsNumber::from(12.5),
        };
        let valid_model = sample_model(valid_cost);
        let bad_override = CostOverrides {
            cache_write: Some(f64::NAN),
        };
        assert_eq!(
            calculate_cost_checked(&valid_model, &Usage::default(), Some(&bad_override)),
            None
        );
    }

    #[test]
    fn known_price_computes_exact_breakdown_including_cache() {
        let model = sample_model(ModelCost {
            input: JsNumber::from(10.0),
            output: JsNumber::from(50.0),
            cache_read: JsNumber::from(1.0),
            cache_write: JsNumber::from(12.5),
        });

        let mut usage = Usage {
            input: 1_000_000,
            output: 100_000,
            cache_read: 10_000,
            cache_write: 20_000,
            ..Usage::default()
        };

        let checked = calculate_cost_checked(&model, &usage, None).expect("known pricing");
        assert!((checked.input.as_f64() - 10.0).abs() < 1e-9);
        assert!((checked.output.as_f64() - 5.0).abs() < 1e-9);
        assert!((checked.cache_read.as_f64() - 0.01).abs() < 1e-9);
        assert!((checked.cache_write.as_f64() - 0.25).abs() < 1e-9);
        assert!((checked.total.as_f64() - 15.26).abs() < 1e-9);

        calculate_cost(&model, &mut usage, None);
        assert_eq!(usage.cost, checked);
    }

    #[test]
    fn anthropic_cache_pricing_multipliers_and_blended() {
        let (read_cost, five_min_write) = get_anthropic_cache_costs(10.0, "5m");
        assert!((read_cost - 1.0).abs() < 1e-9); // 10%
        assert!((five_min_write - 12.5).abs() < 1e-9); // 125%

        let (_, one_hour_write) = get_anthropic_cache_costs(10.0, "1h");
        assert!((one_hour_write - 20.0).abs() < 1e-9); // 200%

        let creation = AnthropicCacheCreationUsage {
            ephemeral_5m_input_tokens: 1000,
            ephemeral_1h_input_tokens: 3000,
        };
        let blended = get_anthropic_cache_write_cost(10.0, "5m", Some(&creation));
        assert!((blended - 18.125).abs() < 1e-9);
    }

    #[test]
    fn apportion_reported_cost_preserves_ratios() {
        let mut usage = Usage {
            input: 1_000_000,
            output: 100_000,
            cache_read: 0,
            cache_write: 0,
            total_tokens: 1_100_000,
            cost: UsageCost {
                input: JsNumber::from(10.0),
                output: JsNumber::from(5.0),
                cache_read: JsNumber::from(0.0),
                cache_write: JsNumber::from(0.0),
                total: JsNumber::from(15.0),
            },
        };

        // Wire endpoint reported $30.00
        apportion_reported_cost(&mut usage, 30.0);
        assert!((usage.cost.input.as_f64() - 20.0).abs() < 1e-9);
        assert!((usage.cost.output.as_f64() - 10.0).abs() < 1e-9);
        assert!((usage.cost.total.as_f64() - 30.0).abs() < 1e-9);
    }
}
