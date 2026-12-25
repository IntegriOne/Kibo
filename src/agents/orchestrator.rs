//! Dynamic model routing, adaptive reasoning, pricing metadata, and execution
//! lifecycle types for Kibo's Agent Orchestrator.
//!
//! Design guarantees:
//! - Manual model and reasoning selections are never silently overridden.
//! - `auto_classify = false` disables heuristic classification completely and
//!   uses the user's `default_complexity`.
//! - `max_escalations = 0` strictly forbids shifting complexity on revision or
//!   retry when callers pass the task's locked initial complexity.
//! - Free models (`$0.00` with [`PricingSource::Manual`]) are distinct from
//!   models with unknown pricing ([`PricingSource::Unknown`]).
//! - Reasoning compatibility is modeled per model with explicit supported levels
//!   and [`ReasoningSupport`] (`Supported`, `Unsupported`, `Unknown`).
//! - `Provider::Custom` configurations are isolated by normalized endpoint
//!   identity (origin + path SHA-256 prefix), never including credentials.

use super::{Provider, providers::Format};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt, fs,
    io::{self, Write},
    path::Path,
};

/// Real-time execution status of an orchestrated goal or job.
///
/// Kept intentionally distinct from persisted `plan::Phase` so a newly created
/// goal waiting for the user to press Send reports [`Self::Ready`], never
/// [`Self::Running`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    #[default]
    Idle,
    Ready,
    Running,
    Verifying,
    AwaitingApproval,
    Paused,
    Blocked,
    Completed,
    Failed,
    Cancelled,
}

impl ExecutionStatus {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Ready => "Ready — press Send",
            Self::Running => "Running",
            Self::Verifying => "Verifying",
            Self::AwaitingApproval => "Waiting approval",
            Self::Paused => "Paused",
            Self::Blocked => "Blocked",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
        }
    }

    #[must_use]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Ready => "Ready",
            Self::Running => "Running",
            Self::Verifying => "Verifying",
            Self::AwaitingApproval => "Approval",
            Self::Paused => "Paused",
            Self::Blocked => "Blocked",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
        }
    }

    #[must_use]
    pub const fn is_executing(self) -> bool {
        matches!(self, Self::Running | Self::Verifying)
    }

    #[must_use]
    pub const fn is_waiting_for_user(self) -> bool {
        matches!(self, Self::Ready | Self::AwaitingApproval | Self::Blocked)
    }
}

impl fmt::Display for ExecutionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// The four configurable model assignment roles shown in `Chat / Orchestrator`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelRole {
    Orchestrator,
    Easy,
    Medium,
    Complex,
}

impl ModelRole {
    pub const ALL: [Self; 4] = [Self::Orchestrator, Self::Easy, Self::Medium, Self::Complex];

    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Orchestrator => "Orchestrator Model",
            Self::Easy => "Easy Model",
            Self::Medium => "Medium Model",
            Self::Complex => "Complex Model",
        }
    }

    #[must_use]
    pub const fn short_title(self) -> &'static str {
        match self {
            Self::Orchestrator => "Orchestrator",
            Self::Easy => "Easy",
            Self::Medium => "Medium",
            Self::Complex => "Complex",
        }
    }

    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Orchestrator => "Planning and managing tasks",
            Self::Easy => "Simple and repetitive tasks",
            Self::Medium => "Tasks requiring moderate reasoning",
            Self::Complex => "Tasks requiring deeper reasoning",
        }
    }
}

impl fmt::Display for ModelRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.short_title())
    }
}

/// Local complexity tier determined without spending LLM tokens.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TaskComplexity {
    Easy,
    #[default]
    Medium,
    Complex,
}

impl TaskComplexity {
    pub const ALL: [Self; 3] = [Self::Easy, Self::Medium, Self::Complex];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Easy => "Easy",
            Self::Medium => "Medium",
            Self::Complex => "Complex",
        }
    }

    #[must_use]
    pub const fn as_role(self) -> ModelRole {
        match self {
            Self::Easy => ModelRole::Easy,
            Self::Medium => ModelRole::Medium,
            Self::Complex => ModelRole::Complex,
        }
    }

    #[must_use]
    pub const fn escalate(self) -> Self {
        match self {
            Self::Easy => Self::Medium,
            Self::Medium | Self::Complex => Self::Complex,
        }
    }
}

impl fmt::Display for TaskComplexity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Execution stage of an orchestrated task attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStage {
    Outline,
    Draft,
    Review,
    Revision,
}

impl TaskStage {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Outline => "Outline",
            Self::Draft => "Draft",
            Self::Review => "Review",
            Self::Revision => "Revision",
        }
    }
}

impl fmt::Display for TaskStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Explicit per-model reasoning parameter compatibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningSupport {
    Supported,
    Unsupported,
    Unknown,
}

impl ReasoningSupport {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Supported => "Supported",
            Self::Unsupported => "Provider default",
            Self::Unknown => "Compatibility unknown",
        }
    }
}

/// Reasoning effort preference for a role. [`Self::Auto`] omits explicit
/// effort unless automatic reasoning adjustment selects one for a supported model.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    #[default]
    Auto,
    Low,
    Medium,
    High,
    Max,
}

impl ReasoningEffort {
    pub const ALL: [Self; 5] = [Self::Auto, Self::Low, Self::Medium, Self::High, Self::Max];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Max => "Max",
        }
    }

    /// API wire value sent to providers that support explicit reasoning effort.
    #[must_use]
    pub const fn as_api_str(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Low => Some("low"),
            Self::Medium => Some("medium"),
            Self::High => Some("high"),
            Self::Max => Some("max"),
        }
    }

    #[must_use]
    pub const fn for_complexity(complexity: TaskComplexity) -> Self {
        match complexity {
            TaskComplexity::Easy => Self::Low,
            TaskComplexity::Medium => Self::Medium,
            TaskComplexity::Complex => Self::High,
        }
    }

    #[must_use]
    pub const fn escalate(self) -> Self {
        match self {
            Self::Auto => Self::Medium,
            Self::Low => Self::Medium,
            Self::Medium => Self::High,
            Self::High | Self::Max => Self::Max,
        }
    }
}

impl fmt::Display for ReasoningEffort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Per-model reasoning capability including the exact levels available.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReasoningCapability {
    pub support: ReasoningSupport,
    /// Explicitly selectable non-`Auto` levels for this model.
    pub levels: Vec<ReasoningEffort>,
}

impl ReasoningCapability {
    #[must_use]
    pub fn dropdown_options(&self) -> Vec<ReasoningEffort> {
        let mut opts = Vec::with_capacity(self.levels.len() + 1);
        opts.push(ReasoningEffort::Auto);
        opts.extend(self.levels.iter().copied());
        opts
    }

    #[must_use]
    pub fn supports_level(&self, effort: ReasoningEffort) -> bool {
        effort == ReasoningEffort::Auto || self.levels.contains(&effort)
    }
}

/// Origin of a model pricing entry so free models (`$0.00`) are distinct from unknown pricing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PricingSource {
    #[default]
    Unknown,
    Manual,
    Catalog,
}

impl PricingSource {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Manual => "manual",
            Self::Catalog => "catalog",
        }
    }
}

/// Optional per-model pricing metadata (USD per 1M tokens).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelPricing {
    pub input_per_million: f64,
    pub output_per_million: f64,
    pub source: PricingSource,
    pub updated_at: Option<i64>,
}

impl ModelPricing {
    #[must_use]
    pub fn manual(input_per_million: f64, output_per_million: f64, updated_at: i64) -> Self {
        Self {
            input_per_million,
            output_per_million,
            source: PricingSource::Manual,
            updated_at: Some(updated_at),
        }
    }

    /// True when the entry carries a real known tariff — including `$0.00` free models.
    #[must_use]
    pub fn is_known(self) -> bool {
        self.input_per_million.is_finite()
            && self.output_per_million.is_finite()
            && self.input_per_million >= 0.0
            && self.output_per_million >= 0.0
            && (self.source != PricingSource::Unknown
                || self.input_per_million > 0.0
                || self.output_per_million > 0.0)
    }

    #[must_use]
    pub fn blended_per_million(self) -> f64 {
        self.input_per_million + self.output_per_million
    }

    #[must_use]
    pub fn format_rate(self) -> String {
        if !self.is_known() {
            return "Unknown rate".to_owned();
        }
        let src = match self.source {
            PricingSource::Manual => "manual",
            PricingSource::Catalog => "catalog",
            PricingSource::Unknown => "saved",
        };
        if self.input_per_million == 0.0 && self.output_per_million == 0.0 {
            format!("Free ($0.00 / 1M, {src})")
        } else {
            format!(
                "${:.2} in / ${:.2} out per 1M ({src})",
                self.input_per_million, self.output_per_million
            )
        }
    }
}

/// Optional explicit reasoning compatibility override for one model id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ReasoningOverride {
    Flag(bool),
    Levels(Vec<ReasoningEffort>),
}

/// Per-role hybrid assignment. `model: None` means Auto.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoleAssignment {
    pub model: Option<String>,
    pub reasoning: ReasoningEffort,
}

impl RoleAssignment {
    #[must_use]
    pub fn is_model_auto(&self) -> bool {
        self.model
            .as_deref()
            .is_none_or(|m| m.trim().is_empty())
    }

    #[must_use]
    pub fn is_reasoning_auto(&self) -> bool {
        self.reasoning == ReasoningEffort::Auto
    }

    #[must_use]
    pub fn mode_label(&self) -> &'static str {
        match (self.is_model_auto(), self.is_reasoning_auto()) {
            (true, true) => "Auto",
            (false, false) => "Manual",
            _ => "Semi",
        }
    }
}

/// Per-provider (or per-Custom-endpoint) orchestration & model routing config.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProviderOrchestratorConfig {
    pub enabled: bool,
    pub orchestrator: RoleAssignment,
    pub easy: RoleAssignment,
    pub medium: RoleAssignment,
    pub complex: RoleAssignment,
    pub auto_classify: bool,
    /// Used when `auto_classify` is `false`.
    pub default_complexity: TaskComplexity,
    pub auto_model_select: bool,
    pub auto_reasoning: bool,
    pub allow_fallback: bool,
    pub max_escalations: u8,
    /// Optional user-supplied or discovered USD pricing per 1M tokens, keyed by model id.
    pub model_pricing: BTreeMap<String, ModelPricing>,
    /// Optional explicit per-model reasoning compatibility overrides.
    pub reasoning_overrides: BTreeMap<String, ReasoningOverride>,
}

impl Default for ProviderOrchestratorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            orchestrator: RoleAssignment::default(),
            easy: RoleAssignment::default(),
            medium: RoleAssignment::default(),
            complex: RoleAssignment::default(),
            auto_classify: true,
            default_complexity: TaskComplexity::Medium,
            auto_model_select: true,
            auto_reasoning: true,
            allow_fallback: true,
            max_escalations: 2,
            model_pricing: BTreeMap::new(),
            reasoning_overrides: BTreeMap::new(),
        }
    }
}

impl ProviderOrchestratorConfig {
    #[must_use]
    pub fn assignment(&self, role: ModelRole) -> &RoleAssignment {
        match role {
            ModelRole::Orchestrator => &self.orchestrator,
            ModelRole::Easy => &self.easy,
            ModelRole::Medium => &self.medium,
            ModelRole::Complex => &self.complex,
        }
    }

    pub fn assignment_mut(&mut self, role: ModelRole) -> &mut RoleAssignment {
        match role {
            ModelRole::Orchestrator => &mut self.orchestrator,
            ModelRole::Easy => &mut self.easy,
            ModelRole::Medium => &mut self.medium,
            ModelRole::Complex => &mut self.complex,
        }
    }

    pub fn reset_to_auto(&mut self) {
        self.orchestrator = RoleAssignment::default();
        self.easy = RoleAssignment::default();
        self.medium = RoleAssignment::default();
        self.complex = RoleAssignment::default();
        self.auto_classify = true;
        self.default_complexity = TaskComplexity::Medium;
        self.auto_model_select = true;
        self.auto_reasoning = true;
        self.allow_fallback = true;
        self.max_escalations = 2;
    }

    #[must_use]
    pub fn pricing_for(&self, model_id: &str) -> Option<ModelPricing> {
        self.model_pricing
            .get(model_id)
            .copied()
            .filter(|p| p.is_known())
    }
}

/// Stable storage key for a [`Provider`] and optional endpoint URL.
///
/// For `Provider::Custom`, distinct endpoint origins/paths receive distinct
/// keys via a SHA-256 digest prefix. Credentials, query strings, and fragments
/// are deliberately excluded.
#[must_use]
pub fn storage_key(provider: Provider, endpoint_url: &str) -> String {
    match provider {
        Provider::OpenAI => "openai".to_owned(),
        Provider::Anthropic => "anthropic".to_owned(),
        Provider::Glm => "glm".to_owned(),
        Provider::DeepSeek => "deepseek".to_owned(),
        Provider::Codex => "codex".to_owned(),
        Provider::Claude => "claude".to_owned(),
        Provider::Custom => {
            let trimmed = endpoint_url.trim();
            // Accept an already-computed custom endpoint storage key directly.
            if trimmed.starts_with("custom:") && trimmed.len() == "custom:".len() + 12 {
                return trimmed.to_owned();
            }
            let normalized = normalize_endpoint_identity(trimmed);
            if normalized.is_empty() {
                return "custom".to_owned();
            }
            let mut hasher = Sha256::new();
            hasher.update(b"kibo-orchestrator-custom/");
            hasher.update(normalized.as_bytes());
            let hex_digest = hex::encode(hasher.finalize());
            format!("custom:{}", &hex_digest[..12])
        }
    }
}

fn normalize_endpoint_identity(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(parsed) = url::Url::parse(trimmed) {
        let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
        let port = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
        let path = parsed.path().trim_end_matches('/');
        format!("{}://{host}{port}{path}", parsed.scheme().to_ascii_lowercase())
    } else {
        trimmed
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .trim_end_matches('/')
            .to_ascii_lowercase()
    }
}

/// Persistent per-provider / per-endpoint orchestrator settings.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OrchestratorStore {
    pub version: u32,
    pub providers: BTreeMap<String, ProviderOrchestratorConfig>,
}

impl OrchestratorStore {
    pub const CURRENT_VERSION: u32 = 3;

    #[must_use]
    pub fn custom_keys(&self) -> Vec<String> {
        self.providers
            .keys()
            .filter(|k| k.as_str() == "custom" || k.starts_with("custom:"))
            .cloned()
            .collect()
    }

    #[must_use]
    pub fn get(&self, provider: Provider) -> ProviderOrchestratorConfig {
        self.get_for(provider, "")
    }

    #[must_use]
    pub fn get_for(&self, provider: Provider, endpoint_url: &str) -> ProviderOrchestratorConfig {
        let key = storage_key(provider, endpoint_url);
        self.providers.get(&key).cloned().unwrap_or_default()
    }

    pub fn get_mut(&mut self, provider: Provider) -> &mut ProviderOrchestratorConfig {
        self.get_mut_for(provider, "")
    }

    pub fn get_mut_for(
        &mut self,
        provider: Provider,
        endpoint_url: &str,
    ) -> &mut ProviderOrchestratorConfig {
        let key = storage_key(provider, endpoint_url);
        self.providers.entry(key).or_default()
    }

    pub fn set(&mut self, provider: Provider, config: ProviderOrchestratorConfig) {
        self.set_for(provider, "", config);
    }

    pub fn set_for(
        &mut self,
        provider: Provider,
        endpoint_url: &str,
        config: ProviderOrchestratorConfig,
    ) {
        self.version = Self::CURRENT_VERSION;
        self.providers
            .insert(storage_key(provider, endpoint_url), config);
    }

    pub fn reset_provider(&mut self, provider: Provider) {
        self.reset_for(provider, "");
    }

    pub fn reset_for(&mut self, provider: Provider, endpoint_url: &str) {
        self.version = Self::CURRENT_VERSION;
        let entry = self.get_mut_for(provider, endpoint_url);
        let enabled = entry.enabled;
        entry.reset_to_auto();
        entry.enabled = enabled;
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let raw = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(err),
        };
        serde_json::from_slice(&raw).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid orchestrator config: {err}"),
            )
        })
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut copy = self.clone();
        copy.version = Self::CURRENT_VERSION;
        let data = serde_json::to_vec_pretty(&copy).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("failed to serialize orchestrator config: {err}"),
            )
        })?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        temp.write_all(&data)?;
        temp.as_file().sync_all()?;
        temp.persist(path).map_err(|e| e.error)?;
        Ok(())
    }
}

/// Result of resolving model + reasoning + cost transparency for a single task.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedAssignment {
    pub role: ModelRole,
    pub base_complexity: TaskComplexity,
    pub complexity: TaskComplexity,
    pub model: String,
    pub model_available: Option<bool>,
    pub reasoning: ReasoningEffort,
    /// `Some(...)` only when reasoning effort should be sent on the wire.
    pub effective_reasoning: Option<ReasoningEffort>,
    pub model_is_auto: bool,
    pub reasoning_is_auto: bool,
    pub reasoning_capability: ReasoningCapability,
    pub pricing: Option<ModelPricing>,
    pub escalated_steps: u8,
    pub reason: String,
}

impl ResolvedAssignment {
    #[must_use]
    pub fn reasoning_badge(&self) -> &'static str {
        self.effective_reasoning
            .map_or("Provider default", ReasoningEffort::label)
    }

    #[must_use]
    pub fn manual_reasoning_omitted(&self) -> bool {
        self.reasoning != ReasoningEffort::Auto && self.effective_reasoning.is_none()
    }

    #[must_use]
    pub fn cost_badge(&self) -> String {
        self.pricing
            .map(ModelPricing::format_rate)
            .unwrap_or_else(|| "Unknown rate".to_owned())
    }
}

/// Honest per-model reasoning capability including allowed levels.
///
/// Never claims guaranteed support simply because the wire format is
/// `Format::Responses` — arbitrary models remain [`ReasoningSupport::Unknown`]
/// unless confirmed by user override or explicit reasoning model families.
#[must_use]
pub fn model_reasoning_capability(
    provider: Provider,
    format: Format,
    model_id: &str,
    overrides: &BTreeMap<String, ReasoningOverride>,
) -> ReasoningCapability {
    let all_levels = || {
        vec![
            ReasoningEffort::Low,
            ReasoningEffort::Medium,
            ReasoningEffort::High,
            ReasoningEffort::Max,
        ]
    };
    if provider.cli().is_some() || matches!(format, Format::Messages) {
        return ReasoningCapability {
            support: ReasoningSupport::Unsupported,
            levels: Vec::new(),
        };
    }
    let trimmed = model_id.trim();
    if trimmed.is_empty() {
        return ReasoningCapability {
            support: ReasoningSupport::Unknown,
            levels: all_levels(),
        };
    }
    if let Some(explicit) = overrides.get(trimmed) {
        return match explicit {
            ReasoningOverride::Flag(true) => ReasoningCapability {
                support: ReasoningSupport::Supported,
                levels: all_levels(),
            },
            ReasoningOverride::Flag(false) => ReasoningCapability {
                support: ReasoningSupport::Unsupported,
                levels: Vec::new(),
            },
            ReasoningOverride::Levels(levels) => {
                let filtered: Vec<ReasoningEffort> = levels
                    .iter()
                    .copied()
                    .filter(|e| *e != ReasoningEffort::Auto)
                    .collect();
                if filtered.is_empty() {
                    ReasoningCapability {
                        support: ReasoningSupport::Unsupported,
                        levels: Vec::new(),
                    }
                } else {
                    ReasoningCapability {
                        support: ReasoningSupport::Supported,
                        levels: filtered,
                    }
                }
            }
        };
    }
    let lower = trimmed.to_ascii_lowercase();
    if ["o1", "o3", "o4", "r1", "reason", "thinking", "glm-4.5", "glm-4.6", "glm-5"]
        .iter()
        .any(|kw| lower.contains(kw))
    {
        return ReasoningCapability {
            support: ReasoningSupport::Supported,
            levels: vec![
                ReasoningEffort::Low,
                ReasoningEffort::Medium,
                ReasoningEffort::High,
            ],
        };
    }
    ReasoningCapability {
        support: ReasoningSupport::Unknown,
        levels: all_levels(),
    }
}

/// Pure initial complexity classification (zero LLM tokens).
///
/// Deliberately excludes revision/retry counts and inflated draft bodies so
/// callers lock a task's starting complexity once.
#[must_use]
pub fn classify_base_complexity(
    is_outline: bool,
    is_review: bool,
    prompt_len: usize,
) -> TaskComplexity {
    if is_outline {
        return TaskComplexity::Complex;
    }
    if is_review {
        return if prompt_len > 2_000 {
            TaskComplexity::Complex
        } else {
            TaskComplexity::Medium
        };
    }
    if prompt_len > 2_400 {
        TaskComplexity::Complex
    } else if prompt_len > 600 {
        TaskComplexity::Medium
    } else {
        TaskComplexity::Easy
    }
}

/// Score a model id lightly only as a fallback when no pricing/capability hint exists.
fn tier_hint_score(model_id: &str, complexity: TaskComplexity) -> i32 {
    let lower = model_id.to_ascii_lowercase();
    let light = ["mini", "nano", "flash", "lite", "small", "fast", "haiku", "luna"]
        .iter()
        .any(|kw| lower.contains(kw));
    let heavy = ["pro", "max", "opus", "ultra", "reason", "thinking", "carbon", "o1", "o3", "r1"]
        .iter()
        .any(|kw| lower.contains(kw));
    match complexity {
        TaskComplexity::Easy => {
            if light {
                3
            } else if heavy {
                -2
            } else {
                0
            }
        }
        TaskComplexity::Medium => {
            if !light && !heavy {
                2
            } else if light {
                1
            } else {
                0
            }
        }
        TaskComplexity::Complex => {
            if heavy {
                3
            } else if light {
                -2
            } else {
                0
            }
        }
    }
}

/// Selects an automatic model for `complexity` without equating "most expensive"
/// with "highest quality" for `Complex` tasks.
fn pick_auto_model(
    cfg: &ProviderOrchestratorConfig,
    available_models: &[String],
    complexity: TaskComplexity,
    session_model: &str,
    allow_fallback: bool,
) -> (String, String) {
    if available_models.is_empty() {
        return (
            session_model.to_owned(),
            "using active session model (no dynamic catalog loaded)".to_owned(),
        );
    }

    // Only prices for models in the active catalog count toward coverage.
    let mut priced: Vec<(&String, ModelPricing)> = available_models
        .iter()
        .filter_map(|id| cfg.pricing_for(id).map(|p| (id, p)))
        .collect();
    if complexity == TaskComplexity::Easy && !priced.is_empty() {
        priced.sort_by(|a, b| {
            a.1.blended_per_million()
                .total_cmp(&b.1.blended_per_million())
                .then_with(|| a.0.cmp(b.0))
        });
        let cheapest = priced[0];
        return (
            cheapest.0.clone(),
            format!(
                "Lowest known rate · {}/{} models priced",
                priced.len(),
                available_models.len()
            ),
        );
    }

    // For Medium tasks with >= 3 priced models, pick the middle priced option;
    // otherwise fall back to neutral capability/session match (never blindly duplicating Complex).
    if complexity == TaskComplexity::Medium && priced.len() >= 3 {
        priced.sort_by(|a, b| {
            a.1.blended_per_million()
                .total_cmp(&b.1.blended_per_million())
                .then_with(|| a.0.cmp(b.0))
        });
        let mid = priced[priced.len() / 2];
        return (
            mid.0.clone(),
            format!("balanced known rate ({})", mid.1.format_rate()),
        );
    }

    // For Complex (or Medium with < 3 priced models), use capability hints + session fallback,
    // NEVER assuming the highest price equals the highest quality.
    let best = available_models
        .iter()
        .max_by(|a, b| {
            tier_hint_score(a, complexity)
                .cmp(&tier_hint_score(b, complexity))
                .then_with(|| {
                    let a_eq = a.as_str() == session_model;
                    let b_eq = b.as_str() == session_model;
                    a_eq.cmp(&b_eq)
                })
                .then_with(|| b.cmp(a))
        })
        .cloned()
        .unwrap_or_default();
    let price_note = cfg
        .pricing_for(&best)
        .map(ModelPricing::format_rate)
        .unwrap_or_else(|| "cost unknown".to_owned());
    if tier_hint_score(&best, complexity) <= 0 && !session_model.is_empty() && allow_fallback {
        let sess_price = cfg
            .pricing_for(session_model)
            .map(ModelPricing::format_rate)
            .unwrap_or_else(|| "cost unknown".to_owned());
        return (
            session_model.to_owned(),
            format!("session model fallback ({sess_price})"),
        );
    }
    (
        best,
        format!("capability match for {complexity} ({price_note})"),
    )
}

/// Preview **exactly one role's** configured resolution without substituting
/// `default_complexity` from execution mode.
#[must_use]
pub fn resolve_role_preview(
    cfg: &ProviderOrchestratorConfig,
    provider: Provider,
    format: Format,
    session_model: &str,
    available_models: &[String],
    role: ModelRole,
) -> ResolvedAssignment {
    let role_complexity = match role {
        ModelRole::Orchestrator | ModelRole::Complex => TaskComplexity::Complex,
        ModelRole::Easy => TaskComplexity::Easy,
        ModelRole::Medium => TaskComplexity::Medium,
    };
    let mut preview_cfg = cfg.clone();
    preview_cfg.auto_classify = true;
    preview_cfg.max_escalations = 0;
    resolve_for_task(
        &preview_cfg,
        provider,
        format,
        session_model,
        available_models,
        role,
        role_complexity,
        0,
    )
}

/// Resolve the effective model, reasoning effort, availability, and cost info.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn resolve_for_task(
    cfg: &ProviderOrchestratorConfig,
    provider: Provider,
    format: Format,
    session_model: &str,
    available_models: &[String],
    requested_role: ModelRole,
    base_complexity: TaskComplexity,
    prior_attempts: u8,
) -> ResolvedAssignment {
    if !cfg.enabled {
        let capability =
            model_reasoning_capability(provider, format, session_model, &cfg.reasoning_overrides);
        let available = (!available_models.is_empty())
            .then(|| available_models.iter().any(|m| m == session_model));
        return ResolvedAssignment {
            role: requested_role,
            base_complexity,
            complexity: base_complexity,
            model: session_model.to_owned(),
            model_available: available,
            reasoning: ReasoningEffort::Auto,
            effective_reasoning: None,
            model_is_auto: true,
            reasoning_is_auto: true,
            reasoning_capability: capability,
            pricing: cfg.pricing_for(session_model),
            escalated_steps: 0,
            reason: "orchestrator disabled — using active session model".to_owned(),
        };
    }

    let starting_complexity = if requested_role == ModelRole::Orchestrator {
        TaskComplexity::Complex
    } else if cfg.auto_classify {
        base_complexity
    } else {
        cfg.default_complexity
    };

    // Only escalate on prior attempts when explicitly permitted by max_escalations > 0.
    let escalated_steps = if cfg.auto_model_select || cfg.auto_reasoning {
        prior_attempts.min(cfg.max_escalations)
    } else {
        0
    };
    let mut effective_complexity = starting_complexity;
    if cfg.auto_model_select {
        for _ in 0..escalated_steps {
            effective_complexity = effective_complexity.escalate();
        }
    }

    let role = if requested_role == ModelRole::Orchestrator {
        ModelRole::Orchestrator
    } else if cfg.auto_classify || escalated_steps > 0 {
        effective_complexity.as_role()
    } else {
        cfg.default_complexity.as_role()
    };

    let assignment = cfg.assignment(role);
    let (model, model_is_auto, mut reason) = if let Some(manual) = assignment
        .model
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        (manual.to_owned(), false, format!("manual {role} model"))
    } else if cfg.auto_model_select {
        let (picked, why) = pick_auto_model(
            cfg,
            available_models,
            effective_complexity,
            session_model,
            cfg.allow_fallback,
        );
        (picked, true, why)
    } else {
        (
            session_model.to_owned(),
            true,
            "automatic model selection disabled — using session model".to_owned(),
        )
    };

    if escalated_steps > 0 && model_is_auto && cfg.auto_model_select {
        reason.push_str(&format!(" (escalated +{escalated_steps})"));
    }

    let model_available = if available_models.is_empty() || model.is_empty() {
        None
    } else {
        Some(available_models.iter().any(|m| m == &model))
    };

    let capability =
        model_reasoning_capability(provider, format, &model, &cfg.reasoning_overrides);
    let (reasoning, reasoning_is_auto, effective_reasoning) = if !assignment.is_reasoning_auto() {
        let manual = assignment.reasoning;
        let send = (capability.support != ReasoningSupport::Unsupported
            && capability.supports_level(manual))
        .then_some(manual);
        (manual, false, send)
    } else if cfg.auto_reasoning && capability.support == ReasoningSupport::Supported {
        let mut effort = if role == ModelRole::Orchestrator {
            ReasoningEffort::High
        } else {
            ReasoningEffort::for_complexity(effective_complexity)
        };
        for _ in 0..escalated_steps {
            effort = effort.escalate();
        }
        // Clamp auto-picked effort to the highest level this model advertises.
        let chosen = if capability.supports_level(effort) {
            effort
        } else {
            capability.levels.last().copied().unwrap_or(effort)
        };
        (ReasoningEffort::Auto, true, Some(chosen))
    } else {
        (ReasoningEffort::Auto, true, None)
    };

    ResolvedAssignment {
        role,
        base_complexity: starting_complexity,
        complexity: effective_complexity,
        pricing: cfg.pricing_for(&model),
        model,
        model_available,
        reasoning,
        effective_reasoning,
        model_is_auto,
        reasoning_is_auto,
        reasoning_capability: capability,
        escalated_steps,
        reason,
    }
}

/// Runtime state of a single task row in the Agent Activity view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskRunState {
    Pending,
    Running,
    Verifying,
    Paused,
    Blocked,
    Cancelled,
    Failed,
    Completed,
}

impl TaskRunState {
    #[must_use]
    pub const fn icon(self) -> &'static str {
        match self {
            Self::Pending => "○",
            Self::Running | Self::Verifying => "◉",
            Self::Paused => "⏸",
            Self::Blocked | Self::Failed => "⚠",
            Self::Cancelled => "×",
            Self::Completed => "✓",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Running => "Running",
            Self::Verifying => "Verifying",
            Self::Paused => "Paused",
            Self::Blocked => "Blocked",
            Self::Cancelled => "Cancelled",
            Self::Failed => "Failed",
            Self::Completed => "Completed",
        }
    }
}

/// Recorded model/reasoning assignment for a task stage attempt shown in Agent Activity.
#[derive(Clone, Debug, PartialEq)]
pub struct TaskRunRecord {
    pub role: ModelRole,
    pub stage: TaskStage,
    pub task_index: Option<usize>,
    pub attempt: u32,
    pub label: String,
    pub model: String,
    pub requested_reasoning: ReasoningEffort,
    /// Effort included in the request. None delegates the choice to the provider.
    pub effective_reasoning: Option<ReasoningEffort>,
    pub reasoning_support: ReasoningSupport,
    pub state: TaskRunState,
    pub reported_tokens: u64,
    pub estimated_tokens: u64,
    pub cost_usd: Option<f64>,
}

impl TaskRunRecord {
    #[must_use]
    pub fn reasoning_badge(&self) -> &'static str {
        self.effective_reasoning
            .map_or("Provider default", ReasoningEffort::label)
    }

    #[must_use]
    pub fn manual_reasoning_omitted(&self) -> bool {
        self.requested_reasoning != ReasoningEffort::Auto && self.effective_reasoning.is_none()
    }
}

/// Format elapsed seconds as `MM:SS` (or `HH:MM:SS` when >= 1 hour).
#[must_use]
pub fn format_elapsed(secs: i64) -> String {
    let total = secs.max(0);
    let hours = total / 3600;
    let mins = (total % 3600) / 60;
    let rem = total % 60;
    if hours > 0 {
        format!("{hours:02}:{mins:02}:{rem:02}")
    } else {
        format!("{mins:02}:{rem:02}")
    }
}

/// Format a Unicode block progress bar (`████████░░░░`).
#[must_use]
pub fn progress_bar(percent: u8, width: usize) -> String {
    let clamped = percent.min(100) as usize;
    let cells = width.max(1);
    let filled = (clamped.saturating_mul(cells)) / 100;
    let empty = cells.saturating_sub(filled);
    let mut out = String::with_capacity(cells * 3);
    for _ in 0..filled {
        out.push('█');
    }
    for _ in 0..empty {
        out.push('░');
    }
    out
}

/// Format an integer with comma thousands separators (`12,450`).
#[must_use]
pub fn format_tokens(count: u64) -> String {
    let digits = count.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Execution phase controlling the hard tool allowlist sent to the provider
/// and enforced during tool dispatch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrchestratorPhase {
    /// Unconstrained access to all registered tools (default manual chat).
    #[default]
    Full,
    /// Passive Recon (13 tools): zero outbound network requests, no Repeater/Intruder.
    ReconPassive,
    /// Recon + unauthenticated JS/CDN fetch (14 tools): adds `fetch_web_assets`, no Repeater/Intruder.
    ReconWithFetch,
    /// Matrix-driven Testing phase (all 30 tools, with `record_test` settlement guard).
    Testing,
    /// Optional Discovery Expansion phase (23 tools: Memory + Proxy + Intruder + `fetch_web_assets` + Skills + Subagent).
    DiscoveryExpansion,
}

impl OrchestratorPhase {
    pub const ALL: [Self; 5] = [
        Self::Full,
        Self::ReconPassive,
        Self::ReconWithFetch,
        Self::Testing,
        Self::DiscoveryExpansion,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Full => "Full (All tools)",
            Self::ReconPassive => "Recon (Passive)",
            Self::ReconWithFetch => "Recon (+ Fetch JS)",
            Self::Testing => "Testing (Matrix)",
            Self::DiscoveryExpansion => "Expansion (Discovery)",
        }
    }

    #[must_use]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Full => "Full",
            Self::ReconPassive => "Recon",
            Self::ReconWithFetch => "Recon+JS",
            Self::Testing => "Testing",
            Self::DiscoveryExpansion => "Expand",
        }
    }

    #[must_use]
    pub const fn is_recon(self) -> bool {
        matches!(self, Self::ReconPassive | Self::ReconWithFetch)
    }

    /// Concise phase rules injected into the agent system prompt when a
    /// structured phase (non-`Full`) is active.
    #[must_use]
    pub const fn prompt_guidance(self) -> Option<&'static str> {
        match self {
            Self::Full => None,
            Self::ReconPassive => Some(
                "## Active Orchestrator Phase: Recon (Passive)\n\
                 - Only 13 passive Memory + Proxy + Web Memory + Skill + Read-Only Subagent (`delegate_pentest_task`) tools are enabled (zero outbound requests; Repeater/Intruder disabled).\n\
                 - Follow Stage 1-6: find_memory/read_memory -> Proxy inventory -> save_web_memory(sync_history -> extract_js -> sync_index) -> read_web_memory static JS analysis -> save_memory(URL:line:col refs only, never full JS/HTML) -> coverage verification.\n\
                 - Only call `propose_skill` when you verify a genuinely reusable, non-trivial procedure not already saved (no target secrets or raw HTTP/JS bodies).\n\
                 - Do not repeat identical read-only calls without new state. Stop and ask the user only when all autonomous work is exhausted or click-crawling is required.",
            ),
            Self::ReconWithFetch => Some(
                "## Active Orchestrator Phase: Recon (+ Fetch JS)\n\
                 - 14 tools enabled: passive Recon tools + unauthenticated `fetch_web_assets` (no Cookie/Authorization; Repeater/Intruder disabled).\n\
                 - Run `fetch_web_assets` only while `remaining_pending` decreases (capped by `max_fetch_passes`), or pass explicit `urls: [...]` discovered from chunk maps/bootloaders (capped by `max_bootloader_passes`).\n\
                 - Follow with `save_web_memory(sync_index)`, static JS analysis, `save_memory` with `URL:line:col` pointers, and `coverage` check. Stage reusable discovery recipes via `propose_skill` only when warranted.",
            ),
            Self::Testing => Some(
                "## Active Orchestrator Phase: Testing (Matrix)\n\
                 - Drive testing from `read_memory(action=\"coverage\")` (check `in_progress_testing_cells` first on resume, then `not_tested_cells`) one `(endpoint, bug_class)` cell at a time. Track GraphQL per operation as `POST /graphql#query:<op>` / `POST /graphql#mutation:<op>`.\n\
                 - Lock the cell with `save_memory(action=\"record_test\", status=\"testing\")`, execute targeted Repeater, synchronized group (`create_repeater_group` + `send_group_single_packet` for `race_condition`), or bounded Intruder (`baseline_request: true`, `max_requests`) checks vs baseline, and ALWAYS settle with `save_memory(action=\"record_test\", status=\"vuln|refuted|skipped\", evidence_ref=..., notes=...)` before moving to the next cell.\n\
                 - Anti-hallucination: `vuln` MUST include real `evidence_ref` (`hist#..`, `attack#../req#..`, or `URL:line:col`); `refuted` and `skipped` MUST include concise `notes`. Use `skipped` (never `refuted`/`vuln`) when prerequisites (second account, OTP/CAPTCHA, click-crawl, or scope expansion) are missing. Finish with `read_memory(action=\"coverage\")`. Stage verified reusable procedures with `propose_skill` only if not already saved.",
            ),
            Self::DiscoveryExpansion => Some(
                "## Active Orchestrator Phase: Expansion (Discovery)\n\
                 - 23 tools enabled: Memory + Proxy + Skills + Read-Only Subagent + `fetch_web_assets` + Intruder (Repeater disabled).\n\
                 - Use contextual wordlists from Proxy/JS with `baseline_request: true` to filter SPA/soft-404 responses, respect `max_expansion_rounds`, and seed confirmed paths into `save_memory` as `not_tested`.",
            ),
        }
    }

    /// Hard allowlist check enforced both when building provider tool schemas
    /// and when dispatching a tool call.
    #[must_use]
    pub fn allows_tool(self, name: &str) -> bool {
        if super::tools::is_goal_planning_tool(name) {
            return true;
        }
        match self {
            Self::Full | Self::Testing => true,
            Self::ReconPassive => matches!(
                name,
                "find_memory"
                    | "read_memory"
                    | "find_web_memory"
                    | "search_http_proxy"
                    | "search_websocket_proxy"
                    | "get_http_full"
                    | "get_websocket_full"
                    | "save_web_memory"
                    | "read_web_memory"
                    | "save_memory"
                    | "read_skill"
                    | "propose_skill"
                    | "delegate_pentest_task"
            ),
            Self::ReconWithFetch => {
                Self::ReconPassive.allows_tool(name) || name == "fetch_web_assets"
            }
            Self::DiscoveryExpansion => {
                Self::ReconWithFetch.allows_tool(name)
                    || matches!(
                        name,
                        "set_http_to_intruder"
                            | "list_intruder_tabs"
                            | "configure_intruder"
                            | "start_intruder"
                            | "list_intruder_attacks"
                            | "control_intruder"
                            | "await_engine_task"
                            | "get_intruder_results"
                            | "get_intruder_result_detail"
                    )
            }
        }
    }
}

impl fmt::Display for OrchestratorPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Filter `all_specs` down to the hard allowlist for `phase`.
#[must_use]
pub fn filter_tools_for_phase(
    phase: OrchestratorPhase,
    all_specs: &[super::tools::ToolSpec],
) -> Vec<super::tools::ToolSpec> {
    all_specs
        .iter()
        .filter(|spec| phase.allows_tool(spec.name))
        .cloned()
        .collect()
}

/// Structured dead-end reasons surfaced when the autonomous loop truly stalls
/// and must ask the user instead of spinning or guessing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeadEndReason {
    /// Needs authenticated or interactive browser click-crawling so traffic enters Proxy.
    NeedsClickCrawl { target_hint: String },
    /// Needs a second account/session context (e.g. authorization/IDOR verification).
    NeedsComparisonContext { endpoint: String },
    /// Discovered host/subdomain outside Target Scope.
    NeedsScopeExpansion { host: String },
    /// Approval required under `Ask First`.
    NeedsApproval { action: String },
    /// Deterministic loop guard or budget cap reached.
    GuardLimitReached { guard: String },
    /// Repeated tool errors after retries/escalations exhausted.
    RepeatedErrors { detail: String },
}

impl DeadEndReason {
    #[must_use]
    pub fn user_message(&self) -> String {
        match self {
            Self::NeedsClickCrawl { target_hint } => format!(
                "Blocked: manual browser click-crawling (through the Kibo Proxy) is required for '{target_hint}'. Send a message when finished to auto-resume."
            ),
            Self::NeedsComparisonContext { endpoint } => format!(
                "Blocked: a second comparison account or session context is required before testing authorization on '{endpoint}'."
            ),
            Self::NeedsScopeExpansion { host } => format!(
                "Blocked: discovered host '{host}' outside Target Scope. Confirm scope expansion before running active tests."
            ),
            Self::NeedsApproval { action } => {
                format!("Awaiting user approval for action: {action}.")
            }
            Self::GuardLimitReached { guard } => {
                format!("Loop stopped by guard '{guard}'. Progress has been saved and is ready to resume.")
            }
            Self::RepeatedErrors { detail } => {
                format!("Blocked after repeated errors: {detail}.")
            }
        }
    }
}

/// Produces a deterministic JSON string with object keys sorted recursively,
/// independent of `serde_json`'s map ordering features.
#[must_use]
pub fn canonical_json(value: &serde_json::Value) -> String {
    fn write_canon(v: &serde_json::Value, out: &mut String) {
        match v {
            serde_json::Value::Object(map) => {
                out.push('{');
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if let Ok(ks) = serde_json::to_string(k) {
                        out.push_str(&ks);
                    }
                    out.push(':');
                    if let Some(val) = map.get(k) {
                        write_canon(val, out);
                    }
                }
                out.push('}');
            }
            serde_json::Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_canon(item, out);
                }
                out.push(']');
            }
            _ => {
                if let Ok(s) = serde_json::to_string(v) {
                    out.push_str(&s);
                }
            }
        }
    }
    let mut out = String::new();
    write_canon(value, &mut out);
    out
}

/// Stage 1–6 outer-loop state machine for the Recon phase (`docs/orchestrator-recon.md`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconStage {
    #[default]
    Stage1MemoryScope,
    Stage2ProxyInventory,
    Stage3WebMemorySync,
    Stage4StaticJsMapping,
    Stage5PersistTargetMap,
    Stage6VerificationHandoff,
}

impl ReconStage {
    pub const ALL: [Self; 6] = [
        Self::Stage1MemoryScope,
        Self::Stage2ProxyInventory,
        Self::Stage3WebMemorySync,
        Self::Stage4StaticJsMapping,
        Self::Stage5PersistTargetMap,
        Self::Stage6VerificationHandoff,
    ];

    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Stage1MemoryScope => 0,
            Self::Stage2ProxyInventory => 1,
            Self::Stage3WebMemorySync => 2,
            Self::Stage4StaticJsMapping => 3,
            Self::Stage5PersistTargetMap => 4,
            Self::Stage6VerificationHandoff => 5,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Stage1MemoryScope => "Stage 1: Memory & Scope Check",
            Self::Stage2ProxyInventory => "Stage 2: Proxy Inventory",
            Self::Stage3WebMemorySync => "Stage 3: Web Memory Sync",
            Self::Stage4StaticJsMapping => "Stage 4: Static JS & Route Mapping",
            Self::Stage5PersistTargetMap => "Stage 5: Persist Target Map",
            Self::Stage6VerificationHandoff => "Stage 6: Verification & Handoff",
        }
    }

    /// Deterministic per-stage round cap from `docs/orchestrator-recon.md` Section 4.
    #[must_use]
    pub const fn max_rounds(self) -> usize {
        match self {
            Self::Stage1MemoryScope => 4,
            Self::Stage2ProxyInventory => 8,
            Self::Stage3WebMemorySync => 8,
            Self::Stage4StaticJsMapping => 12,
            Self::Stage5PersistTargetMap => 6,
            Self::Stage6VerificationHandoff => 4,
        }
    }

    /// Recommended model role per stage from `docs/orchestrator-recon.md` Section 2.
    #[must_use]
    pub const fn default_role(self) -> ModelRole {
        match self {
            Self::Stage1MemoryScope | Self::Stage2ProxyInventory => ModelRole::Easy,
            Self::Stage3WebMemorySync
            | Self::Stage4StaticJsMapping
            | Self::Stage5PersistTargetMap => ModelRole::Medium,
            Self::Stage6VerificationHandoff => ModelRole::Orchestrator,
        }
    }

    /// Infers which Recon stage a tool call belongs to.
    #[must_use]
    pub fn stage_for_tool(name: &str, args: Option<&serde_json::Value>, has_synced_web: bool) -> Self {
        match name {
            "find_memory" | "find_web_memory" => Self::Stage1MemoryScope,
            "read_memory" => {
                let is_cov = args
                    .and_then(|v| v.get("action"))
                    .and_then(serde_json::Value::as_str)
                    == Some("coverage");
                if is_cov && has_synced_web {
                    Self::Stage6VerificationHandoff
                } else {
                    Self::Stage1MemoryScope
                }
            }
            "search_http_proxy"
            | "search_websocket_proxy"
            | "get_http_full"
            | "get_websocket_full" => Self::Stage2ProxyInventory,
            "save_web_memory" | "fetch_web_assets" => Self::Stage3WebMemorySync,
            "read_web_memory" => {
                let is_cov = args
                    .and_then(|v| v.get("action"))
                    .and_then(serde_json::Value::as_str)
                    == Some("coverage");
                if is_cov && has_synced_web {
                    Self::Stage6VerificationHandoff
                } else {
                    Self::Stage4StaticJsMapping
                }
            }
            "save_memory" => Self::Stage5PersistTargetMap,
            _ => Self::Stage1MemoryScope,
        }
    }
}

/// Rust-side checkpoint tracker for Recon Stage 1–6 and Section 6 Stop Conditions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReconProgress {
    pub current_stage: ReconStage,
    pub stage_rounds: [usize; 6],
    pub did_find_memory: bool,
    pub did_read_memory: bool,
    pub did_find_web_memory: bool,
    pub did_proxy_check: bool,
    pub did_sync_history: bool,
    pub did_extract_js: bool,
    pub did_sync_index: bool,
    pub web_index_resyncs: usize,
    pub web_index_stale: bool,
    pub did_static_js_analysis: bool,
    pub did_save_memory: bool,
    pub did_read_memory_coverage: bool,
    pub did_read_web_memory_coverage: bool,
    pub disallowed_active_tool_attempted: bool,
}

impl ReconProgress {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    fn has_any_activity(&self) -> bool {
        self.stage_rounds.iter().any(|&r| r > 0)
            || self.did_find_memory
            || self.did_read_memory
            || self.did_find_web_memory
            || self.did_proxy_check
            || self.did_sync_history
            || self.did_extract_js
            || self.did_sync_index
            || self.did_static_js_analysis
            || self.did_save_memory
    }

    pub fn recompute_stage(&mut self) {
        let s1 = self.did_find_memory && self.did_read_memory && self.did_find_web_memory;
        let s2 = self.did_proxy_check;
        let s3 = self.did_sync_history && self.did_extract_js && self.did_sync_index;
        let s4 = self.did_static_js_analysis;
        let s5 = self.did_save_memory;
        self.current_stage = if !s1 {
            ReconStage::Stage1MemoryScope
        } else if !s2 {
            ReconStage::Stage2ProxyInventory
        } else if !s3 {
            ReconStage::Stage3WebMemorySync
        } else if !s4 {
            ReconStage::Stage4StaticJsMapping
        } else if !s5 {
            ReconStage::Stage5PersistTargetMap
        } else {
            ReconStage::Stage6VerificationHandoff
        };
    }

    pub fn record_tool_outcome(
        &mut self,
        name: &str,
        args: &serde_json::Value,
        ok: bool,
        result_json: Option<&serde_json::Value>,
    ) {
        let has_synced_web = self.did_sync_history || self.did_sync_index;
        let stage = ReconStage::stage_for_tool(name, Some(args), has_synced_web);
        let idx = stage.index();
        self.stage_rounds[idx] = self.stage_rounds[idx].saturating_add(1);
        if !ok {
            return;
        }
        let action = args
            .get("action")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        match name {
            "find_memory" => self.did_find_memory = true,
            "find_web_memory" => self.did_find_web_memory = true,
            "read_memory" => {
                self.did_read_memory = true;
                if action == "coverage" {
                    self.did_read_memory_coverage = true;
                }
            }
            "search_http_proxy"
            | "search_websocket_proxy"
            | "get_http_full"
            | "get_websocket_full" => {
                self.did_proxy_check = true;
            }
            "save_web_memory" => {
                let effective = if action.is_empty() {
                    "sync_history"
                } else {
                    action
                };
                match effective {
                    "sync_history" => {
                        self.did_sync_history = true;
                        if args
                            .get("extract_js")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(true)
                        {
                            self.did_extract_js = true;
                        }
                    }
                    "extract_js" => self.did_extract_js = true,
                    "sync_index" => {
                        if self.did_sync_index {
                            self.web_index_resyncs = self.web_index_resyncs.saturating_add(1);
                        }
                        self.did_sync_index = true;
                        self.web_index_stale = false;
                    }
                    _ => {}
                }
            }
            "read_web_memory" => {
                if action == "coverage" {
                    self.did_read_web_memory_coverage = true;
                    if let Some(res) = result_json {
                        let status_str = res
                            .get("freshness")
                            .or_else(|| res.get("status"))
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let stale_flag = res
                            .get("stale")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false)
                            || matches!(status_str.as_str(), "stale" | "missing");
                        self.web_index_stale = stale_flag;
                    }
                } else {
                    self.did_static_js_analysis = true;
                }
            }
            "save_memory" => {
                self.did_save_memory = true;
            }
            _ => {}
        }
        self.recompute_stage();
    }

    /// Objective Section 6 Stop Condition checklist from `docs/orchestrator-recon.md`.
    #[must_use]
    pub fn missing_stop_conditions(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if !(self.did_find_memory && self.did_read_memory && self.did_find_web_memory) {
            missing.push("Stage 1: call find_memory + read_memory + find_web_memory");
        }
        if !self.did_proxy_check {
            missing.push("Stage 2: inspect Proxy traffic (search_http_proxy / search_websocket_proxy)");
        }
        if !self.did_sync_history {
            missing.push("Stage 3: call save_web_memory(action=\"sync_history\")");
        }
        if !self.did_extract_js {
            missing.push("Stage 3: call save_web_memory(action=\"extract_js\")");
        }
        if !self.did_sync_index {
            missing.push("Stage 3: call save_web_memory(action=\"sync_index\")");
        }
        if !self.did_save_memory {
            missing.push("Stage 5: persist recon facts/endpoints via save_memory (URL:line:col refs only)");
        }
        if !self.did_read_memory_coverage {
            missing.push("Stage 6: verify target memory via read_memory(action=\"coverage\")");
        }
        if !self.did_read_web_memory_coverage {
            missing.push("Stage 6: verify web memory index via read_web_memory(action=\"coverage\")");
        } else if self.web_index_stale && self.web_index_resyncs == 0 {
            missing.push("Stage 6: web index reported stale/missing — run save_web_memory(action=\"sync_index\") once and re-check read_web_memory(action=\"coverage\")");
        }
        missing
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.missing_stop_conditions().is_empty()
    }

    #[must_use]
    pub fn execution_status(&self) -> ExecutionStatus {
        if !self.has_any_activity() {
            ExecutionStatus::Ready
        } else if self.is_complete() {
            ExecutionStatus::Completed
        } else if self.current_stage == ReconStage::Stage6VerificationHandoff {
            ExecutionStatus::Verifying
        } else {
            ExecutionStatus::Running
        }
    }

    /// Compact Stage 1–6 checkpoint injected into the system prompt so the model
    /// follows the Rust state machine rather than relying on free-form memory.
    #[must_use]
    pub fn prompt_checkpoint(&self) -> String {
        let mut out = format!(
            "## Recon Stage State Machine ({}, Status: {})\n",
            self.current_stage.label(),
            self.execution_status().short_label()
        );
        let mark = |ok: bool| if ok { "x" } else { " " };
        let s1 = self.did_find_memory && self.did_read_memory && self.did_find_web_memory;
        let s3 = self.did_sync_history && self.did_extract_js && self.did_sync_index;
        let s6 = self.did_read_memory_coverage
            && self.did_read_web_memory_coverage
            && !(self.web_index_stale && self.web_index_resyncs == 0);
        let items = [
            (ReconStage::Stage1MemoryScope, s1),
            (ReconStage::Stage2ProxyInventory, self.did_proxy_check),
            (ReconStage::Stage3WebMemorySync, s3),
            (ReconStage::Stage4StaticJsMapping, self.did_static_js_analysis),
            (ReconStage::Stage5PersistTargetMap, self.did_save_memory),
            (ReconStage::Stage6VerificationHandoff, s6),
        ];
        for (stage, done) in items {
            let used = self.stage_rounds[stage.index()];
            let cap = stage.max_rounds();
            out.push_str(&format!(
                "- [{}] {} ({used}/{cap} calls)\n",
                mark(done),
                stage.label()
            ));
        }
        out
    }
}

/// Rust-side checkpoint tracker for Matrix Testing (`docs/orchestrator-testing-loop.md`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TestingProgress {
    pub max_cells_per_run: usize,
    pub max_rounds_per_cell: usize,
    pub cells_settled: usize,
    pub rounds_in_current_cell: usize,
    pub active_testing_cell: Option<String>,
    pub did_check_coverage_start: bool,
    pub coverage_checked_after_last_test: bool,
    pub vuln_count: usize,
    pub refuted_count: usize,
    pub skipped_count: usize,
}

impl Default for TestingProgress {
    fn default() -> Self {
        Self {
            max_cells_per_run: 20,
            max_rounds_per_cell: 8,
            cells_settled: 0,
            rounds_in_current_cell: 0,
            active_testing_cell: None,
            did_check_coverage_start: false,
            coverage_checked_after_last_test: false,
            vuln_count: 0,
            refuted_count: 0,
            skipped_count: 0,
        }
    }
}

impl TestingProgress {
    pub fn reset(&mut self) {
        let max_cells = self.max_cells_per_run;
        let max_rounds = self.max_rounds_per_cell;
        *self = Self {
            max_cells_per_run: max_cells,
            max_rounds_per_cell: max_rounds,
            ..Self::default()
        };
    }

    pub fn format_cell_label(args: &serde_json::Value) -> Option<String> {
        let method = args
            .get("method")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?
            .to_ascii_uppercase();
        let path = args
            .get("path")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let bug = args
            .get("bug_class")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        Some(format!("{method} {path} [{bug}]"))
    }

    #[must_use]
    pub fn missing_stop_conditions(&self, pending_probe: Option<&str>) -> Vec<String> {
        let mut missing = Vec::new();
        if let Some(cell) = &self.active_testing_cell {
            missing.push(format!(
                "Settle active testing cell '{cell}' via save_memory(action=\"record_test\", status=\"vuln|refuted|skipped\", ...)"
            ));
        }
        if let Some(probe) = pending_probe {
            missing.push(format!(
                "Record verdict for active probe '{probe}' via save_memory(action=\"record_test\", status=\"vuln|refuted|skipped\", ...)"
            ));
        }
        if self.cells_settled > 0 && !self.coverage_checked_after_last_test {
            missing.push(
                "Run final read_memory(action=\"coverage\") so the closing report cites accurate matrix totals"
                    .to_owned(),
            );
        }
        missing
    }

    #[must_use]
    pub fn execution_status(&self, pending_probe: Option<&str>) -> ExecutionStatus {
        let has_activity = self.did_check_coverage_start
            || self.cells_settled > 0
            || self.active_testing_cell.is_some()
            || pending_probe.is_some();
        if !has_activity {
            ExecutionStatus::Ready
        } else if self.active_testing_cell.is_none()
            && pending_probe.is_none()
            && self.cells_settled > 0
            && self.coverage_checked_after_last_test
        {
            ExecutionStatus::Completed
        } else if self.cells_settled >= self.max_cells_per_run {
            ExecutionStatus::Paused
        } else if self.active_testing_cell.is_none()
            && pending_probe.is_none()
            && self.cells_settled > 0
        {
            ExecutionStatus::Verifying
        } else {
            ExecutionStatus::Running
        }
    }

    #[must_use]
    pub fn prompt_checkpoint(&self, pending_probe: Option<&str>) -> String {
        let mut out = format!(
            "## Testing Loop State (Status: {}, Settled: {}/{} cells — {} vuln, {} refuted, {} skipped)\n",
            self.execution_status(pending_probe).short_label(),
            self.cells_settled,
            self.max_cells_per_run,
            self.vuln_count,
            self.refuted_count,
            self.skipped_count,
        );
        if let Some(cell) = &self.active_testing_cell {
            out.push_str(&format!(
                "- Active locked cell: {cell} ({}/{} rounds in cell)\n",
                self.rounds_in_current_cell, self.max_rounds_per_cell
            ));
        }
        if let Some(probe) = pending_probe {
            out.push_str(&format!(
                "- Unsettled active probe ({probe}): call save_memory(action=\"record_test\") before moving to another cell.\n"
            ));
        }
        if self.cells_settled > 0 && !self.coverage_checked_after_last_test {
            out.push_str("- Final verification pending: call read_memory(action=\"coverage\") before finishing.\n");
        }
        out
    }
}

/// Deterministic Rust-side loop guards enforcing `docs/orchestrator-recon.md`
/// and `docs/orchestrator-testing-loop.md` (independent of LLM self-restraint).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PhaseLoopGuard {
    pub phase: OrchestratorPhase,
    pub max_total_rounds: usize,
    pub max_no_progress_rounds: usize,
    pub max_fetch_passes: usize,
    pub max_bootloader_passes: usize,
    pub max_expansion_rounds: usize,
    #[serde(default = "default_max_pages_per_query")]
    pub max_pages_per_query: usize,
    #[serde(default = "default_max_retries_per_tool")]
    pub max_retries_per_tool: usize,
    pub total_rounds: usize,
    pub no_progress_rounds: usize,
    pub fetch_passes: usize,
    pub bootloader_passes: usize,
    pub expansion_rounds: usize,
    #[serde(default)]
    pub consecutive_errors: usize,
    #[serde(default)]
    pub stagnant_fetch_rounds: usize,
    #[serde(default)]
    pub fetch_exhausted: bool,
    pub last_pending_assets: Option<usize>,
    /// Tracks active test call awaiting `save_memory(action="record_test")` verdict.
    pub pending_record_test: Option<String>,
    /// Optional target key (`repeater:1`, `group:1`, `intruder`) of the unsettled cell.
    #[serde(default)]
    pub pending_record_target: Option<String>,
    /// Number of active sends performed on the current unsettled cell (allows baseline + variant).
    #[serde(default)]
    pub pending_record_sends: usize,
    /// Prevents calling identical `(tool, canonical_args)` twice without state change.
    pub seen_calls: std::collections::BTreeSet<String>,
    pub seen_modules: std::collections::BTreeSet<String>,
    pub seen_js_urls: std::collections::BTreeSet<String>,
    /// Tracks page count per `(tool, query_without_offset)` to enforce `max_pages_per_query`.
    #[serde(default)]
    pub query_pages: BTreeMap<String, usize>,
    /// Tracks paginated queries that already returned `has_more == false`.
    #[serde(default)]
    pub exhausted_queries: std::collections::BTreeSet<String>,
    /// Rust-side Recon Stage 1–6 checkpoint & Stop Condition tracker.
    #[serde(default)]
    pub recon: ReconProgress,
    /// Rust-side Matrix Testing checkpoint & Stop Condition tracker.
    #[serde(default)]
    pub testing: TestingProgress,
}

fn default_max_retries_per_tool() -> usize {
    2
}

fn default_max_pages_per_query() -> usize {
    10
}

impl Default for PhaseLoopGuard {
    fn default() -> Self {
        Self::new(OrchestratorPhase::Full)
    }
}

impl PhaseLoopGuard {
    #[must_use]
    pub fn new(phase: OrchestratorPhase) -> Self {
        Self {
            phase,
            max_total_rounds: 2048,
            max_no_progress_rounds: 5,
            max_fetch_passes: 512,
            max_bootloader_passes: 128,
            max_expansion_rounds: 128,
            max_pages_per_query: default_max_pages_per_query(),
            max_retries_per_tool: default_max_retries_per_tool(),
            total_rounds: 0,
            no_progress_rounds: 0,
            fetch_passes: 0,
            bootloader_passes: 0,
            expansion_rounds: 0,
            consecutive_errors: 0,
            stagnant_fetch_rounds: 0,
            fetch_exhausted: false,
            last_pending_assets: None,
            pending_record_test: None,
            pending_record_target: None,
            pending_record_sends: 0,
            seen_calls: std::collections::BTreeSet::new(),
            seen_modules: std::collections::BTreeSet::new(),
            seen_js_urls: std::collections::BTreeSet::new(),
            query_pages: BTreeMap::new(),
            exhausted_queries: std::collections::BTreeSet::new(),
            recon: ReconProgress::default(),
            testing: TestingProgress::default(),
        }
    }

    pub fn set_phase(&mut self, phase: OrchestratorPhase) {
        if self.phase != phase {
            self.phase = phase;
            self.total_rounds = 0;
            self.no_progress_rounds = 0;
            self.fetch_passes = 0;
            self.bootloader_passes = 0;
            self.expansion_rounds = 0;
            self.consecutive_errors = 0;
            self.stagnant_fetch_rounds = 0;
            self.fetch_exhausted = false;
            self.last_pending_assets = None;
            self.pending_record_test = None;
            self.pending_record_target = None;
            self.pending_record_sends = 0;
            self.seen_calls.clear();
            self.query_pages.clear();
            self.exhausted_queries.clear();
            self.recon.reset();
            self.testing.reset();
        }
    }

    /// Resets per-turn transient counters when the user sends a new prompt
    /// (for example after completing manual click-crawling or providing new context),
    /// while preserving the active phase, Recon stage checkpoints, and any unsettled `record_test`.
    pub fn reset_turn_dedup(&mut self) {
        self.total_rounds = 0;
        self.no_progress_rounds = 0;
        self.consecutive_errors = 0;
        self.stagnant_fetch_rounds = 0;
        self.fetch_exhausted = false;
        self.seen_calls.clear();
        self.query_pages.clear();
        self.exhausted_queries.clear();
    }

    fn is_dedupable(name: &str) -> bool {
        matches!(
            name,
            "find_memory"
                | "read_memory"
                | "find_web_memory"
                | "read_web_memory"
                | "search_http_proxy"
                | "search_websocket_proxy"
                | "get_http_full"
                | "get_websocket_full"
                | "list_intruder_tabs"
                | "list_intruder_attacks"
        )
    }

    fn is_paginated_tool(name: &str) -> bool {
        matches!(
            name,
            "search_http_proxy"
                | "search_websocket_proxy"
                | "get_websocket_full"
                | "read_web_memory"
        )
    }

    fn pagination_base_key(name: &str, args: &serde_json::Value) -> String {
        if let serde_json::Value::Object(map) = args {
            let mut stripped = serde_json::Map::new();
            for (k, v) in map {
                if !matches!(k.as_str(), "offset" | "line_start" | "line_end") {
                    stripped.insert(k.clone(), v.clone());
                }
            }
            format!("{name}::{}", canonical_json(&serde_json::Value::Object(stripped)))
        } else {
            format!("{name}::{}", canonical_json(args))
        }
    }

    fn test_target_key(name: &str, args: Option<&serde_json::Value>) -> Option<String> {
        let args = args?;
        match name {
            "send_repeater_http" | "send_repeater_websocket" => args
                .get("id")
                .and_then(serde_json::Value::as_u64)
                .map(|id| format!("repeater:{id}")),
            "send_group_single_packet" => args
                .get("group_id")
                .and_then(serde_json::Value::as_u64)
                .map(|gid| format!("group:{gid}")),
            "get_intruder_result_detail" => args
                .get("attack_number")
                .and_then(serde_json::Value::as_u64)
                .map(|num| format!("intruder:{num}")),
            _ => None,
        }
    }

    fn explicit_urls_from_args(args: Option<&serde_json::Value>) -> Vec<String> {
        args.and_then(|v| v.get("urls"))
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(|raw| raw.trim().split('#').next().unwrap_or("").trim())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn invalidate_seen_prefix(&mut self, prefixes: &[&str]) {
        self.seen_calls
            .retain(|key| !prefixes.iter().any(|p| key.starts_with(p)));
        self.query_pages
            .retain(|key, _| !prefixes.iter().any(|p| key.starts_with(p)));
        self.exhausted_queries
            .retain(|key| !prefixes.iter().any(|p| key.starts_with(p)));
    }

    /// Invalidates cached `read_web_memory` / `find_web_memory` entries after a
    /// background auto-sync adds new Proxy exchanges, JS assets, or index rows.
    pub fn invalidate_web_memory_reads(&mut self) {
        self.invalidate_seen_prefix(&["find_web_memory::", "read_web_memory::"]);
    }

    /// Pre-dispatch check enforcing phase allowlist, per-stage round caps,
    /// round/error/no-progress caps, fetch/bootloader/expansion/pagination caps,
    /// duplicate-call guard, and cell `record_test` settlement reminder.
    pub fn check_tool_call(&mut self, name: &str, canonical_args: &str) -> Result<(), DeadEndReason> {
        if self.phase == OrchestratorPhase::Full || super::tools::is_goal_planning_tool(name) {
            return Ok(());
        }
        if !self.phase.allows_tool(name) {
            if self.phase.is_recon() {
                self.recon.disallowed_active_tool_attempted = true;
            }
            return Err(DeadEndReason::GuardLimitReached {
                guard: format!("phase_allowlist:{} blocks '{name}'", self.phase.short_label()),
            });
        }
        if self.total_rounds > self.max_total_rounds {
            return Err(DeadEndReason::GuardLimitReached {
                guard: format!("max_total_rounds ({})", self.max_total_rounds),
            });
        }
        if self.consecutive_errors > self.max_retries_per_tool {
            return Err(DeadEndReason::RepeatedErrors {
                detail: format!(
                    "{} consecutive tool errors exceeded max_retries_per_tool ({})",
                    self.consecutive_errors, self.max_retries_per_tool
                ),
            });
        }
        if self.no_progress_rounds >= self.max_no_progress_rounds
            && !matches!(name, "save_memory" | "save_web_memory")
        {
            return Err(DeadEndReason::GuardLimitReached {
                guard: format!("max_no_progress_rounds ({})", self.max_no_progress_rounds),
            });
        }

        let parsed_args = serde_json::from_str::<serde_json::Value>(canonical_args).ok();

        // Enforce per-stage round cap during Recon phases (`docs/orchestrator-recon.md` Section 4).
        if self.phase.is_recon() {
            let has_synced_web = self.recon.did_sync_history || self.recon.did_sync_index;
            let stage = ReconStage::stage_for_tool(name, parsed_args.as_ref(), has_synced_web);
            let used = self.recon.stage_rounds[stage.index()];
            if used >= stage.max_rounds() {
                return Err(DeadEndReason::GuardLimitReached {
                    guard: format!(
                        "max_rounds_per_stage:{} ({}/{})",
                        stage.label(),
                        used,
                        stage.max_rounds()
                    ),
                });
            }
        }

        if self.phase == OrchestratorPhase::Testing {
            let starts_new_test = matches!(
                name,
                "set_http_to_repeater"
                    | "set_websocket_to_repeater"
                    | "send_repeater_http"
                    | "send_repeater_websocket"
                    | "send_group_single_packet"
                    | "set_http_to_intruder"
                    | "start_intruder"
            );
            // Enforce max_cells_per_run once the cell cap is reached (still allow coverage/record_test).
            if starts_new_test
                && self.testing.active_testing_cell.is_none()
                && self.pending_record_test.is_none()
                && self.testing.cells_settled >= self.testing.max_cells_per_run
            {
                return Err(DeadEndReason::GuardLimitReached {
                    guard: format!(
                        "max_cells_per_run ({}) — run read_memory(action=\"coverage\") and summarize",
                        self.testing.max_cells_per_run
                    ),
                });
            }
            // Enforce max_rounds_per_cell so one endpoint cannot consume the whole budget.
            if (self.testing.active_testing_cell.is_some() || self.pending_record_test.is_some())
                && self.testing.rounds_in_current_cell >= self.testing.max_rounds_per_cell
                && !matches!(name, "save_memory" | "read_memory")
            {
                return Err(DeadEndReason::GuardLimitReached {
                    guard: format!(
                        "max_rounds_per_cell ({}) — settle current cell with save_memory(action=\"record_test\", status=\"vuln|refuted|skipped\")",
                        self.testing.max_rounds_per_cell
                    ),
                });
            }
            // Forbid locking a second testing cell while one is still hanging in `testing`.
            if name == "save_memory"
                && let Some(ref val) = parsed_args
                && val.get("action").and_then(serde_json::Value::as_str) == Some("record_test")
                && val
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|st| st.trim().eq_ignore_ascii_case("testing"))
                && let Some(ref active) = self.testing.active_testing_cell
                && TestingProgress::format_cell_label(val).as_deref() != Some(active.as_str())
            {
                return Err(DeadEndReason::GuardLimitReached {
                    guard: format!(
                        "record_test_required: settle active testing cell '{active}' before locking another"
                    ),
                });
            }
        }

        if self.phase == OrchestratorPhase::Testing
            && let Some(prev) = &self.pending_record_test
        {
            let opens_new_cell = matches!(
                name,
                "set_http_to_repeater"
                    | "set_websocket_to_repeater"
                    | "set_http_to_intruder"
                    | "start_intruder"
            );
            let is_active_send = matches!(
                name,
                "send_repeater_http" | "send_repeater_websocket" | "send_group_single_packet"
            );
            if opens_new_cell {
                return Err(DeadEndReason::GuardLimitReached {
                    guard: format!(
                        "record_test_required before starting next test cell (unsettled: {prev})"
                    ),
                });
            }
            if is_active_send {
                let next_target = Self::test_target_key(name, parsed_args.as_ref());
                let same_target = next_target.is_some()
                    && self.pending_record_target.is_some()
                    && next_target == self.pending_record_target;
                if !same_target || self.pending_record_sends >= 2 {
                    return Err(DeadEndReason::GuardLimitReached {
                        guard: format!("record_test_required before next test (unsettled: {prev})"),
                    });
                }
            }
        }

        if self.phase == OrchestratorPhase::DiscoveryExpansion
            && name == "start_intruder"
            && self.expansion_rounds >= self.max_expansion_rounds
        {
            return Err(DeadEndReason::GuardLimitReached {
                guard: format!("max_expansion_rounds ({})", self.max_expansion_rounds),
            });
        }

        if name == "fetch_web_assets" {
            let is_dry_run = parsed_args
                .as_ref()
                .and_then(|v| v.get("dry_run"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if !is_dry_run {
                let explicit_urls = Self::explicit_urls_from_args(parsed_args.as_ref());
                if !explicit_urls.is_empty() {
                    if self.bootloader_passes >= self.max_bootloader_passes {
                        return Err(DeadEndReason::GuardLimitReached {
                            guard: format!("max_bootloader_passes ({})", self.max_bootloader_passes),
                        });
                    }
                    let has_new_url = explicit_urls.iter().any(|u| !self.seen_js_urls.contains(u));
                    if !has_new_url {
                        self.no_progress_rounds = self.no_progress_rounds.saturating_add(1);
                        return Err(DeadEndReason::GuardLimitReached {
                            guard: "duplicate_call:fetch_web_assets (all explicit urls already fetched)".into(),
                        });
                    }
                } else {
                    if self.fetch_passes >= self.max_fetch_passes {
                        return Err(DeadEndReason::GuardLimitReached {
                            guard: format!("max_fetch_passes ({})", self.max_fetch_passes),
                        });
                    }
                    if self.stagnant_fetch_rounds >= self.max_no_progress_rounds {
                        return Err(DeadEndReason::GuardLimitReached {
                            guard: format!(
                                "fetch_web_assets stagnant ({} passes without reducing remaining_pending)",
                                self.stagnant_fetch_rounds
                            ),
                        });
                    }
                    if self.fetch_exhausted {
                        return Err(DeadEndReason::GuardLimitReached {
                            guard: "fetch_web_assets converged (remaining_pending == 0 or not decreasing)".into(),
                        });
                    }
                }
            }
        }

        // Pagination convergence guard (`docs/orchestrator-recon.md` Section 3.B).
        if Self::is_paginated_tool(name)
            && let Some(ref val) = parsed_args
            && val.get("offset").and_then(serde_json::Value::as_u64).unwrap_or(0) > 0
        {
            let base = Self::pagination_base_key(name, val);
            if self.exhausted_queries.contains(&base) {
                self.no_progress_rounds = self.no_progress_rounds.saturating_add(1);
                return Err(DeadEndReason::GuardLimitReached {
                    guard: format!("pagination_exhausted:{name} (has_more == false)"),
                });
            }
            let pages = self.query_pages.get(&base).copied().unwrap_or(0);
            if pages >= self.max_pages_per_query {
                return Err(DeadEndReason::GuardLimitReached {
                    guard: format!("max_pages_per_query ({}) for '{name}'", self.max_pages_per_query),
                });
            }
        }

        // Mutating/saving tools may legitimately repeat across state transitions;
        // deduplicate read-only calls with identical canonical args inside one phase.
        if Self::is_dedupable(name) {
            let norm = parsed_args
                .as_ref()
                .map(canonical_json)
                .unwrap_or_else(|| canonical_args.to_owned());
            let key = format!("{name}::{norm}");
            if !self.seen_calls.insert(key) {
                self.no_progress_rounds = self.no_progress_rounds.saturating_add(1);
                if self.no_progress_rounds >= self.max_no_progress_rounds {
                    return Err(DeadEndReason::GuardLimitReached {
                        guard: format!("max_no_progress_rounds ({})", self.max_no_progress_rounds),
                    });
                }
                return Err(DeadEndReason::GuardLimitReached {
                    guard: format!("duplicate_call:{name}"),
                });
            }
        }
        Ok(())
    }

    /// Post-dispatch hook updating progress, Recon Stage 1–6 checkpoints,
    /// pagination/fetch/bootloader/expansion convergence, transient error recovery,
    /// and `record_test` settlement state.
    pub fn record_tool_outcome_with_result(
        &mut self,
        name: &str,
        args: &serde_json::Value,
        ok: bool,
        result_json: Option<&serde_json::Value>,
    ) {
        if self.phase.is_recon() {
            self.recon.record_tool_outcome(name, args, ok, result_json);
        }
        if !ok {
            self.consecutive_errors = self.consecutive_errors.saturating_add(1);
            // Allow transient retries of failed dedupable calls (bounded by max_retries_per_tool).
            if Self::is_dedupable(name) {
                let key = format!("{name}::{}", canonical_json(args));
                self.seen_calls.remove(&key);
            }
            return;
        }
        self.consecutive_errors = 0;

        if Self::is_paginated_tool(name) {
            let base = Self::pagination_base_key(name, args);
            let entry = self.query_pages.entry(base.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
            if let Some(res) = result_json
                && res.get("has_more").and_then(serde_json::Value::as_bool) == Some(false)
            {
                self.exhausted_queries.insert(base);
            }
        }

        let remaining_pending = if name == "fetch_web_assets" {
            result_json
                .and_then(|v| v.get("remaining_pending"))
                .and_then(serde_json::Value::as_u64)
                .map(|n| n as usize)
        } else {
            None
        };

        match name {
            "fetch_web_assets" => {
                // Dry-run previews must never consume fetch/bootloader budgets or poison seen_js_urls.
                if args
                    .get("dry_run")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
                {
                    return;
                }
                self.invalidate_seen_prefix(&["find_web_memory::", "read_web_memory::"]);
                let explicit_urls = Self::explicit_urls_from_args(Some(args));
                if !explicit_urls.is_empty() {
                    let mut added_any = false;
                    for u in explicit_urls {
                        if self.seen_js_urls.insert(u) {
                            added_any = true;
                        }
                    }
                    self.bootloader_passes = self.bootloader_passes.saturating_add(1);
                    if added_any {
                        self.no_progress_rounds = 0;
                    } else {
                        self.no_progress_rounds = self.no_progress_rounds.saturating_add(1);
                    }
                } else {
                    self.fetch_passes = self.fetch_passes.saturating_add(1);
                    if let Some(rem) = remaining_pending {
                        let stalled = self
                            .last_pending_assets
                            .is_some_and(|prev| rem >= prev && rem > 0);
                        // Section 3.A: stop immediately when remaining_pending == 0 or >= prev_pending.
                        self.fetch_exhausted = rem == 0 || stalled;
                        if stalled {
                            self.stagnant_fetch_rounds = self.stagnant_fetch_rounds.saturating_add(1);
                            self.no_progress_rounds = self.no_progress_rounds.saturating_add(1);
                        } else {
                            self.stagnant_fetch_rounds = 0;
                            self.no_progress_rounds = 0;
                        }
                        self.last_pending_assets = Some(rem);
                    } else {
                        self.stagnant_fetch_rounds = 0;
                        self.no_progress_rounds = 0;
                    }
                }
            }
            "send_repeater_http"
            | "send_repeater_websocket"
            | "send_group_single_packet"
            | "get_intruder_result_detail" => {
                if self.phase == OrchestratorPhase::Testing {
                    let target = Self::test_target_key(name, Some(args));
                    if self.pending_record_test.is_some()
                        && target.is_some()
                        && target == self.pending_record_target
                    {
                        self.pending_record_sends = self.pending_record_sends.saturating_add(1);
                    } else {
                        self.pending_record_test = Some(name.to_owned());
                        self.pending_record_target = target;
                        self.pending_record_sends = 1;
                    }
                }
                self.no_progress_rounds = 0;
            }
            "start_intruder" => {
                if self.phase == OrchestratorPhase::DiscoveryExpansion {
                    self.expansion_rounds = self.expansion_rounds.saturating_add(1);
                }
                self.no_progress_rounds = 0;
            }
            "save_web_memory" => {
                self.invalidate_seen_prefix(&["find_web_memory::", "read_web_memory::"]);
                let action = args
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("sync_history");
                // Only actions that can discover new JS refs may reset fetch convergence state.
                if matches!(action, "sync_history" | "capture_repeater" | "extract_js") {
                    self.fetch_exhausted = false;
                    self.last_pending_assets = None;
                    self.stagnant_fetch_rounds = 0;
                }
                self.no_progress_rounds = 0;
            }
            "save_memory" => {
                self.invalidate_seen_prefix(&["find_memory::", "read_memory::"]);
                if args.get("action").and_then(serde_json::Value::as_str) == Some("record_test") {
                    let status = args
                        .get("status")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    if self.phase == OrchestratorPhase::Testing {
                        if status == "testing" {
                            if let Some(label) = TestingProgress::format_cell_label(args) {
                                self.testing.active_testing_cell = Some(label);
                            }
                            self.testing.rounds_in_current_cell = 0;
                        } else if matches!(status.as_str(), "vuln" | "refuted" | "skipped") {
                            self.testing.active_testing_cell = None;
                            self.testing.rounds_in_current_cell = 0;
                            self.testing.cells_settled = self.testing.cells_settled.saturating_add(1);
                            self.testing.coverage_checked_after_last_test = false;
                            match status.as_str() {
                                "vuln" => {
                                    self.testing.vuln_count = self.testing.vuln_count.saturating_add(1);
                                }
                                "refuted" => {
                                    self.testing.refuted_count =
                                        self.testing.refuted_count.saturating_add(1);
                                }
                                "skipped" => {
                                    self.testing.skipped_count =
                                        self.testing.skipped_count.saturating_add(1);
                                }
                                _ => {}
                            }
                        }
                    }
                    // Only a final verdict settles a cell; locking with status="testing" does not.
                    if matches!(status.as_str(), "vuln" | "refuted" | "skipped") {
                        self.pending_record_test = None;
                        self.pending_record_target = None;
                        self.pending_record_sends = 0;
                    }
                }
                self.no_progress_rounds = 0;
            }
            "read_memory" => {
                if self.phase == OrchestratorPhase::Testing
                    && args.get("action").and_then(serde_json::Value::as_str) == Some("coverage")
                {
                    self.testing.did_check_coverage_start = true;
                    self.testing.coverage_checked_after_last_test = true;
                }
                self.no_progress_rounds = 0;
            }
            _ => {
                if self.phase == OrchestratorPhase::Testing
                    && (self.testing.active_testing_cell.is_some()
                        || self.pending_record_test.is_some())
                {
                    self.testing.rounds_in_current_cell =
                        self.testing.rounds_in_current_cell.saturating_add(1);
                }
                self.no_progress_rounds = 0;
            }
        }
        if self.phase == OrchestratorPhase::Testing
            && matches!(
                name,
                "send_repeater_http"
                    | "send_repeater_websocket"
                    | "send_group_single_packet"
                    | "get_intruder_result_detail"
                    | "start_intruder"
            )
        {
            self.testing.rounds_in_current_cell =
                self.testing.rounds_in_current_cell.saturating_add(1);
        }
    }

    /// Backwards-compatible wrapper accepting an optional `remaining_pending` count.
    pub fn record_tool_outcome(
        &mut self,
        name: &str,
        args: &serde_json::Value,
        ok: bool,
        remaining_pending: Option<usize>,
    ) {
        let synthetic = remaining_pending.map(|rem| serde_json::json!({ "remaining_pending": rem }));
        self.record_tool_outcome_with_result(name, args, ok, synthetic.as_ref());
    }

    /// Evaluates Section 6 Stop Conditions for Recon phases before accepting a
    /// final text response. Allows stopping immediately when the agent reports a
    /// genuine dead-end (click-crawl, login/OTP/CAPTCHA, empty proxy,
    /// or scope expansion), and otherwise nudges completion of missing Stage 1–6 steps.
    #[must_use]
    pub fn evaluate_recon_stop_gate(&self, assistant_text: &str) -> Option<String> {
        if !self.phase.is_recon() {
            return None;
        }
        let missing = self.recon.missing_stop_conditions();
        if missing.is_empty() {
            return None;
        }
        let lower = assistant_text.to_ascii_lowercase();
        let reports_dead_end = [
            "click-crawl",
            "click crawl",
            "buntu",
            "captcha",
            "otp",
            "login manual",
            "manual login",
            "out of scope",
            "di luar scope",
            "perluasan scope",
            "scope expansion",
            "no proxy traffic",
            "tidak ada traffic",
            "proxy kosong",
            "empty proxy",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
        if reports_dead_end {
            return None;
        }
        let mut msg = String::from(
            "Recon Stop Condition (Stage 1-6) is incomplete. Do NOT stop early while autonomous steps remain:\n",
        );
        for item in missing {
            msg.push_str("- ");
            msg.push_str(item);
            msg.push('\n');
        }
        msg.push_str(
            "Complete the remaining stages now, OR if truly blocked (empty proxy / needs click-crawl / login / scope expansion), state the exact blocker and next user action clearly.",
        );
        Some(msg)
    }

    /// Evaluates Section 8 Stop Conditions for `OrchestratorPhase::Testing` before
    /// accepting a final text response. Allows stopping on genuine dead-ends
    /// (click-crawl, second account / comparison context, OTP/CAPTCHA,
    /// scope expansion), and otherwise nudges settlement of any hanging cell and
    /// final `read_memory(action="coverage")`.
    #[must_use]
    pub fn evaluate_testing_stop_gate(&self, assistant_text: &str) -> Option<String> {
        if self.phase != OrchestratorPhase::Testing {
            return None;
        }
        let missing = self
            .testing
            .missing_stop_conditions(self.pending_record_test.as_deref());
        if missing.is_empty() {
            return None;
        }
        let lower = assistant_text.to_ascii_lowercase();
        let reports_dead_end = [
            "click-crawl",
            "click crawl",
            "buntu",
            "second account",
            "akun kedua",
            "konteks pembanding",
            "comparison context",
            "captcha",
            "otp",
            "manual login",
            "login manual",
            "out of scope",
            "di luar scope",
            "perluasan scope",
            "scope expansion",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
        if reports_dead_end && self.testing.active_testing_cell.is_none() && self.pending_record_test.is_none() {
            return None;
        }
        let mut msg = String::from(
            "Testing Stop Condition (Section 8) is incomplete before finishing:\n",
        );
        for item in missing {
            msg.push_str("- ");
            msg.push_str(&item);
            msg.push('\n');
        }
        msg.push_str(
            "Settle any hanging cell with `save_memory(action=\"record_test\", status=\"vuln|refuted|skipped\", ...)` (use `skipped` if blocked on user input) and run final `read_memory(action=\"coverage\")`.",
        );
        Some(msg)
    }

    pub fn advance_round(&mut self) -> Result<(), DeadEndReason> {
        if self.phase == OrchestratorPhase::Full {
            return Ok(());
        }
        self.total_rounds = self.total_rounds.saturating_add(1);
        if self.total_rounds > self.max_total_rounds {
            return Err(DeadEndReason::GuardLimitReached {
                guard: format!("max_total_rounds ({})", self.max_total_rounds),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_allowlists_match_recon_docs_and_guards_enforce_settlement() {
        let all = super::super::tools::all_tool_specs();
        let passive = filter_tools_for_phase(OrchestratorPhase::ReconPassive, all);
        let with_fetch = filter_tools_for_phase(OrchestratorPhase::ReconWithFetch, all);
        let testing = filter_tools_for_phase(OrchestratorPhase::Testing, all);
        let expansion = filter_tools_for_phase(OrchestratorPhase::DiscoveryExpansion, all);
        assert_eq!(passive.len(), 23);
        assert_eq!(with_fetch.len(), 24);
        assert_eq!(testing.len(), all.len());
        assert_eq!(expansion.len(), 33);
        assert!(OrchestratorPhase::ReconPassive.allows_tool("create_goal"));
        assert!(OrchestratorPhase::ReconPassive.allows_tool("create_sub_goals"));
        assert!(OrchestratorPhase::ReconPassive.allows_tool("finish_sub_goal"));
        assert!(OrchestratorPhase::ReconPassive.allows_tool("finish_goal"));
        for phase in OrchestratorPhase::ALL {
            let phase_specs = filter_tools_for_phase(phase, all);
            super::super::tools::validate_tool_registry(&phase_specs)
                .unwrap_or_else(|errs| panic!("invalid registry for {phase:?}: {errs:?}"));
        }
        assert!(OrchestratorPhase::ReconPassive.allows_tool("read_skill"));
        assert!(OrchestratorPhase::ReconPassive.allows_tool("propose_skill"));
        assert!(!OrchestratorPhase::ReconPassive.allows_tool("fetch_web_assets"));
        assert!(!OrchestratorPhase::ReconWithFetch.allows_tool("send_repeater_http"));
        assert!(!OrchestratorPhase::ReconWithFetch.allows_tool("start_intruder"));
        assert!(OrchestratorPhase::DiscoveryExpansion.allows_tool("start_intruder"));
        assert!(!OrchestratorPhase::DiscoveryExpansion.allows_tool("send_repeater_http"));

        let mut g = PhaseLoopGuard::new(OrchestratorPhase::ReconPassive);
        assert!(g.check_tool_call("send_repeater_http", "{}").is_err());
        assert!(g.check_tool_call("search_http_proxy", r#"{"query":"api"}"#).is_ok());
        assert!(g.check_tool_call("search_http_proxy", r#"{"query":"api"}"#).is_err());
        // Scoped invalidation: save_web_memory invalidates web memory reads, NOT proxy searches.
        assert!(g.check_tool_call("read_web_memory", r#"{"target":"a.test","action":"stats"}"#).is_ok());
        assert!(g.check_tool_call("read_web_memory", r#"{"target":"a.test","action":"stats"}"#).is_err());
        g.record_tool_outcome("save_web_memory", &serde_json::json!({"action":"sync_history"}), true, None);
        assert!(g.check_tool_call("read_web_memory", r#"{"target":"a.test","action":"stats"}"#).is_ok());
        assert!(g.check_tool_call("search_http_proxy", r#"{"query":"api"}"#).is_err());

        let mut t = PhaseLoopGuard::new(OrchestratorPhase::Testing);
        t.record_tool_outcome(
            "send_repeater_http",
            &serde_json::json!({"id": 1}),
            true,
            None,
        );
        // Same-tab second probe (baseline vs variant) is allowed; third or different tab is blocked.
        assert!(t.check_tool_call("send_repeater_http", r#"{"id":1}"#).is_ok());
        t.record_tool_outcome(
            "send_repeater_http",
            &serde_json::json!({"id": 1}),
            true,
            None,
        );
        assert!(t.check_tool_call("send_repeater_http", r#"{"id":1}"#).is_err());
        assert!(t.check_tool_call("send_repeater_http", r#"{"id":2}"#).is_err());
        assert!(t.check_tool_call("set_http_to_repeater", r#"{"id":5}"#).is_err());
        // Locking with status="testing" does NOT settle the cell.
        t.record_tool_outcome(
            "save_memory",
            &serde_json::json!({"action":"record_test","status":"testing"}),
            true,
            None,
        );
        assert!(t.check_tool_call("send_repeater_http", r#"{"id":2}"#).is_err());
        // Final verdict settles the cell.
        t.record_tool_outcome(
            "save_memory",
            &serde_json::json!({"action":"record_test","status":"refuted"}),
            true,
            None,
        );
        assert!(t.check_tool_call("send_repeater_http", r#"{"id":2}"#).is_ok());
    }

    #[test]
    fn phase_loop_guard_enforces_fetch_convergence_bootloader_expansion_errors_and_rounds() {
        // Fetch convergence & no-progress stop (even when interleaved with passive reads!)
        let mut f = PhaseLoopGuard::new(OrchestratorPhase::ReconWithFetch);
        assert!(f.check_tool_call("fetch_web_assets", r#"{"target":"a.test"}"#).is_ok());
        f.record_tool_outcome("fetch_web_assets", &serde_json::json!({"target":"a.test"}), true, Some(4));
        f.record_tool_outcome("fetch_web_assets", &serde_json::json!({"target":"a.test"}), true, Some(4));
        f.record_tool_outcome("read_web_memory", &serde_json::json!({"target":"a.test","action":"stats"}), true, None);
        f.record_tool_outcome("fetch_web_assets", &serde_json::json!({"target":"a.test"}), true, Some(4));
        assert!(f.check_tool_call("fetch_web_assets", r#"{"target":"a.test"}"#).is_err());

        // Dry-run fetch_web_assets must NOT poison seen_js_urls or fetch_exhausted.
        let mut d = PhaseLoopGuard::new(OrchestratorPhase::ReconWithFetch);
        let dry_u = r#"{"target":"a.test","dry_run":true,"urls":["https://a.test/chunk.js#v1"]}"#;
        assert!(d.check_tool_call("fetch_web_assets", dry_u).is_ok());
        d.record_tool_outcome("fetch_web_assets", &serde_json::from_str(dry_u).unwrap(), true, Some(0));
        let real_u = r#"{"target":"a.test","urls":["https://a.test/chunk.js#v2"]}"#;
        assert!(d.check_tool_call("fetch_web_assets", real_u).is_ok());
        d.record_tool_outcome("fetch_web_assets", &serde_json::from_str(real_u).unwrap(), true, Some(0));
        // Fragment-normalized duplicate is blocked on second real fetch.
        assert!(d.check_tool_call("fetch_web_assets", r#"{"target":"a.test","urls":["https://a.test/chunk.js#v3"]}"#).is_err());

        // sync_index must NOT reset fetch_exhausted, whereas sync_history may.
        let mut f2 = PhaseLoopGuard::new(OrchestratorPhase::ReconWithFetch);
        f2.record_tool_outcome("fetch_web_assets", &serde_json::json!({"target":"a.test"}), true, Some(0));
        assert!(f2.check_tool_call("fetch_web_assets", r#"{"target":"a.test"}"#).is_err());
        f2.record_tool_outcome("save_web_memory", &serde_json::json!({"action":"sync_index"}), true, None);
        assert!(f2.check_tool_call("fetch_web_assets", r#"{"target":"a.test"}"#).is_err());
        f2.record_tool_outcome("save_web_memory", &serde_json::json!({"action":"sync_history"}), true, None);
        assert!(f2.check_tool_call("fetch_web_assets", r#"{"target":"a.test"}"#).is_ok());

        // Bootloader explicit urls cap + seen_js_urls dedup
        let mut b = PhaseLoopGuard::new(OrchestratorPhase::ReconWithFetch);
        b.max_bootloader_passes = 2;
        let u1 = r#"{"target":"a.test","urls":["https://a.test/1.js"]}"#;
        assert!(b.check_tool_call("fetch_web_assets", u1).is_ok());
        b.record_tool_outcome("fetch_web_assets", &serde_json::from_str(u1).unwrap(), true, None);
        // Same URL rejected as duplicate
        assert!(b.check_tool_call("fetch_web_assets", u1).is_err());
        let u2 = r#"{"target":"a.test","urls":["https://a.test/2.js"]}"#;
        assert!(b.check_tool_call("fetch_web_assets", u2).is_ok());
        b.record_tool_outcome("fetch_web_assets", &serde_json::from_str(u2).unwrap(), true, None);
        let u3 = r#"{"target":"a.test","urls":["https://a.test/3.js"]}"#;
        assert!(b.check_tool_call("fetch_web_assets", u3).is_err());

        // DiscoveryExpansion max_expansion_rounds
        let mut e = PhaseLoopGuard::new(OrchestratorPhase::DiscoveryExpansion);
        e.max_expansion_rounds = 1;
        assert!(e.check_tool_call("start_intruder", r#"{"id":1}"#).is_ok());
        e.record_tool_outcome("start_intruder", &serde_json::json!({"id":1}), true, None);
        assert!(e.check_tool_call("start_intruder", r#"{"id":1}"#).is_err());

        // Transient failure allows retry up to max_retries_per_tool, then RepeatedErrors
        let mut r = PhaseLoopGuard::new(OrchestratorPhase::ReconPassive);
        let q = r#"{"query":"orders"}"#;
        assert!(r.check_tool_call("search_http_proxy", q).is_ok());
        r.record_tool_outcome("search_http_proxy", &serde_json::from_str(q).unwrap(), false, None);
        // Retry allowed because failed call was evicted from seen_calls
        assert!(r.check_tool_call("search_http_proxy", q).is_ok());
        r.record_tool_outcome("search_http_proxy", &serde_json::from_str(q).unwrap(), false, None);
        assert!(r.check_tool_call("search_http_proxy", q).is_ok());
        r.record_tool_outcome("search_http_proxy", &serde_json::from_str(q).unwrap(), false, None);
        assert!(matches!(
            r.check_tool_call("search_http_proxy", q),
            Err(DeadEndReason::RepeatedErrors { .. })
        ));

        // Canonical JSON dedup regardless of key order & reset_turn_dedup
        let mut c = PhaseLoopGuard::new(OrchestratorPhase::ReconPassive);
        assert!(c.check_tool_call("read_memory", r#"{"a":1,"b":2}"#).is_ok());
        assert!(c.check_tool_call("read_memory", r#"{"b":2,"a":1}"#).is_err());
        c.reset_turn_dedup();
        assert!(c.check_tool_call("read_memory", r#"{"a":1,"b":2}"#).is_ok());

        // advance_round enforces max_total_rounds and set_phase resets counters
        c.max_total_rounds = 2;
        assert!(c.advance_round().is_ok());
        assert!(c.advance_round().is_ok());
        assert!(c.advance_round().is_err());
        c.set_phase(OrchestratorPhase::Testing);
        assert_eq!(c.total_rounds, 0);
        assert!(c.advance_round().is_ok());
    }

    #[test]
    fn recon_stage_state_machine_pagination_and_section6_stop_gate() {
        let mut g = PhaseLoopGuard::new(OrchestratorPhase::ReconWithFetch);
        assert_eq!(g.recon.execution_status(), ExecutionStatus::Ready);
        // Premature stop without dead-end explanation must be nudged.
        let nudge = g
            .evaluate_recon_stop_gate("Here is a quick summary.")
            .expect("incomplete Recon must trigger stop-gate nudge");
        assert!(nudge.contains("Stage 1"));
        assert!(nudge.contains("Stage 6"));
        // Genuine dead-end ("buntu" / click-crawl) is allowed to pause and ask user.
        assert!(
            g.evaluate_recon_stop_gate("Buntu: proxy kosong, butuh click-crawl di browser.")
                .is_none()
        );

        // Immediate fetch convergence stop when remaining_pending does not decrease (Section 3.A).
        assert!(g.check_tool_call("fetch_web_assets", r#"{"target":"a.test"}"#).is_ok());
        g.record_tool_outcome_with_result(
            "fetch_web_assets",
            &serde_json::json!({"target":"a.test"}),
            true,
            Some(&serde_json::json!({"remaining_pending": 5})),
        );
        assert!(g.check_tool_call("fetch_web_assets", r#"{"target":"a.test"}"#).is_ok());
        g.record_tool_outcome_with_result(
            "fetch_web_assets",
            &serde_json::json!({"target":"a.test"}),
            true,
            Some(&serde_json::json!({"remaining_pending": 5})),
        );
        assert!(
            g.check_tool_call("fetch_web_assets", r#"{"target":"a.test"}"#).is_err(),
            "non-decreasing remaining_pending must halt fetch_web_assets immediately"
        );

        // Pagination convergence: has_more=false stops further pages; max_pages_per_query caps paging.
        let mut p = PhaseLoopGuard::new(OrchestratorPhase::ReconPassive);
        p.max_pages_per_query = 2;
        assert!(p.check_tool_call("search_http_proxy", r#"{"query":"api","offset":0,"limit":10}"#).is_ok());
        p.record_tool_outcome_with_result(
            "search_http_proxy",
            &serde_json::json!({"query":"api","offset":0,"limit":10}),
            true,
            Some(&serde_json::json!({"items":[],"has_more":false})),
        );
        assert!(
            p.check_tool_call("search_http_proxy", r#"{"query":"api","offset":10,"limit":10}"#).is_err(),
            "offset > 0 must stop once has_more == false"
        );

        // Full Stage 1 -> 6 progression + stale index 1x resync requirement.
        let mut r = PhaseLoopGuard::new(OrchestratorPhase::ReconPassive);
        r.record_tool_outcome_with_result("find_memory", &serde_json::json!({}), true, None);
        r.record_tool_outcome_with_result("read_memory", &serde_json::json!({"action":"outline"}), true, None);
        r.record_tool_outcome_with_result("find_web_memory", &serde_json::json!({}), true, None);
        assert_eq!(r.recon.current_stage, ReconStage::Stage2ProxyInventory);

        r.record_tool_outcome_with_result("search_http_proxy", &serde_json::json!({"query":"a.test"}), true, None);
        assert_eq!(r.recon.current_stage, ReconStage::Stage3WebMemorySync);

        r.record_tool_outcome_with_result(
            "save_web_memory",
            &serde_json::json!({"target":"a.test","action":"sync_history","extract_js":true}),
            true,
            None,
        );
        r.record_tool_outcome_with_result(
            "save_web_memory",
            &serde_json::json!({"target":"a.test","action":"sync_index"}),
            true,
            None,
        );
        assert_eq!(r.recon.current_stage, ReconStage::Stage4StaticJsMapping);

        r.record_tool_outcome_with_result(
            "read_web_memory",
            &serde_json::json!({"target":"a.test","action":"extract"}),
            true,
            None,
        );
        assert_eq!(r.recon.current_stage, ReconStage::Stage5PersistTargetMap);

        r.record_tool_outcome_with_result(
            "save_memory",
            &serde_json::json!({"target":"a.test","action":"add_fact"}),
            true,
            None,
        );
        assert_eq!(r.recon.current_stage, ReconStage::Stage6VerificationHandoff);
        assert_eq!(r.recon.execution_status(), ExecutionStatus::Verifying);

        r.record_tool_outcome_with_result(
            "read_memory",
            &serde_json::json!({"target":"a.test","action":"coverage"}),
            true,
            None,
        );
        // Stale web index triggers 1x re-sync nudge!
        r.record_tool_outcome_with_result(
            "read_web_memory",
            &serde_json::json!({"target":"a.test","action":"coverage"}),
            true,
            Some(&serde_json::json!({"freshness":"stale"})),
        );
        assert!(
            r.evaluate_recon_stop_gate("Recon complete.")
                .is_some_and(|m| m.contains("stale/missing"))
        );
        // Re-sync once + fresh coverage completes Section 6 Stop Condition.
        r.record_tool_outcome_with_result(
            "save_web_memory",
            &serde_json::json!({"target":"a.test","action":"sync_index"}),
            true,
            None,
        );
        r.record_tool_outcome_with_result(
            "read_web_memory",
            &serde_json::json!({"target":"a.test","action":"coverage"}),
            true,
            Some(&serde_json::json!({"freshness":"fresh"})),
        );
        assert!(r.recon.is_complete());
        assert_eq!(r.recon.execution_status(), ExecutionStatus::Completed);
        assert!(r.evaluate_recon_stop_gate("Recon complete.").is_none());

        // Per-stage round cap: Stage 1 max is 4 calls.
        let mut s_cap = PhaseLoopGuard::new(OrchestratorPhase::ReconPassive);
        for i in 0..4 {
            let args = format!(r#"{{"query":"q{i}"}}"#);
            assert!(s_cap.check_tool_call("find_memory", &args).is_ok());
            s_cap.record_tool_outcome_with_result(
                "find_memory",
                &serde_json::json!({"query": format!("q{i}")}),
                true,
                None,
            );
        }
        assert!(
            s_cap
                .check_tool_call("find_memory", r#"{"query":"q5"}"#)
                .is_err(),
            "Stage 1 must stop at max_rounds_per_stage (4)"
        );
    }

    #[test]
    fn testing_loop_guards_enforce_cell_caps_locking_and_section8_stop_gate() {
        let mut g = PhaseLoopGuard::new(OrchestratorPhase::Testing);
        g.testing.max_cells_per_run = 2;
        g.testing.max_rounds_per_cell = 3;
        assert_eq!(g.testing.execution_status(None), ExecutionStatus::Ready);

        // 1. Initial coverage check + lock cell #1 in status="testing".
        g.record_tool_outcome_with_result(
            "read_memory",
            &serde_json::json!({"target":"a.test","action":"coverage"}),
            true,
            None,
        );
        let lock1 = serde_json::json!({
            "target":"a.test",
            "action":"record_test",
            "method":"POST",
            "path":"/api/orders",
            "bug_class":"idor_bola",
            "status":"testing"
        });
        assert!(g.check_tool_call("save_memory", &lock1.to_string()).is_ok());
        g.record_tool_outcome_with_result("save_memory", &lock1, true, None);
        assert_eq!(
            g.testing.active_testing_cell.as_deref(),
            Some("POST /api/orders [idor_bola]")
        );

        // Locking a DIFFERENT cell while cell #1 is still in `testing` must be blocked.
        let lock2 = serde_json::json!({
            "target":"a.test",
            "action":"record_test",
            "method":"GET",
            "path":"/api/users",
            "bug_class":"idor_bola",
            "status":"testing"
        });
        assert!(g.check_tool_call("save_memory", &lock2.to_string()).is_err());

        // Trying to finish while a cell is still hanging in `testing` triggers Section 8 stop-gate.
        assert!(
            g.evaluate_testing_stop_gate("Stopping now.")
                .is_some_and(|m| m.contains("POST /api/orders [idor_bola]"))
        );

        // Enforcing max_rounds_per_cell (3): 3 non-memory tool calls hit cap, forcing settlement.
        for step in 1..=3 {
            g.record_tool_outcome_with_result(
                "edit_repeater_request",
                &serde_json::json!({"id":1,"step":step}),
                true,
                None,
            );
        }
        assert!(
            g.check_tool_call("edit_repeater_request", r#"{"id":1,"step":4}"#)
                .is_err(),
            "must block further probes once max_rounds_per_cell is reached"
        );
        // save_memory(record_test) is still allowed to settle the cell.
        let settle1 = serde_json::json!({
            "target":"a.test",
            "action":"record_test",
            "method":"POST",
            "path":"/api/orders",
            "bug_class":"idor_bola",
            "status":"refuted",
            "notes":"403 returned for other user"
        });
        assert!(g.check_tool_call("save_memory", &settle1.to_string()).is_ok());
        g.record_tool_outcome_with_result("save_memory", &settle1, true, None);
        assert_eq!(g.testing.cells_settled, 1);
        assert_eq!(g.testing.refuted_count, 1);
        assert!(g.testing.active_testing_cell.is_none());

        // Section 8 requires final read_memory(action="coverage") after settling tests.
        assert!(
            g.evaluate_testing_stop_gate("All done.")
                .is_some_and(|m| m.contains("read_memory(action=\"coverage\")"))
        );
        // Dead-end message without hanging cell is allowed cleanly.
        assert!(
            g.evaluate_testing_stop_gate("Buntu: butuh akun kedua untuk uji IDOR.")
                .is_none()
        );

        // Settle cell #2 to hit max_cells_per_run (2).
        let settle2 = serde_json::json!({
            "target":"a.test",
            "action":"record_test",
            "method":"POST",
            "path":"/graphql#mutation:updateOrder",
            "bug_class":"price_manipulation",
            "status":"vuln",
            "evidence_ref":"hist#42",
            "notes":"negative price accepted"
        });
        g.record_tool_outcome_with_result("save_memory", &settle2, true, None);
        assert_eq!(g.testing.cells_settled, 2);
        assert_eq!(g.testing.vuln_count, 1);
        assert!(
            g.check_tool_call("set_http_to_repeater", r#"{"id":1}"#)
                .is_err(),
            "must cap new cells at max_cells_per_run"
        );

        // Final coverage check marks Completed and clears stop-gate.
        g.record_tool_outcome_with_result(
            "read_memory",
            &serde_json::json!({"target":"a.test","action":"coverage"}),
            true,
            None,
        );
        assert_eq!(g.testing.execution_status(None), ExecutionStatus::Completed);
        assert!(g.evaluate_testing_stop_gate("Final coverage summary.").is_none());
    }

    #[test]
    fn max_escalations_zero_never_jumps_easy_to_complex() {
        let cfg = ProviderOrchestratorConfig {
            max_escalations: 0,
            ..Default::default()
        };
        let catalog = vec!["alpha-mini".to_owned(), "alpha-pro".to_owned()];
        let base = classify_base_complexity(false, false, 120);
        assert_eq!(base, TaskComplexity::Easy);

        let resolved = resolve_for_task(
            &cfg,
            Provider::OpenAI,
            Format::Responses,
            "alpha-mini",
            &catalog,
            ModelRole::Easy,
            base,
            3,
        );
        assert_eq!(resolved.complexity, TaskComplexity::Easy);
        assert_eq!(resolved.role, ModelRole::Easy);
        assert_eq!(resolved.model, "alpha-mini");
        assert_eq!(resolved.escalated_steps, 0);
    }

    #[test]
    fn auto_classify_false_respects_default_complexity_while_role_preview_stays_independent() {
        let mut cfg = ProviderOrchestratorConfig {
            auto_classify: false,
            default_complexity: TaskComplexity::Easy,
            max_escalations: 0,
            ..Default::default()
        };
        cfg.easy.model = Some("locked-easy".into());
        cfg.complex.model = Some("locked-complex".into());
        let catalog = vec!["locked-easy".to_owned(), "locked-complex".to_owned()];

        let exec_resolved = resolve_for_task(
            &cfg,
            Provider::OpenAI,
            Format::Responses,
            "locked-complex",
            &catalog,
            ModelRole::Complex,
            TaskComplexity::Complex,
            0,
        );
        assert_eq!(exec_resolved.role, ModelRole::Easy);
        assert_eq!(exec_resolved.model, "locked-easy");

        // Role preview shows Complex's OWN assignment, NOT Easy!
        let preview_complex = resolve_role_preview(
            &cfg,
            Provider::OpenAI,
            Format::Responses,
            "locked-easy",
            &catalog,
            ModelRole::Complex,
        );
        assert_eq!(preview_complex.role, ModelRole::Complex);
        assert_eq!(preview_complex.model, "locked-complex");
    }

    #[test]
    fn free_pricing_is_distinct_from_unknown_and_complex_never_picks_by_highest_price() {
        let mut cfg = ProviderOrchestratorConfig::default();
        cfg.model_pricing
            .insert("free-local".into(), ModelPricing::manual(0.0, 0.0, 100));
        cfg.model_pricing
            .insert("expensive-plain".into(), ModelPricing::manual(50.0, 100.0, 100));
        assert!(cfg.pricing_for("free-local").is_some());
        assert!(cfg.pricing_for("free-local").unwrap().format_rate().contains("Free"));
        assert!(cfg.pricing_for("unpriced").is_none());

        let catalog = vec!["free-local".to_owned(), "expensive-plain".to_owned()];
        // Easy chooses lowest known rate (Free $0.00).
        let easy = resolve_for_task(
            &cfg,
            Provider::OpenAI,
            Format::Responses,
            "expensive-plain",
            &catalog,
            ModelRole::Easy,
            TaskComplexity::Easy,
            0,
        );
        assert_eq!(easy.model, "free-local");
        assert_eq!(easy.reason, "Lowest known rate · 2/2 models priced");
        let partial = resolve_role_preview(
            &cfg,
            Provider::OpenAI,
            Format::Responses,
            "unpriced",
            &["free-local".into(), "unpriced".into(), "other".into()],
            ModelRole::Easy,
        );
        assert_eq!(partial.reason, "Lowest known rate · 1/3 models priced");

        // Complex must NOT force "expensive-plain" merely because it costs more!
        let complex = resolve_for_task(
            &cfg,
            Provider::OpenAI,
            Format::Responses,
            "free-local",
            &catalog,
            ModelRole::Complex,
            TaskComplexity::Complex,
            0,
        );
        assert_eq!(complex.model, "free-local");
        assert!(!complex.reason.contains("highest"));
    }

    #[test]
    fn reasoning_capability_reports_unknown_for_unconfirmed_responses_models_and_respects_levels() {
        let mut overrides = BTreeMap::new();
        // Arbitrary Responses model is NOT blindly assumed Supported anymore.
        let unconfirmed =
            model_reasoning_capability(Provider::OpenAI, Format::Responses, "custom-gpt-x", &overrides);
        assert_eq!(unconfirmed.support, ReasoningSupport::Unknown);

        // Explicit level subset override restricts dropdown options.
        overrides.insert(
            "custom-gpt-x".into(),
            ReasoningOverride::Levels(vec![ReasoningEffort::Low, ReasoningEffort::Medium]),
        );
        let limited =
            model_reasoning_capability(Provider::OpenAI, Format::Responses, "custom-gpt-x", &overrides);
        assert_eq!(limited.support, ReasoningSupport::Supported);
        assert_eq!(
            limited.dropdown_options(),
            vec![ReasoningEffort::Auto, ReasoningEffort::Low, ReasoningEffort::Medium]
        );
        assert!(!limited.supports_level(ReasoningEffort::Max));
        let mut cfg = ProviderOrchestratorConfig::default();
        cfg.reasoning_overrides = overrides.clone();
        cfg.easy.model = Some("custom-gpt-x".into());
        cfg.easy.reasoning = ReasoningEffort::Max;
        let preview = |cfg: &ProviderOrchestratorConfig| {
            resolve_role_preview(
                cfg,
                Provider::OpenAI,
                Format::Responses,
                "",
                &[],
                ModelRole::Easy,
            )
        };
        let omitted = preview(&cfg);
        assert_eq!(omitted.reasoning, ReasoningEffort::Max);
        assert_eq!(omitted.effective_reasoning, None);
        assert!(omitted.manual_reasoning_omitted());
        assert_eq!(omitted.reasoning_badge(), "Provider default");
        cfg.easy.reasoning = ReasoningEffort::Low;
        let supported = preview(&cfg);
        assert!(!supported.manual_reasoning_omitted());
        assert_eq!(supported.effective_reasoning, Some(ReasoningEffort::Low));
        cfg.easy.reasoning = ReasoningEffort::Auto;
        assert!(!preview(&cfg).manual_reasoning_omitted());

        assert_eq!(
            model_reasoning_capability(Provider::Anthropic, Format::Messages, "claude-x", &overrides)
                .support,
            ReasoningSupport::Unsupported
        );
        assert_eq!(
            model_reasoning_capability(Provider::Codex, Format::Chat, "codex-x", &overrides).support,
            ReasoningSupport::Unsupported
        );
    }

    #[test]
    fn custom_api_endpoints_are_isolated_without_exposing_credentials() {
        let k1 = storage_key(
            Provider::Custom,
            "https://one.example/v1/chat/completions?token=secret1",
        );
        let k2 = storage_key(
            Provider::Custom,
            "https://two.example/v1/chat/completions?token=secret1",
        );
        let k1_same = storage_key(
            Provider::Custom,
            "https://one.example/v1/chat/completions?token=different",
        );
        assert_ne!(k1, k2);
        assert_eq!(k1, k1_same);
        assert!(!k1.contains("secret1"));
        assert_eq!(storage_key(Provider::Custom, &k1), k1);
    }

    #[test]
    fn store_persists_per_provider_and_resets_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("orchestrator.json");
        let mut store = OrchestratorStore::default();
        let mut openai = ProviderOrchestratorConfig::default();
        openai.orchestrator.model = Some("model-o".into());
        openai.orchestrator.reasoning = ReasoningEffort::High;
        store.set(Provider::OpenAI, openai);

        let mut custom = ProviderOrchestratorConfig::default();
        custom.complex.model = Some("model-c".into());
        custom.model_pricing
            .insert("model-c".into(), ModelPricing::manual(0.5, 1.5, 42));
        store.set_for(Provider::Custom, "https://c.example/v1/chat/completions", custom);
        store.save(&path).unwrap();

        let loaded = OrchestratorStore::load(&path).unwrap();
        assert_eq!(
            loaded.get(Provider::OpenAI).orchestrator.model.as_deref(),
            Some("model-o")
        );
        assert_eq!(
            loaded
                .get_for(Provider::Custom, "https://c.example/v1/chat/completions")
                .complex
                .model
                .as_deref(),
            Some("model-c")
        );
        assert_eq!(loaded.custom_keys().len(), 1);
    }

    #[test]
    fn formatting_helpers_and_wire_body() {
        use crate::agents::{Turn, providers::Call};

        assert_eq!(format_elapsed(154), "02:34");
        assert_eq!(format_elapsed(3665), "01:01:05");
        assert_eq!(progress_bar(60, 10), "██████░░░░");
        assert_eq!(format_tokens(12_450), "12,450");
        assert_eq!(ExecutionStatus::Ready.label(), "Ready — press Send");

        let turns = [Turn {
            role: "user",
            content: "hello",
        }];
        let mut openai = Provider::OpenAI.profile();
        openai.model = "test-model".into();
        openai.reasoning_effort = Some(ReasoningEffort::High);
        let call = Call::chat(&openai, &turns).unwrap();
        let body: serde_json::Value = serde_json::from_str(call.body_for_test()).unwrap();
        assert_eq!(body["reasoning"]["effort"], "high");

        openai.reasoning_effort = Some(ReasoningEffort::Auto);
        let auto_call = Call::chat(&openai, &turns).unwrap();
        let auto_body: serde_json::Value = serde_json::from_str(auto_call.body_for_test()).unwrap();
        assert!(auto_body.get("reasoning").is_none());

        let mut deepseek = Provider::DeepSeek.profile();
        deepseek.model = "test-chat".into();
        deepseek.reasoning_effort = Some(ReasoningEffort::Low);
        let ds_call = Call::chat(&deepseek, &turns).unwrap();
        let ds_body: serde_json::Value = serde_json::from_str(ds_call.body_for_test()).unwrap();
        assert_eq!(ds_body["reasoning_effort"], "low");

        let mut anthropic = Provider::Anthropic.profile();
        anthropic.model = "test-msg".into();
        anthropic.reasoning_effort = Some(ReasoningEffort::Max);
        let msg_call = Call::chat(&anthropic, &turns).unwrap();
        let msg_body: serde_json::Value = serde_json::from_str(msg_call.body_for_test()).unwrap();
        assert!(msg_body.get("reasoning_effort").is_none());
        assert!(msg_body.get("reasoning").is_none());
    }
}
