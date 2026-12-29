//! Model provider contracts, bindings, usage accounting and error taxonomy.

use std::{future::Future, pin::Pin};

use falak_flow::{DataClassification, ErrorClass, StepError};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

/// Future returned by a [`ModelProvider`].
pub type ModelFuture<'a> =
    Pin<Box<dyn Future<Output = Result<InferenceResponse, ModelError>> + Send + 'a>>;

/// Deployment-pinned binding resolving a logical task name to an approved model endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelBinding {
    pub name: String,
    pub capability: String,
    pub provider: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub region: String,
    pub max_output_tokens: u32,
    pub input_price_microcents_per_1k: u64,
    pub output_price_microcents_per_1k: u64,
    pub allowed_classifications: Vec<DataClassification>,
    #[serde(default)]
    pub allow_private_endpoint: bool,
    pub prompt_revision: String,
    #[serde(default)]
    pub max_response_bytes: Option<usize>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_retries: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_regions: Vec<String>,
}

impl ModelBinding {
    /// Conservative upper bound (in microcents) for a request with `prompt_tokens_est` input tokens.
    pub fn estimate_upper_cost_microcents(&self, input_json: &JsonValue, max_out: u32) -> u64 {
        let input_bytes = serde_json::to_vec(input_json).map_or(0, |b| b.len());
        // Conservative ~3 bytes/token estimate + 64 overhead tokens.
        let prompt_tokens = (input_bytes as u64).div_ceil(3).saturating_add(64);
        let out_tokens = u64::from(max_out.min(self.max_output_tokens));
        let in_cost = prompt_tokens
            .saturating_mul(self.input_price_microcents_per_1k)
            .div_ceil(1_000);
        let out_cost = out_tokens
            .saturating_mul(self.output_price_microcents_per_1k)
            .div_ceil(1_000);
        in_cost.saturating_add(out_cost)
    }

    pub fn allows_classification(&self, c: DataClassification) -> bool {
        self.allowed_classifications.contains(&c)
    }
}

/// Request sent through [`crate::gateway::ModelGateway`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceRequest {
    pub binding: String,
    pub prompt_revision: String,
    pub system_prompt: String,
    pub input: JsonValue,
    #[serde(default)]
    pub required_output_fields: Vec<String>,
    pub classification: DataClassification,
    pub max_output_tokens: u32,
    pub timeout_ms: u64,
    pub request_key: String,
}

/// Token and cost report returned by a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageReport {
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub estimated_cost_microcents: u64,
    pub cost_estimated: bool,
    pub actual_model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_request_id: Option<String>,
}

/// Structured output returned by a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceResponse {
    pub output: JsonValue,
    pub usage: UsageReport,
}

/// Errors produced by model bindings, egress checks, budgets or providers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    PolicyDenied(String),
    BudgetExhausted(String),
    EgressDenied(String),
    InvalidOutput(String),
    Temporary(String),
    Uncertain(String),
    MissingBinding(String),
}

impl ModelError {
    pub fn to_step_error(&self) -> StepError {
        match self {
            Self::PolicyDenied(m) => StepError::new(ErrorClass::AccessDenied, "model_policy", m),
            Self::BudgetExhausted(m) => {
                StepError::new(ErrorClass::BudgetExhausted, "budget_exhausted", m)
            }
            Self::EgressDenied(m) => StepError::new(ErrorClass::AccessDenied, "egress_denied", m),
            Self::InvalidOutput(m) => {
                StepError::new(ErrorClass::InvalidInput, "invalid_model_output", m)
            }
            Self::Temporary(m) => StepError::new(ErrorClass::Temporary, "model_temporary", m),
            Self::Uncertain(m) => {
                StepError::new(ErrorClass::UncertainOutcome, "model_uncertain", m)
            }
            Self::MissingBinding(m) => {
                StepError::new(ErrorClass::MissingDependency, "missing_binding", m)
            }
        }
    }
}

impl std::fmt::Display for ModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PolicyDenied(m) => write!(f, "policy denied: {m}"),
            Self::BudgetExhausted(m) => write!(f, "budget exhausted: {m}"),
            Self::EgressDenied(m) => write!(f, "egress denied: {m}"),
            Self::InvalidOutput(m) => write!(f, "invalid model output: {m}"),
            Self::Temporary(m) => write!(f, "temporary model error: {m}"),
            Self::Uncertain(m) => write!(f, "uncertain model outcome: {m}"),
            Self::MissingBinding(m) => write!(f, "missing model binding: {m}"),
        }
    }
}

impl std::error::Error for ModelError {}

/// Narrow provider trait for structured JSON generation.
pub trait ModelProvider: Send + Sync {
    fn invoke<'a>(
        &'a self,
        binding: &'a ModelBinding,
        req: &'a InferenceRequest,
    ) -> ModelFuture<'a>;
}
