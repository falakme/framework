//! Offline deterministic model provider and replay log (zero network I/O).

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use falak_flow::plan::{canonical_json_bytes, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};

use crate::provider::{
    InferenceRequest, InferenceResponse, ModelBinding, ModelError, ModelFuture, ModelProvider,
    UsageReport,
};

/// One recorded model invocation for deterministic offline replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedCall {
    pub binding: String,
    pub input_digest: String,
    pub prompt_revision: String,
    pub response: InferenceResponse,
}

/// Thread-safe replay recording buffer.
#[derive(Debug, Clone, Default)]
pub struct ReplayLog {
    calls: Arc<Mutex<Vec<RecordedCall>>>,
}

impl ReplayLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(
        &self,
        binding: &str,
        input_digest: &str,
        prompt_revision: &str,
        response: InferenceResponse,
    ) {
        let mut guard = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        guard.push(RecordedCall {
            binding: binding.to_string(),
            input_digest: input_digest.to_string(),
            prompt_revision: prompt_revision.to_string(),
            response,
        });
    }

    pub fn snapshot(&self) -> Vec<RecordedCall> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn find(&self, binding: &str, input_digest: &str) -> Option<InferenceResponse> {
        let guard = self.calls.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .find(|c| c.binding == binding && c.input_digest == input_digest)
            .map(|c| c.response.clone())
    }
}

/// Compute canonical SHA-256 digest of a model request's input payload.
pub fn input_digest(input: &JsonValue) -> String {
    sha256_hex(&canonical_json_bytes(input))
}

/// Deterministic offline model provider. Never performs network calls.
#[derive(Clone, Default)]
pub struct FixtureProvider {
    exact: Arc<Mutex<BTreeMap<(String, String), InferenceResponse>>>,
    replay_log: Option<ReplayLog>,
}

impl FixtureProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a [`ReplayLog`] so calls are recorded for subsequent replay.
    pub fn with_replay_log(mut self, log: ReplayLog) -> Self {
        self.replay_log = Some(log);
        self
    }

    /// Register an exact fixture response for `(binding, input_digest)`.
    pub fn insert_exact(&self, binding: &str, input: &JsonValue, response: InferenceResponse) {
        let mut map = self.exact.lock().unwrap_or_else(|e| e.into_inner());
        map.insert((binding.to_string(), input_digest(input)), response);
    }

    fn default_classify(binding: &ModelBinding, req: &InferenceRequest) -> InferenceResponse {
        let text = req.input.to_string().to_ascii_lowercase();
        let (category, confidence_bps) =
            if text.contains("invoice") || text.contains("billing") || text.contains("refund") {
                ("billing", 9200_u64)
            } else if text.contains("crash") || text.contains("bug") || text.contains("error") {
                ("bug", 8900_u64)
            } else {
                ("general", 7500_u64)
            };
        let revision = req
            .input
            .get("revision")
            .and_then(JsonValue::as_u64)
            .unwrap_or(1);
        let output = json!({
            "category": category,
            "confidence_bps": confidence_bps,
            "source_revision": revision,
        });
        InferenceResponse {
            output,
            usage: UsageReport {
                prompt_tokens: 48,
                completion_tokens: 18,
                estimated_cost_microcents: binding.estimate_upper_cost_microcents(&req.input, 18),
                cost_estimated: false,
                actual_model: binding.model.clone(),
                provider_request_id: Some(format!("fixture-{}", req.request_key)),
            },
        }
    }
}

impl ModelProvider for FixtureProvider {
    fn invoke<'a>(
        &'a self,
        binding: &'a ModelBinding,
        req: &'a InferenceRequest,
    ) -> ModelFuture<'a> {
        let digest = input_digest(&req.input);
        let exact = {
            let map = self.exact.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&(binding.name.clone(), digest.clone())).cloned()
        };
        let response = exact.unwrap_or_else(|| Self::default_classify(binding, req));
        if let Some(log) = &self.replay_log {
            log.record(
                &binding.name,
                &digest,
                &req.prompt_revision,
                response.clone(),
            );
        }
        Box::pin(async move { Ok(response) })
    }
}

/// Strictly offline replay player. Fails loudly on any cache miss and performs zero I/O.
#[derive(Clone)]
pub struct ReplayPlayer {
    log: ReplayLog,
}

impl ReplayPlayer {
    pub fn new(log: ReplayLog) -> Self {
        Self { log }
    }
}

impl ModelProvider for ReplayPlayer {
    fn invoke<'a>(
        &'a self,
        binding: &'a ModelBinding,
        req: &'a InferenceRequest,
    ) -> ModelFuture<'a> {
        let digest = input_digest(&req.input);
        let found = self.log.find(&binding.name, &digest);
        Box::pin(async move {
            found.ok_or_else(|| {
                ModelError::MissingBinding(format!(
                    "no offline replay fixture recorded for binding `{}` input sha256:{digest}",
                    binding.name
                ))
            })
        })
    }
}
