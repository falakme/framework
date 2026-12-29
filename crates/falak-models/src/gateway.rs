//! Model gateway enforcing classification/region policy, multi-scope atomic budgets,
//! retries, policy-checked fallbacks, structured output validation and call provenance.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use falak_flow::plan::{canonical_json_bytes, sha256_hex};

use crate::{
    config::BudgetPolicy,
    provider::{InferenceRequest, InferenceResponse, ModelBinding, ModelError, ModelProvider},
};

/// Atomic budget accounting ledger shared across concurrent model calls.
pub trait BudgetLedger: Send + Sync {
    /// Atomically reserve up to `max_microcents` within `scope`.
    fn reserve(
        &self,
        scope: &str,
        reservation_id: &str,
        max_microcents: u64,
    ) -> Result<(), ModelError>;

    /// Atomically reserve with an explicit scope ceiling when supported by the ledger.
    fn reserve_with_cap(
        &self,
        scope: &str,
        reservation_id: &str,
        _cap_microcents: u64,
        max_microcents: u64,
    ) -> Result<(), ModelError> {
        self.reserve(scope, reservation_id, max_microcents)
    }

    /// Settle a prior reservation with measured usage (or keep reserved when `uncertain`).
    fn settle(
        &self,
        scope: &str,
        reservation_id: &str,
        actual_microcents: u64,
        uncertain: bool,
    ) -> Result<(), ModelError>;
}

/// Recorded model invocation metadata emitted to [`ModelCallSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelCallLogEntry {
    pub app: String,
    pub tenant: String,
    pub run_id: String,
    pub step_id: String,
    pub binding: String,
    pub provider: String,
    pub model: String,
    pub prompt_revision: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_microcents: u64,
    pub status: String,
    pub request_digest: String,
    pub response_json: String,
}

/// Durable sink receiving a provenance record for every model gateway attempt.
pub trait ModelCallSink: Send + Sync {
    fn record(&self, entry: ModelCallLogEntry);
}

/// Execution context for multi-scope budget enforcement and call provenance.
#[derive(Debug, Clone, Default)]
pub struct CallContext {
    pub app: String,
    pub tenant: String,
    pub workflow: String,
    pub run_id: String,
    pub step_id: String,
    pub date_utc: String,
    pub month_utc: String,
}

impl CallContext {
    /// Populate `date_utc` (`YYYY-MM-DD`) and `month_utc` (`YYYY-MM`) from epoch millis.
    pub fn with_now_ms(mut self, now_ms: i64) -> Self {
        let secs = now_ms.div_euclid(1_000);
        let days = secs.div_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        self.date_utc = format!("{y:04}-{m:02}-{d:02}");
        self.month_utc = format!("{y:04}-{m:02}");
        self
    }
}

/// Howard Hinnant civil-from-days algorithm (UTC, zero chrono dependency).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (y + i64::from(m <= 2), m, d)
}

#[derive(Debug, Default)]
struct ScopeState {
    cap_microcents: u64,
    spent_microcents: u64,
    reserved: BTreeMap<String, u64>,
}

/// Thread-safe in-memory [`BudgetLedger`] enforcing hard caps per scope.
#[derive(Debug, Clone, Default)]
pub struct InMemoryBudgetLedger {
    scopes: Arc<Mutex<BTreeMap<String, ScopeState>>>,
}

impl InMemoryBudgetLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_cap(&self, scope: impl Into<String>, cap_microcents: u64) {
        let mut map = self.scopes.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(scope.into()).or_default().cap_microcents = cap_microcents;
    }

    pub fn committed_microcents(&self, scope: &str) -> u64 {
        let map = self.scopes.lock().unwrap_or_else(|e| e.into_inner());
        map.get(scope).map_or(0, |s| {
            s.spent_microcents
                .saturating_add(s.reserved.values().copied().sum::<u64>())
        })
    }

    pub fn spent_microcents(&self, scope: &str) -> u64 {
        let map = self.scopes.lock().unwrap_or_else(|e| e.into_inner());
        map.get(scope).map_or(0, |s| s.spent_microcents)
    }
}

impl BudgetLedger for InMemoryBudgetLedger {
    fn reserve(
        &self,
        scope: &str,
        reservation_id: &str,
        max_microcents: u64,
    ) -> Result<(), ModelError> {
        let mut map = self.scopes.lock().unwrap_or_else(|e| e.into_inner());
        let state = map.entry(scope.to_string()).or_default();
        if state.cap_microcents == 0 {
            return Err(ModelError::BudgetExhausted(format!(
                "budget scope `{scope}` has zero allowance"
            )));
        }
        if state.reserved.contains_key(reservation_id) {
            return Ok(());
        }
        let committed = state
            .spent_microcents
            .saturating_add(state.reserved.values().copied().sum::<u64>());
        let projected = committed.saturating_add(max_microcents);
        if projected > state.cap_microcents {
            return Err(ModelError::BudgetExhausted(format!(
                "budget scope `{scope}` cap {} exceeded (committed {committed}, requested {max_microcents})",
                state.cap_microcents
            )));
        }
        state
            .reserved
            .insert(reservation_id.to_string(), max_microcents);
        Ok(())
    }

    fn reserve_with_cap(
        &self,
        scope: &str,
        reservation_id: &str,
        cap_microcents: u64,
        max_microcents: u64,
    ) -> Result<(), ModelError> {
        {
            let mut map = self.scopes.lock().unwrap_or_else(|e| e.into_inner());
            let state = map.entry(scope.to_string()).or_default();
            if state.cap_microcents == 0 {
                state.cap_microcents = cap_microcents;
            }
        }
        self.reserve(scope, reservation_id, max_microcents)
    }

    fn settle(
        &self,
        scope: &str,
        reservation_id: &str,
        actual_microcents: u64,
        uncertain: bool,
    ) -> Result<(), ModelError> {
        let mut map = self.scopes.lock().unwrap_or_else(|e| e.into_inner());
        let Some(state) = map.get_mut(scope) else {
            return Ok(());
        };
        if uncertain {
            return Ok(());
        }
        state.reserved.remove(reservation_id);
        state.spent_microcents = state.spent_microcents.saturating_add(actual_microcents);
        Ok(())
    }
}

/// Outbound multi-provider model gateway applying policy, multi-scope budgets,
/// retries, policy-checked fallbacks, structured validation and call provenance.
pub struct ModelGateway {
    bindings: BTreeMap<String, ModelBinding>,
    providers: BTreeMap<String, Arc<dyn ModelProvider>>,
    default_provider: Option<Arc<dyn ModelProvider>>,
    budgets: Option<Arc<dyn BudgetLedger>>,
    budget_policy: BudgetPolicy,
    run_tokens: Arc<Mutex<BTreeMap<String, u64>>>,
    call_sink: Option<Arc<dyn ModelCallSink>>,
}

impl ModelGateway {
    /// Construct a single-provider gateway (backwards compatible).
    pub fn new(provider: Arc<dyn ModelProvider>) -> Self {
        Self {
            bindings: BTreeMap::new(),
            providers: BTreeMap::new(),
            default_provider: Some(provider),
            budgets: None,
            budget_policy: BudgetPolicy::default(),
            run_tokens: Arc::new(Mutex::new(BTreeMap::new())),
            call_sink: None,
        }
    }

    /// Construct a strict multi-provider gateway with NO implicit default provider.
    /// A missing provider fails loudly with `ModelError::MissingBinding` — never
    /// silently falls back to a fixture provider.
    pub fn multi_provider() -> Self {
        Self {
            bindings: BTreeMap::new(),
            providers: BTreeMap::new(),
            default_provider: None,
            budgets: None,
            budget_policy: BudgetPolicy::default(),
            run_tokens: Arc::new(Mutex::new(BTreeMap::new())),
            call_sink: None,
        }
    }

    pub fn with_provider(
        mut self,
        name: impl Into<String>,
        provider: Arc<dyn ModelProvider>,
    ) -> Self {
        self.providers.insert(name.into(), provider);
        self
    }

    pub fn with_binding(mut self, binding: ModelBinding) -> Self {
        self.bindings.insert(binding.name.clone(), binding);
        self
    }

    pub fn with_budget_ledger(mut self, budgets: Arc<dyn BudgetLedger>) -> Self {
        self.budgets = Some(budgets);
        self
    }

    pub fn with_budget_policy(mut self, policy: BudgetPolicy) -> Self {
        self.budget_policy = policy;
        self
    }

    pub fn with_call_sink(mut self, sink: Arc<dyn ModelCallSink>) -> Self {
        self.call_sink = Some(sink);
        self
    }

    pub fn binding(&self, name: &str) -> Option<&ModelBinding> {
        self.bindings.get(name)
    }

    pub fn bindings(&self) -> Vec<&ModelBinding> {
        self.bindings.values().collect()
    }

    pub fn provider_names(&self) -> Vec<&str> {
        self.providers.keys().map(String::as_str).collect()
    }

    fn resolve_provider(&self, name: &str) -> Result<Arc<dyn ModelProvider>, ModelError> {
        if let Some(p) = self.providers.get(name) {
            return Ok(p.clone());
        }
        if let Some(p) = &self.default_provider {
            return Ok(p.clone());
        }
        Err(ModelError::MissingBinding(format!(
            "model provider `{name}` is not configured (no silent fixture fallback)"
        )))
    }

    fn check_binding_policy(
        binding: &ModelBinding,
        req: &InferenceRequest,
    ) -> Result<(), ModelError> {
        if !binding.allows_classification(req.classification) {
            return Err(ModelError::PolicyDenied(format!(
                "binding `{}` does not permit {:?} data",
                binding.name, req.classification
            )));
        }
        if !binding.allowed_regions.is_empty() && !binding.allowed_regions.contains(&binding.region)
        {
            return Err(ModelError::PolicyDenied(format!(
                "binding `{}` region `{}` is not permitted by allowed_regions",
                binding.name, binding.region
            )));
        }
        Ok(())
    }

    fn build_scopes(&self, primary_scope: &str, ctx: &CallContext) -> Vec<(String, Option<u64>)> {
        let mut scopes = Vec::new();
        if !primary_scope.is_empty() {
            scopes.push((
                primary_scope.to_string(),
                self.budget_policy.app_cap_microcents,
            ));
        }
        if let (Some(cap), false) = (
            self.budget_policy.tenant_cap_microcents,
            ctx.tenant.is_empty(),
        ) {
            scopes.push((format!("tenant:{}:{}", ctx.app, ctx.tenant), Some(cap)));
        }
        if let (Some(cap), false) = (
            self.budget_policy.workflow_cap_microcents,
            ctx.workflow.is_empty(),
        ) {
            scopes.push((format!("workflow:{}:{}", ctx.app, ctx.workflow), Some(cap)));
        }
        if let (Some(cap), false) = (self.budget_policy.run_cap_microcents, ctx.run_id.is_empty()) {
            scopes.push((format!("run:{}:{}", ctx.app, ctx.run_id), Some(cap)));
        }
        if let (Some(cap), false) = (
            self.budget_policy.daily_cap_microcents,
            ctx.date_utc.is_empty(),
        ) {
            scopes.push((format!("day:{}:{}", ctx.app, ctx.date_utc), Some(cap)));
        }
        if let (Some(cap), false) = (
            self.budget_policy.monthly_cap_microcents,
            ctx.month_utc.is_empty(),
        ) {
            scopes.push((format!("month:{}:{}", ctx.app, ctx.month_utc), Some(cap)));
        }
        scopes
    }

    /// Execute an inference request using a single budget scope (backwards compatible).
    pub async fn call(
        &self,
        budget_scope: &str,
        req: &InferenceRequest,
    ) -> Result<InferenceResponse, ModelError> {
        let ctx = CallContext {
            app: budget_scope
                .strip_prefix("app:")
                .unwrap_or(budget_scope)
                .to_string(),
            ..Default::default()
        };
        self.call_with_context(budget_scope, &ctx, req).await
    }

    /// Execute an inference request with multi-scope budgets, retries,
    /// policy-respecting fallback chain, validation and provenance recording.
    pub async fn call_with_context(
        &self,
        budget_scope: &str,
        ctx: &CallContext,
        req: &InferenceRequest,
    ) -> Result<InferenceResponse, ModelError> {
        let primary = self.bindings.get(&req.binding).ok_or_else(|| {
            ModelError::MissingBinding(format!("unknown model binding `{}`", req.binding))
        })?;

        // Build candidate chain: primary + configured fallbacks.
        let mut chain: Vec<&ModelBinding> = vec![primary];
        for fb_name in &primary.fallbacks {
            if let Some(fb) = self.bindings.get(fb_name) {
                chain.push(fb);
            }
        }

        let request_digest = sha256_hex(&canonical_json_bytes(&req.input));
        let mut last_err: Option<ModelError> = None;

        for (idx, binding) in chain.iter().enumerate() {
            if let Err(e) = Self::check_binding_policy(binding, req) {
                if idx == 0 && chain.len() == 1 {
                    return Err(e);
                }
                last_err = Some(e);
                continue;
            }

            let provider = match self.resolve_provider(&binding.provider) {
                Ok(p) => p,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };

            // Enforce per-run token ceiling before dispatching.
            if let (Some(max_tokens), false) =
                (self.budget_policy.max_tokens_per_run, ctx.run_id.is_empty())
            {
                let used = self
                    .run_tokens
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&ctx.run_id)
                    .copied()
                    .unwrap_or(0);
                let est = u64::from(req.max_output_tokens.min(binding.max_output_tokens));
                if used.saturating_add(est) > max_tokens {
                    return Err(ModelError::BudgetExhausted(format!(
                        "run `{}` max_tokens_per_run ({max_tokens}) exceeded (used {used}, requested {est})",
                        ctx.run_id
                    )));
                }
            }

            // Atomically reserve across all configured budget scopes.
            let max_cost =
                binding.estimate_upper_cost_microcents(&req.input, req.max_output_tokens);
            let scopes = self.build_scopes(budget_scope, ctx);
            let mut reserved_scopes: Vec<String> = Vec::new();
            if let Some(ledger) = &self.budgets {
                let res_id = if idx == 0 {
                    req.request_key.clone()
                } else {
                    format!("{}:fb{idx}", req.request_key)
                };
                for (scope, cap_opt) in &scopes {
                    let res = match cap_opt {
                        Some(cap) => ledger.reserve_with_cap(scope, &res_id, *cap, max_cost),
                        None => ledger.reserve(scope, &res_id, max_cost),
                    };
                    if let Err(e) = res {
                        for prev in &reserved_scopes {
                            let _ = ledger.settle(prev, &res_id, 0, false);
                        }
                        return Err(e);
                    }
                    reserved_scopes.push(scope.clone());
                }
            }

            let res_id = if idx == 0 {
                req.request_key.clone()
            } else {
                format!("{}:fb{idx}", req.request_key)
            };

            let mut attempt = 0_u32;
            let invoke_result = loop {
                let r = provider.invoke(binding, req).await;
                match r {
                    Ok(ok) => break Ok(ok),
                    Err(ModelError::Temporary(_)) if attempt < binding.max_retries => {
                        attempt += 1;
                        let backoff_ms = 50_u64.saturating_mul(1_u64 << attempt.min(5));
                        tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                    }
                    Err(other) => break Err(other),
                }
            };

            match invoke_result {
                Ok(resp) => {
                    let actual_tokens = u64::from(resp.usage.prompt_tokens)
                        + u64::from(resp.usage.completion_tokens);
                    if !ctx.run_id.is_empty() {
                        let mut map = self.run_tokens.lock().unwrap_or_else(|e| e.into_inner());
                        let e = map.entry(ctx.run_id.clone()).or_insert(0);
                        *e = e.saturating_add(actual_tokens);
                    }
                    if let Some(ledger) = &self.budgets {
                        for scope in &reserved_scopes {
                            ledger.settle(
                                scope,
                                &res_id,
                                resp.usage.estimated_cost_microcents,
                                false,
                            )?;
                        }
                    }

                    // Validate required output fields.
                    let validation_err = if let Some(obj) = resp.output.as_object() {
                        req.required_output_fields
                            .iter()
                            .find(|field| !obj.contains_key(*field) || obj[*field].is_null())
                            .map(|field| {
                                ModelError::InvalidOutput(format!(
                                    "required output field `{field}` missing or null"
                                ))
                            })
                    } else if !req.required_output_fields.is_empty() {
                        Some(ModelError::InvalidOutput(
                            "model output must be a JSON object".into(),
                        ))
                    } else {
                        None
                    };

                    if let Some(sink) = &self.call_sink {
                        sink.record(ModelCallLogEntry {
                            app: ctx.app.clone(),
                            tenant: ctx.tenant.clone(),
                            run_id: ctx.run_id.clone(),
                            step_id: ctx.step_id.clone(),
                            binding: binding.name.clone(),
                            provider: binding.provider.clone(),
                            model: resp.usage.actual_model.clone(),
                            prompt_revision: req.prompt_revision.clone(),
                            input_tokens: u64::from(resp.usage.prompt_tokens),
                            output_tokens: u64::from(resp.usage.completion_tokens),
                            cost_microcents: resp.usage.estimated_cost_microcents,
                            status: if validation_err.is_some() {
                                "invalid_output".into()
                            } else {
                                "ok".into()
                            },
                            request_digest: request_digest.clone(),
                            response_json: resp.output.to_string(),
                        });
                    }
                    if let Some(ve) = validation_err {
                        return Err(ve);
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    let uncertain = matches!(err, ModelError::Uncertain(_));
                    if let Some(ledger) = &self.budgets {
                        for scope in &reserved_scopes {
                            ledger.settle(scope, &res_id, 0, uncertain)?;
                        }
                    }
                    if let Some(sink) = &self.call_sink {
                        sink.record(ModelCallLogEntry {
                            app: ctx.app.clone(),
                            tenant: ctx.tenant.clone(),
                            run_id: ctx.run_id.clone(),
                            step_id: ctx.step_id.clone(),
                            binding: binding.name.clone(),
                            provider: binding.provider.clone(),
                            model: binding.model.clone(),
                            prompt_revision: req.prompt_revision.clone(),
                            input_tokens: 0,
                            output_tokens: 0,
                            cost_microcents: 0,
                            status: if uncertain { "uncertain" } else { "error" }.into(),
                            request_digest: request_digest.clone(),
                            response_json: serde_json::json!({ "error": err.to_string() })
                                .to_string(),
                        });
                    }
                    // Never silently fall back across an uncertain outcome.
                    if uncertain || !matches!(err, ModelError::Temporary(_)) {
                        return Err(err);
                    }
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ModelError::MissingBinding(format!("no viable provider for binding `{}`", req.binding))
        }))
    }
}
