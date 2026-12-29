//! Model gateway enforcing classification policy, atomic budgets and output validation.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use crate::provider::{
    InferenceRequest, InferenceResponse, ModelBinding, ModelError, ModelProvider,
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

    /// Settle a prior reservation with measured usage (or keep reserved when `uncertain`).
    fn settle(
        &self,
        scope: &str,
        reservation_id: &str,
        actual_microcents: u64,
        uncertain: bool,
    ) -> Result<(), ModelError>;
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
            // Uncapped only if explicitly zero? Treat 0 as no allowance if cap was set;
            // callers set a positive cap via set_cap.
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
            // Keep reservation held pending reconciliation.
            return Ok(());
        }
        state.reserved.remove(reservation_id);
        state.spent_microcents = state.spent_microcents.saturating_add(actual_microcents);
        Ok(())
    }
}

/// Outbound model gateway applying policy, budgets, structured validation and settlement.
pub struct ModelGateway {
    bindings: BTreeMap<String, ModelBinding>,
    provider: Arc<dyn ModelProvider>,
    budgets: Option<Arc<dyn BudgetLedger>>,
}

impl ModelGateway {
    pub fn new(provider: Arc<dyn ModelProvider>) -> Self {
        Self {
            bindings: BTreeMap::new(),
            provider,
            budgets: None,
        }
    }

    pub fn with_binding(mut self, binding: ModelBinding) -> Self {
        self.bindings.insert(binding.name.clone(), binding);
        self
    }

    pub fn with_budget_ledger(mut self, budgets: Arc<dyn BudgetLedger>) -> Self {
        self.budgets = Some(budgets);
        self
    }

    pub fn binding(&self, name: &str) -> Option<&ModelBinding> {
        self.bindings.get(name)
    }

    /// Execute an inference request with policy, atomic budget reservation, and schema checks.
    pub async fn call(
        &self,
        budget_scope: &str,
        req: &InferenceRequest,
    ) -> Result<InferenceResponse, ModelError> {
        let binding = self.bindings.get(&req.binding).ok_or_else(|| {
            ModelError::MissingBinding(format!("unknown model binding `{}`", req.binding))
        })?;

        if !binding.allows_classification(req.classification) {
            return Err(ModelError::PolicyDenied(format!(
                "binding `{}` does not permit {:?} data",
                binding.name, req.classification
            )));
        }

        let max_cost = binding.estimate_upper_cost_microcents(&req.input, req.max_output_tokens);
        if let Some(ledger) = &self.budgets {
            ledger.reserve(budget_scope, &req.request_key, max_cost)?;
        }

        let result = self.provider.invoke(binding, req).await;
        match result {
            Ok(resp) => {
                // Validate required output fields before exposing downstream.
                if let Some(obj) = resp.output.as_object() {
                    for field in &req.required_output_fields {
                        if !obj.contains_key(field) || obj[field].is_null() {
                            if let Some(ledger) = &self.budgets {
                                let _ = ledger.settle(
                                    budget_scope,
                                    &req.request_key,
                                    resp.usage.estimated_cost_microcents,
                                    false,
                                );
                            }
                            return Err(ModelError::InvalidOutput(format!(
                                "required output field `{field}` missing or null"
                            )));
                        }
                    }
                } else if !req.required_output_fields.is_empty() {
                    if let Some(ledger) = &self.budgets {
                        let _ = ledger.settle(
                            budget_scope,
                            &req.request_key,
                            resp.usage.estimated_cost_microcents,
                            false,
                        );
                    }
                    return Err(ModelError::InvalidOutput(
                        "model output must be a JSON object".into(),
                    ));
                }

                if let Some(ledger) = &self.budgets {
                    let _ = ledger.settle(
                        budget_scope,
                        &req.request_key,
                        resp.usage.estimated_cost_microcents,
                        false,
                    );
                }
                Ok(resp)
            }
            Err(err) => {
                let uncertain = matches!(err, ModelError::Uncertain(_));
                if let Some(ledger) = &self.budgets {
                    let _ = ledger.settle(budget_scope, &req.request_key, 0, uncertain);
                }
                Err(err)
            }
        }
    }
}
