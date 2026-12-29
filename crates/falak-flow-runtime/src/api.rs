//! Versioned `/flow/v1` HTTP router mounted alongside Core `/v1` on native hosts.

use std::{
    collections::BTreeMap,
    sync::{Arc, RwLock},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use falak_contracts::identity::Principal;
use falak_runtime_native::context::Authenticator;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use sha2::Sha256;

use crate::{
    ConnectorsConfig, OperationRegistry,
    approval::DecisionRequest,
    effects::ReconciliationOutcome,
    store::{AcceptTriggerRequest, FlowStore, StoreError},
};
use falak_flow::{OperationCatalog, to_mermaid};

type HmacSha256 = Hmac<Sha256>;

/// Maximum request body size for `/flow/v1` endpoints (256 KiB).
pub const MAX_FLOW_BODY_BYTES: usize = 256 * 1024;

/// Key substrings whose values are redacted from inspector/usage HTTP responses.
const REDACTED_KEYS: [&str; 9] = [
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "ssn",
    "private_key",
    "credential",
];

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    REDACTED_KEYS.iter().any(|needle| lower.contains(needle))
}

/// Recursively replace sensitive object values in JSON with `"[REDACTED]"`.
pub fn redact_json(val: &mut JsonValue) {
    match val {
        JsonValue::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    *v = JsonValue::String("[REDACTED]".into());
                } else {
                    redact_json(v);
                }
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                redact_json(item);
            }
        }
        _ => {}
    }
}

/// Parse a JSON string and redact sensitive keys, returning the original string
/// unchanged if it is not valid JSON.
pub fn redact_json_str(raw: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<JsonValue>(raw) else {
        return raw.to_string();
    };
    redact_json(&mut val);
    val.to_string()
}

/// Shared state for the `/flow/v1` HTTP router.
#[derive(Clone)]
pub struct FlowApiState {
    pub app: String,
    pub store: Arc<dyn FlowStore>,
    pub auth: Arc<dyn Authenticator>,
    /// Optional webhook HMAC secrets keyed by binding name.
    pub webhook_secrets: Arc<BTreeMap<String, String>>,
    /// Optional live operation registry backing `GET /flow/v1/catalog`.
    pub registry: Option<Arc<RwLock<OperationRegistry>>>,
    /// Optional connector configuration backing `GET /flow/v1/connectors`.
    pub connectors: Option<Arc<ConnectorsConfig>>,
}

impl FlowApiState {
    pub fn new(
        app: impl Into<String>,
        store: Arc<dyn FlowStore>,
        auth: Arc<dyn Authenticator>,
    ) -> Self {
        Self {
            app: app.into(),
            store,
            auth,
            webhook_secrets: Arc::new(BTreeMap::new()),
            registry: None,
            connectors: None,
        }
    }

    pub fn with_webhook_secrets(mut self, secrets: BTreeMap<String, String>) -> Self {
        self.webhook_secrets = Arc::new(secrets);
        self
    }

    pub fn with_registry(mut self, registry: Arc<RwLock<OperationRegistry>>) -> Self {
        self.registry = Some(registry);
        self
    }

    pub fn with_connectors(mut self, connectors: Arc<ConnectorsConfig>) -> Self {
        self.connectors = Some(connectors);
        self
    }
}

/// Build the sibling `/flow/v1` router.
pub fn flow_router(state: FlowApiState) -> Router {
    Router::new()
        .route("/flow/v1/plans", get(list_plans))
        .route("/flow/v1/plans/{name}/runs", post(start_run))
        .route("/flow/v1/catalog", get(list_catalog))
        .route("/flow/v1/connectors", get(list_connectors))
        .route("/flow/v1/models/usage", get(get_model_usage))
        .route("/flow/v1/audit", get(list_audit))
        .route("/flow/v1/runs", get(list_runs))
        .route("/flow/v1/runs/{id}", get(get_run))
        .route("/flow/v1/runs/{id}/events", get(get_run_events))
        .route("/flow/v1/runs/{id}/cancel", post(cancel_run))
        .route("/flow/v1/runs/{id}/retry", post(retry_step))
        .route("/flow/v1/runs/{id}/signals", post(deliver_signal))
        .route("/flow/v1/tasks", get(list_tasks))
        .route("/flow/v1/tasks/{id}/decisions", post(submit_decision))
        .route("/flow/v1/effects/{id}/resolve", post(resolve_effect))
        .route("/flow/v1/hooks/{binding}", post(inbound_webhook))
        .route("/flow/v1/metrics", get(get_metrics))
        .layer(DefaultBodyLimit::max(MAX_FLOW_BODY_BYTES))
        .with_state(state)
}

#[allow(clippy::result_large_err)]
fn require_auth(state: &FlowApiState, headers: &HeaderMap) -> Result<Principal, Response> {
    state.auth.authenticate(headers).ok_or_else(|| {
        problem(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Authentication required.",
        )
    })
}

fn problem(status: StatusCode, code: &str, detail: &str) -> Response {
    (
        status,
        Json(json!({
            "type": format!("https://falak.me/problems/{code}"),
            "title": code,
            "status": status.as_u16(),
            "detail": detail,
        })),
    )
        .into_response()
}

fn store_err_response(err: StoreError) -> Response {
    match err {
        StoreError::NotFound => problem(StatusCode::NOT_FOUND, "not_found", "Resource not found."),
        StoreError::Forbidden(m) => problem(StatusCode::FORBIDDEN, "forbidden", &m),
        StoreError::Conflict(m) => problem(StatusCode::CONFLICT, "conflict", &m),
        StoreError::StaleFence { expected, got } => problem(
            StatusCode::CONFLICT,
            "stale_fence",
            &format!("Stale fencing token (expected {expected}, got {got})."),
        ),
        StoreError::StaleSubject {
            expected_revision,
            got_revision,
            ..
        } => problem(
            StatusCode::CONFLICT,
            "stale_subject",
            &format!(
                "Approval subject revision mismatch (expected {expected_revision}, got {got_revision})."
            ),
        ),
        StoreError::BudgetExhausted(m) => {
            problem(StatusCode::TOO_MANY_REQUESTS, "budget_exhausted", &m)
        }
        StoreError::InvalidInput(m) => problem(StatusCode::BAD_REQUEST, "invalid_input", &m),
        StoreError::Storage(m) => problem(StatusCode::INTERNAL_SERVER_ERROR, "storage_error", &m),
    }
}

fn now_ms() -> i64 {
    falak_contracts::support::wall_clock_micros() / 1_000
}

fn tenant_of(p: &Principal) -> &str {
    p.tenant.as_deref().unwrap_or("")
}

#[derive(Debug, Deserialize)]
struct StartRunBody {
    input: JsonValue,
    #[serde(default = "default_revision")]
    revision: u64,
    #[serde(default)]
    key: Option<String>,
}

fn default_revision() -> u64 {
    1
}

#[allow(clippy::result_large_err)]
fn parse_json_body<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, Response> {
    serde_json::from_slice(body).map_err(|e| {
        problem(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            &format!("Invalid request body: {e}"),
        )
    })
}

async fn start_run(
    State(state): State<FlowApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let body: StartRunBody = match parse_json_body(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let delivery_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or(body.key)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    let req = AcceptTriggerRequest {
        app: state.app.clone(),
        tenant: tenant_of(&principal).to_string(),
        flow_name: name,
        source: "api".into(),
        delivery_key,
        input: body.input,
        input_revision: body.revision,
        subject: principal.subject,
        roles: principal.roles,
    };
    match state.store.accept_trigger(req, now_ms()).await {
        Ok(res) => (StatusCode::ACCEPTED, Json(res)).into_response(),
        Err(e) => store_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    50
}

async fn list_runs(
    State(state): State<FlowApiState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match state
        .store
        .list_runs(&state.app, tenant_of(&principal), q.limit)
        .await
    {
        Ok(runs) => (StatusCode::OK, Json(json!({ "runs": runs }))).into_response(),
        Err(e) => store_err_response(e),
    }
}

async fn get_run(
    State(state): State<FlowApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match state
        .store
        .get_run(&state.app, tenant_of(&principal), &id)
        .await
    {
        Ok(Some(mut detail)) => {
            redact_json(&mut detail.state.input);
            for v in detail.state.vars.values_mut() {
                redact_json(v);
            }
            for step in detail.state.steps.values_mut() {
                if let Some(out) = step.output.as_mut() {
                    redact_json(out);
                }
            }
            for eff in &mut detail.effects {
                eff.payload_json = redact_json_str(&eff.payload_json);
                if let Some(out) = eff.output_json.as_mut() {
                    *out = redact_json_str(out);
                }
            }
            (StatusCode::OK, Json(detail)).into_response()
        }
        Ok(None) => problem(StatusCode::NOT_FOUND, "not_found", "Run not found."),
        Err(e) => store_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    #[serde(default)]
    after: u64,
}

async fn get_run_events(
    State(state): State<FlowApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match state
        .store
        .get_run_events(&state.app, tenant_of(&principal), &id, q.after)
        .await
    {
        Ok(Some(events)) => (StatusCode::OK, Json(json!({ "events": events }))).into_response(),
        Ok(None) => problem(StatusCode::NOT_FOUND, "not_found", "Run not found."),
        Err(e) => store_err_response(e),
    }
}

#[derive(Debug, Default, Deserialize)]
struct CancelBody {
    #[serde(default)]
    reason: String,
}

async fn cancel_run(
    State(state): State<FlowApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Option<Json<CancelBody>>,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let reason = body.map_or_else(|| "cancelled by caller".into(), |b| b.0.reason);
    match state
        .store
        .cancel_run(
            &state.app,
            tenant_of(&principal),
            &id,
            &principal.subject,
            &reason,
            now_ms(),
        )
        .await
    {
        Ok(status) => (
            StatusCode::OK,
            Json(json!({ "run_id": id, "status": status })),
        )
            .into_response(),
        Err(e) => store_err_response(e),
    }
}

async fn list_tasks(State(state): State<FlowApiState>, headers: HeaderMap) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match state
        .store
        .list_pending_tasks(&state.app, tenant_of(&principal), &principal.roles)
        .await
    {
        Ok(tasks) => (StatusCode::OK, Json(json!({ "tasks": tasks }))).into_response(),
        Err(e) => store_err_response(e),
    }
}

async fn submit_decision(
    State(state): State<FlowApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let body: DecisionRequest = match parse_json_body(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    match state
        .store
        .resolve_wait(
            &state.app,
            tenant_of(&principal),
            &id,
            body.decision,
            &body.expected_subject_digest,
            body.expected_revision,
            &principal.subject,
            &principal.roles,
            &body.request_key,
            now_ms(),
        )
        .await
    {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(e) => store_err_response(e),
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct ResolveEffectBody {
    outcome: ReconciliationOutcome,
    evidence: String,
}

async fn resolve_effect(
    State(state): State<FlowApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let body: ResolveEffectBody = match parse_json_body(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    match state
        .store
        .resolve_effect(
            &state.app,
            tenant_of(&principal),
            &id,
            body.outcome,
            &body.evidence,
            &principal.subject,
            now_ms(),
        )
        .await
    {
        Ok(rec) => (StatusCode::OK, Json(rec)).into_response(),
        Err(e) => store_err_response(e),
    }
}

async fn inbound_webhook(
    State(state): State<FlowApiState>,
    Path(binding): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secret) = state.webhook_secrets.get(&binding) else {
        return problem(
            StatusCode::NOT_FOUND,
            "not_found",
            "Unknown webhook binding.",
        );
    };
    let sig_hex = match headers
        .get("x-falak-signature")
        .and_then(|v| v.to_str().ok())
    {
        Some(s) => s,
        None => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "missing_signature",
                "Missing signature.",
            );
        }
    };
    let nonce = match headers.get("x-falak-nonce").and_then(|v| v.to_str().ok()) {
        Some(n) if n.len() >= 8 && n.len() <= 128 => n,
        _ => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "missing_nonce",
                "Missing or invalid nonce.",
            );
        }
    };
    let mut mac = match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "hmac_error",
                "Invalid secret.",
            );
        }
    };
    mac.update(&body);
    let expected = hex::decode(sig_hex).unwrap_or_default();
    if mac.verify_slice(&expected).is_err() {
        return problem(
            StatusCode::UNAUTHORIZED,
            "invalid_signature",
            "Invalid webhook signature.",
        );
    }
    let fresh = match state
        .store
        .record_webhook_nonce(&state.app, &binding, nonce, now_ms())
        .await
    {
        Ok(f) => f,
        Err(e) => return store_err_response(e),
    };
    if !fresh {
        return problem(
            StatusCode::CONFLICT,
            "replayed_nonce",
            "Webhook nonce already seen.",
        );
    }
    let payload: JsonValue = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return problem(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "Body must be JSON.",
            );
        }
    };
    let req = AcceptTriggerRequest {
        app: state.app.clone(),
        tenant: String::new(),
        flow_name: binding.clone(),
        source: format!("webhook:{binding}"),
        delivery_key: nonce.to_string(),
        input: payload,
        input_revision: 1,
        subject: format!("service:webhook:{binding}"),
        roles: vec![],
    };
    match state.store.accept_trigger(req, now_ms()).await {
        Ok(res) => (StatusCode::ACCEPTED, Json(res)).into_response(),
        Err(e) => store_err_response(e),
    }
}

async fn get_metrics(State(state): State<FlowApiState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    match state.store.metrics(&state.app, now_ms()).await {
        Ok(m) => (StatusCode::OK, Json(m)).into_response(),
        Err(e) => store_err_response(e),
    }
}

async fn list_plans(State(state): State<FlowApiState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let deps = match state.store.list_deployments(&state.app).await {
        Ok(d) => d,
        Err(e) => return store_err_response(e),
    };
    let mut plans = Vec::with_capacity(deps.len());
    for d in deps {
        let (mermaid, trigger, steps) = match state
            .store
            .get_deployment(&state.app, &d.flow_name, d.revision)
            .await
        {
            Ok(Some(plan)) => {
                let trig = serde_json::to_value(&plan.trigger).unwrap_or(JsonValue::Null);
                let step_ids: Vec<JsonValue> = plan
                    .steps
                    .values()
                    .map(|s| {
                        json!({
                            "id": s.id,
                            "kind": serde_json::to_value(&s.kind).unwrap_or(JsonValue::Null),
                        })
                    })
                    .collect();
                (to_mermaid(&plan), trig, step_ids)
            }
            _ => (String::new(), JsonValue::Null, Vec::new()),
        };
        plans.push(json!({
            "flow_name": d.flow_name,
            "revision": d.revision,
            "plan_hash": d.plan_hash,
            "created_at_ms": d.created_at_ms,
            "mermaid": mermaid,
            "trigger": trigger,
            "steps": steps,
        }));
    }
    (StatusCode::OK, Json(json!({ "plans": plans }))).into_response()
}

async fn list_catalog(State(state): State<FlowApiState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let operations: Vec<JsonValue> = match &state.registry {
        Some(reg) => {
            let cat = reg.read().unwrap_or_else(|e| e.into_inner()).catalog();
            cat.list()
                .into_iter()
                .filter_map(|d| serde_json::to_value(d).ok())
                .collect()
        }
        None => OperationCatalog::with_builtins()
            .list()
            .into_iter()
            .filter_map(|d| serde_json::to_value(d).ok())
            .collect(),
    };
    (StatusCode::OK, Json(json!({ "operations": operations }))).into_response()
}

async fn list_connectors(State(state): State<FlowApiState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let connectors: Vec<JsonValue> = state
        .connectors
        .as_ref()
        .map(|cfg| {
            cfg.connectors
                .values()
                .map(|c| {
                    let secret_configured = c
                        .secret_env
                        .as_deref()
                        .is_some_and(|env| std::env::var_os(env).is_some());
                    json!({
                        "name": c.name,
                        "kind": c.kind,
                        "endpoint": c.endpoint,
                        "allow_hosts": c.allow_hosts,
                        "allow_private_endpoint": c.allow_private_endpoint,
                        "secret_env": c.secret_env,
                        "secret_configured": secret_configured,
                        "timeout_ms": c.timeout_ms,
                        "max_retries": c.max_retries,
                        "rate_limit_per_min": c.rate_limit_per_minute,
                        "allowed_tools": c.allowed_tools,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    (StatusCode::OK, Json(json!({ "connectors": connectors }))).into_response()
}

#[derive(Debug, Deserialize)]
struct UsageQuery {
    #[serde(default = "default_usage_limit")]
    limit: usize,
    #[serde(default)]
    run_id: Option<String>,
}

fn default_usage_limit() -> usize {
    100
}

async fn get_model_usage(
    State(state): State<FlowApiState>,
    headers: HeaderMap,
    Query(q): Query<UsageQuery>,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let limit = q.limit.clamp(1, 500);
    let tenant = tenant_of(&principal);
    let calls = match state
        .store
        .list_model_calls(&state.app, Some(tenant), q.run_id.as_deref(), limit)
        .await
    {
        Ok(c) => c,
        Err(e) => return store_err_response(e),
    };
    let mut total_input_tokens = 0u64;
    let mut total_output_tokens = 0u64;
    let mut total_cost_microcents = 0u64;
    let mut by_binding: BTreeMap<String, (u64, u64, u64, u64)> = BTreeMap::new();
    let redacted_calls: Vec<JsonValue> = calls
        .into_iter()
        .map(|mut c| {
            total_input_tokens = total_input_tokens.saturating_add(c.input_tokens);
            total_output_tokens = total_output_tokens.saturating_add(c.output_tokens);
            total_cost_microcents = total_cost_microcents.saturating_add(c.cost_microcents);
            let entry = by_binding.entry(c.binding.clone()).or_default();
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(c.input_tokens);
            entry.2 = entry.2.saturating_add(c.output_tokens);
            entry.3 = entry.3.saturating_add(c.cost_microcents);
            c.response_json = redact_json_str(&c.response_json);
            serde_json::to_value(c).unwrap_or(JsonValue::Null)
        })
        .collect();
    let by_binding_json: BTreeMap<String, JsonValue> = by_binding
        .into_iter()
        .map(
            |(k, (calls, input_tokens, output_tokens, cost_microcents))| {
                (
                    k,
                    json!({
                        "calls": calls,
                        "input_tokens": input_tokens,
                        "output_tokens": output_tokens,
                        "cost_microcents": cost_microcents,
                    }),
                )
            },
        )
        .collect();
    (
        StatusCode::OK,
        Json(json!({
            "total_calls": redacted_calls.len(),
            "total_input_tokens": total_input_tokens,
            "total_output_tokens": total_output_tokens,
            "total_cost_microcents": total_cost_microcents,
            "by_binding": by_binding_json,
            "calls": redacted_calls,
        })),
    )
        .into_response()
}

async fn list_audit(
    State(state): State<FlowApiState>,
    headers: HeaderMap,
    Query(q): Query<UsageQuery>,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let limit = q.limit.clamp(1, 500);
    match state
        .store
        .list_audit_events(&state.app, tenant_of(&principal), limit)
        .await
    {
        Ok(events) => (StatusCode::OK, Json(json!({ "events": events }))).into_response(),
        Err(e) => store_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
struct RetryStepBody {
    step_id: String,
}

async fn retry_step(
    State(state): State<FlowApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let body: RetryStepBody = match parse_json_body(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    match state
        .store
        .retry_step(
            &state.app,
            tenant_of(&principal),
            &id,
            &body.step_id,
            &principal.subject,
            now_ms(),
        )
        .await
    {
        Ok(status) => (
            StatusCode::OK,
            Json(json!({ "run_id": id, "step_id": body.step_id, "status": status })),
        )
            .into_response(),
        Err(e) => store_err_response(e),
    }
}

#[derive(Debug, Deserialize)]
struct SignalBody {
    signal: String,
    #[serde(default)]
    payload: JsonValue,
}

async fn deliver_signal(
    State(state): State<FlowApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let body: SignalBody = match parse_json_body(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    match state
        .store
        .deliver_signal(
            &state.app,
            tenant_of(&principal),
            &id,
            &body.signal,
            body.payload,
            &principal.subject,
            now_ms(),
        )
        .await
    {
        Ok(status) => (
            StatusCode::OK,
            Json(json!({ "run_id": id, "signal": body.signal, "status": status })),
        )
            .into_response(),
        Err(e) => store_err_response(e),
    }
}
