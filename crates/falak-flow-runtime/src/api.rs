//! Versioned `/flow/v1` HTTP router mounted alongside Core `/v1` on native hosts.

use std::{collections::BTreeMap, sync::Arc};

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
    approval::DecisionRequest,
    effects::ReconciliationOutcome,
    store::{AcceptTriggerRequest, FlowStore, StoreError},
};

type HmacSha256 = Hmac<Sha256>;

/// Maximum request body size for `/flow/v1` endpoints (256 KiB).
pub const MAX_FLOW_BODY_BYTES: usize = 256 * 1024;

/// Shared state for the `/flow/v1` HTTP router.
#[derive(Clone)]
pub struct FlowApiState {
    pub app: String,
    pub store: Arc<dyn FlowStore>,
    pub auth: Arc<dyn Authenticator>,
    /// Optional webhook HMAC secrets keyed by binding name.
    pub webhook_secrets: Arc<BTreeMap<String, String>>,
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
        }
    }

    pub fn with_webhook_secrets(mut self, secrets: BTreeMap<String, String>) -> Self {
        self.webhook_secrets = Arc::new(secrets);
        self
    }
}

/// Build the sibling `/flow/v1` router.
pub fn flow_router(state: FlowApiState) -> Router {
    Router::new()
        .route("/flow/v1/plans/{name}/runs", post(start_run))
        .route("/flow/v1/runs", get(list_runs))
        .route("/flow/v1/runs/{id}", get(get_run))
        .route("/flow/v1/runs/{id}/events", get(get_run_events))
        .route("/flow/v1/runs/{id}/cancel", post(cancel_run))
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

async fn start_run(
    State(state): State<FlowApiState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(body): Json<StartRunBody>,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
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
        Ok(Some(detail)) => (StatusCode::OK, Json(detail)).into_response(),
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
    Json(body): Json<DecisionRequest>,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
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
    Json(body): Json<ResolveEffectBody>,
) -> Response {
    let principal = match require_auth(&state, &headers) {
        Ok(p) => p,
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
