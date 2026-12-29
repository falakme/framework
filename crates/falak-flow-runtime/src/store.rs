//! Atomic durable store interface for Falak Flow.

use std::{fmt, future::Future, pin::Pin, sync::Arc};

use falak_contracts::{driver::Statement, identity::RequestContext};
use falak_flow::{
    FlowPlan, StepError,
    transition::{RunEvent, RunState, RunStatus, WaitDecision},
};
use falak_models::{BudgetLedger, ModelCallLogEntry, ModelCallSink, ModelError};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::{
    approval::{DecisionResult, PendingTask},
    effects::{EffectRecord, EffectStatus, ReconciliationOutcome},
};

/// Boxed `Send` future used by [`FlowStore`] methods.
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

/// Errors returned by atomic [`FlowStore`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    Conflict(String),
    NotFound,
    Forbidden(String),
    StaleFence {
        expected: u64,
        got: u64,
    },
    StaleSubject {
        expected_digest: String,
        got_digest: String,
        expected_revision: u64,
        got_revision: u64,
    },
    BudgetExhausted(String),
    InvalidInput(String),
    Storage(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict(m) => write!(f, "conflict: {m}"),
            Self::NotFound => f.write_str("not found"),
            Self::Forbidden(m) => write!(f, "forbidden: {m}"),
            Self::StaleFence { expected, got } => {
                write!(f, "stale fence (expected {expected}, got {got})")
            }
            Self::StaleSubject {
                expected_revision,
                got_revision,
                ..
            } => write!(
                f,
                "stale approval subject (expected revision {expected_revision}, got {got_revision})"
            ),
            Self::BudgetExhausted(m) => write!(f, "budget exhausted: {m}"),
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::Storage(m) => write!(f, "storage error: {m}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Request to accept a trigger and create a run idempotently.
#[derive(Debug, Clone)]
pub struct AcceptTriggerRequest {
    pub app: String,
    pub tenant: String,
    pub flow_name: String,
    pub source: String,
    pub delivery_key: String,
    pub input: JsonValue,
    pub input_revision: u64,
    pub subject: String,
    pub roles: Vec<String>,
}

/// Result of accepting a trigger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptTriggerResult {
    pub run_id: String,
    pub flow_name: String,
    pub flow_revision: u32,
    pub duplicate: bool,
    pub status: RunStatus,
}

/// Leased action step claimed by a coordinator worker.
#[derive(Debug, Clone)]
pub struct ClaimedStep {
    pub app: String,
    pub tenant: String,
    pub run_id: String,
    pub step_id: String,
    pub uses: String,
    pub input: JsonValue,
    pub attempt: u32,
    pub fencing_token: u64,
    pub lease_expires_at_ms: i64,
    pub subject: String,
    pub roles: Vec<String>,
    pub input_revision: u64,
}

/// Compact summary of a run for listing views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSummary {
    pub run_id: String,
    pub flow_name: String,
    pub flow_revision: u32,
    pub status: RunStatus,
    pub outcome: Option<String>,
    pub input_revision: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Redacted run detail returned by `GET /flow/v1/runs/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunDetail {
    pub summary: RunSummary,
    pub plan_hash: String,
    pub cancelled: bool,
    pub state: RunState,
    pub effects: Vec<EffectRecord>,
}

/// Result of executing a local Core command atomically with its durable effect receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomicCommandOutcome {
    pub effect: EffectRecord,
    pub output: JsonValue,
    pub rows_affected: u64,
    pub replayed: bool,
}

/// Durable record of a model gateway invocation for usage accounting, audit and replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCallRecord {
    pub call_id: String,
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
    pub created_at_ms: i64,
}

/// Durable metadata record for an uploaded/extracted document artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactMeta {
    pub artifact_id: String,
    pub app: String,
    pub tenant: String,
    pub version: u64,
    pub sha256: String,
    pub media_type: String,
    pub size_bytes: u64,
    pub scan_status: String,
    pub storage_key: String,
    pub filename: String,
    pub created_at_ms: i64,
}

/// Cross-run audit event view returned by `GET /flow/v1/audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventView {
    pub run_id: String,
    pub flow_name: String,
    pub flow_revision: u32,
    pub seq: u64,
    pub at_ms: i64,
    pub kind: String,
    pub step_id: Option<String>,
    pub detail: String,
}

/// Compact deployment revision summary returned by `GET /flow/v1/plans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentSummary {
    pub app: String,
    pub flow_name: String,
    pub revision: u32,
    pub plan_hash: String,
    pub created_at_ms: i64,
}

/// Operational metrics snapshot returned by `GET /flow/v1/metrics`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub runs_queued: u64,
    pub runs_running: u64,
    pub runs_waiting: u64,
    pub runs_needs_attention: u64,
    pub runs_succeeded: u64,
    pub runs_failed: u64,
    pub runs_cancelled: u64,
    pub steps_ready: u64,
    pub steps_leased: u64,
    pub steps_retry_at: u64,
    pub steps_uncertain: u64,
    pub waits_pending: u64,
    pub effects_uncertain: u64,
    pub oldest_ready_age_ms: i64,
}

/// Persisted UTC schedule row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleRecord {
    pub app: String,
    pub flow_name: String,
    pub cron: String,
    pub next_run_ms: i64,
    pub last_fired_ms: Option<i64>,
}

/// Atomic persistence contract for Falak Flow runtimes (SQLite and PostgreSQL).
pub trait FlowStore: Send + Sync + 'static {
    fn migrate(&self) -> StoreFuture<'_, ()>;

    fn publish_deployment<'a>(&'a self, app: &'a str, plan: &'a FlowPlan) -> StoreFuture<'a, ()>;

    fn get_deployment<'a>(
        &'a self,
        app: &'a str,
        flow_name: &'a str,
        revision: u32,
    ) -> StoreFuture<'a, Option<FlowPlan>>;

    fn latest_deployment<'a>(
        &'a self,
        app: &'a str,
        flow_name: &'a str,
    ) -> StoreFuture<'a, Option<FlowPlan>>;

    fn accept_trigger(
        &self,
        req: AcceptTriggerRequest,
        now_ms: i64,
    ) -> StoreFuture<'_, AcceptTriggerResult>;

    fn claim_ready<'a>(
        &'a self,
        app: &'a str,
        worker_id: &'a str,
        lease_ms: i64,
        limit: usize,
        now_ms: i64,
    ) -> StoreFuture<'a, Vec<ClaimedStep>>;

    #[allow(clippy::too_many_arguments)]
    fn commit_step<'a>(
        &'a self,
        app: &'a str,
        run_id: &'a str,
        step_id: &'a str,
        fencing_token: u64,
        output: JsonValue,
        now_ms: i64,
    ) -> StoreFuture<'a, RunStatus>;

    #[allow(clippy::too_many_arguments)]
    fn fail_step<'a>(
        &'a self,
        app: &'a str,
        run_id: &'a str,
        step_id: &'a str,
        fencing_token: u64,
        error: StepError,
        now_ms: i64,
    ) -> StoreFuture<'a, RunStatus>;

    #[allow(clippy::too_many_arguments)]
    fn resolve_wait<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        wait_id: &'a str,
        decision: WaitDecision,
        expected_digest: &'a str,
        expected_revision: u64,
        actor: &'a str,
        roles: &'a [String],
        request_key: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, DecisionResult>;

    fn recover_due<'a>(&'a self, app: &'a str, now_ms: i64) -> StoreFuture<'a, usize>;

    fn cancel_run<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        run_id: &'a str,
        actor: &'a str,
        reason: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, RunStatus>;

    #[allow(clippy::too_many_arguments)]
    fn record_effect_intent<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        run_id: &'a str,
        step_id: &'a str,
        logical_key: &'a str,
        target: &'a str,
        payload_json: &'a str,
        payload_digest: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, (EffectRecord, bool)>;

    /// Execute local Core SQL mutations and record a `succeeded` effect receipt in
    /// a single database transaction so a crash can never duplicate a business write.
    #[allow(clippy::too_many_arguments)]
    fn execute_atomic_core_command<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        run_id: &'a str,
        step_id: &'a str,
        logical_key: &'a str,
        target: &'a str,
        payload_json: &'a str,
        payload_digest: &'a str,
        req_ctx: &'a RequestContext,
        statements: Vec<Statement>,
        now_ms: i64,
    ) -> StoreFuture<'a, AtomicCommandOutcome>;

    /// Extend the lease on a currently leased step matching `fencing_token`.
    #[allow(clippy::too_many_arguments)]
    fn renew_lease<'a>(
        &'a self,
        app: &'a str,
        run_id: &'a str,
        step_id: &'a str,
        fencing_token: u64,
        lease_ms: i64,
        now_ms: i64,
    ) -> StoreFuture<'a, bool>;

    fn record_model_call<'a>(&'a self, record: &'a ModelCallRecord) -> StoreFuture<'a, ()>;

    fn list_model_calls<'a>(
        &'a self,
        app: &'a str,
        tenant: Option<&'a str>,
        run_id: Option<&'a str>,
        limit: usize,
    ) -> StoreFuture<'a, Vec<ModelCallRecord>>;

    fn record_artifact<'a>(&'a self, meta: &'a ArtifactMeta) -> StoreFuture<'a, ()>;

    fn get_artifact<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        artifact_id: &'a str,
        version: Option<u64>,
    ) -> StoreFuture<'a, Option<ArtifactMeta>>;

    fn list_deployments<'a>(&'a self, app: &'a str) -> StoreFuture<'a, Vec<DeploymentSummary>>;

    fn list_audit_events<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        limit: usize,
    ) -> StoreFuture<'a, Vec<AuditEventView>>;

    #[allow(clippy::too_many_arguments)]
    fn retry_step<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        run_id: &'a str,
        step_id: &'a str,
        actor: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, RunStatus>;

    #[allow(clippy::too_many_arguments)]
    fn deliver_signal<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        run_id: &'a str,
        signal_name: &'a str,
        payload: JsonValue,
        actor: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, RunStatus>;

    fn prune_expired_runs<'a>(&'a self, app: &'a str, older_than_ms: i64) -> StoreFuture<'a, u64>;

    fn settle_effect<'a>(
        &'a self,
        app: &'a str,
        logical_key: &'a str,
        status: EffectStatus,
        remote_receipt: Option<&'a str>,
        output_json: Option<&'a str>,
        now_ms: i64,
    ) -> StoreFuture<'a, ()>;

    #[allow(clippy::too_many_arguments)]
    fn resolve_effect<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        effect_id: &'a str,
        outcome: ReconciliationOutcome,
        evidence: &'a str,
        actor: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, EffectRecord>;

    fn reserve_budget<'a>(
        &'a self,
        app: &'a str,
        scope: &'a str,
        reservation_id: &'a str,
        cap_microcents: u64,
        max_microcents: u64,
        now_ms: i64,
    ) -> StoreFuture<'a, ()>;

    fn settle_budget<'a>(
        &'a self,
        app: &'a str,
        scope: &'a str,
        reservation_id: &'a str,
        actual_microcents: u64,
        uncertain: bool,
        now_ms: i64,
    ) -> StoreFuture<'a, ()>;

    fn get_run<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        run_id: &'a str,
    ) -> StoreFuture<'a, Option<RunDetail>>;

    fn list_runs<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        limit: usize,
    ) -> StoreFuture<'a, Vec<RunSummary>>;

    fn get_run_events<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        run_id: &'a str,
        after_seq: u64,
    ) -> StoreFuture<'a, Option<Vec<RunEvent>>>;

    fn list_pending_tasks<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        roles: &'a [String],
    ) -> StoreFuture<'a, Vec<PendingTask>>;

    fn metrics<'a>(&'a self, app: &'a str, now_ms: i64) -> StoreFuture<'a, MetricsSnapshot>;

    fn upsert_schedule<'a>(
        &'a self,
        app: &'a str,
        flow_name: &'a str,
        cron: &'a str,
        next_run_ms: i64,
    ) -> StoreFuture<'a, ()>;

    fn fire_due_schedules<'a>(&'a self, app: &'a str, now_ms: i64) -> StoreFuture<'a, usize>;

    fn get_event_cursor<'a>(&'a self, app: &'a str, consumer: &'a str) -> StoreFuture<'a, i64>;

    fn record_event_cursor<'a>(
        &'a self,
        app: &'a str,
        consumer: &'a str,
        last_seq: i64,
    ) -> StoreFuture<'a, ()>;

    fn record_webhook_nonce<'a>(
        &'a self,
        app: &'a str,
        binding: &'a str,
        nonce: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, bool>;
}

/// Durable [`BudgetLedger`] adapter backed by a [`FlowStore`].
pub struct StoreBudgetLedger {
    app: String,
    cap_microcents: u64,
    store: Arc<dyn FlowStore>,
}

impl StoreBudgetLedger {
    pub fn new(app: impl Into<String>, cap_microcents: u64, store: Arc<dyn FlowStore>) -> Self {
        Self {
            app: app.into(),
            cap_microcents,
            store,
        }
    }
}

impl BudgetLedger for StoreBudgetLedger {
    fn reserve(
        &self,
        scope: &str,
        reservation_id: &str,
        max_microcents: u64,
    ) -> Result<(), ModelError> {
        let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
        let fut = self.store.reserve_budget(
            &self.app,
            scope,
            reservation_id,
            self.cap_microcents,
            max_microcents,
            now_ms,
        );
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(fut)).map_err(
            |e| match e {
                StoreError::BudgetExhausted(m) => ModelError::BudgetExhausted(m),
                other => ModelError::Temporary(other.to_string()),
            },
        )
    }

    fn reserve_with_cap(
        &self,
        scope: &str,
        reservation_id: &str,
        cap_microcents: u64,
        max_microcents: u64,
    ) -> Result<(), ModelError> {
        let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
        let fut = self.store.reserve_budget(
            &self.app,
            scope,
            reservation_id,
            cap_microcents,
            max_microcents,
            now_ms,
        );
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(fut)).map_err(
            |e| match e {
                StoreError::BudgetExhausted(m) => ModelError::BudgetExhausted(m),
                other => ModelError::Temporary(other.to_string()),
            },
        )
    }

    fn settle(
        &self,
        scope: &str,
        reservation_id: &str,
        actual_microcents: u64,
        uncertain: bool,
    ) -> Result<(), ModelError> {
        let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
        let fut = self.store.settle_budget(
            &self.app,
            scope,
            reservation_id,
            actual_microcents,
            uncertain,
            now_ms,
        );
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(fut)).map_err(
            |e| {
                eprintln!("falak-flow-runtime: budget settlement failed for scope `{scope}` reservation `{reservation_id}`: {e}");
                ModelError::Temporary(format!("budget settlement failed: {e}"))
            },
        )
    }
}

/// Durable [`ModelCallSink`] persisting model call provenance to `falak_flow_model_calls`.
pub struct StoreModelCallSink {
    store: Arc<dyn FlowStore>,
}

impl StoreModelCallSink {
    pub fn new(store: Arc<dyn FlowStore>) -> Self {
        Self { store }
    }
}

impl ModelCallSink for StoreModelCallSink {
    fn record(&self, entry: ModelCallLogEntry) {
        let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
        let rec = ModelCallRecord {
            call_id: uuid::Uuid::new_v4().to_string(),
            app: entry.app,
            tenant: entry.tenant,
            run_id: entry.run_id,
            step_id: entry.step_id,
            binding: entry.binding,
            provider: entry.provider,
            model: entry.model,
            prompt_revision: entry.prompt_revision,
            input_tokens: entry.input_tokens,
            output_tokens: entry.output_tokens,
            cost_microcents: entry.cost_microcents,
            status: entry.status,
            request_digest: entry.request_digest,
            response_json: entry.response_json,
            created_at_ms: now_ms,
        };
        let store = self.store.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(e) = store.record_model_call(&rec).await {
                    eprintln!(
                        "falak-flow-runtime: failed recording model call `{}`: {e}",
                        rec.call_id
                    );
                }
            });
        }
    }
}
