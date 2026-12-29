//! Atomic durable store interface for Falak Flow.

use std::{fmt, future::Future, pin::Pin, sync::Arc};

use falak_flow::{
    FlowPlan, StepError,
    transition::{RunEvent, RunState, RunStatus, WaitDecision},
};
use falak_models::{BudgetLedger, ModelError};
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
        now_ms: i64,
    ) -> StoreFuture<'a, (EffectRecord, bool)>;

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
        let _ = tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(fut));
        Ok(())
    }
}
