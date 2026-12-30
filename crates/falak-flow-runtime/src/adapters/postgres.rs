//! PostgreSQL durable [`FlowStore`] adapter with `FOR UPDATE SKIP LOCKED` claims.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use falak_contracts::{driver::Statement, identity::RequestContext};
use falak_driver_postgres::{PostgresDriver, convert::bind_statement};
use falak_flow::{
    FlowPlan, StepError,
    plan::{canonical_json_bytes, sha256_hex},
    transition::{
        Event, RunEvent, RunState, RunStatus, StepStatus, TransitionCommand, TransitionError,
        WaitDecision, WaitStatus, apply,
    },
};
use serde_json::{Value as JsonValue, json};
use sqlx::{PgPool, Row};

use crate::{
    approval::{DecisionResult, PendingTask, caller_has_role},
    effects::{EffectRecord, EffectStatus, ReconciliationOutcome},
    store::{
        AcceptTriggerRequest, AcceptTriggerResult, ArtifactMeta, AtomicCommandOutcome,
        AuditEventView, ClaimedStep, DeploymentSummary, FlowStore, MetricsSnapshot,
        ModelCallRecord, RunDetail, RunSummary, StoreError, StoreFuture,
    },
    triggers::CronExpr,
};

const PG_SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS falak_flow_schema_migrations (version INTEGER PRIMARY KEY, applied_at_ms BIGINT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS falak_flow_deployments (app TEXT NOT NULL, flow_name TEXT NOT NULL, revision INTEGER NOT NULL, plan_hash TEXT NOT NULL, plan_json TEXT NOT NULL, created_at_ms BIGINT NOT NULL, PRIMARY KEY (app, flow_name, revision))",
    "CREATE TABLE IF NOT EXISTS falak_flow_receipts (app TEXT NOT NULL, source TEXT NOT NULL, delivery_key TEXT NOT NULL, payload_digest TEXT NOT NULL, run_id TEXT NOT NULL, created_at_ms BIGINT NOT NULL, PRIMARY KEY (app, source, delivery_key))",
    "CREATE TABLE IF NOT EXISTS falak_flow_runs (app TEXT NOT NULL, tenant TEXT NOT NULL, run_id TEXT NOT NULL PRIMARY KEY, flow_name TEXT NOT NULL, flow_revision INTEGER NOT NULL, plan_hash TEXT NOT NULL, status TEXT NOT NULL, outcome TEXT, input_revision BIGINT NOT NULL, version BIGINT NOT NULL, cancelled INTEGER NOT NULL, subject TEXT NOT NULL, roles_json TEXT NOT NULL, state_json TEXT NOT NULL, created_at_ms BIGINT NOT NULL, updated_at_ms BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_flow_runs_app_tenant ON falak_flow_runs (app, tenant, created_at_ms DESC)",
    "CREATE TABLE IF NOT EXISTS falak_flow_step_instances (app TEXT NOT NULL, run_id TEXT NOT NULL, step_id TEXT NOT NULL, status TEXT NOT NULL, attempt INTEGER NOT NULL, available_at_ms BIGINT, lease_expires_at_ms BIGINT, lease_owner TEXT, fencing_token BIGINT NOT NULL, PRIMARY KEY (run_id, step_id))",
    "CREATE INDEX IF NOT EXISTS idx_flow_steps_ready ON falak_flow_step_instances (app, status, available_at_ms)",
    "CREATE INDEX IF NOT EXISTS idx_flow_steps_lease ON falak_flow_step_instances (app, status, lease_expires_at_ms)",
    "CREATE TABLE IF NOT EXISTS falak_flow_waits (wait_id TEXT NOT NULL PRIMARY KEY, app TEXT NOT NULL, tenant TEXT NOT NULL, run_id TEXT NOT NULL, flow_name TEXT NOT NULL, flow_revision INTEGER NOT NULL, step_id TEXT NOT NULL, role TEXT NOT NULL, subject_digest TEXT NOT NULL, subject_revision BIGINT NOT NULL, subject_json TEXT NOT NULL, deadline_ms BIGINT NOT NULL, status TEXT NOT NULL, actor TEXT, decided_at_ms BIGINT)",
    "CREATE INDEX IF NOT EXISTS idx_flow_waits_pending ON falak_flow_waits (app, tenant, status, deadline_ms)",
    "CREATE TABLE IF NOT EXISTS falak_flow_decision_receipts (app TEXT NOT NULL, wait_id TEXT NOT NULL, request_key TEXT NOT NULL, status TEXT NOT NULL, actor TEXT NOT NULL, created_at_ms BIGINT NOT NULL, PRIMARY KEY (app, wait_id, request_key))",
    "CREATE TABLE IF NOT EXISTS falak_flow_effects (effect_id TEXT NOT NULL PRIMARY KEY, logical_key TEXT NOT NULL, app TEXT NOT NULL, tenant TEXT NOT NULL, run_id TEXT NOT NULL, step_id TEXT NOT NULL, target TEXT NOT NULL, payload_json TEXT NOT NULL, payload_digest TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, remote_receipt TEXT, output_json TEXT, evidence TEXT, resolved_by TEXT, created_at_ms BIGINT NOT NULL, updated_at_ms BIGINT NOT NULL, UNIQUE (app, logical_key))",
    "CREATE TABLE IF NOT EXISTS falak_flow_budget_entries (app TEXT NOT NULL, scope TEXT NOT NULL, reservation_id TEXT NOT NULL, cap_microcents BIGINT NOT NULL, amount_microcents BIGINT NOT NULL, status TEXT NOT NULL, updated_at_ms BIGINT NOT NULL, PRIMARY KEY (app, scope, reservation_id))",
    "CREATE TABLE IF NOT EXISTS falak_flow_run_events (app TEXT NOT NULL, run_id TEXT NOT NULL, seq BIGINT NOT NULL, at_ms BIGINT NOT NULL, kind TEXT NOT NULL, step_id TEXT, detail TEXT NOT NULL, PRIMARY KEY (run_id, seq))",
    "CREATE TABLE IF NOT EXISTS falak_flow_schedules (app TEXT NOT NULL, flow_name TEXT NOT NULL, cron TEXT NOT NULL, next_run_ms BIGINT NOT NULL, last_fired_ms BIGINT, PRIMARY KEY (app, flow_name))",
    "CREATE TABLE IF NOT EXISTS falak_flow_cursors (app TEXT NOT NULL, consumer TEXT NOT NULL, last_seq BIGINT NOT NULL, PRIMARY KEY (app, consumer))",
    "CREATE TABLE IF NOT EXISTS falak_flow_webhook_nonces (app TEXT NOT NULL, binding TEXT NOT NULL, nonce TEXT NOT NULL, seen_at_ms BIGINT NOT NULL, PRIMARY KEY (app, binding, nonce))",
    "CREATE TABLE IF NOT EXISTS falak_flow_model_calls (call_id TEXT NOT NULL PRIMARY KEY, app TEXT NOT NULL, tenant TEXT NOT NULL, run_id TEXT NOT NULL, step_id TEXT NOT NULL, binding TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL, prompt_revision TEXT NOT NULL, input_tokens BIGINT NOT NULL, output_tokens BIGINT NOT NULL, cost_microcents BIGINT NOT NULL, status TEXT NOT NULL, request_digest TEXT NOT NULL, response_json TEXT NOT NULL, created_at_ms BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_flow_model_calls_app_run ON falak_flow_model_calls (app, run_id, created_at_ms DESC)",
    "CREATE TABLE IF NOT EXISTS falak_flow_artifacts (app TEXT NOT NULL, tenant TEXT NOT NULL, artifact_id TEXT NOT NULL, version BIGINT NOT NULL, sha256 TEXT NOT NULL, media_type TEXT NOT NULL, size_bytes BIGINT NOT NULL, scan_status TEXT NOT NULL, storage_key TEXT NOT NULL, filename TEXT NOT NULL, created_at_ms BIGINT NOT NULL, PRIMARY KEY (app, tenant, artifact_id, version))",
];

type PlanCache = Arc<RwLock<HashMap<(String, String, u32), Arc<FlowPlan>>>>;

/// PostgreSQL-backed durable Flow store sharing the app's [`PostgresDriver`].
#[derive(Clone)]
pub struct PostgresFlowStore {
    driver: PostgresDriver,
    plan_cache: PlanCache,
}

impl PostgresFlowStore {
    pub fn new(driver: PostgresDriver) -> Self {
        Self {
            driver,
            plan_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn pool(&self) -> &PgPool {
        self.driver.pool()
    }

    fn cached_plan(&self, app: &str, flow_name: &str, revision: u32) -> Option<FlowPlan> {
        self.plan_cache
            .read()
            .ok()
            .and_then(|c| {
                c.get(&(app.to_string(), flow_name.to_string(), revision))
                    .cloned()
            })
            .map(|p| (*p).clone())
    }

    fn cache_plan(&self, app: &str, plan: &FlowPlan) {
        if let Ok(mut c) = self.plan_cache.write() {
            c.insert(
                (app.to_string(), plan.name.clone(), plan.revision),
                Arc::new(plan.clone()),
            );
        }
    }
}

fn db_err(e: sqlx::Error) -> StoreError {
    StoreError::Storage(e.to_string())
}

fn run_status_str(s: RunStatus) -> &'static str {
    match s {
        RunStatus::Queued => "queued",
        RunStatus::Running => "running",
        RunStatus::Waiting => "waiting",
        RunStatus::Succeeded => "succeeded",
        RunStatus::NeedsAttention => "needs_attention",
        RunStatus::Failed => "failed",
        RunStatus::Cancelled => "cancelled",
    }
}

fn parse_run_status(s: &str) -> RunStatus {
    match s {
        "running" => RunStatus::Running,
        "waiting" => RunStatus::Waiting,
        "succeeded" => RunStatus::Succeeded,
        "needs_attention" => RunStatus::NeedsAttention,
        "failed" => RunStatus::Failed,
        "cancelled" => RunStatus::Cancelled,
        _ => RunStatus::Queued,
    }
}

fn step_status_str(s: StepStatus) -> &'static str {
    match s {
        StepStatus::Blocked => "blocked",
        StepStatus::Ready => "ready",
        StepStatus::Leased => "leased",
        StepStatus::RetryAt => "retry_at",
        StepStatus::Waiting => "waiting",
        StepStatus::Uncertain => "uncertain",
        StepStatus::Succeeded => "succeeded",
        StepStatus::Failed => "failed",
    }
}

fn wait_status_str(s: WaitStatus) -> &'static str {
    match s {
        WaitStatus::Pending => "pending",
        WaitStatus::Approved => "approved",
        WaitStatus::Rejected => "rejected",
        WaitStatus::Expired => "expired",
    }
}

fn parse_wait_status(s: &str) -> WaitStatus {
    match s {
        "approved" => WaitStatus::Approved,
        "rejected" => WaitStatus::Rejected,
        "expired" => WaitStatus::Expired,
        _ => WaitStatus::Pending,
    }
}

fn map_transition_err(e: TransitionError) -> StoreError {
    match e {
        TransitionError::StaleFence { expected, got } => StoreError::StaleFence { expected, got },
        TransitionError::StaleSubject {
            expected_digest,
            got_digest,
            expected_revision,
            got_revision,
        } => StoreError::StaleSubject {
            expected_digest,
            got_digest,
            expected_revision,
            got_revision,
        },
        TransitionError::WaitConflict(m) => StoreError::Conflict(m),
        TransitionError::InvalidState(m) => StoreError::Conflict(m),
        TransitionError::OutputTooLarge { bytes, max } => {
            StoreError::InvalidInput(format!("output {bytes} bytes exceeds {max}"))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn sync_run_state(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    app: &str,
    tenant: &str,
    plan: &FlowPlan,
    state: &RunState,
    prev_event_count: usize,
    expected_version: i64,
    now_ms: i64,
) -> Result<(), StoreError> {
    let state_json =
        serde_json::to_string(state).map_err(|e| StoreError::Storage(e.to_string()))?;
    let updated = sqlx::query(
        "UPDATE falak_flow_runs SET status = $1, outcome = $2, version = version + 1, cancelled = $3, state_json = $4, updated_at_ms = $5 WHERE run_id = $6 AND app = $7 AND version = $8",
    )
    .bind(run_status_str(state.status))
    .bind(state.outcome.as_deref())
    .bind(i32::from(state.cancelled))
    .bind(&state_json)
    .bind(now_ms)
    .bind(&state.run_id)
    .bind(app)
    .bind(expected_version)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    if updated.rows_affected() != 1 {
        return Err(StoreError::Conflict(
            "concurrent run modification detected".into(),
        ));
    }

    for inst in state.steps.values() {
        sqlx::query(
            "INSERT INTO falak_flow_step_instances (app, run_id, step_id, status, attempt, available_at_ms, lease_expires_at_ms, lease_owner, fencing_token) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT (run_id, step_id) DO UPDATE SET status = EXCLUDED.status, attempt = EXCLUDED.attempt, available_at_ms = EXCLUDED.available_at_ms, lease_expires_at_ms = EXCLUDED.lease_expires_at_ms, lease_owner = EXCLUDED.lease_owner, fencing_token = EXCLUDED.fencing_token",
        )
        .bind(app)
        .bind(&state.run_id)
        .bind(&inst.step_id)
        .bind(step_status_str(inst.status))
        .bind(inst.attempt as i32)
        .bind(inst.available_at_ms)
        .bind(inst.lease_expires_at_ms)
        .bind(inst.lease_owner.as_deref())
        .bind(inst.fencing_token as i64)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    }

    for wait in state.waits.values() {
        let subject_json = match plan.steps.get(&wait.step_id).map(|s| &s.kind) {
            Some(falak_flow::StepKind::Approval { subject, .. }) => {
                resolve_preview_subject(subject, state).to_string()
            }
            _ => "{}".into(),
        };
        sqlx::query(
            "INSERT INTO falak_flow_waits (wait_id, app, tenant, run_id, flow_name, flow_revision, step_id, role, subject_digest, subject_revision, subject_json, deadline_ms, status, actor, decided_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
             ON CONFLICT (wait_id) DO UPDATE SET status = EXCLUDED.status, actor = EXCLUDED.actor, decided_at_ms = EXCLUDED.decided_at_ms",
        )
        .bind(&wait.wait_id)
        .bind(app)
        .bind(tenant)
        .bind(&state.run_id)
        .bind(&state.flow_name)
        .bind(state.flow_revision as i32)
        .bind(&wait.step_id)
        .bind(&wait.role)
        .bind(&wait.subject_digest)
        .bind(wait.subject_revision as i64)
        .bind(&subject_json)
        .bind(wait.deadline_ms)
        .bind(wait_status_str(wait.status))
        .bind(wait.actor.as_deref())
        .bind(wait.decided_at_ms)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    }

    for ev in state.events.iter().skip(prev_event_count) {
        sqlx::query(
            "INSERT INTO falak_flow_run_events (app, run_id, seq, at_ms, kind, step_id, detail) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (run_id, seq) DO NOTHING",
        )
        .bind(app)
        .bind(&state.run_id)
        .bind(ev.seq as i64)
        .bind(ev.at_ms)
        .bind(&ev.kind)
        .bind(ev.step_id.as_deref())
        .bind(&ev.detail)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    }
    Ok(())
}

fn resolve_preview_subject(selector: &str, state: &RunState) -> JsonValue {
    match falak_flow::validate::parse_selector(selector) {
        Ok(falak_flow::validate::Selector::Input { path }) => descend(&state.input, &path),
        Ok(falak_flow::validate::Selector::Var { path }) => path
            .split_first()
            .and_then(|(first, rest)| state.vars.get(first).map(|v| descend(v, rest)))
            .unwrap_or(JsonValue::Null),
        Ok(falak_flow::validate::Selector::StepOutput { step_id, path }) => state
            .steps
            .get(&step_id)
            .and_then(|s| s.output.as_ref())
            .map_or(JsonValue::Null, |o| descend(o, &path)),
        Err(_) => JsonValue::Null,
    }
}

fn descend(root: &JsonValue, path: &[String]) -> JsonValue {
    let mut cur = root;
    for seg in path {
        match cur.get(seg) {
            Some(next) => cur = next,
            None => return JsonValue::Null,
        }
    }
    cur.clone()
}

async fn load_plan_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    app: &str,
    flow_name: &str,
    revision: u32,
) -> Result<FlowPlan, StoreError> {
    let row = sqlx::query(
        "SELECT plan_json FROM falak_flow_deployments WHERE app = $1 AND flow_name = $2 AND revision = $3",
    )
    .bind(app)
    .bind(flow_name)
    .bind(revision as i32)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or(StoreError::NotFound)?;
    let json: String = row.get(0);
    serde_json::from_str(&json).map_err(|e| StoreError::Storage(e.to_string()))
}

impl FlowStore for PostgresFlowStore {
    fn migrate(&self) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            for stmt in PG_SCHEMA {
                sqlx::query(stmt).execute(&mut *tx).await.map_err(db_err)?;
            }
            // Schema v2 upgrade: add payload_digest to pre-existing v1 falak_flow_effects tables.
            sqlx::query(
                "ALTER TABLE falak_flow_effects ADD COLUMN IF NOT EXISTS payload_digest TEXT NOT NULL DEFAULT ''",
            )
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
            sqlx::query(
                "INSERT INTO falak_flow_schema_migrations (version, applied_at_ms) VALUES (1, $1) ON CONFLICT (version) DO NOTHING",
            )
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            sqlx::query(
                "INSERT INTO falak_flow_schema_migrations (version, applied_at_ms) VALUES (2, $1) ON CONFLICT (version) DO NOTHING",
            )
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            Ok(())
        })
    }

    fn publish_deployment<'a>(&'a self, app: &'a str, plan: &'a FlowPlan) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let plan_json = plan.to_canonical_json_pretty();
            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            let existing = sqlx::query(
                "SELECT plan_hash FROM falak_flow_deployments WHERE app = $1 AND flow_name = $2 AND revision = $3",
            )
            .bind(app)
            .bind(&plan.name)
            .bind(plan.revision as i32)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
            if let Some(row) = existing {
                let hash: String = row.get(0);
                if hash != plan.content_hash {
                    return Err(StoreError::Conflict(format!(
                        "flow `{}` revision {} is immutable (existing hash {hash}, new hash {})",
                        plan.name, plan.revision, plan.content_hash
                    )));
                }
                return Ok(());
            }
            sqlx::query(
                "INSERT INTO falak_flow_deployments (app, flow_name, revision, plan_hash, plan_json, created_at_ms) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(app)
            .bind(&plan.name)
            .bind(plan.revision as i32)
            .bind(&plan.content_hash)
            .bind(&plan_json)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            self.cache_plan(app, plan);
            Ok(())
        })
    }

    fn get_deployment<'a>(
        &'a self,
        app: &'a str,
        flow_name: &'a str,
        revision: u32,
    ) -> StoreFuture<'a, Option<FlowPlan>> {
        Box::pin(async move {
            if let Some(plan) = self.cached_plan(app, flow_name, revision) {
                return Ok(Some(plan));
            }
            let row = sqlx::query(
                "SELECT plan_json FROM falak_flow_deployments WHERE app = $1 AND flow_name = $2 AND revision = $3",
            )
            .bind(app)
            .bind(flow_name)
            .bind(revision as i32)
            .fetch_optional(self.pool())
            .await
            .map_err(db_err)?;
            match row {
                Some(r) => {
                    let json: String = r.get(0);
                    let plan: FlowPlan = serde_json::from_str(&json)
                        .map_err(|e| StoreError::Storage(e.to_string()))?;
                    self.cache_plan(app, &plan);
                    Ok(Some(plan))
                }
                None => Ok(None),
            }
        })
    }

    fn latest_deployment<'a>(
        &'a self,
        app: &'a str,
        flow_name: &'a str,
    ) -> StoreFuture<'a, Option<FlowPlan>> {
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT plan_json FROM falak_flow_deployments WHERE app = $1 AND flow_name = $2 ORDER BY revision DESC LIMIT 1",
            )
            .bind(app)
            .bind(flow_name)
            .fetch_optional(self.pool())
            .await
            .map_err(db_err)?;
            match row {
                Some(r) => {
                    let json: String = r.get(0);
                    Ok(Some(
                        serde_json::from_str(&json)
                            .map_err(|e| StoreError::Storage(e.to_string()))?,
                    ))
                }
                None => Ok(None),
            }
        })
    }

    fn accept_trigger(
        &self,
        req: AcceptTriggerRequest,
        now_ms: i64,
    ) -> StoreFuture<'_, AcceptTriggerResult> {
        Box::pin(async move {
            let payload_digest = sha256_hex(&canonical_json_bytes(&req.input));
            let mut tx = self.pool().begin().await.map_err(db_err)?;

            if let Some(existing) = sqlx::query(
                "SELECT payload_digest, run_id FROM falak_flow_receipts WHERE app = $1 AND source = $2 AND delivery_key = $3",
            )
            .bind(&req.app)
            .bind(&req.source)
            .bind(&req.delivery_key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            {
                let old_digest: String = existing.get(0);
                let run_id: String = existing.get(1);
                if old_digest != payload_digest {
                    return Err(StoreError::Conflict(format!(
                        "idempotency key `{}` already used with a different payload",
                        req.delivery_key
                    )));
                }
                let run_row = sqlx::query(
                    "SELECT flow_name, flow_revision, status FROM falak_flow_runs WHERE run_id = $1",
                )
                .bind(&run_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?;
                let flow_name: String = run_row.get(0);
                let flow_revision: i32 = run_row.get(1);
                let status_str: String = run_row.get(2);
                tx.commit().await.map_err(db_err)?;
                return Ok(AcceptTriggerResult {
                    run_id,
                    flow_name,
                    flow_revision: flow_revision as u32,
                    duplicate: true,
                    status: parse_run_status(&status_str),
                });
            }

            let dep_row = sqlx::query(
                "SELECT plan_json FROM falak_flow_deployments WHERE app = $1 AND flow_name = $2 ORDER BY revision DESC LIMIT 1",
            )
            .bind(&req.app)
            .bind(&req.flow_name)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(StoreError::NotFound)?;
            let plan_json: String = dep_row.get(0);
            let plan: FlowPlan =
                serde_json::from_str(&plan_json).map_err(|e| StoreError::Storage(e.to_string()))?;

            let run_id = uuid::Uuid::new_v4().to_string();
            let mut state = RunState::new(&plan, &run_id, req.input, req.input_revision);
            state.initiator = Some(req.subject.clone());
            apply(&plan, &mut state, Event::Start, now_ms).map_err(map_transition_err)?;

            let roles_json = serde_json::to_string(&req.roles)
                .map_err(|e| StoreError::Storage(e.to_string()))?;
            let state_json =
                serde_json::to_string(&state).map_err(|e| StoreError::Storage(e.to_string()))?;

            sqlx::query(
                "INSERT INTO falak_flow_receipts (app, source, delivery_key, payload_digest, run_id, created_at_ms) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(&req.app)
            .bind(&req.source)
            .bind(&req.delivery_key)
            .bind(&payload_digest)
            .bind(&run_id)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

            sqlx::query(
                "INSERT INTO falak_flow_runs (app, tenant, run_id, flow_name, flow_revision, plan_hash, status, outcome, input_revision, version, cancelled, subject, roles_json, state_json, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1, 0, $10, $11, $12, $13, $14)",
            )
            .bind(&req.app)
            .bind(&req.tenant)
            .bind(&run_id)
            .bind(&plan.name)
            .bind(plan.revision as i32)
            .bind(&plan.content_hash)
            .bind(run_status_str(state.status))
            .bind(state.outcome.as_deref())
            .bind(req.input_revision as i64)
            .bind(&req.subject)
            .bind(&roles_json)
            .bind(&state_json)
            .bind(now_ms)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

            sync_run_state(&mut tx, &req.app, &req.tenant, &plan, &state, 0, 1, now_ms).await?;
            tx.commit().await.map_err(db_err)?;
            Ok(AcceptTriggerResult {
                run_id,
                flow_name: plan.name,
                flow_revision: plan.revision,
                duplicate: false,
                status: state.status,
            })
        })
    }

    fn claim_ready<'a>(
        &'a self,
        app: &'a str,
        worker_id: &'a str,
        lease_ms: i64,
        limit: usize,
        now_ms: i64,
    ) -> StoreFuture<'a, Vec<ClaimedStep>> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            let candidates = sqlx::query(
                "SELECT run_id, step_id FROM falak_flow_step_instances WHERE app = $1 AND status = 'ready' AND (available_at_ms IS NULL OR available_at_ms <= $2) ORDER BY available_at_ms, run_id, step_id LIMIT $3 FOR UPDATE SKIP LOCKED",
            )
            .bind(app)
            .bind(now_ms)
            .bind(limit as i64)
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?;

            let mut claimed = Vec::new();
            for row in candidates {
                let run_id: String = row.get(0);
                let step_id: String = row.get(1);
                let Some(rr) = sqlx::query(
                    "SELECT tenant, flow_name, flow_revision, version, subject, roles_json, state_json FROM falak_flow_runs WHERE run_id = $1 AND app = $2 FOR UPDATE",
                )
                .bind(&run_id)
                .bind(app)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?
                else {
                    continue;
                };
                let tenant: String = rr.get(0);
                let flow_name: String = rr.get(1);
                let flow_revision: i32 = rr.get(2);
                let version: i64 = rr.get(3);
                let subject: String = rr.get(4);
                let roles_json: String = rr.get(5);
                let state_json: String = rr.get(6);
                let roles: Vec<String> = serde_json::from_str(&roles_json).unwrap_or_default();
                let mut state: RunState = serde_json::from_str(&state_json)
                    .map_err(|e| StoreError::Storage(e.to_string()))?;
                let plan = load_plan_in_tx(&mut tx, app, &flow_name, flow_revision as u32).await?;
                let prev_events = state.events.len();

                let cmds = match apply(
                    &plan,
                    &mut state,
                    Event::Claim {
                        step_id: step_id.clone(),
                        worker_id: worker_id.to_string(),
                        lease_ms,
                    },
                    now_ms,
                ) {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                sync_run_state(
                    &mut tx,
                    app,
                    &tenant,
                    &plan,
                    &state,
                    prev_events,
                    version,
                    now_ms,
                )
                .await?;
                for cmd in cmds {
                    if let TransitionCommand::DispatchAction {
                        step_id,
                        uses,
                        input,
                        attempt,
                        fencing_token,
                    } = cmd
                    {
                        claimed.push(ClaimedStep {
                            app: app.to_string(),
                            tenant: tenant.clone(),
                            run_id: run_id.clone(),
                            step_id,
                            uses,
                            input,
                            attempt,
                            fencing_token,
                            lease_expires_at_ms: now_ms.saturating_add(lease_ms),
                            subject: subject.clone(),
                            roles: roles.clone(),
                            input_revision: state.input_revision,
                        });
                    }
                }
            }
            tx.commit().await.map_err(db_err)?;
            Ok(claimed)
        })
    }

    fn commit_step<'a>(
        &'a self,
        app: &'a str,
        run_id: &'a str,
        step_id: &'a str,
        fencing_token: u64,
        output: JsonValue,
        now_ms: i64,
    ) -> StoreFuture<'a, RunStatus> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            let rr = sqlx::query(
                "SELECT tenant, flow_name, flow_revision, version, state_json FROM falak_flow_runs WHERE run_id = $1 AND app = $2 FOR UPDATE",
            )
            .bind(run_id)
            .bind(app)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(StoreError::NotFound)?;
            let tenant: String = rr.get(0);
            let flow_name: String = rr.get(1);
            let flow_revision: i32 = rr.get(2);
            let version: i64 = rr.get(3);
            let state_json: String = rr.get(4);
            let mut state: RunState = serde_json::from_str(&state_json)
                .map_err(|e| StoreError::Storage(e.to_string()))?;
            let plan = load_plan_in_tx(&mut tx, app, &flow_name, flow_revision as u32).await?;
            let prev_events = state.events.len();

            apply(
                &plan,
                &mut state,
                Event::Complete {
                    step_id: step_id.to_string(),
                    fencing_token,
                    output,
                },
                now_ms,
            )
            .map_err(map_transition_err)?;
            sync_run_state(
                &mut tx,
                app,
                &tenant,
                &plan,
                &state,
                prev_events,
                version,
                now_ms,
            )
            .await?;
            tx.commit().await.map_err(db_err)?;
            Ok(state.status)
        })
    }

    fn fail_step<'a>(
        &'a self,
        app: &'a str,
        run_id: &'a str,
        step_id: &'a str,
        fencing_token: u64,
        error: StepError,
        now_ms: i64,
    ) -> StoreFuture<'a, RunStatus> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            let rr = sqlx::query(
                "SELECT tenant, flow_name, flow_revision, version, state_json FROM falak_flow_runs WHERE run_id = $1 AND app = $2 FOR UPDATE",
            )
            .bind(run_id)
            .bind(app)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(StoreError::NotFound)?;
            let tenant: String = rr.get(0);
            let flow_name: String = rr.get(1);
            let flow_revision: i32 = rr.get(2);
            let version: i64 = rr.get(3);
            let state_json: String = rr.get(4);
            let mut state: RunState = serde_json::from_str(&state_json)
                .map_err(|e| StoreError::Storage(e.to_string()))?;
            let plan = load_plan_in_tx(&mut tx, app, &flow_name, flow_revision as u32).await?;
            let prev_events = state.events.len();

            apply(
                &plan,
                &mut state,
                Event::Fail {
                    step_id: step_id.to_string(),
                    fencing_token,
                    error,
                },
                now_ms,
            )
            .map_err(map_transition_err)?;
            sync_run_state(
                &mut tx,
                app,
                &tenant,
                &plan,
                &state,
                prev_events,
                version,
                now_ms,
            )
            .await?;
            tx.commit().await.map_err(db_err)?;
            Ok(state.status)
        })
    }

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
    ) -> StoreFuture<'a, DecisionResult> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            let wr = sqlx::query(
                "SELECT run_id, role, tenant FROM falak_flow_waits WHERE wait_id = $1 AND app = $2 FOR UPDATE",
            )
            .bind(wait_id)
            .bind(app)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(StoreError::NotFound)?;
            let run_id: String = wr.get(0);
            let required_role: String = wr.get(1);
            let wait_tenant: String = wr.get(2);
            if wait_tenant != tenant {
                return Err(StoreError::NotFound);
            }
            if !required_role.is_empty() && !caller_has_role(roles, &required_role) {
                return Err(StoreError::Forbidden(format!(
                    "caller lacks required role `{required_role}`"
                )));
            }
            if let Some(prev) = sqlx::query(
                "SELECT status, actor FROM falak_flow_decision_receipts WHERE app = $1 AND wait_id = $2 AND request_key = $3",
            )
            .bind(app)
            .bind(wait_id)
            .bind(request_key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            {
                let status_str: String = prev.get(0);
                let prev_actor: String = prev.get(1);
                tx.commit().await.map_err(db_err)?;
                return Ok(DecisionResult {
                    wait_id: wait_id.to_string(),
                    run_id,
                    status: parse_wait_status(&status_str),
                    actor: prev_actor,
                    duplicate: true,
                });
            }
            let rr = sqlx::query(
                "SELECT flow_name, flow_revision, version, state_json FROM falak_flow_runs WHERE run_id = $1 AND app = $2 FOR UPDATE",
            )
            .bind(&run_id)
            .bind(app)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            let flow_name: String = rr.get(0);
            let flow_revision: i32 = rr.get(1);
            let version: i64 = rr.get(2);
            let state_json: String = rr.get(3);
            let mut state: RunState = serde_json::from_str(&state_json)
                .map_err(|e| StoreError::Storage(e.to_string()))?;
            let plan = load_plan_in_tx(&mut tx, app, &flow_name, flow_revision as u32).await?;
            let prev_events = state.events.len();
            apply(
                &plan,
                &mut state,
                Event::ResolveWait {
                    wait_id: wait_id.to_string(),
                    decision,
                    expected_subject_digest: expected_digest.to_string(),
                    expected_revision,
                    actor: actor.to_string(),
                },
                now_ms,
            )
            .map_err(map_transition_err)?;
            let final_status = state
                .waits
                .get(wait_id)
                .map_or(WaitStatus::Approved, |w| w.status);
            sync_run_state(
                &mut tx,
                app,
                tenant,
                &plan,
                &state,
                prev_events,
                version,
                now_ms,
            )
            .await?;
            sqlx::query(
                "INSERT INTO falak_flow_decision_receipts (app, wait_id, request_key, status, actor, created_at_ms) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(app)
            .bind(wait_id)
            .bind(request_key)
            .bind(wait_status_str(final_status))
            .bind(actor)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            Ok(DecisionResult {
                wait_id: wait_id.to_string(),
                run_id,
                status: final_status,
                actor: actor.to_string(),
                duplicate: false,
            })
        })
    }

    fn recover_due<'a>(&'a self, app: &'a str, now_ms: i64) -> StoreFuture<'a, usize> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            let run_ids = sqlx::query(
                "SELECT DISTINCT run_id FROM (\
                   SELECT run_id FROM falak_flow_step_instances WHERE app = $1 AND ((status = 'retry_at' AND available_at_ms <= $2) OR (status = 'leased' AND lease_expires_at_ms <= $3)) \
                   UNION \
                   SELECT run_id FROM falak_flow_waits WHERE app = $4 AND status = 'pending' AND deadline_ms <= $5\
                 ) t",
            )
            .bind(app)
            .bind(now_ms)
            .bind(now_ms)
            .bind(app)
            .bind(now_ms)
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?;
            let mut recovered = 0_usize;
            for r in run_ids {
                let run_id: String = r.get(0);
                let Some(rr) = sqlx::query(
                    "SELECT tenant, flow_name, flow_revision, version, state_json FROM falak_flow_runs WHERE run_id = $1 AND app = $2 FOR UPDATE",
                )
                .bind(&run_id)
                .bind(app)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?
                else {
                    continue;
                };
                let tenant: String = rr.get(0);
                let flow_name: String = rr.get(1);
                let flow_revision: i32 = rr.get(2);
                let version: i64 = rr.get(3);
                let state_json: String = rr.get(4);
                let mut state: RunState = serde_json::from_str(&state_json)
                    .map_err(|e| StoreError::Storage(e.to_string()))?;
                let plan = load_plan_in_tx(&mut tx, app, &flow_name, flow_revision as u32).await?;
                let prev_events = state.events.len();
                if apply(&plan, &mut state, Event::Tick, now_ms).is_ok()
                    && state.events.len() > prev_events
                {
                    sync_run_state(
                        &mut tx,
                        app,
                        &tenant,
                        &plan,
                        &state,
                        prev_events,
                        version,
                        now_ms,
                    )
                    .await?;
                    recovered += 1;
                }
            }
            tx.commit().await.map_err(db_err)?;
            Ok(recovered)
        })
    }

    fn cancel_run<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        run_id: &'a str,
        actor: &'a str,
        reason: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, RunStatus> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            let rr = sqlx::query(
                "SELECT tenant, flow_name, flow_revision, version, state_json FROM falak_flow_runs WHERE run_id = $1 AND app = $2 FOR UPDATE",
            )
            .bind(run_id)
            .bind(app)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(StoreError::NotFound)?;
            let run_tenant: String = rr.get(0);
            if run_tenant != tenant {
                return Err(StoreError::NotFound);
            }
            let flow_name: String = rr.get(1);
            let flow_revision: i32 = rr.get(2);
            let version: i64 = rr.get(3);
            let state_json: String = rr.get(4);
            let mut state: RunState = serde_json::from_str(&state_json)
                .map_err(|e| StoreError::Storage(e.to_string()))?;
            let plan = load_plan_in_tx(&mut tx, app, &flow_name, flow_revision as u32).await?;
            let prev_events = state.events.len();
            apply(
                &plan,
                &mut state,
                Event::Cancel {
                    actor: actor.to_string(),
                    reason: reason.to_string(),
                },
                now_ms,
            )
            .map_err(map_transition_err)?;
            sync_run_state(
                &mut tx,
                app,
                tenant,
                &plan,
                &state,
                prev_events,
                version,
                now_ms,
            )
            .await?;
            tx.commit().await.map_err(db_err)?;
            Ok(state.status)
        })
    }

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
    ) -> StoreFuture<'a, (EffectRecord, bool)> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            if let Some(row) = sqlx::query(
                "SELECT effect_id, logical_key, app, tenant, run_id, step_id, target, payload_json, payload_digest, status, remote_receipt, output_json, evidence, resolved_by, created_at_ms, updated_at_ms FROM falak_flow_effects WHERE app = $1 AND logical_key = $2 FOR UPDATE",
            )
            .bind(app)
            .bind(logical_key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            {
                let rec = effect_from_pg_row(&row);
                tx.commit().await.map_err(db_err)?;
                if !rec.payload_digest.is_empty()
                    && !payload_digest.is_empty()
                    && rec.payload_digest != payload_digest
                {
                    return Err(StoreError::Conflict(format!(
                        "effect `{logical_key}` payload digest mismatch"
                    )));
                }
                if rec.status == EffectStatus::Uncertain {
                    return Err(StoreError::Conflict(format!(
                        "effect `{logical_key}` outcome is uncertain; reconcile before retrying"
                    )));
                }
                return Ok((rec, false));
            }
            let rec = EffectRecord {
                effect_id: uuid::Uuid::new_v4().to_string(),
                logical_key: logical_key.to_string(),
                app: app.to_string(),
                tenant: tenant.to_string(),
                run_id: run_id.to_string(),
                step_id: step_id.to_string(),
                target: target.to_string(),
                payload_json: payload_json.to_string(),
                payload_digest: payload_digest.to_string(),
                status: EffectStatus::Pending,
                remote_receipt: None,
                output_json: None,
                evidence: None,
                resolved_by: None,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            };
            sqlx::query(
                "INSERT INTO falak_flow_effects (effect_id, logical_key, app, tenant, run_id, step_id, target, payload_json, payload_digest, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending', $10, $11)",
            )
            .bind(&rec.effect_id)
            .bind(&rec.logical_key)
            .bind(&rec.app)
            .bind(&rec.tenant)
            .bind(&rec.run_id)
            .bind(&rec.step_id)
            .bind(&rec.target)
            .bind(&rec.payload_json)
            .bind(&rec.payload_digest)
            .bind(now_ms)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            Ok((rec, true))
        })
    }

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
    ) -> StoreFuture<'a, AtomicCommandOutcome> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
                .bind(format!("{app}:{logical_key}"))
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            if let Some(row) = sqlx::query(
                "SELECT effect_id, logical_key, app, tenant, run_id, step_id, target, payload_json, payload_digest, status, remote_receipt, output_json, evidence, resolved_by, created_at_ms, updated_at_ms FROM falak_flow_effects WHERE app = $1 AND logical_key = $2 FOR UPDATE",
            )
            .bind(app)
            .bind(logical_key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            {
                let rec = effect_from_pg_row(&row);
                if !rec.payload_digest.is_empty()
                    && !payload_digest.is_empty()
                    && rec.payload_digest != payload_digest
                {
                    return Err(StoreError::Conflict(format!(
                        "effect `{logical_key}` already recorded with a different payload digest"
                    )));
                }
                if rec.status == EffectStatus::Uncertain {
                    return Err(StoreError::Conflict(format!(
                        "effect `{logical_key}` outcome is uncertain; reconcile before retrying"
                    )));
                }
                if rec.status == EffectStatus::Succeeded
                    && let Some(out_str) = &rec.output_json
                    && let Ok(output) = serde_json::from_str::<JsonValue>(out_str)
                {
                    let rows_affected = output
                        .get("rows_affected")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0);
                    tx.commit().await.map_err(db_err)?;
                    return Ok(AtomicCommandOutcome {
                        effect: rec,
                        output,
                        rows_affected,
                        replayed: true,
                    });
                }
            }

            // Set PostgreSQL Row-Level Security session variables inside this transaction.
            let rls_tenant = req_ctx
                .principal
                .as_ref()
                .and_then(|p| p.tenant.as_deref())
                .unwrap_or("");
            let rls_subject = req_ctx
                .principal
                .as_ref()
                .map(|p| p.subject.as_str())
                .unwrap_or("");
            let rls_roles = req_ctx
                .principal
                .as_ref()
                .map(|p| p.roles.join(","))
                .unwrap_or_default();
            sqlx::query(
                "SELECT set_config('falak.tenant_id', $1, true), set_config('falak.subject', $2, true), set_config('falak.roles', $3, true)",
            )
            .bind(rls_tenant)
            .bind(rls_subject)
            .bind(rls_roles)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

            let mut rows_affected = 0_u64;
            for stmt in &statements {
                let args = bind_statement(stmt);
                let res = sqlx::query_with(&stmt.sql, args)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                rows_affected = rows_affected.saturating_add(res.rows_affected());
            }

            let output = json!({
                "command": target,
                "applied": rows_affected > 0,
                "rows_affected": rows_affected,
                "effect_key": logical_key,
            });
            let out_str = output.to_string();
            let receipt = format!("rows:{rows_affected}");
            let effect_id = uuid::Uuid::new_v4().to_string();

            sqlx::query(
                "INSERT INTO falak_flow_effects (effect_id, logical_key, app, tenant, run_id, step_id, target, payload_json, payload_digest, status, remote_receipt, output_json, created_at_ms, updated_at_ms) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'succeeded', $10, $11, $12, $13) \
                 ON CONFLICT (app, logical_key) DO UPDATE SET status = 'succeeded', payload_digest = EXCLUDED.payload_digest, remote_receipt = EXCLUDED.remote_receipt, output_json = EXCLUDED.output_json, updated_at_ms = EXCLUDED.updated_at_ms",
            )
            .bind(&effect_id)
            .bind(logical_key)
            .bind(app)
            .bind(tenant)
            .bind(run_id)
            .bind(step_id)
            .bind(target)
            .bind(payload_json)
            .bind(payload_digest)
            .bind(&receipt)
            .bind(&out_str)
            .bind(now_ms)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

            let saved = sqlx::query(
                "SELECT effect_id, logical_key, app, tenant, run_id, step_id, target, payload_json, payload_digest, status, remote_receipt, output_json, evidence, resolved_by, created_at_ms, updated_at_ms FROM falak_flow_effects WHERE app = $1 AND logical_key = $2",
            )
            .bind(app)
            .bind(logical_key)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            let effect = effect_from_pg_row(&saved);
            tx.commit().await.map_err(db_err)?;
            Ok(AtomicCommandOutcome {
                effect,
                output,
                rows_affected,
                replayed: false,
            })
        })
    }

    fn renew_lease<'a>(
        &'a self,
        app: &'a str,
        run_id: &'a str,
        step_id: &'a str,
        fencing_token: u64,
        lease_ms: i64,
        now_ms: i64,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            // Renew through the run state machine so the serialized state and the step
            // instance row always agree; an older snapshot can never undo a renewal.
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            let Some(rr) = sqlx::query(
                "SELECT tenant, flow_name, flow_revision, version, state_json FROM falak_flow_runs WHERE run_id = $1 AND app = $2 FOR UPDATE",
            )
            .bind(run_id)
            .bind(app)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            else {
                return Ok(false);
            };
            let tenant: String = rr.get(0);
            let flow_name: String = rr.get(1);
            let flow_revision: i64 = rr.get(2);
            let version: i64 = rr.get(3);
            let state_json: String = rr.get(4);
            let mut state: RunState = serde_json::from_str(&state_json)
                .map_err(|e| StoreError::Storage(e.to_string()))?;
            let plan = load_plan_in_tx(&mut tx, app, &flow_name, flow_revision as u32).await?;
            let prev_events = state.events.len();
            match apply(
                &plan,
                &mut state,
                Event::RenewLease {
                    step_id: step_id.to_string(),
                    fencing_token,
                    lease_ms,
                },
                now_ms,
            ) {
                Ok(_) => {}
                Err(TransitionError::StaleFence { .. } | TransitionError::InvalidState(_)) => {
                    return Ok(false);
                }
                Err(e) => return Err(map_transition_err(e)),
            }
            sync_run_state(
                &mut tx,
                app,
                &tenant,
                &plan,
                &state,
                prev_events,
                version,
                now_ms,
            )
            .await?;
            tx.commit().await.map_err(db_err)?;
            Ok(true)
        })
    }

    fn record_model_call<'a>(&'a self, record: &'a ModelCallRecord) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO falak_flow_model_calls (call_id, app, tenant, run_id, step_id, binding, provider, model, prompt_revision, input_tokens, output_tokens, cost_microcents, status, request_digest, response_json, created_at_ms) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) \
                 ON CONFLICT (call_id) DO NOTHING",
            )
            .bind(&record.call_id)
            .bind(&record.app)
            .bind(&record.tenant)
            .bind(&record.run_id)
            .bind(&record.step_id)
            .bind(&record.binding)
            .bind(&record.provider)
            .bind(&record.model)
            .bind(&record.prompt_revision)
            .bind(record.input_tokens as i64)
            .bind(record.output_tokens as i64)
            .bind(record.cost_microcents as i64)
            .bind(&record.status)
            .bind(&record.request_digest)
            .bind(&record.response_json)
            .bind(record.created_at_ms)
            .execute(self.pool())
            .await
            .map_err(db_err)?;
            Ok(())
        })
    }

    fn list_model_calls<'a>(
        &'a self,
        app: &'a str,
        tenant: Option<&'a str>,
        run_id: Option<&'a str>,
        limit: usize,
    ) -> StoreFuture<'a, Vec<ModelCallRecord>> {
        Box::pin(async move {
            let lim = limit.clamp(1, 500) as i64;
            let rows = match (tenant, run_id) {
                (Some(t), Some(r)) => {
                    sqlx::query(
                        "SELECT call_id, app, tenant, run_id, step_id, binding, provider, model, prompt_revision, input_tokens, output_tokens, cost_microcents, status, request_digest, response_json, created_at_ms FROM falak_flow_model_calls WHERE app = $1 AND tenant = $2 AND run_id = $3 ORDER BY created_at_ms DESC LIMIT $4",
                    )
                    .bind(app)
                    .bind(t)
                    .bind(r)
                    .bind(lim)
                    .fetch_all(self.pool())
                    .await
                    .map_err(db_err)?
                }
                (Some(t), None) => {
                    sqlx::query(
                        "SELECT call_id, app, tenant, run_id, step_id, binding, provider, model, prompt_revision, input_tokens, output_tokens, cost_microcents, status, request_digest, response_json, created_at_ms FROM falak_flow_model_calls WHERE app = $1 AND tenant = $2 ORDER BY created_at_ms DESC LIMIT $3",
                    )
                    .bind(app)
                    .bind(t)
                    .bind(lim)
                    .fetch_all(self.pool())
                    .await
                    .map_err(db_err)?
                }
                (None, Some(r)) => {
                    sqlx::query(
                        "SELECT call_id, app, tenant, run_id, step_id, binding, provider, model, prompt_revision, input_tokens, output_tokens, cost_microcents, status, request_digest, response_json, created_at_ms FROM falak_flow_model_calls WHERE app = $1 AND run_id = $2 ORDER BY created_at_ms DESC LIMIT $3",
                    )
                    .bind(app)
                    .bind(r)
                    .bind(lim)
                    .fetch_all(self.pool())
                    .await
                    .map_err(db_err)?
                }
                (None, None) => {
                    sqlx::query(
                        "SELECT call_id, app, tenant, run_id, step_id, binding, provider, model, prompt_revision, input_tokens, output_tokens, cost_microcents, status, request_digest, response_json, created_at_ms FROM falak_flow_model_calls WHERE app = $1 ORDER BY created_at_ms DESC LIMIT $2",
                    )
                    .bind(app)
                    .bind(lim)
                    .fetch_all(self.pool())
                    .await
                    .map_err(db_err)?
                }
            };
            Ok(rows
                .into_iter()
                .map(|r| ModelCallRecord {
                    call_id: r.get(0),
                    app: r.get(1),
                    tenant: r.get(2),
                    run_id: r.get(3),
                    step_id: r.get(4),
                    binding: r.get(5),
                    provider: r.get(6),
                    model: r.get(7),
                    prompt_revision: r.get(8),
                    input_tokens: r.get::<i64, _>(9) as u64,
                    output_tokens: r.get::<i64, _>(10) as u64,
                    cost_microcents: r.get::<i64, _>(11) as u64,
                    status: r.get(12),
                    request_digest: r.get(13),
                    response_json: r.get(14),
                    created_at_ms: r.get(15),
                })
                .collect())
        })
    }

    fn record_artifact<'a>(&'a self, meta: &'a ArtifactMeta) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO falak_flow_artifacts (app, tenant, artifact_id, version, sha256, media_type, size_bytes, scan_status, storage_key, filename, created_at_ms) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
                 ON CONFLICT (app, tenant, artifact_id, version) DO UPDATE SET scan_status = EXCLUDED.scan_status",
            )
            .bind(&meta.app)
            .bind(&meta.tenant)
            .bind(&meta.artifact_id)
            .bind(meta.version as i64)
            .bind(&meta.sha256)
            .bind(&meta.media_type)
            .bind(meta.size_bytes as i64)
            .bind(&meta.scan_status)
            .bind(&meta.storage_key)
            .bind(&meta.filename)
            .bind(meta.created_at_ms)
            .execute(self.pool())
            .await
            .map_err(db_err)?;
            Ok(())
        })
    }

    fn get_artifact<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        artifact_id: &'a str,
        version: Option<u64>,
    ) -> StoreFuture<'a, Option<ArtifactMeta>> {
        Box::pin(async move {
            let row = match version {
                Some(v) => {
                    sqlx::query(
                        "SELECT artifact_id, app, tenant, version, sha256, media_type, size_bytes, scan_status, storage_key, filename, created_at_ms FROM falak_flow_artifacts WHERE app = $1 AND tenant = $2 AND artifact_id = $3 AND version = $4",
                    )
                    .bind(app)
                    .bind(tenant)
                    .bind(artifact_id)
                    .bind(v as i64)
                    .fetch_optional(self.pool())
                    .await
                    .map_err(db_err)?
                }
                None => {
                    sqlx::query(
                        "SELECT artifact_id, app, tenant, version, sha256, media_type, size_bytes, scan_status, storage_key, filename, created_at_ms FROM falak_flow_artifacts WHERE app = $1 AND tenant = $2 AND artifact_id = $3 ORDER BY version DESC LIMIT 1",
                    )
                    .bind(app)
                    .bind(tenant)
                    .bind(artifact_id)
                    .fetch_optional(self.pool())
                    .await
                    .map_err(db_err)?
                }
            };
            Ok(row.map(|r| ArtifactMeta {
                artifact_id: r.get(0),
                app: r.get(1),
                tenant: r.get(2),
                version: r.get::<i64, _>(3) as u64,
                sha256: r.get(4),
                media_type: r.get(5),
                size_bytes: r.get::<i64, _>(6) as u64,
                scan_status: r.get(7),
                storage_key: r.get(8),
                filename: r.get(9),
                created_at_ms: r.get(10),
            }))
        })
    }

    fn list_deployments<'a>(&'a self, app: &'a str) -> StoreFuture<'a, Vec<DeploymentSummary>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT app, flow_name, revision, plan_hash, created_at_ms FROM falak_flow_deployments WHERE app = $1 ORDER BY flow_name ASC, revision DESC",
            )
            .bind(app)
            .fetch_all(self.pool())
            .await
            .map_err(db_err)?;
            Ok(rows
                .into_iter()
                .map(|r| DeploymentSummary {
                    app: r.get(0),
                    flow_name: r.get(1),
                    revision: r.get::<i32, _>(2) as u32,
                    plan_hash: r.get(3),
                    created_at_ms: r.get(4),
                })
                .collect())
        })
    }

    fn list_audit_events<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        limit: usize,
    ) -> StoreFuture<'a, Vec<AuditEventView>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT e.run_id, r.flow_name, r.flow_revision, e.seq, e.at_ms, e.kind, e.step_id, e.detail \
                 FROM falak_flow_run_events e \
                 JOIN falak_flow_runs r ON r.run_id = e.run_id AND r.app = e.app \
                 WHERE e.app = $1 AND r.tenant = $2 \
                 ORDER BY e.at_ms DESC, e.seq DESC LIMIT $3",
            )
            .bind(app)
            .bind(tenant)
            .bind(limit.clamp(1, 500) as i64)
            .fetch_all(self.pool())
            .await
            .map_err(db_err)?;
            Ok(rows
                .into_iter()
                .map(|r| AuditEventView {
                    run_id: r.get(0),
                    flow_name: r.get(1),
                    flow_revision: r.get::<i32, _>(2) as u32,
                    seq: r.get::<i64, _>(3) as u64,
                    at_ms: r.get(4),
                    kind: r.get(5),
                    step_id: r.get(6),
                    detail: r.get(7),
                })
                .collect())
        })
    }

    fn retry_step<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        run_id: &'a str,
        step_id: &'a str,
        actor: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, RunStatus> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            let rr = sqlx::query(
                "SELECT tenant, flow_name, flow_revision, version, state_json FROM falak_flow_runs WHERE run_id = $1 AND app = $2 FOR UPDATE",
            )
            .bind(run_id)
            .bind(app)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(StoreError::NotFound)?;
            let run_tenant: String = rr.get(0);
            if run_tenant != tenant {
                return Err(StoreError::NotFound);
            }
            let flow_name: String = rr.get(1);
            let flow_revision: i32 = rr.get(2);
            let version: i64 = rr.get(3);
            let state_json: String = rr.get(4);
            let mut state: RunState = serde_json::from_str(&state_json)
                .map_err(|e| StoreError::Storage(e.to_string()))?;
            let plan = load_plan_in_tx(&mut tx, app, &flow_name, flow_revision as u32).await?;
            let prev_events = state.events.len();

            if state.cancelled {
                return Err(StoreError::Conflict("cannot retry a cancelled run".into()));
            }
            let inst = state.steps.get_mut(step_id).ok_or(StoreError::NotFound)?;
            if !matches!(inst.status, StepStatus::Failed | StepStatus::Uncertain) {
                return Err(StoreError::Conflict(format!(
                    "step `{step_id}` is {:?}, not failed or uncertain",
                    inst.status
                )));
            }
            inst.status = StepStatus::Ready;
            inst.available_at_ms = Some(now_ms);
            inst.lease_expires_at_ms = None;
            inst.lease_owner = None;
            inst.last_error = None;
            state.status = RunStatus::Running;
            state.outcome = None;
            let seq = state.next_seq;
            state.next_seq += 1;
            state.events.push(RunEvent {
                seq,
                at_ms: now_ms,
                kind: "step_retried".into(),
                step_id: Some(step_id.to_string()),
                detail: format!("manual retry by {actor}"),
            });

            sync_run_state(
                &mut tx,
                app,
                tenant,
                &plan,
                &state,
                prev_events,
                version,
                now_ms,
            )
            .await?;
            tx.commit().await.map_err(db_err)?;
            Ok(state.status)
        })
    }

    fn deliver_signal<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        run_id: &'a str,
        signal_name: &'a str,
        payload: JsonValue,
        actor: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, RunStatus> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            let rr = sqlx::query(
                "SELECT tenant, flow_name, flow_revision, version, state_json FROM falak_flow_runs WHERE run_id = $1 AND app = $2 FOR UPDATE",
            )
            .bind(run_id)
            .bind(app)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(StoreError::NotFound)?;
            let run_tenant: String = rr.get(0);
            if run_tenant != tenant {
                return Err(StoreError::NotFound);
            }
            let flow_name: String = rr.get(1);
            let flow_revision: i32 = rr.get(2);
            let version: i64 = rr.get(3);
            let state_json: String = rr.get(4);
            let mut state: RunState = serde_json::from_str(&state_json)
                .map_err(|e| StoreError::Storage(e.to_string()))?;
            let plan = load_plan_in_tx(&mut tx, app, &flow_name, flow_revision as u32).await?;
            let prev_events = state.events.len();

            if matches!(
                state.status,
                RunStatus::Succeeded | RunStatus::Failed | RunStatus::Cancelled
            ) {
                return Err(StoreError::Conflict(
                    "cannot deliver signal to a terminal run".into(),
                ));
            }
            let seq = state.next_seq;
            state.next_seq += 1;
            state.events.push(RunEvent {
                seq,
                at_ms: now_ms,
                kind: "signal_received".into(),
                step_id: None,
                detail: format!("signal `{signal_name}` delivered by {actor}"),
            });
            if let Some(obj) = state.input.as_object_mut() {
                let signals = obj
                    .entry("_signals")
                    .or_insert_with(|| JsonValue::Object(Default::default()));
                if let Some(sm) = signals.as_object_mut() {
                    sm.insert(signal_name.to_string(), payload);
                }
            }

            sync_run_state(
                &mut tx,
                app,
                tenant,
                &plan,
                &state,
                prev_events,
                version,
                now_ms,
            )
            .await?;
            tx.commit().await.map_err(db_err)?;
            Ok(state.status)
        })
    }

    fn prune_expired_runs<'a>(&'a self, app: &'a str, older_than_ms: i64) -> StoreFuture<'a, u64> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            let ids: Vec<String> = sqlx::query_scalar(
                "SELECT run_id FROM falak_flow_runs WHERE app = $1 AND status IN ('succeeded', 'failed', 'cancelled') AND updated_at_ms < $2",
            )
            .bind(app)
            .bind(older_than_ms)
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?;
            let count = ids.len() as u64;
            for run_id in ids {
                sqlx::query("DELETE FROM falak_flow_run_events WHERE app = $1 AND run_id = $2")
                    .bind(app)
                    .bind(&run_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                sqlx::query("DELETE FROM falak_flow_step_instances WHERE app = $1 AND run_id = $2")
                    .bind(app)
                    .bind(&run_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                sqlx::query(
                    "DELETE FROM falak_flow_decision_receipts WHERE app = $1 AND wait_id IN (SELECT wait_id FROM falak_flow_waits WHERE app = $2 AND run_id = $3)",
                )
                .bind(app)
                .bind(app)
                .bind(&run_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                sqlx::query("DELETE FROM falak_flow_waits WHERE app = $1 AND run_id = $2")
                    .bind(app)
                    .bind(&run_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                sqlx::query("DELETE FROM falak_flow_effects WHERE app = $1 AND run_id = $2")
                    .bind(app)
                    .bind(&run_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                sqlx::query("DELETE FROM falak_flow_model_calls WHERE app = $1 AND run_id = $2")
                    .bind(app)
                    .bind(&run_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                sqlx::query("DELETE FROM falak_flow_receipts WHERE app = $1 AND run_id = $2")
                    .bind(app)
                    .bind(&run_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                sqlx::query("DELETE FROM falak_flow_runs WHERE app = $1 AND run_id = $2")
                    .bind(app)
                    .bind(&run_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
            }
            tx.commit().await.map_err(db_err)?;
            Ok(count)
        })
    }

    fn settle_effect<'a>(
        &'a self,
        app: &'a str,
        logical_key: &'a str,
        status: EffectStatus,
        remote_receipt: Option<&'a str>,
        output_json: Option<&'a str>,
        now_ms: i64,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            sqlx::query(
                "UPDATE falak_flow_effects SET status = $1, remote_receipt = COALESCE($2, remote_receipt), output_json = COALESCE($3, output_json), updated_at_ms = $4 WHERE app = $5 AND logical_key = $6",
            )
            .bind(status.as_str())
            .bind(remote_receipt)
            .bind(output_json)
            .bind(now_ms)
            .bind(app)
            .bind(logical_key)
            .execute(self.pool())
            .await
            .map_err(db_err)?;
            Ok(())
        })
    }

    fn resolve_effect<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        effect_id: &'a str,
        outcome: ReconciliationOutcome,
        evidence: &'a str,
        actor: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, EffectRecord> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            let row = sqlx::query(
                "SELECT tenant FROM falak_flow_effects WHERE effect_id = $1 AND app = $2 FOR UPDATE",
            )
            .bind(effect_id)
            .bind(app)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(StoreError::NotFound)?;
            let eff_tenant: String = row.get(0);
            if eff_tenant != tenant {
                return Err(StoreError::NotFound);
            }
            let receipt = format!("{outcome:?}");
            sqlx::query(
                "UPDATE falak_flow_effects SET status = 'resolved', remote_receipt = $1, evidence = $2, resolved_by = $3, updated_at_ms = $4 WHERE effect_id = $5 AND app = $6",
            )
            .bind(&receipt)
            .bind(evidence)
            .bind(actor)
            .bind(now_ms)
            .bind(effect_id)
            .bind(app)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            let full = sqlx::query(
                "SELECT effect_id, logical_key, app, tenant, run_id, step_id, target, payload_json, payload_digest, status, remote_receipt, output_json, evidence, resolved_by, created_at_ms, updated_at_ms FROM falak_flow_effects WHERE effect_id = $1",
            )
            .bind(effect_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            Ok(effect_from_pg_row(&full))
        })
    }

    fn reserve_budget<'a>(
        &'a self,
        app: &'a str,
        scope: &'a str,
        reservation_id: &'a str,
        cap_microcents: u64,
        max_microcents: u64,
        now_ms: i64,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let mut tx = self.pool().begin().await.map_err(db_err)?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
                .bind(format!("{app}:{scope}"))
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            let existing = sqlx::query(
                "SELECT status FROM falak_flow_budget_entries WHERE app = $1 AND scope = $2 AND reservation_id = $3",
            )
            .bind(app)
            .bind(scope)
            .bind(reservation_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
            if existing.is_some() {
                return Ok(());
            }
            let committed: i64 = sqlx::query_scalar(
                "SELECT COALESCE(SUM(amount_microcents), 0)::BIGINT FROM falak_flow_budget_entries WHERE app = $1 AND scope = $2",
            )
            .bind(app)
            .bind(scope)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
            if (committed as u64).saturating_add(max_microcents) > cap_microcents {
                return Err(StoreError::BudgetExhausted(format!(
                    "scope `{scope}` cap {cap_microcents} exceeded"
                )));
            }
            sqlx::query(
                "INSERT INTO falak_flow_budget_entries (app, scope, reservation_id, cap_microcents, amount_microcents, status, updated_at_ms) VALUES ($1, $2, $3, $4, $5, 'reserved', $6)",
            )
            .bind(app)
            .bind(scope)
            .bind(reservation_id)
            .bind(cap_microcents as i64)
            .bind(max_microcents as i64)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            tx.commit().await.map_err(db_err)?;
            Ok(())
        })
    }

    fn settle_budget<'a>(
        &'a self,
        app: &'a str,
        scope: &'a str,
        reservation_id: &'a str,
        actual_microcents: u64,
        uncertain: bool,
        now_ms: i64,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            if uncertain {
                sqlx::query(
                    "UPDATE falak_flow_budget_entries SET status = 'uncertain', updated_at_ms = $1 WHERE app = $2 AND scope = $3 AND reservation_id = $4",
                )
                .bind(now_ms)
                .bind(app)
                .bind(scope)
                .bind(reservation_id)
                .execute(self.pool())
                .await
                .map_err(db_err)?;
            } else {
                sqlx::query(
                    "UPDATE falak_flow_budget_entries SET amount_microcents = $1, status = 'settled', updated_at_ms = $2 WHERE app = $3 AND scope = $4 AND reservation_id = $5",
                )
                .bind(actual_microcents as i64)
                .bind(now_ms)
                .bind(app)
                .bind(scope)
                .bind(reservation_id)
                .execute(self.pool())
                .await
                .map_err(db_err)?;
            }
            Ok(())
        })
    }

    fn get_run<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        run_id: &'a str,
    ) -> StoreFuture<'a, Option<RunDetail>> {
        Box::pin(async move {
            let Some(r) = sqlx::query(
                "SELECT run_id, flow_name, flow_revision, plan_hash, status, outcome, input_revision, cancelled, state_json, created_at_ms, updated_at_ms FROM falak_flow_runs WHERE app = $1 AND tenant = $2 AND run_id = $3",
            )
            .bind(app)
            .bind(tenant)
            .bind(run_id)
            .fetch_optional(self.pool())
            .await
            .map_err(db_err)?
            else {
                return Ok(None);
            };
            let state_json: String = r.get(8);
            let state: RunState = serde_json::from_str(&state_json)
                .map_err(|e| StoreError::Storage(e.to_string()))?;
            let eff_rows = sqlx::query(
                "SELECT effect_id, logical_key, app, tenant, run_id, step_id, target, payload_json, payload_digest, status, remote_receipt, output_json, evidence, resolved_by, created_at_ms, updated_at_ms FROM falak_flow_effects WHERE app = $1 AND run_id = $2 ORDER BY created_at_ms",
            )
            .bind(app)
            .bind(run_id)
            .fetch_all(self.pool())
            .await
            .map_err(db_err)?;
            Ok(Some(RunDetail {
                summary: RunSummary {
                    run_id: r.get(0),
                    flow_name: r.get(1),
                    flow_revision: r.get::<i32, _>(2) as u32,
                    status: parse_run_status(&r.get::<String, _>(4)),
                    outcome: r.get(5),
                    input_revision: r.get::<i64, _>(6) as u64,
                    created_at_ms: r.get(9),
                    updated_at_ms: r.get(10),
                },
                plan_hash: r.get(3),
                cancelled: r.get::<i32, _>(7) != 0,
                state,
                effects: eff_rows.iter().map(effect_from_pg_row).collect(),
            }))
        })
    }

    fn list_runs<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        limit: usize,
    ) -> StoreFuture<'a, Vec<RunSummary>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT run_id, flow_name, flow_revision, status, outcome, input_revision, created_at_ms, updated_at_ms FROM falak_flow_runs WHERE app = $1 AND tenant = $2 ORDER BY created_at_ms DESC LIMIT $3",
            )
            .bind(app)
            .bind(tenant)
            .bind(limit.clamp(1, 200) as i64)
            .fetch_all(self.pool())
            .await
            .map_err(db_err)?;
            Ok(rows
                .into_iter()
                .map(|r| RunSummary {
                    run_id: r.get(0),
                    flow_name: r.get(1),
                    flow_revision: r.get::<i32, _>(2) as u32,
                    status: parse_run_status(&r.get::<String, _>(3)),
                    outcome: r.get(4),
                    input_revision: r.get::<i64, _>(5) as u64,
                    created_at_ms: r.get(6),
                    updated_at_ms: r.get(7),
                })
                .collect())
        })
    }

    fn get_run_events<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        run_id: &'a str,
        after_seq: u64,
    ) -> StoreFuture<'a, Option<Vec<RunEvent>>> {
        Box::pin(async move {
            let owns = sqlx::query(
                "SELECT 1 FROM falak_flow_runs WHERE app = $1 AND tenant = $2 AND run_id = $3",
            )
            .bind(app)
            .bind(tenant)
            .bind(run_id)
            .fetch_optional(self.pool())
            .await
            .map_err(db_err)?;
            if owns.is_none() {
                return Ok(None);
            }
            let rows = sqlx::query(
                "SELECT seq, at_ms, kind, step_id, detail FROM falak_flow_run_events WHERE app = $1 AND run_id = $2 AND seq > $3 ORDER BY seq ASC",
            )
            .bind(app)
            .bind(run_id)
            .bind(after_seq as i64)
            .fetch_all(self.pool())
            .await
            .map_err(db_err)?;
            Ok(Some(
                rows.into_iter()
                    .map(|r| RunEvent {
                        seq: r.get::<i64, _>(0) as u64,
                        at_ms: r.get(1),
                        kind: r.get(2),
                        step_id: r.get(3),
                        detail: r.get(4),
                    })
                    .collect(),
            ))
        })
    }

    fn list_pending_tasks<'a>(
        &'a self,
        app: &'a str,
        tenant: &'a str,
        roles: &'a [String],
    ) -> StoreFuture<'a, Vec<PendingTask>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT wait_id, run_id, flow_name, flow_revision, step_id, role, subject_digest, subject_revision, subject_json, deadline_ms, status FROM falak_flow_waits WHERE app = $1 AND tenant = $2 AND status = 'pending' ORDER BY deadline_ms ASC",
            )
            .bind(app)
            .bind(tenant)
            .fetch_all(self.pool())
            .await
            .map_err(db_err)?;
            let mut out = Vec::new();
            for r in rows {
                let role: String = r.get(5);
                if !role.is_empty() && !caller_has_role(roles, &role) {
                    continue;
                }
                let subject_json: String = r.get(8);
                out.push(PendingTask {
                    wait_id: r.get(0),
                    run_id: r.get(1),
                    flow_name: r.get(2),
                    flow_revision: r.get::<i32, _>(3) as u32,
                    step_id: r.get(4),
                    role,
                    subject_digest: r.get(6),
                    subject_revision: r.get::<i64, _>(7) as u64,
                    subject: serde_json::from_str(&subject_json).unwrap_or(JsonValue::Null),
                    deadline_ms: r.get(9),
                    status: parse_wait_status(&r.get::<String, _>(10)),
                });
            }
            Ok(out)
        })
    }

    fn metrics<'a>(&'a self, app: &'a str, now_ms: i64) -> StoreFuture<'a, MetricsSnapshot> {
        Box::pin(async move {
            let mut m = MetricsSnapshot::default();
            for row in sqlx::query(
                "SELECT status, COUNT(*)::BIGINT FROM falak_flow_runs WHERE app = $1 GROUP BY status",
            )
            .bind(app)
            .fetch_all(self.pool())
            .await
            .map_err(db_err)?
            {
                let status: String = row.get(0);
                let count = row.get::<i64, _>(1) as u64;
                match status.as_str() {
                    "queued" => m.runs_queued = count,
                    "running" => m.runs_running = count,
                    "waiting" => m.runs_waiting = count,
                    "needs_attention" => m.runs_needs_attention = count,
                    "succeeded" => m.runs_succeeded = count,
                    "failed" => m.runs_failed = count,
                    "cancelled" => m.runs_cancelled = count,
                    _ => {}
                }
            }
            let waits: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT FROM falak_flow_waits WHERE app = $1 AND status = 'pending'",
            )
            .bind(app)
            .fetch_one(self.pool())
            .await
            .map_err(db_err)?;
            m.waits_pending = waits as u64;
            let effs: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT FROM falak_flow_effects WHERE app = $1 AND status = 'uncertain'",
            )
            .bind(app)
            .fetch_one(self.pool())
            .await
            .map_err(db_err)?;
            m.effects_uncertain = effs as u64;
            let oldest: Option<i64> = sqlx::query_scalar(
                "SELECT MIN(available_at_ms) FROM falak_flow_step_instances WHERE app = $1 AND status = 'ready'",
            )
            .bind(app)
            .fetch_one(self.pool())
            .await
            .map_err(db_err)?;
            if let Some(at) = oldest {
                m.oldest_ready_age_ms = now_ms.saturating_sub(at).max(0);
            }
            Ok(m)
        })
    }

    fn upsert_schedule<'a>(
        &'a self,
        app: &'a str,
        flow_name: &'a str,
        cron: &'a str,
        next_run_ms: i64,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO falak_flow_schedules (app, flow_name, cron, next_run_ms) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (app, flow_name) DO UPDATE SET cron = EXCLUDED.cron, next_run_ms = EXCLUDED.next_run_ms",
            )
            .bind(app)
            .bind(flow_name)
            .bind(cron)
            .bind(next_run_ms)
            .execute(self.pool())
            .await
            .map_err(db_err)?;
            Ok(())
        })
    }

    fn fire_due_schedules<'a>(&'a self, app: &'a str, now_ms: i64) -> StoreFuture<'a, usize> {
        Box::pin(async move {
            let due = sqlx::query(
                "SELECT flow_name, cron, next_run_ms FROM falak_flow_schedules WHERE app = $1 AND next_run_ms <= $2",
            )
            .bind(app)
            .bind(now_ms)
            .fetch_all(self.pool())
            .await
            .map_err(db_err)?;
            let mut fired = 0_usize;
            for r in due {
                let flow_name: String = r.get(0);
                let cron_str: String = r.get(1);
                let next_run_ms: i64 = r.get(2);
                if let Ok(res) = self
                    .accept_trigger(
                        AcceptTriggerRequest {
                            app: app.to_string(),
                            tenant: String::new(),
                            flow_name: flow_name.clone(),
                            source: format!("schedule:{app}:{flow_name}"),
                            delivery_key: format!("tick:{next_run_ms}"),
                            input: serde_json::json!({ "scheduled_at_ms": next_run_ms, "revision": 1 }),
                            input_revision: 1,
                            subject: format!("service:schedule:{flow_name}"),
                            roles: vec![],
                        },
                        now_ms,
                    )
                    .await
                    && !res.duplicate
                {
                    fired += 1;
                }
                if let Ok(expr) = CronExpr::parse(&cron_str)
                    && let Some(next_after) = expr.next_after_ms(now_ms)
                {
                    sqlx::query(
                        "UPDATE falak_flow_schedules SET next_run_ms = $1, last_fired_ms = $2 WHERE app = $3 AND flow_name = $4",
                    )
                    .bind(next_after)
                    .bind(now_ms)
                    .bind(app)
                    .bind(&flow_name)
                    .execute(self.pool())
                    .await
                    .map_err(db_err)?;
                }
            }
            Ok(fired)
        })
    }

    fn get_event_cursor<'a>(&'a self, app: &'a str, consumer: &'a str) -> StoreFuture<'a, i64> {
        Box::pin(async move {
            let seq: Option<i64> = sqlx::query_scalar(
                "SELECT last_seq FROM falak_flow_cursors WHERE app = $1 AND consumer = $2",
            )
            .bind(app)
            .bind(consumer)
            .fetch_optional(self.pool())
            .await
            .map_err(db_err)?;
            Ok(seq.unwrap_or(0))
        })
    }

    fn record_event_cursor<'a>(
        &'a self,
        app: &'a str,
        consumer: &'a str,
        last_seq: i64,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO falak_flow_cursors (app, consumer, last_seq) VALUES ($1, $2, $3) \
                 ON CONFLICT (app, consumer) DO UPDATE SET last_seq = EXCLUDED.last_seq",
            )
            .bind(app)
            .bind(consumer)
            .bind(last_seq)
            .execute(self.pool())
            .await
            .map_err(db_err)?;
            Ok(())
        })
    }

    fn record_webhook_nonce<'a>(
        &'a self,
        app: &'a str,
        binding: &'a str,
        nonce: &'a str,
        now_ms: i64,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let res = sqlx::query(
                "INSERT INTO falak_flow_webhook_nonces (app, binding, nonce, seen_at_ms) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
            )
            .bind(app)
            .bind(binding)
            .bind(nonce)
            .bind(now_ms)
            .execute(self.pool())
            .await
            .map_err(db_err)?;
            Ok(res.rows_affected() == 1)
        })
    }
}

fn effect_from_pg_row(r: &sqlx::postgres::PgRow) -> EffectRecord {
    EffectRecord {
        effect_id: r.get(0),
        logical_key: r.get(1),
        app: r.get(2),
        tenant: r.get(3),
        run_id: r.get(4),
        step_id: r.get(5),
        target: r.get(6),
        payload_json: r.get(7),
        payload_digest: r.get(8),
        status: EffectStatus::parse(&r.get::<String, _>(9)),
        remote_receipt: r.get(10),
        output_json: r.get(11),
        evidence: r.get(12),
        resolved_by: r.get(13),
        created_at_ms: r.get(14),
        updated_at_ms: r.get(15),
    }
}
