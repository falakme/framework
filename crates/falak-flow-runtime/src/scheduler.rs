//! Concurrent, bounded Flow coordinator with per-tenant/per-op limits,
//! lease renewal, panic recovery, explicit error accounting and graceful shutdown.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use falak_flow::{ErrorClass, FlowPlan, StepError, Trigger};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Notify, Semaphore, watch},
    task::JoinSet,
};

use crate::{
    effects::logical_effect_key,
    registry::{OperationRegistry, StepContext},
    store::{ClaimedStep, FlowStore, StoreError},
    triggers::CronExpr,
};

/// Tuning parameters for [`FlowCoordinator`].
#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    pub max_concurrency: usize,
    pub per_tenant_concurrency: usize,
    pub per_operation_concurrency: usize,
    pub claim_batch_size: usize,
    pub lease_ms: i64,
    pub lease_renew_interval: Duration,
    pub poll_interval: Duration,
    pub shutdown_drain_timeout: Duration,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            max_concurrency: 8,
            per_tenant_concurrency: 4,
            per_operation_concurrency: 4,
            claim_batch_size: 16,
            lease_ms: 30_000,
            lease_renew_interval: Duration::from_secs(10),
            poll_interval: Duration::from_millis(50),
            shutdown_drain_timeout: Duration::from_secs(10),
        }
    }
}

/// Live atomic diagnostic counters maintained by [`FlowCoordinator`].
#[derive(Default)]
struct SchedulerCounters {
    ticks: AtomicU64,
    steps_claimed: AtomicU64,
    steps_succeeded: AtomicU64,
    steps_failed: AtomicU64,
    steps_panicked: AtomicU64,
    commit_errors: AtomicU64,
    recover_errors: AtomicU64,
    schedule_errors: AtomicU64,
    lease_renewals: AtomicU64,
    lease_lost: AtomicU64,
    in_flight: AtomicU64,
    peak_in_flight: AtomicU64,
}

/// Point-in-time snapshot of [`FlowCoordinator`] diagnostic counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerDiagnosticsSnapshot {
    pub ticks: u64,
    pub steps_claimed: u64,
    pub steps_succeeded: u64,
    pub steps_failed: u64,
    pub steps_panicked: u64,
    pub commit_errors: u64,
    pub recover_errors: u64,
    pub schedule_errors: u64,
    pub lease_renewals: u64,
    pub lease_lost: u64,
    pub in_flight: u64,
    pub peak_in_flight: u64,
}

/// Bounded concurrent coordinator per app managing recovery, schedules,
/// lease renewal, step execution and graceful shutdown.
#[derive(Clone)]
pub struct FlowCoordinator {
    pub app: String,
    pub store: Arc<dyn FlowStore>,
    pub registry: Arc<RwLock<OperationRegistry>>,
    pub worker_id: String,
    pub lease_ms: i64,
    pub poll_interval: Duration,
    pub max_concurrency: usize,
    config: SchedulerConfig,
    global_sem: Arc<Semaphore>,
    tenant_sems: Arc<Mutex<HashMap<String, Arc<Semaphore>>>>,
    op_sems: Arc<Mutex<HashMap<String, Arc<Semaphore>>>>,
    counters: Arc<SchedulerCounters>,
    notify: Arc<Notify>,
}

impl FlowCoordinator {
    pub fn new(
        app: impl Into<String>,
        store: Arc<dyn FlowStore>,
        registry: Arc<RwLock<OperationRegistry>>,
    ) -> Self {
        Self::with_config(app, store, registry, SchedulerConfig::default())
    }

    pub fn with_config(
        app: impl Into<String>,
        store: Arc<dyn FlowStore>,
        registry: Arc<RwLock<OperationRegistry>>,
        mut config: SchedulerConfig,
    ) -> Self {
        config.max_concurrency = config.max_concurrency.max(1);
        config.per_tenant_concurrency = config.per_tenant_concurrency.max(1);
        config.per_operation_concurrency = config.per_operation_concurrency.max(1);
        config.claim_batch_size = config.claim_batch_size.max(1);
        Self {
            app: app.into(),
            store,
            registry,
            worker_id: format!("coord-{}", &uuid::Uuid::new_v4().to_string()[..8]),
            lease_ms: config.lease_ms,
            poll_interval: config.poll_interval,
            max_concurrency: config.max_concurrency,
            global_sem: Arc::new(Semaphore::new(config.max_concurrency)),
            tenant_sems: Arc::new(Mutex::new(HashMap::new())),
            op_sems: Arc::new(Mutex::new(HashMap::new())),
            counters: Arc::new(SchedulerCounters::default()),
            notify: Arc::new(Notify::new()),
            config,
        }
    }

    pub fn with_max_concurrency(mut self, max: usize) -> Self {
        self.max_concurrency = max.max(1);
        self.config.max_concurrency = self.max_concurrency;
        self.global_sem = Arc::new(Semaphore::new(self.max_concurrency));
        self
    }

    pub fn with_poll_interval(mut self, d: Duration) -> Self {
        self.poll_interval = d;
        self.config.poll_interval = d;
        self
    }

    /// Wake the background coordinator loop immediately (e.g. after a trigger arrives).
    pub fn notify(&self) {
        self.notify.notify_one();
    }

    /// Return a point-in-time snapshot of coordinator diagnostics.
    pub fn diagnostics(&self) -> SchedulerDiagnosticsSnapshot {
        SchedulerDiagnosticsSnapshot {
            ticks: self.counters.ticks.load(Ordering::Relaxed),
            steps_claimed: self.counters.steps_claimed.load(Ordering::Relaxed),
            steps_succeeded: self.counters.steps_succeeded.load(Ordering::Relaxed),
            steps_failed: self.counters.steps_failed.load(Ordering::Relaxed),
            steps_panicked: self.counters.steps_panicked.load(Ordering::Relaxed),
            commit_errors: self.counters.commit_errors.load(Ordering::Relaxed),
            recover_errors: self.counters.recover_errors.load(Ordering::Relaxed),
            schedule_errors: self.counters.schedule_errors.load(Ordering::Relaxed),
            lease_renewals: self.counters.lease_renewals.load(Ordering::Relaxed),
            lease_lost: self.counters.lease_lost.load(Ordering::Relaxed),
            in_flight: self.counters.in_flight.load(Ordering::Relaxed),
            peak_in_flight: self.counters.peak_in_flight.load(Ordering::Relaxed),
        }
    }

    fn tenant_semaphore(&self, tenant: &str) -> Arc<Semaphore> {
        let mut map = self.tenant_sems.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(tenant.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(self.config.per_tenant_concurrency)))
            .clone()
    }

    fn op_semaphore(&self, op_id: &str) -> Arc<Semaphore> {
        let mut map = self.op_sems.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(op_id.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(self.config.per_operation_concurrency)))
            .clone()
    }

    /// Publish updated plans into the durable store and register schedules without
    /// spawning a second coordinator.
    pub async fn reload_plans(&self, plans: &[FlowPlan], now_ms: i64) -> Result<(), StoreError> {
        for plan in plans {
            self.store.publish_deployment(&self.app, plan).await?;
            if let Trigger::Schedule { cron } = &plan.trigger {
                let expr = CronExpr::parse(cron).map_err(|e| {
                    StoreError::InvalidInput(format!(
                        "flow `{}` invalid cron `{cron}`: {e}",
                        plan.name
                    ))
                })?;
                if let Some(next_ms) = expr.next_after_ms(now_ms) {
                    self.store
                        .upsert_schedule(&self.app, &plan.name, cron, next_ms)
                        .await?;
                }
            }
        }
        self.notify();
        Ok(())
    }

    /// Execute one coordinator pass: recover overdue leases/waits, fire due schedules,
    /// claim ready steps up to capacity, execute them concurrently under bounded
    /// global/per-tenant/per-op limits with lease renewal, and await all completions.
    pub async fn tick_once(&self, now_ms: i64) -> Result<usize, StoreError> {
        self.counters.ticks.fetch_add(1, Ordering::Relaxed);

        if let Err(e) = self.store.recover_due(&self.app, now_ms).await {
            self.counters.recover_errors.fetch_add(1, Ordering::Relaxed);
            eprintln!("falak-flow-runtime[{}]: recover_due failed: {e}", self.app);
            return Err(e);
        }
        if let Err(e) = self.store.fire_due_schedules(&self.app, now_ms).await {
            self.counters
                .schedule_errors
                .fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "falak-flow-runtime[{}]: fire_due_schedules failed: {e}",
                self.app
            );
            return Err(e);
        }

        let available = self
            .global_sem
            .available_permits()
            .min(self.config.claim_batch_size);
        if available == 0 {
            return Ok(0);
        }

        let claimed = self
            .store
            .claim_ready(&self.app, &self.worker_id, self.lease_ms, available, now_ms)
            .await?;
        let count = claimed.len();
        if count == 0 {
            return Ok(0);
        }
        self.counters
            .steps_claimed
            .fetch_add(count as u64, Ordering::Relaxed);

        let mut join_set = JoinSet::new();
        for step in claimed {
            let Ok(global_permit) = self.global_sem.clone().try_acquire_owned() else {
                break;
            };
            let tenant_sem = self.tenant_semaphore(&step.tenant);
            let op_sem = self.op_semaphore(&step.uses);
            let coord = self.clone();
            join_set.spawn(async move {
                let _global_permit = global_permit;
                coord
                    .execute_claimed_step(step, tenant_sem, op_sem, Some(now_ms))
                    .await;
            });
        }

        while let Some(res) = join_set.join_next().await {
            if let Err(join_err) = res {
                self.counters.steps_panicked.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "falak-flow-runtime[{}]: step supervisor task panicked: {join_err}",
                    self.app
                );
            }
        }
        Ok(count)
    }

    async fn execute_claimed_step(
        &self,
        step: ClaimedStep,
        tenant_sem: Arc<Semaphore>,
        op_sem: Arc<Semaphore>,
        commit_now_ms: Option<i64>,
    ) {
        let store = self.store.clone();
        let registry = self.registry.clone();
        let app = self.app.clone();
        let counters = self.counters.clone();
        let cancelled = Arc::new(AtomicBool::new(false));

        // Spawn a lease renewal task so long-running steps keep their lease alive
        // and detect lost leases immediately.
        let renew_stop = Arc::new(Notify::new());
        let renew_stop_task = renew_stop.clone();
        let renew_store = store.clone();
        let renew_app = app.clone();
        let renew_run_id = step.run_id.clone();
        let renew_step_id = step.step_id.clone();
        let renew_fence = step.fencing_token;
        let renew_lease_ms = self.lease_ms;
        let renew_interval = self.config.lease_renew_interval;
        let renew_cancelled = cancelled.clone();
        let renew_counters = counters.clone();

        let renew_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = renew_stop_task.notified() => break,
                    _ = tokio::time::sleep(renew_interval) => {
                        let wall_ms = falak_contracts::support::wall_clock_micros() / 1_000;
                        match renew_store
                            .renew_lease(
                                &renew_app,
                                &renew_run_id,
                                &renew_step_id,
                                renew_fence,
                                renew_lease_ms,
                                wall_ms,
                            )
                            .await
                        {
                            Ok(true) => {
                                renew_counters.lease_renewals.fetch_add(1, Ordering::Relaxed);
                            }
                            Ok(false) => {
                                renew_counters.lease_lost.fetch_add(1, Ordering::Relaxed);
                                renew_cancelled.store(true, Ordering::SeqCst);
                                eprintln!(
                                    "falak-flow-runtime[{renew_app}]: lease lost for {renew_run_id}/{renew_step_id} fence={renew_fence}"
                                );
                                break;
                            }
                            Err(e) => {
                                eprintln!(
                                    "falak-flow-runtime[{renew_app}]: lease renewal error for {renew_run_id}/{renew_step_id}: {e}"
                                );
                            }
                        }
                    }
                }
            }
        });

        // Acquire per-tenant and per-operation concurrency permits while lease renewal stays active.
        let _tenant_permit = tenant_sem.acquire_owned().await.ok();
        let _op_permit = op_sem.acquire_owned().await.ok();

        // Track actual concurrent active execution count and peak.
        let cur = counters.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let mut peak = counters.peak_in_flight.load(Ordering::Relaxed);
        while cur > peak {
            match counters.peak_in_flight.compare_exchange_weak(
                peak,
                cur,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(p) => peak = p,
            }
        }

        let effect_key =
            logical_effect_key(&app, &step.run_id, &step.step_id, step.input_revision, 0);
        let ctx = StepContext {
            app: app.clone(),
            tenant: step.tenant.clone(),
            run_id: step.run_id.clone(),
            step_id: step.step_id.clone(),
            effect_key,
            attempt: step.attempt,
            deadline_ms: step.lease_expires_at_ms,
            subject: step.subject.clone(),
            roles: step.roles.clone(),
            input_revision: step.input_revision,
            cancelled: cancelled.clone(),
        };

        let op = registry
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&step.uses);
        let uses = step.uses.clone();
        let step_input = step.input.clone();

        // Execute inside an isolated task so a panic in a custom operation is captured
        // cleanly and recorded as a step failure instead of crashing the coordinator.
        let exec_res = match op {
            Some(handler) => {
                let handle = tokio::spawn(async move { handler.run(ctx, step_input).await });
                match handle.await {
                    Ok(r) => r,
                    Err(join_err) => {
                        counters.steps_panicked.fetch_add(1, Ordering::Relaxed);
                        Err(StepError::new(
                            ErrorClass::Temporary,
                            "worker_panic",
                            format!("operation `{uses}` panicked: {join_err}"),
                        ))
                    }
                }
            }
            None => Err(StepError::new(
                ErrorClass::MissingDependency,
                "missing_operation",
                format!("operation `{uses}` is not registered"),
            )),
        };

        counters.in_flight.fetch_sub(1, Ordering::SeqCst);
        renew_stop.notify_one();
        let _ = renew_handle.await;

        let final_now_ms =
            commit_now_ms.unwrap_or_else(|| falak_contracts::support::wall_clock_micros() / 1_000);
        match exec_res {
            Ok(output) => {
                if let Err(e) = store
                    .commit_step(
                        &app,
                        &step.run_id,
                        &step.step_id,
                        step.fencing_token,
                        output,
                        final_now_ms,
                    )
                    .await
                {
                    counters.commit_errors.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "falak-flow-runtime[{app}]: commit_step failed for {}/{} fence={}: {e}",
                        step.run_id, step.step_id, step.fencing_token
                    );
                } else {
                    counters.steps_succeeded.fetch_add(1, Ordering::Relaxed);
                    self.notify();
                }
            }
            Err(err) => {
                counters.steps_failed.fetch_add(1, Ordering::Relaxed);
                if let Err(e) = store
                    .fail_step(
                        &app,
                        &step.run_id,
                        &step.step_id,
                        step.fencing_token,
                        err,
                        final_now_ms,
                    )
                    .await
                {
                    counters.commit_errors.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "falak-flow-runtime[{app}]: fail_step failed for {}/{} fence={}: {e}",
                        step.run_id, step.step_id, step.fencing_token
                    );
                }
            }
        }
    }

    /// Run the coordinator loop until `shutdown` transitions to `true`, draining
    /// in-flight tasks up to `shutdown_drain_timeout`.
    pub async fn run_loop(self, mut shutdown: watch::Receiver<bool>) {
        let mut in_flight = JoinSet::new();
        loop {
            // Reap finished background tasks without blocking.
            while let Some(res) = in_flight.try_join_next() {
                if let Err(join_err) = res {
                    self.counters.steps_panicked.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "falak-flow-runtime[{}]: background step task panicked: {join_err}",
                        self.app
                    );
                }
            }

            if *shutdown.borrow() {
                break;
            }

            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
            self.counters.ticks.fetch_add(1, Ordering::Relaxed);

            if let Err(e) = self.store.recover_due(&self.app, now_ms).await {
                self.counters.recover_errors.fetch_add(1, Ordering::Relaxed);
                eprintln!("falak-flow-runtime[{}]: recover_due failed: {e}", self.app);
            }
            if let Err(e) = self.store.fire_due_schedules(&self.app, now_ms).await {
                self.counters
                    .schedule_errors
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "falak-flow-runtime[{}]: fire_due_schedules failed: {e}",
                    self.app
                );
            }

            let available = self
                .global_sem
                .available_permits()
                .min(self.config.claim_batch_size);
            if available > 0 {
                match self
                    .store
                    .claim_ready(&self.app, &self.worker_id, self.lease_ms, available, now_ms)
                    .await
                {
                    Ok(claimed) => {
                        if !claimed.is_empty() {
                            self.counters
                                .steps_claimed
                                .fetch_add(claimed.len() as u64, Ordering::Relaxed);
                        }
                        for step in claimed {
                            let Ok(global_permit) = self.global_sem.clone().try_acquire_owned()
                            else {
                                break;
                            };
                            let tenant_sem = self.tenant_semaphore(&step.tenant);
                            let op_sem = self.op_semaphore(&step.uses);
                            let coord = self.clone();
                            in_flight.spawn(async move {
                                let _global_permit = global_permit;
                                coord
                                    .execute_claimed_step(step, tenant_sem, op_sem, None)
                                    .await;
                            });
                        }
                    }
                    Err(e) => {
                        eprintln!("falak-flow-runtime[{}]: claim_ready failed: {e}", self.app);
                    }
                }
            }

            tokio::select! {
                _ = self.notify.notified() => {},
                _ = tokio::time::sleep(self.poll_interval) => {},
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }

        // Graceful shutdown: drain in-flight tasks up to timeout.
        let drain_deadline = tokio::time::sleep(self.config.shutdown_drain_timeout);
        tokio::pin!(drain_deadline);
        loop {
            if in_flight.is_empty() {
                break;
            }
            tokio::select! {
                res = in_flight.join_next() => {
                    if let Some(Err(join_err)) = res {
                        self.counters.steps_panicked.fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "falak-flow-runtime[{}]: task panicked during shutdown drain: {join_err}",
                            self.app
                        );
                    }
                }
                _ = &mut drain_deadline => {
                    eprintln!(
                        "falak-flow-runtime[{}]: shutdown drain timed out with {} task(s) remaining; aborting",
                        self.app,
                        in_flight.len()
                    );
                    in_flight.abort_all();
                    break;
                }
            }
        }
    }
}
