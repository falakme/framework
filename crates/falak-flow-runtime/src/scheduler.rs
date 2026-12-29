//! Flow coordinator loop: recovery, schedules, bounded claiming and out-of-tx execution.

use std::{
    sync::{Arc, RwLock, atomic::AtomicBool},
    time::Duration,
};

use falak_flow::{ErrorClass, FlowPlan, StepError, Trigger};
use tokio::sync::{Semaphore, watch};

use crate::{
    effects::logical_effect_key,
    registry::{OperationRegistry, StepContext},
    store::{FlowStore, StoreError},
    triggers::CronExpr,
};

/// Single coordinator per app managing recovery, schedule ticks, step claiming and reload.
#[derive(Clone)]
pub struct FlowCoordinator {
    pub app: String,
    pub store: Arc<dyn FlowStore>,
    pub registry: Arc<RwLock<OperationRegistry>>,
    pub worker_id: String,
    pub lease_ms: i64,
    pub poll_interval: Duration,
    pub max_concurrency: usize,
    semaphore: Arc<Semaphore>,
}

impl FlowCoordinator {
    pub fn new(
        app: impl Into<String>,
        store: Arc<dyn FlowStore>,
        registry: Arc<RwLock<OperationRegistry>>,
    ) -> Self {
        let max_concurrency = 8;
        Self {
            app: app.into(),
            store,
            registry,
            worker_id: format!("coord-{}", &uuid::Uuid::new_v4().to_string()[..8]),
            lease_ms: 30_000,
            poll_interval: Duration::from_millis(50),
            max_concurrency,
            semaphore: Arc::new(Semaphore::new(max_concurrency)),
        }
    }

    pub fn with_max_concurrency(mut self, max: usize) -> Self {
        self.max_concurrency = max.max(1);
        self.semaphore = Arc::new(Semaphore::new(self.max_concurrency));
        self
    }

    pub fn with_poll_interval(mut self, d: Duration) -> Self {
        self.poll_interval = d;
        self
    }

    /// Publish updated plans into the durable store and register schedules without
    /// spawning a second coordinator.
    pub async fn reload_plans(&self, plans: &[FlowPlan], now_ms: i64) -> Result<(), StoreError> {
        for plan in plans {
            self.store.publish_deployment(&self.app, plan).await?;
            if let Trigger::Schedule { cron } = &plan.trigger
                && let Ok(expr) = CronExpr::parse(cron)
                && let Some(next_ms) = expr.next_after_ms(now_ms)
            {
                self.store
                    .upsert_schedule(&self.app, &plan.name, cron, next_ms)
                    .await?;
            }
        }
        Ok(())
    }

    /// Execute one deterministic coordinator pass: recover overdue leases/waits,
    /// fire due schedules, claim ready steps and run them outside DB transactions.
    pub async fn tick_once(&self, now_ms: i64) -> Result<usize, StoreError> {
        let _ = self.store.recover_due(&self.app, now_ms).await?;
        let _ = self.store.fire_due_schedules(&self.app, now_ms).await?;

        let available = self.semaphore.available_permits();
        if available == 0 {
            return Ok(0);
        }
        let claimed = self
            .store
            .claim_ready(&self.app, &self.worker_id, self.lease_ms, available, now_ms)
            .await?;
        let count = claimed.len();
        for step in claimed {
            let permit = self.semaphore.clone().try_acquire_owned().ok();
            let Some(_permit) = permit else { break };
            let store = self.store.clone();
            let registry = self.registry.clone();
            let app = self.app.clone();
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
                cancelled: Arc::new(AtomicBool::new(false)),
            };
            let op = registry
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&step.uses);
            let res = match op {
                Some(handler) => handler.run(ctx, step.input).await,
                None => Err(StepError::new(
                    ErrorClass::MissingDependency,
                    "missing_operation",
                    format!("operation `{}` is not registered", step.uses),
                )),
            };
            match res {
                Ok(output) => {
                    let _ = store
                        .commit_step(
                            &app,
                            &step.run_id,
                            &step.step_id,
                            step.fencing_token,
                            output,
                            now_ms,
                        )
                        .await;
                }
                Err(err) => {
                    let _ = store
                        .fail_step(
                            &app,
                            &step.run_id,
                            &step.step_id,
                            step.fencing_token,
                            err,
                            now_ms,
                        )
                        .await;
                }
            }
        }
        Ok(count)
    }

    /// Run the coordinator loop until `shutdown` transitions to `true`.
    pub async fn run_loop(self, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
            let _ = self.tick_once(now_ms).await;
            tokio::select! {
                _ = tokio::time::sleep(self.poll_interval) => {},
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }
}
