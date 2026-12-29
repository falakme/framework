//! Parallel scheduler, concurrency limits, lease renewal, panic safety,
//! restart/cancel during parallel execution, and multi-step / nested / conditional fork-join tests (§3.2, §3.6).

use std::{
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use falak_contracts::ir::Ir;
use falak_core::{compile::compile, load::SourceFile};
use falak_driver_sqlite::{SqliteConfig, SqliteDriver};
use falak_flow::{
    DataClassification, Descriptor, EffectClass, ErrorClass, FlowSourceFile, OperationCatalog,
    StepError, compile_sources, transition::RunStatus,
};
use falak_flow_runtime::{
    AcceptTriggerRequest, FlowCoordinator, FlowStore, Operation, OperationRegistry,
    SchedulerConfig, SqliteFlowStore, StepContext, StepFuture,
};
use serde_json::{Value as JsonValue, json};
use tokio::sync::watch;

fn base_ir() -> Ir {
    let files = vec![
        SourceFile {
            path: "app.yaml".into(),
            text: include_str!("../../../testdata/apps/support_triage/app.yaml").into(),
        },
        SourceFile {
            path: "entities/ticket.yaml".into(),
            text: include_str!("../../../testdata/apps/support_triage/entities/ticket.yaml").into(),
        },
        SourceFile {
            path: "policies/ticket.yaml".into(),
            text: include_str!("../../../testdata/apps/support_triage/policies/ticket.yaml").into(),
        },
        SourceFile {
            path: "commands/record_category.yaml".into(),
            text: include_str!(
                "../../../testdata/apps/support_triage/commands/record_category.yaml"
            )
            .into(),
        },
    ];
    compile(&files, "1.1.1").0.unwrap().ir
}

fn delay_descriptor(name: &str) -> Descriptor {
    Descriptor {
        name: name.into(),
        version: "1.0.0".into(),
        description: "Test delay op".into(),
        capabilities: vec![],
        effect_class: EffectClass::Pure,
        classification: DataClassification::Internal,
        default_timeout_seconds: 10,
        max_timeout_seconds: 30,
        host_api: "1".into(),
        input_schema: json!({"type": "object"}),
        output_schema: json!({"type": "object"}),
        config_schema: json!({"type": "object"}),
        required_permissions: vec![],
        default_retry: None,
        cost_unit: None,
        idempotent: true,
        examples: vec![],
    }
}

struct DelayOp {
    desc: Descriptor,
    delay: Duration,
    active: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}

impl Operation for DelayOp {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }
    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let delay = input
            .get("ms")
            .and_then(JsonValue::as_u64)
            .map_or(self.delay, Duration::from_millis);
        let active = self.active.clone();
        let peak = self.peak.clone();
        Box::pin(async move {
            let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
            let mut p = peak.load(Ordering::Relaxed);
            while cur > p {
                match peak.compare_exchange_weak(p, cur, Ordering::SeqCst, Ordering::Relaxed) {
                    Ok(_) => break,
                    Err(v) => p = v,
                }
            }
            tokio::time::sleep(delay).await;
            active.fetch_sub(1, Ordering::SeqCst);
            Ok(json!({
                "step": ctx.step_id,
                "label": input.get("label").cloned().unwrap_or(json!("ok")),
                "route": input.get("route").cloned().unwrap_or(json!("fast")),
            }))
        })
    }
}

struct FlakyOp {
    desc: Descriptor,
    failures_before_ok: u32,
    calls: Arc<AtomicUsize>,
    permanent: bool,
}

impl Operation for FlakyOp {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }
    fn run<'a>(&'a self, _ctx: StepContext, _input: JsonValue) -> StepFuture<'a> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) as u32;
        let permanent = self.permanent;
        let threshold = self.failures_before_ok;
        Box::pin(async move {
            if permanent {
                return Err(StepError::new(
                    ErrorClass::InvalidInput,
                    "boom_perm",
                    "permanent failure",
                ));
            }
            if n < threshold {
                return Err(StepError::new(
                    ErrorClass::Temporary,
                    "boom_tmp",
                    "retry me",
                ));
            }
            Ok(json!({"recovered_on": n + 1}))
        })
    }
}

struct PanicOp {
    desc: Descriptor,
}

impl Operation for PanicOp {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }
    fn run<'a>(&'a self, _ctx: StepContext, _input: JsonValue) -> StepFuture<'a> {
        Box::pin(async move {
            panic!("simulated operation panic");
        })
    }
}

async fn setup_store() -> (Arc<SqliteFlowStore>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("falak-parallel-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let driver = SqliteDriver::open(SqliteConfig {
        url: format!("sqlite://{}", dir.join("app.db").display()),
        ..Default::default()
    })
    .await
    .unwrap();
    let store = Arc::new(SqliteFlowStore::new(driver));
    store.migrate().await.unwrap();
    (store, dir)
}

#[tokio::test]
async fn parallel_branches_execute_concurrently_and_join_releases_once() {
    let (store, dir) = setup_store().await;
    let ir = base_ir();
    let desc = delay_descriptor("test.delay");
    let mut catalog = OperationCatalog::with_builtins();
    catalog.register(desc.clone()).unwrap();

    let yaml = r#"
flow_version: 1
name: par_four
revision: 1
trigger: { kind: manual, input: payload }
start: fork_all
steps:
  fork_all:
    kind: fork
    branches: [b1, b2, b3, b4]
    join: join_all
  b1: { uses: test.delay@1.0.0, with: { ms: 120, label: one }, next: join_all }
  b2: { uses: test.delay@1.0.0, with: { ms: 120, label: two }, next: join_all }
  b3: { uses: test.delay@1.0.0, with: { ms: 120, label: three }, next: join_all }
  b4: { uses: test.delay@1.0.0, with: { ms: 120, label: four }, next: join_all }
  join_all: { kind: join, branches: [b1, b2, b3, b4], next: finish }
  finish: { kind: end, outcome: done }
"#;
    let (plans, diags) = compile_sources(
        &[FlowSourceFile {
            path: "flows/par_four.yaml".into(),
            text: yaml.into(),
        }],
        &ir,
        &catalog,
    );
    assert!(diags.is_empty(), "{diags:?}");
    let plan = plans.into_iter().next().unwrap();
    store.publish_deployment("app", &plan).await.unwrap();

    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let mut reg = OperationRegistry::new();
    reg.register(Arc::new(DelayOp {
        desc,
        delay: Duration::from_millis(120),
        active: active.clone(),
        peak: peak.clone(),
    }))
    .unwrap();
    let coord = FlowCoordinator::with_config(
        "app",
        store.clone(),
        Arc::new(RwLock::new(reg)),
        SchedulerConfig {
            max_concurrency: 4,
            per_tenant_concurrency: 4,
            per_operation_concurrency: 4,
            ..Default::default()
        },
    );

    let run = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "app".into(),
                tenant: "t1".into(),
                flow_name: "par_four".into(),
                source: "test".into(),
                delivery_key: "k1".into(),
                input: json!({}),
                input_revision: 1,
                subject: "u1".into(),
                roles: vec![],
            },
            1_000,
        )
        .await
        .unwrap();

    let start = Instant::now();
    let claimed = coord.tick_once(1_000).await.unwrap();
    let elapsed = start.elapsed();

    assert_eq!(claimed, 4);
    assert!(
        peak.load(Ordering::SeqCst) >= 2,
        "expected concurrent execution, peak={}",
        peak.load(Ordering::SeqCst)
    );
    assert!(
        elapsed < Duration::from_millis(350),
        "4x120ms parallel branches took too long: {elapsed:?}"
    );

    let detail = store
        .get_run("app", "t1", &run.run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(detail.summary.status, RunStatus::Succeeded);
    let join_releases = detail
        .state
        .events
        .iter()
        .filter(|e| e.kind == "join_released")
        .count();
    assert_eq!(join_releases, 1);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn multistep_nested_conditional_fork_join_and_out_of_order_completion() {
    let (store, dir) = setup_store().await;
    let ir = base_ir();
    let desc = delay_descriptor("test.delay");
    let mut catalog = OperationCatalog::with_builtins();
    catalog.register(desc.clone()).unwrap();

    // Outer fork:
    //   - branch inner_fork: (inner_1 [slow], inner_2 [fast]) -> inner_join -> outer_join
    //   - branch b_one: b_one -> b_switch -> (b_fast | b_slow) -> outer_join
    let yaml = r#"
flow_version: 1
name: complex_fj
revision: 1
trigger: { kind: manual, input: payload }
start: outer_fork
steps:
  outer_fork:
    kind: fork
    branches: [inner_fork, b_one]
    join: outer_join
  inner_fork:
    kind: fork
    branches: [inner_1, inner_2]
    join: inner_join
  inner_1: { uses: test.delay@1.0.0, with: { ms: 60 }, next: inner_join }
  inner_2: { uses: test.delay@1.0.0, with: { ms: 10 }, next: inner_join }
  inner_join: { kind: join, branches: [inner_1, inner_2], next: outer_join }
  b_one: { uses: test.delay@1.0.0, with: { ms: 5, route: "$input.route" }, next: b_switch }
  b_switch:
    kind: switch
    value: "$steps.b_one.output.route"
    cases:
      - { equals: fast, next: b_fast }
    default: b_slow
  b_fast: { uses: test.delay@1.0.0, with: { ms: 10 }, next: outer_join }
  b_slow: { uses: test.delay@1.0.0, with: { ms: 40 }, next: outer_join }
  outer_join: { kind: join, branches: [inner_fork, b_one], next: finish }
  finish: { kind: end, outcome: all_joined }
"#;
    let (plans, diags) = compile_sources(
        &[FlowSourceFile {
            path: "flows/complex_fj.yaml".into(),
            text: yaml.into(),
        }],
        &ir,
        &catalog,
    );
    assert!(diags.is_empty(), "{diags:?}");
    let plan = plans.into_iter().next().unwrap();
    store.publish_deployment("app", &plan).await.unwrap();

    let mut reg = OperationRegistry::new();
    reg.register(Arc::new(DelayOp {
        desc,
        delay: Duration::from_millis(10),
        active: Arc::new(AtomicUsize::new(0)),
        peak: Arc::new(AtomicUsize::new(0)),
    }))
    .unwrap();
    let coord = FlowCoordinator::new("app", store.clone(), Arc::new(RwLock::new(reg)));

    let run = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "app".into(),
                tenant: "t1".into(),
                flow_name: "complex_fj".into(),
                source: "test".into(),
                delivery_key: "k2".into(),
                input: json!({"route": "fast"}),
                input_revision: 1,
                subject: "u1".into(),
                roles: vec![],
            },
            1_000,
        )
        .await
        .unwrap();

    for i in 0..10 {
        coord.tick_once(1_000 + i * 100).await.unwrap();
        let d = store
            .get_run("app", "t1", &run.run_id)
            .await
            .unwrap()
            .unwrap();
        if d.summary.status == RunStatus::Succeeded {
            break;
        }
    }
    let detail = store
        .get_run("app", "t1", &run.run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(detail.summary.status, RunStatus::Succeeded);
    assert_eq!(detail.summary.outcome.as_deref(), Some("all_joined"));
    assert_eq!(
        detail
            .state
            .events
            .iter()
            .filter(|e| e.kind == "join_released")
            .count(),
        2
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn branch_retry_and_terminal_branch_failure() {
    let (store, dir) = setup_store().await;
    let ir = base_ir();
    let ok_desc = delay_descriptor("test.ok");
    let flaky_desc = delay_descriptor("test.flaky");
    let mut catalog = OperationCatalog::with_builtins();
    catalog.register(ok_desc.clone()).unwrap();
    catalog.register(flaky_desc.clone()).unwrap();

    let yaml = r#"
flow_version: 1
name: retry_fj
revision: 1
trigger: { kind: manual, input: payload }
start: f
steps:
  f: { kind: fork, branches: [a, b], join: j }
  a: { uses: test.ok@1.0.0, with: { ms: 5 }, next: j }
  b:
    uses: test.flaky@1.0.0
    retry: { max_attempts: 3, initial_backoff_ms: 10, max_backoff_ms: 100 }
    next: j
  j: { kind: join, branches: [a, b], next: done }
  done: { kind: end, outcome: ok }
"#;
    let (plans, diags) = compile_sources(
        &[FlowSourceFile {
            path: "flows/retry_fj.yaml".into(),
            text: yaml.into(),
        }],
        &ir,
        &catalog,
    );
    assert!(diags.is_empty(), "{diags:?}");
    let plan = plans.into_iter().next().unwrap();
    store.publish_deployment("app", &plan).await.unwrap();

    // Case 1: temporary failure recovers on retry and releases join once.
    let mut reg = OperationRegistry::new();
    reg.register(Arc::new(DelayOp {
        desc: ok_desc.clone(),
        delay: Duration::from_millis(5),
        active: Arc::new(AtomicUsize::new(0)),
        peak: Arc::new(AtomicUsize::new(0)),
    }))
    .unwrap();
    reg.register(Arc::new(FlakyOp {
        desc: flaky_desc.clone(),
        failures_before_ok: 1,
        calls: Arc::new(AtomicUsize::new(0)),
        permanent: false,
    }))
    .unwrap();
    let coord = FlowCoordinator::new("app", store.clone(), Arc::new(RwLock::new(reg)));
    let r1 = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "app".into(),
                tenant: "t1".into(),
                flow_name: "retry_fj".into(),
                source: "test".into(),
                delivery_key: "r1".into(),
                input: json!({}),
                input_revision: 1,
                subject: "u1".into(),
                roles: vec![],
            },
            1_000,
        )
        .await
        .unwrap();
    coord.tick_once(1_000).await.unwrap();
    coord.tick_once(2_000).await.unwrap();
    let d1 = store
        .get_run("app", "t1", &r1.run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d1.summary.status, RunStatus::Succeeded);
    assert_eq!(
        d1.state
            .events
            .iter()
            .filter(|e| e.kind == "join_released")
            .count(),
        1
    );

    // Case 2: permanent branch failure fails run and never releases join.
    let mut reg2 = OperationRegistry::new();
    reg2.register(Arc::new(DelayOp {
        desc: ok_desc,
        delay: Duration::from_millis(5),
        active: Arc::new(AtomicUsize::new(0)),
        peak: Arc::new(AtomicUsize::new(0)),
    }))
    .unwrap();
    reg2.register(Arc::new(FlakyOp {
        desc: flaky_desc,
        failures_before_ok: 1,
        calls: Arc::new(AtomicUsize::new(0)),
        permanent: true,
    }))
    .unwrap();
    let coord2 = FlowCoordinator::new("app", store.clone(), Arc::new(RwLock::new(reg2)));
    let r2 = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "app".into(),
                tenant: "t1".into(),
                flow_name: "retry_fj".into(),
                source: "test".into(),
                delivery_key: "r2".into(),
                input: json!({}),
                input_revision: 1,
                subject: "u1".into(),
                roles: vec![],
            },
            3_000,
        )
        .await
        .unwrap();
    coord2.tick_once(3_000).await.unwrap();
    let d2 = store
        .get_run("app", "t1", &r2.run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d2.summary.status, RunStatus::Failed);
    assert_eq!(
        d2.state
            .events
            .iter()
            .filter(|e| e.kind == "join_released")
            .count(),
        0
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn restart_and_cancel_during_parallel_execution() {
    let dir = std::env::temp_dir().join(format!("falak-par-restart-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_url = format!("sqlite://{}", dir.join("app.db").display());
    let ir = base_ir();
    let ok_desc = delay_descriptor("test.ok");
    let flaky_desc = delay_descriptor("test.flaky");
    let mut catalog = OperationCatalog::with_builtins();
    catalog.register(ok_desc.clone()).unwrap();
    catalog.register(flaky_desc.clone()).unwrap();

    let yaml = r#"
flow_version: 1
name: par_restart
revision: 1
trigger: { kind: manual, input: payload }
start: f
steps:
  f: { kind: fork, branches: [a, b], join: j }
  a: { uses: test.ok@1.0.0, with: { ms: 5 }, next: j }
  b:
    uses: test.flaky@1.0.0
    retry: { max_attempts: 3, initial_backoff_ms: 500, max_backoff_ms: 1000 }
    next: j
  j: { kind: join, branches: [a, b], next: done }
  done: { kind: end, outcome: ok }
"#;
    let (plans, diags) = compile_sources(
        &[FlowSourceFile {
            path: "flows/par_restart.yaml".into(),
            text: yaml.into(),
        }],
        &ir,
        &catalog,
    );
    assert!(diags.is_empty(), "{diags:?}");
    let plan = plans.into_iter().next().unwrap();

    // Phase 1: branch `a` completes, branch `b` fails transiently (retry_at 1_500ms).
    let run_id = {
        let driver = SqliteDriver::open(SqliteConfig {
            url: db_url.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
        let store = Arc::new(SqliteFlowStore::new(driver));
        store.migrate().await.unwrap();
        store.publish_deployment("app", &plan).await.unwrap();

        let mut reg = OperationRegistry::new();
        reg.register(Arc::new(DelayOp {
            desc: ok_desc.clone(),
            delay: Duration::from_millis(5),
            active: Arc::new(AtomicUsize::new(0)),
            peak: Arc::new(AtomicUsize::new(0)),
        }))
        .unwrap();
        reg.register(Arc::new(FlakyOp {
            desc: flaky_desc.clone(),
            failures_before_ok: 1,
            calls: Arc::new(AtomicUsize::new(0)),
            permanent: false,
        }))
        .unwrap();
        let coord = FlowCoordinator::new("app", store.clone(), Arc::new(RwLock::new(reg)));

        let r = store
            .accept_trigger(
                AcceptTriggerRequest {
                    app: "app".into(),
                    tenant: "t1".into(),
                    flow_name: "par_restart".into(),
                    source: "test".into(),
                    delivery_key: "rst-1".into(),
                    input: json!({}),
                    input_revision: 1,
                    subject: "u1".into(),
                    roles: vec![],
                },
                1_000,
            )
            .await
            .unwrap();
        coord.tick_once(1_000).await.unwrap();
        let mid = store
            .get_run("app", "t1", &r.run_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mid.summary.status, RunStatus::Running);
        assert_eq!(
            mid.state
                .events
                .iter()
                .filter(|e| e.kind == "join_released")
                .count(),
            0
        );
        r.run_id
    };

    // Phase 2: fresh driver, store and coordinator after restart -> b succeeds, join releases once.
    {
        let driver = SqliteDriver::open(SqliteConfig {
            url: db_url,
            ..Default::default()
        })
        .await
        .unwrap();
        let store = Arc::new(SqliteFlowStore::new(driver));
        let mut reg = OperationRegistry::new();
        reg.register(Arc::new(DelayOp {
            desc: ok_desc,
            delay: Duration::from_millis(5),
            active: Arc::new(AtomicUsize::new(0)),
            peak: Arc::new(AtomicUsize::new(0)),
        }))
        .unwrap();
        reg.register(Arc::new(FlakyOp {
            desc: flaky_desc,
            failures_before_ok: 0,
            calls: Arc::new(AtomicUsize::new(0)),
            permanent: false,
        }))
        .unwrap();
        let coord = FlowCoordinator::new("app", store.clone(), Arc::new(RwLock::new(reg)));
        coord.tick_once(2_000).await.unwrap();
        let done = store.get_run("app", "t1", &run_id).await.unwrap().unwrap();
        assert_eq!(done.summary.status, RunStatus::Succeeded);
        assert_eq!(
            done.state
                .events
                .iter()
                .filter(|e| e.kind == "join_released")
                .count(),
            1
        );

        // Cancel during parallel execution: queued/ready branches must not be claimed or join released.
        let cr = store
            .accept_trigger(
                AcceptTriggerRequest {
                    app: "app".into(),
                    tenant: "t1".into(),
                    flow_name: "par_restart".into(),
                    source: "test".into(),
                    delivery_key: "cancel-1".into(),
                    input: json!({}),
                    input_revision: 1,
                    subject: "u1".into(),
                    roles: vec![],
                },
                3_000,
            )
            .await
            .unwrap();
        store
            .cancel_run("app", "t1", &cr.run_id, "u1", "stop now", 3_010)
            .await
            .unwrap();
        let claimed = coord.tick_once(3_100).await.unwrap();
        assert_eq!(claimed, 0);
        let cancelled = store
            .get_run("app", "t1", &cr.run_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cancelled.summary.status, RunStatus::Cancelled);
        assert_eq!(
            cancelled
                .state
                .events
                .iter()
                .filter(|e| e.kind == "join_released")
                .count(),
            0
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn per_tenant_cap_lease_renewal_panic_safety_and_graceful_shutdown() {
    let (store, dir) = setup_store().await;
    let ir = base_ir();
    let delay_desc = delay_descriptor("test.delay");
    let panic_desc = delay_descriptor("test.panic");
    let mut catalog = OperationCatalog::with_builtins();
    catalog.register(delay_desc.clone()).unwrap();
    catalog.register(panic_desc.clone()).unwrap();

    let delay_yaml = r#"
flow_version: 1
name: slow_one
revision: 1
trigger: { kind: manual, input: payload }
start: work
steps:
  work: { uses: test.delay@1.0.0, with: { ms: 160 }, next: done }
  done: { kind: end, outcome: ok }
"#;
    let panic_yaml = r#"
flow_version: 1
name: panicky
revision: 1
trigger: { kind: manual, input: payload }
start: boom
steps:
  boom:
    uses: test.panic@1.0.0
    retry: { max_attempts: 1, initial_backoff_ms: 10, max_backoff_ms: 10 }
    next: done
  done: { kind: end, outcome: ok }
"#;
    let (plans, diags) = compile_sources(
        &[
            FlowSourceFile {
                path: "flows/slow_one.yaml".into(),
                text: delay_yaml.into(),
            },
            FlowSourceFile {
                path: "flows/panicky.yaml".into(),
                text: panic_yaml.into(),
            },
        ],
        &ir,
        &catalog,
    );
    assert!(diags.is_empty(), "{diags:?}");
    for p in &plans {
        store.publish_deployment("app", p).await.unwrap();
    }

    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let mut reg = OperationRegistry::new();
    reg.register(Arc::new(DelayOp {
        desc: delay_desc,
        delay: Duration::from_millis(160),
        active,
        peak: peak.clone(),
    }))
    .unwrap();
    reg.register(Arc::new(PanicOp { desc: panic_desc }))
        .unwrap();

    let coord = FlowCoordinator::with_config(
        "app",
        store.clone(),
        Arc::new(RwLock::new(reg)),
        SchedulerConfig {
            max_concurrency: 4,
            per_tenant_concurrency: 2,
            per_operation_concurrency: 2,
            lease_ms: 5_000,
            lease_renew_interval: Duration::from_millis(40),
            poll_interval: Duration::from_millis(20),
            shutdown_drain_timeout: Duration::from_secs(5),
            ..Default::default()
        },
    );

    // Trigger 4 runs in the same tenant -> per_tenant_concurrency=2 caps peak at 2.
    for i in 0..4 {
        store
            .accept_trigger(
                AcceptTriggerRequest {
                    app: "app".into(),
                    tenant: "same-tenant".into(),
                    flow_name: "slow_one".into(),
                    source: "test".into(),
                    delivery_key: format!("s{i}"),
                    input: json!({}),
                    input_revision: 1,
                    subject: "u1".into(),
                    roles: vec![],
                },
                1_000,
            )
            .await
            .unwrap();
    }
    coord.tick_once(1_000).await.unwrap();
    assert_eq!(peak.load(Ordering::SeqCst), 2);
    let diag = coord.diagnostics();
    assert!(
        diag.lease_renewals >= 1,
        "expected lease renewals, got {diag:?}"
    );

    // Trigger panicky flow via run_loop and verify graceful shutdown + panic capture.
    let pr = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "app".into(),
                tenant: "t1".into(),
                flow_name: "panicky".into(),
                source: "test".into(),
                delivery_key: "p1".into(),
                input: json!({}),
                input_revision: 1,
                subject: "u1".into(),
                roles: vec![],
            },
            2_000,
        )
        .await
        .unwrap();
    let (tx, rx) = watch::channel(false);
    let loop_handle = tokio::spawn(coord.clone().run_loop(rx));
    tokio::time::sleep(Duration::from_millis(120)).await;
    tx.send(true).unwrap();
    loop_handle.await.unwrap();

    let pd = store
        .get_run("app", "t1", &pr.run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pd.summary.status, RunStatus::Failed);
    assert_eq!(coord.diagnostics().steps_panicked, 1);

    std::fs::remove_dir_all(&dir).ok();
}
