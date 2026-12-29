//! Reproducible release-mode performance benchmarks for Falak Flow (§13).
//!
//! Run with:
//! `cargo run --release --locked -p falak-flow-runtime --example bench_flow`

use std::{
    sync::{Arc, RwLock},
    time::Instant,
};

use falak_contracts::ir::Ir;
use falak_core::{compile::compile, load::SourceFile};
use falak_driver_sqlite::{SqliteConfig, SqliteDriver};
use falak_flow::{
    DataClassification, EffectClass, FlowSourceFile, OperationCatalog, compile_sources,
    transition::WaitDecision,
};
use falak_flow_runtime::{
    AcceptTriggerRequest, DescriptorBuilder, FlowCoordinator, FlowStore, Operation,
    OperationRegistry, SchedulerConfig, SqliteFlowStore, StepContext, StepFuture,
    StoreBudgetLedger, StoreModelCallSink,
};
use falak_models::{CallContext, FixtureProvider, InferenceRequest, ModelBinding, ModelGateway};
use serde_json::{Value as JsonValue, json};

struct NoopOp {
    desc: falak_flow::Descriptor,
}

impl NoopOp {
    fn new() -> Self {
        Self {
            desc: DescriptorBuilder::new("bench.noop", "1.0.0")
                .effect_class(EffectClass::Pure)
                .classification(DataClassification::Internal)
                .idempotent(true)
                .build(),
        }
    }
}

impl Operation for NoopOp {
    fn descriptor(&self) -> &falak_flow::Descriptor {
        &self.desc
    }
    fn run<'a>(&'a self, _ctx: StepContext, _input: JsonValue) -> StepFuture<'a> {
        Box::pin(async move { Ok(json!({ "ok": true })) })
    }
}

fn bench_ir() -> Ir {
    let files = vec![
        SourceFile {
            path: "app.yaml".into(),
            text: "schema_version: 1\nname: bench\nversion: \"0.1.0\"\ntenancy: none\ntrust_tier: standard\ndrivers: [sqlite]\n".into(),
        },
        SourceFile {
            path: "entities/item.yaml".into(),
            text: "schema_version: 1\nentity: item\nowner: owner_id\nfields:\n  title: { type: text, required: true, max_length: 120 }\n  owner_id: { type: uuid, required: true }\n".into(),
        },
        SourceFile {
            path: "policies/item.yaml".into(),
            text: "schema_version: 1\nentity: item\nrules:\n  - id: owner\n    actions: [read, create, update, delete]\n    allow: { owner: true }\n".into(),
        },
    ];
    compile(&files, "1.1.1").0.unwrap().ir
}

#[tokio::main]
async fn main() {
    let ir = Arc::new(bench_ir());
    let op = Arc::new(NoopOp::new());
    let mut catalog = OperationCatalog::with_builtins();
    catalog.register(op.descriptor().clone()).unwrap();

    let seq_yaml = r#"
flow_version: 1
name: seq_bench
revision: 1
trigger: { kind: manual, input: payload }
start: step1
steps:
  step1: { uses: bench.noop@1.0.0, with: { x: "$input" }, next: done }
  done: { kind: end, outcome: ok }
"#;
    let fj_yaml = r#"
flow_version: 1
name: fj_bench
revision: 1
trigger: { kind: manual, input: payload }
start: split
steps:
  split: { kind: fork, branches: [b1, b2, b3, b4], join: merge }
  b1: { uses: bench.noop@1.0.0, next: merge }
  b2: { uses: bench.noop@1.0.0, next: merge }
  b3: { uses: bench.noop@1.0.0, next: merge }
  b4: { uses: bench.noop@1.0.0, next: merge }
  merge: { kind: join, branches: [b1, b2, b3, b4], next: done }
  done: { kind: end, outcome: ok }
"#;
    let approval_yaml = r#"
flow_version: 1
name: approval_bench
revision: 1
trigger: { kind: manual, input: payload }
start: gate
steps:
  gate:
    kind: approval
    subject: "$input"
    role: reviewer
    timeout_seconds: 3600
    routes: { approved: after, rejected: done, expired: done }
  after: { uses: bench.noop@1.0.0, next: done }
  done: { kind: end, outcome: ok }
"#;

    // 1. YAML workflow compilation (1,000 iterations)
    let t0 = Instant::now();
    for _ in 0..1_000 {
        let (plans, diags) = compile_sources(
            &[FlowSourceFile {
                path: "flows/seq_bench.yaml".into(),
                text: seq_yaml.into(),
            }],
            &ir,
            &catalog,
        );
        assert!(diags.is_empty() && plans.len() == 1);
    }
    let compile_ms = t0.elapsed().as_secs_f64() * 1_000.0;
    println!(
        "compile_1000_yaml_ms: {compile_ms:.2} ({:.3} ms/flow)",
        compile_ms / 1_000.0
    );

    let (seq_plans, _) = compile_sources(
        &[FlowSourceFile {
            path: "flows/seq_bench.yaml".into(),
            text: seq_yaml.into(),
        }],
        &ir,
        &catalog,
    );
    let (fj_plans, _) = compile_sources(
        &[FlowSourceFile {
            path: "flows/fj_bench.yaml".into(),
            text: fj_yaml.into(),
        }],
        &ir,
        &catalog,
    );
    let (app_plans, _) = compile_sources(
        &[FlowSourceFile {
            path: "flows/approval_bench.yaml".into(),
            text: approval_yaml.into(),
        }],
        &ir,
        &catalog,
    );

    // 2. SQLite in-memory dispatch & sequential throughput (200 runs)
    let driver = SqliteDriver::in_memory().await.unwrap();
    let store: Arc<dyn FlowStore> = Arc::new(SqliteFlowStore::new(driver.clone()));
    store.migrate().await.unwrap();
    store
        .publish_deployment("bench", &seq_plans[0])
        .await
        .unwrap();
    store
        .publish_deployment("bench", &fj_plans[0])
        .await
        .unwrap();
    store
        .publish_deployment("bench", &app_plans[0])
        .await
        .unwrap();

    let mut reg = OperationRegistry::new();
    reg.register(op).unwrap();
    let coord = FlowCoordinator::with_config(
        "bench",
        store.clone(),
        Arc::new(RwLock::new(reg)),
        SchedulerConfig {
            max_concurrency: 16,
            per_tenant_concurrency: 16,
            per_operation_concurrency: 16,
            claim_batch_size: 32,
            ..SchedulerConfig::default()
        },
    );

    let t_idle = Instant::now();
    for i in 0..200 {
        assert_eq!(coord.tick_once(1_000 + i).await.unwrap(), 0);
    }
    let idle_ms = t_idle.elapsed().as_secs_f64() * 1_000.0;
    println!(
        "scheduler_idle_200_ticks_ms: {idle_ms:.2} ({:.3} ms/tick)",
        idle_ms / 200.0
    );

    let n = 200usize;
    let t_disp = Instant::now();
    for i in 0..n {
        store
            .accept_trigger(
                AcceptTriggerRequest {
                    app: "bench".into(),
                    tenant: String::new(),
                    flow_name: "seq_bench".into(),
                    source: "bench".into(),
                    delivery_key: format!("seq-{i}"),
                    input: json!({ "i": i }),
                    input_revision: 1,
                    subject: "u".into(),
                    roles: vec![],
                },
                10_000 + i as i64,
            )
            .await
            .unwrap();
    }
    let disp_ms = t_disp.elapsed().as_secs_f64() * 1_000.0;
    println!(
        "dispatch_{n}_mem_ms: {disp_ms:.2} ({:.3} ms/run, {:.1} runs/s)",
        disp_ms / n as f64,
        n as f64 / (disp_ms / 1_000.0)
    );

    let t_exec = Instant::now();
    let mut now = 20_000;
    while coord.tick_once(now).await.unwrap() > 0 {
        now += 1;
    }
    let exec_ms = t_exec.elapsed().as_secs_f64() * 1_000.0;
    println!(
        "execute_{n}_seq_mem_ms: {exec_ms:.2} ({:.3} ms/run, {:.1} runs/s)",
        exec_ms / n as f64,
        n as f64 / (exec_ms / 1_000.0)
    );

    // 3. Parallel 4-branch fork/join throughput (50 runs = 200 branch steps)
    let fj_n = 50usize;
    let t_fj = Instant::now();
    for i in 0..fj_n {
        store
            .accept_trigger(
                AcceptTriggerRequest {
                    app: "bench".into(),
                    tenant: String::new(),
                    flow_name: "fj_bench".into(),
                    source: "bench".into(),
                    delivery_key: format!("fj-{i}"),
                    input: json!({ "i": i }),
                    input_revision: 1,
                    subject: "u".into(),
                    roles: vec![],
                },
                30_000 + i as i64,
            )
            .await
            .unwrap();
    }
    let mut now = 40_000;
    while coord.tick_once(now).await.unwrap() > 0 {
        now += 1;
    }
    let fj_ms = t_fj.elapsed().as_secs_f64() * 1_000.0;
    println!(
        "fork_join_{fj_n}_x4_mem_ms: {fj_ms:.2} ({:.1} runs/s, {:.1} steps/s)",
        fj_n as f64 / (fj_ms / 1_000.0),
        (fj_n * 4) as f64 / (fj_ms / 1_000.0)
    );

    // 4. Approval resume latency (50 approvals -> step execution)
    let app_n = 50usize;
    for i in 0..app_n {
        store
            .accept_trigger(
                AcceptTriggerRequest {
                    app: "bench".into(),
                    tenant: String::new(),
                    flow_name: "approval_bench".into(),
                    source: "bench".into(),
                    delivery_key: format!("app-{i}"),
                    input: json!({ "i": i }),
                    input_revision: 1,
                    subject: "u".into(),
                    roles: vec![],
                },
                50_000 + i as i64,
            )
            .await
            .unwrap();
    }
    let tasks = store
        .list_pending_tasks("bench", "", &["reviewer".into()])
        .await
        .unwrap();
    assert_eq!(tasks.len(), app_n);
    let t_res = Instant::now();
    for (i, t) in tasks.iter().enumerate() {
        store
            .resolve_wait(
                "bench",
                "",
                &t.wait_id,
                WaitDecision::Approve,
                &t.subject_digest,
                t.subject_revision,
                "rev-1",
                &["reviewer".into()],
                &format!("rk-{i}"),
                60_000 + i as i64,
            )
            .await
            .unwrap();
    }
    let mut now = 61_000;
    while coord.tick_once(now).await.unwrap() > 0 {
        now += 1;
    }
    let res_ms = t_res.elapsed().as_secs_f64() * 1_000.0;
    println!(
        "approval_resume_{app_n}_mem_ms: {res_ms:.2} ({:.3} ms/approval)",
        res_ms / app_n as f64
    );

    // 5. Model gateway overhead (100 fixture calls + durable budget + call sink)
    let gw = ModelGateway::multi_provider()
        .with_provider("fixture", Arc::new(FixtureProvider::new()))
        .with_binding(ModelBinding {
            name: "bench_cls".into(),
            capability: "classify".into(),
            provider: "fixture".into(),
            model: "fixture-1".into(),
            endpoint: None,
            region: "local".into(),
            max_output_tokens: 128,
            input_price_microcents_per_1k: 1_000,
            output_price_microcents_per_1k: 2_000,
            allowed_classifications: vec![DataClassification::Internal],
            allow_private_endpoint: false,
            prompt_revision: "v1".into(),
            max_response_bytes: None,
            timeout_ms: None,
            max_retries: 0,
            fallbacks: vec![],
            allowed_regions: vec![],
        })
        .with_budget_ledger(Arc::new(StoreBudgetLedger::new(
            "bench",
            1_000_000_000,
            store.clone(),
        )))
        .with_call_sink(Arc::new(StoreModelCallSink::new(store.clone())));
    let t_gw = Instant::now();
    for i in 0..100 {
        let req = InferenceRequest {
            binding: "bench_cls".into(),
            prompt_revision: "v1".into(),
            system_prompt: "classify".into(),
            input: json!({ "text": "invoice test", "i": i }),
            required_output_fields: vec!["category".into()],
            classification: DataClassification::Internal,
            max_output_tokens: 64,
            timeout_ms: 5_000,
            request_key: format!("gw-{i}"),
        };
        gw.call_with_context(
            "app:bench",
            &CallContext {
                app: "bench".into(),
                run_id: format!("r-{i}"),
                step_id: "s".into(),
                ..Default::default()
            }
            .with_now_ms(70_000 + i as i64),
            &req,
        )
        .await
        .unwrap();
    }
    let gw_ms = t_gw.elapsed().as_secs_f64() * 1_000.0;
    println!(
        "model_gateway_100_calls_ms: {gw_ms:.2} ({:.3} ms/call)",
        gw_ms / 100.0
    );

    // 6. SQLite WAL file restart recovery time (reopen + recover_due + complete 50 queued runs)
    let dir = std::env::temp_dir().join(format!("falak-bench-wal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite://{}", dir.join("bench.db").display());
    {
        let wd = SqliteDriver::open(SqliteConfig {
            url: url.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
        let ws: Arc<dyn FlowStore> = Arc::new(SqliteFlowStore::new(wd));
        ws.migrate().await.unwrap();
        ws.publish_deployment("bench", &seq_plans[0]).await.unwrap();
        for i in 0..50 {
            ws.accept_trigger(
                AcceptTriggerRequest {
                    app: "bench".into(),
                    tenant: String::new(),
                    flow_name: "seq_bench".into(),
                    source: "bench".into(),
                    delivery_key: format!("wal-{i}"),
                    input: json!({ "i": i }),
                    input_revision: 1,
                    subject: "u".into(),
                    roles: vec![],
                },
                80_000 + i as i64,
            )
            .await
            .unwrap();
        }
    }
    let t_rec = Instant::now();
    let wd2 = SqliteDriver::open(SqliteConfig {
        url,
        ..Default::default()
    })
    .await
    .unwrap();
    let ws2: Arc<dyn FlowStore> = Arc::new(SqliteFlowStore::new(wd2));
    ws2.recover_due("bench", 90_000).await.unwrap();
    let mut reg2 = OperationRegistry::new();
    reg2.register(Arc::new(NoopOp::new())).unwrap();
    let coord2 = FlowCoordinator::with_config(
        "bench",
        ws2,
        Arc::new(RwLock::new(reg2)),
        SchedulerConfig {
            max_concurrency: 16,
            per_tenant_concurrency: 16,
            per_operation_concurrency: 16,
            claim_batch_size: 32,
            ..SchedulerConfig::default()
        },
    );
    let mut now = 90_100;
    while coord2.tick_once(now).await.unwrap() > 0 {
        now += 1;
    }
    let rec_ms = t_rec.elapsed().as_secs_f64() * 1_000.0;
    println!("wal_restart_recover_50_runs_ms: {rec_ms:.2}");
    let _ = std::fs::remove_dir_all(&dir);
}
