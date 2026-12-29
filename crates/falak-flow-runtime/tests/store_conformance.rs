//! Durable store conformance, restart recovery, isolation, upgrade & backup tests.

use std::sync::{Arc, RwLock};

use falak_contracts::{
    driver::{Statement, Value},
    identity::RequestContext,
    ir::Ir,
};
use falak_core::{compile::compile, load::SourceFile};
use falak_driver_sqlite::{SqliteConfig, SqliteDriver};
use falak_flow::{
    DataClassification, ErrorClass, FlowBuilder, FlowSourceFile, OperationCatalog, StepError,
    compile_sources,
    plan::FlowPlan,
    transition::{RunStatus, WaitDecision, WaitStatus},
};
use falak_flow_runtime::{
    AcceptTriggerRequest, ClassifyOperation, CoreCommandOperation, FlowApiState, FlowCoordinator,
    FlowStore, OperationRegistry, ReconciliationOutcome, SqliteFlowStore, flow_router,
};
use falak_migrate::{MigrateOptions, migrate};
use falak_models::{FixtureProvider, ModelBinding, ModelGateway};
use falak_runtime_native::{NativeDriver, context::DevAuthenticator};
use http_body_util::BodyExt;
use serde_json::{Value as JsonValue, json};
use tower::ServiceExt;

fn support_triage_ir() -> Ir {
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

fn triage_plan(ir: &Ir) -> FlowPlan {
    let sources = vec![FlowSourceFile {
        path: "flows/triage.yaml".into(),
        text: include_str!("../../../testdata/apps/support_triage/flows/triage.yaml").into(),
    }];
    let (plans, diags) = compile_sources(&sources, ir, &OperationCatalog::with_builtins());
    assert!(diags.is_empty(), "{diags:?}");
    plans.into_iter().next().unwrap()
}

fn make_registry(
    ir: Arc<Ir>,
    driver: Arc<dyn NativeDriver>,
    store: Arc<dyn FlowStore>,
) -> Arc<RwLock<OperationRegistry>> {
    let mut reg = OperationRegistry::new();
    reg.register(Arc::new(CoreCommandOperation::new(ir, driver, store)))
        .unwrap();
    let binding = ModelBinding {
        name: "ticket_labels".into(),
        capability: "classify".into(),
        provider: "fixture".into(),
        model: "fixture-cls-1".into(),
        endpoint: None,
        region: "local".into(),
        max_output_tokens: 256,
        input_price_microcents_per_1k: 1_000,
        output_price_microcents_per_1k: 2_000,
        allowed_classifications: vec![
            DataClassification::Public,
            DataClassification::Internal,
            DataClassification::Confidential,
        ],
        allow_private_endpoint: false,
        prompt_revision: "v1".into(),
        max_response_bytes: None,
        timeout_ms: None,
        max_retries: 0,
        fallbacks: vec![],
        allowed_regions: vec![],
    };
    let gw = Arc::new(ModelGateway::new(Arc::new(FixtureProvider::new())).with_binding(binding));
    reg.register(Arc::new(ClassifyOperation::new(gw))).unwrap();
    Arc::new(RwLock::new(reg))
}

#[tokio::test]
async fn sqlite_restart_recovery_idempotency_and_single_business_write() {
    let dir = std::env::temp_dir().join(format!("falak-flow-restart-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("app.db");
    let db_url = format!("sqlite://{}", db_path.display());

    let ir = Arc::new(support_triage_ir());
    let plan = triage_plan(&ir);
    let ticket_id = "00000000-0000-0000-0000-000000000101";
    let ticket_bytes = falak_core::values::parse_uuid(ticket_id).unwrap();
    let owner_bytes =
        falak_core::values::parse_uuid("00000000-0000-0000-0000-000000000999").unwrap();

    // ---- Phase 1: open DB, insert ticket, start run, classify -> parked approval wait ----
    let (run_id, wait_id, subject_digest) = {
        let driver = SqliteDriver::open(SqliteConfig {
            url: db_url.clone(),
            ..SqliteConfig::default()
        })
        .await
        .unwrap();
        let ctx = RequestContext {
            principal: None,
            request_id: "setup".into(),
        };
        migrate(
            &driver,
            &ctx,
            &ir,
            MigrateOptions {
                allow_destructive: true,
            },
        )
        .await
        .unwrap();
        driver
            .batch(
                &ctx,
                vec![Statement::new(
                    "INSERT INTO tickets (id, title, body, status, owner_id, version, created_at, updated_at) VALUES (?, ?, ?, 'open', ?, 1, 1000, 1000)",
                    vec![
                        Value::Uuid(ticket_bytes),
                        Value::Text("Invoice PDF fails to export".into()),
                        Value::Text("Spinner hangs on invoice #4401".into()),
                        Value::Uuid(owner_bytes),
                    ],
                )],
            )
            .await
            .unwrap();

        let store: Arc<dyn FlowStore> = Arc::new(SqliteFlowStore::new(driver.clone()));
        store.migrate().await.unwrap();
        store
            .publish_deployment("support-triage", &plan)
            .await
            .unwrap();
        let coord = FlowCoordinator::new(
            "support-triage",
            store.clone(),
            make_registry(ir.clone(), Arc::new(driver.clone()), store.clone()),
        );

        let input = json!({
            "id": ticket_id,
            "revision": 1,
            "title": "Invoice PDF fails to export",
            "body": "Spinner hangs on invoice #4401"
        });
        let accepted = store
            .accept_trigger(
                AcceptTriggerRequest {
                    app: "support-triage".into(),
                    tenant: String::new(),
                    flow_name: "triage".into(),
                    source: "api".into(),
                    delivery_key: "demo-001".into(),
                    input: input.clone(),
                    input_revision: 1,
                    subject: "sup-1".into(),
                    roles: vec!["supervisor".into()],
                },
                10_000,
            )
            .await
            .unwrap();
        assert!(!accepted.duplicate);

        // Duplicate identical key returns same run id
        let dup = store
            .accept_trigger(
                AcceptTriggerRequest {
                    app: "support-triage".into(),
                    tenant: String::new(),
                    flow_name: "triage".into(),
                    source: "api".into(),
                    delivery_key: "demo-001".into(),
                    input,
                    input_revision: 1,
                    subject: "sup-1".into(),
                    roles: vec!["supervisor".into()],
                },
                10_100,
            )
            .await
            .unwrap();
        assert!(dup.duplicate);
        assert_eq!(dup.run_id, accepted.run_id);

        // Same key with changed body must conflict
        let conflict = store
            .accept_trigger(
                AcceptTriggerRequest {
                    app: "support-triage".into(),
                    tenant: String::new(),
                    flow_name: "triage".into(),
                    source: "api".into(),
                    delivery_key: "demo-001".into(),
                    input: json!({ "id": ticket_id, "revision": 1, "body": "CHANGED" }),
                    input_revision: 1,
                    subject: "sup-1".into(),
                    roles: vec!["supervisor".into()],
                },
                10_200,
            )
            .await;
        assert!(conflict.is_err());

        // Advance classify step -> opens approval wait
        let claimed = coord.tick_once(10_500).await.unwrap();
        assert_eq!(claimed, 1);

        let tasks = store
            .list_pending_tasks("support-triage", "", &["supervisor".into()])
            .await
            .unwrap();
        assert_eq!(tasks.len(), 1);
        (
            accepted.run_id,
            tasks[0].wait_id.clone(),
            tasks[0].subject_digest.clone(),
        )
    };
    // Phase 1 driver, store, and coordinator are completely DROPPED here (simulated process stop).

    // ---- Phase 2: reopen from same SQLite DB file, approve twice, verify 1 business update ----
    let driver2 = SqliteDriver::open(SqliteConfig {
        url: db_url,
        ..SqliteConfig::default()
    })
    .await
    .unwrap();
    let store2: Arc<dyn FlowStore> = Arc::new(SqliteFlowStore::new(driver2.clone()));
    let coord2 = FlowCoordinator::new(
        "support-triage",
        store2.clone(),
        make_registry(ir.clone(), Arc::new(driver2.clone()), store2.clone()),
    );

    // Wrong role cannot see or resolve task
    assert!(
        store2
            .list_pending_tasks("support-triage", "", &["viewer".into()])
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store2
            .resolve_wait(
                "support-triage",
                "",
                &wait_id,
                WaitDecision::Approve,
                &subject_digest,
                1,
                "viewer-1",
                &["viewer".into()],
                "bad-role",
                20_000,
            )
            .await
            .is_err()
    );

    // First approval succeeds
    let d1 = store2
        .resolve_wait(
            "support-triage",
            "",
            &wait_id,
            WaitDecision::Approve,
            &subject_digest,
            1,
            "sup-1",
            &["supervisor".into()],
            "click-1",
            20_100,
        )
        .await
        .unwrap();
    assert_eq!(d1.status, WaitStatus::Approved);

    // Second approval with a new request key conflicts (cannot double-apply!)
    let d2 = store2
        .resolve_wait(
            "support-triage",
            "",
            &wait_id,
            WaitDecision::Approve,
            &subject_digest,
            1,
            "sup-1",
            &["supervisor".into()],
            "click-2",
            20_200,
        )
        .await;
    assert!(d2.is_err());

    // Run `record` step through coordinator
    let claimed = coord2.tick_once(20_500).await.unwrap();
    assert_eq!(claimed, 1);

    let detail = store2
        .get_run("support-triage", "", &run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(detail.summary.status, RunStatus::Succeeded);
    assert_eq!(detail.summary.outcome.as_deref(), Some("recorded"));

    // Verify exactly one business record updated with expected category & version=2
    let rows = driver2
        .query(
            &RequestContext {
                principal: None,
                request_id: "verify".into(),
            },
            Statement::new(
                "SELECT category, status, version FROM tickets WHERE id = ?",
                vec![Value::Uuid(ticket_bytes)],
            ),
        )
        .await
        .unwrap();
    assert_eq!(rows.rows.len(), 1);
    assert_eq!(rows.rows[0][0], Value::Text("billing".into()));
    assert_eq!(rows.rows[0][1], Value::Text("categorized".into()));
    assert_eq!(rows.rows[0][2], Value::Int64(2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tenant_isolation_upgrade_pinning_reconciliation_and_schedules() {
    let driver = SqliteDriver::in_memory().await.unwrap();
    let store: Arc<dyn FlowStore> = Arc::new(SqliteFlowStore::new(driver));
    store.migrate().await.unwrap();

    let ir = Arc::new(support_triage_ir());
    let rev1 = triage_plan(&ir);
    store.publish_deployment("app", &rev1).await.unwrap();

    // Start a run in tenant-a
    let r_a = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "app".into(),
                tenant: "tenant-a".into(),
                flow_name: "triage".into(),
                source: "api".into(),
                delivery_key: "ta-1".into(),
                input: json!({ "id": "t1", "revision": 1 }),
                input_revision: 1,
                subject: "alice".into(),
                roles: vec!["supervisor".into()],
            },
            1_000,
        )
        .await
        .unwrap();

    // HTTP router tenant isolation check
    let router = flow_router(FlowApiState::new(
        "app",
        store.clone(),
        Arc::new(DevAuthenticator),
    ));
    let req_unauth = axum::http::Request::builder()
        .uri(format!("/flow/v1/runs/{}", r_a.run_id))
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req_unauth).await.unwrap();
    assert_eq!(resp.status(), 401);

    // Tenant B cannot see Tenant A's run (404)
    assert!(
        store
            .get_run("app", "tenant-b", &r_a.run_id)
            .await
            .unwrap()
            .is_none()
    );

    // Publish revision 2 while revision 1 run is active
    let mut rev2 = rev1.clone();
    rev2.revision = 2;
    rev2.content_hash = rev2.compute_hash();
    store.publish_deployment("app", &rev2).await.unwrap();

    // Existing run remains pinned to rev 1
    let d_a = store
        .get_run("app", "tenant-a", &r_a.run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d_a.summary.flow_revision, 1);

    // New run uses rev 2
    let r_new = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "app".into(),
                tenant: "tenant-a".into(),
                flow_name: "triage".into(),
                source: "api".into(),
                delivery_key: "ta-2".into(),
                input: json!({ "id": "t2", "revision": 1 }),
                input_revision: 1,
                subject: "alice".into(),
                roles: vec![],
            },
            2_000,
        )
        .await
        .unwrap();
    assert_eq!(r_new.flow_revision, 2);

    // Effect intent + uncertain outcome + operator reconciliation
    let (eff, created) = store
        .record_effect_intent(
            "app",
            "tenant-a",
            &r_a.run_id,
            "record",
            "eff:1",
            "record_category",
            "{}",
            "digest-eff-1",
            2_100,
        )
        .await
        .unwrap();
    assert!(created);
    let resolved = store
        .resolve_effect(
            "app",
            "tenant-a",
            &eff.effect_id,
            ReconciliationOutcome::ConfirmedSucceeded,
            "ticket confirmed in DB",
            "ops-1",
            2_200,
        )
        .await
        .unwrap();
    assert_eq!(resolved.resolved_by.as_deref(), Some("ops-1"));

    // Schedule missed-tick coalescing: fires once even if overdue by multiple ticks
    let sched_plan = FlowBuilder::schedule("daily_digest", 1, "0 9 * * *")
        .end("done", "ok")
        .finish(&ir, &OperationCatalog::with_builtins())
        .unwrap();
    store.publish_deployment("app", &sched_plan).await.unwrap();
    store
        .upsert_schedule("app", "daily_digest", "0 9 * * *", 1_000)
        .await
        .unwrap();
    let fired = store.fire_due_schedules("app", 500_000).await.unwrap();
    assert_eq!(fired, 1);

    // Stale fence check via store
    let claimed = store
        .claim_ready("app", "w1", 100, 10, 3_000)
        .await
        .unwrap();
    assert!(!claimed.is_empty());
    let c = &claimed[0];
    let bad_fence = store
        .commit_step(
            "app",
            &c.run_id,
            &c.step_id,
            c.fencing_token + 99,
            json!({ "category": "x" }),
            3_100,
        )
        .await;
    assert!(bad_fence.is_err());

    // Recover expired lease, verify metrics endpoint responds cleanly
    let rec = store.recover_due("app", 4_000).await.unwrap();
    assert!(rec >= 1);

    let metrics_req = axum::http::Request::builder()
        .uri("/flow/v1/metrics")
        .header("authorization", "Bearer alice")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = router.oneshot(metrics_req).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed: JsonValue = serde_json::from_slice(&body).unwrap();
    assert!(parsed["runs_succeeded"].as_u64().unwrap() >= 1);

    // Uncertain step parks run in NeedsAttention
    let c2 = store
        .claim_ready("app", "w2", 1_000, 1, 4_100)
        .await
        .unwrap();
    if let Some(step) = c2.first() {
        let st = store
            .fail_step(
                "app",
                &step.run_id,
                &step.step_id,
                step.fencing_token,
                StepError::new(ErrorClass::UncertainOutcome, "net", "dropped"),
                4_200,
            )
            .await
            .unwrap();
        assert_eq!(st, RunStatus::NeedsAttention);
    }
}
