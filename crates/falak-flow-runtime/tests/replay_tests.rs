//! Genuine offline historical replay tests (§3.5).

use std::sync::{Arc, RwLock};

use falak_contracts::{
    driver::{Statement, Value},
    identity::RequestContext,
    ir::Ir,
};
use falak_core::{compile::compile, load::SourceFile};
use falak_driver_sqlite::{SqliteConfig, SqliteDriver};
use falak_flow::{
    DataClassification, FlowSourceFile, OperationCatalog, compile_sources,
    transition::{RunStatus, WaitDecision},
};
use falak_flow_runtime::{
    AcceptTriggerRequest, ClassifyOperation, CoreCommandOperation, FlowCoordinator, FlowStore,
    ModelCallRecord, OperationRegistry, SqliteFlowStore, StoreError, replay_historical_run,
};
use falak_migrate::{MigrateOptions, migrate};
use falak_models::{FixtureProvider, ModelBinding, ModelGateway};
use falak_runtime_native::NativeDriver;
use serde_json::json;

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

async fn setup_with_run(
    approve: bool,
) -> (
    SqliteDriver,
    Arc<SqliteFlowStore>,
    String,
    [u8; 16],
    std::path::PathBuf,
) {
    let dir = std::env::temp_dir().join(format!("falak-replay-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let driver = SqliteDriver::open(SqliteConfig {
        url: format!("sqlite://{}", dir.join("app.db").display()),
        ..Default::default()
    })
    .await
    .unwrap();
    let ir = Arc::new(support_triage_ir());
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
    let store = Arc::new(SqliteFlowStore::new(driver.clone()));
    store.migrate().await.unwrap();

    let ticket_uuid = uuid::Uuid::new_v4();
    let owner_uuid = uuid::Uuid::new_v4();
    driver
        .batch(
            &ctx,
            vec![Statement::new(
                "INSERT INTO tickets (id, title, body, status, owner_id, version, created_at, updated_at) VALUES (?, 'Export broken', 'PDF hangs', 'open', ?, 1, 1000, 1000)",
                vec![
                    Value::Uuid(*ticket_uuid.as_bytes()),
                    Value::Uuid(*owner_uuid.as_bytes()),
                ],
            )],
        )
        .await
        .unwrap();

    let (plans, diags) = compile_sources(
        &[FlowSourceFile {
            path: "flows/triage.yaml".into(),
            text: include_str!("../../../testdata/apps/support_triage/flows/triage.yaml").into(),
        }],
        &ir,
        &OperationCatalog::with_builtins(),
    );
    assert!(diags.is_empty(), "{diags:?}");
    let plan = plans.into_iter().next().unwrap();
    store
        .publish_deployment("support_triage", &plan)
        .await
        .unwrap();

    let mut reg = OperationRegistry::new();
    reg.register(Arc::new(CoreCommandOperation::new(
        ir,
        Arc::new(driver.clone()),
        store.clone(),
    )))
    .unwrap();
    let gw = Arc::new(
        ModelGateway::new(Arc::new(FixtureProvider::new())).with_binding(ModelBinding {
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
        }),
    );
    reg.register(Arc::new(ClassifyOperation::new(gw))).unwrap();
    let coord = FlowCoordinator::new("support_triage", store.clone(), Arc::new(RwLock::new(reg)));

    let acc = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "support_triage".into(),
                tenant: String::new(),
                flow_name: "triage".into(),
                source: "api".into(),
                delivery_key: "d1".into(),
                input: json!({
                    "id": ticket_uuid.to_string(),
                    "title": "Export broken",
                    "body": "PDF hangs",
                    "revision": 1
                }),
                input_revision: 1,
                subject: owner_uuid.to_string(),
                roles: vec![],
            },
            1_000,
        )
        .await
        .unwrap();

    coord.tick_once(1_100).await.unwrap();
    store
        .record_model_call(&ModelCallRecord {
            call_id: "mc-replay-1".into(),
            app: "support_triage".into(),
            tenant: String::new(),
            run_id: acc.run_id.clone(),
            step_id: "classify".into(),
            binding: "ticket_labels".into(),
            provider: "fixture".into(),
            model: "fixture-cls-1".into(),
            prompt_revision: "v1".into(),
            input_tokens: 50,
            output_tokens: 20,
            cost_microcents: 90,
            status: "ok".into(),
            request_digest: "d".into(),
            response_json: r#"{"category":"billing"}"#.into(),
            created_at_ms: 1_100,
        })
        .await
        .unwrap();

    let tasks = store
        .list_pending_tasks("support_triage", "", &["supervisor".into()])
        .await
        .unwrap();
    assert_eq!(tasks.len(), 1);
    store
        .resolve_wait(
            "support_triage",
            "",
            &tasks[0].wait_id,
            if approve {
                WaitDecision::Approve
            } else {
                WaitDecision::Reject
            },
            &tasks[0].subject_digest,
            tasks[0].subject_revision,
            "sup-1",
            &["supervisor".into()],
            "req-1",
            1_500,
        )
        .await
        .unwrap();
    coord.tick_once(1_600).await.unwrap();

    (driver, store, acc.run_id, *ticket_uuid.as_bytes(), dir)
}

#[tokio::test]
async fn offline_replay_consistent_and_zero_business_mutations() {
    let (driver, store, run_id, ticket_bytes, dir) = setup_with_run(true).await;

    let report = replay_historical_run(store.as_ref(), "support_triage", "", &run_id)
        .await
        .unwrap();
    assert!(report.consistent, "mismatches: {:?}", report.mismatches);
    assert_eq!(report.original_status, RunStatus::Succeeded);
    assert_eq!(report.replayed_status, RunStatus::Succeeded);
    assert_eq!(report.model_calls_replayed, 1);

    // Verify replay did NOT touch the business table (version stays 2).
    let rows = driver
        .query(
            &RequestContext {
                principal: None,
                request_id: "check".into(),
            },
            Statement::new(
                "SELECT version FROM tickets WHERE id = ?",
                vec![Value::Uuid(ticket_bytes)],
            ),
        )
        .await
        .unwrap();
    assert_eq!(rows.rows[0][0], Value::Int64(2));

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn offline_replay_respects_rejection_and_never_auto_approves() {
    let (_driver, store, run_id, _ticket_bytes, dir) = setup_with_run(false).await;
    let report = replay_historical_run(store.as_ref(), "support_triage", "", &run_id)
        .await
        .unwrap();
    assert!(report.consistent, "mismatches: {:?}", report.mismatches);
    assert_eq!(
        report.original_outcome.as_deref(),
        Some("revision_requested")
    );
    assert_eq!(
        report.replayed_outcome.as_deref(),
        Some("revision_requested")
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn offline_replay_reports_plan_hash_tampering_and_missing_run() {
    let (driver, store, run_id, _ticket_bytes, dir) = setup_with_run(true).await;

    // Missing run MUST error with NotFound.
    let err = replay_historical_run(store.as_ref(), "support_triage", "", "does-not-exist")
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::NotFound));

    // Tamper stored plan_hash on the run record.
    sqlx::query("UPDATE falak_flow_runs SET plan_hash = 'tampered' WHERE run_id = ?")
        .bind(&run_id)
        .execute(driver.writer_pool())
        .await
        .unwrap();
    let report = replay_historical_run(store.as_ref(), "support_triage", "", &run_id)
        .await
        .unwrap();
    assert!(!report.consistent);
    assert!(
        report
            .mismatches
            .iter()
            .any(|m| m.kind == "plan_hash_mismatch"),
        "{:?}",
        report.mismatches
    );

    std::fs::remove_dir_all(&dir).ok();
}
