//! Atomicity, crash-recovery, lease renewal, model call log, artifact & retention tests (§3.1, §3.6).

use std::sync::{Arc, atomic::AtomicBool};

use falak_contracts::{
    driver::{Statement, Value},
    identity::RequestContext,
    ir::Ir,
};
use falak_core::{compile::compile, load::SourceFile};
use falak_driver_sqlite::{SqliteConfig, SqliteDriver};
use falak_flow::{FlowSourceFile, OperationCatalog, compile_sources};
use falak_flow_runtime::{
    AcceptTriggerRequest, ArtifactMeta, CoreCommandOperation, EffectStatus, FlowStore,
    ModelCallRecord, Operation, ReconciliationOutcome, SqliteFlowStore, StepContext, StoreError,
};
use falak_migrate::{MigrateOptions, migrate};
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

async fn setup() -> (
    Arc<Ir>,
    SqliteDriver,
    Arc<SqliteFlowStore>,
    std::path::PathBuf,
) {
    let dir = std::env::temp_dir().join(format!("falak-atomicity-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("app.db");
    let driver = SqliteDriver::open(SqliteConfig {
        url: format!("sqlite://{}", db_path.display()),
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
    (ir, driver, store, dir)
}

async fn seed_ticket(driver: &SqliteDriver, id_bytes: [u8; 16], owner_bytes: [u8; 16]) {
    let now = falak_contracts::support::wall_clock_micros();
    let ctx = RequestContext {
        principal: None,
        request_id: "seed".into(),
    };
    driver
        .batch(
            &ctx,
            vec![Statement::new(
                "INSERT INTO tickets (id, version, created_at, updated_at, owner_id, title, body, status) VALUES (?, 1, ?, ?, ?, 'Login broken', 'Cannot sign in', 'open')",
                vec![
                    Value::Uuid(id_bytes),
                    Value::TimestampMicros(now),
                    Value::TimestampMicros(now),
                    Value::Uuid(owner_bytes),
                ],
            )],
        )
        .await
        .unwrap();
}

async fn ticket_version_and_category(driver: &SqliteDriver, id_bytes: [u8; 16]) -> (i64, String) {
    let ctx = RequestContext {
        principal: None,
        request_id: "check".into(),
    };
    let rows = driver
        .query(
            &ctx,
            Statement::new(
                "SELECT version, category FROM tickets WHERE id = ?",
                vec![Value::Uuid(id_bytes)],
            ),
        )
        .await
        .unwrap();
    assert_eq!(rows.rows.len(), 1);
    let version = match rows.rows[0][0] {
        Value::Int64(v) => v,
        _ => panic!("expected int64 version"),
    };
    let category = match &rows.rows[0][1] {
        Value::Text(s) => s.clone(),
        Value::Null => String::new(),
        other => panic!("expected text category, got {other:?}"),
    };
    (version, category)
}

fn make_ctx(effect_key: &str, subject: &str, roles: Vec<String>) -> StepContext {
    StepContext {
        app: "support_triage".into(),
        tenant: String::new(),
        run_id: "run-atomic".into(),
        step_id: "apply".into(),
        effect_key: effect_key.into(),
        attempt: 1,
        deadline_ms: 999_999_999,
        subject: subject.into(),
        roles,
        input_revision: 1,
        cancelled: Arc::new(AtomicBool::new(false)),
    }
}

#[tokio::test]
async fn atomic_core_command_replay_after_crash_produces_single_write() {
    let (ir, driver, store, dir) = setup().await;
    let ticket_uuid = uuid::Uuid::new_v4();
    let owner_uuid = uuid::Uuid::new_v4();
    seed_ticket(&driver, *ticket_uuid.as_bytes(), *owner_uuid.as_bytes()).await;

    let op = CoreCommandOperation::new(ir, Arc::new(driver.clone()), store.clone());
    let input = json!({
        "command": "record_category",
        "id": ticket_uuid.to_string(),
        "category": "billing",
    });
    let ctx = make_ctx("eff:atomic:1", &owner_uuid.to_string(), vec![]);

    // Simulate first execution succeeding atomically (mutation + receipt committed together).
    let out1 = op.run(ctx.clone(), input.clone()).await.unwrap();
    assert_eq!(out1["applied"], json!(true));
    assert_eq!(out1["rows_affected"], json!(1));
    assert_eq!(
        ticket_version_and_category(&driver, *ticket_uuid.as_bytes()).await,
        (2, "billing".into())
    );

    // Simulate crash immediately after DB commit before workflow commit_step:
    // second attempt reuses the exact same logical effect key and MUST replay without mutating again.
    let mut ctx_retry = ctx.clone();
    ctx_retry.attempt = 2;
    let out2 = op.run(ctx_retry, input).await.unwrap();
    assert_eq!(out2, out1);
    assert_eq!(
        ticket_version_and_category(&driver, *ticket_uuid.as_bytes()).await,
        (2, "billing".into())
    );

    // Same logical key with a different payload MUST fail with conflict.
    let conflicting_input = json!({
        "command": "record_category",
        "id": ticket_uuid.to_string(),
        "category": "technical",
    });
    let err = op.run(ctx, conflicting_input).await.unwrap_err();
    assert_eq!(err.code, "effect_conflict");
    assert_eq!(
        ticket_version_and_category(&driver, *ticket_uuid.as_bytes()).await,
        (2, "billing".into())
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn atomic_core_command_concurrent_calls_produce_one_write() {
    let (ir, driver, store, dir) = setup().await;
    let ticket_uuid = uuid::Uuid::new_v4();
    let owner_uuid = uuid::Uuid::new_v4();
    seed_ticket(&driver, *ticket_uuid.as_bytes(), *owner_uuid.as_bytes()).await;

    let op = Arc::new(CoreCommandOperation::new(
        ir,
        Arc::new(driver.clone()),
        store.clone(),
    ));
    let input = json!({
        "command": "record_category",
        "id": ticket_uuid.to_string(),
        "category": "account",
    });
    let mut handles = Vec::new();
    for attempt in 1..=8_u32 {
        let op = op.clone();
        let input = input.clone();
        let mut ctx = make_ctx("eff:concurrent:1", &owner_uuid.to_string(), vec![]);
        ctx.attempt = attempt;
        handles.push(tokio::spawn(async move { op.run(ctx, input).await }));
    }
    for h in handles {
        let out = h.await.unwrap().unwrap();
        assert_eq!(out["applied"], json!(true));
    }
    // Exactly one mutation happened (version 1 -> 2).
    assert_eq!(
        ticket_version_and_category(&driver, *ticket_uuid.as_bytes()).await,
        (2, "account".into())
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn denied_policy_performs_zero_writes_and_zero_effects() {
    let (ir, driver, store, dir) = setup().await;
    let ticket_uuid = uuid::Uuid::new_v4();
    let owner_uuid = uuid::Uuid::new_v4();
    let stranger_uuid = uuid::Uuid::new_v4();
    seed_ticket(&driver, *ticket_uuid.as_bytes(), *owner_uuid.as_bytes()).await;

    // 1. Owner-scoped row policy: stranger gets applied=false, rows_affected=0, ticket unchanged.
    let op = CoreCommandOperation::new(ir.clone(), Arc::new(driver.clone()), store.clone());
    let input = json!({
        "command": "record_category",
        "id": ticket_uuid.to_string(),
        "category": "fraud",
    });
    let out = op
        .run(
            make_ctx("eff:row-denied:1", &stranger_uuid.to_string(), vec![]),
            input.clone(),
        )
        .await
        .unwrap();
    assert_eq!(out["applied"], json!(false));
    assert_eq!(out["rows_affected"], json!(0));
    assert_eq!(
        ticket_version_and_category(&driver, *ticket_uuid.as_bytes()).await,
        (1, String::new())
    );

    // 2. Default-deny policy at authorize() time: returns policy_denied, zero effect rows.
    let mut denied_ir = (*ir).clone();
    denied_ir.entities[0].policy.rules.clear();
    let denied_op = CoreCommandOperation::new(Arc::new(denied_ir), Arc::new(driver.clone()), store);
    let err = denied_op
        .run(
            make_ctx("eff:denied:1", &stranger_uuid.to_string(), vec![]),
            input,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, "policy_denied");
    assert_eq!(
        ticket_version_and_category(&driver, *ticket_uuid.as_bytes()).await,
        (1, String::new())
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM falak_flow_effects WHERE logical_key = 'eff:denied:1'",
    )
    .fetch_one(driver.reader_pool())
    .await
    .unwrap();
    assert_eq!(count, 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn uncertain_effect_blocks_blind_retry_until_reconciled() {
    let (_ir, driver, store, dir) = setup().await;
    let (rec, inserted) = store
        .record_effect_intent(
            "support_triage",
            "t1",
            "run-1",
            "ext",
            "eff:ext:1",
            "webhook",
            r#"{"url":"https://example.invalid"}"#,
            "digest-1",
            100,
        )
        .await
        .unwrap();
    assert!(inserted);

    store
        .settle_effect(
            "support_triage",
            "eff:ext:1",
            EffectStatus::Uncertain,
            None,
            None,
            110,
        )
        .await
        .unwrap();

    // Blind retry MUST be rejected while uncertain.
    let err = store
        .record_effect_intent(
            "support_triage",
            "t1",
            "run-1",
            "ext",
            "eff:ext:1",
            "webhook",
            r#"{"url":"https://example.invalid"}"#,
            "digest-1",
            120,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Conflict(_)));

    // Atomic core command MUST also refuse while uncertain.
    let err2 = store
        .execute_atomic_core_command(
            "support_triage",
            "t1",
            "run-1",
            "ext",
            "eff:ext:1",
            "webhook",
            r#"{"url":"https://example.invalid"}"#,
            "digest-1",
            &RequestContext {
                principal: None,
                request_id: "test".into(),
            },
            vec![],
            125,
        )
        .await
        .unwrap_err();
    assert!(matches!(err2, StoreError::Conflict(_)));

    // Operator reconciles explicitly.
    let resolved = store
        .resolve_effect(
            "support_triage",
            "t1",
            &rec.effect_id,
            ReconciliationOutcome::ConfirmedNotApplied,
            "verified absent in remote dashboard",
            "ops-1",
            130,
        )
        .await
        .unwrap();
    assert_eq!(resolved.status, EffectStatus::Resolved);

    // Digest mismatch check still rejects different payload on existing key.
    let err3 = store
        .record_effect_intent(
            "support_triage",
            "t1",
            "run-1",
            "ext",
            "eff:ext:1",
            "webhook",
            r#"{"url":"https://different.invalid"}"#,
            "digest-other",
            140,
        )
        .await
        .unwrap_err();
    assert!(matches!(err3, StoreError::Conflict(_)));

    drop(driver);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn lease_renewal_model_calls_artifacts_deployments_audit_and_prune() {
    let (ir, _driver, store, dir) = setup().await;
    let sources = vec![FlowSourceFile {
        path: "flows/triage.yaml".into(),
        text: include_str!("../../../testdata/apps/support_triage/flows/triage.yaml").into(),
    }];
    let (plans, diags) = compile_sources(&sources, &ir, &OperationCatalog::with_builtins());
    assert!(diags.is_empty(), "{diags:?}");
    let plan = plans.into_iter().next().unwrap();
    store
        .publish_deployment("support_triage", &plan)
        .await
        .unwrap();

    // Deployment listing & cached lookup
    let deps = store.list_deployments("support_triage").await.unwrap();
    assert_eq!(deps.len(), 1);
    assert_eq!(deps[0].flow_name, "triage");
    let cached = store
        .get_deployment("support_triage", "triage", plan.revision)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cached.content_hash, plan.content_hash);

    // Accept trigger and claim step
    let accepted = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "support_triage".into(),
                tenant: "t1".into(),
                flow_name: "triage".into(),
                source: "api".into(),
                delivery_key: "d1".into(),
                input: json!({"ticket": {"id": uuid::Uuid::new_v4().to_string(), "title": "Help"}}),
                input_revision: 1,
                subject: "u1".into(),
                roles: vec![],
            },
            1_000,
        )
        .await
        .unwrap();
    let claimed = store
        .claim_ready("support_triage", "worker-1", 5_000, 1, 1_000)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let step = &claimed[0];

    // Valid fence renews lease; stale fence is rejected.
    assert!(
        store
            .renew_lease(
                "support_triage",
                &step.run_id,
                &step.step_id,
                step.fencing_token,
                10_000,
                2_000
            )
            .await
            .unwrap()
    );
    assert!(
        !store
            .renew_lease(
                "support_triage",
                &step.run_id,
                &step.step_id,
                step.fencing_token + 99,
                10_000,
                2_000
            )
            .await
            .unwrap()
    );

    // Model call log
    let mc = ModelCallRecord {
        call_id: "mc-1".into(),
        app: "support_triage".into(),
        tenant: "t1".into(),
        run_id: accepted.run_id.clone(),
        step_id: step.step_id.clone(),
        binding: "ticket_labels".into(),
        provider: "fixture".into(),
        model: "fixture-cls-1".into(),
        prompt_revision: "v1".into(),
        input_tokens: 120,
        output_tokens: 30,
        cost_microcents: 500,
        status: "ok".into(),
        request_digest: "req-hash".into(),
        response_json: r#"{"category":"billing"}"#.into(),
        created_at_ms: 2_000,
    };
    store.record_model_call(&mc).await.unwrap();
    let calls = store
        .list_model_calls("support_triage", Some("t1"), Some(&accepted.run_id), 10)
        .await
        .unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].cost_microcents, 500);

    // Artifact metadata
    let meta = ArtifactMeta {
        artifact_id: "doc-1".into(),
        app: "support_triage".into(),
        tenant: "t1".into(),
        version: 1,
        sha256: "abc".into(),
        media_type: "application/pdf".into(),
        size_bytes: 1024,
        scan_status: "clean".into(),
        storage_key: "t1/doc-1/v1".into(),
        filename: "invoice.pdf".into(),
        created_at_ms: 2_000,
    };
    store.record_artifact(&meta).await.unwrap();
    assert_eq!(
        store
            .get_artifact("support_triage", "t1", "doc-1", None)
            .await
            .unwrap()
            .unwrap()
            .filename,
        "invoice.pdf"
    );
    assert!(
        store
            .get_artifact("support_triage", "t2", "doc-1", None)
            .await
            .unwrap()
            .is_none()
    );

    // Signal delivery & audit events
    store
        .deliver_signal(
            "support_triage",
            "t1",
            &accepted.run_id,
            "customer_note",
            json!({"text": "urgent"}),
            "u1",
            2_100,
        )
        .await
        .unwrap();
    let audit = store
        .list_audit_events("support_triage", "t1", 50)
        .await
        .unwrap();
    assert!(audit.iter().any(|e| e.kind == "signal_received"));

    // Cancel and prune expired terminal run
    store
        .cancel_run(
            "support_triage",
            "t1",
            &accepted.run_id,
            "u1",
            "test cleanup",
            2_200,
        )
        .await
        .unwrap();
    let pruned = store
        .prune_expired_runs("support_triage", 5_000)
        .await
        .unwrap();
    assert_eq!(pruned, 1);
    assert!(
        store
            .get_run("support_triage", "t1", &accepted.run_id)
            .await
            .unwrap()
            .is_none()
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn v1_effects_table_migrates_cleanly_to_v2() {
    let dir = std::env::temp_dir().join(format!("falak-v1-mig-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("legacy.db");
    let driver = SqliteDriver::open(SqliteConfig {
        url: format!("sqlite://{}", db_path.display()),
        ..Default::default()
    })
    .await
    .unwrap();
    // Simulate v1 schema without payload_digest column.
    sqlx::query(
        "CREATE TABLE falak_flow_effects (effect_id TEXT NOT NULL PRIMARY KEY, logical_key TEXT NOT NULL, app TEXT NOT NULL, tenant TEXT NOT NULL, run_id TEXT NOT NULL, step_id TEXT NOT NULL, target TEXT NOT NULL, payload_json TEXT NOT NULL, status TEXT NOT NULL, remote_receipt TEXT, output_json TEXT, evidence TEXT, resolved_by TEXT, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, UNIQUE (app, logical_key))",
    )
    .execute(driver.writer_pool())
    .await
    .unwrap();

    let store = SqliteFlowStore::new(driver.clone());
    store.migrate().await.unwrap();
    // Idempotent second migrate
    store.migrate().await.unwrap();

    let (rec, inserted) = store
        .record_effect_intent("app", "t1", "r1", "s1", "k1", "tgt", "{}", "dig1", 1)
        .await
        .unwrap();
    assert!(inserted);
    assert_eq!(rec.payload_digest, "dig1");

    std::fs::remove_dir_all(&dir).ok();
}
