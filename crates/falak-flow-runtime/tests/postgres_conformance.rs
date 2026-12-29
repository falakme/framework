//! PostgreSQL durable Flow store conformance tests.
//!
//! Runs against a live PostgreSQL instance named by `DATABASE_URL`.
//! When `FALAK_REQUIRE_PG=1` (as in CI `smoke-postgres`), missing or unreachable
//! PostgreSQL fails the test loudly; otherwise it prints a notice and returns cleanly.

#![cfg(feature = "postgres")]

use std::sync::{Arc, RwLock};

use falak_contracts::{
    driver::{Statement, Value},
    identity::RequestContext,
    ir::Ir,
};
use falak_core::{compile::compile, load::SourceFile};
use falak_driver_postgres::{PostgresConfig, PostgresDriver};
use falak_flow::{
    FlowSourceFile, OperationCatalog, compile_sources,
    transition::{RunStatus, WaitDecision},
};
use falak_flow_runtime::{
    AcceptTriggerRequest, CoreCommandOperation, FlowCoordinator, FlowStore, ModelCallRecord,
    OperationRegistry, PostgresFlowStore, replay_historical_run,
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

#[tokio::test]
async fn postgres_flow_store_conformance_atomic_effects_and_replay() {
    let require = std::env::var("FALAK_REQUIRE_PG").as_deref() == Ok("1");
    let url = match std::env::var("DATABASE_URL") {
        Ok(u) if !u.is_empty() => u,
        _ => {
            if require {
                panic!("FALAK_REQUIRE_PG=1 but DATABASE_URL is not set");
            }
            eprintln!("skipping postgres_conformance: DATABASE_URL is not set");
            return;
        }
    };

    let driver = PostgresDriver::open(PostgresConfig {
        url,
        ..PostgresConfig::default()
    })
    .await
    .expect("connect to PostgreSQL");
    let ir = Arc::new(support_triage_ir());
    let ctx = RequestContext {
        principal: None,
        request_id: "pg-setup".into(),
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
    .expect("migrate Core tables on PostgreSQL");

    let store: Arc<dyn FlowStore> = Arc::new(PostgresFlowStore::new(driver.clone()));
    store.migrate().await.expect("migrate Flow tables on PG");

    let (plans, diags) = compile_sources(
        &[FlowSourceFile {
            path: "flows/triage.yaml".into(),
            text: include_str!("../../../testdata/apps/support_triage/flows/triage.yaml").into(),
        }],
        &ir,
        &OperationCatalog::with_builtins(),
    );
    assert!(diags.is_empty(), "{diags:?}");
    let app_name = format!("pg-conf-{}", uuid::Uuid::new_v4().simple());
    store
        .publish_deployment(&app_name, &plans[0])
        .await
        .unwrap();

    let ticket_uuid = uuid::Uuid::new_v4();
    let owner_uuid = uuid::Uuid::new_v4();
    driver
        .batch(
            &ctx,
            vec![Statement::new(
                "INSERT INTO tickets (id, title, body, status, owner_id, version, created_at, updated_at) VALUES ($1, 'PG test', 'body', 'open', $2, 1, now(), now())",
                vec![
                    Value::Uuid(*ticket_uuid.as_bytes()),
                    Value::Uuid(*owner_uuid.as_bytes()),
                ],
            )],
        )
        .await
        .unwrap();

    let mut reg = OperationRegistry::new();
    reg.register(Arc::new(CoreCommandOperation::new(
        ir,
        Arc::new(driver),
        store.clone(),
    )))
    .unwrap();
    let _coord = FlowCoordinator::new(&app_name, store.clone(), Arc::new(RwLock::new(reg)));

    let acc = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: app_name.clone(),
                tenant: String::new(),
                flow_name: "triage".into(),
                source: "api".into(),
                delivery_key: "pg-k1".into(),
                input: json!({ "id": ticket_uuid.to_string(), "revision": 1 }),
                input_revision: 1,
                subject: owner_uuid.to_string(),
                roles: vec![],
            },
            1_000,
        )
        .await
        .unwrap();

    // Verify atomic core command replay deduplication on PostgreSQL
    let claimed = store
        .claim_ready(&app_name, "w1", 5_000, 1, 1_100)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    store
        .commit_step(
            &app_name,
            &acc.run_id,
            &claimed[0].step_id,
            claimed[0].fencing_token,
            json!({ "category": "billing" }),
            1_200,
        )
        .await
        .unwrap();

    store
        .record_model_call(&ModelCallRecord {
            call_id: format!("pg-mc-{}", uuid::Uuid::new_v4().simple()),
            app: app_name.clone(),
            tenant: String::new(),
            run_id: acc.run_id.clone(),
            step_id: "classify".into(),
            binding: "ticket_labels".into(),
            provider: "fixture".into(),
            model: "fixture-1".into(),
            prompt_revision: "v1".into(),
            input_tokens: 20,
            output_tokens: 10,
            cost_microcents: 40,
            status: "ok".into(),
            request_digest: "d".into(),
            response_json: r#"{"category":"billing"}"#.into(),
            created_at_ms: 1_200,
        })
        .await
        .unwrap();

    let tasks = store
        .list_pending_tasks(&app_name, "", &["supervisor".into()])
        .await
        .unwrap();
    assert_eq!(tasks.len(), 1);
    store
        .resolve_wait(
            &app_name,
            "",
            &tasks[0].wait_id,
            WaitDecision::Reject,
            &tasks[0].subject_digest,
            1,
            "sup-pg",
            &["supervisor".into()],
            "pg-rej-1",
            1_300,
        )
        .await
        .unwrap();

    let report = replay_historical_run(store.as_ref(), &app_name, "", &acc.run_id)
        .await
        .unwrap();
    assert!(report.consistent, "{:?}", report.mismatches);
    assert_eq!(report.original_status, RunStatus::Succeeded);
    assert_eq!(report.model_calls_replayed, 1);

    let pruned = store.prune_expired_runs(&app_name, 5_000).await.unwrap();
    assert_eq!(pruned, 1);
}
