//! Scale check: 1,000 parked approval waits held in SQLite with zero held worker threads.

use std::sync::Arc;

use falak_core::{compile::compile, load::SourceFile};
use falak_driver_sqlite::SqliteDriver;
use falak_flow::{ApprovalRoutes, FlowBuilder, OperationCatalog};
use falak_flow_runtime::{AcceptTriggerRequest, FlowStore, SqliteFlowStore};
use serde_json::json;

#[tokio::test]
async fn parked_waits_scale_and_expire_cleanly() {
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
    let ir = compile(&files, "1.1.1").0.unwrap().ir;
    let plan = FlowBuilder::manual("wait_bench", 1, "item")
        .approval(
            "gate",
            "$input",
            "reviewer",
            60,
            ApprovalRoutes {
                approved: "ok".into(),
                rejected: "no".into(),
                expired: "exp".into(),
            },
        )
        .end("ok", "approved")
        .end("no", "rejected")
        .end("exp", "expired")
        .finish(&ir, &OperationCatalog::with_builtins())
        .unwrap();

    let driver = SqliteDriver::in_memory().await.unwrap();
    let store: Arc<dyn FlowStore> = Arc::new(SqliteFlowStore::new(driver));
    store.migrate().await.unwrap();
    store.publish_deployment("bench", &plan).await.unwrap();

    const COUNT: usize = 1_000;
    for i in 0..COUNT {
        store
            .accept_trigger(
                AcceptTriggerRequest {
                    app: "bench".into(),
                    tenant: String::new(),
                    flow_name: "wait_bench".into(),
                    source: "bench".into(),
                    delivery_key: format!("k-{i}"),
                    input: json!({ "idx": i, "revision": 1 }),
                    input_revision: 1,
                    subject: "bench".into(),
                    roles: vec!["reviewer".into()],
                },
                1_000,
            )
            .await
            .unwrap();
    }

    let m = store.metrics("bench", 2_000).await.unwrap();
    assert_eq!(m.runs_waiting, COUNT as u64);
    assert_eq!(m.waits_pending, COUNT as u64);

    let expired = store.recover_due("bench", 70_000).await.unwrap();
    assert_eq!(expired, COUNT);

    let m_after = store.metrics("bench", 70_000).await.unwrap();
    assert_eq!(m_after.waits_pending, 0);
    assert_eq!(m_after.runs_succeeded, COUNT as u64);
}
