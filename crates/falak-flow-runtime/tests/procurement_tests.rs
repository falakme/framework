//! Second independent reference app (`evidence_review`) proving engine reuse,
//! parallel fork/join review, bidder isolation and exact procurement scoring regression.

use std::sync::{Arc, RwLock};

use falak_contracts::{
    driver::{Statement, Value},
    identity::RequestContext,
    ir::Ir,
};
use falak_core::{compile::compile, load::SourceFile};
use falak_driver_sqlite::SqliteDriver;
use falak_flow::{
    DataClassification, FlowSourceFile, OperationCatalog, compile_sources,
    transition::{RunStatus, WaitDecision},
};
use falak_flow_runtime::{
    AcceptTriggerRequest, ClassifyOperation, CoreCommandOperation, FixtureExtractOperation,
    FlowCoordinator, FlowStore, OperationRegistry, SqliteFlowStore,
};
use falak_migrate::{MigrateOptions, migrate};
use falak_models::{FixtureProvider, ModelBinding, ModelGateway};
use falak_runtime_native::driver::NativeDriver;
use serde_json::{Value as JsonValue, json};

/// Exact integer basis-point weighted scoring (no floats).
#[allow(clippy::too_many_arguments)]
fn weighted_score_bps(
    commercial: i64,
    technical: i64,
    delivery: i64,
    risk: i64,
    w_comm: i64,
    w_tech: i64,
    w_del: i64,
    w_risk: i64,
) -> i64 {
    assert_eq!(w_comm + w_tech + w_del + w_risk, 10_000);
    // score (0..=100) * weight_bps (0..=10000) / 100 -> basis points (0..=10000)
    (commercial * w_comm + technical * w_tech + delivery * w_del + risk * w_risk) / 100
}

fn evidence_review_ir() -> Ir {
    let files = vec![
        SourceFile {
            path: "app.yaml".into(),
            text: include_str!("../../../testdata/apps/evidence_review/app.yaml").into(),
        },
        SourceFile {
            path: "entities/procurement_case.yaml".into(),
            text: include_str!(
                "../../../testdata/apps/evidence_review/entities/procurement_case.yaml"
            )
            .into(),
        },
        SourceFile {
            path: "entities/bid_submission.yaml".into(),
            text: include_str!(
                "../../../testdata/apps/evidence_review/entities/bid_submission.yaml"
            )
            .into(),
        },
        SourceFile {
            path: "entities/evaluation_score.yaml".into(),
            text: include_str!(
                "../../../testdata/apps/evidence_review/entities/evaluation_score.yaml"
            )
            .into(),
        },
        SourceFile {
            path: "policies/procurement_case.yaml".into(),
            text: include_str!(
                "../../../testdata/apps/evidence_review/policies/procurement_case.yaml"
            )
            .into(),
        },
        SourceFile {
            path: "policies/bid_submission.yaml".into(),
            text: include_str!(
                "../../../testdata/apps/evidence_review/policies/bid_submission.yaml"
            )
            .into(),
        },
        SourceFile {
            path: "policies/evaluation_score.yaml".into(),
            text: include_str!(
                "../../../testdata/apps/evidence_review/policies/evaluation_score.yaml"
            )
            .into(),
        },
        SourceFile {
            path: "commands/record_evaluation.yaml".into(),
            text: include_str!(
                "../../../testdata/apps/evidence_review/commands/record_evaluation.yaml"
            )
            .into(),
        },
    ];
    let (compiled, diags) = compile(&files, "1.1.1");
    assert!(compiled.is_some(), "evidence_review core failed: {diags:?}");
    compiled.unwrap().ir
}

#[test]
fn procurement_scoring_regression_matches_spec_exactly() {
    let fixture: JsonValue = serde_json::from_str(include_str!(
        "../../../testdata/apps/evidence_review/fixtures/bids.json"
    ))
    .unwrap();
    let ow = &fixture["official_weights_bps"];
    let sw = &fixture["sensitivity_weights_bps"];

    for bid in fixture["bids"].as_array().unwrap() {
        let code = bid["code"].as_str().unwrap();
        let c = bid["commercial"].as_i64().unwrap();
        let t = bid["technical"].as_i64().unwrap();
        let d = bid["delivery"].as_i64().unwrap();
        let r = bid["risk"].as_i64().unwrap();

        let official = weighted_score_bps(
            c,
            t,
            d,
            r,
            ow["commercial"].as_i64().unwrap(),
            ow["technical"].as_i64().unwrap(),
            ow["delivery"].as_i64().unwrap(),
            ow["risk"].as_i64().unwrap(),
        );
        let sens = weighted_score_bps(
            c,
            t,
            d,
            r,
            sw["commercial"].as_i64().unwrap(),
            sw["technical"].as_i64().unwrap(),
            sw["delivery"].as_i64().unwrap(),
            sw["risk"].as_i64().unwrap(),
        );
        assert_eq!(
            official,
            bid["expected_official_bps"].as_i64().unwrap(),
            "bid {code}"
        );
        assert_eq!(
            sens,
            bid["expected_sensitivity_bps"].as_i64().unwrap(),
            "bid {code}"
        );
    }
    // A leads C by 0.25 (25 bps) officially; sensitivity flips lead to C (90.60 > 88.35).
    let bids = fixture["bids"].as_array().unwrap();
    let a_off = bids[0]["expected_official_bps"].as_i64().unwrap();
    let c_off = bids[2]["expected_official_bps"].as_i64().unwrap();
    let a_sens = bids[0]["expected_sensitivity_bps"].as_i64().unwrap();
    let c_sens = bids[2]["expected_sensitivity_bps"].as_i64().unwrap();
    assert_eq!(a_off - c_off, 25);
    assert!(c_sens > a_sens);
}

#[tokio::test]
async fn evaluate_bid_parallel_fork_join_and_bidder_isolation() {
    let ir = Arc::new(evidence_review_ir());
    let sources = vec![FlowSourceFile {
        path: "flows/evaluate_bid.yaml".into(),
        text: include_str!("../../../testdata/apps/evidence_review/flows/evaluate_bid.yaml").into(),
    }];
    let (plans, diags) = compile_sources(&sources, &ir, &OperationCatalog::with_builtins());
    assert!(diags.is_empty(), "{diags:?}");
    let plan = plans.into_iter().next().unwrap();

    let driver = SqliteDriver::in_memory().await.unwrap();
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

    let case_id = falak_core::values::parse_uuid("00000000-0000-0000-0000-000000000001").unwrap();
    let bid_id = falak_core::values::parse_uuid("00000000-0000-0000-0000-000000000002").unwrap();
    let score_id_str = "00000000-0000-0000-0000-000000000003";
    let score_id = falak_core::values::parse_uuid(score_id_str).unwrap();
    let tenant_a = falak_core::values::parse_uuid("11111111-1111-1111-1111-111111111111").unwrap();
    let owner = falak_core::values::parse_uuid("22222222-2222-2222-2222-222222222222").unwrap();

    driver
        .batch(
            &ctx,
            vec![
                Statement::new(
                    "INSERT INTO procurement_cases (id, title, criteria_revision, status, owner_id, tenant_id, version, created_at, updated_at) VALUES (?, 'Case 1', 1, 'open', ?, ?, 1, 1, 1)",
                    vec![Value::Uuid(case_id), Value::Uuid(owner), Value::Uuid(tenant_a)],
                ),
                Statement::new(
                    "INSERT INTO bid_submissions (id, case_id, bidder_code, revision, artifact_id, mandatory_complete, status, owner_id, tenant_id, version, created_at, updated_at) VALUES (?, ?, 'A', 1, 'art-a', 1, 'received', ?, ?, 1, 1, 1)",
                    vec![Value::Uuid(bid_id), Value::Uuid(case_id), Value::Uuid(owner), Value::Uuid(tenant_a)],
                ),
                Statement::new(
                    "INSERT INTO evaluation_scores (id, case_id, bid_id, bid_revision, criteria_revision, commercial_score, technical_score, delivery_score, risk_score, weighted_total_bps, reviewer_id, status, owner_id, tenant_id, version, created_at, updated_at) VALUES (?, ?, ?, 1, 1, 90, 88, 80, 95, 0, 'rev-1', 'draft', ?, ?, 1, 1, 1)",
                    vec![Value::Uuid(score_id), Value::Uuid(case_id), Value::Uuid(bid_id), Value::Uuid(owner), Value::Uuid(tenant_a)],
                ),
            ],
        )
        .await
        .unwrap();

    let store: Arc<dyn FlowStore> = Arc::new(SqliteFlowStore::new(driver.clone()));
    store.migrate().await.unwrap();
    store
        .publish_deployment("evidence-review", &plan)
        .await
        .unwrap();

    let mut reg = OperationRegistry::new();
    reg.register(Arc::new(CoreCommandOperation::new(
        ir.clone(),
        Arc::new(driver.clone()),
        store.clone(),
    )))
    .unwrap();
    reg.register(Arc::new(FixtureExtractOperation::new()))
        .unwrap();
    let gw = Arc::new(
        ModelGateway::new(Arc::new(FixtureProvider::new()))
            .with_binding(ModelBinding {
                name: "technical_evidence".into(),
                capability: "classify".into(),
                provider: "fixture".into(),
                model: "fixture-1".into(),
                endpoint: None,
                region: "local".into(),
                max_output_tokens: 128,
                input_price_microcents_per_1k: 1_000,
                output_price_microcents_per_1k: 1_000,
                allowed_classifications: vec![DataClassification::Confidential],
                allow_private_endpoint: false,
                prompt_revision: "v1".into(),
                max_response_bytes: None,
                timeout_ms: None,
                max_retries: 0,
                fallbacks: vec![],
                allowed_regions: vec![],
            })
            .with_binding(ModelBinding {
                name: "commercial_evidence".into(),
                capability: "classify".into(),
                provider: "fixture".into(),
                model: "fixture-1".into(),
                endpoint: None,
                region: "local".into(),
                max_output_tokens: 128,
                input_price_microcents_per_1k: 1_000,
                output_price_microcents_per_1k: 1_000,
                allowed_classifications: vec![DataClassification::Confidential],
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
    let coord = FlowCoordinator::new("evidence-review", store.clone(), Arc::new(RwLock::new(reg)));

    let r = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "evidence-review".into(),
                tenant: "11111111-1111-1111-1111-111111111111".into(),
                flow_name: "evaluate_bid".into(),
                source: "api".into(),
                delivery_key: "bid-a-r1".into(),
                input: json!({
                    "artifact_id": "art-a",
                    "score_id": score_id_str,
                    "weighted_total_bps": 8855,
                    "revision": 1
                }),
                input_revision: 1,
                subject: "officer-1".into(),
                roles: vec!["award_officer".into()],
            },
            1_000,
        )
        .await
        .unwrap();

    // Tick 1: extract -> opens parallel fork (technical_check + commercial_check)
    coord.tick_once(1_100).await.unwrap();
    // Tick 2: run both parallel branches -> join barrier releases award_gate approval!
    coord.tick_once(1_200).await.unwrap();

    // Bidder B (different tenant) sees nothing
    assert!(
        store
            .list_pending_tasks(
                "evidence-review",
                "99999999-9999-9999-9999-999999999999",
                &["award_officer".into()]
            )
            .await
            .unwrap()
            .is_empty()
    );

    let tasks = store
        .list_pending_tasks(
            "evidence-review",
            "11111111-1111-1111-1111-111111111111",
            &["award_officer".into()],
        )
        .await
        .unwrap();
    if tasks.len() != 1 {
        let detail = store
            .get_run(
                "evidence-review",
                "11111111-1111-1111-1111-111111111111",
                &r.run_id,
            )
            .await
            .unwrap()
            .unwrap();
        panic!(
            "expected 1 pending task, got {}: status={:?} events={:?}",
            tasks.len(),
            detail.summary.status,
            detail.state.events
        );
    }
    let t = &tasks[0];

    // Stale revision approval rejected
    assert!(
        store
            .resolve_wait(
                "evidence-review",
                "11111111-1111-1111-1111-111111111111",
                &t.wait_id,
                WaitDecision::Approve,
                &t.subject_digest,
                2,
                "officer-1",
                &["award_officer".into()],
                "stale",
                1_300,
            )
            .await
            .is_err()
    );

    // Valid approval -> runs record_evaluation Core command
    store
        .resolve_wait(
            "evidence-review",
            "11111111-1111-1111-1111-111111111111",
            &t.wait_id,
            WaitDecision::Approve,
            &t.subject_digest,
            1,
            "officer-1",
            &["award_officer".into()],
            "approve-1",
            1_400,
        )
        .await
        .unwrap();
    coord.tick_once(1_500).await.unwrap();

    let detail = store
        .get_run(
            "evidence-review",
            "11111111-1111-1111-1111-111111111111",
            &r.run_id,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(detail.summary.status, RunStatus::Succeeded);
    assert_eq!(
        detail.summary.outcome.as_deref(),
        Some("evaluation_recorded")
    );
}
