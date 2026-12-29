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

#[tokio::test]
async fn procurement_review_full_13_step_with_docs_scoring_sensitivity_and_export() {
    use falak_flow::EffectClass;
    use falak_flow_runtime::{
        ArtifactMeta, ConnectorRuntime, ConnectorsConfig, DescriptorBuilder,
        DocumentExtractOperation, Operation, RateLimiter, StepContext, StepFuture,
        register_ai_operations, register_connectors,
    };
    use falak_models::{DocumentPipeline, MemoryArtifactStore};
    use serde_json::Map;

    // App-specific deterministic integer basis-point scoring operation.
    // Demonstrates extending Falak OS without modifying the compiler, scheduler, or gateway.
    struct WeightedEvalOp {
        desc: falak_flow::Descriptor,
    }
    impl WeightedEvalOp {
        fn new() -> Self {
            Self {
                desc: DescriptorBuilder::new("scoring.weighted_eval", "1.0.0")
                    .effect_class(EffectClass::Pure)
                    .classification(DataClassification::Confidential)
                    .idempotent(true)
                    .description("Deterministic integer basis-point weighted bid evaluation.")
                    .build(),
            }
        }
    }
    impl Operation for WeightedEvalOp {
        fn descriptor(&self) -> &falak_flow::Descriptor {
            &self.desc
        }
        fn run<'a>(&'a self, _ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
            Box::pin(async move {
                let w = &input["weights_bps"];
                let wc = w["commercial"].as_i64().unwrap_or(0);
                let wt = w["technical"].as_i64().unwrap_or(0);
                let wd = w["delivery"].as_i64().unwrap_or(0);
                let wr = w["risk"].as_i64().unwrap_or(0);
                let mut scores = Vec::new();
                let mut winner_code = String::new();
                let mut winner_bps = -1i64;
                for bid in input["bids"].as_array().cloned().unwrap_or_default() {
                    let code = bid["code"].as_str().unwrap_or("").to_string();
                    let bps = weighted_score_bps(
                        bid["commercial"].as_i64().unwrap_or(0),
                        bid["technical"].as_i64().unwrap_or(0),
                        bid["delivery"].as_i64().unwrap_or(0),
                        bid["risk"].as_i64().unwrap_or(0),
                        wc,
                        wt,
                        wd,
                        wr,
                    );
                    if bps > winner_bps {
                        winner_bps = bps;
                        winner_code = code.clone();
                    }
                    scores.push(json!({ "code": code, "score_bps": bps }));
                }
                let mut out = Map::new();
                out.insert("mode".into(), input["mode"].clone());
                out.insert("scores".into(), JsonValue::Array(scores));
                out.insert("winner_code".into(), JsonValue::String(winner_code));
                out.insert("winner_bps".into(), JsonValue::from(winner_bps));
                Ok(JsonValue::Object(out))
            })
        }
    }

    let ir = Arc::new(evidence_review_ir());
    let scoring_op = Arc::new(WeightedEvalOp::new());
    let mut catalog = OperationCatalog::with_builtins();
    catalog.register(scoring_op.descriptor().clone()).unwrap();

    let sources = vec![FlowSourceFile {
        path: "flows/procurement_review.yaml".into(),
        text: include_str!("../../../testdata/apps/evidence_review/flows/procurement_review.yaml")
            .into(),
    }];
    let (plans, diags) = compile_sources(&sources, &ir, &catalog);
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

    let case_id = falak_core::values::parse_uuid("00000000-0000-0000-0000-000000000011").unwrap();
    let bid_id = falak_core::values::parse_uuid("00000000-0000-0000-0000-000000000012").unwrap();
    let score_id_str = "00000000-0000-0000-0000-000000000013";
    let score_id = falak_core::values::parse_uuid(score_id_str).unwrap();
    let tenant_str = "11111111-1111-1111-1111-111111111111";
    let tenant_a = falak_core::values::parse_uuid(tenant_str).unwrap();
    let owner = falak_core::values::parse_uuid("22222222-2222-2222-2222-222222222222").unwrap();

    driver
        .batch(
            &ctx,
            vec![
                Statement::new(
                    "INSERT INTO procurement_cases (id, title, criteria_revision, status, owner_id, tenant_id, version, created_at, updated_at) VALUES (?, 'RFP-2026-01', 1, 'open', ?, ?, 1, 1, 1)",
                    vec![Value::Uuid(case_id), Value::Uuid(owner), Value::Uuid(tenant_a)],
                ),
                Statement::new(
                    "INSERT INTO bid_submissions (id, case_id, bidder_code, revision, artifact_id, mandatory_complete, status, owner_id, tenant_id, version, created_at, updated_at) VALUES (?, ?, 'A', 1, 'bidder-a-doc', 1, 'received', ?, ?, 1, 1, 1)",
                    vec![Value::Uuid(bid_id), Value::Uuid(case_id), Value::Uuid(owner), Value::Uuid(tenant_a)],
                ),
                Statement::new(
                    "INSERT INTO evaluation_scores (id, case_id, bid_id, bid_revision, criteria_revision, commercial_score, technical_score, delivery_score, risk_score, weighted_total_bps, reviewer_id, status, owner_id, tenant_id, version, created_at, updated_at) VALUES (?, ?, ?, 1, 1, 90, 88, 80, 95, 0, 'eval-1', 'draft', ?, ?, 1, 1, 1)",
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

    // Store real bidder proposal text document in artifact storage
    let blobs = Arc::new(MemoryArtifactStore::default());
    let proposal_bytes =
        include_bytes!("../../../testdata/apps/evidence_review/fixtures/bidder_a_proposal.txt");
    let sha = falak_flow_runtime::ArtifactMeta {
        artifact_id: "bidder-a-doc".into(),
        app: "evidence-review".into(),
        tenant: tenant_str.into(),
        version: 1,
        sha256: falak_core::build::sha256_hex(proposal_bytes),
        media_type: "text/plain".into(),
        size_bytes: proposal_bytes.len() as u64,
        scan_status: "clean".into(),
        storage_key: "t/bidder-a-doc/v1".into(),
        filename: "bidder_a_proposal.txt".into(),
        created_at_ms: 1_000,
    };
    use falak_models::ArtifactBlobStore;
    blobs
        .put_bytes("t/bidder-a-doc/v1", proposal_bytes)
        .unwrap();
    store.record_artifact(&sha).await.unwrap();
    let _: ArtifactMeta = sha;

    // Load models.yaml cleanly using the real declarative config loader
    let models_cfg = falak_models::ModelsConfig::parse_yaml(
        "models.yaml",
        include_str!("../../../testdata/apps/evidence_review/models.yaml"),
    )
    .unwrap();
    let mut gw =
        ModelGateway::multi_provider().with_provider("fixture", Arc::new(FixtureProvider::new()));
    for b in models_cfg.bindings.into_values() {
        gw = gw.with_binding(b);
    }
    let gw = Arc::new(gw);

    let mut reg = OperationRegistry::new();
    reg.register(Arc::new(CoreCommandOperation::new(
        ir.clone(),
        Arc::new(driver.clone()),
        store.clone(),
    )))
    .unwrap();
    reg.register(Arc::new(DocumentExtractOperation::new(
        Arc::new(DocumentPipeline::new()),
        blobs.clone(),
        store.clone(),
    )))
    .unwrap();
    register_ai_operations(&mut reg, gw).unwrap();
    reg.register(scoring_op).unwrap();
    register_connectors(
        &mut reg,
        ConnectorRuntime {
            config: Arc::new(ConnectorsConfig::default()),
            limiter: RateLimiter::default(),
            ir: ir.clone(),
            driver: Arc::new(driver.clone()),
            store: store.clone(),
            blobs: blobs.clone(),
        },
    )
    .unwrap();

    let coord = FlowCoordinator::new("evidence-review", store.clone(), Arc::new(RwLock::new(reg)));
    let fixture: JsonValue = serde_json::from_str(include_str!(
        "../../../testdata/apps/evidence_review/fixtures/bids.json"
    ))
    .unwrap();
    let run = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "evidence-review".into(),
                tenant: tenant_str.into(),
                flow_name: "procurement_review".into(),
                source: "api".into(),
                delivery_key: "proc-rfp-2026-01".into(),
                input: json!({
                    "artifact_id": "bidder-a-doc",
                    "score_id": score_id_str,
                    "report_artifact_id": "report-rfp-2026-01",
                    "bids": fixture["bids"],
                    "official_weights_bps": fixture["official_weights_bps"],
                    "sensitivity_weights_bps": fixture["sensitivity_weights_bps"],
                    "revision": 1
                }),
                input_revision: 1,
                subject: "analyst-1".into(),
                roles: vec!["award_officer".into()],
            },
            1_000,
        )
        .await
        .unwrap();

    // Drive execution until award_approval gate
    for i in 0..12 {
        coord.tick_once(1_100 + i * 10).await.unwrap();
    }
    let tasks = store
        .list_pending_tasks("evidence-review", tenant_str, &["award_officer".into()])
        .await
        .unwrap();
    assert_eq!(tasks.len(), 1, "expected 1 pending award_approval task");
    let task = &tasks[0];

    // SoD: initiator `analyst-1` MUST be rejected from self-approving!
    let sod_err = store
        .resolve_wait(
            "evidence-review",
            tenant_str,
            &task.wait_id,
            WaitDecision::Approve,
            &task.subject_digest,
            1,
            "analyst-1",
            &["award_officer".into()],
            "self-approve",
            2_000,
        )
        .await;
    assert!(sod_err.is_err(), "self-approval must be blocked by SoD");

    // Independent award officer approves -> records official score & exports report
    store
        .resolve_wait(
            "evidence-review",
            tenant_str,
            &task.wait_id,
            WaitDecision::Approve,
            &task.subject_digest,
            1,
            "director-2",
            &["award_officer".into()],
            "director-approve",
            2_100,
        )
        .await
        .unwrap();
    for i in 0..6 {
        coord.tick_once(2_200 + i * 10).await.unwrap();
    }

    let detail = store
        .get_run("evidence-review", tenant_str, &run.run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(detail.summary.status, RunStatus::Succeeded);
    assert_eq!(
        detail.summary.outcome.as_deref(),
        Some("evaluation_exported")
    );
    // Official score stays Bid A = 8855 bps even though sensitivity favors Bid C = 9060 bps!
    assert_eq!(
        detail.state.steps["official_score"]
            .output
            .as_ref()
            .unwrap()["winner_code"],
        "A"
    );
    assert_eq!(
        detail.state.steps["official_score"]
            .output
            .as_ref()
            .unwrap()["winner_bps"],
        8855
    );
    assert_eq!(
        detail.state.steps["sensitivity_analysis"]
            .output
            .as_ref()
            .unwrap()["winner_code"],
        "C"
    );
    assert_eq!(
        detail.state.steps["sensitivity_analysis"]
            .output
            .as_ref()
            .unwrap()["winner_bps"],
        9060
    );

    // Core DB row received official score 8855 and status 'approved'
    let rows = driver
        .query(
            &ctx,
            Statement::new(
                "SELECT weighted_total_bps, status FROM evaluation_scores WHERE id = ?",
                vec![Value::Uuid(score_id)],
            ),
        )
        .await
        .unwrap();
    assert_eq!(rows.rows[0][0], Value::Int64(8855));
    assert_eq!(rows.rows[0][1], Value::Text("approved".into()));

    // Exported report artifact is persisted with citation hash
    let report_meta = store
        .get_artifact("evidence-review", tenant_str, "report-rfp-2026-01", Some(1))
        .await
        .unwrap()
        .expect("exported report artifact must exist");
    let report_bytes = blobs.get_bytes(&report_meta.storage_key).unwrap();
    let report_json: JsonValue = serde_json::from_slice(&report_bytes).unwrap();
    assert_eq!(report_json["evidence_artifact"], "bidder-a-doc");
    assert_eq!(report_json["official"]["winner_bps"], 8855);
    assert_eq!(report_json["sensitivity"]["winner_code"], "C");
}
