//! Example: adding a typed custom Flow operation (`scoring.weighted_eval@1.0.0`)
//! without modifying the Falak Flow compiler or scheduler (§4).
//!
//! Run with:
//!   cargo run -p falak-flow-runtime --example custom_operation

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, RwLock},
};

use falak_core::{compile::compile, load::SourceFile};
use falak_driver_sqlite::{SqliteConfig, SqliteDriver};
use falak_flow::{
    DataClassification, Descriptor, EffectClass, ErrorClass, FlowSourceFile, OperationCatalog,
    StepError, compile_sources, transition::RunStatus,
};
use falak_flow_runtime::{
    AcceptTriggerRequest, DescriptorBuilder, FlowCoordinator, FlowStore, OperationRegistry,
    SqliteFlowStore, StepContext, TypedOpAdapter, TypedOperation,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Deserialize)]
struct WeightedCriterion {
    weight_bps: u64,
    score_bps: u64,
}

#[derive(Debug, Deserialize)]
struct WeightedEvalInput {
    criteria: Vec<WeightedCriterion>,
}

#[derive(Debug, Serialize)]
struct WeightedEvalOutput {
    weighted_score_bps: u64,
    total_weight_bps: u64,
}

struct WeightedEvalOperation {
    descriptor: Descriptor,
}

impl WeightedEvalOperation {
    fn new() -> Self {
        let descriptor = DescriptorBuilder::new("scoring.weighted_eval", "1.0.0")
            .description("Deterministic fixed-precision basis-point weighted scorer.")
            .effect_class(EffectClass::Pure)
            .classification(DataClassification::Internal)
            .timeouts(5, 30)
            .idempotent(true)
            .input_schema(json!({
                "type": "object",
                "properties": {
                    "criteria": { "type": "array" }
                },
                "required": ["criteria"]
            }))
            .output_schema(json!({
                "type": "object",
                "properties": {
                    "weighted_score_bps": { "type": "integer" },
                    "total_weight_bps": { "type": "integer" }
                },
                "required": ["weighted_score_bps", "total_weight_bps"]
            }))
            .build();
        Self { descriptor }
    }
}

impl TypedOperation<WeightedEvalInput, WeightedEvalOutput> for WeightedEvalOperation {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    fn execute<'a>(
        &'a self,
        _ctx: StepContext,
        input: WeightedEvalInput,
    ) -> Pin<Box<dyn Future<Output = Result<WeightedEvalOutput, StepError>> + Send + 'a>> {
        Box::pin(async move {
            let total_weight_bps: u64 = input.criteria.iter().map(|c| c.weight_bps).sum();
            if total_weight_bps != 10_000 {
                return Err(StepError::new(
                    ErrorClass::InvalidInput,
                    "weights_must_sum_to_10000",
                    format!(
                        "expected criterion weights summing to 10000 bps, got {total_weight_bps}"
                    ),
                ));
            }
            let weighted_num: u128 = input
                .criteria
                .iter()
                .map(|c| u128::from(c.weight_bps) * u128::from(c.score_bps))
                .sum();
            let weighted_score_bps = (weighted_num / 10_000) as u64;
            Ok(WeightedEvalOutput {
                weighted_score_bps,
                total_weight_bps,
            })
        })
    }
}

#[tokio::main]
async fn main() {
    let op = WeightedEvalOperation::new();
    let desc = op.descriptor().clone();

    // 1. Register descriptor in the compiler catalog.
    let mut catalog = OperationCatalog::with_builtins();
    catalog.register(desc).unwrap();

    // 2. Compile a minimal Core IR and YAML flow using our custom operation.
    let ir = compile(
        &[SourceFile {
            path: "app.yaml".into(),
            text: "schema_version: 1\nname: scorer_demo\nversion: 0.1.0\ntenancy: none\ndrivers: [sqlite]\n".into(),
        }],
        "1.1.1",
    )
    .0
    .unwrap()
    .ir;
    let flow_yaml = r#"
flow_version: 1
name: score_bid
revision: 1
trigger: { kind: manual, input: bid }
start: evaluate
steps:
  evaluate:
    uses: scoring.weighted_eval@1.0.0
    with:
      criteria: "$input.criteria"
    next: done
  done:
    kind: end
    outcome: scored
"#;
    let (plans, diags) = compile_sources(
        &[FlowSourceFile {
            path: "flows/score_bid.yaml".into(),
            text: flow_yaml.into(),
        }],
        &ir,
        &catalog,
    );
    assert!(diags.is_empty(), "{diags:?}");
    let plan = plans.into_iter().next().unwrap();

    // 3. Register runtime adapter and execute through FlowCoordinator.
    let mut reg = OperationRegistry::new();
    reg.register(Arc::new(TypedOpAdapter::new(op))).unwrap();

    let driver = SqliteDriver::open(SqliteConfig {
        url: "sqlite::memory:".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    let store = Arc::new(SqliteFlowStore::new(driver));
    store.migrate().await.unwrap();
    store
        .publish_deployment("scorer_demo", &plan)
        .await
        .unwrap();

    let coord = FlowCoordinator::new("scorer_demo", store.clone(), Arc::new(RwLock::new(reg)));
    let acc = store
        .accept_trigger(
            AcceptTriggerRequest {
                app: "scorer_demo".into(),
                tenant: String::new(),
                flow_name: "score_bid".into(),
                source: "example".into(),
                delivery_key: "demo-1".into(),
                input: json!({
                    "criteria": [
                        { "weight_bps": 6000, "score_bps": 8500 },
                        { "weight_bps": 4000, "score_bps": 7000 }
                    ]
                }),
                input_revision: 1,
                subject: "analyst".into(),
                roles: vec![],
            },
            1_000,
        )
        .await
        .unwrap();
    coord.tick_once(1_000).await.unwrap();

    let detail = store
        .get_run("scorer_demo", "", &acc.run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(detail.summary.status, RunStatus::Succeeded);
    let score = detail.state.steps["evaluate"].output.as_ref().unwrap()["weighted_score_bps"]
        .as_u64()
        .unwrap();
    assert_eq!(score, 7900);
    println!("custom operation succeeded: weighted_score_bps={score}");
}
