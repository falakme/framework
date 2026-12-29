//! Real local HTTP mock OpenAI-compatible server tests for `ModelGateway`,
//! `ModelsConfig`, fallback routing, response-size caps, no silent fixture fallback,
//! and multi-scope budgets (§5).

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use falak_flow::DataClassification;
use falak_models::{
    BudgetPolicy, CallContext, FixtureProvider, HttpModelProvider, InMemoryBudgetLedger,
    InferenceRequest, ModelBinding, ModelCallLogEntry, ModelCallSink, ModelError, ModelGateway,
    ModelsConfig, PrivateTransportPolicy,
};
use serde_json::json;

async fn spawn_mock_openai(
    status_line: &'static str,
    body_json: String,
    hits: Arc<AtomicUsize>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { break };
            hits.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nx-request-id: mock-req-1\r\nconnection: close\r\n\r\n{}",
                body_json.len(),
                body_json
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });
    format!("http://{addr}/v1/chat/completions")
}

struct RecordingSink {
    entries: Arc<Mutex<Vec<ModelCallLogEntry>>>,
}

impl ModelCallSink for RecordingSink {
    fn record(&self, entry: ModelCallLogEntry) {
        self.entries.lock().unwrap().push(entry);
    }
}

#[tokio::test]
async fn http_mock_fallback_on_503_and_provenance_sink() {
    let primary_hits = Arc::new(AtomicUsize::new(0));
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let primary_url = spawn_mock_openai(
        "503 Service Unavailable",
        r#"{"error":"overloaded"}"#.into(),
        primary_hits.clone(),
    )
    .await;
    let ok_body = json!({
        "id": "chatcmpl-123",
        "model": "local-cls-v2",
        "choices": [{
            "message": { "content": "{\"category\":\"billing\",\"confidence_bps\":9500}" }
        }],
        "usage": { "prompt_tokens": 100, "completion_tokens": 20 }
    })
    .to_string();
    let fallback_url = spawn_mock_openai("200 OK", ok_body, fallback_hits.clone()).await;

    let provider = Arc::new(
        HttpModelProvider::new(&[], Some("test-key".into()))
            .unwrap()
            .with_private_transport(PrivateTransportPolicy {
                allowed_urls: vec![primary_url.clone(), fallback_url.clone()],
            }),
    );

    let primary_binding = ModelBinding {
        name: "cls_primary".into(),
        capability: "classify".into(),
        provider: "primary".into(),
        model: "local-cls-v1".into(),
        endpoint: Some(primary_url),
        region: "local".into(),
        max_output_tokens: 256,
        input_price_microcents_per_1k: 1_000,
        output_price_microcents_per_1k: 2_000,
        allowed_classifications: vec![DataClassification::Internal],
        allow_private_endpoint: true,
        prompt_revision: "v1".into(),
        max_response_bytes: Some(16_384),
        timeout_ms: Some(5_000),
        max_retries: 0,
        fallbacks: vec!["cls_fallback".into()],
        allowed_regions: vec!["local".into()],
    };
    let fallback_binding = ModelBinding {
        name: "cls_fallback".into(),
        capability: "classify".into(),
        provider: "fallback".into(),
        model: "local-cls-v2".into(),
        endpoint: Some(fallback_url),
        fallbacks: vec![],
        ..primary_binding.clone()
    };

    let entries = Arc::new(Mutex::new(Vec::new()));
    let ledger = Arc::new(InMemoryBudgetLedger::new());
    ledger.set_cap("app:demo", 100_000);

    let gw = ModelGateway::multi_provider()
        .with_provider("primary", provider.clone())
        .with_provider("fallback", provider)
        .with_binding(primary_binding)
        .with_binding(fallback_binding)
        .with_budget_ledger(ledger)
        .with_budget_policy(BudgetPolicy {
            app_cap_microcents: Some(100_000),
            run_cap_microcents: Some(10_000),
            daily_cap_microcents: Some(50_000),
            monthly_cap_microcents: Some(100_000),
            max_tokens_per_run: Some(2_000),
            ..Default::default()
        })
        .with_call_sink(Arc::new(RecordingSink {
            entries: entries.clone(),
        }));

    let req = InferenceRequest {
        binding: "cls_primary".into(),
        prompt_revision: "v1".into(),
        system_prompt: "Classify".into(),
        input: json!({ "text": "invoice question" }),
        required_output_fields: vec!["category".into()],
        classification: DataClassification::Internal,
        max_output_tokens: 128,
        timeout_ms: 5_000,
        request_key: "req-1".into(),
    };
    let ctx = CallContext {
        app: "demo".into(),
        tenant: "t1".into(),
        workflow: "triage".into(),
        run_id: "run-1".into(),
        step_id: "classify".into(),
        ..Default::default()
    }
    .with_now_ms(1_798_568_608_000);

    let resp = gw.call_with_context("app:demo", &ctx, &req).await.unwrap();
    assert_eq!(resp.output["category"], "billing");
    assert_eq!(resp.usage.actual_model, "local-cls-v2");
    assert_eq!(resp.usage.estimated_cost_microcents, 140); // 100*1 + 20*2
    assert_eq!(primary_hits.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 1);
    assert_eq!(entries.lock().unwrap().len(), 2); // primary error + fallback ok
}

#[tokio::test]
async fn response_size_cap_and_no_silent_fixture_fallback() {
    let huge_hits = Arc::new(AtomicUsize::new(0));
    let huge_body = json!({
        "model": "m",
        "choices": [{ "message": { "content": "x".repeat(4096) } }]
    })
    .to_string();
    let huge_url = spawn_mock_openai("200 OK", huge_body, huge_hits).await;

    let provider = Arc::new(
        HttpModelProvider::new(&[], None)
            .unwrap()
            .with_private_transport(PrivateTransportPolicy {
                allowed_urls: vec![huge_url.clone()],
            }),
    );
    let binding = ModelBinding {
        name: "capped".into(),
        capability: "generate".into(),
        provider: "http".into(),
        model: "m".into(),
        endpoint: Some(huge_url),
        region: "local".into(),
        max_output_tokens: 128,
        input_price_microcents_per_1k: 1_000,
        output_price_microcents_per_1k: 1_000,
        allowed_classifications: vec![DataClassification::Internal],
        allow_private_endpoint: true,
        prompt_revision: "v1".into(),
        max_response_bytes: Some(1_024),
        timeout_ms: Some(5_000),
        max_retries: 0,
        fallbacks: vec![],
        allowed_regions: vec![],
    };
    let gw = ModelGateway::multi_provider()
        .with_provider("http", provider)
        .with_binding(binding.clone());
    let req = InferenceRequest {
        binding: "capped".into(),
        prompt_revision: "v1".into(),
        system_prompt: "gen".into(),
        input: json!({}),
        required_output_fields: vec![],
        classification: DataClassification::Internal,
        max_output_tokens: 64,
        timeout_ms: 5_000,
        request_key: "r-big".into(),
    };
    let err = gw.call("app:demo", &req).await.unwrap_err();
    assert!(matches!(err, ModelError::InvalidOutput(_)), "{err:?}");

    // Missing production provider MUST NOT silently fall back to fixture.
    let gw_missing = ModelGateway::multi_provider()
        .with_provider("fixture", Arc::new(FixtureProvider::new()))
        .with_binding(ModelBinding {
            provider: "missing_prod".into(),
            ..binding
        });
    let err2 = gw_missing.call("app:demo", &req).await.unwrap_err();
    assert!(matches!(err2, ModelError::MissingBinding(_)), "{err2:?}");
}

#[test]
fn models_yaml_parses_strictly_and_rejects_unknown_provider() {
    let valid = include_str!("../../../testdata/apps/support_triage/models.yaml");
    let cfg = ModelsConfig::parse_yaml("models.yaml", valid).unwrap();
    assert_eq!(cfg.models_version, 1);
    assert!(cfg.bindings.contains_key("ticket_labels"));
    assert_eq!(cfg.budgets.max_tokens_per_run, Some(8_000));

    let bad = r#"
models_version: 1
providers: {}
bindings:
  x:
    capability: classify
    provider: nonexistent
    model: m1
"#;
    assert!(ModelsConfig::parse_yaml("models.yaml", bad).is_err());
}
