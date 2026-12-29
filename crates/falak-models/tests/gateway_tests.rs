use std::{collections::BTreeMap, sync::Arc};

use falak_flow::DataClassification;
use falak_models::{
    Citation, DocumentRef, FixtureDocumentExtractor, FixtureProvider, HttpModelProvider,
    InMemoryBudgetLedger, InferenceRequest, ModelBinding, ModelError, ModelGateway, ReplayLog,
    ReplayPlayer, ScanStatus, verify_citation,
};
use serde_json::json;

fn sample_binding(allowed: Vec<DataClassification>) -> ModelBinding {
    ModelBinding {
        name: "ticket_labels".into(),
        capability: "classify".into(),
        provider: "fixture".into(),
        model: "fixture-cls-1".into(),
        endpoint: Some("https://models.example.com/v1/chat/completions".into()),
        region: "local".into(),
        max_output_tokens: 256,
        input_price_microcents_per_1k: 1_000,
        output_price_microcents_per_1k: 2_000,
        allowed_classifications: allowed,
        allow_private_endpoint: false,
        prompt_revision: "v1".into(),
        max_response_bytes: None,
        timeout_ms: None,
        max_retries: 0,
        fallbacks: vec![],
        allowed_regions: vec![],
    }
}

fn sample_request(key: &str, text: &str, classification: DataClassification) -> InferenceRequest {
    InferenceRequest {
        binding: "ticket_labels".into(),
        prompt_revision: "v1".into(),
        system_prompt: "Classify support ticket".into(),
        input: json!({ "id": "t1", "revision": 1, "body": text }),
        required_output_fields: vec!["category".into()],
        classification,
        max_output_tokens: 128,
        timeout_ms: 5_000,
        request_key: key.into(),
    }
}

#[test]
fn egress_blocks_private_loopback_metadata_and_unlisted_hosts() {
    let provider = HttpModelProvider::new(&["models.example.com".into()], None).unwrap();
    let binding = sample_binding(vec![DataClassification::Internal]);
    for bad in [
        "https://127.0.0.1/v1/chat/completions",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/v1/chat/completions",
        "https://evil.example.net/v1/chat/completions",
        "http://models.example.com/v1/chat/completions",
    ] {
        assert!(
            matches!(
                provider.check_endpoint(bad, &binding),
                Err(ModelError::EgressDenied(_))
            ),
            "expected egress denial for {bad}"
        );
    }
}

#[tokio::test]
async fn classification_policy_and_concurrent_budget_enforcement() {
    let binding = sample_binding(vec![DataClassification::Internal]);
    let ledger = Arc::new(InMemoryBudgetLedger::new());
    // Enough for exactly one call (~300-400 microcents upper bound), not two.
    let est = binding.estimate_upper_cost_microcents(
        &json!({ "id": "t1", "revision": 1, "body": "invoice issue" }),
        128,
    );
    ledger.set_cap("app:support", est + 10);

    let gw = Arc::new(
        ModelGateway::new(Arc::new(FixtureProvider::new()))
            .with_binding(binding)
            .with_budget_ledger(ledger.clone()),
    );

    // Confidential request must be denied by policy
    let denied = gw
        .call(
            "app:support",
            &sample_request("k0", "secret", DataClassification::Confidential),
        )
        .await;
    assert!(matches!(denied, Err(ModelError::PolicyDenied(_))));

    // Two simultaneous calls compete for the last allowance
    let r1 = sample_request("k1", "invoice issue", DataClassification::Internal);
    let r2 = sample_request("k2", "invoice issue", DataClassification::Internal);
    let (res1, res2) = tokio::join!(gw.call("app:support", &r1), gw.call("app:support", &r2));
    let ok_count = usize::from(res1.is_ok()) + usize::from(res2.is_ok());
    let exhausted_count = usize::from(matches!(res1, Err(ModelError::BudgetExhausted(_))))
        + usize::from(matches!(res2, Err(ModelError::BudgetExhausted(_))));
    assert_eq!(ok_count, 1);
    assert_eq!(exhausted_count, 1);
    assert!(ledger.committed_microcents("app:support") <= est + 10);
}

#[tokio::test]
async fn offline_replay_records_and_replays_exact_response() {
    let log = ReplayLog::new();
    let gw_record = ModelGateway::new(Arc::new(
        FixtureProvider::new().with_replay_log(log.clone()),
    ))
    .with_binding(sample_binding(vec![DataClassification::Confidential]));
    let req = sample_request(
        "r1",
        "Invoice PDF fails to export",
        DataClassification::Confidential,
    );
    let recorded = gw_record.call("scope", &req).await.unwrap();
    assert_eq!(recorded.output["category"], "billing");

    // Replay player must return identical output without any live provider
    let gw_replay = ModelGateway::new(Arc::new(ReplayPlayer::new(log)))
        .with_binding(sample_binding(vec![DataClassification::Confidential]));
    let replayed = gw_replay.call("scope", &req).await.unwrap();
    assert_eq!(replayed.output, recorded.output);

    // Unrecorded request fails cleanly
    let miss = gw_replay
        .call(
            "scope",
            &sample_request(
                "r2",
                "completely different ticket",
                DataClassification::Confidential,
            ),
        )
        .await;
    assert!(matches!(miss, Err(ModelError::MissingBinding(_))));
}

#[test]
fn document_extraction_and_citation_verification() {
    let extractor = FixtureDocumentExtractor;
    let mut pages = BTreeMap::new();
    pages.insert(1, "Total bid price is USD 1,250,000 excluding VAT.".into());
    pages.insert(2, "   ".into()); // unreadable page

    let quarantined = DocumentRef {
        artifact_id: "doc-q".into(),
        version: 1,
        sha256: "abc".into(),
        media_type: "application/pdf".into(),
        scan_status: ScanStatus::Quarantined,
    };
    assert!(extractor.extract(&quarantined, &pages).is_err());

    let clean = DocumentRef {
        artifact_id: "doc-1".into(),
        version: 1,
        sha256: "def".into(),
        media_type: "application/pdf".into(),
        scan_status: ScanStatus::Clean,
    };
    let res = extractor.extract(&clean, &pages).unwrap();
    assert_eq!(res.unreadable_pages, vec![2]);

    let ok_cit = Citation {
        page: 1,
        start_offset: 19,
        end_offset: 32,
        quote: "USD 1,250,000".into(),
    };
    assert!(verify_citation(&res, &ok_cit).is_ok());

    let bad_cit = Citation {
        page: 1,
        start_offset: 19,
        end_offset: 32,
        quote: "USD 9,999,999".into(),
    };
    assert!(verify_citation(&res, &bad_cit).is_err());

    let unreadable_cit = Citation {
        page: 2,
        start_offset: 0,
        end_offset: 0,
        quote: "".into(),
    };
    assert!(verify_citation(&res, &unreadable_cit).is_err());
}
