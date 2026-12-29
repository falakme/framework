//! End-to-end Office Compute v2 scoped delegation and lost-acknowledgement recovery test.

use std::sync::Arc;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey};
use falak_auth::{
    keys::LocalKeys,
    token::{TokenConfig, Verifier},
};
use falak_contracts::ir::{FieldType, IrInput, IrJob};
use falak_driver_sqlite::SqliteDriver;
use falak_flow::plan::sha256_hex;
use falak_flow_runtime::{FlowStore, OfficeComputeBridge, SqliteFlowStore};
use falak_office::{Office, db::Db, users::open_sqlite};
use rand_core::{OsRng, RngCore};
use serde_json::json;
use tokio::net::TcpListener;

fn random_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

#[tokio::test]
async fn scoped_office_compute_v2_dedup_conflict_and_isolation() {
    // 1. Start a real in-process falak-office server
    let dir = std::env::temp_dir().join(format!("falak-office-handoff-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let office_driver = SqliteDriver::in_memory().await.unwrap();
    let session_cfg = TokenConfig {
        issuer: "office-test".into(),
        audience: "office".into(),
        leeway_secs: 30,
    };
    let session_keys = LocalKeys::load_or_create(&dir.join("session.json")).unwrap();
    let mut verifier = Verifier::new(session_cfg.clone());
    LocalKeys::load_or_create(&dir.join("session.json"))
        .unwrap()
        .trust_all(&mut verifier);
    let (login, users) = open_sqlite(office_driver.clone(), session_keys, session_cfg);
    let db = Db::new(Arc::new(office_driver));
    db.migrate().await.unwrap();
    users.migrate().await.unwrap();

    let key_a = random_signing_key();
    let key_b = random_signing_key();
    for (name, key) in [("app-a", &key_a), ("app-b", &key_b)] {
        let pk_b64 = B64.encode(key.verifying_key().to_bytes());
        db.run(
            "INSERT INTO office_apps (name, tier, public_key, kid, capabilities, passport_jti, status, created_at) VALUES (?, 1, ?, 'k1', '[]', 'jti-1', 'active', 1)",
            vec![
                falak_contracts::driver::Value::Text(name.into()),
                falak_contracts::driver::Value::Text(pk_b64),
            ],
        )
        .await
        .unwrap();
    }

    let keys_path = dir.join("keys.json");
    let office = Arc::new(Office::new(
        "office-test".into(),
        db,
        LocalKeys::load_or_create(&keys_path).unwrap(),
        Some(keys_path),
        verifier,
        users,
    ));
    let app = falak_office::router(office.clone(), login);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let office_url = format!("http://{addr}");
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // 2. Open Flow store and OfficeComputeBridge for app-a and app-b
    let flow_driver = SqliteDriver::in_memory().await.unwrap();
    let store: Arc<dyn FlowStore> = Arc::new(SqliteFlowStore::new(flow_driver));
    store.migrate().await.unwrap();

    let bridge_a = OfficeComputeBridge::new(&office_url, "app-a", key_a.clone(), store.clone());
    let bridge_b = OfficeComputeBridge::new(&office_url, "app-b", key_b, store.clone());

    let job = IrJob {
        name: "extract_bid".into(),
        input: vec![IrInput {
            name: "artifact_id".into(),
            ty: FieldType::Text,
            required: true,
            max_length: Some(200),
        }],
        image: "ghcr.io/falakme/extract:1".into(),
        command: vec!["extract".into()],
        timeout_seconds: 60,
        max_attempts: 3,
        memory_mb: 256,
        cpus: 1,
        egress: vec![],
        requirements_sha256: None,
    };
    let payload = json!({ "artifact_id": "doc-123" });

    // Submit once -> 202
    let hex_id_1 = bridge_a
        .submit_idempotent("t1", "run-1", "extract", "eff:extract:1", &job, &payload)
        .await
        .unwrap();
    assert_eq!(hex_id_1.len(), 32);

    // Lost acknowledgement retry with same effect key -> reuses exact persisted UUID -> same hex job ID
    let hex_id_2 = bridge_a
        .submit_idempotent("t1", "run-1", "extract", "eff:extract:1", &job, &payload)
        .await
        .unwrap();
    assert_eq!(hex_id_1, hex_id_2);

    // app-a can inspect its own job
    let status_a = bridge_a.get_status(&hex_id_1).await.unwrap();
    assert_eq!(status_a["id"], hex_id_1);
    assert_eq!(status_a["status"], "queued");

    // app-b MUST get 404 (mapped to AccessDenied in bridge) reading app-a's job
    let status_b = bridge_b.get_status(&hex_id_1).await;
    assert!(status_b.is_err());

    // Submitting same UUID with altered payload MUST return 409 Conflict
    let existing_uuid = {
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&hex::decode(&hex_id_1).unwrap());
        falak_core::values::format_uuid(&raw)
    };
    let conflict_body = serde_json::to_vec(&json!({
        "id": existing_uuid,
        "tenant_id": "t1",
        "job": job,
        "payload": { "artifact_id": "TAMPERED" },
    }))
    .unwrap();
    let ts = falak_contracts::support::wall_clock_micros() / 1_000_000;
    let nonce = "nonce-conflict-0001";
    let msg = format!(
        "POST\n/v1/_office/compute/v2/app-jobs\n{ts}\n{nonce}\n{}",
        sha256_hex(&conflict_body)
    );
    let sig = B64.encode(key_a.sign(msg.as_bytes()).to_bytes());
    let conflict_url = format!("{office_url}/v1/_office/compute/v2/app-jobs");
    let code = tokio::task::spawn_blocking(move || {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        agent
            .post(&conflict_url)
            .header("content-type", "application/json")
            .header("x-falak-app", "app-a")
            .header("x-falak-timestamp", ts.to_string())
            .header("x-falak-nonce", nonce)
            .header("x-falak-signature", sig)
            .send(&conflict_body[..])
            .unwrap()
            .status()
            .as_u16()
    })
    .await
    .unwrap();
    assert_eq!(code, 409);
}
