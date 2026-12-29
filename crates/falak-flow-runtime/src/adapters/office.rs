//! App-scoped Office Compute v2 bridge with Ed25519 signing and durable UUID reuse.

use std::{sync::Arc, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey};
use falak_contracts::ir::IrJob;
use falak_flow::{ErrorClass, StepError, plan::sha256_hex};
use rand_core::{OsRng, RngCore};
use serde_json::{Value as JsonValue, json};

use crate::{effects::EffectStatus, store::FlowStore};

/// Client for Office's scoped `/v1/_office/compute/v2/app-jobs` endpoints.
#[derive(Clone)]
pub struct OfficeComputeBridge {
    office_url: String,
    app_name: String,
    signing_key: Arc<SigningKey>,
    store: Arc<dyn FlowStore>,
}

impl OfficeComputeBridge {
    pub fn new(
        office_url: impl Into<String>,
        app_name: impl Into<String>,
        signing_key: SigningKey,
        store: Arc<dyn FlowStore>,
    ) -> Self {
        Self {
            office_url: office_url.into().trim_end_matches('/').to_string(),
            app_name: app_name.into(),
            signing_key: Arc::new(signing_key),
            store,
        }
    }

    /// Build Ed25519 signature headers matching `Office::app_request`.
    pub fn sign_headers(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Vec<(&'static str, String)> {
        let ts = falak_contracts::support::wall_clock_micros() / 1_000_000;
        let mut nonce_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = hex::encode(nonce_bytes);
        let body_hash = sha256_hex(body);
        let message = format!("{method}\n{path}\n{ts}\n{nonce}\n{body_hash}");
        let sig = self.signing_key.sign(message.as_bytes());
        vec![
            ("x-falak-app", self.app_name.clone()),
            ("x-falak-timestamp", ts.to_string()),
            ("x-falak-nonce", nonce),
            ("x-falak-signature", B64.encode(sig.to_bytes())),
        ]
    }

    /// Submit a job idempotently, persisting an opaque UUID in `falak_flow_effects`
    /// before sending so a lost acknowledgement retries with the exact same UUID.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_idempotent(
        &self,
        tenant: &str,
        run_id: &str,
        step_id: &str,
        effect_key: &str,
        job: &IrJob,
        payload: &JsonValue,
    ) -> Result<String, StepError> {
        let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
        // Generate a stable UUID on first intent; reuse persisted UUID on retries.
        let initial_uuid = uuid::Uuid::new_v4().to_string();
        let payload_digest = sha256_hex(payload.to_string().as_bytes());
        let spec_digest = sha256_hex(serde_json::to_string(job).unwrap_or_default().as_bytes());
        let logical_digest =
            sha256_hex(format!("{}:{payload_digest}:{spec_digest}", job.name).as_bytes());
        let intent_payload = json!({
            "job_uuid": initial_uuid,
            "job_name": job.name,
            "payload_digest": payload_digest,
            "spec_digest": spec_digest,
        });
        let (record, _inserted) = self
            .store
            .record_effect_intent(
                &self.app_name,
                tenant,
                run_id,
                step_id,
                effect_key,
                &format!("office:{}", job.name),
                &intent_payload.to_string(),
                &logical_digest,
                now_ms,
            )
            .await
            .map_err(|e| match e {
                crate::store::StoreError::Conflict(m) => {
                    StepError::new(ErrorClass::InvalidInput, "office_effect_conflict", m)
                }
                other => StepError::new(ErrorClass::Temporary, "effect_store", other.to_string()),
            })?;

        let job_uuid = serde_json::from_str::<JsonValue>(&record.payload_json)
            .ok()
            .and_then(|v| {
                v.get("job_uuid")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string)
            })
            .unwrap_or(initial_uuid);

        let path = "/v1/_office/compute/v2/app-jobs";
        let req_body = json!({
            "id": job_uuid,
            "tenant_id": tenant,
            "job": job,
            "payload": payload,
        });
        let body_bytes = serde_json::to_vec(&req_body)
            .map_err(|e| StepError::new(ErrorClass::InvalidInput, "serialize", e.to_string()))?;
        let headers = self.sign_headers("POST", path, &body_bytes);
        let url = format!("{}{path}", self.office_url);

        let (status, resp_json) = tokio::task::spawn_blocking(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(15)))
                .max_redirects(0)
                .http_status_as_error(false)
                .build()
                .into();
            let mut req = agent.post(&url).header("content-type", "application/json");
            for (k, v) in headers {
                req = req.header(k, &v);
            }
            let mut resp = req.send(&body_bytes[..]).map_err(|e| {
                StepError::new(
                    ErrorClass::Temporary,
                    "office_transport",
                    format!("lost response submitting job {job_uuid}: {e}"),
                )
            })?;
            let code = resp.status().as_u16();
            let val: JsonValue = resp.body_mut().read_json().unwrap_or_else(|_| json!({}));
            Ok::<_, StepError>((code, val))
        })
        .await
        .map_err(|e| StepError::new(ErrorClass::Temporary, "join_error", e.to_string()))??;

        if status == 409 {
            return Err(StepError::new(
                ErrorClass::InvalidInput,
                "office_job_conflict",
                "Office rejected conflicting job payload for existing job UUID",
            ));
        }
        if status == 401 || status == 403 {
            return Err(StepError::new(
                ErrorClass::AccessDenied,
                "office_auth_denied",
                format!("Office denied job submission (HTTP {status})"),
            ));
        }
        if !(200..300).contains(&status) {
            return Err(StepError::new(
                ErrorClass::Temporary,
                "office_error",
                format!("Office returned HTTP {status}"),
            ));
        }
        let hex_id = resp_json
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                StepError::new(
                    ErrorClass::UncertainOutcome,
                    "office_missing_id",
                    "missing job id in response",
                )
            })?
            .to_string();

        self.store
            .settle_effect(
                &self.app_name,
                effect_key,
                EffectStatus::Dispatched,
                Some(&hex_id),
                None,
                falak_contracts::support::wall_clock_micros() / 1_000,
            )
            .await
            .map_err(|e| {
                StepError::new(
                    ErrorClass::UncertainOutcome,
                    "office_receipt_persist_failed",
                    format!(
                        "Office accepted job {hex_id} but persisting dispatch receipt failed: {e}"
                    ),
                )
            })?;
        Ok(hex_id)
    }

    /// Poll Office for the status of a previously submitted job belonging to this app.
    pub async fn get_status(&self, job_hex_id: &str) -> Result<JsonValue, StepError> {
        let path = format!("/v1/_office/compute/v2/app-jobs/{job_hex_id}");
        let headers = self.sign_headers("GET", &path, &[]);
        let url = format!("{}{path}", self.office_url);

        let (status, body) = tokio::task::spawn_blocking(move || {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(10)))
                .max_redirects(0)
                .http_status_as_error(false)
                .build()
                .into();
            let mut req = agent.get(&url);
            for (k, v) in headers {
                req = req.header(k, &v);
            }
            let mut resp = req.call().map_err(|e| {
                StepError::new(ErrorClass::Temporary, "office_transport", e.to_string())
            })?;
            let code = resp.status().as_u16();
            let val: JsonValue = resp.body_mut().read_json().unwrap_or_else(|_| json!({}));
            Ok::<_, StepError>((code, val))
        })
        .await
        .map_err(|e| StepError::new(ErrorClass::Temporary, "join_error", e.to_string()))??;

        if status == 404 {
            return Err(StepError::new(
                ErrorClass::AccessDenied,
                "office_job_not_found",
                "job not found or belongs to another app",
            ));
        }
        if !(200..300).contains(&status) {
            return Err(StepError::new(
                ErrorClass::Temporary,
                "office_status_error",
                format!("Office returned HTTP {status}"),
            ));
        }
        Ok(body)
    }
}
