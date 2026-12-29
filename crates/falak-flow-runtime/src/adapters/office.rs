//! App-scoped Office Compute v2 bridge with Ed25519 signing and durable UUID reuse.

use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signer, SigningKey};
use falak_contracts::ir::IrJob;
use falak_flow::{
    Descriptor, ErrorClass, StepError, catalog::builtins as builtin_descriptors, plan::sha256_hex,
};
use rand_core::{OsRng, RngCore};
use serde_json::{Value as JsonValue, json};

use crate::{
    effects::EffectStatus,
    registry::{Operation, StepContext, StepFuture},
    store::FlowStore,
};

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

    /// Construct a bridge from Falak Federation's `AppKey::to_json()` string
    /// (`{"secret":"<base64url-32-bytes>"}`).
    pub fn from_app_key_json(
        office_url: impl Into<String>,
        app_name: impl Into<String>,
        key_json: &str,
        store: Arc<dyn FlowStore>,
    ) -> Result<Self, String> {
        let v: JsonValue =
            serde_json::from_str(key_json).map_err(|_| "invalid app key JSON".to_string())?;
        let raw = v["secret"]
            .as_str()
            .and_then(|s| B64.decode(s).ok())
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| "invalid app key secret bytes".to_string())?;
        Ok(Self::new(
            office_url,
            app_name,
            SigningKey::from_bytes(&raw),
            store,
        ))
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

/// Flow operation (`office.compute@1.0.0`) delegating durable idempotent jobs to Falak Office.
pub struct OfficeJobOperation {
    descriptor: Descriptor,
    bridge: Arc<OfficeComputeBridge>,
    default_poll_timeout_ms: u64,
    default_poll_interval_ms: u64,
}

impl OfficeJobOperation {
    pub fn new(bridge: Arc<OfficeComputeBridge>) -> Self {
        let descriptor = builtin_descriptors()
            .into_iter()
            .find(|d| d.id() == "office.compute@1.0.0")
            .expect("built-in office.compute@1.0.0 exists");
        Self {
            descriptor,
            bridge,
            default_poll_timeout_ms: 30_000,
            default_poll_interval_ms: 50,
        }
    }

    pub fn with_polling(mut self, timeout_ms: u64, interval_ms: u64) -> Self {
        self.default_poll_timeout_ms = timeout_ms.max(100);
        self.default_poll_interval_ms = interval_ms.max(10);
        self
    }
}

impl Operation for OfficeJobOperation {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        Box::pin(async move {
            let job_val = input.get("job").cloned().ok_or_else(|| {
                StepError::new(
                    ErrorClass::InvalidInput,
                    "missing_job",
                    "`job` field is required for office.compute@1.0.0",
                )
            })?;
            let job: IrJob = serde_json::from_value(job_val).map_err(|e| {
                StepError::new(
                    ErrorClass::InvalidInput,
                    "invalid_job_spec",
                    format!("invalid `job` specification: {e}"),
                )
            })?;
            let payload = input.get("payload").cloned().unwrap_or_else(|| json!({}));
            let poll_timeout_ms = input
                .get("poll_timeout_ms")
                .and_then(JsonValue::as_u64)
                .unwrap_or(self.default_poll_timeout_ms);
            let poll_interval_ms = input
                .get("poll_interval_ms")
                .and_then(JsonValue::as_u64)
                .unwrap_or(self.default_poll_interval_ms)
                .max(10);

            // Check if this effect was already dispatched (e.g. crash/restart mid-job)
            // so we recover and poll the original job ID rather than submitting again.
            let payload_digest = sha256_hex(payload.to_string().as_bytes());
            let spec_digest =
                sha256_hex(serde_json::to_string(&job).unwrap_or_default().as_bytes());
            let logical_digest =
                sha256_hex(format!("{}:{payload_digest}:{spec_digest}", job.name).as_bytes());
            let existing = self
                .bridge
                .store
                .get_run(&ctx.app, &ctx.tenant, &ctx.run_id)
                .await
                .ok()
                .flatten()
                .and_then(|d| {
                    d.effects
                        .into_iter()
                        .find(|e| e.logical_key == ctx.effect_key)
                });

            let job_hex_id = if let Some(rec) = existing {
                if !rec.payload_digest.is_empty() && rec.payload_digest != logical_digest {
                    return Err(StepError::new(
                        ErrorClass::InvalidInput,
                        "office_effect_conflict",
                        "persisted Office effect digest mismatch",
                    ));
                }
                if rec.status == EffectStatus::Succeeded
                    && let Some(out_str) = rec.output_json
                    && let Ok(out) = serde_json::from_str::<JsonValue>(&out_str)
                {
                    return Ok(out);
                }
                if rec.status == EffectStatus::Uncertain {
                    return Err(StepError::new(
                        ErrorClass::UncertainOutcome,
                        "office_job_uncertain",
                        "Office job outcome is uncertain; reconcile before retrying",
                    ));
                }
                if let Some(hex_id) = rec.remote_receipt {
                    hex_id
                } else {
                    self.bridge
                        .submit_idempotent(
                            &ctx.tenant,
                            &ctx.run_id,
                            &ctx.step_id,
                            &ctx.effect_key,
                            &job,
                            &payload,
                        )
                        .await?
                }
            } else {
                self.bridge
                    .submit_idempotent(
                        &ctx.tenant,
                        &ctx.run_id,
                        &ctx.step_id,
                        &ctx.effect_key,
                        &job,
                        &payload,
                    )
                    .await?
            };

            // Poll Office until completion, failure, cancellation, or poll timeout.
            let deadline = tokio::time::Instant::now() + Duration::from_millis(poll_timeout_ms);
            loop {
                if ctx.cancelled.load(Ordering::SeqCst) {
                    return Err(StepError::new(
                        ErrorClass::Temporary,
                        "office_poll_cancelled",
                        format!("cancelled while polling Office job {job_hex_id}"),
                    ));
                }
                let st = self.bridge.get_status(&job_hex_id).await?;
                let status_str = st
                    .get("status")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("unknown");
                match status_str {
                    "done" | "succeeded" | "completed" => {
                        let output = json!({
                            "job_id": job_hex_id,
                            "status": status_str,
                            "result": st.get("result").cloned().unwrap_or(JsonValue::Null),
                            "effect_key": ctx.effect_key,
                            "run_id": ctx.run_id,
                            "step_id": ctx.step_id,
                        });
                        let out_str = output.to_string();
                        self.bridge
                            .store
                            .settle_effect(
                                &ctx.app,
                                &ctx.effect_key,
                                EffectStatus::Succeeded,
                                Some(&job_hex_id),
                                Some(&out_str),
                                falak_contracts::support::wall_clock_micros() / 1_000,
                            )
                            .await
                            .map_err(|e| {
                                StepError::new(
                                    ErrorClass::Temporary,
                                    "effect_settle_failed",
                                    e.to_string(),
                                )
                            })?;
                        return Ok(output);
                    }
                    "dead" | "failed" | "cancelled" => {
                        let _ = self
                            .bridge
                            .store
                            .settle_effect(
                                &ctx.app,
                                &ctx.effect_key,
                                EffectStatus::Uncertain,
                                Some(&job_hex_id),
                                None,
                                falak_contracts::support::wall_clock_micros() / 1_000,
                            )
                            .await;
                        return Err(StepError::new(
                            ErrorClass::UncertainOutcome,
                            "office_job_failed",
                            format!("Office job {job_hex_id} ended with status `{status_str}`"),
                        ));
                    }
                    _ => {
                        if tokio::time::Instant::now() >= deadline {
                            return Err(StepError::new(
                                ErrorClass::Temporary,
                                "office_poll_timeout",
                                format!(
                                    "Office job {job_hex_id} still `{status_str}` after {poll_timeout_ms}ms"
                                ),
                            ));
                        }
                        tokio::time::sleep(Duration::from_millis(poll_interval_ms)).await;
                    }
                }
            }
        })
    }
}
