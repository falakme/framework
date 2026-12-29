//! Reusable foundational connectors (§9) and runtime Map/Subflow operators (§8).
//!
//! All outbound HTTP connectors enforce [`falak_egress::Policy`], sliding-window
//! rate limiting, timeouts, and env-var secret references.

pub mod config;

use std::{
    collections::BTreeMap,
    net::{IpAddr, ToSocketAddrs},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

pub use config::{ConnectorConfig, ConnectorsConfig};
use falak_contracts::{
    Error as FalakError, ErrorKind, Result as FalakResult,
    identity::{Principal, RequestContext},
    ir::{Ir, IrAction},
};
use falak_core::{
    policy::authorize,
    sql::{Dialect, ListQuery, Request as SqlRequest, Scope, list as plan_list},
};
use falak_egress::{Entry, Policy, Resolver, parse_url};
use falak_flow::{
    Descriptor, ErrorClass, MAX_MAP_ITEMS, MAX_SUBFLOW_DEPTH, StepError,
    catalog::builtins as builtin_descriptors,
    plan::sha256_hex,
    transition::{Event, RunState, RunStatus, StepStatus, TransitionCommand, apply},
};
use falak_models::ArtifactBlobStore;
use falak_runtime_native::NativeDriver;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value as JsonValue, json};
use sha2::Sha256;

use crate::{
    registry::{Operation, OperationRegistry, StepContext, StepFuture},
    store::{ArtifactMeta, FlowStore},
};

type HmacSha256 = Hmac<Sha256>;

struct SystemResolver;
impl Resolver for SystemResolver {
    fn resolve(&self, host: &str) -> FalakResult<Vec<IpAddr>> {
        let addrs = (host, 0_u16).to_socket_addrs().map_err(|_| {
            FalakError::new(ErrorKind::Forbidden, "egress_dns", "DNS lookup failed.")
        })?;
        Ok(addrs.map(|a| a.ip()).collect())
    }
}

/// Simple per-connector fixed-window rate limiter (requests per 60s window).
#[derive(Clone, Default)]
pub struct RateLimiter {
    windows: Arc<Mutex<BTreeMap<String, (i64, u32)>>>,
}

impl RateLimiter {
    pub fn check_and_record(
        &self,
        key: &str,
        limit_per_minute: u32,
        now_ms: i64,
    ) -> Result<(), StepError> {
        let minute = now_ms.div_euclid(60_000);
        let mut map = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(key.to_string()).or_insert((minute, 0));
        if entry.0 != minute {
            *entry = (minute, 0);
        }
        if entry.1 >= limit_per_minute {
            return Err(StepError::new(
                ErrorClass::Temporary,
                "connector_rate_limited",
                format!("connector `{key}` exceeded rate limit ({limit_per_minute}/min)"),
            ));
        }
        entry.1 += 1;
        Ok(())
    }
}

fn check_egress(cfg: &ConnectorConfig, url: &str) -> Result<(), StepError> {
    let parsed = parse_url(url)
        .map_err(|e| StepError::new(ErrorClass::InvalidInput, "invalid_url", e.public_message()))?;
    if cfg.allow_private_endpoint && cfg.endpoint.as_deref().is_some_and(|e| url.starts_with(e)) {
        return Ok(());
    }
    if !parsed.https {
        return Err(StepError::new(
            ErrorClass::AccessDenied,
            "egress_denied",
            "non-HTTPS connector URL rejected by egress policy",
        ));
    }
    let mut entries = Vec::with_capacity(cfg.allow_hosts.len());
    for h in &cfg.allow_hosts {
        entries.push(Entry::parse(h).map_err(|e| {
            StepError::new(
                ErrorClass::AccessDenied,
                "egress_denied",
                e.public_message(),
            )
        })?);
    }
    Policy::new(entries)
        .check(url, &SystemResolver)
        .map(|_| ())
        .map_err(|e| {
            StepError::new(
                ErrorClass::AccessDenied,
                "egress_denied",
                e.public_message(),
            )
        })
}

fn resolve_secret(cfg: &ConnectorConfig) -> Option<String> {
    cfg.secret_env
        .as_deref()
        .and_then(|var| std::env::var(var).ok())
}

fn find_desc(id: &str) -> Descriptor {
    builtin_descriptors()
        .into_iter()
        .find(|d| d.id() == id)
        .unwrap_or_else(|| panic!("built-in connector descriptor `{id}` exists"))
}

/// Shared bundle of connector dependencies passed to [`register_connectors`].
#[derive(Clone)]
pub struct ConnectorRuntime {
    pub config: Arc<ConnectorsConfig>,
    pub limiter: RateLimiter,
    pub ir: Arc<Ir>,
    pub driver: Arc<dyn NativeDriver>,
    pub store: Arc<dyn FlowStore>,
    pub blobs: Arc<dyn ArtifactBlobStore>,
}

/// Register all 8 foundational connector operations into `reg`.
pub fn register_connectors(
    reg: &mut OperationRegistry,
    rt: ConnectorRuntime,
) -> Result<(), String> {
    reg.register(Arc::new(HttpRequestConnector {
        desc: find_desc("http.request@1.0.0"),
        config: rt.config.clone(),
        limiter: rt.limiter.clone(),
    }))?;
    reg.register(Arc::new(WebhookSendConnector {
        desc: find_desc("webhook.send@1.0.0"),
        config: rt.config.clone(),
        limiter: rt.limiter.clone(),
    }))?;
    reg.register(Arc::new(CoreQueryConnector {
        desc: find_desc("core.query@1.0.0"),
        ir: rt.ir,
        driver: rt.driver,
    }))?;
    reg.register(Arc::new(StoragePutConnector {
        desc: find_desc("storage.put@1.0.0"),
        store: rt.store.clone(),
        blobs: rt.blobs.clone(),
    }))?;
    reg.register(Arc::new(StorageGetConnector {
        desc: find_desc("storage.get@1.0.0"),
        store: rt.store,
        blobs: rt.blobs,
    }))?;
    reg.register(Arc::new(EmailSendConnector {
        desc: find_desc("email.send@1.0.0"),
        config: rt.config.clone(),
        limiter: rt.limiter.clone(),
    }))?;
    reg.register(Arc::new(S3ObjectConnector {
        desc: find_desc("s3.object@1.0.0"),
        config: rt.config.clone(),
        limiter: rt.limiter.clone(),
    }))?;
    reg.register(Arc::new(McpCallConnector {
        desc: find_desc("mcp.call@1.0.0"),
        config: rt.config,
        limiter: rt.limiter,
    }))?;
    Ok(())
}

/// `http.request@1.0.0`: egress-checked REST request.
pub struct HttpRequestConnector {
    desc: Descriptor,
    config: Arc<ConnectorsConfig>,
    limiter: RateLimiter,
}

impl Operation for HttpRequestConnector {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let config = self.config.clone();
        let limiter = self.limiter.clone();
        Box::pin(async move {
            let conn_name = input
                .get("connector")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "missing_connector",
                        "`connector` required",
                    )
                })?;
            let cfg = config.connectors.get(conn_name).ok_or_else(|| {
                StepError::new(
                    ErrorClass::MissingDependency,
                    "unknown_connector",
                    format!("connector `{conn_name}` not configured"),
                )
            })?;
            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
            limiter.check_and_record(conn_name, cfg.rate_limit_per_minute, now_ms)?;
            let base = cfg.endpoint.as_deref().unwrap_or("");
            let path = input.get("path").and_then(JsonValue::as_str).unwrap_or("");
            let url = if path.starts_with("http://") || path.starts_with("https://") {
                path.to_string()
            } else {
                format!("{}{}", base.trim_end_matches('/'), path)
            };
            check_egress(cfg, &url)?;
            let method = input
                .get("method")
                .and_then(JsonValue::as_str)
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let body = input.get("body").cloned();
            let secret = resolve_secret(cfg);
            let timeout = Duration::from_millis(cfg.timeout_ms.max(100));
            let idem_key = ctx.effect_key.clone();

            let (status, resp_body) = tokio::task::spawn_blocking(move || {
                let agent: ureq::Agent = ureq::Agent::config_builder()
                    .timeout_global(Some(timeout))
                    .max_redirects(0)
                    .http_status_as_error(false)
                    .build()
                    .into();
                let mut resp = match method.as_str() {
                    "POST" | "PUT" | "PATCH" => {
                        let mut req = match method.as_str() {
                            "PUT" => agent.put(&url),
                            "PATCH" => agent.patch(&url),
                            _ => agent.post(&url),
                        }
                        .header("idempotency-key", &idem_key);
                        if let Some(tok) = secret {
                            req = req.header("authorization", format!("Bearer {tok}"));
                        }
                        if let Some(b) = body {
                            req.header("content-type", "application/json").send_json(b)
                        } else {
                            req.send_empty()
                        }
                    }
                    "DELETE" => {
                        let mut req = agent.delete(&url).header("idempotency-key", &idem_key);
                        if let Some(tok) = secret {
                            req = req.header("authorization", format!("Bearer {tok}"));
                        }
                        req.call()
                    }
                    _ => {
                        let mut req = agent.get(&url).header("idempotency-key", &idem_key);
                        if let Some(tok) = secret {
                            req = req.header("authorization", format!("Bearer {tok}"));
                        }
                        req.call()
                    }
                }
                .map_err(|e| {
                    StepError::new(ErrorClass::Temporary, "http_transport", e.to_string())
                })?;
                let code = resp.status().as_u16();
                let text = resp.body_mut().read_to_string().unwrap_or_default();
                let parsed =
                    serde_json::from_str::<JsonValue>(&text).unwrap_or(JsonValue::String(text));
                Ok::<_, StepError>((code, parsed))
            })
            .await
            .map_err(|e| StepError::new(ErrorClass::Temporary, "join_error", e.to_string()))??;

            if status >= 500 || status == 429 {
                return Err(StepError::new(
                    ErrorClass::Temporary,
                    "http_upstream_error",
                    format!("connector `{conn_name}` returned HTTP {status}"),
                ));
            }
            if !(200..300).contains(&status) {
                return Err(StepError::new(
                    ErrorClass::InvalidInput,
                    "http_error",
                    format!("connector `{conn_name}` returned HTTP {status}"),
                ));
            }
            Ok(json!({ "status": status, "body": resp_body }))
        })
    }
}

/// `webhook.send@1.0.0`: HMAC-SHA256 signed outbound webhook.
pub struct WebhookSendConnector {
    desc: Descriptor,
    config: Arc<ConnectorsConfig>,
    limiter: RateLimiter,
}

impl Operation for WebhookSendConnector {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let config = self.config.clone();
        let limiter = self.limiter.clone();
        Box::pin(async move {
            let conn_name = input
                .get("connector")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "missing_connector",
                        "`connector` required",
                    )
                })?
                .to_string();
            let cfg = config.connectors.get(&conn_name).ok_or_else(|| {
                StepError::new(
                    ErrorClass::MissingDependency,
                    "unknown_connector",
                    format!("connector `{conn_name}` not configured"),
                )
            })?;
            let url = cfg.endpoint.clone().ok_or_else(|| {
                StepError::new(
                    ErrorClass::MissingDependency,
                    "missing_endpoint",
                    "webhook connector missing `endpoint`",
                )
            })?;
            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
            limiter.check_and_record(&conn_name, cfg.rate_limit_per_minute, now_ms)?;
            check_egress(cfg, &url)?;
            let payload = input.get("payload").cloned().unwrap_or(input);
            let body_bytes = serde_json::to_vec(&payload).map_err(|e| {
                StepError::new(ErrorClass::InvalidInput, "serialize", e.to_string())
            })?;
            let secret = resolve_secret(cfg).unwrap_or_default();
            let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
                .map_err(|e| StepError::new(ErrorClass::InvalidInput, "hmac_key", e.to_string()))?;
            let ts = now_ms / 1_000;
            mac.update(format!("{ts}.").as_bytes());
            mac.update(&body_bytes);
            let sig = hex::encode(mac.finalize().into_bytes());
            let sig_hdr = sig.clone();
            let timeout = Duration::from_millis(cfg.timeout_ms.max(100));
            let idem_key = ctx.effect_key.clone();

            let code = tokio::task::spawn_blocking(move || {
                let agent: ureq::Agent = ureq::Agent::config_builder()
                    .timeout_global(Some(timeout))
                    .max_redirects(0)
                    .http_status_as_error(false)
                    .build()
                    .into();
                let resp = agent
                    .post(&url)
                    .header("content-type", "application/json")
                    .header("x-falak-timestamp", ts.to_string())
                    .header("x-falak-signature", format!("sha256={sig_hdr}"))
                    .header("idempotency-key", &idem_key)
                    .send(&body_bytes[..])
                    .map_err(|e| {
                        StepError::new(
                            ErrorClass::UncertainOutcome,
                            "webhook_transport",
                            e.to_string(),
                        )
                    })?;
                Ok::<_, StepError>(resp.status().as_u16())
            })
            .await
            .map_err(|e| StepError::new(ErrorClass::Temporary, "join_error", e.to_string()))??;

            if !(200..300).contains(&code) {
                return Err(StepError::new(
                    ErrorClass::Temporary,
                    "webhook_http_error",
                    format!("webhook `{conn_name}` returned HTTP {code}"),
                ));
            }
            Ok(json!({ "delivered": true, "status": code, "signature": sig }))
        })
    }
}

/// `core.query@1.0.0`: policy-authorized read-only Core entity list query.
pub struct CoreQueryConnector {
    desc: Descriptor,
    ir: Arc<Ir>,
    driver: Arc<dyn NativeDriver>,
}

impl Operation for CoreQueryConnector {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let ir = self.ir.clone();
        let driver = self.driver.clone();
        Box::pin(async move {
            let entity_name = input
                .get("entity")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "missing_entity",
                        "`entity` required",
                    )
                })?;
            let entity = ir.entity(entity_name).ok_or_else(|| {
                StepError::new(
                    ErrorClass::InvalidInput,
                    "unknown_entity",
                    format!("entity `{entity_name}` not found"),
                )
            })?;
            let principal = Principal {
                subject: ctx.subject.clone(),
                tenant: if ctx.tenant.is_empty() {
                    None
                } else {
                    Some(ctx.tenant.clone())
                },
                roles: ctx.roles.clone(),
            };
            let access = authorize(entity, IrAction::Read, Some(&principal));
            if access.is_denied() {
                return Err(StepError::new(
                    ErrorClass::AccessDenied,
                    "policy_denied",
                    format!(
                        "principal `{}` lacks read access on `{entity_name}`",
                        ctx.subject
                    ),
                ));
            }
            let dialect = match driver.profile().name {
                "postgres" => Dialect::Postgres,
                "d1" => Dialect::D1,
                _ => Dialect::Sqlite,
            };
            let scope = Scope {
                tenant: principal.tenant.clone(),
                subject: Some(principal.subject.clone()),
            };
            let limit = input
                .get("limit")
                .and_then(JsonValue::as_u64)
                .unwrap_or(20)
                .clamp(1, 200) as u32;
            let req = SqlRequest {
                ir: &ir,
                entity,
                dialect,
                access: &access,
                scope: &scope,
            };
            let list_req = ListQuery {
                filters: vec![],
                sort: vec![],
                page_size: Some(limit),
                after: None,
            };
            let Some(plan) = plan_list(req, &list_req).map_err(|e| {
                StepError::new(
                    ErrorClass::InvalidInput,
                    "query_plan_error",
                    e.public_message(),
                )
            })?
            else {
                return Ok(json!({ "entity": entity_name, "count": 0, "rows": [] }));
            };
            let rctx = RequestContext {
                principal: Some(principal),
                request_id: ctx.effect_key.clone(),
            };
            let rows = driver.query(&rctx, plan.statement).await.map_err(|e| {
                StepError::new(ErrorClass::Temporary, "query_error", e.public_message())
            })?;
            let mut items = Vec::with_capacity(rows.rows.len());
            for row in rows.rows {
                let mut obj = serde_json::Map::new();
                for (col, val) in rows.columns.iter().zip(row) {
                    let jv = match val {
                        falak_contracts::driver::Value::Null => JsonValue::Null,
                        falak_contracts::driver::Value::Bool(b) => JsonValue::Bool(b),
                        falak_contracts::driver::Value::Int64(i) => JsonValue::from(i),
                        falak_contracts::driver::Value::Float64(f) => {
                            JsonValue::from(f.to_string())
                        }
                        falak_contracts::driver::Value::Text(s) => JsonValue::String(s),
                        falak_contracts::driver::Value::Bytes(b) => {
                            JsonValue::String(hex::encode(b))
                        }
                        falak_contracts::driver::Value::Uuid(u) => {
                            JsonValue::String(falak_core::values::format_uuid(&u))
                        }
                        falak_contracts::driver::Value::TimestampMicros(t) => JsonValue::from(t),
                    };
                    obj.insert(col.clone(), jv);
                }
                items.push(JsonValue::Object(obj));
            }
            Ok(json!({ "entity": entity_name, "count": items.len(), "rows": items }))
        })
    }
}

/// `storage.put@1.0.0`: store versioned content in `ArtifactBlobStore` + `FlowStore`.
pub struct StoragePutConnector {
    desc: Descriptor,
    store: Arc<dyn FlowStore>,
    blobs: Arc<dyn ArtifactBlobStore>,
}

impl Operation for StoragePutConnector {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        Box::pin(async move {
            let artifact_id = input
                .get("artifact_id")
                .and_then(JsonValue::as_str)
                .unwrap_or(&ctx.effect_key)
                .replace(':', "_");
            let filename = input
                .get("filename")
                .and_then(JsonValue::as_str)
                .unwrap_or("report.json")
                .to_string();
            let media_type = input
                .get("media_type")
                .and_then(JsonValue::as_str)
                .unwrap_or("application/json")
                .to_string();
            let content_bytes = match input.get("content") {
                Some(JsonValue::String(s)) => s.as_bytes().to_vec(),
                Some(other) => serde_json::to_vec_pretty(other).unwrap_or_default(),
                None => Vec::new(),
            };
            let version = input
                .get("version")
                .and_then(JsonValue::as_u64)
                .unwrap_or(1);
            let tenant_seg = if ctx.tenant.is_empty() {
                "shared"
            } else {
                &ctx.tenant
            };
            let key = format!("{tenant_seg}/{artifact_id}/v{version}");
            let sha = blobs
                .put_bytes(&key, &content_bytes)
                .map_err(|e| StepError::new(ErrorClass::Temporary, "storage_put_error", e))?;
            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
            store
                .record_artifact(&ArtifactMeta {
                    artifact_id: artifact_id.clone(),
                    app: ctx.app,
                    tenant: ctx.tenant,
                    version,
                    sha256: sha.clone(),
                    media_type,
                    size_bytes: content_bytes.len() as u64,
                    scan_status: "clean".into(),
                    storage_key: key.clone(),
                    filename,
                    created_at_ms: now_ms,
                })
                .await
                .map_err(|e| {
                    StepError::new(ErrorClass::Temporary, "artifact_meta_error", e.to_string())
                })?;
            Ok(json!({
                "artifact_id": artifact_id,
                "version": version,
                "sha256": sha,
                "storage_key": key,
                "size_bytes": content_bytes.len(),
            }))
        })
    }
}

/// `storage.get@1.0.0`: retrieve versioned artifact bytes/metadata from storage.
pub struct StorageGetConnector {
    desc: Descriptor,
    store: Arc<dyn FlowStore>,
    blobs: Arc<dyn ArtifactBlobStore>,
}

impl Operation for StorageGetConnector {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        Box::pin(async move {
            let artifact_id = input
                .get("artifact_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "missing_artifact_id",
                        "`artifact_id` required",
                    )
                })?;
            let version = input.get("version").and_then(JsonValue::as_u64);
            let meta = store
                .get_artifact(&ctx.app, &ctx.tenant, artifact_id, version)
                .await
                .map_err(|e| {
                    StepError::new(ErrorClass::Temporary, "artifact_meta_error", e.to_string())
                })?
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::MissingDependency,
                        "artifact_not_found",
                        "artifact not found",
                    )
                })?;
            let bytes = blobs.get_bytes(&meta.storage_key).map_err(|e| {
                StepError::new(ErrorClass::MissingDependency, "storage_get_error", e)
            })?;
            let content = String::from_utf8_lossy(&bytes).to_string();
            Ok(json!({
                "artifact_id": meta.artifact_id,
                "version": meta.version,
                "sha256": meta.sha256,
                "media_type": meta.media_type,
                "filename": meta.filename,
                "content": content,
            }))
        })
    }
}

/// `email.send@1.0.0`: sends email payload to configured HTTP email relay (or local sink).
pub struct EmailSendConnector {
    desc: Descriptor,
    config: Arc<ConnectorsConfig>,
    limiter: RateLimiter,
}

impl Operation for EmailSendConnector {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let config = self.config.clone();
        let limiter = self.limiter.clone();
        Box::pin(async move {
            let conn_name = input
                .get("connector")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "missing_connector",
                        "`connector` required",
                    )
                })?;
            let cfg = config.connectors.get(conn_name).ok_or_else(|| {
                StepError::new(
                    ErrorClass::MissingDependency,
                    "unknown_connector",
                    format!("connector `{conn_name}` not configured"),
                )
            })?;
            let url = cfg.endpoint.clone().ok_or_else(|| {
                StepError::new(
                    ErrorClass::MissingDependency,
                    "missing_endpoint",
                    "email connector missing `endpoint`",
                )
            })?;
            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
            limiter.check_and_record(conn_name, cfg.rate_limit_per_minute, now_ms)?;
            check_egress(cfg, &url)?;
            let to = input.get("to").cloned().unwrap_or(JsonValue::Null);
            let subject = input
                .get("subject")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let body = input.get("body").and_then(JsonValue::as_str).unwrap_or("");
            let payload = json!({
                "to": to,
                "subject": subject,
                "body": body,
                "idempotency_key": ctx.effect_key,
            });
            let secret = resolve_secret(cfg);
            let timeout = Duration::from_millis(cfg.timeout_ms.max(100));
            let code = tokio::task::spawn_blocking(move || {
                let agent: ureq::Agent = ureq::Agent::config_builder()
                    .timeout_global(Some(timeout))
                    .max_redirects(0)
                    .http_status_as_error(false)
                    .build()
                    .into();
                let mut req = agent.post(&url).header("content-type", "application/json");
                if let Some(tok) = secret {
                    req = req.header("authorization", format!("Bearer {tok}"));
                }
                let resp = req.send_json(payload).map_err(|e| {
                    StepError::new(
                        ErrorClass::UncertainOutcome,
                        "email_transport",
                        e.to_string(),
                    )
                })?;
                Ok::<_, StepError>(resp.status().as_u16())
            })
            .await
            .map_err(|e| StepError::new(ErrorClass::Temporary, "join_error", e.to_string()))??;
            if !(200..300).contains(&code) {
                return Err(StepError::new(
                    ErrorClass::Temporary,
                    "email_provider_error",
                    format!("email connector `{conn_name}` returned HTTP {code}"),
                ));
            }
            Ok(json!({ "sent": true, "status": code }))
        })
    }
}

/// `s3.object@1.0.0`: S3-compatible object GET/PUT via egress-checked HTTP.
pub struct S3ObjectConnector {
    desc: Descriptor,
    config: Arc<ConnectorsConfig>,
    limiter: RateLimiter,
}

impl Operation for S3ObjectConnector {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }

    fn run<'a>(&'a self, _ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let config = self.config.clone();
        let limiter = self.limiter.clone();
        Box::pin(async move {
            let conn_name = input
                .get("connector")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "missing_connector",
                        "`connector` required",
                    )
                })?;
            let cfg = config.connectors.get(conn_name).ok_or_else(|| {
                StepError::new(
                    ErrorClass::MissingDependency,
                    "unknown_connector",
                    format!("connector `{conn_name}` not configured"),
                )
            })?;
            let endpoint = cfg.endpoint.clone().ok_or_else(|| {
                StepError::new(
                    ErrorClass::MissingDependency,
                    "missing_endpoint",
                    "s3 connector missing `endpoint`",
                )
            })?;
            let key = input
                .get("key")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(ErrorClass::InvalidInput, "missing_key", "`key` required")
                })?;
            if key.contains("..") || key.starts_with('/') {
                return Err(StepError::new(
                    ErrorClass::InvalidInput,
                    "invalid_key",
                    "unsafe object key",
                ));
            }
            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
            limiter.check_and_record(conn_name, cfg.rate_limit_per_minute, now_ms)?;
            let url = format!("{}/{key}", endpoint.trim_end_matches('/'));
            check_egress(cfg, &url)?;
            let op = input
                .get("op")
                .and_then(JsonValue::as_str)
                .unwrap_or("get")
                .to_string();
            let content = input
                .get("content")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let timeout = Duration::from_millis(cfg.timeout_ms.max(100));
            let secret = resolve_secret(cfg);

            let (code, body) = tokio::task::spawn_blocking(move || {
                let agent: ureq::Agent = ureq::Agent::config_builder()
                    .timeout_global(Some(timeout))
                    .max_redirects(0)
                    .http_status_as_error(false)
                    .build()
                    .into();
                let mut resp = if op == "put" {
                    let mut req = agent.put(&url);
                    if let Some(tok) = secret {
                        req = req.header("authorization", format!("Bearer {tok}"));
                    }
                    req.send(content.as_bytes())
                } else {
                    let mut req = agent.get(&url);
                    if let Some(tok) = secret {
                        req = req.header("authorization", format!("Bearer {tok}"));
                    }
                    req.call()
                }
                .map_err(|e| {
                    StepError::new(ErrorClass::Temporary, "s3_transport", e.to_string())
                })?;
                let code = resp.status().as_u16();
                let text = resp.body_mut().read_to_string().unwrap_or_default();
                Ok::<_, StepError>((code, text))
            })
            .await
            .map_err(|e| StepError::new(ErrorClass::Temporary, "join_error", e.to_string()))??;
            if !(200..300).contains(&code) {
                return Err(StepError::new(
                    ErrorClass::Temporary,
                    "s3_error",
                    format!("s3 connector `{conn_name}` returned HTTP {code}"),
                ));
            }
            Ok(
                json!({ "status": code, "key": key, "body": body, "sha256": sha256_hex(body.as_bytes()) }),
            )
        })
    }
}

/// `mcp.call@1.0.0`: explicitly allow-listed MCP JSON-RPC 2.0 tool adapter.
pub struct McpCallConnector {
    desc: Descriptor,
    config: Arc<ConnectorsConfig>,
    limiter: RateLimiter,
}

impl Operation for McpCallConnector {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let config = self.config.clone();
        let limiter = self.limiter.clone();
        Box::pin(async move {
            let conn_name = input
                .get("connector")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "missing_connector",
                        "`connector` required",
                    )
                })?;
            let tool = input
                .get("tool")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(ErrorClass::InvalidInput, "missing_tool", "`tool` required")
                })?;
            let cfg = config.connectors.get(conn_name).ok_or_else(|| {
                StepError::new(
                    ErrorClass::MissingDependency,
                    "unknown_connector",
                    format!("connector `{conn_name}` not configured"),
                )
            })?;
            if !cfg.allowed_tools.iter().any(|t| t == tool) {
                return Err(StepError::new(
                    ErrorClass::AccessDenied,
                    "mcp_tool_denied",
                    format!("MCP tool `{tool}` is not allow-listed on connector `{conn_name}`"),
                ));
            }
            let url = cfg.endpoint.clone().ok_or_else(|| {
                StepError::new(
                    ErrorClass::MissingDependency,
                    "missing_endpoint",
                    "mcp connector missing `endpoint`",
                )
            })?;
            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
            limiter.check_and_record(conn_name, cfg.rate_limit_per_minute, now_ms)?;
            check_egress(cfg, &url)?;
            let arguments = input.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let rpc = json!({
                "jsonrpc": "2.0",
                "id": ctx.effect_key,
                "method": "tools/call",
                "params": {
                    "name": tool,
                    "arguments": arguments,
                }
            });
            let secret = resolve_secret(cfg);
            let timeout = Duration::from_millis(cfg.timeout_ms.max(100));
            let (code, body): (u16, JsonValue) = tokio::task::spawn_blocking(move || {
                let agent: ureq::Agent = ureq::Agent::config_builder()
                    .timeout_global(Some(timeout))
                    .max_redirects(0)
                    .http_status_as_error(false)
                    .build()
                    .into();
                let mut req = agent.post(&url).header("content-type", "application/json");
                if let Some(tok) = secret {
                    req = req.header("authorization", format!("Bearer {tok}"));
                }
                let mut resp = req.send_json(rpc).map_err(|e| {
                    StepError::new(ErrorClass::UncertainOutcome, "mcp_transport", e.to_string())
                })?;
                let status = resp.status().as_u16();
                let val: JsonValue = resp.body_mut().read_json().unwrap_or_else(|_| json!({}));
                Ok::<_, StepError>((status, val))
            })
            .await
            .map_err(|e| StepError::new(ErrorClass::Temporary, "join_error", e.to_string()))??;
            if !(200..300).contains(&code) {
                return Err(StepError::new(
                    ErrorClass::Temporary,
                    "mcp_http_error",
                    format!("MCP connector `{conn_name}` returned HTTP {code}"),
                ));
            }
            if let Some(err) = body.get("error") {
                return Err(StepError::new(
                    ErrorClass::InvalidInput,
                    "mcp_rpc_error",
                    err.to_string(),
                ));
            }
            Ok(body.get("result").cloned().unwrap_or(body))
        })
    }
}

/// Bounded fan-out operator backing `kind: map` steps (`flow.map@1.0.0`).
pub struct FlowMapOperation {
    desc: Descriptor,
    registry: Arc<RwLock<OperationRegistry>>,
}

impl FlowMapOperation {
    pub fn new(registry: Arc<RwLock<OperationRegistry>>) -> Self {
        Self {
            desc: Descriptor {
                name: "flow.map".into(),
                version: "1.0.0".into(),
                description: "Internal bounded fan-out map executor.".into(),
                capabilities: vec![],
                effect_class: falak_flow::EffectClass::Pure,
                classification: falak_flow::DataClassification::Internal,
                default_timeout_seconds: 60,
                max_timeout_seconds: 600,
                host_api: "1".into(),
                input_schema: json!({ "type": "object" }),
                output_schema: json!({ "type": "object" }),
                config_schema: json!({ "type": "object" }),
                required_permissions: vec![],
                default_retry: None,
                cost_unit: None,
                idempotent: true,
                examples: vec![],
            },
            registry,
        }
    }
}

impl Operation for FlowMapOperation {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let registry = self.registry.clone();
        Box::pin(async move {
            let items = input
                .get("items")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "map_items_not_array",
                        "`items` must be an array",
                    )
                })?;
            let max_items = input
                .get("max_items")
                .and_then(JsonValue::as_u64)
                .unwrap_or(MAX_MAP_ITEMS as u64)
                .min(MAX_MAP_ITEMS as u64) as usize;
            if items.len() > max_items {
                return Err(StepError::new(
                    ErrorClass::InvalidInput,
                    "map_limit_exceeded",
                    format!(
                        "map received {} items exceeding max_items ({max_items})",
                        items.len()
                    ),
                ));
            }
            let uses = input
                .get("uses")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "map_missing_uses",
                        "`uses` required",
                    )
                })?;
            let handler = registry
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(uses)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::MissingDependency,
                        "missing_operation",
                        format!("map target operation `{uses}` not registered"),
                    )
                })?;
            let base_with = input
                .get("with")
                .and_then(JsonValue::as_object)
                .cloned()
                .unwrap_or_default();

            let mut results = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let mut child_ctx = ctx.clone();
                child_ctx.effect_key = format!("{}:map{idx}", ctx.effect_key);
                let mut payload = base_with.clone();
                payload.insert("item".into(), item.clone());
                payload.insert("index".into(), json!(idx));
                let out = handler.run(child_ctx, JsonValue::Object(payload)).await?;
                results.push(out);
            }
            Ok(json!({ "count": results.len(), "results": results }))
        })
    }
}

/// Depth-bounded inline sub-workflow executor backing `kind: subflow` (`flow.subflow@1.0.0`).
pub struct FlowSubflowOperation {
    desc: Descriptor,
    store: Arc<dyn FlowStore>,
    registry: Arc<RwLock<OperationRegistry>>,
}

impl FlowSubflowOperation {
    pub fn new(store: Arc<dyn FlowStore>, registry: Arc<RwLock<OperationRegistry>>) -> Self {
        Self {
            desc: Descriptor {
                name: "flow.subflow".into(),
                version: "1.0.0".into(),
                description: "Internal bounded sub-workflow executor.".into(),
                capabilities: vec![],
                effect_class: falak_flow::EffectClass::Pure,
                classification: falak_flow::DataClassification::Internal,
                default_timeout_seconds: 60,
                max_timeout_seconds: 600,
                host_api: "1".into(),
                input_schema: json!({ "type": "object" }),
                output_schema: json!({ "type": "object" }),
                config_schema: json!({ "type": "object" }),
                required_permissions: vec![],
                default_retry: None,
                cost_unit: None,
                idempotent: true,
                examples: vec![],
            },
            store,
            registry,
        }
    }
}

impl Operation for FlowSubflowOperation {
    fn descriptor(&self) -> &Descriptor {
        &self.desc
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        let store = self.store.clone();
        let registry = self.registry.clone();
        Box::pin(async move {
            let depth = input
                .pointer("/input/_subflow_depth")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as u32;
            if depth >= MAX_SUBFLOW_DEPTH {
                return Err(StepError::new(
                    ErrorClass::InvalidInput,
                    "subflow_depth_exceeded",
                    format!(
                        "subflow depth {depth} exceeds MAX_SUBFLOW_DEPTH ({MAX_SUBFLOW_DEPTH})"
                    ),
                ));
            }
            let flow_name = input
                .get("flow")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "subflow_missing_name",
                        "`flow` required",
                    )
                })?;
            let plan = store
                .latest_deployment(&ctx.app, flow_name)
                .await
                .map_err(|e| StepError::new(ErrorClass::Temporary, "store_error", e.to_string()))?
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::MissingDependency,
                        "subflow_not_found",
                        format!("subflow `{flow_name}` not deployed"),
                    )
                })?;
            let mut sub_input = input.get("input").cloned().unwrap_or_else(|| json!({}));
            if let Some(obj) = sub_input.as_object_mut() {
                obj.insert("_subflow_depth".into(), json!(depth + 1));
            }
            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;
            let mut state = RunState::new(
                &plan,
                format!("{}:sub:{}", ctx.run_id, ctx.step_id),
                sub_input,
                ctx.input_revision,
            );
            state.initiator = Some(ctx.subject.clone());
            apply(&plan, &mut state, Event::Start, now_ms).map_err(|e| {
                StepError::new(
                    ErrorClass::InvalidInput,
                    "subflow_start_error",
                    e.to_string(),
                )
            })?;

            for _ in 0..100 {
                let ready: Vec<String> = state
                    .steps
                    .iter()
                    .filter(|(_, s)| s.status == StepStatus::Ready)
                    .map(|(id, _)| id.clone())
                    .collect();
                if ready.is_empty() {
                    break;
                }
                for step_id in ready {
                    let cmds = apply(
                        &plan,
                        &mut state,
                        Event::Claim {
                            step_id: step_id.clone(),
                            worker_id: "subflow".into(),
                            lease_ms: 30_000,
                        },
                        now_ms,
                    )
                    .map_err(|e| {
                        StepError::new(ErrorClass::InvalidInput, "subflow_claim", e.to_string())
                    })?;
                    for cmd in cmds {
                        if let TransitionCommand::DispatchAction {
                            step_id,
                            uses,
                            input,
                            fencing_token,
                            ..
                        } = cmd
                        {
                            let handler = registry
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&uses)
                                .ok_or_else(|| {
                                    StepError::new(
                                        ErrorClass::MissingDependency,
                                        "missing_operation",
                                        format!("subflow operation `{uses}` not registered"),
                                    )
                                })?;
                            let mut sub_ctx = ctx.clone();
                            sub_ctx.run_id = state.run_id.clone();
                            sub_ctx.step_id = step_id.clone();
                            sub_ctx.effect_key = format!("{}:sub:{step_id}", ctx.effect_key);
                            let out = handler.run(sub_ctx, input).await?;
                            apply(
                                &plan,
                                &mut state,
                                Event::Complete {
                                    step_id,
                                    fencing_token,
                                    output: out,
                                },
                                now_ms,
                            )
                            .map_err(|e| {
                                StepError::new(
                                    ErrorClass::InvalidInput,
                                    "subflow_complete",
                                    e.to_string(),
                                )
                            })?;
                        }
                    }
                }
            }
            if state.status != RunStatus::Succeeded {
                return Err(StepError::new(
                    ErrorClass::InvalidInput,
                    "subflow_incomplete",
                    format!("subflow `{flow_name}` ended in status {:?}", state.status),
                ));
            }
            Ok(json!({
                "flow": flow_name,
                "status": state.status,
                "outcome": state.outcome,
            }))
        })
    }
}
