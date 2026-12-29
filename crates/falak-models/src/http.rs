//! Egress-checked HTTP model provider (OpenAI-compatible JSON chat completions).

use std::{
    io::Read,
    net::{IpAddr, ToSocketAddrs},
    time::Duration,
};

use falak_contracts::{Error, ErrorKind, Result as FalakResult};
use falak_egress::{Entry, Policy, Resolver, parse_url};
use serde_json::{Value as JsonValue, json};

use crate::provider::{
    InferenceRequest, InferenceResponse, ModelBinding, ModelError, ModelFuture, ModelProvider,
    UsageReport,
};

/// System DNS resolver implementing [`falak_egress::Resolver`].
struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str) -> FalakResult<Vec<IpAddr>> {
        let addrs = (host, 0_u16)
            .to_socket_addrs()
            .map_err(|_| Error::new(ErrorKind::Forbidden, "egress_dns", "DNS lookup failed."))?;
        Ok(addrs.map(|a| a.ip()).collect())
    }
}

/// Optional scoped policy allowing an explicitly reviewed private/local HTTP inference endpoint.
#[derive(Debug, Clone, Default)]
pub struct PrivateTransportPolicy {
    pub allowed_urls: Vec<String>,
}

/// Outbound HTTP model provider enforcing [`falak_egress::Policy`] on every call.
#[derive(Debug, Clone)]
pub struct HttpModelProvider {
    egress: Policy,
    private: PrivateTransportPolicy,
    api_key: Option<String>,
}

impl HttpModelProvider {
    /// Construct a provider that only permits hosts listed in `allow_hosts`.
    /// Private, loopback, link-local and metadata addresses remain blocked by default.
    pub fn new(allow_hosts: &[String], api_key: Option<String>) -> Result<Self, String> {
        let mut entries = Vec::with_capacity(allow_hosts.len());
        for host in allow_hosts {
            entries.push(Entry::parse(host).map_err(|e| {
                format!(
                    "invalid model allow-list host `{host}`: {}",
                    e.public_message()
                )
            })?);
        }
        Ok(Self {
            egress: Policy::new(entries),
            private: PrivateTransportPolicy::default(),
            api_key,
        })
    }

    /// Explicitly permit an exact reviewed private/local endpoint URL.
    pub fn with_private_transport(mut self, private: PrivateTransportPolicy) -> Self {
        self.private = private;
        self
    }

    /// Validate an endpoint URL before connecting.
    pub fn check_endpoint(&self, url: &str, binding: &ModelBinding) -> Result<(), ModelError> {
        let target = parse_url(url).map_err(|e| {
            ModelError::EgressDenied(format!("invalid URL: {}", e.public_message()))
        })?;
        if binding.allow_private_endpoint && self.private.allowed_urls.iter().any(|u| u == url) {
            return Ok(());
        }
        if !target.https {
            return Err(ModelError::EgressDenied(
                "non-HTTPS model endpoint rejected by egress policy".into(),
            ));
        }
        self.egress
            .check(url, &SystemResolver)
            .map(|_| ())
            .map_err(|e| ModelError::EgressDenied(e.public_message().to_string()))
    }
}

impl ModelProvider for HttpModelProvider {
    fn invoke<'a>(
        &'a self,
        binding: &'a ModelBinding,
        req: &'a InferenceRequest,
    ) -> ModelFuture<'a> {
        let endpoint = match &binding.endpoint {
            Some(url) => url.clone(),
            None => {
                return Box::pin(async {
                    Err(ModelError::MissingBinding(
                        "HTTP model binding has no endpoint URL".into(),
                    ))
                });
            }
        };
        if let Err(e) = self.check_endpoint(&endpoint, binding) {
            return Box::pin(async move { Err(e) });
        }

        let api_key = self.api_key.clone();
        let timeout_ms = binding.timeout_ms.unwrap_or(req.timeout_ms).max(1_000);
        let max_response_bytes = binding.max_response_bytes.unwrap_or(262_144).max(1_024);
        let max_out = req.max_output_tokens.min(binding.max_output_tokens);
        let model_name = binding.model.clone();
        let in_price = binding.input_price_microcents_per_1k;
        let out_price = binding.output_price_microcents_per_1k;
        let body = json!({
            "model": model_name,
            "response_format": { "type": "json_object" },
            "max_tokens": max_out,
            "messages": [
                { "role": "system", "content": req.system_prompt },
                { "role": "user", "content": req.input.to_string() },
            ]
        });

        Box::pin(async move {
            let handle = tokio::task::spawn_blocking(move || {
                let agent: ureq::Agent = ureq::Agent::config_builder()
                    .timeout_global(Some(Duration::from_millis(timeout_ms)))
                    .max_redirects(0)
                    .http_status_as_error(false)
                    .build()
                    .into();
                let mut builder = agent
                    .post(&endpoint)
                    .header("content-type", "application/json");
                if let Some(key) = api_key {
                    builder = builder.header("authorization", format!("Bearer {key}"));
                }
                let mut resp = builder.send_json(body).map_err(|e| {
                    // Timeout or connection drop after sending may have been billed/accepted.
                    ModelError::Uncertain(format!("model HTTP transport error: {e}"))
                })?;
                let status = resp.status().as_u16();
                let req_id = resp
                    .headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                if status == 429 || status >= 500 {
                    return Err(ModelError::Temporary(format!(
                        "provider returned HTTP {status}"
                    )));
                }
                if !(200..300).contains(&status) {
                    return Err(ModelError::PolicyDenied(format!(
                        "provider rejected request with HTTP {status}"
                    )));
                }
                let mut bytes = Vec::new();
                resp.body_mut()
                    .as_reader()
                    .take((max_response_bytes as u64).saturating_add(1))
                    .read_to_end(&mut bytes)
                    .map_err(|e| ModelError::InvalidOutput(format!("failed reading body: {e}")))?;
                if bytes.len() > max_response_bytes {
                    return Err(ModelError::InvalidOutput(format!(
                        "model response exceeded max_response_bytes ({max_response_bytes})"
                    )));
                }
                let raw: JsonValue = serde_json::from_slice(&bytes)
                    .map_err(|e| ModelError::InvalidOutput(format!("invalid JSON body: {e}")))?;

                let content_str = raw
                    .pointer("/choices/0/message/content")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| {
                        ModelError::InvalidOutput("missing choices[0].message.content".into())
                    })?;
                let output: JsonValue = serde_json::from_str(content_str).map_err(|e| {
                    ModelError::InvalidOutput(format!("model content is not valid JSON: {e}"))
                })?;

                let prompt_tokens = raw
                    .pointer("/usage/prompt_tokens")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0) as u32;
                let completion_tokens = raw
                    .pointer("/usage/completion_tokens")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0) as u32;
                let cost_estimated = raw.get("usage").is_none();
                let actual_cost = (u64::from(prompt_tokens)
                    .saturating_mul(in_price)
                    .div_ceil(1_000))
                .saturating_add(
                    u64::from(completion_tokens)
                        .saturating_mul(out_price)
                        .div_ceil(1_000),
                );
                let actual_model = raw
                    .get("model")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(&model_name)
                    .to_string();
                let provider_request_id = req_id.or_else(|| {
                    raw.get("id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string)
                });
                Ok(InferenceResponse {
                    output,
                    usage: UsageReport {
                        prompt_tokens,
                        completion_tokens,
                        estimated_cost_microcents: actual_cost,
                        cost_estimated,
                        actual_model,
                        provider_request_id,
                    },
                })
            });
            handle
                .await
                .map_err(|e| ModelError::Temporary(format!("model task join error: {e}")))?
        })
    }
}
