//! Operation catalog and built-in descriptors for Falak Flow v1 preview.

use std::collections::BTreeMap;

use serde_json::json;

use crate::plan::{DataClassification, Descriptor, EffectClass, HOST_API_VERSION, RetryPolicy};

/// Registry of versioned Flow operation descriptors (`name@MAJOR.MINOR.PATCH`).
#[derive(Debug, Clone, Default)]
pub struct OperationCatalog {
    operations: BTreeMap<String, Descriptor>,
}

impl OperationCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a catalog populated with the v1 preview built-in operations.
    pub fn with_builtins() -> Self {
        let mut catalog = Self::new();
        for desc in builtins() {
            catalog
                .register(desc)
                .expect("built-in operation descriptor must be valid and unique");
        }
        catalog
    }

    /// Register an operation descriptor. Rejects invalid names/versions and duplicates.
    pub fn register(&mut self, desc: Descriptor) -> Result<(), String> {
        if !is_operation_name(&desc.name) {
            return Err(format!(
                "invalid operation name `{}`: use dot-separated lowercase identifiers",
                desc.name
            ));
        }
        if !is_semver(&desc.version) {
            return Err(format!(
                "invalid operation version `{}`: expected MAJOR.MINOR.PATCH",
                desc.version
            ));
        }
        if desc.default_timeout_seconds == 0 || desc.max_timeout_seconds == 0 {
            return Err(format!(
                "operation `{}@{}` must declare positive timeout bounds",
                desc.name, desc.version
            ));
        }
        if desc.default_timeout_seconds > desc.max_timeout_seconds {
            return Err(format!(
                "operation `{}@{}` default timeout ({}) exceeds max timeout ({})",
                desc.name, desc.version, desc.default_timeout_seconds, desc.max_timeout_seconds
            ));
        }
        let id = desc.id();
        if self.operations.contains_key(&id) {
            return Err(format!("duplicate operation registration `{id}`"));
        }
        self.operations.insert(id, desc);
        Ok(())
    }

    /// Look up an operation by exact `name@version`.
    pub fn get(&self, id: &str) -> Option<&Descriptor> {
        self.operations.get(id)
    }

    /// Return all registered descriptors sorted by `name@version`.
    pub fn list(&self) -> Vec<&Descriptor> {
        self.operations.values().collect()
    }

    /// Return all registered operation IDs sorted lexicographically.
    pub fn ids(&self) -> Vec<&str> {
        self.operations.keys().map(String::as_str).collect()
    }
}

/// Returns `true` if `s` is one or more dot-separated `^[a-z][a-z0-9_]{0,62}$` segments.
pub fn is_operation_name(s: &str) -> bool {
    !s.is_empty() && s.split('.').all(falak_core::reader::is_name)
}

/// Returns `true` if `s` matches `MAJOR.MINOR.PATCH` with ASCII digits.
pub fn is_semver(s: &str) -> bool {
    let mut parts = s.split('.');
    let Some(a) = parts.next() else {
        return false;
    };
    let Some(b) = parts.next() else {
        return false;
    };
    let Some(c) = parts.next() else {
        return false;
    };
    parts.next().is_none()
        && [a, b, c]
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Built-in descriptors for Falak Flow v1 preview.
pub fn builtins() -> Vec<Descriptor> {
    vec![
        Descriptor {
            name: "ai.classify".into(),
            version: "1.0.0".into(),
            description: "Classify an authorised record using a named model binding.".into(),
            capabilities: vec!["model.infer".into()],
            effect_class: EffectClass::ReadOrInference,
            classification: DataClassification::Confidential,
            default_timeout_seconds: 30,
            max_timeout_seconds: 300,
            host_api: HOST_API_VERSION.into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "binding": { "type": "string" }
                },
                "required": ["binding"],
                "additionalProperties": true
            }),
            output_schema: json!({
                "type": "object",
                "properties": {
                    "category": { "type": "string" },
                    "confidence_bps": { "type": "integer", "minimum": 0, "maximum": 10000 },
                    "source_revision": { "type": "integer" }
                },
                "required": ["category"]
            }),
            config_schema: json!({
                "type": "object",
                "properties": {
                    "provider": { "type": "string" },
                    "model": { "type": "string" }
                }
            }),
            required_permissions: vec!["model.infer".into()],
            default_retry: Some(RetryPolicy::default()),
            cost_unit: Some("microcents".into()),
            idempotent: true,
            examples: vec![json!({ "binding": "ticket_labels" })],
        },
        Descriptor {
            name: "core.command".into(),
            version: "1.0.0".into(),
            description: "Invoke a compiled Falak Core command under caller policy.".into(),
            capabilities: vec!["core.command".into()],
            effect_class: EffectClass::IdempotentWrite,
            classification: DataClassification::Internal,
            default_timeout_seconds: 15,
            max_timeout_seconds: 120,
            host_api: HOST_API_VERSION.into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string" }
                },
                "required": ["command"],
                "additionalProperties": true
            }),
            output_schema: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string" },
                    "applied": { "type": "boolean" }
                },
                "required": ["command", "applied"]
            }),
            config_schema: json!({
                "type": "object",
                "additionalProperties": false
            }),
            required_permissions: vec!["core.command".into()],
            default_retry: Some(RetryPolicy::default()),
            cost_unit: None,
            idempotent: true,
            examples: vec![json!({ "command": "record_category", "category": "billing" })],
        },
        Descriptor {
            name: "documents.extract".into(),
            version: "1.0.0".into(),
            description: "Extract structured evidence from an immutable document artifact.".into(),
            capabilities: vec!["office.compute".into(), "storage.read".into()],
            effect_class: EffectClass::ReadOrInference,
            classification: DataClassification::Restricted,
            default_timeout_seconds: 120,
            max_timeout_seconds: 1800,
            host_api: HOST_API_VERSION.into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "artifact_id": { "type": "string" },
                    "job": { "type": "string" }
                },
                "additionalProperties": true
            }),
            output_schema: json!({
                "type": "object",
                "properties": {
                    "artifact_id": { "type": "string" },
                    "pages": { "type": "integer", "minimum": 0 },
                    "spans": { "type": "array" }
                },
                "required": ["spans"]
            }),
            config_schema: json!({
                "type": "object",
                "properties": {
                    "image_digest": { "type": "string" }
                }
            }),
            required_permissions: vec!["storage.read".into()],
            default_retry: Some(RetryPolicy {
                max_attempts: 2,
                initial_backoff_ms: 2_000,
                max_backoff_ms: 30_000,
            }),
            cost_unit: None,
            idempotent: true,
            examples: vec![json!({ "artifact_id": "doc-001" })],
        },
        ai_op_descriptor(
            "ai.extract",
            "Extract structured fields from text or document spans using a named model binding.",
            json!({
                "type": "object",
                "properties": { "binding": { "type": "string" }, "content": {} },
                "required": ["binding"],
                "additionalProperties": true
            }),
            json!({ "type": "object" }),
        ),
        ai_op_descriptor(
            "ai.generate",
            "Generate structured text or a proposed response using a named model binding.",
            json!({
                "type": "object",
                "properties": { "binding": { "type": "string" }, "prompt": { "type": "string" } },
                "required": ["binding"],
                "additionalProperties": true
            }),
            json!({ "type": "object" }),
        ),
        ai_op_descriptor(
            "ai.summarize",
            "Summarize text or records into a structured JSON summary via a named model binding.",
            json!({
                "type": "object",
                "properties": { "binding": { "type": "string" }, "content": {} },
                "required": ["binding"],
                "additionalProperties": true
            }),
            json!({ "type": "object" }),
        ),
        ai_op_descriptor(
            "ai.embed",
            "Compute vector embeddings for input text via a named model binding.",
            json!({
                "type": "object",
                "properties": { "binding": { "type": "string" }, "text": { "type": "string" } },
                "required": ["binding"],
                "additionalProperties": true
            }),
            json!({ "type": "object" }),
        ),
        ai_op_descriptor(
            "ai.compare",
            "Compare multiple candidates or documents using a named model binding.",
            json!({
                "type": "object",
                "properties": { "binding": { "type": "string" }, "items": { "type": "array" } },
                "required": ["binding"],
                "additionalProperties": true
            }),
            json!({ "type": "object" }),
        ),
        ai_op_descriptor(
            "ai.route",
            "Select a destination queue, team, or workflow branch using a named model binding.",
            json!({
                "type": "object",
                "properties": { "binding": { "type": "string" }, "input": {} },
                "required": ["binding"],
                "additionalProperties": true
            }),
            json!({ "type": "object" }),
        ),
        ai_op_descriptor(
            "ai.validate",
            "Validate content or extracted facts against rules using a named model binding.",
            json!({
                "type": "object",
                "properties": { "binding": { "type": "string" }, "input": {} },
                "required": ["binding"],
                "additionalProperties": true
            }),
            json!({ "type": "object" }),
        ),
        Descriptor {
            name: "office.compute".into(),
            version: "1.0.0".into(),
            description: "Delegate an idempotent compute job to Falak Office Compute v2.".into(),
            capabilities: vec!["office.compute".into()],
            effect_class: EffectClass::IdempotentWrite,
            classification: DataClassification::Restricted,
            default_timeout_seconds: 120,
            max_timeout_seconds: 3600,
            host_api: HOST_API_VERSION.into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "job": { "type": "object" },
                    "payload": { "type": "object" },
                    "poll_timeout_ms": { "type": "integer", "minimum": 100 },
                    "poll_interval_ms": { "type": "integer", "minimum": 20 }
                },
                "required": ["job", "payload"],
                "additionalProperties": true
            }),
            output_schema: json!({
                "type": "object",
                "properties": {
                    "job_id": { "type": "string" },
                    "status": { "type": "string" },
                    "result": {}
                },
                "required": ["job_id", "status"]
            }),
            config_schema: json!({ "type": "object" }),
            required_permissions: vec!["office.compute".into()],
            default_retry: Some(RetryPolicy {
                max_attempts: 3,
                initial_backoff_ms: 1_000,
                max_backoff_ms: 30_000,
            }),
            cost_unit: None,
            idempotent: true,
            examples: vec![json!({
                "job": { "name": "extract_bid", "image": "ghcr.io/falakme/extract:1", "command": ["extract"] },
                "payload": { "artifact_id": "doc-001" }
            })],
        },
        connector_descriptor(
            "http.request",
            "Send an egress-checked HTTP REST request via a configured connector.",
            vec!["net.http".into()],
            EffectClass::NonIdempotentWrite,
            false,
        ),
        connector_descriptor(
            "webhook.send",
            "Send an HMAC-SHA256 signed outbound webhook with idempotency headers.",
            vec!["net.http".into()],
            EffectClass::IdempotentWrite,
            true,
        ),
        connector_descriptor(
            "core.query",
            "Execute a policy-authorized read-only query against a Falak Core entity.",
            vec!["core.read".into()],
            EffectClass::ReadOrInference,
            true,
        ),
        connector_descriptor(
            "storage.put",
            "Store a versioned artifact in Falak object storage and record its SHA-256 metadata.",
            vec!["storage.write".into()],
            EffectClass::IdempotentWrite,
            true,
        ),
        connector_descriptor(
            "storage.get",
            "Retrieve an artifact blob and metadata from Falak object storage.",
            vec!["storage.read".into()],
            EffectClass::ReadOrInference,
            true,
        ),
        connector_descriptor(
            "email.send",
            "Send a transactional email via a configured HTTP email provider or local sink.",
            vec!["net.email".into()],
            EffectClass::NonIdempotentWrite,
            false,
        ),
        connector_descriptor(
            "s3.object",
            "Read or write an object on an S3-compatible endpoint with SigV4 signing.",
            vec!["storage.s3".into()],
            EffectClass::IdempotentWrite,
            true,
        ),
        connector_descriptor(
            "mcp.call",
            "Invoke an explicitly authorized MCP JSON-RPC 2.0 tool over egress-checked HTTP.",
            vec!["net.mcp".into()],
            EffectClass::NonIdempotentWrite,
            false,
        ),
    ]
}

fn connector_descriptor(
    name: &str,
    description: &str,
    capabilities: Vec<String>,
    effect_class: EffectClass,
    idempotent: bool,
) -> Descriptor {
    Descriptor {
        name: name.into(),
        version: "1.0.0".into(),
        description: description.into(),
        required_permissions: capabilities.clone(),
        capabilities,
        effect_class,
        classification: DataClassification::Internal,
        default_timeout_seconds: 30,
        max_timeout_seconds: 300,
        host_api: HOST_API_VERSION.into(),
        input_schema: json!({ "type": "object", "additionalProperties": true }),
        output_schema: json!({ "type": "object" }),
        config_schema: json!({ "type": "object" }),
        default_retry: if idempotent {
            Some(RetryPolicy::default())
        } else {
            None
        },
        cost_unit: None,
        idempotent,
        examples: vec![],
    }
}

fn ai_op_descriptor(
    name: &str,
    description: &str,
    input_schema: serde_json::Value,
    output_schema: serde_json::Value,
) -> Descriptor {
    Descriptor {
        name: name.into(),
        version: "1.0.0".into(),
        description: description.into(),
        capabilities: vec!["model.infer".into()],
        effect_class: EffectClass::ReadOrInference,
        classification: DataClassification::Confidential,
        default_timeout_seconds: 30,
        max_timeout_seconds: 300,
        host_api: HOST_API_VERSION.into(),
        input_schema,
        output_schema,
        config_schema: json!({
            "type": "object",
            "properties": {
                "provider": { "type": "string" },
                "model": { "type": "string" }
            }
        }),
        required_permissions: vec!["model.infer".into()],
        default_retry: Some(RetryPolicy::default()),
        cost_unit: Some("microcents".into()),
        idempotent: true,
        examples: vec![json!({ "binding": "default" })],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_register_cleanly_and_reject_duplicates() {
        let mut catalog = OperationCatalog::with_builtins();
        assert!(catalog.get("ai.classify@1.0.0").is_some());
        assert!(catalog.get("core.command@1.0.0").is_some());
        assert!(catalog.get("documents.extract@1.0.0").is_some());
        let dup = builtins().into_iter().next().unwrap();
        assert!(catalog.register(dup).is_err());
    }
}
