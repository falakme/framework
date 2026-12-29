//! Canonical, serializable Flow plan types and deterministic hashing.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Current Flow format version.
pub const FLOW_VERSION: u32 = 1;

/// Default maximum size of step output metadata stored inline (256 KiB).
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;

/// Compatible host API version advertised by built-in descriptors.
pub const HOST_API_VERSION: &str = "1";

/// Side-effect classification governing retry and crash recovery rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectClass {
    /// Deterministic computation with no external effects.
    Pure,
    /// Read-only call or metered inference whose output may be reused once committed.
    ReadOrInference,
    /// Write protected by a stable idempotency or business uniqueness key.
    IdempotentWrite,
    /// Write without remote deduplication; uncertain outcomes require reconciliation.
    NonIdempotentWrite,
}

/// Sensitivity classification for inputs, outputs and logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClassification {
    Public,
    Internal,
    Confidential,
    Restricted,
}

/// Static contract describing a registered Flow operation (`name@version`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Descriptor {
    pub name: String,
    pub version: String,
    pub description: String,
    pub capabilities: Vec<String>,
    pub effect_class: EffectClass,
    pub classification: DataClassification,
    pub default_timeout_seconds: u32,
    pub max_timeout_seconds: u32,
    pub host_api: String,
    pub input_schema: serde_json::Value,
    pub output_schema: serde_json::Value,
    pub config_schema: serde_json::Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_retry: Option<RetryPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_unit: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub idempotent: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<serde_json::Value>,
}

impl Descriptor {
    /// Canonical pinned operation identifier (`name@version`).
    pub fn id(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }

    /// Lowercase hex SHA-256 of the operation's canonical schemas.
    pub fn schema_hash(&self) -> String {
        let payload = serde_json::json!({
            "input_schema": canonicalize_json(&self.input_schema),
            "output_schema": canonicalize_json(&self.output_schema),
            "config_schema": canonicalize_json(&self.config_schema),
        });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        sha256_hex(&bytes)
    }
}

/// Retry policy for an action step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff_ms: 1_000,
            max_backoff_ms: 30_000,
        }
    }
}

impl RetryPolicy {
    /// Deterministic exponential backoff delay (ms) for a 1-based failed attempt number.
    pub fn backoff_ms(&self, attempt: u32) -> u64 {
        let shift = attempt.saturating_sub(1).min(31);
        let factor = 1_u64 << shift;
        self.initial_backoff_ms
            .saturating_mul(factor)
            .min(self.max_backoff_ms)
    }
}

/// Hard ceilings enforced by the Flow compiler and runtime.
pub const MAX_STEPS: usize = 200;
pub const MAX_MAP_ITEMS: u32 = 1_000;
pub const MAX_SUBFLOW_DEPTH: u32 = 5;

/// What starts a flow run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Trigger {
    Manual {
        input: String,
    },
    Event {
        event: String,
    },
    Schedule {
        cron: String,
    },
    Webhook {
        binding: String,
    },
    DocumentArrival {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        media_types: Vec<String>,
    },
    FlowCompleted {
        flow: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outcome: Option<String>,
    },
}

/// Explicit routes out of a human approval step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRoutes {
    pub approved: String,
    pub rejected: String,
    pub expired: String,
}

/// One branch of a `switch` step supporting equality and relational predicates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchCase {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    pub equals: serde_json::Value,
    pub next: String,
}

/// Declarative list filter specification for a `transform` step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterSpec {
    pub source: String,
    pub field: String,
    pub op: String,
    pub value: serde_json::Value,
}

/// Declarative integer aggregation specification for a `transform` step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregateSpec {
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Supported: `count`, `sum`, `min`, `max`.
    pub op: String,
}

/// Kind-specific fields for a step in a compiled [`FlowPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StepKind {
    Action {
        uses: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        with: BTreeMap<String, serde_json::Value>,
        next: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry: Option<RetryPolicy>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_seconds: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_error: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        compensate: Option<String>,
    },
    Approval {
        subject: String,
        role: String,
        timeout_seconds: u32,
        routes: ApprovalRoutes,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allow_self_approval: Option<bool>,
    },
    Switch {
        value: String,
        cases: Vec<SwitchCase>,
        default: String,
    },
    Fork {
        branches: Vec<String>,
        join: String,
    },
    Join {
        branches: Vec<String>,
        next: String,
    },
    Wait {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        correlation_key: Option<String>,
        timeout_seconds: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_signal: Option<String>,
        on_timeout: String,
    },
    Delay {
        seconds: u32,
        next: String,
    },
    Transform {
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        map: BTreeMap<String, serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<FilterSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        aggregate: Option<AggregateSpec>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        set_vars: BTreeMap<String, serde_json::Value>,
        next: String,
    },
    Map {
        items: String,
        uses: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        with: BTreeMap<String, serde_json::Value>,
        max_items: u32,
        next: String,
    },
    Subflow {
        flow: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        input: BTreeMap<String, serde_json::Value>,
        next: String,
    },
    End {
        outcome: String,
    },
}

/// One named step in a compiled [`FlowPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowStep {
    pub id: String,
    #[serde(flatten)]
    pub kind: StepKind,
}

/// Pinned operation metadata embedded in a compiled [`FlowPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedOperation {
    pub id: String,
    pub effect_class: EffectClass,
    pub classification: DataClassification,
    pub capabilities: Vec<String>,
    pub schema_hash: String,
}

impl From<&Descriptor> for ResolvedOperation {
    fn from(d: &Descriptor) -> Self {
        let mut capabilities = d.capabilities.clone();
        capabilities.sort();
        capabilities.dedup();
        Self {
            id: d.id(),
            effect_class: d.effect_class,
            classification: d.classification,
            capabilities,
            schema_hash: d.schema_hash(),
        }
    }
}

/// Validated, canonical, content-hashed Flow plan produced by either YAML or the Rust builder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowPlan {
    pub flow_version: u32,
    pub name: String,
    pub revision: u32,
    pub trigger: Trigger,
    pub start: String,
    pub steps: BTreeMap<String, FlowStep>,
    pub operations: BTreeMap<String, ResolvedOperation>,
    pub core_ir_hash: String,
    pub content_hash: String,
}

impl FlowPlan {
    /// Compute the deterministic lowercase hex SHA-256 hash of this plan
    /// (with `content_hash` cleared to the empty string).
    pub fn compute_hash(&self) -> String {
        let mut copy = self.clone();
        copy.content_hash.clear();
        let value = serde_json::to_value(&copy).unwrap_or(serde_json::Value::Null);
        let canonical = canonicalize_json(&value);
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        sha256_hex(&bytes)
    }

    /// Return this plan rendered as deterministic pretty JSON.
    pub fn to_canonical_json_pretty(&self) -> String {
        let value = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        let canonical = canonicalize_json(&value);
        serde_json::to_string_pretty(&canonical).unwrap_or_default()
    }
}

/// Lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Recursively sort JSON object keys so serialization is stable across maps.
pub fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

/// Canonical JSON bytes of `value` with sorted object keys.
pub fn canonical_json_bytes(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&canonicalize_json(value)).unwrap_or_default()
}
