//! Logical effect keys, durable external effect records and operator reconciliation types.

use serde::{Deserialize, Serialize};

/// Status of an external effect intent recorded before invoking a remote or Core mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectStatus {
    Pending,
    Dispatched,
    Succeeded,
    Uncertain,
    Resolved,
}

impl EffectStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Dispatched => "dispatched",
            Self::Succeeded => "succeeded",
            Self::Uncertain => "uncertain",
            Self::Resolved => "resolved",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "dispatched" => Self::Dispatched,
            "succeeded" => Self::Succeeded,
            "uncertain" => Self::Uncertain,
            "resolved" => Self::Resolved,
            _ => Self::Pending,
        }
    }
}

/// Operator reconciliation outcome for an uncertain external effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationOutcome {
    ConfirmedSucceeded,
    ConfirmedNotApplied,
    Compensated,
}

/// Durable record of a logical effect (excludes attempt number so retries reuse the same key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectRecord {
    pub effect_id: String,
    pub logical_key: String,
    pub app: String,
    pub tenant: String,
    pub run_id: String,
    pub step_id: String,
    pub target: String,
    pub payload_json: String,
    #[serde(default)]
    pub payload_digest: String,
    pub status: EffectStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_receipt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Build a deterministic logical effect key that excludes attempt numbers.
pub fn logical_effect_key(
    app: &str,
    run_id: &str,
    step_id: &str,
    subject_revision: u64,
    action_index: u32,
) -> String {
    format!("{app}:{run_id}:{step_id}:r{subject_revision}:a{action_index}")
}
