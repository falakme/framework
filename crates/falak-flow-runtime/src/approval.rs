//! Approval task views and decision validation helpers.

use falak_flow::transition::{WaitDecision, WaitStatus};
use serde::{Deserialize, Serialize};

/// Pending approval task returned to an authorised reviewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTask {
    pub wait_id: String,
    pub run_id: String,
    pub flow_name: String,
    pub flow_revision: u32,
    pub step_id: String,
    pub role: String,
    pub subject_digest: String,
    pub subject_revision: u64,
    pub subject: serde_json::Value,
    pub deadline_ms: i64,
    pub status: WaitStatus,
}

/// Payload submitted to `POST /flow/v1/tasks/{id}/decisions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRequest {
    pub decision: WaitDecision,
    pub expected_subject_digest: String,
    pub expected_revision: u64,
    pub request_key: String,
}

/// Result of resolving a pending approval task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionResult {
    pub wait_id: String,
    pub run_id: String,
    pub status: WaitStatus,
    pub actor: String,
    pub duplicate: bool,
}

/// Strict role check: caller must hold the exact required role named on the wait.
pub fn caller_has_role(caller_roles: &[String], required_role: &str) -> bool {
    if required_role.is_empty() {
        return false;
    }
    caller_roles.iter().any(|r| r == required_role)
}
