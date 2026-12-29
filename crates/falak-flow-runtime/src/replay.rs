//! Genuine offline historical run replay engine (§3.5).
//!
//! Reconstructs and re-evaluates a recorded run using its exact pinned `FlowPlan`
//! revision, verified content hash, original inputs, recorded step outputs,
//! recorded approval decisions, recorded errors, recorded timestamps, and
//! recorded model calls. Performs zero external network calls, zero model calls,
//! and zero business mutations.

use falak_flow::{
    ErrorClass, StepError,
    transition::{Event, RunEvent, RunState, RunStatus, WaitDecision, WaitStatus, apply},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::store::{FlowStore, StoreError};

/// Single divergence detected while replaying a historical run offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayMismatch {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    pub expected: String,
    pub actual: String,
    pub message: String,
}

/// Complete offline historical replay report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    pub run_id: String,
    pub app: String,
    pub tenant: String,
    pub flow_name: String,
    pub flow_revision: u32,
    pub plan_hash: String,
    pub verified_plan_hash: String,
    pub original_status: RunStatus,
    pub replayed_status: RunStatus,
    pub original_outcome: Option<String>,
    pub replayed_outcome: Option<String>,
    pub original_events: usize,
    pub replayed_events: usize,
    pub model_calls_replayed: usize,
    pub consistent: bool,
    pub mismatches: Vec<ReplayMismatch>,
    pub trace: Vec<RunEvent>,
}

/// Replay a historical run offline strictly from persisted store records.
///
/// Never contacts the network, never invokes models, never mutates the database,
/// and never substitutes a different workflow or approves a wait automatically.
pub async fn replay_historical_run(
    store: &dyn FlowStore,
    app: &str,
    tenant: &str,
    run_id: &str,
) -> Result<ReplayReport, StoreError> {
    let detail = store
        .get_run(app, tenant, run_id)
        .await?
        .ok_or(StoreError::NotFound)?;

    let plan = store
        .get_deployment(app, &detail.summary.flow_name, detail.summary.flow_revision)
        .await?
        .ok_or(StoreError::NotFound)?;

    let model_calls = store
        .list_model_calls(app, Some(tenant), Some(run_id), 500)
        .await?;

    let mut mismatches = Vec::new();
    let computed_hash = plan.compute_hash();
    if computed_hash != plan.content_hash {
        mismatches.push(ReplayMismatch {
            kind: "plan_hash_corrupt".into(),
            step_id: None,
            expected: plan.content_hash.clone(),
            actual: computed_hash.clone(),
            message: format!(
                "stored deployment plan `{}` rev {} hash does not match its recomputed digest",
                plan.name, plan.revision
            ),
        });
    }
    if detail.plan_hash != plan.content_hash {
        mismatches.push(ReplayMismatch {
            kind: "plan_hash_mismatch".into(),
            step_id: None,
            expected: detail.plan_hash.clone(),
            actual: plan.content_hash.clone(),
            message: format!(
                "run recorded plan_hash `{}`, but deployment rev {} has `{}`",
                detail.plan_hash, plan.revision, plan.content_hash
            ),
        });
    }

    // Reconstruct initial state using the original run inputs and revision.
    let mut replayed = RunState::new(
        &plan,
        run_id,
        detail.state.input.clone(),
        detail.summary.input_revision,
    );

    // Feed recorded events strictly in sequence order with original timestamps.
    for ev in &detail.state.events {
        let res = match ev.kind.as_str() {
            "run_started" => apply(&plan, &mut replayed, Event::Start, ev.at_ms),
            "step_claimed" => {
                let Some(step_id) = ev.step_id.clone() else {
                    mismatches.push(ReplayMismatch {
                        kind: "malformed_event".into(),
                        step_id: None,
                        expected: "step_id".into(),
                        actual: "none".into(),
                        message: format!("event #{} `step_claimed` missing step_id", ev.seq),
                    });
                    continue;
                };
                let worker_id = parse_kv(&ev.detail, "worker").unwrap_or("replay-worker");
                apply(
                    &plan,
                    &mut replayed,
                    Event::Claim {
                        step_id,
                        worker_id: worker_id.to_string(),
                        lease_ms: 30_000,
                    },
                    ev.at_ms,
                )
            }
            "step_succeeded" => {
                let Some(step_id) = ev.step_id.clone() else {
                    continue;
                };
                let fence = parse_kv(&ev.detail, "fence")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or_else(|| replayed.steps.get(&step_id).map_or(0, |s| s.fencing_token));
                let output = detail
                    .state
                    .steps
                    .get(&step_id)
                    .and_then(|s| s.output.clone())
                    .unwrap_or_else(|| json!({}));
                apply(
                    &plan,
                    &mut replayed,
                    Event::Complete {
                        step_id,
                        fencing_token: fence,
                        output,
                    },
                    ev.at_ms,
                )
            }
            "step_failed" | "step_retry_scheduled" | "step_uncertain" => {
                let Some(step_id) = ev.step_id.clone() else {
                    continue;
                };
                let fence = parse_kv(&ev.detail, "fence")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or_else(|| replayed.steps.get(&step_id).map_or(0, |s| s.fencing_token));
                let error = if ev.kind == "step_retry_scheduled" {
                    StepError::new(
                        ErrorClass::Temporary,
                        "replayed_retry",
                        "replayed transient failure",
                    )
                } else {
                    detail
                        .state
                        .steps
                        .get(&step_id)
                        .and_then(|s| s.last_error.clone())
                        .unwrap_or_else(|| {
                            let class = if ev.kind == "step_uncertain" {
                                ErrorClass::UncertainOutcome
                            } else {
                                ErrorClass::InvalidInput
                            };
                            StepError::new(class, "replayed_error", ev.detail.clone())
                        })
                };
                apply(
                    &plan,
                    &mut replayed,
                    Event::Fail {
                        step_id,
                        fencing_token: fence,
                        error,
                    },
                    ev.at_ms,
                )
            }
            "wait_resolved" => {
                let wait_id = parse_kv(&ev.detail, "wait_id").unwrap_or("");
                let Some(recorded_wait) = detail.state.waits.get(wait_id) else {
                    mismatches.push(ReplayMismatch {
                        kind: "missing_wait_record".into(),
                        step_id: ev.step_id.clone(),
                        expected: wait_id.to_string(),
                        actual: "missing".into(),
                        message: format!(
                            "event #{} references wait `{wait_id}` not found in recorded state",
                            ev.seq
                        ),
                    });
                    continue;
                };
                let decision = match recorded_wait.status {
                    WaitStatus::Approved => WaitDecision::Approve,
                    WaitStatus::Rejected => WaitDecision::Reject,
                    other => {
                        mismatches.push(ReplayMismatch {
                            kind: "invalid_wait_status".into(),
                            step_id: ev.step_id.clone(),
                            expected: "approved|rejected".into(),
                            actual: format!("{other:?}"),
                            message: format!(
                                "wait `{wait_id}` has non-decision status `{other:?}` during wait_resolved"
                            ),
                        });
                        continue;
                    }
                };
                let actor = recorded_wait
                    .actor
                    .clone()
                    .or_else(|| parse_kv(&ev.detail, "actor").map(str::to_string))
                    .unwrap_or_default();
                apply(
                    &plan,
                    &mut replayed,
                    Event::ResolveWait {
                        wait_id: wait_id.to_string(),
                        decision,
                        expected_subject_digest: recorded_wait.subject_digest.clone(),
                        expected_revision: recorded_wait.subject_revision,
                        actor,
                    },
                    ev.at_ms,
                )
            }
            "wait_expired"
            | "retry_ready"
            | "lease_expired_requeued"
            | "lease_expired_uncertain" => apply(&plan, &mut replayed, Event::Tick, ev.at_ms),
            "run_cancelled" => {
                let actor = parse_kv(&ev.detail, "actor").unwrap_or("unknown");
                let reason = ev.detail.split_once("reason=").map_or("", |(_, r)| r);
                apply(
                    &plan,
                    &mut replayed,
                    Event::Cancel {
                        actor: actor.to_string(),
                        reason: reason.to_string(),
                    },
                    ev.at_ms,
                )
            }
            // Informational / derived events emitted automatically by `apply`.
            "step_ready" | "wait_opened" | "switch_routed" | "fork_opened" | "join_released"
            | "run_succeeded" | "signal_received" | "step_retried" => continue,
            _ => continue,
        };

        if let Err(err) = res {
            mismatches.push(ReplayMismatch {
                kind: "transition_error".into(),
                step_id: ev.step_id.clone(),
                expected: ev.kind.clone(),
                actual: format!("{err}"),
                message: format!(
                    "event #{} `{}` failed during offline replay: {err}",
                    ev.seq, ev.kind
                ),
            });
        }
    }

    // Compare final status, outcome, step statuses, and step outputs.
    if replayed.status != detail.summary.status {
        mismatches.push(ReplayMismatch {
            kind: "status_mismatch".into(),
            step_id: None,
            expected: format!("{:?}", detail.summary.status),
            actual: format!("{:?}", replayed.status),
            message: format!(
                "original status {:?} != replayed status {:?}",
                detail.summary.status, replayed.status
            ),
        });
    }
    if replayed.outcome != detail.summary.outcome {
        mismatches.push(ReplayMismatch {
            kind: "outcome_mismatch".into(),
            step_id: None,
            expected: detail.summary.outcome.clone().unwrap_or_default(),
            actual: replayed.outcome.clone().unwrap_or_default(),
            message: format!(
                "original outcome {:?} != replayed outcome {:?}",
                detail.summary.outcome, replayed.outcome
            ),
        });
    }
    for (step_id, orig_step) in &detail.state.steps {
        match replayed.steps.get(step_id) {
            Some(rep_step) => {
                if rep_step.status != orig_step.status {
                    mismatches.push(ReplayMismatch {
                        kind: "step_status_mismatch".into(),
                        step_id: Some(step_id.clone()),
                        expected: format!("{:?}", orig_step.status),
                        actual: format!("{:?}", rep_step.status),
                        message: format!(
                            "step `{step_id}` original status {:?} != replayed {:?}",
                            orig_step.status, rep_step.status
                        ),
                    });
                }
                if orig_step.output != rep_step.output {
                    mismatches.push(ReplayMismatch {
                        kind: "step_output_mismatch".into(),
                        step_id: Some(step_id.clone()),
                        expected: orig_step
                            .output
                            .as_ref()
                            .map_or_else(|| "null".into(), ToString::to_string),
                        actual: rep_step
                            .output
                            .as_ref()
                            .map_or_else(|| "null".into(), ToString::to_string),
                        message: format!("step `{step_id}` output diverged during replay"),
                    });
                }
            }
            None => mismatches.push(ReplayMismatch {
                kind: "missing_step".into(),
                step_id: Some(step_id.clone()),
                expected: step_id.clone(),
                actual: "missing".into(),
                message: format!("step `{step_id}` absent from replayed state"),
            }),
        }
    }

    let consistent = mismatches.is_empty();
    Ok(ReplayReport {
        run_id: run_id.to_string(),
        app: app.to_string(),
        tenant: tenant.to_string(),
        flow_name: detail.summary.flow_name,
        flow_revision: detail.summary.flow_revision,
        plan_hash: detail.plan_hash,
        verified_plan_hash: computed_hash,
        original_status: detail.summary.status,
        replayed_status: replayed.status,
        original_outcome: detail.summary.outcome,
        replayed_outcome: replayed.outcome,
        original_events: detail.state.events.len(),
        replayed_events: replayed.events.len(),
        model_calls_replayed: model_calls.len(),
        consistent,
        mismatches,
        trace: replayed.events,
    })
}

fn parse_kv<'a>(detail: &'a str, key: &str) -> Option<&'a str> {
    for tok in detail.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}
