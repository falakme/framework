//! Pure, deterministic workflow state machine (zero I/O, explicit clock).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::{
    errors::{ErrorClass, StepError},
    plan::{FlowPlan, MAX_OUTPUT_BYTES, RetryPolicy, StepKind, canonical_json_bytes, sha256_hex},
    validate::{Selector, parse_selector},
};

/// Run lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Queued,
    Running,
    Waiting,
    Succeeded,
    NeedsAttention,
    Failed,
    Cancelled,
}

/// Individual step instance status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Blocked,
    Ready,
    Leased,
    RetryAt,
    Waiting,
    Uncertain,
    Succeeded,
    Failed,
}

/// Human approval or wait status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
}

/// Human decision submitted against a pending approval wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitDecision {
    Approve,
    Reject,
}

/// Durable execution state for one step inside a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepInstance {
    pub step_id: String,
    pub status: StepStatus,
    pub attempt: u32,
    pub available_at_ms: Option<i64>,
    pub lease_expires_at_ms: Option<i64>,
    pub lease_owner: Option<String>,
    pub fencing_token: u64,
    pub output: Option<JsonValue>,
    pub last_error: Option<StepError>,
}

/// Durable approval wait bound to a subject digest and revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitRecord {
    pub wait_id: String,
    pub step_id: String,
    pub role: String,
    pub subject_digest: String,
    pub subject_revision: u64,
    pub deadline_ms: i64,
    pub status: WaitStatus,
    pub actor: Option<String>,
    pub decided_at_ms: Option<i64>,
}

/// Durable join barrier state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRecord {
    pub join_step_id: String,
    pub expected_branches: Vec<String>,
    pub completed_branches: BTreeSet<String>,
    pub released: bool,
}

/// Append-only redacted audit event emitted by the state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunEvent {
    pub seq: u64,
    pub at_ms: i64,
    pub kind: String,
    pub step_id: Option<String>,
    pub detail: String,
}

/// Complete durable state of a single flow run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunState {
    pub run_id: String,
    pub flow_name: String,
    pub flow_revision: u32,
    pub plan_hash: String,
    pub status: RunStatus,
    pub input: JsonValue,
    pub input_revision: u64,
    pub next_fence: u64,
    pub next_seq: u64,
    pub steps: BTreeMap<String, StepInstance>,
    pub waits: BTreeMap<String, WaitRecord>,
    pub joins: BTreeMap<String, JoinRecord>,
    pub outcome: Option<String>,
    pub events: Vec<RunEvent>,
    pub cancelled: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, JsonValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator: Option<String>,
}

impl RunState {
    /// Initialise a queued run from a compiled plan and input payload.
    pub fn new(
        plan: &FlowPlan,
        run_id: impl Into<String>,
        input: JsonValue,
        input_revision: u64,
    ) -> Self {
        let mut steps = BTreeMap::new();
        let mut joins = BTreeMap::new();
        for (id, step) in &plan.steps {
            steps.insert(
                id.clone(),
                StepInstance {
                    step_id: id.clone(),
                    status: StepStatus::Blocked,
                    attempt: 0,
                    available_at_ms: None,
                    lease_expires_at_ms: None,
                    lease_owner: None,
                    fencing_token: 0,
                    output: None,
                    last_error: None,
                },
            );
            if let StepKind::Join { branches, .. } = &step.kind {
                joins.insert(
                    id.clone(),
                    JoinRecord {
                        join_step_id: id.clone(),
                        expected_branches: branches.clone(),
                        completed_branches: BTreeSet::new(),
                        released: false,
                    },
                );
            }
        }
        Self {
            run_id: run_id.into(),
            flow_name: plan.name.clone(),
            flow_revision: plan.revision,
            plan_hash: plan.content_hash.clone(),
            status: RunStatus::Queued,
            input,
            input_revision,
            next_fence: 1,
            next_seq: 1,
            steps,
            waits: BTreeMap::new(),
            joins,
            outcome: None,
            events: Vec::new(),
            cancelled: false,
            vars: BTreeMap::new(),
            initiator: None,
        }
    }

    fn record_event(&mut self, at_ms: i64, kind: &str, step_id: Option<&str>, detail: String) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.events.push(RunEvent {
            seq,
            at_ms,
            kind: kind.to_string(),
            step_id: step_id.map(str::to_string),
            detail,
        });
    }
}

/// Input event fed to [`apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Start,
    Claim {
        step_id: String,
        worker_id: String,
        lease_ms: i64,
    },
    Complete {
        step_id: String,
        fencing_token: u64,
        output: JsonValue,
    },
    Fail {
        step_id: String,
        fencing_token: u64,
        error: StepError,
    },
    ResolveWait {
        wait_id: String,
        decision: WaitDecision,
        expected_subject_digest: String,
        expected_revision: u64,
        actor: String,
    },
    Tick,
    /// Extend the lease of a currently leased step. Updates serialized run state so a
    /// renewal can never be overwritten by an older snapshot of the same run.
    RenewLease {
        step_id: String,
        fencing_token: u64,
        lease_ms: i64,
    },
    Cancel {
        actor: String,
        reason: String,
    },
}

/// Command emitted by the pure state machine for the host runtime to execute after commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransitionCommand {
    DispatchAction {
        step_id: String,
        uses: String,
        input: JsonValue,
        attempt: u32,
        fencing_token: u64,
    },
    AwaitApproval {
        wait_id: String,
        step_id: String,
        role: String,
        subject_digest: String,
        deadline_ms: i64,
    },
    RunCompleted {
        status: RunStatus,
        outcome: Option<String>,
    },
    NeedsReconciliation {
        step_id: String,
        reason: String,
    },
}

/// Rejection returned when an event violates state-machine invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionError {
    InvalidState(String),
    StaleFence {
        expected: u64,
        got: u64,
    },
    WaitConflict(String),
    StaleSubject {
        expected_digest: String,
        got_digest: String,
        expected_revision: u64,
        got_revision: u64,
    },
    OutputTooLarge {
        bytes: usize,
        max: usize,
    },
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidState(m) => write!(f, "invalid state: {m}"),
            Self::StaleFence { expected, got } => {
                write!(f, "stale fencing token (expected {expected}, got {got})")
            }
            Self::WaitConflict(m) => write!(f, "wait conflict: {m}"),
            Self::StaleSubject {
                expected_digest,
                got_digest,
                expected_revision,
                got_revision,
            } => write!(
                f,
                "stale approval subject (expected rev {expected_revision} {expected_digest}, got rev {got_revision} {got_digest})"
            ),
            Self::OutputTooLarge { bytes, max } => {
                write!(f, "step output is {bytes} bytes, limit is {max}")
            }
        }
    }
}

impl std::error::Error for TransitionError {}

/// Compute the canonical SHA-256 subject digest binding subject value and revision.
pub fn compute_subject_digest(subject: &JsonValue, revision: u64) -> String {
    let payload = serde_json::json!({
        "revision": revision,
        "subject": subject,
    });
    sha256_hex(&canonical_json_bytes(&payload))
}

/// Apply one validated event to `state` at explicit timestamp `now_ms`.
pub fn apply(
    plan: &FlowPlan,
    state: &mut RunState,
    event: Event,
    now_ms: i64,
) -> Result<Vec<TransitionCommand>, TransitionError> {
    let mut cmds = Vec::new();
    match event {
        Event::Start => {
            if state.status != RunStatus::Queued {
                return Err(TransitionError::InvalidState(format!(
                    "cannot start run in status {:?}",
                    state.status
                )));
            }
            state.status = RunStatus::Running;
            state.record_event(
                now_ms,
                "run_started",
                Some(&plan.start),
                format!("started at `{}`", plan.start),
            );
            activate_step(plan, state, &plan.start, now_ms, &mut cmds)?;
            refresh_run_status(state);
        }
        Event::Claim {
            step_id,
            worker_id,
            lease_ms,
        } => {
            if state.cancelled
                || matches!(
                    state.status,
                    RunStatus::Failed | RunStatus::Cancelled | RunStatus::Succeeded
                )
            {
                return Err(TransitionError::InvalidState(format!(
                    "cannot claim step in run status {:?}",
                    state.status
                )));
            }
            let plan_step = plan.steps.get(&step_id).ok_or_else(|| {
                TransitionError::InvalidState(format!("unknown step `{step_id}`"))
            })?;
            let (uses, resolved_input) = match &plan_step.kind {
                StepKind::Action { uses, with, .. } => {
                    (uses.clone(), resolve_with_map(with, state))
                }
                StepKind::Map {
                    items,
                    uses,
                    with,
                    max_items,
                    ..
                } => (
                    "flow.map@1.0.0".to_string(),
                    serde_json::json!({
                        "items": resolve_selector_value(items, state),
                        "uses": uses,
                        "with": resolve_with_map(with, state),
                        "max_items": max_items,
                    }),
                ),
                StepKind::Subflow { flow, input, .. } => (
                    "flow.subflow@1.0.0".to_string(),
                    serde_json::json!({
                        "flow": flow,
                        "input": resolve_with_map(input, state),
                    }),
                ),
                _ => {
                    return Err(TransitionError::InvalidState(format!(
                        "step `{step_id}` is not an action step"
                    )));
                }
            };
            let inst = state.steps.get(&step_id).ok_or_else(|| {
                TransitionError::InvalidState(format!("missing instance `{step_id}`"))
            })?;
            if inst.status != StepStatus::Ready {
                return Err(TransitionError::InvalidState(format!(
                    "step `{step_id}` is {:?}, not Ready",
                    inst.status
                )));
            }
            let fence = state.next_fence;
            state.next_fence += 1;

            let inst = state.steps.get_mut(&step_id).unwrap();
            inst.status = StepStatus::Leased;
            inst.attempt += 1;
            inst.fencing_token = fence;
            inst.lease_owner = Some(worker_id.clone());
            inst.lease_expires_at_ms = Some(now_ms.saturating_add(lease_ms));
            let attempt = inst.attempt;

            state.record_event(
                now_ms,
                "step_claimed",
                Some(&step_id),
                format!("worker={worker_id} attempt={attempt} fence={fence}"),
            );
            cmds.push(TransitionCommand::DispatchAction {
                step_id,
                uses: uses.clone(),
                input: resolved_input,
                attempt,
                fencing_token: fence,
            });
        }
        Event::Complete {
            step_id,
            fencing_token,
            output,
        } => {
            let bytes = canonical_json_bytes(&output).len();
            if bytes > MAX_OUTPUT_BYTES {
                return Err(TransitionError::OutputTooLarge {
                    bytes,
                    max: MAX_OUTPUT_BYTES,
                });
            }
            let inst = state.steps.get(&step_id).ok_or_else(|| {
                TransitionError::InvalidState(format!("unknown step `{step_id}`"))
            })?;
            if inst.fencing_token != fencing_token {
                return Err(TransitionError::StaleFence {
                    expected: inst.fencing_token,
                    got: fencing_token,
                });
            }
            if inst.status != StepStatus::Leased {
                return Err(TransitionError::InvalidState(format!(
                    "step `{step_id}` is {:?}, not Leased",
                    inst.status
                )));
            }

            let inst = state.steps.get_mut(&step_id).unwrap();
            inst.status = StepStatus::Succeeded;
            inst.lease_owner = None;
            inst.lease_expires_at_ms = None;
            inst.output = Some(output);
            inst.last_error = None;

            state.record_event(
                now_ms,
                "step_succeeded",
                Some(&step_id),
                format!("fence={fencing_token} bytes={bytes}"),
            );

            if !state.cancelled && !matches!(state.status, RunStatus::Failed | RunStatus::Cancelled)
            {
                let next_step = match &plan.steps[&step_id].kind {
                    StepKind::Action { next, .. }
                    | StepKind::Map { next, .. }
                    | StepKind::Subflow { next, .. } => Some(next.clone()),
                    _ => None,
                };
                if let Some(next) = next_step {
                    advance_from_branch(plan, state, &step_id, &next, now_ms, &mut cmds)?;
                }
            }
            refresh_run_status(state);
        }
        Event::Fail {
            step_id,
            fencing_token,
            error,
        } => {
            let inst = state.steps.get(&step_id).ok_or_else(|| {
                TransitionError::InvalidState(format!("unknown step `{step_id}`"))
            })?;
            if inst.fencing_token != fencing_token {
                return Err(TransitionError::StaleFence {
                    expected: inst.fencing_token,
                    got: fencing_token,
                });
            }
            if inst.status != StepStatus::Leased {
                return Err(TransitionError::InvalidState(format!(
                    "step `{step_id}` is {:?}, not Leased",
                    inst.status
                )));
            }
            let retry_policy = match &plan.steps[&step_id].kind {
                StepKind::Action { retry, .. } => retry.clone().unwrap_or_default(),
                _ => RetryPolicy::default(),
            };

            let inst = state.steps.get_mut(&step_id).unwrap();
            inst.lease_owner = None;
            inst.lease_expires_at_ms = None;
            inst.last_error = Some(error.clone());

            if error.class == ErrorClass::UncertainOutcome {
                inst.status = StepStatus::Uncertain;
                state.status = RunStatus::NeedsAttention;
                let reason = error.message.clone();
                state.record_event(
                    now_ms,
                    "step_uncertain",
                    Some(&step_id),
                    format!("fence={fencing_token} code={}", error.code),
                );
                cmds.push(TransitionCommand::NeedsReconciliation { step_id, reason });
            } else if error.is_recoverable() && inst.attempt < retry_policy.max_attempts {
                let delay = error
                    .retry_after_ms
                    .unwrap_or_else(|| retry_policy.backoff_ms(inst.attempt));
                let next_at = now_ms.saturating_add(delay.min(i64::MAX as u64) as i64);
                let attempt = inst.attempt;
                inst.status = StepStatus::RetryAt;
                inst.available_at_ms = Some(next_at);
                state.record_event(
                    now_ms,
                    "step_retry_scheduled",
                    Some(&step_id),
                    format!("attempt={attempt} next_at_ms={next_at}"),
                );
                refresh_run_status(state);
            } else {
                let (on_error, compensate) = match &plan.steps[&step_id].kind {
                    StepKind::Action {
                        on_error,
                        compensate,
                        ..
                    } => (on_error.clone(), compensate.clone()),
                    _ => (None, None),
                };
                inst.status = StepStatus::Failed;
                state.record_event(
                    now_ms,
                    "step_failed",
                    Some(&step_id),
                    format!("class={} code={}", error.class, error.code),
                );
                if let Some(comp) = compensate {
                    activate_step(plan, state, &comp, now_ms, &mut cmds)?;
                }
                if let Some(err_route) = on_error {
                    activate_step(plan, state, &err_route, now_ms, &mut cmds)?;
                    refresh_run_status(state);
                } else if state.steps.values().all(|s| s.status != StepStatus::Ready) {
                    state.status = RunStatus::Failed;
                    for other in state.steps.values_mut() {
                        if matches!(other.status, StepStatus::Ready | StepStatus::RetryAt) {
                            other.status = StepStatus::Blocked;
                            other.available_at_ms = None;
                        }
                    }
                    cmds.push(TransitionCommand::RunCompleted {
                        status: RunStatus::Failed,
                        outcome: None,
                    });
                } else {
                    refresh_run_status(state);
                }
            }
        }
        Event::ResolveWait {
            wait_id,
            decision,
            expected_subject_digest,
            expected_revision,
            actor,
        } => {
            if state.cancelled {
                return Err(TransitionError::WaitConflict("run is cancelled".into()));
            }
            let wait = state.waits.get(&wait_id).ok_or_else(|| {
                TransitionError::WaitConflict(format!("unknown wait `{wait_id}`"))
            })?;
            if wait.status != WaitStatus::Pending {
                return Err(TransitionError::WaitConflict(format!(
                    "wait `{wait_id}` already resolved as {:?}",
                    wait.status
                )));
            }
            if wait.subject_digest != expected_subject_digest
                || wait.subject_revision != expected_revision
            {
                return Err(TransitionError::StaleSubject {
                    expected_digest: wait.subject_digest.clone(),
                    got_digest: expected_subject_digest,
                    expected_revision: wait.subject_revision,
                    got_revision: expected_revision,
                });
            }
            let step_id = wait.step_id.clone();
            // Separation of duties: reject self-approval unless explicitly allowed.
            if let StepKind::Approval {
                allow_self_approval,
                ..
            } = &plan.steps[&step_id].kind
                && *allow_self_approval == Some(false)
                && state
                    .initiator
                    .as_deref()
                    .is_some_and(|init| !init.is_empty() && init == actor)
            {
                return Err(TransitionError::WaitConflict(
                    "self-approval is not allowed for this approval gate".into(),
                ));
            }
            let next_status = match decision {
                WaitDecision::Approve => WaitStatus::Approved,
                WaitDecision::Reject => WaitStatus::Rejected,
            };
            let wait = state.waits.get_mut(&wait_id).unwrap();
            wait.status = next_status;
            wait.actor = Some(actor.clone());
            wait.decided_at_ms = Some(now_ms);

            if let Some(inst) = state.steps.get_mut(&step_id) {
                inst.status = StepStatus::Succeeded;
                inst.output = Some(serde_json::json!({
                    "decision": match decision {
                        WaitDecision::Approve => "approved",
                        WaitDecision::Reject => "rejected",
                    },
                    "actor": actor,
                    "wait_id": wait_id,
                    "subject_revision": expected_revision,
                }));
            }
            state.record_event(
                now_ms,
                "wait_resolved",
                Some(&step_id),
                format!("wait_id={wait_id} status={next_status:?} actor={actor}"),
            );

            let target = match &plan.steps[&step_id].kind {
                StepKind::Approval { routes, .. } => match decision {
                    WaitDecision::Approve => Some(routes.approved.clone()),
                    WaitDecision::Reject => Some(routes.rejected.clone()),
                },
                StepKind::Wait { on_signal, .. } => on_signal.clone(),
                _ => None,
            };
            if let Some(t) = target {
                advance_from_branch(plan, state, &step_id, &t, now_ms, &mut cmds)?;
            }
            refresh_run_status(state);
        }
        Event::Tick => {
            if matches!(
                state.status,
                RunStatus::Succeeded | RunStatus::Failed | RunStatus::Cancelled
            ) {
                return Ok(cmds);
            }

            // 1. Activate due retry_at steps and completed delay timers.
            let due_retries: Vec<(String, bool)> = state
                .steps
                .iter()
                .filter(|(_, s)| {
                    s.status == StepStatus::RetryAt
                        && s.available_at_ms.is_some_and(|at| at <= now_ms)
                })
                .map(|(id, _)| {
                    (
                        id.clone(),
                        matches!(plan.steps[id].kind, StepKind::Delay { .. }),
                    )
                })
                .collect();
            for (id, is_delay) in due_retries {
                if is_delay {
                    if let Some(inst) = state.steps.get_mut(&id) {
                        inst.status = StepStatus::Succeeded;
                        inst.available_at_ms = None;
                        inst.output = Some(serde_json::json!({ "elapsed_at_ms": now_ms }));
                    }
                    state.record_event(now_ms, "delay_elapsed", Some(&id), "timer elapsed".into());
                    if let StepKind::Delay { next, .. } = &plan.steps[&id].kind {
                        let target = next.clone();
                        advance_from_branch(plan, state, &id, &target, now_ms, &mut cmds)?;
                    }
                } else {
                    if let Some(inst) = state.steps.get_mut(&id) {
                        inst.status = StepStatus::Ready;
                        inst.available_at_ms = None;
                    }
                    state.record_event(now_ms, "retry_ready", Some(&id), "backoff elapsed".into());
                }
            }

            // 2. Recover expired leases.
            let expired_leases: Vec<String> = state
                .steps
                .iter()
                .filter(|(_, s)| {
                    s.status == StepStatus::Leased
                        && s.lease_expires_at_ms.is_some_and(|exp| exp <= now_ms)
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in expired_leases {
                let is_non_idempotent = match &plan.steps[&id].kind {
                    StepKind::Action { uses, .. } => plan.operations.get(uses).is_some_and(|op| {
                        op.effect_class == crate::plan::EffectClass::NonIdempotentWrite
                    }),
                    _ => false,
                };
                if is_non_idempotent {
                    if let Some(inst) = state.steps.get_mut(&id) {
                        inst.status = StepStatus::Uncertain;
                        inst.lease_owner = None;
                        inst.lease_expires_at_ms = None;
                    }
                    state.status = RunStatus::NeedsAttention;
                    state.record_event(
                        now_ms,
                        "lease_expired_uncertain",
                        Some(&id),
                        "non-idempotent lease expired".into(),
                    );
                    cmds.push(TransitionCommand::NeedsReconciliation {
                        step_id: id,
                        reason: "lease expired on non-idempotent operation".into(),
                    });
                } else {
                    if let Some(inst) = state.steps.get_mut(&id) {
                        inst.status = StepStatus::Ready;
                        inst.lease_owner = None;
                        inst.lease_expires_at_ms = None;
                    }
                    state.record_event(
                        now_ms,
                        "lease_expired_requeued",
                        Some(&id),
                        "safe step requeued".into(),
                    );
                }
            }

            // 3. Expire overdue pending waits.
            let expired_waits: Vec<(String, String)> = state
                .waits
                .iter()
                .filter(|(_, w)| w.status == WaitStatus::Pending && w.deadline_ms <= now_ms)
                .map(|(wid, w)| (wid.clone(), w.step_id.clone()))
                .collect();
            for (wait_id, step_id) in expired_waits {
                if let Some(w) = state.waits.get_mut(&wait_id) {
                    w.status = WaitStatus::Expired;
                    w.decided_at_ms = Some(now_ms);
                }
                if let Some(inst) = state.steps.get_mut(&step_id) {
                    inst.status = StepStatus::Succeeded;
                    inst.output = Some(serde_json::json!({
                        "decision": "expired",
                        "wait_id": wait_id,
                    }));
                }
                state.record_event(
                    now_ms,
                    "wait_expired",
                    Some(&step_id),
                    format!("wait_id={wait_id}"),
                );
                let target = match &plan.steps[&step_id].kind {
                    StepKind::Approval { routes, .. } => Some(routes.expired.clone()),
                    StepKind::Wait { on_timeout, .. } => Some(on_timeout.clone()),
                    _ => None,
                };
                if let Some(t) = target {
                    advance_from_branch(plan, state, &step_id, &t, now_ms, &mut cmds)?;
                }
            }

            refresh_run_status(state);
        }
        Event::RenewLease {
            step_id,
            fencing_token,
            lease_ms,
        } => {
            let inst = state.steps.get_mut(&step_id).ok_or_else(|| {
                TransitionError::InvalidState(format!("unknown step `{step_id}`"))
            })?;
            if inst.fencing_token != fencing_token {
                return Err(TransitionError::StaleFence {
                    expected: inst.fencing_token,
                    got: fencing_token,
                });
            }
            if inst.status != StepStatus::Leased || state.cancelled {
                return Err(TransitionError::InvalidState(format!(
                    "step `{step_id}` is not leased"
                )));
            }
            inst.lease_expires_at_ms = Some(now_ms.saturating_add(lease_ms));
        }
        Event::Cancel { actor, reason } => {
            if matches!(state.status, RunStatus::Succeeded | RunStatus::Failed) {
                return Err(TransitionError::InvalidState(format!(
                    "cannot cancel finished run in status {:?}",
                    state.status
                )));
            }
            state.cancelled = true;
            state.status = RunStatus::Cancelled;
            for other in state.steps.values_mut() {
                if matches!(other.status, StepStatus::Ready | StepStatus::RetryAt) {
                    other.status = StepStatus::Blocked;
                    other.available_at_ms = None;
                }
            }
            state.record_event(
                now_ms,
                "run_cancelled",
                None,
                format!("actor={actor} reason={reason}"),
            );
            cmds.push(TransitionCommand::RunCompleted {
                status: RunStatus::Cancelled,
                outcome: None,
            });
        }
    }
    Ok(cmds)
}

/// Build a deterministic lookup mapping `(join_id, arriving_step_id) -> logical_branch_name`.
///
/// Supports single-step branches, multi-step chains, conditional switches converging on a join,
/// and nested fork/join pairs where an inner join feeds an outer join.
pub fn resolve_join_arrivals(plan: &FlowPlan) -> BTreeMap<(String, String), String> {
    let mut map = BTreeMap::new();
    for step in plan.steps.values() {
        let StepKind::Fork { branches, join } = &step.kind else {
            continue;
        };
        for branch_entry in branches {
            if !plan.steps.contains_key(branch_entry) || branch_entry == join {
                continue;
            }
            let mut visited = BTreeSet::new();
            let mut queue = VecDeque::new();
            visited.insert(branch_entry.clone());
            queue.push_back(branch_entry.clone());
            while let Some(cur) = queue.pop_front() {
                let Some(cur_step) = plan.steps.get(&cur) else {
                    continue;
                };
                for next in crate::validate::outgoing_edges(&cur_step.kind) {
                    if next == join {
                        map.insert((join.clone(), cur.clone()), branch_entry.clone());
                        continue;
                    }
                    if plan.steps.contains_key(next) && visited.insert(next.to_string()) {
                        queue.push_back(next.to_string());
                    }
                }
            }
        }
    }
    map
}

fn advance_from_branch(
    plan: &FlowPlan,
    state: &mut RunState,
    from_step: &str,
    target: &str,
    now_ms: i64,
    cmds: &mut Vec<TransitionCommand>,
) -> Result<(), TransitionError> {
    if state.joins.contains_key(target) {
        let arrivals = resolve_join_arrivals(plan);
        let logical_branch = arrivals
            .get(&(target.to_string(), from_step.to_string()))
            .cloned()
            .unwrap_or_else(|| from_step.to_string());
        let join = state.joins.get_mut(target).unwrap();
        if join.expected_branches.iter().any(|b| b == &logical_branch) {
            join.completed_branches.insert(logical_branch);
        }
        let all_done = join
            .expected_branches
            .iter()
            .all(|b| join.completed_branches.contains(b));
        if all_done && !join.released {
            join.released = true;
            let branch_list = join.expected_branches.join(",");
            if let Some(inst) = state.steps.get_mut(target) {
                inst.status = StepStatus::Succeeded;
            }
            state.record_event(
                now_ms,
                "join_released",
                Some(target),
                format!("branches={branch_list}"),
            );
            if let StepKind::Join { next, .. } = &plan.steps[target].kind {
                advance_from_branch(plan, state, target, next, now_ms, cmds)?;
            }
        }
        return Ok(());
    }
    activate_step(plan, state, target, now_ms, cmds)
}

fn activate_step(
    plan: &FlowPlan,
    state: &mut RunState,
    step_id: &str,
    now_ms: i64,
    cmds: &mut Vec<TransitionCommand>,
) -> Result<(), TransitionError> {
    let step = plan
        .steps
        .get(step_id)
        .ok_or_else(|| TransitionError::InvalidState(format!("unknown step `{step_id}`")))?;
    match &step.kind {
        StepKind::Action { .. } => {
            if let Some(inst) = state.steps.get_mut(step_id) {
                inst.status = StepStatus::Ready;
                inst.available_at_ms = Some(now_ms);
            }
            state.record_event(
                now_ms,
                "step_ready",
                Some(step_id),
                "queued for claim".into(),
            );
        }
        StepKind::Approval {
            subject,
            role,
            timeout_seconds,
            ..
        } => {
            let subject_val = resolve_selector_value(subject, state);
            let digest = compute_subject_digest(&subject_val, state.input_revision);
            let deadline_ms =
                now_ms.saturating_add(i64::from(*timeout_seconds).saturating_mul(1_000));
            let wait_id = format!("{}:{step_id}:r{}", state.run_id, state.input_revision);
            state.waits.insert(
                wait_id.clone(),
                WaitRecord {
                    wait_id: wait_id.clone(),
                    step_id: step_id.to_string(),
                    role: role.clone(),
                    subject_digest: digest.clone(),
                    subject_revision: state.input_revision,
                    deadline_ms,
                    status: WaitStatus::Pending,
                    actor: None,
                    decided_at_ms: None,
                },
            );
            if let Some(inst) = state.steps.get_mut(step_id) {
                inst.status = StepStatus::Waiting;
            }
            state.record_event(
                now_ms,
                "wait_opened",
                Some(step_id),
                format!("wait_id={wait_id} role={role} deadline_ms={deadline_ms}"),
            );
            cmds.push(TransitionCommand::AwaitApproval {
                wait_id,
                step_id: step_id.to_string(),
                role: role.clone(),
                subject_digest: digest,
                deadline_ms,
            });
        }
        StepKind::Switch {
            value,
            cases,
            default,
        } => {
            let resolved = resolve_selector_value(value, state);
            let chosen = cases
                .iter()
                .find(|c| eval_predicate(c.op.as_deref(), &resolved, &c.equals))
                .map(|c| c.next.as_str())
                .unwrap_or(default.as_str())
                .to_string();
            if let Some(inst) = state.steps.get_mut(step_id) {
                inst.status = StepStatus::Succeeded;
                inst.output = Some(serde_json::json!({ "selected": chosen }));
            }
            state.record_event(
                now_ms,
                "switch_routed",
                Some(step_id),
                format!("next={chosen}"),
            );
            advance_from_branch(plan, state, step_id, &chosen, now_ms, cmds)?;
        }
        StepKind::Delay { seconds, .. } => {
            let wake_ms = now_ms.saturating_add(i64::from(*seconds).saturating_mul(1_000));
            if let Some(inst) = state.steps.get_mut(step_id) {
                inst.status = StepStatus::RetryAt;
                inst.available_at_ms = Some(wake_ms);
            }
            state.record_event(
                now_ms,
                "delay_scheduled",
                Some(step_id),
                format!("wake_at_ms={wake_ms}"),
            );
        }
        StepKind::Transform {
            map,
            filter,
            aggregate,
            set_vars,
            next,
        } => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), resolve_json_value(v, state));
            }
            if let Some(f) = filter {
                let src = resolve_selector_value(&f.source, state);
                let filtered: Vec<JsonValue> = src
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter(|item| {
                                let fv = item.get(&f.field).unwrap_or(&JsonValue::Null);
                                eval_predicate(Some(&f.op), fv, &f.value)
                            })
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                out.insert("filtered".into(), JsonValue::Array(filtered));
            }
            if let Some(agg) = aggregate {
                let src = resolve_selector_value(&agg.source, state);
                let agg_val = compute_aggregate(&src, agg.field.as_deref(), &agg.op);
                out.insert("aggregate".into(), agg_val);
            }
            for (k, v) in set_vars {
                let resolved = resolve_json_value(v, state);
                state.vars.insert(k.clone(), resolved);
            }
            if let Some(inst) = state.steps.get_mut(step_id) {
                inst.status = StepStatus::Succeeded;
                inst.output = Some(JsonValue::Object(out));
            }
            state.record_event(
                now_ms,
                "transform_applied",
                Some(step_id),
                format!("next={next}"),
            );
            advance_from_branch(plan, state, step_id, next, now_ms, cmds)?;
        }
        StepKind::Map { .. } | StepKind::Subflow { .. } => {
            if let Some(inst) = state.steps.get_mut(step_id) {
                inst.status = StepStatus::Ready;
                inst.available_at_ms = Some(now_ms);
            }
            state.record_event(
                now_ms,
                "step_ready",
                Some(step_id),
                "queued for runtime execution".into(),
            );
        }
        StepKind::Fork { branches, .. } => {
            if let Some(inst) = state.steps.get_mut(step_id) {
                inst.status = StepStatus::Succeeded;
            }
            state.record_event(
                now_ms,
                "fork_opened",
                Some(step_id),
                format!("branches={}", branches.join(",")),
            );
            for b in branches {
                activate_step(plan, state, b, now_ms, cmds)?;
            }
        }
        StepKind::Join { .. } => {
            // Join is activated only via branch completions in `advance_from_branch`.
        }
        StepKind::Wait {
            timeout_seconds, ..
        } => {
            let deadline_ms =
                now_ms.saturating_add(i64::from(*timeout_seconds).saturating_mul(1_000));
            let wait_id = format!("{}:{step_id}:r{}", state.run_id, state.input_revision);
            state.waits.insert(
                wait_id.clone(),
                WaitRecord {
                    wait_id,
                    step_id: step_id.to_string(),
                    role: String::new(),
                    subject_digest: compute_subject_digest(&state.input, state.input_revision),
                    subject_revision: state.input_revision,
                    deadline_ms,
                    status: WaitStatus::Pending,
                    actor: None,
                    decided_at_ms: None,
                },
            );
            if let Some(inst) = state.steps.get_mut(step_id) {
                inst.status = StepStatus::Waiting;
            }
            state.record_event(
                now_ms,
                "wait_opened",
                Some(step_id),
                format!("deadline_ms={deadline_ms}"),
            );
        }
        StepKind::End { outcome } => {
            if let Some(inst) = state.steps.get_mut(step_id) {
                inst.status = StepStatus::Succeeded;
                inst.output = Some(serde_json::json!({ "outcome": outcome }));
            }
            state.outcome = Some(outcome.clone());
            state.status = RunStatus::Succeeded;
            state.record_event(
                now_ms,
                "run_succeeded",
                Some(step_id),
                format!("outcome={outcome}"),
            );
            cmds.push(TransitionCommand::RunCompleted {
                status: RunStatus::Succeeded,
                outcome: Some(outcome.clone()),
            });
        }
    }
    Ok(())
}

fn refresh_run_status(state: &mut RunState) {
    if matches!(
        state.status,
        RunStatus::Succeeded | RunStatus::Failed | RunStatus::Cancelled | RunStatus::NeedsAttention
    ) {
        return;
    }
    let has_active = state.steps.values().any(|s| {
        matches!(
            s.status,
            StepStatus::Ready | StepStatus::Leased | StepStatus::RetryAt
        )
    });
    let has_waiting = state
        .steps
        .values()
        .any(|s| s.status == StepStatus::Waiting);
    if !has_active && has_waiting {
        state.status = RunStatus::Waiting;
    } else if has_active {
        state.status = RunStatus::Running;
    }
}

fn resolve_with_map(with: &BTreeMap<String, JsonValue>, state: &RunState) -> JsonValue {
    let mut out = serde_json::Map::new();
    for (k, v) in with {
        out.insert(k.clone(), resolve_json_value(v, state));
    }
    JsonValue::Object(out)
}

fn resolve_json_value(value: &JsonValue, state: &RunState) -> JsonValue {
    match value {
        JsonValue::String(s) if s.starts_with('$') => resolve_selector_value(s, state),
        JsonValue::Array(items) => {
            JsonValue::Array(items.iter().map(|i| resolve_json_value(i, state)).collect())
        }
        JsonValue::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), resolve_json_value(v, state));
            }
            JsonValue::Object(out)
        }
        other => other.clone(),
    }
}

fn eval_predicate(op: Option<&str>, actual: &JsonValue, expected: &JsonValue) -> bool {
    match op.unwrap_or("eq") {
        "eq" | "equals" => actual == expected,
        "ne" => actual != expected,
        "gt" => actual
            .as_i64()
            .zip(expected.as_i64())
            .is_some_and(|(a, b)| a > b),
        "gte" => actual
            .as_i64()
            .zip(expected.as_i64())
            .is_some_and(|(a, b)| a >= b),
        "lt" => actual
            .as_i64()
            .zip(expected.as_i64())
            .is_some_and(|(a, b)| a < b),
        "lte" => actual
            .as_i64()
            .zip(expected.as_i64())
            .is_some_and(|(a, b)| a <= b),
        "exists" => {
            let want = expected.as_bool().unwrap_or(true);
            (!actual.is_null()) == want
        }
        "in" => expected
            .as_array()
            .is_some_and(|items| items.contains(actual)),
        _ => false,
    }
}

fn compute_aggregate(source: &JsonValue, field: Option<&str>, op: &str) -> JsonValue {
    let Some(items) = source.as_array() else {
        return JsonValue::Null;
    };
    let nums: Vec<i64> = items
        .iter()
        .filter_map(|it| match field {
            Some(f) => it.get(f).and_then(JsonValue::as_i64),
            None => it.as_i64(),
        })
        .collect();
    match op {
        "count" => JsonValue::from(items.len() as u64),
        "sum" => JsonValue::from(nums.iter().copied().sum::<i64>()),
        "min" => nums
            .into_iter()
            .min()
            .map_or(JsonValue::Null, JsonValue::from),
        "max" => nums
            .into_iter()
            .max()
            .map_or(JsonValue::Null, JsonValue::from),
        _ => JsonValue::Null,
    }
}

fn resolve_selector_value(raw: &str, state: &RunState) -> JsonValue {
    match parse_selector(raw) {
        Ok(Selector::Input { path }) => descend(&state.input, &path),
        Ok(Selector::Var { path }) => {
            if let Some((first, rest)) = path.split_first() {
                state
                    .vars
                    .get(first)
                    .map_or(JsonValue::Null, |v| descend(v, rest))
            } else {
                JsonValue::Null
            }
        }
        Ok(Selector::StepOutput { step_id, path }) => state
            .steps
            .get(&step_id)
            .and_then(|s| s.output.as_ref())
            .map_or(JsonValue::Null, |out| descend(out, &path)),
        Err(_) => JsonValue::Null,
    }
}

fn descend(root: &JsonValue, path: &[String]) -> JsonValue {
    let mut cur = root;
    for seg in path {
        match cur.get(seg) {
            Some(next) => cur = next,
            None => return JsonValue::Null,
        }
    }
    cur.clone()
}
