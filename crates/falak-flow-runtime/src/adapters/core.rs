//! Core command operation adapter (`core.command@1.0.0`).
//!
//! Enforces entity policy using the run's verified principal (never bypasses policy)
//! and executes local Core SQL mutations together with the durable `succeeded` effect
//! receipt in a single database transaction so a crash can never duplicate a write.

use std::sync::Arc;

use falak_contracts::{
    driver::Value,
    identity::{Principal, RequestContext},
    ir::{Ir, IrAction, IrCommandKind, IrField},
};
use falak_core::{
    command::{self, Plan},
    policy::authorize,
    sql::{Dialect, Request, Scope, WriteContext},
    values::parse_uuid,
};
use falak_flow::{
    Descriptor, ErrorClass, StepError,
    catalog::builtins as builtin_descriptors,
    plan::{canonical_json_bytes, sha256_hex},
};
use falak_runtime_native::{NativeDriver, json::json_to_driver_value};
use serde_json::Value as JsonValue;

use crate::{
    registry::{Operation, StepContext, StepFuture},
    store::{FlowStore, StoreError},
};

/// Invokes a compiled Falak Core command under policy and atomic effect deduplication.
pub struct CoreCommandOperation {
    descriptor: Descriptor,
    ir: Arc<Ir>,
    driver: Arc<dyn NativeDriver>,
    store: Arc<dyn FlowStore>,
}

impl CoreCommandOperation {
    pub fn new(ir: Arc<Ir>, driver: Arc<dyn NativeDriver>, store: Arc<dyn FlowStore>) -> Self {
        let descriptor = builtin_descriptors()
            .into_iter()
            .find(|d| d.id() == "core.command@1.0.0")
            .expect("built-in core.command@1.0.0 exists");
        Self {
            descriptor,
            ir,
            driver,
            store,
        }
    }
}

impl Operation for CoreCommandOperation {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    fn run<'a>(&'a self, ctx: StepContext, input: JsonValue) -> StepFuture<'a> {
        Box::pin(async move {
            let cmd_name = input
                .get("command")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "missing_command",
                        "`command` field is required for core.command@1.0.0",
                    )
                })?;

            let command = self
                .ir
                .commands
                .iter()
                .find(|c| c.name == cmd_name)
                .ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "unknown_command",
                        format!("command `{cmd_name}` does not exist in Core IR"),
                    )
                })?;

            let entity = self.ir.entity(&command.entity).ok_or_else(|| {
                StepError::new(
                    ErrorClass::InvalidInput,
                    "unknown_entity",
                    format!("entity `{}` does not exist in Core IR", command.entity),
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
            let action = match command.kind {
                IrCommandKind::Create => IrAction::Create,
                IrCommandKind::Delete => IrAction::Delete,
                IrCommandKind::Update | IrCommandKind::Custom => IrAction::Update,
            };
            let access = authorize(entity, action, Some(&principal));
            if access.is_denied() {
                return Err(StepError::new(
                    ErrorClass::AccessDenied,
                    "policy_denied",
                    format!(
                        "principal `{}` lacks `{action:?}` permission for command `{cmd_name}`",
                        ctx.subject
                    ),
                ));
            }

            let dialect = match self.driver.profile().name {
                "postgres" => Dialect::Postgres,
                "d1" => Dialect::D1,
                _ => Dialect::Sqlite,
            };
            let scope = Scope {
                tenant: principal.tenant.clone(),
                subject: Some(principal.subject.clone()),
            };
            let req = Request {
                ir: &self.ir,
                entity,
                dialect,
                access: &access,
                scope: &scope,
            };

            // Extract target id from input["id"], input["ticket"]["id"], input["record"]["id"], input["bid"]["id"], input["case"]["id"], or input["target_id"].
            let id_str = input
                .get("id")
                .and_then(JsonValue::as_str)
                .or_else(|| input.pointer("/ticket/id").and_then(JsonValue::as_str))
                .or_else(|| input.pointer("/record/id").and_then(JsonValue::as_str))
                .or_else(|| input.pointer("/bid/id").and_then(JsonValue::as_str))
                .or_else(|| input.pointer("/case/id").and_then(JsonValue::as_str))
                .or_else(|| input.get("target_id").and_then(JsonValue::as_str));

            let mut inputs: Vec<(String, Value)> = Vec::new();
            if let Some(target_name) = &command.target {
                let s = id_str.ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "missing_target_id",
                        format!("command `{cmd_name}` requires target UUID `{target_name}`"),
                    )
                })?;
                let bytes = parse_uuid(s).ok_or_else(|| {
                    StepError::new(
                        ErrorClass::InvalidInput,
                        "invalid_target_id",
                        format!("`{s}` is not a valid UUID"),
                    )
                })?;
                inputs.push((target_name.clone(), Value::Uuid(bytes)));
            }

            for inp in &command.input {
                if command.target.as_deref() == Some(inp.name.as_str()) {
                    continue;
                }
                let raw_val = input
                    .get(&inp.name)
                    .or_else(|| input.get("args").and_then(|a| a.get(&inp.name)));
                if let Some(v) = raw_val {
                    let fld = IrField {
                        name: inp.name.clone(),
                        ty: inp.ty.clone(),
                        nullable: !inp.required,
                        unique: false,
                        indexed: false,
                        pii: false,
                        encrypted: false,
                        max_length: inp.max_length,
                        min: None,
                        max: None,
                        default: None,
                        references: None,
                        builtin: false,
                    };
                    let dv = json_to_driver_value(v, &fld).map_err(|e| {
                        StepError::new(ErrorClass::InvalidInput, "invalid_arg", e.public_message())
                    })?;
                    inputs.push((inp.name.clone(), dv));
                }
            }

            let write_ctx = WriteContext {
                now_micros: falak_contracts::support::wall_clock_micros(),
                new_id: *uuid::Uuid::new_v4().as_bytes(),
            };
            let stmts = match command::plan(req, command, &inputs, None, &write_ctx) {
                Ok(Plan::Run(s)) => s,
                Ok(Plan::Denied) => {
                    return Err(StepError::new(
                        ErrorClass::AccessDenied,
                        "policy_denied",
                        format!("command `{cmd_name}` denied by row policy"),
                    ));
                }
                Err(e) => {
                    return Err(StepError::new(
                        ErrorClass::InvalidInput,
                        "plan_error",
                        e.public_message(),
                    ));
                }
            };

            let req_ctx = RequestContext {
                principal: Some(principal),
                request_id: ctx.effect_key.clone(),
            };
            let payload_bytes = canonical_json_bytes(&input);
            let payload_json = String::from_utf8(payload_bytes.clone()).unwrap_or_default();
            let payload_digest = sha256_hex(&payload_bytes);
            let now_ms = falak_contracts::support::wall_clock_micros() / 1_000;

            let outcome = self
                .store
                .execute_atomic_core_command(
                    &ctx.app,
                    &ctx.tenant,
                    &ctx.run_id,
                    &ctx.step_id,
                    &ctx.effect_key,
                    cmd_name,
                    &payload_json,
                    &payload_digest,
                    &req_ctx,
                    vec![stmts],
                    now_ms,
                )
                .await
                .map_err(|e| match e {
                    StoreError::Conflict(m) => {
                        StepError::new(ErrorClass::InvalidInput, "effect_conflict", m)
                    }
                    StoreError::Forbidden(m) => {
                        StepError::new(ErrorClass::AccessDenied, "policy_denied", m)
                    }
                    other => StepError::new(
                        ErrorClass::Temporary,
                        "atomic_core_write_error",
                        other.to_string(),
                    ),
                })?;

            Ok(outcome.output)
        })
    }
}
