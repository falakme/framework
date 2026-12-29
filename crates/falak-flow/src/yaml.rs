//! Strict YAML frontend for `flows/*.yaml` (`flow_version: 1`).

use std::collections::BTreeMap;

use falak_core::{
    diagnostics::{Diagnostic, Position},
    reader::{
        Ctx, MapReader, closest, kind_name, read_bool, read_int, read_name, read_str, read_u32,
    },
    yaml::{self, Node, Value},
};
use serde_json::Value as JsonValue;

use crate::plan::{
    AggregateSpec, ApprovalRoutes, FLOW_VERSION, FilterSpec, FlowStep, MAX_MAP_ITEMS, RetryPolicy,
    StepKind, SwitchCase, Trigger,
};

/// One Flow source file. `path` is relative to the app root with `/` separators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSourceFile {
    pub path: String,
    pub text: String,
}

/// Source positions preserved for validation diagnostics.
#[derive(Debug, Clone, Default)]
pub struct FlowPositions {
    pub file: String,
    pub name: Position,
    pub trigger: Position,
    pub start: Position,
    pub steps: BTreeMap<String, Position>,
    pub uses: BTreeMap<String, Position>,
    pub with_entries: BTreeMap<(String, String), Position>,
    pub timeouts: BTreeMap<String, Position>,
    pub selectors: BTreeMap<(String, String), Position>,
}

/// Parsed Flow AST shared between the YAML reader and the typed Rust builder.
#[derive(Debug, Clone)]
pub struct FlowAst {
    pub flow_version: u32,
    pub name: String,
    pub revision: u32,
    pub trigger: Trigger,
    pub start: String,
    pub steps: BTreeMap<String, FlowStep>,
    pub positions: FlowPositions,
}

fn origin() -> Position {
    Position { line: 1, column: 1 }
}

/// Parse one `flows/<name>.yaml` source file into a [`FlowAst`].
pub fn parse_flow_file(file: &FlowSourceFile) -> (Option<FlowAst>, Vec<Diagnostic>) {
    let mut diags = Vec::new();
    let Some(rest) = file.path.strip_prefix("flows/") else {
        diags.push(Diagnostic::error(
            "unexpected_file",
            &file.path,
            origin(),
            format!("`{}` is not inside `flows/`", file.path),
        ));
        return (None, diags);
    };
    let Some(stem) = rest.strip_suffix(".yaml") else {
        let help = if rest.ends_with(".yml") {
            " (rename it to `.yaml`)"
        } else {
            ""
        };
        diags.push(Diagnostic::error(
            "unexpected_file",
            &file.path,
            origin(),
            format!("`{}` is not a `.yaml` file{help}", file.path),
        ));
        return (None, diags);
    };
    if stem.contains('/') {
        diags.push(Diagnostic::error(
            "unexpected_file",
            &file.path,
            origin(),
            format!("`{}` is nested too deeply under `flows/`", file.path),
        ));
        return (None, diags);
    }

    let node = match yaml::parse(&file.path, &file.text) {
        Ok(n) => n,
        Err(err) => return (None, err),
    };

    let mut positions = FlowPositions {
        file: file.path.clone(),
        ..FlowPositions::default()
    };
    let mut ctx = Ctx {
        file: &file.path,
        diags: &mut diags,
    };

    let Some(mut m) = MapReader::new(
        &mut ctx,
        &node,
        "a flow file",
        &[
            "flow_version",
            "name",
            "revision",
            "trigger",
            "start",
            "steps",
        ],
    ) else {
        return (None, diags);
    };

    let flow_version = m
        .require(&mut ctx, "flow_version")
        .and_then(|n| match n.value {
            Value::Int(v) if v == i64::from(FLOW_VERSION) => Some(FLOW_VERSION),
            Value::Int(v) => {
                ctx.error_help(
                    "unsupported_flow_version",
                    n.position,
                    format!("flow_version {v} is not supported"),
                    format!("the supported version is {FLOW_VERSION}"),
                );
                None
            }
            _ => {
                ctx.error(
                    "wrong_type",
                    n.position,
                    format!("flow_version must be the integer {FLOW_VERSION}"),
                );
                None
            }
        });

    let name_node = m.require(&mut ctx, "name");
    let name = name_node.and_then(|n| {
        positions.name = n.position;
        read_name(&mut ctx, n, "name")
    });
    if let (Some(n_str), Some(n_node)) = (&name, name_node)
        && n_str != stem
    {
        ctx.error_help(
            "name_mismatch",
            n_node.position,
            format!("flow `{n_str}` must be defined in `flows/{n_str}.yaml`"),
            format!("rename the file or change `name` to `{stem}`"),
        );
    }

    let revision = m
        .require(&mut ctx, "revision")
        .and_then(|n| read_u32(&mut ctx, n, "revision", 1, u32::MAX));

    let trigger = m.require(&mut ctx, "trigger").and_then(|n| {
        positions.trigger = n.position;
        read_trigger(&mut ctx, n)
    });

    let start = m.require(&mut ctx, "start").and_then(|n| {
        positions.start = n.position;
        read_name(&mut ctx, n, "start")
    });

    let mut steps = BTreeMap::new();
    if let Some(steps_node) = m.require(&mut ctx, "steps")
        && let Some(sm) = MapReader::new(&mut ctx, steps_node, "steps", &[])
    {
        if sm.entries().is_empty() {
            ctx.error(
                "empty_steps",
                steps_node.position,
                "a flow needs at least one step",
            );
        }
        for e in sm.entries() {
            if !falak_core::reader::is_name(&e.key) {
                ctx.error_help(
                    "invalid_name",
                    e.key_position,
                    format!("step id `{}` is not valid", e.key),
                    "use lowercase letters, digits and underscores, starting with a letter",
                );
                continue;
            }
            positions.steps.insert(e.key.clone(), e.key_position);
            if let Some(step) = read_step(&mut ctx, &e.key, &e.value, &mut positions) {
                steps.insert(e.key.clone(), step);
            }
        }
    }

    m.finish(&mut ctx);

    if falak_core::diagnostics::has_errors(&diags) {
        return (None, diags);
    }
    let (Some(flow_version), Some(name), Some(revision), Some(trigger), Some(start)) =
        (flow_version, name, revision, trigger, start)
    else {
        return (None, diags);
    };
    (
        Some(FlowAst {
            flow_version,
            name,
            revision,
            trigger,
            start,
            steps,
            positions,
        }),
        diags,
    )
}

fn read_trigger(ctx: &mut Ctx, node: &Node) -> Option<Trigger> {
    let mut m = MapReader::new(
        ctx,
        node,
        "trigger",
        &[
            "kind",
            "input",
            "event",
            "cron",
            "binding",
            "media_types",
            "flow",
            "outcome",
        ],
    )?;
    let kind_node = m.require(ctx, "kind")?;
    let kind = read_str(ctx, kind_node, "trigger.kind")?;
    let out = match kind {
        "manual" => {
            let input = m
                .require(ctx, "input")
                .and_then(|n| read_name(ctx, n, "trigger.input"));
            input.map(|input| Trigger::Manual { input })
        }
        "event" => {
            let event = m
                .require(ctx, "event")
                .and_then(|n| read_name(ctx, n, "trigger.event"));
            event.map(|event| Trigger::Event { event })
        }
        "schedule" => {
            let cron = m
                .require(ctx, "cron")
                .and_then(|n| read_str(ctx, n, "trigger.cron").map(str::to_string));
            if let Some(c) = &cron
                && c.trim().is_empty()
            {
                ctx.error(
                    "invalid_value",
                    node.position,
                    "trigger.cron cannot be empty",
                );
            }
            cron.map(|cron| Trigger::Schedule { cron })
        }
        "webhook" => {
            let binding = m
                .require(ctx, "binding")
                .and_then(|n| read_name(ctx, n, "trigger.binding"));
            binding.map(|binding| Trigger::Webhook { binding })
        }
        "document_arrival" => {
            let media_types = m
                .take("media_types")
                .map(|n| {
                    falak_core::reader::read_list(ctx, n, "media_types", |c, x| {
                        read_str(c, x, "media_type").map(str::to_string)
                    })
                })
                .unwrap_or_default();
            Some(Trigger::DocumentArrival { media_types })
        }
        "flow_completed" => {
            let flow = m
                .require(ctx, "flow")
                .and_then(|n| read_name(ctx, n, "trigger.flow"));
            let outcome = m
                .take("outcome")
                .and_then(|n| read_name(ctx, n, "trigger.outcome"));
            flow.map(|flow| Trigger::FlowCompleted { flow, outcome })
        }
        other => {
            const ALLOWED: [&str; 6] = [
                "manual",
                "event",
                "schedule",
                "webhook",
                "document_arrival",
                "flow_completed",
            ];
            let help = closest(other, &ALLOWED).map_or_else(
                || format!("allowed: {}", ALLOWED.join(", ")),
                |c| format!("did you mean `{c}`?"),
            );
            ctx.error_help(
                "invalid_value",
                kind_node.position,
                format!("unknown trigger kind `{other}`"),
                help,
            );
            None
        }
    };
    m.finish(ctx);
    out
}

fn read_step(
    ctx: &mut Ctx,
    id: &str,
    node: &Node,
    positions: &mut FlowPositions,
) -> Option<FlowStep> {
    let entries = node.as_map()?;
    let has_uses = entries.iter().any(|e| e.key == "uses");
    let has_kind = entries.iter().any(|e| e.key == "kind");
    if has_uses && has_kind {
        ctx.error(
            "invalid_step",
            node.position,
            format!("step `{id}` cannot declare both `uses` and `kind`"),
        );
        return None;
    }

    let kind = if has_uses {
        read_action_step(ctx, id, node, positions)?
    } else if has_kind {
        let kind_node = node.get("kind")?;
        let kind_str = read_str(ctx, kind_node, &format!("steps.{id}.kind"))?;
        match kind_str {
            "approval" => read_approval_step(ctx, id, node, positions)?,
            "switch" => read_switch_step(ctx, id, node, positions)?,
            "fork" => read_fork_step(ctx, id, node)?,
            "join" => read_join_step(ctx, id, node)?,
            "wait" => read_wait_step(ctx, id, node, positions)?,
            "delay" => read_delay_step(ctx, id, node)?,
            "transform" => read_transform_step(ctx, id, node, positions)?,
            "map" => read_map_step(ctx, id, node, positions)?,
            "subflow" => read_subflow_step(ctx, id, node, positions)?,
            "end" => read_end_step(ctx, id, node)?,
            other => {
                const ALLOWED: [&str; 10] = [
                    "approval",
                    "switch",
                    "fork",
                    "join",
                    "wait",
                    "delay",
                    "transform",
                    "map",
                    "subflow",
                    "end",
                ];
                let help = closest(other, &ALLOWED).map_or_else(
                    || {
                        format!(
                            "allowed kinds: {} (or `uses:` for an action)",
                            ALLOWED.join(", ")
                        )
                    },
                    |c| format!("did you mean `{c}`?"),
                );
                ctx.error_help(
                    "invalid_value",
                    kind_node.position,
                    format!("unknown step kind `{other}`"),
                    help,
                );
                return None;
            }
        }
    } else {
        ctx.error_help(
            "missing_key",
            node.position,
            format!("step `{id}` needs either `uses` (action) or `kind`"),
            "add `uses: <op>@<version>` or `kind: approval|switch|fork|join|wait|end`",
        );
        return None;
    };

    Some(FlowStep {
        id: id.to_string(),
        kind,
    })
}

fn read_action_step(
    ctx: &mut Ctx,
    id: &str,
    node: &Node,
    positions: &mut FlowPositions,
) -> Option<StepKind> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("step `{id}`"),
        &[
            "uses",
            "with",
            "next",
            "retry",
            "timeout_seconds",
            "on_error",
            "compensate",
        ],
    )?;
    let uses = m.require(ctx, "uses").and_then(|n| {
        positions.uses.insert(id.to_string(), n.position);
        read_str(ctx, n, "uses").map(str::to_string)
    });
    let mut with = BTreeMap::new();
    if let Some(with_node) = m.take("with")
        && let Some(wm) = MapReader::new(ctx, with_node, &format!("steps.{id}.with"), &[])
    {
        for e in wm.entries() {
            positions
                .with_entries
                .insert((id.to_string(), e.key.clone()), e.key_position);
            if let Some(val) = node_to_json(ctx, &e.value, &format!("steps.{id}.with.{}", e.key)) {
                with.insert(e.key.clone(), val);
            }
        }
    }
    let next = m
        .require(ctx, "next")
        .and_then(|n| read_name(ctx, n, "next"));
    let retry = m.take("retry").and_then(|n| read_retry(ctx, id, n));
    let timeout_seconds = m.take("timeout_seconds").and_then(|n| {
        positions.timeouts.insert(id.to_string(), n.position);
        read_u32(ctx, n, "timeout_seconds", 1, u32::MAX)
    });
    let on_error = m
        .take("on_error")
        .and_then(|n| read_name(ctx, n, "on_error"));
    let compensate = m
        .take("compensate")
        .and_then(|n| read_name(ctx, n, "compensate"));
    m.finish(ctx);
    Some(StepKind::Action {
        uses: uses?,
        with,
        next: next?,
        retry,
        timeout_seconds,
        on_error,
        compensate,
    })
}

fn read_retry(ctx: &mut Ctx, id: &str, node: &Node) -> Option<RetryPolicy> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("steps.{id}.retry"),
        &["max_attempts", "initial_backoff_ms", "max_backoff_ms"],
    )?;
    let default = RetryPolicy::default();
    let max_attempts = m
        .take("max_attempts")
        .and_then(|n| read_u32(ctx, n, "max_attempts", 1, 100))
        .unwrap_or(default.max_attempts);
    let initial_backoff_ms = m
        .take("initial_backoff_ms")
        .and_then(|n| {
            let v = read_int(ctx, n, "initial_backoff_ms")?;
            if v < 0 {
                ctx.error(
                    "out_of_range",
                    n.position,
                    "initial_backoff_ms cannot be negative",
                );
                None
            } else {
                Some(v as u64)
            }
        })
        .unwrap_or(default.initial_backoff_ms);
    let max_backoff_ms = m
        .take("max_backoff_ms")
        .and_then(|n| {
            let v = read_int(ctx, n, "max_backoff_ms")?;
            if v < 0 {
                ctx.error(
                    "out_of_range",
                    n.position,
                    "max_backoff_ms cannot be negative",
                );
                None
            } else {
                Some(v as u64)
            }
        })
        .unwrap_or(default.max_backoff_ms);
    if initial_backoff_ms > max_backoff_ms {
        ctx.error(
            "out_of_range",
            node.position,
            "initial_backoff_ms cannot exceed max_backoff_ms",
        );
    }
    m.finish(ctx);
    Some(RetryPolicy {
        max_attempts,
        initial_backoff_ms,
        max_backoff_ms,
    })
}

fn read_approval_step(
    ctx: &mut Ctx,
    id: &str,
    node: &Node,
    positions: &mut FlowPositions,
) -> Option<StepKind> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("step `{id}`"),
        &[
            "kind",
            "subject",
            "role",
            "timeout_seconds",
            "routes",
            "allow_self_approval",
        ],
    )?;
    let _ = m.take("kind");
    let subject = m.require(ctx, "subject").and_then(|n| {
        positions
            .selectors
            .insert((id.to_string(), "subject".into()), n.position);
        read_str(ctx, n, "subject").map(str::to_string)
    });
    let role = m
        .require(ctx, "role")
        .and_then(|n| read_name(ctx, n, "role"));
    let timeout_seconds = m
        .require(ctx, "timeout_seconds")
        .and_then(|n| read_u32(ctx, n, "timeout_seconds", 1, u32::MAX));
    let allow_self_approval = m
        .take("allow_self_approval")
        .and_then(|n| read_bool(ctx, n, "allow_self_approval"));
    let routes = m.require(ctx, "routes").and_then(|n| {
        let mut rm = MapReader::new(
            ctx,
            n,
            &format!("steps.{id}.routes"),
            &["approved", "rejected", "expired"],
        )?;
        let approved = rm
            .require(ctx, "approved")
            .and_then(|x| read_name(ctx, x, "routes.approved"));
        let rejected = rm
            .require(ctx, "rejected")
            .and_then(|x| read_name(ctx, x, "routes.rejected"));
        let expired = rm
            .require(ctx, "expired")
            .and_then(|x| read_name(ctx, x, "routes.expired"));
        rm.finish(ctx);
        Some(ApprovalRoutes {
            approved: approved?,
            rejected: rejected?,
            expired: expired?,
        })
    });
    m.finish(ctx);
    Some(StepKind::Approval {
        subject: subject?,
        role: role?,
        timeout_seconds: timeout_seconds?,
        routes: routes?,
        allow_self_approval,
    })
}

fn read_switch_step(
    ctx: &mut Ctx,
    id: &str,
    node: &Node,
    positions: &mut FlowPositions,
) -> Option<StepKind> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("step `{id}`"),
        &["kind", "value", "cases", "default"],
    )?;
    let _ = m.take("kind");
    let value = m.require(ctx, "value").and_then(|n| {
        positions
            .selectors
            .insert((id.to_string(), "value".into()), n.position);
        read_str(ctx, n, "value").map(str::to_string)
    });
    let mut cases = Vec::new();
    if let Some(cn) = m.require(ctx, "cases") {
        let Value::Seq(items) = &cn.value else {
            ctx.error(
                "wrong_type",
                cn.position,
                format!("cases must be a list, found {}", kind_name(&cn.value)),
            );
            return None;
        };
        if items.is_empty() {
            ctx.error("empty_list", cn.position, "switch `cases` cannot be empty");
        }
        for item in items {
            let Some(mut cm) = MapReader::new(ctx, item, "switch case", &["op", "equals", "next"])
            else {
                continue;
            };
            let op = cm
                .take("op")
                .and_then(|x| read_str(ctx, x, "case.op").map(str::to_string));
            let equals = cm
                .require(ctx, "equals")
                .and_then(|x| node_to_json(ctx, x, "case.equals"));
            let next = cm
                .require(ctx, "next")
                .and_then(|x| read_name(ctx, x, "case.next"));
            cm.finish(ctx);
            if let (Some(equals), Some(next)) = (equals, next) {
                cases.push(SwitchCase { op, equals, next });
            }
        }
    }
    let default = m
        .require(ctx, "default")
        .and_then(|n| read_name(ctx, n, "default"));
    m.finish(ctx);
    Some(StepKind::Switch {
        value: value?,
        cases,
        default: default?,
    })
}

fn read_fork_step(ctx: &mut Ctx, id: &str, node: &Node) -> Option<StepKind> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("step `{id}`"),
        &["kind", "branches", "join"],
    )?;
    let _ = m.take("kind");
    let branches = m.require(ctx, "branches").map(|n| {
        falak_core::reader::read_list(ctx, n, "branches", |c, x| read_name(c, x, "branch"))
    });
    let join = m
        .require(ctx, "join")
        .and_then(|n| read_name(ctx, n, "join"));
    m.finish(ctx);
    Some(StepKind::Fork {
        branches: branches?,
        join: join?,
    })
}

fn read_join_step(ctx: &mut Ctx, id: &str, node: &Node) -> Option<StepKind> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("step `{id}`"),
        &["kind", "branches", "next"],
    )?;
    let _ = m.take("kind");
    let branches = m.require(ctx, "branches").map(|n| {
        falak_core::reader::read_list(ctx, n, "branches", |c, x| read_name(c, x, "branch"))
    });
    let next = m
        .require(ctx, "next")
        .and_then(|n| read_name(ctx, n, "next"));
    m.finish(ctx);
    Some(StepKind::Join {
        branches: branches?,
        next: next?,
    })
}

fn read_wait_step(
    ctx: &mut Ctx,
    id: &str,
    node: &Node,
    positions: &mut FlowPositions,
) -> Option<StepKind> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("step `{id}`"),
        &[
            "kind",
            "correlation_key",
            "timeout_seconds",
            "on_signal",
            "on_timeout",
        ],
    )?;
    let _ = m.take("kind");
    let correlation_key = m.take("correlation_key").and_then(|n| {
        positions
            .selectors
            .insert((id.to_string(), "correlation_key".into()), n.position);
        read_str(ctx, n, "correlation_key").map(str::to_string)
    });
    let timeout_seconds = m
        .require(ctx, "timeout_seconds")
        .and_then(|n| read_u32(ctx, n, "timeout_seconds", 1, u32::MAX));
    let on_signal = m
        .take("on_signal")
        .and_then(|n| read_name(ctx, n, "on_signal"));
    let on_timeout = m
        .require(ctx, "on_timeout")
        .and_then(|n| read_name(ctx, n, "on_timeout"));
    m.finish(ctx);
    Some(StepKind::Wait {
        correlation_key,
        timeout_seconds: timeout_seconds?,
        on_signal,
        on_timeout: on_timeout?,
    })
}

fn read_delay_step(ctx: &mut Ctx, id: &str, node: &Node) -> Option<StepKind> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("step `{id}`"),
        &["kind", "seconds", "next"],
    )?;
    let _ = m.take("kind");
    let seconds = m
        .require(ctx, "seconds")
        .and_then(|n| read_u32(ctx, n, "seconds", 1, 31_536_000));
    let next = m
        .require(ctx, "next")
        .and_then(|n| read_name(ctx, n, "next"));
    m.finish(ctx);
    Some(StepKind::Delay {
        seconds: seconds?,
        next: next?,
    })
}

fn read_transform_step(
    ctx: &mut Ctx,
    id: &str,
    node: &Node,
    positions: &mut FlowPositions,
) -> Option<StepKind> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("step `{id}`"),
        &["kind", "map", "filter", "aggregate", "set_vars", "next"],
    )?;
    let _ = m.take("kind");
    let mut map = BTreeMap::new();
    if let Some(mn) = m.take("map")
        && let Some(mm) = MapReader::new(ctx, mn, &format!("steps.{id}.map"), &[])
    {
        for e in mm.entries() {
            positions
                .with_entries
                .insert((id.to_string(), e.key.clone()), e.key_position);
            if let Some(v) = node_to_json(ctx, &e.value, &format!("steps.{id}.map.{}", e.key)) {
                map.insert(e.key.clone(), v);
            }
        }
    }
    let filter = m.take("filter").and_then(|fn_node| {
        let mut fm = MapReader::new(
            ctx,
            fn_node,
            &format!("steps.{id}.filter"),
            &["source", "field", "op", "value"],
        )?;
        let source = fm
            .require(ctx, "source")
            .and_then(|n| read_str(ctx, n, "filter.source").map(str::to_string));
        let field = fm
            .require(ctx, "field")
            .and_then(|n| read_str(ctx, n, "filter.field").map(str::to_string));
        let op = fm
            .require(ctx, "op")
            .and_then(|n| read_str(ctx, n, "filter.op").map(str::to_string));
        let value = fm
            .require(ctx, "value")
            .and_then(|n| node_to_json(ctx, n, "filter.value"));
        fm.finish(ctx);
        Some(FilterSpec {
            source: source?,
            field: field?,
            op: op?,
            value: value?,
        })
    });
    let aggregate = m.take("aggregate").and_then(|an_node| {
        let mut am = MapReader::new(
            ctx,
            an_node,
            &format!("steps.{id}.aggregate"),
            &["source", "field", "op"],
        )?;
        let source = am
            .require(ctx, "source")
            .and_then(|n| read_str(ctx, n, "aggregate.source").map(str::to_string));
        let field = am
            .take("field")
            .and_then(|n| read_str(ctx, n, "aggregate.field").map(str::to_string));
        let op = am
            .require(ctx, "op")
            .and_then(|n| read_str(ctx, n, "aggregate.op").map(str::to_string));
        am.finish(ctx);
        Some(AggregateSpec {
            source: source?,
            field,
            op: op?,
        })
    });
    let mut set_vars = BTreeMap::new();
    if let Some(vn) = m.take("set_vars")
        && let Some(vm) = MapReader::new(ctx, vn, &format!("steps.{id}.set_vars"), &[])
    {
        for e in vm.entries() {
            if let Some(v) = node_to_json(ctx, &e.value, &format!("steps.{id}.set_vars.{}", e.key))
            {
                set_vars.insert(e.key.clone(), v);
            }
        }
    }
    let next = m
        .require(ctx, "next")
        .and_then(|n| read_name(ctx, n, "next"));
    m.finish(ctx);
    Some(StepKind::Transform {
        map,
        filter,
        aggregate,
        set_vars,
        next: next?,
    })
}

fn read_map_step(
    ctx: &mut Ctx,
    id: &str,
    node: &Node,
    positions: &mut FlowPositions,
) -> Option<StepKind> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("step `{id}`"),
        &["kind", "items", "uses", "with", "max_items", "next"],
    )?;
    let _ = m.take("kind");
    let items = m.require(ctx, "items").and_then(|n| {
        positions
            .selectors
            .insert((id.to_string(), "items".into()), n.position);
        read_str(ctx, n, "items").map(str::to_string)
    });
    let uses = m.require(ctx, "uses").and_then(|n| {
        positions.uses.insert(id.to_string(), n.position);
        read_str(ctx, n, "uses").map(str::to_string)
    });
    let mut with = BTreeMap::new();
    if let Some(with_node) = m.take("with")
        && let Some(wm) = MapReader::new(ctx, with_node, &format!("steps.{id}.with"), &[])
    {
        for e in wm.entries() {
            if let Some(val) = node_to_json(ctx, &e.value, &format!("steps.{id}.with.{}", e.key)) {
                with.insert(e.key.clone(), val);
            }
        }
    }
    let max_items = m
        .take("max_items")
        .and_then(|n| read_u32(ctx, n, "max_items", 1, MAX_MAP_ITEMS))
        .unwrap_or(100);
    let next = m
        .require(ctx, "next")
        .and_then(|n| read_name(ctx, n, "next"));
    m.finish(ctx);
    Some(StepKind::Map {
        items: items?,
        uses: uses?,
        with,
        max_items,
        next: next?,
    })
}

fn read_subflow_step(
    ctx: &mut Ctx,
    id: &str,
    node: &Node,
    positions: &mut FlowPositions,
) -> Option<StepKind> {
    let mut m = MapReader::new(
        ctx,
        node,
        &format!("step `{id}`"),
        &["kind", "flow", "input", "next"],
    )?;
    let _ = m.take("kind");
    let flow = m
        .require(ctx, "flow")
        .and_then(|n| read_name(ctx, n, "flow"));
    let mut input = BTreeMap::new();
    if let Some(in_node) = m.take("input")
        && let Some(im) = MapReader::new(ctx, in_node, &format!("steps.{id}.input"), &[])
    {
        for e in im.entries() {
            positions
                .with_entries
                .insert((id.to_string(), e.key.clone()), e.key_position);
            if let Some(val) = node_to_json(ctx, &e.value, &format!("steps.{id}.input.{}", e.key)) {
                input.insert(e.key.clone(), val);
            }
        }
    }
    let next = m
        .require(ctx, "next")
        .and_then(|n| read_name(ctx, n, "next"));
    m.finish(ctx);
    Some(StepKind::Subflow {
        flow: flow?,
        input,
        next: next?,
    })
}

fn read_end_step(ctx: &mut Ctx, id: &str, node: &Node) -> Option<StepKind> {
    let mut m = MapReader::new(ctx, node, &format!("step `{id}`"), &["kind", "outcome"])?;
    let _ = m.take("kind");
    let outcome = m
        .require(ctx, "outcome")
        .and_then(|n| read_name(ctx, n, "outcome"));
    m.finish(ctx);
    Some(StepKind::End { outcome: outcome? })
}

fn node_to_json(ctx: &mut Ctx, node: &Node, what: &str) -> Option<JsonValue> {
    match &node.value {
        Value::Null => Some(JsonValue::Null),
        Value::Bool(b) => Some(JsonValue::Bool(*b)),
        Value::Int(i) => Some(JsonValue::from(*i)),
        Value::Float(_) => {
            ctx.error_help(
                "float_not_allowed",
                node.position,
                format!("floating-point numbers are not allowed in `{what}`"),
                "use an integer (minor units / basis points) or a quoted string",
            );
            None
        }
        Value::Str(s) => Some(JsonValue::String(s.clone())),
        Value::Seq(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(node_to_json(ctx, item, what)?);
            }
            Some(JsonValue::Array(out))
        }
        Value::Map(entries) => {
            let mut map = serde_json::Map::new();
            for e in entries {
                let v = node_to_json(ctx, &e.value, what)?;
                map.insert(e.key.clone(), v);
            }
            Some(JsonValue::Object(map))
        }
    }
}

/// Convenience helper returning `read_bool` without unused warning on strict readers.
#[allow(dead_code)]
fn _keep_bool(ctx: &mut Ctx, n: &Node, w: &str) -> Option<bool> {
    read_bool(ctx, n, w)
}
