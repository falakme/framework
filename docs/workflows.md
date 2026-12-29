# Workflows: YAML, Rust Builder & Approvals

Falak Flow compiles both `flows/*.yaml` and the Rust `FlowBuilder` API into the same canonical `FlowPlan` IR and SHA-256 hash.

## Triggers

- `manual`, `http` / API, signed `webhook` (HMAC + nonce replay protection), `schedule` (UTC cron), `entity_event`, `app_event`, `document_arrival`, `flow_completed`.

## Control-flow primitives

- Sequential actions (`uses: name@semver`), `on_error`, `compensate`, retry policies (`max_attempts`, `initial_backoff_ms`, `max_backoff_ms`).
- `switch` with operators: `eq`/`equals`, `ne`, `gt`, `gte`, `lt`, `lte`, `exists`, `in`.
- `fork` and `join` with static scope validation (single-step, multi-step, nested, conditional branches).
- `delay` (seconds), `wait` (external signal + timeout), `approval` (role + revision/digest binding + `allow_self_approval: false` SoD).
- `transform` (`map`, `filter`, `aggregate`, `set_vars`, `$vars.*`).
- `map` (bounded fan-out, max `MAX_MAP_ITEMS = 1000`).
- `subflow` (bounded recursion, max `MAX_SUBFLOW_DEPTH = 5`).

## Example: YAML workflow with human approval

```yaml
flow_version: 1
name: ticket_approval
revision: 1
trigger: { kind: manual, input: ticket_ref }
start: classify
steps:
  classify:
    uses: ai.classify@1.0.0
    with: { binding: ticket_labels, ticket: "$input" }
    next: confirm
  confirm:
    kind: approval
    subject: "$steps.classify.output"
    role: supervisor
    timeout_seconds: 86400
    allow_self_approval: false
    routes: { approved: record, rejected: returned, expired: overdue }
  record:
    uses: core.command@1.0.0
    with:
      command: record_category
      id: "$input.id"
      category: "$steps.classify.output.category"
    next: done
  returned: { kind: end, outcome: revision_requested }
  overdue: { kind: end, outcome: escalation_required }
  done: { kind: end, outcome: recorded }
```

## Example: Equivalent Rust `FlowBuilder`

```rust
use falak_flow::{ApprovalRoutes, FlowBuilder, OperationCatalog};
use serde_json::json;

let plan = FlowBuilder::manual("ticket_approval", 1, "ticket_ref")
    .step(
        "classify",
        "ai.classify@1.0.0",
        [("binding", json!("ticket_labels")), ("ticket", json!("$input"))],
        "confirm",
    )
    .approval(
        "confirm",
        "$steps.classify.output",
        "supervisor",
        86_400,
        ApprovalRoutes {
            approved: "record".into(),
            rejected: "returned".into(),
            expired: "overdue".into(),
        },
    )
    .step(
        "record",
        "core.command@1.0.0",
        [
            ("command", json!("record_category")),
            ("id", json!("$input.id")),
            ("category", json!("$steps.classify.output.category")),
        ],
        "done",
    )
    .end("returned", "revision_requested")
    .end("overdue", "escalation_required")
    .end("done", "recorded")
    .finish(&core_ir, &OperationCatalog::with_builtins())?;
```

## Simulation & historical replay

```sh
falak flow simulate ticket_approval . --input fixtures/ticket.json --decision approved --json
falak flow replay <run_id> . --offline --json
```

Simulator exit codes: `0` Succeeded, `2` Waiting, `3` Failed/NeedsAttention/Cancelled, `4` Incomplete (step limit reached).
Offline replay uses pinned revisions and recorded outputs/decisions with zero network, model, or database writes.
