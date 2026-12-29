# Falak Flow Specification

**Version 1 (preview) · 29 December 2026 · ADR-0012**

This document specifies **Falak Flow**, the optional durable automation layer for Falak OS. It is separate from the frozen v1 Core IR (`SCHEMA_SPECIFICATION.md`) and v1 cross-app sagas (`FEDERATION_SPECIFICATION.md`).

---

## 1. Scope and Compatibility Promise

- A Core app **without** `flows/*.yaml` must produce identical Core artifacts (`falak.lock`, `.falak/ir.json`, OpenAPI description, and generated TypeScript client) whether built with or without Flow features.
- `workflows/*.yaml` remains exclusively for v1 Office sagas. Flow graphs live in `flows/*.yaml` and use `flow_version: 1`.
- **Native-first execution:** Flow execution targets native hosts backed by SQLite or PostgreSQL. An app whose `drivers` list contains no native driver (`sqlite` or `postgres`) fails Flow validation (`unsupported_driver`). `falak deploy` rejects apps containing `flows/` before invoking edge tooling.
- The portable compiler and pure transition engine (`falak-flow`) perform no I/O and compile for `wasm32-unknown-unknown`.

---

## 2. File Layout

```text
my-app/
  app.yaml
  entities/*.yaml
  policies/*.yaml
  commands/*.yaml
  flows/<name>.yaml          # Flow source file; stem must equal `name`
  falak.lock                 # Existing Core lock (unchanged)
  falak-flow.lock            # Sidecar Flow lock linked to Core `ir_hash`
  .falak/ir.json             # Existing Core IR (unchanged)
  .falak/flows/<name>.json   # Compiled canonical FlowPlan
```

Build outputs are staged first and swapped atomically after validating the Core/Flow digest pair so a broken flow never overwrites a valid prior build.

---

## 3. Declarative YAML Grammar (`flow_version: 1`)

Flow files use the same strict YAML subset as Core (`falak_core::yaml`): duplicate keys, anchors, aliases, merge keys, tags, multiple documents and non-string keys are rejected with file, line and column diagnostics.

Top-level mapping keys:

| Key | Required | Type | Notes |
|---|---|---|---|
| `flow_version` | yes | integer | Must be `1`. |
| `name` | yes | name | `^[a-z][a-z0-9_]{0,62}$`; must match filename stem in `flows/<name>.yaml`. |
| `revision` | yes | integer | `>= 1`. |
| `trigger` | yes | mapping | See triggers below. |
| `start` | yes | name | ID of the initial step in `steps`. |
| `steps` | yes | mapping | Map of step ID to step definition. Non-empty. |

Unknown keys are errors.

### 3.1 Triggers

```yaml
trigger: { kind: manual, input: ticket_ref }
trigger: { kind: event, event: ticket_created }
trigger: { kind: schedule, cron: "0 9 * * *" }
trigger: { kind: webhook, binding: support_inbound }
```

For `kind: event`, `event` must match an event in the compiled Core IR (`events` or `subscriptions`).

### 3.2 Steps

Every step is either an action (uses `uses:`) or a control-flow node (uses `kind:`). Specifying both `uses` and `kind` on the same step is an error.

1. **Action** (`uses: <name>@<MAJOR.MINOR.PATCH>`):
   - `uses` (required): exact pinned operation identifier in the catalog.
   - `with` (optional, mapping): typed input values or `$` selectors. Floats are disallowed.
   - `next` (required): ID of successor step.
   - `retry` (optional, mapping): `max_attempts` (`>= 1`), `initial_backoff_ms`, `max_backoff_ms`. Defaults to 3 attempts, 1000 ms initial, 30 000 ms max.
   - `timeout_seconds` (optional, integer `>= 1`): must not exceed the descriptor's `max_timeout_seconds`.

2. **Approval** (`kind: approval`):
   - `subject` (required, selector): `$input` / `$steps.<id>.output...` value pinned by digest.
   - `role` (required, name): required reviewer role.
   - `timeout_seconds` (required, integer `>= 1`): deadline relative to wait creation.
   - `routes` (required, mapping): `{ approved: <step>, rejected: <step>, expired: <step> }`.

3. **Switch** (`kind: switch`):
   - `value` (required, selector): value to compare.
   - `cases` (required, non-empty list): `{ equals: <literal>, next: <step> }`.
   - `default` (required, name): fallback step when no case matches or value is missing.

4. **Fork** (`kind: fork`):
   - `branches` (required, list of `>= 2` unique step IDs).
   - `join` (required, name): ID of the matching `join` step.

5. **Join** (`kind: join`):
   - `branches` (required, list of `>= 2` unique step IDs): expected arriving branches.
   - `next` (required, name): successor released once all required branches succeed.

6. **Wait** (`kind: wait`):
   - `correlation_key` (optional, selector or string).
   - `timeout_seconds` (required, integer `>= 1`).
   - `on_signal` (optional, name): step taken on matching signal.
   - `on_timeout` (required, name): step taken on deadline expiry.

7. **End** (`kind: end`):
   - `outcome` (required, name): terminal outcome label.

### 3.3 Typed Selectors

Strings beginning with `$` are parsed as selectors. Allowed forms:

- `$input` or `$input.<field>[.<field>...]`
- `$steps.<step_id>.output` or `$steps.<step_id>.output.<field>[.<field>...]`

Each path segment must match `^[a-z][a-z0-9_]{0,62}$`. A `$steps.<step_id>.output` selector may only reference a step that exists and **strictly precedes** the referencing step along graph reachability. Arbitrary expressions are rejected.

---

## 4. Operation Contract

Every action step resolves to a registered `Descriptor`:

- `name`: dot-separated lowercase identifier segments (e.g. `core.command`).
- `version`: exact `MAJOR.MINOR.PATCH` string (e.g. `1.0.0`).
- `capabilities`: requested runtime capabilities.
- `effect_class`: `pure`, `read_or_inference`, `idempotent_write`, or `non_idempotent_write`.
- `classification`: `public`, `internal`, `confidential`, or `restricted`.
- `default_timeout_seconds`, `max_timeout_seconds`.
- `host_api`: compatible host API version string.
- `input_schema`, `output_schema`, `config_schema`: JSON Schema values.

Duplicate `name@version` registrations are rejected. Step output metadata is capped at **256 KiB** (`MAX_OUTPUT_BYTES = 262_144`). Large payloads and document bytes must be passed as scoped immutable artifact references.

### Error Taxonomy

`StepError` classifies failures into:

| Class | Automatically retryable |
|---|---|
| `invalid_input` | no |
| `access_denied` | no |
| `temporary` | yes |
| `budget_exhausted` | no |
| `missing_dependency` | no |
| `uncertain_outcome` | no (routes to reconciliation) |

### Built-in Descriptors (v1 preview)

- `core.command@1.0.0` — `idempotent_write`, capability `core.command`, invokes a Core command validated against `ir.commands`.
- `ai.classify@1.0.0` — `read_or_inference`, capability `model.infer`, classifies an input reference using a named binding.
- `documents.extract@1.0.0` — `read_or_inference`, capability `office.compute`, runs a pinned extraction job validated against `ir.jobs` when `with.job` is supplied.

---

## 5. Validation Rules

Both YAML sources and the Rust `FlowBuilder` pass through the same validator:

1. **Driver compatibility:** `ir.app.drivers` must include `sqlite` or `postgres`.
2. **Step references:** `start` and every outgoing edge must reference an existing step.
3. **Reachability:** Every declared step must be reachable from `start`.
4. **Acyclicity:** Implicit cycles are forbidden; DFS 3-color cycle detection reports the offending step ID (`flow_cycle`).
5. **Termination:** Every non-terminal path must be able to reach an `end` step.
6. **Fork/Join symmetry:** Every `fork` must have `>= 2` branches, point to a `join` step, and list the exact same branch set as that `join`.
7. **Operation resolution & timeouts:** Every action `uses` must exist in the catalog, and any explicit `timeout_seconds` must be `<= descriptor.max_timeout_seconds`.
8. **Selector validity:** All `$` strings must be syntactically valid and reference strictly preceding steps.
9. **Core IR cross-checks:**
   - `core.command@1.0.0` requires `with.command` naming a command in `ir.commands`.
   - `documents.extract@1.0.0` validates `with.job` (if present) against `ir.jobs`.
   - `event` triggers validate `event` against `ir.events` and `ir.subscriptions`.

---

## 6. Canonical Hashing and `falak-flow.lock`

`FlowPlan` stores maps (`steps`, `with`, `operations`) in sorted order (`BTreeMap`). `content_hash` is the lowercase hex SHA-256 of the canonical JSON of `FlowPlan` with `content_hash` set to `""`.

`falak-flow.lock` uses deterministic TOML:

```toml
# Generated by `falak build`. Do not edit.
flow_lock_version = 1
framework = "1.1.1"
core_ir_hash = "sha256:<core hash>"

[flows]
"triage" = "rev=1;sha256:<plan hash>"

[operations]
"ai.classify@1.0.0" = "sha256:<schema hash>"
"core.command@1.0.0" = "sha256:<schema hash>"

[sources]
"flows/triage.yaml" = "sha256:<source hash>"
```

YAML and Rust builder definitions with identical logical graphs produce identical `FlowPlan` JSON and `content_hash`.

---

## 7. Pure State Machine Semantics

The pure state machine (`falak_flow::transition::apply`) takes `(plan, &mut state, event, now_ms)` and emits `TransitionCommand`s without performing I/O.

- **Run statuses:** `queued`, `running`, `waiting`, `succeeded`, `needs_attention`, `failed`, `cancelled`.
- **Step statuses:** `blocked`, `ready`, `leased`, `retry_at`, `waiting`, `uncertain`, `succeeded`, `failed`.
- **Wait statuses:** `pending`, `approved`, `rejected`, `expired` (single terminal transition).
- **Lease fencing:** Every `Claim` increments a monotonic `fencing_token`. Late `Complete` or `Fail` events with a mismatched token are rejected with `StaleFence`.
- **Approvals:** Each pending wait records `subject_digest` (SHA-256 of canonical JSON of subject + revision) and `subject_revision`. Decisions with a mismatched digest or revision fail with `StaleSubject`. Decisions on an already resolved or expired wait fail with `WaitConflict`.
- **Approval vs. Timeout race:** Whichever transition executes first (`ResolveWait` or `Tick` past `deadline_ms`) wins atomically; the loser fails with `WaitConflict`.
- **Retries & uncertain effects:** Only `ErrorClass::Temporary` triggers retries up to `max_attempts`, scheduling `retry_at` with exponential backoff capped at `max_backoff_ms`. `ErrorClass::UncertainOutcome` moves the step to `uncertain`, moves the run to `needs_attention` and emits `NeedsReconciliation`.
- **Fork/Join:** A `join` stores its expected branches and releases its `next` step exactly once after all expected branches succeed. A failed required branch blocks release.
- **Cancellation:** Sets `cancelled = true`, marks run `cancelled` and stops scheduling new successors.

---

## 8. Reserved `/flow/v1` HTTP Namespace

Native Flow hosts mount an authenticated sibling router at `/flow/v1` without modifying Core `/v1` or Office routes:

| Route (relative to `/flow/v1`) | Purpose |
|---|---|
| `POST /plans/{name}/runs` | Idempotent start (`202`, deduplicated by request key) |
| `GET /runs/{id}` | Redacted step states, pinned revision and permitted actions |
| `GET /runs/{id}/events` | Scoped timeline with sequence cursor |
| `GET /tasks` | Pending approval tasks authorised for the caller |
| `POST /tasks/{id}/decisions` | Resolve wait with expected subject revision/digest (`409` on conflict) |
| `POST /runs/{id}/cancel` | Stop scheduling and surface pending remote effects |
| `POST /effects/{id}/resolve` | Operator reconciliation with evidence and actor |
| `POST /hooks/{binding}` | Verified webhook delivery (later milestone) |

Every route must enforce tenant, app and role scope independently. Approvals inside Flow do not replace authorization checks on direct Core API or MCP writes.
