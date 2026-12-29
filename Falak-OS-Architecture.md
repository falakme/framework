# Falak OS
## Rust architecture and development plan

**Falak.me · Transition design 0.2 · 29 December 2026 · Framework 1.1.1 baseline**

Transition `falakme/framework` into a code-first AI automation framework. A developer should be able to connect a Falak event to an AI operation, pause for a person, restart the process and finish through a policy-checked command. The same application should run locally and delegate heavy work to Falak Office when enabled.

**Decision.** Keep the repository, CLI and Core app model. Add **Falak Flow** as an optional execution layer in the same workspace. Make automation the main developer experience once two independent applications pass the release tests. “Falak OS” names the overall platform. Flow and the new interfaces below are proposals.

| Planning basis | Scope |
|---|---|
| Reviewed source | [falakme/framework at 3d85750](https://github.com/falakme/framework/tree/3d8575077f231ac7e050edf94a2a747d69ec7aa6), branch main, [Cargo workspace](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/Cargo.toml) |
| First deliverable | Local review that survives a restart and creates one business record |
| Pilot target | Native SQLite and PostgreSQL, one approved inference adapter, private document evaluation and a separate support automation |
| Estimated effort | 10–15 elapsed weeks with two full-time engineers, subject to section 12 |
| Evidence / Implementation status | This transition design has been implemented and verified on native SQLite (with PostgreSQL conformance wired in CI `smoke-postgres`). See [`IMPLEMENTATION_STATUS.md`](./IMPLEMENTATION_STATUS.md) and [`docs/performance.md`](./docs/performance.md). |

## 01 · Transition strategy

| Earlier plan | Repository-based decision |
|---|---|
| Create a new Rust workspace and CLI | Extend the current `crates/*` workspace, `falak` binary and portable compiler. Keep existing package names. |
| Select a general job queue | Delegate container jobs to Office Compute. Persist graph progress and human waits in the app's Flow store. |
| Implement identity, object storage and audit | Integrate existing facilities. Add scoped automation permissions and evidence retention. |
| Use one format for every workflow | Preserve `workflows/*.yaml` sagas. Give `flows/*.yaml` a separately versioned graph format. |
| Treat an AI agent as the basic unit | Retain the inbound MCP server. Add outbound inference and explicit connectors as ordinary operations. |
| Build a new administration platform | Extend Studio with runs and tasks. Expose the same API for custom client frontends. |
| Deploy the full platform everywhere | Launch Flow on native hosts first. Preserve Workers and D1 for existing Core apps. |

**Compatibility promise.** At a fixed framework version, a Core app without Flow should produce identical generated artifacts and retain its existing API, policies, migrations and deployment behaviour. An intentional framework version bump may update generated lock metadata.

**First acceptance test.** A support request produces a suggested category. A supervisor sees the proposal and source revision. Stop and restart the process, approve the same pending task twice, and verify one business record. Repeat with an expired decision and a revised input. Use a fake model. Repeat the exercise with procurement evidence without changing the engine.

## 02 · Target system

```text
 Rust builder       flows/*.yaml        CLI / API / event / timer
       └────────────────┬─────┘                     │
                 Flow compiler                      │
             validate + pin + publish               │
                        └─────────────┬─────────────┘
                                      ▼
                     Falak Flow · native host
                  transitions, timers and waits
                 ┌────────────────┬──────────────────┐
                 ▼                ▼                  ▼
            Flow store       Operations          History
          SQLite or PG        + policy         Studio / SDK
                         ┌────────┼──────────┐
                         ▼        ▼          ▼
                     Falak      Model     Office Compute
                      Core     gateway    optional jobs
                       │          │           │
                    commands   approved   falak-worker
                    and data   endpoint   OCR / extraction
```

Core owns business data and mutations. Flow owns branches, waits, costs and run history. Office owns federation and execution of delegated jobs. Studio reads authorised views and submits decisions. Each application supplies domain logic and branding.

| Mechanism | What it coordinates | Example |
|---|---|---|
| Core command | One authorised business mutation | Record a reviewed ticket category |
| Office saga, `workflows/` | Ordered cross-app commands with optional reverse compensation | Cancel a reservation if fulfilment fails |
| Flow, proposed `flows/` | Branches, model calls, parallel activity, timers and people | Review a revised document and flag affected scores |

A Flow command can emit an event that starts a saga. Define a completion event with a correlation ID when the run needs the result. Give each business action one owner for retries and compensation. Prevent the output event from recursively triggering its own source flow.

### Deployment profiles

| Profile | Runtime | Scope |
|---|---|---|
| Core only | Existing app and driver | No Flow migrations, pollers or model dependencies in the minimal build |
| Local automation | Native binary, SQLite and fixture provider | Offline development, waits, simulation and replay |
| Private automation | Native server, SQLite or PostgreSQL, approved identity and model providers | Real data only after client acceptance of controls |
| Office connected | Private profile plus Office, restricted dispatcher and workers | Containerised extraction and shared compute |
| Workers / D1 | Current edge app | Core remains available. Reject local Flow execution on edge. A later ingress bridge needs independent delivery tests. |

Local runs can use approved in-process operations. Untrusted documents require a restricted worker or approved processing service. Model inference and OCR assets have their own resource costs.

## 03 · Repository integration map

The reviewed lockfile contains 18 Falak packages. Start with the existing interfaces below. Source links point to the reviewed commit.

| Existing code | Reuse | Change or constraint |
|---|---|---|
| [Contracts](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-contracts/src/lib.rs) | Identity, drivers, capability profiles, telemetry, jobs, events and clocks | Separate experimental graph types from frozen traits. |
| [Core loader](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-core/src/load.rs#L149-L169) and [builder](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-core/src/build.rs#L189-L257) | Compiled intermediate representation (IR) and digest | Compile Flow after Core. Keep new files out of the v1 loader. |
| [Source discovery](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-cli/src/project.rs#L17-L57), [watch](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-cli/src/watch.rs) and [serve](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-cli/src/serve.rs) | CLI, development reload and native router assembly | Add a separate reader, paired validation and optional routes. Reload the registry without starting a second coordinator. |
| [Native runtime](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-runtime-native/src/app.rs) and [driver](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-runtime-native/src/driver.rs) | Router, authenticators, request contexts and command checks | Mount a sibling router. Keep scheduling dependencies outside the edge build. |
| [StorageDriver](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-contracts/src/driver.rs) | Native interactive transactions and capability reporting | Implement atomic Flow store methods with concrete driver adapters. Test the async boundary early. |
| [Sagas](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-core/src/events.rs#L177-L256), [outbox](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-runtime-native/src/events.rs) and [federation](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/specifications/FEDERATION_SPECIFICATION.md#135-sagas) | Existing event contracts, delivery and compensation | Add independent Flow receipts. Never take over the relay cursor. |
| [Jobs](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-core/src/jobs.rs), [Compute](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-office/src/compute.rs), [worker](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-worker/src/lib.rs) | Validated job inputs, leases, heartbeats, retries, results and dead letters | Add a durable handoff from a Flow step. Resolve service identity before production. |
| [Falak AI](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-ai/src/lib.rs) | Inbound MCP access as the signed-in user | Outbound inference needs a new gateway. Check permissions again for effects. |
| [Storage](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-storage/src/lib.rs), [egress](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-egress/src/lib.rs) and [vault](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-office/src/vault.rs) | Tenant file keys, type validation, destination rules and secret storage | Add malware scanning, immutable version links and scoped connector bindings. |
| [Studio](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-studio/src/lib.rs) and [Office](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-office/src/routes.rs) | Generated app admin and Office console | Put run details in the app. Keep cross-app summaries redacted. |

### Constraints that affect the design

1. The [federation specification](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/specifications/FEDERATION_SPECIFICATION.md) is frozen at 1.0. Its saga steps represent commands and compensations. Create `specifications/FLOW_SPECIFICATION.md` and an architecture decision record without changing existing v1 wire formats.
2. [Core lock generation](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-core/src/lock.rs) includes the source list and framework version. Give Flow a separate lock linked to the Core IR digest.
3. The [native feature layout](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-runtime-native/Cargo.toml) is shared with edge builds. Test the edge dependency tree and Wasm size budget after adding native adapters.
4. The [HTTP idempotency store](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-runtime-native/src/idempotency.rs) has an in-memory mode. Persist Flow receipts and decisions in the transaction that advances the run.
5. The [changelog](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/CHANGELOG.md) records removal of MCP approvals, PII redaction and AI egress settings in 1.1.1. An approval inside Flow cannot protect a direct API or MCP write unless the business command also enforces it.

## 04 · Workspace and modularity

Start with two new crates. Add the third when introducing inference. Split further modules only when they have a distinct consumer or deployment boundary.

```text
crates/
  falak-flow/                 new, portable, no I/O
    src/{plan,validate,builder,transition,errors}.rs
  falak-flow-runtime/         new, native only
    src/{scheduler,store,registry,approval,effects,api}.rs
    src/adapters/{sqlite,postgres,core,office}.rs
  falak-models/               new, fixture and HTTP model adapters
  falak-cli/                  extend args, project, serve and watch
  falak-studio/               add runs and tasks once the API stabilises
  falak-core/                 retain existing app language and IR
  falak-ai/                   retain inbound MCP
  falak-office/               reuse Compute, specify scoped delegation
  falak-worker/               reuse existing execution protocol
specifications/FLOW_SPECIFICATION.md
testdata/apps/{support_triage,evidence_review}/
scripts/smoke/{flow-recovery,flow-office}.sh
```

### Dependency direction

- **falak-flow** imports portable contracts and serialization types. It owns the builder, validators, graph and pure transition rules. Keep SQL, networking, Tokio and model SDKs out.
- **falak-flow-runtime** depends on Flow, native interfaces and selected storage adapters. It owns scheduling, waits, effects, registry and API. Use an Office client adapter so the server is optional.
- **falak-models** exposes provider operations without calling back into the scheduler. Keep fixture execution offline. Register model operations at composition time.
- **falak-cli** composes the selected components. Add `flow`, `flow-postgres`, `flow-models` and `flow-office` as additive features. Keep default builds stable during preview. A binary without Flow must clearly reject an automation launch.
- **Application crates** register custom Rust operations in a reviewed host. A stock executable can rewire registered operations without a rebuild. New native handlers require a new binary.

Check Cargo metadata in CI for dependency cycles and accidental imports from portable crates to native code. Set an explicit publication policy. An unpublished workspace dependency can block CLI packaging even when optional. Use a separate preview host until dependencies can be packaged in order, or publish compatible versions and test installation from a clean registry environment.

| Capability | Start inside | Extract when |
|---|---|---|
| SDK | `falak-flow::builder` | External authors need independent versioning |
| Approvals, timers and triggers | Flow runtime | Multiple hosts need the same service contract |
| Connectors | Registry and scoped transport adapter | Two integrations share tested credential and retry handling |
| Documents | Office job plus thin client | Another app needs the same provenance format |
| Knowledge retrieval | Application search | A labelled test shows retrieval gaps and an access-filtered index improves results |
| Agents and Wasm plugins | Deferred | A measured use case needs dynamic planning or third-party isolation |

Native code shares process privileges. Use reviewed Rust in process, isolated workers for untrusted files, and restricted Wasm components later if external plugins become necessary.

### The operation contract

The following is an illustrative Rust interface. A typed SDK wrapper should generate the JSON boundary, validate schemas and call the handler. The proposed runtime uses an object-safe interface for its registry.

```rust
use std::{future::Future, pin::Pin, sync::Arc};
use serde_json::Value;

pub type StepFuture<'a> = Pin<Box<
    dyn Future<Output = Result<Value, StepError>> + Send + 'a
>>;

pub trait Operation: Send + Sync {
    fn descriptor(&self) -> &Descriptor;
    fn run<'a>(&'a self, ctx: StepContext, input: Value) -> StepFuture<'a>;
}

pub type Registered = Arc<dyn Operation>;
```

- **Descriptor** carries the operation name, exact version, input/output schemas, config schema, requested capabilities, timeout bounds, data classification, effect class and compatible host API.
- **StepContext** carries run and step identity, logical effect key, attempt number, deadline, cancellation signal and scoped handles. The handles expose allowed operations without exposing raw credentials.
- **StepError** distinguishes invalid input, denied access, temporary failure, exhausted budget, missing dependency and uncertain remote outcome. Only retry errors explicitly classed as recoverable.
- **Outputs** are small typed JSON values or scoped references to immutable artifacts. Start with a configurable 256 KiB metadata limit. Keep large documents and extracted text out of the queue and ordinary logs.
- **Control flow** is implemented by the engine. An ordinary operation returns data. Only the engine may park a run for a timer or human decision, schedule a successor or mark a run complete.

### Operation registration and replacement

A descriptor defines a stable name, exact implementation version, typed ports, effect class, requested capabilities, default timeout and host API compatibility. For example, the operation `documents.extract@1.0.0` can reference the existing `jobs/extract_document.yaml` contract. The deployment pins the permitted image and required output schema. A workflow supplies the file reference and cannot change the image, command or credentials.

1. Register built-ins and reviewed application handlers. Refuse duplicate name/version pairs.
2. Resolve all required modules, check input/output compatibility and reject unsupported driver or deployment capabilities before publication.
3. Pin the graph, component versions, schema digests, Core IR hash, prompt versions and binding revisions. Keep secret values outside the package.
4. Validate current permissions on dispatch and again when applying results. Revoked access takes precedence over a stored grant.
5. Publish a replacement binding only after testing the same fixture suite. New runs use it. Active runs keep their pinned implementation, or pause if it is unavailable.

## 05 · Code-first workflow design

**One execution format, two authoring paths.** Rust developers use a typed builder for application-specific workflows. Declarative apps use `flows/*.yaml` alongside entities and policies. Both produce the same validated `FlowPlan`. A deployment cannot silently merge two sources for one workflow revision. The graph is inspectable and serializable. Executable Rust stays in the registered handler.

### Example application layout

```text
support_triage/
  app.yaml
  entities/ticket.yaml
  policies/ticket.yaml
  commands/record_category.yaml
  flows/triage.yaml            new source, separate from workflows/
  falak.lock                   existing Core lock
  falak-flow.lock              proposed resolved operation versions
  .falak/ir.json               generated Core IR
  .falak/flows/triage.json     generated Flow plan
```

### Proposed YAML example

```yaml
flow_version: 1
name: triage
revision: 1
trigger: { kind: manual, input: ticket_ref }
start: classify
steps:
  classify:
    uses: ai.classify@1.0.0
    with: { ticket: "$input", binding: ticket_labels }
    next: confirm
  confirm:
    kind: approval
    subject: "$steps.classify.output"
    role: supervisor
    timeout_seconds: 86400
    routes: { approved: record, rejected: returned, expired: overdue }
  record:
    uses: core.command@1.0.0
    with: { command: record_category, ticket: "$input", category: "$steps.classify.output.category" }
    next: done
  returned: { kind: end, outcome: revision_requested }
  overdue: { kind: end, outcome: escalation_required }
  done: { kind: end, outcome: recorded }
```

The input contains a ticket ID and revision. The classifier resolves permitted text using a scoped reader. The proposed label, input revision and output digest form the review subject. Only the approved branch may issue the command. That command must check the current ticket revision and the recorded approval before committing. A missing or invalid model result creates a review exception and never reaches `record`.

### Equivalent Rust authoring sketch

```rust
// Design sketch for a reviewed Rust app host. No such SDK ships in 1.1.1.
let mut flow = Flow::manual::<TicketRef>("triage", 1);
let ticket = flow.input();
let label = flow.step("classify", Classify::binding("ticket_labels"), &ticket);
let review = flow.approval("confirm", &label, "supervisor", 86_400);
flow.approved(&review, "record", RecordCategory::new(&ticket, &label));
flow.rejected(&review, End::new("returned", "revision_requested"));
flow.expired(&review, End::new("overdue", "escalation_required"));
flow.then_end("record", End::new("done", "recorded"));
let plan = flow.finish(&catalog)?;
```

Compile the two examples independently and compare canonical node IDs, resolved operations, typed data bindings and routes. A native application can generate its plan during a trusted build. The server must never compile uploaded Rust.

### Build integration

1. Keep `project::read_sources` unchanged for Core. Add a separate Flow reader in the CLI, using the same strict parsing conventions for unknown keys, duplicate fields, positional diagnostics and filenames. Preserve source locations through validation.
2. Resolve command, job, event and field references against the compiled Core IR. Restrict expressions to typed selectors and a small predicate language. Reject arbitrary evaluation, impossible data references and operations unavailable on the target.
3. Write candidate outputs to a staging directory. Validate the Core/Flow digest pair, then switch an active release pointer atomically. Keep the previous complete pair on validation failure. Never commit generated state or secrets into app YAML.
4. Keep `falak-flow.lock` in Git. Include format, graph and Core hashes, exact operation/schema versions and binding identifiers. Record environment-specific approved endpoints at deployment. A credential rotation cannot change workflow logic.
5. The current development watcher already sees YAML. Add tests for editing only a flow, deleting the last flow and a bad reload while a prior revision is waiting. Keep one coordinator per app. An older CLI may ignore new folders, so the package manifest and deployment check must require a Flow-capable host.

### Execution primitives

| Primitive | First implementation | Edge case to test |
|---|---|---|
| Trigger | CLI, authenticated API, inbound webhook or UTC schedule | Duplicate delivery, invalid signature, late event, missed tick |
| Action | Typed handler with a stable ID and attempt policy | Invalid output blocks successors |
| Switch | Explicit predicates and one default edge | Missing value routes to review |
| Fork and join | Fixed branches and an all-required barrier | One branch fails or is deliberately skipped |
| Map | Bounded item count and concurrency, stable item IDs | Duplicate item ID or partially completed batch |
| Wait | Persist deadline or correlation key and release worker | Signal and timeout arrive together |
| Approval | Human decision tied to subject and revision | Old decision after a change, expired link or revoked role |
| Child workflow | Later, pin child revision and propagate cancellation | Parent retries without duplicating child |
| Agent loop | Later, bounded reason/tool iterations with explicit exits | Model repeats a call or exceeds allowance |

Reject implicit cycles in the Flow preview. Implement loops later as explicit bounded constructs. Reject unreachable nodes, mismatched types, duplicate IDs, missing failure paths, unbounded fan-out, inconsistent joins and unresolved operations. A schedule records its next UTC occurrence. Default missed-tick behaviour coalesces missed occurrences into one run, with an opt-in capped backfill.

Every step instance has a stable path, for example `bids/C/review-technical`. A join stores its expected branch set before work begins. It accepts a branch completion once and unlocks the successor once. A failed required branch blocks the join. A non-selected switch branch creates no work.

## 06 · Durable execution and recovery

The workflow engine is a state machine with a small, testable interface. Give it the current state, a validated event and explicit time. It returns state changes and commands. The store commits these changes atomically. Network calls occur only after the transaction ends.

```text
 Step
   blocked → ready → leased → succeeded
                        ├──→ retry_at → ready when due
                        ├──→ uncertain → reconciliation
                        └──→ failed
   blocked → waiting → succeeded on resolution → next step ready

 Run
   queued → running ⇄ waiting → running → succeeded
                 └──→ needs_attention / failed / cancelled
```

These are Flow states. Office job status is tracked independently. A run is waiting only when all remaining progress depends on an external decision or future time. An unrelated branch can continue. A final failure, a cancellation request and an uncertain effect must remain distinct in the operator interface.

### Transaction boundaries

1. **Accept.** Authenticate and validate the trigger. Persist a scoped deduplication key, payload digest, pinned workflow revision, run and initial work in one transaction. Return the existing run on an identical duplicate. Return a conflict for different content with the same key.
2. **Claim.** Select eligible work by deadline and priority with per-app fairness. Set a lease owner, expiry and monotonically increasing fencing token in a short transaction. Increment the attempt number. Cap concurrent work by app, connector and provider.
3. **Execute.** Load authorised references, recheck policy, reserve budget and record effect intent before external calls. Run the handler with a timeout. Renew the lease during long operations. Never hold a database transaction during OCR, model inference or a human wait.
4. **Commit.** Validate output. Compare the current lease token, expected revision and run status. Persist output, attempt outcome, cost entry, audit event and next eligible steps or wait records in one commit. Reject stale worker results. An expired worker can still have affected a remote system, so use effect keys as well.
5. **Recover.** At startup and periodically, scan expired leases, overdue timers and unpublished outbox entries. Requeue safe operations. Put ambiguous irreversible actions into reconciliation. An in-memory channel can wake a worker, but the durable records determine what must execute.

Use a short configurable retry policy, initially three attempts total with exponential backoff and jitter. Honour provider retry guidance inside the run deadline. Persist the next eligible time so a reboot does not reset the delay. A cancellation stops new work, signals active workers and records any effects that may already have occurred.

### External effects

| Effect class | Example | Recovery rule |
|---|---|---|
| Pure computation | Calculate a weighted score | Recompute from pinned inputs |
| Read or metered inference | Read an API, classify a file | Reuse a committed response. A lost model response may incur another charge, so reserve budget and cap retries. |
| Idempotent write | Upsert a report with a unique business key | Reuse the same idempotency key across attempts and verify the remote result |
| Non-idempotent write | Send a supplier notice without provider deduplication | If acceptance is unknown, pause, check provider history and require operator resolution before a resend |

The execution model is **at least once**. A local outbox cannot guarantee exactly-once delivery to an external service. Use a stable key per logical action, such as application, run, step path, subject version and action index. Exclude the attempt number. Keep a separate business uniqueness key for effects that must remain unique across new runs.

### Storage model

All records carry an application scope. Where an application has projects or cases, enforce that scope on every lookup, including artifacts and exports. Use composite keys or constraints to prevent cross-scope references.

| Record | Core fields and invariant |
|---|---|
| deployments | Workflow name, revision, graph, digest, build ID, handler lock and config revision. Immutable once published. |
| receipts | Trigger source, delivery key, payload digest and run ID. Unique within application and source. |
| runs | Run ID, deployment ID, input reference, status, revision and cancellation flag. Use optimistic concurrency. |
| step_instances | Run, path, status, available time, lease expiry, fence, result reference. Unique run and path. Index ready time and lease expiry. |
| attempts | Step, attempt, worker, start/finish, error class, usage and provider request ID. Preserve previous attempts. |
| joins | Expected paths and individually unique arrivals. Record barrier release once. |
| waits | Correlation key, expected role, subject digest, deadline, decision and actor. One terminal transition. |
| effects / outbox | Logical key, target, payload reference, dispatch status, remote receipt, retry time. Never store raw secrets. |
| artifacts | Object key, version, media type, digest, access scope, scan status and retention deadline. Immutable bytes. |
| budget_entries | Reservation, measured usage, price revision and settlement status. Atomic per budget scope. |
| run_events | Per-run sequence, actor, time, event type, object revision and redacted details. Append through restricted permissions. |

**Storage API.** Expose atomic operations such as `accept_trigger`, `claim_ready`, `commit_step`, `resolve_wait`, `settle_effect` and `recover_due`. A collection of generic table-level CRUD methods would let callers accidentally split a critical transition across transactions.

**Files and SQL.** Stage bytes first, compute a digest and only publish the reference in the committing transaction. Periodically clean abandoned staging files. Test that a restored database can still resolve every live file version. Store business tables in the application schema. Use an application outbox or an idempotent endpoint if a business update and a runtime transition cannot share a transaction.

### Native persistence

Prefix internal tables with `falak_flow_`, maintain their own migration history and keep them out of generic application CRUD and generated schemas. Store only scoped artifact references and necessary run data. The operational tables can use the same physical database as Core. Do not assume a remote API call participates in a Flow transaction.

The [portable driver interface](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-contracts/src/driver.rs) has `begin` and interactive transactions. The [native wrapper](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-runtime-native/src/driver.rs) exposes `query` and `batch`. Implement a separate typed store over the concrete SQLite and PostgreSQL drivers. Prototype compare-and-set followed by a conditional insert and rollback on both engines. A successful batch with zero affected rows must never release a successor. If transaction futures cannot cross Tokio tasks, keep them inside an adapter-owned worker and exchange typed requests through a bounded channel.

- **SQLite.** Short writes on a local persistent disk, a bounded writer queue, busy timeout and an exercised backup routine. Use WAL only with compatible local storage. [SQLite WAL](https://www.sqlite.org/wal.html)
- **PostgreSQL.** Short row-locking transactions for claims, a restricted runtime role and tenant-filtered reads. Check existing driver support before using `SKIP LOCKED`. Run the same conformance suite against both databases. [PostgreSQL locking](https://www.postgresql.org/docs/current/sql-select.html)
- **D1.** Retain the current Core path. Reject unsupported execution profiles before deployment. No assumption of interactive transactions on D1.

### Office Compute handoff

The [queue](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-office/src/compute.rs) can deduplicate a caller-supplied ID, while [Compute routes](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-office/src/routes/compute.rs#L150-L225) validate a compiled job contract, accept a UUID and return a hexadecimal job ID. Current submission and status access use operator credentials. A worker lease credential has a different purpose.

1. **Authorise.** Specify an app-scoped submission and status interface as a separately versioned extension. Bind each service identity to permitted app, tenant, job kind, image digest and result scope. Resolve the trusted job definition server-side. Do not embed an Office admin session in Flow. If no approved delegation path exists, keep this integration disabled outside isolated tests.
2. **Prepare.** In one Flow transaction, persist an opaque job UUID, step instance, input digest, job contract digest and dispatch intent. Stage large artifacts under short-lived, scoped grants. The current job API caps the payload at 1 MiB. Keep file bytes out of the envelope.
3. **Submit.** Dispatch after commit. Reuse the original UUID on a lost acknowledgement. The existing queue ignores duplicate IDs. Add binding and digest checks to reject a conflicting payload at the bridge. Store the returned 32-character ID for polling.
4. **Wait.** Office owns leases, heartbeat, worker recovery and execution retries. Flow owns the graph wait and retries status transport only. Persist the next poll time. Release the local execution slot. A disconnected Office leaves a visible pending job.
5. **Complete.** Validate completed job identity, scope, original revision, result schema and artifact references. Commit the result and release successors once. A dead job creates a review task. Cancellation blocks new downstream actions and quarantines late output. Do not assume it stopped remote work.
6. **Test.** Kill the bridge after submission but before local acknowledgement, then kill a worker after acquiring its lease. Require one logical job and one downstream transition. If a result is absent or unverifiable, park it for reconciliation.

The [worker runner](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-worker/src/runner.rs) accepts JSON on stdin and reads the final JSON output line. Start with a deterministic extraction image. Keep its log output free of document text. For an untrusted file, test the complete restricted transfer path before allowing the worker to fetch any bytes.

### Core events and command effects

For local event triggers, persist a dedicated Flow start intent in the same transaction as the event-producing mutation. Add this through an opt-in native integration with an independent cursor. If the current write path cannot guarantee atomicity, ship manual/API triggers first. For cross-app events, use the existing authorised subscription path to create an app inbox record. A polling adapter can consume those records by stable source ID. Deduplicate by app, tenant, publisher, event ID and flow name. A new deployment must not accidentally replay old deliveries.

Write back through the policy-checked command path. Require the application to enforce a durable business key at the destination, such as ticket ID, input revision and action. A crash between a successful mutation and the Flow commit must either be reconciled by that key or enter manual review. Do not assume the existing HTTP cache gives permanent exactly-once semantics.

## 07 · AI, tools and documents

The existing `falak-ai` server exposes Falak tools to external agents. The new `falak-models` gateway lets a flow call an approved model. It returns data and tool proposals. Only the runtime can request an action, and the destination still checks its own policy. This separation also allows a Flow app to run with MCP disabled.

### Model gateway

Applications request a task and a named capability such as `extract_evidence`. A deployment binding selects an allowed provider, model, region and fallback rule. Pin the request configuration and record the actual provider model identifier when available. Save prompt template revisions and schema digests with each run.

1. Resolve allowed inputs and minimise the text sent. Reject requests that violate the deployment's processing policy. Never silently move private data to another provider.
2. Reserve a conservative upper cost bound atomically across concurrent calls. Include maximum output and tool iterations. When a reliable price bound is unavailable, enforce token/request limits and label spend as estimated. Use provider-side limits where available.
3. Call one narrow provider interface for structured generation. Add streaming, embeddings or tool suggestions as separate capabilities only when used. Handle timeouts, partial streams and unsupported schema features explicitly.
4. Validate the response against the selected schema and business checks. Route malformed, missing or contradictory evidence to review. Correct JSON alone cannot establish factual accuracy.
5. Settle usage and release unused reservation. Keep uncertain charges pending reconciliation. Persist only permitted response content, under the same access and retention policy as its input.

**First adapters.** Ship a deterministic fixture provider plus one approved HTTP model endpoint. Use Rig behind the adapter if it materially reduces code for the chosen models. Keep provider SDK types out of the public SDK. A second adapter proves the abstraction before adding broad provider coverage.

### Safe tool use

The model may propose a tool name and typed arguments. The engine resolves a pinned operation, validates arguments, checks current permissions, budgets and approvals, then executes through the same audited path as a normal step. A document, model or tool response cannot grant new capabilities. If adding an outbound MCP client later, allowlist servers and approved tool definitions, use scoped credentials and validate results.

In a later release, a bounded agent can run as a child workflow with a maximum iteration count, total deadline, cost ceiling and allowed tools. Start with one structured call per task. Add agents when a measured task benefits from dynamic planning. [OWASP guidance on prompt injection](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)

### Document pipeline

```text
Quarantine → Scan → Immutable document version → Extract → Locate evidence
                                                              │
                           Reviewer ← Validate cited spans ←──┘
```

Evaluate Xberg's Rust interface in a resource-limited worker. Benchmark text PDFs, scans, rotated pages, mixed tables, Arabic and English examples where required. Keep original bytes, page number, extracted text offsets, bounding boxes where available, document digest and extractor revision. Validate the cited passage against the saved extraction and let the reviewer open the original page. Unreadable pages create an exception.

Use an approved OCR service or a separate [Docling](https://github.com/docling-project/docling) worker only if the Rust candidate misses agreed quality requirements and the deployment permits it. The core and SDK remain Rust. Start with direct evidence lookup by page and requirement. Add embeddings after measuring missed passages and apply access restrictions before retrieval.

### Reproducible testing

- **Replay** supplies stored model and connector fixtures. It must issue zero external requests. Revalidate against the selected schemas and compare decisions.
- **Simulation** uses fake effects and an adjustable clock to test timeouts, approvals, failures and budget exhaustion. A real model is opt-in, metered and restricted to approved evaluation data.
- **Live evaluation** runs a fixed labelled corpus across model revisions. Track critical omissions, incorrect citations, false positives, latency, review time and cost per finished case. Keep the official calculation separate from experiments.

## 08 · Security and deployment

Use a dedicated environment per pilot customer with TLS, a native application host, persistent store, approved model endpoint and isolated document service. Keep test credentials and files separate. Use the existing identity stack and the client's approved sign-in provider.

**Identity delegation.** Persist the initiating subject, tenant, trigger, declared service principal and policy revision for each run. Never persist an end-user bearer token for later use. A scheduled run has its own limited identity. Recheck current scope at execution, task resolution and release. Reject operations if making a fresh authorisation decision is impossible. Use a fresh user session for protected mutations until delegated execution is verified.

**Model egress.** Route requests through a transport enforcing [Falak's existing destination checks](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-egress/src/lib.rs). Keep private and loopback destinations blocked by default. For local inference, prefer an explicit in-process or socket adapter. A private HTTP endpoint needs a separately scoped transport policy, review and tests. Do not relax the shared public connector policy.

**Approvals.** Start automation deployments with raw MCP writes disabled. Attach the approval to the subject revision, effect payload, authorised role and expiry. Enforce it in the destination command across API, Studio, MCP and Flow. A directly accessible equivalent mutation must be restricted too. Keep high-risk actions disabled until the deployment supports all required controls.

| Risk | Control and acceptance check |
|---|---|
| Cross-client or bidder disclosure | Enforce application, case and resource scope on every API request, artifact download, event stream and search. Test with two bidders and deliberately mismatched IDs. |
| Excessive permissions | Map an approved OIDC identity to scoped roles. Require MFA through the identity provider where agreed. Separate operator, author, reviewer and service identities. Test a revoked reviewer session. |
| Unsafe uploads | Allowlist formats, validate content and sizes, scan before processing, restrict decompression and isolate conversion. Block unscanned files if the scanner fails. |
| Unapproved outbound traffic | Connector destinations come from deployment configuration. Restrict outbound network access, validate redirects, enforce deadlines and apply credential scopes. Keep file workers offline by default. |
| Stale approvals | Bind a decision to the exact subject digest, workflow revision and required role. Atomically compare the active subject version on resolution and before final release. |
| Sensitive logs | Log opaque IDs, latency and status by default. Keep evidence separately protected. Verify that traces contain no tokens, prompt text or bid contents. |
| Untrusted extensions | Disable arbitrary plugin installation for client deployments. Review native code, constrain workers and require signed approved artifacts for future third-party modules. |
| Recovery and retention | Define retention, deletion, recovery point and recovery time targets with the client. Restore database, files and deployment versions together in an isolated exercise. |

The audit trail records who changed what, when, on which version and under which policy. Restrict writes and export records to protected storage if independent retention is required. Application-level append-only records alone do not protect against a database administrator. [OWASP upload controls](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)

### Operational model

Provide liveness, readiness and restricted diagnostics. Track queue age, running/parked counts, expired leases, retries, unknown effects, blocked approvals, model usage and latency percentiles. Correlate logs by deployment, run, step and attempt. Alert on sustained queue growth, failed backups, repeated provider denial and any unresolved external write requiring intervention.

For an upgrade, deploy additive schema changes, check live handler compatibility, take a backup, test a waiting run and route new runs to the new graph. Keep old handlers available until active runs drain. For incompatible binaries, drain first or retain an isolated version-specific worker. Refuse startup if an active revision would silently change semantics. Test rollback before deleting old schema fields.

## 09 · Open-source reuse decisions

Stay within the repository's [Apache-2.0 project structure](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/Cargo.toml). Reuse the versions already selected by the workspace wherever possible. Check every new crate, enabled feature, native binary and model weight against the exact release lock before redistribution. The following candidates are engineering choices, subject to compatibility checks.

| Capability | Starting point | What to implement or test |
|---|---|---|
| Async execution and API | Existing [Tokio](https://github.com/tokio-rs/tokio), [Axum](https://github.com/tokio-rs/axum) and Tower integration | Add a coordinator lifecycle and authenticated router at composition time. Keep the native runtime independent of specific providers. |
| Graph authoring | Current [Serde](https://github.com/serde-rs/serde), serde_json and saphyr-parser | Strict Flow grammar, shared validation, typed Rust builder and canonical hashes. Reuse the project's diagnostics. |
| Data | Existing SQLx-backed Falak drivers and migration conventions | Atomic run store and cross-driver test cases. No additional broker for the pilot. |
| Queue, workers and events | Falak Office Compute, worker and federation | Build the job and event adapters described in section 6. Defer Apalis, Temporal and Restate. Reconsider only if measured durability or operational requirements exceed this design. |
| CLI and web clients | Existing [CLI parser](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/crates/falak-cli/src/args.rs), TypeScript SDK and Studio | Extend existing commands and generated client patterns. Avoid a second CLI framework. |
| Credentials, files and telemetry | Falak Auth, storage, audit, vault and telemetry interfaces | Add scoped service grants, malware scanning and redacted step-level traces. Audit remains independent of sampled telemetry. |
| Model adapter | Current approved HTTP transport where feasible, then evaluate [Rig](https://github.com/0xPlaygrounds/rig) | Compare one real endpoint and the fixture. Only adopt a library that permits the scoped transport, cancellation, request IDs, typed output and usage accounting. |
| Dynamic validation | [Schemars](https://github.com/GREsau/schemars) and [jsonschema](https://github.com/Stranger6667/jsonschema) | First use Serde for known operations. Add schema generation and validation at dynamic boundaries. Pin a dialect and disable network schema loading. |
| Document conversion | [Xberg](https://github.com/xberg-io/xberg) in a pinned job image | Evaluate table capture, page evidence and resource requirements. Verify image dependencies and model terms. No OCR libraries in the default CLI. |
| Later extensions | [Wasmtime](https://github.com/bytecodealliance/wasmtime) and an optional outbound MCP client | Add only after testing isolation, memory ceilings, deadlines and explicit host permissions. |

The reviewed [toolchain](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/rust-toolchain.toml) pins Rust 1.100.0 while the workspace declares 1.85. Treat those as distinct development and minimum-version claims. Test the existing supported build matrix, then test selected candidate dependencies against it. If a new provider requires a newer compiler, isolate it or approve a documented support change. Do not silently raise the minimum for existing Core users.

## 10 · Developer experience and interfaces

### Proposed CLI changes

Extend the current CLI. Keep `falak init`, `check`, `build`, `dev`, `serve`, `sync` and `deploy` working for existing apps. The commands beneath `falak flow` are proposed additions. The first three lines show how current commands would handle the new sources after implementation.

```sh
falak check testdata/apps/support_triage
falak build testdata/apps/support_triage
falak dev testdata/apps/support_triage

# In another terminal, with the selected local app and session
falak flow catalog --json
falak flow graph triage --format mermaid
falak flow run triage --input fixtures/ticket.json --key demo-001
falak flow inspect RUN_ID --json
falak flow replay RUN_ID --offline
```

Add a Flow profile to onboarding once recovery works. An AI coding agent should be able to discover available operations, inspect schemas and examples, run a fixture, read diagnostics and generate a client from the same specification. Add one short worked example to `AGENTS.md`. Avoid publishing unimplemented commands in the current quickstart.

### Proposed Flow HTTP extension

Mount a separately versioned `/flow/v1` router on a native app host. The host selects the app. Derive tenant and user from the authenticated request. Keep the existing Core API and Office routes stable. Each route must enforce access independently. Record the namespace in the new specification and check it for collisions.

| Route relative to /flow/v1 | Result |
|---|---|
| POST /plans/{name}/runs | Validate input, authorise and persist an idempotent start before 202. Return the existing ID for a matching duplicate. |
| GET /runs/{id} | Redacted step states, pinned revision and permitted actions |
| GET /runs/{id}/events | Scoped timeline with sequence cursor, with polling first and optional server-sent events later |
| GET /tasks | Only pending tasks the reviewer is authorised to see |
| POST /tasks/{id}/decisions | Decision, expected subject version and request key. Reject stale or conflicting decisions with 409. |
| POST /runs/{id}/cancel | Stop scheduling and show pending remote effects |
| POST /effects/{id}/resolve | Operator reconciliation with outcome, supporting evidence and actor |
| POST /hooks/{binding} | Later, verified delivery with replay protection and body limits. Server selects a permitted workflow. |

Generate a separate Flow API description and typed client module. Keep the existing `falak sync` output stable for apps without flows. A Studio run view may show a graph, step durations, cost estimates and source links. A custom client uses the same task and run interfaces. The first release requires no drag-and-drop editor.

### Application packages

A release contains the existing app, Core lock, Flow lock, validated plans, UI assets, migration versions, supported handler manifest, expected capabilities, notices and test fixtures. Bind client-specific credentials, approved models, theme and role mappings at deployment. A graph cannot install a binary or expand its own permissions.

Use a private app repository for customer logic. In the public framework, publish only generic fixtures and reusable components. A later visual authoring tool can edit the declarative representation. Arbitrary Rust functions remain reviewed source code.

## 11 · Reference applications

### Procurement evidence review

Use the Falak / Artelia discussion draft, pages 4–11 and 13–15, as a private design fixture. Keep customer procedures, names and documents outside the public repository. Customer approval and access to real procurement data are separate decisions. Start with synthetic or explicitly approved redacted documents.

| Step | Reusable runtime behaviour | Procurement-specific implementation |
|---|---|---|
| 1. Receive | Authenticated upload, scan, version and deduplicate | Assign case, bidder, submission deadline and current bid revision |
| 2. Extract | Isolated document operation with artifact references | Extract prices, units, scope, licences and exclusions with page evidence |
| 3. Compare | Structured model call, schema validation and branching | Match requirements, preserve conflicting passages and flag missing evidence |
| 4. Review | Scoped parallel tasks and durable waits | Technical and commercial reviewers work separately on the same version. Require manual verification of critical fields. |
| 5. Clarify | Approval gate and correlated reply event | Draft a question. An authorised person releases it. A revised bid creates a new version and marks affected approvals stale. |
| 6. Score | Deterministic Rust operation on verified values | Apply published weights and mandatory checks. Block incomplete cases. Sensitivity tests remain separate. |
| 7. Report | Versioned output, audit history and human release | Generate the evidence matrix and recommendation. Only authorised people make award and signature decisions. |

**Worked regression test.** The example in the proposal uses weights of 35%, 35%, 15% and 15%. Keep integer basis points and round once under an explicit policy. A missing mandatory check blocks release regardless of total. Give each score the source version, criteria revision and reviewer ID.

| Bid | Commercial | Technical | Delivery | Risk | Expected total |
|---|---:|---:|---:|---:|---:|
| A | 90 | 88 | 80 | 95 | 88.55 |
| B | 100 | 68 | 75 | 65 | 79.80 |
| C | 75 | 98 | 95 | 90 | 88.30 |
| D | 85 | 85 | 90 | 85 | 85.75 |

A leads C by 0.25. Moving ten percentage points from commercial to technical gives A 88.35 and C 90.60. Running this scenario must leave the official weights, scores and original recommendation unchanged.

**Revision handling.** Store explicit links from requirement to evidence span, finding, reviewer decision, score and contract clause. A revised offer creates a new immutable subject. Traverse affected links, show what changed, and require review under the client's policy. When impact cannot be established, require wider re-review. A previous approval remains visible in history and cannot automatically release the new version.

**Pilot gates from the proposal.** On comparable cases, target both four staff hours saved and a 25% reduction in active work. Include upload, correction and verification time. Target at least 95% accuracy across agreed fields, flag all known critical omissions in the agreed test set, manually verify every critical field and match all approved scoring fixtures. Confirm access isolation, rejected submissions, revisions and approvals. Compare against the existing process including Copilot. These are targets, not measured outcomes.

No employee inbox access, automatic award or autonomous signature. Supplier portal rollout, contract generation, ERP connections and e-signature integration are outside this initial evaluation build.

### Support triage

Feed an authenticated support form into a classifier, route its result to a supervisor, persist the decision and produce a daily report. Use synthetic tickets and a mock delivery connector. Reuse the same runtime, policy, clock, identity, model gateway, waits, history and testing tools.

Pass the portability test by replacing the model binding, changing the theme and adding a new routing operation through the SDK. The engine, scheduler and procurement implementation should have zero changes. A tiny support application is enough to expose dependencies that accidentally assume every workflow has a bid or a PDF.

## 12 · Development roadmap

**Estimate of 10–15 elapsed weeks** for two full-time engineers with part-time domain, security and design support. One engineer focuses on storage, execution and integration. The other handles authoring, model adapters, fixtures and UI. Stages are consecutive, with parallel work inside each stage. Re-estimate after the first native restart and delegated job tests. Client approvals, third-party reviews and the full procurement rollout are excluded.

| Stage | Time | Deliverable and dependency | Exit gate |
|---|---|---|---|
| 0 · Restore baseline | 1 week | Fix generated artifacts and dependency checks. Build notebook and baseline release profiles. Record Flow compatibility rules. | Required CI is green. Any policy exception is independently reviewed, documented and time-limited. |
| 1 · Compile | 1–2 weeks | New Flow specification, Rust builder, YAML front end, operation registry, sidecar lock and CLI checks | Rust and YAML fixtures emit equivalent plans. Existing Core fixtures remain stable. |
| 2 · Recover | 2–3 weeks | SQLite run store, command adapter, approvals, trigger receipts, timers, effects and fault injection | Kill the process during a wait and after a command. Resume without duplicate business changes. |
| 3 · Automate | 2–3 weeks | PostgreSQL parity, event adapter, schedules, branches, joins, API and limited Office dispatcher | Duplicate events start once. Lost Office acknowledgement resumes the original job. Reviewer race resolves once. |
| 4 · Add intelligence | 2 weeks | Fixture provider, one approved model endpoint, budgets, document worker and offline replay | Synthetic evidence has valid source references, enforced permissions and recorded cost. Offline replay makes no network calls. |
| 5 · Prove reuse | 1–2 weeks | Studio task view, support example, separate procurement app and generated client | Both apps run on the same host API. Adding procurement requires no change to the graph engine. |
| 6 · Pilot release | 1–2 weeks | Load tests, backups, upgrade drill, policy tests, client evaluation and documentation | Restored versions reconcile, access tests pass, operator can roll back and reviewers accept the measured results. |

### First ten working days

| Day | Runtime track | Developer and app track |
|---|---|---|
| 1 | Reproduce CI run 95 and record current driver and binary metrics | Capture notebook artifacts, API and CLI behaviour. Regenerate the notebook lock in a proposed fix. |
| 2 | Trace Chrono dependencies and test driver replacements | Write synthetic support and bid fixtures with explicit expected outcomes |
| 3 | Prototype an atomic claim and conditional successor insert on SQLite and PostgreSQL | Draft Flow grammar, namespace, errors and migration ADR |
| 4 | Prove job ID reuse after a lost response and document service identity requirements | Design operation schemas, approval subjects and typed selectors |
| 5 | Agree on release blockers, rollback and store interface | Review the first contract and compatibility tests. Re-estimate unresolved work. |
| 6 | Introduce portable plan types and pure transition tests | Implement separate source discovery and diagnostics |
| 7 | Add a fake clock, receipt store and simple transition simulation | Build the YAML reader and Rust fixture builder |
| 8 | Add operation registration and version matching | Implement command and job validation against Core IR |
| 9 | Add offline classifier and terminal outcomes | Emit a deterministic plan and lock. Compare both authoring paths. |
| 10 | Demonstrate an in-memory classification and approval trace | Check an invalid flow, a valid flow and an unchanged Core app. Publish remaining gaps. |

The day-ten target is a compiler and simulation checkpoint. Production crash recovery belongs to stage 2. If baseline fixes take longer, continue isolated design work while keeping releases blocked.

### Suggested pull requests

| PR | Scope | Depends on | Acceptance evidence |
|---|---|---|---|
| A | Notebook lock, docs and CI baseline | Existing main | Generated-file diff is empty after regeneration |
| B | Chrono dependency resolution and compiler compatibility | Existing main | Driver round-trip tests, dependency tree and supply-chain job |
| C | Flow ADR, spec, portable plan and golden fixtures | A baseline captured | Old saga, job and API snapshots unchanged |
| D | Flow reader, Rust builder, catalog and CLI integration | C | Stable plans from both sources and rejected bad inputs |
| E | Native store, receipts, decisions, recovery and Core command adapter | C, D | Restart and duplicate-effect smoke test on SQLite |
| F | PostgreSQL parity, events, schedule and bounded parallel work | E | Backend conformance and concurrent trigger tests |
| G | Office bridge and scoped authorisation | E plus approved extension contract | Kill-and-resume test and cross-app denial |
| H | Model gateway, quotas and restricted extraction | E for fixture mode, G for Office jobs | Replay, egress, cost and evidence test results |
| I | Studio, generated client, two sample apps and rollout | F, G, H | Independent app, upgrade and rollback demonstration |

### Scope control

If deadlines tighten, defer graphical editing, third-party code, dynamic agent loops, public registry, additional providers and edge execution. If Office service delegation is delayed, retain synthetic extraction and local support triage. Do not enable real untrusted file processing until an isolated path passes review. Never remove idempotency, version checks or permission tests to meet a date.

## 13 · Verification and release criteria

### Automated test matrix

| Test | Injected condition | Required outcome |
|---|---|---|
| Graph compilation | Unknown component, invalid port type, unreachable step or loop | Publication fails with the offending step ID and a specific error |
| Duplicate trigger | Concurrent identical requests, then a changed body under the same key | One run, followed by an explicit conflict for the changed body |
| Restart | Kill the process before and after each state commit | Completed steps retain their committed outputs. A ready successor is never lost. |
| Stale worker | Lease expires and the previous owner finishes late | Old fence cannot modify the new owner's state |
| External delivery | Provider accepts a non-idempotent request and connection drops | No automatic resend. One reconciliation task and preserved evidence. |
| Human decision | Timeout, approval and duplicate click race | Exactly one decision transition and one successor branch |
| Version change | Deploy a new handler while a reviewer is waiting | Original revision resumes or explicitly pauses for migration |
| Budget | Two simultaneous calls compete for the last allowance | Reservations remain within the configured bound |
| Data access | Wrong case, bidder, role, search scope or download token | Denied at the server, with no sensitive output |
| AI evaluation | Missing fields, invalid JSON, unsupported citation or malicious text in a PDF | Review or controlled failure. No unauthorised tool use or award. |
| Offline replay | Network disabled and fixed time | Same committed branch choices from recorded fixtures, zero provider requests |
| Disaster recovery | Restore backup into a fresh environment | All active waits, artifacts, versions and effect records reconcile before delivery resumes |

### Performance budget

Treat these as hypotheses for a release build. Record hardware, OS, filesystem, compiler, build flags, enabled modules and database settings. Start with a 2-vCPU, 4-GiB Linux VM on local SSD. Test the standalone core separately from the full OCR and AI deployment.

| Metric | Initial target | Measurement |
|---|---|---|
| Base idle resident memory | Below 50 MiB | Single release process with SQLite, no worker, 60 seconds after readiness. Report peak and steady state. |
| Time to readiness | Below 1 second p95 | 30 starts with an existing migrated database. Report cold boot with migrations separately. |
| Ready-to-start delay | Below 100 ms p95 | 10 minutes at 10 runs/second, 5 no-op durable actions per run. Include queue time. |
| Parked workflows | 10,000 waits with no worker held per wait | Measure memory growth, recovery time and wake-up latency. Verify no missed expiries. |
| Connector work | Baseline first | Report provider latency, local overhead, retries and cost per successful case separately. |

Measure the full stack with realistic file sizes. A low idle RSS for the runtime says little about the RAM needed for OCR and local models. If a target fails, profile the bottleneck before introducing caches, a broker or distributed workers.

### Regression checks unique to this transition

- Build, sync and serve the notebook with and without the preview features under the same framework version. Compare Core lock, IR, OpenAPI, TypeScript output and permissions. Existing apps must have no new Flow tables or background tasks by default.
- Compile an app with both a v1 saga and a Flow. Verify the two source sets, locks and event subscriptions remain independent. Test an invalid reload during an open approval.
- Verify the edge build still passes CI, including the size budget. Deploying a Flow-required package to an unsupported target must fail before publication.
- Kill the native coordinator while Office runs a job. Recover by the original ID. Confirm one valid completion, zero duplicated effects and no cross-tenant result access.
- Attempt to perform a protected business mutation through each supported interface. Require the same authorisation and revision-specific approval regardless of entry point.
- Compare the same release binary with Flow disabled, enabled but idle, running local fixtures and delegating to Office. Report the incremental memory, startup and package size for each.

## 14 · Release gates and ownership

### Baseline at the time of review

[GitHub Actions run 95](https://github.com/falakme/framework/actions/runs/44260010967) at [3d85750](https://github.com/falakme/framework/commit/3d8575077f231ac7e050edf94a2a747d69ec7aa6) reported 10 successful jobs out of 12. The workspace test step recorded 460 passes. Two jobs failed, and later edge checks in the Rust job were skipped. This is a snapshot of existing CI. It does not validate any proposed Flow feature.

| Owner | Blocker | Required evidence |
|---|---|---|
| Release engineer | [Generated files](https://github.com/falakme/framework/actions/runs/44260010967/job/134650779647) show `examples/notebook/falak.lock` at 1.1.0 while Cargo reports 1.1.1 | Run the exact CLI sync step from CI, commit only intended generated changes, reconcile README release wording with published artifacts, then rerun clean. |
| Driver maintainer | [Supply-chain job](https://github.com/falakme/framework/actions/runs/44260010967/job/134650779754) reports [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) for unmaintained Chrono | Inspect direct and transitive imports including the PostgreSQL driver, SQLx features and Workers. Test timestamp precision, UTC and serialization compatibility. An unmaintained advisory alone does not demonstrate an exploit. |
| Runtime lead | Native and edge assurances differ | Run skipped checks. Retain the documented limits on the Workers event relay, edge file API, tier 3 and single-instance Office. Test each capability before expanding its stated support. |
| Product owner | Automation positioning | Make the automation quickstart primary only after the two examples pass. Keep the data-app quickstart and an explicit compatibility table. |

### Baseline commands

From the repository root, capture the clean working tree first. The sync command writes generated files. Review its diff before committing. Commands requiring live PostgreSQL, an OIDC provider or Workers credentials remain in the existing integration jobs.

```sh
git status --short
cargo tree --locked --workspace --target all -i chrono
cargo run --locked -q -p falak-cli -- sync examples/notebook --out examples/notebook/web/src/falak.generated.ts
git diff -- examples/notebook
cargo fmt --all -- --check
cargo test --workspace --locked
cargo deny check
cargo audit
```

Keep the [existing CI workflow](https://github.com/falakme/framework/blob/3d8575077f231ac7e050edf94a2a747d69ec7aa6/.github/workflows/ci.yml) authoritative. Add test jobs for the supported Flow feature combinations, portable compilation, fixture comparison, database parity and recovery. Review the release dependency inventory, third-party notices, security advisories and image/model terms for every profile.

### Rollout and rollback

1. **Preview.** Keep existing apps on Core. Publish the Flow specification and release a versioned test host behind an explicit feature. Use a local fixture and a reproducible example. Do not mark Flow stable because Core has a 1.x release.
2. **Shadow evaluation.** Run a private copy against approved samples. Disable external writes. Compare evidence, reviewer effort and suggested actions with the current process. Retain the current system of record.
3. **Controlled pilot.** Enable one workflow for one team and record the cutover point. Route decisions through the approved command. Avoid parallel live writers. Monitor retries, pending approvals, costs and recovery.
4. **Rollback.** Disable new triggers and outbound delivery, preserve durable receipts and uncertain effects, drain or pause old work, and restore the prior compatible host and plan. Reconcile each pending action before enabling delivery. Never restore an old backup and blindly resend its outbox.
5. **General availability.** Require independent adoption by a second application, successful migration and restoration, maintained release ownership, public support boundaries, and a reviewed client operating guide.

**Decision for the first engineering review.** Approve the separate Flow format, app-owned run store, native-first scope and restricted Office bridge. The first proof is a restart-safe support decision. The commercial proof is a measurable reduction in procurement review work while preserving evidence and human control.
