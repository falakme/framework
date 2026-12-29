# Performance & Binary Footprint

All measurements below are **actual `--release` runs** recorded on the development machine. No fabricated or extrapolated figures are included.

## Environment

- Machine: Apple M5 (10 cores, 16 GiB RAM), macOS 27.0.1
- Profile: Cargo `--release` (`--locked`)
- Date: 2026-12-30

## Falak Flow runtime benchmarks

Reproduce with:

```sh
cargo run --release --locked -p falak-flow-runtime --example bench_flow
```

| Benchmark | Measured time | Rate / Latency |
| --- | --- | --- |
| YAML workflow compilation (1,000 iterations) | `27.53 ms` | `0.028 ms/flow` |
| Scheduler idle ticks (200 empty ticks) | `25.00 ms` | `0.125 ms/tick` |
| Trigger dispatch (`accept_trigger`, 200 runs, SQLite in-memory) | `36.50 ms` | `0.183 ms/run` (`5,479.3 runs/s`) |
| Sequential execution (200 runs, SQLite in-memory) | `41.02 ms` | `0.205 ms/run` (`4,875.7 runs/s`) |
| Parallel 4-branch fork/join (50 runs / 200 steps, SQLite in-memory) | `73.06 ms` | `684.3 runs/s` (`2,737.3 steps/s`) |
| Approval resume (`resolve_wait` → completion, 50 approvals) | `22.38 ms` | `0.448 ms/approval` |
| Model gateway overhead (100 fixture calls + budget + call sink) | `15.16 ms` | `0.152 ms/call` |
| SQLite WAL restart recovery (reopen + `recover_due` + resume 50 runs) | `14.85 ms` | `14.85 ms` total |

## Binary sizes & Core-only isolation

Reproduce with:

```sh
cargo build --release --locked -p falak-cli
cargo build --release --locked -p falak-cli --features flow
cargo tree -p falak-cli | grep -E "falak-flow|falak-models" || echo "OK: ZERO flow/model crates"
```

| Build | Binary size (`ls -lh`) | First-run `--version` (macOS Gatekeeper cold exec) | Flow/model crates in `cargo tree` |
| --- | --- | --- | --- |
| Core only (`default`) | `21M` | `656.74 ms` | `0` (verified clean) |
| Flow enabled (`--features flow`) | `25M` | `693.01 ms` | Included (`falak-flow`, `falak-flow-runtime`, `falak-models`) |

*Note: First-run invocation time immediately after `cargo build` on macOS reflects one-time OS signature/page validation for a freshly written binary.*

## Optimization highlights in the runtime

- **Plan caching**: `SqliteFlowStore` and `PostgresFlowStore` cache immutable deployed `FlowPlan`s in memory (`Arc<RwLock<HashMap<...>>>`) to avoid repeated deserialization.
- **Bounded concurrency & backpressure**: `FlowCoordinator` enforces `max_concurrency`, `per_tenant_concurrency`, and `per_operation_concurrency` semaphores with `JoinSet` task isolation and `Notify`-driven wakeups (avoiding tight polling).
- **Single-transaction local effects**: Local Core mutations and `succeeded` effect receipts commit in one transaction without extra round-trips.
- **Lightweight Core**: Disabling `--features flow` removes all Flow, scheduling, model, and document crates from the Core binary and preserves Cloudflare Workers/D1 edge budgets.
