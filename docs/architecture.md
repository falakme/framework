# Falak OS Architecture

Falak OS layers optional durable AI automation (`falak-flow`, `falak-flow-runtime`, `falak-models`) onto the existing **Falak Core** compiler, policy engine, and drivers while keeping **Falak Office** and **Falak Studio** fully modular.

## Crate map

| Crate | Scope | Portable (`wasm32`) |
| --- | --- | --- |
| `falak-contracts` | Shared traits, identity, IR, errors | Yes |
| `falak-core` | YAML loader, compiler, policy engine, SQL planner, OpenAPI/TS | Yes |
| `falak-flow` | Flow compiler, validator, Rust builder, state machine, OpenAPI/TS | Yes |
| `falak-flow-runtime` | SQLite/PG `FlowStore`, concurrent scheduler, SDK, connectors, `/flow/v1` | Native only |
| `falak-models` | Declarative `models.yaml`, multi-provider gateway, budgets, document pipeline | Native only |
| `falak-runtime-native` | Axum REST server, files, events, tenant router | Native only |
| `falak-runtime-edge` | Cloudflare Workers + D1 Core-only adapter | Yes |
| `falak-office` | Optional federation, JWKS, events, vault, Compute v2 | Native only |
| `falak-studio` | Generated admin & automation console with white-label branding | Native only |
| `falak-cli` | Single binary CLI (`--features flow,flow-postgres,flow-models,flow-office`) | Native only |

## Layer separation

```text
  YAML (flows/*.yaml)   Rust (FlowBuilder)
           \               /
            falak-flow (pure, deterministic)
                   |
       falak-flow-runtime (native host)
      /       |         |          \
  FlowStore  Core    Models     Connectors / Office
  (SQLite/   cmd     gateway    (egress-checked,
    PG)     (atomic) (budgets)   optional)
```

## Key invariants

1. **Core owns business data.** Local Core commands execute business SQL mutations and record their `succeeded` effect receipt inside a single database transaction.
2. **Default-deny everywhere.** Entities, `/flow/v1/*` routes, approval roles, egress hosts, and MCP tools fail closed.
3. **Immutable revisions.** Published flow deployments are pinned per run; updating a flow bumps `revision`.
4. **Feature-gated footprint.** Core-only builds exclude `falak-flow`, `falak-flow-runtime`, and `falak-models` entirely, keeping Cloudflare Workers/D1 compatibility intact.
5. **Single canonical plan.** YAML and Rust `FlowBuilder` produce byte-identical canonical JSON and SHA-256 hashes.

See [performance.md](./performance.md) for measured binary sizes and throughput, and [security.md](./security.md) for isolation guarantees.
