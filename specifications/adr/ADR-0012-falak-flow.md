# ADR-0012: Falak Flow as a separate, optional automation layer

* **Status:** Accepted (2026-12-29)
* **Extends:** ADR-0001 (IR and runtime); leaves `FEDERATION_SPECIFICATION.md` 1.0 and Core IR v1 untouched

## Context

Falak 1.1.1 compiles entities, policies, commands, queries, events, sagas and compute jobs into a single content-hashed IR v1 served across SQLite, PostgreSQL and Cloudflare Workers/D1. Transitioning to a code-first AI automation framework requires durable graph execution, branches, timers, human approvals bound to exact subject revisions, metered model calls and offline replay.

Putting those primitives directly inside Core IR v1 or `workflows/*.yaml` would break the frozen 1.0 federation contract, bloat edge Wasm bundles, and alter generated artifacts for existing Core-only applications.

## Decision

Add **Falak Flow** as an optional execution and authoring layer inside the existing workspace:

1. **Same workspace and CLI.** Extend `crates/*` and the `falak` binary with additive crates (`falak-flow`, and later `falak-flow-runtime` and `falak-models`). Core-only apps without `flows/` produce identical `falak.lock`, `.falak/ir.json`, OpenAPI and TypeScript client outputs.
2. **Separate source format.** Keep `workflows/*.yaml` exclusively for frozen v1 Office sagas. Place Flow graphs in `flows/<name>.yaml` with `flow_version: 1` and govern them by `specifications/FLOW_SPECIFICATION.md`.
3. **Linked sidecar lock.** Keep `falak.lock` exclusively for Core. Write a separate `falak-flow.lock` pinning `flow_lock_version`, framework version, `core_ir_hash`, resolved operation versions/schema hashes, and Flow source digests. Emit compiled plans to `.falak/flows/<name>.json` via staged atomic swap.
4. **One execution format, two authoring paths.** Both declarative `flows/*.yaml` and the typed Rust `FlowBuilder` convert to the same AST and run through the same validator, emitting identical canonical `FlowPlan` JSON and SHA-256 `content_hash`.
5. **Native-first execution.** Flow execution (runtime, `/flow/v1` router, `falak_flow_*` tables) targets native hosts with SQLite or PostgreSQL. Cloudflare Workers/D1 retains Core support; `falak deploy` explicitly rejects apps containing `flows/`.
6. **Additive feature gating.** Gate Flow commands and compilation in `falak-cli` behind `--features flow` during preview. Non-Flow builds reject apps with `flows/` and `falak flow` subcommands with a clear error message.

## Consequences

* Existing Core apps, v1 sagas, wire formats and edge Wasm size budgets remain unchanged.
* Flow plans can be compiled, validated, graphed and deterministically simulated offline with zero I/O, including on `wasm32-unknown-unknown` via the portable `falak-flow` crate.
* Crash recovery, durable storage adapters, `/flow/v1` HTTP serving, model gateways and Office Compute handoff can evolve incrementally in separate native-only crates without destabilising Core.
* Preview builds must guard publication ordering explicitly when adding new workspace crates that `falak-cli` depends on optionally.
