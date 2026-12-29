# Falak Framework

Falak is a framework for building data-driven applications. You describe your entities,
access policies, commands and events in YAML files that live in Git. The `falak` CLI
compiles them into an HTTP API where every request is checked against the policy before
any data is read or written.

Falak runs as a single local binary on SQLite, on a Linux server with PostgreSQL, or on
Cloudflare Workers with D1. The same app runs on all three.

## Components

Falak OS is made of four modular parts, each independently feature-gated:

* **Falak Core**: the schema compiler, the query engine, the authorization engine and the
  runtime adapters. An app built on Core runs on its own, with no other service.
* **Falak Flow & Models** (optional, `--features flow`): durable native workflows
  (`flows/*.yaml` and Rust `FlowBuilder`), bounded concurrent execution, atomic local
  Core command effects, declarative multi-provider AI gateway (`models.yaml`) with integer
  microcent budgets, real document intelligence (PDF/DOCX/XLSX/CSV/JSON/text), and 8
  foundational egress-checked connectors (`connectors.yaml`).
* **Falak Office** (optional): shared sign-in for several apps, an app registry, key
  rotation and revocation, durable events between apps, Compute v2 workers, and a key vault.
* **Falak Studio** (optional): a zero-app-code admin and automation interface with
  configurable white-label branding, approvals inbox, redacted run inspector, model cost
  dashboard, operation catalog, connectors, and audit trail.

## Quick start

You need Rust 1.100 or later.

```sh
cargo install falak-cli --locked
falak init todo && cd todo
falak dev
```

`falak dev` serves the app on `http://127.0.0.1:8787` and reloads it when a file changes.
The [quickstart](./docs/quickstart.md) builds a small notes app from scratch, with sign-up,
login and per-person data.

## An example

An entity, in `entities/note.yaml`:

```yaml
schema_version: 1
entity: note
owner: owner_id
fields:
  title: { type: text, required: true, max_length: 200 }
  body: { type: text, max_length: 20000 }
  owner_id: { type: uuid, required: true, indexed: true }
```

Who may use it, in `policies/note.yaml`:

```yaml
schema_version: 1
entity: note
rules:
  - id: owner_full_access
    actions: [read, create, update, delete]
    allow: { owner: true }
```

With these two files a signed-in person can create and read their own notes. Nobody else
sees them, and an action that no rule grants is refused. The server fills in the owner,
so a client cannot choose it.

## What you get

* A REST API with keyset pagination, filters, sorting, sparse fieldsets, sideloading,
  ETags with `If-Match`, and idempotency keys, described in
  [`specifications/API_SPECIFICATION.md`](./specifications/API_SPECIFICATION.md).
* Authentication with Argon2id password hashes, Ed25519-signed tokens, refresh-token
  rotation with reuse detection, and OpenID Connect sign-in.
* Authorization that is enforced in the runtime and, on PostgreSQL, again by row-level
  security. See [`specifications/AUTHORIZATION_SPECIFICATION.md`](./specifications/AUTHORIZATION_SPECIFICATION.md).
* Schema migrations with a plan you can read before anything runs (`falak migrate plan`).
* A hash-chained audit log, and point-in-time restore scripts for PostgreSQL.
* A generated OpenAPI description and a typed TypeScript client (`falak sync`).
* Optional: durable events and sagas between apps, heavy-compute jobs on outbound-only
  workers, and an MCP server that lets AI agents use an app's API as the signed-in user,
  through the same policy engine.

## Documentation

| Document | For |
| :-- | :-- |
| [docs/getting-started.md](./docs/getting-started.md) | Building your first Falak OS automation app |
| [docs/quickstart.md](./docs/quickstart.md) | Quick Core-only notes app in ten minutes |
| [AGENTS.md](./AGENTS.md) | AI coding agents building complete apps on Falak OS |
| [docs/architecture.md](./docs/architecture.md) | Crate map, layer separation and invariants |
| [docs/workflows.md](./docs/workflows.md) | YAML & Rust `FlowBuilder` workflows, approvals, replay |
| [docs/custom-operations.md](./docs/custom-operations.md) | `TypedOperation` SDK and Wasm extension boundary |
| [docs/modules.md](./docs/modules.md) | Packaging cohesive app modules |
| [docs/connectors.md](./docs/connectors.md) | `connectors.yaml` and 8 built-in connectors |
| [docs/model-providers.md](./docs/model-providers.md) | `models.yaml`, 8 AI operations and microcent budgets |
| [docs/document-processing.md](./docs/document-processing.md) | PDF/DOCX/XLSX/CSV/JSON/text, OCR and provenance |
| [docs/office-compute.md](./docs/office-compute.md) | Optional Falak Office Compute v2 delegation |
| [docs/flow-operations.md](./docs/flow-operations.md) | Operating native Flow deployments |
| [docs/security.md](./docs/security.md) | Isolation, RBAC, SoD, redaction, egress and retention |
| [docs/deployment.md](./docs/deployment.md) | SQLite, PostgreSQL, Office and Workers/D1 |
| [docs/white-label.md](./docs/white-label.md) | Studio branding, automation UI and custom client SDKs |
| [docs/testing.md](./docs/testing.md) | Feature matrix, conformance tests and smoke scripts |
| [docs/performance.md](./docs/performance.md) | Release benchmarks, binary sizes and dependency audit |
| [docs/migration.md](./docs/migration.md) | Core-to-Flow, v1-to-v2 schema and immutable revisions |
| [docs/operations.md](./docs/operations.md) | HA, PITR, break-glass, vault rotation and SLOs |
| [docs/postgres-backup-and-restore.md](./docs/postgres-backup-and-restore.md) | Logical backups and restore |
| [specifications/](./specifications) | Schema, authorization, driver, API, federation and Flow specs |
| [IMPLEMENTATION_STATUS.md](./IMPLEMENTATION_STATUS.md) | End-to-end verified Falak OS implementation checklist |
| [CHANGELOG.md](./CHANGELOG.md) | What changed in each release |
| [SECURITY.md](./SECURITY.md) | Reporting a vulnerability |

## Repository layout

```text
crates/          Rust crates: falak-core, falak-cli, falak-runtime-native,
                 falak-runtime-edge, falak-auth, falak-office, falak-studio,
                 and the rest
packages/        TypeScript packages, including @falak/sdk
examples/        The notebook reference app
testdata/apps/   Sample apps used by the tests and smoke scripts, not shipped products
specifications/  Normative specifications
scripts/         Smoke tests, backup and release scripts
deploy/          Docker Compose files for Falak Office
docs/            Guides
```

## Development

```sh
cargo test --workspace
pnpm install && pnpm -r build
```

Smoke tests live in `scripts/smoke/`, and CI runs them, including the PostgreSQL ones. Read
[CONTRIBUTING.md](./CONTRIBUTING.md) before you open a pull request.

## Status

Version 1.1.1 is the latest tagged release; the working branch completes the **Falak OS**
transition (see [IMPLEMENTATION_STATUS.md](./IMPLEMENTATION_STATUS.md)). Core runs on
SQLite, PostgreSQL and Cloudflare Workers with D1. Falak Flow runs natively on SQLite and
PostgreSQL (`--features flow`, `flow-postgres`).

* **Implemented:** Core v1, Flow compiler/validator/builder, atomic SQLite & PG Core command
  effects, bounded concurrent Tokio scheduler with lease renewal, atomic generation builds,
  accurate simulation, offline historical replay, `TypedOperation` SDK, declarative
  `models.yaml` + 8 AI ops + multi-scope microcent budgets, real PDF/DOCX/XLSX/CSV/JSON/text
  document pipeline, optional Office Compute v2 bridge, 8 foundational connectors, full CLI,
  Studio automation UI + white-label branding, two reference apps (`support_triage` and
  `evidence_review`).
* **Experimental / Boundary defined:** Optional sandboxed WebAssembly operation host
  (`wasm_boundary` trait/manifest validator without mandatory `wasmtime`).
* **Roadmap / Known limits:** Live Cloudflare Workers event relay smoke test, tier 3 online
  sensitive-command checks, edge-hosted Flow ingress bridge, and visual drag-and-drop flow
  editor. Live PostgreSQL conformance (`postgres_conformance.rs`) runs in CI `smoke-postgres`.

### Limitations

* **Edge events relay:** the Workers relay has not yet passed its smoke test
  (`scripts/smoke/events-workers.sh`) and has not run on Cloudflare.
* **Tier 3 sensitive commands** (an online check on each command) are not built. Falak Office
  refuses tier 3 apps.
* **Office** runs as a single instance. Sessions and signing keys are per instance. There is
  no hosted Office.
* **`/v1/_files`** answers `501` on Workers.
* **Studio search** is an exact match on the first search field.
* **Sign-in through Clerk or Auth0** has not been tested. Sign-in is tested against Dex, an
  independent OpenID Connect server.

The full list is in [CHANGELOG.md](./CHANGELOG.md).

## Contributing

Bug reports and pull requests are welcome. Outside contributions are not accepted until a
contributor sign-off process (DCO or CLA) is in place; until then, open an issue and discuss
the change first.

## Licence

Copyright © 2026 Falak.me. Licensed under the [Apache License 2.0](./LICENSE). See also
[NOTICE](./NOTICE). Everything in this repository, including Falak Office, is Apache-2.0.
