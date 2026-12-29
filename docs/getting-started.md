# Getting Started with Falak OS

Build, run, and verify a complete local AI automation application using a single `falak` binary and SQLite — no Docker, Redis, Kafka, or external orchestrator required.

## Prerequisites

- Rust 1.85+ (workspace tested on Rust 1.100)
- `curl` (optional, for testing HTTP routes)

## 1. Build the CLI

```sh
cargo install --path crates/falak-cli --features flow --locked
falak --version
```

For Core-only apps without Falak Flow, omit `--features flow`.

## 2. Create a new application

```sh
falak init my_app
cd my_app
```

This creates `app.yaml`, `entities/note.yaml`, and `policies/note.yaml`.

## 3. Add a workflow

```sh
falak flow init review_note .
falak check .
falak build .
```

The build writes `falak.lock`, `falak-flow.lock`, `.falak/ir.json`, `.falak/flows/`, `.falak/flow-openapi.json`, and `.falak/flow-client.ts` atomically under `.falak/.build.lock`.

## 4. Configure a model provider (optional)

Create `models.yaml` in the app directory (use `kind: fixture` for offline development, or `openai_compatible` / `local_http` with `api_key_env` for live providers — see [model-providers.md](./model-providers.md)).

## 5. Run locally and trigger a workflow

```sh
falak dev . --port 8787
```

Sign up and log in via `/v1/auth/signup` and `/v1/auth/login`, then trigger and inspect your workflow:

```sh
curl -s -X POST http://127.0.0.1:8787/flow/v1/plans/review_note/runs \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -H 'idempotency-key: demo-001' \
  -d '{"input":{"title":"Hello"},"revision":1}'
```

## 6. Simulate and replay offline

```sh
falak flow simulate review_note . --input fixtures/input.json --decision approved --json
falak flow replay <run_id> . --offline --json
```

## Next steps

- [Architecture](./architecture.md)
- [Workflows (YAML & Rust builder)](./workflows.md)
- [Custom Operations SDK](./custom-operations.md)
- [Model Providers & Budgets](./model-providers.md)
- [White-label Studio & Custom UIs](./white-label.md)
