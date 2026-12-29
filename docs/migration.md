# Migration Guide

## Core-only apps to Falak OS (Flow)

Existing Core apps require **zero breaking changes**:

1. Build with `--features flow` (or keep default Core-only builds if you don't need workflows).
2. Add `flows/*.yaml` (using `flow_version: 1`). Do **not** remove `workflows/*.yaml` — v1 sagas remain supported unchanged.
3. Add optional `models.yaml` and `connectors.yaml` (never commit secrets).
4. Run `falak check && falak build`. Core writes `falak.lock` and Flow writes `falak-flow.lock` linked to the Core IR digest.
5. Delete or rename a flow and rebuild: stale Flow artifacts (`falak-flow.lock`, `.falak/flows/`) are cleaned up automatically.

## Flow store schema v1 to v2

`FlowStore::migrate()` upgrades existing databases idempotently:

- Adds `payload_digest TEXT NOT NULL DEFAULT ''` to `falak_flow_effects` (`ALTER TABLE` checked via `PRAGMA table_info` on SQLite; `ADD COLUMN IF NOT EXISTS` on PostgreSQL).
- Creates `falak_flow_model_calls` for persistent token/cost accounting and offline replay.
- Creates `falak_flow_artifacts` for versioned document metadata and SHA-256 provenance.

## Updating a deployed workflow

Published rows in `falak_flow_deployments` are **immutable**. To change a flow's graph:

1. Bump `revision:` in `flows/<name>.yaml`.
2. Rebuild and restart/reload.
3. In-flight runs stay pinned to their original revision; new runs pick up the new revision.

## Separation of duties behavior

Approval gates enforce separation of duties (`initiator != actor`) **when explicitly configured** with `allow_self_approval: false`. Existing flows that omit `allow_self_approval` continue behaving unchanged.
