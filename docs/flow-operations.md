# Falak Flow Operations Guide

This guide covers running, monitoring, upgrading, backing up, and rolling back native Falak Flow deployments (`--features flow`, `flow-postgres`, `flow-models`, `flow-office`).

## Deployment Profiles

| Profile | Build features | Store | Notes |
| --- | --- | --- | --- |
| Core only | default (no `flow`) | SQLite / PG / D1 | Zero Flow/model crates or routes |
| Local automation | `--features flow` | SQLite (WAL) | Single binary; offline fixtures or HTTP providers via `models.yaml` |
| Private automation | `--features flow,flow-postgres` | PostgreSQL | `FOR UPDATE SKIP LOCKED` claims, atomic Core command effects |
| Office connected | `--features flow,flow-office` | SQLite or PG | App-scoped Ed25519 Compute v2 delegation (`office.compute@1.0.0`) |
| Workers / D1 | n/a | D1 | Core only. `falak deploy` rejects apps containing `flows/`. |

## Configuration Files

- `models.yaml` (or `FALAK_MODELS_CONFIG`): Providers, named bindings, pricing, fallback chains, and multi-scope budgets.
- `connectors.yaml` (or `FALAK_CONNECTORS_CONFIG`): Named outbound connectors with `secret_env`, `allow_hosts`, rate limits, and timeouts.

## Operational Endpoints (`/flow/v1/*`, authenticated)

| Endpoint | Purpose |
| --- | --- |
| `GET /flow/v1/plans` | Deployed revisions and Mermaid graphs |
| `GET /flow/v1/catalog` | Registered operation descriptors |
| `GET /flow/v1/connectors` | Connector configs (secrets redacted) |
| `GET /flow/v1/models/usage` | Token usage, microcent cost, redacted call log |
| `GET /flow/v1/audit` | Tenant-scoped cross-run audit trail |
| `GET /flow/v1/metrics` | Queue, wait, lease, and uncertain-effect counters |
| `POST /flow/v1/runs/{id}/retry` | Requeue a failed or uncertain step |
| `POST /flow/v1/runs/{id}/signals` | Deliver an external signal payload |
| `POST /flow/v1/runs/{id}/cancel` | Cancel an active run |
| `POST /flow/v1/effects/{id}/resolve` | Reconcile an `uncertain` external effect |

Alert on sustained `oldest_ready_age_ms` growth, non-zero `effects_uncertain`, or rising `runs_needs_attention`.

## Upgrades and Rollback

1. Deployments (`falak_flow_deployments`) are immutable once published. Bump `revision` when changing a graph.
2. Active runs keep their pinned revision while new runs use the latest revision.
3. Back up the database (including all `falak_flow_*` tables), `falak-flow.lock`, and `.falak/artifacts/`.
4. Atomic generation builds (`.falak/generations/<id>/`) preserve the last valid artifacts if a build fails or is interrupted.
5. Reconcile any `uncertain` effects explicitly before retrying; never blindly replay non-idempotent external calls.
