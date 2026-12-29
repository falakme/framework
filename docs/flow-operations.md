# Falak Flow Operations Guide

This guide covers running, monitoring, upgrading, backing up and rolling back native Falak Flow deployments (`--features flow` / `--features flow-postgres`).

## Deployment Profiles

| Profile | Build features | Store | Notes |
|---|---|---|---|
| Core only | default (no `flow`) | SQLite / PG / D1 | No `falak_flow_*` tables, no coordinator, no `/flow/v1` routes |
| Local automation | `--features flow` | SQLite (WAL) | Offline `FixtureProvider` by default; restart-safe waits |
| Private automation | `--features flow,flow-postgres` | PostgreSQL | `FOR UPDATE SKIP LOCKED` claims, egress-checked HTTP model provider |
| Office connected | `--features flow-office` | SQLite or PG | App-scoped Ed25519 Compute v2 delegation (`/v1/_office/compute/v2/app-jobs`) |
| Workers / D1 | n/a | D1 | Core only. `falak deploy` refuses apps with `flows/`. |

## Environment Variables

- `DATABASE_URL`: PostgreSQL URL when running with `--features flow-postgres`.
- `FALAK_MODEL_ENDPOINT`: Approved HTTPS OpenAI-compatible inference endpoint.
- `FALAK_MODEL_ALLOW_HOSTS`: Comma-separated egress allow-list (required with `FALAK_MODEL_ENDPOINT`; private, loopback and metadata IPs are blocked by default via `falak-egress`).
- `FALAK_MODEL_API_KEY`: Bearer key for the approved model endpoint (never commit to YAML or Git).

## Health & Operational Metrics

- `GET /healthz` / `GET /readyz`: Liveness and database readiness.
- `GET /flow/v1/metrics` (authenticated): Returns counts of `runs_*`, `steps_ready`, `steps_leased`, `steps_retry_at`, `steps_uncertain`, `waits_pending`, `effects_uncertain` and `oldest_ready_age_ms`.
- Alert on sustained `oldest_ready_age_ms` growth, non-zero `effects_uncertain` or `runs_needs_attention`, and repeated provider denials.

## Upgrades and Rollback

1. Deployments (`falak_flow_deployments`) are **immutable once published**. Bump `revision` when changing a graph.
2. Active runs keep their pinned revision while new runs pick up the latest revision.
3. Back up the database (including all `falak_flow_*` tables) together with `falak-flow.lock` and referenced object artifacts.
4. On rollback, stop new triggers and outbound delivery first, preserve `falak_flow_receipts` and `falak_flow_effects`, reconcile any `uncertain` effects via `POST /flow/v1/effects/{id}/resolve`, and never replay a restored outbox blindly.
