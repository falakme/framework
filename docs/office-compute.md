# Falak Office Compute Integration

Falak Office Compute lets native Flow workflows delegate heavy or isolated jobs (OCR, batch extraction, container workloads) to outbound-only `falak-worker` agents without running containers inside the app server.

## How it works

1. Enroll the app with Falak Office (`falak office enroll --office <url> --token-env VAR`).
2. Start the server with `--features flow-office` (or `--features flow`). `serve.rs` automatically registers `office.compute@1.0.0` when `office.json` is present.
3. Local-only apps without `office.json` continue to work with zero Office dependency.

## Durability guarantees

- **App-scoped identity**: Uses the app's Ed25519 key (`AppKey::to_json()`) against `/v1/_office/compute/v2/app-jobs`.
- **Lost submission safety**: Records a durable `remote_receipt` keyed by the stable logical effect ID before retrying. A process restart recovers and polls the original job instead of creating a duplicate.
- **Explicit reconciliation**: Dead-lettered, failed, or cancelled remote jobs transition to `EffectStatus::Uncertain` (`ErrorClass::UncertainOutcome`), blocking blind retries until reconciled via `POST /flow/v1/effects/{id}/resolve`.
- **Tenant isolation & audit correlation**: Propagates app, tenant, run, and step correlation identifiers.

## Smoke test

```sh
bash scripts/smoke/flow-office.sh
```
