# Security & Governance

Falak OS enforces defense-in-depth across Core, Flow, Models, Connectors, Office, and Studio.

## Access control & isolation

- **Tenant & app isolation**: Every `FlowStore` query filters by `(app, tenant)` and rejects cross-tenant or cross-app reads/writes.
- **Auth before deserialization**: All protected `/flow/v1/*` routes verify the caller token **before** parsing JSON request bodies, returning `401 Unauthorized` to anonymous callers.
- **Core policy enforcement**: `core.command@1.0.0` and `core.query@1.0.0` run under the caller's identity through `falak_core::policy::authorize`. Model-generated actions never bypass entity or row policies.
- **Approval integrity**: Pending approvals bind to `(wait_id, role, subject_digest, subject_revision)`. Stale revisions, changed digests, wrong roles, duplicate clicks, and expired races return `409 Conflict` or `403 Forbidden`.
- **Separation of duties**: Setting `allow_self_approval: false` on an approval gate blocks the workflow `initiator` from approving their own run.
- **Service identities**: Scheduled runs and signed webhooks execute under explicit `service:<kind>:<name>` principals.

## Data protection & network safety

- **Sensitive-data redaction**: `redact_json` / `redact_json_str` scrub keys containing `password`, `secret`, `token`, `api_key`, `apikey`, `authorization`, `ssn`, `private_key`, or `credential` to `"[REDACTED]"` in `/flow/v1/runs/{id}` and `/flow/v1/models/usage`.
- **Studio BFF**: Browser holds only an `HttpOnly`, `SameSite=Strict` cookie; all mutating routes require `X-Studio-CSRF` and same-origin `Origin`; strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'`); zero `innerHTML`; hash-chained audit log.
- **Egress policy**: Outbound HTTP connectors and model providers validate URLs against `falak_egress::Policy` (blocks private, loopback, link-local, metadata, and unlisted hosts unless explicitly opted in for local testing).
- **Secrets outside Git**: `models.yaml` and `connectors.yaml` reference environment variable names (`api_key_env`, `secret_env`) only.
- **Retention**: `FlowStore::prune_expired_runs` deletes only terminal runs older than the configured cutoff, never active runs.

See `crates/falak-flow-runtime/tests/security_tests.rs` and `crates/falak-studio/tests/studio_tests.rs` for executable verification.
