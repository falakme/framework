# Connectors

Connectors give workflows safe, rate-limited, egress-checked access to external and internal systems. Credentials always live in environment variables referenced by `secret_env`, never in YAML or Git.

## Built-in connectors

| Operation | Purpose |
| --- | --- |
| `http.request@1.0.0` | Generic outbound HTTP REST (GET/POST/PUT/PATCH/DELETE) |
| `webhook.send@1.0.0` | Signed HMAC-SHA256 outbound webhook delivery |
| `core.query@1.0.0` | Policy-checked read queries against Falak Core entities |
| `storage.put@1.0.0` | Versioned artifact write with SHA-256 hash |
| `storage.get@1.0.0` | Versioned artifact read with tenant isolation |
| `email.send@1.0.0` | Provider HTTP email delivery |
| `s3.object@1.0.0` | S3-compatible object operation |
| `mcp.call@1.0.0` | Explicitly allow-listed MCP tool call (`allowed_tools`) |

## Example: `connectors.yaml`

```yaml
connectors_version: 1
connectors:
  crm:
    kind: http
    endpoint: https://api.crm.example.com
    allow_hosts: [api.crm.example.com]
    secret_env: CRM_API_TOKEN
    timeout_ms: 10000
    max_retries: 2
    rate_limit_per_minute: 60
  slack_hook:
    kind: webhook
    endpoint: https://hooks.slack.example.com
    allow_hosts: [hooks.slack.example.com]
    secret_env: SLACK_SIGNING_SECRET
  archive_store:
    kind: storage
    timeout_ms: 10000
    rate_limit_per_minute: 120
```

## CLI inspection

```sh
falak connector list . --json
falak connector test . --connector crm --json
```

## Adding a custom connector

Implement `TypedOperation` or `Operation` in your application crate, enforce `falak_egress::Policy` on outbound URLs, read secrets from env/Vault at call time, respect `RateLimiter`, and register it in `OperationRegistry`. See [custom-operations.md](./custom-operations.md).
