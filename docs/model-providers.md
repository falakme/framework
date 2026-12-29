# Model Providers & Budgets

All AI calls route through the shared `falak_models::ModelGateway`. Workflows never embed provider SDKs or API keys directly.

## Supported provider kinds

- `openai_compatible`: Any HTTPS OpenAI-compatible chat/JSON endpoint with `allow_hosts` egress enforcement.
- `local_http`: Local/private inference endpoint (requires explicit `allow_private_endpoint: true` and `endpoint`).
- `fixture`: Deterministic offline provider for dev/test. **Never** silently substitutes for a missing production provider.

## Example: `models.yaml`

```yaml
models_version: 1
providers:
  fixture:
    kind: fixture
    region: local
  openai:
    kind: openai_compatible
    endpoint: https://api.openai.com/v1/chat/completions
    allow_hosts: [api.openai.com]
    api_key_env: OPENAI_API_KEY
    region: us
bindings:
  ticket_labels:
    capability: classify
    provider: fixture
    model: fixture-cls-1
    region: local
    max_output_tokens: 256
    input_price_microcents_per_1k: 1000
    output_price_microcents_per_1k: 2000
    allowed_classifications: [public, internal, confidential]
    prompt_revision: v1
    max_retries: 1
    fallbacks: []
budgets:
  app_cap_microcents: 10000000
  tenant_cap_microcents: 2000000
  run_cap_microcents: 100000
  daily_cap_microcents: 1000000
  monthly_cap_microcents: 20000000
  max_tokens_per_run: 8000
```

## Reusable AI operations

All 8 operations share the same gateway, budgets, retries, fallbacks, schema validation, and persistent `falak_flow_model_calls` audit table:

- `ai.classify@1.0.0`
- `ai.extract@1.0.0`
- `ai.generate@1.0.0`
- `ai.summarize@1.0.0`
- `ai.embed@1.0.0`
- `ai.compare@1.0.0`
- `ai.route@1.0.0`
- `ai.validate@1.0.0`

## CLI

```sh
falak model list . --json
falak model test . --binding ticket_labels --json
falak model usage . --json
```

All monetary accounting uses integer **microcents** (`u64`). Requests exceeding configured allowances are rejected **before** calling the provider.
