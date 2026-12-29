# White-Label Studio & Custom UIs

Falak Studio provides a zero-app-code admin and automation console that can be rebranded per deployment without rebuilding Rust or JavaScript.

## Branding configuration (`studio.json` or `FALAK_STUDIO_BRANDING`)

```json
{
  "office_url": "https://office.example.com",
  "cookie_secure": true,
  "apps": [{ "name": "support-triage", "url": "https://support.example.com" }],
  "branding": {
    "app_name": "AcmeOps",
    "logo_url": "https://cdn.example.com/logo.svg",
    "primary_color": "#0f172a",
    "accent_color": "#2563eb",
    "font_family": "\"Inter\", ui-sans-serif, sans-serif",
    "enabled_modules": ["data", "approvals", "runs", "workflows", "models", "catalog", "connectors", "audit", "observatory"],
    "custom_routes": [{ "label": "Runbooks", "href": "https://docs.example.com/runbooks" }]
  }
}
```

- `GET /api/branding` serves the active configuration (public, no auth cookie required).
- `GET /branding.css` emits validated CSS custom properties so strict CSP (`style-src 'self'`) works without inline styles.
- All colors (`#RGB`/`#RRGGBB`), font strings, logo URLs, and route hrefs are strictly validated (rejects `javascript:`, CSS injection, etc.).

## Studio automation workspace

Inside each app's **Flows & Tasks** view, tabs are filtered by `enabled_modules`:

- **Approvals** — Pending role-gated tasks with Approve/Reject actions bound to revision & digest.
- **Runs** — KPI summary, live refresh toggle, redacted step-by-step inspector, failure diagnostics, Retry step, Cancel run, Deliver signal, event log.
- **Workflows** — Deployed revisions, Mermaid graph source, Start run form.
- **Models & Costs** — Token totals, microcent cost, per-binding breakdown, redacted call log.
- **Catalog** — Registered operation descriptors.
- **Connectors** — Configured connectors (secret presence flag only, never values).
- **Audit** — Cross-run audit event trail.

## Building a completely independent client UI

Every app emits `.falak/openapi.json`, `.falak/flow-openapi.json`, and typed TypeScript clients via `falak sync` / `falak build` (`FlowClient` exposes `startRun`, `listRuns`, `getRun`, `listTasks`, `submitDecision`, `listPlans`, `listCatalog`, `listConnectors`, `getModelUsage`, `listAuditEvents`, `retryStep`, `deliverSignal`).
