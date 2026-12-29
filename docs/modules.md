# Modules

Modules let teams package cohesive entities, policies, commands, workflows, and operation manifests cleanly within an app repository.

## CLI commands

```sh
falak module init billing .       # Creates modules/billing.yaml
falak module list . --json        # Lists module manifests
falak module check . --json       # Validates module manifests
```

## Manifest layout (`modules/<name>.yaml`)

```yaml
module_version: 1
name: billing
version: 0.1.0
description: Billing automation module.
entities: []
flows: []
operations: []
```

## Design rules

- Keep app-specific business logic (e.g., procurement scoring, support routing) inside application operations or modules, never hardcoded in `falak-flow`, `falak-flow-runtime`, or `falak-models`.
- Reference operations by exact `name@MAJOR.MINOR.PATCH` so workflow revisions stay reproducible.
- Validate modules and flows together with `falak check` and `falak module check`.
