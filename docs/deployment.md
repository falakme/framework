# Deployment

## 1. Local single binary (SQLite)

```sh
cargo build --release --locked -p falak-cli --features flow
./target/release/falak serve ./my-app --port 8787
```

State lives in `./my-app/.falak/` (`data.db`, `keys.json`, `artifacts/`). `falak dev` binds strictly to loopback; use `falak serve` with `FALAK_HOST` behind a TLS-terminating reverse proxy for network traffic.

## 2. Production PostgreSQL

```sh
cargo build --release --locked -p falak-cli --features flow,flow-postgres
export DATABASE_URL=postgres://falak_app:...@db.internal:5432/myapp
export FALAK_MIGRATE_URL=postgres://falak_owner:...@db.internal:5432/myapp
./target/release/falak serve ./my-app --port 8787
```

The runtime role runs Core + Flow (`FOR UPDATE SKIP LOCKED`) while `FALAK_MIGRATE_URL` performs schema DDL separately. Back up PostgreSQL together with `falak-flow.lock` and artifact storage (see [postgres-backup-and-restore.md](./postgres-backup-and-restore.md)).

## 3. Connected to Falak Office & Studio

```sh
falak office enroll ./my-app --office https://office.example.com --token-env FALAK_ENROLL_TOKEN
falak-studio serve --config studio.json --port 8790 --data /var/lib/falak-studio
```

See `deploy/office/` for hardened Docker Compose stacks and [operations.md](./operations.md) for HA, break-glass, vault rotation, and PITR drills.

## 4. Cloudflare Workers + D1 (Core only)

Apps **without** `flows/` continue deploying to Cloudflare Workers and D1:

```sh
falak deploy ./my-core-app --name my-core-app
```

`falak deploy` explicitly rejects apps containing `flows/`.
