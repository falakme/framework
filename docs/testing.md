# Testing & Verification

## Rust workspace & feature matrix

```sh
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p falak-cli --features flow --all-targets -- -D warnings
cargo clippy -p falak-cli --features flow,flow-postgres --all-targets -- -D warnings
cargo clippy -p falak-cli --features flow,flow-models --all-targets -- -D warnings
cargo clippy -p falak-cli --features flow,flow-office --all-targets -- -D warnings
cargo clippy -p falak-cli --features flow,flow-postgres,flow-models,flow-office --all-targets -- -D warnings
cargo deny check
cargo test --workspace --locked
cargo test -p falak-flow-runtime --features sqlite,postgres --locked
cargo test -p falak-cli --features flow --locked
```

## Key test suites

| Suite | What it proves |
| --- | --- |
| `falak-flow::equivalence` | YAML vs Rust `FlowBuilder` identical IR/hash, invalid graph & fork/join topology checks |
| `falak-flow-runtime::atomicity_tests` | Shared-tx Core command + receipt, crash replay, concurrency, digest conflict, `Uncertain` block |
| `falak-flow-runtime::parallel_tests` | Bounded concurrent execution, multi-step/nested/conditional fork/join, cancel, restart, panic isolation |
| `falak-flow-runtime::replay_tests` | Offline historical replay, hash tamper detection, rejection fidelity, missing run error |
| `falak-flow-runtime::connectors_tests` | 8 connectors + local mock HTTP + rate limits + `Delay`/`Transform`/`Map`/`Subflow`/SoD |
| `falak-flow-runtime::procurement_tests` | `evidence_review` scoring regression + full 13-step real-doc workflow |
| `falak-flow-runtime::security_tests` | Auth-before-JSON, redaction, tenant/app isolation, retention pruning, 9-step `support_automation`, egress |
| `falak-flow-runtime::office_handoff` | Scoped Compute v2 dedup & mid-job restart recovery |
| `falak-flow-runtime::postgres_conformance` | Live PG conformance (gated on `FALAK_REQUIRE_PG=1` + `DATABASE_URL`) |
| `falak-models::http_mock_tests` | OpenAI-compatible HTTP mock, retries, fallbacks, response-size cap, budgets |
| `falak-models::document_tests` | Real PDF/FlateDecode/`/Encrypt`/OCR/DOCX/XLSX/CSV/JSON/text/EICAR tests |
| `falak-studio::studio_tests` | Strict CSP, masking, reveal audit, branding validation, Flow proxy auth/CSRF/audit |
| `falak-cli::build_sim_tests` | Atomic generation builds, stale cleanup, concurrent builds, sim exit codes, CLI subcommands |

## Smoke scripts

```sh
bash scripts/smoke/notebook.sh
bash scripts/smoke/flow-recovery.sh   # SQLite SIGKILL restart + dup trigger + offline replay
bash scripts/smoke/flow-office.sh     # Office Compute v2 delegation
```

## Portable (`wasm32`) & compatibility checks

```sh
cargo build --locked --target wasm32-unknown-unknown -p falak-contracts -p falak-core -p falak-flow -p falak-runtime-edge
cargo build --locked --target wasm32-unknown-unknown -p falak-auth --no-default-features
bash scripts/check-wasm-size.sh
```
