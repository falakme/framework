#!/usr/bin/env bash
# End-to-end Office Compute v2 scoped delegation smoke test (Stage 3 / PR G).
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

export PATH="$HOME/.cargo/bin:$PATH"
cargo test --locked -p falak-flow-runtime --test office_handoff
echo "flow-office smoke test passed"
