#!/usr/bin/env bash
# End-to-end crash/restart smoke test for Falak Flow on SQLite (Stage 2 / PR E).
#
# Starts a real `falak serve` process built with `--features flow` on a temporary copy
# of `testdata/apps/support_triage`, creates a ticket, triggers `triage`, waits until the
# approval task is pending, kills the server with SIGKILL, restarts it against the same
# SQLite database, approves the task twice (expecting 200 then 409), and verifies the
# single business record update.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

export PATH="$HOME/.cargo/bin:$PATH"
cargo build --locked -q -p falak-cli --features flow
BIN="$root/target/debug/falak"

work="$(mktemp -d)"
PID=""
cleanup() {
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    kill -9 "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

cp -R "$root/testdata/apps/support_triage" "$work/app"
PORT=18947
BASE="http://127.0.0.1:$PORT"

start_server() {
  "$BIN" serve "$work/app" --port "$PORT" >"$work/server.log" 2>&1 &
  PID=$!
  for _ in $(seq 1 60); do
    if curl -fsS "$BASE/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  echo "server did not become ready:" >&2
  cat "$work/server.log" >&2
  exit 1
}

start_server

# Sign up a local user and promote them to `supervisor` in SQLite, then re-login so the
# issued JWT carries the `supervisor` role.
curl -fsS -X POST "$BASE/v1/auth/signup" \
  -H 'content-type: application/json' \
  -d '{"email":"sup@example.test","password":"correct-horse-battery-staple"}' >/dev/null

python3 - "$work/app/.falak/data.db" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.execute("UPDATE falak_auth_users SET roles = ? WHERE email = ?", ("supervisor", "sup@example.test"))
conn.commit()
conn.close()
PY

TOKEN="$(curl -fsS -X POST "$BASE/v1/auth/login" \
  -H 'content-type: application/json' \
  -d '{"email":"sup@example.test","password":"correct-horse-battery-staple"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')"

# Create a support ticket
TICKET_ID="$(curl -fsS -X POST "$BASE/v1/ticket" \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -H 'idempotency-key: ticket-001' \
  -d '{"title":"Invoice PDF fails to export","body":"Spinner hangs on invoice #4401"}' \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("id") or d["data"]["id"])')"

# Trigger triage flow (idempotent)
RUN_ID="$(curl -fsS -X POST "$BASE/flow/v1/plans/triage/runs" \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -H 'idempotency-key: flow-001' \
  -d "{\"input\":{\"id\":\"$TICKET_ID\",\"revision\":1,\"title\":\"Invoice PDF fails to export\",\"body\":\"Spinner hangs\"},\"revision\":1}" \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["run_id"])')"

# Duplicate trigger with identical idempotency-key must return the exact same run_id
DUP_RUN_JSON="$(curl -fsS -X POST "$BASE/flow/v1/plans/triage/runs" \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -H 'idempotency-key: flow-001' \
  -d "{\"input\":{\"id\":\"$TICKET_ID\",\"revision\":1,\"title\":\"Invoice PDF fails to export\",\"body\":\"Spinner hangs\"},\"revision\":1}")"
echo "$DUP_RUN_JSON" | python3 -c "import sys,json; d=json.load(sys.stdin); assert d['run_id'] == '$RUN_ID' and d['duplicate'] is True, d"

# Wait until the pending approval task appears
TASK_JSON=""
for _ in $(seq 1 40); do
  TASK_JSON="$(curl -fsS "$BASE/flow/v1/tasks" -H "authorization: Bearer $TOKEN")"
  if echo "$TASK_JSON" | python3 -c 'import sys,json; sys.exit(0 if json.load(sys.stdin)["tasks"] else 1)'; then
    break
  fi
  sleep 0.25
done

WAIT_ID="$(echo "$TASK_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["tasks"][0]["wait_id"])')"
DIGEST="$(echo "$TASK_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["tasks"][0]["subject_digest"])')"
REV="$(echo "$TASK_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["tasks"][0]["subject_revision"])')"

# Hard kill the server while the approval wait is parked
kill -9 "$PID"
wait "$PID" 2>/dev/null || true
PID=""

# Restart against the exact same SQLite database
start_server

# Stale revision must be rejected with 409
STALE_CODE="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE/flow/v1/tasks/$WAIT_ID/decisions" \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d "{\"decision\":\"approve\",\"expected_subject_digest\":\"$DIGEST\",\"expected_revision\":999,\"request_key\":\"stale-1\"}")"
test "$STALE_CODE" -eq 409

# First valid approval -> 200
OK_CODE="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE/flow/v1/tasks/$WAIT_ID/decisions" \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d "{\"decision\":\"approve\",\"expected_subject_digest\":\"$DIGEST\",\"expected_revision\":$REV,\"request_key\":\"approve-1\"}")"
test "$OK_CODE" -eq 200

# Duplicate approval with different request key -> 409
DUP_CODE="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE/flow/v1/tasks/$WAIT_ID/decisions" \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d "{\"decision\":\"approve\",\"expected_subject_digest\":\"$DIGEST\",\"expected_revision\":$REV,\"request_key\":\"approve-2\"}")"
test "$DUP_CODE" -eq 409

# Wait until run finishes
for _ in $(seq 1 40); do
  STATUS="$(curl -fsS "$BASE/flow/v1/runs/$RUN_ID" -H "authorization: Bearer $TOKEN" \
    | python3 -c 'import sys,json; print(json.load(sys.stdin)["summary"]["status"])')"
  if [ "$STATUS" = "succeeded" ]; then
    break
  fi
  sleep 0.25
done
test "$STATUS" = "succeeded"

# Verify the single Core ticket record was updated cleanly
TICKET_CHECK="$(curl -fsS "$BASE/v1/ticket/$TICKET_ID" -H "authorization: Bearer $TOKEN")"
echo "$TICKET_CHECK" | python3 -c '
import sys, json
d = json.load(sys.stdin)
row = d.get("data", d)
assert row["category"] == "billing", row
assert row["status"] == "categorized", row
assert row["version"] == 2, row
print("flow-recovery smoke test passed:", row["id"], row["category"], row["status"], "v" + str(row["version"]))
'

# Verify offline historical replay reproduces the exact run with zero business mutations
REPLAY_JSON="$("$BIN" flow replay "$RUN_ID" "$work/app" --offline --json)"
echo "$REPLAY_JSON" | python3 -c '
import sys, json
r = json.load(sys.stdin)
assert r["consistent"] is True, r
assert r["original_status"] == "succeeded", r
assert r["replayed_status"] == "succeeded", r
print("offline replay verified:", r["run_id"], r["original_outcome"])
'

# Confirm ticket version is still 2 after offline replay (zero business writes)
TICKET_AFTER="$(curl -fsS "$BASE/v1/ticket/$TICKET_ID" -H "authorization: Bearer $TOKEN")"
echo "$TICKET_AFTER" | python3 -c '
import sys, json
d = json.load(sys.stdin)
row = d.get("data", d)
assert row["version"] == 2, row
'
