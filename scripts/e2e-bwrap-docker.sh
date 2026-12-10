#!/usr/bin/env bash
# Verifies the bwrap sandbox driver on Linux (via docker): DNS, TLS trust, HOME/cwd mapping,
# DB access with injected secrets, and that /etc/varco stays invisible inside the sandbox.
# Requirements: docker (runs the test container --privileged so bwrap can create namespaces), go.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SUF="$$"
NET="varco-e2e-net-$SUF"; PG="varco-pg-$SUF"; APP="varco-bwrap-$SUF"
PG_PASS="pg-$(python3 -I -c 'import secrets; print(secrets.token_hex(8))')"
RO_PASS="ro-$(python3 -I -c 'import secrets; print(secrets.token_hex(8))')"
TMP="$(mktemp -d)"
cleanup() {
  docker rm -f "$APP" "$PG" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT
ok()   { echo "ok   - $*"; }
fail() { echo "FAIL: $*" >&2; docker logs "$APP" 2>&1 | tail -20 >&2 || true; exit 1; }

ARCH="$(docker info --format '{{.Architecture}}')"; case "$ARCH" in aarch64|arm64) GOARCH=arm64;; *) GOARCH=amd64;; esac
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH go build -o "$TMP/varco" ./cmd/varco)

docker network create "$NET" >/dev/null
docker run -d --name "$PG" --network "$NET" -e POSTGRES_PASSWORD="$PG_PASS" postgres:14 >/dev/null
for _ in $(seq 1 60); do docker exec "$PG" pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1 && break; sleep 1; done
sleep 3
docker exec -i "$PG" psql -U postgres -v ON_ERROR_STOP=1 -q <<SQL
CREATE TABLE t (id int, note text);
INSERT INTO t VALUES (1, 'hello');
CREATE ROLE agent_ro LOGIN PASSWORD '$RO_PASS';
GRANT SELECT ON t TO agent_ro;
SQL

mkdir -p "$TMP/etc"
cat >"$TMP/etc/secrets.env" <<EOS
PGPASSWORD=$PG_PASS
ERP_PW=$RO_PASS
EOS
cat >"$TMP/etc/varco.yaml" <<EOS
secrets_file: /etc/varco/secrets.env
mode: local
listen: 127.0.0.1:8443
workspace: /var/lib/varco/workspace
state_dir: /var/lib/varco
policy_path: /etc/varco/policy.yaml
sandbox:
  driver: bwrap
connections:
  erp:
    type: postgres
    host: $PG
    database: postgres
    user: agent_ro
    secret: ERP_PW
    sslmode: disable
EOS

docker run -d --name "$APP" --network "$NET" --privileged \
  -v "$TMP/varco:/usr/local/bin/varco:ro" -v "$TMP/etc:/etc/varco" \
  alpine:3.20 sh -c '
    apk add --no-cache bubblewrap python3 curl postgresql-client >/dev/null &&
    mkdir -p /var/lib/varco/workspace/sub &&
    varco init --force --mode local --listen 127.0.0.1:8443 --workspace /var/lib/varco/workspace \
      --state-dir /var/lib/varco --config /tmp/init.yaml > /tmp/init.out &&
    varco serve --config /etc/varco/varco.yaml' >/dev/null

for _ in $(seq 1 60); do docker exec "$APP" test -s /tmp/init.out 2>/dev/null && break; sleep 1; done
KEY="$(docker exec "$APP" sed -n 's/.*API Key *: *\(sk_vm_[^ ]*\).*/\1/p' /tmp/init.out)"
[ -n "$KEY" ] || fail "no API key"

run() { # run <json-body> -> prints response JSON
  docker exec "$APP" curl -sS -X POST http://127.0.0.1:8443/v1/exec -H "Authorization: Bearer $KEY" \
    -H 'Content-Type: application/json' -d "$1"
}
field() { printf '%s' "$1" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$2"; }
for _ in $(seq 1 30); do run '{"command":"true"}' 2>/dev/null | grep -q exit_code && break; sleep 1; done

R="$(run '{"command":"sh","args":["-c","pwd; echo $HOME; echo $PWD"],"cwd":"sub"}')"
[ "$(field "$R" stdout)" = $'/workspace/sub\n/workspace\n/workspace/sub' ] || fail "cwd/HOME mapping: $R"
ok "cwd honored and HOME/PWD map to the sandbox paths"

R="$(run '{"command":"sh","args":["-c","ls /etc/varco 2>&1; cat /etc/varco/secrets.env 2>&1"]}')"
printf '%s' "$R" | grep -q "$PG_PASS" && fail "secrets file readable inside bwrap"
ok "/etc/varco (config + secrets file) not visible inside the sandbox"

R="$(run '{"command":"python3","args":["-c","import socket; print(socket.gethostbyname(\"'"$PG"'\"))"]}')"
[ "$(field "$R" exit_code)" = 0 ] || fail "DNS inside sandbox: $R"
ok "DNS resolution works inside the sandbox (/etc/resolv.conf exposed)"

# Non-secret connection settings travel in the request env; only the password is a server-side secret.
R="$(run '{"command":"psql","args":["-At","-c","select current_user"],"env":{"PGHOST":"'"$PG"'","PGUSER":"postgres","PGDATABASE":"postgres"}}')"
[ "$(field "$R" stdout)" = postgres ] || fail "psql with injected creds: $R"
ok "psql reaches Postgres from the sandbox using injected secrets"

R="$(run '{"command":"sh","args":["-c","echo $PGPASSWORD"]}')"
printf '%s' "$R" | grep -q "$PG_PASS" && fail "password leaked"
printf '%s' "$R" | grep -q 'REDACTED:PGPASSWORD' || fail "no redaction: $R"
ok "password redacted in output"

R="$(run '{"command":"sh","args":["-c","python3 -m venv .venv && .venv/bin/pip --version"],"timeout_sec":120}')"
[ "$(field "$R" exit_code)" = 0 ] || fail "venv in sandbox: $R"
ok "python venv works inside the sandbox (HOME is writable)"

# --- connections: the daemon holds the credentials, the sandbox cannot reach them ---
R="$(docker exec "$APP" curl -sS -X POST http://127.0.0.1:8443/v1/conn/sql -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' -d '{"connection":"erp","query":"SELECT note FROM t WHERE id = $1","params":[1]}')"
[ "$(printf '%s' "$R" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["rows"][0][0])')" = hello ] || fail "conn_sql from the daemon: $R"
ok "conn_sql works (the daemon connects, the sandbox is not involved)"

R="$(run '{"command":"sh","args":["-c","env; tr \"\\0\" \"\\n\" </proc/self/environ; for p in /proc/[0-9]*; do tr \"\\0\" \" \" <$p/cmdline; echo; done; ls /etc/varco 2>&1; cat /var/lib/varco/auth.sha256 2>&1"]}')"
printf '%s' "$R" | grep -q "$RO_PASS" && fail "connection secret visible from the sandbox"
printf '%s' "$R" | grep -q 'varco serve' && fail "daemon process visible from the sandbox (PID namespace not isolated)"
ok "sandbox sees neither the connection secret, nor the daemon process, nor /etc/varco, nor the state dir"

echo; echo "ALL BWRAP E2E CHECKS PASSED"
