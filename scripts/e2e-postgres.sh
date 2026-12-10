#!/usr/bin/env bash
# End-to-end check of the "agent pulls files from a SQL database" use case:
#   Postgres (docker) -> varco exec (python venv + pip, DB creds injected as server-side
#   secrets) -> file written in the workspace -> /v1/fs/download, byte-for-byte integrity.
#
# Requirements: docker, go, python3 (with venv), network access to PyPI.
# Usage: scripts/e2e-postgres.sh        (set KEEP=1 to keep the container/tmp dir)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PG_IMAGE="${PG_IMAGE:-postgres:14}"
PG_NAME="varco-e2e-pg-$$"
PG_PORT="${PG_PORT:-55432}"
LISTEN="127.0.0.1:${VARCO_E2E_PORT:-18443}"
PG_PASS="pg-$(python3 -I -c 'import secrets; print(secrets.token_hex(8))')"
TMP="$(mktemp -d)"
SERVER_PID=""

cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true
  if [ "${KEEP:-0}" != "1" ]; then
    docker rm -f "$PG_NAME" >/dev/null 2>&1 || true
    rm -rf "$TMP"
  else
    echo "kept: container=$PG_NAME tmp=$TMP"
  fi
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; [ -f "$TMP/varco.log" ] && tail -20 "$TMP/varco.log" >&2; exit 1; }
ok()   { echo "ok   - $*"; }

# JSON helper: json_get '<json>' 'python expr on d'
# (JSON goes through stdin: a base64 download can exceed the argv size limit.)
json_get() { printf '%s' "$1" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$2"; }

echo "== 1. Postgres ($PG_IMAGE) =="
docker run -d --name "$PG_NAME" -e POSTGRES_PASSWORD="$PG_PASS" -p "127.0.0.1:${PG_PORT}:5432" "$PG_IMAGE" >/dev/null
for _ in $(seq 1 60); do
  docker exec "$PG_NAME" pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1 && break
  sleep 1
done
# pg_isready can answer during the init-time temporary server; wait for the real one.
sleep 3
docker exec "$PG_NAME" pg_isready -U postgres -h 127.0.0.1 >/dev/null || fail "postgres not ready"
psql_in() { docker exec -i "$PG_NAME" psql -U postgres -v ON_ERROR_STOP=1 -At "$@"; }
psql_in <<'SQL' >/dev/null
CREATE TABLE dossiers (id serial PRIMARY KEY, ref text NOT NULL);
CREATE TABLE fichiers (id serial PRIMARY KEY, dossier_id int REFERENCES dossiers(id), name text, content bytea);
INSERT INTO dossiers (ref) VALUES ('CASE-0001');
-- 8 MiB binary payload: larger than the historical 5 MiB cap.
INSERT INTO fichiers (dossier_id, name, content)
  VALUES (1, 'scan.pdf', decode(repeat('00deadbeef255044', 1024*1024), 'hex'));
SQL
WANT_SHA="$(psql_in -c "SELECT encode(sha256(content),'hex') FROM fichiers WHERE id=1")"
ok "postgres seeded (sha256=$WANT_SHA)"

echo "== 2. varco (direct driver, secrets file) =="
(cd "$ROOT" && go build -o "$TMP/varco" ./cmd/varco)
INIT_OUT="$("$TMP/varco" init --mode local --listen "$LISTEN" --workspace "$TMP/ws" \
  --state-dir "$TMP/state" --config "$TMP/varco.yaml")"
KEY="$(echo "$INIT_OUT" | sed -n 's/.*API Key *: *\(sk_vm_[^ ]*\).*/\1/p')"
[ -n "$KEY" ] || fail "could not read API key"
cat >"$TMP/secrets.env" <<EOS
# Only real secrets belong here: everything in this file is masked in exec output.
# libpq (psql, psycopg, ...) reads PGPASSWORD natively, so no credential appears in agent-visible args.
PGPASSWORD=$PG_PASS
EOS
chmod 600 "$TMP/secrets.env"
{ echo "secrets_file: $TMP/secrets.env"; cat "$TMP/varco.yaml"; } >"$TMP/varco.yaml.new" && mv "$TMP/varco.yaml.new" "$TMP/varco.yaml"
"$TMP/varco" serve --config "$TMP/varco.yaml" >"$TMP/varco.log" 2>&1 &
SERVER_PID=$!

api() { # api <path> <json-body>
  curl -sS --max-time 600 -X POST "http://$LISTEN$1" -H "Authorization: Bearer $KEY" \
    -H 'Content-Type: application/json' --data-binary "$2"
}
for _ in $(seq 1 30); do
  api /v1/exec '{"command":"true"}' 2>/dev/null | grep -q exit_code && break
  sleep 0.5
done
ok "varco up"

echo "== 3. Agent flow: venv + pip + python script =="
R="$(api /v1/exec '{"command":"python3","args":["-m","venv",".venv"],"timeout_sec":120}')"
[ "$(json_get "$R" "d['exit_code']")" = 0 ] || fail "venv: $R"
ok "python venv created in workspace"

R="$(api /v1/exec '{"command":".venv/bin/pip","args":["install","--quiet","psycopg[binary]"],"timeout_sec":300}')"
[ "$(json_get "$R" "d['exit_code']")" = 0 ] || fail "pip install: $R"
ok "pip install psycopg[binary] (default exec timeout cap allows it)"

SCRIPT='import os, hashlib, psycopg
# Credentials come from the server-side secrets (PG* env vars), not from the agent.
print("password-is:", os.environ["PGPASSWORD"])
with psycopg.connect() as c:
    row = c.execute("""SELECT d.ref, f.name, f.content FROM fichiers f
                       JOIN dossiers d ON d.id = f.dossier_id WHERE d.ref = %s""", ("CASE-0001",)).fetchone()
os.makedirs("out", exist_ok=True)
open("out/" + row[1], "wb").write(row[2])
print("wrote", len(row[2]), "bytes", hashlib.sha256(row[2]).hexdigest())
'
BODY="$(python3 -I -c 'import json,sys; print(json.dumps({"path":"export.py","content":sys.argv[1]}))' "$SCRIPT")"
R="$(api /v1/fs/write "$BODY")"
echo "$R" | grep -q '"error"' && fail "fs/write: $R"

# The agent even tries to override the injected secret: the server value must win.
R="$(api /v1/exec '{"command":".venv/bin/python","args":["export.py"],"env":{"PGPASSWORD":"attacker","PGHOST":"127.0.0.1","PGPORT":"'"$PG_PORT"'","PGUSER":"postgres","PGDATABASE":"postgres"},"timeout_sec":60}')"
[ "$(json_get "$R" "d['exit_code']")" = 0 ] || fail "export.py: $R"
echo "$R" | grep -q "$PG_PASS" && fail "DB password leaked in exec output"
echo "$R" | grep -q 'REDACTED:PGPASSWORD' || fail "expected redaction marker: $R"
echo "$R" | grep -q "wrote 8388608 bytes $WANT_SHA" || fail "unexpected script output: $R"
ok "script read 8 MiB from Postgres with injected creds; password masked in output"

echo "== 4. Download through varco =="
# 4a. Metadata only (what an LLM agent should use): no payload in the response.
R="$(api /v1/fs/download '{"path":"out/scan.pdf","include_content":false}')"
[ "$(json_get "$R" "d['size']")" = 8388608 ] || fail "metadata size: $R"
[ "$(json_get "$R" "d['sha256']")" = "$WANT_SHA" ] || fail "metadata sha: $R"
echo "$R" | grep -q content_b64 && fail "metadata-only response must not carry content"
ok "fs/download include_content=false returns size + sha256 only"

# 4b. Raw streaming (what the connector uses): binary body, no base64, resumable.
curl -sS -f -o "$TMP/scan.pdf" -H "Authorization: Bearer $KEY" "http://$LISTEN/v1/fs/raw?path=out/scan.pdf"
GOT_SHA="$(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$TMP/scan.pdf")"
[ "$GOT_SHA" = "$WANT_SHA" ] || fail "raw stream sha mismatch: $GOT_SHA != $WANT_SHA"
[ "$(wc -c <"$TMP/scan.pdf" | tr -d ' ')" = 8388608 ] || fail "raw stream size"
ok "GET /v1/fs/raw streamed 8 MiB intact (sha256 matches Postgres)"

HEAD4="$(curl -sS -f -r 0-3 -H "Authorization: Bearer $KEY" "http://$LISTEN/v1/fs/raw?path=out/scan.pdf" | od -An -tx1 | tr -d ' \n')"
[ "$HEAD4" = 00deadbe ] || fail "range request returned $HEAD4"
ok "HTTP Range supported (resumable downloads)"

# 4c. Legacy base64 download still works.
R="$(api /v1/fs/download '{"path":"out/scan.pdf"}')"
B64SHA="$(printf '%s' "$R" | python3 -I -c 'import json,sys,base64,hashlib; d=json.load(sys.stdin); print(hashlib.sha256(base64.b64decode(d["content_b64"])).hexdigest())')"
[ "$B64SHA" = "$WANT_SHA" ] || fail "base64 content corrupted in transit"
ok "base64 download still intact"

echo; echo "ALL E2E CHECKS PASSED"
