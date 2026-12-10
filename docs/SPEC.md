# varco — Technical Specification (V1)

## 1. Paths & Environment

- **Config directory**: `/etc/varco/` (`varco.yaml`, `policy.yaml`, `tls.crt`, `tls.key`)
- **State directory**: `/var/lib/varco/` (`auth.sha256`, `audit.jsonl`, `agent.id`)
- **Default workspace**: `/var/lib/varco/workspace` (configurable via `--workspace` or `VARCO_WORKSPACE`)
- **Environment prefix**: `VARCO_*` (e.g. `VARCO_CONFIG`, `VARCO_LISTEN`, `VARCO_MODE`, `VARCO_WORKSPACE`, `VARCO_RELAY_URL`)

---

## 2. Authentication & Key Lifecycle

- **Key format**: `sk_vm_` + 32 random bytes base64url-encoded (no padding).
- **Storage**: Only the hex-encoded SHA-256 digest is written to `/var/lib/varco/auth.sha256` with mode `0600`.
- **Verification**: `Authorization: Bearer sk_vm_...` is hashed with SHA-256 and compared using `crypto/subtle.ConstantTimeCompare`.
- **Rotation**: `varco rotate-key` generates a new key, atomically replaces `auth.sha256`, and prints the new key once.

---

## 3. HTTP API Contract (V1)

All `/v1/*` endpoints require `Authorization: Bearer <token>` and `Content-Type: application/json`.

### `GET /healthz` (unauthenticated)
Returns `200 OK`:
```json
{"status":"ok","version":"0.1.0","mode":"expose"}
```

### `POST /v1/exec`
Execute a command inside the workspace.

Request:
```json
{
  "command": "ls",
  "args": ["-la"],
  "cwd": ".",
  "timeout_sec": 30,
  "env": {"FOO": "bar"}
}
```

Response (`200 OK`):
```json
{
  "exit_code": 0,
  "stdout": "...",
  "stderr": "",
  "duration_ms": 14,
  "timed_out": false
}
```

### `POST /v1/fs/read`
Request: `{"path": "src/main.go", "max_bytes": 1048576}`
Response: `{"path": "src/main.go", "content": "...", "size": 1234, "truncated": false}`

### `POST /v1/fs/write`
Request: `{"path": "notes.txt", "content": "hello", "create_dirs": true}`
Response: `{"path": "notes.txt", "bytes_written": 5}`

### `POST /v1/fs/list`
Request: `{"path": "."}`
Response:
```json
{
  "path": ".",
  "entries": [
    {"name": "notes.txt", "is_dir": false, "size": 5, "mode": "-rw-r--r--"}
  ]
}
```

### `POST /v1/fs/upload`
Upload a binary-safe file (base64) into the workspace.

Request:
```json
{
  "path": "data/report.pdf",
  "content_b64": "JVBERi0xLj...",
  "create_dirs": true,
  "overwrite": false
}
```

Response (`200 OK`):
```json
{"path": "data/report.pdf", "bytes_written": 1048576, "sha256": "9f86d0818..."}
```

- `content_b64` is standard base64; decoded size is capped by `fs.max_file_bytes`.
- Without `overwrite: true`, uploading to an existing path returns `403`.
- The total workspace size is capped by `fs.max_workspace_bytes` (fail-closed).

### `POST /v1/fs/download`
Get a workspace file's integrity metadata and, optionally, its content as base64.

Request: `{"path": "data/report.pdf", "max_bytes": 1048576, "include_content": true}`

| Field | Default | Description |
| :--- | :--- | :--- |
| `path` | required | Workspace-relative path to a regular file |
| `include_content` | `true` on HTTP, `false` for the MCP tool `fs_download` | Return the base64 payload. The MCP default is metadata-only so an LLM agent never pulls a large binary into its context by accident |
| `max_bytes` | `fs.max_file_bytes` | Cap on returned payload bytes (clamped to `fs.max_file_bytes`); ignored when `include_content` is false |

Response:
```json
{"path": "data/report.pdf", "content_b64": "JVBERi0xLj...", "size": 1048576, "sha256": "9f86d0818...", "truncated": false}
```

- With `include_content: false`, `content_b64` is omitted and only `path`, `size`, `sha256`, `truncated` are returned.
- `size` and `sha256` always describe the **full file** (hashed by streaming, no memory cost); when `truncated: true` the digest does not match the returned partial content.

### `GET /v1/fs/raw?path=<workspace-relative path>`
Stream a workspace file as `application/octet-stream`: no base64, no JSON, no buffering in memory. Intended for connectors/backends moving real documents (it bypasses the LLM context entirely).

- Supports HTTP `Range` requests (resumable downloads), `Content-Length`, `Last-Modified`, and `Content-Disposition: attachment`.
- Subject to the same path policy as other `fs` calls; the file size is capped by `fs.max_stream_bytes` (default 1 GiB), **not** `fs.max_file_bytes`.
- Errors are JSON: `400` missing `path`, `403` policy denial / not a regular file / over `max_stream_bytes`, `404` not found.
- Typical flow: call `fs_download` (metadata only) to get the expected `size`/`sha256`, stream with `/v1/fs/raw`, then verify the digest.
- In `relay` mode every message is fully buffered by the relay (request bodies are capped at 16 MiB and responses wait at most 60 s), so use `expose`, `local` or `tunnel` mode for large files.

### Connections: `GET /v1/conn/list`, `POST /v1/conn/http`, `POST /v1/conn/sql`
Named gateways to protected systems. The operator declares them in `varco.yaml` (`connections:`, see [`CONFIGURATION.md`](CONFIGURATION.md)); the daemon holds the credential and applies it itself. The agent only passes a connection name. Errors use the usual JSON `{"error": "..."}` with `400` (bad request), `403` (policy / allowlist), `404` (unknown connection), `413` (output over the size limit), `502` (remote failure), `503` (credential unavailable: fail closed, nothing is sent unauthenticated).

`GET /v1/conn/list` → `{"connections": [{"name","type","description","target","allow_methods","allow_paths","max_rows"}]}` (never credentials).

`POST /v1/conn/http`
```json
{"connection": "dms", "method": "GET", "path": "/nodes/42/content", "query": {"a": "b"},
 "headers": {"Accept": "application/pdf"}, "body": "", "save_path": "out/42.pdf", "overwrite": false, "max_bytes": 0}
```
- `path` is appended to the connection URL; `.`/`..`, `?`, `#`, `//` and `\` are refused (use `query`). It must match `allow_paths` (`*` = one segment or glob within it, trailing `/**` = any depth) and `method` must be in `allow_methods` (default `GET`, `HEAD`).
- Only `Accept`, `Content-Type`, `Range`, `Accept-Language` may be set by the caller; authentication is always applied (and replaces any same-named caller header). Redirects are **not followed** (`Location` is returned with its query stripped) and ambient proxies are ignored.
- Response: `{"connection","status_code","headers","body"|"body_omitted","body_truncated","bytes_read","sha256","saved_path","duration_ms"}`. Inline bodies are capped at 64 KiB; non-UTF-8 bodies are omitted (use `save_path`). With `save_path`, a 2xx body is streamed to the workspace atomically (temp file + rename), bounded by `fs.max_stream_bytes`, `max_workspace_bytes` and `max_bytes`; non-2xx bodies come back inline and nothing is saved. Any occurrence of the credential in headers/body/errors is masked.

`POST /v1/conn/sql`
```json
{"connection": "erp", "query": "SELECT id, name FROM docs WHERE dossier = $1", "params": ["A-123"],
 "format": "json", "save_path": "", "overwrite": false, "max_rows": 0}
```
- One statement per call, executed in a **read-only transaction** on a fresh session, with a server-side statement timeout (`statement_timeout_sec`, default 30) and a row cap (`max_rows`, default 10000; a request may lower it, never raise it). Parameters are bound (`$1`, `$2`, …); only JSON scalars are accepted.
- `format`: without `save_path` → `json` (default, rows in `rows`) or `csv` (text in `csv`); inline output is capped at 128 KiB (`truncated: true` when cut). With `save_path` → `csv` (default), `jsonl`, or `blob` (one row, one `bytea`/text column written as raw bytes).
- Response: `{"connection","columns","rows"|"csv","row_count","truncated","saved_path","bytes","sha256","duration_ms"}`. Saved results are not also returned inline. When an inline result exceeds 128 KiB it is automatically written to `results/<connection>-<ts>-<rand>.csv` and the response adds `"spilled": true` with `saved_path`, `bytes`, `sha256` and up to 20 preview `rows` (if the policy forbids that location the result is instead truncated with `truncated: true`). Errors: `413` result over `fs.max_stream_bytes`, `429` per-connection `max_concurrent` exceeded, `502` upstream/connector failure, `503` secret missing.
- Safety does not depend on parsing the SQL: the account should be a least-privilege read-only role, and the transaction is read-only as a second barrier.

### `POST /v1/net/fetch`
Perform a policy-controlled outbound HTTP(S) request (download, scrape, or external API call).

Request:
```json
{
  "url": "https://api.github.com/zen",
  "method": "GET",
  "headers": {"Accept": "application/json"},
  "timeout_sec": 15,
  "max_bytes": 1048576,
  "save_path": "downloads/zen.txt"
}
```

Response (`200 OK`):
```json
{
  "url": "https://api.github.com/zen",
  "status_code": 200,
  "headers": {"Content-Type": "text/plain;charset=utf-8"},
  "bytes_read": 44,
  "truncated": false,
  "saved_path": "downloads/zen.txt",
  "duration_ms": 120
}
```

---

## 4. Policy Engine (`policy.yaml`)

```yaml
exec:
  default_allow: true
  allow_commands: []
  deny_commands:
    - rm
    - shutdown
    - reboot
    - mkfs
    - dd
  max_timeout_sec: 300
  max_output_bytes: 1048576

fs:
  allow_paths: ["."]
  deny_paths: [".git/hooks", ".env"]
  max_file_bytes: 104857600       # 100 MiB
  max_workspace_bytes: 2147483648 # 2 GiB
  max_stream_bytes: 1073741824    # 1 GiB, GET /v1/fs/raw

network:
  enabled: true
  allow_domains: []
  deny_domains: []
  block_private_ips: true
  max_response_bytes: 104857600
  max_timeout_sec: 30
```

- If `allow_commands` is non-empty, only listed base commands are permitted.
- `deny_commands` always takes precedence over `allow_commands`.
- All `fs` paths are normalized, resolved against the workspace root, and verified via `filepath.EvalSymlinks` to block `../` and symlink escapes.
- `fs.max_workspace_bytes` caps total workspace disk usage; uploads and writes that would exceed it are rejected (fail-closed).
- When `network.enabled` is `false`, `POST /v1/net/fetch` (`net_fetch`) is denied, and the `bwrap` sandbox driver isolates `exec` commands with `--unshare-net` (note: the `direct` driver cannot unshare network namespaces without privileges).
- `network.deny_domains` takes precedence over `network.allow_domains` (supports exact and `*.domain` wildcard matching), and `network.block_private_ips: true` blocks loopback, RFC1918/RFC4193 private, and link-local (`169.254.169.254`) IPs both pre-flight and after DNS resolution (including redirects).
- Default limits are sized for real documents: `fs.max_file_bytes` 100 MiB, `fs.max_workspace_bytes` 2 GiB, `fs.max_stream_bytes` 1 GiB, `network.max_response_bytes` 100 MiB, `exec.max_timeout_sec` 300. Lower them in `policy.yaml` for stricter deployments.
- The complete list of options and their semantics is in [`CONFIGURATION.md`](CONFIGURATION.md).
- Signed URLs (S3 presigned, GCS signed, etc.) are permitted when their host is allowed; query strings and fragments are stripped from audit logs, error messages, and responses so signature credentials never persist.

---

### 4.1. Server-side secrets (`secrets_file`)

Set `secrets_file: /etc/varco/secrets.env` in `varco.yaml` (or `VARCO_SECRETS_FILE`) to a dotenv-style file (`KEY=VALUE`, `#` comments, optional `export` and quotes; mode `0600`, owned by the daemon user). Every `exec` call then receives these variables in its environment:

- Server secrets **override** any same-named `env` sent by the caller, and loader/search-path variables from the caller (`PATH`, `LD_PRELOAD`, `PYTHONPATH`, …) are dropped while secrets are injected.
- Secrets referenced by a `connections:` entry are never injected: they stay inside the daemon (see the Connections API above and `CONFIGURATION.md` §1.9).
- The file is re-read on `SIGHUP`.
- Every secret value of 4+ characters is **masked** as `[REDACTED:NAME]` in `stdout`/`stderr`, so a script that echoes a password does not leak it into the agent's context.
- Put only real secrets in this file (everything in it is masked); pass non-secret settings such as `PGHOST` or `PGUSER` in the request `env`. libpq-based tools read `PGPASSWORD` natively, so `psql` and `psycopg` need no credential on the command line.
- Masking matches exact values only (not encoded or transformed forms). With the `direct` driver the agent runs as the daemon user and could read the file itself; with `bwrap`, `/etc/varco` is not mounted in the sandbox. Treat this as protection against accidental disclosure, and keep network/DB-account scoping as the real boundary.

### 4.2. `bwrap` sandbox filesystem

`/usr`, `/bin`, `/sbin`, `/lib*` are mounted read-only, the workspace is mounted read-write at `/workspace` (`HOME` and the requested `cwd` map to it), and `/tmp` is a private tmpfs. A fixed allowlist of `/etc` entries is mounted read-only so DNS, TLS trust, user lookups, and ODBC/FreeTDS drivers work: `resolv.conf`, `hosts`, `nsswitch.conf`, `ssl`, `ca-certificates`, `pki`, `odbc*.ini`, `freetds`, `passwd`, `group`, `localtime`, `alternatives`, `ld.so.cache`. The rest of `/etc` (including `/etc/varco`) is not visible.

---

## 5. Transport Modes

| Mode | Behavior |
| :--- | :--- |
| `local` | Plain HTTP bound to `127.0.0.1:8443` (dev or behind local reverse proxy) |
| `expose` | HTTPS/TLS bound to `0.0.0.0:8443` (auto-generates self-signed cert if none provided, prints SHA-256 fingerprint) |
| `relay` | Outbound WebSocket connection to `varco-relay` (`VARCO_RELAY_URL`) — zero inbound ports |
| `tunnel` | Pluggable external tunnel command (e.g. Cloudflare/WireGuard/FRP) wrapping `local` listener |

---

## 6. Security Hardening Checklist

- Non-root Unix user `varco` with no login shell (`/usr/sbin/nologin`).
- `systemd` unit with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `ReadWritePaths=/var/lib/varco`.
- Optional `bubblewrap` (`bwrap`) sandbox driver (`sandbox.driver: bwrap`) for per-command namespace isolation.
- Zero SSH keys or cloud credentials readable by `varco`.
