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
Download a file from the workspace as base64 with SHA-256 integrity.

Request: `{"path": "data/report.pdf", "max_bytes": 1048576}`
Response:
```json
{"path": "data/report.pdf", "content_b64": "JVBERi0xLj...", "size": 1048576, "sha256": "9f86d0818...", "truncated": false}
```

- `sha256` covers the **full file**; when `truncated: true` it does not match the returned (partial) content.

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
  max_timeout_sec: 120
  max_output_bytes: 1048576

fs:
  allow_paths: ["."]
  deny_paths: [".git/hooks", ".env"]
  max_file_bytes: 5242880
  max_workspace_bytes: 536870912

network:
  enabled: true
  allow_domains: []
  deny_domains: []
  block_private_ips: true
  max_response_bytes: 5242880
  max_timeout_sec: 30
```

- If `allow_commands` is non-empty, only listed base commands are permitted.
- `deny_commands` always takes precedence over `allow_commands`.
- All `fs` paths are normalized, resolved against the workspace root, and verified via `filepath.EvalSymlinks` to block `../` and symlink escapes.
- `fs.max_workspace_bytes` caps total workspace disk usage; uploads and writes that would exceed it are rejected (fail-closed).
- When `network.enabled` is `false`, `POST /v1/net/fetch` (`net_fetch`) is denied, and the `bwrap` sandbox driver isolates `exec` commands with `--unshare-net` (note: the `direct` driver cannot unshare network namespaces without privileges).
- `network.deny_domains` takes precedence over `network.allow_domains` (supports exact and `*.domain` wildcard matching), and `network.block_private_ips: true` blocks loopback, RFC1918/RFC4193 private, and link-local (`169.254.169.254`) IPs both pre-flight and after DNS resolution (including redirects).
- Signed URLs (S3 presigned, GCS signed, etc.) are permitted when their host is allowed; query strings and fragments are stripped from audit logs, error messages, and responses so signature credentials never persist.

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
