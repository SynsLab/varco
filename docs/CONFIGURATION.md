# varco — Configuration Reference

Every option varco understands, with its default and exact behavior. varco reads three kinds of configuration:

| Source | File / mechanism | Purpose |
| :--- | :--- | :--- |
| **Daemon config** | `varco.yaml` (default `/etc/varco/varco.yaml`) | Transport, paths, sandbox driver, secrets |
| **Policy** | `policy.yaml` (default `/etc/varco/policy.yaml`) | What agents may execute, read/write and reach |
| **Environment** | `VARCO_*` variables | Override `varco.yaml` (handy for containers) |

Precedence for the daemon config: **built-in default < `varco.yaml` < `VARCO_*` environment variable**. The policy has no environment overrides.

> **YAML subset.** varco ships a zero-dependency parser, not a full YAML implementation. Supported: `key: value` scalars, one level of nesting (`section:` then indented keys), `#` comments (full-line, and inline after a space — `key: 5 # note`), optional single/double quotes around values. Not supported: anchors, multi-line strings, flow maps, deeper nesting. Lists are described per file below. Unknown keys are silently ignored, so double-check spelling.

---

## 1. `varco.yaml`

Complete annotated example (all keys, with their defaults):

```yaml
mode: expose                        # local | expose | relay | tunnel
listen: 0.0.0.0:8443                # bind address (local/expose modes)
workspace: /var/lib/varco/workspace # the only directory agents can read/write
state_dir: /var/lib/varco           # API key hash + audit log
policy_path: /etc/varco/policy.yaml # policy file (see section 2)
secrets_file: ""                    # optional dotenv file injected into exec (see 1.2)

tls:                                # expose mode only
  cert_file: /etc/varco/tls.crt
  key_file: /etc/varco/tls.key
  auto_gen: true                    # create a self-signed cert if missing

relay:                              # relay mode only
  url: ""                           # ws:// or wss:// URL of varco-relay
  agent_id: ""                      # defaults to the machine hostname

tunnel:                             # tunnel mode only
  command: ""                       # outbound tunnel binary to spawn
  args: []                          # inline list: [tunnel, --url, "http://127.0.0.1:8443"]

sandbox:
  driver: direct                    # direct | bwrap

connections: {}                     # named API / database gateways, see 1.9
```

### 1.1. Top-level keys

| Key | Env override | Default | Description |
| :--- | :--- | :--- | :--- |
| `mode` | `VARCO_MODE` | `expose` | Transport mode, see [1.3](#13-transport-modes). Must be `local`, `expose`, `relay` or `tunnel`. |
| `listen` | `VARCO_LISTEN` | `0.0.0.0:8443` | `host:port` to bind. In `local` mode the default value is replaced by `127.0.0.1:8443`; an explicit value is honored. Ignored by `relay`; `tunnel` always binds `127.0.0.1:8443`. |
| `workspace` | `VARCO_WORKSPACE` | `/var/lib/varco/workspace` | Root directory for every `exec`/`fs`/`net` operation. Created on start. Paths from agents are always workspace-relative; `..` and symlink escapes are rejected. Must not be empty. |
| `state_dir` | `VARCO_STATE_DIR` | `/var/lib/varco` | Holds `auth.sha256` (SHA-256 of the API key) and `audit.jsonl`. Must not be empty. Keep it outside the workspace. |
| `policy_path` | `VARCO_POLICY_PATH` | `/etc/varco/policy.yaml` | Policy file. If the file does not exist, built-in policy defaults apply. `varco init` writes the default policy next to the config file. |
| `secrets_file` | `VARCO_SECRETS_FILE` | *(empty = disabled)* | Dotenv file of server-side secrets, see [1.2](#12-secrets_file). The daemon refuses to start if it is set but unreadable or malformed. |
| `connections` | — | *(none)* | Named gateways to HTTP APIs and SQL databases whose credentials only varco holds, see [1.9](#19-connections). |
| `config` path | `VARCO_CONFIG` | `/etc/varco/varco.yaml` | Config location when `--config` is not passed. (Environment only — not a YAML key.) |

### 1.2. `secrets_file`

A dotenv-style file, readable by the daemon user (recommended mode `0600`, placed outside the workspace, e.g. `/etc/varco/secrets.env`):

```dotenv
# comments and blank lines are ignored
PGPASSWORD=s3cret-value
export API_TOKEN="abc 123"      # optional `export`, optional quotes
```

Rules:

- Lines are `KEY=VALUE`. Keys: letters, digits, `_`, not starting with a digit. A malformed line aborts startup with the line number.
- Every `exec` call gets these variables in its environment. A secret **overrides** a same-named `env` sent by the caller.
- Values of **4+ characters** are masked as `[REDACTED:KEY]` in `stdout`/`stderr` returned to the agent. Exact match only (not encoded/transformed forms).
- **Everything** in the file is masked. Put only real secrets here; send non-secret settings (`PGHOST`, `PGUSER`, …) in the request `env`. A short or common value such as `postgres` would otherwise be masked wherever it appears.
- The file is read at startup and again on `SIGHUP` (`kill -HUP <pid>` / `systemctl kill -s HUP varco`): a rotated credential applies without a restart (a malformed file on reload is logged and the previous values are kept). Changes to `varco.yaml` still need a restart.
- Secrets referenced by a [connection](#19-connections) (`secret:`) are **not** exported to `exec`: they stay inside the daemon. Only the remaining entries are injected into commands.
- When any secret is injected, `PATH`, `HOME`, `PWD`, `SHELL`, `IFS`, `BASH_ENV`, `LD_*`, `DYLD_*`, `PYTHONPATH`/`PYTHONHOME`/`PYTHONSTARTUP`, `NODE_OPTIONS`, `NODE_PATH`, `PERL5*`, `RUBY*` and similar variables sent by the caller are dropped, so an agent cannot inject code into a process that holds credentials. Without injected secrets the caller's `env` is honored as is.
- Not a hard boundary under `sandbox.driver: direct` (the agent runs as the daemon user and could read the file). Under `bwrap`, `/etc/varco` is not mounted in the sandbox. Also scope the real credentials (read-only DB account, firewall).

### 1.3. Transport modes

| Mode | Behavior | Uses |
| :--- | :--- | :--- |
| `local` | Plain HTTP on `listen` (default `127.0.0.1:8443`). | Development, or behind a local reverse proxy / `varco mcp` on the same host. |
| `expose` | HTTPS/TLS on `listen` (default `0.0.0.0:8443`), TLS ≥ 1.2. Auto-generates a self-signed certificate if `tls.auto_gen` and none exists, and prints its SHA-256 fingerprint at `varco init`. | Direct exposure on a VM. |
| `relay` | Outbound WebSocket to a self-hosted `varco-relay`; no inbound port. Reconnects with exponential backoff (1 s → 30 s). Requires `relay.url`. | Locked-down networks. The relay buffers every message whole: request bodies ≤ 16 MiB, response wait ≤ 60 s — avoid for large files. |
| `tunnel` | Serves plain HTTP on `127.0.0.1:8443` and spawns `tunnel.command` as a child process (killed on shutdown). Requires `tunnel.command`. | Cloudflare Tunnel, WireGuard/FRP wrappers, etc. |

Clients always authenticate with `Authorization: Bearer sk_vm_…` on `/v1/*`; `GET /healthz` is unauthenticated.

### 1.4. `tls` (expose mode)

| Key | Env override | Default | Description |
| :--- | :--- | :--- | :--- |
| `tls.cert_file` | `VARCO_TLS_CERT` | `/etc/varco/tls.crt` (`varco init` writes it next to `--config`) | PEM certificate. |
| `tls.key_file` | `VARCO_TLS_KEY` | `/etc/varco/tls.key` (idem) | PEM private key. |
| `tls.auto_gen` | — | `true` | Generate an ECDSA P-256 self-signed certificate when the pair is missing. If `false` and the files are missing, startup fails. |

### 1.5. `relay` (relay mode)

| Key | Env override | Default | Description |
| :--- | :--- | :--- | :--- |
| `relay.url` | `VARCO_RELAY_URL` | *(empty)* | Base WebSocket URL of `varco-relay`, e.g. `wss://relay.example.com`. varco connects to `<url>/relay/connect?agent_id=<id>`. Required in `relay` mode. |
| `relay.agent_id` | `VARCO_RELAY_AGENT_ID` | machine hostname (`default` if unavailable) | Identifier under which this daemon registers; clients call `<relay>/agents/<agent_id>/v1/...`. Must be unique per daemon. |

The relay itself is the separate `varco-relay` binary: `varco-relay -listen 0.0.0.0:9443` (flag `-listen`, default `0.0.0.0:9443`). It has no config file.

### 1.6. `tunnel` (tunnel mode)

| Key | Env override | Default | Description |
| :--- | :--- | :--- | :--- |
| `tunnel.command` | `VARCO_TUNNEL_COMMAND` | *(empty)* | Executable to spawn (looked up in `PATH`). It must forward to `127.0.0.1:8443`. |
| `tunnel.args` | — | `[]` | Arguments, as an **inline list**: `args: [tunnel, --url, "http://127.0.0.1:8443"]`. Items are split on commas (no commas inside an item); surrounding quotes are stripped. |

### 1.7. `sandbox`

| Key | Env override | Default | Description |
| :--- | :--- | :--- | :--- |
| `sandbox.driver` | `VARCO_SANDBOX_DRIVER` | `direct` | `direct`: run commands as the daemon user in the workspace (confinement comes from the systemd unit / container). `bwrap`: run each command in a bubblewrap namespace; requires the `bwrap` binary, otherwise startup fails. |

Behavior of the `bwrap` driver:

- Read-only: `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, and an allowlist of `/etc` entries — `resolv.conf`, `hosts`, `nsswitch.conf`, `host.conf`, `gai.conf`, `localtime`, `passwd`, `group`, `ld.so.cache`, `alternatives`, `ssl`, `ca-certificates`, `pki`, `odbcinst.ini`, `odbc.ini`, `freetds`. The rest of `/etc` (including `/etc/varco`) is invisible.
- Workspace mounted read-write at `/workspace`; `HOME=/workspace`; the request `cwd` maps to `/workspace/<cwd>`; `/tmp` is a private tmpfs; PID namespace is unshared.
- Network is shared unless `network.enabled: false` in the policy, in which case `--unshare-net` is added (no VPN, no DNS for commands).
- With `direct`, `HOME` is the workspace root and network is always shared (the policy's `network.enabled` only gates `net_fetch`).

### 1.8. Environment passed to commands

Regardless of driver, `exec` starts commands with a minimal environment: `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, `HOME`, `PWD`, `LANG=C.UTF-8`, plus the caller's `env` and the [secrets](#12-secrets_file). varco's own environment is not inherited.

### 1.9. `connections`

A connection is a named gateway to a protected system. The credential lives in `secrets_file` and is applied by the daemon; an agent only passes the connection name to `conn_http` / `conn_sql` (see SPEC §3). Nothing about a connection's credential is ever returned to the agent, and the daemon refuses to start if a referenced secret is missing (fail closed).

Syntax: one block per connection under `connections:`, two levels of indentation (`name:` then its keys). Lists are inline: `[GET, HEAD]`. A connection name is letters, digits, `_` and `-`.

```yaml
connections:
  dms:                                  # HTTP API
    type: http
    description: "Document platform (read-only)"
    url: https://dms.client.internal:8443/api/v1
    auth: bearer                        # bearer | basic | header | none
    secret: DMS_TOKEN                   # key in secrets_file
    allow_methods: [GET, HEAD]
    allow_paths: ["/nodes/*", "/nodes/*/content", "/search"]
    ca_file: /etc/varco/client-ca.pem   # private CA of the platform
    timeout_sec: 120
  erp:                                  # SQL database
    type: postgres
    description: "ERP (read-only role)"
    host: db.client.internal
    port: 5432
    database: erp
    user: agent_ro
    secret: ERP_PW
    sslmode: verify-full
    max_rows: 10000
    statement_timeout_sec: 30
```

**Common keys**

| Key | Default | Description |
| :--- | :--- | :--- |
| `type` | required | `http`, `postgres` or `sql_command`. |
| `max_concurrent` | `4` | Simultaneous calls on this connection. Extra calls wait up to 30 s, then get HTTP 429. Protects the client database/API from a burst of agent calls. |
| `description` | — | Free text shown by `conn_list`. |
| `secret` | — | Key in `secrets_file` holding the password/token. Required except for `auth: none`. |

**`type: http`**

| Key | Default | Description |
| :--- | :--- | :--- |
| `url` | required | Base URL, `https://` (plain `http://` only with `allow_insecure_http: true`). No credentials, query string or fragment in it. Agent paths are appended to it. |
| `auth` | `bearer` if `secret` is set, else `none` | `bearer`: `Authorization: Bearer <secret>`. `basic`: `Authorization: Basic base64(user:secret)` (needs `user`). `header`: `<header>: <secret>` (needs `header`). `headers`: several credential headers, each from its own secret (needs `auth_headers: [Header-Name:SECRET_KEY, ...]`; names unique, no `Host`/`Content-Length`/`Transfer-Encoding`/`Connection`/`User-Agent`; every secret must exist or the daemon refuses to start and a call never goes out with a partial credential). `none`: no credential. Always replaces a same-named header sent by the caller; a credential containing CR/LF is refused. |
| `user` | — | Username for `auth: basic`. |
| `auth_headers` | — | For `auth: headers`: inline list of `Header-Name:SECRET_KEY`, e.g. `[client_id:API_ID, client_secret:API_SECRET]`. Values are masked in responses and never exported to `exec`. |
| `header` | — | Header name for `auth: header` (e.g. `X-Api-Key`). |
| `allow_methods` | `[GET, HEAD]` | Allowed methods among `GET, HEAD, POST, PUT, PATCH, DELETE`. Keep it read-only unless the use case needs more. |
| `allow_paths` | *(any path under `url`)* | Path patterns (must start with `/`). `*` matches one segment (or a glob inside it, `*.pdf`); a trailing `/**` matches any depth. Matched after the path is validated (`.`, `..`, `?`, `#`, `//` and `\` are refused). |
| `ca_file` | system roots | PEM bundle added to the trust store for a private CA. TLS ≥ 1.2, certificates are always verified. |
| `allow_insecure_http` | `false` | Permit a plain `http://` URL (credentials travel in clear: only for loopback/trusted segments). |
| `timeout_sec` | `60` | Whole-request timeout. |

Behavior: redirects are never followed (a redirect could carry the credential to another host; `Location` is returned with its query stripped), ambient proxy variables are ignored, only `Accept`, `Content-Type`, `Range`, `Accept-Language` can be set by the caller, and any occurrence of the credential in a response or error is masked. Connections are operator-declared, so `network.block_private_ips` / `allow_domains` (which govern `net_fetch`) do not apply: a connection to a private address is allowed on purpose.

**`type: postgres`**

| Key | Default | Description |
| :--- | :--- | :--- |
| `host`, `database`, `user` | required | Target. |
| `port` | `5432` | |
| `sslmode` | `prefer` | `disable`, `allow`, `prefer`, `require`, `verify-ca`, `verify-full`. Use `verify-full` (or at least `require`) across a network. |
| `max_rows` | `10000` | Row cap per call; a request may lower it, never raise it. |
| `statement_timeout_sec` | `30` | Server-side statement timeout, also bounds the call. |

Behavior: every call uses a fresh session (no state shared between calls) opened with `default_transaction_read_only=on`, runs one statement inside a read-only transaction, and rolls it back. Parameters are bound, never interpolated. Do not rely on this alone: use a dedicated role with `SELECT` on the needed tables/views only.

**`type: sql_command`** (any database, via an operator-written connector)

```yaml
connections:
  legacy:
    type: sql_command
    command: /opt/varco/venv/bin/python        # absolute path, outside the workspace
    args: [/opt/varco/connectors/sql_dbapi.py, --driver, oracledb, --connect-env, DB_CONNECT]
    secrets: [DB_CONNECT]                      # the only secrets the connector receives
    max_rows: 10000
    statement_timeout_sec: 30
```

| Key | Default | Description |
| :--- | :--- | :--- |
| `command` | required | Absolute path of an executable. Refused at startup if it is inside the workspace (the agent could rewrite it), a symlink into it, not executable, or if an absolute-path argument is inside the workspace. |
| `args` | — | Arguments. |
| `secrets` | — | Keys of `secrets_file` passed to the connector as environment variables. Nothing else from the daemon's environment is passed (only `PATH`, `HOME`/`TMPDIR` = a per-call scratch directory deleted afterwards, `LANG`, `VARCO_CONNECTION`). |
| `max_rows`, `statement_timeout_sec` | `10000`, `30` | Sent to the connector; `max_rows` is also enforced by varco, which kills the process when exceeded. |

Connector protocol v1: varco writes one JSON line on stdin, `{"protocol":1,"query":..,"params":[..],"max_rows":N,"statement_timeout_sec":N}`, and reads JSON lines on stdout: `{"columns":[..]}`, then `{"row":[..]}` per row (bytes as `{"$b64":"..."}`), then `{"done":true}`; or `{"error":"..","kind":"query"|"connect"}`. A missing `done`, a malformed line or a row of the wrong width is an error (HTTP 502), never a partial result. The process is killed on timeout, client cancellation or row cap; stdout is bounded; stderr's last 4 KiB is kept for diagnostics (redacted). The reference implementation `connectors/sql_dbapi.py` supports PostgreSQL, MySQL/MariaDB, SQL Server, Oracle and SQLite through their Python DB-API drivers (install the driver in the operator's own venv); it rejects multi-statement input and sets read-only/timeouts where the engine allows it. SQL Server has no per-session read-only mode: rely on account permissions.

**Large results.** Inline results are capped at 128 KiB. A bigger result is *not* truncated: it is written to `results/<connection>-<UTC timestamp>-<random>.csv` in the workspace and the response carries `spilled: true`, `saved_path`, `bytes`, `sha256`, `row_count` and up to 20 preview rows. If the policy forbids writing there the result is truncated explicitly (`truncated: true`). Files are written atomically via `<workspace>/.varco-tmp/` (cleaned at startup) and the workspace quota (`fs.max_stream_bytes`) is re-checked when publishing; over the limit the call fails with 413 and leaves nothing behind. Use `save_path` with `format: csv|jsonl|blob` to choose the destination yourself.

**Build option.** The PostgreSQL driver is the only third-party dependency of varco. A binary built with `go build -tags nosql ./cmd/varco` contains no database driver (HTTP connections still work; `conn_sql` returns an error).

**Security prerequisites.** Connections only protect the credential if the agent's commands cannot read the daemon: use `sandbox.driver: bwrap` (the daemon process, `/etc/varco` and the state directory are invisible in the sandbox) or run commands as a different unix user. With `driver: direct` varco logs a warning at startup, because the agent runs as the daemon user and could read the secrets file or the daemon's memory.

---

## 2. `policy.yaml`

Complete example with all keys and their defaults:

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
    - poweroff
    - halt
  max_timeout_sec: 300
  max_output_bytes: 1048576

fs:
  allow_paths:
    - "."
  deny_paths:
    - ".git/hooks"
    - ".env"
  max_file_bytes: 104857600
  max_workspace_bytes: 2147483648
  max_stream_bytes: 1073741824

network:
  enabled: true
  allow_domains: []
  deny_domains: []
  block_private_ips: true
  max_response_bytes: 104857600
  max_timeout_sec: 30
```

**Syntax notes**

- Lists use **block style** (`- item` lines under the key). Inline `[a, b]` is *not* parsed in the policy (only `[]` to mean empty).
- A list written in the file **replaces** the built-in default for that key (it does not extend it); writing `key: []` clears it. A key that is absent keeps its default.
- Numbers must be plain positive integers (bytes / seconds). A zero, negative or malformed number is ignored and the default stays.
- A missing policy file means "all defaults"; an unreadable one is an error.

### 2.1. `exec`

| Key | Default | Description |
| :--- | :--- | :--- |
| `default_allow` | `true` | Whether commands are allowed when `allow_commands` is empty. If `false` and `allow_commands` is empty, every command is denied. |
| `allow_commands` | `[]` | If non-empty, **only** these base command names run (this takes precedence over `default_allow`). |
| `deny_commands` | `rm, shutdown, reboot, mkfs, dd, poweroff, halt` | Always denied; wins over `allow_commands`. |
| `max_timeout_sec` | `300` | Upper bound on a call's `timeout_sec`. The call default is 30 s when the caller omits it. |
| `max_output_bytes` | `1048576` (1 MiB) | Per-stream cap on captured `stdout` and `stderr`; output beyond the cap is silently dropped (the command is not killed). |

Matching is on the **base name** of the command (`/bin/rm` → `rm`). It is a guardrail, **not** a security boundary: `sh -c "rm …"` or `python -c` bypass it. Real containment comes from the sandbox, the firewall and scoped credentials.

### 2.2. `fs`

| Key | Default | Description |
| :--- | :--- | :--- |
| `allow_paths` | `["."]` | Workspace-relative prefixes agents may access through `fs_*`. `"."` allows everything. If emptied (`[]`), no prefix restriction applies. |
| `deny_paths` | `[".git/hooks", ".env"]` | Prefixes always refused by `fs_*`; wins over `allow_paths`. |
| `max_file_bytes` | `104857600` (100 MiB) | Max size for `fs_write`, `fs_upload`, `fs_read` and the base64 payload of `fs_download`. Larger payloads are rejected or truncated. |
| `max_workspace_bytes` | `2147483648` (2 GiB) | Total workspace size cap for `fs_write`/`fs_upload` (fail-closed). `exec` and `net_fetch` output are not counted. |
| `max_stream_bytes` | `1073741824` (1 GiB) | Max size of a file served by `GET /v1/fs/raw`. |

`allow_paths`/`deny_paths` apply to the `fs_*` tools only; a command run through `exec` can access anything the sandbox exposes. Request bodies are limited to roughly `max_file_bytes` (JSON-encoded; base64 uploads allow +33 %).

### 2.3. `network`

Controls the `net_fetch` tool (HTTP(S) only) and the `bwrap` network namespace.

| Key | Default | Description |
| :--- | :--- | :--- |
| `enabled` | `true` | `false` disables `net_fetch` and makes the `bwrap` driver unshare the network namespace for `exec`. |
| `allow_domains` | `[]` | If non-empty, only these hosts may be fetched. Entry `example.com` matches the host **and all its subdomains**; `*.example.com` matches subdomains and the apex. |
| `deny_domains` | `[]` | Always refused; wins over `allow_domains`. Same matching rules. |
| `block_private_ips` | `true` | Refuse loopback, RFC1918/RFC4193 private, link-local (`169.254.0.0/16`, includes cloud metadata), multicast and unspecified addresses — both for literal IPs in the URL and after DNS resolution and on redirects. Set to `false` to reach hosts on a private network/VPN (applies to all hosts; there is no per-host exception). |
| `max_response_bytes` | `104857600` (100 MiB) | Max bytes read from a response; a request's `max_bytes` is clamped to it. |
| `max_timeout_sec` | `30` | Upper bound on a fetch's `timeout_sec` (default 15 s when omitted). |

`net_fetch` allows `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, follows at most 10 redirects (each re-checked against the policy), and strips query strings and fragments from audit logs and error messages so signed-URL credentials are never persisted.

`network.*` does **not** filter traffic generated by commands run through `exec` (pip, curl, a Python client, …). Restrict that at the network level (firewall, VPN routes).

---

## 3. CLI reference

| Command | Flags | Description |
| :--- | :--- | :--- |
| `varco init` | `--config` (default `/etc/varco/varco.yaml`), `--mode` (`expose`), `--listen` (`0.0.0.0:8443`), `--workspace`, `--state-dir`, `--force` | Writes `varco.yaml` and a default `policy.yaml`, creates the workspace and state dir, generates the API key (printed **once**; only its SHA-256 is stored) and, in `expose` mode, the TLS certificate. `--force` regenerates an existing key. It does not write `secrets_file` or `tunnel.*` — add them to the generated file. |
| `varco serve` | `--config` | Runs the daemon. Fails if no API key was initialized. `SIGHUP` reloads `secrets_file`. |
| `varco rotate-key` | `--config` | Revokes the current key and prints a new one (once). |
| `varco status` | `--config` | Prints mode, listen address, workspace, sandbox driver, network state and whether a key exists. |
| `varco mcp` | `--config` | Serves the same tools as an MCP server over stdio (JSON-RPC 2.0); no network listener and no API key needed. |
| `varco version` | — | Prints the version. |
| `varco-relay` | `-listen` (default `0.0.0.0:9443`) | Stand-alone relay hub for `relay` mode. |

### Files written under `state_dir`

| File | Content |
| :--- | :--- |
| `auth.sha256` | SHA-256 of the current API key (mode `0600`). |
| `audit.jsonl` | One JSON event per call: time, remote address, method/path, action (`exec`, `fs_read`, `fs_write`, `fs_list`, `fs_upload`, `fs_download`, `fs_raw`, `net_fetch`, `conn_list`, `conn_http`, `conn_sql`), target, `allow`/`deny` decision, status, duration, error. Request bodies, environment variables and secrets are never logged (for `conn_sql` the query text, truncated to 300 characters, and for `conn_http` the connection, method and path are logged; query parameters and headers are not). |

---

## 4. Container & installer variables

These are consumed by the Docker entrypoint / `install.sh`, not by the daemon itself (the daemon only reads the `VARCO_*` overrides listed in section 1).

| Variable | Used by | Default | Description |
| :--- | :--- | :--- | :--- |
| `VARCO_CONFIG` | entrypoint, daemon | `/etc/varco/varco.yaml` | Config file path. |
| `VARCO_MODE`, `VARCO_LISTEN`, `VARCO_WORKSPACE`, `VARCO_STATE_DIR` | entrypoint (first boot `varco init`) and daemon | `expose`, `0.0.0.0:8443`, `/var/lib/varco/workspace`, `/var/lib/varco` | Same as the YAML keys. |
| `VARCO_SANDBOX_DRIVER`, `VARCO_RELAY_URL`, `VARCO_RELAY_AGENT_ID`, `VARCO_TLS_CERT`, `VARCO_TLS_KEY`, `VARCO_TUNNEL_COMMAND`, `VARCO_SECRETS_FILE`, `VARCO_POLICY_PATH` | daemon | — | Same as the YAML keys. |
| `VARCO_PORT`, `VARCO_HOST_WORKSPACE` | `deploy/docker/docker-compose.yml` (`.env`) | `8443`, `./workspace` | Host port mapping and bind-mounted workspace. The compose file forwards only `VARCO_MODE`, `VARCO_LISTEN`, `VARCO_SANDBOX_DRIVER`, `VARCO_RELAY_URL` and `VARCO_SECRETS_FILE` to the container; add other `VARCO_*` variables under its `environment:` block if you need them (the secrets file itself must exist inside the container, e.g. in the `varco_config` volume mounted at `/etc/varco`). |
| `VARCO_REPO`, `VARCO_VERSION` | `deploy/install.sh` | `SynsLab/varco`, `latest` (`edge` or a tag) | Release source to install. |

Docker build argument: `EXTRA_APK` installs additional Alpine packages into the image (e.g. `--build-arg EXTRA_APK="python3 py3-pip curl postgresql-client freetds unixodbc"`), since agents cannot install system packages at runtime.

---

## 5. Recipes

**Strict, read-only agent**

```yaml
exec:
  default_allow: false
  allow_commands:
    - python3
    - cat
    - ls
fs:
  allow_paths:
    - "data"
    - "out"
network:
  enabled: false
```

**Reach a client system over a VPN (private IPs)**

```yaml
network:
  block_private_ips: false
  allow_domains:
    - "dms.client.internal"
```

The VPN itself (WireGuard/OpenVPN) is set up on the VM by the operator, not by varco. For `exec`-spawned clients (Python, `psql`, …) also restrict egress with a firewall.

**Large documents**

```yaml
fs:
  max_file_bytes: 536870912        # 512 MiB for fs_write/fs_upload/base64 download
  max_stream_bytes: 5368709120     # 5 GiB for GET /v1/fs/raw
  max_workspace_bytes: 21474836480 # 20 GiB
```
