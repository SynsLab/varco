# varco

> Open-source, self-hosted daemon for AI agents on persistent Linux VMs — OS-sandboxed, zero SSH keys, zero external cloud.

`varco` (*from Italian "il varco" — the passage*) exposes a controlled, auditable gateway to a persistent VM or container so AI agents (Swiftask, MCP clients, custom orchestrators) can execute commands and manipulate files inside an isolated workspace without SSH keys or external cloud dependencies.

## Key Properties

- **100% Open-Source & Self-Hosted (Apache-2.0)** — Zero external cloud, zero SaaS lock-in. Runs on your VM, on-premise, or in Docker.
- **Zero SSH Keys** — `varco init` generates a high-entropy API key (`sk_vm_...`) offline, stores only its SHA-256 hash, and prints the connection bundle once.
- **OS-Level Confinement** — Runs as a dedicated unprivileged user with systemd hardening (`ProtectSystem=strict`, `ReadWritePaths=<workspace>`) or inside a hardened container, with optional `bubblewrap` (`bwrap`) sandboxing per execution.
- **4 Pluggable Transport Modes** — `local`, `expose` (direct HTTPS/TLS), `tunnel` (pluggable outbound tunnel), and `relay` (outbound WebSocket to self-hosted `varco-relay` — zero inbound ports).
- **Dual Protocol** — Clean REST/JSON API (`/v1/exec`, `/v1/fs/*`) + standard **MCP** (Model Context Protocol) server mode (`varco mcp`).
- **Policy & Audit** — YAML-based command/path allowlist/denylist (`policy.yaml`) and structured JSONL audit log.

---

## Quick Start

### Option 1 — CLI Install (Linux VM)

```bash
curl -fsSL https://raw.githubusercontent.com/SynsLab/varco/main/deploy/install.sh | sudo sh
```

During installation, `varco init` runs automatically and prints your connection bundle **once**:

```text
varco initialized successfully
  Endpoint : https://<vm-ip>:8443
  Mode     : expose
  API Key  : sk_vm_9f3c... (shown once — stored as SHA-256)
```

Copy the **Endpoint** and **API Key** into your Swiftask Connector Skill (or any HTTP/MCP client).

### Option 2 — Docker / Docker Compose

```bash
cp deploy/docker/.env.example .env
docker compose -f deploy/docker/docker-compose.yml up -d
docker compose -f deploy/docker/docker-compose.yml logs varco
```

### Option 3 — Build from Source (Go 1.23+)

```bash
make build
./bin/varco init --workspace /tmp/varco-ws --config ./varco.yaml
./bin/varco serve --config ./varco.yaml
```

---

## Architecture Overview

```text
+--------------------------+          +------------------------------------+
|  AI Platform / Client    |          |           Target VM / Host         |
|  (Swiftask, MCP, etc.)   |          |                                    |
|                          |          |  +------------------------------+  |
|  [Connector Skill]       |  HTTPS   |  | varco daemon                 |  |
|   - endpoint             | =======> |  |  - Auth (Bearer SHA-256)     |  |
|   - api_key (backend)    |  or WS   |  |  - Policy Engine (YAML)      |  |
|                          | <======= |  |  - Audit Logger (JSONL)      |  |
+--------------------------+  (relay) |  |  - Modules: exec, fs, (gui)  |  |
                                      |  +--------------+---------------+  |
                                      |                 |                  |
                                      |                 v                  |
                                      |  +------------------------------+  |
                                      |  | OS Sandbox                   |  |
                                      |  |  - Dedicated user (varco)    |  |
                                      |  |  - systemd / container       |  |
                                      |  |  - workspace confinement     |  |
                                      |  +------------------------------+  |
                                      +------------------------------------+
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full modular design, [`docs/SPEC.md`](docs/SPEC.md) for the API, CLI, and security specification, [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) for every `varco.yaml` / `policy.yaml` / environment option, and [`docs/AGENT_TOOLS.md`](docs/AGENT_TOOLS.md) for a developer/AI-agent guide on connecting agents and building new tool modules.

---

## Configuration

varco is configured in three places. The **full reference of every option** is in [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md); the essentials:

| What | Where | Example |
| :--- | :--- | :--- |
| Daemon (mode, paths, sandbox, secrets) | `/etc/varco/varco.yaml` | `sandbox: {driver: bwrap}` |
| Daemon overrides | `VARCO_*` environment variables (win over the file) | `VARCO_SANDBOX_DRIVER=bwrap` |
| What agents may do (commands, paths, network, size limits) | `/etc/varco/policy.yaml` | `fs: {max_file_bytes: ...}` |
| Credentials your agent's scripts need (DB password, API token) | `secrets_file` (dotenv) | `PGPASSWORD=...` |

**`varco.yaml`** (written by `varco init`; add what you need):

```yaml
mode: expose                 # local | expose | relay | tunnel
workspace: /var/lib/varco/workspace
sandbox:
  driver: bwrap              # direct (default) | bwrap
secrets_file: /etc/varco/secrets.env
```

**Environment variables for the daemon** — same keys as the YAML, prefixed `VARCO_` (`VARCO_MODE`, `VARCO_LISTEN`, `VARCO_WORKSPACE`, `VARCO_SANDBOX_DRIVER`, `VARCO_SECRETS_FILE`, `VARCO_RELAY_URL`, …):

```bash
# one-off, shell
VARCO_SANDBOX_DRIVER=bwrap varco serve --config /etc/varco/varco.yaml
```

```ini
# systemd: sudo systemctl edit varco   (creates a drop-in), then: sudo systemctl restart varco
[Service]
Environment=VARCO_SANDBOX_DRIVER=bwrap
Environment=VARCO_SECRETS_FILE=/etc/varco/secrets.env
```

```yaml
# docker compose: add under services.varco.environment
VARCO_SANDBOX_DRIVER: "bwrap"
VARCO_SECRETS_FILE: "/etc/varco/secrets.env"   # file inside the varco_config volume
```

**Environment variables for the commands agents run** (e.g. a DB password for a Python script) are *not* `VARCO_*`. Put real secrets in the `secrets_file` — they are injected into every `exec` and masked in its output; non-secret settings go in the request itself:

```dotenv
# /etc/varco/secrets.env   (chmod 600, owned by the varco user)
PGPASSWORD=s3cret-value
API_TOKEN="abc 123"
```

```json
POST /v1/exec
{"command": "python3", "args": ["export.py"], "env": {"PGHOST": "db.internal", "PGUSER": "readonly"}}
```

**Connections** — let the agent reach a database or an API **without ever holding the credential**. varco keeps the secret and applies it; the agent only names the connection (`conn_sql`, `conn_http`):

```yaml
# varco.yaml
connections:
  erp:
    type: postgres
    host: db.internal
    database: erp
    user: agent_ro            # a read-only role
    secret: ERP_PW            # key in secrets_file, never given to the agent
    sslmode: verify-full
  dms:
    type: http
    url: https://dms.client.internal/api
    secret: DMS_TOKEN
    allow_paths: ["/nodes/*", "/nodes/*/content"]
```

Run with `sandbox.driver: bwrap` so the agent cannot read the daemon. Details: [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) §1.9 and [`docs/AGENT_TOOLS.md`](docs/AGENT_TOOLS.md).

**`policy.yaml`** (lists are written as `- item` blocks; a list you write replaces the default):

```yaml
exec:
  deny_commands:
    - shutdown
fs:
  max_file_bytes: 104857600      # 100 MiB per file (fs_write/fs_upload/base64)
  max_stream_bytes: 1073741824   # 1 GiB for GET /v1/fs/raw
network:
  block_private_ips: false       # needed to reach hosts behind a VPN
  allow_domains:
    - "dms.client.internal"
```

Restart `varco serve` after editing `varco.yaml` or `policy.yaml`. Secrets can be reloaded without a restart: `kill -HUP $(pidof varco)`.

---

## Repository Layout

```text
varco/
├── cmd/
│   ├── varco/              # Host daemon & CLI (init, serve, rotate-key, status, mcp)
│   └── varco-relay/        # Optional self-hosted rendezvous relay server
├── internal/
│   ├── auth/               # Key generation (sk_vm_...), SHA-256 hashing, rotation, middleware
│   ├── config/             # YAML + env (VARCO_*) configuration loader
│   ├── policy/             # Command & path allowlist/denylist evaluator
│   ├── audit/              # Structured JSONL audit logger
│   ├── sandbox/            # OS confinement abstraction (direct, bwrap)
│   ├── module/             # Extensible capability registry
│   │   ├── exec/           # POST /v1/exec (bounded command execution)
│   │   ├── fs/             # /v1/fs/* (workspace-jailed FS, upload/download, raw streaming)
│   │   ├── net/            # POST /v1/net/fetch (policy-controlled outbound HTTP)
│   │   └── conn/           # /v1/conn/* (credential-holding API & SQL connections)
│   ├── transport/          # Pluggable connectivity (local, expose, relay, tunnel)
│   └── api/                # HTTP router, healthz, middleware, MCP adapter
├── deploy/
│   ├── install.sh          # One-line Linux installer (user, systemd, varco init)
│   ├── systemd/            # Hardened systemd unit files
│   └── docker/             # Multi-stage Dockerfile & docker-compose.yml
├── docs/
│   ├── ARCHITECTURE.md     # Modular architecture & extension guide
│   ├── AGENT_TOOLS.md      # Developer/AI-agent guide: connect agents & build tool modules
│   └── SPEC.md             # Technical specification (API, CLI, config, security)
├── Makefile
└── go.mod
```

---

## Install & update

One-liners for VM and Docker (install, `varco update --restart`, `docker compose pull && docker compose up -d`, SQL drivers): see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## CLI Commands

| Command | Description |
| :--- | :--- |
| `varco init` | Initialize config, workspace, and API key (printed once) |
| `varco serve` | Start the daemon in the configured transport mode |
| `varco rotate-key` | Revoke the current API key and issue a new one |
| `varco status` | Show daemon configuration, active mode, and workspace health |
| `varco mcp` | Run as a stdio MCP server exposing `exec` and `fs` tools |
| `varco update` | Install the latest release (checksum-verified); `--check`, `--version`, `--restart` |
| `varco version` | Print the version |

---

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
