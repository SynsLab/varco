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

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full modular design, [`docs/SPEC.md`](docs/SPEC.md) for the API, CLI, and security specification, and [`docs/AGENT_TOOLS.md`](docs/AGENT_TOOLS.md) for a developer/AI-agent guide on connecting agents and building new tool modules.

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
│   │   └── fs/             # POST /v1/fs/{read,write,list} (workspace-jailed FS)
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

## CLI Commands

| Command | Description |
| :--- | :--- |
| `varco init` | Initialize config, workspace, and API key (printed once) |
| `varco serve` | Start the daemon in the configured transport mode |
| `varco rotate-key` | Revoke the current API key and issue a new one |
| `varco status` | Show daemon configuration, active mode, and workspace health |
| `varco mcp` | Run as a stdio MCP server exposing `exec` and `fs` tools |

---

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
