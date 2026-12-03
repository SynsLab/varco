# varco — Modular Architecture

This document describes the internal architecture of `varco`, how its packages decouple responsibilities, and how to extend it with new capability modules (e.g., `gui`, `git`, `browser`) or custom transport drivers.

---

## 1. Design Principles

1. **Zero External Dependencies by Default** — `varco` runs completely offline/self-hosted. No third-party cloud control plane is required.
2. **Strict Separation of Concerns** — Transport, Authentication, Policy, Sandboxing, Audit, and Capability Modules are independent interfaces.
3. **Defense in Depth** — Even if a policy rule is misconfigured, the OS sandbox (`varco` Unix user, systemd `ProtectSystem=strict`, container rootfs, or `bubblewrap`) prevents access outside the declared workspace.
4. **Module-First Extensibility** — Every capability (`exec`, `fs`, and future `gui`) implements a single `module.Module` interface and self-registers its HTTP routes and MCP tool definitions.
5. **Transport-Agnostic Core** — The HTTP handler (`api.Router`) is served identically over loopback (`local`), direct TLS (`expose`), an outbound WebSocket (`relay`), or an external tunnel (`tunnel`).

---

## 2. Two-Brick Integration Model (Swiftask & MCP)

```text
+-----------------------------------+       +-----------------------------------+
| Brick 2: AI Connector / Client    |       | Brick 1: varco on Target VM       |
|                                   |       |                                   |
|  Swiftask Connector Skill         |       |  varco daemon (systemd / Docker)  |
|   - Holds endpoint + sk_vm_...    | ----> |   - Validates Bearer SHA-256      |
|     in backend secret store       | HTTPS |   - Evaluates policy.yaml         |
|   - Never exposes key to LLM      | or WS |   - Executes in OS sandbox        |
|   - Exposes typed tools to LLM    |       |   - Writes JSONL audit log        |
+-----------------------------------+       +-----------------------------------+
```

- **LLM** only sees tool schemas (`exec`, `fs_read`, `fs_write`, `fs_list`).
- **Backend Connector** holds the `sk_vm_...` token and signs requests.
- **VM Daemon** enforces auth, policy, workspace confinement, and audit logging.

---

## 3. Core Packages (`internal/`)

| Package | Responsibility | Key Interfaces / Types |
| :--- | :--- | :--- |
| `internal/config` | Load YAML config + `VARCO_*` env overrides | `Config`, `Load()`, `Save()` |
| `internal/auth` | Generate `sk_vm_...` keys, SHA-256 hash store, constant-time Bearer middleware, `rotate-key` | `KeyStore`, `GenerateKey()`, `Middleware()` |
| `internal/policy` | Evaluate command & path rules (`allow` / `deny` / `default`) | `Engine`, `AllowCommand()`, `AllowPath()` |
| `internal/audit` | Append structured JSONL events (timestamp, actor, action, target, decision, duration) | `Logger`, `Event` |
| `internal/sandbox` | Execute commands inside OS confinement (`direct` user/workdir or `bwrap`) | `Runner`, `ExecRequest`, `ExecResult` |
| `internal/module` | Registry for capability modules + MCP tool bridge | `Module`, `Registry`, `MCPTool` |
| `internal/module/exec` | `POST /v1/exec` — bounded command execution with timeout & output cap | `ExecModule` |
| `internal/module/fs` | `POST /v1/fs/{read,write,list}` — symlink-safe workspace-jailed file operations | `FSModule` |
| `internal/transport` | Listener abstraction for `local`, `expose`, `relay`, `tunnel` | `Transport`, `Serve(ctx, handler)` |
| `internal/api` | HTTP router, `/healthz`, auth + audit middleware, stdio MCP server | `Server`, `ServeMCP()` |

---

## 4. Request Lifecycle

```text
Incoming Request
  │
  ├─► [1. Transport]       (local HTTP / TLS expose / relay WS / tunnel)
  │
  ├─► [2. Auth Middleware] (Bearer sk_vm_... → SHA-256 → subtle.ConstantTimeCompare)
  │
  ├─► [3. Module Handler]  (decode & validate JSON payload)
  │
  ├─► [4. Policy Engine]   (check command / workspace-relative path against policy.yaml)
  │
  ├─► [5. Sandbox / Jail]  (resolve symlinks inside workspace; run via Runner)
  │
  └─► [6. Audit Logger]    (write immutable JSONL event with status & latency)
```

---

## 5. Extending `varco`

### Adding a New Capability Module (e.g., `gui` in V2)

1. Create `internal/module/gui/gui.go`.
2. Implement the `module.Module` interface:
   - `Name() string` → `"gui"`
   - `RegisterRoutes(mux *http.ServeMux)` → registers `/v1/gui/screenshot`, `/v1/gui/click`, etc.
   - `MCPTools() []module.MCPTool` → exposes MCP tool descriptors and handlers.
3. Register the module in `cmd/varco/main.go` (optionally gated by `cfg.Modules.GUI.Enabled`).

### Adding a New Transport Driver

1. Create `internal/transport/<driver>.go`.
2. Implement `transport.Transport`:
   - `Name() string`
   - `Serve(ctx context.Context, handler http.Handler) error`
3. Wire it in `transport.New(cfg)`.

---

## 6. Deployment Topologies

1. **Direct VM (`expose` mode)** — `varco` installed via `install.sh` under systemd, listening on `:8443` with TLS (auto-generated self-signed cert with SHA-256 fingerprint, or custom cert/reverse proxy).
2. **NAT / Corporate VM (`relay` mode)** — `varco` opens an outbound WebSocket to a self-hosted `varco-relay` instance. Zero inbound ports required on the VM.
3. **Containerized (`docker` mode)** — `varco` runs in a minimal non-root Alpine container with a mounted `/workspace` volume and `/etc/varco` config volume.
4. **Local Agent (`local` / `mcp` mode)** — `varco` binds `127.0.0.1:8443` or runs `varco mcp` over stdio for local IDE/agent integrations.
