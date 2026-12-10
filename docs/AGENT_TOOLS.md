# varco — Agent Tools Development Guide

A practical guide for developers and AI agents on two tasks:

1. **Connecting** an AI agent (MCP client, custom backend, or HTTP client) to a running varco daemon.
2. **Developing** new agent-facing tools inside varco by implementing capability modules.

Read `docs/SPEC.md` for the wire contract and `docs/ARCHITECTURE.md` for the package layout. This document focuses on *how to build against and extend the tool surface*.

---

## 1. Integration Model

```text
+-----------------------------+          +------------------------------+
| AI Agent / LLM              |          | varco daemon (target VM)     |
|  sees tool schemas only     |  tools   |  auth (Bearer sk_vm_...)     |
|                             | -------> |  policy engine (policy.yaml) |
| Connector / MCP host        |          |  OS sandbox (workspace jail) |
|  holds API key, signs calls |          |  audit log (JSONL)           |
+-----------------------------+          +------------------------------+
```

Three rules every integration must respect:

- The **API key never reaches the LLM**. A connector process holds `sk_vm_...` and injects it into requests.
- The agent only sees **tool names, descriptions, and JSON schemas** — never the key, never the filesystem outside the workspace.
- Every tool call is **policy-checked, sandboxed, and audit-logged** server-side. A misbehaving agent cannot escalate beyond what `policy.yaml` allows.

---

## 2. Connecting an AI Agent

### 2.1. Option A — MCP over stdio (local agents, IDEs)

`varco mcp` runs a stdio MCP server (JSON-RPC 2.0, protocol `2024-11-05`) exposing every registered tool. No API key is needed because stdio is local-only.

```bash
varco mcp                          # uses default config discovery
varco mcp --config /etc/varco/varco.yaml
```

Register it in an MCP host (Claude Desktop, Cursor, etc.):

```json
{
  "mcpServers": {
    "varco": {
      "command": "/usr/local/bin/varco",
      "args": ["mcp", "--config", "/etc/varco/varco.yaml"]
    }
  }
}
```

Supported methods: `initialize`, `tools/list`, `tools/call`. Tool results are returned as a single `text` content block containing the JSON-serialized response. Errors are reported as `result.isError: true` (policy denials, timeouts, invalid paths) or JSON-RPC errors (unknown tool, bad params).

### 2.2. Option B — HTTP API (remote agents, backends)

Start the daemon (`varco serve`) and call the REST endpoints directly. Every `/v1/*` request needs:

```
Authorization: Bearer sk_vm_...
Content-Type: application/json
```

```bash
# Execute a command in the sandboxed workspace
curl -k https://vm.example:8443/v1/exec \
  -H "Authorization: Bearer $VARCO_KEY" \
  -d '{"command":"ls","args":["-la"]}'

# Read / write / list files (workspace-relative paths only)
curl -k https://vm.example:8443/v1/fs/read \
  -H "Authorization: Bearer $VARCO_KEY" \
  -d '{"path":"notes.txt"}'
```

Full request/response shapes are in `docs/SPEC.md` §3.

### 2.3. Option C — Build a custom connector (Swiftask-style)

A connector is a small backend service that:

1. Stores the API key in a secret store (never in the LLM prompt).
2. Receives tool calls from the LLM host (MCP or proprietary protocol).
3. Translates them to varco HTTP calls, injecting `Authorization: Bearer ...`.
4. Returns typed results to the LLM, and forwards varco errors verbatim (they are already agent-readable, e.g. `command "rm" is explicitly denied by policy`).

For NAT'd VMs use `relay` mode (outbound WebSocket to `varco-relay`, zero inbound ports) — see `docs/ARCHITECTURE.md` §6.

---

## 3. Available Tools (V1)

| Tool (MCP) | HTTP endpoint | Purpose |
| :--- | :--- | :--- |
| `exec` | `POST /v1/exec` | Run a command in the sandbox with timeout & output caps |
| `fs_read` | `POST /v1/fs/read` | Read a file (with `max_bytes` truncation) |
| `fs_write` | `POST /v1/fs/write` | Write a file (optional `create_dirs`) |
| `fs_list` | `POST /v1/fs/list` | List a directory |
| `fs_upload` | `POST /v1/fs/upload` | Upload a binary-safe file (base64) into the workspace, with SHA-256 integrity |
| `fs_download` | `POST /v1/fs/download` | File `size` + `sha256` (full file). Base64 `content_b64` only if `include_content: true` — **off by default for the MCP tool** so large binaries never enter the model context |
| — (HTTP only) | `GET /v1/fs/raw?path=` | Stream a file as raw bytes (no base64, Range supported, up to `fs.max_stream_bytes`). For connectors/backends, not for LLMs |
| `net_fetch` | `POST /v1/net/fetch` | Policy-controlled outbound HTTP(S) request (download, scrape, API call) |

All paths are **workspace-relative**. `../` traversal and symlink escapes are blocked server-side by `sandbox.ResolveWorkspacePath`.

### 3.1. Recipe: pull files from a database / internal API

No dedicated SQL or vendor module is needed: the agent writes and runs a script in the workspace.

1. **Operator, once:** put the network path in place on the VM (VPN, firewall rules limited to the DB and API hosts), preinstall system packages (`python3`, `python3-venv`, DB client/driver such as `freetds`/`unixodbc`/`postgresql-client`), and write real secrets to `secrets_file` (e.g. `PGPASSWORD`, `API_TOKEN`). Use a read-only DB account. See SPEC §4.1 and [`CONFIGURATION.md`](CONFIGURATION.md).
2. **Agent:** `exec python3 -m venv .venv` then `exec .venv/bin/pip install psycopg[binary] requests`; `fs_write` a script that reads credentials from the environment and writes results under the workspace; `exec` it (non-secret settings such as `PGHOST` go in `env`); call `fs_download` (metadata only) to get the path, size and SHA-256 of the result — never pull the content into the model context.
3. **Connector/backend (not the LLM):** stream the file with `GET /v1/fs/raw?path=...` (no base64, resumable, up to `fs.max_stream_bytes`, 1 GiB by default) and verify the SHA-256.
4. For recurring jobs, freeze the script on the VM and have the agent call it instead of regenerating SQL each time.

Runnable reference: `make e2e-postgres` (Postgres in docker, 8 MiB `bytea` exported and verified by SHA-256) and `make e2e-bwrap` (same checks inside the `bwrap` sandbox on Linux).

---

## 4. Developing a New Tool Module

Every capability is a module implementing `internal/module.Module`:

```go
// internal/module/module.go
type Module interface {
    Name() string
    RegisterRoutes(mux *http.ServeMux)
    MCPTools() []module.MCPTool
}

type MCPTool struct {
    Name        string
    Description string
    InputSchema map[string]any
    Handler     func(ctx context.Context, args json.RawMessage) (any, error)
}
```

A module gets **both transports for free**: its routes are mounted under authenticated `/v1/*` HTTP, and its tools are automatically listed by `varco mcp` (`tools/list`) and dispatched by `tools/call`.

### 4.1. Step-by-step (example: a `gui` module)

**Step 1** — Create `internal/module/gui/gui.go`:

```go
// Package guimod provides the GUI automation module.
package guimod

import (
    "context"
    "encoding/json"
    "net/http"
    "time"

    "github.com/SynsLab/varco/internal/audit"
    "github.com/SynsLab/varco/internal/module"
    "github.com/SynsLab/varco/internal/policy"
)

type ClickRequest struct {
    X int `json:"x"`
    Y int `json:"y"`
}

type Module struct {
    policy policy.Policy
    audit  *audit.Logger
}

func New(pol policy.Policy, aud *audit.Logger) *Module {
    return &Module{policy: pol, audit: aud}
}

func (m *Module) Name() string { return "gui" }

func (m *Module) RegisterRoutes(mux *http.ServeMux) {
    mux.HandleFunc("POST /v1/gui/click", m.handleClick)
}

func (m *Module) MCPTools() []module.MCPTool {
    return []module.MCPTool{{
        Name:        "gui_click",
        Description: "Click at coordinates on the VM display.",
        InputSchema: map[string]any{
            "type": "object",
            "properties": map[string]any{
                "x": map[string]any{"type": "integer"},
                "y": map[string]any{"type": "integer"},
            },
            "required": []string{"x", "y"},
        },
        Handler: func(_ context.Context, raw json.RawMessage) (any, error) {
            var req ClickRequest
            if err := json.Unmarshal(raw, &req); err != nil {
                return nil, err
            }
            return m.click(req)
        },
    }}
}

func (m *Module) handleClick(w http.ResponseWriter, r *http.Request) {
    start := time.Now()
    var req ClickRequest
    if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
        return
    }
    res, err := m.click(req)
    if err != nil {
        m.audit.Log(audit.Event{
            RemoteAddr: r.RemoteAddr, Method: r.Method, Path: r.URL.Path,
            Action: "gui_click", Target: fmt.Sprintf("%d,%d", req.X, req.Y),
            Decision: "deny", Status: http.StatusForbidden,
            DurationMs: time.Since(start).Milliseconds(), Error: err.Error(),
        })
        writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
        return
    }
    m.audit.Log(audit.Event{
        RemoteAddr: r.RemoteAddr, Method: r.Method, Path: r.URL.Path,
        Action: "gui_click", Status: http.StatusOK,
        DurationMs: time.Since(start).Milliseconds(),
    })
    writeJSON(w, http.StatusOK, res)
}

func (m *Module) click(req ClickRequest) (any, error) {
    // 1. Policy check (extend policy.Policy with a GUI section if needed)
    // 2. Execute via a sandbox-confined mechanism
    // 3. Return a JSON-serializable result
    ...
}
```

**Step 2** — Register it in `cmd/varco/main.go` inside `buildRuntime`:

```go
reg := module.NewRegistry(
    execmod.New(runner, pol, aud),
    fsmod.New(cfg.Workspace, pol, aud),
    guimod.New(pol, aud),   // <- add here
)
```

**Step 3** — Add tests in `internal/module/gui/gui_test.go`, following the pattern in `internal/module/fs/fs_test.go` (table-driven, exercising both the policy-allow and policy-deny paths).

**Step 4** — Document the new tool's request/response contract in `docs/SPEC.md` §3 and the table in §3 of this guide.

### 4.2. Module contract checklist

Follow the conventions of the existing `exec` and `fs` modules:

- [ ] **Route naming**: `POST /v1/<module>/<action>` on the mux passed to `RegisterRoutes`. Authentication is applied upstream by `api.NewRouter` — do not implement your own auth.
- [ ] **Body limit**: wrap request bodies in `http.MaxBytesReader` (see `fs.go` for a policy-driven limit).
- [ ] **Policy first**: validate the request against `policy.Policy` *before* touching the sandbox or disk. Denials return the error string; the agent sees it verbatim.
- [ ] **Workspace confinement**: any filesystem access must go through `sandbox.ResolveWorkspacePath(m.workspace, relPath)` — never join paths yourself.
- [ ] **Sandbox execution**: run commands only via `sandbox.Runner` (`runner.Run(ctx, sandbox.ExecRequest{...})`) so timeouts and output caps are enforced.
- [ ] **Audit every call**: log an `audit.Event` with `Decision: "allow"` or `"deny"`, duration, action, and target — both on the HTTP path and (if the MCP handler can fail) on the tool path.
- [ ] **JSON input schema**: MCP `InputSchema` must be a valid JSON Schema (`type: object`, `properties`, `required`). Keep it in sync with the HTTP request struct — one unmarshal target, two transports.
- [ ] **Error style**: return descriptive, non-sensitive errors (`"path %q is denied by policy"`). Never include absolute host paths or key material in errors or tool output.

### 4.3. Extending the policy engine

If your module needs new guardrails, extend `internal/policy/policy.go`:

1. Add a section struct (e.g. `GUIPolicy`) to `Policy` with a `yaml` tag.
2. Extend `parsePolicyYAML` and `DefaultYAML()` so the default policy stays safe.
3. Expose a check method (e.g. `AllowScreen(int) error`) that returns an error on denial.
4. Add cases to `internal/policy/policy_test.go`.

---

## 5. Testing Your Integration

- **Unit**: `go test ./...` — modules are tested with a temp workspace and default policy; mirror `fs_test.go` / `exec_test.go`.
- **Manual MCP**: pipe JSON-RPC into `varco mcp`:

  ```bash
  printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
    '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"exec","arguments":{"command":"echo","args":["hi"]}}}' \
    | varco mcp
  ```

- **Manual HTTP**: `varco init && varco serve` (local mode binds `127.0.0.1:8443`), then `curl` with the printed key.
- **Audit verification**: after test calls, inspect `<state-dir>/audit.jsonl` — every allow/deny must be present.

---

## 6. AI Agent Quick Reference

If you are an AI agent reading this to use varco:

- Call tools only through the schemas advertised by `tools/list` (MCP) or `docs/SPEC.md` (HTTP).
- Paths are workspace-relative (`"src/main.go"`, not `/home/...`).
- `exec` runs in a jail; commands like `rm` are denied by default policy. Do not retry denied actions — report the denial to the user.
- File reads may be truncated (`truncated: true`); respect `max_bytes`.
- Prefer `fs_list` before `fs_read` to discover the workspace layout.
- All your actions are logged. Never attempt to read `.env`, `.git/hooks`, or anything outside the workspace.
