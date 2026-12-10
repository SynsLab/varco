// Package execmod provides the command execution module.
package execmod

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/SynsLab/varco/internal/audit"
	"github.com/SynsLab/varco/internal/module"
	"github.com/SynsLab/varco/internal/policy"
	"github.com/SynsLab/varco/internal/sandbox"
	"github.com/SynsLab/varco/internal/secrets"
)

type Request struct {
	Command    string            `json:"command"`
	Args       []string          `json:"args,omitempty"`
	Cwd        string            `json:"cwd,omitempty"`
	TimeoutSec int               `json:"timeout_sec,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
}

// Module implements POST /v1/exec and the "exec" MCP tool.
type Module struct {
	runner sandbox.Runner
	policy policy.Policy
	audit  *audit.Logger

	secrets map[string]string
}

func New(runner sandbox.Runner, pol policy.Policy, aud *audit.Logger) *Module {
	return &Module{
		runner: runner,
		policy: pol,
		audit:  aud,
	}
}

// WithSecrets configures server-side secrets injected into every command's
// environment (overriding any caller-supplied value) and masked in its output.
func (m *Module) WithSecrets(secrets map[string]string) *Module {
	m.secrets = secrets
	return m
}

func (m *Module) Name() string { return "exec" }

func (m *Module) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/exec", m.handleHTTP)
}

func (m *Module) MCPTools() []module.MCPTool {
	return []module.MCPTool{
		{
			Name:        "exec",
			Description: "Execute a command inside the confined VM workspace.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command":     map[string]any{"type": "string", "description": "Binary or command name"},
					"args":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"cwd":         map[string]any{"type": "string", "description": "Workspace-relative working directory"},
					"timeout_sec": map[string]any{"type": "integer", "description": "Execution timeout in seconds"},
				},
				"required": []string{"command"},
			},
			Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var req Request
				if err := json.Unmarshal(raw, &req); err != nil {
					return nil, err
				}
				return m.execute(ctx, req)
			},
		},
	}
}

func (m *Module) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var req Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}

	res, err := m.execute(r.Context(), req)
	if err != nil {
		m.audit.Log(audit.Event{
			RemoteAddr: r.RemoteAddr,
			Method:     r.Method,
			Path:       r.URL.Path,
			Action:     "exec",
			Target:     req.Command,
			Decision:   "deny",
			Status:     http.StatusForbidden,
			DurationMs: time.Since(start).Milliseconds(),
			Error:      err.Error(),
		})
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}

	m.audit.Log(audit.Event{
		RemoteAddr: r.RemoteAddr,
		Method:     r.Method,
		Path:       r.URL.Path,
		Action:     "exec",
		Target:     req.Command,
		Decision:   "allow",
		Status:     http.StatusOK,
		DurationMs: time.Since(start).Milliseconds(),
	})
	writeJSON(w, http.StatusOK, res)
}

func (m *Module) execute(ctx context.Context, req Request) (sandbox.ExecResult, error) {
	if err := m.policy.AllowCommand(req.Command); err != nil {
		return sandbox.ExecResult{}, err
	}

	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	if m.policy.Exec.MaxTimeoutSec > 0 && timeoutSec > m.policy.Exec.MaxTimeoutSec {
		timeoutSec = m.policy.Exec.MaxTimeoutSec
	}

	res, err := m.runner.Run(ctx, sandbox.ExecRequest{
		Command:        req.Command,
		Args:           req.Args,
		Cwd:            req.Cwd,
		Env:            m.mergeEnv(req.Env),
		Timeout:        time.Duration(timeoutSec) * time.Second,
		MaxOutputBytes: m.policy.Exec.MaxOutputBytes,
	})
	res.Stdout = secrets.Redact(res.Stdout, m.secrets)
	res.Stderr = secrets.Redact(res.Stderr, m.secrets)
	return res, err
}

// mergeEnv returns the caller env with server-side secrets layered on top.
func (m *Module) mergeEnv(env map[string]string) map[string]string {
	if len(m.secrets) == 0 {
		return env
	}
	merged := make(map[string]string, len(env)+len(m.secrets))
	for k, v := range env {
		merged[k] = v
	}
	for k, v := range m.secrets {
		merged[k] = v
	}
	return merged
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
