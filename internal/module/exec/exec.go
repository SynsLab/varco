// Package execmod provides the command execution module.
package execmod

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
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

	secrets func() map[string]string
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
	return m.WithSecretSource(func() map[string]string { return secrets })
}

// WithSecretSource is like WithSecrets but re-reads the secrets on every call, so a
// reloaded secrets file (SIGHUP) applies without restarting the daemon.
func (m *Module) WithSecretSource(src func() map[string]string) *Module {
	m.secrets = src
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

	secretVals := m.currentSecrets()
	res, err := m.runner.Run(ctx, sandbox.ExecRequest{
		Command:        req.Command,
		Args:           req.Args,
		Cwd:            req.Cwd,
		Env:            mergeEnv(req.Env, secretVals),
		Timeout:        time.Duration(timeoutSec) * time.Second,
		MaxOutputBytes: m.policy.Exec.MaxOutputBytes,
	})
	res.Stdout = secrets.Redact(res.Stdout, secretVals)
	res.Stderr = secrets.Redact(res.Stderr, secretVals)
	return res, err
}

func (m *Module) currentSecrets() map[string]string {
	if m.secrets == nil {
		return nil
	}
	return m.secrets()
}

// mergeEnv returns the caller env with server-side secrets layered on top. When secrets are
// injected, caller-supplied variables that can hijack a process (PATH, LD_PRELOAD,
// PYTHONPATH, ...) are dropped: otherwise an agent could inject code into a trusted
// script that holds credentials.
func mergeEnv(env, secretVals map[string]string) map[string]string {
	if len(secretVals) == 0 {
		return env
	}
	merged := make(map[string]string, len(env)+len(secretVals))
	for k, v := range env {
		if !hijackableEnv(k) {
			merged[k] = v
		}
	}
	for k, v := range secretVals {
		merged[k] = v
	}
	return merged
}

// hijackableEnv reports variables that change how a program loads code or resolves binaries.
func hijackableEnv(key string) bool {
	k := strings.ToUpper(key)
	for _, prefix := range []string{"LD_", "DYLD_", "PERL5", "RUBY", "GIT_SSH", "GIT_EXEC", "GIT_ASKPASS", "BASH_FUNC_"} {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	switch k {
	case "PATH", "HOME", "PWD", "SHELL", "IFS", "ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "PROMPT_COMMAND",
		"PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONEXECUTABLE", "PYTHONINSPECT",
		"NODE_OPTIONS", "NODE_PATH", "GCONV_PATH", "LOCPATH", "NLSPATH", "MALLOC_CONF", "TMPDIR":
		return true
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
