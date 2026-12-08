package execmod_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SynsLab/varco/internal/audit"
	execmod "github.com/SynsLab/varco/internal/module/exec"
	"github.com/SynsLab/varco/internal/policy"
	"github.com/SynsLab/varco/internal/sandbox"
)

func TestExecModuleHTTPAndMCP(t *testing.T) {
	ws := t.TempDir()
	stateDir := t.TempDir()
	runner, err := sandbox.New("direct", ws)
	if err != nil {
		t.Fatal(err)
	}
	pol := policy.Default()
	pol.Exec.MaxTimeoutSec = 5
	aud := audit.NewLogger(stateDir)

	mod := execmod.New(runner, pol, aud)
	if mod.Name() != "exec" {
		t.Fatalf("expected name exec, got %q", mod.Name())
	}

	mux := http.NewServeMux()
	mod.RegisterRoutes(mux)

	// 1. Valid command
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/exec", bytes.NewBufferString(`{"command":"echo","args":["hello"],"timeout_sec":999}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var out sandbox.ExecResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Stdout, "hello") {
		t.Fatalf("expected stdout hello, got %q", out.Stdout)
	}

	// 2. Denied command -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/exec", bytes.NewBufferString(`{"command":"rm","args":["-rf","/"]}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for denied command, got %d", rec.Code)
	}

	// 3. Invalid JSON -> 400
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/exec", bytes.NewBufferString(`{bad json`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON, got %d", rec.Code)
	}

	// 4. MCP tool execution
	tools := mod.MCPTools()
	if len(tools) != 1 || tools[0].Name != "exec" {
		t.Fatalf("unexpected MCP tools: %+v", tools)
	}
	mcpRes, err := tools[0].Handler(context.Background(), json.RawMessage(`{"command":"echo","args":["mcp_ok"]}`))
	if err != nil {
		t.Fatalf("MCP exec failed: %v", err)
	}
	resTyped, ok := mcpRes.(sandbox.ExecResult)
	if !ok || !strings.Contains(resTyped.Stdout, "mcp_ok") {
		t.Fatalf("unexpected MCP result: %#v", mcpRes)
	}
	if _, err := tools[0].Handler(context.Background(), json.RawMessage(`{bad`)); err == nil {
		t.Fatal("expected error for invalid MCP JSON")
	}
}
