package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/SynsLab/varco/internal/api"
	"github.com/SynsLab/varco/internal/auth"
	"github.com/SynsLab/varco/internal/module"
)

type dummyMod struct{}

func (d *dummyMod) Name() string { return "dummy" }
func (d *dummyMod) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/ping", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("pong"))
	})
}
func (d *dummyMod) MCPTools() []module.MCPTool {
	return []module.MCPTool{
		{
			Name:        "ok_tool",
			Description: "returns ok",
			InputSchema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) (any, error) {
				return map[string]string{"ok": "yes"}, nil
			},
		},
		{
			Name:        "err_tool",
			Description: "returns error",
			InputSchema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) (any, error) {
				return nil, errors.New("boom")
			},
		},
	}
}

func TestNewRouterHealthzAndAuth(t *testing.T) {
	ks := auth.NewKeyStore(t.TempDir())
	key, err := ks.Init(false)
	if err != nil {
		t.Fatal(err)
	}
	reg := module.NewRegistry(&dummyMod{})
	router := api.NewRouter("local", ks, reg)

	// /healthz is unauthenticated
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected /healthz: %d %s", rec.Code, rec.Body.String())
	}

	// /v1/ping without token -> 401
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/ping", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// /v1/ping with token -> 200
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/ping", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "pong" {
		t.Fatalf("expected 200 pong, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestServeMCPStdio(t *testing.T) {
	input := strings.Join([]string{
		`{bad json`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ok_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"err_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"missing_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":"bad"}`,
		`{"jsonrpc":"2.0","id":7,"method":"unknown/method"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	}, "\n") + "\n"

	// Redirect os.Stdin and os.Stdout safely
	origIn, origOut := os.Stdin, os.Stdout
	rIn, wIn, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdin, os.Stdout = rIn, wOut
	defer func() {
		os.Stdin, os.Stdout = origIn, origOut
	}()

	_, _ = wIn.WriteString(input)
	_ = wIn.Close()

	reg := module.NewRegistry(&dummyMod{})
	if err := api.ServeMCPStdio(context.Background(), reg); err != nil {
		t.Fatalf("ServeMCPStdio: %v", err)
	}
	_ = wOut.Close()

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(rOut)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 8 {
		t.Fatalf("expected 8 JSON-RPC responses, got %d:\n%s", len(lines), buf.String())
	}
	if !strings.Contains(lines[0], "-32700") {
		t.Fatalf("expected parse error -32700, got %s", lines[0])
	}
	if !strings.Contains(lines[1], `"protocolVersion"`) {
		t.Fatalf("expected initialize response, got %s", lines[1])
	}
	if !strings.Contains(lines[2], `"ok_tool"`) {
		t.Fatalf("expected tools/list response, got %s", lines[2])
	}
	if !strings.Contains(lines[3], `\"ok\":\"yes\"`) {
		t.Fatalf("expected ok_tool result, got %s", lines[3])
	}
	if !strings.Contains(lines[4], `"isError":true`) {
		t.Fatalf("expected isError:true for err_tool, got %s", lines[4])
	}
	if !strings.Contains(lines[5], "-32601") {
		t.Fatalf("expected -32601 for missing_tool, got %s", lines[5])
	}
}
