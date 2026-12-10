package netmod_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SynsLab/varco/internal/audit"
	netmod "github.com/SynsLab/varco/internal/module/net"
	"github.com/SynsLab/varco/internal/policy"
)

func TestNetModuleHTTPAndMCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hello":
			w.Header().Set("X-Test", "varco")
			_, _ = w.Write([]byte("hello world"))
		case "/big":
			_, _ = w.Write([]byte("0123456789abcdef"))
		case "/redirect-denied":
			http.Redirect(w, r, "https://evil.example/payload", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ws := t.TempDir()
	stateDir := t.TempDir()
	pol := policy.Default()
	pol.Network.BlockPrivateIPs = false // allow local httptest server
	pol.Network.DenyDomains = []string{"evil.example"}
	pol.Network.MaxResponseBytes = 10
	aud := audit.NewLogger(stateDir)

	mod := netmod.New(ws, pol, aud)
	if mod.Name() != "net" {
		t.Fatalf("expected module name net, got %q", mod.Name())
	}

	mux := http.NewServeMux()
	mod.RegisterRoutes(mux)

	// 1. Successful GET via HTTP
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/net/fetch", bytes.NewBufferString(`{"url":"`+srv.URL+`/hello"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var res netmod.FetchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK || res.Body != "hello worl" || !res.Truncated {
		t.Fatalf("unexpected response (expected truncation at 10 bytes): %+v", res)
	}
	if res.Headers["X-Test"] != "varco" {
		t.Fatalf("expected X-Test header, got %+v", res.Headers)
	}

	// 2. Save to workspace file
	polFull := policy.Default()
	polFull.Network.BlockPrivateIPs = false
	modFull := netmod.New(ws, polFull, aud)
	muxFull := http.NewServeMux()
	modFull.RegisterRoutes(muxFull)

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/net/fetch", bytes.NewBufferString(`{"url":"`+srv.URL+`/hello","save_path":"downloads/hello.txt"}`))
	muxFull.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 saving file, got %d: %s", rec.Code, rec.Body.String())
	}
	saved, err := os.ReadFile(filepath.Join(ws, "downloads", "hello.txt"))
	if err != nil || string(saved) != "hello world" {
		t.Fatalf("unexpected saved file content=%q err=%v", string(saved), err)
	}

	// 3. Denied save_path (.env) -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/net/fetch", bytes.NewBufferString(`{"url":"`+srv.URL+`/hello","save_path":".env"}`))
	muxFull.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for denied save_path, got %d", rec.Code)
	}

	// 4. Denied domain -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/net/fetch", bytes.NewBufferString(`{"url":"https://evil.example/data"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for denied domain, got %d", rec.Code)
	}

	// 5. Redirect to denied domain -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/net/fetch", bytes.NewBufferString(`{"url":"`+srv.URL+`/redirect-denied"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for redirect to denied domain, got %d", rec.Code)
	}

	// 6. Invalid JSON -> 400
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/net/fetch", bytes.NewBufferString(`{bad`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid JSON, got %d", rec.Code)
	}

	// 7. MCP tool execution
	tools := modFull.MCPTools()
	if len(tools) != 1 || tools[0].Name != "net_fetch" {
		t.Fatalf("unexpected MCP tools: %+v", tools)
	}
	mcpOut, err := tools[0].Handler(context.Background(), json.RawMessage(`{"url":"`+srv.URL+`/big"}`))
	if err != nil {
		t.Fatalf("MCP net_fetch failed: %v", err)
	}
	typed, ok := mcpOut.(netmod.FetchResponse)
	if !ok || typed.Body != "0123456789abcdef" {
		t.Fatalf("unexpected MCP output: %#v", mcpOut)
	}
}

func TestNetModuleDisabledAndSSRFBlock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ws := t.TempDir()
	aud := audit.NewLogger(t.TempDir())

	// 1. Default policy blocks localhost / private IP (SSRF protection)
	modSSRF := netmod.New(ws, policy.Default(), aud)
	tools := modSSRF.MCPTools()
	if _, err := tools[0].Handler(context.Background(), json.RawMessage(`{"url":"`+srv.URL+`"}`)); err == nil || !strings.Contains(err.Error(), "private-IP policy") {
		t.Fatalf("expected private-IP SSRF denial, got %v", err)
	}

	// 2. Network disabled blocks any URL
	polDisabled := policy.Default()
	polDisabled.Network.Enabled = false
	modDisabled := netmod.New(ws, polDisabled, aud)
	if _, err := modDisabled.MCPTools()[0].Handler(context.Background(), json.RawMessage(`{"url":"https://example.com"}`)); err == nil || !strings.Contains(err.Error(), "disabled by policy") {
		t.Fatalf("expected disabled policy error, got %v", err)
	}
}

func TestNetFetchInvalidMethodAndScheme(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ws := t.TempDir()
	pol := policy.Default()
	pol.Network.BlockPrivateIPs = false
	mod := netmod.New(ws, pol, audit.NewLogger(t.TempDir()))
	tool := mod.MCPTools()[0]

	// Disallowed HTTP method (PATCH is not in the allowed set)
	if _, err := tool.Handler(context.Background(), json.RawMessage(`{"url":"`+srv.URL+`/x","method":"PATCH"}`)); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("expected method denial, got %v", err)
	}

	// Unsupported scheme
	if _, err := tool.Handler(context.Background(), json.RawMessage(`{"url":"ftp://example.com/f"}`)); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("expected scheme denial, got %v", err)
	}

	// Malformed URL
	if _, err := tool.Handler(context.Background(), json.RawMessage(`{"url":"://bad"}`)); err == nil {
		t.Fatal("expected URL parse error")
	}

	// HEAD request succeeds
	if _, err := tool.Handler(context.Background(), json.RawMessage(`{"url":"`+srv.URL+`/x","method":"head"}`)); err != nil {
		t.Fatalf("expected lowercase head to succeed: %v", err)
	}

	// POST with custom headers and body
	res, err := tool.Handler(context.Background(), json.RawMessage(`{"url":"`+srv.URL+`/x","method":"POST","headers":{"X-Token":"abc"},"body":"payload"}`))
	if err != nil {
		t.Fatalf("expected POST to succeed: %v", err)
	}
	if typed, ok := res.(netmod.FetchResponse); !ok || typed.StatusCode != http.StatusOK {
		t.Fatalf("unexpected POST result: %#v", res)
	}
}

func TestNetFetchRedactsSignedURLs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	ws := t.TempDir()
	stateDir := t.TempDir()
	pol := policy.Default()
	pol.Network.BlockPrivateIPs = false
	aud := audit.NewLogger(stateDir)

	mod := netmod.New(ws, pol, aud)
	mux := http.NewServeMux()
	mod.RegisterRoutes(mux)

	signed := srv.URL + "/obj?X-Amz-Signature=SECRETSIGNATURE123&X-Amz-Credential=AKIAIOSFODNN7"

	// 1. Successful fetch: response URL must not contain the signature
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/net/fetch", bytes.NewBufferString(`{"url":"`+signed+`"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("fetch failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SECRETSIGNATURE123") {
		t.Fatalf("signature leaked in response body: %s", rec.Body.String())
	}

	// 2. Audit log must not contain the signature
	auditData, err := os.ReadFile(filepath.Join(stateDir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if strings.Contains(string(auditData), "SECRETSIGNATURE123") {
		t.Fatal("signature leaked into audit log")
	}

	// 3. Transport error must not contain the signature either
	polErr := policy.Default()
	polErr.Network.BlockPrivateIPs = true // blocks the local server IP at dial time
	modErr := netmod.New(ws, polErr, aud)
	_, err = modErr.MCPTools()[0].Handler(context.Background(), json.RawMessage(`{"url":"`+signed+`"}`))
	if err == nil {
		t.Fatal("expected dial error for blocked private IP")
	}
	if strings.Contains(err.Error(), "SECRETSIGNATURE123") {
		t.Fatalf("signature leaked in error message: %v", err)
	}
}
