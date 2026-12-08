package fsmod_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SynsLab/varco/internal/audit"
	fsmod "github.com/SynsLab/varco/internal/module/fs"
	"github.com/SynsLab/varco/internal/policy"
)

func TestFSModuleHTTPAndMCP(t *testing.T) {
	ws := t.TempDir()
	stateDir := t.TempDir()
	pol := policy.Default()
	pol.FS.MaxFileBytes = 64
	aud := audit.NewLogger(stateDir)

	mod := fsmod.New(ws, pol, aud)
	if mod.Name() != "fs" {
		t.Fatalf("expected name fs, got %q", mod.Name())
	}

	mux := http.NewServeMux()
	mod.RegisterRoutes(mux)

	// 1. Write with create_dirs=true
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/fs/write", bytes.NewBufferString(`{"path":"nested/note.txt","content":"0123456789abcdef","create_dirs":true}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("write failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Read back with max_bytes truncation
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/read", bytes.NewBufferString(`{"path":"nested/note.txt","max_bytes":5}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("read failed: %d %s", rec.Code, rec.Body.String())
	}
	var readOut fsmod.ReadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &readOut); err != nil {
		t.Fatal(err)
	}
	if readOut.Content != "01234" || !readOut.Truncated || readOut.Size != 16 {
		t.Fatalf("unexpected read response: %+v", readOut)
	}

	// 3. List directory (default ".")
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/list", bytes.NewBufferString(`{}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list failed: %d %s", rec.Code, rec.Body.String())
	}
	var listOut fsmod.ListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listOut); err != nil {
		t.Fatal(err)
	}
	if len(listOut.Entries) != 1 || listOut.Entries[0].Name != "nested" || !listOut.Entries[0].IsDir {
		t.Fatalf("unexpected list response: %+v", listOut)
	}

	// 4. Policy denial (.env) and traversal denial (../)
	for _, path := range []string{".env", "../escape.txt"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "/v1/fs/read", bytes.NewBufferString(`{"path":"`+path+`"}`))
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %q, got %d", path, rec.Code)
		}
	}

	// 5. Write exceeding max_file_bytes
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/write", bytes.NewBufferString(`{"path":"big.txt","content":"`+string(bytes.Repeat([]byte("a"), 100))+`"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for oversized write, got %d", rec.Code)
	}

	// 6. Bad JSON on all three endpoints
	for _, ep := range []string{"/v1/fs/read", "/v1/fs/write", "/v1/fs/list"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, ep, bytes.NewBufferString(`{bad`))
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on %s, got %d", ep, rec.Code)
		}
	}

	// 7. MCP tools (fs_write, fs_read, fs_list)
	tools := mod.MCPTools()
	if len(tools) != 3 {
		t.Fatalf("expected 3 MCP tools, got %d", len(tools))
	}
	for _, tool := range tools {
		if _, err := tool.Handler(context.Background(), json.RawMessage(`{bad`)); err == nil {
			t.Fatalf("expected JSON error on MCP tool %s", tool.Name)
		}
	}
	if _, err := tools[1].Handler(context.Background(), json.RawMessage(`{"path":"mcp.txt","content":"hi"}`)); err != nil {
		t.Fatalf("MCP fs_write: %v", err)
	}
	if _, err := tools[0].Handler(context.Background(), json.RawMessage(`{"path":"mcp.txt"}`)); err != nil {
		t.Fatalf("MCP fs_read: %v", err)
	}
	if _, err := tools[2].Handler(context.Background(), json.RawMessage(`{"path":"."}`)); err != nil {
		t.Fatalf("MCP fs_list: %v", err)
	}

	// 8. Missing file/dir errors
	for _, tc := range []struct {
		ep   string
		body string
	}{
		{"/v1/fs/read", `{"path":"does_not_exist.txt"}`},
		{"/v1/fs/list", `{"path":"missing_dir"}`},
		{"/v1/fs/write", `{"path":"no_such_dir/file.txt","content":"x"}`},
	} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, tc.ep, bytes.NewBufferString(tc.body))
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on %s for missing target, got %d", tc.ep, rec.Code)
		}
	}
}
