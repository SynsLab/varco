package fsmod_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SynsLab/varco/internal/audit"
	"github.com/SynsLab/varco/internal/module"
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

	// 7. MCP tools (fs_write, fs_read, fs_list, fs_upload, fs_download)
	tools := mod.MCPTools()
	if len(tools) != 5 {
		t.Fatalf("expected 5 MCP tools, got %d", len(tools))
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

func TestFSUploadDownload(t *testing.T) {
	ws := t.TempDir()
	pol := policy.Default()
	pol.FS.MaxFileBytes = 64
	pol.FS.MaxWorkspaceBytes = 128
	aud := audit.NewLogger(t.TempDir())

	mod := fsmod.New(ws, pol, aud)
	mux := http.NewServeMux()
	mod.RegisterRoutes(mux)

	// 1. Upload binary content (contains NUL bytes)
	content := append([]byte{0x00, 0x01, 0xff, 0xfe}, bytes.Repeat([]byte("B"), 20)...)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/fs/upload",
		bytes.NewBufferString(`{"path":"data/blob.bin","content_b64":"`+base64.StdEncoding.EncodeToString(content)+`","create_dirs":true}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload failed: %d %s", rec.Code, rec.Body.String())
	}
	var upOut fsmod.UploadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &upOut); err != nil {
		t.Fatal(err)
	}
	if upOut.BytesWritten != int64(len(content)) {
		t.Fatalf("expected %d bytes written, got %d", len(content), upOut.BytesWritten)
	}
	wantSum := sha256.Sum256(content)
	if upOut.SHA256 != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("unexpected sha256: %s", upOut.SHA256)
	}

	// 2. Download round-trip with sha256 integrity
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/download", bytes.NewBufferString(`{"path":"data/blob.bin"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("download failed: %d %s", rec.Code, rec.Body.String())
	}
	var downOut fsmod.DownloadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &downOut); err != nil {
		t.Fatal(err)
	}
	got, err := base64.StdEncoding.DecodeString(downOut.Content)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("round-trip mismatch: err=%v", err)
	}
	if downOut.SHA256 != upOut.SHA256 || downOut.Size != int64(len(content)) || downOut.Truncated {
		t.Fatalf("unexpected download response: %+v", downOut)
	}

	// 3. Duplicate upload without overwrite -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/upload", bytes.NewBufferString(`{"path":"data/blob.bin","content_b64":"AAAA"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for duplicate upload, got %d", rec.Code)
	}

	// 4. Quota exceeded -> 403 (workspace already holds 24 bytes, quota 128)
	big := bytes.Repeat([]byte("z"), 120)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/upload", bytes.NewBufferString(`{"path":"data/big.bin","content_b64":"`+base64.StdEncoding.EncodeToString(big)+`"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for quota-exceeding upload, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Denied path (.env) -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/upload", bytes.NewBufferString(`{"path":".env","content_b64":"AAAA"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for denied upload path, got %d", rec.Code)
	}

	// 6. Invalid base64 -> 403 via uploadFile error
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/upload", bytes.NewBufferString(`{"path":"x.bin","content_b64":"!!not-base64!!"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid base64, got %d", rec.Code)
	}

	// 7. Download with truncation
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/download", bytes.NewBufferString(`{"path":"data/blob.bin","max_bytes":4}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("truncated download failed: %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &downOut); err != nil {
		t.Fatal(err)
	}
	if !downOut.Truncated || downOut.Size != int64(len(content)) {
		t.Fatalf("expected truncated download of full size, got %+v", downOut)
	}

	// 8. MCP tools fs_upload / fs_download
	tools := mod.MCPTools()
	var uploadTool, downloadTool *module.MCPTool
	names := make([]string, 0, len(tools))
	for i := range tools {
		names = append(names, tools[i].Name)
		if tools[i].Name == "fs_upload" {
			uploadTool = &tools[i]
		}
		if tools[i].Name == "fs_download" {
			downloadTool = &tools[i]
		}
	}
	if uploadTool == nil || downloadTool == nil {
		t.Fatalf("expected fs_upload and fs_download MCP tools, got %v", names)
	}
	mcpUp, err := uploadTool.Handler(context.Background(), json.RawMessage(`{"path":"mcp.bin","content_b64":"`+base64.StdEncoding.EncodeToString([]byte("mcp"))+`"}`))
	if err != nil {
		t.Fatalf("MCP fs_upload: %v", err)
	}
	if up, ok := mcpUp.(fsmod.UploadResponse); !ok || up.BytesWritten != 3 {
		t.Fatalf("unexpected MCP upload result: %#v", mcpUp)
	}
	mcpDown, err := downloadTool.Handler(context.Background(), json.RawMessage(`{"path":"mcp.bin"}`))
	if err != nil {
		t.Fatalf("MCP fs_download: %v", err)
	}
	if down, ok := mcpDown.(fsmod.DownloadResponse); !ok || down.Size != 3 {
		t.Fatalf("unexpected MCP download result: %#v", mcpDown)
	}

	// 9. Overwrite existing file with overwrite=true
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/upload",
		bytes.NewBufferString(`{"path":"data/blob.bin","content_b64":"`+base64.StdEncoding.EncodeToString([]byte("new"))+`","overwrite":true}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("overwrite upload failed: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &upOut); err != nil {
		t.Fatal(err)
	}
	if upOut.BytesWritten != 3 {
		t.Fatalf("expected 3 bytes overwritten, got %d", upOut.BytesWritten)
	}

	// 10. Upload without create_dirs into missing dir -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/upload", bytes.NewBufferString(`{"path":"missing_dir/f.bin","content_b64":"AAAA"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing parent dir, got %d", rec.Code)
	}

	// 11. Download missing file -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/download", bytes.NewBufferString(`{"path":"nope.bin"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing download file, got %d", rec.Code)
	}

	// 12. Upload exceeding max_file_bytes -> 403
	tooBig := bytes.Repeat([]byte("q"), 65)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/upload", bytes.NewBufferString(`{"path":"toobig.bin","content_b64":"`+base64.StdEncoding.EncodeToString(tooBig)+`"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for oversized upload, got %d", rec.Code)
	}

	// 13. Traversal path on upload -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/upload", bytes.NewBufferString(`{"path":"../escape.bin","content_b64":"AAAA"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for traversal upload, got %d", rec.Code)
	}

	// 14. Invalid JSON on upload/download -> 400
	for _, ep := range []string{"/v1/fs/upload", "/v1/fs/download"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, ep, bytes.NewBufferString(`{bad`))
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on %s, got %d", ep, rec.Code)
		}
	}

	// 15. Write with unset max_file_bytes (fallback limit) and create_dirs
	polNoLimit := policy.Default()
	polNoLimit.FS.MaxFileBytes = 0
	modNoLimit := fsmod.New(ws, polNoLimit, aud)
	muxNoLimit := http.NewServeMux()
	modNoLimit.RegisterRoutes(muxNoLimit)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/write", bytes.NewBufferString(`{"path":"nolimit.txt","content":"ok"}`))
	muxNoLimit.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 write with no max_file_bytes, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/upload", bytes.NewBufferString(`{"path":"nolimit.bin","content_b64":"AAAA"}`))
	muxNoLimit.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 upload with no max_file_bytes, got %d: %s", rec.Code, rec.Body.String())
	}

	// 16. Write without create_dirs into missing dir -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/write", bytes.NewBufferString(`{"path":"no_dir/x.txt","content":"x"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 write into missing dir, got %d", rec.Code)
	}

	// 17. List missing dir -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/list", bytes.NewBufferString(`{"path":"gone"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for listing missing dir, got %d", rec.Code)
	}

	// 18. Overwrite accounting: replacing an existing file subtracts its size
	//     from quota usage (workspace currently 24+3+4 bytes, quota 128; new
	//     content 60 bytes <= max_file_bytes 64 and 31-3+60=88 <= 128).
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/fs/upload",
		bytes.NewBufferString(`{"path":"data/blob.bin","content_b64":"`+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("z"), 60))+`","overwrite":true}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected overwrite within quota after replacement, got %d: %s", rec.Code, rec.Body.String())
	}

	// 19. Directory entry skipped by Info() error in quota walk still succeeds
	//     (covered implicitly); MCP fs_upload with traversal path -> error
	if _, err := uploadTool.Handler(context.Background(), json.RawMessage(`{"path":"../x.bin","content_b64":"AAAA"}`)); err == nil {
		t.Fatal("expected MCP fs_upload traversal error")
	}
	if _, err := downloadTool.Handler(context.Background(), json.RawMessage(`{"path":"missing.bin"}`)); err == nil {
		t.Fatal("expected MCP fs_download missing-file error")
	}
}

// A file larger than the historical 5 MiB cap must round-trip with default limits.
func TestFSLargeFileWithDefaultPolicy(t *testing.T) {
	ws := t.TempDir()
	mod := fsmod.New(ws, policy.Default(), audit.NewLogger(t.TempDir()))
	mux := http.NewServeMux()
	mod.RegisterRoutes(mux)

	content := bytes.Repeat([]byte{0x00, 0xde, 0xad, 0xbe, 0xef, 0x25, 0x50, 0x44}, 1<<20) // 8 MiB
	body, _ := json.Marshal(map[string]any{
		"path": "big.pdf", "content_b64": base64.StdEncoding.EncodeToString(content),
	})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/fs/upload", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("8 MiB upload rejected: %d %.200s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/fs/download", bytes.NewBufferString(`{"path":"big.pdf"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("download failed: %d %.200s", rec.Code, rec.Body.String())
	}
	var out fsmod.DownloadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	got, err := base64.StdEncoding.DecodeString(out.Content)
	if err != nil || !bytes.Equal(got, content) || out.Truncated || out.Size != int64(len(content)) {
		t.Fatalf("large file round-trip failed: err=%v truncated=%v size=%d", err, out.Truncated, out.Size)
	}
}
