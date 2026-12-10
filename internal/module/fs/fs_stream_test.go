package fsmod_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SynsLab/varco/internal/audit"
	"github.com/SynsLab/varco/internal/module"
	fsmod "github.com/SynsLab/varco/internal/module/fs"
	"github.com/SynsLab/varco/internal/policy"
)

func newStreamFixture(t *testing.T, pol policy.Policy) (*http.ServeMux, *fsmod.Module, string) {
	t.Helper()
	ws := t.TempDir()
	mod := fsmod.New(ws, pol, audit.NewLogger(t.TempDir()))
	mux := http.NewServeMux()
	mod.RegisterRoutes(mux)
	return mux, mod, ws
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func post(mux *http.ServeMux, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body)))
	return rec
}

func TestDownloadMetadataOnlyAndTruncatedHash(t *testing.T) {
	mux, _, ws := newStreamFixture(t, policy.Default())
	data := bytes.Repeat([]byte{0, 1, 2, 3, 0xff}, 1000)
	if err := os.WriteFile(filepath.Join(ws, "f.bin"), data, 0o600); err != nil {
		t.Fatal(err)
	}

	// Explicit metadata-only over HTTP.
	rec := post(mux, "/v1/fs/download", `{"path":"f.bin","include_content":false}`)
	var meta fsmod.DownloadResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &meta) != nil {
		t.Fatalf("metadata request failed: %d %s", rec.Code, rec.Body.String())
	}
	if meta.Content != "" || strings.Contains(rec.Body.String(), "content_b64") {
		t.Fatalf("content must be omitted: %s", rec.Body.String())
	}
	if meta.Size != int64(len(data)) || meta.SHA256 != sha(data) || meta.Truncated {
		t.Fatalf("bad metadata: %+v", meta)
	}

	// HTTP default stays backward compatible (content included).
	rec = post(mux, "/v1/fs/download", `{"path":"f.bin"}`)
	if !strings.Contains(rec.Body.String(), "content_b64") {
		t.Fatalf("HTTP default must include content: %s", rec.Body.String())
	}

	// Truncated payload: sha256/size still describe the FULL file.
	rec = post(mux, "/v1/fs/download", `{"path":"f.bin","max_bytes":10}`)
	var tr fsmod.DownloadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &tr); err != nil {
		t.Fatal(err)
	}
	if !tr.Truncated || tr.Size != int64(len(data)) || tr.SHA256 != sha(data) {
		t.Fatalf("truncated response must report full-file size/hash: %+v", tr)
	}
}

func TestMCPDownloadDefaultsToMetadataOnly(t *testing.T) {
	_, mod, ws := newStreamFixture(t, policy.Default())
	if err := os.WriteFile(filepath.Join(ws, "doc.pdf"), []byte("%PDF-1.7 data"), 0o600); err != nil {
		t.Fatal(err)
	}
	var tool *module.MCPTool
	for _, tl := range mod.MCPTools() {
		if tl.Name == "fs_download" {
			tl := tl
			tool = &tl
		}
	}
	if tool == nil {
		t.Fatal("fs_download tool missing")
	}
	if props, _ := tool.InputSchema["properties"].(map[string]any); props["include_content"] == nil {
		t.Fatal("schema must advertise include_content")
	}

	out, err := tool.Handler(context.Background(), json.RawMessage(`{"path":"doc.pdf"}`))
	if err != nil {
		t.Fatal(err)
	}
	d := out.(fsmod.DownloadResponse)
	if d.Content != "" || d.Size != 13 || d.SHA256 != sha([]byte("%PDF-1.7 data")) {
		t.Fatalf("MCP default must be metadata only: %+v", d)
	}

	out, err = tool.Handler(context.Background(), json.RawMessage(`{"path":"doc.pdf","include_content":true}`))
	if err != nil || out.(fsmod.DownloadResponse).Content == "" {
		t.Fatalf("include_content=true must return content: %v %+v", err, out)
	}
}

func TestRawStream(t *testing.T) {
	pol := policy.Default()
	pol.FS.MaxFileBytes = 16 // base64 path stays small ...
	mux, _, ws := newStreamFixture(t, pol)
	big := bytes.Repeat([]byte("0123456789"), 5000) // 50 kB: far above max_file_bytes
	if err := os.WriteFile(filepath.Join(ws, "big.bin"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "d"), 0o750); err != nil {
		t.Fatal(err)
	}
	get := func(target string, hdr ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// ... but the raw stream is governed by max_stream_bytes, not max_file_bytes.
	rec := get("/v1/fs/raw?path=big.bin")
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), big) {
		t.Fatalf("raw stream failed: %d (%d bytes)", rec.Code, rec.Body.Len())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("content-type %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename=big.bin`) {
		t.Fatalf("content-disposition %q", cd)
	}

	// Range support (resumable).
	rec = get("/v1/fs/raw?path=big.bin", "Range", "bytes=10-19")
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "0123456789" {
		t.Fatalf("range failed: %d %q", rec.Code, rec.Body.String())
	}

	for _, tc := range []struct {
		name, url string
		want      int
	}{
		{"missing path param", "/v1/fs/raw", http.StatusBadRequest},
		{"not found", "/v1/fs/raw?path=nope.bin", http.StatusNotFound},
		{"directory", "/v1/fs/raw?path=d", http.StatusForbidden},
		{"traversal", "/v1/fs/raw?path=../etc/passwd", http.StatusForbidden},
		{"denied path", "/v1/fs/raw?path=.env", http.StatusForbidden},
	} {
		if rec := get(tc.url); rec.Code != tc.want {
			t.Errorf("%s: got %d want %d (%s)", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Size cap.
	pol.FS.MaxStreamBytes = 1000
	mux2, _, ws2 := newStreamFixture(t, pol)
	if err := os.WriteFile(filepath.Join(ws2, "big.bin"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	mux2.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/fs/raw?path=big.bin", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "max_stream_bytes") {
		t.Fatalf("expected max_stream_bytes rejection: %d %s", rec.Code, rec.Body.String())
	}
}
