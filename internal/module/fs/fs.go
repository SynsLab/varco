// Package fsmod provides the filesystem module.
package fsmod

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SynsLab/varco/internal/audit"
	"github.com/SynsLab/varco/internal/module"
	"github.com/SynsLab/varco/internal/policy"
	"github.com/SynsLab/varco/internal/sandbox"
)

type ReadRequest struct {
	Path     string `json:"path"`
	MaxBytes int64  `json:"max_bytes,omitempty"`
}

type ReadResponse struct {
	Path      string `json:"path"`
	Content   string `json:"content"`
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated"`
}

type WriteRequest struct {
	Path       string `json:"path"`
	Content    string `json:"content"`
	CreateDirs bool   `json:"create_dirs,omitempty"`
}

type WriteResponse struct {
	Path         string `json:"path"`
	BytesWritten int    `json:"bytes_written"`
}

type ListRequest struct {
	Path string `json:"path"`
}

type ListEntry struct {
	Name  string `json:"name"`
	IsDir bool   `json:"is_dir"`
	Size  int64  `json:"size"`
	Mode  string `json:"mode"`
}

type ListResponse struct {
	Path    string      `json:"path"`
	Entries []ListEntry `json:"entries"`
}

type UploadRequest struct {
	Path       string `json:"path"`
	ContentB64 string `json:"content_b64"`
	CreateDirs bool   `json:"create_dirs,omitempty"`
	// Overwrite replaces an existing file at Path (default: error if exists).
	Overwrite bool `json:"overwrite,omitempty"`
}

type UploadResponse struct {
	Path         string `json:"path"`
	BytesWritten int64  `json:"bytes_written"`
	SHA256       string `json:"sha256"`
}

type DownloadRequest struct {
	Path     string `json:"path"`
	MaxBytes int64  `json:"max_bytes,omitempty"`
	// IncludeContent controls whether the base64 payload is returned. When omitted it
	// defaults to true on HTTP (backward compatible) and false for the MCP tool, so an LLM
	// agent never pulls a large binary into its context by accident.
	IncludeContent *bool `json:"include_content,omitempty"`
}

// DownloadResponse always carries file metadata; Content is set only when requested.
// Size and SHA256 always describe the full file, even when the payload is truncated.
type DownloadResponse struct {
	Path      string `json:"path"`
	Content   string `json:"content_b64,omitempty"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Truncated bool   `json:"truncated"`
}

// Module implements /v1/fs/{read,write,list} and corresponding MCP tools.
type Module struct {
	workspace string
	policy    policy.Policy
	audit     *audit.Logger
}

func New(workspace string, pol policy.Policy, aud *audit.Logger) *Module {
	return &Module{
		workspace: workspace,
		policy:    pol,
		audit:     aud,
	}
}

func (m *Module) Name() string { return "fs" }

func (m *Module) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/fs/read", m.handleRead)
	mux.HandleFunc("POST /v1/fs/write", m.handleWrite)
	mux.HandleFunc("POST /v1/fs/list", m.handleList)
	mux.HandleFunc("POST /v1/fs/upload", m.handleUpload)
	mux.HandleFunc("POST /v1/fs/download", m.handleDownload)
	mux.HandleFunc("GET /v1/fs/raw", m.handleRaw)
}

func (m *Module) MCPTools() []module.MCPTool {
	return []module.MCPTool{
		{
			Name:        "fs_read",
			Description: "Read a file inside the confined workspace.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":      map[string]any{"type": "string"},
					"max_bytes": map[string]any{"type": "integer"},
				},
				"required": []string{"path"},
			},
			Handler: func(_ context.Context, raw json.RawMessage) (any, error) {
				var req ReadRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					return nil, err
				}
				return m.readFile(req)
			},
		},
		{
			Name:        "fs_write",
			Description: "Write a file inside the confined workspace.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string"},
					"content":     map[string]any{"type": "string"},
					"create_dirs": map[string]any{"type": "boolean"},
				},
				"required": []string{"path", "content"},
			},
			Handler: func(_ context.Context, raw json.RawMessage) (any, error) {
				var req WriteRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					return nil, err
				}
				return m.writeFile(req)
			},
		},
		{
			Name:        "fs_list",
			Description: "List directory entries inside the confined workspace.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string"},
				},
			},
			Handler: func(_ context.Context, raw json.RawMessage) (any, error) {
				var req ListRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					return nil, err
				}
				return m.listDir(req)
			},
		},
		{
			Name:        "fs_upload",
			Description: "Upload a binary-safe file (base64 content) into the confined workspace.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string"},
					"content_b64": map[string]any{"type": "string", "description": "Base64-encoded file content"},
					"create_dirs": map[string]any{"type": "boolean"},
					"overwrite":   map[string]any{"type": "boolean"},
				},
				"required": []string{"path", "content_b64"},
			},
			Handler: func(_ context.Context, raw json.RawMessage) (any, error) {
				var req UploadRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					return nil, err
				}
				return m.uploadFile(req)
			},
		},
		{
			Name:        "fs_download",
			Description: "Get a workspace file's size and SHA-256. Returns base64 content only when include_content is true (avoid for large or binary files: it fills your context).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":            map[string]any{"type": "string"},
					"max_bytes":       map[string]any{"type": "integer", "description": "Cap on returned content bytes (include_content only)"},
					"include_content": map[string]any{"type": "boolean", "description": "Return the base64 file content (default false)"},
				},
				"required": []string{"path"},
			},
			Handler: func(_ context.Context, raw json.RawMessage) (any, error) {
				var req DownloadRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					return nil, err
				}
				return m.downloadFile(req, false)
			},
		},
	}
}

func (m *Module) handleRead(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var req ReadRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}
	res, err := m.readFile(req)
	m.respond(w, r, start, "fs_read", req.Path, res, err)
}

func (m *Module) handleWrite(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	limit := m.policy.FS.MaxFileBytes + 65536
	if limit <= 65536 {
		limit = 101 << 20
	}
	var req WriteRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}
	res, err := m.writeFile(req)
	m.respond(w, r, start, "fs_write", req.Path, res, err)
}

func (m *Module) handleList(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var req ListRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}
	res, err := m.listDir(req)
	m.respond(w, r, start, "fs_list", req.Path, res, err)
}

func (m *Module) handleUpload(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	limit := m.policy.FS.MaxFileBytes
	if limit <= 0 {
		limit = 100 << 20
	}
	// Base64 inflates content by ~4/3; allow headroom for JSON overhead.
	limit = limit + limit/3 + 65536
	var req UploadRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}
	res, err := m.uploadFile(req)
	m.respond(w, r, start, "fs_upload", req.Path, res, err)
}

func (m *Module) handleDownload(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var req DownloadRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}
	res, err := m.downloadFile(req, true)
	m.respond(w, r, start, "fs_download", req.Path, res, err)
}

func (m *Module) respond(w http.ResponseWriter, r *http.Request, start time.Time, action, target string, res any, err error) {
	if err != nil {
		m.audit.Log(audit.Event{
			RemoteAddr: r.RemoteAddr,
			Method:     r.Method,
			Path:       r.URL.Path,
			Action:     action,
			Target:     target,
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
		Action:     action,
		Target:     target,
		Decision:   "allow",
		Status:     http.StatusOK,
		DurationMs: time.Since(start).Milliseconds(),
	})
	writeJSON(w, http.StatusOK, res)
}

func (m *Module) readFile(req ReadRequest) (ReadResponse, error) {
	if err := m.policy.AllowPath(req.Path); err != nil {
		return ReadResponse{}, err
	}
	target, err := sandbox.ResolveWorkspacePath(m.workspace, req.Path)
	if err != nil {
		return ReadResponse{}, err
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return ReadResponse{}, fmt.Errorf("read file: %w", err)
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 || (m.policy.FS.MaxFileBytes > 0 && maxBytes > m.policy.FS.MaxFileBytes) {
		maxBytes = m.policy.FS.MaxFileBytes
	}
	truncated := false
	size := int64(len(data))
	if maxBytes > 0 && size > maxBytes {
		data = data[:maxBytes]
		truncated = true
	}
	return ReadResponse{
		Path:      req.Path,
		Content:   string(data),
		Size:      size,
		Truncated: truncated,
	}, nil
}

func (m *Module) writeFile(req WriteRequest) (WriteResponse, error) {
	if err := m.policy.AllowPath(req.Path); err != nil {
		return WriteResponse{}, err
	}
	if m.policy.FS.MaxFileBytes > 0 && int64(len(req.Content)) > m.policy.FS.MaxFileBytes {
		return WriteResponse{}, fmt.Errorf("content exceeds max_file_bytes (%d)", m.policy.FS.MaxFileBytes)
	}
	target, err := sandbox.ResolveWorkspacePath(m.workspace, req.Path)
	if err != nil {
		return WriteResponse{}, err
	}
	if req.CreateDirs {
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return WriteResponse{}, fmt.Errorf("create parent dirs: %w", err)
		}
	}
	if err := os.WriteFile(target, []byte(req.Content), 0o600); err != nil {
		return WriteResponse{}, fmt.Errorf("write file: %w", err)
	}
	return WriteResponse{
		Path:         req.Path,
		BytesWritten: len(req.Content),
	}, nil
}

func (m *Module) listDir(req ListRequest) (ListResponse, error) {
	rel := req.Path
	if rel == "" {
		rel = "."
	}
	if err := m.policy.AllowPath(rel); err != nil {
		return ListResponse{}, err
	}
	target, err := sandbox.ResolveWorkspacePath(m.workspace, rel)
	if err != nil {
		return ListResponse{}, err
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		return ListResponse{}, fmt.Errorf("list dir: %w", err)
	}
	out := make([]ListEntry, 0, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, ListEntry{
			Name:  e.Name(),
			IsDir: e.IsDir(),
			Size:  info.Size(),
			Mode:  info.Mode().String(),
		})
	}
	return ListResponse{
		Path:    rel,
		Entries: out,
	}, nil
}

func (m *Module) uploadFile(req UploadRequest) (UploadResponse, error) {
	if err := m.policy.AllowPath(req.Path); err != nil {
		return UploadResponse{}, err
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.ContentB64))
	if err != nil {
		return UploadResponse{}, fmt.Errorf("invalid base64 content: %w", err)
	}
	if m.policy.FS.MaxFileBytes > 0 && int64(len(data)) > m.policy.FS.MaxFileBytes {
		return UploadResponse{}, fmt.Errorf("content exceeds max_file_bytes (%d)", m.policy.FS.MaxFileBytes)
	}
	if err := m.checkWorkspaceQuota(int64(len(data)), req.Path); err != nil {
		return UploadResponse{}, err
	}
	target, err := sandbox.ResolveWorkspacePath(m.workspace, req.Path)
	if err != nil {
		return UploadResponse{}, err
	}
	if !req.Overwrite {
		if _, err := os.Stat(target); err == nil {
			return UploadResponse{}, fmt.Errorf("path %q already exists (set overwrite=true to replace)", req.Path)
		}
	}
	if req.CreateDirs {
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return UploadResponse{}, fmt.Errorf("create parent dirs: %w", err)
		}
	}
	if err := os.WriteFile(target, data, 0o600); err != nil {
		return UploadResponse{}, fmt.Errorf("write file: %w", err)
	}
	sum := sha256.Sum256(data)
	return UploadResponse{
		Path:         req.Path,
		BytesWritten: int64(len(data)),
		SHA256:       hex.EncodeToString(sum[:]),
	}, nil
}

func (m *Module) downloadFile(req DownloadRequest, defaultInclude bool) (DownloadResponse, error) {
	f, size, err := m.openRegular(req.Path)
	if err != nil {
		return DownloadResponse{}, err
	}
	defer func() { _ = f.Close() }()

	// Hash the full file by streaming: no memory cost, and the digest always matches
	// the file on disk even when the returned payload is truncated.
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return DownloadResponse{}, fmt.Errorf("read file: %w", err)
	}
	res := DownloadResponse{
		Path:   req.Path,
		Size:   size,
		SHA256: hex.EncodeToString(h.Sum(nil)),
	}

	include := defaultInclude
	if req.IncludeContent != nil {
		include = *req.IncludeContent
	}
	if !include {
		return res, nil
	}

	maxBytes := req.MaxBytes
	if maxBytes <= 0 || (m.policy.FS.MaxFileBytes > 0 && maxBytes > m.policy.FS.MaxFileBytes) {
		maxBytes = m.policy.FS.MaxFileBytes
	}
	want := size
	if maxBytes > 0 && size > maxBytes {
		want = maxBytes
		res.Truncated = true
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return DownloadResponse{}, fmt.Errorf("read file: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, want))
	if err != nil {
		return DownloadResponse{}, fmt.Errorf("read file: %w", err)
	}
	res.Content = base64.StdEncoding.EncodeToString(data)
	return res, nil
}

// openRegular applies path policy, resolves the workspace path and opens a regular file.
func (m *Module) openRegular(rel string) (*os.File, int64, error) {
	if err := m.policy.AllowPath(rel); err != nil {
		return nil, 0, err
	}
	target, err := sandbox.ResolveWorkspacePath(m.workspace, rel)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, 0, fmt.Errorf("read file: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("read file: %w", err)
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, fmt.Errorf("%q is not a regular file", rel)
	}
	return f, st.Size(), nil
}

// handleRaw streams a workspace file as application/octet-stream without base64 or buffering.
// It supports HTTP Range requests (resumable downloads) and is capped by fs.max_stream_bytes.
func (m *Module) handleRaw(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rel := r.URL.Query().Get("path")
	deny := func(status int, err error) {
		m.audit.Log(audit.Event{
			RemoteAddr: r.RemoteAddr, Method: r.Method, Path: r.URL.Path,
			Action: "fs_raw", Target: rel, Decision: "deny", Status: status,
			DurationMs: time.Since(start).Milliseconds(), Error: err.Error(),
		})
		writeJSON(w, status, map[string]string{"error": err.Error()})
	}
	if rel == "" {
		deny(http.StatusBadRequest, errors.New("path query parameter is required"))
		return
	}
	f, size, err := m.openRegular(rel)
	if err != nil {
		status := http.StatusForbidden
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		deny(status, err)
		return
	}
	defer func() { _ = f.Close() }()
	if limit := m.policy.FS.MaxStreamBytes; limit > 0 && size > limit {
		deny(http.StatusForbidden, fmt.Errorf("file exceeds max_stream_bytes (%d)", limit))
		return
	}
	st, _ := f.Stat()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filepath.Base(rel)}))
	http.ServeContent(w, r, "", st.ModTime(), f)
	m.audit.Log(audit.Event{
		RemoteAddr: r.RemoteAddr, Method: r.Method, Path: r.URL.Path,
		Action: "fs_raw", Target: rel, Decision: "allow", Status: http.StatusOK,
		DurationMs: time.Since(start).Milliseconds(),
	})
}

// checkWorkspaceQuota verifies that adding delta bytes keeps the workspace under max_workspace_bytes.
func (m *Module) checkWorkspaceQuota(delta int64, replacing string) error {
	if m.policy.FS.MaxWorkspaceBytes <= 0 {
		return nil
	}
	var used int64
	err := filepath.WalkDir(m.workspace, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			info, err := d.Info()
			if err == nil {
				used += info.Size()
			}
		}
		return nil
	})
	if err != nil {
		// Quota cannot be verified; fail closed.
		return fmt.Errorf("compute workspace usage: %w", err)
	}
	// If overwriting an existing file, its current size will be replaced.
	if replacing != "" {
		if target, err := sandbox.ResolveWorkspacePath(m.workspace, replacing); err == nil {
			if info, err := os.Stat(target); err == nil && !info.IsDir() {
				used -= info.Size()
			}
		}
	}
	if used+delta > m.policy.FS.MaxWorkspaceBytes {
		return fmt.Errorf("upload exceeds max_workspace_bytes (%d)", m.policy.FS.MaxWorkspaceBytes)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
