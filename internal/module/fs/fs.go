// Package fsmod provides the filesystem module.
package fsmod

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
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
		limit = 6 << 20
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

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
