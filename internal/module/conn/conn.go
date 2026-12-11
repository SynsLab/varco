// Package connmod provides "connections": named gateways to protected systems (HTTP APIs and
// SQL databases) whose credentials only the varco daemon holds. An agent can call
// conn_http / conn_sql with a connection name; it never receives the credential, not in its
// environment, not in a file, not in a response. The operator declares what each connection
// may do (methods, paths, row caps, read-only), and every call is audited.
package connmod

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SynsLab/varco/internal/audit"
	"github.com/SynsLab/varco/internal/config"
	"github.com/SynsLab/varco/internal/module"
	"github.com/SynsLab/varco/internal/policy"
	"github.com/SynsLab/varco/internal/sandbox"
	"github.com/SynsLab/varco/internal/secrets"
)

// Options configures the module.
type Options struct {
	Workspace   string
	Policy      policy.Policy
	Audit       *audit.Logger
	Connections []config.Connection
	Secrets     *secrets.Store
}

// Module implements POST /v1/conn/http, POST /v1/conn/sql, GET /v1/conn/list and the
// conn_http / conn_sql / conn_list MCP tools.
type Module struct {
	workspace string
	policy    policy.Policy
	audit     *audit.Logger
	secrets   *secrets.Store
	conns     map[string]config.Connection
	order     []string
	opener    sqlOpener // overridable in tests

	sems     map[string]chan struct{} // per-connection concurrency limit
	commitMu sync.Mutex               // serializes the final quota check + publish of saved files
}

// tmpDirName holds in-flight downloads/exports inside the workspace (same filesystem, so the
// final rename is atomic). It is emptied at startup: nothing is in flight in a fresh process.
const tmpDirName = ".varco-tmp"

const defaultMaxConcurrent = 4

// acquire takes a concurrency slot for the connection, waiting a bounded time.
func (m *Module) acquire(ctx context.Context, name string) (func(), error) {
	sem := m.sems[name]
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	default:
	}
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-t.C:
		return nil, fail(http.StatusTooManyRequests, "too many concurrent calls on connection %q (limit %d); retry shortly", name, cap(sem))
	case <-ctx.Done():
		return nil, fail(http.StatusServiceUnavailable, "request cancelled while waiting for connection %q", name)
	}
}

// New validates the connections and checks, fail-closed, that every referenced secret exists.
func New(opts Options) (*Module, error) {
	m := &Module{
		workspace: opts.Workspace,
		policy:    opts.Policy,
		audit:     opts.Audit,
		secrets:   opts.Secrets,
		conns:     map[string]config.Connection{},
		opener:    defaultSQLOpener,
		sems:      map[string]chan struct{}{},
	}
	if opts.Workspace != "" {
		_ = os.RemoveAll(filepath.Join(opts.Workspace, tmpDirName))
	}
	for _, c := range opts.Connections {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		for _, key := range c.SecretKeys() {
			if v, ok := opts.Secrets.Get(key); !ok || v == "" {
				return nil, fmt.Errorf("connection %q: secret %q not found in secrets_file", c.Name, key)
			}
		}
		if c.Type == "sql_command" {
			if err := m.checkConnector(c); err != nil {
				return nil, err
			}
		}
		m.conns[c.Name] = c
		limit := c.MaxConcurrent
		if limit <= 0 {
			limit = defaultMaxConcurrent
		}
		m.sems[c.Name] = make(chan struct{}, limit)
		m.order = append(m.order, c.Name)
	}
	sort.Strings(m.order)
	return m, nil
}

func (m *Module) Name() string { return "conn" }

func (m *Module) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/conn/list", m.handleList)
	mux.HandleFunc("POST /v1/conn/http", m.handleHTTP)
	mux.HandleFunc("POST /v1/conn/sql", m.handleSQL)
}

// apiError carries the HTTP status a failure should map to.
type apiError struct {
	Status int
	Msg    string
}

func (e *apiError) Error() string { return e.Msg }

func fail(status int, format string, a ...any) error {
	return &apiError{Status: status, Msg: fmt.Sprintf(format, a...)}
}

func statusOf(err error) int {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return http.StatusInternalServerError
}

func (m *Module) lookup(name, wantType string) (config.Connection, error) {
	c, ok := m.conns[name]
	if !ok {
		return c, fail(http.StatusNotFound, "unknown connection %q", name)
	}
	if c.Type != wantType {
		return c, fail(http.StatusBadRequest, "connection %q is of type %q, not %q", name, c.Type, wantType)
	}
	return c, nil
}

// credential returns the connection's secret, failing closed when it is unavailable:
// a request is never sent unauthenticated by accident.
func (m *Module) credential(c config.Connection) (string, error) {
	if c.Secret == "" {
		return "", nil
	}
	v, ok := m.secrets.Get(c.Secret)
	if !ok || v == "" {
		return "", fail(http.StatusServiceUnavailable, "connection %q: credential unavailable", c.Name)
	}
	return v, nil
}

// headerCredentials returns the values of an "auth: headers" connection, failing closed if any is
// missing (a request is never sent with a partial credential). The map is keyed by secret name.
func (m *Module) headerCredentials(c config.Connection) (map[string]string, error) {
	if c.EffectiveAuth() != "headers" {
		return nil, nil
	}
	hs, err := c.HeaderSecrets()
	if err != nil {
		return nil, fail(http.StatusInternalServerError, "%v", err)
	}
	vals := map[string]string{}
	for _, h := range hs {
		v, ok := m.secrets.Get(h.Secret)
		if !ok || v == "" {
			return nil, fail(http.StatusServiceUnavailable, "connection %q: credential unavailable", c.Name)
		}
		vals[h.Secret] = v
	}
	return vals, nil
}

// redactor masks the connection's credential (and derived forms) in text returned to the agent,
// in case the remote system echoes it back.
func redactor(secret string) func(string) string {
	if secret == "" {
		return func(s string) string { return s }
	}
	return redactValues(map[string]string{"CONNECTION_SECRET": secret})
}

// redactValues masks every given secret value in text returned to the agent.
func redactValues(vals map[string]string) func(string) string {
	return func(s string) string { return secrets.Redact(s, vals) }
}

// ConnectionInfo is what an agent learns about a connection: never the credential.
type ConnectionInfo struct {
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Description  string   `json:"description,omitempty"`
	Target       string   `json:"target"`
	AllowMethods []string `json:"allow_methods,omitempty"`
	AllowPaths   []string `json:"allow_paths,omitempty"`
	MaxRows      int      `json:"max_rows,omitempty"`
}

type listResponse struct {
	Connections []ConnectionInfo `json:"connections"`
}

func (m *Module) list() listResponse {
	out := listResponse{Connections: []ConnectionInfo{}}
	for _, name := range m.order {
		c := m.conns[name]
		info := ConnectionInfo{Name: c.Name, Type: c.Type, Description: c.Description}
		switch c.Type {
		case "http":
			info.Target = c.URL
			info.AllowMethods = effectiveMethods(c)
			info.AllowPaths = c.AllowPaths
		case "postgres":
			info.Target = fmt.Sprintf("%s/%s as %s", c.Host, c.Database, c.User)
			info.MaxRows = effectiveMaxRows(c)
		case "sql_command":
			info.Target = "sql connector"
			info.MaxRows = effectiveMaxRows(c)
		}
		out.Connections = append(out.Connections, info)
	}
	return out
}

func (m *Module) MCPTools() []module.MCPTool {
	return []module.MCPTool{
		{
			Name:        "conn_list",
			Description: "List the named connections (HTTP APIs, SQL databases) you can use with conn_http / conn_sql. Credentials are held by the server and never visible to you.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			Handler: func(_ context.Context, _ json.RawMessage) (any, error) {
				return m.list(), nil
			},
		},
		{
			Name: "conn_http",
			Description: "Call a pre-configured HTTP API connection. Authentication is added by the server. " +
				"Small text responses are returned inline; for files or large/binary responses set save_path " +
				"(workspace-relative) and only status, size and sha256 are returned.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"connection": map[string]any{"type": "string"},
					"method":     map[string]any{"type": "string", "description": "HTTP method (default GET)"},
					"path":       map[string]any{"type": "string", "description": "Path under the connection base URL, starting with /"},
					"query":      map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
					"headers":    map[string]any{"type": "object", "description": "Only Accept, Content-Type, Range, Accept-Language are honored"},
					"body":       map[string]any{"type": "string"},
					"save_path":  map[string]any{"type": "string", "description": "Workspace-relative file to stream the response body into"},
					"overwrite":  map[string]any{"type": "boolean"},
					"max_bytes":  map[string]any{"type": "integer"},
				},
				"required": []string{"connection", "path"},
			},
			Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var req HTTPRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					return nil, err
				}
				return m.callHTTP(ctx, req)
			},
		},
		{
			Name: "conn_sql",
			Description: "Run ONE read-only SQL statement on a pre-configured database connection (credentials are held by the server). " +
				"Results are returned inline when small (format json or csv); for large results set save_path with format csv or jsonl, " +
				"or format blob to store a single binary value (e.g. a bytea column) as a file. Use $1, $2... placeholders with params.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"connection": map[string]any{"type": "string"},
					"query":      map[string]any{"type": "string"},
					"params":     map[string]any{"type": "array", "description": "Scalar values bound to $1, $2, ..."},
					"format":     map[string]any{"type": "string", "enum": []string{"json", "csv", "jsonl", "blob"}},
					"save_path":  map[string]any{"type": "string"},
					"overwrite":  map[string]any{"type": "boolean"},
					"max_rows":   map[string]any{"type": "integer"},
				},
				"required": []string{"connection", "query"},
			},
			Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var req SQLRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					return nil, err
				}
				return m.callSQL(ctx, req)
			},
		},
	}
}

func (m *Module) handleList(w http.ResponseWriter, r *http.Request) {
	m.respond(w, r, time.Now(), "conn_list", "", m.list(), nil)
}

func (m *Module) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var req HTTPRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	res, err := m.callHTTP(r.Context(), req)
	m.respond(w, r, start, "conn_http", req.Connection+" "+method+" "+req.Path, res, err)
}

func (m *Module) handleSQL(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var req SQLRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}
	res, err := m.callSQL(r.Context(), req)
	m.respond(w, r, start, "conn_sql", req.Connection+": "+truncate(req.Query, 300), res, err)
}

func truncate(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func (m *Module) respond(w http.ResponseWriter, r *http.Request, start time.Time, action, target string, res any, err error) {
	ev := audit.Event{
		RemoteAddr: r.RemoteAddr,
		Method:     r.Method,
		Path:       r.URL.Path,
		Action:     action,
		Target:     target,
		DurationMs: time.Since(start).Milliseconds(),
	}
	if err != nil {
		status := statusOf(err)
		ev.Decision, ev.Status, ev.Error = "deny", status, err.Error()
		if status >= 500 {
			ev.Decision = "error"
		}
		m.audit.Log(ev)
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	ev.Decision, ev.Status = "allow", http.StatusOK
	m.audit.Log(ev)
	writeJSON(w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ---- saving results into the workspace -------------------------------------------------

// saveLimit is the largest file a connection may write into the workspace.
func (m *Module) saveLimit() int64 {
	if m.policy.FS.MaxStreamBytes > 0 {
		return m.policy.FS.MaxStreamBytes
	}
	return m.policy.FS.MaxFileBytes
}

// savedFile is an atomic, size- and quota-limited writer for a workspace file.
type savedFile struct {
	m         *Module
	overwrite bool
	f         *os.File
	tmp       string
	dst       string
	rel       string
	h         hash.Hash
	n         int64
	limit     int64
	closed    bool
}

func (m *Module) openSave(rel string, overwrite bool, limit int64) (*savedFile, error) {
	if err := m.policy.AllowPath(rel); err != nil {
		return nil, fail(http.StatusForbidden, "%v", err)
	}
	dst, err := sandbox.ResolveWorkspacePath(m.workspace, rel)
	if err != nil {
		return nil, fail(http.StatusForbidden, "%v", err)
	}
	var replaced int64
	if st, err := os.Stat(dst); err == nil {
		if st.IsDir() {
			return nil, fail(http.StatusForbidden, "%q is a directory", rel)
		}
		if !overwrite {
			return nil, fail(http.StatusForbidden, "file %q already exists (set overwrite: true)", rel)
		}
		replaced = st.Size()
	}
	if max := m.policy.FS.MaxWorkspaceBytes; max > 0 {
		used, err := sandbox.WorkspaceUsage(m.workspace)
		if err != nil {
			return nil, fail(http.StatusInternalServerError, "compute workspace usage: %v", err)
		}
		remaining := max - (used - replaced)
		if remaining <= 0 {
			return nil, fail(http.StatusForbidden, "workspace is full (max_workspace_bytes %d)", max)
		}
		if limit <= 0 || remaining < limit {
			limit = remaining
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return nil, fail(http.StatusInternalServerError, "create parent dirs: %v", err)
	}
	tmpDir := filepath.Join(m.workspace, tmpDirName)
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return nil, fail(http.StatusInternalServerError, "create temp dir: %v", err)
	}
	f, err := os.CreateTemp(tmpDir, "conn-*")
	if err != nil {
		return nil, fail(http.StatusInternalServerError, "create temp file: %v", err)
	}
	return &savedFile{m: m, f: f, tmp: f.Name(), dst: dst, rel: rel, h: sha256.New(), limit: limit, overwrite: overwrite}, nil
}

var errTooLarge = errors.New("output exceeds the size limit")

func (s *savedFile) Write(p []byte) (int, error) {
	if s.limit > 0 && s.n+int64(len(p)) > s.limit {
		return 0, errTooLarge
	}
	n, err := s.f.Write(p)
	s.n += int64(n)
	s.h.Write(p[:n])
	return n, err
}

// Commit publishes the file and returns its size and SHA-256. The workspace quota is checked
// again here, under a lock, because concurrent exports each saw the same free space when they
// started: the file is only published if the workspace (which already contains every in-flight
// temporary file) still fits in max_workspace_bytes, and never replaces an existing file
// unless overwrite was requested.
func (s *savedFile) Commit() (int64, string, error) {
	s.closed = true
	abort := func(err error) (int64, string, error) { _ = os.Remove(s.tmp); return 0, "", err }
	if err := s.f.Close(); err != nil {
		return abort(err)
	}
	if err := os.Chmod(s.tmp, 0o600); err != nil {
		return abort(err)
	}
	s.m.commitMu.Lock()
	defer s.m.commitMu.Unlock()
	if max := s.m.policy.FS.MaxWorkspaceBytes; max > 0 {
		used, err := sandbox.WorkspaceUsage(s.m.workspace)
		if err != nil {
			return abort(err)
		}
		if replaced := existingSize(s.dst); s.overwrite && replaced > 0 {
			used -= replaced
		}
		if used > max {
			return abort(&apiError{Status: http.StatusRequestEntityTooLarge, Msg: fmt.Sprintf("workspace would exceed max_workspace_bytes (%d); nothing was saved", max)})
		}
	}
	if !s.overwrite {
		if _, err := os.Lstat(s.dst); err == nil {
			return abort(&apiError{Status: http.StatusForbidden, Msg: fmt.Sprintf("file %q already exists (set overwrite: true)", s.rel)})
		}
	}
	if err := os.Rename(s.tmp, s.dst); err != nil {
		return abort(err)
	}
	return s.n, hex.EncodeToString(s.h.Sum(nil)), nil
}

func existingSize(path string) int64 {
	if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() {
		return st.Size()
	}
	return 0
}

// Abort discards the partial file.
func (s *savedFile) Abort() {
	if s.closed {
		return
	}
	s.closed = true
	_ = s.f.Close()
	_ = os.Remove(s.tmp)
}
