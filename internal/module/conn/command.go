package connmod

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/SynsLab/varco/internal/config"
)

// The connector protocol (version 1). varco starts the operator's command once per call, writes
// ONE JSON request on its stdin, then reads JSON values from its stdout:
//
//	stdin : {"protocol":1,"query":"...","params":[...],"max_rows":N,"statement_timeout_sec":S}
//	stdout: {"columns":["a","b"]}                      first, exactly once
//	        {"row":[1,"x",null,{"$b64":"AAEC"}]}        zero or more; bytes as {"$b64": base64}
//	        {"done":true}                               last, on success
//	  or at any point: {"error":"message","kind":"query"|"connect"}
//
// Anything else on stdout, a missing "done", or a non-zero exit without a message is a failure.
// stderr is captured (bounded) for diagnostics. The process receives a minimal environment plus
// only the secrets declared for this connection; it never inherits the daemon's environment.
const (
	connectorProtocol = 1
	stderrKeep        = 4096
)

type connectorRequest struct {
	Protocol            int               `json:"protocol"`
	Query               string            `json:"query"`
	Params              []json.RawMessage `json:"params"`
	MaxRows             int               `json:"max_rows"`
	StatementTimeoutSec int               `json:"statement_timeout_sec"`
}

type connectorMsg struct {
	Columns []string          `json:"columns"`
	Row     []json.RawMessage `json:"row"`
	Done    bool              `json:"done"`
	Error   string            `json:"error"`
	Kind    string            `json:"kind"`
}

// checkConnector verifies, at startup, that a connector cannot be tampered with through the
// workspace: neither the command nor any absolute-path argument may live under it.
func (m *Module) checkConnector(c config.Connection) error {
	ws, err := filepath.EvalSymlinks(m.workspace)
	if err != nil {
		ws = filepath.Clean(m.workspace)
	}
	under := func(p string) bool {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p = real
		}
		p = filepath.Clean(p)
		return p == ws || strings.HasPrefix(p, ws+string(filepath.Separator))
	}
	st, err := os.Stat(c.Command)
	if err != nil || st.IsDir() {
		return fmt.Errorf("connection %q: command %q not found or not a file", c.Name, c.Command)
	}
	if st.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("connection %q: command %q is not executable", c.Name, c.Command)
	}
	if under(c.Command) {
		return fmt.Errorf("connection %q: command must not be inside the workspace (the agent could modify it)", c.Name)
	}
	for _, a := range c.Args {
		if filepath.IsAbs(a) && under(a) {
			return fmt.Errorf("connection %q: argument %q is inside the workspace (the agent could modify it)", c.Name, a)
		}
	}
	return nil
}

func (m *Module) openCommand(ctx context.Context, c config.Connection, req SQLRequest, maxRows int, stmt time.Duration) (rowSource, func(string) string, error) {
	secretVals := map[string]string{}
	env := []string{}
	for _, key := range c.Secrets {
		v, ok := m.secrets.Get(key)
		if !ok || v == "" {
			return nil, nil, fail(http.StatusServiceUnavailable, "connection %q: credential unavailable", c.Name)
		}
		secretVals[key] = v
		env = append(env, key+"="+v)
	}
	redact := redactValues(secretVals)

	tmp, err := os.MkdirTemp("", "varco-conn-")
	if err != nil {
		return nil, nil, fail(http.StatusInternalServerError, "create scratch dir: %v", err)
	}
	total := time.Duration(c.TimeoutSec) * time.Second
	if total <= 0 {
		total = 2*time.Minute + stmt
	}
	runCtx, cancel := context.WithTimeout(ctx, total)

	payload, _ := json.Marshal(connectorRequest{
		Protocol: connectorProtocol, Query: req.Query, Params: req.Params,
		MaxRows: maxRows, StatementTimeoutSec: int(stmt / time.Second),
	})
	cmd := exec.CommandContext(runCtx, c.Command, c.Args...)
	cmd.Dir = tmp
	cmd.Env = append([]string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + tmp, "TMPDIR=" + tmp, "LANG=C.UTF-8",
		"VARCO_CONNECTION=" + c.Name,
	}, env...)
	cmd.Stdin = bytes.NewReader(payload)
	cmd.WaitDelay = 2 * time.Second
	stderr := &tailBuffer{max: stderrKeep}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		_ = os.RemoveAll(tmp)
		return nil, nil, fail(http.StatusInternalServerError, "connector pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		_ = os.RemoveAll(tmp)
		return nil, nil, fail(http.StatusServiceUnavailable, "connection %q: connector cannot start: %s", c.Name, redact(err.Error()))
	}

	// Bound what a faulty or hostile connector can make varco read (base64 inflates by 4/3).
	limit := m.saveLimit()
	if limit <= 0 {
		limit = 1 << 30
	}
	src := &cmdSource{
		c: c, cmd: cmd, cancel: cancel, tmp: tmp, stderr: stderr, redact: redact,
		dec: json.NewDecoder(io.LimitReader(stdout, limit+limit/3+(1<<20))),
	}
	src.dec.UseNumber()
	if err := src.readHeader(); err != nil {
		_ = src.Close()
		return nil, nil, err
	}
	return src, redact, nil
}

type cmdSource struct {
	c      config.Connection
	cmd    *exec.Cmd
	cancel context.CancelFunc
	tmp    string
	dec    *json.Decoder
	stderr *tailBuffer
	redact func(string) string
	cols   []string
	done   bool
	closed bool
}

func (s *cmdSource) Columns() []string { return s.cols }

// failure turns a connector-reported or protocol error into an API error.
func (s *cmdSource) failure(msg, kind string) error {
	status := http.StatusBadRequest // the query was refused or failed
	if kind == "connect" {
		status = http.StatusBadGateway
	}
	return fail(status, "query failed: %s", s.redact(truncate(msg, 1000)))
}

func (s *cmdSource) protocolError(what string, err error) error {
	detail := ""
	if tail := strings.TrimSpace(s.stderr.String()); tail != "" {
		detail = ": " + s.redact(truncate(tail, 500))
	}
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		detail = " (" + s.redact(err.Error()) + ")" + detail
	}
	return fail(http.StatusBadGateway, "connector for %q %s%s", s.c.Name, what, detail)
}

func (s *cmdSource) read() (connectorMsg, error) {
	var msg connectorMsg
	if err := s.dec.Decode(&msg); err != nil {
		return msg, s.protocolError("ended unexpectedly or sent invalid output", err)
	}
	if msg.Error != "" {
		return msg, s.failure(msg.Error, msg.Kind)
	}
	return msg, nil
}

func (s *cmdSource) readHeader() error {
	msg, err := s.read()
	if err != nil {
		return err
	}
	if msg.Columns == nil {
		return s.protocolError("did not start with a columns message", nil)
	}
	s.cols = msg.Columns
	return nil
}

func (s *cmdSource) Next() ([]any, bool, error) {
	if s.done {
		return nil, false, nil
	}
	msg, err := s.read()
	if err != nil {
		return nil, false, err
	}
	if msg.Done {
		s.done = true
		return nil, false, nil
	}
	if msg.Row == nil {
		return nil, false, s.protocolError("sent an unexpected message", nil)
	}
	if len(msg.Row) != len(s.cols) {
		return nil, false, s.protocolError(fmt.Sprintf("sent a row with %d values for %d columns", len(msg.Row), len(s.cols)), nil)
	}
	row := make([]any, len(msg.Row))
	for i, raw := range msg.Row {
		v, err := decodeCell(raw)
		if err != nil {
			return nil, false, s.protocolError("sent an invalid value", err)
		}
		row[i] = v
	}
	return row, true, nil
}

func (s *cmdSource) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	s.cancel() // stops a connector that is still producing rows
	_ = s.cmd.Wait()
	return os.RemoveAll(s.tmp)
}

// decodeCell converts one JSON value of the protocol into a driver-like value.
func decodeCell(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	switch t := v.(type) {
	case nil, string, bool:
		return t, nil
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i, nil
		}
		return t.Float64()
	case map[string]any:
		if b64, ok := t["$b64"].(string); ok && len(t) == 1 {
			return base64.StdEncoding.DecodeString(b64)
		}
	}
	// Arrays/objects (JSON columns) are kept as compact JSON text.
	return string(bytes.TrimSpace(raw)), nil
}

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(bytes.ToValidUTF8(t.buf, []byte("?")))
}
