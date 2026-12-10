package connmod

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SynsLab/varco/internal/audit"
	"github.com/SynsLab/varco/internal/config"
	"github.com/SynsLab/varco/internal/policy"
	"github.com/SynsLab/varco/internal/secrets"
)

type fixture struct {
	m     *Module
	ws    string
	state string
	store *secrets.Store
	path  string // secrets file
}

func writeSecrets(t *testing.T, path string, kv map[string]string) {
	t.Helper()
	var b strings.Builder
	for k, v := range kv {
		b.WriteString(k + "=" + v + "\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T, conns []config.Connection, sec map[string]string, mutate func(*policy.Policy)) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{ws: filepath.Join(dir, "ws"), state: filepath.Join(dir, "state"), path: filepath.Join(dir, "secrets.env")}
	for _, d := range []string{f.ws, f.state} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	writeSecrets(t, f.path, sec)
	store, err := secrets.NewStore(f.path)
	if err != nil {
		t.Fatal(err)
	}
	f.store = store
	pol := policy.Default()
	if mutate != nil {
		mutate(&pol)
	}
	f.m, err = New(Options{Workspace: f.ws, Policy: pol, Audit: audit.NewLogger(f.state), Connections: conns, Secrets: store})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func errStatus(t *testing.T, err error, want int) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with status %d, got nil", want)
	}
	if got := statusOf(err); got != want {
		t.Fatalf("status = %d (%v), want %d", got, err, want)
	}
}

func httpConn(url string, mutate func(*config.Connection)) config.Connection {
	c := config.Connection{Name: "dms", Type: "http", URL: url, Secret: "DMS_TOKEN", AllowInsecureHTTP: true}
	if mutate != nil {
		mutate(&c)
	}
	return c
}

// upstream records what the remote system received.
type upstream struct {
	*httptest.Server
	mu   sync.Mutex
	last *http.Request
	hits int
}

func newUpstream(t *testing.T, h http.HandlerFunc) *upstream {
	t.Helper()
	u := &upstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.last, u.hits = r, u.hits+1
		u.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(u.Close)
	return u
}

// ---- fake database/sql driver ----------------------------------------------------------

type fakeState struct {
	mu        sync.Mutex
	cols      []string
	rows      [][]driver.Value
	queryErr  error
	readOnly  bool
	began     int
	commits   int
	rollbacks int
	execs     []string
	queries   []string
	args      [][]driver.NamedValue
	opened    int
	closed    int
	password  string
	timeout   time.Duration

	// generator mode: produce n rows lazily (large results without large fixtures)
	n        int
	gen      func(i int) []driver.Value
	rowDelay time.Duration
	failAt   int // return an error after this many generated rows (0 = never)
	inflight int
	maxSeen  int
}

type fakeConnector struct{ st *fakeState }

func (c fakeConnector) Connect(context.Context) (driver.Conn, error) { return &fakeConn{st: c.st}, nil }
func (c fakeConnector) Driver() driver.Driver                        { return fakeDriver{} }

type fakeDriver struct{}

func (fakeDriver) Open(string) (driver.Conn, error) { return nil, io.EOF }

type fakeConn struct{ st *fakeState }

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, io.EOF }
func (c *fakeConn) Close() error {
	c.st.mu.Lock()
	c.st.closed++
	c.st.mu.Unlock()
	return nil
}
func (c *fakeConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *fakeConn) BeginTx(_ context.Context, o driver.TxOptions) (driver.Tx, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	c.st.readOnly, c.st.began = o.ReadOnly, c.st.began+1
	return &fakeTx{st: c.st}, nil
}
func (c *fakeConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	c.st.execs = append(c.st.execs, q)
	return driver.RowsAffected(0), nil
}
func (c *fakeConn) QueryContext(_ context.Context, q string, a []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	c.st.queries = append(c.st.queries, q)
	c.st.args = append(c.st.args, a)
	if c.st.queryErr != nil {
		return nil, c.st.queryErr
	}
	c.st.inflight++
	if c.st.inflight > c.st.maxSeen {
		c.st.maxSeen = c.st.inflight
	}
	return &fakeRows{st: c.st, cols: c.st.cols, rows: c.st.rows}, nil
}

type fakeTx struct{ st *fakeState }

func (t *fakeTx) Commit() error   { t.st.mu.Lock(); t.st.commits++; t.st.mu.Unlock(); return nil }
func (t *fakeTx) Rollback() error { t.st.mu.Lock(); t.st.rollbacks++; t.st.mu.Unlock(); return nil }

type fakeRows struct {
	st   *fakeState
	cols []string
	rows [][]driver.Value
	i    int
	done bool
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error {
	if !r.done {
		r.done = true
		r.st.mu.Lock()
		r.st.inflight--
		r.st.mu.Unlock()
	}
	return nil
}
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.st.gen != nil {
		if r.i >= r.st.n {
			return io.EOF
		}
		if r.st.failAt > 0 && r.i >= r.st.failAt {
			return errors.New("connection reset by peer")
		}
		if r.st.rowDelay > 0 {
			time.Sleep(r.st.rowDelay)
		}
		copy(dest, r.st.gen(r.i))
		r.i++
		return nil
	}
	if r.i >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.i])
	r.i++
	return nil
}

func pgConn(mutate func(*config.Connection)) config.Connection {
	c := config.Connection{Name: "erp", Type: "postgres", Host: "db.internal", Database: "erp", User: "readonly", Secret: "ERP_PW"}
	if mutate != nil {
		mutate(&c)
	}
	return c
}

// useFakeDB makes the module talk to an in-memory fake instead of PostgreSQL.
func (f *fixture) useFakeDB(st *fakeState) {
	f.m.opener = func(_ config.Connection, password string, to time.Duration) (*sql.DB, error) {
		st.mu.Lock()
		st.opened, st.password, st.timeout = st.opened+1, password, to
		st.mu.Unlock()
		return sql.OpenDB(fakeConnector{st}), nil
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// noTempFiles fails if any in-flight temporary file is left in the workspace.
func noTempFiles(t *testing.T, ws string) {
	t.Helper()
	entries, _ := os.ReadDir(filepath.Join(ws, tmpDirName))
	if len(entries) != 0 {
		t.Fatalf("leftover temp files in %s: %v", tmpDirName, entries)
	}
}

func newEmptyStore(t *testing.T) (*secrets.Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s.env")
	writeSecrets(t, p, map[string]string{})
	s, err := secrets.NewStore(p)
	if err != nil {
		t.Fatal(err)
	}
	return s, p
}

func rawParams(vals ...string) []json.RawMessage {
	out := make([]json.RawMessage, len(vals))
	for i, v := range vals {
		out[i] = json.RawMessage(v)
	}
	return out
}
