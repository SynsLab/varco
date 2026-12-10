package connmod

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SynsLab/varco/internal/config"
	"github.com/SynsLab/varco/internal/policy"
	"github.com/SynsLab/varco/internal/secrets"
)

func sqlCall(f *fixture, query string, mutate func(*SQLRequest)) (SQLResponse, error) {
	req := SQLRequest{Connection: "legacy", Query: query}
	if mutate != nil {
		mutate(&req)
	}
	return f.m.callSQL(context.Background(), req)
}

func TestConnectorHappyPathAndRequestContract(t *testing.T) {
	f := cmdFixture(t, func(c *config.Connection) { c.MaxRows = 777; c.StatementTimeoutSec = 9 }, nil)
	res, err := sqlCall(f, "echo", func(r *SQLRequest) { r.Params = rawParams(`42`, `"s"`, `null`, `1.5`, `true`) })
	if err != nil {
		t.Fatal(err)
	}
	if res.RowCount != 1 || res.Columns[0] != "env" {
		t.Fatalf("unexpected: %+v", res)
	}
	var req connectorRequest
	if err := json.Unmarshal([]byte(res.Rows[0][2].(string)), &req); err != nil {
		t.Fatal(err)
	}
	if req.Protocol != 1 || req.Query != "echo" || req.MaxRows != 777 || req.StatementTimeoutSec != 9 || len(req.Params) != 5 {
		t.Fatalf("the connector received the wrong request: %+v", req)
	}
	if string(req.Params[0]) != "42" || string(req.Params[2]) != "null" {
		t.Fatalf("params must be passed through verbatim: %s", req.Params)
	}
}

func TestConnectorGetsOnlyItsOwnSecretsAndAScratchDir(t *testing.T) {
	t.Setenv("VARCO_CANARY_DAEMON_ENV", "daemon-private")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-private")
	f := newFixture(t, []config.Connection{cmdConn(t, func(c *config.Connection) { c.Secrets = []string{"DB_PASS"} })},
		map[string]string{"DB_PASS": "Sup3r-S3cret-pw", "OTHER_CONN_SECRET": "belongs-to-someone-else", "LEGACY_SCRIPT_TOKEN": "script-token"}, nil)
	res, err := sqlCall(f, "echo", nil)
	if err != nil {
		t.Fatal(err)
	}
	// The row echoes the connector's own environment: only its declared secret may be there.
	envJSON := res.Rows[0][0].(string)
	for _, forbidden := range []string{"daemon-private", "aws-private", "belongs-to-someone-else", "script-token"} {
		if strings.Contains(envJSON, forbidden) {
			t.Fatalf("connector environment leaked %q: %s", forbidden, envJSON)
		}
	}
	if !strings.Contains(envJSON, "Sup3r-S3cret-pw") {
		t.Fatalf("declared secret should reach the connector: %s", envJSON)
	}
	if !strings.Contains(envJSON, `"VARCO_CONNECTION": "legacy"`) {
		t.Fatalf("missing VARCO_CONNECTION: %s", envJSON)
	}
	cwd := res.Rows[0][1].(string)
	if _, err := os.Stat(cwd); err == nil {
		t.Fatalf("scratch dir %s must be removed after the call", cwd)
	}
	if strings.HasPrefix(cwd, f.ws) {
		t.Fatal("scratch dir must not be inside the workspace")
	}
}

func TestConnectorTypesRoundTrip(t *testing.T) {
	f := cmdFixture(t, nil, nil)
	res, err := sqlCall(f, "types", nil)
	if err != nil {
		t.Fatal(err)
	}
	row := res.Rows[0]
	if row[0] != int64(1) || row[1] != int64(4611686018427387905) || row[2] != 2.5 || row[3] != true || row[4] != nil {
		t.Fatalf("scalars: %#v", row)
	}
	if row[5] != `{"a": [1, 2]}` {
		t.Fatalf("nested JSON must arrive as text, got %#v", row[5])
	}
	if row[6] != "héllo \U0001F4C4 \"q\", \n x" || row[7] != `\x00ff` {
		t.Fatalf("text/bytes: %#v / %#v", row[6], row[7])
	}
	// CSV preserves awkward text exactly.
	res, err = sqlCall(f, "types", func(r *SQLRequest) { r.Format = "csv" })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.CSV, "\"héllo \U0001F4C4 \"\"q\"\", \n x\"") {
		t.Fatalf("csv quoting: %q", res.CSV)
	}
}

func TestConnectorFailuresAreContainedAndNeverLeakSecrets(t *testing.T) {
	f := cmdFixture(t, nil, nil)
	cases := []struct {
		name, query string
		status      int
		contains    string
	}{
		{"crash after rows", "crash:3", 502, "ended unexpectedly"},
		{"garbage output", "garbage", 502, "invalid output"},
		{"no done marker", "nodone", 502, "ended unexpectedly"},
		{"wrong row width", "badrow", 502, "1 values for 2 columns"},
		{"row before columns", "nocols", 502, "columns message"},
		{"unknown message", "unknown", 502, "unexpected message"},
		{"query error", "err:query:syntax error near FROM", 400, "syntax error near FROM"},
		{"connect error", "err:connect:cannot reach host", 502, "cannot reach host"},
		{"error echoing the password", "err:query:login failed for password @PASS@", 400, "REDACTED"},
	}
	for _, tc := range cases {
		res, err := sqlCall(f, tc.query, nil)
		if err == nil {
			t.Errorf("%s: expected an error, got %+v", tc.name, res)
			continue
		}
		if statusOf(err) != tc.status || !strings.Contains(err.Error(), tc.contains) {
			t.Errorf("%s: got %d %q, want %d containing %q", tc.name, statusOf(err), err.Error(), tc.status, tc.contains)
		}
		if strings.Contains(err.Error(), "Sup3r-S3cret-pw") {
			t.Errorf("%s: secret leaked in error: %v", tc.name, err)
		}
	}
	noTempFiles(t, f.ws)
}

func TestConnectorStderrTailIsRedactedAndBounded(t *testing.T) {
	f := cmdFixture(t, nil, nil)
	_, err := sqlCall(f, "crash:0", nil)
	if err == nil || !strings.Contains(err.Error(), "[REDACTED:DB_PASS]") || strings.Contains(err.Error(), "Sup3r-S3cret-pw") {
		t.Fatalf("stderr must be redacted in diagnostics: %v", err)
	}
	// A connector that spews a megabyte of stderr cannot blow up memory or the response.
	res, err := sqlCall(f, "stderrnoise", nil)
	if err != nil || res.RowCount != 1 {
		t.Fatalf("noisy stderr must not break the call: %v %+v", err, res)
	}
	_, err = sqlCall(f, "crash:0", nil)
	if err != nil && len(err.Error()) > 2000 {
		t.Fatalf("diagnostic too long: %d", len(err.Error()))
	}
}

func TestConnectorTimeoutKillsTheProcess(t *testing.T) {
	f := cmdFixture(t, func(c *config.Connection) { c.TimeoutSec = 1 }, nil)
	pid := filepath.Join(t.TempDir(), "pid")
	start := time.Now()
	_, err := sqlCall(f, "hang|"+pid, nil)
	if err == nil || statusOf(err) != http.StatusBadGateway {
		t.Fatalf("expected 502, got %v", err)
	}
	if time.Since(start) > 8*time.Second {
		t.Fatalf("timeout not enforced: %v", time.Since(start))
	}
	waitGone(t, pid)
	noTempFiles(t, f.ws)
}

func TestConnectorFloodIsCappedAndKilled(t *testing.T) {
	f := cmdFixture(t, func(c *config.Connection) { c.MaxRows = 500 }, nil)
	pid := filepath.Join(t.TempDir(), "pid")
	res, err := sqlCall(f, "flood|"+pid, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.RowCount != 500 || !res.Truncated {
		t.Fatalf("flood must stop at max_rows: rows=%d truncated=%v", res.RowCount, res.Truncated)
	}
	waitGone(t, pid) // an endless producer must not outlive the call
}

func TestConnectorOutputIsBoundedAgainstHugeRows(t *testing.T) {
	// A single 20 MB row against a 4 MB budget: refused, memory stays bounded, nothing saved.
	f := cmdFixture(t, nil, func(p *policy.Policy) { p.FS.MaxStreamBytes = 4 << 20 })
	_, err := sqlCall(f, "huge:20", nil)
	if err == nil || statusOf(err) != http.StatusBadGateway {
		t.Fatalf("expected a refused oversized message, got %v", err)
	}
	_, err = sqlCall(f, "huge:20", func(r *SQLRequest) { r.SavePath = "out/huge.csv" })
	if err == nil {
		t.Fatal("expected an error")
	}
	if _, statErr := os.Stat(filepath.Join(f.ws, "out", "huge.csv")); statErr == nil {
		t.Fatal("partial file published")
	}
	noTempFiles(t, f.ws)
}

func TestConnectorMissingSecretFailsClosedWithoutStartingAnything(t *testing.T) {
	f := cmdFixture(t, nil, nil)
	writeSecrets(t, f.path, map[string]string{"UNRELATED": "x"})
	if err := f.store.Reload(); err != nil {
		t.Fatal(err)
	}
	pid := filepath.Join(t.TempDir(), "pid")
	_, err := sqlCall(f, "echo|"+pid, nil)
	errStatus(t, err, http.StatusServiceUnavailable)
	if _, statErr := os.Stat(pid); statErr == nil {
		t.Fatal("the connector must not start without its credential")
	}
}

func TestConnectorSecretRotationAppliesToTheNextCall(t *testing.T) {
	f := cmdFixture(t, nil, nil)
	writeSecrets(t, f.path, map[string]string{"DB_PASS": "Rotated-0nly-pw"})
	if err := f.store.Reload(); err != nil {
		t.Fatal(err)
	}
	_, err := sqlCall(f, "err:query:rejected @PASS@", nil)
	if err == nil || strings.Contains(err.Error(), "Rotated-0nly-pw") || !strings.Contains(err.Error(), "REDACTED") {
		t.Fatalf("new secret must be live and masked: %v", err)
	}
}

func TestConnectorClientCancellationStopsTheProcess(t *testing.T) {
	f := cmdFixture(t, func(c *config.Connection) { c.TimeoutSec = 60 }, nil)
	pid := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := f.m.callSQL(ctx, SQLRequest{Connection: "legacy", Query: "hang|" + pid})
		done <- err
	}()
	time.Sleep(800 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an error after cancellation")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("call did not return after the client went away")
	}
	waitGone(t, pid)
}

// ---- large results ---------------------------------------------------------------------

func TestConnectorLargeResultSpillsToAFileWithIntegrity(t *testing.T) {
	f := cmdFixture(t, nil, nil)
	res, err := sqlCall(f, "rows:20000:200", nil) // ~4.5 MB of CSV
	if err != nil {
		t.Fatal(err)
	}
	if !res.Spilled || res.Truncated || res.RowCount != 20000 || res.SavedPath == "" {
		t.Fatalf("expected a spilled complete result: %+v", res)
	}
	if len(res.Rows) == 0 || len(res.Rows) > previewRows {
		t.Fatalf("preview size %d", len(res.Rows))
	}
	data := readFile(t, filepath.Join(f.ws, res.SavedPath))
	sum := sha256.Sum256(data)
	if int64(len(data)) != res.Bytes || hex.EncodeToString(sum[:]) != res.SHA256 {
		t.Fatal("size/hash in the response do not match the file")
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) != 20001 || lines[0] != "i,payload" || lines[20000] != "19999,"+strings.Repeat("x", 200) {
		t.Fatalf("csv content wrong: %d lines, first %q, last %q", len(lines), lines[0], lines[len(lines)-1])
	}
	if st, _ := os.Stat(filepath.Join(f.ws, res.SavedPath)); st.Mode().Perm() != 0o600 {
		t.Fatalf("spill file mode %v", st.Mode())
	}
	noTempFiles(t, f.ws)
}

func TestSpillFallsBackToBoundedInlineWhenPolicyForbidsTheLocation(t *testing.T) {
	f := cmdFixture(t, nil, func(p *policy.Policy) { p.FS.AllowPaths = []string{"out"} })
	res, err := sqlCall(f, "rows:5000:200", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Spilled || !res.Truncated || res.SavedPath != "" || res.RowCount == 0 || res.RowCount >= 5000 {
		t.Fatalf("expected an explicit, bounded, truncated inline result: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(f.ws, "results")); err == nil {
		t.Fatal("nothing may be written where the policy forbids it")
	}
}

func TestSpillRespectsSizeLimitAndLeavesNothingBehind(t *testing.T) {
	f := cmdFixture(t, nil, func(p *policy.Policy) { p.FS.MaxStreamBytes = 300 << 10 })
	_, err := sqlCall(f, "rows:20000:200", nil)
	errStatus(t, err, http.StatusRequestEntityTooLarge)
	if !strings.Contains(err.Error(), "Narrow the query") {
		t.Fatalf("the error should tell the agent what to do: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Join(f.ws, "results")); len(entries) != 0 {
		t.Fatalf("partial spill file published: %v", entries)
	}
	noTempFiles(t, f.ws)
}

func TestBlobFromConnectorIsByteExact(t *testing.T) {
	f := cmdFixture(t, nil, nil)
	for _, size := range []int{0, 1, 4095, 4096, 1<<20 + 7, 12 << 20} {
		name := fmt.Sprintf("files/b%d.bin", size)
		res, err := sqlCall(f, fmt.Sprintf("blob:%d:%d", size, size), func(r *SQLRequest) { r.Format, r.SavePath = "blob", name })
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		data := readFile(t, filepath.Join(f.ws, name))
		sum := sha256.Sum256(data)
		if res.Bytes != int64(size) || int64(len(data)) != int64(size) || res.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatalf("size %d: response %d bytes, file %d bytes", size, res.Bytes, len(data))
		}
	}
	noTempFiles(t, f.ws)
}

// ---- concurrency and resource hygiene ---------------------------------------------------

func TestConcurrentConnectorCallsDoNotInterfere(t *testing.T) {
	f := cmdFixture(t, func(c *config.Connection) { c.MaxConcurrent = 8 }, nil)
	before := runtime.NumGoroutine()
	scratchBefore := map[string]bool{}
	for _, e := range scratchDirs() {
		scratchBefore[e] = true
	}
	const callers = 64
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			n := 5 + i%7
			res, err := sqlCall(f, fmt.Sprintf("rows:%d:%d", n, 20+i), nil)
			if err != nil {
				errs <- fmt.Errorf("caller %d: %w", i, err)
				return
			}
			if res.RowCount != n || len(res.Rows) != n || res.Rows[n-1][1] != strings.Repeat("x", 20+i) {
				errs <- fmt.Errorf("caller %d got another caller's data: %+v", i, res)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	noTempFiles(t, f.ws)
	for _, e := range scratchDirs() {
		if !scratchBefore[e] {
			t.Errorf("scratch dir %s was not cleaned up", e)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+5 {
		t.Fatalf("goroutine leak: %d -> %d", before, after)
	}
}

func TestPerConnectionConcurrencyLimitIsEnforced(t *testing.T) {
	f := cmdFixture(t, func(c *config.Connection) { c.MaxConcurrent = 2; c.TimeoutSec = 60 }, nil)
	var running, peak int32
	f.m.sems["legacy"] = make(chan struct{}, 2)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := f.m.acquire(context.Background(), "legacy")
			if err != nil {
				t.Error(err)
				return
			}
			defer release()
			cur := atomic.AddInt32(&running, 1)
			for {
				p := atomic.LoadInt32(&peak)
				if cur <= p || atomic.CompareAndSwapInt32(&peak, p, cur) {
					break
				}
			}
			time.Sleep(60 * time.Millisecond)
			atomic.AddInt32(&running, -1)
		}()
	}
	wg.Wait()
	if peak != 2 {
		t.Fatalf("peak concurrency %d, want exactly the limit 2", peak)
	}
}

func TestConcurrencyLimitBackpressureTimesOutCleanly(t *testing.T) {
	f := cmdFixture(t, func(c *config.Connection) { c.MaxConcurrent = 1 }, nil)
	f.m.sems["legacy"] = make(chan struct{}, 1)
	release, err := f.m.acquire(context.Background(), "legacy")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err = f.m.callSQL(ctx, SQLRequest{Connection: "legacy", Query: "echo"})
	errStatus(t, err, http.StatusServiceUnavailable) // caller gave up while queued
}

// ---- startup checks --------------------------------------------------------------------

func TestConnectorMustNotBeAgentWritable(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	_ = os.MkdirAll(filepath.Join(ws, "tools"), 0o750)
	inside := filepath.Join(ws, "tools", "evil.py")
	_ = os.WriteFile(inside, []byte("#!/bin/sh\n"), 0o700) //nolint:gosec // test connector must be executable
	outsideDir := t.TempDir()
	ok := filepath.Join(outsideDir, "ok.py")
	_ = os.WriteFile(ok, []byte("#!/bin/sh\n"), 0o700) //nolint:gosec // test connector must be executable
	notExec := filepath.Join(outsideDir, "noexec.py")
	_ = os.WriteFile(notExec, []byte("x"), 0o600)
	link := filepath.Join(outsideDir, "link.py")
	_ = os.Symlink(inside, link)

	mk := func(c config.Connection) error {
		c.Name, c.Type = "x", "sql_command"
		_, err := New(Options{Workspace: ws, Secrets: mustStore(t, nil), Connections: []config.Connection{c}})
		return err
	}
	if err := mk(config.Connection{Command: ok}); err != nil {
		t.Fatalf("a connector outside the workspace must be accepted: %v", err)
	}
	for name, c := range map[string]config.Connection{
		"command in workspace":    {Command: inside},
		"symlink into workspace":  {Command: link},
		"script arg in workspace": {Command: ok, Args: []string{inside}},
		"not executable":          {Command: notExec},
		"missing":                 {Command: filepath.Join(outsideDir, "nope")},
		"directory":               {Command: outsideDir},
	} {
		if err := mk(c); err == nil {
			t.Errorf("%s: expected the connector to be refused", name)
		}
	}
}

func mustStore(t *testing.T, kv map[string]string) *secrets.Store {
	t.Helper()
	p := filepath.Join(t.TempDir(), "s.env")
	writeSecrets(t, p, kv)
	s, err := secrets.NewStore(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestStaleTempFilesAreSweptAtStartup(t *testing.T) {
	f := cmdFixture(t, nil, nil)
	tmp := filepath.Join(f.ws, tmpDirName)
	_ = os.MkdirAll(tmp, 0o700)
	_ = os.WriteFile(filepath.Join(tmp, "conn-crashed"), bytes.Repeat([]byte("z"), 1000), 0o600)
	if _, err := New(Options{Workspace: f.ws, Policy: policy.Default(), Secrets: f.store}); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Fatalf("leftovers of a crashed run must be removed: %v", entries)
	}
}

// scratchDirs lists the per-call connector scratch directories currently present.
func scratchDirs() []string {
	m, _ := filepath.Glob(filepath.Join(os.TempDir(), "varco-conn-[0-9]*"))
	return m
}

// TestReferenceConnectorSuite runs the reference connector's own test-suite (real SQLite) so a
// change to connectors/sql_dbapi.py cannot ship broken.
func TestReferenceConnectorSuite(t *testing.T) {
	py := python3(t)
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "connectors", "test_sql_dbapi.py"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(script); err != nil {
		t.Skip("connectors/ not present")
	}
	out, err := exec.CommandContext(context.Background(), py, "-I", script).CombinedOutput()
	if err != nil {
		t.Fatalf("connector tests failed: %v\n%s", err, out)
	}
}
