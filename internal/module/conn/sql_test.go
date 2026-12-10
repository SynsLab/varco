package connmod

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"github.com/SynsLab/varco/internal/config"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SynsLab/varco/internal/policy"
)

func newSQLFixture(t *testing.T, st *fakeState, connMutate func(c *config.Connection), pol func(*policy.Policy)) *fixture {
	t.Helper()
	c := pgConn(nil)
	if connMutate != nil {
		connMutate(&c)
	}
	f := newFixture(t, []config.Connection{c}, map[string]string{"ERP_PW": "pg-PASS-9999"}, pol)
	f.useFakeDB(st)
	return f
}

func TestSQLInlineJSONAndSafetyRails(t *testing.T) {
	st := &fakeState{
		cols: []string{"id", "name", "doc", "at", "note"},
		rows: [][]driver.Value{
			{int64(1), "alpha", []byte{0xff, 0x00, 0x10}, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), nil},
			{int64(2), "beta", []byte("text bytes"), time.Time{}, "x"},
		},
	}
	f := newSQLFixture(t, st, func(c *config.Connection) { c.StatementTimeoutSec = 7 }, nil)
	res, err := f.m.callSQL(context.Background(), SQLRequest{
		Connection: "erp", Query: "SELECT * FROM t WHERE id > $1 AND n = $2 AND r = $3 AND b = $4 AND z IS NOT DISTINCT FROM $5",
		Params: rawParams(`42`, `1.5`, `"s"`, `true`, `null`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.RowCount != 2 || len(res.Rows) != 2 || res.Columns[1] != "name" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Rows[0][2] != `\xff0010` || res.Rows[1][2] != "text bytes" || res.Rows[0][3] != "2026-01-02T03:04:05Z" || res.Rows[0][4] != nil {
		t.Fatalf("value conversion: %#v", res.Rows)
	}

	// Safety rails: read-only transaction, snapshot taken first, statement timeout, rolled back.
	if !st.readOnly || st.commits != 0 || st.rollbacks != 1 {
		t.Fatalf("tx must be read-only and rolled back: ro=%v commits=%d rollbacks=%d", st.readOnly, st.commits, st.rollbacks)
	}
	if len(st.execs) != 2 || st.execs[0] != "SELECT 1" || st.execs[1] != "SET LOCAL statement_timeout = 7000" {
		t.Fatalf("prelude: %v", st.execs)
	}
	if st.password != "pg-PASS-9999" || st.timeout != 7*time.Second || st.opened != 1 {
		t.Fatalf("opener got password=%q timeout=%v opened=%d", st.password, st.timeout, st.opened)
	}
	if len(st.queries) != 1 || !strings.HasPrefix(st.queries[0], "SELECT * FROM t") {
		t.Fatalf("queries: %v", st.queries)
	}
	var kinds []string
	for _, a := range st.args[0] {
		switch a.Value.(type) {
		case int64:
			kinds = append(kinds, "int")
		case float64:
			kinds = append(kinds, "float")
		case string:
			kinds = append(kinds, "string")
		case bool:
			kinds = append(kinds, "bool")
		case nil:
			kinds = append(kinds, "nil")
		}
	}
	if strings.Join(kinds, ",") != "int,float,string,bool,nil" {
		t.Fatalf("parameter types: %v", kinds)
	}
}

func TestSQLRowCaps(t *testing.T) {
	mk := func(n int) *fakeState {
		st := &fakeState{cols: []string{"n"}}
		for i := 0; i < n; i++ {
			st.rows = append(st.rows, []driver.Value{int64(i)})
		}
		return st
	}
	f := newSQLFixture(t, mk(5), func(c *config.Connection) { c.MaxRows = 3 }, nil)
	res, err := f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "select"})
	if err != nil || res.RowCount != 3 || !res.Truncated {
		t.Fatalf("connection cap: %+v %v", res, err)
	}
	res, _ = f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "select", MaxRows: 2})
	if res.RowCount != 2 || !res.Truncated {
		t.Fatalf("request cap: %+v", res)
	}
	// A request can lower the cap but never raise it.
	res, _ = f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "select", MaxRows: 100})
	if res.RowCount != 3 {
		t.Fatalf("cap raised by caller: %+v", res)
	}
	// Exactly at the cap is not "truncated".
	f2 := newSQLFixture(t, mk(3), func(c *config.Connection) { c.MaxRows = 3 }, nil)
	res, _ = f2.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "select"})
	if res.RowCount != 3 || res.Truncated {
		t.Fatalf("exact cap: %+v", res)
	}

	// A result that outgrows the inline cap is spilled to a file, never silently cut.
	big := &fakeState{cols: []string{"s"}}
	for i := 0; i < 50; i++ {
		big.rows = append(big.rows, []driver.Value{strings.Repeat("y", 10000)})
	}
	f3 := newSQLFixture(t, big, nil, nil)
	res, _ = f3.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "select"})
	if !res.Spilled || res.Truncated || res.RowCount != 50 || len(res.Rows) == 0 || len(res.Rows) > previewRows || !strings.HasPrefix(res.SavedPath, "results/erp-") {
		t.Fatalf("spill: spilled=%v truncated=%v rows=%d preview=%d path=%q", res.Spilled, res.Truncated, res.RowCount, len(res.Rows), res.SavedPath)
	}
	saved := readFile(t, filepath.Join(f3.ws, res.SavedPath))
	if int64(len(saved)) != res.Bytes || strings.Count(string(saved), "\n") != 51 {
		t.Fatalf("spill file: %d bytes, %d lines", len(saved), strings.Count(string(saved), "\n"))
	}
	noTempFiles(t, f3.ws)
}

func TestSQLInlineCSV(t *testing.T) {
	st := &fakeState{cols: []string{"id", "txt"}, rows: [][]driver.Value{{int64(1), "a,b"}, {int64(2), nil}}}
	f := newSQLFixture(t, st, nil, nil)
	res, err := f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "q", Format: "csv"})
	if err != nil {
		t.Fatal(err)
	}
	if res.CSV != "id,txt\n1,\"a,b\"\n2,\n" || res.RowCount != 2 || res.Rows != nil {
		t.Fatalf("csv: %q %+v", res.CSV, res)
	}
}

func TestSQLSaveCSVJSONLAndBlob(t *testing.T) {
	st := &fakeState{cols: []string{"id", "name"}, rows: [][]driver.Value{{int64(1), "alpha"}, {int64(2), "be,ta"}}}
	f := newSQLFixture(t, st, nil, nil)

	res, err := f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "q", SavePath: "out/r.csv"})
	if err != nil {
		t.Fatal(err)
	}
	want := "id,name\n1,alpha\n2,\"be,ta\"\n"
	got := readFile(t, filepath.Join(f.ws, "out", "r.csv"))
	sum := sha256.Sum256([]byte(want))
	if string(got) != want || res.SavedPath != "out/r.csv" || res.Bytes != int64(len(want)) || res.SHA256 != hex.EncodeToString(sum[:]) || res.RowCount != 2 {
		t.Fatalf("csv save: %q %+v", got, res)
	}
	if res.Rows != nil || res.CSV != "" {
		t.Fatal("saved results must not also be returned inline")
	}

	res, err = f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "q", SavePath: "out/r.jsonl", Format: "jsonl"})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(readFile(t, filepath.Join(f.ws, "out", "r.jsonl"))); got != "{\"id\":1,\"name\":\"alpha\"}\n{\"id\":2,\"name\":\"be,ta\"}\n" {
		t.Fatalf("jsonl: %q", got)
	}

	// Existing file requires overwrite.
	_, err = f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "q", SavePath: "out/r.csv"})
	errStatus(t, err, http.StatusForbidden)
	if _, err = f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "q", SavePath: "out/r.csv", Overwrite: true}); err != nil {
		t.Fatal(err)
	}

	// Blob: a bytea value lands as the original bytes.
	payload := append([]byte("%PDF-1.7\n"), 0x00, 0xff, 0xfe, '\\', 'x', '4', '1')
	bst := &fakeState{cols: []string{"content"}, rows: [][]driver.Value{{payload}}}
	f.useFakeDB(bst)
	res, err = f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "select content", SavePath: "files/a.pdf", Format: "blob"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readFile(t, filepath.Join(f.ws, "files", "a.pdf")), payload) || res.Bytes != int64(len(payload)) || res.RowCount != 1 {
		t.Fatalf("blob: %+v", res)
	}
}

func TestSQLBlobValidation(t *testing.T) {
	cases := []struct {
		name string
		st   *fakeState
	}{
		{"two rows", &fakeState{cols: []string{"c"}, rows: [][]driver.Value{{[]byte("a")}, {[]byte("b")}}}},
		{"two columns", &fakeState{cols: []string{"a", "b"}, rows: [][]driver.Value{{[]byte("a"), []byte("b")}}}},
		{"null", &fakeState{cols: []string{"c"}, rows: [][]driver.Value{{nil}}}},
		{"number", &fakeState{cols: []string{"c"}, rows: [][]driver.Value{{int64(1)}}}},
		{"no rows", &fakeState{cols: []string{"c"}}},
	}
	for _, tc := range cases {
		f := newSQLFixture(t, tc.st, nil, nil)
		_, err := f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "q", SavePath: "b.bin", Format: "blob"})
		if err == nil || statusOf(err) != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %v", tc.name, err)
		}
		if _, statErr := os.Stat(filepath.Join(f.ws, "b.bin")); statErr == nil {
			t.Errorf("%s: partial file published", tc.name)
		}
		noTempFiles(t, f.ws)
	}
}

func TestSQLSaveSizeLimits(t *testing.T) {
	st := &fakeState{cols: []string{"s"}}
	for i := 0; i < 100; i++ {
		st.rows = append(st.rows, []driver.Value{strings.Repeat("z", 100)})
	}
	f := newSQLFixture(t, st, nil, func(p *policy.Policy) { p.FS.MaxStreamBytes = 1000 })
	_, err := f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "q", SavePath: "big.csv"})
	errStatus(t, err, http.StatusRequestEntityTooLarge)
	if _, statErr := os.Stat(filepath.Join(f.ws, "big.csv")); statErr == nil {
		t.Fatal("oversized export must not be published")
	}
	noTempFiles(t, f.ws)
}

func TestSQLRequestValidation(t *testing.T) {
	st := &fakeState{cols: []string{"n"}, rows: [][]driver.Value{{int64(1)}}}
	f := newSQLFixture(t, st, nil, nil)
	for name, req := range map[string]SQLRequest{
		"empty query":        {Connection: "erp", Query: "  "},
		"jsonl needs a path": {Connection: "erp", Query: "q", Format: "jsonl"},
		"blob needs a path":  {Connection: "erp", Query: "q", Format: "blob"},
		"bad format":         {Connection: "erp", Query: "q", Format: "xml"},
		"json with path":     {Connection: "erp", Query: "q", Format: "json", SavePath: "x.json"},
		"array param":        {Connection: "erp", Query: "q", Params: rawParams(`[1,2]`)},
		"object param":       {Connection: "erp", Query: "q", Params: rawParams(`{"a":1}`)},
	} {
		if _, err := f.m.callSQL(context.Background(), req); err == nil || statusOf(err) != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %v", name, err)
		}
	}
	_, err := f.m.callSQL(context.Background(), SQLRequest{Connection: "ghost", Query: "q"})
	errStatus(t, err, http.StatusNotFound)
	f2 := newFixture(t, []config.Connection{httpConn("http://x.example", nil)}, map[string]string{"DMS_TOKEN": "t"}, nil)
	_, err = f2.m.callSQL(context.Background(), SQLRequest{Connection: "dms", Query: "q"})
	errStatus(t, err, http.StatusBadRequest)
	if st.opened != 0 {
		t.Fatal("invalid requests must not open a database session")
	}
}

func TestSQLErrorsNeverEchoThePassword(t *testing.T) {
	st := &fakeState{cols: []string{"n"}, queryErr: errors.New(`FATAL: password authentication failed (password: pg-PASS-9999)`)}
	f := newSQLFixture(t, st, nil, nil)
	_, err := f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "select 1"})
	if err == nil || strings.Contains(err.Error(), "pg-PASS-9999") || statusOf(err) != http.StatusBadRequest {
		t.Fatalf("query error must be masked: %v", err)
	}

	f.m.opener = func(config.Connection, string, time.Duration) (*sql.DB, error) {
		return nil, errors.New("dial tcp: bad password pg-PASS-9999")
	}
	_, err = f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "select 1"})
	if err == nil || strings.Contains(err.Error(), "pg-PASS-9999") || statusOf(err) != http.StatusBadGateway {
		t.Fatalf("connect error must be masked: %v", err)
	}
}

func TestSQLFailClosedWithoutCredential(t *testing.T) {
	st := &fakeState{cols: []string{"n"}}
	f := newSQLFixture(t, st, nil, nil)
	writeSecrets(t, f.path, map[string]string{"OTHER": "x"})
	if err := f.store.Reload(); err != nil {
		t.Fatal(err)
	}
	_, err := f.m.callSQL(context.Background(), SQLRequest{Connection: "erp", Query: "select 1"})
	errStatus(t, err, http.StatusServiceUnavailable)
	if st.opened != 0 {
		t.Fatal("no session may be opened without a credential")
	}
}
