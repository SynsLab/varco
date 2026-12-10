package connmod

import (
	"bytes"
	"context"
	"database/sql/driver"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SynsLab/varco/internal/config"
	"github.com/SynsLab/varco/internal/module"
)

func TestRoutesListAuditAndStatusMapping(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	st := &fakeState{cols: []string{"n"}, rows: [][]driver.Value{{int64(1)}}}
	f := newFixture(t, []config.Connection{
		httpConn(up.URL, func(c *config.Connection) { c.Description = "document platform" }),
		pgConn(func(c *config.Connection) { c.MaxRows = 50 }),
	}, map[string]string{"DMS_TOKEN": "tok-TOP-secret", "ERP_PW": "pw-TOP-secret"}, nil)
	f.useFakeDB(st)
	mux := http.NewServeMux()
	f.m.RegisterRoutes(mux)
	if f.m.Name() != "conn" {
		t.Fatal("module name")
	}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewBufferString(body)))
		return rec
	}

	// list: names and targets, never credentials.
	rec := do("GET", "/v1/conn/list", "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "TOP-secret") || strings.Contains(rec.Body.String(), "DMS_TOKEN") || strings.Contains(rec.Body.String(), "ERP_PW") {
		t.Fatalf("list leaked or failed: %d %s", rec.Code, rec.Body.String())
	}
	var list listResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Connections) != 2 || list.Connections[0].Name != "dms" ||
		list.Connections[0].Description != "document platform" || list.Connections[1].MaxRows != 50 || list.Connections[1].Target != "db.internal/erp as readonly" {
		t.Fatalf("list: %v %+v", err, list)
	}

	if rec = do("POST", "/v1/conn/http", `{"connection":"dms","path":"/x"}`); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"body":"ok"`) {
		t.Fatalf("http route: %d %s", rec.Code, rec.Body.String())
	}
	if rec = do("POST", "/v1/conn/sql", `{"connection":"erp","query":"select 1"}`); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"row_count":1`) {
		t.Fatalf("sql route: %d %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{"/v1/conn/http", `{"connection":"dms","path":"/x","method":"DELETE"}`, 403},
		{"/v1/conn/http", `{"connection":"ghost","path":"/x"}`, 404},
		{"/v1/conn/http", `{not json`, 400},
		{"/v1/conn/sql", `{not json`, 400},
		{"/v1/conn/sql", `{"connection":"erp","query":""}`, 400},
		{"/v1/conn/sql", `{"connection":"dms","query":"x"}`, 400},
	} {
		if rec = do("POST", tc.path, tc.body); rec.Code != tc.want {
			t.Errorf("%s %s => %d, want %d (%s)", tc.path, tc.body, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Audit trail: what was called, never credentials, query text bounded.
	raw := string(readFile(t, filepath.Join(f.state, "audit.jsonl")))
	for _, want := range []string{`"action":"conn_http"`, `"action":"conn_sql"`, `"action":"conn_list"`, "dms GET /x", "erp: select 1", `"decision":"deny"`} {
		if !strings.Contains(raw, want) {
			t.Errorf("audit missing %q", want)
		}
	}
	if strings.Contains(raw, "TOP-secret") {
		t.Fatal("credential in audit log")
	}
}

func TestRouteUpstreamFailureIsBadGatewayAndAudited(t *testing.T) {
	f := newFixture(t, []config.Connection{httpConn("http://127.0.0.1:1", nil)}, map[string]string{"DMS_TOKEN": "t"}, nil)
	mux := http.NewServeMux()
	f.m.RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/conn/http", bytes.NewBufferString(`{"connection":"dms","path":"/x"}`)))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if raw := string(readFile(t, filepath.Join(f.state, "audit.jsonl"))); !strings.Contains(raw, `"decision":"error"`) {
		t.Fatalf("5xx must be audited as error: %s", raw)
	}
	if statusOf(os.ErrNotExist) != http.StatusInternalServerError {
		t.Fatal("unknown errors map to 500")
	}
}

func TestMCPTools(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("hello")) })
	st := &fakeState{cols: []string{"n"}, rows: [][]driver.Value{{int64(7)}}}
	f := newFixture(t, []config.Connection{httpConn(up.URL, nil), pgConn(nil)}, map[string]string{"DMS_TOKEN": "t", "ERP_PW": "p"}, nil)
	f.useFakeDB(st)
	tools := map[string]module.MCPTool{}
	for _, tl := range f.m.MCPTools() {
		tools[tl.Name] = tl
	}
	for _, name := range []string{"conn_list", "conn_http", "conn_sql"} {
		if tools[name].Handler == nil || tools[name].Description == "" || tools[name].InputSchema == nil {
			t.Fatalf("tool %s incomplete", name)
		}
	}
	out, err := tools["conn_list"].Handler(context.Background(), json.RawMessage(`{}`))
	if err != nil || len(out.(listResponse).Connections) != 2 {
		t.Fatalf("conn_list: %v %v", out, err)
	}
	out, err = tools["conn_http"].Handler(context.Background(), json.RawMessage(`{"connection":"dms","path":"/a"}`))
	if err != nil || out.(HTTPResponse).Body != "hello" {
		t.Fatalf("conn_http: %v %v", out, err)
	}
	out, err = tools["conn_sql"].Handler(context.Background(), json.RawMessage(`{"connection":"erp","query":"select 7"}`))
	if err != nil || out.(SQLResponse).Rows[0][0] != int64(7) {
		t.Fatalf("conn_sql: %v %v", out, err)
	}
	for _, name := range []string{"conn_http", "conn_sql"} {
		if _, err := tools[name].Handler(context.Background(), json.RawMessage(`{bad`)); err == nil {
			t.Fatalf("%s must reject malformed input", name)
		}
	}
}

func TestTruncateAndRedactorHelpers(t *testing.T) {
	if got := truncate("a   b\n c", 100); got != "a b c" {
		t.Fatalf("truncate: %q", got)
	}
	if got := truncate(strings.Repeat("x", 400), 300); len(got) != 303 {
		t.Fatalf("truncate long: %d", len(got))
	}
	if r := redactor(config.Connection{}, ""); r("keep") != "keep" {
		t.Fatal("empty secret must be a no-op")
	}
}
