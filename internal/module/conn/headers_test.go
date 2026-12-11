package connmod

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SynsLab/varco/internal/audit"
	"github.com/SynsLab/varco/internal/config"
	"github.com/SynsLab/varco/internal/policy"
	"github.com/SynsLab/varco/internal/secrets"
)

func headersConn(url string) config.Connection {
	return httpConn(url, func(c *config.Connection) {
		c.Name = "ademe"
		c.Secret = ""
		c.Auth = "headers"
		c.AuthHeaders = []string{"client_id:A_ID", "client_secret:A_SECRET", "userId:A_USER", "password:A_PASS"}
	})
}

var headerSecrets = map[string]string{"A_ID": "id-1234", "A_SECRET": "sec-5678", "A_USER": "user-9abc", "A_PASS": "pass-def0"}

func TestHTTPMultiHeaderAuth(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		// A careless upstream echoing a credential back.
		_, _ = w.Write([]byte("echo:" + r.Header.Get("password") + ":" + r.Header.Get("client_id"))) //nolint:gosec // test upstream
	})
	f := newFixture(t, []config.Connection{headersConn(up.URL)}, headerSecrets, nil)

	res, err := f.m.callHTTP(context.Background(), HTTPRequest{
		Connection: "ademe", Path: "/documents/42",
		Headers: map[string]string{"password": "attacker", "userId": "attacker"}, // ignored: not in the agent allowlist
	})
	if err != nil {
		t.Fatal(err)
	}
	for h, want := range map[string]string{"client_id": "id-1234", "client_secret": "sec-5678", "userId": "user-9abc", "password": "pass-def0"} {
		if got := up.last.Header.Get(h); got != want {
			t.Errorf("upstream %s = %q, want %q", h, got, want)
		}
	}
	out := mustJSON(t, res)
	if strings.Contains(out, "pass-def0") || strings.Contains(out, "id-1234") || !strings.Contains(out, "REDACTED") {
		t.Fatalf("credentials leaked or echo not masked: %s", out)
	}
}

func TestHTTPMultiHeaderFailsClosed(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {})
	// Startup refuses a connection whose secret is missing.
	partial := map[string]string{"A_ID": "id-1234", "A_SECRET": "sec-5678", "A_USER": "user-9abc"}
	if _, err := newFixtureErr(t, []config.Connection{headersConn(up.URL)}, partial); err == nil || !strings.Contains(err.Error(), "A_PASS") {
		t.Fatalf("expected startup error naming A_PASS, got %v", err)
	}
	// A value that could split a header is refused before anything is sent (a dotenv file cannot
	// carry a newline, so this defensive check is exercised directly).
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req.Header.Set("Password", "agent-value")                                                                                                                    // a same-named header set earlier must not survive
	err := applyAuth(req, headersConn(up.URL), "", map[string]string{"A_ID": "ok-1234", "A_SECRET": "ok-1234", "A_USER": "ok-1234", "A_PASS": "x\r\nX-Evil: 1"}) //nolint:gosec // test fixtures
	errStatus(t, err, http.StatusServiceUnavailable)
	if req.Header.Get("X-Evil") != "" || up.hits != 0 {
		t.Fatal("nothing must be sent")
	}

	// Header names keep the configured case and replace any same-named header.
	req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req.Header.Set("Userid", "agent-value")
	vals := map[string]string{"A_ID": "i", "A_SECRET": "s", "A_USER": "u-1234", "A_PASS": "p"}
	if err := applyAuth(req, headersConn(up.URL), "", vals); err != nil {
		t.Fatal(err)
	}
	if got := req.Header["userId"]; len(got) != 1 || got[0] != "u-1234" || len(req.Header["Userid"]) != 0 { //nolint:staticcheck // raw map access on purpose: exact wire case
		t.Fatalf("headers = %v", req.Header)
	}
}

// newFixtureErr builds a module like newFixture but returns the startup error instead of failing.
func newFixtureErr(t *testing.T, conns []config.Connection, sec map[string]string) (*Module, error) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.env")
	writeSecrets(t, path, sec)
	store, err := secrets.NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	return New(Options{Workspace: filepath.Join(dir, "ws"), Policy: policy.Default(), Audit: audit.NewLogger(dir), Connections: conns, Secrets: store})
}
