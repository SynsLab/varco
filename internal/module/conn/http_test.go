package connmod

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SynsLab/varco/internal/config"
	"github.com/SynsLab/varco/internal/policy"
)

func TestHTTPInjectsCredentialAndHidesIt(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// A hostile or careless upstream echoing the token back.
		_, _ = w.Write([]byte(`{"seen":"` + r.Header.Get("Authorization") + `"}`))
	})
	f := newFixture(t, []config.Connection{httpConn(up.URL+"/api/", nil)}, map[string]string{"DMS_TOKEN": "tok-SECRET-123"}, nil)

	res, err := f.m.callHTTP(context.Background(), HTTPRequest{
		Connection: "dms", Path: "/nodes/42", Query: map[string]string{"fields": "a b"},
		// The agent tries to supply its own credentials and an extra header: both are ignored.
		Headers: map[string]string{"Authorization": "Bearer attacker", "X-Evil": "1", "Accept": "application/json"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := up.last.Header.Get("Authorization"); got != "Bearer tok-SECRET-123" {
		t.Fatalf("upstream Authorization = %q", got)
	}
	if up.last.Header.Get("X-Evil") != "" || up.last.Header.Get("Accept") != "application/json" {
		t.Fatalf("header allowlist broken: %v", up.last.Header)
	}
	if up.last.URL.Path != "/api/nodes/42" || up.last.URL.Query().Get("fields") != "a b" {
		t.Fatalf("upstream url = %s", up.last.URL)
	}
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	out := mustJSON(t, res)
	if strings.Contains(out, "tok-SECRET-123") || !strings.Contains(out, "REDACTED") {
		t.Fatalf("credential leaked or echo not masked: %s", out)
	}
}

func TestHTTPAuthStyles(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {})
	f := newFixture(t, []config.Connection{
		httpConn(up.URL, func(c *config.Connection) { c.Name = "basic"; c.Auth = "basic"; c.User = "svc" }),
		httpConn(up.URL, func(c *config.Connection) { c.Name = "key"; c.Auth = "header"; c.Header = "X-Api-Key" }),
		httpConn(up.URL, func(c *config.Connection) { c.Name = "open"; c.Auth = "none"; c.Secret = "" }),
	}, map[string]string{"DMS_TOKEN": "pw"}, nil)

	if _, err := f.m.callHTTP(context.Background(), HTTPRequest{Connection: "basic", Path: "/x"}); err != nil {
		t.Fatal(err)
	}
	if got, want := up.last.Header.Get("Authorization"), "Basic "+base64.StdEncoding.EncodeToString([]byte("svc:pw")); got != want {
		t.Fatalf("basic auth = %q want %q", got, want)
	}
	if _, err := f.m.callHTTP(context.Background(), HTTPRequest{Connection: "key", Path: "/x", Headers: map[string]string{"X-Api-Key": "attacker"}}); err != nil {
		t.Fatal(err)
	}
	if got := up.last.Header.Get("X-Api-Key"); got != "pw" {
		t.Fatalf("header auth = %q", got)
	}
	if _, err := f.m.callHTTP(context.Background(), HTTPRequest{Connection: "open", Path: "/x"}); err != nil {
		t.Fatal(err)
	}
	if up.last.Header.Get("Authorization") != "" {
		t.Fatal("auth none must not send credentials")
	}
}

func TestHTTPPolicyChecks(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {})
	f := newFixture(t, []config.Connection{httpConn(up.URL, func(c *config.Connection) {
		c.AllowPaths = []string{"/nodes/*", "/search", "/files/**"}
	})}, map[string]string{"DMS_TOKEN": "t"}, nil)
	call := func(r HTTPRequest) error {
		r.Connection = "dms"
		_, err := f.m.callHTTP(context.Background(), r)
		return err
	}

	for _, ok := range []string{"/nodes/1", "/search", "/files/a/b/c.pdf", "/files"} {
		if err := call(HTTPRequest{Path: ok}); err != nil {
			t.Errorf("%s should be allowed: %v", ok, err)
		}
	}
	for _, denied := range []string{"/admin", "/nodes", "/nodes/1/children", "/search/x", "/other/files/x"} {
		errStatus(t, call(HTTPRequest{Path: denied}), http.StatusForbidden)
	}
	for _, bad := range []string{"nodes", "/nodes/../admin", "/nodes/./1", "/nodes//1", "/nodes/1?x=1", "/nodes/1#f", "/nodes\\1", "/nodes/\x00"} {
		errStatus(t, call(HTTPRequest{Path: bad}), http.StatusBadRequest)
	}
	errStatus(t, call(HTTPRequest{Path: "/nodes/1", Method: "DELETE"}), http.StatusForbidden)
	errStatus(t, call(HTTPRequest{Path: "/nodes/1", Method: "POST", Body: "x"}), http.StatusForbidden)
	errStatus(t, call(HTTPRequest{Path: "/nodes/1", Body: "x"}), http.StatusBadRequest)
	_, err := f.m.callHTTP(context.Background(), HTTPRequest{Connection: "nope", Path: "/x"})
	errStatus(t, err, http.StatusNotFound)
	// Encoded dots are data, not traversal: they reach the upstream percent-escaped, still under the base URL.
	if err = call(HTTPRequest{Path: "/nodes/%2e%2e"}); err != nil {
		t.Fatal(err)
	}
	if up.last.URL.EscapedPath() != "/nodes/%252e%252e" {
		t.Fatalf("escaped path = %s", up.last.URL.EscapedPath())
	}
}

func TestHTTPAllowedMethodsAndBody(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		b := new(bytes.Buffer)
		_, _ = b.ReadFrom(r.Body)
		_, _ = w.Write([]byte(r.Method + ":" + b.String()))
	})
	f := newFixture(t, []config.Connection{httpConn(up.URL, func(c *config.Connection) { c.AllowMethods = []string{"get", "POST"} })},
		map[string]string{"DMS_TOKEN": "t"}, nil)
	res, err := f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Method: "post", Path: "/q", Body: `{"a":1}`, Headers: map[string]string{"content-type": "application/json"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Body != `POST:{"a":1}` || up.last.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("body %q ct %q", res.Body, up.last.Header.Get("Content-Type"))
	}
}

func TestHTTPDoesNotFollowRedirects(t *testing.T) {
	other := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {})
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal?sig=abc", http.StatusFound)
	})
	f := newFixture(t, []config.Connection{httpConn(up.URL, nil)}, map[string]string{"DMS_TOKEN": "t"}, nil)
	res, err := f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/x"})
	if err != nil {
		t.Fatal(err)
	}
	if other.hits != 0 {
		t.Fatal("redirect was followed: credential could have reached another host")
	}
	if res.StatusCode != 302 || res.Headers["Location"] != other.URL+"/steal" {
		t.Fatalf("status %d headers %v (query must be stripped from Location)", res.StatusCode, res.Headers)
	}
}

func TestHTTPSaveToWorkspace(t *testing.T) {
	payload := bytes.Repeat([]byte{0, 1, 2, 0xff, 0xfe}, 60000) // 300 kB binary
	fail := false
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "boom", 500)
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = w.Write(payload)
	})
	f := newFixture(t, []config.Connection{httpConn(up.URL, nil)}, map[string]string{"DMS_TOKEN": "t"}, nil)

	res, err := f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/doc", SavePath: "out/doc.pdf"})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	if res.SavedPath != "out/doc.pdf" || res.BytesRead != int64(len(payload)) || res.SHA256 != hex.EncodeToString(sum[:]) || res.Body != "" {
		t.Fatalf("unexpected response: %+v", res)
	}
	if !bytes.Equal(readFile(t, filepath.Join(f.ws, "out", "doc.pdf")), payload) {
		t.Fatal("saved content differs")
	}
	if st, _ := os.Stat(filepath.Join(f.ws, "out", "doc.pdf")); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}

	// Existing file needs overwrite.
	_, err = f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/doc", SavePath: "out/doc.pdf"})
	errStatus(t, err, http.StatusForbidden)
	if _, err = f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/doc", SavePath: "out/doc.pdf", Overwrite: true}); err != nil {
		t.Fatal(err)
	}
	// Policy-denied destination.
	_, err = f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/doc", SavePath: ".env"})
	errStatus(t, err, http.StatusForbidden)
	_, err = f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/doc", SavePath: "../escape"})
	errStatus(t, err, http.StatusForbidden)

	// Upstream error: body returned inline, nothing saved.
	fail = true
	res, err = f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/doc", SavePath: "out/err.bin"})
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 500 || !strings.Contains(res.Body, "boom") || res.SavedPath != "" {
		t.Fatalf("error response: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(f.ws, "out", "err.bin")); err == nil {
		t.Fatal("error body must not be saved")
	}
	noTempFiles(t, filepath.Join(f.ws, "out"))
}

func TestHTTPSaveLimits(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("x"), 5000)) })
	f := newFixture(t, []config.Connection{httpConn(up.URL, nil)}, map[string]string{"DMS_TOKEN": "t"},
		func(p *policy.Policy) { p.FS.MaxStreamBytes = 1000 })
	_, err := f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/x", SavePath: "big.bin"})
	errStatus(t, err, http.StatusRequestEntityTooLarge)
	if _, err := os.Stat(filepath.Join(f.ws, "big.bin")); err == nil {
		t.Fatal("oversized download must not be published")
	}
	noTempFiles(t, f.ws)

	// Workspace quota applies as well.
	f2 := newFixture(t, []config.Connection{httpConn(up.URL, nil)}, map[string]string{"DMS_TOKEN": "t"},
		func(p *policy.Policy) { p.FS.MaxWorkspaceBytes = 2000 })
	_, err = f2.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/x", SavePath: "big.bin"})
	errStatus(t, err, http.StatusRequestEntityTooLarge)
	noTempFiles(t, f2.ws)

	// Caller max_bytes lowers the limit.
	f3 := newFixture(t, []config.Connection{httpConn(up.URL, nil)}, map[string]string{"DMS_TOKEN": "t"}, nil)
	_, err = f3.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/x", SavePath: "a.bin", MaxBytes: 100})
	errStatus(t, err, http.StatusRequestEntityTooLarge)
}

func TestHTTPInlineBodies(t *testing.T) {
	mode := "bin"
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if mode == "bin" {
			_, _ = w.Write([]byte{0xff, 0xfe, 0x00})
			return
		}
		_, _ = w.Write(bytes.Repeat([]byte("a"), inlineLimit+10))
	})
	f := newFixture(t, []config.Connection{httpConn(up.URL, nil)}, map[string]string{"DMS_TOKEN": "t"}, nil)
	res, _ := f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/x"})
	if res.Body != "" || !strings.Contains(res.BodyOmitted, "save_path") {
		t.Fatalf("binary body must be omitted: %+v", res)
	}
	mode = "big"
	res, _ = f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/x"})
	if !res.BodyTruncated || len(res.Body) != inlineLimit {
		t.Fatalf("inline body must be capped: truncated=%v len=%d", res.BodyTruncated, len(res.Body))
	}
}

func TestHTTPFailClosedWithoutCredential(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {})
	f := newFixture(t, []config.Connection{httpConn(up.URL, nil)}, map[string]string{"DMS_TOKEN": "t"}, nil)

	// Rotation drops the secret from the file; after a reload the call must fail, not go out unauthenticated.
	writeSecrets(t, f.path, map[string]string{"OTHER": "x"})
	if err := f.store.Reload(); err != nil {
		t.Fatal(err)
	}
	_, err := f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/x"})
	errStatus(t, err, http.StatusServiceUnavailable)
	if up.hits != 0 {
		t.Fatal("request must not reach the upstream without a credential")
	}

	// A credential that would split the header is refused too.
	writeSecrets(t, f.path, map[string]string{"DMS_TOKEN": "a"})
	_ = f.store.Reload()
	f.store.Snapshot() // (no-op: exercise API)
	bad := f.m.conns["dms"]
	if err := applyAuth(httptest.NewRequest("GET", "/", nil), bad, "x\r\nX-Injected: 1"); err == nil {
		t.Fatal("expected header-splitting credential to be refused")
	}
	// Reload picks up a rotated value without restart.
	writeSecrets(t, f.path, map[string]string{"DMS_TOKEN": "rotated"})
	_ = f.store.Reload()
	if _, err := f.m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/x"}); err != nil {
		t.Fatal(err)
	}
	if up.last.Header.Get("Authorization") != "Bearer rotated" {
		t.Fatalf("rotated credential not used: %q", up.last.Header.Get("Authorization"))
	}
}

func TestNewRequiresSecretsAndValidConnections(t *testing.T) {
	store, _ := newEmptyStore(t)
	_, err := New(Options{Connections: []config.Connection{httpConn("https://x.example", nil)}, Secrets: store})
	if err == nil || !strings.Contains(err.Error(), "DMS_TOKEN") {
		t.Fatalf("expected missing secret error, got %v", err)
	}
	_, err = New(Options{Connections: []config.Connection{{Name: "bad name", Type: "http"}}, Secrets: store})
	if err == nil {
		t.Fatal("expected validation error")
	}
}

func TestHTTPOverTLSWithCAFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("secure")) }))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	mk := func(caFile string) *fixture {
		return newFixture(t, []config.Connection{httpConn(srv.URL, func(c *config.Connection) { c.AllowInsecureHTTP = false; c.CAFile = caFile })},
			map[string]string{"DMS_TOKEN": "t"}, nil)
	}
	res, err := mk(ca).m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/"})
	if err != nil || res.Body != "secure" {
		t.Fatalf("TLS with ca_file: %v %+v", err, res)
	}
	// Without the CA the certificate is rejected (no silent skip-verify).
	_, err = mk("").m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/"})
	errStatus(t, err, http.StatusBadGateway)
	// Broken CA files fail closed.
	bad := filepath.Join(dir, "bad.pem")
	_ = os.WriteFile(bad, []byte("not a cert"), 0o600)
	_, err = mk(bad).m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/"})
	errStatus(t, err, http.StatusServiceUnavailable)
	_, err = mk(filepath.Join(dir, "missing.pem")).m.callHTTP(context.Background(), HTTPRequest{Connection: "dms", Path: "/"})
	errStatus(t, err, http.StatusServiceUnavailable)
	_ = tls.VersionTLS12
}

func TestPathHelpers(t *testing.T) {
	cases := []struct {
		pats []string
		p    string
		want bool
	}{
		{nil, "/anything", true},
		{[]string{"/a/*"}, "/a/b", true},
		{[]string{"/a/*"}, "/a/b/c", false},
		{[]string{"/a/*"}, "/a", false},
		{[]string{"/a/**"}, "/a", true},
		{[]string{"/a/**"}, "/a/b/c", true},
		{[]string{"/a/**"}, "/b", false},
		{[]string{"/files/*.pdf"}, "/files/x.pdf", true},
		{[]string{"/files/*.pdf"}, "/files/x.exe", false},
		{[]string{"/x", "/y"}, "/y", true},
		{[]string{"/[bad"}, "/x", false},
	}
	for _, tc := range cases {
		if got := matchPath(tc.pats, tc.p); got != tc.want {
			t.Errorf("matchPath(%v, %q) = %v, want %v", tc.pats, tc.p, got, tc.want)
		}
	}
	if m := effectiveMethods(config.Connection{}); len(m) != 2 || m[0] != "GET" {
		t.Fatalf("default methods: %v", m)
	}
}
