package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func release(t *testing.T, payload []byte, sumOverride string) *httptest.Server {
	t.Helper()
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])
	if sumOverride != "" {
		hexSum = sumOverride
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/o/r/releases/download/v9.9.9/checksums.txt", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "%s  varco_linux_amd64\n%s  varco_linux_arm64\n", hexSum, strings.Repeat("0", 64))
	})
	mux.HandleFunc("/o/r/releases/download/v9.9.9/varco_linux_amd64", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(payload) })
	mux.HandleFunc("/o/r/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/o/r/releases/tag/v9.9.9", http.StatusFound)
	})
	return httptest.NewServer(mux)
}

func target(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "varco")
	if err := os.WriteFile(p, []byte("OLD"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUpdateReplacesBinaryAfterChecksum(t *testing.T) {
	srv := release(t, []byte("NEW-BINARY"), "")
	defer srv.Close()
	tg := target(t)
	res, err := Run(context.Background(), Options{Repo: "o/r", Version: "v9.9.9", Host: srv.URL, Target: tg, GOOS: "linux", GOARCH: "amd64"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(tg)
	st, _ := os.Stat(tg)
	if string(b) != "NEW-BINARY" || st.Mode().Perm() != 0o755 || res.SHA256 == "" {
		t.Fatalf("not replaced correctly: %q %v", b, st.Mode())
	}
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(tg), ".varco-update-*")); len(m) != 0 {
		t.Fatalf("temp files left: %v", m)
	}
}

func TestUpdateRefusesChecksumMismatchAndKeepsOldBinary(t *testing.T) {
	srv := release(t, []byte("TAMPERED"), strings.Repeat("a", 64))
	defer srv.Close()
	tg := target(t)
	_, err := Run(context.Background(), Options{Repo: "o/r", Version: "v9.9.9", Host: srv.URL, Target: tg, GOOS: "linux", GOARCH: "amd64"})
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected mismatch, got %v", err)
	}
	if b, _ := os.ReadFile(tg); string(b) != "OLD" {
		t.Fatal("binary was replaced despite bad checksum")
	}
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(tg), ".varco-update-*")); len(m) != 0 {
		t.Fatalf("temp files left: %v", m)
	}
}

func TestUpdateErrors(t *testing.T) {
	srv := release(t, []byte("x"), "")
	defer srv.Close()
	tg := target(t)
	ctx := context.Background()
	if _, err := Run(ctx, Options{Repo: "o/r", Version: "v1.0.0", Host: srv.URL, Target: tg, GOOS: "linux", GOARCH: "amd64"}); err == nil {
		t.Fatal("unknown version must fail")
	}
	if _, err := Run(ctx, Options{Repo: "o/r", Version: "v9.9.9", Host: srv.URL, Target: tg, GOOS: "linux", GOARCH: "riscv"}); err == nil {
		t.Fatal("missing asset checksum must fail")
	}
	if _, err := Run(ctx, Options{Repo: "o/r", Version: "v9.9.9", Host: srv.URL, Target: tg, GOOS: "windows", GOARCH: "amd64"}); err == nil {
		t.Fatal("unsupported OS must fail")
	}
	if _, err := Run(ctx, Options{Repo: "o/r", Version: "v9.9.9", Host: srv.URL, Target: "/nonexistent-dir/varco", GOOS: "linux", GOARCH: "amd64"}); err == nil {
		t.Fatal("unwritable target must fail")
	}
}

func TestLatestTag(t *testing.T) {
	srv := release(t, []byte("x"), "")
	defer srv.Close()
	tag, err := LatestTag(context.Background(), Options{Repo: "o/r", Host: srv.URL})
	if err != nil || tag != "v9.9.9" {
		t.Fatalf("got %q %v", tag, err)
	}
	if _, err := LatestTag(context.Background(), Options{Repo: "o/none", Host: srv.URL}); err == nil {
		t.Fatal("expected error")
	}
}

func TestChecksumFor(t *testing.T) {
	if got := checksumFor("ABC  *varco_linux_amd64\n", "varco_linux_amd64"); got != "abc" {
		t.Fatalf("got %q", got)
	}
}
