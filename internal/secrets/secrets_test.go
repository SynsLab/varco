package secrets_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SynsLab/varco/internal/secrets"
)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secrets.env")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	got, err := secrets.Load("")
	if err != nil || got != nil {
		t.Fatalf("empty path: got %v, %v", got, err)
	}

	p := writeFile(t, "# comment\n\nDB_PASSWORD=s3cret-pw\nexport API_TOKEN=\"tok en\"\nSINGLE='abc'\nEMPTY=\nURL=postgres://u:p@h/db?x=a=b\n")
	got, err = secrets.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"DB_PASSWORD": "s3cret-pw",
		"API_TOKEN":   "tok en",
		"SINGLE":      "abc",
		"EMPTY":       "",
		"URL":         "postgres://u:p@h/db?x=a=b",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: want %q got %q", k, v, got[k])
		}
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := secrets.Load(filepath.Join(t.TempDir(), "missing.env")); err == nil {
		t.Fatal("expected error for missing file")
	}
	for _, bad := range []string{"NOEQUALS\n", "1BAD=x\n", "BAD KEY=x\n", "=x\n"} {
		_, err := secrets.Load(writeFile(t, bad))
		if err == nil || !strings.Contains(err.Error(), "line 1") {
			t.Fatalf("expected line error for %q, got %v", bad, err)
		}
	}
}

func TestRedact(t *testing.T) {
	s := map[string]string{
		"DB_PASSWORD": "hunter2hunter2",
		"SHORT":       "abc",
		"TOKEN":       "hunter2",
	}
	in := "pw=hunter2hunter2 tok=hunter2 short=abc"
	got := secrets.Redact(in, s)
	want := "pw=[REDACTED:DB_PASSWORD] tok=[REDACTED:TOKEN] short=abc"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if secrets.Redact("", s) != "" || secrets.Redact("x", nil) != "x" {
		t.Fatal("unexpected redact of empty input / nil secrets")
	}
}
