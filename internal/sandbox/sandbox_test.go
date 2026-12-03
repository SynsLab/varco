package sandbox_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/SynsLab/varco/internal/sandbox"
)

func TestResolveWorkspacePath(t *testing.T) {
	ws := t.TempDir()
	sub := filepath.Join(ws, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	got, err := sandbox.ResolveWorkspacePath(ws, "sub/file.txt")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if filepath.Base(got) != "file.txt" {
		t.Fatalf("unexpected resolved path: %s", got)
	}

	for _, bad := range []string{"../etc/passwd", "/etc/passwd", "sub/../../outside"} {
		if _, err := sandbox.ResolveWorkspacePath(ws, bad); err == nil {
			t.Fatalf("expected traversal error for %q", bad)
		}
	}
}
