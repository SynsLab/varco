package sandbox_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SynsLab/varco/internal/sandbox"
)

func TestResolveWorkspacePath(t *testing.T) {
	ws := t.TempDir()
	sub := filepath.Join(ws, "sub")
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}

	got, err := sandbox.ResolveWorkspacePath(ws, "")
	if err != nil {
		t.Fatalf("empty rel failed: %v", err)
	}
	realWS, _ := filepath.EvalSymlinks(ws)
	if got != realWS {
		t.Fatalf("expected %s, got %s", realWS, got)
	}

	got, err = sandbox.ResolveWorkspacePath(ws, "sub/file.txt")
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

	// Symlink pointing outside workspace must be rejected.
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(ws, "escape_link")
	if err := os.Symlink(outsideFile, link); err == nil {
		if _, err := sandbox.ResolveWorkspacePath(ws, "escape_link"); err == nil {
			t.Fatal("expected symlink escape to be rejected")
		}
	}
}

func TestNewRunnerAndDirectExecution(t *testing.T) {
	ws := t.TempDir()

	if _, err := sandbox.New("unknown", ws); err == nil {
		t.Fatal("expected error for unknown sandbox driver")
	}

	r, err := sandbox.New("direct", ws)
	if err != nil {
		t.Fatalf("sandbox.New(direct): %v", err)
	}

	// Successful command with env and cwd
	res, err := r.Run(context.Background(), sandbox.ExecRequest{
		Command: "sh",
		Args:    []string{"-c", "echo $VARCO_TEST_ENV; echo err >&2"},
		Cwd:     ".",
		Env:     map[string]string{"VARCO_TEST_ENV": "hello_varco", "BAD=KEY": "ignored"},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "hello_varco") || !strings.Contains(res.Stderr, "err") {
		t.Fatalf("unexpected ExecResult: %+v", res)
	}

	// Non-zero exit code
	res, err = r.Run(context.Background(), sandbox.ExecRequest{
		Command: "sh",
		Args:    []string{"-c", "exit 42"},
	})
	if err != nil {
		t.Fatalf("Run non-zero: %v", err)
	}
	if res.ExitCode != 42 {
		t.Fatalf("expected exit code 42, got %d", res.ExitCode)
	}

	// Timeout handling
	res, err = r.Run(context.Background(), sandbox.ExecRequest{
		Command: "sh",
		Args:    []string{"-c", "sleep 2"},
		Timeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Run timeout: %v", err)
	}
	if !res.TimedOut || res.ExitCode != -1 {
		t.Fatalf("expected TimedOut=true and ExitCode=-1, got %+v", res)
	}

	// Output cap
	res, err = r.Run(context.Background(), sandbox.ExecRequest{
		Command:        "sh",
		Args:           []string{"-c", "printf '0123456789abcdef'"},
		MaxOutputBytes: 8,
	})
	if err != nil {
		t.Fatalf("Run output cap: %v", err)
	}
	if len(res.Stdout) != 8 {
		t.Fatalf("expected stdout capped at 8 bytes, got %d (%q)", len(res.Stdout), res.Stdout)
	}

	// Invalid cwd
	if _, err := r.Run(context.Background(), sandbox.ExecRequest{
		Command: "echo",
		Cwd:     "../outside",
	}); err == nil {
		t.Fatal("expected error for escaping cwd")
	}

	// Non-existent binary
	if _, err := r.Run(context.Background(), sandbox.ExecRequest{
		Command: "varco_definitely_missing_binary_xyz",
	}); err == nil {
		t.Fatal("expected error for missing binary")
	}
}

func TestBwrapDriverConstruction(t *testing.T) {
	ws := t.TempDir()
	// Put a fake "bwrap" script in PATH to test BwrapRunner construction and execution.
	binDir := t.TempDir()
	fakeBwrap := filepath.Join(binDir, "bwrap")
	if err := os.WriteFile(fakeBwrap, []byte("#!/bin/sh\necho bwrap_ok\n"), 0o700); err != nil { //nolint:gosec // fake bwrap script must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	r, err := sandbox.New("bwrap", ws)
	if err != nil {
		t.Fatalf("sandbox.New(bwrap): %v", err)
	}

	res, err := r.Run(context.Background(), sandbox.ExecRequest{
		Command: "echo",
		Args:    []string{"hi"},
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("BwrapRunner.Run: %v", err)
	}
	if !strings.Contains(res.Stdout, "bwrap_ok") {
		t.Fatalf("expected bwrap_ok, got %q", res.Stdout)
	}

	// Invalid cwd on BwrapRunner
	if _, err := r.Run(context.Background(), sandbox.ExecRequest{
		Command: "echo",
		Cwd:     "../outside",
	}); err == nil {
		t.Fatal("expected error for escaping cwd in BwrapRunner")
	}
}

func TestBwrapNetworkIsolation(t *testing.T) {
	ws := t.TempDir()
	binDir := t.TempDir()
	fakeBwrap := filepath.Join(binDir, "bwrap")
	if err := os.WriteFile(fakeBwrap, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o700); err != nil { //nolint:gosec // fake bwrap script must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	// AllowNetwork: false -> --unshare-net present
	isolated, err := sandbox.NewWithOptions("bwrap", ws, sandbox.Options{AllowNetwork: false})
	if err != nil {
		t.Fatalf("NewWithOptions(AllowNetwork: false): %v", err)
	}
	res, err := isolated.Run(context.Background(), sandbox.ExecRequest{Command: "curl"})
	if err != nil {
		t.Fatalf("Run isolated: %v", err)
	}
	if !strings.Contains(res.Stdout, "--unshare-net") {
		t.Fatalf("expected --unshare-net in bwrap args, got:\n%s", res.Stdout)
	}

	// AllowNetwork: true -> --unshare-net absent
	open, err := sandbox.NewWithOptions("bwrap", ws, sandbox.Options{AllowNetwork: true})
	if err != nil {
		t.Fatalf("NewWithOptions(AllowNetwork: true): %v", err)
	}
	res, err = open.Run(context.Background(), sandbox.ExecRequest{Command: "curl"})
	if err != nil {
		t.Fatalf("Run open: %v", err)
	}
	if strings.Contains(res.Stdout, "--unshare-net") {
		t.Fatalf("did not expect --unshare-net when AllowNetwork=true, got:\n%s", res.Stdout)
	}
}

func TestWorkspaceUsage(t *testing.T) {
	ws := t.TempDir()
	if n, err := sandbox.WorkspaceUsage(ws); err != nil || n != 0 {
		t.Fatalf("empty workspace: %d %v", n, err)
	}
	_ = os.MkdirAll(filepath.Join(ws, "a", "b"), 0o750)
	_ = os.WriteFile(filepath.Join(ws, "x"), make([]byte, 10), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "a", "b", "y"), make([]byte, 32), 0o600)
	if n, err := sandbox.WorkspaceUsage(ws); err != nil || n != 42 {
		t.Fatalf("usage = %d, %v; want 42", n, err)
	}
	if _, err := sandbox.WorkspaceUsage(filepath.Join(ws, "missing")); err == nil {
		t.Fatal("expected error for missing workspace")
	}
}
