package sandbox

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func hasTriple(args []string, flag, src, dst string) bool {
	for i := 0; i+2 < len(args); i++ {
		if args[i] == flag && args[i+1] == src && args[i+2] == dst {
			return true
		}
	}
	return false
}

func TestBwrapArgsExposeNetworkAndTLSFilesButNotVarcoConfig(t *testing.T) {
	ws := t.TempDir()
	r := &BwrapRunner{workspace: ws}
	args := r.buildArgs("/workspace/sub", ExecRequest{Command: "python3", Args: []string{"-V"}})

	for _, f := range []string{"/etc/resolv.conf", "/etc/hosts", "/etc/ssl", "/etc/odbcinst.ini", "/etc/freetds"} {
		if !hasTriple(args, "--ro-bind-try", f, f) {
			t.Errorf("expected read-only bind of %s", f)
		}
	}
	// Never expose all of /etc (it would leak /etc/varco: config, secrets file).
	for _, a := range args {
		if a == "/etc" || strings.HasPrefix(a, "/etc/varco") {
			t.Fatalf("sandbox must not expose %q", a)
		}
	}
	if !hasTriple(args, "--bind", ws, "/workspace") {
		t.Error("workspace not bound at /workspace")
	}
	if i := slices.Index(args, "--chdir"); i < 0 || args[i+1] != "/workspace/sub" {
		t.Errorf("chdir not honoring cwd: %v", args)
	}
	if slices.Contains(args, "--unshare-net") {
		t.Error("network must stay shared when unshareNet is false")
	}
	if n := len(args); args[n-2] != "python3" || args[n-1] != "-V" {
		t.Errorf("command not appended last: %v", args)
	}
}

func TestBwrapArgsUnshareNet(t *testing.T) {
	r := &BwrapRunner{workspace: t.TempDir(), unshareNet: true}
	if !slices.Contains(r.buildArgs("/workspace", ExecRequest{Command: "true"}), "--unshare-net") {
		t.Fatal("expected --unshare-net")
	}
}

func TestBwrapSandboxCwd(t *testing.T) {
	ws := t.TempDir()
	realWS, _ := filepath.EvalSymlinks(ws)
	if err := os.MkdirAll(filepath.Join(realWS, "a", "b"), 0o750); err != nil {
		t.Fatal(err)
	}
	r := &BwrapRunner{workspace: ws}

	for _, tc := range []struct{ host, want string }{
		{realWS, "/workspace"},
		{filepath.Join(realWS, "a", "b"), "/workspace/a/b"},
	} {
		got, err := r.sandboxCwd(tc.host)
		if err != nil || got != tc.want {
			t.Fatalf("sandboxCwd(%s) = %q, %v; want %q", tc.host, got, err, tc.want)
		}
	}
	if _, err := r.sandboxCwd(filepath.Dir(realWS)); err == nil {
		t.Fatal("expected error for cwd outside workspace")
	}
}

func TestSanitizedEnvHomeAndPwd(t *testing.T) {
	env := sanitizedEnv("/workspace", "/workspace/sub", map[string]string{"X": "1", "A=B": "no"})
	for _, want := range []string{"HOME=/workspace", "PWD=/workspace/sub", "X=1"} {
		if !slices.Contains(env, want) {
			t.Errorf("missing %s in %v", want, env)
		}
	}
	if slices.Contains(env, "A=B=no") {
		t.Error("invalid key must be dropped")
	}
}
