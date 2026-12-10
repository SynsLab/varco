package connmod

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SynsLab/varco/internal/config"
	"github.com/SynsLab/varco/internal/policy"
)

// fakeConnectorPy is a scriptable stand-in for a real connector. The behavior is chosen by the
// query text: "mode:arg|pidfile". It speaks the JSON-lines protocol (and breaks it on demand).
const fakeConnectorPy = `
import base64, json, os, random, sys, time

req_raw = sys.stdin.read()
req = json.loads(req_raw)
q, _, pidfile = req["query"].partition("|")
mode, _, arg = q.partition(":")
if pidfile:
    open(pidfile, "w").write(str(os.getpid()))

def out(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()

if mode == "echo":
    out({"columns": ["env", "cwd", "req"]})
    out({"row": [json.dumps(dict(os.environ)), os.getcwd(), req_raw]})
    out({"done": True})
elif mode == "rows":
    n, _, w = arg.partition(":")
    out({"columns": ["i", "payload"]})
    for i in range(int(n)):
        out({"row": [i, "x" * int(w or 10)]})
    out({"done": True})
elif mode == "crash":
    out({"columns": ["i"]})
    for i in range(int(arg)):
        out({"row": [i]})
    sys.stderr.write("fatal: could not connect with password " + os.environ.get("DB_PASS", "") + "\n")
    sys.exit(3)
elif mode == "garbage":
    sys.stdout.write("this is not json\n"); sys.stdout.flush()
elif mode == "nodone":
    out({"columns": ["i"]}); out({"row": [1]})
elif mode == "badrow":
    out({"columns": ["a", "b"]}); out({"row": [1]})
elif mode == "nocols":
    out({"row": [1]})
elif mode == "unknown":
    out({"columns": ["a"]}); out({"surprise": True})
elif mode == "err":
    kind, _, msg = arg.partition(":")
    out({"error": msg.replace("@PASS@", os.environ.get("DB_PASS", "")), "kind": kind})
    sys.exit(1)
elif mode == "hang":
    time.sleep(120)
elif mode == "flood":
    out({"columns": ["i"]})
    i = 0
    try:
        while True:
            out({"row": [i]}); i += 1
    except BrokenPipeError:
        pass
elif mode == "slow":
    out({"columns": ["i"]})
    for i in range(int(arg)):
        time.sleep(0.05); out({"row": [i]})
    out({"done": True})
elif mode == "blob":
    data = random.Random(int(arg.split(":")[1]) if ":" in arg else 1).randbytes(int(arg.split(":")[0]))
    out({"columns": ["content"]}); out({"row": [{"$b64": base64.b64encode(data).decode()}]}); out({"done": True})
elif mode == "types":
    out({"columns": ["i", "big", "f", "b", "n", "nested", "u", "bytes"]})
    out({"row": [1, 4611686018427387905, 2.5, True, None, {"a": [1, 2]}, "héllo \U0001F4C4 \"q\", \n x", {"$b64": "AP8="}]})
    out({"done": True})
elif mode == "huge":
    out({"columns": ["s"]})
    chunk = "y" * 1000000
    out({"row": [chunk * int(arg)]})
    out({"done": True})
elif mode == "stderrnoise":
    sys.stderr.write("warning " * 100000)
    out({"columns": ["i"]}); out({"row": [1]}); out({"done": True})
else:
    out({"error": "unknown mode " + mode, "kind": "query"}); sys.exit(1)
`

func python3(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	return p
}

// writeFakeConnector installs the scriptable connector outside any workspace.
func writeFakeConnector(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "connector.py")
	if err := os.WriteFile(path, []byte(fakeConnectorPy), 0o700); err != nil { //nolint:gosec // test connector must be executable
		t.Fatal(err)
	}
	return path
}

func cmdConn(t *testing.T, mutate func(*config.Connection)) config.Connection {
	t.Helper()
	c := config.Connection{
		Name: "legacy", Type: "sql_command", Command: python3(t), Args: []string{"-I", writeFakeConnector(t)},
		Secrets: []string{"DB_PASS"}, MaxRows: 100000, StatementTimeoutSec: 5, TimeoutSec: 20,
	}
	if mutate != nil {
		mutate(&c)
	}
	return c
}

func cmdFixture(t *testing.T, cmutate func(*config.Connection), pmutate func(*policy.Policy)) *fixture {
	t.Helper()
	return newFixture(t, []config.Connection{cmdConn(t, cmutate)}, map[string]string{"DB_PASS": "Sup3r-S3cret-pw"}, pmutate)
}

// waitGone polls until the process no longer exists.
func waitGone(t *testing.T, pidfile string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var pid int
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(pidfile); err == nil {
			if p, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				pid = p
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatalf("connector never wrote its pid to %s", pidfile)
	}
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err == syscall.ESRCH {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("connector process %d is still alive after the call returned", pid)
}
