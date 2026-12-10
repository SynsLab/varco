// Package sandbox runs commands directly or inside bubblewrap and resolves workspace paths.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ExecRequest describes a bounded command execution inside the workspace.
type ExecRequest struct {
	Command        string
	Args           []string
	Cwd            string // workspace-relative
	Env            map[string]string
	Timeout        time.Duration
	MaxOutputBytes int
}

// ExecResult holds the outcome of a sandboxed command execution.
type ExecResult struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMs int64  `json:"duration_ms"`
	TimedOut   bool   `json:"timed_out"`
}

// Options configures sandbox runner behavior.
type Options struct {
	AllowNetwork bool
}

// Runner executes commands inside an OS-confined workspace.
type Runner interface {
	Run(ctx context.Context, req ExecRequest) (ExecResult, error)
}

// New returns a Runner for the configured driver ("direct" or "bwrap") with network enabled.
func New(driver, workspace string) (Runner, error) {
	return NewWithOptions(driver, workspace, Options{AllowNetwork: true})
}

// NewWithOptions returns a Runner for the configured driver with explicit sandbox options.
func NewWithOptions(driver, workspace string, opts Options) (Runner, error) {
	absWS, err := filepath.Abs(workspace)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace: %w", err)
	}
	switch driver {
	case "", "direct":
		return &DirectRunner{workspace: absWS}, nil
	case "bwrap":
		if _, err := exec.LookPath("bwrap"); err != nil {
			return nil, fmt.Errorf("bwrap driver selected but 'bwrap' binary not found: %w", err)
		}
		return &BwrapRunner{workspace: absWS, unshareNet: !opts.AllowNetwork}, nil
	default:
		return nil, fmt.Errorf("unknown sandbox driver %q", driver)
	}
}

// ResolveWorkspacePath resolves a workspace-relative path and prevents traversal or symlink escape.
func ResolveWorkspacePath(workspace, rel string) (string, error) {
	absWS, err := filepath.Abs(workspace)
	if err != nil {
		return "", fmt.Errorf("resolve workspace: %w", err)
	}
	realWS, err := filepath.EvalSymlinks(absWS)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			realWS = absWS
		} else {
			return "", fmt.Errorf("eval workspace symlinks: %w", err)
		}
	}

	if rel == "" {
		rel = "."
	}
	if filepath.IsAbs(rel) {
		return "", errors.New("absolute paths are not allowed")
	}

	candidate := filepath.Clean(filepath.Join(realWS, rel))
	if candidate != realWS && !strings.HasPrefix(candidate, realWS+string(filepath.Separator)) {
		return "", errors.New("path escapes workspace")
	}

	// If target exists, verify its real path does not escape via symlink.
	if resolved, err := filepath.EvalSymlinks(candidate); err == nil {
		if resolved != realWS && !strings.HasPrefix(resolved, realWS+string(filepath.Separator)) {
			return "", errors.New("symlink escapes workspace")
		}
		return resolved, nil
	}
	return candidate, nil
}

// DirectRunner executes commands directly as the confined daemon user inside workspace.
type DirectRunner struct {
	workspace string
}

func (r *DirectRunner) Run(ctx context.Context, req ExecRequest) (ExecResult, error) {
	workDir, err := ResolveWorkspacePath(r.workspace, req.Cwd)
	if err != nil {
		return ExecResult{}, err
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(runCtx, req.Command, req.Args...)
	cmd.Dir = workDir
	home, err := ResolveWorkspacePath(r.workspace, "")
	if err != nil {
		return ExecResult{}, err
	}
	cmd.Env = sanitizedEnv(home, workDir, req.Env)

	return runAndCapture(runCtx, cmd, req.MaxOutputBytes)
}

// BwrapRunner isolates each command in a bubblewrap mount/PID namespace.
type BwrapRunner struct {
	workspace  string
	unshareNet bool
}

func (r *BwrapRunner) Run(ctx context.Context, req ExecRequest) (ExecResult, error) {
	workDir, err := ResolveWorkspacePath(r.workspace, req.Cwd)
	if err != nil {
		return ExecResult{}, err
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	sandboxCwd, err := r.sandboxCwd(workDir)
	if err != nil {
		return ExecResult{}, err
	}
	bwrapArgs := r.buildArgs(sandboxCwd, req)

	cmd := exec.CommandContext(runCtx, "bwrap", bwrapArgs...)
	cmd.Env = sanitizedEnv(sandboxWorkspace, sandboxCwd, req.Env)

	return runAndCapture(runCtx, cmd, req.MaxOutputBytes)
}

// sandboxWorkspace is where the workspace is mounted inside the bwrap namespace.
const sandboxWorkspace = "/workspace"

// bwrapEtcFiles lists the host /etc entries exposed read-only inside the sandbox.
// They give commands working DNS, TLS trust, user lookups and common database
// driver configuration (ODBC, FreeTDS) without exposing /etc/varco or other secrets.
var bwrapEtcFiles = []string{
	"/etc/resolv.conf",
	"/etc/hosts",
	"/etc/nsswitch.conf",
	"/etc/host.conf",
	"/etc/gai.conf",
	"/etc/localtime",
	"/etc/passwd",
	"/etc/group",
	"/etc/ld.so.cache",
	"/etc/alternatives",
	"/etc/ssl",
	"/etc/ca-certificates",
	"/etc/pki",
	"/etc/odbcinst.ini",
	"/etc/odbc.ini",
	"/etc/freetds",
}

// sandboxCwd maps a resolved host working directory to its path inside the sandbox.
func (r *BwrapRunner) sandboxCwd(workDir string) (string, error) {
	realWS, err := filepath.EvalSymlinks(r.workspace)
	if err != nil {
		realWS = r.workspace
	}
	rel, err := filepath.Rel(realWS, workDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("path escapes workspace")
	}
	if rel == "." {
		return sandboxWorkspace, nil
	}
	return sandboxWorkspace + "/" + filepath.ToSlash(rel), nil
}

func (r *BwrapRunner) buildArgs(sandboxCwd string, req ExecRequest) []string {
	args := []string{
		"--ro-bind", "/usr", "/usr",
		"--ro-bind", "/bin", "/bin",
		"--ro-bind-try", "/sbin", "/sbin",
		"--ro-bind-try", "/lib", "/lib",
		"--ro-bind-try", "/lib64", "/lib64",
	}
	for _, f := range bwrapEtcFiles {
		args = append(args, "--ro-bind-try", f, f)
	}
	args = append(args,
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--bind", r.workspace, sandboxWorkspace,
		"--chdir", sandboxCwd,
		"--unshare-pid",
		"--die-with-parent",
	)
	if r.unshareNet {
		args = append(args, "--unshare-net")
	}
	args = append(args, req.Command)
	return append(args, req.Args...)
}

func sanitizedEnv(home, pwd string, extra map[string]string) []string {
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + home,
		"PWD=" + pwd,
		"LANG=C.UTF-8",
	}
	for k, v := range extra {
		if k == "" || strings.ContainsRune(k, '=') {
			continue
		}
		env = append(env, k+"="+v)
	}
	return env
}

func runAndCapture(ctx context.Context, cmd *exec.Cmd, maxBytes int) (ExecResult, error) {
	if maxBytes <= 0 {
		maxBytes = 1024 * 1024
	}
	stdout := &limitedBuffer{max: maxBytes}
	stderr := &limitedBuffer{max: maxBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	start := time.Now()
	err := cmd.Run()
	dur := time.Since(start).Milliseconds()

	res := ExecResult{
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		DurationMs: dur,
	}

	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		res.ExitCode = -1
		return res, nil
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		return res, err
	}
	return res, nil
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	remain := b.max - b.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			b.buf.Write(p[:remain])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}

// WorkspaceUsage returns the total size in bytes of regular files under workspace.
func WorkspaceUsage(workspace string) (int64, error) {
	var used int64
	err := filepath.WalkDir(workspace, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			if info, err := d.Info(); err == nil {
				used += info.Size()
			}
		}
		return nil
	})
	return used, err
}
