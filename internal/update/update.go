// Package update implements `varco update`: download a release binary, verify it against the
// release checksums.txt and atomically replace the running executable.
package update

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// DefaultRepo is the GitHub repository releases are fetched from.
const DefaultRepo = "SynsLab/varco"

// Options controls an update.
type Options struct {
	Repo    string // owner/name (default DefaultRepo)
	Version string // "latest" (default), "edge" or a tag such as v1.2.3
	Host    string // https://github.com (overridable for tests / mirrors)
	Target  string // executable to replace (default: the running binary)
	Binary  string // release asset prefix (default "varco")
	GOOS    string
	GOARCH  string
	Client  *http.Client
}

func (o *Options) defaults() error {
	if o.Repo == "" {
		o.Repo = DefaultRepo
	}
	if o.Version == "" {
		o.Version = "latest"
	}
	if o.Host == "" {
		o.Host = "https://github.com"
	}
	if o.Binary == "" {
		o.Binary = "varco"
	}
	if o.GOOS == "" {
		o.GOOS = runtime.GOOS
	}
	if o.GOARCH == "" {
		o.GOARCH = runtime.GOARCH
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 5 * time.Minute}
	}
	if o.Target == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		o.Target = exe
	}
	return nil
}

func (o *Options) baseURL() string {
	switch o.Version {
	case "latest":
		return fmt.Sprintf("%s/%s/releases/latest/download", o.Host, o.Repo)
	default:
		return fmt.Sprintf("%s/%s/releases/download/%s", o.Host, o.Repo, url.PathEscape(o.Version))
	}
}

// LatestTag resolves the newest stable release tag (via the /releases/latest redirect).
func LatestTag(ctx context.Context, o Options) (string, error) {
	if err := o.defaults(); err != nil {
		return "", err
	}
	c := *o.Client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, fmt.Sprintf("%s/%s/releases/latest", o.Host, o.Repo), nil)
	if err != nil {
		return "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("cannot resolve latest release (HTTP %d)", resp.StatusCode)
	}
	return path.Base(loc), nil
}

// Result describes a completed update.
type Result struct {
	Target string
	URL    string
	SHA256 string
}

// Run downloads, verifies and installs the requested version.
func Run(ctx context.Context, o Options) (Result, error) {
	if err := o.defaults(); err != nil {
		return Result{}, err
	}
	if o.GOOS != "linux" && o.GOOS != "darwin" {
		return Result{}, fmt.Errorf("unsupported OS %q", o.GOOS)
	}
	asset := fmt.Sprintf("%s_%s_%s", o.Binary, o.GOOS, o.GOARCH)
	base := o.baseURL()

	sums, err := fetchSmall(ctx, o.Client, base+"/checksums.txt")
	if err != nil {
		return Result{}, fmt.Errorf("download checksums: %w", err)
	}
	want := checksumFor(string(sums), asset)
	if want == "" {
		return Result{}, fmt.Errorf("no checksum for %s in checksums.txt", asset)
	}

	dir := filepath.Dir(o.Target)
	tmp, err := os.CreateTemp(dir, ".varco-update-*")
	if err != nil {
		return Result{}, fmt.Errorf("cannot write next to %s (run as the file owner or with sudo): %w", o.Target, err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(tmpName) }

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+asset, nil)
	if err != nil {
		cleanup()
		return Result{}, err
	}
	resp, err := o.Client.Do(req)
	if err != nil {
		cleanup()
		return Result{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		cleanup()
		return Result{}, fmt.Errorf("download %s: HTTP %d", base+"/"+asset, resp.StatusCode)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), resp.Body); err != nil {
		cleanup()
		return Result{}, fmt.Errorf("download: %w", err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		cleanup()
		return Result{}, fmt.Errorf("checksum mismatch for %s: expected %s, got %s", asset, want, got)
	}
	if err := tmp.Chmod(0o755); err != nil {
		cleanup()
		return Result{}, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return Result{}, err
	}
	// rename over a running binary is safe on Linux/macOS: the old inode stays alive until exit.
	if err := os.Rename(tmpName, o.Target); err != nil {
		_ = os.Remove(tmpName)
		return Result{}, err
	}
	return Result{Target: o.Target, URL: base + "/" + asset, SHA256: got}, nil
}

func fetchSmall(ctx context.Context, c *http.Client, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, u)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func checksumFor(sums, asset string) string {
	sc := bufio.NewScanner(strings.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == asset {
			return strings.ToLower(f[0])
		}
	}
	return ""
}
