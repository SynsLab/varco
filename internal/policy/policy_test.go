package policy_test

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/SynsLab/varco/internal/policy"
)

func TestDefaultPolicyAndYAML(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(polPath, []byte(policy.DefaultYAML()), 0o600); err != nil {
		t.Fatal(err)
	}

	pol, err := policy.Load(polPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if err := pol.AllowCommand("ls"); err != nil {
		t.Fatalf("expected ls allowed, got %v", err)
	}
	if err := pol.AllowCommand("/usr/bin/rm"); err == nil {
		t.Fatal("expected rm to be denied")
	}
	if err := pol.AllowCommand(""); err == nil {
		t.Fatal("expected empty command to be denied")
	}

	if err := pol.AllowPath("src/main.go"); err != nil {
		t.Fatalf("expected src/main.go allowed, got %v", err)
	}
	for _, denied := range []string{".env", ".git/hooks", ".git/hooks/pre-commit"} {
		if err := pol.AllowPath(denied); err == nil {
			t.Fatalf("expected %q to be denied", denied)
		}
	}
}

func TestPolicyLoadMissingAndCustomRules(t *testing.T) {
	// Empty path or missing file returns Default()
	pol, err := policy.Load("")
	if err != nil || !pol.Exec.DefaultAllow {
		t.Fatalf("Load empty failed: pol=%+v err=%v", pol, err)
	}
	dir := t.TempDir()
	pol, err = policy.Load(filepath.Join(dir, "missing.yaml"))
	if err != nil || len(pol.Exec.DenyCommands) == 0 {
		t.Fatalf("Load missing failed: pol=%+v err=%v", pol, err)
	}

	// Reading a directory returns an error
	if _, err := policy.Load(dir); err == nil {
		t.Fatal("expected error when loading directory as policy")
	}

	custom := `
# Custom strict policy
exec:
  default_allow: false
  allow_commands:
    - echo
    - git
  deny_commands:
    - git
  max_timeout_sec: 45
  max_output_bytes: 2048

fs:
  allow_paths:
    - src
  deny_paths:
    - src/secret
  max_file_bytes: 4096
`
	customPath := filepath.Join(dir, "custom.yaml")
	if err := os.WriteFile(customPath, []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}

	p, err := policy.Load(customPath)
	if err != nil {
		t.Fatalf("Load custom: %v", err)
	}
	if p.Exec.MaxTimeoutSec != 45 || p.Exec.MaxOutputBytes != 2048 || p.FS.MaxFileBytes != 4096 {
		t.Fatalf("unexpected numeric limits: %+v", p)
	}

	// echo is in allow_commands
	if err := p.AllowCommand("echo"); err != nil {
		t.Fatalf("expected echo allowed: %v", err)
	}
	// deny_commands takes precedence over allow_commands
	if err := p.AllowCommand("git"); err == nil {
		t.Fatal("expected git denied by precedence")
	}
	// python is not in allow_commands
	if err := p.AllowCommand("python3"); err == nil {
		t.Fatal("expected python3 denied")
	}

	// default_allow=false with empty allow_commands
	p.Exec.AllowCommands = nil
	if err := p.AllowCommand("echo"); err == nil {
		t.Fatal("expected echo denied when default_allow=false and allow_commands empty")
	}

	// Path allow/deny
	if err := p.AllowPath("src/app.go"); err != nil {
		t.Fatalf("expected src/app.go allowed: %v", err)
	}
	if err := p.AllowPath("src/secret/key.txt"); err == nil {
		t.Fatal("expected src/secret/key.txt denied")
	}
	if err := p.AllowPath("README.md"); err == nil {
		t.Fatal("expected README.md outside allow_paths")
	}

	// Empty allow_paths permits non-denied paths
	p.FS.AllowPaths = nil
	if err := p.AllowPath("README.md"); err != nil {
		t.Fatalf("expected README.md allowed when allow_paths empty: %v", err)
	}
}

func TestNetworkPolicy(t *testing.T) {
	// Default policy allows outbound public URLs and blocks private IPs
	def := policy.Default()
	if !def.Network.Enabled || !def.Network.BlockPrivateIPs {
		t.Fatalf("unexpected default network policy: %+v", def.Network)
	}
	if _, err := def.AllowURL("https://api.github.com/repos"); err != nil {
		t.Fatalf("expected public HTTPS URL allowed by default, got %v", err)
	}
	for _, bad := range []string{
		"ftp://example.com/file",
		"file:///etc/passwd",
		"http://",
		"http://127.0.0.1:8080/health",
		"http://10.0.0.1/internal",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]:8080/",
	} {
		if _, err := def.AllowURL(bad); err == nil {
			t.Fatalf("expected %q to be denied by default policy", bad)
		}
	}

	// Custom network policy parsed from YAML
	dir := t.TempDir()
	polPath := filepath.Join(dir, "net_policy.yaml")
	yamlContent := `
network:
  enabled: true
  allow_domains:
    - "*.github.com"
    - example.org
  deny_domains:
    - gist.github.com
    - evil.com
  block_private_ips: false
  max_response_bytes: 1024
  max_timeout_sec: 12
`
	if err := os.WriteFile(polPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	p, err := policy.Load(polPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !p.Network.Enabled || p.Network.BlockPrivateIPs || p.Network.MaxResponseBytes != 1024 || p.Network.MaxTimeoutSec != 12 {
		t.Fatalf("unexpected parsed network policy: %+v", p.Network)
	}

	// Allowed wildcard & subdomain
	for _, okURL := range []string{"https://api.github.com/users", "https://github.com", "https://sub.example.org/data"} {
		if _, err := p.AllowURL(okURL); err != nil {
			t.Fatalf("expected %q allowed, got %v", okURL, err)
		}
	}
	// Denied takes precedence over allow_domains; unlisted domains rejected
	for _, badURL := range []string{"https://gist.github.com/abc", "https://evil.com", "https://google.com"} {
		if _, err := p.AllowURL(badURL); err == nil {
			t.Fatalf("expected %q denied", badURL)
		}
	}

	// Disabled network blocks everything
	p.Network.Enabled = false
	if _, err := p.AllowURL("https://api.github.com"); err == nil {
		t.Fatal("expected error when network.enabled is false")
	}
}

func TestIsPrivateOrReservedIP(t *testing.T) {
	privateIPs := []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "::1", "fc00::1", "0.0.0.0"}
	for _, s := range privateIPs {
		if !policy.IsPrivateOrReservedIP(net.ParseIP(s)) {
			t.Fatalf("expected %s to be treated as private/reserved", s)
		}
	}
	if !policy.IsPrivateOrReservedIP(nil) {
		t.Fatal("expected nil IP to be treated as private/reserved")
	}
	publicIPs := []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"}
	for _, s := range publicIPs {
		if policy.IsPrivateOrReservedIP(net.ParseIP(s)) {
			t.Fatalf("expected %s to be public", s)
		}
	}
}
