package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SynsLab/varco/internal/config"
)

func TestDefaultAndValidate(t *testing.T) {
	cfg := config.Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default().Validate() failed: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*config.Config)
		want   string
	}{
		{"invalid mode", func(c *config.Config) { c.Mode = "bogus" }, "invalid mode"},
		{"empty workspace", func(c *config.Config) { c.Workspace = "" }, "workspace cannot be empty"},
		{"empty state_dir", func(c *config.Config) { c.StateDir = "" }, "state_dir cannot be empty"},
		{"invalid sandbox", func(c *config.Config) { c.Sandbox.Driver = "docker" }, "invalid sandbox driver"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := config.Default()
			tc.mutate(&c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "varco.yaml")

	want := config.Default()
	want.Mode = "relay"
	want.Listen = "127.0.0.1:9999"
	want.Workspace = filepath.Join(dir, "ws")
	want.StateDir = filepath.Join(dir, "state")
	want.Policy = filepath.Join(dir, "policy.yaml")
	want.TLS.AutoGen = false
	want.TLS.CertFile = "/tmp/c.crt"
	want.TLS.KeyFile = "/tmp/c.key"
	want.Relay.URL = "ws://relay.local:9443"
	want.Relay.AgentID = "vm-42"
	want.Sandbox.Driver = "bwrap"

	if err := config.Save(path, want); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got.Mode != want.Mode || got.Listen != want.Listen || got.Workspace != want.Workspace ||
		got.StateDir != want.StateDir || got.Policy != want.Policy ||
		got.TLS.AutoGen != want.TLS.AutoGen || got.TLS.CertFile != want.TLS.CertFile || got.TLS.KeyFile != want.TLS.KeyFile ||
		got.Relay.URL != want.Relay.URL || got.Relay.AgentID != want.Relay.AgentID ||
		got.Sandbox.Driver != want.Sandbox.Driver {
		t.Fatalf("loaded config mismatch:\n got: %+v\nwant: %+v", got, want)
	}
}

func TestLoadWithCommentsAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "varco.yaml")
	yamlContent := `
# Global config
mode: local # inline comment
listen: "127.0.0.1:8080"
workspace: /tmp/ws1
state_dir: /tmp/st1
policy_path: /tmp/pol.yaml
invalid line without colon

tls:
  cert_file: /tmp/a.crt
  key_file: /tmp/a.key
  auto_gen: true
`
	if err := os.WriteFile(path, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("VARCO_CONFIG", path)
	t.Setenv("VARCO_MODE", "tunnel")
	t.Setenv("VARCO_LISTEN", "127.0.0.1:7777")
	t.Setenv("VARCO_WORKSPACE", "/tmp/ws2")
	t.Setenv("VARCO_STATE_DIR", "/tmp/st2")
	t.Setenv("VARCO_POLICY_PATH", "/tmp/pol2.yaml")
	t.Setenv("VARCO_RELAY_URL", "ws://r:9443")
	t.Setenv("VARCO_RELAY_AGENT_ID", "agent-env")
	t.Setenv("VARCO_SANDBOX_DRIVER", "direct")
	t.Setenv("VARCO_TLS_CERT", "/tmp/env.crt")
	t.Setenv("VARCO_TLS_KEY", "/tmp/env.key")

	got, err := config.Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Mode != "tunnel" || got.Listen != "127.0.0.1:7777" || got.Workspace != "/tmp/ws2" ||
		got.StateDir != "/tmp/st2" || got.Policy != "/tmp/pol2.yaml" ||
		got.Relay.URL != "ws://r:9443" || got.Relay.AgentID != "agent-env" ||
		got.TLS.CertFile != "/tmp/env.crt" || got.TLS.KeyFile != "/tmp/env.key" {
		t.Fatalf("env overrides not applied: %+v", got)
	}
}

func TestLoadNonExistentAndReadError(t *testing.T) {
	dir := t.TempDir()
	// Non-existent file falls back to defaults cleanly
	cfg, err := config.Load(filepath.Join(dir, "missing.yaml"))
	if err != nil {
		t.Fatalf("expected default config for missing file, got err: %v", err)
	}
	if cfg.Mode != config.DefaultMode {
		t.Fatalf("expected default mode, got %q", cfg.Mode)
	}

	// Passing a directory triggers a non-NotExist read error
	if _, err := config.Load(dir); err == nil {
		t.Fatal("expected read error when config path is a directory")
	}

	// Invalid mode in env triggers Validate error
	t.Setenv("VARCO_MODE", "invalid_mode")
	if _, err := config.Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("expected validation error for invalid VARCO_MODE")
	}
}

func TestSecretsFileConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "varco.yaml")

	cfg := config.Default()
	cfg.SecretsFile = "/etc/varco/secrets.env"
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.SecretsFile != "/etc/varco/secrets.env" {
		t.Fatalf("secrets_file not round-tripped: %q", got.SecretsFile)
	}

	// Not written when unset.
	cfg.SecretsFile = ""
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "secrets_file") {
		t.Fatalf("secrets_file should be omitted when empty:\n%s", raw)
	}

	// Env override.
	t.Setenv("VARCO_SECRETS_FILE", "/run/secrets/varco.env")
	got, err = config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.SecretsFile != "/run/secrets/varco.env" {
		t.Fatalf("env override ignored: %q", got.SecretsFile)
	}
}

func TestTunnelConfigRoundTripAndEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), "varco.yaml")
	cfg := config.Default()
	cfg.Mode = "tunnel"
	cfg.Tunnel.Command = "cloudflared"
	cfg.Tunnel.Args = []string{"tunnel", "--url", "http://127.0.0.1:8443"}
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Tunnel.Command != "cloudflared" || strings.Join(got.Tunnel.Args, "|") != "tunnel|--url|http://127.0.0.1:8443" {
		t.Fatalf("tunnel not round-tripped: %+v", got.Tunnel)
	}

	// Hand-written YAML: unquoted, single-quoted, empty list; and following sections still parse.
	if err := os.WriteFile(path, []byte("mode: tunnel\ntunnel:\n  command: frpc\n  args: [-c, '/etc/frp.ini']\nsandbox:\n  driver: bwrap\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Tunnel.Command != "frpc" || strings.Join(got.Tunnel.Args, "|") != "-c|/etc/frp.ini" || got.Sandbox.Driver != "bwrap" {
		t.Fatalf("unexpected parse: %+v", got)
	}

	if err := os.WriteFile(path, []byte("tunnel:\n  command: x\n  args: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, _ = config.Load(path)
	if len(got.Tunnel.Args) != 0 {
		t.Fatalf("empty list must parse to no args: %v", got.Tunnel.Args)
	}

	t.Setenv("VARCO_TUNNEL_COMMAND", "ngrok")
	got, _ = config.Load(path)
	if got.Tunnel.Command != "ngrok" {
		t.Fatalf("env override ignored: %q", got.Tunnel.Command)
	}
}
