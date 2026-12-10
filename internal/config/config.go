// Package config loads, validates and writes varco configuration.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultConfigPath = "/etc/varco/varco.yaml"
	DefaultPolicyPath = "/etc/varco/policy.yaml"
	DefaultStateDir   = "/var/lib/varco"
	DefaultWorkspace  = "/var/lib/varco/workspace"
	DefaultListen     = "0.0.0.0:8443"
	DefaultMode       = "expose"
)

// Config holds runtime configuration for the varco daemon.
type Config struct {
	Mode      string `yaml:"mode" json:"mode"`
	Listen    string `yaml:"listen" json:"listen"`
	Workspace string `yaml:"workspace" json:"workspace"`
	StateDir  string `yaml:"state_dir" json:"state_dir"`
	Policy    string `yaml:"policy_path" json:"policy_path"`
	// SecretsFile is an optional dotenv-style file whose KEY=VALUE pairs are injected
	// into every exec call and masked in output (see internal/secrets).
	SecretsFile string        `yaml:"secrets_file" json:"secrets_file"`
	TLS         TLSConfig     `yaml:"tls" json:"tls"`
	Relay       RelayConfig   `yaml:"relay" json:"relay"`
	Tunnel      TunnelConfig  `yaml:"tunnel" json:"tunnel"`
	Sandbox     SandboxConfig `yaml:"sandbox" json:"sandbox"`
	// Connections are named gateways (HTTP APIs, SQL databases) whose credentials only varco holds.
	Connections []Connection `yaml:"connections" json:"connections,omitempty"`
}

type TLSConfig struct {
	CertFile string `yaml:"cert_file" json:"cert_file"`
	KeyFile  string `yaml:"key_file" json:"key_file"`
	AutoGen  bool   `yaml:"auto_gen" json:"auto_gen"`
}

type RelayConfig struct {
	URL     string `yaml:"url" json:"url"`
	AgentID string `yaml:"agent_id" json:"agent_id"`
}

type TunnelConfig struct {
	Command string   `yaml:"command" json:"command"`
	Args    []string `yaml:"args" json:"args"`
}

type SandboxConfig struct {
	Driver string `yaml:"driver" json:"driver"` // "direct" or "bwrap"
}

// Default returns a Config populated with safe defaults.
func Default() Config {
	return Config{
		Mode:      DefaultMode,
		Listen:    DefaultListen,
		Workspace: DefaultWorkspace,
		StateDir:  DefaultStateDir,
		Policy:    DefaultPolicyPath,
		TLS: TLSConfig{
			CertFile: "/etc/varco/tls.crt",
			KeyFile:  "/etc/varco/tls.key",
			AutoGen:  true,
		},
		Sandbox: SandboxConfig{
			Driver: "direct",
		},
	}
}

// Load reads a simple key: value YAML-compatible config file and applies VARCO_* env overrides.
// Uses a zero-dependency parser for flat/nested config so varco builds cleanly offline.
func Load(path string) (Config, error) {
	cfg := Default()
	if path == "" {
		if envPath := os.Getenv("VARCO_CONFIG"); envPath != "" {
			path = envPath
		} else {
			path = DefaultConfigPath
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return cfg, fmt.Errorf("read config %s: %w", path, err)
		}
	} else {
		parseSimpleYAML(string(data), &cfg)
	}

	applyEnv(&cfg)
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Save writes Config to disk in clean YAML format.
func Save(path string, cfg Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	secretsLine := ""
	if cfg.SecretsFile != "" {
		secretsLine = "secrets_file: " + cfg.SecretsFile + "\n"
	}
	tunnelBlock := ""
	if cfg.Tunnel.Command != "" {
		tunnelBlock = "tunnel:\n  command: " + cfg.Tunnel.Command + "\n"
		if len(cfg.Tunnel.Args) > 0 {
			tunnelBlock += "  args: " + formatInlineList(cfg.Tunnel.Args) + "\n"
		}
	}
	content := fmt.Sprintf(`mode: %s
listen: %s
workspace: %s
state_dir: %s
policy_path: %s
tls:
  cert_file: %s
  key_file: %s
  auto_gen: %t
relay:
  url: %s
  agent_id: %s
sandbox:
  driver: %s
%s%s`,
		cfg.Mode,
		cfg.Listen,
		cfg.Workspace,
		cfg.StateDir,
		cfg.Policy,
		cfg.TLS.CertFile,
		cfg.TLS.KeyFile,
		cfg.TLS.AutoGen,
		cfg.Relay.URL,
		cfg.Relay.AgentID,
		cfg.Sandbox.Driver,
		tunnelBlock,
		secretsLine,
	)
	return os.WriteFile(path, []byte(content), 0o600)
}

func (c Config) Validate() error {
	switch c.Mode {
	case "local", "expose", "relay", "tunnel":
	default:
		return fmt.Errorf("invalid mode %q (expected local, expose, relay, or tunnel)", c.Mode)
	}
	if c.Workspace == "" {
		return errors.New("workspace cannot be empty")
	}
	if c.StateDir == "" {
		return errors.New("state_dir cannot be empty")
	}
	switch c.Sandbox.Driver {
	case "direct", "bwrap":
	default:
		return fmt.Errorf("invalid sandbox driver %q (expected direct or bwrap)", c.Sandbox.Driver)
	}
	return validateConnections(c.Connections)
}

func applyEnv(cfg *Config) {
	if v := os.Getenv("VARCO_SECRETS_FILE"); v != "" {
		cfg.SecretsFile = v
	}
	if v := os.Getenv("VARCO_TUNNEL_COMMAND"); v != "" {
		cfg.Tunnel.Command = v
	}
	if v := os.Getenv("VARCO_MODE"); v != "" {
		cfg.Mode = v
	}
	if v := os.Getenv("VARCO_LISTEN"); v != "" {
		cfg.Listen = v
	}
	if v := os.Getenv("VARCO_WORKSPACE"); v != "" {
		cfg.Workspace = v
	}
	if v := os.Getenv("VARCO_STATE_DIR"); v != "" {
		cfg.StateDir = v
	}
	if v := os.Getenv("VARCO_POLICY_PATH"); v != "" {
		cfg.Policy = v
	}
	if v := os.Getenv("VARCO_RELAY_URL"); v != "" {
		cfg.Relay.URL = v
	}
	if v := os.Getenv("VARCO_RELAY_AGENT_ID"); v != "" {
		cfg.Relay.AgentID = v
	}
	if v := os.Getenv("VARCO_SANDBOX_DRIVER"); v != "" {
		cfg.Sandbox.Driver = v
	}
	if v := os.Getenv("VARCO_TLS_CERT"); v != "" {
		cfg.TLS.CertFile = v
	}
	if v := os.Getenv("VARCO_TLS_KEY"); v != "" {
		cfg.TLS.KeyFile = v
	}
}

func parseSimpleYAML(raw string, cfg *Config) {
	var section string
	conns := newConnParser()
	defer func() { cfg.Connections = conns.result() }()
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if idx := strings.Index(trimmed, " #"); idx != -1 {
			trimmed = strings.TrimSpace(trimmed[:idx])
		}
		isIndented := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
		parts := strings.SplitN(trimmed, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.Trim(strings.TrimSpace(parts[1]), `"'`)

		if !isIndented && val == "" {
			section = key
			conns.reset()
			continue
		}
		if !isIndented {
			section = ""
			conns.reset()
		}

		switch section {
		case "connections":
			conns.line(len(line)-len(strings.TrimLeft(line, " \t")), key, val)
		case "":
			switch key {
			case "mode":
				cfg.Mode = val
			case "listen":
				cfg.Listen = val
			case "workspace":
				cfg.Workspace = val
			case "state_dir":
				cfg.StateDir = val
			case "policy_path":
				cfg.Policy = val
			case "secrets_file":
				cfg.SecretsFile = val
			}
		case "tls":
			switch key {
			case "cert_file":
				cfg.TLS.CertFile = val
			case "key_file":
				cfg.TLS.KeyFile = val
			case "auto_gen":
				cfg.TLS.AutoGen = val == "true"
			}
		case "relay":
			switch key {
			case "url":
				cfg.Relay.URL = val
			case "agent_id":
				cfg.Relay.AgentID = val
			}
		case "tunnel":
			switch key {
			case "command":
				cfg.Tunnel.Command = val
			case "args":
				cfg.Tunnel.Args = parseInlineList(val)
			}
		case "sandbox":
			if key == "driver" {
				cfg.Sandbox.Driver = val
			}
		}
	}
}

// parseInlineList parses `[a, "b c", 'd']` into its items; an empty or "[]" value yields nil.
// Items are split on commas (commas inside an item are not supported).
func parseInlineList(val string) []string {
	val = strings.TrimSpace(val)
	val = strings.TrimSuffix(strings.TrimPrefix(val, "["), "]")
	var out []string
	for _, item := range strings.Split(val, ",") {
		item = strings.Trim(strings.TrimSpace(item), `"'`)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func formatInlineList(items []string) string {
	quoted := make([]string, len(items))
	for i, it := range items {
		quoted[i] = `"` + it + `"`
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}
