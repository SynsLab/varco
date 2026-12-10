// Package policy evaluates exec and filesystem access policies.
package policy

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Policy defines execution, filesystem, and network guardrails.
type Policy struct {
	Exec    ExecPolicy    `yaml:"exec"`
	FS      FSPolicy      `yaml:"fs"`
	Network NetworkPolicy `yaml:"network"`
}

type ExecPolicy struct {
	DefaultAllow   bool     `yaml:"default_allow"`
	AllowCommands  []string `yaml:"allow_commands"`
	DenyCommands   []string `yaml:"deny_commands"`
	MaxTimeoutSec  int      `yaml:"max_timeout_sec"`
	MaxOutputBytes int      `yaml:"max_output_bytes"`
}

type FSPolicy struct {
	AllowPaths        []string `yaml:"allow_paths"`
	DenyPaths         []string `yaml:"deny_paths"`
	MaxFileBytes      int64    `yaml:"max_file_bytes"`
	MaxWorkspaceBytes int64    `yaml:"max_workspace_bytes"`
	// MaxStreamBytes caps the size of a file served by GET /v1/fs/raw (streamed, never buffered).
	MaxStreamBytes int64 `yaml:"max_stream_bytes"`
}

type NetworkPolicy struct {
	Enabled          bool     `yaml:"enabled"`
	AllowDomains     []string `yaml:"allow_domains"`
	DenyDomains      []string `yaml:"deny_domains"`
	BlockPrivateIPs  bool     `yaml:"block_private_ips"`
	MaxResponseBytes int64    `yaml:"max_response_bytes"`
	MaxTimeoutSec    int      `yaml:"max_timeout_sec"`
}

// Default returns a safe baseline policy.
func Default() Policy {
	return Policy{
		Exec: ExecPolicy{
			DefaultAllow:   true,
			DenyCommands:   []string{"rm", "shutdown", "reboot", "mkfs", "dd", "poweroff", "halt"},
			MaxTimeoutSec:  300,
			MaxOutputBytes: 1024 * 1024, // 1 MiB
		},
		FS: FSPolicy{
			AllowPaths:        []string{"."},
			DenyPaths:         []string{".git/hooks", ".env"},
			MaxFileBytes:      100 * 1024 * 1024,      // 100 MiB
			MaxWorkspaceBytes: 2 * 1024 * 1024 * 1024, // 2 GiB
			MaxStreamBytes:    1024 * 1024 * 1024,     // 1 GiB
		},
		Network: NetworkPolicy{
			Enabled:          true,
			BlockPrivateIPs:  true,
			MaxResponseBytes: 100 * 1024 * 1024, // 100 MiB
			MaxTimeoutSec:    30,
		},
	}
}

// DefaultYAML returns the default policy serialized as YAML.
func DefaultYAML() string {
	return `exec:
  default_allow: true
  allow_commands: []
  deny_commands:
    - rm
    - shutdown
    - reboot
    - mkfs
    - dd
    - poweroff
    - halt
  max_timeout_sec: 300
  max_output_bytes: 1048576

fs:
  allow_paths:
    - "."
  deny_paths:
    - ".git/hooks"
    - ".env"
  max_file_bytes: 104857600
  max_workspace_bytes: 2147483648
  max_stream_bytes: 1073741824

network:
  enabled: true
  allow_domains: []
  deny_domains: []
  block_private_ips: true
  max_response_bytes: 104857600
  max_timeout_sec: 30
`
}

// Load reads policy.yaml or returns Default() if the file does not exist.
func Load(path string) (Policy, error) {
	p := Default()
	if path == "" {
		return p, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return p, nil
		}
		return p, fmt.Errorf("read policy %s: %w", path, err)
	}
	parsePolicyYAML(string(data), &p)
	return p, nil
}

// AllowCommand checks if the given command binary is permitted.
func (p Policy) AllowCommand(command string) error {
	base := filepath.Base(strings.TrimSpace(command))
	if base == "" || base == "." || base == ".." {
		return errors.New("empty or invalid command")
	}

	for _, denied := range p.Exec.DenyCommands {
		if base == denied {
			return fmt.Errorf("command %q is explicitly denied by policy", base)
		}
	}

	if len(p.Exec.AllowCommands) > 0 {
		for _, allowed := range p.Exec.AllowCommands {
			if base == allowed {
				return nil
			}
		}
		return fmt.Errorf("command %q is not in allow_commands", base)
	}

	if !p.Exec.DefaultAllow {
		return fmt.Errorf("command %q denied (default_allow is false)", base)
	}
	return nil
}

// AllowPath checks a workspace-relative path against deny_paths and allow_paths.
func (p Policy) AllowPath(relPath string) error {
	clean := filepath.ToSlash(filepath.Clean(relPath))
	for _, denied := range p.FS.DenyPaths {
		d := filepath.ToSlash(filepath.Clean(denied))
		if clean == d || strings.HasPrefix(clean, d+"/") {
			return fmt.Errorf("path %q is denied by policy", clean)
		}
	}

	if len(p.FS.AllowPaths) == 0 {
		return nil
	}
	for _, allowed := range p.FS.AllowPaths {
		a := filepath.ToSlash(filepath.Clean(allowed))
		if a == "." || clean == a || strings.HasPrefix(clean, a+"/") {
			return nil
		}
	}
	return fmt.Errorf("path %q is outside allow_paths", clean)
}

// AllowURL validates an outbound HTTP(S) URL against network policy.
func (p Policy) AllowURL(rawURL string) (*url.URL, error) {
	if !p.Network.Enabled {
		return nil, errors.New("outbound network access is disabled by policy")
	}

	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("URL scheme %q is not allowed (expected http or https)", u.Scheme)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return nil, errors.New("URL host cannot be empty")
	}

	for _, denied := range p.Network.DenyDomains {
		if matchDomain(host, denied) {
			return nil, fmt.Errorf("domain %q is denied by policy", host)
		}
	}

	if len(p.Network.AllowDomains) > 0 {
		allowedMatch := false
		for _, allowed := range p.Network.AllowDomains {
			if matchDomain(host, allowed) {
				allowedMatch = true
				break
			}
		}
		if !allowedMatch {
			return nil, fmt.Errorf("domain %q is not in allow_domains", host)
		}
	}

	if p.Network.BlockPrivateIPs {
		if ip := net.ParseIP(host); ip != nil && IsPrivateOrReservedIP(ip) {
			return nil, fmt.Errorf("IP address %q is blocked by private-IP policy", host)
		}
	}

	return u, nil
}

// IsPrivateOrReservedIP reports whether ip is loopback, private, link-local, multicast, or unspecified.
func IsPrivateOrReservedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

func matchDomain(host, pattern string) bool {
	p := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(pattern, ".")))
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := strings.TrimPrefix(p, "*.")
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	}
	return host == p || strings.HasSuffix(host, "."+p)
}

func parsePolicyYAML(raw string, p *Policy) {
	var section, listKey string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if idx := strings.Index(trimmed, " #"); idx != -1 {
			trimmed = strings.TrimSpace(trimmed[:idx])
		}
		if strings.HasPrefix(trimmed, "- ") && listKey != "" {
			item := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")), `"'`)
			switch section + "." + listKey {
			case "exec.allow_commands":
				p.Exec.AllowCommands = append(p.Exec.AllowCommands, item)
			case "exec.deny_commands":
				p.Exec.DenyCommands = append(p.Exec.DenyCommands, item)
			case "fs.allow_paths":
				p.FS.AllowPaths = append(p.FS.AllowPaths, item)
			case "fs.deny_paths":
				p.FS.DenyPaths = append(p.FS.DenyPaths, item)
			case "network.allow_domains":
				p.Network.AllowDomains = append(p.Network.AllowDomains, item)
			case "network.deny_domains":
				p.Network.DenyDomains = append(p.Network.DenyDomains, item)
			}
			continue
		}

		isIndented := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
		parts := strings.SplitN(trimmed, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])

		if !isIndented && val == "" {
			section = key
			listKey = ""
			continue
		}

		if val == "" || val == "[]" {
			listKey = key
			switch section + "." + key {
			case "exec.allow_commands":
				p.Exec.AllowCommands = nil
			case "exec.deny_commands":
				p.Exec.DenyCommands = nil
			case "fs.allow_paths":
				p.FS.AllowPaths = nil
			case "fs.deny_paths":
				p.FS.DenyPaths = nil
			case "network.allow_domains":
				p.Network.AllowDomains = nil
			case "network.deny_domains":
				p.Network.DenyDomains = nil
			}
			continue
		}
		listKey = ""
		val = strings.Trim(val, `"'`)

		switch section {
		case "exec":
			switch key {
			case "default_allow":
				p.Exec.DefaultAllow = val == "true"
			case "max_timeout_sec":
				if n, err := strconv.Atoi(val); err == nil && n > 0 {
					p.Exec.MaxTimeoutSec = n
				}
			case "max_output_bytes":
				if n, err := strconv.Atoi(val); err == nil && n > 0 {
					p.Exec.MaxOutputBytes = n
				}
			}
		case "fs":
			switch key {
			case "max_file_bytes":
				if n, err := strconv.ParseInt(val, 10, 64); err == nil && n > 0 {
					p.FS.MaxFileBytes = n
				}
			case "max_workspace_bytes":
				if n, err := strconv.ParseInt(val, 10, 64); err == nil && n > 0 {
					p.FS.MaxWorkspaceBytes = n
				}
			case "max_stream_bytes":
				if n, err := strconv.ParseInt(val, 10, 64); err == nil && n > 0 {
					p.FS.MaxStreamBytes = n
				}
			}
		case "network":
			switch key {
			case "enabled":
				p.Network.Enabled = val == "true"
			case "block_private_ips":
				p.Network.BlockPrivateIPs = val == "true"
			case "max_response_bytes":
				if n, err := strconv.ParseInt(val, 10, 64); err == nil && n > 0 {
					p.Network.MaxResponseBytes = n
				}
			case "max_timeout_sec":
				if n, err := strconv.Atoi(val); err == nil && n > 0 {
					p.Network.MaxTimeoutSec = n
				}
			}
		}
	}
}
