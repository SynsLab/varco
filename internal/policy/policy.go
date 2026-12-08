// Package policy evaluates exec and filesystem access policies.
package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Policy defines execution and filesystem guardrails.
type Policy struct {
	Exec ExecPolicy `yaml:"exec"`
	FS   FSPolicy   `yaml:"fs"`
}

type ExecPolicy struct {
	DefaultAllow   bool     `yaml:"default_allow"`
	AllowCommands  []string `yaml:"allow_commands"`
	DenyCommands   []string `yaml:"deny_commands"`
	MaxTimeoutSec  int      `yaml:"max_timeout_sec"`
	MaxOutputBytes int      `yaml:"max_output_bytes"`
}

type FSPolicy struct {
	AllowPaths   []string `yaml:"allow_paths"`
	DenyPaths    []string `yaml:"deny_paths"`
	MaxFileBytes int64    `yaml:"max_file_bytes"`
}

// Default returns a safe baseline policy.
func Default() Policy {
	return Policy{
		Exec: ExecPolicy{
			DefaultAllow:   true,
			DenyCommands:   []string{"rm", "shutdown", "reboot", "mkfs", "dd", "poweroff", "halt"},
			MaxTimeoutSec:  120,
			MaxOutputBytes: 1024 * 1024, // 1 MiB
		},
		FS: FSPolicy{
			AllowPaths:   []string{"."},
			DenyPaths:    []string{".git/hooks", ".env"},
			MaxFileBytes: 5 * 1024 * 1024, // 5 MiB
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
  max_timeout_sec: 120
  max_output_bytes: 1048576

fs:
  allow_paths:
    - "."
  deny_paths:
    - ".git/hooks"
    - ".env"
  max_file_bytes: 5242880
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

func parsePolicyYAML(raw string, p *Policy) {
	var section, listKey string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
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
			if key == "max_file_bytes" {
				if n, err := strconv.ParseInt(val, 10, 64); err == nil && n > 0 {
					p.FS.MaxFileBytes = n
				}
			}
		}
	}
}
