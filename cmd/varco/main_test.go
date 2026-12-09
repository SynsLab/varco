package main

import (
	"path/filepath"
	"testing"
)

func TestCLIInitStatusRotateAndBuildRuntime(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "etc", "varco.yaml")
	wsDir := filepath.Join(dir, "ws")
	stateDir := filepath.Join(dir, "state")

	// runInit (expose mode generates TLS cert + key + policy + config)
	err := runInit([]string{
		"--config", cfgPath,
		"--mode", "expose",
		"--listen", "127.0.0.1:0",
		"--workspace", wsDir,
		"--state-dir", stateDir,
	})
	if err != nil {
		t.Fatalf("runInit: %v", err)
	}

	// runInit again without --force fails because key exists
	if err := runInit([]string{
		"--config", cfgPath,
		"--mode", "local",
		"--workspace", wsDir,
		"--state-dir", stateDir,
	}); err == nil {
		t.Fatal("expected runInit without --force to fail on existing key")
	}

	// runStatus
	if err := runStatus([]string{"--config", cfgPath}); err != nil {
		t.Fatalf("runStatus: %v", err)
	}

	// runRotateKey
	if err := runRotateKey([]string{"--config", cfgPath}); err != nil {
		t.Fatalf("runRotateKey: %v", err)
	}

	// buildRuntime
	cfg, reg, ks, err := buildRuntime(cfgPath)
	if err != nil {
		t.Fatalf("buildRuntime: %v", err)
	}
	if cfg.Workspace != wsDir || !ks.Exists() || len(reg.AllMCPTools()) != 7 {
		t.Fatalf("unexpected buildRuntime output: cfg=%+v keyExists=%t tools=%d", cfg, ks.Exists(), len(reg.AllMCPTools()))
	}

	// usage() smoke test
	usage()
}
