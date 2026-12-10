package main

import (
	"os"
	"path/filepath"
	"strings"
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

func TestBuildRuntimeWithConnections(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "varco.yaml")
	secretsPath := filepath.Join(dir, "secrets.env")
	if err := os.WriteFile(secretsPath, []byte("DMS_TOKEN=tok-abcdefgh\nLEGACY_PW=legacy-pass-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	yaml := "mode: local\nworkspace: " + filepath.Join(dir, "ws") + "\nstate_dir: " + filepath.Join(dir, "state") +
		"\npolicy_path: " + filepath.Join(dir, "policy.yaml") + "\nsecrets_file: " + secretsPath +
		"\nconnections:\n  dms:\n    type: http\n    url: https://dms.example/api\n    secret: DMS_TOKEN\n"
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	_, reg, _, err := buildRuntime(cfgPath)
	if err != nil {
		t.Fatalf("buildRuntime: %v", err)
	}
	names := map[string]bool{}
	for _, tl := range reg.AllMCPTools() {
		names[tl.Name] = true
	}
	for _, want := range []string{"conn_list", "conn_http", "conn_sql", "exec", "fs_download"} {
		if !names[want] {
			t.Errorf("missing tool %s (have %v)", want, names)
		}
	}
	if reloadSecrets == nil {
		t.Fatal("reload hook not set")
	}
	if err := os.WriteFile(secretsPath, []byte("DMS_TOKEN=rotated-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloadSecrets(); err != nil {
		t.Fatalf("reload: %v", err)
	}

	// A connection whose secret is missing must stop the daemon from starting (fail closed).
	if err := os.WriteFile(secretsPath, []byte("OTHER=value-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := buildRuntime(cfgPath); err == nil || !strings.Contains(err.Error(), "DMS_TOKEN") {
		t.Fatalf("expected missing-secret error, got %v", err)
	}
	// Malformed secrets file is also fatal.
	if err := os.WriteFile(secretsPath, []byte("not a pair\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := buildRuntime(cfgPath); err == nil {
		t.Fatal("expected error for malformed secrets file")
	}
}
