// Command varco is the agent daemon and CLI for remote file and command execution.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/SynsLab/varco/internal/api"
	"github.com/SynsLab/varco/internal/audit"
	"github.com/SynsLab/varco/internal/auth"
	"github.com/SynsLab/varco/internal/config"
	"github.com/SynsLab/varco/internal/module"
	connmod "github.com/SynsLab/varco/internal/module/conn"
	execmod "github.com/SynsLab/varco/internal/module/exec"
	fsmod "github.com/SynsLab/varco/internal/module/fs"
	netmod "github.com/SynsLab/varco/internal/module/net"
	"github.com/SynsLab/varco/internal/policy"
	"github.com/SynsLab/varco/internal/sandbox"
	"github.com/SynsLab/varco/internal/secrets"
	"github.com/SynsLab/varco/internal/transport"
	"github.com/SynsLab/varco/internal/update"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "init":
		err = runInit(args)
	case "serve":
		err = runServe(args)
	case "rotate-key":
		err = runRotateKey(args)
	case "status":
		err = runStatus(args)
	case "mcp":
		err = runMCP(args)
	case "update":
		err = runUpdate(args)
	case "version", "--version", "-v":
		fmt.Printf("varco %s\n", api.Version)
		return
	case "help", "--help", "-h":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", sub)
		usage()
		os.Exit(2)
	}

	if err != nil {
		log.Fatalf("varco %s: %v", sub, err)
	}
}

func usage() {
	fmt.Print(`varco - self-hosted OS-sandboxed gateway for AI agents

Usage:
  varco <command> [flags]

Commands:
  init         Initialize config, policy, workspace, and API key (printed once)
  serve        Start the varco daemon
  rotate-key   Revoke the current API key and print a new one
  status       Display active configuration and health
  mcp          Run as a stdio MCP server exposing workspace tools
  update       Download and install the latest release (checksum-verified)
  version      Print varco version
`)
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "Path to varco.yaml")
	mode := fs.String("mode", config.DefaultMode, "Transport mode (local|expose|relay|tunnel)")
	listen := fs.String("listen", config.DefaultListen, "Listen address")
	workspace := fs.String("workspace", config.DefaultWorkspace, "Isolated workspace directory")
	stateDir := fs.String("state-dir", config.DefaultStateDir, "State directory")
	force := fs.Bool("force", false, "Overwrite existing key if present")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := config.Default()
	cfg.Mode = *mode
	cfg.Listen = *listen
	cfg.Workspace = *workspace
	cfg.StateDir = *stateDir
	cfg.Policy = filepath.Join(filepath.Dir(*cfgPath), "policy.yaml")
	cfg.TLS.CertFile = filepath.Join(filepath.Dir(*cfgPath), "tls.crt")
	cfg.TLS.KeyFile = filepath.Join(filepath.Dir(*cfgPath), "tls.key")

	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.Workspace, 0o750); err != nil {
		return fmt.Errorf("create workspace: %w", err)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o750); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	if err := config.Save(*cfgPath, cfg); err != nil {
		return err
	}

	if _, err := os.Stat(cfg.Policy); os.IsNotExist(err) {
		if err := os.WriteFile(cfg.Policy, []byte(policy.DefaultYAML()), 0o600); err != nil {
			return fmt.Errorf("write default policy: %w", err)
		}
	}

	ks := auth.NewKeyStore(cfg.StateDir)
	key, err := ks.Init(*force)
	if err != nil {
		return err
	}

	var fingerprint string
	if cfg.Mode == "expose" {
		fingerprint, err = transport.EnsureSelfSignedCert(cfg.TLS.CertFile, cfg.TLS.KeyFile, cfg.TLS.AutoGen)
		if err != nil {
			return err
		}
	}

	fmt.Println("varco initialized successfully")
	fmt.Printf("  Config    : %s\n", *cfgPath)
	fmt.Printf("  Workspace : %s\n", cfg.Workspace)
	fmt.Printf("  Mode      : %s\n", cfg.Mode)
	fmt.Printf("  Listen    : %s\n", cfg.Listen)
	if fingerprint != "" {
		fmt.Printf("  TLS SHA256: %s\n", fingerprint)
	}
	fmt.Printf("  API Key   : %s  (shown ONCE — stored as SHA-256)\n", key)
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to varco.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, reg, ks, err := buildRuntime(*cfgPath)
	if err != nil {
		return err
	}
	if !ks.Exists() {
		return fmt.Errorf("API key not initialized in %s; run 'varco init' first", cfg.StateDir)
	}

	tr, err := transport.New(cfg)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if reloadSecrets == nil {
				continue
			}
			if err := reloadSecrets(); err != nil {
				log.Printf("secrets reload failed (keeping previous values): %v", err)
			} else {
				log.Printf("secrets reloaded")
			}
		}
	}()

	handler := api.NewRouter(cfg.Mode, ks, reg)
	return tr.Serve(ctx, handler)
}

func runRotateKey(args []string) error {
	fs := flag.NewFlagSet("rotate-key", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to varco.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	ks := auth.NewKeyStore(cfg.StateDir)
	key, err := ks.Rotate()
	if err != nil {
		return err
	}
	fmt.Printf("New API Key (shown ONCE): %s\n", key)
	return nil
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to varco.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	ks := auth.NewKeyStore(cfg.StateDir)
	netStatus := "unknown"
	if pol, err := policy.Load(cfg.Policy); err == nil {
		if pol.Network.Enabled {
			netStatus = "enabled"
		} else {
			netStatus = "disabled"
		}
	}
	fmt.Printf("varco %s\n", api.Version)
	fmt.Printf("  Mode      : %s\n", cfg.Mode)
	fmt.Printf("  Listen    : %s\n", cfg.Listen)
	fmt.Printf("  Workspace : %s\n", cfg.Workspace)
	fmt.Printf("  Sandbox   : %s\n", cfg.Sandbox.Driver)
	fmt.Printf("  Network   : %s\n", netStatus)
	fmt.Printf("  Key Init  : %t\n", ks.Exists())
	return nil
}

func runMCP(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to varco.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}

	_, reg, _, err := buildRuntime(*cfgPath)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	return api.ServeMCPStdio(ctx, reg)
}

// reloadSecrets re-reads the secrets file; set by buildRuntime, triggered by SIGHUP in serve.
var reloadSecrets func() error

func buildRuntime(cfgPath string) (config.Config, *module.Registry, *auth.KeyStore, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return cfg, nil, nil, err
	}
	pol, err := policy.Load(cfg.Policy)
	if err != nil {
		return cfg, nil, nil, err
	}
	if err := os.MkdirAll(cfg.Workspace, 0o750); err != nil {
		return cfg, nil, nil, fmt.Errorf("ensure workspace: %w", err)
	}
	runner, err := sandbox.NewWithOptions(cfg.Sandbox.Driver, cfg.Workspace, sandbox.Options{
		AllowNetwork: pol.Network.Enabled,
	})
	if err != nil {
		return cfg, nil, nil, err
	}

	store, err := secrets.NewStore(cfg.SecretsFile)
	if err != nil {
		return cfg, nil, nil, err
	}
	reloadSecrets = store.Reload

	// Secrets referenced by a connection stay inside the daemon: they are never exported to
	// the environment of commands run by the agent.
	var connSecrets []string
	for _, c := range cfg.Connections {
		if c.Secret != "" {
			connSecrets = append(connSecrets, c.Secret)
		}
		connSecrets = append(connSecrets, c.Secrets...)
	}

	aud := audit.NewLogger(cfg.StateDir)
	ks := auth.NewKeyStore(cfg.StateDir)

	reg := module.NewRegistry(
		execmod.New(runner, pol, aud).WithSecretSource(func() map[string]string {
			return store.Snapshot(connSecrets...)
		}),
		fsmod.New(cfg.Workspace, pol, aud),
		netmod.New(cfg.Workspace, pol, aud),
	)
	if len(cfg.Connections) > 0 {
		cm, err := connmod.New(connmod.Options{
			Workspace:   cfg.Workspace,
			Policy:      pol,
			Audit:       aud,
			Connections: cfg.Connections,
			Secrets:     store,
		})
		if err != nil {
			return cfg, nil, nil, err
		}
		reg.Register(cm)
		if cfg.Sandbox.Driver == "direct" {
			log.Printf("WARNING: connections are configured but sandbox.driver is \"direct\": commands run as the daemon user and share its " +
				"process space, so a hostile agent could read the secrets file or daemon memory. Use sandbox.driver: bwrap (or a separate unix user) " +
				"for a real boundary.")
		}
	}
	return cfg, reg, ks, nil
}

// runUpdate replaces the running binary with a verified release build.
func runUpdate(args []string) error {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	version := fs.String("version", "latest", "Release to install: latest, edge or a tag such as v1.2.3")
	check := fs.Bool("check", false, "Only report the newest release, change nothing")
	restart := fs.Bool("restart", false, "Run 'systemctl restart varco' after a successful update")
	repo := fs.String("repo", update.DefaultRepo, "GitHub repository (owner/name)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	opts := update.Options{Repo: *repo, Version: *version}
	if *check {
		tag, err := update.LatestTag(ctx, opts)
		if err != nil {
			return err
		}
		fmt.Printf("installed: %s\nlatest:    %s\n", api.Version, tag)
		return nil
	}
	res, err := update.Run(ctx, opts)
	if err != nil {
		return err
	}
	fmt.Printf("updated %s from %s (sha256 %s)\n", res.Target, res.URL, res.SHA256)
	if *restart {
		out, err := exec.CommandContext(ctx, "systemctl", "restart", "varco").CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemctl restart varco: %w: %s", err, out)
		}
		fmt.Println("service restarted")
		return nil
	}
	fmt.Println("restart the service to run the new version: sudo systemctl restart varco  (Docker: docker compose pull && docker compose up -d)")
	return nil
}
