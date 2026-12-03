package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SynsLab/varco/internal/api"
	"github.com/SynsLab/varco/internal/audit"
	"github.com/SynsLab/varco/internal/auth"
	"github.com/SynsLab/varco/internal/module"
	execmod "github.com/SynsLab/varco/internal/module/exec"
	fsmod "github.com/SynsLab/varco/internal/module/fs"
	"github.com/SynsLab/varco/internal/policy"
	"github.com/SynsLab/varco/internal/sandbox"
	"github.com/SynsLab/varco/internal/transport"
)

func TestRelayEndToEnd(t *testing.T) {
	// 1. Start varco-relay hub on an ephemeral httptest server.
	hub := NewRelayHub()
	relaySrv := httptest.NewServer(hub.Handler())
	defer relaySrv.Close()

	// 2. Build a real varco API router (auth + policy + fs + exec).
	stateDir := t.TempDir()
	workspace := t.TempDir()
	ks := auth.NewKeyStore(stateDir)
	token, err := ks.Init(false)
	if err != nil {
		t.Fatalf("init auth key: %v", err)
	}

	pol := policy.Default()
	runner, err := sandbox.New("direct", workspace)
	if err != nil {
		t.Fatalf("sandbox: %v", err)
	}
	aud := audit.NewLogger(stateDir)
	reg := module.NewRegistry(
		execmod.New(runner, pol, aud),
		fsmod.New(workspace, pol, aud),
	)
	router := api.NewRouter("relay", ks, reg)

	// 3. Connect varco daemon outbound via WebSocket RelayTransport.
	wsURL := "ws" + strings.TrimPrefix(relaySrv.URL, "http")
	tr := transport.NewRelayTransport(wsURL, "vm-test-1")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = tr.Serve(ctx, router)
	}()

	// Wait briefly for the agent to register on the relay hub.
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, err := http.Get(relaySrv.URL + "/agents/vm-test-1/healthz")
		if err == nil && resp.StatusCode == http.StatusOK {
			_ = resp.Body.Close()
			break
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for agent to connect to relay")
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 4. Write a file through the WebSocket relay with Bearer auth.
	writeBody := `{"path":"hello.txt","content":"varco-ws-ok"}`
	req, _ := http.NewRequest(http.MethodPost, relaySrv.URL+"/agents/vm-test-1/v1/fs/write", bytes.NewBufferString(writeBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("fs/write through relay: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on fs/write, got %d", res.StatusCode)
	}

	// 5. Read it back through the WebSocket relay.
	readReq, _ := http.NewRequest(http.MethodPost, relaySrv.URL+"/agents/vm-test-1/v1/fs/read", bytes.NewBufferString(`{"path":"hello.txt"}`))
	readReq.Header.Set("Authorization", "Bearer "+token)
	readReq.Header.Set("Content-Type", "application/json")

	readRes, err := http.DefaultClient.Do(readReq)
	if err != nil {
		t.Fatalf("fs/read through relay: %v", err)
	}
	defer readRes.Body.Close()
	if readRes.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on fs/read, got %d", readRes.StatusCode)
	}

	var out struct {
		Content string `json:"content"`
	}
	if err := json.NewDecoder(readRes.Body).Decode(&out); err != nil {
		t.Fatalf("decode fs/read: %v", err)
	}
	if out.Content != "varco-ws-ok" {
		t.Fatalf("expected content %q, got %q", "varco-ws-ok", out.Content)
	}
}
