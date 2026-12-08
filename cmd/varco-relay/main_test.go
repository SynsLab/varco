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
	hub := NewRelayHub()
	relaySrv := httptest.NewServer(hub.Handler())
	defer relaySrv.Close()

	// Relay /healthz
	hzResp, err := getURL(relaySrv.URL + "/healthz")
	if err != nil || hzResp.StatusCode != http.StatusOK {
		t.Fatalf("relay /healthz failed: %v", err)
	}
	_ = hzResp.Body.Close()

	// Offline agent -> 502
	offResp, err := getURL(relaySrv.URL + "/agents/unknown/healthz")
	if err != nil || offResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 for offline agent, got resp=%v err=%v", offResp, err)
	}
	_ = offResp.Body.Close()

	// Missing agent_id in /agents/ -> 400
	badPathResp, err := getURL(relaySrv.URL + "/agents/")
	if err != nil || badPathResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty agent_id path, got resp=%v err=%v", badPathResp, err)
	}
	_ = badPathResp.Body.Close()

	// Missing agent_id on /relay/connect -> 400
	badConnResp, err := getURL(relaySrv.URL + "/relay/connect")
	if err != nil || badConnResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing agent_id query, got resp=%v err=%v", badConnResp, err)
	}
	_ = badConnResp.Body.Close()

	// Non-websocket /relay/connect?agent_id=x -> 400
	nonWSResp, err := getURL(relaySrv.URL + "/relay/connect?agent_id=x")
	if err != nil || nonWSResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-ws upgrade, got resp=%v err=%v", nonWSResp, err)
	}
	_ = nonWSResp.Body.Close()

	// Build a real varco API router (auth + policy + fs + exec).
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

	// Connect varco daemon outbound via WebSocket RelayTransport.
	wsURL := "ws" + strings.TrimPrefix(relaySrv.URL, "http")
	tr := transport.NewRelayTransport(wsURL, "vm-test-1")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = tr.Serve(ctx, router)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, err := getURL(relaySrv.URL + "/agents/vm-test-1/healthz?ping=1")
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

	// Write a file through the WebSocket relay with Bearer auth.
	writeBody := `{"path":"hello.txt","content":"varco-ws-ok"}`
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, relaySrv.URL+"/agents/vm-test-1/v1/fs/write", bytes.NewBufferString(writeBody))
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

	// Read it back through the WebSocket relay.
	readReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, relaySrv.URL+"/agents/vm-test-1/v1/fs/read", bytes.NewBufferString(`{"path":"hello.txt"}`))
	readReq.Header.Set("Authorization", "Bearer "+token)
	readReq.Header.Set("Content-Type", "application/json")

	readRes, err := http.DefaultClient.Do(readReq)
	if err != nil {
		t.Fatalf("fs/read through relay: %v", err)
	}
	defer func() { _ = readRes.Body.Close() }()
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

func getURL(url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}
