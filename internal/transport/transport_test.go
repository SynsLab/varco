package transport_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SynsLab/varco/internal/config"
	"github.com/SynsLab/varco/internal/transport"
	"github.com/SynsLab/varco/internal/ws"
)

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestTransportFactory(t *testing.T) {
	cfg := config.Default()

	cfg.Mode = "local"
	tr, err := transport.New(cfg)
	if err != nil || tr.Name() != "local" {
		t.Fatalf("local: tr=%v err=%v", tr, err)
	}

	cfg.Mode = "expose"
	tr, err = transport.New(cfg)
	if err != nil || tr.Name() != "expose" {
		t.Fatalf("expose: tr=%v err=%v", tr, err)
	}

	cfg.Mode = "tunnel"
	tr, err = transport.New(cfg)
	if err != nil || tr.Name() != "tunnel" {
		t.Fatalf("tunnel: tr=%v err=%v", tr, err)
	}

	cfg.Mode = "relay"
	cfg.Relay.URL = ""
	if _, err := transport.New(cfg); err == nil {
		t.Fatal("expected error when relay.url is empty")
	}
	cfg.Relay.URL = "ws://127.0.0.1:9443"
	tr, err = transport.New(cfg)
	if err != nil || tr.Name() != "relay" {
		t.Fatalf("relay: tr=%v err=%v", tr, err)
	}

	cfg.Mode = "bogus"
	if _, err := transport.New(cfg); err == nil {
		t.Fatal("expected error for unsupported mode")
	}
}

func TestLocalAndExposeServe(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})

	// 1. Local HTTP transport
	localAddr := freePort(t)
	cfg := config.Default()
	cfg.Mode = "local"
	cfg.Listen = localAddr
	tr, err := transport.New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tr.Serve(ctx, handler) }()

	var resp *http.Response
	for i := 0; i < 40; i++ {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+localAddr+"/healthz", http.NoBody)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		resp, err = http.DefaultClient.Do(req)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("local GET failed: %v", err)
	}
	_ = resp.Body.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("local Serve returned error: %v", err)
	}

	// 2. Expose TLS transport with auto-generated self-signed cert
	dir := t.TempDir()
	tlsAddr := freePort(t)
	cfg = config.Default()
	cfg.Mode = "expose"
	cfg.Listen = tlsAddr
	cfg.TLS.CertFile = filepath.Join(dir, "tls.crt")
	cfg.TLS.KeyFile = filepath.Join(dir, "tls.key")
	cfg.TLS.AutoGen = true

	trTLS, err := transport.New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- trTLS.Serve(ctx2, handler) }()

	insecureClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test uses a self-signed certificate
		},
	}
	for i := 0; i < 40; i++ {
		req, reqErr := http.NewRequestWithContext(ctx2, http.MethodGet, "https://"+tlsAddr+"/healthz", http.NoBody)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		resp, err = insecureClient.Do(req)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("expose TLS GET failed: %v", err)
	}
	_ = resp.Body.Close()
	cancel2()
	if err := <-done2; err != nil {
		t.Fatalf("expose Serve returned error: %v", err)
	}

	// Calling EnsureSelfSignedCert again reuses existing cert and returns fingerprint
	fp, err := transport.EnsureSelfSignedCert(cfg.TLS.CertFile, cfg.TLS.KeyFile, false)
	if err != nil || fp == "" {
		t.Fatalf("expected existing cert fingerprint, got fp=%q err=%v", fp, err)
	}
	// Missing cert with autoGen=false fails
	if _, err := transport.EnsureSelfSignedCert(filepath.Join(dir, "no.crt"), filepath.Join(dir, "no.key"), false); err == nil {
		t.Fatal("expected error when cert missing and autoGen=false")
	}
}

func TestTunnelTransportValidation(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = "tunnel"
	cfg.Tunnel.Command = ""
	tr, err := transport.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Serve(context.Background(), http.NewServeMux()); err == nil {
		t.Fatal("expected error when tunnel.command is empty")
	}

	// Valid tunnel command (sleep) starts and shuts down cleanly on ctx cancel
	cfg.Listen = freePort(t)
	cfg.Tunnel.Command = "sh"
	cfg.Tunnel.Args = []string{"-c", "sleep 2"}
	tr2, err := transport.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_ = tr2.Serve(ctx, http.NewServeMux())
}

func TestRelayReconnectBackoffAndCancellation(t *testing.T) {
	tr := transport.NewRelayTransport("ws://127.0.0.1:1", "")
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if err := tr.Serve(ctx, http.NewServeMux()); err != nil {
		t.Fatalf("expected clean exit on ctx cancel, got %v", err)
	}
}

func TestRelayServeOnceRoundTrip(t *testing.T) {
	respCh := make(chan ws.TunnelMessage, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := ws.Upgrade(w, r)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		// Non-req message (ignored)
		_ = conn.WriteJSON(ws.TunnelMessage{ID: "0", Kind: "noop"})
		// Valid request
		_ = conn.WriteJSON(ws.TunnelMessage{
			ID:      "1",
			Kind:    "req",
			Method:  http.MethodPost,
			Path:    "/echo",
			Headers: http.Header{"X-Custom": {"val"}},
			Body:    []byte("ping"),
		})
		// Invalid HTTP method request
		_ = conn.WriteJSON(ws.TunnelMessage{
			ID:     "2",
			Kind:   "req",
			Method: "BAD METHOD\n",
			Path:   "/echo",
		})

		for i := 0; i < 2; i++ {
			var m ws.TunnelMessage
			if err := conn.ReadJSON(&m); err != nil {
				return
			}
			respCh <- m
		}
	}))
	defer srv.Close()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		w.Header().Set("X-Reply", r.Header.Get("X-Custom"))
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(buf.Bytes())
	})

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	tr := transport.NewRelayTransport(wsURL, "agent-1")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { _ = tr.Serve(ctx, handler) }()

	got := make(map[string]ws.TunnelMessage)
	for i := 0; i < 2; i++ {
		select {
		case m := <-respCh:
			got[m.ID] = m
		case <-ctx.Done():
			t.Fatal("timed out waiting for relay responses")
		}
	}
	if got["1"].Status != http.StatusCreated || string(got["1"].Body) != "ping" {
		t.Fatalf("unexpected response 1: %+v", got["1"])
	}
	if got["2"].Status != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid method, got %+v", got["2"])
	}
}
