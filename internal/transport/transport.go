// Package transport serves varco over HTTP, TLS, tunnel and relay transports.
package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/SynsLab/varco/internal/config"
	"github.com/SynsLab/varco/internal/ws"
)

// Transport serves an http.Handler over a specific connectivity mode.
type Transport interface {
	Name() string
	Serve(ctx context.Context, handler http.Handler) error
}

// New constructs the Transport matching cfg.Mode.
func New(cfg config.Config) (Transport, error) {
	switch cfg.Mode {
	case "local":
		addr := cfg.Listen
		if addr == "" || addr == config.DefaultListen {
			addr = "127.0.0.1:8443"
		}
		return &HTTPTransport{name: "local", addr: addr}, nil
	case "expose":
		return &TLSTransport{
			addr:     cfg.Listen,
			certFile: cfg.TLS.CertFile,
			keyFile:  cfg.TLS.KeyFile,
			autoGen:  cfg.TLS.AutoGen,
		}, nil
	case "tunnel":
		return &TunnelTransport{
			localAddr: "127.0.0.1:8443",
			command:   cfg.Tunnel.Command,
			args:      cfg.Tunnel.Args,
		}, nil
	case "relay":
		if cfg.Relay.URL == "" {
			return nil, errors.New("relay mode requires relay.url (or VARCO_RELAY_URL)")
		}
		return &RelayTransport{
			relayURL: cfg.Relay.URL,
			agentID:  cfg.Relay.AgentID,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported transport mode %q", cfg.Mode)
	}
}

// HTTPTransport serves plain HTTP (used for local mode).
type HTTPTransport struct {
	name string
	addr string
}

func (t *HTTPTransport) Name() string { return t.name }

func (t *HTTPTransport) Serve(ctx context.Context, handler http.Handler) error {
	srv := &http.Server{
		Addr:              t.addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	log.Printf("varco listening (%s) on http://%s", t.name, t.addr)
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// TLSTransport serves HTTPS/TLS directly (expose mode).
type TLSTransport struct {
	addr     string
	certFile string
	keyFile  string
	autoGen  bool
}

func (t *TLSTransport) Name() string { return "expose" }

func (t *TLSTransport) Serve(ctx context.Context, handler http.Handler) error {
	fp, err := EnsureSelfSignedCert(t.certFile, t.keyFile, t.autoGen)
	if err != nil {
		return err
	}
	if fp != "" {
		log.Printf("varco TLS cert SHA-256 fingerprint: %s", fp)
	}

	srv := &http.Server{
		Addr:              t.addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	log.Printf("varco listening (expose) on https://%s", t.addr)
	err = srv.ListenAndServeTLS(t.certFile, t.keyFile)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// TunnelTransport runs a local HTTP server and spawns a pluggable outbound tunnel binary.
type TunnelTransport struct {
	localAddr string
	command   string
	args      []string
}

func (t *TunnelTransport) Name() string { return "tunnel" }

func (t *TunnelTransport) Serve(ctx context.Context, handler http.Handler) error {
	if t.command == "" {
		return errors.New("tunnel mode requires tunnel.command in config")
	}
	cmd := exec.CommandContext(ctx, t.command, t.args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start tunnel command %q: %w", t.command, err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()

	local := &HTTPTransport{name: "tunnel-local", addr: t.localAddr}
	return local.Serve(ctx, handler)
}

// RelayTransport connects outbound to a self-hosted varco-relay server.
type RelayTransport struct {
	relayURL string
	agentID  string
}

// NewRelayTransport creates a RelayTransport for the given relay WebSocket URL and agent ID.
func NewRelayTransport(relayURL, agentID string) *RelayTransport {
	return &RelayTransport{relayURL: relayURL, agentID: agentID}
}

func (t *RelayTransport) Name() string { return "relay" }

func (t *RelayTransport) Serve(ctx context.Context, handler http.Handler) error {
	agentID := t.agentID
	if agentID == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			agentID = h
		} else {
			agentID = "default"
		}
	}

	target := strings.TrimRight(t.relayURL, "/") + "/relay/connect?agent_id=" + agentID
	backoff := time.Second
	const maxBackoff = 30 * time.Second

	for {
		if ctx.Err() != nil {
			return nil //nolint:nilerr // context cancellation is a graceful shutdown
		}

		err := t.serveOnce(ctx, target, handler)
		if ctx.Err() != nil {
			return nil //nolint:nilerr // context cancellation is a graceful shutdown
		}
		log.Printf("varco relay disconnected (%v); reconnecting in %s", err, backoff)

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

func (t *RelayTransport) serveOnce(ctx context.Context, target string, handler http.Handler) error {
	conn, err := ws.Dial(target, nil)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	log.Printf("varco relay connected to %s", target)

	for {
		var msg ws.TunnelMessage
		if err := conn.ReadJSON(&msg); err != nil {
			return err
		}
		if msg.Kind != "req" {
			continue
		}

		go func(m ws.TunnelMessage) {
			req, err := http.NewRequestWithContext(ctx, m.Method, m.Path, bytes.NewReader(m.Body))
			if err != nil {
				_ = conn.WriteJSON(ws.TunnelMessage{
					ID:     m.ID,
					Kind:   "resp",
					Status: http.StatusBadRequest,
					Body:   []byte(err.Error()),
				})
				return
			}
			for k, vals := range m.Headers {
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			res := rec.Result()
			defer func() { _ = res.Body.Close() }()

			resp := ws.TunnelMessage{
				ID:      m.ID,
				Kind:    "resp",
				Status:  res.StatusCode,
				Headers: res.Header,
				Body:    rec.Body.Bytes(),
			}
			_ = conn.WriteJSON(resp)
		}(msg)
	}
}

// EnsureSelfSignedCert creates an ECDSA P-256 self-signed TLS certificate if missing and autoGen is true.
// Returns the uppercase hex SHA-256 fingerprint of the certificate.
func EnsureSelfSignedCert(certFile, keyFile string, autoGen bool) (string, error) {
	if _, err := os.Stat(certFile); err == nil {
		if _, err := os.Stat(keyFile); err == nil {
			return certFingerprint(certFile)
		}
	}
	if !autoGen {
		return "", fmt.Errorf("TLS cert/key missing (%s, %s) and auto_gen is false", certFile, keyFile)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate TLS key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", fmt.Errorf("generate serial: %w", err)
	}

	host, _ := os.Hostname()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "varco",
			Organization: []string{"varco self-signed"},
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", host},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", fmt.Errorf("create certificate: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(certFile), 0o750); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o750); err != nil {
		return "", err
	}

	certOut, err := os.OpenFile(certFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer func() { _ = certOut.Close() }()
	if err := pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes}); err != nil {
		return "", err
	}

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", err
	}
	keyOut, err := os.OpenFile(keyFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer func() { _ = keyOut.Close() }()
	if err := pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}); err != nil {
		return "", err
	}

	sum := sha256.Sum256(derBytes)
	return hex.EncodeToString(sum[:]), nil
}

func certFingerprint(certFile string) (string, error) {
	pemBytes, err := os.ReadFile(certFile)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", nil
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}
