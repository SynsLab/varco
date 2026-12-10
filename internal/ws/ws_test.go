package ws_test

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SynsLab/varco/internal/ws"
)

func TestWebSocketRoundTripAndSizes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := ws.Upgrade(w, r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer func() { _ = conn.Close() }()

		// Send a ping first to exercise client ReadJSON Ping->Pong handling.
		_ = conn.WriteFrame(ws.OpPing, []byte("hi"))

		for {
			op, payload, err := conn.ReadFrame()
			if err != nil {
				return
			}
			if op == ws.OpClose {
				return
			}
			if err := conn.WriteFrame(op, payload); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	client, err := ws.Dial(wsURL, http.Header{"X-Test": {"1"}})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Small (<126 bytes), medium (126..65535), and large (>65535) payloads
	for _, size := range []int{10, 300, 70000} {
		msg := ws.TunnelMessage{
			ID:   "id",
			Kind: "req",
			Body: bytes.Repeat([]byte("A"), size),
		}
		if err := client.WriteJSON(msg); err != nil {
			t.Fatalf("WriteJSON(%d): %v", size, err)
		}
		var echoed ws.TunnelMessage
		if err := client.ReadJSON(&echoed); err != nil {
			t.Fatalf("ReadJSON(%d): %v", size, err)
		}
		if len(echoed.Body) != size {
			t.Fatalf("expected body len %d, got %d", size, len(echoed.Body))
		}
	}

	// Send Pong frame (no-op) then Close
	if err := client.WriteFrame(ws.OpPong, nil); err != nil {
		t.Fatalf("WriteFrame(OpPong): %v", err)
	}
}

func TestWebSocketUpgradeAndDialErrors(t *testing.T) {
	// Missing Upgrade header
	rec := httptest.NewRecorder()
	if _, err := ws.Upgrade(rec, httptest.NewRequest(http.MethodGet, "/", nil)); err == nil {
		t.Fatal("expected error for missing Upgrade header")
	}

	// Missing Sec-WebSocket-Key
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Upgrade", "websocket")
	if _, err := ws.Upgrade(rec, req); err == nil {
		t.Fatal("expected error for missing Sec-WebSocket-Key")
	}

	// Non-hijackable ResponseWriter
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if _, err := ws.Upgrade(rec, req); err == nil {
		t.Fatal("expected hijack error on httptest.ResponseRecorder")
	}

	// Dial invalid URL / unreachable port / non-101 server
	if _, err := ws.Dial("://bad-url", nil); err == nil {
		t.Fatal("expected parse error")
	}
	if _, err := ws.Dial("ws://127.0.0.1:1/nope", nil); err == nil {
		t.Fatal("expected dial error")
	}

	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer plainSrv.Close()
	if _, err := ws.Dial("ws"+strings.TrimPrefix(plainSrv.URL, "http"), nil); err == nil {
		t.Fatal("expected handshake 101 error")
	}

	// ReadJSON returns io.EOF on OpClose
	closeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := ws.Upgrade(w, r)
		if err != nil {
			return
		}
		_ = c.WriteFrame(ws.OpClose, nil)
	}))
	defer closeSrv.Close()
	c, err := ws.Dial("ws"+strings.TrimPrefix(closeSrv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var dummy map[string]any
	if err := c.ReadJSON(&dummy); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF on OpClose, got %v", err)
	}
}

func TestWebSocketFrameEdgeCases(t *testing.T) {
	// Frame exceeding the 32 MiB limit is rejected by ReadFrame.
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		wsKey := readHandshakeKey(t, c)
		writeHandshakeResponse(t, c, wsKey)

		// Craft a 64-bit length of 33 MiB without sending the payload.
		hdr := make([]byte, 10)
		hdr[0] = 0x80 | ws.OpBinary
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], 33<<20)
		_, _ = c.Write(hdr)
	}()

	client, err := ws.Dial("ws://"+ln.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	var dummy map[string]any
	if err := client.ReadJSON(&dummy); err == nil || !strings.Contains(err.Error(), "32 MiB") {
		t.Fatalf("expected 32 MiB limit error, got %v", err)
	}
}

func TestWebSocketReadFrameTruncation(t *testing.T) {
	// Abrupt connection close mid-frame surfaces a read error to ReadFrame.
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		wsKey := readHandshakeKey(t, c)
		writeHandshakeResponse(t, c, wsKey)

		// Announce a masked frame with 5-byte payload, then close after 1 byte.
		_, _ = c.Write([]byte{0x81, 0x85, 0x00, 0x00, 0x00, 0x00, 'p'})
	}()

	client, err := ws.Dial("ws://"+ln.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	if _, _, err := client.ReadFrame(); err == nil {
		t.Fatal("expected read error on truncated frame")
	}
}

// readHandshakeKey reads a WebSocket handshake request and returns Sec-WebSocket-Key.
func readHandshakeKey(t *testing.T, c net.Conn) string {
	t.Helper()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 512)
	for !bytes.Contains(buf, []byte("\r\n\r\n")) {
		n, err := c.Read(tmp)
		if err != nil {
			t.Fatalf("read handshake: %v", err)
		}
		buf = append(buf, tmp[:n]...)
	}
	for _, line := range strings.Split(string(buf), "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), "sec-websocket-key:") {
			return strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
		}
	}
	t.Fatal("Sec-WebSocket-Key not found in handshake")
	return ""
}

// writeHandshakeResponse replies with a valid RFC 6455 101 Switching Protocols.
func writeHandshakeResponse(t *testing.T, c net.Conn, wsKey string) {
	t.Helper()
	h := sha1.New()
	_, _ = io.WriteString(h, wsKey+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := c.Write([]byte(resp)); err != nil {
		t.Fatalf("write handshake response: %v", err)
	}
}
