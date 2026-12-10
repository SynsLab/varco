// Package ws implements a minimal RFC 6455 WebSocket client and server.
package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Opcodes defined by RFC 6455.
const (
	OpText   = 0x1
	OpBinary = 0x2
	OpClose  = 0x8
	OpPing   = 0x9
	OpPong   = 0xA
)

// TunnelMessage is the JSON envelope multiplexed over the WebSocket relay link.
// It carries either an HTTP request (client -> daemon) or an HTTP response (daemon -> client).
type TunnelMessage struct {
	ID      string              `json:"id"`
	Kind    string              `json:"kind"` // "req" | "resp"
	Method  string              `json:"method,omitempty"`
	Path    string              `json:"path,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    []byte              `json:"body,omitempty"`
	Status  int                 `json:"status,omitempty"`
}

// Conn wraps a net.Conn with RFC 6455 framing and thread-safe writes.
type Conn struct {
	rwc      io.ReadWriteCloser
	br       *bufio.Reader
	isClient bool
	writeMu  sync.Mutex
}

// Upgrade upgrades an incoming HTTP request to a server-side WebSocket Conn.
func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return nil, errors.New("missing Upgrade: websocket header")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		return nil, errors.New("missing Sec-WebSocket-Key")
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("http.ResponseWriter does not support hijacking")
	}
	netConn, brw, err := hj.Hijack()
	if err != nil {
		return nil, fmt.Errorf("hijack: %w", err)
	}

	accept := computeAcceptKey(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"

	if _, err := brw.WriteString(resp); err != nil {
		_ = netConn.Close()
		return nil, fmt.Errorf("write 101 response: %w", err)
	}
	if err := brw.Flush(); err != nil {
		_ = netConn.Close()
		return nil, fmt.Errorf("flush 101 response: %w", err)
	}

	return &Conn{
		rwc:      netConn,
		br:       brw.Reader,
		isClient: false,
	}, nil
}

// Dial connects as a WebSocket client to a ws:// or wss:// URL (supports http:// / https:// too).
func Dial(rawURL string, headers http.Header) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "wss" || u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}

	netConn, err := (&net.Dialer{Timeout: 30 * time.Second}).DialContext(context.Background(), "tcp", host)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", host, err)
	}

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		_ = netConn.Close()
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&sb, "Host: %s\r\n", u.Host)
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&sb, "Sec-WebSocket-Key: %s\r\n", wsKey)
	sb.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, vals := range headers {
		for _, v := range vals {
			fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
		}
	}
	sb.WriteString("\r\n")

	if _, err := io.WriteString(netConn, sb.String()); err != nil {
		_ = netConn.Close()
		return nil, fmt.Errorf("write handshake: %w", err)
	}

	br := bufio.NewReader(netConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = netConn.Close()
		return nil, fmt.Errorf("read handshake response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = netConn.Close()
		return nil, fmt.Errorf("unexpected handshake status: %s", resp.Status)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != computeAcceptKey(wsKey) {
		_ = netConn.Close()
		return nil, errors.New("invalid Sec-WebSocket-Accept")
	}

	return &Conn{
		rwc:      netConn,
		br:       br,
		isClient: true,
	}, nil
}

// WriteJSON marshals v and sends it as a text WebSocket frame.
func (c *Conn) WriteJSON(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.WriteFrame(OpText, data)
}

// ReadJSON reads the next data frame and unmarshals it into v.
// Automatically responds to Ping frames with Pong.
func (c *Conn) ReadJSON(v any) error {
	for {
		op, payload, err := c.ReadFrame()
		if err != nil {
			return err
		}
		switch op {
		case OpPing:
			_ = c.WriteFrame(OpPong, payload)
		case OpPong:
			continue
		case OpClose:
			return io.EOF
		case OpText, OpBinary:
			return json.Unmarshal(payload, v)
		}
	}
}

// WriteFrame writes a single RFC 6455 frame (masked if client, unmasked if server).
func (c *Conn) WriteFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	n := len(payload)
	idx := 2

	maskBit := byte(0)
	if c.isClient {
		maskBit = 0x80
	}

	switch {
	case n < 126:
		hdr[1] = maskBit | byte(n)
	case n <= 65535:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		idx = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		idx = 10
	}

	out := make([]byte, len(payload))
	copy(out, payload)

	if c.isClient {
		var mask [4]byte
		if _, err := rand.Read(mask[:]); err != nil {
			return err
		}
		copy(hdr[idx:idx+4], mask[:])
		idx += 4
		for i := range out {
			out[i] ^= mask[i%4]
		}
	}

	if _, err := c.rwc.Write(hdr[:idx]); err != nil {
		return err
	}
	if len(out) > 0 {
		if _, err := c.rwc.Write(out); err != nil {
			return err
		}
	}
	return nil
}

// ReadFrame reads one RFC 6455 frame and unmasks it if needed.
func (c *Conn) ReadFrame() (byte, []byte, error) {
	var b [2]byte
	if _, err := io.ReadFull(c.br, b[:]); err != nil {
		return 0, nil, err
	}
	opcode := b[0] & 0x0F
	masked := (b[1] & 0x80) != 0
	length := uint64(b[1] & 0x7F)

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}

	if length > 32<<20 {
		return 0, nil, errors.New("websocket frame exceeds 32 MiB limit")
	}

	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, mask[:]); err != nil {
			return 0, nil, err
		}
	}

	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return 0, nil, err
		}
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return opcode, payload, nil
}

func (c *Conn) Close() error {
	_ = c.WriteFrame(OpClose, nil)
	return c.rwc.Close()
}

func computeAcceptKey(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key+wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}
