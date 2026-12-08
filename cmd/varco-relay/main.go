// Command varco-relay is a WebSocket relay that proxies HTTP requests to connected varco agents.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/SynsLab/varco/internal/ws"
)

const version = "0.1.0"

// RelayHub maintains active WebSocket connections from varco daemons keyed by agent_id
// and multiplexes incoming HTTP requests to the target agent.
type RelayHub struct {
	mu     sync.RWMutex
	agents map[string]*agentSession
}

type agentSession struct {
	conn    *ws.Conn
	mu      sync.Mutex
	pending map[string]chan ws.TunnelMessage
}

func NewRelayHub() *RelayHub {
	return &RelayHub{
		agents: make(map[string]*agentSession),
	}
}

func (h *RelayHub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"ok","component":"varco-relay","version":%q}`+"\n", version)
	})
	mux.HandleFunc("GET /relay/connect", h.handleAgentConnect)
	mux.HandleFunc("/agents/", h.handleProxyRequest)
	return mux
}

func (h *RelayHub) handleAgentConnect(w http.ResponseWriter, r *http.Request) {
	agentID := strings.TrimSpace(r.URL.Query().Get("agent_id"))
	if agentID == "" {
		http.Error(w, `{"error":"missing agent_id"}`, http.StatusBadRequest)
		return
	}

	conn, err := ws.Upgrade(w, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	sess := &agentSession{
		conn:    conn,
		pending: make(map[string]chan ws.TunnelMessage),
	}

	h.mu.Lock()
	if prev, ok := h.agents[agentID]; ok {
		_ = prev.conn.Close()
	}
	h.agents[agentID] = sess
	h.mu.Unlock()

	log.Printf("relay: agent %q connected", agentID)

	defer func() {
		h.mu.Lock()
		if h.agents[agentID] == sess {
			delete(h.agents, agentID)
		}
		h.mu.Unlock()
		_ = conn.Close()
		log.Printf("relay: agent %q disconnected", agentID)
	}()

	for {
		var msg ws.TunnelMessage
		if err := conn.ReadJSON(&msg); err != nil {
			return
		}
		if msg.Kind != "resp" {
			continue
		}
		sess.mu.Lock()
		ch, ok := sess.pending[msg.ID]
		if ok {
			delete(sess.pending, msg.ID)
		}
		sess.mu.Unlock()
		if ok {
			ch <- msg
		}
	}
}

// handleProxyRequest forwards /agents/{agent_id}/... to the connected varco daemon.
func (h *RelayHub) handleProxyRequest(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/agents/")
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) == 0 || parts[0] == "" {
		http.Error(w, `{"error":"missing agent_id in path"}`, http.StatusBadRequest)
		return
	}
	agentID := parts[0]
	targetPath := "/"
	if len(parts) == 2 {
		targetPath = "/" + parts[1]
	}
	if r.URL.RawQuery != "" {
		targetPath += "?" + r.URL.RawQuery
	}

	h.mu.RLock()
	sess, ok := h.agents[agentID]
	h.mu.RUnlock()
	if !ok {
		http.Error(w, `{"error":"agent offline"}`, http.StatusBadGateway)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		http.Error(w, `{"error":"read request body failed"}`, http.StatusBadRequest)
		return
	}

	reqID := randomID()
	respCh := make(chan ws.TunnelMessage, 1)

	sess.mu.Lock()
	sess.pending[reqID] = respCh
	sess.mu.Unlock()

	msg := ws.TunnelMessage{
		ID:      reqID,
		Kind:    "req",
		Method:  r.Method,
		Path:    targetPath,
		Headers: r.Header,
		Body:    body,
	}

	if err := sess.conn.WriteJSON(msg); err != nil {
		sess.mu.Lock()
		delete(sess.pending, reqID)
		sess.mu.Unlock()
		http.Error(w, `{"error":"relay write failed"}`, http.StatusBadGateway)
		return
	}

	select {
	case resp := <-respCh:
		for k, vals := range resp.Headers {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		status := resp.Status
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = w.Write(resp.Body)
	case <-time.After(60 * time.Second):
		sess.mu.Lock()
		delete(sess.pending, reqID)
		sess.mu.Unlock()
		http.Error(w, `{"error":"agent response timeout"}`, http.StatusGatewayTimeout)
	case <-r.Context().Done():
		sess.mu.Lock()
		delete(sess.pending, reqID)
		sess.mu.Unlock()
	}
}

func randomID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func main() {
	listen := flag.String("listen", "0.0.0.0:9443", "Relay listen address")
	flag.Parse()

	hub := NewRelayHub()
	srv := &http.Server{
		Addr:              *listen,
		Handler:           hub.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("varco-relay listening on %s", *listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		stop()
		log.Fatalf("varco-relay: %v", err) //nolint:gocritic // stop() is called explicitly above
	}
}
