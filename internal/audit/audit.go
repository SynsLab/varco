// Package audit writes an append-only JSON audit log.
package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event represents a single auditable operation in varco.
type Event struct {
	Timestamp  string `json:"ts"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Action     string `json:"action,omitempty"`
	Target     string `json:"target,omitempty"`
	Decision   string `json:"decision"` // allow | deny | error
	Status     int    `json:"status"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// Logger appends structured JSONL audit events to <stateDir>/audit.jsonl.
type Logger struct {
	mu   sync.Mutex
	path string
}

// NewLogger creates an audit Logger writing to <stateDir>/audit.jsonl.
func NewLogger(stateDir string) *Logger {
	return &Logger{
		path: filepath.Join(stateDir, "audit.jsonl"),
	}
}

// Path returns the audit log file path.
func (l *Logger) Path() string {
	return l.path
}

// Log writes an Event as one JSON line.
func (l *Logger) Log(ev Event) {
	if l == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	_ = os.MkdirAll(filepath.Dir(l.path), 0o750)
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.Write(append(line, '\n'))
}
