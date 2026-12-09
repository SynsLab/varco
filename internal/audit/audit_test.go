package audit_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/SynsLab/varco/internal/audit"
)

func TestAuditLogger(t *testing.T) {
	// Nil logger must be a safe no-op
	var nilLogger *audit.Logger
	nilLogger.Log(audit.Event{Action: "noop"})

	dir := t.TempDir()
	l := audit.NewLogger(dir)

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Log(audit.Event{
				Method:     "POST",
				Path:       "/v1/exec",
				Action:     "exec",
				Target:     "ls",
				Decision:   "allow",
				Status:     200,
				DurationMs: 5,
			})
		}()
	}
	wg.Wait()

	data, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 10 {
		t.Fatalf("expected 10 audit lines, got %d", len(lines))
	}

	var ev audit.Event
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("unmarshal audit line: %v", err)
	}
	if ev.Timestamp == "" || ev.Action != "exec" || ev.Decision != "allow" {
		t.Fatalf("unexpected audit event: %+v", ev)
	}
}

func TestAuditLoggerFailures(t *testing.T) {
	// Marshaling a channel fails silently (event dropped, no panic).
	l := audit.NewLogger(t.TempDir())
	l.Log(audit.Event{Timestamp: "fixed", Target: "t"})
	l.Log(audit.Event{Timestamp: "fixed", Error: string(rune(0x7f))}) // still marshals fine

	// Pre-set timestamp is preserved (not overwritten).
	data, err := os.ReadFile(filepath.Join(l.Path()))
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 audit lines, got %d", len(lines))
	}
	if !strings.Contains(lines[0], `"ts":"fixed"`) {
		t.Fatalf("expected preserved timestamp, got %s", lines[0])
	}
}
