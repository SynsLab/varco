// Package secrets loads server-side secrets and keeps them out of agent-visible output.
//
// Secrets are declared in a dotenv-style file readable only by the varco daemon
// (for example /etc/varco/secrets.env). They are injected into the environment of
// every exec call, so an agent can run scripts that use DB_PASSWORD or API_TOKEN
// without the value ever appearing in the conversation, and any accidental echo of
// a value in stdout/stderr is masked before the result is returned.
package secrets

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

// minRedactLen avoids masking very short values, which would corrupt unrelated output.
const minRedactLen = 4

// Load parses a dotenv-style file: KEY=VALUE lines, optional "export " prefix,
// optional single/double quotes, and "#" comment lines. An empty path returns nil.
func Load(path string) (map[string]string, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open secrets file: %w", err)
	}
	defer func() { _ = f.Close() }()

	out := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		key, val, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || !validKey(key) {
			return nil, fmt.Errorf("secrets file line %d: expected KEY=VALUE", lineNo)
		}
		out[key] = unquote(strings.TrimSpace(val))
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read secrets file: %w", err)
	}
	return out, nil
}

func validKey(k string) bool {
	if k == "" {
		return false
	}
	for i, r := range k {
		switch {
		case r == '_', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

// Redact replaces every occurrence of a secret value in s with [REDACTED:NAME].
// Longer values are masked first so a secret containing another one is fully hidden.
func Redact(s string, secrets map[string]string) string {
	if s == "" || len(secrets) == 0 {
		return s
	}
	names := make([]string, 0, len(secrets))
	for name, v := range secrets {
		if len(v) >= minRedactLen {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		if len(secrets[names[i]]) != len(secrets[names[j]]) {
			return len(secrets[names[i]]) > len(secrets[names[j]])
		}
		return names[i] < names[j]
	})
	for _, name := range names {
		s = strings.ReplaceAll(s, secrets[name], "[REDACTED:"+name+"]")
	}
	return s
}

// Store holds the daemon's secrets and can re-read them from disk (on SIGHUP) so a rotated
// credential takes effect without a restart. A nil *Store behaves as an empty store.
type Store struct {
	path string
	mu   sync.RWMutex
	vals map[string]string
}

// NewStore loads path (an empty path yields an empty store).
func NewStore(path string) (*Store, error) {
	s := &Store{path: path}
	if err := s.Reload(); err != nil {
		return nil, err
	}
	return s, nil
}

// Reload re-reads the secrets file. On error the previous values are kept.
func (s *Store) Reload() error {
	if s == nil {
		return nil
	}
	vals, err := Load(s.path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.vals = vals
	s.mu.Unlock()
	return nil
}

// Get returns one secret value.
func (s *Store) Get(key string) (string, bool) {
	if s == nil {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.vals[key]
	return v, ok
}

// Snapshot returns a copy of all secrets, omitting the keys listed in exclude.
func (s *Store) Snapshot(exclude ...string) map[string]string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(s.vals))
	for k, v := range s.vals {
		out[k] = v
	}
	for _, k := range exclude {
		delete(out, k)
	}
	return out
}
