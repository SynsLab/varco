// Package auth manages API key generation and verification.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const (
	KeyPrefix    = "sk_vm_"
	hashFileName = "auth.sha256"
)

// KeyStore manages the hashed API key on disk.
type KeyStore struct {
	path string
}

// NewKeyStore returns a KeyStore backed by <stateDir>/auth.sha256.
func NewKeyStore(stateDir string) *KeyStore {
	return &KeyStore{path: filepath.Join(stateDir, hashFileName)}
}

// GenerateKey creates a high-entropy API key prefixed with sk_vm_.
func GenerateKey() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random key: %w", err)
	}
	return KeyPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// HashKey returns the lowercase hex SHA-256 digest of a raw key.
func HashKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// Init generates and stores a new key hash if none exists (unless force is true).
// Returns the plaintext key (to be displayed once to the operator).
func (ks *KeyStore) Init(force bool) (string, error) {
	if !force {
		if _, err := os.Stat(ks.path); err == nil {
			return "", fmt.Errorf("key already exists at %s (use rotate-key to replace)", ks.path)
		}
	}
	return ks.Rotate()
}

// Rotate generates a fresh key, atomically writes its SHA-256 hash, and returns the plaintext key.
func (ks *KeyStore) Rotate() (string, error) {
	key, err := GenerateKey()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(ks.path), 0o750); err != nil {
		return "", fmt.Errorf("create state dir: %w", err)
	}
	hash := HashKey(key) + "\n"
	tmp := ks.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(hash), 0o600); err != nil {
		return "", fmt.Errorf("write key hash: %w", err)
	}
	if err := os.Rename(tmp, ks.path); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("commit key hash: %w", err)
	}
	return key, nil
}

// Verify checks a plaintext Bearer token against the stored SHA-256 hash in constant time.
func (ks *KeyStore) Verify(token string) (bool, error) {
	if !strings.HasPrefix(token, KeyPrefix) {
		return false, nil
	}
	data, err := os.ReadFile(ks.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, errors.New("auth key not initialized; run 'varco init'")
		}
		return false, fmt.Errorf("read key hash: %w", err)
	}
	expected := strings.TrimSpace(string(data))
	actual := HashKey(token)
	if len(expected) != len(actual) {
		return false, nil
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(actual)) == 1, nil
}

// Exists reports whether an auth hash file is present.
func (ks *KeyStore) Exists() bool {
	_, err := os.Stat(ks.path)
	return err == nil
}

// Middleware enforces Authorization: Bearer <sk_vm_...> on protected routes.
func Middleware(ks *KeyStore, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			http.Error(w, `{"error":"missing bearer token"}`, http.StatusUnauthorized)
			return
		}
		token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		ok, err := ks.Verify(token)
		if err != nil {
			http.Error(w, `{"error":"auth store unavailable"}`, http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, `{"error":"invalid token"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
