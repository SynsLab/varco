package auth_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SynsLab/varco/internal/auth"
)

func TestKeyLifecycle(t *testing.T) {
	dir := t.TempDir()
	ks := auth.NewKeyStore(dir)

	if ks.Exists() {
		t.Fatal("expected Exists() to be false before Init")
	}

	// Verify before Init returns error
	if ok, err := ks.Verify(auth.KeyPrefix + "abc"); err == nil || ok {
		t.Fatalf("expected uninitialized error, got ok=%v err=%v", ok, err)
	}

	key, err := ks.Init(false)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !strings.HasPrefix(key, auth.KeyPrefix) {
		t.Fatalf("expected prefix %q, got %q", auth.KeyPrefix, key)
	}
	if !ks.Exists() {
		t.Fatal("expected Exists() to be true after Init")
	}

	// Second Init without force must fail
	if _, err := ks.Init(false); err == nil {
		t.Fatal("expected error on second Init(false)")
	}

	// Init with force=true rotates
	forcedKey, err := ks.Init(true)
	if err != nil {
		t.Fatalf("Init(true): %v", err)
	}
	if forcedKey == key {
		t.Fatal("expected Init(true) to generate a new key")
	}

	ok, err := ks.Verify(forcedKey)
	if err != nil || !ok {
		t.Fatalf("expected valid key verification, got ok=%v err=%v", ok, err)
	}

	for _, bad := range []string{"", "wrongprefix_123", auth.KeyPrefix + "wrong"} {
		if ok, _ := ks.Verify(bad); ok {
			t.Fatalf("expected %q to fail verification", bad)
		}
	}

	newKey, err := ks.Rotate()
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if newKey == forcedKey {
		t.Fatal("expected rotated key to differ")
	}
	if ok, _ := ks.Verify(forcedKey); ok {
		t.Fatal("expected old key to be revoked after rotation")
	}
	if ok, _ := ks.Verify(newKey); !ok {
		t.Fatal("expected new key to verify")
	}
}

func TestVerifyCorruptAndMiddleware(t *testing.T) {
	dir := t.TempDir()
	ks := auth.NewKeyStore(dir)
	key, err := ks.Init(false)
	if err != nil {
		t.Fatal(err)
	}

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})
	handler := auth.Middleware(ks, next)

	// Missing header -> 401
	req := httptest.NewRequest(http.MethodGet, "/v1/exec", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || called {
		t.Fatalf("expected 401 for missing header, got %d", rec.Code)
	}

	// Invalid token -> 401
	req = httptest.NewRequest(http.MethodGet, "/v1/exec", nil)
	req.Header.Set("Authorization", "Bearer "+auth.KeyPrefix+"nope")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || called {
		t.Fatalf("expected 401 for invalid token, got %d", rec.Code)
	}

	// Valid token -> 200
	req = httptest.NewRequest(http.MethodGet, "/v1/exec", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !called {
		t.Fatalf("expected 200 for valid token, got %d (called=%v)", rec.Code, called)
	}

	// Corrupt hash length -> false
	hashFile := filepath.Join(dir, "auth.sha256")
	if err := os.WriteFile(hashFile, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := ks.Verify(key); err != nil || ok {
		t.Fatalf("expected false for length mismatch, got ok=%v err=%v", ok, err)
	}

	// Remove hash file -> Middleware returns 500
	_ = os.Remove(hashFile)
	req = httptest.NewRequest(http.MethodGet, "/v1/exec", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when auth store missing, got %d", rec.Code)
	}
}
