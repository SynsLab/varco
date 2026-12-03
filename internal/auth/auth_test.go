package auth_test

import (
	"strings"
	"testing"

	"github.com/SynsLab/varco/internal/auth"
)

func TestKeyLifecycle(t *testing.T) {
	dir := t.TempDir()
	ks := auth.NewKeyStore(dir)

	key, err := ks.Init(false)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if !strings.HasPrefix(key, auth.KeyPrefix) {
		t.Fatalf("expected prefix %q, got %q", auth.KeyPrefix, key)
	}

	ok, err := ks.Verify(key)
	if err != nil || !ok {
		t.Fatalf("expected valid key verification, got ok=%v err=%v", ok, err)
	}

	if ok, _ := ks.Verify("sk_vm_wrong"); ok {
		t.Fatal("expected wrong key to fail verification")
	}

	newKey, err := ks.Rotate()
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if newKey == key {
		t.Fatal("expected rotated key to differ")
	}
	if ok, _ := ks.Verify(key); ok {
		t.Fatal("expected old key to be revoked after rotation")
	}
	if ok, _ := ks.Verify(newKey); !ok {
		t.Fatal("expected new key to verify")
	}
}
