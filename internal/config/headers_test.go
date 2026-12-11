package config_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/SynsLab/varco/internal/config"
)

func TestLoadAuthHeaders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "varco.yaml")
	yaml := `mode: local
connections:
  ademe:
    type: http
    url: https://api.example/api/v1
    auth: headers
    auth_headers: [client_id:ADEME_CLIENT_ID, client_secret:ADEME_CLIENT_SECRET, userId:ADEME_USER_ID, password:ADEME_PASSWORD] # 4 headers
    allow_paths: ["/documents/*"]
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Connections[0]
	want := []string{"ADEME_CLIENT_ID", "ADEME_CLIENT_SECRET", "ADEME_USER_ID", "ADEME_PASSWORD"}
	if !reflect.DeepEqual(c.SecretKeys(), want) {
		t.Fatalf("SecretKeys = %v, want %v", c.SecretKeys(), want)
	}
	hs, _ := c.HeaderSecrets()
	if len(hs) != 4 || hs[2].Header != "userId" || hs[2].Secret != "ADEME_USER_ID" {
		t.Fatalf("HeaderSecrets = %+v", hs)
	}
}
