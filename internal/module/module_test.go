package module_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SynsLab/varco/internal/module"
)

type stubModule struct {
	name string
}

func (s *stubModule) Name() string { return s.name }
func (s *stubModule) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/"+s.name, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}
func (s *stubModule) MCPTools() []module.MCPTool {
	return []module.MCPTool{
		{
			Name:        s.name + "_ping",
			Description: "ping",
			Handler: func(_ context.Context, _ json.RawMessage) (any, error) {
				return "pong", nil
			},
		},
	}
}

func TestRegistry(t *testing.T) {
	reg := module.NewRegistry(&stubModule{name: "alpha"}, nil)
	reg.Register(nil)
	reg.Register(&stubModule{name: "beta"})

	mux := http.NewServeMux()
	reg.RegisterAllRoutes(mux)

	for _, path := range []string{"/v1/alpha", "/v1/beta"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d", path, rec.Code)
		}
	}

	tools := reg.AllMCPTools()
	if len(tools) != 2 || tools[0].Name != "alpha_ping" || tools[1].Name != "beta_ping" {
		t.Fatalf("unexpected MCP tools: %+v", tools)
	}
}
