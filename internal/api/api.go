// Package api builds the HTTP router and MCP stdio server.
package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/SynsLab/varco/internal/auth"
	"github.com/SynsLab/varco/internal/module"
)

// Version is overridden at build time via -ldflags "-X github.com/SynsLab/varco/internal/api.Version=...".
var Version = "0.1.0"

// NewRouter builds the HTTP router with /healthz and auth-protected module endpoints.
func NewRouter(mode string, ks *auth.KeyStore, reg *module.Registry) http.Handler {
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"ok","version":%q,"mode":%q}`+"\n", Version, mode)
	})

	protected := http.NewServeMux()
	reg.RegisterAllRoutes(protected)
	root.Handle("/v1/", auth.Middleware(ks, protected))

	return root
}

// ServeMCPStdio exposes registered module tools over JSON-RPC 2.0 stdio (MCP).
func ServeMCPStdio(ctx context.Context, reg *module.Registry) error {
	tools := reg.AllMCPTools()
	toolMap := make(map[string]module.MCPTool, len(tools))
	for _, t := range tools {
		toolMap[t.Name] = t
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(os.Stdout)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      any             `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      nil,
				"error":   map[string]any{"code": -32700, "message": "parse error"},
			})
			continue
		}

		switch req.Method {
		case "initialize":
			_ = enc.Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"protocolVersion": "2024-11-05",
					"serverInfo":      map[string]any{"name": "varco", "version": Version},
					"capabilities":    map[string]any{"tools": map[string]any{}},
				},
			})
		case "tools/list":
			list := make([]map[string]any, 0, len(tools))
			for _, t := range tools {
				list = append(list, map[string]any{
					"name":        t.Name,
					"description": t.Description,
					"inputSchema": t.InputSchema,
				})
			}
			_ = enc.Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"tools": list},
			})
		case "tools/call":
			var p struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(req.Params, &p); err != nil {
				_ = enc.Encode(rpcErr(req.ID, -32602, "invalid params"))
				continue
			}
			tool, ok := toolMap[p.Name]
			if !ok {
				_ = enc.Encode(rpcErr(req.ID, -32601, "unknown tool"))
				continue
			}
			out, err := tool.Handler(ctx, p.Arguments)
			if err != nil {
				_ = enc.Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"isError": true,
						"content": []map[string]any{{"type": "text", "text": err.Error()}},
					},
				})
				continue
			}
			rawOut, _ := json.Marshal(out)
			_ = enc.Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": string(rawOut)}},
				},
			})
		default:
			if req.ID != nil {
				_ = enc.Encode(rpcErr(req.ID, -32601, "method not found"))
			}
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func rpcErr(id any, code int, msg string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": msg},
	}
}
