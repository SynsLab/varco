// Package module defines the module interface and registry.
package module

import (
	"context"
	"encoding/json"
	"net/http"
)

// MCPTool describes a capability exposed over the Model Context Protocol.
type MCPTool struct {
	Name        string
	Description string
	InputSchema map[string]any
	Handler     func(ctx context.Context, args json.RawMessage) (any, error)
}

// Module is implemented by every extensible capability in varco (exec, fs, gui...).
type Module interface {
	Name() string
	RegisterRoutes(mux *http.ServeMux)
	MCPTools() []MCPTool
}

// Registry holds all enabled capability modules.
type Registry struct {
	modules []Module
}

func NewRegistry(mods ...Module) *Registry {
	r := &Registry{}
	for _, m := range mods {
		if m != nil {
			r.modules = append(r.modules, m)
		}
	}
	return r
}

func (r *Registry) Register(m Module) {
	if m != nil {
		r.modules = append(r.modules, m)
	}
}

func (r *Registry) RegisterAllRoutes(mux *http.ServeMux) {
	for _, m := range r.modules {
		m.RegisterRoutes(mux)
	}
}

func (r *Registry) AllMCPTools() []MCPTool {
	var tools []MCPTool
	for _, m := range r.modules {
		tools = append(tools, m.MCPTools()...)
	}
	return tools
}
