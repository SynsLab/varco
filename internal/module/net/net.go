// Package netmod provides the policy-controlled outbound HTTP(S) fetch module.
package netmod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SynsLab/varco/internal/audit"
	"github.com/SynsLab/varco/internal/module"
	"github.com/SynsLab/varco/internal/policy"
	"github.com/SynsLab/varco/internal/sandbox"
)

type FetchRequest struct {
	URL        string            `json:"url"`
	Method     string            `json:"method,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	TimeoutSec int               `json:"timeout_sec,omitempty"`
	MaxBytes   int64             `json:"max_bytes,omitempty"`
	SavePath   string            `json:"save_path,omitempty"`
}

type FetchResponse struct {
	URL        string            `json:"url"`
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	BytesRead  int64             `json:"bytes_read"`
	Truncated  bool              `json:"truncated"`
	SavedPath  string            `json:"saved_path,omitempty"`
	DurationMs int64             `json:"duration_ms"`
}

// Module implements POST /v1/net/fetch and the "net_fetch" MCP tool.
type Module struct {
	workspace string
	policy    policy.Policy
	audit     *audit.Logger
}

func New(workspace string, pol policy.Policy, aud *audit.Logger) *Module {
	return &Module{
		workspace: workspace,
		policy:    pol,
		audit:     aud,
	}
}

func (m *Module) Name() string { return "net" }

func (m *Module) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/net/fetch", m.handleFetch)
}

func (m *Module) MCPTools() []module.MCPTool {
	return []module.MCPTool{
		{
			Name:        "net_fetch",
			Description: "Perform a policy-controlled outbound HTTP(S) request (download, scrape, or external API call).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"url":         map[string]any{"type": "string", "description": "Target HTTP or HTTPS URL"},
					"method":      map[string]any{"type": "string", "description": "HTTP method (GET, HEAD, POST, PUT, DELETE)"},
					"headers":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
					"body":        map[string]any{"type": "string", "description": "Optional request body"},
					"timeout_sec": map[string]any{"type": "integer", "description": "Request timeout in seconds"},
					"max_bytes":   map[string]any{"type": "integer", "description": "Max response body bytes to read"},
					"save_path":   map[string]any{"type": "string", "description": "Optional workspace-relative path to save response body"},
				},
				"required": []string{"url"},
			},
			Handler: func(ctx context.Context, raw json.RawMessage) (any, error) {
				var req FetchRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					return nil, err
				}
				return m.fetch(ctx, req)
			},
		},
	}
}

func (m *Module) handleFetch(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var req FetchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}

	res, err := m.fetch(r.Context(), req)
	if err != nil {
		m.audit.Log(audit.Event{
			RemoteAddr: r.RemoteAddr,
			Method:     r.Method,
			Path:       r.URL.Path,
			Action:     "net_fetch",
			Target:     redactURL(req.URL),
			Decision:   "deny",
			Status:     http.StatusForbidden,
			DurationMs: time.Since(start).Milliseconds(),
			Error:      err.Error(),
		})
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}

	m.audit.Log(audit.Event{
		RemoteAddr: r.RemoteAddr,
		Method:     r.Method,
		Path:       r.URL.Path,
		Action:     "net_fetch",
		Target:     redactURL(res.URL),
		Decision:   "allow",
		Status:     http.StatusOK,
		DurationMs: time.Since(start).Milliseconds(),
	})
	writeJSON(w, http.StatusOK, res)
}

// redactURL strips query string and fragment so signed URLs (query credentials)
// never reach the audit log or error messages.
func redactURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "unparseable-url"
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

// sanitizeURLError removes the full request URL from transport errors
// (url.Error embeds it verbatim, including signed query credentials).
func sanitizeURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return fmt.Errorf("%s %s: %w", urlErr.Op, redactURL(urlErr.URL), urlErr.Err)
	}
	return err
}

func (m *Module) fetch(ctx context.Context, req FetchRequest) (FetchResponse, error) {
	if _, err := m.policy.AllowURL(req.URL); err != nil {
		return FetchResponse{}, err
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete:
	default:
		return FetchResponse{}, fmt.Errorf("HTTP method %q is not allowed", method)
	}

	var saveTarget string
	if req.SavePath != "" {
		if err := m.policy.AllowPath(req.SavePath); err != nil {
			return FetchResponse{}, err
		}
		resolved, err := sandbox.ResolveWorkspacePath(m.workspace, req.SavePath)
		if err != nil {
			return FetchResponse{}, err
		}
		saveTarget = resolved
	}

	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 15
	}
	if m.policy.Network.MaxTimeoutSec > 0 && timeoutSec > m.policy.Network.MaxTimeoutSec {
		timeoutSec = m.policy.Network.MaxTimeoutSec
	}

	maxBytes := req.MaxBytes
	if maxBytes <= 0 || (m.policy.Network.MaxResponseBytes > 0 && maxBytes > m.policy.Network.MaxResponseBytes) {
		maxBytes = m.policy.Network.MaxResponseBytes
	}
	if maxBytes <= 0 {
		maxBytes = 100 * 1024 * 1024
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	var bodyReader io.Reader
	if req.Body != "" {
		bodyReader = strings.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(runCtx, method, req.URL, bodyReader)
	if err != nil {
		return FetchResponse{}, fmt.Errorf("build request: %w", err)
	}
	for k, v := range req.Headers {
		if strings.TrimSpace(k) != "" {
			httpReq.Header.Set(k, v)
		}
	}

	client := m.newHTTPClient()
	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		// http errors embed the full URL (including signed query credentials); redact them.
		return FetchResponse{}, fmt.Errorf("outbound request to %s failed: %w", redactURL(req.URL), sanitizeURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return FetchResponse{}, fmt.Errorf("read response: %w", err)
	}
	truncated := false
	if int64(len(data)) > maxBytes {
		data = data[:maxBytes]
		truncated = true
	}

	respHeaders := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			respHeaders[k] = strings.Join(vals, ", ")
		}
	}

	out := FetchResponse{
		URL:        redactURL(resp.Request.URL.String()),
		StatusCode: resp.StatusCode,
		Headers:    respHeaders,
		BytesRead:  int64(len(data)),
		Truncated:  truncated,
		DurationMs: time.Since(start).Milliseconds(),
	}

	if saveTarget != "" {
		if err := os.MkdirAll(filepath.Dir(saveTarget), 0o750); err != nil {
			return FetchResponse{}, fmt.Errorf("create parent dirs: %w", err)
		}
		if err := os.WriteFile(saveTarget, data, 0o600); err != nil {
			return FetchResponse{}, fmt.Errorf("write saved file: %w", err)
		}
		out.SavedPath = req.SavePath
	} else {
		out.Body = string(data)
	}

	return out, nil
}

func (m *Module) newHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", host)
			}
			for _, ip := range ips {
				if m.policy.Network.BlockPrivateIPs && policy.IsPrivateOrReservedIP(ip.IP) {
					return nil, fmt.Errorf("resolved IP %s for %q is blocked by private-IP policy", ip.IP.String(), host)
				}
			}
			// Connect directly to the validated IP to prevent DNS rebinding.
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}

	return &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			_, err := m.policy.AllowURL(req.URL.String())
			return err
		},
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
