package connmod

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	pathpkg "path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SynsLab/varco/internal/config"
)

// inlineLimit caps text returned inline to the agent; anything larger belongs in save_path.
const inlineLimit = 64 * 1024

// HTTPRequest is a call through an HTTP connection.
type HTTPRequest struct {
	Connection string            `json:"connection"`
	Method     string            `json:"method,omitempty"`
	Path       string            `json:"path"`
	Query      map[string]string `json:"query,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	SavePath   string            `json:"save_path,omitempty"`
	Overwrite  bool              `json:"overwrite,omitempty"`
	MaxBytes   int64             `json:"max_bytes,omitempty"`
}

// HTTPResponse describes the upstream response. The credential is never included.
type HTTPResponse struct {
	Connection    string            `json:"connection"`
	StatusCode    int               `json:"status_code"`
	Headers       map[string]string `json:"headers,omitempty"`
	Body          string            `json:"body,omitempty"`
	BodyOmitted   string            `json:"body_omitted,omitempty"`
	BodyTruncated bool              `json:"body_truncated,omitempty"`
	BytesRead     int64             `json:"bytes_read"`
	SHA256        string            `json:"sha256,omitempty"`
	SavedPath     string            `json:"saved_path,omitempty"`
	DurationMs    int64             `json:"duration_ms"`
}

// Headers an agent may set. Everything else, notably authentication, is controlled by the server.
var agentHeaders = map[string]bool{"Accept": true, "Content-Type": true, "Range": true, "Accept-Language": true}

// Response headers worth returning to the agent.
var returnedHeaders = []string{"Content-Type", "Content-Length", "Content-Disposition", "Content-Range", "Etag", "Last-Modified", "Www-Authenticate"}

func effectiveMethods(c config.Connection) []string {
	if len(c.AllowMethods) == 0 {
		return []string{"GET", "HEAD"}
	}
	out := make([]string, len(c.AllowMethods))
	for i, m := range c.AllowMethods {
		out[i] = strings.ToUpper(m)
	}
	return out
}

// cleanPath validates an agent-supplied path. It is treated as a decoded path: segments "." and
// ".." are refused so the call cannot climb out of the connection's base URL.
func cleanPath(p string) (string, error) {
	if !strings.HasPrefix(p, "/") {
		return "", fail(400, "path must start with /")
	}
	if strings.ContainsAny(p, "?#\\") || strings.Contains(p, "//") {
		return "", fail(400, "path must not contain ?, #, backslashes or empty segments (use the query field)")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", fail(400, "path contains control characters")
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return "", fail(400, "path must not contain . or .. segments")
		}
	}
	return p, nil
}

// matchPath matches p against allow patterns. "*" matches exactly one segment (or a glob within
// one, e.g. "*.pdf"); a trailing "/**" matches zero or more further segments.
func matchPath(patterns []string, p string) bool {
	if len(patterns) == 0 {
		return true
	}
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for _, pat := range patterns {
		if matchSegments(strings.Split(strings.Trim(pat, "/"), "/"), segs) {
			return true
		}
	}
	return false
}

func matchSegments(pat, segs []string) bool {
	for i, ps := range pat {
		if ps == "**" && i == len(pat)-1 {
			return true
		}
		if i >= len(segs) {
			return false
		}
		if ok, err := pathpkg.Match(ps, segs[i]); err != nil || !ok {
			return false
		}
	}
	return len(pat) == len(segs)
}

func (m *Module) callHTTP(ctx context.Context, req HTTPRequest) (HTTPResponse, error) {
	c, err := m.lookup(req.Connection, "http")
	if err != nil {
		return HTTPResponse{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	allowed := false
	for _, am := range effectiveMethods(c) {
		if am == method {
			allowed = true
		}
	}
	if !allowed {
		return HTTPResponse{}, fail(http.StatusForbidden, "method %s is not allowed on connection %q (allowed: %s)", method, c.Name, strings.Join(effectiveMethods(c), ", "))
	}
	p, err := cleanPath(req.Path)
	if err != nil {
		return HTTPResponse{}, err
	}
	if !matchPath(c.AllowPaths, p) {
		return HTTPResponse{}, fail(http.StatusForbidden, "path %q is not allowed on connection %q", p, c.Name)
	}
	if req.Body != "" && (method == http.MethodGet || method == http.MethodHead) {
		return HTTPResponse{}, fail(http.StatusBadRequest, "%s requests cannot have a body", method)
	}

	secret, err := m.credential(c)
	if err != nil {
		return HTTPResponse{}, err
	}
	hdrVals, err := m.headerCredentials(c)
	if err != nil {
		return HTTPResponse{}, err
	}
	redact := redactor(secret)
	if hdrVals != nil {
		redact = redactValues(hdrVals)
	}
	release, err := m.acquire(ctx, c.Name)
	if err != nil {
		return HTTPResponse{}, err
	}
	defer release()

	u, err := url.Parse(c.URL)
	if err != nil {
		return HTTPResponse{}, fail(http.StatusInternalServerError, "invalid connection url")
	}
	u.Path = strings.TrimRight(u.Path, "/") + p
	u.RawPath = ""
	q := url.Values{}
	for k, v := range req.Query {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()

	var save *savedFile
	if req.SavePath != "" {
		limit := m.saveLimit()
		if req.MaxBytes > 0 && req.MaxBytes < limit {
			limit = req.MaxBytes
		}
		if save, err = m.openSave(req.SavePath, req.Overwrite, limit); err != nil {
			return HTTPResponse{}, err
		}
		defer save.Abort()
	}

	timeout := time.Duration(c.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var body io.Reader
	if req.Body != "" {
		body = strings.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(runCtx, method, u.String(), body)
	if err != nil {
		return HTTPResponse{}, fail(http.StatusBadRequest, "build request: %v", err)
	}
	for k, v := range req.Headers {
		if ck := http.CanonicalHeaderKey(strings.TrimSpace(k)); agentHeaders[ck] && !strings.ContainsAny(v, "\r\n") {
			httpReq.Header.Set(ck, v)
		}
	}
	httpReq.Header.Set("User-Agent", "varco-conn")
	if err := applyAuth(httpReq, c, secret, hdrVals); err != nil {
		return HTTPResponse{}, err
	}

	client, err := newHTTPClient(c, timeout)
	if err != nil {
		return HTTPResponse{}, err
	}
	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		return HTTPResponse{}, fail(http.StatusBadGateway, "request to %q failed: %s", c.Name, redact(errString(err)))
	}
	defer func() { _ = resp.Body.Close() }()

	out := HTTPResponse{Connection: c.Name, StatusCode: resp.StatusCode, Headers: map[string]string{}}
	for _, h := range returnedHeaders {
		if v := resp.Header.Get(h); v != "" {
			out.Headers[h] = redact(v)
		}
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		if lu, err := url.Parse(loc); err == nil {
			lu.RawQuery, lu.Fragment = "", ""
			out.Headers["Location"] = redact(lu.String())
		}
	}

	// Only successful responses are written to disk; error bodies come back inline so a failed
	// call never leaves a misleading file behind.
	if save != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		n, err := io.Copy(save, resp.Body)
		if err != nil {
			if errors.Is(err, errTooLarge) {
				return HTTPResponse{}, fail(http.StatusRequestEntityTooLarge, "response exceeds the size limit (%d bytes); nothing was saved", save.limit)
			}
			return HTTPResponse{}, fail(http.StatusBadGateway, "download failed: %s", redact(errString(err)))
		}
		size, sum, err := save.Commit()
		if err != nil {
			return HTTPResponse{}, fail(http.StatusInternalServerError, "save file: %v", err)
		}
		out.BytesRead, out.SHA256, out.SavedPath = n, sum, req.SavePath
		_ = size
		out.DurationMs = time.Since(start).Milliseconds()
		return out, nil
	}

	limit := int64(inlineLimit)
	if req.MaxBytes > 0 && req.MaxBytes < limit {
		limit = req.MaxBytes
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return HTTPResponse{}, fail(http.StatusBadGateway, "read response: %s", redact(errString(err)))
	}
	if int64(len(data)) > limit {
		data, out.BodyTruncated = data[:limit], true
	}
	out.BytesRead = int64(len(data))
	switch {
	case !utf8.Valid(data):
		out.BodyOmitted = "binary content; call again with save_path to store it as a file"
	default:
		out.Body = redact(string(data))
	}
	if out.BodyTruncated && out.BodyOmitted == "" {
		out.BodyOmitted = "body truncated; use save_path for the full content"
	}
	out.DurationMs = time.Since(start).Milliseconds()
	return out, nil
}

func errString(err error) string {
	// Strip the URL (it may carry nothing secret, but keep messages short and stable).
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}

// applyAuth attaches the credential. It overwrites any header of the same name, and refuses
// to send a value that could split the header (fail closed).
func applyAuth(r *http.Request, c config.Connection, secret string, hdrVals map[string]string) error {
	var name, value string
	switch c.EffectiveAuth() {
	case "none":
		return nil
	case "headers":
		hs, err := c.HeaderSecrets()
		if err != nil {
			return fail(http.StatusInternalServerError, "%v", err)
		}
		for _, h := range hs {
			if strings.ContainsAny(hdrVals[h.Secret], "\r\n") {
				return fail(http.StatusServiceUnavailable, "connection %q: credential contains forbidden characters", c.Name)
			}
		}
		for _, h := range hs {
			// Sent with the exact case configured (like curl would), not Go's canonical form;
			// any same-named header (case-insensitive) set earlier is dropped first.
			r.Header.Del(h.Header)
			r.Header[h.Header] = []string{hdrVals[h.Secret]}
		}
		return nil
	case "bearer":
		name, value = "Authorization", "Bearer "+secret
	case "basic":
		name, value = "Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(c.User+":"+secret))
	case "header":
		name, value = c.Header, secret
	}
	if strings.ContainsAny(value, "\r\n") {
		return fail(http.StatusServiceUnavailable, "connection %q: credential contains forbidden characters", c.Name)
	}
	r.Header.Set(name, value)
	return nil
}

// newHTTPClient builds a client that never follows redirects (a redirect could carry the
// credential to another host) and never uses ambient proxies.
func newHTTPClient(c config.Connection, timeout time.Duration) (*http.Client, error) {
	tr := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fail(http.StatusServiceUnavailable, "connection %q: read ca_file: %v", c.Name, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fail(http.StatusServiceUnavailable, "connection %q: ca_file contains no certificate", c.Name)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}
