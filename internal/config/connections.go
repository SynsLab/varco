package config

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Connection is a named, operator-declared gateway to a protected system (an HTTP API or a
// SQL database). The credential is never part of the config: Secret names a key in the
// daemon-only secrets_file, and agents only ever see the connection name.
type Connection struct {
	Name        string `yaml:"-" json:"name"`
	Type        string `yaml:"type" json:"type"` // "http" | "postgres"
	Description string `yaml:"description" json:"description,omitempty"`
	// Secret is the key (in secrets_file) holding the password/token. Required unless auth is "none".
	Secret string `yaml:"secret" json:"-"`

	// --- type: http ---
	URL string `yaml:"url" json:"url,omitempty"`
	// Auth selects how the secret is attached: "bearer" (default when Secret is set),
	// "basic" (User + Secret), "header" (raw secret in Header), or "none".
	Auth              string   `yaml:"auth" json:"auth,omitempty"`
	Header            string   `yaml:"header" json:"-"`
	AllowMethods      []string `yaml:"allow_methods" json:"allow_methods,omitempty"` // default GET, HEAD
	AllowPaths        []string `yaml:"allow_paths" json:"allow_paths,omitempty"`     // empty = anything under URL
	AllowInsecureHTTP bool     `yaml:"allow_insecure_http" json:"-"`
	CAFile            string   `yaml:"ca_file" json:"-"`
	TimeoutSec        int      `yaml:"timeout_sec" json:"-"`

	// --- type: postgres ---
	Host                string `yaml:"host" json:"host,omitempty"`
	Port                int    `yaml:"port" json:"port,omitempty"`
	Database            string `yaml:"database" json:"database,omitempty"`
	User                string `yaml:"user" json:"user,omitempty"` // also the basic-auth user for http
	SSLMode             string `yaml:"sslmode" json:"-"`
	MaxRows             int    `yaml:"max_rows" json:"max_rows,omitempty"`
	StatementTimeoutSec int    `yaml:"statement_timeout_sec" json:"-"`
}

var connNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// Validate checks one connection definition (it does not check that the secret exists).
func (c Connection) Validate() error {
	if !connNameRe.MatchString(c.Name) {
		return fmt.Errorf("connection %q: invalid name (letters, digits, '_' and '-')", c.Name)
	}
	switch c.Type {
	case "http":
		return c.validateHTTP()
	case "postgres":
		return c.validatePostgres()
	default:
		return fmt.Errorf("connection %q: invalid type %q (expected http or postgres)", c.Name, c.Type)
	}
}

func (c Connection) validateHTTP() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("connection %q: url must be an absolute http(s) URL", c.Name)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !c.AllowInsecureHTTP {
			return fmt.Errorf("connection %q: plain http url refused (credentials would travel in clear); use https or set allow_insecure_http: true", c.Name)
		}
	default:
		return fmt.Errorf("connection %q: url scheme must be https (or http with allow_insecure_http)", c.Name)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("connection %q: url must not contain credentials, a query string or a fragment", c.Name)
	}
	switch c.EffectiveAuth() {
	case "none":
	case "bearer":
		if c.Secret == "" {
			return fmt.Errorf("connection %q: auth bearer requires secret", c.Name)
		}
	case "basic":
		if c.Secret == "" || c.User == "" {
			return fmt.Errorf("connection %q: auth basic requires user and secret", c.Name)
		}
	case "header":
		if c.Secret == "" || c.Header == "" {
			return fmt.Errorf("connection %q: auth header requires header and secret", c.Name)
		}
		if strings.ContainsAny(c.Header, " \t\r\n:") {
			return fmt.Errorf("connection %q: invalid header name %q", c.Name, c.Header)
		}
	default:
		return fmt.Errorf("connection %q: invalid auth %q (expected bearer, basic, header or none)", c.Name, c.Auth)
	}
	for _, m := range c.AllowMethods {
		switch strings.ToUpper(m) {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE":
		default:
			return fmt.Errorf("connection %q: unsupported method %q in allow_methods", c.Name, m)
		}
	}
	for _, p := range c.AllowPaths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("connection %q: allow_paths entries must start with '/': %q", c.Name, p)
		}
	}
	return nil
}

func (c Connection) validatePostgres() error {
	if c.Host == "" || c.Database == "" || c.User == "" || c.Secret == "" {
		return fmt.Errorf("connection %q: postgres requires host, database, user and secret", c.Name)
	}
	switch c.SSLMode {
	case "", "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
	default:
		return fmt.Errorf("connection %q: invalid sslmode %q", c.Name, c.SSLMode)
	}
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("connection %q: invalid port %d", c.Name, c.Port)
	}
	return nil
}

// EffectiveAuth returns the auth style, defaulting to bearer when a secret is set, otherwise none.
func (c Connection) EffectiveAuth() string {
	if c.Auth != "" {
		return c.Auth
	}
	if c.Secret != "" {
		return "bearer"
	}
	return "none"
}

// validateConnections checks every connection and rejects duplicate names.
func validateConnections(conns []Connection) error {
	seen := map[string]bool{}
	for _, c := range conns {
		if seen[c.Name] {
			return fmt.Errorf("duplicate connection name %q", c.Name)
		}
		seen[c.Name] = true
		if err := c.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// connParser accumulates the nested `connections:` block of the simple YAML subset:
//
//	connections:
//	  name:
//	    key: value
type connParser struct {
	nameIndent int // indentation of connection names, -1 until the first one is seen
	current    *Connection
	byName     map[string]*Connection
}

func newConnParser() *connParser {
	return &connParser{nameIndent: -1, byName: map[string]*Connection{}}
}

// reset is called when the parser leaves the connections block.
func (p *connParser) reset() { p.nameIndent = -1; p.current = nil }

func (p *connParser) line(indent int, key, val string) {
	if p.nameIndent < 0 {
		p.nameIndent = indent
	}
	if indent <= p.nameIndent {
		if val != "" { // a scalar directly under connections: is not a connection
			p.current = nil
			return
		}
		c, ok := p.byName[key]
		if !ok {
			c = &Connection{Name: key}
			p.byName[key] = c
		}
		p.current = c
		return
	}
	if p.current == nil {
		return
	}
	p.current.set(key, val)
}

func (p *connParser) result() []Connection {
	out := make([]Connection, 0, len(p.byName))
	for _, c := range p.byName {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (c *Connection) set(key, val string) {
	atoi := func() int { n, _ := strconv.Atoi(val); return n }
	switch key {
	case "type":
		c.Type = val
	case "description":
		c.Description = val
	case "secret":
		c.Secret = val
	case "url":
		c.URL = val
	case "auth":
		c.Auth = val
	case "header":
		c.Header = val
	case "allow_methods":
		c.AllowMethods = parseInlineList(val)
	case "allow_paths":
		c.AllowPaths = parseInlineList(val)
	case "allow_insecure_http":
		c.AllowInsecureHTTP = val == "true"
	case "ca_file":
		c.CAFile = val
	case "timeout_sec":
		c.TimeoutSec = atoi()
	case "host":
		c.Host = val
	case "port":
		c.Port = atoi()
	case "database":
		c.Database = val
	case "user":
		c.User = val
	case "sslmode":
		c.SSLMode = val
	case "max_rows":
		c.MaxRows = atoi()
	case "statement_timeout_sec":
		c.StatementTimeoutSec = atoi()
	}
}
