//go:build !nosql

package connmod

import (
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/SynsLab/varco/internal/config"
)

// defaultSQLOpener opens a PostgreSQL session. The password is set on the config struct, never
// placed in a connection string, and the session is read-only by default.
func defaultSQLOpener(c config.Connection, password string, stmtTimeout time.Duration) (*sql.DB, error) {
	port := c.Port
	if port == 0 {
		port = 5432
	}
	sslmode := c.SSLMode
	if sslmode == "" {
		sslmode = "prefer"
	}
	u := url.URL{
		Scheme:   "postgres",
		User:     url.User(c.User),
		Host:     net.JoinHostPort(c.Host, strconv.Itoa(port)),
		Path:     "/" + c.Database,
		RawQuery: url.Values{"sslmode": {sslmode}}.Encode(),
	}
	cfg, err := pgx.ParseConfig(u.String())
	if err != nil {
		return nil, fmt.Errorf("invalid connection settings")
	}
	cfg.Password = password
	cfg.ConnectTimeout = 10 * time.Second
	cfg.RuntimeParams["application_name"] = "varco"
	cfg.RuntimeParams["statement_timeout"] = strconv.FormatInt(stmtTimeout.Milliseconds(), 10)
	cfg.RuntimeParams["default_transaction_read_only"] = "on"
	db := stdlib.OpenDB(*cfg)
	db.SetMaxIdleConns(0) // fresh session per call
	return db, nil
}
