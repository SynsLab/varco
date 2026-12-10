//go:build nosql

package connmod

import (
	"database/sql"
	"errors"
	"time"

	"github.com/SynsLab/varco/internal/config"
)

// defaultSQLOpener is a stub: this binary was built with -tags nosql (no database drivers).
func defaultSQLOpener(config.Connection, string, time.Duration) (*sql.DB, error) {
	return nil, errors.New("this varco build has no SQL support (built with -tags nosql)")
}
