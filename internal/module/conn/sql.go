package connmod

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SynsLab/varco/internal/config"
)

const (
	defaultMaxRows       = 10000
	defaultStatementSecs = 30
	inlineSQLBytes       = 128 * 1024
)

// sqlOpener opens a short-lived handle for one call. It must not pool connections: every call
// gets a fresh session so nothing (SET ROLE, search_path, ...) leaks from one request to the next.
type sqlOpener func(c config.Connection, password string, stmtTimeout time.Duration) (*sql.DB, error)

// SQLRequest runs one read-only statement.
type SQLRequest struct {
	Connection string            `json:"connection"`
	Query      string            `json:"query"`
	Params     []json.RawMessage `json:"params,omitempty"`
	Format     string            `json:"format,omitempty"` // json (default inline) | csv | jsonl | blob
	SavePath   string            `json:"save_path,omitempty"`
	Overwrite  bool              `json:"overwrite,omitempty"`
	MaxRows    int               `json:"max_rows,omitempty"`
}

// SQLResponse is the result: rows inline when small, otherwise metadata about the saved file.
type SQLResponse struct {
	Connection string   `json:"connection"`
	Columns    []string `json:"columns,omitempty"`
	Rows       [][]any  `json:"rows,omitempty"`
	CSV        string   `json:"csv,omitempty"`
	RowCount   int      `json:"row_count"`
	Truncated  bool     `json:"truncated,omitempty"`
	SavedPath  string   `json:"saved_path,omitempty"`
	Bytes      int64    `json:"bytes,omitempty"`
	SHA256     string   `json:"sha256,omitempty"`
	DurationMs int64    `json:"duration_ms"`
}

func effectiveMaxRows(c config.Connection) int {
	if c.MaxRows > 0 {
		return c.MaxRows
	}
	return defaultMaxRows
}

func (m *Module) callSQL(ctx context.Context, req SQLRequest) (SQLResponse, error) {
	c, err := m.lookup(req.Connection, "postgres")
	if err != nil {
		return SQLResponse{}, err
	}
	if strings.TrimSpace(req.Query) == "" {
		return SQLResponse{}, fail(http.StatusBadRequest, "query is required")
	}
	format := strings.ToLower(req.Format)
	switch {
	case req.SavePath == "" && (format == "" || format == "json" || format == "csv"):
		if format == "" {
			format = "json"
		}
	case req.SavePath == "" && (format == "jsonl" || format == "blob"):
		return SQLResponse{}, fail(http.StatusBadRequest, "format %q requires save_path", format)
	case req.SavePath != "" && (format == "" || format == "csv"):
		format = "csv"
	case req.SavePath != "" && (format == "jsonl" || format == "blob"):
	default:
		return SQLResponse{}, fail(http.StatusBadRequest, "invalid format %q for this request (inline: json|csv; with save_path: csv|jsonl|blob)", req.Format)
	}

	params := make([]any, len(req.Params))
	for i, raw := range req.Params {
		if params[i], err = normalizeParam(raw); err != nil {
			return SQLResponse{}, fail(http.StatusBadRequest, "params[%d]: %v", i, err)
		}
	}

	maxRows := effectiveMaxRows(c)
	if req.MaxRows > 0 && req.MaxRows < maxRows {
		maxRows = req.MaxRows
	}
	if format == "blob" {
		maxRows = 1
	}

	password, err := m.credential(c)
	if err != nil {
		return SQLResponse{}, err
	}
	redact := redactor(c, password)

	stmt := time.Duration(c.StatementTimeoutSec) * time.Second
	if stmt <= 0 {
		stmt = defaultStatementSecs * time.Second
	}

	var save *savedFile
	if req.SavePath != "" {
		if save, err = m.openSave(req.SavePath, req.Overwrite, m.saveLimit()); err != nil {
			return SQLResponse{}, err
		}
		defer save.Abort()
	}

	start := time.Now()
	db, err := m.opener(c, password, stmt)
	if err != nil {
		return SQLResponse{}, fail(http.StatusBadGateway, "connect to %q: %s", c.Name, redact(err.Error()))
	}
	defer func() { _ = db.Close() }()

	runCtx, cancel := context.WithTimeout(ctx, stmt+10*time.Second)
	defer cancel()

	tx, err := db.BeginTx(runCtx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return SQLResponse{}, fail(http.StatusBadGateway, "begin transaction on %q: %s", c.Name, redact(err.Error()))
	}
	defer func() { _ = tx.Rollback() }()

	// A first statement takes the transaction snapshot, after which Postgres refuses
	// "SET TRANSACTION READ WRITE": the agent cannot flip the transaction to writable.
	// The statement timeout is also bounded for this transaction only.
	if _, err := tx.ExecContext(runCtx, "SELECT 1"); err != nil {
		return SQLResponse{}, fail(http.StatusBadGateway, "prepare transaction: %s", redact(err.Error()))
	}
	if _, err := tx.ExecContext(runCtx, "SET LOCAL statement_timeout = "+strconv.FormatInt(stmt.Milliseconds(), 10)); err != nil {
		return SQLResponse{}, fail(http.StatusBadGateway, "prepare transaction: %s", redact(err.Error()))
	}

	rows, err := tx.QueryContext(runCtx, req.Query, params...)
	if err != nil {
		return SQLResponse{}, fail(http.StatusBadRequest, "query failed: %s", redact(err.Error()))
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		return SQLResponse{}, fail(http.StatusBadGateway, "read columns: %s", redact(err.Error()))
	}

	out := SQLResponse{Connection: c.Name, Columns: cols}
	var sink rowSink
	switch {
	case format == "blob":
		sink = &blobSink{w: save}
	case save != nil && format == "jsonl":
		sink = &jsonlSink{w: save, cols: cols}
	case save != nil:
		sink = newCSVSink(save, cols)
	case format == "csv":
		buf := &bytes.Buffer{}
		sink = &inlineSink{csv: newCSVSink(&limitWriter{w: buf, max: inlineSQLBytes}, cols), buf: buf}
	default:
		sink = &jsonSink{out: &out}
	}

	scan := make([]any, len(cols))
	vals := make([]any, len(cols))
	for i := range scan {
		scan[i] = &vals[i]
	}
	for rows.Next() {
		if out.RowCount >= maxRows {
			out.Truncated = true
			break
		}
		if err := rows.Scan(scan...); err != nil {
			return SQLResponse{}, fail(http.StatusBadGateway, "scan row: %s", redact(err.Error()))
		}
		row := make([]any, len(cols))
		for i, v := range vals {
			if format == "blob" {
				row[i] = v // keep raw bytes
			} else {
				row[i] = jsonValue(v)
			}
		}
		if err := sink.Row(row); err != nil {
			if err == errInlineFull {
				out.Truncated = true
				break
			}
			if err == errTooLarge {
				return SQLResponse{}, fail(http.StatusRequestEntityTooLarge, "result exceeds the size limit; nothing was saved")
			}
			return SQLResponse{}, fail(http.StatusBadRequest, "%v", err)
		}
		out.RowCount++
	}
	if err := rows.Err(); err != nil {
		return SQLResponse{}, fail(http.StatusBadGateway, "query failed: %s", redact(err.Error()))
	}
	if err := sink.Close(&out); err != nil {
		return SQLResponse{}, fail(http.StatusBadRequest, "%v", err)
	}
	if format == "blob" && (out.RowCount != 1 || out.Truncated) {
		return SQLResponse{}, fail(http.StatusBadRequest, "format blob requires exactly one row (got %d%s)", out.RowCount, map[bool]string{true: " or more", false: ""}[out.Truncated])
	}

	if save != nil {
		n, sum, err := save.Commit()
		if err != nil {
			return SQLResponse{}, fail(http.StatusInternalServerError, "save file: %v", err)
		}
		out.SavedPath, out.Bytes, out.SHA256 = req.SavePath, n, sum
		out.Rows, out.CSV = nil, ""
	}
	out.DurationMs = time.Since(start).Milliseconds()
	return out, nil
}

// normalizeParam turns a JSON scalar into a driver value (integers stay int64, not float64).
func normalizeParam(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	switch t := v.(type) {
	case nil, string, bool:
		return t, nil
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i, nil
		}
		return t.Float64()
	default:
		return nil, fmt.Errorf("only scalar parameters are supported")
	}
}

// jsonValue converts a driver value into something JSON/CSV friendly. Binary values that are not
// valid UTF-8 become a Postgres-style hex string (\x...).
func jsonValue(v any) any {
	switch t := v.(type) {
	case []byte:
		if utf8.Valid(t) {
			return string(t)
		}
		return `\x` + hex.EncodeToString(t)
	case time.Time:
		return t.Format(time.RFC3339Nano)
	default:
		return v
	}
}

func cell(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'g', -1, 64)
	default:
		return fmt.Sprint(t)
	}
}

// ---- output sinks ----------------------------------------------------------------------

var errInlineFull = fmt.Errorf("inline output full")

type rowSink interface {
	Row(row []any) error
	Close(out *SQLResponse) error
}

// jsonSink collects rows for an inline JSON response, stopping before it gets too large.
type jsonSink struct {
	out  *SQLResponse
	size int
}

func (s *jsonSink) Row(row []any) error {
	b, _ := json.Marshal(row)
	if s.size+len(b) > inlineSQLBytes {
		return errInlineFull
	}
	s.size += len(b)
	s.out.Rows = append(s.out.Rows, row)
	return nil
}
func (s *jsonSink) Close(*SQLResponse) error { return nil }

// limitWriter fails with errInlineFull once max bytes were written.
type limitWriter struct {
	w   io.Writer
	n   int
	max int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.n+len(p) > l.max {
		return 0, errInlineFull
	}
	l.n += len(p)
	return l.w.Write(p)
}

type csvSink struct {
	cw *csv.Writer
	w  io.Writer
}

func newCSVSink(w io.Writer, cols []string) *csvSink {
	s := &csvSink{cw: csv.NewWriter(w), w: w}
	_ = s.cw.Write(cols)
	return s
}

func (s *csvSink) Row(row []any) error {
	rec := make([]string, len(row))
	for i, v := range row {
		rec[i] = cell(v)
	}
	if err := s.cw.Write(rec); err != nil {
		return err
	}
	s.cw.Flush()
	return s.cw.Error()
}

func (s *csvSink) Close(*SQLResponse) error { s.cw.Flush(); return s.cw.Error() }

// inlineSink returns CSV text in the response.
type inlineSink struct {
	csv *csvSink
	buf *bytes.Buffer
}

func (s *inlineSink) Row(row []any) error { return s.csv.Row(row) }
func (s *inlineSink) Close(out *SQLResponse) error {
	if err := s.csv.Close(out); err != nil && err != errInlineFull {
		return err
	}
	out.CSV = s.buf.String()
	return nil
}

type jsonlSink struct {
	w    io.Writer
	cols []string
}

func (s *jsonlSink) Row(row []any) error {
	obj := make(map[string]any, len(row))
	for i, v := range row {
		obj[s.cols[i]] = v
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	_, err = s.w.Write(append(b, '\n'))
	return err
}
func (s *jsonlSink) Close(*SQLResponse) error { return nil }

// blobSink writes the single value of a single-column query as raw bytes.
type blobSink struct {
	w io.Writer
}

func (s *blobSink) Row(row []any) error {
	if len(row) != 1 {
		return fmt.Errorf("format blob requires a query returning exactly one column")
	}
	switch t := row[0].(type) {
	case []byte:
		_, err := s.w.Write(t)
		return err
	case string:
		_, err := io.WriteString(s.w, t)
		return err
	case nil:
		return fmt.Errorf("format blob: the value is NULL")
	default:
		return fmt.Errorf("format blob requires a bytea or text column")
	}
}
func (s *blobSink) Close(*SQLResponse) error { return nil }
