package connmod

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	Spilled    bool     `json:"spilled,omitempty"` // result was too large to inline: full CSV saved to saved_path, rows is a preview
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

// rowSource is a stream of result rows from a database or a connector process.
type rowSource interface {
	Columns() []string
	// Next returns the next row; ok is false at the end of the result.
	Next() (row []any, ok bool, err error)
	Close() error
}

func isSQLType(t string) bool { return t == "postgres" || t == "sql_command" }

func (m *Module) callSQL(ctx context.Context, req SQLRequest) (SQLResponse, error) {
	c, ok := m.conns[req.Connection]
	if !ok {
		return SQLResponse{}, fail(http.StatusNotFound, "unknown connection %q", req.Connection)
	}
	if !isSQLType(c.Type) {
		return SQLResponse{}, fail(http.StatusBadRequest, "connection %q is of type %q, not a SQL connection", c.Name, c.Type)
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
		var err error
		if params[i], err = normalizeParam(raw); err != nil {
			return SQLResponse{}, fail(http.StatusBadRequest, "params[%d]: %v", i, err)
		}
	}

	maxRows := effectiveMaxRows(c)
	if req.MaxRows > 0 && req.MaxRows < maxRows {
		maxRows = req.MaxRows
	}
	if format == "blob" {
		maxRows = 2 // one row expected; a second one proves the query is not a single-value lookup
	}

	stmt := time.Duration(c.StatementTimeoutSec) * time.Second
	if stmt <= 0 {
		stmt = defaultStatementSecs * time.Second
	}

	release, err := m.acquire(ctx, c.Name)
	if err != nil {
		return SQLResponse{}, err
	}
	defer release()

	var save *savedFile
	if req.SavePath != "" {
		var err error
		if save, err = m.openSave(req.SavePath, req.Overwrite, m.saveLimit()); err != nil {
			return SQLResponse{}, err
		}
		defer save.Abort()
	}

	start := time.Now()
	var (
		src    rowSource
		redact func(string) string
	)
	switch c.Type {
	case "postgres":
		src, redact, err = m.openPostgres(ctx, c, req.Query, params, stmt)
	default:
		src, redact, err = m.openCommand(ctx, c, req, maxRows, stmt)
	}
	if err != nil {
		return SQLResponse{}, err
	}
	defer func() { _ = src.Close() }()

	out, err := m.drain(src, c, format, save, maxRows, redact)
	if err != nil {
		return SQLResponse{}, err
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

// drain pulls rows from src into the sink matching the requested output.
func (m *Module) drain(src rowSource, c config.Connection, format string, save *savedFile, maxRows int, redact func(string) string) (SQLResponse, error) {
	cols := src.Columns()
	out := SQLResponse{Connection: c.Name, Columns: cols}
	var sink rowSink
	var buf *bufferedSink
	switch {
	case format == "blob":
		sink = &blobSink{w: save}
	case save != nil && format == "jsonl":
		sink = &jsonlSink{w: save, cols: cols}
	case save != nil:
		sink = newCSVSink(save, cols)
	default:
		buf = &bufferedSink{m: m, conn: c.Name, cols: cols, wantCSV: format == "csv"}
		sink = buf
		defer buf.abort()
	}

	for {
		row, ok, err := src.Next()
		if err != nil {
			return SQLResponse{}, fail(http.StatusBadGateway, "query failed: %s", redact(err.Error()))
		}
		if !ok {
			break
		}
		if out.RowCount >= maxRows {
			out.Truncated = true
			break
		}
		for i, v := range row {
			if format != "blob" {
				row[i] = jsonValue(v)
			}
		}
		if err := sink.Row(row); err != nil {
			var ae *apiError
			switch {
			case errors.Is(err, errInlineFull):
				out.Truncated = true
				row = nil
			case errors.As(err, &ae):
				return SQLResponse{}, err
			case errors.Is(err, errTooLarge):
				return SQLResponse{}, fail(http.StatusRequestEntityTooLarge, "result exceeds the size limit; nothing was saved. Narrow the query or lower max_rows")
			default:
				return SQLResponse{}, fail(http.StatusBadRequest, "%v", err)
			}
		}
		if row == nil {
			break
		}
		out.RowCount++
	}
	if err := sink.Close(&out); err != nil {
		return SQLResponse{}, fail(http.StatusBadRequest, "%v", err)
	}
	if format == "blob" && (out.RowCount != 1 || out.Truncated) {
		return SQLResponse{}, fail(http.StatusBadRequest, "format blob requires exactly one row (got %d%s)", out.RowCount, map[bool]string{true: " or more", false: ""}[out.Truncated])
	}
	return out, nil
}

// ---- PostgreSQL source -------------------------------------------------------------------

func (m *Module) openPostgres(ctx context.Context, c config.Connection, query string, params []any, stmt time.Duration) (rowSource, func(string) string, error) {
	password, err := m.credential(c)
	if err != nil {
		return nil, nil, err
	}
	redact := redactValues(map[string]string{"CONNECTION_SECRET": password})

	db, err := m.opener(c, password, stmt)
	if err != nil {
		return nil, nil, fail(http.StatusBadGateway, "connect to %q: %s", c.Name, redact(err.Error()))
	}
	pg := &pgSource{db: db}
	pg.ctx, pg.cancel = context.WithTimeout(ctx, stmt+10*time.Second)
	fail2 := func(err error) (rowSource, func(string) string, error) { _ = pg.Close(); return nil, nil, err }

	tx, err := db.BeginTx(pg.ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fail2(fail(http.StatusBadGateway, "begin transaction on %q: %s", c.Name, redact(err.Error())))
	}
	pg.tx = tx
	// A first statement takes the transaction snapshot, after which Postgres refuses
	// "SET TRANSACTION READ WRITE": the agent cannot flip the transaction to writable.
	// The statement timeout is also bounded for this transaction only.
	if _, err := tx.ExecContext(pg.ctx, "SELECT 1"); err != nil {
		return fail2(fail(http.StatusBadGateway, "prepare transaction: %s", redact(err.Error())))
	}
	if _, err := tx.ExecContext(pg.ctx, "SET LOCAL statement_timeout = "+strconv.FormatInt(stmt.Milliseconds(), 10)); err != nil {
		return fail2(fail(http.StatusBadGateway, "prepare transaction: %s", redact(err.Error())))
	}
	rows, err := tx.QueryContext(pg.ctx, query, params...)
	if err != nil {
		return fail2(fail(http.StatusBadRequest, "query failed: %s", redact(err.Error())))
	}
	pg.rows = rows
	if pg.cols, err = rows.Columns(); err != nil {
		return fail2(fail(http.StatusBadGateway, "read columns: %s", redact(err.Error())))
	}
	pg.vals = make([]any, len(pg.cols))
	pg.scan = make([]any, len(pg.cols))
	for i := range pg.scan {
		pg.scan[i] = &pg.vals[i]
	}
	return pg, redact, nil
}

type pgSource struct {
	db     *sql.DB
	tx     *sql.Tx
	rows   *sql.Rows
	ctx    context.Context
	cancel context.CancelFunc
	cols   []string
	vals   []any
	scan   []any
}

func (p *pgSource) Columns() []string { return p.cols }

func (p *pgSource) Next() ([]any, bool, error) {
	if !p.rows.Next() {
		return nil, false, p.rows.Err()
	}
	if err := p.rows.Scan(p.scan...); err != nil {
		return nil, false, err
	}
	row := make([]any, len(p.vals))
	copy(row, p.vals)
	return row, true, nil
}

func (p *pgSource) Close() error {
	if p.rows != nil {
		_ = p.rows.Close()
	}
	if p.tx != nil {
		_ = p.tx.Rollback()
	}
	if p.cancel != nil {
		p.cancel()
	}
	return p.db.Close()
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

// errInlineFull signals that a result cannot be returned inline nor spilled to a file.
var errInlineFull = errors.New("inline output full")

type rowSink interface {
	Row(row []any) error
	Close(out *SQLResponse) error
}

const (
	// previewRows is how many rows are returned inline when a large result is spilled to a file.
	previewRows = 20
	// spillDir is the workspace directory receiving results too large to return inline.
	spillDir = "results"
)

// bufferedSink returns small results inline (JSON rows or CSV text). When the result outgrows
// the inline cap it spills the whole result to a CSV file in the workspace instead, and returns
// only a preview plus the file's metadata: a large result is never silently cut.
type bufferedSink struct {
	m       *Module
	conn    string
	cols    []string
	wantCSV bool

	rows    [][]any
	size    int
	spill   *savedFile
	spillCS *csvSink
	spilled int // rows written to the spill file
	failed  bool
}

func (s *bufferedSink) Row(row []any) error {
	if s.spill != nil {
		return s.spillCS.Row(row)
	}
	b, _ := json.Marshal(row)
	if s.size+len(b) <= inlineSQLBytes {
		s.size += len(b)
		s.rows = append(s.rows, row)
		return nil
	}
	// Outgrew the inline cap: move everything into a file and keep streaming into it.
	name := fmt.Sprintf("%s/%s-%s-%s.csv", spillDir, s.conn, time.Now().UTC().Format("20060102T150405Z"), randHex(4))
	f, err := s.m.openSave(name, false, s.m.saveLimit())
	if err != nil {
		// The policy forbids this location (allow_paths) or the workspace is full:
		// fall back to a bounded, explicitly truncated inline result.
		return errInlineFull
	}
	s.spill, s.spillCS = f, newCSVSink(f, s.cols)
	for _, r := range s.rows {
		if err := s.spillCS.Row(r); err != nil {
			return err
		}
	}
	return s.spillCS.Row(row)
}

func (s *bufferedSink) Close(out *SQLResponse) error {
	if s.spill != nil {
		if err := s.spillCS.Close(out); err != nil {
			return err
		}
		n, sum, err := s.spill.Commit()
		if err != nil {
			return err
		}
		out.SavedPath = s.spill.rel
		out.Bytes, out.SHA256, out.Spilled = n, sum, true
		if len(s.rows) > previewRows {
			s.rows = s.rows[:previewRows]
		}
		out.Rows = s.rows
		return nil
	}
	if s.wantCSV {
		buf := &bytes.Buffer{}
		cs := newCSVSink(buf, s.cols)
		for _, r := range s.rows {
			if err := cs.Row(r); err != nil {
				return err
			}
		}
		if err := cs.Close(out); err != nil {
			return err
		}
		out.CSV = buf.String()
		return nil
	}
	out.Rows = s.rows
	return nil
}

func (s *bufferedSink) abort() {
	if s.spill != nil {
		s.spill.Abort()
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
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
