package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	_ "modernc.org/sqlite"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/store"
)

// ---------------------------------------------------------------------------
// Postgres-dialect verifying sql/driver proxy backed by in-memory SQLite
// ---------------------------------------------------------------------------

var rePGParam = regexp.MustCompile(`\$\d+`)

type pgProxyConnector struct {
	mu      sync.Mutex
	backing *sql.DB
	queries []string
	locks   int
	unlocks int
}

func newPGProxyDB(t *testing.T) (*sql.DB, *pgProxyConnector) {
	t.Helper()
	backing, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite backing: %v", err)
	}
	backing.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = backing.Close() })

	proxy := &pgProxyConnector{backing: backing}
	db := sql.OpenDB(proxy)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db, proxy
}

func (p *pgProxyConnector) Connect(context.Context) (driver.Conn, error) {
	return &pgProxyConn{p: p}, nil
}
func (p *pgProxyConnector) Driver() driver.Driver { return nil }

func (p *pgProxyConnector) translate(query string) string {
	p.mu.Lock()
	p.queries = append(p.queries, query)
	p.mu.Unlock()

	q := strings.ReplaceAll(query, "BYTEA", "BLOB")
	q = rePGParam.ReplaceAllString(q, "?")
	return q
}

type pgProxyConn struct {
	p  *pgProxyConnector
	tx *sql.Tx
}

func (c *pgProxyConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c *pgProxyConn) Close() error                        { return nil }
func (c *pgProxyConn) Begin() (driver.Tx, error)           { return c.BeginTx(context.Background(), driver.TxOptions{}) }

func (c *pgProxyConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	tx, err := c.p.backing.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	c.tx = tx
	return &pgProxyTx{c: c, tx: tx}, nil
}

func (c *pgProxyConn) ExecContext(ctx context.Context, query string, named []driver.NamedValue) (driver.Result, error) {
	q := c.p.translate(query)
	args := namedValuesToAny(named)
	if c.tx != nil {
		return c.tx.ExecContext(ctx, q, args...)
	}
	return c.p.backing.ExecContext(ctx, q, args...)
}

func (c *pgProxyConn) QueryContext(ctx context.Context, query string, named []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "pg_advisory_lock") {
		c.p.mu.Lock()
		c.p.locks++
		c.p.queries = append(c.p.queries, query)
		c.p.mu.Unlock()
		return &staticSingleRows{cols: []string{"pg_advisory_lock"}, val: int64(1)}, nil
	}
	if strings.Contains(query, "pg_advisory_unlock") {
		c.p.mu.Lock()
		c.p.unlocks++
		c.p.queries = append(c.p.queries, query)
		c.p.mu.Unlock()
		return &staticSingleRows{cols: []string{"pg_advisory_unlock"}, val: true}, nil
	}

	q := c.p.translate(query)
	args := namedValuesToAny(named)
	var (
		rows *sql.Rows
		err  error
	)
	if c.tx != nil {
		rows, err = c.tx.QueryContext(ctx, q, args...)
	} else {
		rows, err = c.p.backing.QueryContext(ctx, q, args...)
	}
	if err != nil {
		return nil, err
	}
	return &sqlRowsWrapper{rows: rows}, nil
}

type pgProxyTx struct {
	c  *pgProxyConn
	tx *sql.Tx
}

func (t *pgProxyTx) Commit() error   { t.c.tx = nil; return t.tx.Commit() }
func (t *pgProxyTx) Rollback() error { t.c.tx = nil; return t.tx.Rollback() }

type staticSingleRows struct {
	cols []string
	val  driver.Value
	done bool
}

func (r *staticSingleRows) Columns() []string { return r.cols }
func (r *staticSingleRows) Close() error      { return nil }
func (r *staticSingleRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}

type sqlRowsWrapper struct {
	rows *sql.Rows
}

func (w *sqlRowsWrapper) Columns() []string {
	cols, _ := w.rows.Columns()
	return cols
}

func (w *sqlRowsWrapper) Close() error { return w.rows.Close() }

func (w *sqlRowsWrapper) Next(dest []driver.Value) error {
	if !w.rows.Next() {
		if err := w.rows.Err(); err != nil {
			return err
		}
		return io.EOF
	}
	ptrs := make([]any, len(dest))
	vals := make([]any, len(dest))
	for i := range ptrs {
		ptrs[i] = &vals[i]
	}
	if err := w.rows.Scan(ptrs...); err != nil {
		return err
	}
	for i, v := range vals {
		dest[i] = normalizeDriverValue(v)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestValidateDSNAndOpenErrors(t *testing.T) {
	ctx := context.Background()
	for _, valid := range []string{
		"postgres://user@localhost:5432/gagdb?sslmode=disable",
		"postgresql://localhost/gagdb",
		"host=localhost port=5432 dbname=gagdb user=gag",
	} {
		if err := ValidateDSN(valid); err != nil {
			t.Fatalf("ValidateDSN(%q) unexpected error: %v", valid, err)
		}
	}
	for _, bad := range []string{"", "   ", "postgres://", "not-a-dsn", "postgres://[::1"} {
		if err := ValidateDSN(bad); !errors.Is(err, spi.ErrInvalidArgument) {
			t.Fatalf("ValidateDSN(%q) = %v, want ErrInvalidArgument", bad, err)
		}
	}

	if _, err := OpenWithDB(ctx, nil, OpenOptions{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("OpenWithDB(nil) = %v, want ErrInvalidArgument", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Open(canceled, "postgres://localhost/db", OpenOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Open(canceled) = %v", err)
	}
	if _, err := OpenPostgres(ctx, "", OpenOptions{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("OpenPostgres('') = %v", err)
	}
	// Unreachable local port exercises pgx.ParseConfig + sql.OpenDB + Ping failure cleanly.
	shortCtx, cancel2 := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel2()
	if _, err := OpenPostgres(shortCtx, "postgres://user@127.0.0.1:1/gagdb?connect_timeout=1", OpenOptions{
		MaxOpenConns:    2,
		MaxIdleConns:    1,
		ConnMaxLifetime: time.Minute,
	}); err == nil {
		t.Fatalf("expected ping error against closed port")
	}
}

func TestPostgresDialectFullContractSuite(t *testing.T) {
	ctx := context.Background()
	db, proxy := newPGProxyDB(t)

	k1 := make([]byte, 32)
	k2 := make([]byte, 32)
	for i := range k1 {
		k1[i] = byte(i + 1)
		k2[i] = byte(i + 40)
	}
	kr, err := store.NewKeyRing("pg-k1", map[string][]byte{"pg-k1": k1})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	st, err := OpenWithDB(ctx, db, OpenOptions{
		MaxOpenConns:    4,
		MaxIdleConns:    2,
		ConnMaxLifetime: 5 * time.Minute,
		KeyRing:         kr,
		Clock:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("OpenWithDB(postgres): %v", err)
	}
	if st.Dialect() != store.DialectPostgres {
		t.Fatalf("Dialect = %q, want postgres", st.Dialect())
	}

	// Verify pg_advisory_lock & pg_advisory_unlock executed during Migrate!
	if proxy.locks == 0 || proxy.unlocks == 0 || proxy.locks != proxy.unlocks {
		t.Fatalf("expected balanced pg_advisory_lock/unlock, got locks=%d unlocks=%d", proxy.locks, proxy.unlocks)
	}

	// Verify $1 placeholders appeared in emitted Postgres queries.
	foundDollar := false
	for _, q := range proxy.queries {
		if strings.Contains(q, "$1") {
			foundDollar = true
			break
		}
	}
	if !foundDollar {
		t.Fatalf("expected PostgreSQL $1 placeholders in executed SQL")
	}

	// Execute full SPI contract over DialectPostgres:
	s1, err := st.CreateSession(ctx, spi.SessionRecord{
		ID:       "pg-s1",
		OwnerID:  "org:alice",
		Title:    "Postgres 配置迁移与 ErrLeaseLost",
		Taxonomy: []string{"ha"},
		Intent:   "ops",
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	s1, err = st.AppendMessage(ctx, "org:alice", s1.ID, s1.ContentRev, spi.MessageRecord{
		ID:      "pg-m1",
		Role:    "user",
		Content: "Testing PostgreSQL adapter with snake_case and http.Handler",
	})
	if err != nil || s1.ContentRev != 2 {
		t.Fatalf("AppendMessage = (%+v, %v)", s1, err)
	}

	// Metadata patch keeps content_rev unchanged.
	pin := true
	s1, err = st.PatchMetadata(ctx, "org:alice", s1.ID, spi.MetadataPatch{Pinned: &pin})
	if err != nil || !s1.Pinned || s1.ContentRev != 2 {
		t.Fatalf("PatchMetadata = (%+v, %v)", s1, err)
	}

	// NextEventSeq monotonic.
	seq1, err := st.NextEventSeq(ctx, "org:alice", s1.ID)
	seq2, err2 := st.NextEventSeq(ctx, "org:alice", s1.ID)
	if err != nil || err2 != nil || seq1 != 1 || seq2 != 2 {
		t.Fatalf("NextEventSeq = (%d,%v) (%d,%v)", seq1, err, seq2, err2)
	}

	// Upsert checkpoint (ON CONFLICT(run_id) DO UPDATE).
	cp := spi.RunCheckpoint{
		RunID:         "pg-run-1",
		SessionID:     s1.ID,
		OwnerID:       "org:alice",
		CheckpointSeq: 1,
		Status:        "running",
		Snapshot:      &events.SnapshotPayload{RunID: "pg-run-1", SessionID: s1.ID},
	}
	if err := st.SaveCheckpoint(ctx, cp); err != nil {
		t.Fatalf("SaveCheckpoint 1: %v", err)
	}
	cp.CheckpointSeq = 2
	cp.Status = "done"
	if err := st.SaveCheckpoint(ctx, cp); err != nil {
		t.Fatalf("SaveCheckpoint 2 (upsert): %v", err)
	}
	gotCP, err := st.LoadCheckpoint(ctx, "org:alice", "pg-run-1")
	if err != nil || gotCP.CheckpointSeq != 2 || gotCP.Status != "done" {
		t.Fatalf("LoadCheckpoint = (%+v, %v)", gotCP, err)
	}

	// Search + RotateKeys over DialectPostgres.
	hits, err := st.Search(ctx, "org:alice", "http.Handler", 5)
	if err != nil || len(hits) != 1 || hits[0].ID != s1.ID {
		t.Fatalf("Search = (%+v, %v)", hits, err)
	}
	if err := kr.AddKey("pg-k2", k2, true); err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	rot, err := st.RotateKeys(ctx, 10)
	if err != nil || rot.SessionsRotated != 1 || rot.MessagesRotated != 1 || rot.CheckpointsRotated != 1 {
		t.Fatalf("RotateKeys = (%+v, %v)", rot, err)
	}

	// AutoArchive pinned exemption + soft delete no-zombie.
	if _, err := st.CreateSession(ctx, spi.SessionRecord{
		ID:           "pg-s2-old",
		OwnerID:      "org:alice",
		Title:        "Old unpinned",
		LastActiveAt: now.Add(-60 * 24 * time.Hour),
	}); err != nil {
		t.Fatalf("CreateSession s2: %v", err)
	}
	ar, err := st.RunAutoArchive(ctx, "org:alice", spi.AutoArchiveOpts{InactiveDays: 30, Now: now})
	if err != nil || ar.Count != 1 || ar.ArchivedIDs[0] != "pg-s2-old" {
		t.Fatalf("RunAutoArchive = (%+v, %v)", ar, err)
	}
	if err := st.SoftDeleteSession(ctx, "org:alice", s1.ID); err != nil {
		t.Fatalf("SoftDeleteSession: %v", err)
	}
	if _, err := st.AppendMessage(ctx, "org:alice", s1.ID, s1.ContentRev, spi.MessageRecord{ID: "z", Role: "user", Content: "z"}); !errors.Is(err, spi.ErrSessionDeleted) {
		t.Fatalf("zombie AppendMessage err = %v, want ErrSessionDeleted", err)
	}
}

// ---------------------------------------------------------------------------
// Direct unit tests for pgxConnector / pgxDriverConn / pgxDriverRows / pgxDriverTx
// ---------------------------------------------------------------------------

type fakePGXConn struct {
	closed bool
	pingOK bool
	txErr  error
}

func (f *fakePGXConn) Exec(_ context.Context, _ string, _ ...any) (pgconn.CommandTag, error) {
	return pgconn.NewCommandTag("UPDATE 1"), nil
}
func (f *fakePGXConn) Query(_ context.Context, _ string, _ ...any) (pgx.Rows, error) {
	return &fakePGXRows{vals: [][]any{{int32(7), "ok", int16(2), int8(1), uint32(3), uint64(4), float32(1.5), struct{ X int }{1}}}}, nil
}
func (f *fakePGXConn) BeginTx(_ context.Context, _ pgx.TxOptions) (pgx.Tx, error) {
	if f.txErr != nil {
		return nil, f.txErr
	}
	return &fakePGXTx{conn: f}, nil
}
func (f *fakePGXConn) Ping(context.Context) error {
	if !f.pingOK {
		return errors.New("ping fail")
	}
	return nil
}
func (f *fakePGXConn) Close(context.Context) error {
	f.closed = true
	return nil
}

type fakePGXTx struct {
	pgx.Tx
	conn *fakePGXConn
}

func (t *fakePGXTx) Commit(context.Context) error   { return nil }
func (t *fakePGXTx) Rollback(context.Context) error { return nil }
func (t *fakePGXTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return t.conn.Exec(ctx, sql, args...)
}
func (t *fakePGXTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return t.conn.Query(ctx, sql, args...)
}

type fakePGXRows struct {
	pgx.Rows
	vals [][]any
	idx  int
	err  error
}

func (r *fakePGXRows) FieldDescriptions() []pgconn.FieldDescription {
	return []pgconn.FieldDescription{
		{Name: "c1"}, {Name: "c2"}, {Name: "c3"}, {Name: "c4"},
		{Name: "c5"}, {Name: "c6"}, {Name: "c7"}, {Name: "c8"},
	}
}
func (r *fakePGXRows) Next() bool {
	if r.idx >= len(r.vals) {
		return false
	}
	r.idx++
	return true
}
func (r *fakePGXRows) Values() ([]any, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.vals[r.idx-1], nil
}
func (r *fakePGXRows) Close()     {}
func (r *fakePGXRows) Err() error { return r.err }

func TestPGXDriverGlueAdapter(t *testing.T) {
	ctx := context.Background()
	fake := &fakePGXConn{pingOK: true}
	connector := newPGXConnector(nil, func(context.Context, *pgx.ConnConfig) (pgxConn, error) {
		return fake, nil
	})
	if connector.Driver() == nil {
		t.Fatalf("Driver() returned nil")
	}
	db := sql.OpenDB(connector)
	defer db.Close()

	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("PingContext: %v", err)
	}
	res, err := db.ExecContext(ctx, "UPDATE t SET a = $1", 1)
	if err != nil {
		t.Fatalf("ExecContext: %v", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("RowsAffected = %d, want 1", n)
	}

	rows, err := db.QueryContext(ctx, "SELECT 1")
	if err != nil {
		t.Fatalf("QueryContext: %v", err)
	}
	if !rows.Next() {
		t.Fatalf("expected row")
	}
	var c1, c3, c4, c5, c6 int64
	var c2, c8 string
	var c7 float64
	if err := rows.Scan(&c1, &c2, &c3, &c4, &c5, &c6, &c7, &c8); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if c1 != 7 || c2 != "ok" || c6 != 4 {
		t.Fatalf("unexpected scanned values: %d %q %d", c1, c2, c6)
	}
	_ = rows.Close()

	// Transaction commit & rollback paths.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE t SET a = $1", 2); err != nil {
		t.Fatalf("tx.ExecContext: %v", err)
	}
	r2, err := tx.QueryContext(ctx, "SELECT 1")
	if err != nil {
		t.Fatalf("tx.QueryContext: %v", err)
	}
	_ = r2.Close()
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	tx2, err := db.Begin()
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := tx2.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}

	// Prepare unsupported check.
	if _, err := (&pgxDriverConn{conn: fake}).Prepare("SELECT 1"); err == nil {
		t.Fatalf("expected Prepare unsupported error")
	}
	// Direct Begin() + BeginTx error + Exec/Query errors + Rows Next/Values errors.
	drvConn := &pgxDriverConn{conn: fake}
	txDirect, err := drvConn.Begin()
	if err != nil {
		t.Fatalf("direct Begin: %v", err)
	}
	_ = txDirect.Rollback()

	errFake := &fakePGXConn{pingOK: false, txErr: errors.New("tx failed")}
	if _, err := (&pgxDriverConn{conn: errFake}).BeginTx(ctx, driver.TxOptions{}); err == nil {
		t.Fatalf("expected BeginTx error")
	}
	shortRows := &pgxDriverRows{rows: &fakePGXRows{vals: [][]any{{int32(1)}}}}
	dest := make([]driver.Value, 2)
	if err := shortRows.Next(dest); err != nil || dest[0] != int64(1) || dest[1] != nil {
		t.Fatalf("shortRows.Next = %v dest=%v", err, dest)
	}
	if err := shortRows.Next(dest); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
	errRows := &pgxDriverRows{rows: &fakePGXRows{vals: [][]any{{1}}, err: errors.New("row fail")}}
	if err := errRows.Next(dest); err == nil {
		t.Fatalf("expected Values error")
	}
	errEOF := &pgxDriverRows{rows: &fakePGXRows{err: errors.New("cursor fail")}}
	if err := errEOF.Next(dest); err == nil {
		t.Fatalf("expected cursor error")
	}

	// Exercise openPostgresWithDialer success (with SkipAutoMigrate) and nil ctx.
	stOK, err := openPostgresWithDialer(nil, "postgres://user@localhost:5432/gagdb", OpenOptions{
		SkipAutoMigrate: true,
	}, func(context.Context, *pgx.ConnConfig) (pgxConn, error) {
		return &fakePGXConn{pingOK: true}, nil
	})
	if err != nil {
		t.Fatalf("openPostgresWithDialer success path: %v", err)
	}
	_ = stOK.Close()

	// Exercise openPostgresWithDialer ping error path.
	if _, err := openPostgresWithDialer(ctx, "postgres://user@localhost:5432/gagdb", OpenOptions{}, func(context.Context, *pgx.ConnConfig) (pgxConn, error) {
		return &fakePGXConn{pingOK: false}, nil
	}); err == nil {
		t.Fatalf("expected ping error from fakePGXConn")
	}

	// StaticDriver bad DSN check.
	if _, err := (pgxStaticDriver{}).Open("postgres://[::1"); err == nil {
		t.Fatalf("expected Open bad DSN error")
	}
	// normalizeDriverValue int case.
	if v := normalizeDriverValue(int(9)); v != int64(9) {
		t.Fatalf("normalizeDriverValue(int) = %#v", v)
	}
	_ = fmt.Sprint(fake.closed)
}
