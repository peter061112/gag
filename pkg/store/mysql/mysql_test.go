package mysql

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/store"
)

// ---------------------------------------------------------------------------
// MySQL-dialect verifying sql/driver proxy backed by in-memory SQLite
// ---------------------------------------------------------------------------

type mysqlProxyConnector struct {
	mu      sync.Mutex
	backing *sql.DB
	queries []string
	locks   int
	unlocks int
}

func newMySQLProxyDB(t *testing.T) (*sql.DB, *mysqlProxyConnector) {
	t.Helper()
	backing, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite backing: %v", err)
	}
	backing.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = backing.Close() })

	proxy := &mysqlProxyConnector{backing: backing}
	db := sql.OpenDB(proxy)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db, proxy
}

func (p *mysqlProxyConnector) Connect(context.Context) (driver.Conn, error) {
	return &mysqlProxyConn{p: p}, nil
}
func (p *mysqlProxyConnector) Driver() driver.Driver { return nil }

func (p *mysqlProxyConnector) translate(query string) string {
	p.mu.Lock()
	p.queries = append(p.queries, query)
	p.mu.Unlock()

	q := query
	q = strings.ReplaceAll(q, "VARCHAR(191)", "TEXT")
	q = strings.ReplaceAll(q, "VARCHAR(40)", "TEXT")
	q = strings.ReplaceAll(q, "LONGTEXT", "TEXT")
	q = strings.ReplaceAll(q, "LONGBLOB", "BLOB")
	if strings.HasPrefix(strings.TrimSpace(q), "CREATE INDEX ") && !strings.Contains(q, "IF NOT EXISTS") {
		q = strings.Replace(q, "CREATE INDEX ", "CREATE INDEX IF NOT EXISTS ", 1)
	}
	if idx := strings.Index(q, " ON DUPLICATE KEY UPDATE"); idx >= 0 {
		prefix := q[:idx]
		if strings.Contains(prefix, "INTO run_checkpoints") {
			q = prefix + ` ON CONFLICT(run_id) DO UPDATE SET
				session_id = excluded.session_id,
				checkpoint_seq = excluded.checkpoint_seq,
				leaf_entry_id = excluded.leaf_entry_id,
				completed_tool_call_ids = excluded.completed_tool_call_ids,
				pending_approval_id = excluded.pending_approval_id,
				pending_ask_user_id = excluded.pending_ask_user_id,
				content_rev = excluded.content_rev,
				status = excluded.status,
				snapshot = excluded.snapshot,
				key_id = excluded.key_id,
				updated_at = excluded.updated_at`
		} else if strings.Contains(prefix, "INTO session_blobs") {
			q = prefix + ` ON CONFLICT(session_id, blob_id) DO NOTHING`
		}
	}
	return q
}

type mysqlProxyConn struct {
	p  *mysqlProxyConnector
	tx *sql.Tx
}

func (c *mysqlProxyConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c *mysqlProxyConn) Close() error                        { return nil }
func (c *mysqlProxyConn) Begin() (driver.Tx, error)           { return c.BeginTx(context.Background(), driver.TxOptions{}) }

func (c *mysqlProxyConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	tx, err := c.p.backing.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	c.tx = tx
	return &mysqlProxyTx{c: c, tx: tx}, nil
}

func (c *mysqlProxyConn) ExecContext(ctx context.Context, query string, named []driver.NamedValue) (driver.Result, error) {
	q := c.p.translate(query)
	args := make([]any, len(named))
	for i, nv := range named {
		args[i] = nv.Value
	}
	if c.tx != nil {
		return c.tx.ExecContext(ctx, q, args...)
	}
	return c.p.backing.ExecContext(ctx, q, args...)
}

func (c *mysqlProxyConn) QueryContext(ctx context.Context, query string, named []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "GET_LOCK(") {
		c.p.mu.Lock()
		c.p.locks++
		c.p.queries = append(c.p.queries, query)
		c.p.mu.Unlock()
		return &singleValRows{col: "GET_LOCK", val: int64(1)}, nil
	}
	if strings.Contains(query, "RELEASE_LOCK(") {
		c.p.mu.Lock()
		c.p.unlocks++
		c.p.queries = append(c.p.queries, query)
		c.p.mu.Unlock()
		return &singleValRows{col: "RELEASE_LOCK", val: int64(1)}, nil
	}

	q := c.p.translate(query)
	args := make([]any, len(named))
	for i, nv := range named {
		args[i] = nv.Value
	}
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
	return &wrappedRows{rows: rows}, nil
}

type mysqlProxyTx struct {
	c  *mysqlProxyConn
	tx *sql.Tx
}

func (t *mysqlProxyTx) Commit() error   { t.c.tx = nil; return t.tx.Commit() }
func (t *mysqlProxyTx) Rollback() error { t.c.tx = nil; return t.tx.Rollback() }

type singleValRows struct {
	col  string
	val  driver.Value
	done bool
}

func (r *singleValRows) Columns() []string { return []string{r.col} }
func (r *singleValRows) Close() error      { return nil }
func (r *singleValRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}

type wrappedRows struct {
	rows *sql.Rows
}

func (w *wrappedRows) Columns() []string { cols, _ := w.rows.Columns(); return cols }
func (w *wrappedRows) Close() error      { return w.rows.Close() }
func (w *wrappedRows) Next(dest []driver.Value) error {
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
		dest[i] = v
	}
	return nil
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestNormalizeDSNAndOpenErrors(t *testing.T) {
	ctx := context.Background()

	norm, err := NormalizeDSN("gag:pass@tcp(127.0.0.1:3306)/gagdb")
	if err != nil {
		t.Fatalf("NormalizeDSN: %v", err)
	}
	if !strings.Contains(norm, "parseTime=true") || !strings.Contains(norm, "charset=utf8mb4") {
		t.Fatalf("normalized DSN missing parseTime/charset: %q", norm)
	}

	if _, err := NormalizeDSN(""); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("empty DSN err = %v", err)
	}
	if _, err := NormalizeDSN("not-valid-dsn"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("invalid DSN err = %v", err)
	}
	if _, err := NormalizeDSN("gag@tcp(127.0.0.1:3306)/gagdb?multiStatements=true"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("multiStatements=true err = %v, want ErrInvalidArgument", err)
	}

	if _, err := OpenWithDB(ctx, nil, OpenOptions{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("OpenWithDB(nil) = %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Open(canceled, "gag@tcp(127.0.0.1:3306)/gagdb", OpenOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Open(canceled) = %v", err)
	}
	if _, err := OpenMySQL(ctx, "", OpenOptions{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("OpenMySQL('') = %v", err)
	}

	// Unreachable port fails ping cleanly.
	shortCtx, cancel2 := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel2()
	if _, err := OpenMySQL(shortCtx, "gag@tcp(127.0.0.1:1)/gagdb?timeout=100ms", OpenOptions{
		MaxOpenConns:    2,
		MaxIdleConns:    1,
		ConnMaxLifetime: time.Minute,
	}); err == nil {
		t.Fatalf("expected ping error against closed port")
	}

	// Exercise OpenMySQL success path & sql.Open error path via openSQLDB hook.
	origOpen := openSQLDB
	t.Cleanup(func() { openSQLDB = origOpen })

	openSQLDB = func(string, string) (*sql.DB, error) {
		return nil, errors.New("driver unavailable")
	}
	if _, err := OpenMySQL(ctx, "gag@tcp(127.0.0.1:3306)/gagdb", OpenOptions{}); err == nil {
		t.Fatalf("expected open error")
	}

	openSQLDB = func(string, string) (*sql.DB, error) {
		proxyDB, _ := newMySQLProxyDB(t)
		return proxyDB, nil
	}
	stOK, err := OpenMySQL(nil, "gag@tcp(127.0.0.1:3306)/gagdb", OpenOptions{MaxOpenConns: 2})
	if err != nil {
		t.Fatalf("OpenMySQL via proxy hook: %v", err)
	}
	if stOK.Dialect() != store.DialectMySQL {
		t.Fatalf("unexpected dialect %q", stOK.Dialect())
	}
}

func TestMySQLDialectFullContractSuite(t *testing.T) {
	ctx := context.Background()
	db, proxy := newMySQLProxyDB(t)

	k1 := make([]byte, 32)
	k2 := make([]byte, 32)
	for i := range k1 {
		k1[i] = byte(i + 5)
		k2[i] = byte(i + 77)
	}
	kr, err := store.NewKeyRing("my-k1", map[string][]byte{"my-k1": k1})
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
		t.Fatalf("OpenWithDB(mysql): %v", err)
	}
	if st.Dialect() != store.DialectMySQL {
		t.Fatalf("Dialect = %q, want mysql", st.Dialect())
	}

	// Verify GET_LOCK / RELEASE_LOCK executed during Migrate!
	if proxy.locks == 0 || proxy.unlocks == 0 || proxy.locks != proxy.unlocks {
		t.Fatalf("expected balanced GET_LOCK/RELEASE_LOCK, got locks=%d unlocks=%d", proxy.locks, proxy.unlocks)
	}

	// Verify VARCHAR(191) and ON DUPLICATE KEY UPDATE dialect DDL/SQL.
	sawVarchar := false
	for _, q := range proxy.queries {
		if strings.Contains(q, "VARCHAR(191)") {
			sawVarchar = true
		}
		if strings.Contains(q, "$1") {
			t.Fatalf("MySQL emitted PostgreSQL $1 placeholder in query: %s", q)
		}
	}
	if !sawVarchar {
		t.Fatalf("expected MySQL VARCHAR(191) DDL in migrations")
	}

	s1, err := st.CreateSession(ctx, spi.SessionRecord{
		ID:       "my-s1",
		OwnerID:  "org:bob",
		Title:    "MySQL 配置迁移",
		Taxonomy: []string{"db"},
		Intent:   "ops",
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	s1, err = st.AppendMessage(ctx, "org:bob", s1.ID, s1.ContentRev, spi.MessageRecord{
		ID:      "my-m1",
		Role:    "user",
		Content: "ErrLeaseLost observed in MySQL worker",
	})
	if err != nil || s1.ContentRev != 2 {
		t.Fatalf("AppendMessage = (%+v, %v)", s1, err)
	}

	// Metadata patch keeps content_rev at 2.
	pin := true
	s1, err = st.PatchMetadata(ctx, "org:bob", s1.ID, spi.MetadataPatch{Pinned: &pin})
	if err != nil || !s1.Pinned || s1.ContentRev != 2 {
		t.Fatalf("PatchMetadata = (%+v, %v)", s1, err)
	}

	// Monotonic event_seq.
	seq1, err := st.NextEventSeq(ctx, "org:bob", s1.ID)
	seq2, err2 := st.NextEventSeq(ctx, "org:bob", s1.ID)
	if err != nil || err2 != nil || seq1 != 1 || seq2 != 2 {
		t.Fatalf("NextEventSeq = (%d,%v) (%d,%v)", seq1, err, seq2, err2)
	}

	// Upsert checkpoint via ON DUPLICATE KEY UPDATE.
	cp := spi.RunCheckpoint{
		RunID:         "my-run-1",
		SessionID:     s1.ID,
		OwnerID:       "org:bob",
		CheckpointSeq: 1,
		Status:        "running",
		Snapshot:      &events.SnapshotPayload{RunID: "my-run-1", SessionID: s1.ID},
	}
	if err := st.SaveCheckpoint(ctx, cp); err != nil {
		t.Fatalf("SaveCheckpoint 1: %v", err)
	}
	cp.CheckpointSeq = 3
	if err := st.SaveCheckpoint(ctx, cp); err != nil {
		t.Fatalf("SaveCheckpoint 2: %v", err)
	}
	sawOnDup := false
	for _, q := range proxy.queries {
		if strings.Contains(q, "ON DUPLICATE KEY UPDATE") {
			sawOnDup = true
			break
		}
	}
	if !sawOnDup {
		t.Fatalf("expected MySQL ON DUPLICATE KEY UPDATE in checkpoint upsert")
	}
	gotCP, err := st.LoadCheckpoint(ctx, "org:bob", "my-run-1")
	if err != nil || gotCP.CheckpointSeq != 3 {
		t.Fatalf("LoadCheckpoint = (%+v, %v)", gotCP, err)
	}

	// RotateKeys & Search.
	if err := kr.AddKey("my-k2", k2, true); err != nil {
		t.Fatalf("AddKey: %v", err)
	}
	rot, err := st.RotateKeys(ctx, 10)
	if err != nil || rot.SessionsRotated != 1 || rot.MessagesRotated != 1 || rot.CheckpointsRotated != 1 {
		t.Fatalf("RotateKeys = (%+v, %v)", rot, err)
	}
	hits, err := st.Search(ctx, "org:bob", "ErrLeaseLost", 5)
	if err != nil || len(hits) != 1 {
		t.Fatalf("Search = (%+v, %v)", hits, err)
	}

	// Soft-delete blocks zombie resurrection.
	if err := st.SoftDeleteSession(ctx, "org:bob", s1.ID); err != nil {
		t.Fatalf("SoftDeleteSession: %v", err)
	}
	if _, err := st.AppendMessage(ctx, "org:bob", s1.ID, s1.ContentRev, spi.MessageRecord{ID: "z", Role: "user", Content: "z"}); !errors.Is(err, spi.ErrSessionDeleted) {
		t.Fatalf("zombie err = %v, want ErrSessionDeleted", err)
	}
}
