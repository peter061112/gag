package store_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/store"
	"github.com/peter061112/gag/pkg/telemetry"
)

func openTestSQLite(t *testing.T, cfg store.SQLStoreConfig) *store.SQLStore {
	t.Helper()
	db, err := sql.Open("sqlite", "file::memory:?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatalf("sql.Open sqlite: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	cfg.DB = db
	if cfg.Dialect == "" {
		cfg.Dialect = store.DialectSQLite
	}
	st, err := store.NewSQLStore(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewSQLStore: %v", err)
	}
	return st
}

func TestSQLStoreFullLifecycleSearchJSONLAndMetrics(t *testing.T) {
	ctx := context.Background()
	reg := telemetry.NewRegistry()
	jsonlDir := filepath.Join(t.TempDir(), "jsonl")

	base := time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC)
	cur := base
	clk := func() time.Time {
		cur = cur.Add(time.Second)
		return cur
	}

	st := openTestSQLite(t, store.SQLStoreConfig{
		JSONLDir: jsonlDir,
		Clock:    clk,
		Registry: reg,
	})
	if st.DB() == nil || st.Dialect() != store.DialectSQLite || st.KeyRing() != nil {
		t.Fatalf("unexpected accessors on plaintext SQLStore")
	}

	// Migrations info & idempotency.
	ver, err := st.SchemaVersion(nil)
	if err != nil || ver != 3 {
		t.Fatalf("SchemaVersion = (%d, %v), want 3", ver, err)
	}
	migs, err := st.AppliedMigrations(nil)
	if err != nil || len(migs) != 3 {
		t.Fatalf("AppliedMigrations = (%d, %v)", len(migs), err)
	}
	if err := st.Migrate(nil); err != nil {
		t.Fatalf("idempotent Migrate: %v", err)
	}

	// Create sessions with varied metadata.
	s1, err := st.CreateSession(nil, spi.SessionRecord{
		ID:       "s1",
		OwnerID:  "u1",
		Title:    "系统配置迁移方案",
		Pinned:   true,
		SortOrder: 5,
		IsPublic: true,
		Taxonomy: []string{"ops", "db"},
		Intent:   "migration",
	})
	if err != nil || s1.ContentRev != 1 {
		t.Fatalf("CreateSession s1 = (%+v, %v)", s1, err)
	}
	if _, err := st.CreateSession(ctx, spi.SessionRecord{ID: "s1", OwnerID: "u1"}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("dup CreateSession = %v", err)
	}
	if _, err := st.CreateSession(ctx, spi.SessionRecord{ID: "", OwnerID: "u1"}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("empty id CreateSession = %v", err)
	}

	s2, err := st.CreateSession(ctx, spi.SessionRecord{
		ID:        "s2",
		OwnerID:   "u1",
		Title:     "普通会话",
		SortOrder: 10,
		Taxonomy:  []string{"general"},
		Intent:    "chat",
	})
	if err != nil {
		t.Fatalf("CreateSession s2: %v", err)
	}

	// Append messages + SwitchHead + NextEventSeq.
	s1, err = st.AppendMessage(nil, "u1", "s1", s1.ContentRev, spi.MessageRecord{
		ID:      "m1",
		Role:    "user",
		Content: "排查 ErrLeaseLost 以及 http.Handler 报错",
		Payload: json.RawMessage(`{"k":"v"}`),
	})
	if err != nil || s1.ContentRev != 2 {
		t.Fatalf("AppendMessage m1 = (%+v, %v)", s1, err)
	}
	s1, err = st.AppendMessage(ctx, "u1", "s1", s1.ContentRev, spi.MessageRecord{
		ID:       "m2",
		ParentID: "m1",
		Role:     "assistant",
		Content:  "完成 snake_case 参数修复",
		Tainted:  true,
	})
	if err != nil || !s1.Tainted || s1.ContentRev != 3 {
		t.Fatalf("AppendMessage m2 = (%+v, %v)", s1, err)
	}
	if _, err := st.AppendMessage(ctx, "u1", "s1", 3, spi.MessageRecord{ID: ""}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("empty msg id = %v", err)
	}
	if _, err := st.AppendMessage(ctx, "u1", "s1", 99, spi.MessageRecord{ID: "m3", Role: "user", Content: "x"}); !errors.Is(err, spi.ErrContentRevConflict) {
		t.Fatalf("stale rev = %v", err)
	}
	if _, err := st.AppendMessage(ctx, "u1", "s1", 3, spi.MessageRecord{ID: "m2", Role: "user", Content: "dup"}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("dup msg id = %v", err)
	}
	if _, err := st.AppendMessage(ctx, "other", "s1", 3, spi.MessageRecord{ID: "m3", Role: "user", Content: "x"}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("foreign AppendMessage = %v", err)
	}

	msgs, err := st.ListMessages(nil, "u1", "s1")
	if err != nil || len(msgs) != 2 || msgs[0].ID != "m1" || msgs[1].ID != "m2" {
		t.Fatalf("ListMessages = (%+v, %v)", msgs, err)
	}
	if _, err := st.ListMessages(ctx, "other", "s1"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("foreign ListMessages = %v", err)
	}

	// SwitchHead paths.
	s1, err = st.SwitchHead(nil, "u1", "s1", s1.ContentRev, "m1")
	if err != nil || s1.HeadEntryID != "m1" || s1.ContentRev != 4 {
		t.Fatalf("SwitchHead = (%+v, %v)", s1, err)
	}
	if _, err := st.SwitchHead(ctx, "u1", "s1", 99, "m1"); !errors.Is(err, spi.ErrContentRevConflict) {
		t.Fatalf("SwitchHead stale rev = %v", err)
	}
	if _, err := st.SwitchHead(ctx, "u1", "s1", s1.ContentRev, "missing"); !errors.Is(err, spi.ErrDAGNodeNotFound) {
		t.Fatalf("SwitchHead missing node = %v", err)
	}

	// NextEventSeq.
	if seq, err := st.NextEventSeq(nil, "u1", "s1"); err != nil || seq != 1 {
		t.Fatalf("NextEventSeq = (%d, %v)", seq, err)
	}
	if _, err := st.NextEventSeq(ctx, "other", "s1"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("foreign NextEventSeq = %v", err)
	}

	// PatchMetadata all fields without changing content_rev.
	newTitle := "更新后的配置迁移标题"
	pinFalse := false
	archFalse := false
	sortOrd := int64(2)
	pubFalse := false
	tax := []string{"ops", "sre"}
	intent := "upgrade"
	visR := spi.VisibilityRestricted
	visD := spi.VisibilityDefault
	patched, err := st.PatchMetadata(nil, "u1", "s1", spi.MetadataPatch{
		Title:      &newTitle,
		Pinned:     &pinFalse,
		Archived:   &archFalse,
		SortOrder:  &sortOrd,
		IsPublic:   &pubFalse,
		Taxonomy:   &tax,
		Intent:     &intent,
		Visibility: &visR,
	})
	if err != nil || patched.ContentRev != 4 || patched.Title != newTitle || patched.Visibility != spi.VisibilityRestricted {
		t.Fatalf("PatchMetadata = (%+v, %v)", patched, err)
	}
	if _, err := st.PatchMetadata(ctx, "u1", "s1", spi.MetadataPatch{Visibility: &visD}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("visibility downgrade = %v", err)
	}
	if _, err := st.PatchMetadata(ctx, "other", "s1", spi.MetadataPatch{Pinned: &pinFalse}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("foreign PatchMetadata = %v", err)
	}

	// ListSessions filters, Query, Taxonomy, Limit, Offset, and MetadataOnly.
	list, err := st.ListSessions(nil, "u1", spi.SessionListFilter{
		Pinned:   &pinFalse,
		Archived: &archFalse,
		IsPublic: &pubFalse,
		Intent:   "upgrade",
		Taxonomy: "sre",
		Query:    "配置迁移",
		Limit:    1,
		Offset:   0,
	})
	if err != nil || len(list) != 1 || list[0].ID != "s1" {
		t.Fatalf("filtered ListSessions = (%+v, %v)", list, err)
	}
	// Offset beyond length returns empty slice.
	emptyPage, err := st.ListSessions(ctx, "u1", spi.SessionListFilter{Offset: 50, Limit: 10})
	if err != nil || len(emptyPage) != 0 {
		t.Fatalf("offset page = (%+v, %v)", emptyPage, err)
	}
	paged, err := st.ListSessions(ctx, "u1", spi.SessionListFilter{Limit: 1, Offset: 1})
	if err != nil || len(paged) != 1 {
		t.Fatalf("SQL limit/offset page = (%+v, %v)", paged, err)
	}
	metaOnly, err := st.ListSessionsMetadataOnly(nil, "u1", spi.SessionListFilter{Offset: 1})
	if err != nil || len(metaOnly) != 1 {
		t.Fatalf("ListSessionsMetadataOnly = (%+v, %v)", metaOnly, err)
	}

	// Multi-term FTS5 Search across title + messages + limit + blank query.
	if empty, err := st.Search(nil, "u1", "   ", 10); err != nil || len(empty) != 0 {
		t.Fatalf("blank Search = (%v, %v)", empty, err)
	}
	hits, err := st.Search(ctx, "u1", "配置迁移 ErrLeaseLost snake_case", 1)
	if err != nil || len(hits) != 1 || hits[0].ID != "s1" {
		t.Fatalf("multi-term FTS5 Search = (%+v, %v)", hits, err)
	}
	// Punctuation-only query falls back to plaintext matcher safely.
	if _, err := st.Search(ctx, "u1", "!!!", 5); err != nil {
		t.Fatalf("punctuation Search err = %v", err)
	}

	// Checkpoints save/load/list + invalid args.
	if err := st.SaveCheckpoint(ctx, spi.RunCheckpoint{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("empty checkpoint err = %v", err)
	}
	cp := spi.RunCheckpoint{
		RunID:                "r1",
		SessionID:            "s1",
		OwnerID:              "u1",
		CheckpointSeq:        2,
		LeafEntryID:          "m1",
		CompletedToolCallIDs: []string{"t1"},
		Status:               "ok",
		Snapshot:             &events.SnapshotPayload{RunID: "r1", SessionID: "s1"},
	}
	if err := st.SaveCheckpoint(nil, cp); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	if got, err := st.LoadCheckpoint(nil, "u1", "r1"); err != nil || got.RunID != "r1" || got.Snapshot == nil {
		t.Fatalf("LoadCheckpoint = (%+v, %v)", got, err)
	}
	if listCP, err := st.ListSessionCheckpoints(nil, "u1", "s1"); err != nil || len(listCP) != 1 {
		t.Fatalf("ListSessionCheckpoints = (%+v, %v)", listCP, err)
	}

	// SoftDelete s2 + JSONL rebuild (including native FUN-109 DAGEntry with summary & tool_result_content).
	if err := st.SoftDeleteSession(nil, "u1", s2.ID); err != nil {
		t.Fatalf("SoftDeleteSession s2: %v", err)
	}
	if err := st.SoftDeleteSession(ctx, "u1", s2.ID); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("double SoftDeleteSession = %v", err)
	}
	if _, err := st.GetSession(nil, "u1", s2.ID); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("GetSession deleted = %v", err)
	}
	if _, err := st.NextEventSeq(ctx, "u1", s2.ID); !errors.Is(err, spi.ErrSessionDeleted) {
		t.Fatalf("NextEventSeq deleted = %v", err)
	}

	fun109 := strings.Join([]string{
		`{"id":"sm","type":"session_meta","payload":{"session_id":"s-dag","owner_id":"u1","title":"原生DAG","workspace_dir":"/w"},"ts":"2026-10-01T09:00:00Z"}`,
		`{"id":"n1","type":"compaction","payload":{"summary":"摘要内容"},"ts":"2026-10-01T09:00:01Z"}`,
		`{"id":"n2","parent_id":"n1","type":"tool_result","payload":{"message":{"content":[{"tool_result_content":"工具输出"}]}},"ts":"2026-10-01T09:00:02Z"}`,
		`not-valid-json`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(jsonlDir, "s-dag.jsonl"), []byte(fun109), 0o600); err != nil {
		t.Fatalf("write fun109: %v", err)
	}

	rep, err := st.RebuildFromJSONL(nil, "")
	if err != nil {
		t.Fatalf("RebuildFromJSONL: %v", err)
	}
	if rep.SessionsRebuilt != 3 || rep.MessagesRebuilt != 4 || rep.TornLinesSkipped != 1 {
		t.Fatalf("RebuildReport = %+v", rep)
	}
	if _, err := st.GetSession(ctx, "u1", "s-dag"); err != nil {
		t.Fatalf("GetSession s-dag after rebuild: %v", err)
	}
	if _, err := st.RebuildFromJSONL(ctx, filepath.Join(t.TempDir(), "missing-dir")); err == nil {
		t.Fatalf("expected error for missing jsonl dir")
	}

	// Verify Prometheus metrics recorded cleanly.
	txt := reg.GatherText()
	for _, want := range []string{"gag_store_query_duration_seconds", "gag_store_optimistic_conflict_total"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("missing metric %q in:\n%s", want, txt)
		}
	}
}

func TestSQLStoreEncryptedRotationPurgeAndAutoArchive(t *testing.T) {
	ctx := context.Background()
	kr, err := store.NewKeyRing("k1", map[string][]byte{"k1": testAESKey(0x11)})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	st := openTestSQLite(t, store.SQLStoreConfig{
		KeyRing: kr,
		Clock:   func() time.Time { return now },
	})

	s1, err := st.CreateSession(ctx, spi.SessionRecord{ID: "es1", OwnerID: "o1", Title: "Encrypted One", LastActiveAt: now.Add(-40 * 24 * time.Hour)})
	if err != nil {
		t.Fatalf("CreateSession es1: %v", err)
	}
	s2, err := st.CreateSession(ctx, spi.SessionRecord{ID: "es2", OwnerID: "o1", Title: "Encrypted Two", Pinned: true, LastActiveAt: now.Add(-50 * 24 * time.Hour)})
	if err != nil {
		t.Fatalf("CreateSession es2: %v", err)
	}
	s3, err := st.CreateSession(ctx, spi.SessionRecord{ID: "es3", OwnerID: "o1", Title: "Encrypted Three", LastActiveAt: now.Add(-5 * 24 * time.Hour)})
	if err != nil {
		t.Fatalf("CreateSession es3: %v", err)
	}
	if _, err := st.AppendMessage(ctx, "o1", s1.ID, s1.ContentRev, spi.MessageRecord{
		ID:      "em1",
		Role:    "user",
		Content: "secret needle alpha",
		Payload: json.RawMessage(`{"a":1}`),
	}); err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	if err := st.SaveCheckpoint(ctx, spi.RunCheckpoint{
		RunID:     "er1",
		SessionID: s1.ID,
		OwnerID:   "o1",
		Snapshot:  &events.SnapshotPayload{RunID: "er1", SessionID: s1.ID},
	}); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}

	// Insert an encrypted blob row directly to exercise rotateBlobBatch and PurgeSoftDeleted!
	aadExcl := store.BlobAAD(kr.Namespace(), "o1", s1.ID, "b_excl")
	envExcl, kid, err := kr.SealBytes(aadExcl, []byte("blob-secret"))
	if err != nil {
		t.Fatalf("SealBytes: %v", err)
	}
	aadShared := store.BlobAAD(kr.Namespace(), "o1", s1.ID, "b_shared")
	envShared, _, err := kr.SealBytes(aadShared, []byte("shared-secret"))
	if err != nil {
		t.Fatalf("SealBytes shared: %v", err)
	}
	tsStr := now.Format("2006-01-02T15:04:05.000000000Z")
	for _, b := range []struct {
		id  string
		env []byte
		rc  int
	}{{"b_excl", envExcl, 1}, {"b_shared", envShared, 2}} {
		if _, err := st.DB().ExecContext(ctx, `INSERT INTO blobs (id, owner_id, origin_session_id, filename, content_type, size_bytes, sha256, backend, storage_key, data, key_id, protected, redacted, redaction_count, ref_count, created_at, last_accessed_at) VALUES (?, 'o1', ?, 'f.txt', 'text/plain', 10, 'abc', 'encrypted-db', ?, ?, ?, 0, 0, 0, ?, ?, ?)`,
			b.id, s1.ID, b.id, b.env, kid, b.rc, tsStr, tsStr); err != nil {
			t.Fatalf("insert blob %s: %v", b.id, err)
		}
	}
	for _, lnk := range [][2]string{{s1.ID, "b_excl"}, {s1.ID, "b_shared"}, {s2.ID, "b_shared"}} {
		if _, err := st.DB().ExecContext(ctx, `INSERT INTO session_blobs (session_id, owner_id, blob_id, turn_seq, created_at) VALUES (?, 'o1', ?, 1, ?)`, lnk[0], lnk[1], tsStr); err != nil {
			t.Fatalf("insert session_blob: %v", err)
		}
	}

	// RotateKeys rotates sessions, messages, checkpoints, AND encrypted blobs!
	if err := kr.AddKey("k2", testAESKey(0x22), true); err != nil {
		t.Fatalf("AddKey k2: %v", err)
	}
	rot, err := st.RotateKeys(nil, 0) // batchSize<=0 uses default 100
	if err != nil {
		t.Fatalf("RotateKeys: %v", err)
	}
	if rot.SessionsRotated != 3 || rot.MessagesRotated != 1 || rot.CheckpointsRotated != 1 || rot.BlobsRotated != 2 {
		t.Fatalf("unexpected RotateResult: %+v", rot)
	}

	// Encrypted search across title + messages + limit.
	hits, err := st.Search(ctx, "o1", "Encrypted needle", 1)
	if err != nil || len(hits) != 1 || hits[0].ID != s1.ID {
		t.Fatalf("encrypted Search = (%+v, %v)", hits, err)
	}

	// Decrypt counters on SQLStore wrapper.
	st.ResetDecryptCounts()
	if st.DecryptCount() != 0 || st.BodyDecryptCount() != 0 {
		t.Fatalf("expected 0 decrypt counts after reset")
	}
	if _, err := st.ListSessions(ctx, "o1", spi.SessionListFilter{}); err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if st.BodyDecryptCount() != 0 || st.DecryptCount("title") != 3 {
		t.Fatalf("sidebar decrypt counts: body=%d title=%d", st.BodyDecryptCount(), st.DecryptCount("title"))
	}

	// AutoArchive: dry run + real run with both InactiveDays and MaxActiveCount.
	dry, err := st.RunAutoArchive(nil, "o1", spi.AutoArchiveOpts{InactiveDays: 30, MaxActiveCount: 1, DryRun: true})
	if err != nil || !dry.DryRun || dry.Count != 2 || slices.Contains(dry.ArchivedIDs, s2.ID) {
		t.Fatalf("AutoArchive dry = (%+v, %v)", dry, err)
	}
	realAR, err := st.RunAutoArchive(ctx, "o1", spi.AutoArchiveOpts{InactiveDays: 30, MaxActiveCount: 1, DryRun: false})
	if err != nil || !slices.Equal(realAR.ArchivedIDs, dry.ArchivedIDs) {
		t.Fatalf("AutoArchive real = (%+v, %v)", realAR, err)
	}

	// SoftDelete s1 and PurgeSoftDeleted with BlobCleanup hook!
	var cleaned []string
	st.SetBlobCleanup(func(_ context.Context, blobID, ownerID, backend, storageKey string) error {
		cleaned = append(cleaned, blobID)
		return nil
	})
	if err := st.SoftDeleteSession(ctx, "o1", s1.ID); err != nil {
		t.Fatalf("SoftDeleteSession s1: %v", err)
	}
	// Empty purge before retention.
	if pr0, err := st.PurgeSoftDeleted(nil, 24*time.Hour, now); err != nil || len(pr0.PurgedSessionIDs) != 0 {
		t.Fatalf("early PurgeSoftDeleted = (%+v, %v)", pr0, err)
	}
	pr, err := st.PurgeSoftDeleted(ctx, 24*time.Hour, now.Add(48*time.Hour))
	if err != nil {
		t.Fatalf("PurgeSoftDeleted: %v", err)
	}
	if !slices.Equal(pr.PurgedSessionIDs, []string{s1.ID}) ||
		!slices.Equal(pr.ReclaimedBlobIDs, []string{"b_excl"}) ||
		!slices.Equal(pr.ProtectedSharedBlobIDs, []string{"b_shared"}) ||
		!slices.Equal(cleaned, []string{"b_excl"}) {
		t.Fatalf("unexpected PurgeResult=%+v cleaned=%v", pr, cleaned)
	}
	_ = s3
}

// Verify canceled context handling and transient SQLITE_BUSY retry loop.
type busyOnceConnector struct {
	backing *sql.DB
	tripped atomic.Bool
}

func (c *busyOnceConnector) Connect(context.Context) (driver.Conn, error) {
	return &busyOnceConn{c: c}, nil
}
func (c *busyOnceConnector) Driver() driver.Driver { return nil }

type busyOnceConn struct {
	c  *busyOnceConnector
	tx *sql.Tx
}

func (b *busyOnceConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (b *busyOnceConn) Close() error                        { return nil }
func (b *busyOnceConn) Begin() (driver.Tx, error)           { return nil, errors.New("unsupported") }
func (b *busyOnceConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	if b.c.tripped.CompareAndSwap(false, true) {
		return nil, errors.New("SQLITE_BUSY: database is locked")
	}
	tx, err := b.c.backing.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	b.tx = tx
	return &busyOnceTx{c: b, tx: tx}, nil
}
func (b *busyOnceConn) ExecContext(ctx context.Context, q string, nv []driver.NamedValue) (driver.Result, error) {
	args := make([]any, len(nv))
	for i, v := range nv {
		args[i] = v.Value
	}
	if b.tx != nil {
		return b.tx.ExecContext(ctx, q, args...)
	}
	return b.c.backing.ExecContext(ctx, q, args...)
}
func (b *busyOnceConn) QueryContext(ctx context.Context, q string, nv []driver.NamedValue) (driver.Rows, error) {
	args := make([]any, len(nv))
	for i, v := range nv {
		args[i] = v.Value
	}
	var (
		rows *sql.Rows
		err  error
	)
	if b.tx != nil {
		rows, err = b.tx.QueryContext(ctx, q, args...)
	} else {
		rows, err = b.c.backing.QueryContext(ctx, q, args...)
	}
	if err != nil {
		return nil, err
	}
	return &busyRows{rows: rows}, nil
}

type busyOnceTx struct {
	c  *busyOnceConn
	tx *sql.Tx
}

func (t *busyOnceTx) Commit() error   { t.c.tx = nil; return t.tx.Commit() }
func (t *busyOnceTx) Rollback() error { t.c.tx = nil; return t.tx.Rollback() }

type busyRows struct{ rows *sql.Rows }

func (r *busyRows) Columns() []string { cols, _ := r.rows.Columns(); return cols }
func (r *busyRows) Close() error      { return r.rows.Close() }
func (r *busyRows) Next(dest []driver.Value) error {
	if !r.rows.Next() {
		return io.EOF
	}
	ptrs := make([]any, len(dest))
	vals := make([]any, len(dest))
	for i := range ptrs {
		ptrs[i] = &vals[i]
	}
	if err := r.rows.Scan(ptrs...); err != nil {
		return err
	}
	for i, v := range vals {
		dest[i] = v
	}
	return nil
}

func TestSQLStoreCanceledContextsAndBusyRetry(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	st := openTestSQLite(t, store.SQLStoreConfig{})
	if err := st.Migrate(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("Migrate canceled = %v", err)
	}
	if _, err := st.CreateSession(canceled, spi.SessionRecord{ID: "x", OwnerID: "o"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("CreateSession canceled = %v", err)
	}
	if _, err := st.GetSession(canceled, "o", "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetSession canceled = %v", err)
	}
	if _, err := st.ListSessions(canceled, "o", spi.SessionListFilter{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListSessions canceled = %v", err)
	}
	if _, err := st.ListSessionsMetadataOnly(canceled, "o", spi.SessionListFilter{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListSessionsMetadataOnly canceled = %v", err)
	}
	if _, err := st.PatchMetadata(canceled, "o", "x", spi.MetadataPatch{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PatchMetadata canceled = %v", err)
	}
	if err := st.SoftDeleteSession(canceled, "o", "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("SoftDeleteSession canceled = %v", err)
	}
	if _, err := st.AppendMessage(canceled, "o", "x", 1, spi.MessageRecord{ID: "m"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("AppendMessage canceled = %v", err)
	}
	if _, err := st.ListMessages(canceled, "o", "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListMessages canceled = %v", err)
	}
	if _, err := st.SwitchHead(canceled, "o", "x", 1, "m"); !errors.Is(err, context.Canceled) {
		t.Fatalf("SwitchHead canceled = %v", err)
	}
	if _, err := st.NextEventSeq(canceled, "o", "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("NextEventSeq canceled = %v", err)
	}
	if err := st.SaveCheckpoint(canceled, spi.RunCheckpoint{RunID: "r", SessionID: "s", OwnerID: "o"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("SaveCheckpoint canceled = %v", err)
	}
	if _, err := st.LoadCheckpoint(canceled, "o", "r"); !errors.Is(err, context.Canceled) {
		t.Fatalf("LoadCheckpoint canceled = %v", err)
	}
	if _, err := st.ListSessionCheckpoints(canceled, "o", "s"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListSessionCheckpoints canceled = %v", err)
	}
	if _, err := st.Search(canceled, "o", "q", 5); !errors.Is(err, context.Canceled) {
		t.Fatalf("Search canceled = %v", err)
	}
	if _, err := st.RunAutoArchive(canceled, "o", spi.AutoArchiveOpts{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunAutoArchive canceled = %v", err)
	}
	if _, err := st.RotateKeys(canceled, 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("RotateKeys canceled = %v", err)
	}
	if _, err := st.PurgeSoftDeleted(canceled, time.Hour, time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("PurgeSoftDeleted canceled = %v", err)
	}
	if _, err := st.RebuildFromJSONL(canceled, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Fatalf("RebuildFromJSONL canceled = %v", err)
	}

	// Verify busy retry succeeds automatically on transient SQLITE_BUSY!
	backing, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open backing: %v", err)
	}
	defer backing.Close()
	backing.SetMaxOpenConns(1)
	busyDB := sql.OpenDB(&busyOnceConnector{backing: backing})
	defer busyDB.Close()

	// Initialize schema cleanly on backing first, then run a write through busyDB that hits SQLITE_BUSY once!
	if _, err := store.NewSQLStore(context.Background(), store.SQLStoreConfig{DB: backing, Dialect: store.DialectSQLite}); err != nil {
		t.Fatalf("migrate backing: %v", err)
	}
	busyStore, err := store.NewSQLStore(context.Background(), store.SQLStoreConfig{
		DB:              busyDB,
		Dialect:         store.DialectSQLite,
		SkipAutoMigrate: true,
	})
	if err != nil {
		t.Fatalf("NewSQLStore busy: %v", err)
	}
	if _, err := busyStore.CreateSession(context.Background(), spi.SessionRecord{ID: "retry-ok", OwnerID: "o1", Title: "Retry Worked"}); err != nil {
		t.Fatalf("expected busy retry to succeed, got %v", err)
	}

	// Unsupported dialect rejected cleanly.
	if _, err := store.NewSQLStore(context.Background(), store.SQLStoreConfig{DB: backing, Dialect: "bad"}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("bad dialect err = %v", err)
	}

	// Duplicate RegisterMetrics returns ErrDuplicateMetric.
	reg := telemetry.NewRegistry()
	if _, err := store.RegisterMetrics(reg); err != nil {
		t.Fatalf("first RegisterMetrics: %v", err)
	}
	if _, err := store.RegisterMetrics(reg); !errors.Is(err, telemetry.ErrDuplicateMetric) {
		t.Fatalf("dup RegisterMetrics err = %v", err)
	}
	if _, err := store.NewSQLStore(context.Background(), store.SQLStoreConfig{DB: backing, Dialect: store.DialectSQLite, Registry: reg}); err == nil {
		t.Fatalf("expected NewSQLStore duplicate metric error")
	}

	// Exercise advisory lock execution (execLockQuery) + checksum mismatch + SchemaVersion=0 via MySQL dialect proxy.
	mysqlBacking, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open mysql backing: %v", err)
	}
	defer mysqlBacking.Close()
	mysqlBacking.SetMaxOpenConns(1)
	advDB := sql.OpenDB(&advisoryLockConnector{backing: mysqlBacking})
	defer advDB.Close()
	advDB.SetMaxOpenConns(1)

	advStore, err := store.NewSQLStore(context.Background(), store.SQLStoreConfig{
		DB:              advDB,
		Dialect:         store.DialectMySQL,
		SkipAutoMigrate: true,
	})
	if err != nil {
		t.Fatalf("NewSQLStore SkipAutoMigrate: %v", err)
	}
	// Empty schema_migrations -> SchemaVersion == 0.
	if _, err := mysqlBacking.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatalf("create empty schema_migrations: %v", err)
	}
	if v, err := advStore.SchemaVersion(context.Background()); err != nil || v != 0 {
		t.Fatalf("empty SchemaVersion = (%d, %v), want 0", v, err)
	}
	if err := advStore.Migrate(context.Background()); err != nil {
		t.Fatalf("advisory-locked Migrate failed: %v", err)
	}
	// Tamper checksum -> ErrMigrationChecksumMismatch.
	if _, err := mysqlBacking.Exec(`UPDATE schema_migrations SET checksum = 'bad' WHERE version = 1`); err != nil {
		t.Fatalf("tamper checksum: %v", err)
	}
	if err := advStore.Migrate(context.Background()); !errors.Is(err, store.ErrMigrationChecksumMismatch) {
		t.Fatalf("expected ErrMigrationChecksumMismatch, got %v", err)
	}

	// Exercise encrypted checkpoint tamper, KeyRing SetMetrics via Registry, empty title/content FTS early returns,
	// AutoArchive tie-breakers, encrypted Search sorting, and explicit Close().
	reg2 := telemetry.NewRegistry()
	kr2, _ := store.NewKeyRing("rk1", map[string][]byte{"rk1": testAESKey(0x55)})
	encDB, _ := sql.Open("sqlite", ":memory:")
	encDB.SetMaxOpenConns(1)
	encStore, err := store.NewSQLStore(context.Background(), store.SQLStoreConfig{
		DB:       encDB,
		Dialect:  store.DialectSQLite,
		KeyRing:  kr2,
		Registry: reg2,
	})
	if err != nil {
		t.Fatalf("encStore: %v", err)
	}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	delT := t0
	_, _ = encStore.CreateSession(context.Background(), spi.SessionRecord{ID: "a1", OwnerID: "o1", Title: "Alpha common", CreatedAt: t0, UpdatedAt: t0, LastActiveAt: t0, DeletedAt: &delT})
	_, _ = encStore.CreateSession(context.Background(), spi.SessionRecord{ID: "a2", OwnerID: "o1", Title: "Beta common", CreatedAt: t0.Add(time.Second), UpdatedAt: t0, LastActiveAt: t0})
	_, _ = encStore.CreateSession(context.Background(), spi.SessionRecord{ID: "a3", OwnerID: "o1", Title: "Gamma common", CreatedAt: t0, UpdatedAt: t0.Add(time.Second), LastActiveAt: t0})
	_, _ = encStore.CreateSession(context.Background(), spi.SessionRecord{ID: "a4", OwnerID: "o1", Title: "", CreatedAt: t0, UpdatedAt: t0, LastActiveAt: t0})
	_, _ = encStore.AppendMessage(context.Background(), "o1", "a4", 1, spi.MessageRecord{ID: "am1", Role: "user", Content: ""})
	if hits, err := encStore.Search(context.Background(), "o1", "common", 2); err != nil || len(hits) != 2 {
		t.Fatalf("encrypted Search sorted+limit = (%d, %v)", len(hits), err)
	}
	if ar, err := encStore.RunAutoArchive(context.Background(), "o1", spi.AutoArchiveOpts{MaxActiveCount: 1, Now: t0.Add(time.Hour)}); err != nil || ar.Count != 3 {
		t.Fatalf("AutoArchive tiebreakers = (%+v, %v)", ar, err)
	}
	_ = encStore.SaveCheckpoint(context.Background(), spi.RunCheckpoint{
		RunID: "rc1", SessionID: "a1", OwnerID: "o1",
		Snapshot: &events.SnapshotPayload{RunID: "rc1", SessionID: "a1"},
	})
	if _, err := encStore.LoadCheckpoint(context.Background(), "o1", "rc1"); err != nil {
		t.Fatalf("LoadCheckpoint encrypted: %v", err)
	}
	_, _ = encStore.DB().Exec(`UPDATE run_checkpoints SET snapshot = 'aead:v1:corrupted' WHERE run_id = 'rc1'`)
	if _, err := encStore.LoadCheckpoint(context.Background(), "o1", "rc1"); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("tampered checkpoint err = %v, want ErrCiphertextIntegrityFailed", err)
	}
	// Plaintext empty title/content FTS early-return coverage + Close().
	plainDB, _ := sql.Open("sqlite", ":memory:")
	plainDB.SetMaxOpenConns(1)
	plainStore, _ := store.NewSQLStore(context.Background(), store.SQLStoreConfig{DB: plainDB, Dialect: store.DialectSQLite})
	_, _ = plainStore.CreateSession(context.Background(), spi.SessionRecord{ID: "p1", OwnerID: "o1", Title: ""})
	_, _ = plainStore.AppendMessage(context.Background(), "o1", "p1", 1, spi.MessageRecord{ID: "pm1", Role: "user", Content: ""})

	// Exercise closed-DB error branches cleanly.
	if err := plainStore.Close(); err != nil {
		t.Fatalf("plainStore.Close: %v", err)
	}
	if _, err := plainStore.SchemaVersion(context.Background()); err == nil {
		t.Fatalf("expected closed DB SchemaVersion error")
	}
	if _, err := plainStore.AppliedMigrations(context.Background()); err == nil {
		t.Fatalf("expected closed DB AppliedMigrations error")
	}
	if _, err := plainStore.GetSession(context.Background(), "o1", "p1"); err == nil {
		t.Fatalf("expected closed DB GetSession error")
	}
	if _, err := plainStore.ListMessages(context.Background(), "o1", "p1"); err == nil {
		t.Fatalf("expected closed DB ListMessages error")
	}
	if _, err := plainStore.LoadCheckpoint(context.Background(), "o1", "r1"); err == nil {
		t.Fatalf("expected closed DB LoadCheckpoint error")
	}
	if _, err := plainStore.RotateKeys(context.Background(), 10); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument RotateKeys without keyring")
	}

	// Exercise RotateKeys decrypt-error propagation on tampered rows across sessions/messages/checkpoints/blobs.
	if err := kr2.AddKey("rk2", testAESKey(0x66), true); err != nil {
		t.Fatalf("AddKey rk2: %v", err)
	}
	// Checkpoint already tampered above; first rotate sessions & messages, then checkpoint fails!
	if _, err := encStore.RotateKeys(context.Background(), 10); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("expected checkpoint tamper failure during RotateKeys, got %v", err)
	}
	// Corrupt a session title with legacy key_id to hit rotateSessionBatch decrypt error.
	_, _ = encStore.DB().Exec(`UPDATE sessions SET title = 'aead:v1:bad', title_key_id = 'rk1' WHERE id = 'a1'`)
	if _, err := encStore.RotateKeys(context.Background(), 10); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("expected session tamper failure during RotateKeys, got %v", err)
	}
	// Corrupt message content with legacy key_id -> rotateMessageBatch error.
	_, _ = encStore.DB().Exec(`UPDATE sessions SET title_key_id = 'rk2' WHERE id = 'a1'`)
	_, _ = encStore.DB().Exec(`UPDATE messages SET content = 'aead:v1:bad', key_id = 'rk1' WHERE id = 'am1'`)
	if _, err := encStore.RotateKeys(context.Background(), 10); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("expected message tamper failure during RotateKeys, got %v", err)
	}
	// Corrupt encrypted blob with legacy key_id -> rotateBlobBatch error.
	_, _ = encStore.DB().Exec(`UPDATE messages SET key_id = 'rk2' WHERE id = 'am1'`)
	_, _ = encStore.DB().Exec(`UPDATE run_checkpoints SET key_id = 'rk2' WHERE run_id = 'rc1'`)
	tsS := t0.Format("2006-01-02T15:04:05.000000000Z")
	_, _ = encStore.DB().Exec(`INSERT INTO blobs (id, owner_id, origin_session_id, filename, content_type, size_bytes, sha256, backend, storage_key, data, key_id, protected, redacted, redaction_count, ref_count, created_at, last_accessed_at) VALUES ('badb', 'o1', 'a1', 'f', 't', 1, 's', 'encrypted-db', 'badb', X'010203', 'rk1', 0, 0, 0, 1, ?, ?)`, tsS, tsS)
	if _, err := encStore.RotateKeys(context.Background(), 10); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("expected blob tamper failure during RotateKeys, got %v", err)
	}

	// Exercise PurgeSoftDeleted BlobCleanup error return.
	_, _ = encStore.DB().Exec(`INSERT INTO session_blobs (session_id, owner_id, blob_id, turn_seq, created_at) VALUES ('a1', 'o1', 'badb', 1, ?)`, tsS)
	_ = encStore.SoftDeleteSession(context.Background(), "o1", "a1")
	encStore.SetBlobCleanup(func(context.Context, string, string, string, string) error {
		return errors.New("cleanup disk error")
	})
	if _, err := encStore.PurgeSoftDeleted(context.Background(), 0, time.Now().UTC().Add(time.Hour)); err == nil {
		t.Fatalf("expected PurgeSoftDeleted BlobCleanup error")
	}

	// Exercise appendJSONL error when jsonlDir cannot be created.
	badJSONLDB, _ := sql.Open("sqlite", ":memory:")
	badJSONLDB.SetMaxOpenConns(1)
	badJSONLStore, _ := store.NewSQLStore(context.Background(), store.SQLStoreConfig{
		DB:       badJSONLDB,
		Dialect:  store.DialectSQLite,
		JSONLDir: "/dev/null/impossible-jsonl",
	})
	if _, err := badJSONLStore.CreateSession(context.Background(), spi.SessionRecord{ID: "x1", OwnerID: "o1", Title: "T"}); err == nil {
		t.Fatalf("expected appendJSONL dir error")
	}
	_ = badJSONLStore.Close()

	// Exercise extractFUN109Text empty & malformed payloads + parseTS invalid timestamp fallback.
	edgeDir := t.TempDir()
	edgeJSONL := strings.Join([]string{
		`{"id":"m0","type":"user","payload":null,"ts":"not-a-ts"}`,
		`{"id":"m1","type":"user","payload":"not-an-object","ts":"2026-10-01T10:00:00Z"}`,
		`{"kind":"message_append","session_id":"s-edge","owner_id":"o1","message":{"id":"em9","role":"user","content":"ok","tainted":true}}`,
	}, "\n") + "\n"
	_ = os.WriteFile(filepath.Join(edgeDir, "edge.jsonl"), []byte(edgeJSONL), 0o600)
	if _, err := encStore.RebuildFromJSONL(context.Background(), edgeDir); err != nil {
		t.Fatalf("RebuildFromJSONL edge: %v", err)
	}

	if err := encStore.Close(); err != nil {
		t.Fatalf("encStore.Close: %v", err)
	}
	_ = fmt.Sprint("ok")
}

type advisoryLockConnector struct {
	backing *sql.DB
}

func (a *advisoryLockConnector) Connect(context.Context) (driver.Conn, error) {
	return &advisoryLockConn{backing: a.backing}, nil
}
func (a *advisoryLockConnector) Driver() driver.Driver { return nil }

type advisoryLockConn struct {
	backing *sql.DB
	tx      *sql.Tx
}

func (c *advisoryLockConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (c *advisoryLockConn) Close() error                        { return nil }
func (c *advisoryLockConn) Begin() (driver.Tx, error)           { return nil, errors.New("unsupported") }
func (c *advisoryLockConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	tx, err := c.backing.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	c.tx = tx
	return &advisoryLockTx{c: c, tx: tx}, nil
}
func (c *advisoryLockConn) ExecContext(ctx context.Context, q string, nv []driver.NamedValue) (driver.Result, error) {
	q = strings.ReplaceAll(q, "VARCHAR(191)", "TEXT")
	q = strings.ReplaceAll(q, "VARCHAR(40)", "TEXT")
	q = strings.ReplaceAll(q, "LONGTEXT", "TEXT")
	q = strings.ReplaceAll(q, "LONGBLOB", "BLOB")
	if strings.HasPrefix(strings.TrimSpace(q), "CREATE INDEX ") && !strings.Contains(q, "IF NOT EXISTS") {
		q = strings.Replace(q, "CREATE INDEX ", "CREATE INDEX IF NOT EXISTS ", 1)
	}
	args := make([]any, len(nv))
	for i, v := range nv {
		args[i] = v.Value
	}
	if c.tx != nil {
		return c.tx.ExecContext(ctx, q, args...)
	}
	return c.backing.ExecContext(ctx, q, args...)
}
func (c *advisoryLockConn) QueryContext(ctx context.Context, q string, nv []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(q, "GET_LOCK(") || strings.Contains(q, "RELEASE_LOCK(") {
		return &oneIntRow{val: 1}, nil
	}
	args := make([]any, len(nv))
	for i, v := range nv {
		args[i] = v.Value
	}
	rows, err := c.backing.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return &busyRows{rows: rows}, nil
}

type advisoryLockTx struct {
	c  *advisoryLockConn
	tx *sql.Tx
}

func (t *advisoryLockTx) Commit() error   { t.c.tx = nil; return t.tx.Commit() }
func (t *advisoryLockTx) Rollback() error { t.c.tx = nil; return t.tx.Rollback() }

type oneIntRow struct {
	val  int64
	done bool
}

func (r *oneIntRow) Columns() []string { return []string{"ok"} }
func (r *oneIntRow) Close() error      { return nil }
func (r *oneIntRow) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}
