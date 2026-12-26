package sqlite_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/store"
	"github.com/peter061112/gag/pkg/store/sqlite"
	"github.com/peter061112/gag/pkg/telemetry"
)

func synthAESKey(seed byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i*3+1)
	}
	return k
}

// TC-GAG-STORE-001 (G-01): SQLite WAL+busy_timeout+FK+FTS5, schema_migrations checksum verification,
// CJK & code-identifier FTS5 search, monotonic event_seq, and deterministic RebuildFromJSONL after .db deletion.
func TestMultiBackendStoreFTS5AndJSONLRebuild(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "data", "store.db")
	jsonlDir := filepath.Join(tmp, "jsonl")

	reg := telemetry.NewRegistry()
	baseNow := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	curNow := baseNow
	clk := func() time.Time {
		curNow = curNow.Add(time.Second)
		return curNow
	}

	st, err := sqlite.OpenSQLite(ctx, dbPath, sqlite.OpenOptions{
		BusyTimeoutMS: 5000,
		JSONLDir:      jsonlDir,
		Clock:         clk,
		Registry:      reg,
	})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}

	// 1. Verify live PRAGMAs: WAL, busy_timeout=5000, foreign_keys=1, synchronous=1(NORMAL).
	pr, err := sqlite.ReadPragmas(ctx, st.DB())
	if err != nil {
		t.Fatalf("ReadPragmas: %v", err)
	}
	if pr.JournalMode != "wal" {
		t.Fatalf("PRAGMA journal_mode = %q, want wal", pr.JournalMode)
	}
	if pr.BusyTimeout != 5000 {
		t.Fatalf("PRAGMA busy_timeout = %d, want 5000", pr.BusyTimeout)
	}
	if pr.ForeignKeys != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d, want 1", pr.ForeignKeys)
	}
	if pr.Synchronous != 1 {
		t.Fatalf("PRAGMA synchronous = %d, want 1 (NORMAL)", pr.Synchronous)
	}

	// 2. Verify forward schema_migrations & idempotent re-run.
	ver, err := st.SchemaVersion(ctx)
	if err != nil || ver != 3 {
		t.Fatalf("SchemaVersion = (%d, %v), want (3, nil)", ver, err)
	}
	migs, err := st.AppliedMigrations(ctx)
	if err != nil || len(migs) != 3 {
		t.Fatalf("AppliedMigrations = (%d, %v), want 3", len(migs), err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("idempotent Migrate failed: %v", err)
	}

	// 3. Write multi-turn sessions with Chinese phrases & code identifiers.
	s1, err := st.CreateSession(ctx, spi.SessionRecord{
		ID:       "sess-cjk-code",
		OwnerID:  "tenant-a:alice",
		Title:    "生产配置迁移与网关排查",
		Taxonomy: []string{"ops", "storage"},
		Intent:   "debug",
	})
	if err != nil {
		t.Fatalf("CreateSession s1: %v", err)
	}
	s2, err := st.CreateSession(ctx, spi.SessionRecord{
		ID:      "sess-other",
		OwnerID: "tenant-a:alice",
		Title:   "日常代码审查",
	})
	if err != nil {
		t.Fatalf("CreateSession s2: %v", err)
	}
	// Duplicate ID rejected with ErrConflict.
	if _, err := st.CreateSession(ctx, spi.SessionRecord{ID: "sess-cjk-code", OwnerID: "tenant-a:alice"}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("duplicate CreateSession err = %v, want ErrConflict", err)
	}

	s1, err = st.AppendMessage(ctx, "tenant-a:alice", s1.ID, s1.ContentRev, spi.MessageRecord{
		ID:      "m1",
		Role:    "user",
		Content: "节点租约丢失触发 ErrLeaseLost，同时需要检查 snake_case 参数和 http.Handler 中间件",
		Payload: json.RawMessage(`{"tool":"grep","pattern":"ErrLeaseLost"}`),
		TraceID: "trace-1",
	})
	if err != nil {
		t.Fatalf("AppendMessage m1: %v", err)
	}
	s1, err = st.AppendMessage(ctx, "tenant-a:alice", s1.ID, s1.ContentRev, spi.MessageRecord{
		ID:       "m2",
		ParentID: "m1",
		Role:     "assistant",
		Content:  "已完成配置迁移，并修复 camelCase 转换和 http.Handler 竞态。",
		Tainted:  true,
	})
	if err != nil {
		t.Fatalf("AppendMessage m2: %v", err)
	}
	// SwitchHead updates active leaf and increments content_rev.
	s1, err = st.SwitchHead(ctx, "tenant-a:alice", s1.ID, s1.ContentRev, "m1")
	if err != nil || s1.HeadEntryID != "m1" || s1.ContentRev != 4 {
		t.Fatalf("SwitchHead = (%+v, %v)", s1, err)
	}
	if _, err := st.SwitchHead(ctx, "tenant-a:alice", s1.ID, s1.ContentRev, "nonexistent"); !errors.Is(err, spi.ErrDAGNodeNotFound) {
		t.Fatalf("SwitchHead missing node err = %v, want ErrDAGNodeNotFound", err)
	}

	// Monotonic event_seq checks.
	for want := uint64(1); want <= 5; want++ {
		got, err := st.NextEventSeq(ctx, "tenant-a:alice", s1.ID)
		if err != nil || got != want {
			t.Fatalf("NextEventSeq = (%d, %v), want %d", got, err, want)
		}
	}

	// FTS5 search assertions: Chinese phrases, single Chinese char, code identifiers.
	for _, query := range []string{"配置迁移", "迁移", "ErrLeaseLost", "Lease", "snake_case", "camelCase", "http.Handler", "Handler", "配置迁移 ErrLeaseLost"} {
		hits, err := st.Search(ctx, "tenant-a:alice", query, 10)
		if err != nil {
			t.Fatalf("Search(%q): %v", query, err)
		}
		if len(hits) != 1 || hits[0].ID != s1.ID {
			t.Fatalf("Search(%q) = %+v, want only %s", query, hits, s1.ID)
		}
	}
	// Other owner sees 0 hits.
	if hits, err := st.Search(ctx, "tenant-b:bob", "ErrLeaseLost", 10); err != nil || len(hits) != 0 {
		t.Fatalf("cross-tenant Search = (%v, %v), want empty", hits, err)
	}

	// Checkpoints save/load/list + cross-owner isolation.
	cp := spi.RunCheckpoint{
		RunID:                "run-1",
		SessionID:            s1.ID,
		OwnerID:              "tenant-a:alice",
		CheckpointSeq:        7,
		LeafEntryID:          "m2",
		CompletedToolCallIDs: []string{"tc-1", "tc-2"},
		ContentRev:           s1.ContentRev,
		Status:               "running",
		Snapshot:             &events.SnapshotPayload{RunID: "run-1", SessionID: s1.ID},
	}
	if err := st.SaveCheckpoint(ctx, cp); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	loadedCP, err := st.LoadCheckpoint(ctx, "tenant-a:alice", "run-1")
	if err != nil || loadedCP.CheckpointSeq != 7 || len(loadedCP.CompletedToolCallIDs) != 2 || loadedCP.Snapshot == nil {
		t.Fatalf("LoadCheckpoint = (%+v, %v)", loadedCP, err)
	}
	if _, err := st.LoadCheckpoint(ctx, "tenant-b:bob", "run-1"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("cross-owner LoadCheckpoint err = %v, want ErrNotFound", err)
	}
	// Cross-owner SaveCheckpoint overwrite blocked with ErrNotFound.
	badCP := cp
	badCP.OwnerID = "tenant-b:bob"
	if err := st.SaveCheckpoint(ctx, badCP); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("cross-owner SaveCheckpoint err = %v, want ErrNotFound", err)
	}
	cpList, err := st.ListSessionCheckpoints(ctx, "tenant-a:alice", s1.ID)
	if err != nil || len(cpList) != 1 {
		t.Fatalf("ListSessionCheckpoints = (%v, %v)", cpList, err)
	}

	// Also drop a standalone FUN-109 react.DAGEntry JSONL file + torn trailing line to verify crash-recovery compatibility!
	fun109Lines := strings.Join([]string{
		`{"id":"meta-1","type":"session_meta","surface_op":"append","payload":{"session_id":"sess-fun109","owner_id":"tenant-a:alice","title":"FUN109原生恢复"},"ts":"2026-06-01T10:05:00.000000000Z"}`,
		`{"id":"d1","parent_id":"","type":"user","surface_op":"append","payload":{"text":"测试原生DAG恢复与 snake_case 检索"},"ts":"2026-06-01T10:05:01.000000000Z"}`,
		`{"id":"d2","parent_id":"d1","type":"assistant","surface_op":"append","payload":{"message":{"content":[{"text":"回复包含 ErrLeaseLost"}]}},"ts":"2026-06-01T10:05:02.000000000Z"}`,
		`{"id":"torn-half-line`, // simulates power loss mid-write
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(jsonlDir, "sess-fun109.jsonl"), []byte(fun109Lines), 0o600); err != nil {
		t.Fatalf("write fun109 jsonl: %v", err)
	}

	// Capture pre-disaster snapshots.
	origS1, err := st.GetSession(ctx, "tenant-a:alice", s1.ID)
	if err != nil {
		t.Fatalf("GetSession origS1: %v", err)
	}
	origMsgs, err := st.ListMessages(ctx, "tenant-a:alice", s1.ID)
	if err != nil {
		t.Fatalf("ListMessages orig: %v", err)
	}
	_ = s2

	// 4. Simulate catastrophic local .db loss (delete .db, -wal, -shm).
	if err := st.Close(); err != nil {
		t.Fatalf("Close before disaster: %v", err)
	}
	for _, suf := range []string{"", "-wal", "-shm"} {
		_ = os.Remove(dbPath + suf)
	}

	// 5. Reopen fresh SQLite DB and call RebuildFromJSONL.
	st2, err := sqlite.OpenSQLite(ctx, dbPath, sqlite.OpenOptions{
		JSONLDir:   jsonlDir,
		StrictSync: true, // exercises FULL synchronous branch too
	})
	if err != nil {
		t.Fatalf("reopen SQLite: %v", err)
	}
	defer st2.Close()

	prStrict, err := sqlite.ReadPragmas(ctx, st2.DB())
	if err != nil || prStrict.Synchronous != 2 {
		t.Fatalf("StrictSync synchronous = %d (err=%v), want 2 (FULL)", prStrict.Synchronous, err)
	}

	rep, err := st2.RebuildFromJSONL(ctx, "")
	if err != nil {
		t.Fatalf("RebuildFromJSONL: %v", err)
	}
	if rep.SessionsRebuilt != 3 || rep.MessagesRebuilt != 4 || rep.TornLinesSkipped != 1 {
		t.Fatalf("unexpected RebuildReport: %+v", rep)
	}

	// Field-by-field parity check after rebuild!
	rebuiltS1, err := st2.GetSession(ctx, "tenant-a:alice", s1.ID)
	if err != nil {
		t.Fatalf("GetSession rebuiltS1: %v", err)
	}
	if rebuiltS1.Title != origS1.Title ||
		rebuiltS1.ContentRev != origS1.ContentRev ||
		rebuiltS1.EventSeq != origS1.EventSeq ||
		rebuiltS1.HeadEntryID != origS1.HeadEntryID ||
		rebuiltS1.Tainted != origS1.Tainted ||
		!slices.Equal(rebuiltS1.Taxonomy, origS1.Taxonomy) {
		t.Fatalf("rebuilt session mismatch:\n got: %+v\nwant: %+v", rebuiltS1, origS1)
	}
	rebuiltMsgs, err := st2.ListMessages(ctx, "tenant-a:alice", s1.ID)
	if err != nil || len(rebuiltMsgs) != len(origMsgs) {
		t.Fatalf("rebuilt messages len = %d (err=%v), want %d", len(rebuiltMsgs), err, len(origMsgs))
	}
	for i := range origMsgs {
		if rebuiltMsgs[i].ID != origMsgs[i].ID || rebuiltMsgs[i].Content != origMsgs[i].Content || string(rebuiltMsgs[i].Payload) != string(origMsgs[i].Payload) {
			t.Fatalf("message[%d] mismatch after rebuild:\n got: %+v\nwant: %+v", i, rebuiltMsgs[i], origMsgs[i])
		}
	}

	// FTS5 index works immediately after RebuildFromJSONL for BOTH mirrored and native FUN-109 sessions!
	hits, err := st2.Search(ctx, "tenant-a:alice", "配置迁移", 10)
	if err != nil || len(hits) != 1 || hits[0].ID != s1.ID {
		t.Fatalf("post-rebuild Search(配置迁移) = (%+v, %v)", hits, err)
	}
	hitsCode, err := st2.Search(ctx, "tenant-a:alice", "ErrLeaseLost", 10)
	if err != nil || len(hitsCode) != 2 {
		t.Fatalf("post-rebuild Search(ErrLeaseLost) = (%+v, %v), want 2 sessions", hitsCode, err)
	}

	// Tampering with schema_migrations checksum must fail Migrate cleanly.
	if _, err := st2.DB().ExecContext(ctx, `UPDATE schema_migrations SET checksum = 'deadbeef' WHERE version = 1`); err != nil {
		t.Fatalf("tamper checksum: %v", err)
	}
	if err := st2.Migrate(ctx); !errors.Is(err, store.ErrMigrationChecksumMismatch) {
		t.Fatalf("Migrate after checksum tamper = %v, want ErrMigrationChecksumMismatch", err)
	}
}

// TC-GAG-STORE-002 (G-02): Field-level AES-256-GCM AEAD encryption, zero plaintext on disk,
// zero-decrypt sidebar (0 body decryptions), and online zero-downtime key-v1 -> key-v2 RotateKeys.
func TestFieldLevelAEADZeroDecryptSidebarAndKeyRotation(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "encrypted.db")

	reg := telemetry.NewRegistry()
	kr, err := store.NewKeyRing("key-v1", map[string][]byte{
		"key-v1": synthAESKey(0x21),
	}, store.WithNamespace("prod-ns"))
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	st, err := sqlite.OpenSQLite(ctx, dbPath, sqlite.OpenOptions{
		KeyRing:  kr,
		Registry: reg,
	})
	if err != nil {
		t.Fatalf("OpenSQLite encrypted: %v", err)
	}
	defer st.Close()

	secretTitle := "ULTRA_SECRET_PROJECT_ALPHA_TITLE"
	secretBody := "ULTRA_SECRET_MESSAGE_BODY_PAYLOAD_XYZ"
	secretToolArg := `{"query":"ULTRA_SECRET_TOOL_OUTPUT_999"}`

	s1, err := st.CreateSession(ctx, spi.SessionRecord{
		ID:        "enc-s1",
		OwnerID:   "owner-enc",
		Title:     secretTitle,
		Pinned:    true,
		Archived:  false,
		SortOrder: 10,
		IsPublic:  true,
		Taxonomy:  []string{"finance", "q4"},
		Intent:    "analysis",
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	s2, err := st.CreateSession(ctx, spi.SessionRecord{
		ID:        "enc-s2",
		OwnerID:   "owner-enc",
		Title:     "ANOTHER_SECRET_BETA_TITLE",
		Pinned:    false,
		Archived:  true,
		SortOrder: 20,
		IsPublic:  false,
		Taxonomy:  []string{"engineering"},
		Intent:    "coding",
	})
	if err != nil {
		t.Fatalf("CreateSession s2: %v", err)
	}
	if _, err := st.AppendMessage(ctx, "owner-enc", s1.ID, s1.ContentRev, spi.MessageRecord{
		ID:      "enc-m1",
		Role:    "user",
		Content: secretBody,
		Payload: json.RawMessage(secretToolArg),
	}); err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	if err := st.SaveCheckpoint(ctx, spi.RunCheckpoint{
		RunID:     "enc-run-1",
		SessionID: s1.ID,
		OwnerID:   "owner-enc",
		Snapshot:  &events.SnapshotPayload{RunID: "enc-run-1", SessionID: s1.ID, State: json.RawMessage(`{"secret":"TOP_SECRET_CKPT"}`)},
	}); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}

	// Checkpoint WAL so all pages flush into main .db file, then scan raw bytes on disk for ZERO plaintext!
	if _, err := st.DB().ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatalf("wal_checkpoint: %v", err)
	}
	rawDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("ReadFile db: %v", err)
	}
	for _, needle := range []string{secretTitle, secretBody, "ULTRA_SECRET_TOOL_OUTPUT_999", "TOP_SECRET_CKPT", "ANOTHER_SECRET_BETA_TITLE"} {
		if bytes.Contains(rawDB, []byte(needle)) {
			t.Fatalf("raw SQLite database page leaked plaintext %q!", needle)
		}
	}

	// Sidebar filtering & sorting executes ZERO message body decryptions!
	st.ResetDecryptCounts()
	pinTrue := true
	archFalse := false
	pubTrue := true
	list, err := st.ListSessions(ctx, "owner-enc", spi.SessionListFilter{
		Pinned:   &pinTrue,
		Archived: &archFalse,
		IsPublic: &pubTrue,
		Taxonomy: "finance",
		Intent:   "analysis",
	})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(list) != 1 || list[0].ID != s1.ID || list[0].Title != secretTitle {
		t.Fatalf("ListSessions unexpected result: %+v", list)
	}
	if bodyDec := st.BodyDecryptCount(); bodyDec != 0 {
		t.Fatalf("sidebar ListSessions executed %d message body decryptions, want 0", bodyDec)
	}

	// Metadata-only sidebar listing executes 0 decryptions across ALL fields.
	st.ResetDecryptCounts()
	metaList, err := st.ListSessionsMetadataOnly(ctx, "owner-enc", spi.SessionListFilter{})
	if err != nil || len(metaList) != 2 {
		t.Fatalf("ListSessionsMetadataOnly = (%d, %v), want 2", len(metaList), err)
	}
	if totalDec := st.DecryptCount(); totalDec != 0 {
		t.Fatalf("ListSessionsMetadataOnly executed %d decryptions, want 0", totalDec)
	}

	// Encrypted Search falls back seamlessly without plaintext FTS5 tables.
	searchHits, err := st.Search(ctx, "owner-enc", "ULTRA_SECRET_MESSAGE_BODY", 10)
	if err != nil || len(searchHits) != 1 || searchHits[0].ID != s1.ID {
		t.Fatalf("encrypted Search = (%+v, %v)", searchHits, err)
	}

	// Online zero-downtime key rotation: add key-v2 as active while key-v1 remains readable.
	if err := kr.AddKey("key-v2", synthAESKey(0x62), true); err != nil {
		t.Fatalf("AddKey key-v2: %v", err)
	}

	// Concurrent reads and writes while RotateKeys runs in small batches!
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			if _, err := st.GetSession(ctx, "owner-enc", s1.ID); err != nil {
				errCh <- fmt.Errorf("concurrent GetSession: %w", err)
				return
			}
			if _, err := st.ListMessages(ctx, "owner-enc", s1.ID); err != nil {
				errCh <- fmt.Errorf("concurrent ListMessages: %w", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := st.CreateSession(ctx, spi.SessionRecord{
			ID:      "enc-s3-concurrent",
			OwnerID: "owner-enc",
			Title:   "Written during rotation",
		}); err != nil {
			errCh <- fmt.Errorf("concurrent CreateSession: %w", err)
		}
	}()

	rotRes, err := st.RotateKeys(ctx, 1)
	wg.Wait()
	close(errCh)
	for cerr := range errCh {
		t.Fatalf("concurrent op failed during RotateKeys: %v", cerr)
	}
	if err != nil {
		t.Fatalf("RotateKeys: %v", err)
	}
	if rotRes.TargetKeyID != "key-v2" || rotRes.SessionsRotated < 2 || rotRes.MessagesRotated != 1 || rotRes.CheckpointsRotated != 1 {
		t.Fatalf("unexpected RotateResult: %+v", rotRes)
	}

	// Verify idempotent second RotateKeys rotates 0 rows.
	rotAgain, err := st.RotateKeys(ctx, 10)
	if err != nil || rotAgain.SessionsRotated != 0 || rotAgain.MessagesRotated != 0 || rotAgain.CheckpointsRotated != 0 {
		t.Fatalf("second RotateKeys = (%+v, %v), want all zero", rotAgain, err)
	}

	// Verify all DB rows now report key-v2 and retire key-v1 completely!
	var legacyCount int
	if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE title_key_id != '' AND title_key_id != 'key-v2'`).Scan(&legacyCount); err != nil || legacyCount != 0 {
		t.Fatalf("legacy session keys remaining: %d (err=%v)", legacyCount, err)
	}
	if err := kr.RetireKey("key-v1"); err != nil {
		t.Fatalf("RetireKey key-v1: %v", err)
	}

	// Every record remains readable exclusively with key-v2!
	gotS1, err := st.GetSession(ctx, "owner-enc", s1.ID)
	if err != nil || gotS1.Title != secretTitle {
		t.Fatalf("post-retire GetSession s1 = (%+v, %v)", gotS1, err)
	}
	gotS2, err := st.GetSession(ctx, "owner-enc", s2.ID)
	if err != nil || gotS2.Title != "ANOTHER_SECRET_BETA_TITLE" {
		t.Fatalf("post-retire GetSession s2 = (%+v, %v)", gotS2, err)
	}
	gotMsgs, err := st.ListMessages(ctx, "owner-enc", s1.ID)
	if err != nil || len(gotMsgs) != 1 || gotMsgs[0].Content != secretBody || string(gotMsgs[0].Payload) != secretToolArg {
		t.Fatalf("post-retire ListMessages = (%+v, %v)", gotMsgs, err)
	}
	gotCP, err := st.LoadCheckpoint(ctx, "owner-enc", "enc-run-1")
	if err != nil || gotCP.Snapshot == nil || !strings.Contains(string(gotCP.Snapshot.State), "TOP_SECRET_CKPT") {
		t.Fatalf("post-retire LoadCheckpoint = (%+v, %v)", gotCP, err)
	}
}

// TC-GAG-STORE-003 (G-03): Cross-row/cross-column AEAD AAD tamper detection,
// cross-tenant ErrNotFound (anti-enum 404), and no zombie resurrection after soft delete.
func TestAEADAADTamperCrossTenant404AndNoZombieResurrection(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "security.db")

	kr, err := store.NewKeyRing("key-v1", map[string][]byte{"key-v1": synthAESKey(0x33)})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	reg := telemetry.NewRegistry()
	st, err := sqlite.OpenSQLite(ctx, dbPath, sqlite.OpenOptions{KeyRing: kr, Registry: reg})
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	sa, err := st.CreateSession(ctx, spi.SessionRecord{ID: "sess-a", OwnerID: "tenant-a", Title: "Tenant A Secret"})
	if err != nil {
		t.Fatalf("CreateSession A: %v", err)
	}
	sb, err := st.CreateSession(ctx, spi.SessionRecord{ID: "sess-b", OwnerID: "tenant-b", Title: "Tenant B Secret"})
	if err != nil {
		t.Fatalf("CreateSession B: %v", err)
	}
	sa, err = st.AppendMessage(ctx, "tenant-a", sa.ID, sa.ContentRev, spi.MessageRecord{
		ID:      "msg-a1",
		Role:    "user",
		Content: "Private message A",
		Payload: json.RawMessage(`{"k":"v"}`),
	})
	if err != nil {
		t.Fatalf("AppendMessage A: %v", err)
	}

	// 1. Cross-tenant access returns spi.ErrNotFound (anti-enumeration 404).
	if _, err := st.GetSession(ctx, "tenant-b", sa.ID); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("cross-tenant GetSession = %v, want ErrNotFound", err)
	}
	pinTrue := true
	if _, err := st.PatchMetadata(ctx, "tenant-b", sa.ID, spi.MetadataPatch{Pinned: &pinTrue}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("cross-tenant PatchMetadata = %v, want ErrNotFound", err)
	}
	if err := st.SoftDeleteSession(ctx, "tenant-b", sa.ID); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("cross-tenant SoftDeleteSession = %v, want ErrNotFound", err)
	}
	if _, err := st.ListMessages(ctx, "tenant-b", sa.ID); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("cross-tenant ListMessages = %v, want ErrNotFound", err)
	}
	if _, err := st.AppendMessage(ctx, "tenant-b", sa.ID, sa.ContentRev, spi.MessageRecord{ID: "x", Role: "user", Content: "hack"}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("cross-tenant AppendMessage = %v, want ErrNotFound", err)
	}
	if _, err := st.NextEventSeq(ctx, "tenant-b", sa.ID); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("cross-tenant NextEventSeq = %v, want ErrNotFound", err)
	}

	// 2. Cross-row ciphertext swap (copy sess-a valid ciphertext into sess-b.title) -> ErrCiphertextIntegrityFailed!
	var cipherTitleA string
	if err := st.DB().QueryRowContext(ctx, `SELECT title FROM sessions WHERE id = ?`, sa.ID).Scan(&cipherTitleA); err != nil {
		t.Fatalf("select cipherTitleA: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE sessions SET title = ? WHERE id = ?`, cipherTitleA, sb.ID); err != nil {
		t.Fatalf("swap title ciphertext: %v", err)
	}
	if _, err := st.GetSession(ctx, "tenant-b", sb.ID); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("cross-row ciphertext swap err = %v, want ErrCiphertextIntegrityFailed", err)
	}

	// 3. Cross-column ciphertext swap (copy message.content ciphertext into message.payload) -> ErrCiphertextIntegrityFailed!
	var cipherContentA string
	if err := st.DB().QueryRowContext(ctx, `SELECT content FROM messages WHERE id = ?`, "msg-a1").Scan(&cipherContentA); err != nil {
		t.Fatalf("select cipherContentA: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE messages SET payload = ? WHERE id = ?`, cipherContentA, "msg-a1"); err != nil {
		t.Fatalf("swap column ciphertext: %v", err)
	}
	if _, err := st.ListMessages(ctx, "tenant-a", sa.ID); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("cross-column ciphertext swap err = %v, want ErrCiphertextIntegrityFailed", err)
	}

	// 4. Soft-delete before in-flight streaming commit -> ErrSessionDeleted and ZERO zombie resurrection!
	inFlightRev := sa.ContentRev
	if err := st.SoftDeleteSession(ctx, "tenant-a", sa.ID); err != nil {
		t.Fatalf("SoftDeleteSession: %v", err)
	}
	if _, err := st.GetSession(ctx, "tenant-a", sa.ID); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("deleted session still visible: %v", err)
	}
	if _, err := st.AppendMessage(ctx, "tenant-a", sa.ID, inFlightRev, spi.MessageRecord{
		ID:      "msg-zombie",
		Role:    "assistant",
		Content: "should never commit",
	}); !errors.Is(err, spi.ErrSessionDeleted) {
		t.Fatalf("in-flight AppendMessage on deleted session = %v, want ErrSessionDeleted", err)
	}
	if _, err := st.SwitchHead(ctx, "tenant-a", sa.ID, inFlightRev, "msg-a1"); !errors.Is(err, spi.ErrSessionDeleted) {
		t.Fatalf("SwitchHead on deleted session = %v, want ErrSessionDeleted", err)
	}
	if _, err := st.NextEventSeq(ctx, "tenant-a", sa.ID); !errors.Is(err, spi.ErrSessionDeleted) {
		t.Fatalf("NextEventSeq on deleted session = %v, want ErrSessionDeleted", err)
	}

	// Prove zombie message was NOT inserted and deleted_at remains non-null.
	var zombieCount int
	if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE id = 'msg-zombie'`).Scan(&zombieCount); err != nil || zombieCount != 0 {
		t.Fatalf("zombie message persisted! count=%d err=%v", zombieCount, err)
	}
	var delAt string
	if err := st.DB().QueryRowContext(ctx, `SELECT deleted_at FROM sessions WHERE id = ?`, sa.ID).Scan(&delAt); err != nil || delAt == "" {
		t.Fatalf("deleted session resurrected! deleted_at=%q err=%v", delAt, err)
	}
}

// TC-GAG-STORE-004 (G-04): content_rev optimistic lock strictly decoupled from all 6 UI metadata updates
// (pinned, archived, sort_order, is_public, taxonomy, intent), while concurrent real content writes conflict.
func TestContentRevDecoupledFromMetadataUpdates(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.OpenSQLite(ctx, ":memory:", sqlite.OpenOptions{})
	if err != nil {
		t.Fatalf("OpenSQLite :memory:: %v", err)
	}
	defer st.Close()

	// Create session and advance content_rev to 5 (rev 1 + 4 messages = 5).
	sess, err := st.CreateSession(ctx, spi.SessionRecord{
		ID:      "sess-stream",
		OwnerID: "owner-1",
		Title:   "Streaming Session",
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	for i := 1; i <= 4; i++ {
		sess, err = st.AppendMessage(ctx, "owner-1", sess.ID, sess.ContentRev, spi.MessageRecord{
			ID:      fmt.Sprintf("m-%d", i),
			Role:    "user",
			Content: fmt.Sprintf("turn %d", i),
		})
		if err != nil {
			t.Fatalf("AppendMessage %d: %v", i, err)
		}
	}
	if sess.ContentRev != 5 {
		t.Fatalf("expected content_rev == 5, got %d", sess.ContentRev)
	}
	streamCapturedRev := sess.ContentRev

	// Apply ALL 6 UI metadata updates sequentially while stream holds content_rev = 5.
	pin := true
	arch := true
	order := int64(42)
	pub := true
	tax := []string{"backend", "storage"}
	intent := "refactor"
	visRestricted := spi.VisibilityRestricted
	visDefault := spi.VisibilityDefault

	patches := []spi.MetadataPatch{
		{Pinned: &pin},
		{Archived: &arch},
		{SortOrder: &order},
		{IsPublic: &pub},
		{Taxonomy: &tax},
		{Intent: &intent},
		{Visibility: &visRestricted},
	}
	for i, p := range patches {
		got, err := st.PatchMetadata(ctx, "owner-1", sess.ID, p)
		if err != nil {
			t.Fatalf("PatchMetadata[%d]: %v", i, err)
		}
		if got.ContentRev != 5 {
			t.Fatalf("PatchMetadata[%d] mutated content_rev to %d, want 5", i, got.ContentRev)
		}
	}

	// VisibilityRestricted downgrade must fail with ErrConflict.
	if _, err := st.PatchMetadata(ctx, "owner-1", sess.ID, spi.MetadataPatch{Visibility: &visDefault}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("downgrading VisibilityRestricted err = %v, want ErrConflict", err)
	}

	// In-flight stream commits using captured content_rev = 5 -> MUST SUCCEED and preserve all 6 metadata fields!
	committed, err := st.AppendMessage(ctx, "owner-1", sess.ID, streamCapturedRev, spi.MessageRecord{
		ID:      "m-stream-final",
		Role:    "assistant",
		Content: "stream completed cleanly",
	})
	if err != nil {
		t.Fatalf("stream AppendMessage with rev=5 failed: %v", err)
	}
	if committed.ContentRev != 6 {
		t.Fatalf("committed.ContentRev = %d, want 6", committed.ContentRev)
	}
	if !committed.Pinned || !committed.Archived || committed.SortOrder != 42 || !committed.IsPublic ||
		!slices.Equal(committed.Taxonomy, tax) || committed.Intent != intent {
		t.Fatalf("metadata lost after stream commit: %+v", committed)
	}

	// Control group: concurrent real message write advances rev 6 -> 7, stale writer holding rev=6 gets ErrContentRevConflict!
	staleRev := committed.ContentRev
	if _, err := st.AppendMessage(ctx, "owner-1", sess.ID, staleRev, spi.MessageRecord{
		ID:      "m-winner",
		Role:    "user",
		Content: "winner write",
	}); err != nil {
		t.Fatalf("winner AppendMessage: %v", err)
	}
	if _, err := st.AppendMessage(ctx, "owner-1", sess.ID, staleRev, spi.MessageRecord{
		ID:      "m-stale-loser",
		Role:    "assistant",
		Content: "stale write",
	}); !errors.Is(err, spi.ErrContentRevConflict) {
		t.Fatalf("stale AppendMessage err = %v, want ErrContentRevConflict", err)
	}
	// Duplicate message ID check -> ErrConflict.
	if _, err := st.AppendMessage(ctx, "owner-1", sess.ID, 7, spi.MessageRecord{
		ID:      "m-winner",
		Role:    "assistant",
		Content: "dup id",
	}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("duplicate msg ID err = %v, want ErrConflict", err)
	}
}

func TestSQLiteOpenErrorPathsAndAutoArchive(t *testing.T) {
	ctx := context.Background()
	if _, err := sqlite.Open(ctx, "", sqlite.OpenOptions{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("Open empty path err = %v", err)
	}
	if _, err := sqlite.ReadPragmas(ctx, nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("ReadPragmas nil db err = %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := sqlite.OpenSQLite(canceled, ":memory:", sqlite.OpenOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled OpenSQLite err = %v", err)
	}

	// Test AutoArchive dry_run + real run + pinned exemption on SQLite directly.
	now := time.Date(2026, 6, 30, 12, 0, 0, 0, time.UTC)
	st, err := sqlite.Open(ctx, ":memory:", sqlite.OpenOptions{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("Open :memory:: %v", err)
	}
	defer st.Close()

	for i := 0; i < 12; i++ {
		ageDays := 40 - i*3 // oldest first
		pinned := i < 2     // 2 oldest sessions are pinned!
		ts := now.Add(-time.Duration(ageDays) * 24 * time.Hour)
		if _, err := st.CreateSession(ctx, spi.SessionRecord{
			ID:           fmt.Sprintf("s-%02d", i),
			OwnerID:      "u1",
			Title:        fmt.Sprintf("Session %d", i),
			Pinned:       pinned,
			CreatedAt:    ts,
			UpdatedAt:    ts,
			LastActiveAt: ts,
		}); err != nil {
			t.Fatalf("CreateSession %d: %v", i, err)
		}
	}

	dry, err := st.RunAutoArchive(ctx, "u1", spi.AutoArchiveOpts{
		MaxActiveCount: 5,
		InactiveDays:   30,
		DryRun:         true,
		Now:            now,
	})
	if err != nil {
		t.Fatalf("AutoArchive dry_run: %v", err)
	}
	if !dry.DryRun || dry.Count != 7 {
		t.Fatalf("dry_run = %+v, want count=7", dry)
	}
	// Verify pinned sessions s-00 and s-01 are strictly exempt.
	if slices.Contains(dry.ArchivedIDs, "s-00") || slices.Contains(dry.ArchivedIDs, "s-01") {
		t.Fatalf("pinned session included in dry_run: %v", dry.ArchivedIDs)
	}
	// Verify zero DB mutations on dry_run.
	archTrue := true
	if archived, err := st.ListSessions(ctx, "u1", spi.SessionListFilter{Archived: &archTrue}); err != nil || len(archived) != 0 {
		t.Fatalf("dry_run mutated DB: %d archived", len(archived))
	}

	realRes, err := st.RunAutoArchive(ctx, "u1", spi.AutoArchiveOpts{
		MaxActiveCount: 5,
		InactiveDays:   30,
		DryRun:         false,
		Now:            now,
	})
	if err != nil {
		t.Fatalf("AutoArchive real: %v", err)
	}
	if realRes.DryRun || !slices.Equal(realRes.ArchivedIDs, dry.ArchivedIDs) {
		t.Fatalf("real AutoArchive mismatch:\n got: %+v\nwant: %+v", realRes, dry)
	}
	archFalse := false
	active, err := st.ListSessions(ctx, "u1", spi.SessionListFilter{Archived: &archFalse})
	if err != nil || len(active) != 5 {
		t.Fatalf("active sessions after AutoArchive = %d (err=%v), want 5", len(active), err)
	}
	// Both pinned sessions still active & pinned!
	for _, pid := range []string{"s-00", "s-01"} {
		rec, err := st.GetSession(ctx, "u1", pid)
		if err != nil || !rec.Pinned || rec.Archived {
			t.Fatalf("pinned session %s unexpectedly altered: %+v (err=%v)", pid, rec, err)
		}
	}

	// RotateKeys without encryption returns ErrInvalidArgument.
	if _, err := st.RotateKeys(ctx, 10); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("RotateKeys without keyring = %v, want ErrInvalidArgument", err)
	}
	// RebuildFromJSONL without dir returns ErrInvalidArgument.
	if _, err := st.RebuildFromJSONL(ctx, ""); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("RebuildFromJSONL empty dir = %v, want ErrInvalidArgument", err)
	}

	// Exercise nil context, MaxOpenConns, SkipAutoMigrate, bad parent dir, and ReadPragmas on closed DB.
	stNoMig, err := sqlite.OpenSQLite(nil, filepath.Join(t.TempDir(), "nomig.db"), sqlite.OpenOptions{
		MaxOpenConns:    2,
		SkipAutoMigrate: true,
	})
	if err != nil {
		t.Fatalf("OpenSQLite SkipAutoMigrate: %v", err)
	}
	if _, err := sqlite.ReadPragmas(nil, stNoMig.DB()); err != nil {
		t.Fatalf("ReadPragmas(nil): %v", err)
	}
	_ = stNoMig.Close()
	if _, err := sqlite.ReadPragmas(ctx, stNoMig.DB()); err == nil {
		t.Fatalf("expected ReadPragmas error on closed DB")
	}
	if _, err := sqlite.OpenSQLite(ctx, "/dev/null/impossible/sub/store.db", sqlite.OpenOptions{}); err == nil {
		t.Fatalf("expected error creating parent dir under /dev/null")
	}
	// Pointing dbPath at an existing directory triggers open/ping failure cleanly.
	if _, err := sqlite.OpenSQLite(ctx, t.TempDir(), sqlite.OpenOptions{}); err == nil {
		t.Fatalf("expected error opening directory as sqlite db")
	}
	// Passing a registry with duplicate metric triggers NewSQLStore failure + db.Close cleanup.
	dupReg := telemetry.NewRegistry()
	if _, err := store.RegisterMetrics(dupReg); err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}
	if _, err := sqlite.OpenSQLite(ctx, ":memory:", sqlite.OpenOptions{Registry: dupReg}); err == nil {
		t.Fatalf("expected duplicate metric error from OpenSQLite")
	}
}
