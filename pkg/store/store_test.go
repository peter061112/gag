package store_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/store"
	"github.com/peter061112/gag/pkg/telemetry"
)

func testAESKey(seed byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("entropy exhausted") }

func TestKeyRingSealOpenAADTamperAndLifecycle(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := store.RegisterMetrics(reg)
	if err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}

	// Nil registry returns nil metrics cleanly.
	nilM, err := store.RegisterMetrics(nil)
	if err != nil || nilM != nil {
		t.Fatalf("RegisterMetrics(nil) = (%v, %v), want (nil, nil)", nilM, err)
	}
	nilM.ObserveQuery("sqlite", "noop", time.Now())
	nilM.IncAEADDecrypt("title", "ok")
	nilM.IncOptimisticConflict("content_rev_conflict")
	nilM.AddGCReclaimed("auto_archive", 0)

	// Invalid KeyRing constructor arguments.
	if _, err := store.NewKeyRing("", map[string][]byte{"k1": testAESKey(1)}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty activeKeyID, got %v", err)
	}
	if _, err := store.NewKeyRing("k1", nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty keys, got %v", err)
	}
	if _, err := store.NewKeyRing("k1", map[string][]byte{"k1": []byte("too-short")}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for short key, got %v", err)
	}
	if _, err := store.NewKeyRing("missing", map[string][]byte{"k1": testAESKey(1)}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for missing activeKeyID, got %v", err)
	}
	if _, err := store.NewKeyRing("bad\x00key", map[string][]byte{"bad\x00key": testAESKey(1)}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for control char key_id, got %v", err)
	}

	k1 := testAESKey(0x10)
	k2 := testAESKey(0x50)
	kr, err := store.NewKeyRing("key-v1", map[string][]byte{"key-v1": k1},
		store.WithNamespace("acme"),
		store.WithKeyRingMetrics(metrics),
	)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	if kr.Namespace() != "acme" || kr.ActiveKeyID() != "key-v1" {
		t.Fatalf("unexpected namespace/active: %q / %q", kr.Namespace(), kr.ActiveKeyID())
	}

	// Mutating caller key slice must not affect KeyRing.
	k1[0] ^= 0xff

	aad1 := store.FieldAAD(kr.Namespace(), "owner-a", "sess-1", "title")
	aad2 := store.FieldAAD(kr.Namespace(), "owner-a", "sess-2", "title")
	aadCol := store.FieldAAD(kr.Namespace(), "owner-a", "sess-1", "message_content:m1")
	aadBlob := store.BlobAAD("", "owner-a", "sess-1", "blob-1")
	if string(aadBlob) != "gag/owner-a/sess-1/blob:blob-1" {
		t.Fatalf("BlobAAD = %q", string(aadBlob))
	}
	if string(store.FieldAAD("", "o", "s", "f")) != "gag/o/s/f" {
		t.Fatalf("default FieldAAD mismatch")
	}

	// Seal & Open string envelope + non-deterministic CSPRNG nonces.
	s1, kid1, err := kr.SealString(aad1, "Confidential Roadmap")
	if err != nil || kid1 != "key-v1" || !store.IsSealedText(s1) {
		t.Fatalf("SealString failed: %q %q %v", s1, kid1, err)
	}
	s2, _, err := kr.SealString(aad1, "Confidential Roadmap")
	if err != nil {
		t.Fatalf("SealString 2: %v", err)
	}
	if s1 == s2 {
		t.Fatalf("expected distinct CSPRNG nonces across writes")
	}
	if strings.Contains(s1, "Confidential") {
		t.Fatalf("ciphertext leaked plaintext")
	}
	if extracted, err := store.ExtractTextKeyID(s1); err != nil || extracted != "key-v1" {
		t.Fatalf("ExtractTextKeyID = (%q, %v)", extracted, err)
	}

	pt, openKID, err := kr.OpenString("title", aad1, s1)
	if err != nil || openKID != "key-v1" || pt != "Confidential Roadmap" {
		t.Fatalf("OpenString = (%q, %q, %v)", pt, openKID, err)
	}

	// Cross-session and cross-column AAD swaps must fail with ErrCiphertextIntegrityFailed.
	if _, _, err := kr.OpenString("title", aad2, s1); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("cross-session AAD swap err = %v, want ErrCiphertextIntegrityFailed", err)
	}
	if _, _, err := kr.OpenString("message_content", aadCol, s1); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("cross-column AAD swap err = %v, want ErrCiphertextIntegrityFailed", err)
	}

	// Corrupted envelopes / missing prefix / bad base64 / truncated / bad version.
	for _, bad := range []string{
		"plaintext-no-prefix",
		store.TextEnvelopePrefix + "!!!not-base64!!!",
		store.TextEnvelopePrefix + "AAAA",
	} {
		if _, _, err := kr.OpenString("title", aad1, bad); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
			t.Fatalf("expected ErrCiphertextIntegrityFailed for %q, got %v", bad, err)
		}
		if _, err := store.ExtractTextKeyID(bad); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
			t.Fatalf("ExtractTextKeyID(%q) = %v, want ErrCiphertextIntegrityFailed", bad, err)
		}
	}

	// Binary envelope tampering & bad version/keylen.
	env, _, err := kr.SealBytes(aadBlob, []byte("binary-secret"))
	if err != nil {
		t.Fatalf("SealBytes: %v", err)
	}
	if kid, err := store.ExtractKeyID(env); err != nil || kid != "key-v1" {
		t.Fatalf("ExtractKeyID = (%q, %v)", kid, err)
	}
	tampered := bytes.Clone(env)
	tampered[len(tampered)-1] ^= 0x01
	if _, _, err := kr.OpenBytes("blob", aadBlob, tampered); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("tampered tag err = %v, want ErrCiphertextIntegrityFailed", err)
	}
	badVer := bytes.Clone(env)
	badVer[0] = 0x99
	if _, _, err := kr.OpenBytes("blob", aadBlob, badVer); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("bad version err = %v, want ErrCiphertextIntegrityFailed", err)
	}
	badKeyLen := bytes.Clone(env)
	badKeyLen[1], badKeyLen[2] = 0x00, 0x00
	if _, _, err := kr.OpenBytes("blob", aadBlob, badKeyLen); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("zero keylen err = %v, want ErrCiphertextIntegrityFailed", err)
	}
	shortEnv := bytes.Clone(env[:10])
	if _, _, err := kr.OpenBytes("blob", aadBlob, shortEnv); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("truncated env err = %v, want ErrCiphertextIntegrityFailed", err)
	}

	// Online key addition, activation, multi-key read, and retirement.
	if err := kr.AddKey("key-v2", []byte("short"), true); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("AddKey short key err = %v", err)
	}
	if err := kr.AddKey("", k2, true); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("AddKey empty id err = %v", err)
	}
	if err := kr.AddKey("key-v2", k2, false); err != nil {
		t.Fatalf("AddKey key-v2: %v", err)
	}
	if kr.ActiveKeyID() != "key-v1" {
		t.Fatalf("expected active key unchanged when activate=false")
	}
	if err := kr.SetActiveKey("unknown"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("SetActiveKey unknown err = %v", err)
	}
	if err := kr.SetActiveKey("key-v2"); err != nil {
		t.Fatalf("SetActiveKey key-v2: %v", err)
	}
	if ids := kr.KeyIDs(); len(ids) != 2 || ids[0] != "key-v1" || ids[1] != "key-v2" {
		t.Fatalf("KeyIDs = %v", ids)
	}

	// Historical key-v1 ciphertext still decrypts while new writes use key-v2.
	if got, kid, err := kr.OpenString("title", aad1, s1); err != nil || kid != "key-v1" || got != "Confidential Roadmap" {
		t.Fatalf("historical key read failed: %q %q %v", got, kid, err)
	}
	sNew, kidNew, err := kr.SealString(aad1, "v2 payload")
	if err != nil || kidNew != "key-v2" {
		t.Fatalf("v2 seal failed: %q %v", kidNew, err)
	}
	if got, _, err := kr.OpenString("title", aad1, sNew); err != nil || got != "v2 payload" {
		t.Fatalf("v2 open failed: %q %v", got, err)
	}

	// Retire active key forbidden; retire unknown returns ErrNotFound; retire old key works.
	if err := kr.RetireKey("key-v2"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("RetireKey active err = %v", err)
	}
	if err := kr.RetireKey("nonexistent"); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("RetireKey nonexistent err = %v", err)
	}
	if err := kr.RetireKey("key-v1"); err != nil {
		t.Fatalf("RetireKey key-v1: %v", err)
	}
	if _, _, err := kr.OpenString("title", aad1, s1); !errors.Is(err, spi.ErrCiphertextIntegrityFailed) {
		t.Fatalf("expected ErrCiphertextIntegrityFailed after key-v1 retired, got %v", err)
	}

	// Counters & reset.
	if kr.DecryptCount() == 0 || kr.DecryptCount("title") == 0 {
		t.Fatalf("expected non-zero decrypt counts")
	}
	if kr.BodyDecryptCount() == 0 {
		t.Fatalf("expected body decrypt count from aadCol attempt")
	}
	kr.ResetDecryptCounts()
	if kr.DecryptCount() != 0 || kr.BodyDecryptCount() != 0 {
		t.Fatalf("expected zero counts after reset")
	}

	// Nil keyring decrypt helpers are safe.
	var nilKR *store.KeyRing
	if nilKR.DecryptCount() != 0 || nilKR.BodyDecryptCount() != 0 {
		t.Fatalf("nil KeyRing count must be 0")
	}
	nilKR.ResetDecryptCounts()

	// Entropy source error path.
	badKR, err := store.NewKeyRing("k1", map[string][]byte{"k1": testAESKey(9)}, store.WithRandReader(failReader{}))
	if err != nil {
		t.Fatalf("NewKeyRing failReader: %v", err)
	}
	if _, _, err := badKR.SealBytes(aad1, []byte("hi")); err == nil {
		t.Fatalf("expected error from failing rand reader")
	}

	// Ensure default rand reader works when nil passed.
	okKR, err := store.NewKeyRing("k1", map[string][]byte{"k1": testAESKey(3)}, store.WithRandReader(nil), store.WithRandReader(rand.Reader))
	if err != nil {
		t.Fatalf("NewKeyRing rand.Reader: %v", err)
	}
	if _, _, err := okKR.SealBytes(aad1, []byte("ok")); err != nil {
		t.Fatalf("SealBytes: %v", err)
	}
	// Check metrics rendered cleanly.
	txt := reg.GatherText()
	if !strings.Contains(txt, "gag_store_aead_decrypt_total") {
		t.Fatalf("expected gag_store_aead_decrypt_total in metrics output:\n%s", txt)
	}
	_ = io.EOF
}

func TestDialectRebindLocksUpsertsAndErrorClassifiers(t *testing.T) {
	if !store.DialectSQLite.Valid() || !store.DialectPostgres.Valid() || !store.DialectMySQL.Valid() {
		t.Fatalf("expected core dialects valid")
	}
	if store.Dialect("oracle").Valid() {
		t.Fatalf("expected unknown dialect invalid")
	}

	// Postgres Rebind must skip '?' inside single-quoted literals and escaped quotes.
	q := `SELECT * FROM sessions WHERE owner_id = ? AND title != 'what''s up?' AND id = ?`
	gotPG := store.DialectPostgres.Rebind(q)
	wantPG := `SELECT * FROM sessions WHERE owner_id = $1 AND title != 'what''s up?' AND id = $2`
	if gotPG != wantPG {
		t.Fatalf("Postgres Rebind:\n got: %s\nwant: %s", gotPG, wantPG)
	}
	if store.DialectSQLite.Rebind(q) != q || store.DialectMySQL.Rebind(q) != q {
		t.Fatalf("SQLite/MySQL Rebind should preserve '?' placeholders")
	}

	// Advisory locks per dialect.
	lq, la, uq, ua := store.DialectPostgres.AdvisoryLockSQL(42, "mig")
	if !strings.Contains(lq, "pg_advisory_lock($1)") || !strings.Contains(uq, "pg_advisory_unlock($1)") || len(la) != 1 || len(ua) != 1 {
		t.Fatalf("unexpected PG advisory lock SQL: %q / %q", lq, uq)
	}
	lq, la, uq, ua = store.DialectMySQL.AdvisoryLockSQL(42, "mig")
	if !strings.Contains(lq, "GET_LOCK(?, 10)") || !strings.Contains(uq, "RELEASE_LOCK(?)") || len(la) != 1 || len(ua) != 1 {
		t.Fatalf("unexpected MySQL advisory lock SQL: %q / %q", lq, uq)
	}
	lq, _, uq, _ = store.DialectSQLite.AdvisoryLockSQL(42, "mig")
	if lq != "" || uq != "" {
		t.Fatalf("SQLite advisory lock SQL should be empty")
	}

	// Upsert SQL dialect variants.
	if !strings.Contains(store.DialectPostgres.UpsertCheckpointSQL(), "ON CONFLICT(run_id) DO UPDATE") || !strings.Contains(store.DialectPostgres.UpsertCheckpointSQL(), "$13") {
		t.Fatalf("unexpected PG UpsertCheckpointSQL: %s", store.DialectPostgres.UpsertCheckpointSQL())
	}
	if !strings.Contains(store.DialectMySQL.UpsertCheckpointSQL(), "ON DUPLICATE KEY UPDATE") {
		t.Fatalf("unexpected MySQL UpsertCheckpointSQL: %s", store.DialectMySQL.UpsertCheckpointSQL())
	}
	if !strings.Contains(store.DialectPostgres.UpsertSessionBlobSQL(), "ON CONFLICT(session_id, blob_id) DO NOTHING") {
		t.Fatalf("unexpected PG UpsertSessionBlobSQL")
	}
	if !strings.Contains(store.DialectMySQL.UpsertSessionBlobSQL(), "ON DUPLICATE KEY UPDATE") {
		t.Fatalf("unexpected MySQL UpsertSessionBlobSQL")
	}

	// Migrations checksum determinism across all 3 dialects.
	for _, d := range []store.Dialect{store.DialectSQLite, store.DialectPostgres, store.DialectMySQL} {
		migs := store.MigrationsForDialect(d)
		if len(migs) != 3 {
			t.Fatalf("dialect %s migration count = %d, want 3", d, len(migs))
		}
		for i, m := range migs {
			if m.Version != i+1 || len(m.Checksum) != 64 || len(m.Statements) == 0 {
				t.Fatalf("invalid migration %+v for %s", m, d)
			}
		}
	}

	// Unique & retryable busy error classifiers.
	uniqueErrs := []string{
		"UNIQUE constraint failed: sessions.id",
		"constraint failed: primary key",
		"duplicate key value violates unique constraint",
		"ERROR: SQLSTATE 23505",
		"Error 1062: Duplicate entry 's1' for key 'PRIMARY'",
	}
	for _, msg := range uniqueErrs {
		if !store.IsUniqueViolation(errors.New(msg)) {
			t.Fatalf("expected IsUniqueViolation(%q) == true", msg)
		}
	}
	if store.IsUniqueViolation(nil) || store.IsUniqueViolation(errors.New("other")) {
		t.Fatalf("unexpected IsUniqueViolation false positive")
	}

	busyErrs := []string{
		"SQLITE_BUSY: database is locked",
		"database table is locked",
		"SQLSTATE 40001 serialization failure",
		"SQLSTATE 40P01 deadlock detected",
		"Error 1213: Deadlock found",
		"Error 1205: Lock wait timeout exceeded",
	}
	for _, msg := range busyErrs {
		if !store.IsRetryableBusy(errors.New(msg)) {
			t.Fatalf("expected IsRetryableBusy(%q) == true", msg)
		}
	}
	if store.IsRetryableBusy(nil) || store.IsRetryableBusy(errors.New("syntax error")) {
		t.Fatalf("unexpected IsRetryableBusy false positive")
	}
}

func TestFTSTokenizerAndQueryBuilder(t *testing.T) {
	if tok := store.TokenizeForFTS("   "); tok.Tokens != "" || tok.CJKBigram != "" || tok.CJKUnigram != "" {
		t.Fatalf("blank text should produce empty tokens: %+v", tok)
	}

	tok := store.TokenizeForFTS("数据库配置迁移：处理 ErrLeaseLost、snake_case、camelCase 与 http.Handler 及 HTTPServer 单字 测")
	for _, want := range []string{"errleaselost", "err", "lease", "lost", "snake_case", "snake", "case", "camelcase", "camel", "http_dot_handler", "http", "handler", "httpserver", "server"} {
		if !strings.Contains(tok.Tokens, want) {
			t.Fatalf("missing code token %q in %q", want, tok.Tokens)
		}
	}
	for _, want := range []string{"数据", "据库", "库配", "配置", "置迁", "迁移", "_sep_", "处理"} {
		if !strings.Contains(tok.CJKBigram, want) {
			t.Fatalf("missing CJK bigram %q in %q", want, tok.CJKBigram)
		}
	}
	if !strings.Contains(tok.CJKUnigram, "测") {
		t.Fatalf("missing single CJK unigram in %q", tok.CJKUnigram)
	}

	// BuildFTS5Query tests.
	if q := store.BuildFTS5Query("   "); q != "" {
		t.Fatalf("expected empty FTS5 query, got %q", q)
	}
	if q := store.BuildFTS5Query("!!!"); q != "" {
		t.Fatalf("expected empty FTS5 query for punctuation only, got %q", q)
	}
	if q := store.BuildFTS5Query("迁"); q != `cjk_unigrams:"迁"` {
		t.Fatalf("1-char CJK query = %q", q)
	}
	if q := store.BuildFTS5Query("配置"); q != `cjk_bigrams:"配置"` {
		t.Fatalf("2-char CJK query = %q", q)
	}
	if q := store.BuildFTS5Query("配置迁移"); q != `cjk_bigrams:"配置 置迁 迁移"` {
		t.Fatalf("4-char CJK query = %q", q)
	}
	if q := store.BuildFTS5Query("配置迁移 ErrLeaseLost http.Handler"); q != `cjk_bigrams:"配置 置迁 迁移" AND tokens:"errleaselost" AND tokens:"http_dot_handler"` {
		t.Fatalf("mixed query = %q", q)
	}

	// Plaintext matcher.
	if !store.MatchesQueryPlaintext("完成配置迁移 with ErrLeaseLost and http.Handler", "配置迁移 errleaselost") {
		t.Fatalf("expected plaintext matcher hit")
	}
	if store.MatchesQueryPlaintext("hello world", "") || store.MatchesQueryPlaintext("hello world", "missing") {
		t.Fatalf("unexpected plaintext matcher hit")
	}
}

func TestNewSQLStoreValidationAndJSONLFilePath(t *testing.T) {
	ctx := context.Background()
	if _, err := store.NewSQLStore(ctx, store.SQLStoreConfig{Dialect: store.DialectSQLite}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for nil DB, got %v", err)
	}
	p1 := store.JSONLFilePath("/tmp/dir", "owner-a", "sess/../evil")
	if strings.Contains(filepath.Base(p1), "..") || !strings.HasSuffix(p1, ".jsonl") {
		t.Fatalf("unsafe JSONLFilePath: %q", p1)
	}
	pLong := store.JSONLFilePath("/tmp/dir", "owner-a", strings.Repeat("a", 120))
	if len(filepath.Base(pLong)) > 90 {
		t.Fatalf("expected capped filename length: %q", pLong)
	}
	pEmpty := store.JSONLFilePath("/tmp/dir", "owner-a", "")
	if !strings.HasSuffix(pEmpty, "-session.jsonl") {
		t.Fatalf("expected fallback session filename: %q", pEmpty)
	}
	var nilStore *store.SQLStore
	if err := nilStore.Close(); err != nil {
		t.Fatalf("nil Close error: %v", err)
	}
	_ = os.ErrNotExist
}
