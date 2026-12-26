package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	migrationLockID   int64  = 0x6761675f6d696772 // "gag_migr"
	migrationLockName string = "gag_schema_migrations_lock"
)

// ErrMigrationChecksumMismatch is returned when an already-applied schema_migrations
// row has a checksum that differs from the embedded forward migration SQL.
var ErrMigrationChecksumMismatch = errors.New("store: schema migration checksum mismatch")

// Migration defines a single forward-only versioned schema migration.
type Migration struct {
	Version    int
	Name       string
	Statements []string
	Checksum   string
}

// MigrationRecord represents a recorded row in schema_migrations.
type MigrationRecord struct {
	Version   int
	Name      string
	Checksum  string
	AppliedAt time.Time
}

// MigrationsForDialect returns the canonical ordered forward migrations for dialect d,
// each stamped with a deterministic SHA-256 checksum over its SQL statements.
func MigrationsForDialect(d Dialect) []Migration {
	idT := d.idType()
	tsT := d.tsType()
	blobT := d.blobType()
	longT := d.longTextType()

	v1 := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS sessions (
			id %s PRIMARY KEY,
			owner_id %s NOT NULL,
			title %s NOT NULL,
			title_key_id %s NOT NULL DEFAULT '',
			workspace_dir %s NOT NULL,
			content_rev BIGINT NOT NULL DEFAULT 1,
			event_seq BIGINT NOT NULL DEFAULT 0,
			pinned INTEGER NOT NULL DEFAULT 0,
			archived INTEGER NOT NULL DEFAULT 0,
			sort_order BIGINT NOT NULL DEFAULT 0,
			is_public INTEGER NOT NULL DEFAULT 0,
			taxonomy %s NOT NULL,
			intent %s NOT NULL DEFAULT '',
			visibility %s NOT NULL DEFAULT 'default',
			head_entry_id %s NOT NULL DEFAULT '',
			tainted INTEGER NOT NULL DEFAULT 0,
			created_at %s NOT NULL,
			updated_at %s NOT NULL,
			last_active_at %s NOT NULL,
			deleted_at %s
		)`, idT, idT, longT, idT, longT, longT, idT, idT, idT, tsT, tsT, tsT, tsT),

		d.createIndexSQL("idx_sessions_sidebar", "sessions", "owner_id, deleted_at, pinned, archived, sort_order, updated_at"),
		d.createIndexSQL("idx_sessions_active", "sessions", "owner_id, deleted_at, last_active_at"),
		d.createIndexSQL("idx_sessions_intent", "sessions", "owner_id, intent"),
		d.createIndexSQL("idx_sessions_title_key", "sessions", "title_key_id"),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS messages (
			id %s PRIMARY KEY,
			session_id %s NOT NULL,
			owner_id %s NOT NULL,
			parent_id %s NOT NULL DEFAULT '',
			run_id %s NOT NULL DEFAULT '',
			role %s NOT NULL DEFAULT '',
			surface_op %s NOT NULL DEFAULT '',
			content %s NOT NULL,
			payload %s NOT NULL,
			key_id %s NOT NULL DEFAULT '',
			trace_id %s NOT NULL DEFAULT '',
			tainted INTEGER NOT NULL DEFAULT 0,
			created_at %s NOT NULL,
			seq_order BIGINT NOT NULL DEFAULT 0,
			FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
		)`, idT, idT, idT, idT, idT, idT, idT, longT, longT, idT, idT, tsT),

		d.createIndexSQL("idx_messages_session", "messages", "owner_id, session_id, seq_order, created_at"),
		d.createIndexSQL("idx_messages_key", "messages", "key_id"),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS run_checkpoints (
			run_id %s PRIMARY KEY,
			session_id %s NOT NULL,
			owner_id %s NOT NULL,
			checkpoint_seq BIGINT NOT NULL DEFAULT 0,
			leaf_entry_id %s NOT NULL DEFAULT '',
			completed_tool_call_ids %s NOT NULL,
			pending_approval_id %s NOT NULL DEFAULT '',
			pending_ask_user_id %s NOT NULL DEFAULT '',
			content_rev BIGINT NOT NULL DEFAULT 0,
			status %s NOT NULL DEFAULT '',
			snapshot %s NOT NULL,
			key_id %s NOT NULL DEFAULT '',
			updated_at %s NOT NULL
		)`, idT, idT, idT, idT, longT, idT, idT, idT, longT, idT, tsT),

		d.createIndexSQL("idx_checkpoints_session", "run_checkpoints", "owner_id, session_id, updated_at"),
	}

	v2 := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS blobs (
			id %s PRIMARY KEY,
			owner_id %s NOT NULL,
			origin_session_id %s NOT NULL,
			filename %s NOT NULL DEFAULT '',
			content_type %s NOT NULL DEFAULT 'application/octet-stream',
			size_bytes BIGINT NOT NULL DEFAULT 0,
			sha256 %s NOT NULL DEFAULT '',
			backend %s NOT NULL DEFAULT '',
			storage_key %s NOT NULL DEFAULT '',
			data %s,
			key_id %s NOT NULL DEFAULT '',
			protected INTEGER NOT NULL DEFAULT 0,
			redacted INTEGER NOT NULL DEFAULT 0,
			redaction_count INTEGER NOT NULL DEFAULT 0,
			ref_count INTEGER NOT NULL DEFAULT 0,
			expires_at %s,
			created_at %s NOT NULL,
			last_accessed_at %s NOT NULL,
			deleted_at %s
		)`, idT, idT, idT, idT, idT, idT, idT, idT, blobT, idT, tsT, tsT, tsT, tsT),

		d.createIndexSQL("idx_blobs_owner", "blobs", "owner_id, deleted_at"),
		d.createIndexSQL("idx_blobs_lru", "blobs", "deleted_at, protected, last_accessed_at"),
		d.createIndexSQL("idx_blobs_expires", "blobs", "deleted_at, expires_at"),
		d.createIndexSQL("idx_blobs_key", "blobs", "key_id"),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS session_blobs (
			session_id %s NOT NULL,
			owner_id %s NOT NULL,
			blob_id %s NOT NULL,
			turn_seq BIGINT NOT NULL DEFAULT 0,
			created_at %s NOT NULL,
			PRIMARY KEY (session_id, blob_id),
			FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
			FOREIGN KEY (blob_id) REFERENCES blobs(id) ON DELETE CASCADE
		)`, idT, idT, idT, tsT),

		d.createIndexSQL("idx_session_blobs_order", "session_blobs", "owner_id, session_id, turn_seq, created_at, blob_id"),
		d.createIndexSQL("idx_session_blobs_blob", "session_blobs", "blob_id"),
	}

	var v3 []string
	if d == DialectSQLite {
		v3 = []string{
			`CREATE VIRTUAL TABLE IF NOT EXISTS sessions_fts USING fts5(
				session_id UNINDEXED,
				owner_id UNINDEXED,
				tokens,
				cjk_bigrams,
				cjk_unigrams,
				tokenize='unicode61 tokenchars ''_'''
			)`,
			`CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
				message_id UNINDEXED,
				session_id UNINDEXED,
				owner_id UNINDEXED,
				tokens,
				cjk_bigrams,
				cjk_unigrams,
				tokenize='unicode61 tokenchars ''_'''
			)`,
		}
	} else {
		v3 = []string{
			d.createIndexSQL("idx_sessions_owner_updated", "sessions", "owner_id, updated_at"),
			d.createIndexSQL("idx_messages_owner_created", "messages", "owner_id, created_at"),
		}
	}

	raw := []Migration{
		{Version: 1, Name: "001_core_sessions_messages_checkpoints", Statements: v1},
		{Version: 2, Name: "002_blobs_and_session_refs", Statements: v2},
		{Version: 3, Name: "003_fulltext_and_search_indexes", Statements: v3},
	}
	for i := range raw {
		raw[i].Checksum = computeMigrationChecksum(raw[i].Version, raw[i].Name, raw[i].Statements)
	}
	return raw
}

func computeMigrationChecksum(version int, name string, stmts []string) string {
	h := sha256.New()
	fmt.Fprintf(h, "v%d:%s\n", version, name)
	for _, st := range stmts {
		h.Write([]byte(strings.TrimSpace(st)))
		h.Write([]byte("\n;\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *SQLStore) createMigrationsTableSQL() string {
	idT := s.dialect.idType()
	tsT := s.dialect.tsType()
	return fmt.Sprintf(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		name %s NOT NULL,
		checksum %s NOT NULL,
		applied_at %s NOT NULL
	)`, idT, idT, tsT)
}

// Migrate runs all pending forward schema migrations serialized under a
// dialect-appropriate advisory lock (pg_advisory_lock / GET_LOCK / mutex)
// and verifies SHA-256 checksums of all previously applied versions.
func (s *SQLStore) Migrate(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "migrate", start)

	s.migrateMu.Lock()
	defer s.migrateMu.Unlock()

	if s.dialect == DialectSQLite {
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
	}

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("store: acquire migration connection: %w", err)
	}
	defer conn.Close()

	lockQ, lockArgs, unlockQ, unlockArgs := s.dialect.AdvisoryLockSQL(migrationLockID, migrationLockName)
	if lockQ != "" {
		if err := execLockQuery(ctx, conn, lockQ, lockArgs...); err != nil {
			return fmt.Errorf("store: acquire migration advisory lock: %w", err)
		}
		defer func() {
			unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = execLockQuery(unlockCtx, conn, unlockQ, unlockArgs...)
		}()
	}

	if _, err := conn.ExecContext(ctx, s.createMigrationsTableSQL()); err != nil {
		return fmt.Errorf("store: ensure schema_migrations table: %w", err)
	}

	applied := make(map[int]MigrationRecord)
	rows, err := conn.QueryContext(ctx, `SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version ASC`)
	if err != nil {
		return fmt.Errorf("store: query schema_migrations: %w", err)
	}
	for rows.Next() {
		var rec MigrationRecord
		var ts string
		if err := rows.Scan(&rec.Version, &rec.Name, &rec.Checksum, &ts); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: scan schema_migrations: %w", err)
		}
		rec.AppliedAt = parseTS(ts)
		applied[rec.Version] = rec
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	migrations := MigrationsForDialect(s.dialect)
	for _, mig := range migrations {
		if existing, ok := applied[mig.Version]; ok {
			if existing.Checksum != mig.Checksum {
				return fmt.Errorf("%w: version %d (%s) stored=%s expected=%s",
					ErrMigrationChecksumMismatch, mig.Version, mig.Name, existing.Checksum, mig.Checksum)
			}
			continue
		}

		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("store: begin migration v%d: %w", mig.Version, err)
		}
		for _, stmt := range mig.Statements {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("store: apply migration v%d (%s): %w", mig.Version, mig.Name, err)
			}
		}
		ins := s.dialect.Rebind(`INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)`)
		if _, err := tx.ExecContext(ctx, ins, mig.Version, mig.Name, mig.Checksum, formatTS(s.clock())); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("store: record migration v%d: %w", mig.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: commit migration v%d: %w", mig.Version, err)
		}
	}
	return nil
}

func execLockQuery(ctx context.Context, conn *sql.Conn, query string, args ...any) error {
	rows, err := conn.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		// Drain single scalar lock result.
	}
	return rows.Err()
}

// SchemaVersion returns the highest applied migration version (0 if none).
func (s *SQLStore) SchemaVersion(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var ver sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&ver)
	if err != nil {
		return 0, err
	}
	if !ver.Valid {
		return 0, nil
	}
	return int(ver.Int64), nil
}

// AppliedMigrations returns all recorded schema_migrations rows in ascending version order.
func (s *SQLStore) AppliedMigrations(ctx context.Context) ([]MigrationRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []MigrationRecord
	for rows.Next() {
		var rec MigrationRecord
		var ts string
		if err := rows.Scan(&rec.Version, &rec.Name, &rec.Checksum, &ts); err != nil {
			return nil, err
		}
		rec.AppliedAt = parseTS(ts)
		out = append(out, rec)
	}
	return out, rows.Err()
}
