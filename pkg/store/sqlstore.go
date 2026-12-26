package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

const tsLayout = "2006-01-02T15:04:05.000000000Z"

// BlobCleanupFunc is invoked during PurgeSoftDeleted when a blob's reference
// count drops to 0 and its backing storage payload should be physically reclaimed.
type BlobCleanupFunc func(ctx context.Context, blobID, ownerID, backend, storageKey string) error

// SQLStoreConfig configures a unified multi-dialect SQLStore.
type SQLStoreConfig struct {
	DB              *sql.DB
	Dialect         Dialect
	KeyRing         *KeyRing
	JSONLDir        string
	Clock           func() time.Time
	Metrics         *Metrics
	Registry        *telemetry.Registry
	SkipAutoMigrate bool
	BlobCleanup     BlobCleanupFunc
}

// RotateResult reports the counts of records re-encrypted during RotateKeys.
type RotateResult struct {
	TargetKeyID        string
	SessionsRotated    int
	MessagesRotated    int
	CheckpointsRotated int
	BlobsRotated       int
}

// PurgeResult summarizes physical reclamation executed by PurgeSoftDeleted.
type PurgeResult struct {
	PurgedSessionIDs       []string
	ReclaimedBlobIDs       []string
	ProtectedSharedBlobIDs []string
}

// SQLStore implements spi.Store across SQLite, PostgreSQL, and MySQL with
// forward versioned schema_migrations, optional field-level AES-256-GCM AEAD,
// monotonic event_seq, decoupled content_rev optimistic locking, SQLite FTS5,
// append-only JSONL DAG sync, auto-archive, and soft-delete cascade Blob GC.
type SQLStore struct {
	db          *sql.DB
	dialect     Dialect
	keyring     *KeyRing
	jsonlDir    string
	clock       func() time.Time
	metrics     *Metrics
	blobCleanup BlobCleanupFunc

	migrateMu sync.Mutex
	writeMu   sync.Mutex
	jsonlMu   sync.Mutex
}

var _ spi.Store = (*SQLStore)(nil)

// NewSQLStore constructs and optionally migrates a SQLStore backed by cfg.DB.
func NewSQLStore(ctx context.Context, cfg SQLStoreConfig) (*SQLStore, error) {
	if cfg.DB == nil {
		return nil, fmt.Errorf("%w: sql.DB is required", spi.ErrInvalidArgument)
	}
	if !cfg.Dialect.Valid() {
		return nil, fmt.Errorf("%w: unsupported dialect %q", spi.ErrInvalidArgument, cfg.Dialect)
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	metrics := cfg.Metrics
	if metrics == nil && cfg.Registry != nil {
		var err error
		metrics, err = RegisterMetrics(cfg.Registry)
		if err != nil {
			return nil, err
		}
	}
	if cfg.KeyRing != nil && metrics != nil {
		cfg.KeyRing.SetMetrics(metrics)
	}

	s := &SQLStore{
		db:          cfg.DB,
		dialect:     cfg.Dialect,
		keyring:     cfg.KeyRing,
		jsonlDir:    strings.TrimSpace(cfg.JSONLDir),
		clock:       clk,
		metrics:     metrics,
		blobCleanup: cfg.BlobCleanup,
	}
	if !cfg.SkipAutoMigrate {
		if err := s.Migrate(ctx); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// DB returns the underlying *sql.DB handle.
func (s *SQLStore) DB() *sql.DB { return s.db }

// Dialect returns the active SQL dialect.
func (s *SQLStore) Dialect() Dialect { return s.dialect }

// KeyRing returns the configured AEAD KeyRing (nil when encryption is disabled).
func (s *SQLStore) KeyRing() *KeyRing { return s.keyring }

// SetBlobCleanup registers or updates the cascade Blob GC callback invoked by PurgeSoftDeleted.
func (s *SQLStore) SetBlobCleanup(fn BlobCleanupFunc) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.blobCleanup = fn
}

// Close closes the underlying *sql.DB connection pool.
func (s *SQLStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DecryptCount returns the count of AEAD decryptions for the requested fields
// (or all fields when none are specified).
func (s *SQLStore) DecryptCount(fields ...string) uint64 {
	return s.keyring.DecryptCount(fields...)
}

// BodyDecryptCount returns the count of message body (content + payload) AEAD
// decryptions. Sidebar queries (ListSessions) must keep this strictly at 0.
func (s *SQLStore) BodyDecryptCount() uint64 {
	return s.keyring.BodyDecryptCount()
}

// ResetDecryptCounts zeroes the KeyRing's decryption counters.
func (s *SQLStore) ResetDecryptCounts() {
	s.keyring.ResetDecryptCounts()
}

func (s *SQLStore) withWriteTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if s.dialect == DialectSQLite {
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
	}
	return s.retryBusy(ctx, func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		return tx.Commit()
	})
}

func (s *SQLStore) retryBusy(ctx context.Context, fn func() error) error {
	var lastErr error
	for attempt := 0; attempt < 20; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := fn()
		if err == nil || !IsRetryableBusy(err) {
			return err
		}
		lastErr = err
		backoff := time.Duration(attempt+1) * 5 * time.Millisecond
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
	}
	return lastErr
}

// CreateSession inserts a new session record, rejecting duplicate IDs with spi.ErrConflict.
func (s *SQLStore) CreateSession(ctx context.Context, rec spi.SessionRecord) (spi.SessionRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return spi.SessionRecord{}, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "create_session", start)

	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.OwnerID) == "" {
		return spi.SessionRecord{}, fmt.Errorf("%w: session id and owner_id are required", spi.ErrInvalidArgument)
	}

	now := s.clock().UTC()
	cp := cloneSession(rec)
	if cp.ContentRev <= 0 {
		cp.ContentRev = 1
	}
	if cp.Visibility == "" {
		cp.Visibility = spi.VisibilityDefault
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = cp.CreatedAt
	}
	if cp.LastActiveAt.IsZero() {
		cp.LastActiveAt = cp.UpdatedAt
	}
	cp.DeletedAt = nil

	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		return s.insertSessionTx(ctx, tx, cp)
	})
	if err != nil {
		if IsUniqueViolation(err) {
			return spi.SessionRecord{}, spi.ErrConflict
		}
		return spi.SessionRecord{}, err
	}

	if err := s.appendJSONL(cp.OwnerID, cp.ID, JSONLRecord{
		Kind:       JSONLKindSessionCreate,
		SessionID:  cp.ID,
		OwnerID:    cp.OwnerID,
		ContentRev: cp.ContentRev,
		EventSeq:   cp.EventSeq,
		Session:    &cp,
		TS:         formatTS(cp.CreatedAt),
	}); err != nil {
		return spi.SessionRecord{}, err
	}
	return cp, nil
}

func (s *SQLStore) insertSessionTx(ctx context.Context, tx *sql.Tx, rec spi.SessionRecord) error {
	storedTitle := rec.Title
	titleKeyID := ""
	if s.keyring != nil && rec.Title != "" {
		var err error
		aad := FieldAAD(s.keyring.Namespace(), rec.OwnerID, rec.ID, "title")
		storedTitle, titleKeyID, err = s.keyring.SealString(aad, rec.Title)
		if err != nil {
			return err
		}
	}

	taxJSON, err := marshalStringSlice(rec.Taxonomy)
	if err != nil {
		return err
	}
	var delAt any
	if rec.DeletedAt != nil {
		delAt = formatTS(*rec.DeletedAt)
	}

	q := s.dialect.Rebind(`INSERT INTO sessions (
		id, owner_id, title, title_key_id, workspace_dir, content_rev, event_seq,
		pinned, archived, sort_order, is_public, taxonomy, intent, visibility,
		head_entry_id, tainted, created_at, updated_at, last_active_at, deleted_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err = tx.ExecContext(ctx, q,
		rec.ID, rec.OwnerID, storedTitle, titleKeyID, rec.WorkspaceDir,
		rec.ContentRev, int64(rec.EventSeq),
		boolToInt(rec.Pinned), boolToInt(rec.Archived), rec.SortOrder, boolToInt(rec.IsPublic),
		taxJSON, rec.Intent, string(rec.Visibility),
		rec.HeadEntryID, boolToInt(rec.Tainted),
		formatTS(rec.CreatedAt), formatTS(rec.UpdatedAt), formatTS(rec.LastActiveAt), delAt,
	)
	if err != nil {
		return err
	}

	if s.dialect == DialectSQLite && s.keyring == nil && rec.DeletedAt == nil {
		return s.upsertSessionFTSTx(ctx, tx, rec.ID, rec.OwnerID, rec.Title)
	}
	return nil
}

// GetSession retrieves an active (non-deleted) session strictly scoped to ownerID.
// Missing, soft-deleted, or foreign-owned sessions return spi.ErrNotFound.
func (s *SQLStore) GetSession(ctx context.Context, ownerID, sessionID string) (spi.SessionRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return spi.SessionRecord{}, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "get_session", start)

	q := s.dialect.Rebind(`SELECT
		id, owner_id, title, workspace_dir, content_rev, event_seq,
		pinned, archived, sort_order, is_public, taxonomy, intent, visibility,
		head_entry_id, tainted, created_at, updated_at, last_active_at, deleted_at
		FROM sessions WHERE owner_id = ? AND id = ? AND deleted_at IS NULL`)

	var rec spi.SessionRecord
	err := s.retryBusy(ctx, func() error {
		row := s.db.QueryRowContext(ctx, q, ownerID, sessionID)
		var scanErr error
		rec, scanErr = s.scanSessionRow(row, true)
		return scanErr
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return spi.SessionRecord{}, spi.ErrNotFound
		}
		return spi.SessionRecord{}, err
	}
	return rec, nil
}

// ListSessions lists active sessions owned by ownerID matching filter using indexed
// plaintext metadata columns, executing strictly 0 message body AEAD decryptions.
func (s *SQLStore) ListSessions(ctx context.Context, ownerID string, filter spi.SessionListFilter) ([]spi.SessionRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "list_sessions", start)

	return s.listSessionsInternal(ctx, ownerID, filter, true)
}

// ListSessionsMetadataOnly lists sidebar metadata using plaintext columns only,
// executing 0 AEAD decryptions across all fields (leaving Title unsealed/empty
// when field-level encryption is active).
func (s *SQLStore) ListSessionsMetadataOnly(ctx context.Context, ownerID string, filter spi.SessionListFilter) ([]spi.SessionRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "list_sessions_metadata", start)

	return s.listSessionsInternal(ctx, ownerID, filter, false)
}

func (s *SQLStore) listSessionsInternal(ctx context.Context, ownerID string, filter spi.SessionListFilter, decryptTitle bool) ([]spi.SessionRecord, error) {
	var conds []string
	var args []any

	conds = append(conds, "owner_id = ?", "deleted_at IS NULL")
	args = append(args, ownerID)

	if filter.Pinned != nil {
		conds = append(conds, "pinned = ?")
		args = append(args, boolToInt(*filter.Pinned))
	}
	if filter.Archived != nil {
		conds = append(conds, "archived = ?")
		args = append(args, boolToInt(*filter.Archived))
	}
	if filter.IsPublic != nil {
		conds = append(conds, "is_public = ?")
		args = append(args, boolToInt(*filter.IsPublic))
	}
	if filter.Intent != "" {
		conds = append(conds, "intent = ?")
		args = append(args, filter.Intent)
	}

	needPostFilter := filter.Taxonomy != "" || strings.TrimSpace(filter.Query) != ""
	var qb strings.Builder
	qb.WriteString(`SELECT id, owner_id, title, workspace_dir, content_rev, event_seq,
		pinned, archived, sort_order, is_public, taxonomy, intent, visibility,
		head_entry_id, tainted, created_at, updated_at, last_active_at, deleted_at
		FROM sessions WHERE `)
	qb.WriteString(strings.Join(conds, " AND "))
	qb.WriteString(` ORDER BY pinned DESC, sort_order ASC, updated_at DESC, id ASC`)

	if !needPostFilter && filter.Limit > 0 {
		qb.WriteString(` LIMIT ?`)
		args = append(args, filter.Limit)
		if filter.Offset > 0 {
			qb.WriteString(` OFFSET ?`)
			args = append(args, filter.Offset)
		}
	}

	q := s.dialect.Rebind(qb.String())
	qText := strings.ToLower(strings.TrimSpace(filter.Query))

	var out []spi.SessionRecord
	err := s.retryBusy(ctx, func() error {
		out = make([]spi.SessionRecord, 0)
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			rec, err := s.scanSessionRow(rows, decryptTitle)
			if err != nil {
				return err
			}
			if filter.Taxonomy != "" && !slices.Contains(rec.Taxonomy, filter.Taxonomy) {
				continue
			}
			if qText != "" && !strings.Contains(strings.ToLower(rec.Title), qText) {
				continue
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}

	if needPostFilter || (filter.Limit <= 0 && filter.Offset > 0) {
		if filter.Offset > 0 {
			if filter.Offset >= len(out) {
				return []spi.SessionRecord{}, nil
			}
			out = out[filter.Offset:]
		}
		if filter.Limit > 0 && len(out) > filter.Limit {
			out = out[:filter.Limit]
		}
	}
	return out, nil
}

// PatchMetadata updates UI/organization metadata fields WITHOUT incrementing content_rev.
// VisibilityRestricted is monotonic and cannot be downgraded back to VisibilityDefault.
func (s *SQLStore) PatchMetadata(ctx context.Context, ownerID, sessionID string, patch spi.MetadataPatch) (spi.SessionRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return spi.SessionRecord{}, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "patch_metadata", start)

	now := s.clock().UTC()
	var updated spi.SessionRecord

	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		selQ := s.dialect.Rebind(`SELECT
			id, owner_id, title, workspace_dir, content_rev, event_seq,
			pinned, archived, sort_order, is_public, taxonomy, intent, visibility,
			head_entry_id, tainted, created_at, updated_at, last_active_at, deleted_at
			FROM sessions WHERE owner_id = ? AND id = ? AND deleted_at IS NULL`)
		rec, err := s.scanSessionRow(tx.QueryRowContext(ctx, selQ, ownerID, sessionID), patch.Title == nil)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return spi.ErrNotFound
			}
			return err
		}

		var sets []string
		var args []any

		if patch.Title != nil {
			rec.Title = *patch.Title
			storedTitle := rec.Title
			titleKeyID := ""
			if s.keyring != nil && rec.Title != "" {
				aad := FieldAAD(s.keyring.Namespace(), ownerID, sessionID, "title")
				storedTitle, titleKeyID, err = s.keyring.SealString(aad, rec.Title)
				if err != nil {
					return err
				}
			}
			sets = append(sets, "title = ?", "title_key_id = ?")
			args = append(args, storedTitle, titleKeyID)
		}
		if patch.Pinned != nil {
			rec.Pinned = *patch.Pinned
			sets = append(sets, "pinned = ?")
			args = append(args, boolToInt(rec.Pinned))
		}
		if patch.Archived != nil {
			rec.Archived = *patch.Archived
			sets = append(sets, "archived = ?")
			args = append(args, boolToInt(rec.Archived))
		}
		if patch.SortOrder != nil {
			rec.SortOrder = *patch.SortOrder
			sets = append(sets, "sort_order = ?")
			args = append(args, rec.SortOrder)
		}
		if patch.IsPublic != nil {
			rec.IsPublic = *patch.IsPublic
			sets = append(sets, "is_public = ?")
			args = append(args, boolToInt(rec.IsPublic))
		}
		if patch.Taxonomy != nil {
			rec.Taxonomy = slices.Clone(*patch.Taxonomy)
			taxJSON, merr := marshalStringSlice(rec.Taxonomy)
			if merr != nil {
				return merr
			}
			sets = append(sets, "taxonomy = ?")
			args = append(args, taxJSON)
		}
		if patch.Intent != nil {
			rec.Intent = *patch.Intent
			sets = append(sets, "intent = ?")
			args = append(args, rec.Intent)
		}
		if patch.Visibility != nil {
			if rec.Visibility == spi.VisibilityRestricted && *patch.Visibility != spi.VisibilityRestricted {
				return fmt.Errorf("%w: visibility restricted is irreversible", spi.ErrConflict)
			}
			rec.Visibility = *patch.Visibility
			sets = append(sets, "visibility = ?")
			args = append(args, string(rec.Visibility))
		}

		rec.UpdatedAt = now
		sets = append(sets, "updated_at = ?")
		args = append(args, formatTS(now))

		// Deliberately NEVER modifies content_rev!
		updQ := s.dialect.Rebind(`UPDATE sessions SET ` + strings.Join(sets, ", ") + ` WHERE owner_id = ? AND id = ? AND deleted_at IS NULL`)
		args = append(args, ownerID, sessionID)
		res, err := tx.ExecContext(ctx, updQ, args...)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return spi.ErrNotFound
		}

		if patch.Title != nil && s.dialect == DialectSQLite && s.keyring == nil {
			if err := s.upsertSessionFTSTx(ctx, tx, sessionID, ownerID, rec.Title); err != nil {
				return err
			}
		}
		updated = rec
		return nil
	})
	if err != nil {
		return spi.SessionRecord{}, err
	}

	patchCopy := patch
	if err := s.appendJSONL(ownerID, sessionID, JSONLRecord{
		Kind:      JSONLKindMetadataPatch,
		SessionID: sessionID,
		OwnerID:   ownerID,
		Patch:     &patchCopy,
		TS:        formatTS(now),
	}); err != nil {
		return spi.SessionRecord{}, err
	}
	return updated, nil
}

// SoftDeleteSession marks a session deleted immediately, dropping its visibility
// from normal queries and FTS indexes, and preventing in-flight content commits
// from resurrecting it.
func (s *SQLStore) SoftDeleteSession(ctx context.Context, ownerID, sessionID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "soft_delete_session", start)

	now := s.clock().UTC()
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		q := s.dialect.Rebind(`UPDATE sessions SET deleted_at = ?, updated_at = ? WHERE owner_id = ? AND id = ? AND deleted_at IS NULL`)
		res, err := tx.ExecContext(ctx, q, formatTS(now), formatTS(now), ownerID, sessionID)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return spi.ErrNotFound
		}
		if s.dialect == DialectSQLite {
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions_fts WHERE session_id = ?`, sessionID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM messages_fts WHERE session_id = ?`, sessionID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	return s.appendJSONL(ownerID, sessionID, JSONLRecord{
		Kind:      JSONLKindSoftDelete,
		SessionID: sessionID,
		OwnerID:   ownerID,
		TS:        formatTS(now),
	})
}

// AppendMessage appends an immutable DAG message under the strict optimistic lock:
// WHERE owner_id = ? AND id = ? AND content_rev = ? AND deleted_at IS NULL.
// Returns spi.ErrNotFound for foreign/missing sessions, spi.ErrSessionDeleted
// when soft-deleted (zero zombie resurrection), and spi.ErrContentRevConflict
// on stale content_rev.
func (s *SQLStore) AppendMessage(ctx context.Context, ownerID, sessionID string, expectedRev int64, msg spi.MessageRecord) (spi.SessionRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return spi.SessionRecord{}, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "append_message", start)

	if strings.TrimSpace(msg.ID) == "" {
		return spi.SessionRecord{}, fmt.Errorf("%w: message id is required", spi.ErrInvalidArgument)
	}

	now := s.clock().UTC()
	cp := cloneMessage(msg)
	cp.SessionID = sessionID
	cp.OwnerID = ownerID
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}

	var updated spi.SessionRecord
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		updQ := s.dialect.Rebind(`UPDATE sessions
			SET head_entry_id = ?,
			    content_rev = content_rev + 1,
			    tainted = CASE WHEN ? = 1 THEN 1 ELSE tainted END,
			    updated_at = ?,
			    last_active_at = ?
			WHERE owner_id = ? AND id = ? AND content_rev = ? AND deleted_at IS NULL`)
		res, err := tx.ExecContext(ctx, updQ,
			cp.ID, boolToInt(cp.Tainted), formatTS(now), formatTS(now),
			ownerID, sessionID, expectedRev,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return s.classifyOptimisticLockFailureTx(ctx, tx, ownerID, sessionID)
		}

		// Compute strictly monotonic per-session message seq_order.
		var maxSeq sql.NullInt64
		seqQ := s.dialect.Rebind(`SELECT MAX(seq_order) FROM messages WHERE session_id = ?`)
		if err := tx.QueryRowContext(ctx, seqQ, sessionID).Scan(&maxSeq); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		nextSeq := int64(1)
		if maxSeq.Valid {
			nextSeq = maxSeq.Int64 + 1
		}

		if err := s.insertMessageTx(ctx, tx, cp, nextSeq, true); err != nil {
			if IsUniqueViolation(err) {
				return spi.ErrConflict
			}
			return err
		}

		selQ := s.dialect.Rebind(`SELECT
			id, owner_id, title, workspace_dir, content_rev, event_seq,
			pinned, archived, sort_order, is_public, taxonomy, intent, visibility,
			head_entry_id, tainted, created_at, updated_at, last_active_at, deleted_at
			FROM sessions WHERE owner_id = ? AND id = ?`)
		updated, err = s.scanSessionRow(tx.QueryRowContext(ctx, selQ, ownerID, sessionID), true)
		return err
	})
	if err != nil {
		return spi.SessionRecord{}, err
	}

	if err := s.appendJSONL(ownerID, sessionID, JSONLRecord{
		Kind:       JSONLKindMessageAppend,
		SessionID:  sessionID,
		OwnerID:    ownerID,
		ContentRev: updated.ContentRev,
		Message:    &cp,
		TS:         formatTS(now),
	}); err != nil {
		return spi.SessionRecord{}, err
	}
	return updated, nil
}

func (s *SQLStore) insertMessageTx(ctx context.Context, tx *sql.Tx, msg spi.MessageRecord, seqOrder int64, indexFTS bool) error {
	storedContent := msg.Content
	storedPayload := string(msg.Payload)
	keyID := ""

	if s.keyring != nil {
		var err error
		if msg.Content != "" {
			aad := FieldAAD(s.keyring.Namespace(), msg.OwnerID, msg.SessionID, "message_content:"+msg.ID)
			storedContent, keyID, err = s.keyring.SealString(aad, msg.Content)
			if err != nil {
				return err
			}
		}
		if len(msg.Payload) > 0 {
			aad := FieldAAD(s.keyring.Namespace(), msg.OwnerID, msg.SessionID, "message_payload:"+msg.ID)
			storedPayload, keyID, err = s.keyring.SealString(aad, string(msg.Payload))
			if err != nil {
				return err
			}
		}
	}

	insQ := s.dialect.Rebind(`INSERT INTO messages (
		id, session_id, owner_id, parent_id, run_id, role, surface_op,
		content, payload, key_id, trace_id, tainted, created_at, seq_order
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err := tx.ExecContext(ctx, insQ,
		msg.ID, msg.SessionID, msg.OwnerID, msg.ParentID, msg.RunID, msg.Role, msg.SurfaceOp,
		storedContent, storedPayload, keyID, msg.TraceID, boolToInt(msg.Tainted),
		formatTS(msg.CreatedAt), seqOrder,
	)
	if err != nil {
		return err
	}

	if indexFTS && s.dialect == DialectSQLite && s.keyring == nil {
		return s.upsertMessageFTSTx(ctx, tx, msg.ID, msg.SessionID, msg.OwnerID, msg.Content)
	}
	return nil
}

func (s *SQLStore) classifyOptimisticLockFailureTx(ctx context.Context, tx *sql.Tx, ownerID, sessionID string) error {
	q := s.dialect.Rebind(`SELECT owner_id, deleted_at FROM sessions WHERE id = ?`)
	var dbOwner string
	var delAt sql.NullString
	err := tx.QueryRowContext(ctx, q, sessionID).Scan(&dbOwner, &delAt)
	if err != nil || dbOwner != ownerID {
		return spi.ErrNotFound
	}
	if delAt.Valid && delAt.String != "" {
		s.metrics.IncOptimisticConflict("session_deleted")
		return spi.ErrSessionDeleted
	}
	s.metrics.IncOptimisticConflict("content_rev_conflict")
	return spi.ErrContentRevConflict
}

// ListMessages returns all messages for an active session owned by ownerID in append order.
func (s *SQLStore) ListMessages(ctx context.Context, ownerID, sessionID string) ([]spi.MessageRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "list_messages", start)

	// Verify active session ownership first (anti-enumeration ErrNotFound).
	checkQ := s.dialect.Rebind(`SELECT id FROM sessions WHERE owner_id = ? AND id = ? AND deleted_at IS NULL`)
	var existsID string
	err := s.retryBusy(ctx, func() error {
		return s.db.QueryRowContext(ctx, checkQ, ownerID, sessionID).Scan(&existsID)
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, spi.ErrNotFound
		}
		return nil, err
	}

	q := s.dialect.Rebind(`SELECT
		id, session_id, owner_id, parent_id, run_id, role, surface_op,
		content, payload, trace_id, tainted, created_at
		FROM messages WHERE owner_id = ? AND session_id = ?
		ORDER BY seq_order ASC, created_at ASC, id ASC`)

	var out []spi.MessageRecord
	err = s.retryBusy(ctx, func() error {
		out = make([]spi.MessageRecord, 0)
		rows, err := s.db.QueryContext(ctx, q, ownerID, sessionID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m, err := s.scanMessageRow(rows)
			if err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SwitchHead switches the active DAG leaf under the content_rev optimistic lock.
func (s *SQLStore) SwitchHead(ctx context.Context, ownerID, sessionID string, expectedRev int64, headEntryID string) (spi.SessionRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return spi.SessionRecord{}, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "switch_head", start)

	now := s.clock().UTC()
	var updated spi.SessionRecord

	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		updQ := s.dialect.Rebind(`UPDATE sessions
			SET head_entry_id = ?,
			    content_rev = content_rev + 1,
			    updated_at = ?,
			    last_active_at = ?
			WHERE owner_id = ? AND id = ? AND content_rev = ? AND deleted_at IS NULL`)
		res, err := tx.ExecContext(ctx, updQ, headEntryID, formatTS(now), formatTS(now), ownerID, sessionID, expectedRev)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return s.classifyOptimisticLockFailureTx(ctx, tx, ownerID, sessionID)
		}

		// Verify target DAG node exists in this session; rollback if missing.
		var msgID string
		nodeQ := s.dialect.Rebind(`SELECT id FROM messages WHERE owner_id = ? AND session_id = ? AND id = ?`)
		if err := tx.QueryRowContext(ctx, nodeQ, ownerID, sessionID, headEntryID).Scan(&msgID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return spi.ErrDAGNodeNotFound
			}
			return err
		}

		selQ := s.dialect.Rebind(`SELECT
			id, owner_id, title, workspace_dir, content_rev, event_seq,
			pinned, archived, sort_order, is_public, taxonomy, intent, visibility,
			head_entry_id, tainted, created_at, updated_at, last_active_at, deleted_at
			FROM sessions WHERE owner_id = ? AND id = ?`)
		updated, err = s.scanSessionRow(tx.QueryRowContext(ctx, selQ, ownerID, sessionID), true)
		return err
	})
	if err != nil {
		return spi.SessionRecord{}, err
	}

	if err := s.appendJSONL(ownerID, sessionID, JSONLRecord{
		Kind:        JSONLKindHeadSwitch,
		SessionID:   sessionID,
		OwnerID:     ownerID,
		ContentRev:  updated.ContentRev,
		HeadEntryID: headEntryID,
		TS:          formatTS(now),
	}); err != nil {
		return spi.SessionRecord{}, err
	}
	return updated, nil
}

// NextEventSeq atomically allocates and persists the next strictly monotonic event_seq.
func (s *SQLStore) NextEventSeq(ctx context.Context, ownerID, sessionID string) (uint64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "next_event_seq", start)

	var nextSeq uint64
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		updQ := s.dialect.Rebind(`UPDATE sessions SET event_seq = event_seq + 1 WHERE owner_id = ? AND id = ? AND deleted_at IS NULL`)
		res, err := tx.ExecContext(ctx, updQ, ownerID, sessionID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			q := s.dialect.Rebind(`SELECT owner_id, deleted_at FROM sessions WHERE id = ?`)
			var dbOwner string
			var delAt sql.NullString
			if scanErr := tx.QueryRowContext(ctx, q, sessionID).Scan(&dbOwner, &delAt); scanErr != nil || dbOwner != ownerID {
				return spi.ErrNotFound
			}
			return spi.ErrSessionDeleted
		}

		var seq int64
		selQ := s.dialect.Rebind(`SELECT event_seq FROM sessions WHERE owner_id = ? AND id = ?`)
		if err := tx.QueryRowContext(ctx, selQ, ownerID, sessionID).Scan(&seq); err != nil {
			return err
		}
		nextSeq = uint64(seq)
		return nil
	})
	if err != nil {
		return 0, err
	}

	if err := s.appendJSONL(ownerID, sessionID, JSONLRecord{
		Kind:      JSONLKindEventSeq,
		SessionID: sessionID,
		OwnerID:   ownerID,
		EventSeq:  nextSeq,
		TS:        formatTS(s.clock()),
	}); err != nil {
		return 0, err
	}
	return nextSeq, nil
}

// SaveCheckpoint upserts a run's incremental crash-recovery checkpoint.
func (s *SQLStore) SaveCheckpoint(ctx context.Context, cp spi.RunCheckpoint) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "save_checkpoint", start)

	if strings.TrimSpace(cp.RunID) == "" || strings.TrimSpace(cp.OwnerID) == "" || strings.TrimSpace(cp.SessionID) == "" {
		return fmt.Errorf("%w: run_id, owner_id, and session_id are required", spi.ErrInvalidArgument)
	}

	now := cp.UpdatedAt
	if now.IsZero() {
		now = s.clock().UTC()
	}
	toolsJSON, err := marshalStringSlice(cp.CompletedToolCallIDs)
	if err != nil {
		return err
	}
	snapStr := ""
	keyID := ""
	if cp.Snapshot != nil {
		raw, merr := json.Marshal(cp.Snapshot)
		if merr != nil {
			return merr
		}
		snapStr = string(raw)
		if s.keyring != nil {
			aad := FieldAAD(s.keyring.Namespace(), cp.OwnerID, cp.SessionID, "checkpoint_snapshot:"+cp.RunID)
			snapStr, keyID, err = s.keyring.SealString(aad, snapStr)
			if err != nil {
				return err
			}
		}
	}

	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		// Prevent cross-owner overwrite of an existing run_id.
		var existingOwner string
		checkQ := s.dialect.Rebind(`SELECT owner_id FROM run_checkpoints WHERE run_id = ?`)
		if err := tx.QueryRowContext(ctx, checkQ, cp.RunID).Scan(&existingOwner); err == nil {
			if existingOwner != cp.OwnerID {
				return spi.ErrNotFound
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}

		_, err := tx.ExecContext(ctx, s.dialect.UpsertCheckpointSQL(),
			cp.RunID, cp.SessionID, cp.OwnerID, int64(cp.CheckpointSeq), cp.LeafEntryID,
			toolsJSON, cp.PendingApprovalID, cp.PendingAskUserID,
			cp.ContentRev, cp.Status, snapStr, keyID, formatTS(now),
		)
		return err
	})
}

// LoadCheckpoint retrieves a run checkpoint strictly scoped to ownerID.
func (s *SQLStore) LoadCheckpoint(ctx context.Context, ownerID, runID string) (spi.RunCheckpoint, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return spi.RunCheckpoint{}, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "load_checkpoint", start)

	q := s.dialect.Rebind(`SELECT
		run_id, session_id, owner_id, checkpoint_seq, leaf_entry_id,
		completed_tool_call_ids, pending_approval_id, pending_ask_user_id,
		content_rev, status, snapshot, updated_at
		FROM run_checkpoints WHERE owner_id = ? AND run_id = ?`)

	var cp spi.RunCheckpoint
	err := s.retryBusy(ctx, func() error {
		var scanErr error
		cp, scanErr = s.scanCheckpointRow(s.db.QueryRowContext(ctx, q, ownerID, runID))
		return scanErr
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return spi.RunCheckpoint{}, spi.ErrNotFound
		}
		return spi.RunCheckpoint{}, err
	}
	return cp, nil
}

// ListSessionCheckpoints returns all checkpoints for a session owned by ownerID.
func (s *SQLStore) ListSessionCheckpoints(ctx context.Context, ownerID, sessionID string) ([]spi.RunCheckpoint, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "list_session_checkpoints", start)

	q := s.dialect.Rebind(`SELECT
		run_id, session_id, owner_id, checkpoint_seq, leaf_entry_id,
		completed_tool_call_ids, pending_approval_id, pending_ask_user_id,
		content_rev, status, snapshot, updated_at
		FROM run_checkpoints WHERE owner_id = ? AND session_id = ?
		ORDER BY updated_at ASC, run_id ASC`)

	var out []spi.RunCheckpoint
	err := s.retryBusy(ctx, func() error {
		out = make([]spi.RunCheckpoint, 0)
		rows, err := s.db.QueryContext(ctx, q, ownerID, sessionID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			cp, err := s.scanCheckpointRow(rows)
			if err != nil {
				return err
			}
			out = append(out, cp)
		}
		return rows.Err()
	})
	return out, err
}

// Search performs full-text search across active session titles and messages owned by ownerID.
// On SQLite without encryption, queries sessions_fts and messages_fts FTS5 virtual tables
// supporting CJK phrases and code identifiers (ErrLeaseLost, snake_case, http.Handler).
func (s *SQLStore) Search(ctx context.Context, ownerID, query string, limit int) ([]spi.SessionRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "search", start)

	qTrim := strings.TrimSpace(query)
	if qTrim == "" {
		return []spi.SessionRecord{}, nil
	}

	if s.dialect == DialectSQLite && s.keyring == nil {
		clauses := BuildFTS5Clauses(qTrim)
		if len(clauses) > 0 {
			res, err := s.searchSQLiteFTS5(ctx, ownerID, clauses, limit)
			if err != nil {
				return nil, err
			}
			return res, nil
		}
	}

	return s.searchPlaintextFallback(ctx, ownerID, qTrim, limit)
}

func (s *SQLStore) searchSQLiteFTS5(ctx context.Context, ownerID string, clauses []string, limit int) ([]spi.SessionRecord, error) {
	var sqlText strings.Builder
	var args []any
	sqlText.WriteString(`SELECT DISTINCT
		s.id, s.owner_id, s.title, s.workspace_dir, s.content_rev, s.event_seq,
		s.pinned, s.archived, s.sort_order, s.is_public, s.taxonomy, s.intent, s.visibility,
		s.head_entry_id, s.tainted, s.created_at, s.updated_at, s.last_active_at, s.deleted_at
		FROM sessions s
		WHERE s.owner_id = ? AND s.deleted_at IS NULL`)
	args = append(args, ownerID)

	for _, clause := range clauses {
		sqlText.WriteString(` AND (
			s.id IN (SELECT session_id FROM sessions_fts WHERE owner_id = ? AND sessions_fts MATCH ?)
			OR s.id IN (SELECT session_id FROM messages_fts WHERE owner_id = ? AND messages_fts MATCH ?)
		)`)
		args = append(args, ownerID, clause, ownerID, clause)
	}
	sqlText.WriteString(` ORDER BY s.updated_at DESC, s.id ASC`)
	if limit > 0 {
		sqlText.WriteString(` LIMIT ?`)
		args = append(args, limit)
	}

	var out []spi.SessionRecord
	err := s.retryBusy(ctx, func() error {
		out = make([]spi.SessionRecord, 0)
		rows, err := s.db.QueryContext(ctx, sqlText.String(), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			rec, err := s.scanSessionRow(rows, true)
			if err != nil {
				return err
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	return out, err
}

func (s *SQLStore) searchPlaintextFallback(ctx context.Context, ownerID, query string, limit int) ([]spi.SessionRecord, error) {
	sessions, err := s.ListSessions(ctx, ownerID, spi.SessionListFilter{})
	if err != nil {
		return nil, err
	}

	var matched []spi.SessionRecord
	for _, sess := range sessions {
		if MatchesQueryPlaintext(sess.Title, query) {
			matched = append(matched, sess)
			continue
		}
		msgs, err := s.ListMessages(ctx, ownerID, sess.ID)
		if err != nil {
			return nil, err
		}
		var combined strings.Builder
		combined.WriteString(sess.Title)
		for _, m := range msgs {
			combined.WriteByte('\n')
			combined.WriteString(m.Content)
		}
		if MatchesQueryPlaintext(combined.String(), query) {
			matched = append(matched, sess)
		}
	}

	slices.SortFunc(matched, func(a, b spi.SessionRecord) int {
		if a.UpdatedAt.After(b.UpdatedAt) {
			return -1
		}
		if a.UpdatedAt.Before(b.UpdatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	if limit > 0 && len(matched) > limit {
		matched = matched[:limit]
	}
	return matched, nil
}

// RunAutoArchive identifies or archives inactive or excess active sessions for ownerID.
// Pinned sessions (pinned = true) are strictly exempt and never archived.
// DryRun = true executes zero database writes and returns the exact planned IDs.
func (s *SQLStore) RunAutoArchive(ctx context.Context, ownerID string, opts spi.AutoArchiveOpts) (spi.AutoArchiveResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return spi.AutoArchiveResult{}, err
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "run_auto_archive", start)

	now := opts.Now
	if now.IsZero() {
		now = s.clock().UTC()
	}

	type candidate struct {
		id           string
		pinned       bool
		lastActiveAt time.Time
		createdAt    time.Time
	}

	selectCandidates := func(qFn func(query string, args ...any) (*sql.Rows, error)) ([]string, error) {
		q := s.dialect.Rebind(`SELECT id, pinned, last_active_at, created_at
			FROM sessions WHERE owner_id = ? AND deleted_at IS NULL AND archived = 0`)
		rows, err := qFn(q, ownerID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()

		var pinnedCount int
		var unpinned []candidate
		for rows.Next() {
			var c candidate
			var pinnedInt int
			var lastStr, createdStr string
			if err := rows.Scan(&c.id, &pinnedInt, &lastStr, &createdStr); err != nil {
				return nil, err
			}
			c.pinned = pinnedInt != 0
			c.lastActiveAt = parseTS(lastStr)
			c.createdAt = parseTS(createdStr)
			if c.pinned {
				pinnedCount++
				continue
			}
			unpinned = append(unpinned, c)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}

		slices.SortFunc(unpinned, func(a, b candidate) int {
			if a.lastActiveAt.Before(b.lastActiveAt) {
				return -1
			}
			if a.lastActiveAt.After(b.lastActiveAt) {
				return 1
			}
			if a.createdAt.Before(b.createdAt) {
				return -1
			}
			if a.createdAt.After(b.createdAt) {
				return 1
			}
			return strings.Compare(a.id, b.id)
		})

		selected := make(map[string]struct{})
		var ordered []string

		if opts.InactiveDays > 0 {
			cutoff := now.Add(-time.Duration(opts.InactiveDays) * 24 * time.Hour)
			for _, c := range unpinned {
				if !c.lastActiveAt.After(cutoff) {
					selected[c.id] = struct{}{}
					ordered = append(ordered, c.id)
				}
			}
		}

		if opts.MaxActiveCount > 0 {
			remainingActive := pinnedCount + (len(unpinned) - len(selected))
			if remainingActive > opts.MaxActiveCount {
				need := remainingActive - opts.MaxActiveCount
				for _, c := range unpinned {
					if need <= 0 {
						break
					}
					if _, dup := selected[c.id]; dup {
						continue
					}
					selected[c.id] = struct{}{}
					ordered = append(ordered, c.id)
					need--
				}
			}
		}
		return ordered, nil
	}

	if opts.DryRun {
		var ids []string
		err := s.retryBusy(ctx, func() error {
			var qerr error
			ids, qerr = selectCandidates(func(query string, args ...any) (*sql.Rows, error) {
				return s.db.QueryContext(ctx, query, args...)
			})
			return qerr
		})
		if err != nil {
			return spi.AutoArchiveResult{}, err
		}
		if ids == nil {
			ids = []string{}
		}
		return spi.AutoArchiveResult{ArchivedIDs: ids, Count: len(ids), DryRun: true}, nil
	}

	var ids []string
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		var err error
		ids, err = selectCandidates(func(query string, args ...any) (*sql.Rows, error) {
			return tx.QueryContext(ctx, query, args...)
		})
		if err != nil {
			return err
		}
		updQ := s.dialect.Rebind(`UPDATE sessions SET archived = 1, updated_at = ? WHERE owner_id = ? AND id = ? AND pinned = 0 AND deleted_at IS NULL`)
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, updQ, formatTS(now), ownerID, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return spi.AutoArchiveResult{}, err
	}

	if len(ids) > 0 {
		s.metrics.AddGCReclaimed("auto_archive", len(ids))
		archTrue := true
		for _, id := range ids {
			_ = s.appendJSONL(ownerID, id, JSONLRecord{
				Kind:      JSONLKindMetadataPatch,
				SessionID: id,
				OwnerID:   ownerID,
				Patch:     &spi.MetadataPatch{Archived: &archTrue},
				TS:        formatTS(now),
			})
		}
	}
	if ids == nil {
		ids = []string{}
	}
	return spi.AutoArchiveResult{ArchivedIDs: ids, Count: len(ids), DryRun: false}, nil
}

// RotateKeys performs online, zero-downtime batched re-encryption of legacy key_id
// ciphertexts across sessions, messages, checkpoints, and encrypted DB blobs into
// the KeyRing's current ActiveKeyID.
func (s *SQLStore) RotateKeys(ctx context.Context, batchSize int) (RotateResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RotateResult{}, err
	}
	if s.keyring == nil {
		return RotateResult{}, fmt.Errorf("%w: keyring encryption is not enabled", spi.ErrInvalidArgument)
	}
	if batchSize <= 0 {
		batchSize = 100
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "rotate_keys", start)

	targetKeyID := s.keyring.ActiveKeyID()
	res := RotateResult{TargetKeyID: targetKeyID}

	// 1. Rotate session titles in batches.
	for {
		n, err := s.rotateSessionBatch(ctx, targetKeyID, batchSize)
		if err != nil {
			return res, err
		}
		res.SessionsRotated += n
		if n < batchSize {
			break
		}
	}

	// 2. Rotate message content & payload in batches.
	for {
		n, err := s.rotateMessageBatch(ctx, targetKeyID, batchSize)
		if err != nil {
			return res, err
		}
		res.MessagesRotated += n
		if n < batchSize {
			break
		}
	}

	// 3. Rotate checkpoint snapshots in batches.
	for {
		n, err := s.rotateCheckpointBatch(ctx, targetKeyID, batchSize)
		if err != nil {
			return res, err
		}
		res.CheckpointsRotated += n
		if n < batchSize {
			break
		}
	}

	// 4. Rotate encrypted-db blob payloads in batches.
	for {
		n, err := s.rotateBlobBatch(ctx, targetKeyID, batchSize)
		if err != nil {
			return res, err
		}
		res.BlobsRotated += n
		if n < batchSize {
			break
		}
	}

	return res, nil
}

func (s *SQLStore) rotateSessionBatch(ctx context.Context, targetKeyID string, batchSize int) (int, error) {
	type rowItem struct {
		id, ownerID, title, oldKeyID string
	}
	batch, err := func() ([]rowItem, error) {
		selQ := s.dialect.Rebind(`SELECT id, owner_id, title, title_key_id FROM sessions
			WHERE title_key_id != '' AND title_key_id != ? LIMIT ?`)
		rows, err := s.db.QueryContext(ctx, selQ, targetKeyID, batchSize)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var items []rowItem
		for rows.Next() {
			var it rowItem
			if err := rows.Scan(&it.id, &it.ownerID, &it.title, &it.oldKeyID); err != nil {
				return nil, err
			}
			items = append(items, it)
		}
		return items, rows.Err()
	}()
	if err != nil || len(batch) == 0 {
		return 0, err
	}

	rotated := 0
	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		updQ := s.dialect.Rebind(`UPDATE sessions SET title = ?, title_key_id = ? WHERE id = ? AND title_key_id = ?`)
		for _, it := range batch {
			aad := FieldAAD(s.keyring.Namespace(), it.ownerID, it.id, "title")
			pt, _, err := s.keyring.OpenString("title", aad, it.title)
			if err != nil {
				return err
			}
			newSealed, newKeyID, err := s.keyring.SealString(aad, pt)
			if err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, updQ, newSealed, newKeyID, it.id, it.oldKeyID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				rotated++
			}
		}
		return nil
	})
	return rotated, err
}

func (s *SQLStore) rotateMessageBatch(ctx context.Context, targetKeyID string, batchSize int) (int, error) {
	type rowItem struct {
		id, sessionID, ownerID, content, payload, oldKeyID string
	}
	batch, err := func() ([]rowItem, error) {
		selQ := s.dialect.Rebind(`SELECT id, session_id, owner_id, content, payload, key_id FROM messages
			WHERE key_id != '' AND key_id != ? LIMIT ?`)
		rows, err := s.db.QueryContext(ctx, selQ, targetKeyID, batchSize)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var items []rowItem
		for rows.Next() {
			var it rowItem
			if err := rows.Scan(&it.id, &it.sessionID, &it.ownerID, &it.content, &it.payload, &it.oldKeyID); err != nil {
				return nil, err
			}
			items = append(items, it)
		}
		return items, rows.Err()
	}()
	if err != nil || len(batch) == 0 {
		return 0, err
	}

	rotated := 0
	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		updQ := s.dialect.Rebind(`UPDATE messages SET content = ?, payload = ?, key_id = ? WHERE id = ? AND key_id = ?`)
		for _, it := range batch {
			newContent := it.content
			newPayload := it.payload
			newKeyID := targetKeyID
			if it.content != "" {
				aad := FieldAAD(s.keyring.Namespace(), it.ownerID, it.sessionID, "message_content:"+it.id)
				pt, _, err := s.keyring.OpenString("message_content", aad, it.content)
				if err != nil {
					return err
				}
				newContent, newKeyID, err = s.keyring.SealString(aad, pt)
				if err != nil {
					return err
				}
			}
			if it.payload != "" {
				aad := FieldAAD(s.keyring.Namespace(), it.ownerID, it.sessionID, "message_payload:"+it.id)
				pt, _, err := s.keyring.OpenString("message_payload", aad, it.payload)
				if err != nil {
					return err
				}
				newPayload, newKeyID, err = s.keyring.SealString(aad, pt)
				if err != nil {
					return err
				}
			}
			res, err := tx.ExecContext(ctx, updQ, newContent, newPayload, newKeyID, it.id, it.oldKeyID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				rotated++
			}
		}
		return nil
	})
	return rotated, err
}

func (s *SQLStore) rotateCheckpointBatch(ctx context.Context, targetKeyID string, batchSize int) (int, error) {
	type rowItem struct {
		runID, sessionID, ownerID, snapshot, oldKeyID string
	}
	batch, err := func() ([]rowItem, error) {
		selQ := s.dialect.Rebind(`SELECT run_id, session_id, owner_id, snapshot, key_id FROM run_checkpoints
			WHERE key_id != '' AND key_id != ? LIMIT ?`)
		rows, err := s.db.QueryContext(ctx, selQ, targetKeyID, batchSize)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var items []rowItem
		for rows.Next() {
			var it rowItem
			if err := rows.Scan(&it.runID, &it.sessionID, &it.ownerID, &it.snapshot, &it.oldKeyID); err != nil {
				return nil, err
			}
			items = append(items, it)
		}
		return items, rows.Err()
	}()
	if err != nil || len(batch) == 0 {
		return 0, err
	}

	rotated := 0
	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		updQ := s.dialect.Rebind(`UPDATE run_checkpoints SET snapshot = ?, key_id = ? WHERE run_id = ? AND key_id = ?`)
		for _, it := range batch {
			aad := FieldAAD(s.keyring.Namespace(), it.ownerID, it.sessionID, "checkpoint_snapshot:"+it.runID)
			pt, _, err := s.keyring.OpenString("checkpoint_snapshot", aad, it.snapshot)
			if err != nil {
				return err
			}
			newSnap, newKeyID, err := s.keyring.SealString(aad, pt)
			if err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, updQ, newSnap, newKeyID, it.runID, it.oldKeyID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				rotated++
			}
		}
		return nil
	})
	return rotated, err
}

func (s *SQLStore) rotateBlobBatch(ctx context.Context, targetKeyID string, batchSize int) (int, error) {
	type rowItem struct {
		id, ownerID, originSessionID, oldKeyID string
		data                                   []byte
	}
	batch, err := func() ([]rowItem, error) {
		selQ := s.dialect.Rebind(`SELECT id, owner_id, origin_session_id, data, key_id FROM blobs
			WHERE data IS NOT NULL AND key_id != '' AND key_id != ? AND deleted_at IS NULL LIMIT ?`)
		rows, err := s.db.QueryContext(ctx, selQ, targetKeyID, batchSize)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var items []rowItem
		for rows.Next() {
			var it rowItem
			if err := rows.Scan(&it.id, &it.ownerID, &it.originSessionID, &it.data, &it.oldKeyID); err != nil {
				return nil, err
			}
			items = append(items, it)
		}
		return items, rows.Err()
	}()
	if err != nil || len(batch) == 0 {
		return 0, err
	}

	rotated := 0
	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		updQ := s.dialect.Rebind(`UPDATE blobs SET data = ?, key_id = ? WHERE id = ? AND key_id = ?`)
		for _, it := range batch {
			aad := BlobAAD(s.keyring.Namespace(), it.ownerID, it.originSessionID, it.id)
			pt, _, err := s.keyring.OpenBytes("blob", aad, it.data)
			if err != nil {
				return err
			}
			newEnv, newKeyID, err := s.keyring.SealBytes(aad, pt)
			if err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, updQ, newEnv, newKeyID, it.id, it.oldKeyID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				rotated++
			}
		}
		return nil
	})
	return rotated, err
}

// PurgeSoftDeleted physically deletes soft-deleted sessions whose deleted_at has
// exceeded retention, cascading ref-counted Blob GC while preserving shared blobs
// still referenced by any other non-deleted session.
func (s *SQLStore) PurgeSoftDeleted(ctx context.Context, retention time.Duration, now time.Time) (PurgeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return PurgeResult{}, err
	}
	if now.IsZero() {
		now = s.clock().UTC()
	}
	start := time.Now()
	defer s.metrics.ObserveQuery(string(s.dialect), "purge_soft_deleted", start)

	cutoff := formatTS(now.Add(-retention))
	var res PurgeResult

	type blobToClean struct {
		id, ownerID, backend, storageKey string
	}
	var toClean []blobToClean

	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		selSess := s.dialect.Rebind(`SELECT id FROM sessions WHERE deleted_at IS NOT NULL AND deleted_at <= ? ORDER BY deleted_at ASC, id ASC`)
		rows, err := tx.QueryContext(ctx, selSess, cutoff)
		if err != nil {
			return err
		}
		var sessionIDs []string
		for rows.Next() {
			var sid string
			if err := rows.Scan(&sid); err != nil {
				_ = rows.Close()
				return err
			}
			sessionIDs = append(sessionIDs, sid)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()

		if len(sessionIDs) == 0 {
			return nil
		}

		candidateBlobs := make(map[string]struct{})
		for _, sid := range sessionIDs {
			bRows, err := tx.QueryContext(ctx, s.dialect.Rebind(`SELECT blob_id FROM session_blobs WHERE session_id = ?`), sid)
			if err != nil {
				return err
			}
			for bRows.Next() {
				var bid string
				if err := bRows.Scan(&bid); err != nil {
					_ = bRows.Close()
					return err
				}
				candidateBlobs[bid] = struct{}{}
			}
			if err := bRows.Err(); err != nil {
				_ = bRows.Close()
				return err
			}
			_ = bRows.Close()

			// Delete session_blobs links, messages, checkpoints, and session row.
			if _, err := tx.ExecContext(ctx, s.dialect.Rebind(`DELETE FROM session_blobs WHERE session_id = ?`), sid); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.dialect.Rebind(`DELETE FROM run_checkpoints WHERE session_id = ?`), sid); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.dialect.Rebind(`DELETE FROM messages WHERE session_id = ?`), sid); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.dialect.Rebind(`DELETE FROM sessions WHERE id = ?`), sid); err != nil {
				return err
			}
			res.PurgedSessionIDs = append(res.PurgedSessionIDs, sid)
		}

		// Recompute reference counts for all candidate blobs; reclaim only ref_count == 0.
		blobIDs := make([]string, 0, len(candidateBlobs))
		for bid := range candidateBlobs {
			blobIDs = append(blobIDs, bid)
		}
		slices.Sort(blobIDs)

		for _, bid := range blobIDs {
			var remaining int
			cntQ := s.dialect.Rebind(`SELECT COUNT(*) FROM session_blobs WHERE blob_id = ?`)
			if err := tx.QueryRowContext(ctx, cntQ, bid).Scan(&remaining); err != nil {
				return err
			}
			if remaining > 0 {
				if _, err := tx.ExecContext(ctx, s.dialect.Rebind(`UPDATE blobs SET ref_count = ? WHERE id = ?`), remaining, bid); err != nil {
					return err
				}
				res.ProtectedSharedBlobIDs = append(res.ProtectedSharedBlobIDs, bid)
				continue
			}

			var bc blobToClean
			bc.id = bid
			metaQ := s.dialect.Rebind(`SELECT owner_id, backend, storage_key FROM blobs WHERE id = ?`)
			if err := tx.QueryRowContext(ctx, metaQ, bid).Scan(&bc.ownerID, &bc.backend, &bc.storageKey); err == nil {
				toClean = append(toClean, bc)
			}
			if _, err := tx.ExecContext(ctx, s.dialect.Rebind(`DELETE FROM blobs WHERE id = ?`), bid); err != nil {
				return err
			}
			res.ReclaimedBlobIDs = append(res.ReclaimedBlobIDs, bid)
		}
		return nil
	})
	if err != nil {
		return PurgeResult{}, err
	}

	cleanup := s.blobCleanup
	if cleanup != nil {
		for _, bc := range toClean {
			if err := cleanup(ctx, bc.id, bc.ownerID, bc.backend, bc.storageKey); err != nil {
				return res, err
			}
		}
	}

	s.metrics.AddGCReclaimed("session_purge", len(res.PurgedSessionIDs))
	s.metrics.AddGCReclaimed("blob_cascade", len(res.ReclaimedBlobIDs))
	return res, nil
}

func (s *SQLStore) upsertSessionFTSTx(ctx context.Context, tx *sql.Tx, sessionID, ownerID, title string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions_fts WHERE session_id = ?`, sessionID); err != nil {
		return err
	}
	tok := TokenizeForFTS(title)
	if tok.Tokens == "" && tok.CJKBigram == "" && tok.CJKUnigram == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO sessions_fts (session_id, owner_id, tokens, cjk_bigrams, cjk_unigrams) VALUES (?, ?, ?, ?, ?)`,
		sessionID, ownerID, tok.Tokens, tok.CJKBigram, tok.CJKUnigram,
	)
	return err
}

func (s *SQLStore) upsertMessageFTSTx(ctx context.Context, tx *sql.Tx, msgID, sessionID, ownerID, content string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM messages_fts WHERE message_id = ?`, msgID); err != nil {
		return err
	}
	tok := TokenizeForFTS(content)
	if tok.Tokens == "" && tok.CJKBigram == "" && tok.CJKUnigram == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO messages_fts (message_id, session_id, owner_id, tokens, cjk_bigrams, cjk_unigrams) VALUES (?, ?, ?, ?, ?, ?)`,
		msgID, sessionID, ownerID, tok.Tokens, tok.CJKBigram, tok.CJKUnigram,
	)
	return err
}

type rowScanner interface {
	Scan(dest ...any) error
}

func (s *SQLStore) scanSessionRow(sc rowScanner, decryptTitle bool) (spi.SessionRecord, error) {
	var (
		rec                             spi.SessionRecord
		storedTitle, taxJSON, visStr    string
		eventSeq                        int64
		pinned, archived, isPub, taintI int
		createdS, updatedS, lastActS    string
		deletedS                        sql.NullString
	)
	if err := sc.Scan(
		&rec.ID, &rec.OwnerID, &storedTitle, &rec.WorkspaceDir, &rec.ContentRev, &eventSeq,
		&pinned, &archived, &rec.SortOrder, &isPub, &taxJSON, &rec.Intent, &visStr,
		&rec.HeadEntryID, &taintI, &createdS, &updatedS, &lastActS, &deletedS,
	); err != nil {
		return spi.SessionRecord{}, err
	}
	rec.EventSeq = uint64(eventSeq)
	rec.Pinned = pinned != 0
	rec.Archived = archived != 0
	rec.IsPublic = isPub != 0
	rec.Tainted = taintI != 0
	rec.Visibility = spi.Visibility(visStr)
	rec.CreatedAt = parseTS(createdS)
	rec.UpdatedAt = parseTS(updatedS)
	rec.LastActiveAt = parseTS(lastActS)
	if deletedS.Valid && deletedS.String != "" {
		t := parseTS(deletedS.String)
		rec.DeletedAt = &t
	}
	if taxJSON != "" && taxJSON != "[]" {
		var tax []string
		if err := json.Unmarshal([]byte(taxJSON), &tax); err == nil {
			rec.Taxonomy = tax
		}
	}

	if s.keyring != nil && storedTitle != "" {
		if decryptTitle {
			aad := FieldAAD(s.keyring.Namespace(), rec.OwnerID, rec.ID, "title")
			pt, _, err := s.keyring.OpenString("title", aad, storedTitle)
			if err != nil {
				return spi.SessionRecord{}, err
			}
			rec.Title = pt
		} else {
			rec.Title = ""
		}
	} else {
		rec.Title = storedTitle
	}
	return rec, nil
}

func (s *SQLStore) scanMessageRow(sc rowScanner) (spi.MessageRecord, error) {
	var (
		m                      spi.MessageRecord
		contentS, payloadS     string
		taintedI               int
		createdS               string
	)
	if err := sc.Scan(
		&m.ID, &m.SessionID, &m.OwnerID, &m.ParentID, &m.RunID, &m.Role, &m.SurfaceOp,
		&contentS, &payloadS, &m.TraceID, &taintedI, &createdS,
	); err != nil {
		return spi.MessageRecord{}, err
	}
	m.Tainted = taintedI != 0
	m.CreatedAt = parseTS(createdS)

	if s.keyring != nil {
		if contentS != "" {
			aad := FieldAAD(s.keyring.Namespace(), m.OwnerID, m.SessionID, "message_content:"+m.ID)
			pt, _, err := s.keyring.OpenString("message_content", aad, contentS)
			if err != nil {
				return spi.MessageRecord{}, err
			}
			m.Content = pt
		}
		if payloadS != "" {
			aad := FieldAAD(s.keyring.Namespace(), m.OwnerID, m.SessionID, "message_payload:"+m.ID)
			pt, _, err := s.keyring.OpenString("message_payload", aad, payloadS)
			if err != nil {
				return spi.MessageRecord{}, err
			}
			m.Payload = json.RawMessage(pt)
		}
	} else {
		m.Content = contentS
		if payloadS != "" {
			m.Payload = json.RawMessage(payloadS)
		}
	}
	return m, nil
}

func (s *SQLStore) scanCheckpointRow(sc rowScanner) (spi.RunCheckpoint, error) {
	var (
		cp                              spi.RunCheckpoint
		seq                             int64
		toolsJSON, snapStr, updatedStr  string
	)
	if err := sc.Scan(
		&cp.RunID, &cp.SessionID, &cp.OwnerID, &seq, &cp.LeafEntryID,
		&toolsJSON, &cp.PendingApprovalID, &cp.PendingAskUserID,
		&cp.ContentRev, &cp.Status, &snapStr, &updatedStr,
	); err != nil {
		return spi.RunCheckpoint{}, err
	}
	cp.CheckpointSeq = uint64(seq)
	cp.UpdatedAt = parseTS(updatedStr)
	if toolsJSON != "" && toolsJSON != "[]" {
		var ids []string
		if err := json.Unmarshal([]byte(toolsJSON), &ids); err == nil {
			cp.CompletedToolCallIDs = ids
		}
	}
	if snapStr != "" {
		if s.keyring != nil {
			aad := FieldAAD(s.keyring.Namespace(), cp.OwnerID, cp.SessionID, "checkpoint_snapshot:"+cp.RunID)
			var err error
			snapStr, _, err = s.keyring.OpenString("checkpoint_snapshot", aad, snapStr)
			if err != nil {
				return spi.RunCheckpoint{}, err
			}
		}
		var snap events.SnapshotPayload
		if err := json.Unmarshal([]byte(snapStr), &snap); err != nil {
			return spi.RunCheckpoint{}, fmt.Errorf("store: decode checkpoint snapshot: %w", err)
		}
		cp.Snapshot = &snap
	}
	return cp, nil
}

func formatTS(t time.Time) string {
	if t.IsZero() {
		return time.Now().UTC().Format(tsLayout)
	}
	return t.UTC().Format(tsLayout)
}

func parseTS(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(tsLayout, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func marshalStringSlice(in []string) (string, error) {
	if len(in) == 0 {
		return "[]", nil
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func cloneSession(r spi.SessionRecord) spi.SessionRecord {
	cp := r
	if r.Taxonomy != nil {
		cp.Taxonomy = slices.Clone(r.Taxonomy)
	}
	if r.DeletedAt != nil {
		t := *r.DeletedAt
		cp.DeletedAt = &t
	}
	return cp
}

func cloneMessage(m spi.MessageRecord) spi.MessageRecord {
	cp := m
	if m.Payload != nil {
		cp.Payload = append(json.RawMessage(nil), m.Payload...)
	}
	return cp
}
