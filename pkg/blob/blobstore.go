package blob

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/store"
	"github.com/peter061112/gag/pkg/telemetry"
)

const tsLayout = "2006-01-02T15:04:05.000000000Z"

// BlobStoreConfig configures a unified defense-in-depth BlobStore.
type BlobStoreConfig struct {
	Backend         Backend
	SQLStore        *store.SQLStore
	KeyRing         *store.KeyRing
	Redactor        *redactor.Redactor
	SecretPolicy    SecretScanPolicy
	MaxBlobBytes    int64
	Clock           func() time.Time
	Metrics         *Metrics
	Registry        *telemetry.Registry
	OnSecurityEvent func(SecurityEvent)
}

// BlobStore coordinates pluggable blob storage (local-fs, encrypted-db, s3),
// pre-write executable magic rejection + credential scanning, optional/mandatory
// AEAD encryption with deterministic AAD binding, owner isolation, KV-friendly
// ascending replay ordering, ref-counted cascade GC, TTL expiry, and Pure-LRU eviction.
type BlobStore struct {
	backend         Backend
	meta            blobMetaStore
	keyring         *store.KeyRing
	redactor        *redactor.Redactor
	secretPolicy    SecretScanPolicy
	maxBlobBytes    int64
	clock           func() time.Time
	metrics         *Metrics
	onSecurityEvent func(SecurityEvent)
}

// NewBlobStore initializes a BlobStore and registers cascade GC cleanup on SQLStore when present.
func NewBlobStore(cfg BlobStoreConfig) (*BlobStore, error) {
	if cfg.Backend == nil {
		return nil, fmt.Errorf("%w: blob backend is required", spi.ErrInvalidArgument)
	}
	kr := cfg.KeyRing
	if kr == nil && cfg.SQLStore != nil {
		kr = cfg.SQLStore.KeyRing()
	}
	if cfg.Backend.Kind() == BackendEncryptedDB {
		if kr == nil {
			return nil, ErrEncryptionRequired
		}
		if cfg.SQLStore == nil {
			return nil, fmt.Errorf("%w: encrypted-db backend requires SQLStore", spi.ErrInvalidArgument)
		}
	}

	policy := cfg.SecretPolicy
	if policy == "" {
		policy = SecretPolicyReject
	}
	if policy != SecretPolicyReject && policy != SecretPolicyRedact {
		return nil, fmt.Errorf("%w: invalid secret scan policy %q", spi.ErrInvalidArgument, policy)
	}

	maxBytes := cfg.MaxBlobBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBlobBytes
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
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

	var meta blobMetaStore
	if cfg.SQLStore != nil {
		meta = newSQLBlobMetaStore(cfg.SQLStore)
	} else {
		meta = newMemBlobMetaStore()
	}

	bs := &BlobStore{
		backend:         cfg.Backend,
		meta:            meta,
		keyring:         kr,
		redactor:        red,
		secretPolicy:    policy,
		maxBlobBytes:    maxBytes,
		clock:           clk,
		metrics:         metrics,
		onSecurityEvent: cfg.OnSecurityEvent,
	}

	if cfg.SQLStore != nil {
		cfg.SQLStore.SetBlobCleanup(func(ctx context.Context, blobID, ownerID, backendKind, storageKey string) error {
			if backendKind == string(cfg.Backend.Kind()) && storageKey != "" {
				return cfg.Backend.Delete(ctx, storageKey)
			}
			return nil
		})
	}
	return bs, nil
}

// Backend returns the underlying pluggable payload backend.
func (bs *BlobStore) Backend() Backend { return bs.backend }

// KeyRing returns the AEAD KeyRing bound to this BlobStore (may be nil).
func (bs *BlobStore) KeyRing() *store.KeyRing { return bs.keyring }

// Put validates the payload through the dual pre-write security gate (magic-byte
// executable hard-rejection + text credential scan), optionally/mandatorily seals
// bytes with AES-256-GCM AAD "<ns>/<owner_id>/<session_id>/blob:<blob_id>", writes
// to the configured backend, and persists ref-counted session linkage.
func (bs *BlobStore) Put(ctx context.Context, req PutRequest) (BlobMeta, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return BlobMeta{}, err
	}
	if strings.TrimSpace(req.OwnerID) == "" || strings.TrimSpace(req.SessionID) == "" {
		return BlobMeta{}, fmt.Errorf("%w: owner_id and session_id are required", spi.ErrInvalidArgument)
	}

	now := bs.clock().UTC()
	blobID := strings.TrimSpace(req.ID)
	if blobID == "" {
		blobID = generateBlobID()
	}
	if err := validateStorageKey(blobID); err != nil {
		return BlobMeta{}, err
	}

	// Gate 0: Maximum payload size limit.
	if int64(len(req.Data)) > bs.maxBlobBytes {
		bs.metrics.IncRejected("size_limit")
		bs.emitSecurityEvent(SecurityEvent{
			OwnerID:    req.OwnerID,
			SessionID:  req.SessionID,
			BlobID:     blobID,
			Reason:     "size_limit",
			Detail:     fmt.Sprintf("%d bytes exceeds %d limit", len(req.Data), bs.maxBlobBytes),
			OccurredAt: now,
		})
		return BlobMeta{}, fmt.Errorf("%w: %d > %d", ErrBlobTooLarge, len(req.Data), bs.maxBlobBytes)
	}

	// Gate 1: Magic-byte executable binary hard-rejection (ignores untrusted filename/Content-Type).
	if fmtKind := DetectExecutableMagic(req.Data); fmtKind != ExecNone {
		bs.metrics.IncRejected("executable")
		bs.emitSecurityEvent(SecurityEvent{
			OwnerID:    req.OwnerID,
			SessionID:  req.SessionID,
			BlobID:     blobID,
			Reason:     "executable",
			Detail:     string(fmtKind),
			OccurredAt: now,
		})
		return BlobMeta{}, fmt.Errorf("%w: %s executable rejected", spi.ErrForbiddenExecutableBlob, fmtKind)
	}

	// Gate 2: Text credential scan via pkg/security/redactor.
	payload, secretHits, err := ScanAndSanitizeText(bs.redactor, bs.secretPolicy, req.Filename, req.ContentType, req.Data)
	if err != nil {
		bs.metrics.IncRejected("secret_detected")
		bs.emitSecurityEvent(SecurityEvent{
			OwnerID:    req.OwnerID,
			SessionID:  req.SessionID,
			BlobID:     blobID,
			Reason:     "secret_detected",
			Detail:     "credential detected under reject policy",
			MatchCount: secretHits,
			OccurredAt: now,
		})
		return BlobMeta{}, err
	}
	if secretHits > 0 {
		bs.metrics.IncRejected("secret_redacted")
		bs.emitSecurityEvent(SecurityEvent{
			OwnerID:    req.OwnerID,
			SessionID:  req.SessionID,
			BlobID:     blobID,
			Reason:     "secret_redacted",
			Detail:     "credentials redacted in-place prior to persistence",
			MatchCount: secretHits,
			OccurredAt: now,
		})
	}

	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	ct := strings.TrimSpace(req.ContentType)
	if ct == "" {
		ct = "application/octet-stream"
	}

	var expiresAt *time.Time
	if req.ExpiresAt != nil {
		t := req.ExpiresAt.UTC()
		expiresAt = &t
	} else if req.TTL > 0 {
		t := now.Add(req.TTL)
		expiresAt = &t
	}

	storedBytes := payload
	keyID := ""
	if bs.keyring != nil {
		aad := store.BlobAAD(bs.keyring.Namespace(), req.OwnerID, req.SessionID, blobID)
		storedBytes, keyID, err = bs.keyring.SealBytes(aad, payload)
		if err != nil {
			return BlobMeta{}, err
		}
	}

	meta := BlobMeta{
		ID:              blobID,
		OwnerID:         req.OwnerID,
		OriginSessionID: req.SessionID,
		TurnSeq:         req.TurnSeq,
		Filename:        sanitizeMetaFilename(req.Filename),
		ContentType:     ct,
		SizeBytes:       int64(len(payload)),
		SHA256:          shaHex,
		Backend:         string(bs.backend.Kind()),
		StorageKey:      blobID,
		KeyID:           keyID,
		Protected:       req.Protected,
		Redacted:        secretHits > 0,
		RedactionCount:  secretHits,
		RefCount:        1,
		ExpiresAt:       expiresAt,
		CreatedAt:       now,
		LastAccessedAt:  now,
	}

	if bs.backend.Kind() == BackendEncryptedDB {
		if err := bs.meta.PutBlob(ctx, meta, req.SessionID, req.TurnSeq, storedBytes); err != nil {
			return BlobMeta{}, err
		}
		return meta, nil
	}

	if err := bs.backend.Put(ctx, meta.StorageKey, storedBytes); err != nil {
		return BlobMeta{}, err
	}
	if err := bs.meta.PutBlob(ctx, meta, req.SessionID, req.TurnSeq, nil); err != nil {
		_ = bs.backend.Delete(ctx, meta.StorageKey)
		return BlobMeta{}, err
	}
	return meta, nil
}

// Get retrieves a blob strictly scoped to ownerID (foreign or missing blobs both
// return spi.ErrNotFound for anti-enumeration), verifies AEAD AAD integrity if
// encrypted, and updates last_accessed_at for Pure-LRU governance.
func (bs *BlobStore) Get(ctx context.Context, ownerID, blobID string) (BlobMeta, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return BlobMeta{}, nil, err
	}

	now := bs.clock().UTC()
	meta, err := bs.meta.GetBlob(ctx, ownerID, blobID)
	if err != nil {
		return BlobMeta{}, nil, err
	}
	if meta.ExpiresAt != nil && !meta.ExpiresAt.After(now) {
		return BlobMeta{}, nil, spi.ErrNotFound
	}

	raw, err := bs.backend.Get(ctx, meta.StorageKey)
	if err != nil {
		return BlobMeta{}, nil, err
	}

	data := raw
	if bs.keyring != nil {
		aad := store.BlobAAD(bs.keyring.Namespace(), meta.OwnerID, meta.OriginSessionID, meta.ID)
		data, _, err = bs.keyring.OpenBytes("blob", aad, raw)
		if err != nil {
			return BlobMeta{}, nil, err
		}
	}

	_ = bs.meta.TouchAccess(ctx, ownerID, blobID, now)
	meta.LastAccessedAt = now
	return meta, data, nil
}

// Stat returns metadata for a blob strictly scoped to ownerID without reading payload bytes.
func (bs *BlobStore) Stat(ctx context.Context, ownerID, blobID string) (BlobMeta, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return BlobMeta{}, err
	}
	now := bs.clock().UTC()
	meta, err := bs.meta.GetBlob(ctx, ownerID, blobID)
	if err != nil {
		return BlobMeta{}, err
	}
	if meta.ExpiresAt != nil && !meta.ExpiresAt.After(now) {
		return BlobMeta{}, spi.ErrNotFound
	}
	return meta, nil
}

// AttachToSession links an existing owner-scoped blob to another session/branch,
// incrementing its reference count so soft-delete GC on one session will not delete
// a shared blob still referenced by another session.
func (bs *BlobStore) AttachToSession(ctx context.Context, ownerID, sessionID, blobID string, turnSeq int64) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(ownerID) == "" || strings.TrimSpace(sessionID) == "" || strings.TrimSpace(blobID) == "" {
		return fmt.Errorf("%w: owner_id, session_id, and blob_id are required", spi.ErrInvalidArgument)
	}
	return bs.meta.AttachSession(ctx, ownerID, sessionID, blobID, turnSeq, bs.clock().UTC())
}

// ListSessionBlobsOrdered returns active blobs attached to sessionID strictly sorted
// by deterministic ascending replay order (turn_seq ASC, created_at ASC, blob_id ASC)
// to guarantee 4-Zone KV-Cache prefix stability across turns.
func (bs *BlobStore) ListSessionBlobsOrdered(ctx context.Context, ownerID, sessionID string) ([]BlobMeta, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return bs.meta.ListSessionBlobsOrdered(ctx, ownerID, sessionID, bs.clock().UTC())
}

// RenderReplayAttachments formats ordered attachments into an immutable canonical
// text representation where later-turn attachments strictly append to the tail,
// preserving KV-Cache prefix stability across turns.
func RenderReplayAttachments(blobs []BlobMeta) string {
	if len(blobs) == 0 {
		return ""
	}
	var b strings.Builder
	for _, m := range blobs {
		fmt.Fprintf(&b, "[attachment turn=%d id=%s sha256=%s bytes=%d type=%s name=%s]\n",
			m.TurnSeq, m.ID, m.SHA256, m.SizeBytes, m.ContentType, m.Filename)
	}
	return b.String()
}

// ReplayPrefixHash computes the deterministic SHA-256 hex digest over the
// canonical ascending attachment replay block.
func ReplayPrefixHash(blobs []BlobMeta) string {
	sum := sha256.Sum256([]byte(RenderReplayAttachments(blobs)))
	return hex.EncodeToString(sum[:])
}

// CascadeDeleteSessionBlobs detaches all blobs referenced by sessionID, physically
// deleting only blobs whose reference count drops to 0 and protecting shared blobs.
func (bs *BlobStore) CascadeDeleteSessionBlobs(ctx context.Context, ownerID, sessionID string) (GCResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return GCResult{}, err
	}

	reclaimed, protected, err := bs.meta.CascadeDetachSession(ctx, ownerID, sessionID)
	if err != nil {
		return GCResult{}, err
	}

	res := GCResult{ProtectedBlobIDs: protected}
	for _, m := range reclaimed {
		if err := bs.backend.Delete(ctx, m.StorageKey); err != nil {
			return res, err
		}
		res.ReclaimedBlobIDs = append(res.ReclaimedBlobIDs, m.ID)
		res.ReclaimedBytes += m.SizeBytes
	}
	bs.metrics.AddGCReclaimed("blob_cascade", len(res.ReclaimedBlobIDs))
	return res, nil
}

// RunTTLGC physically deletes unprotected blobs whose expires_at <= now.
func (bs *BlobStore) RunTTLGC(ctx context.Context, now time.Time) (GCResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return GCResult{}, err
	}
	if now.IsZero() {
		now = bs.clock().UTC()
	}

	expired, err := bs.meta.DeleteExpired(ctx, now)
	if err != nil {
		return GCResult{}, err
	}
	res := GCResult{}
	for _, m := range expired {
		if err := bs.backend.Delete(ctx, m.StorageKey); err != nil {
			return res, err
		}
		res.ReclaimedBlobIDs = append(res.ReclaimedBlobIDs, m.ID)
		res.ReclaimedBytes += m.SizeBytes
	}
	bs.metrics.AddGCReclaimed("blob_ttl", len(res.ReclaimedBlobIDs))
	return res, nil
}

// RunPureLRUGC enforces maxTotalBytes by evicting unprotected blobs in strict
// Pure-LRU order (last_accessed_at ASC, created_at ASC, id ASC) until total
// stored bytes drops to or below lowWatermarkBytes.
func (bs *BlobStore) RunPureLRUGC(ctx context.Context, maxTotalBytes, lowWatermarkBytes int64) (LRUResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return LRUResult{}, err
	}
	if maxTotalBytes <= 0 {
		return LRUResult{}, fmt.Errorf("%w: maxTotalBytes must be > 0", spi.ErrInvalidArgument)
	}
	if lowWatermarkBytes < 0 {
		lowWatermarkBytes = 0
	}
	if lowWatermarkBytes > maxTotalBytes {
		lowWatermarkBytes = maxTotalBytes
	}

	totalBefore, candidates, err := bs.meta.ListLRUCandidates(ctx)
	if err != nil {
		return LRUResult{}, err
	}
	res := LRUResult{
		TotalBefore: totalBefore,
		TotalAfter:  totalBefore,
	}
	if totalBefore <= maxTotalBytes {
		return res, nil
	}

	cur := totalBefore
	for _, m := range candidates {
		if cur <= lowWatermarkBytes {
			break
		}
		if err := bs.backend.Delete(ctx, m.StorageKey); err != nil {
			return res, err
		}
		if err := bs.meta.DeleteBlobByID(ctx, m.ID); err != nil {
			return res, err
		}
		cur -= m.SizeBytes
		if cur < 0 {
			cur = 0
		}
		res.EvictedBlobIDs = append(res.EvictedBlobIDs, m.ID)
		res.ReclaimedBytes += m.SizeBytes
		res.TotalAfter = cur
	}

	bs.metrics.AddGCReclaimed("blob_lru", len(res.EvictedBlobIDs))
	return res, nil
}

// RotateKeys re-encrypts blobs sealed under historical key_ids to the active
// KeyRing write key across any configured backend (local-fs, encrypted-db, s3).
func (bs *BlobStore) RotateKeys(ctx context.Context, batchSize int) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if bs.keyring == nil {
		return 0, fmt.Errorf("%w: keyring encryption is not enabled", spi.ErrInvalidArgument)
	}
	if batchSize <= 0 {
		batchSize = 100
	}
	targetKeyID := bs.keyring.ActiveKeyID()
	totalRotated := 0

	for {
		batch, err := bs.meta.ListBlobsNeedingRotation(ctx, targetKeyID, batchSize)
		if err != nil {
			return totalRotated, err
		}
		if len(batch) == 0 {
			break
		}
		for _, m := range batch {
			raw, err := bs.backend.Get(ctx, m.StorageKey)
			if err != nil {
				return totalRotated, err
			}
			aad := store.BlobAAD(bs.keyring.Namespace(), m.OwnerID, m.OriginSessionID, m.ID)
			pt, _, err := bs.keyring.OpenBytes("blob", aad, raw)
			if err != nil {
				return totalRotated, err
			}
			newEnv, newKeyID, err := bs.keyring.SealBytes(aad, pt)
			if err != nil {
				return totalRotated, err
			}
			if err := bs.backend.Put(ctx, m.StorageKey, newEnv); err != nil {
				return totalRotated, err
			}
			if err := bs.meta.UpdateKeyID(ctx, m.ID, m.KeyID, newKeyID); err != nil {
				return totalRotated, err
			}
			totalRotated++
		}
		if len(batch) < batchSize {
			break
		}
	}
	return totalRotated, nil
}

func (bs *BlobStore) emitSecurityEvent(ev SecurityEvent) {
	if bs.onSecurityEvent != nil {
		bs.onSecurityEvent(ev)
	}
}

func generateBlobID() string {
	var buf [12]byte
	_, _ = rand.Read(buf[:])
	return "blob_" + hex.EncodeToString(buf[:])
}

func sanitizeMetaFilename(name string) string {
	base := strings.TrimSpace(name)
	base = strings.ReplaceAll(base, "\r", "")
	base = strings.ReplaceAll(base, "\n", "")
	base = strings.ReplaceAll(base, `"`, "")
	if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
		base = base[idx+1:]
	}
	if base == "" || base == "." || base == ".." {
		return "attachment.bin"
	}
	return base
}

// ---------------------------------------------------------------------------
// Internal metadata store abstraction: SQL-backed vs standalone in-memory
// ---------------------------------------------------------------------------

type blobMetaStore interface {
	PutBlob(ctx context.Context, meta BlobMeta, sessionID string, turnSeq int64, inlineData []byte) error
	GetBlob(ctx context.Context, ownerID, blobID string) (BlobMeta, error)
	TouchAccess(ctx context.Context, ownerID, blobID string, accessedAt time.Time) error
	AttachSession(ctx context.Context, ownerID, sessionID, blobID string, turnSeq int64, linkedAt time.Time) error
	ListSessionBlobsOrdered(ctx context.Context, ownerID, sessionID string, now time.Time) ([]BlobMeta, error)
	CascadeDetachSession(ctx context.Context, ownerID, sessionID string) (reclaimed []BlobMeta, protectedIDs []string, err error)
	DeleteExpired(ctx context.Context, now time.Time) ([]BlobMeta, error)
	ListLRUCandidates(ctx context.Context) (totalBytes int64, unprotected []BlobMeta, err error)
	DeleteBlobByID(ctx context.Context, blobID string) error
	ListBlobsNeedingRotation(ctx context.Context, targetKeyID string, limit int) ([]BlobMeta, error)
	UpdateKeyID(ctx context.Context, blobID, oldKeyID, newKeyID string) error
}

// ---- SQL-backed blobMetaStore ----

type sqlBlobMetaStore struct {
	st *store.SQLStore
	mu sync.Mutex
}

func newSQLBlobMetaStore(st *store.SQLStore) *sqlBlobMetaStore {
	return &sqlBlobMetaStore{st: st}
}

func (m *sqlBlobMetaStore) lockSQLite() func() {
	if m.st.Dialect() == store.DialectSQLite {
		m.mu.Lock()
		return m.mu.Unlock
	}
	return func() {}
}

func (m *sqlBlobMetaStore) PutBlob(ctx context.Context, meta BlobMeta, sessionID string, turnSeq int64, inlineData []byte) error {
	unlock := m.lockSQLite()
	defer unlock()

	db := m.st.DB()
	d := m.st.Dialect()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var exp any
	if meta.ExpiresAt != nil {
		exp = meta.ExpiresAt.UTC().Format(tsLayout)
	}
	var dataVal any
	if len(inlineData) > 0 {
		dataVal = inlineData
	}

	insBlob := d.Rebind(`INSERT INTO blobs (
		id, owner_id, origin_session_id, filename, content_type, size_bytes, sha256,
		backend, storage_key, data, key_id, protected, redacted, redaction_count,
		ref_count, expires_at, created_at, last_accessed_at, deleted_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`)
	if _, err := tx.ExecContext(ctx, insBlob,
		meta.ID, meta.OwnerID, meta.OriginSessionID, meta.Filename, meta.ContentType,
		meta.SizeBytes, meta.SHA256, meta.Backend, meta.StorageKey, dataVal, meta.KeyID,
		boolInt(meta.Protected), boolInt(meta.Redacted), meta.RedactionCount,
		1, exp, meta.CreatedAt.UTC().Format(tsLayout), meta.LastAccessedAt.UTC().Format(tsLayout),
	); err != nil {
		if store.IsUniqueViolation(err) {
			return spi.ErrConflict
		}
		return err
	}

	if _, err := tx.ExecContext(ctx, d.UpsertSessionBlobSQL(),
		sessionID, meta.OwnerID, meta.ID, turnSeq, meta.CreatedAt.UTC().Format(tsLayout),
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (m *sqlBlobMetaStore) GetBlob(ctx context.Context, ownerID, blobID string) (BlobMeta, error) {
	d := m.st.Dialect()
	q := d.Rebind(`SELECT
		id, owner_id, origin_session_id, filename, content_type, size_bytes, sha256,
		backend, storage_key, key_id, protected, redacted, redaction_count,
		ref_count, expires_at, created_at, last_accessed_at
		FROM blobs WHERE owner_id = ? AND id = ? AND deleted_at IS NULL`)
	row := m.st.DB().QueryRowContext(ctx, q, ownerID, blobID)
	meta, err := scanSQLBlobMeta(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return BlobMeta{}, spi.ErrNotFound
		}
		return BlobMeta{}, err
	}
	return meta, nil
}

func (m *sqlBlobMetaStore) TouchAccess(ctx context.Context, ownerID, blobID string, accessedAt time.Time) error {
	unlock := m.lockSQLite()
	defer unlock()
	q := m.st.Dialect().Rebind(`UPDATE blobs SET last_accessed_at = ? WHERE owner_id = ? AND id = ? AND deleted_at IS NULL`)
	_, err := m.st.DB().ExecContext(ctx, q, accessedAt.UTC().Format(tsLayout), ownerID, blobID)
	return err
}

func (m *sqlBlobMetaStore) AttachSession(ctx context.Context, ownerID, sessionID, blobID string, turnSeq int64, linkedAt time.Time) error {
	unlock := m.lockSQLite()
	defer unlock()

	d := m.st.Dialect()
	tx, err := m.st.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var exists string
	if err := tx.QueryRowContext(ctx, d.Rebind(`SELECT id FROM blobs WHERE owner_id = ? AND id = ? AND deleted_at IS NULL`), ownerID, blobID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return spi.ErrNotFound
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, d.UpsertSessionBlobSQL(),
		sessionID, ownerID, blobID, turnSeq, linkedAt.UTC().Format(tsLayout),
	); err != nil {
		return err
	}
	var cnt int
	if err := tx.QueryRowContext(ctx, d.Rebind(`SELECT COUNT(*) FROM session_blobs WHERE blob_id = ?`), blobID).Scan(&cnt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, d.Rebind(`UPDATE blobs SET ref_count = ? WHERE id = ?`), cnt, blobID); err != nil {
		return err
	}
	return tx.Commit()
}

func (m *sqlBlobMetaStore) ListSessionBlobsOrdered(ctx context.Context, ownerID, sessionID string, now time.Time) ([]BlobMeta, error) {
	d := m.st.Dialect()
	q := d.Rebind(`SELECT
		b.id, b.owner_id, b.origin_session_id, sb.turn_seq, b.filename, b.content_type, b.size_bytes, b.sha256,
		b.backend, b.storage_key, b.key_id, b.protected, b.redacted, b.redaction_count,
		b.ref_count, b.expires_at, sb.created_at, b.last_accessed_at
		FROM session_blobs sb
		JOIN blobs b ON b.id = sb.blob_id
		WHERE sb.owner_id = ? AND sb.session_id = ? AND b.owner_id = ? AND b.deleted_at IS NULL
		ORDER BY sb.turn_seq ASC, sb.created_at ASC, b.id ASC`)
	rows, err := m.st.DB().QueryContext(ctx, q, ownerID, sessionID, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]BlobMeta, 0)
	for rows.Next() {
		var (
			meta                             BlobMeta
			protI, redI                      int
			expS                             sql.NullString
			createdS, accessedS              string
		)
		if err := rows.Scan(
			&meta.ID, &meta.OwnerID, &meta.OriginSessionID, &meta.TurnSeq,
			&meta.Filename, &meta.ContentType, &meta.SizeBytes, &meta.SHA256,
			&meta.Backend, &meta.StorageKey, &meta.KeyID, &protI, &redI, &meta.RedactionCount,
			&meta.RefCount, &expS, &createdS, &accessedS,
		); err != nil {
			return nil, err
		}
		meta.Protected = protI != 0
		meta.Redacted = redI != 0
		meta.CreatedAt = parseTS(createdS)
		meta.LastAccessedAt = parseTS(accessedS)
		if expS.Valid && expS.String != "" {
			t := parseTS(expS.String)
			if !t.After(now) {
				continue
			}
			meta.ExpiresAt = &t
		}
		out = append(out, meta)
	}
	return out, rows.Err()
}

func (m *sqlBlobMetaStore) CascadeDetachSession(ctx context.Context, ownerID, sessionID string) ([]BlobMeta, []string, error) {
	unlock := m.lockSQLite()
	defer unlock()

	d := m.st.Dialect()
	tx, err := m.st.DB().BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	blobIDs, err := queryStringColumn(ctx, tx, d.Rebind(`SELECT blob_id FROM session_blobs WHERE owner_id = ? AND session_id = ? ORDER BY blob_id ASC`), ownerID, sessionID)
	if err != nil {
		return nil, nil, err
	}
	if _, err := tx.ExecContext(ctx, d.Rebind(`DELETE FROM session_blobs WHERE owner_id = ? AND session_id = ?`), ownerID, sessionID); err != nil {
		return nil, nil, err
	}

	var reclaimed []BlobMeta
	var protected []string
	for _, bid := range blobIDs {
		var rem int
		if err := tx.QueryRowContext(ctx, d.Rebind(`SELECT COUNT(*) FROM session_blobs WHERE blob_id = ?`), bid).Scan(&rem); err != nil {
			return nil, nil, err
		}
		if rem > 0 {
			if _, err := tx.ExecContext(ctx, d.Rebind(`UPDATE blobs SET ref_count = ? WHERE id = ?`), rem, bid); err != nil {
				return nil, nil, err
			}
			protected = append(protected, bid)
			continue
		}
		q := d.Rebind(`SELECT
			id, owner_id, origin_session_id, filename, content_type, size_bytes, sha256,
			backend, storage_key, key_id, protected, redacted, redaction_count,
			ref_count, expires_at, created_at, last_accessed_at
			FROM blobs WHERE id = ?`)
		if bm, serr := scanSQLBlobMeta(tx.QueryRowContext(ctx, q, bid)); serr == nil {
			reclaimed = append(reclaimed, bm)
		}
		if _, err := tx.ExecContext(ctx, d.Rebind(`DELETE FROM blobs WHERE id = ?`), bid); err != nil {
			return nil, nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return reclaimed, protected, nil
}

func (m *sqlBlobMetaStore) DeleteExpired(ctx context.Context, now time.Time) ([]BlobMeta, error) {
	unlock := m.lockSQLite()
	defer unlock()

	d := m.st.Dialect()
	tx, err := m.st.DB().BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	q := d.Rebind(`SELECT
		id, owner_id, origin_session_id, filename, content_type, size_bytes, sha256,
		backend, storage_key, key_id, protected, redacted, redaction_count,
		ref_count, expires_at, created_at, last_accessed_at
		FROM blobs
		WHERE deleted_at IS NULL AND protected = 0 AND expires_at IS NOT NULL AND expires_at <= ?
		ORDER BY expires_at ASC, id ASC`)
	expired, err := queryBlobMetaRows(ctx, tx, q, now.UTC().Format(tsLayout))
	if err != nil {
		return nil, err
	}
	for _, bm := range expired {
		if _, err := tx.ExecContext(ctx, d.Rebind(`DELETE FROM session_blobs WHERE blob_id = ?`), bm.ID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, d.Rebind(`DELETE FROM blobs WHERE id = ?`), bm.ID); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return expired, nil
}

func (m *sqlBlobMetaStore) ListLRUCandidates(ctx context.Context) (int64, []BlobMeta, error) {
	var total sql.NullInt64
	if err := m.st.DB().QueryRowContext(ctx, `SELECT COALESCE(SUM(size_bytes), 0) FROM blobs WHERE deleted_at IS NULL`).Scan(&total); err != nil {
		return 0, nil, err
	}
	q := `SELECT
		id, owner_id, origin_session_id, filename, content_type, size_bytes, sha256,
		backend, storage_key, key_id, protected, redacted, redaction_count,
		ref_count, expires_at, created_at, last_accessed_at
		FROM blobs
		WHERE deleted_at IS NULL AND protected = 0
		ORDER BY last_accessed_at ASC, created_at ASC, id ASC`
	out, err := queryBlobMetaRows(ctx, m.st.DB(), q)
	return total.Int64, out, err
}

func (m *sqlBlobMetaStore) DeleteBlobByID(ctx context.Context, blobID string) error {
	unlock := m.lockSQLite()
	defer unlock()
	d := m.st.Dialect()
	tx, err := m.st.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, d.Rebind(`DELETE FROM session_blobs WHERE blob_id = ?`), blobID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, d.Rebind(`DELETE FROM blobs WHERE id = ?`), blobID); err != nil {
		return err
	}
	return tx.Commit()
}

func (m *sqlBlobMetaStore) ListBlobsNeedingRotation(ctx context.Context, targetKeyID string, limit int) ([]BlobMeta, error) {
	d := m.st.Dialect()
	q := d.Rebind(`SELECT
		id, owner_id, origin_session_id, filename, content_type, size_bytes, sha256,
		backend, storage_key, key_id, protected, redacted, redaction_count,
		ref_count, expires_at, created_at, last_accessed_at
		FROM blobs
		WHERE deleted_at IS NULL AND key_id != '' AND key_id != ?
		ORDER BY id ASC LIMIT ?`)
	return queryBlobMetaRows(ctx, m.st.DB(), q, targetKeyID, limit)
}

type sqlQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func queryStringColumn(ctx context.Context, q sqlQuerier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func queryBlobMetaRows(ctx context.Context, q sqlQuerier, query string, args ...any) ([]BlobMeta, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BlobMeta
	for rows.Next() {
		bm, err := scanSQLBlobMeta(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, bm)
	}
	return out, rows.Err()
}

func (m *sqlBlobMetaStore) UpdateKeyID(ctx context.Context, blobID, oldKeyID, newKeyID string) error {
	unlock := m.lockSQLite()
	defer unlock()
	q := m.st.Dialect().Rebind(`UPDATE blobs SET key_id = ? WHERE id = ? AND key_id = ?`)
	_, err := m.st.DB().ExecContext(ctx, q, newKeyID, blobID, oldKeyID)
	return err
}

type sqlScanner interface {
	Scan(dest ...any) error
}

func scanSQLBlobMeta(sc sqlScanner) (BlobMeta, error) {
	var (
		meta                BlobMeta
		protI, redI         int
		expS                sql.NullString
		createdS, accessedS string
	)
	if err := sc.Scan(
		&meta.ID, &meta.OwnerID, &meta.OriginSessionID, &meta.Filename, &meta.ContentType,
		&meta.SizeBytes, &meta.SHA256, &meta.Backend, &meta.StorageKey, &meta.KeyID,
		&protI, &redI, &meta.RedactionCount, &meta.RefCount, &expS, &createdS, &accessedS,
	); err != nil {
		return BlobMeta{}, err
	}
	meta.Protected = protI != 0
	meta.Redacted = redI != 0
	meta.CreatedAt = parseTS(createdS)
	meta.LastAccessedAt = parseTS(accessedS)
	if expS.Valid && expS.String != "" {
		t := parseTS(expS.String)
		meta.ExpiresAt = &t
	}
	return meta, nil
}

// ---- Standalone in-memory blobMetaStore ----

type memSessionLink struct {
	ownerID   string
	sessionID string
	blobID    string
	turnSeq   int64
	createdAt time.Time
}

type memBlobMetaStore struct {
	mu    sync.RWMutex
	blobs map[string]BlobMeta
	links map[string]map[string]memSessionLink // sessionID -> blobID -> link
}

func newMemBlobMetaStore() *memBlobMetaStore {
	return &memBlobMetaStore{
		blobs: make(map[string]BlobMeta),
		links: make(map[string]map[string]memSessionLink),
	}
}

func (m *memBlobMetaStore) PutBlob(_ context.Context, meta BlobMeta, sessionID string, turnSeq int64, _ []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.blobs[meta.ID]; exists {
		return spi.ErrConflict
	}
	meta.RefCount = 1
	m.blobs[meta.ID] = cloneBlobMeta(meta)
	if m.links[sessionID] == nil {
		m.links[sessionID] = make(map[string]memSessionLink)
	}
	m.links[sessionID][meta.ID] = memSessionLink{
		ownerID:   meta.OwnerID,
		sessionID: sessionID,
		blobID:    meta.ID,
		turnSeq:   turnSeq,
		createdAt: meta.CreatedAt,
	}
	return nil
}

func (m *memBlobMetaStore) GetBlob(_ context.Context, ownerID, blobID string) (BlobMeta, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	bm, ok := m.blobs[blobID]
	if !ok || bm.OwnerID != ownerID {
		return BlobMeta{}, spi.ErrNotFound
	}
	return cloneBlobMeta(bm), nil
}

func (m *memBlobMetaStore) TouchAccess(_ context.Context, ownerID, blobID string, accessedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	bm, ok := m.blobs[blobID]
	if !ok || bm.OwnerID != ownerID {
		return spi.ErrNotFound
	}
	bm.LastAccessedAt = accessedAt
	m.blobs[blobID] = bm
	return nil
}

func (m *memBlobMetaStore) AttachSession(_ context.Context, ownerID, sessionID, blobID string, turnSeq int64, linkedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	bm, ok := m.blobs[blobID]
	if !ok || bm.OwnerID != ownerID {
		return spi.ErrNotFound
	}
	if m.links[sessionID] == nil {
		m.links[sessionID] = make(map[string]memSessionLink)
	}
	if _, exists := m.links[sessionID][blobID]; !exists {
		m.links[sessionID][blobID] = memSessionLink{
			ownerID:   ownerID,
			sessionID: sessionID,
			blobID:    blobID,
			turnSeq:   turnSeq,
			createdAt: linkedAt,
		}
		bm.RefCount = m.countRefsLocked(blobID)
		m.blobs[blobID] = bm
	}
	return nil
}

func (m *memBlobMetaStore) countRefsLocked(blobID string) int {
	cnt := 0
	for _, sLinks := range m.links {
		if _, ok := sLinks[blobID]; ok {
			cnt++
		}
	}
	return cnt
}

func (m *memBlobMetaStore) ListSessionBlobsOrdered(_ context.Context, ownerID, sessionID string, now time.Time) ([]BlobMeta, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sLinks := m.links[sessionID]
	out := make([]BlobMeta, 0, len(sLinks))
	for bid, lnk := range sLinks {
		if lnk.ownerID != ownerID {
			continue
		}
		bm, ok := m.blobs[bid]
		if !ok || bm.OwnerID != ownerID {
			continue
		}
		if bm.ExpiresAt != nil && !bm.ExpiresAt.After(now) {
			continue
		}
		cp := cloneBlobMeta(bm)
		cp.TurnSeq = lnk.turnSeq
		cp.CreatedAt = lnk.createdAt
		out = append(out, cp)
	}

	slices.SortFunc(out, func(a, b BlobMeta) int {
		if a.TurnSeq != b.TurnSeq {
			if a.TurnSeq < b.TurnSeq {
				return -1
			}
			return 1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func (m *memBlobMetaStore) CascadeDetachSession(_ context.Context, ownerID, sessionID string) ([]BlobMeta, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sLinks := m.links[sessionID]
	var blobIDs []string
	for bid, lnk := range sLinks {
		if lnk.ownerID == ownerID {
			blobIDs = append(blobIDs, bid)
		}
	}
	slices.Sort(blobIDs)
	for _, bid := range blobIDs {
		delete(sLinks, bid)
	}
	if len(sLinks) == 0 {
		delete(m.links, sessionID)
	}

	var reclaimed []BlobMeta
	var protected []string
	for _, bid := range blobIDs {
		rem := m.countRefsLocked(bid)
		if rem > 0 {
			if bm, ok := m.blobs[bid]; ok {
				bm.RefCount = rem
				m.blobs[bid] = bm
			}
			protected = append(protected, bid)
			continue
		}
		if bm, ok := m.blobs[bid]; ok {
			reclaimed = append(reclaimed, cloneBlobMeta(bm))
			delete(m.blobs, bid)
		}
	}
	return reclaimed, protected, nil
}

func (m *memBlobMetaStore) DeleteExpired(_ context.Context, now time.Time) ([]BlobMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var expired []BlobMeta
	for _, bm := range m.blobs {
		if !bm.Protected && bm.ExpiresAt != nil && !bm.ExpiresAt.After(now) {
			expired = append(expired, cloneBlobMeta(bm))
		}
	}
	slices.SortFunc(expired, func(a, b BlobMeta) int {
		if a.ExpiresAt.Before(*b.ExpiresAt) {
			return -1
		}
		if a.ExpiresAt.After(*b.ExpiresAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	for _, bm := range expired {
		delete(m.blobs, bm.ID)
		for _, sLinks := range m.links {
			delete(sLinks, bm.ID)
		}
	}
	return expired, nil
}

func (m *memBlobMetaStore) ListLRUCandidates(_ context.Context) (int64, []BlobMeta, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var total int64
	var out []BlobMeta
	for _, bm := range m.blobs {
		total += bm.SizeBytes
		if !bm.Protected {
			out = append(out, cloneBlobMeta(bm))
		}
	}
	slices.SortFunc(out, func(a, b BlobMeta) int {
		if a.LastAccessedAt.Before(b.LastAccessedAt) {
			return -1
		}
		if a.LastAccessedAt.After(b.LastAccessedAt) {
			return 1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return total, out, nil
}

func (m *memBlobMetaStore) DeleteBlobByID(_ context.Context, blobID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.blobs, blobID)
	for _, sLinks := range m.links {
		delete(sLinks, blobID)
	}
	return nil
}

func (m *memBlobMetaStore) ListBlobsNeedingRotation(_ context.Context, targetKeyID string, limit int) ([]BlobMeta, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []BlobMeta
	for _, bm := range m.blobs {
		if bm.KeyID != "" && bm.KeyID != targetKeyID {
			out = append(out, cloneBlobMeta(bm))
		}
	}
	slices.SortFunc(out, func(a, b BlobMeta) int {
		return strings.Compare(a.ID, b.ID)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memBlobMetaStore) UpdateKeyID(_ context.Context, blobID, oldKeyID, newKeyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if bm, ok := m.blobs[blobID]; ok && bm.KeyID == oldKeyID {
		bm.KeyID = newKeyID
		m.blobs[blobID] = bm
	}
	return nil
}

func cloneBlobMeta(m BlobMeta) BlobMeta {
	cp := m
	if m.ExpiresAt != nil {
		t := *m.ExpiresAt
		cp.ExpiresAt = &t
	}
	return cp
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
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
	return time.Time{}
}
