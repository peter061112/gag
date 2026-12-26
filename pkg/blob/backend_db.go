package blob

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/store"
)

// EncryptedDBBackend stores AEAD-sealed blob envelopes inside the SQL blobs table.
// Encryption is mandatory: BlobStore seals payloads via KeyRing before calling Put.
type EncryptedDBBackend struct {
	db      *sql.DB
	dialect store.Dialect
	mu      sync.Mutex
}

// NewEncryptedDBBackend constructs an encrypted-db payload backend backed by db.
func NewEncryptedDBBackend(db *sql.DB, dialect store.Dialect) (*EncryptedDBBackend, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: sql.DB is required for encrypted-db backend", spi.ErrInvalidArgument)
	}
	if !dialect.Valid() {
		return nil, fmt.Errorf("%w: unsupported dialect %q", spi.ErrInvalidArgument, dialect)
	}
	return &EncryptedDBBackend{
		db:      db,
		dialect: dialect,
	}, nil
}

// Kind returns BackendEncryptedDB ("encrypted-db").
func (b *EncryptedDBBackend) Kind() BackendKind { return BackendEncryptedDB }

// Put updates the data column of an existing blobs row (or stores ciphertext keyed by blob id).
func (b *EncryptedDBBackend) Put(ctx context.Context, key string, data []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateStorageKey(key); err != nil {
		return err
	}
	if b.dialect == store.DialectSQLite {
		b.mu.Lock()
		defer b.mu.Unlock()
	}

	q := b.dialect.Rebind(`UPDATE blobs SET data = ? WHERE id = ?`)
	_, err := b.db.ExecContext(ctx, q, data, key)
	if err != nil {
		return fmt.Errorf("blob: encrypted-db put: %w", err)
	}
	return nil
}

// Get fetches the AEAD-sealed blob payload bytes from the SQL blobs table.
func (b *EncryptedDBBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateStorageKey(key); err != nil {
		return nil, err
	}

	q := b.dialect.Rebind(`SELECT data FROM blobs WHERE id = ? AND deleted_at IS NULL`)
	var raw []byte
	err := b.db.QueryRowContext(ctx, q, key).Scan(&raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, spi.ErrNotFound
		}
		return nil, fmt.Errorf("blob: encrypted-db get: %w", err)
	}
	if len(raw) == 0 {
		return nil, spi.ErrNotFound
	}
	return raw, nil
}

// Delete clears the encrypted data column for key.
func (b *EncryptedDBBackend) Delete(ctx context.Context, key string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateStorageKey(key); err != nil {
		return err
	}
	if b.dialect == store.DialectSQLite {
		b.mu.Lock()
		defer b.mu.Unlock()
	}

	q := b.dialect.Rebind(`UPDATE blobs SET data = NULL WHERE id = ?`)
	_, err := b.db.ExecContext(ctx, q, key)
	if err != nil {
		return fmt.Errorf("blob: encrypted-db delete: %w", err)
	}
	return nil
}
