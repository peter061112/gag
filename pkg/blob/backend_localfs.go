package blob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

// Backend is the pluggable raw-byte persistence backend for BlobStore.
type Backend interface {
	Kind() BackendKind
	Put(ctx context.Context, key string, data []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
	Delete(ctx context.Context, key string) error
}

// LocalFSBackend stores blobs in sharded 0700 directories as 0600 files using
// same-directory .tmp + fsync + atomic rename writes.
type LocalFSBackend struct {
	root string
}

// NewLocalFSBackend initializes a local-fs blob directory enforcing 0700 permissions.
func NewLocalFSBackend(rootDir string) (*LocalFSBackend, error) {
	trimmed := strings.TrimSpace(rootDir)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: local-fs rootDir is required", spi.ErrInvalidArgument)
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("blob: resolve local-fs root: %w", err)
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("blob: create local-fs root: %w", err)
	}
	if err := os.Chmod(abs, 0o700); err != nil {
		return nil, fmt.Errorf("blob: chmod 0700 local-fs root: %w", err)
	}
	return &LocalFSBackend{root: abs}, nil
}

// Kind returns BackendLocalFS ("local-fs").
func (b *LocalFSBackend) Kind() BackendKind { return BackendLocalFS }

// Root returns the absolute root directory path.
func (b *LocalFSBackend) Root() string { return b.root }

// ResolvePath returns the sharded on-disk path for key after validating against path traversal.
func (b *LocalFSBackend) ResolvePath(key string) (string, error) {
	if err := validateStorageKey(key); err != nil {
		return "", err
	}
	s1 := "00"
	s2 := "00"
	if len(key) >= 2 {
		s1 = key[:2]
	}
	if len(key) >= 4 {
		s2 = key[2:4]
	}
	full := filepath.Join(b.root, s1, s2, key)
	rel, err := filepath.Rel(b.root, full)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", fmt.Errorf("%w: storage key escapes root", spi.ErrInvalidArgument)
	}
	return full, nil
}

// Put writes data atomically via same-directory .tmp + fsync + rename with
// strict 0700 directory and 0600 file permissions.
func (b *LocalFSBackend) Put(ctx context.Context, key string, data []byte) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	dst, err := b.ResolvePath(key)
	if err != nil {
		return err
	}

	// Ensure both shard levels exist with strict 0700 permissions.
	shard2 := filepath.Dir(dst)
	shard1 := filepath.Dir(shard2)
	for _, d := range []string{shard1, shard2} {
		if err := ensureDir0700(d); err != nil {
			return err
		}
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpPath := filepath.Join(shard2, "."+key+"."+hex.EncodeToString(rnd[:])+".tmp")

	if err := writeTempAndSync(tmpPath, data); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("blob: atomic rename: %w", err)
	}
	// Best-effort directory fsync for crash durability.
	if df, derr := os.Open(shard2); derr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

func ensureDir0700(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("blob: create shard dir: %w", err)
	}
	return os.Chmod(dir, 0o700)
}

func writeTempAndSync(tmpPath string, data []byte) error {
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("blob: create temp file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if len(data) > 0 {
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Get reads the raw stored bytes for key, returning spi.ErrNotFound if absent.
func (b *LocalFSBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	dst, err := b.ResolvePath(key)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, spi.ErrNotFound
		}
		return nil, fmt.Errorf("blob: read local-fs payload: %w", err)
	}
	return data, nil
}

// Delete removes the stored blob file (idempotent if already absent).
func (b *LocalFSBackend) Delete(ctx context.Context, key string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	dst, err := b.ResolvePath(key)
	if err != nil {
		return err
	}
	if err := os.Remove(dst); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("blob: remove local-fs payload: %w", err)
	}
	return nil
}

func validateStorageKey(key string) error {
	if key == "" || len(key) > 128 {
		return fmt.Errorf("%w: invalid storage key length", spi.ErrInvalidArgument)
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return fmt.Errorf("%w: storage key contains forbidden character %q", spi.ErrInvalidArgument, c)
		}
	}
	return nil
}
