package channel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// LeaseHandle identifies a held single-instance mutex or distributed fencing lease.
type LeaseHandle struct {
	Key        string    `json:"key"`
	Owner      string    `json:"owner"`
	FenceToken uint64    `json:"fence_token"`
	AcquiredAt time.Time `json:"acquired_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	LockPath   string    `json:"lock_path,omitempty"`
}

// LeaseLocker defines the pluggable single-instance / distributed cron mutex contract
// supporting non-blocking acquisition, TTL heartbeat renewal, and monotonic fencing tokens.
type LeaseLocker interface {
	TryAcquire(ctx context.Context, key, owner string, ttl time.Duration) (LeaseHandle, error)
	Renew(ctx context.Context, handle LeaseHandle, ttl time.Duration) (LeaseHandle, error)
	Release(ctx context.Context, handle LeaseHandle) error
}

type flockMeta struct {
	Key        string    `json:"key"`
	Owner      string    `json:"owner"`
	PID        int       `json:"pid"`
	FenceToken uint64    `json:"fence_token"`
	AcquiredAt time.Time `json:"acquired_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type heldFlock struct {
	file   *os.File
	handle LeaseHandle
}

// FlockLocker provides single-host cron mutual exclusion using OS kernel flock(2) with
// atomic metadata recording. If the holder crashes, the kernel automatically releases the lock.
type FlockLocker struct {
	dir   string
	clock func() time.Time
	seq   atomic.Uint64

	mu   sync.Mutex
	held map[string]*heldFlock
}

// NewFlockLocker creates a FlockLocker storing lock files inside dir (0700).
func NewFlockLocker(dir string, clock func() time.Time) (*FlockLocker, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("channel: flock dir is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("channel: mkdir flock dir: %w", err)
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &FlockLocker{
		dir:   dir,
		clock: clock,
		held:  make(map[string]*heldFlock),
	}, nil
}

func sanitizeLockKey(key string) string {
	var b strings.Builder
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "default"
	}
	return b.String()
}

// TryAcquire acquires a non-blocking exclusive flock on key. Returns ErrLeaseHeld immediately
// if another instance or goroutine currently holds the lock.
func (l *FlockLocker) TryAcquire(ctx context.Context, key, owner string, ttl time.Duration) (LeaseHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return LeaseHandle{}, ctx.Err()
	}
	key = strings.TrimSpace(key)
	owner = strings.TrimSpace(owner)
	if key == "" || owner == "" {
		return LeaseHandle{}, errors.New("channel: lease key and owner are required")
	}
	if ttl <= 0 {
		ttl = time.Minute
	}

	lockPath := filepath.Join(l.dir, sanitizeLockKey(key)+".lock")
	if fi, err := os.Lstat(lockPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return LeaseHandle{}, fmt.Errorf("%w: %q", ErrSymlinkNotAllowed, lockPath)
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return LeaseHandle{}, fmt.Errorf("channel: open lock file %q: %w", lockPath, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return LeaseHandle{}, fmt.Errorf("channel: chmod lock file: %w", err)
	}

	if err := tryLockFileExclusive(f); err != nil {
		_ = f.Close()
		if isFlockBusyErr(err) {
			return LeaseHandle{}, fmt.Errorf("%w: flock busy for %q", ErrLeaseHeld, key)
		}
		return LeaseHandle{}, fmt.Errorf("channel: flock failed: %w", err)
	}

	now := l.clock().UTC()
	handle := LeaseHandle{
		Key:        key,
		Owner:      owner,
		FenceToken: l.seq.Add(1),
		AcquiredAt: now,
		ExpiresAt:  now.Add(ttl),
		LockPath:   lockPath,
	}

	if err := writeLockMeta(f, handle); err != nil {
		_ = unlockFile(f)
		_ = f.Close()
		return LeaseHandle{}, err
	}

	l.mu.Lock()
	l.held[lockHandleID(handle)] = &heldFlock{file: f, handle: handle}
	l.mu.Unlock()
	return handle, nil
}

// Renew extends the metadata expiration timestamp for an active flock lease.
func (l *FlockLocker) Renew(ctx context.Context, handle LeaseHandle, ttl time.Duration) (LeaseHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return LeaseHandle{}, ctx.Err()
	}
	if ttl <= 0 {
		ttl = time.Minute
	}

	l.mu.Lock()
	hf, ok := l.held[lockHandleID(handle)]
	if !ok {
		l.mu.Unlock()
		return LeaseHandle{}, ErrLeaseLost
	}
	now := l.clock().UTC()
	hf.handle.ExpiresAt = now.Add(ttl)
	updated := hf.handle
	err := writeLockMeta(hf.file, updated)
	l.mu.Unlock()
	if err != nil {
		return LeaseHandle{}, err
	}
	return updated, nil
}

// Release unlocks and closes the held flock descriptor.
func (l *FlockLocker) Release(ctx context.Context, handle LeaseHandle) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	l.mu.Lock()
	id := lockHandleID(handle)
	hf, ok := l.held[id]
	if ok {
		delete(l.held, id)
	}
	l.mu.Unlock()
	if !ok {
		return nil
	}
	unlockErr := unlockFile(hf.file)
	closeErr := hf.file.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}

func lockHandleID(h LeaseHandle) string {
	return fmt.Sprintf("%s|%s|%d", h.Key, h.Owner, h.FenceToken)
}

func writeLockMeta(f *os.File, handle LeaseHandle) error {
	meta := flockMeta{
		Key:        handle.Key,
		Owner:      handle.Owner,
		PID:        os.Getpid(),
		FenceToken: handle.FenceToken,
		AcquiredAt: handle.AcquiredAt,
		ExpiresAt:  handle.ExpiresAt,
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		return err
	}
	return f.Sync()
}

// MemLeaseLocker is a thread-safe in-memory distributed LeaseLocker supporting TTL expiry,
// heartbeat renewal, and monotonic fencing tokens for multi-replica scheduling and tests.
type MemLeaseLocker struct {
	clock func() time.Time

	mu        sync.Mutex
	nextFence uint64
	leases    map[string]LeaseHandle
}

// NewMemLeaseLocker creates a MemLeaseLocker with an optional injectable UTC clock.
func NewMemLeaseLocker(clock func() time.Time) *MemLeaseLocker {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &MemLeaseLocker{
		clock:  clock,
		leases: make(map[string]LeaseHandle),
	}
}

// TryAcquire atomically acquires a TTL lease on key unless held by an unexpired lease.
func (m *MemLeaseLocker) TryAcquire(ctx context.Context, key, owner string, ttl time.Duration) (LeaseHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return LeaseHandle{}, ctx.Err()
	}
	key = strings.TrimSpace(key)
	owner = strings.TrimSpace(owner)
	if key == "" || owner == "" {
		return LeaseHandle{}, errors.New("channel: lease key and owner are required")
	}
	if ttl <= 0 {
		ttl = time.Minute
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.clock().UTC()
	if cur, ok := m.leases[key]; ok && now.Before(cur.ExpiresAt) {
		return LeaseHandle{}, fmt.Errorf("%w: held by %q until %s", ErrLeaseHeld, cur.Owner, cur.ExpiresAt.Format(time.RFC3339))
	}

	m.nextFence++
	h := LeaseHandle{
		Key:        key,
		Owner:      owner,
		FenceToken: m.nextFence,
		AcquiredAt: now,
		ExpiresAt:  now.Add(ttl),
	}
	m.leases[key] = h
	return h, nil
}

// Renew extends an unexpired lease only if owner and FenceToken match exactly.
func (m *MemLeaseLocker) Renew(ctx context.Context, handle LeaseHandle, ttl time.Duration) (LeaseHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return LeaseHandle{}, ctx.Err()
	}
	if ttl <= 0 {
		ttl = time.Minute
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.clock().UTC()
	cur, ok := m.leases[handle.Key]
	if !ok || !now.Before(cur.ExpiresAt) {
		delete(m.leases, handle.Key)
		return LeaseHandle{}, ErrLeaseLost
	}
	if cur.FenceToken != handle.FenceToken || cur.Owner != handle.Owner {
		return LeaseHandle{}, ErrLeaseLost
	}
	cur.ExpiresAt = now.Add(ttl)
	m.leases[handle.Key] = cur
	return cur, nil
}

// Release frees the lease if held by handle; returns ErrLeaseLost if another fence owns it.
func (m *MemLeaseLocker) Release(ctx context.Context, handle LeaseHandle) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.clock().UTC()
	cur, ok := m.leases[handle.Key]
	if !ok {
		return nil
	}
	if !now.Before(cur.ExpiresAt) {
		delete(m.leases, handle.Key)
		return nil
	}
	if cur.FenceToken != handle.FenceToken || cur.Owner != handle.Owner {
		return ErrLeaseLost
	}
	delete(m.leases, handle.Key)
	return nil
}
