package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/telemetry"
)

// Sentinel errors returned by audit sinks.
var (
	ErrAuditQueueFull    = errors.New("audit: async queue full, event dropped")
	ErrSinkClosed        = errors.New("audit: sink is closed")
	ErrSymlinkNotAllowed = errors.New("audit: symlink path is forbidden")
)

// DefaultFileMaxBytes is the default per-file rotation size threshold (64 MiB).
const DefaultFileMaxBytes int64 = 64 * 1024 * 1024

// DefaultAsyncQueueSize is the default bounded buffer size for non-high-risk events.
const DefaultAsyncQueueSize = 1024

// Sink is the Layer 0 audit logging SPI.
// When highRisk is true and FailClosed is enabled, Record writes synchronously
// and returns any I/O failure so the caller blocks the high-risk action.
type Sink interface {
	Record(ctx context.Context, ev Event, highRisk bool) error
	Close() error
}

// MemSink is a thread-safe in-memory hash-chained Sink for Wave 1 tests and stubs.
type MemSink struct {
	mu              sync.Mutex
	closed          bool
	seq             uint64
	prevHash        string
	events          []Event
	clock           func() time.Time
	maxSummaryRunes int
}

// NewMemSink creates an empty MemSink initialized at GenesisHash.
func NewMemSink() *MemSink {
	return &MemSink{
		prevHash:        GenesisHash,
		clock:           func() time.Time { return time.Now().UTC() },
		maxSummaryRunes: DefaultMaxSummaryRunes,
	}
}

// Record sanitizes, hash-chains, and stores ev in memory.
func (m *MemSink) Record(ctx context.Context, ev Event, _ bool) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrSinkClosed
	}
	sanitized := SanitizeEvent(ev, m.maxSummaryRunes)
	sanitized.Seq = m.seq + 1
	if sanitized.TS == "" {
		sanitized.TS = m.clock().UTC().Format(time.RFC3339Nano)
	}
	sanitized.PrevHash = m.prevHash
	hash, err := ComputeEntryHash(sanitized)
	if err != nil {
		return err
	}
	sanitized.EntryHash = hash
	m.seq = sanitized.Seq
	m.prevHash = hash
	m.events = append(m.events, sanitized)
	return nil
}

// Events returns a copy of all recorded audit events.
func (m *MemSink) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Event, len(m.events))
	copy(out, m.events)
	return out
}

// Close marks MemSink closed.
func (m *MemSink) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

// FileSinkConfig configures a tamper-proof hash-chained JSONL FileSink.
type FileSinkConfig struct {
	Dir             string
	Prefix          string                // default "audit"
	MaxFileBytes    int64                 // default 64 MiB
	AsyncQueueSize  int                   // default 1024
	FailClosed      bool                  // highRisk=true sync write + fsync; returns error on failure
	DroppedMetric   *telemetry.CounterVec // optional gag_audit_events_dropped_total counter
	Clock           func() time.Time      // optional UTC clock override
	MaxSummaryRunes int                   // default 512
	// WriteHook, if non-nil, is invoked under the write lock before writing each entry
	// (intended for fault-injection and backpressure tests).
	WriteHook func(path string, line []byte) error
}

// FileSink persists tamper-proof SHA-256 hash-chained JSONL audit logs with
// 0600 non-symlink enforcement, UTC daily + max-bytes rotation preserving
// cross-file prev_hash anchors, sync fail-closed high-risk writes, and a
// bounded async queue with explicit drop accounting for normal events.
type FileSink struct {
	cfg FileSinkConfig

	enqueueMu sync.RWMutex
	closed    bool
	asyncCh   chan Event
	doneCh    chan struct{}

	writeMu     sync.Mutex
	file        *os.File
	currentPath string
	currentDate string
	currentSize int64
	fileIndex   int
	currentSeq  uint64
	prevHash    string
	files       []string

	dropped atomic.Uint64
}

// NewFileSink validates the target directory (rejecting symlinks) and starts the async writer.
func NewFileSink(cfg FileSinkConfig) (*FileSink, error) {
	dir := strings.TrimSpace(cfg.Dir)
	if dir == "" {
		return nil, errors.New("audit: Dir is required")
	}
	if cfg.Prefix == "" {
		cfg.Prefix = "audit"
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = DefaultFileMaxBytes
	}
	if cfg.AsyncQueueSize <= 0 {
		cfg.AsyncQueueSize = DefaultAsyncQueueSize
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	if cfg.MaxSummaryRunes <= 0 {
		cfg.MaxSummaryRunes = DefaultMaxSummaryRunes
	}

	if err := ensureSecureDir(dir); err != nil {
		return nil, err
	}

	s := &FileSink{
		cfg:      cfg,
		asyncCh:  make(chan Event, cfg.AsyncQueueSize),
		doneCh:   make(chan struct{}),
		prevHash: GenesisHash,
	}
	go s.asyncLoop()
	return s, nil
}

func ensureSecureDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: directory %q", ErrSymlinkNotAllowed, dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("audit: %q is not a directory", dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("audit: create dir %q: %w", dir, err)
	}
	// Re-check after creation in case of symlink race.
	fi, err = os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: directory %q", ErrSymlinkNotAllowed, dir)
	}
	return nil
}

// Record persists ev.
// When highRisk is true, the event is written synchronously (and fsynced when FailClosed is true).
// When highRisk is false, the event is enqueued non-blockingly into the bounded async queue;
// if full, DroppedCount and DroppedMetric (gag_audit_events_dropped_total) are incremented and
// ErrAuditQueueFull is returned without blocking the caller.
func (s *FileSink) Record(ctx context.Context, ev Event, highRisk bool) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	sanitized := SanitizeEvent(ev, s.cfg.MaxSummaryRunes)

	if highRisk {
		s.enqueueMu.RLock()
		closed := s.closed
		s.enqueueMu.RUnlock()
		if closed {
			return ErrSinkClosed
		}
		err := s.writeSync(sanitized, s.cfg.FailClosed)
		if err != nil && s.cfg.FailClosed {
			return err
		}
		return err
	}

	s.enqueueMu.RLock()
	defer s.enqueueMu.RUnlock()
	if s.closed {
		return ErrSinkClosed
	}
	select {
	case s.asyncCh <- sanitized:
		return nil
	default:
		s.dropped.Add(1)
		if s.cfg.DroppedMetric != nil {
			s.cfg.DroppedMetric.Inc()
		}
		return ErrAuditQueueFull
	}
}

func (s *FileSink) asyncLoop() {
	defer close(s.doneCh)
	for ev := range s.asyncCh {
		if err := s.writeSync(ev, false); err != nil {
			s.dropped.Add(1)
			if s.cfg.DroppedMetric != nil {
				s.cfg.DroppedMetric.Inc()
			}
		}
	}
}

func (s *FileSink) writeSync(ev Event, doSync bool) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	now := s.cfg.Clock().UTC()
	nextSeq := s.currentSeq + 1
	ev.Seq = nextSeq
	if ev.TS == "" {
		ev.TS = now.Format(time.RFC3339Nano)
	}
	ev.PrevHash = s.prevHash
	hash, err := ComputeEntryHash(ev)
	if err != nil {
		return err
	}
	ev.EntryHash = hash

	raw, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("audit: marshal event: %w", err)
	}
	line := append(raw, '\n')

	dateStr := now.Format("2006-01-02")
	needRotate := s.file == nil ||
		dateStr != s.currentDate ||
		(s.cfg.MaxFileBytes > 0 && s.currentSize > 0 && s.currentSize+int64(len(line)) > s.cfg.MaxFileBytes)

	if needRotate {
		if err := s.rotateLocked(dateStr); err != nil {
			return err
		}
	}

	if s.cfg.WriteHook != nil {
		if err := s.cfg.WriteHook(s.currentPath, line); err != nil {
			return err
		}
	}

	if _, err := s.file.Write(line); err != nil {
		return fmt.Errorf("audit: write %q: %w", s.currentPath, err)
	}
	if doSync {
		if err := s.file.Sync(); err != nil {
			return fmt.Errorf("audit: sync %q: %w", s.currentPath, err)
		}
	}

	// Commit chain state ONLY after write (and optional fsync) succeeds.
	s.currentSeq = nextSeq
	s.prevHash = hash
	s.currentSize += int64(len(line))
	return nil
}

func (s *FileSink) rotateLocked(dateStr string) error {
	if s.file != nil {
		_ = s.file.Sync()
		_ = s.file.Close()
		s.file = nil
	}

	if dateStr != s.currentDate {
		s.currentDate = dateStr
		s.fileIndex = 0
	}

	var path string
	for {
		s.fileIndex++
		candidate := filepath.Join(s.cfg.Dir, fmt.Sprintf("%s-%s-%04d.jsonl", s.cfg.Prefix, dateStr, s.fileIndex))
		if fi, err := os.Lstat(candidate); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: %q", ErrSymlinkNotAllowed, candidate)
			}
			continue
		}
		path = candidate
		break
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL|openNoFollowFlag(), 0o600)
	if err != nil {
		return fmt.Errorf("audit: open %q: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("audit: chmod 0600 %q: %w", path, err)
	}

	s.file = f
	s.currentPath = path
	s.currentSize = 0
	s.files = append(s.files, path)
	return nil
}

// Files returns an ordered copy of all rotated JSONL file paths created by this FileSink.
func (s *FileSink) Files() []string {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return slices.Clone(s.files)
}

// DroppedCount returns the total number of non-high-risk events dropped due to
// async queue overflow or async write failure.
func (s *FileSink) DroppedCount() uint64 {
	return s.dropped.Load()
}

// Close flushes all accepted async events, syncs the active file, and stops the worker.
func (s *FileSink) Close() error {
	s.enqueueMu.Lock()
	if s.closed {
		s.enqueueMu.Unlock()
		return nil
	}
	s.closed = true
	close(s.asyncCh)
	s.enqueueMu.Unlock()

	<-s.doneCh

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.file != nil {
		syncErr := s.file.Sync()
		closeErr := s.file.Close()
		s.file = nil
		if syncErr != nil {
			return syncErr
		}
		return closeErr
	}
	return nil
}
