package channel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/security/redactor"
)

// OutboxEntry records a durable outbound delivery task and its retry history.
type OutboxEntry struct {
	ID             string          `json:"id"`
	Message        OutboundMessage `json:"message"`
	Attempts       int             `json:"attempts"`
	Retries        int             `json:"retries"`
	MaxRetries     int             `json:"max_retries"`
	BackoffDelays  []time.Duration `json:"backoff_delays,omitempty"`
	LastError      string          `json:"last_error,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
	DeadLetteredAt *time.Time      `json:"dead_lettered_at,omitempty"`
}

// OutboxConfig configures the reliable outbox delivery engine and persistent DLQ.
type OutboxConfig struct {
	StorePath   string // optional atomic 0600 JSON persistence file for pending + DLQ state
	MaxRetries  int    // default 5
	BaseBackoff time.Duration
	MaxBackoff  time.Duration
	JitterFrac  float64 // 0..0.5 jitter fraction; default 0.15
	Sender      OutboundSender
	Redactor    *redactor.Redactor
	Clock       func() time.Time
	Sleep       func(ctx context.Context, d time.Duration) error
	OnDeadLetter func(entry OutboxEntry)
}

type outboxSnapshot struct {
	Pending []OutboxEntry `json:"pending"`
	DLQ     []OutboxEntry `json:"dlq"`
}

// Outbox guarantees durable at-least-once outbound delivery with exponential backoff
// (up to MaxRetries=5) and persistent Dead-Letter Queue (DLQ) fallback on exhaustion.
type Outbox struct {
	cfg      OutboxConfig
	redactor *redactor.Redactor
	seq      atomic.Uint64

	mu      sync.Mutex
	pending map[string]OutboxEntry
	dlq     []OutboxEntry
}

// NewOutbox constructs an Outbox and restores any persisted pending/DLQ state from StorePath.
func NewOutbox(cfg OutboxConfig) (*Outbox, error) {
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = DefaultOutboxMaxRetries
	}
	if cfg.BaseBackoff <= 0 {
		cfg.BaseBackoff = DefaultOutboxBaseBackoff
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = DefaultOutboxMaxBackoff
	}
	if cfg.JitterFrac < 0 {
		cfg.JitterFrac = 0
	}
	if cfg.JitterFrac == 0 {
		cfg.JitterFrac = 0.15
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleepWithContext
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}

	o := &Outbox{
		cfg:      cfg,
		redactor: red,
		pending:  make(map[string]OutboxEntry),
	}

	if cfg.StorePath != "" {
		if err := o.loadFromDisk(); err != nil {
			return nil, err
		}
	}
	return o, nil
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// EnqueueAndDeliver persists msg in the outbox and delivers it with bounded exponential backoff
// retries (default 5 retries). If retries are exhausted or a permanent security error occurs,
// the entry is atomically moved to the persistent DLQ.
func (o *Outbox) EnqueueAndDeliver(ctx context.Context, msg OutboundMessage) (OutboxEntry, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := o.cfg.Clock().UTC()
	if msg.ID == "" {
		msg.ID = fmt.Sprintf("obx-%d-%d", now.UnixNano(), o.seq.Add(1))
	}
	if msg.CreatedAt.IsZero() {
		msg.CreatedAt = now
	}
	msg = o.scrubMessage(msg)

	entry := OutboxEntry{
		ID:         msg.ID,
		Message:    msg,
		MaxRetries: o.cfg.MaxRetries,
		CreatedAt:  now,
		UpdatedAt:  now,
	}

	o.mu.Lock()
	o.pending[entry.ID] = entry
	persistErr := o.persistLocked()
	o.mu.Unlock()
	if persistErr != nil {
		return entry, persistErr
	}

	return o.deliverEntry(ctx, entry)
}

func (o *Outbox) deliverEntry(ctx context.Context, entry OutboxEntry) (OutboxEntry, error) {
	if o.cfg.Sender == nil {
		err := errors.New("channel: outbox sender not configured")
		return o.moveToDLQ(entry, err), err
	}

	for {
		entry.Attempts++
		entry.UpdatedAt = o.cfg.Clock().UTC()
		err := o.cfg.Sender.Deliver(ctx, entry.Message)
		if err == nil {
			o.mu.Lock()
			delete(o.pending, entry.ID)
			_ = o.persistLocked()
			o.mu.Unlock()
			return entry, nil
		}

		redErr, _ := o.redactor.RedactString(err.Error())
		entry.LastError = redErr

		// Permanent security/policy denials skip retries and transition immediately to DLQ.
		if IsPermanentOutboundError(err) {
			return o.moveToDLQ(entry, err), err
		}

		// Exhausted MaxRetries?
		if entry.Retries >= entry.MaxRetries {
			return o.moveToDLQ(entry, err), err
		}

		delay := o.computeBackoff(entry.Retries)
		entry.Retries++
		entry.BackoffDelays = append(entry.BackoffDelays, delay)

		o.mu.Lock()
		o.pending[entry.ID] = entry
		_ = o.persistLocked()
		o.mu.Unlock()

		if sleepErr := o.cfg.Sleep(ctx, delay); sleepErr != nil {
			entry.LastError = sleepErr.Error()
			return o.moveToDLQ(entry, sleepErr), sleepErr
		}
	}
}

func (o *Outbox) computeBackoff(retryIndex int) time.Duration {
	delay := o.cfg.BaseBackoff << retryIndex
	if delay <= 0 || delay > o.cfg.MaxBackoff {
		delay = o.cfg.MaxBackoff
	}
	if o.cfg.JitterFrac > 0 {
		// Additive bounded positive jitter in [0, JitterFrac*delay] preserves monotonic exponential growth.
		jitter := time.Duration(float64(delay) * o.cfg.JitterFrac * rand.Float64())
		delay += jitter
		if delay > o.cfg.MaxBackoff {
			delay = o.cfg.MaxBackoff
		}
	}
	return delay
}

func (o *Outbox) moveToDLQ(entry OutboxEntry, cause error) OutboxEntry {
	now := o.cfg.Clock().UTC()
	entry.UpdatedAt = now
	entry.DeadLetteredAt = &now
	if entry.LastError == "" && cause != nil {
		entry.LastError, _ = o.redactor.RedactString(cause.Error())
	}

	o.mu.Lock()
	delete(o.pending, entry.ID)
	o.dlq = append(o.dlq, entry)
	_ = o.persistLocked()
	o.mu.Unlock()

	if o.cfg.OnDeadLetter != nil {
		o.cfg.OnDeadLetter(entry)
	}
	return entry
}

// ReplayPending re-attempts all persisted pending entries (e.g. after process restart).
func (o *Outbox) ReplayPending(ctx context.Context) error {
	o.mu.Lock()
	items := make([]OutboxEntry, 0, len(o.pending))
	for _, e := range o.pending {
		items = append(items, e)
	}
	o.mu.Unlock()

	var firstErr error
	for _, e := range items {
		if _, err := o.deliverEntry(ctx, e); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// DLQ returns a snapshot of all dead-lettered entries.
func (o *Outbox) DLQ() []OutboxEntry {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]OutboxEntry, len(o.dlq))
	copy(out, o.dlq)
	return out
}

// PendingCount returns the number of currently in-flight or persisted pending outbox items.
func (o *Outbox) PendingCount() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.pending)
}

func (o *Outbox) scrubMessage(msg OutboundMessage) OutboundMessage {
	out := msg
	out.Text, _ = o.redactor.RedactString(msg.Text)
	if msg.Metadata != nil {
		out.Metadata = make(map[string]string, len(msg.Metadata))
		for k, v := range msg.Metadata {
			out.Metadata[k], _ = o.redactor.RedactString(v)
		}
	}
	return out
}

func (o *Outbox) loadFromDisk() error {
	data, err := readFileNoSymlink(o.cfg.StorePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(data) == 0 {
		return nil
	}
	var snap outboxSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return fmt.Errorf("channel: decode outbox store: %w", err)
	}
	for _, e := range snap.Pending {
		o.pending[e.ID] = e
	}
	o.dlq = snap.DLQ
	return nil
}

func (o *Outbox) persistLocked() error {
	if o.cfg.StorePath == "" {
		return nil
	}
	snap := outboxSnapshot{
		Pending: make([]OutboxEntry, 0, len(o.pending)),
		DLQ:     o.dlq,
	}
	for _, e := range o.pending {
		snap.Pending = append(snap.Pending, e)
	}
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("channel: marshal outbox store: %w", err)
	}
	return writeFileAtomic0600(o.cfg.StorePath, raw)
}

func readFileNoSymlink(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %q", ErrSymlinkNotAllowed, path)
	}
	return os.ReadFile(path)
}

// writeFileAtomic0600 writes data to path atomically with 0600 permissions, rejecting symlink targets.
func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("channel: mkdir %q: %w", dir, err)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %q", ErrSymlinkNotAllowed, path)
		}
	}
	tmp, err := os.CreateTemp(dir, ".gag-tmp-*")
	if err != nil {
		return fmt.Errorf("channel: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("channel: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("channel: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("channel: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("channel: close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("channel: rename atomic file: %w", err)
	}
	success = true
	return nil
}
