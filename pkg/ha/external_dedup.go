package ha

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/peter061112/gag/pkg/spi"
)

// ExternalEventStatus represents the execution state of a deduplicated external channel event.
type ExternalEventStatus string

const (
	ExternalEventStatusPending   ExternalEventStatus = "pending"
	ExternalEventStatusCompleted ExternalEventStatus = "completed"
	ExternalEventStatusFailed    ExternalEventStatus = "failed"
)

// ExternalEventKey uniquely identifies a webhook or IM/ticket channel delivery
// by (channel, external_event_id).
type ExternalEventKey struct {
	Channel         string `json:"channel"`
	ExternalEventID string `json:"external_event_id"`
}

func (k ExternalEventKey) valid() bool {
	return strings.TrimSpace(k.Channel) != "" && strings.TrimSpace(k.ExternalEventID) != ""
}

func (k ExternalEventKey) composite() string {
	return k.Channel + "\x00" + k.ExternalEventID
}

// ExternalEventResult is the persisted outcome shared across all concurrent and
// retried deliveries of the same (channel, external_event_id).
type ExternalEventResult struct {
	Channel         string              `json:"channel"`
	ExternalEventID string              `json:"external_event_id"`
	SessionID       string              `json:"session_id"`
	RunID           string              `json:"run_id"`
	AnswerEntryID   string              `json:"answer_entry_id"`
	Status          ExternalEventStatus `json:"status"`
	Payload         []byte              `json:"payload,omitempty"`
	ErrorMessage    string              `json:"error_message,omitempty"`
	CreatedAt       time.Time           `json:"created_at"`
	CompletedAt     time.Time           `json:"completed_at,omitempty"`
}

// Clone returns a copy of ExternalEventResult with cloned Payload bytes.
func (r ExternalEventResult) Clone() ExternalEventResult {
	cp := r
	cp.Payload = bytes.Clone(r.Payload)
	return cp
}

// ExternalEventStore provides transaction-level unique constraint deduplication
// over (channel, external_event_id).
type ExternalEventStore interface {
	// TryClaim atomically inserts a pending record for key if none exists (or if
	// a previous attempt failed and retry is allowed). Returns claimed=true for
	// the single winning executor, or claimed=false with the existing record.
	TryClaim(ctx context.Context, key ExternalEventKey) (claimed bool, existing ExternalEventResult, err error)
	Complete(ctx context.Context, key ExternalEventKey, res ExternalEventResult) error
	Fail(ctx context.Context, key ExternalEventKey, errMsg string) error
	Get(ctx context.Context, key ExternalEventKey) (ExternalEventResult, error)
}

// MemExternalEventStore is a thread-safe transaction-atomic in-memory ExternalEventStore.
type MemExternalEventStore struct {
	mu      sync.Mutex
	records map[string]ExternalEventResult
	clock   func() time.Time
}

var _ ExternalEventStore = (*MemExternalEventStore)(nil)

// NewMemExternalEventStore constructs an empty MemExternalEventStore.
func NewMemExternalEventStore(clock func() time.Time) *MemExternalEventStore {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &MemExternalEventStore{
		records: make(map[string]ExternalEventResult),
		clock:   clock,
	}
}

// TryClaim atomically claims execution rights for key.
func (s *MemExternalEventStore) TryClaim(ctx context.Context, key ExternalEventKey) (bool, ExternalEventResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return false, ExternalEventResult{}, ctx.Err()
	}
	if !key.valid() {
		return false, ExternalEventResult{}, fmt.Errorf("%w: channel and external_event_id are required", spi.ErrInvalidArgument)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	ck := key.composite()
	if rec, exists := s.records[ck]; exists && rec.Status != ExternalEventStatusFailed {
		return false, rec.Clone(), nil
	}

	now := s.clock().UTC()
	rec := ExternalEventResult{
		Channel:         key.Channel,
		ExternalEventID: key.ExternalEventID,
		Status:          ExternalEventStatusPending,
		CreatedAt:       now,
	}
	s.records[ck] = rec
	return true, rec.Clone(), nil
}

// Complete marks key completed with its authoritative answer_entry_id & run_id.
func (s *MemExternalEventStore) Complete(ctx context.Context, key ExternalEventKey, res ExternalEventResult) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock().UTC()
	ck := key.composite()
	rec := res.Clone()
	rec.Channel = key.Channel
	rec.ExternalEventID = key.ExternalEventID
	rec.Status = ExternalEventStatusCompleted
	if rec.CreatedAt.IsZero() {
		if prev, ok := s.records[ck]; ok && !prev.CreatedAt.IsZero() {
			rec.CreatedAt = prev.CreatedAt
		} else {
			rec.CreatedAt = now
		}
	}
	rec.CompletedAt = now
	s.records[ck] = rec
	return nil
}

// Fail records a failed attempt for key so waiters receive the error.
func (s *MemExternalEventStore) Fail(ctx context.Context, key ExternalEventKey, errMsg string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ck := key.composite()
	rec := s.records[ck]
	rec.Channel = key.Channel
	rec.ExternalEventID = key.ExternalEventID
	rec.Status = ExternalEventStatusFailed
	rec.ErrorMessage = errMsg
	rec.CompletedAt = s.clock().UTC()
	s.records[ck] = rec
	return nil
}

// Get fetches the stored record for key.
func (s *MemExternalEventStore) Get(ctx context.Context, key ExternalEventKey) (ExternalEventResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return ExternalEventResult{}, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.records[key.composite()]
	if !ok {
		return ExternalEventResult{}, spi.ErrNotFound
	}
	return rec.Clone(), nil
}

// PGExternalEventStore implements ExternalEventStore using a PostgreSQL unique
// PRIMARY KEY (channel, external_event_id) transaction.
type PGExternalEventStore struct {
	pool  PGPool
	clock func() time.Time
}

var _ ExternalEventStore = (*PGExternalEventStore)(nil)

const (
	pgSQLDedupTryInsert = `INSERT INTO gag_external_event_dedup (channel, external_event_id, status, created_at) VALUES ($1, $2, 'pending', $3) ON CONFLICT (channel, external_event_id) DO NOTHING`
	pgSQLDedupSelect    = `SELECT session_id, run_id, answer_entry_id, status, payload, created_at, completed_at FROM gag_external_event_dedup WHERE channel = $1 AND external_event_id = $2`
	pgSQLDedupComplete  = `UPDATE gag_external_event_dedup SET session_id = $1, run_id = $2, answer_entry_id = $3, status = 'completed', payload = $4, completed_at = $5 WHERE channel = $6 AND external_event_id = $7`
	pgSQLDedupDelete    = `DELETE FROM gag_external_event_dedup WHERE channel = $1 AND external_event_id = $2 AND status = 'pending'`
)

// NewPGExternalEventStore constructs a PostgreSQL-backed ExternalEventStore.
func NewPGExternalEventStore(pool PGPool, clock func() time.Time) (*PGExternalEventStore, error) {
	if pool == nil {
		return nil, fmt.Errorf("%w: postgres pool is required", spi.ErrInvalidArgument)
	}
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &PGExternalEventStore{pool: pool, clock: clock}, nil
}

// TryClaim runs an atomic INSERT ... ON CONFLICT DO NOTHING transaction.
func (s *PGExternalEventStore) TryClaim(ctx context.Context, key ExternalEventKey) (bool, ExternalEventResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return false, ExternalEventResult{}, ctx.Err()
	}
	if !key.valid() {
		return false, ExternalEventResult{}, fmt.Errorf("%w: channel and external_event_id are required", spi.ErrInvalidArgument)
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, ExternalEventResult{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()

	now := s.clock().UTC()
	tag, err := tx.Exec(ctx, pgSQLDedupTryInsert, key.Channel, key.ExternalEventID, now)
	if err != nil {
		return false, ExternalEventResult{}, err
	}
	if tag.RowsAffected() == 1 {
		if err := tx.Commit(ctx); err != nil {
			return false, ExternalEventResult{}, err
		}
		committed = true
		return true, ExternalEventResult{
			Channel:         key.Channel,
			ExternalEventID: key.ExternalEventID,
			Status:          ExternalEventStatusPending,
			CreatedAt:       now,
		}, nil
	}

	var res ExternalEventResult
	var status string
	var completedAt *time.Time
	err = tx.QueryRow(ctx, pgSQLDedupSelect, key.Channel, key.ExternalEventID).
		Scan(&res.SessionID, &res.RunID, &res.AnswerEntryID, &status, &res.Payload, &res.CreatedAt, &completedAt)
	if err != nil {
		return false, ExternalEventResult{}, err
	}
	res.Channel = key.Channel
	res.ExternalEventID = key.ExternalEventID
	res.Status = ExternalEventStatus(status)
	if completedAt != nil {
		res.CompletedAt = *completedAt
	}
	if err := tx.Commit(ctx); err != nil {
		return false, ExternalEventResult{}, err
	}
	committed = true
	return false, res, nil
}

// Complete updates the dedup row with authoritative run_id and answer_entry_id.
func (s *PGExternalEventStore) Complete(ctx context.Context, key ExternalEventKey, res ExternalEventResult) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()

	now := s.clock().UTC()
	if _, err := tx.Exec(ctx, pgSQLDedupComplete,
		res.SessionID,
		res.RunID,
		res.AnswerEntryID,
		res.Payload,
		now,
		key.Channel,
		key.ExternalEventID,
	); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	committed = true
	return nil
}

// Fail removes the pending dedup row so subsequent retries may re-attempt cleanly.
func (s *PGExternalEventStore) Fail(ctx context.Context, key ExternalEventKey, _ string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()

	if _, err := tx.Exec(ctx, pgSQLDedupDelete, key.Channel, key.ExternalEventID); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	committed = true
	return nil
}

// Get fetches the current dedup row for key.
func (s *PGExternalEventStore) Get(ctx context.Context, key ExternalEventKey) (ExternalEventResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return ExternalEventResult{}, ctx.Err()
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ExternalEventResult{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()

	var res ExternalEventResult
	var status string
	var completedAt *time.Time
	err = tx.QueryRow(ctx, pgSQLDedupSelect, key.Channel, key.ExternalEventID).
		Scan(&res.SessionID, &res.RunID, &res.AnswerEntryID, &status, &res.Payload, &res.CreatedAt, &completedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ExternalEventResult{}, spi.ErrNotFound
	}
	if err != nil {
		return ExternalEventResult{}, err
	}
	res.Channel = key.Channel
	res.ExternalEventID = key.ExternalEventID
	res.Status = ExternalEventStatus(status)
	if completedAt != nil {
		res.CompletedAt = *completedAt
	}
	if err := tx.Commit(ctx); err != nil {
		return ExternalEventResult{}, err
	}
	committed = true
	return res, nil
}

// ExternalEventDeduplicatorConfig configures ExternalEventDeduplicator.
type ExternalEventDeduplicatorConfig struct {
	Store        ExternalEventStore
	PollInterval time.Duration // default 5ms for cross-Pod pending wait
	Metrics      *Metrics
}

type dedupFlight struct {
	done chan struct{}
	res  ExternalEventResult
	err  error
}

// ExternalEventDeduplicator guarantees transaction-level at-most-once execution
// for external channel events keyed by (channel, external_event_id): when N
// concurrent retries arrive simultaneously, strictly 1 executes fn (e.g. LLM
// inference) while the other N-1 wait and return the identical run_id and
// answer_entry_id.
type ExternalEventDeduplicator struct {
	store        ExternalEventStore
	pollInterval time.Duration
	metrics      *Metrics

	mu      sync.Mutex
	flights map[string]*dedupFlight
}

// NewExternalEventDeduplicator constructs an ExternalEventDeduplicator.
func NewExternalEventDeduplicator(cfg ExternalEventDeduplicatorConfig) *ExternalEventDeduplicator {
	if cfg.Store == nil {
		cfg.Store = NewMemExternalEventStore(nil)
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Millisecond
	}
	return &ExternalEventDeduplicator{
		store:        cfg.Store,
		pollInterval: cfg.PollInterval,
		metrics:      cfg.Metrics,
		flights:      make(map[string]*dedupFlight),
	}
}

// Execute runs fn strictly once for key across concurrent deliveries and returns
// (result, deduplicated, err). Every concurrent caller receives the same RunID
// and AnswerEntryID.
func (d *ExternalEventDeduplicator) Execute(
	ctx context.Context,
	key ExternalEventKey,
	fn func(ctx context.Context) (ExternalEventResult, error),
) (ExternalEventResult, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return ExternalEventResult{}, false, ctx.Err()
	}
	if !key.valid() {
		return ExternalEventResult{}, false, fmt.Errorf("%w: channel and external_event_id are required", spi.ErrInvalidArgument)
	}
	if fn == nil {
		return ExternalEventResult{}, false, fmt.Errorf("%w: execution function is required", spi.ErrInvalidArgument)
	}

	ck := key.composite()

	claimed, existing, err := d.store.TryClaim(ctx, key)
	if err != nil {
		return ExternalEventResult{}, false, err
	}

	if claimed {
		d.mu.Lock()
		fl := &dedupFlight{done: make(chan struct{})}
		d.flights[ck] = fl
		d.mu.Unlock()

		res, execErr := fn(ctx)
		if execErr != nil {
			_ = d.store.Fail(context.Background(), key, execErr.Error())
			fl.err = execErr
			d.finishFlight(ck, fl)
			return ExternalEventResult{}, false, execErr
		}

		res.Channel = key.Channel
		res.ExternalEventID = key.ExternalEventID
		res.Status = ExternalEventStatusCompleted
		if cErr := d.store.Complete(context.Background(), key, res); cErr != nil {
			fl.err = cErr
			d.finishFlight(ck, fl)
			return ExternalEventResult{}, false, cErr
		}
		if persisted, gErr := d.store.Get(context.Background(), key); gErr == nil {
			res = persisted
		}
		fl.res = res.Clone()
		d.finishFlight(ck, fl)
		return res, false, nil
	}

	// Duplicate delivery detected.
	d.metrics.IncExternalEventDedupHit(key.Channel)

	if existing.Status == ExternalEventStatusCompleted {
		return existing, true, nil
	}

	// Wait for in-flight execution (local single-flight channel if on the same Pod,
	// or short poll on the shared store if executing on another Pod).
	d.mu.Lock()
	fl := d.flights[ck]
	d.mu.Unlock()

	if fl != nil {
		select {
		case <-fl.done:
			if fl.err != nil {
				return ExternalEventResult{}, true, fl.err
			}
			return fl.res.Clone(), true, nil
		case <-ctx.Done():
			return ExternalEventResult{}, true, ctx.Err()
		}
	}

	ticker := time.NewTicker(d.pollInterval)
	defer ticker.Stop()
	for {
		cur, gErr := d.store.Get(ctx, key)
		if gErr == nil {
			switch cur.Status {
			case ExternalEventStatusCompleted:
				return cur, true, nil
			case ExternalEventStatusFailed:
				if cur.ErrorMessage != "" {
					return ExternalEventResult{}, true, errors.New(cur.ErrorMessage)
				}
				return ExternalEventResult{}, true, ErrExternalEventInProgress
			}
		} else if errors.Is(gErr, spi.ErrNotFound) {
			return ExternalEventResult{}, true, ErrExternalEventInProgress
		}

		select {
		case <-ctx.Done():
			return ExternalEventResult{}, true, ctx.Err()
		case <-ticker.C:
		}
	}
}

func (d *ExternalEventDeduplicator) finishFlight(ck string, fl *dedupFlight) {
	d.mu.Lock()
	if cur, ok := d.flights[ck]; ok && cur == fl {
		delete(d.flights, ck)
	}
	d.mu.Unlock()
	close(fl.done)
}
