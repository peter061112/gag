package spi

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// QuotaScope identifies the hierarchical scope for budget and concurrency accounting.
type QuotaScope struct {
	TenantID  string `json:"tenant_id,omitempty"`
	OwnerID   string `json:"owner_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	RunID     string `json:"run_id,omitempty"`
}

func (s QuotaScope) key() string {
	return s.TenantID + "|" + s.OwnerID + "|" + s.SessionID + "|" + s.RunID
}

// QuotaLimits configures hard limits and soft warning threshold for a QuotaScope.
type QuotaLimits struct {
	MaxTokens          int64   `json:"max_tokens,omitempty"`
	MaxCostUSD         float64 `json:"max_cost_usd,omitempty"`
	MaxSlots           int     `json:"max_slots,omitempty"`
	SoftThresholdRatio float64 `json:"soft_threshold_ratio,omitempty"`
}

// QuotaReserveRequest requests pre-execution admission against a QuotaScope.
type QuotaReserveRequest struct {
	EstimatedTokens  int64   `json:"estimated_tokens,omitempty"`
	EstimatedCostUSD float64 `json:"estimated_cost_usd,omitempty"`
	Slots            int     `json:"slots,omitempty"`
}

// QuotaReservation is returned by CheckAndReserve upon successful admission.
type QuotaReservation struct {
	ID              string     `json:"id"`
	Scope           QuotaScope `json:"scope"`
	ReservedTokens  int64      `json:"reserved_tokens,omitempty"`
	ReservedCostUSD float64    `json:"reserved_cost_usd,omitempty"`
	Slots           int        `json:"slots,omitempty"`
	SoftWarning     bool       `json:"soft_warning,omitempty"`
}

// QuotaCommit settles actual step usage against a QuotaScope.
type QuotaCommit struct {
	ReservationID    string  `json:"reservation_id,omitempty"`
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens int64   `json:"cache_write_tokens,omitempty"`
	CostUSD          float64 `json:"cost_usd"`
	CostKnown        bool    `json:"cost_known"`
	Estimated        bool    `json:"estimated"`
	ReleaseSlots     int     `json:"release_slots,omitempty"`
}

// QuotaSnapshot reports current consumption and configured ceilings for a QuotaScope.
type QuotaSnapshot struct {
	Scope            QuotaScope `json:"scope"`
	UsedTokens       int64      `json:"used_tokens"`
	LimitTokens      int64      `json:"limit_tokens"`
	UsedCostUSD      float64    `json:"used_cost_usd"`
	LimitCostUSD     float64    `json:"limit_cost_usd"`
	ActiveSlots      int        `json:"active_slots"`
	LimitSlots       int        `json:"limit_slots"`
	CostKnown        bool       `json:"cost_known"`
	Estimated        bool       `json:"estimated"`
	SoftThresholdHit bool       `json:"soft_threshold_hit"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// QuotaLedger is the Layer 0 atomic budget and slot governance SPI.
type QuotaLedger interface {
	CheckAndReserve(ctx context.Context, scope QuotaScope, req QuotaReserveRequest) (QuotaReservation, error)
	Commit(ctx context.Context, scope QuotaScope, usage QuotaCommit) error
	Snapshot(ctx context.Context, scope QuotaScope) (QuotaSnapshot, error)
}

type quotaEntry struct {
	limits        QuotaLimits
	usedTokens    int64
	usedCostUSD   float64
	activeSlots   int
	hasCostRecord bool
	allCostKnown  bool
	anyEstimated  bool
	softTriggered bool
	updatedAt     time.Time
}

// MemQuotaLedger is a thread-safe in-memory QuotaLedger implementation.
type MemQuotaLedger struct {
	mu      sync.Mutex
	entries map[string]*quotaEntry
	seq     atomic.Uint64
}

// NewMemQuotaLedger constructs an empty MemQuotaLedger.
func NewMemQuotaLedger() *MemQuotaLedger {
	return &MemQuotaLedger{
		entries: make(map[string]*quotaEntry),
	}
}

// SetLimits configures or updates the limits for scope.
func (l *MemQuotaLedger) SetLimits(scope QuotaScope, limits QuotaLimits) {
	if limits.SoftThresholdRatio <= 0 || limits.SoftThresholdRatio >= 1 {
		limits.SoftThresholdRatio = 0.80
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.getOrCreateLocked(scope)
	e.limits = limits
}

// CheckAndReserve atomically validates token, cost, and concurrency slot ceilings.
func (l *MemQuotaLedger) CheckAndReserve(ctx context.Context, scope QuotaScope, req QuotaReserveRequest) (QuotaReservation, error) {
	if ctx != nil && ctx.Err() != nil {
		return QuotaReservation{}, ctx.Err()
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	e := l.getOrCreateLocked(scope)
	if e.limits.MaxSlots > 0 && req.Slots > 0 && e.activeSlots+req.Slots > e.limits.MaxSlots {
		return QuotaReservation{}, fmt.Errorf("%w: slot limit %d exceeded", ErrQuotaExceeded, e.limits.MaxSlots)
	}
	if e.limits.MaxTokens > 0 && e.usedTokens+req.EstimatedTokens > e.limits.MaxTokens {
		return QuotaReservation{}, fmt.Errorf("%w: token limit %d exceeded", ErrQuotaExceeded, e.limits.MaxTokens)
	}
	if e.limits.MaxCostUSD > 0 && e.usedCostUSD+req.EstimatedCostUSD > e.limits.MaxCostUSD {
		return QuotaReservation{}, fmt.Errorf("%w: cost limit %.4f USD exceeded", ErrQuotaExceeded, e.limits.MaxCostUSD)
	}

	if req.Slots > 0 {
		e.activeSlots += req.Slots
	}
	soft := l.checkSoftThresholdLocked(e, req.EstimatedTokens, req.EstimatedCostUSD)
	e.updatedAt = time.Now().UTC()

	return QuotaReservation{
		ID:              fmt.Sprintf("res-%d", l.seq.Add(1)),
		Scope:           scope,
		ReservedTokens:  req.EstimatedTokens,
		ReservedCostUSD: req.EstimatedCostUSD,
		Slots:           req.Slots,
		SoftWarning:     soft,
	}, nil
}

// Commit records actual token/cost consumption and releases completed slots.
func (l *MemQuotaLedger) Commit(ctx context.Context, scope QuotaScope, usage QuotaCommit) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	e := l.getOrCreateLocked(scope)
	e.usedTokens += usage.InputTokens + usage.OutputTokens + usage.CacheReadTokens + usage.CacheWriteTokens
	if usage.CostKnown {
		e.usedCostUSD += usage.CostUSD
	}
	if !e.hasCostRecord {
		e.hasCostRecord = true
		e.allCostKnown = usage.CostKnown
	} else if !usage.CostKnown {
		e.allCostKnown = false
	}
	if usage.Estimated {
		e.anyEstimated = true
	}
	if usage.ReleaseSlots > 0 {
		e.activeSlots -= usage.ReleaseSlots
		if e.activeSlots < 0 {
			e.activeSlots = 0
		}
	}
	l.checkSoftThresholdLocked(e, 0, 0)
	e.updatedAt = time.Now().UTC()
	return nil
}

// Snapshot returns a point-in-time read-only view of scope consumption.
func (l *MemQuotaLedger) Snapshot(ctx context.Context, scope QuotaScope) (QuotaSnapshot, error) {
	if ctx != nil && ctx.Err() != nil {
		return QuotaSnapshot{}, ctx.Err()
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	e := l.getOrCreateLocked(scope)
	return QuotaSnapshot{
		Scope:            scope,
		UsedTokens:       e.usedTokens,
		LimitTokens:      e.limits.MaxTokens,
		UsedCostUSD:      e.usedCostUSD,
		LimitCostUSD:     e.limits.MaxCostUSD,
		ActiveSlots:      e.activeSlots,
		LimitSlots:       e.limits.MaxSlots,
		CostKnown:        e.hasCostRecord && e.allCostKnown,
		Estimated:        e.anyEstimated,
		SoftThresholdHit: e.softTriggered,
		UpdatedAt:        e.updatedAt,
	}, nil
}

func (l *MemQuotaLedger) getOrCreateLocked(scope QuotaScope) *quotaEntry {
	k := scope.key()
	e, ok := l.entries[k]
	if !ok {
		e = &quotaEntry{
			limits: QuotaLimits{SoftThresholdRatio: 0.80},
		}
		l.entries[k] = e
	}
	return e
}

func (l *MemQuotaLedger) checkSoftThresholdLocked(e *quotaEntry, extraTokens int64, extraCost float64) bool {
	if e.softTriggered {
		return false
	}
	ratio := e.limits.SoftThresholdRatio
	if ratio <= 0 {
		ratio = 0.80
	}
	hit := false
	if e.limits.MaxTokens > 0 && float64(e.usedTokens+extraTokens) >= ratio*float64(e.limits.MaxTokens) {
		hit = true
	}
	if e.limits.MaxCostUSD > 0 && (e.usedCostUSD+extraCost) >= ratio*e.limits.MaxCostUSD {
		hit = true
	}
	if hit {
		e.softTriggered = true
		return true
	}
	return false
}
