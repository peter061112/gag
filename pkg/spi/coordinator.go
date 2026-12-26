package spi

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// DefaultLeaseTTL is the default distributed run lease TTL when unspecified.
const DefaultLeaseTTL = 30 * time.Second

// LeaseLimits holds per-owner concurrency and rolling quota limits checked
// atomically during AcquireLease.
type LeaseLimits struct {
	MaxUserConcurrent int `json:"max_user_concurrent"`
	HourlyRuns        int `json:"hourly_runs"`
	DailyRuns         int `json:"daily_runs"`
}

// LeaseRequest specifies parameters for atomic run lease admission.
type LeaseRequest struct {
	OwnerID   string        `json:"owner_id"`
	SessionID string        `json:"session_id"`
	RunID     string        `json:"run_id"`
	NodeID    string        `json:"node_id"`
	TTL       time.Duration `json:"ttl"`
	Limits    LeaseLimits   `json:"limits"`
}

// LeaseToken is a fenced lease token returned by AcquireLease and verified
// before every LLM turn, mutating tool, and persistence commit.
type LeaseToken struct {
	Key        RunKey    `json:"key"`
	RunID      string    `json:"run_id"`
	NodeID     string    `json:"node_id"`
	FenceToken uint64    `json:"fence_token"`
	AcquiredAt time.Time `json:"acquired_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// RunCoordinator is the Layer 0 distributed lease and admission SPI.
type RunCoordinator interface {
	AcquireLease(ctx context.Context, req LeaseRequest) (LeaseToken, error)
	RenewLease(ctx context.Context, token LeaseToken) error
	VerifyLease(ctx context.Context, token LeaseToken) error
	ReleaseLease(ctx context.Context, token LeaseToken) error
}

type activeLease struct {
	token LeaseToken
	ttl   time.Duration
}

// MemCoordinator is a thread-safe reference RunCoordinator enforcing single-session
// mutual exclusion, per-owner concurrency bounds, rolling 1h/24h run quotas,
// TTL expiration, and monotonic fence token verification.
type MemCoordinator struct {
	mu        sync.Mutex
	leases    map[RunKey]*activeLease
	history   map[string][]time.Time // rolling 24h admission timestamps per ownerID
	nextFence uint64
	clock     func() time.Time
}

// NewMemCoordinator constructs a MemCoordinator using the system UTC clock.
func NewMemCoordinator() *MemCoordinator {
	return NewMemCoordinatorWithClock(nil)
}

// NewMemCoordinatorWithClock constructs a MemCoordinator with an injectable clock.
func NewMemCoordinatorWithClock(clock func() time.Time) *MemCoordinator {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &MemCoordinator{
		leases:  make(map[RunKey]*activeLease),
		history: make(map[string][]time.Time),
		clock:   clock,
	}
}

// AcquireLease atomically checks single-session mutex, user concurrent limit,
// and rolling hourly/daily quotas, then grants a fenced LeaseToken.
func (c *MemCoordinator) AcquireLease(ctx context.Context, req LeaseRequest) (LeaseToken, error) {
	if ctx != nil && ctx.Err() != nil {
		return LeaseToken{}, ctx.Err()
	}
	if strings.TrimSpace(req.OwnerID) == "" ||
		strings.TrimSpace(req.SessionID) == "" ||
		strings.TrimSpace(req.RunID) == "" ||
		strings.TrimSpace(req.NodeID) == "" {
		return LeaseToken{}, fmt.Errorf("%w: owner_id, session_id, run_id, and node_id are required", ErrInvalidArgument)
	}

	ttl := req.TTL
	if ttl <= 0 {
		ttl = DefaultLeaseTTL
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock()
	c.pruneExpiredLocked(now)

	key := RunKey{OwnerID: req.OwnerID, SessionID: req.SessionID}
	if _, exists := c.leases[key]; exists {
		return LeaseToken{}, fmt.Errorf("%w: active lease already exists for %s", ErrConflict, key)
	}

	if req.Limits.MaxUserConcurrent > 0 {
		activeForOwner := 0
		for k := range c.leases {
			if k.OwnerID == req.OwnerID {
				activeForOwner++
			}
		}
		if activeForOwner >= req.Limits.MaxUserConcurrent {
			return LeaseToken{}, fmt.Errorf("%w: concurrent run limit %d reached", ErrQuotaExceeded, req.Limits.MaxUserConcurrent)
		}
	}

	hist := c.pruneHistoryLocked(req.OwnerID, now)
	if req.Limits.HourlyRuns > 0 {
		hourCutoff := now.Add(-time.Hour)
		hourly := 0
		for _, ts := range hist {
			if ts.After(hourCutoff) {
				hourly++
			}
		}
		if hourly >= req.Limits.HourlyRuns {
			return LeaseToken{}, fmt.Errorf("%w: hourly run quota %d exceeded", ErrQuotaExceeded, req.Limits.HourlyRuns)
		}
	}
	if req.Limits.DailyRuns > 0 && len(hist) >= req.Limits.DailyRuns {
		return LeaseToken{}, fmt.Errorf("%w: daily run quota %d exceeded", ErrQuotaExceeded, req.Limits.DailyRuns)
	}

	c.nextFence++
	tok := LeaseToken{
		Key:        key,
		RunID:      req.RunID,
		NodeID:     req.NodeID,
		FenceToken: c.nextFence,
		AcquiredAt: now,
		ExpiresAt:  now.Add(ttl),
	}
	c.leases[key] = &activeLease{token: tok, ttl: ttl}
	c.history[req.OwnerID] = append(hist, now)
	return tok, nil
}

// RenewLease extends the expiration of an active lease if fence/owner match and it has not expired.
func (c *MemCoordinator) RenewLease(ctx context.Context, token LeaseToken) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock()
	al, ok := c.leases[token.Key]
	if !ok {
		return ErrLeaseLost
	}
	if !now.Before(al.token.ExpiresAt) {
		delete(c.leases, token.Key)
		return ErrLeaseLost
	}
	if al.token.FenceToken != token.FenceToken || al.token.RunID != token.RunID || al.token.NodeID != token.NodeID {
		return ErrLeaseLost
	}
	al.token.ExpiresAt = now.Add(al.ttl)
	return nil
}

// VerifyLease checks that token still owns an unexpired lease with an exact fence match.
func (c *MemCoordinator) VerifyLease(ctx context.Context, token LeaseToken) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock()
	al, ok := c.leases[token.Key]
	if !ok {
		return ErrLeaseLost
	}
	if !now.Before(al.token.ExpiresAt) {
		delete(c.leases, token.Key)
		return ErrLeaseLost
	}
	if al.token.FenceToken != token.FenceToken || al.token.RunID != token.RunID || al.token.NodeID != token.NodeID {
		return ErrLeaseLost
	}
	return nil
}

// ReleaseLease synchronously frees the lease slot if owned by token.
// Releasing an already expired or missing lease is idempotent; attempting to
// release a lease currently owned by a different fence token returns ErrLeaseLost.
func (c *MemCoordinator) ReleaseLease(ctx context.Context, token LeaseToken) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock()
	al, ok := c.leases[token.Key]
	if !ok {
		return nil
	}
	if !now.Before(al.token.ExpiresAt) {
		delete(c.leases, token.Key)
		return nil
	}
	if al.token.FenceToken != token.FenceToken || al.token.RunID != token.RunID {
		return ErrLeaseLost
	}
	delete(c.leases, token.Key)
	return nil
}

// ActiveCount returns the number of currently unexpired leases for ownerID
// (or total active leases when ownerID is empty).
func (c *MemCoordinator) ActiveCount(ownerID string) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.pruneExpiredLocked(c.clock())
	if ownerID == "" {
		return len(c.leases)
	}
	n := 0
	for k := range c.leases {
		if k.OwnerID == ownerID {
			n++
		}
	}
	return n
}

func (c *MemCoordinator) pruneExpiredLocked(now time.Time) {
	for k, al := range c.leases {
		if !now.Before(al.token.ExpiresAt) {
			delete(c.leases, k)
		}
	}
}

func (c *MemCoordinator) pruneHistoryLocked(ownerID string, now time.Time) []time.Time {
	dayCutoff := now.Add(-24 * time.Hour)
	hist := c.history[ownerID]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(dayCutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(c.history, ownerID)
		return nil
	}
	c.history[ownerID] = kept
	return kept
}
