package ha

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

// MemoryCoordinatorOption configures a MemoryCoordinator.
type MemoryCoordinatorOption func(*MemoryCoordinator)

// WithMemoryClock sets a deterministic UTC clock for MemoryCoordinator.
func WithMemoryClock(clock func() time.Time) MemoryCoordinatorOption {
	return func(c *MemoryCoordinator) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithMemoryMetrics attaches FUN-140 metrics to MemoryCoordinator.
func WithMemoryMetrics(m *Metrics) MemoryCoordinatorOption {
	return func(c *MemoryCoordinator) {
		c.metrics = m
	}
}

// MemoryCoordinator is a thread-safe reference RunCoordinator implementing
// single-op atomic admission (single-session mutex, per-user concurrency cap,
// rolling 1h & 24h quotas), monotonic fence tokens, synchronous release, and
// atomic zombie lease reclamation for LeaseReaper.
type MemoryCoordinator struct {
	mu        sync.Mutex
	leases    map[spi.RunKey]*LeaseRecord
	history   map[string][]time.Time // rolling 24h admission timestamps per ownerID
	nextFence uint64
	clock     func() time.Time
	metrics   *Metrics
}

var (
	_ spi.RunCoordinator = (*MemoryCoordinator)(nil)
	_ LeaseReclaimer     = (*MemoryCoordinator)(nil)
	_ LeaseInspector     = (*MemoryCoordinator)(nil)
)

// NewMemoryCoordinator constructs a MemoryCoordinator.
func NewMemoryCoordinator(opts ...MemoryCoordinatorOption) *MemoryCoordinator {
	c := &MemoryCoordinator{
		leases:  make(map[spi.RunKey]*LeaseRecord),
		history: make(map[string][]time.Time),
		clock:   func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// AcquireLease atomically checks all 4 admission guards and grants a fenced LeaseToken.
func (c *MemoryCoordinator) AcquireLease(ctx context.Context, req spi.LeaseRequest) (spi.LeaseToken, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.LeaseToken{}, ctx.Err()
	}
	ttl, err := validateLeaseRequest(req)
	if err != nil {
		c.metrics.IncLeaseAcquire(DriverMemory, "invalid")
		return spi.LeaseToken{}, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock().UTC()
	key := spi.RunKey{OwnerID: req.OwnerID, SessionID: req.SessionID}

	// Guard 1: single active run per session_id.
	if rec, exists := c.leases[key]; exists && rec.Status == LeaseStatusRunning && now.Before(rec.Token.ExpiresAt) {
		c.metrics.IncLeaseAcquire(DriverMemory, string(ReasonSessionActive))
		return spi.LeaseToken{}, newAdmissionRejectedError(
			ReasonSessionActive,
			req.OwnerID,
			req.SessionID,
			1,
			1,
			rec.Token.ExpiresAt.Sub(now),
			fmt.Sprintf("session %s already has an active run %s", req.SessionID, rec.Token.RunID),
		)
	}

	// Guard 2: per-user max concurrent active runs.
	if req.Limits.MaxUserConcurrent > 0 {
		activeForOwner := 0
		for k, rec := range c.leases {
			if k.OwnerID == req.OwnerID && rec.Status == LeaseStatusRunning && now.Before(rec.Token.ExpiresAt) {
				activeForOwner++
			}
		}
		if activeForOwner >= req.Limits.MaxUserConcurrent {
			c.metrics.IncLeaseAcquire(DriverMemory, string(ReasonUserConcurrentLimit))
			return spi.LeaseToken{}, newAdmissionRejectedError(
				ReasonUserConcurrentLimit,
				req.OwnerID,
				req.SessionID,
				req.Limits.MaxUserConcurrent,
				activeForOwner,
				time.Second,
				fmt.Sprintf("owner %s reached max concurrent runs (%d/%d)", req.OwnerID, activeForOwner, req.Limits.MaxUserConcurrent),
			)
		}
	}

	// Guard 3 & 4: rolling 1h and rolling 24h run quotas.
	hist := c.pruneHistoryLocked(req.OwnerID, now)
	if req.Limits.HourlyRuns > 0 {
		hourCutoff := now.Add(-time.Hour)
		hourly := 0
		var earliestInHour time.Time
		for _, ts := range hist {
			if ts.After(hourCutoff) {
				hourly++
				if earliestInHour.IsZero() || ts.Before(earliestInHour) {
					earliestInHour = ts
				}
			}
		}
		if hourly >= req.Limits.HourlyRuns {
			retryAfter := time.Second
			if !earliestInHour.IsZero() {
				if d := earliestInHour.Add(time.Hour).Sub(now); d > 0 {
					retryAfter = d
				}
			}
			c.metrics.IncLeaseAcquire(DriverMemory, string(ReasonHourlyQuotaExceeded))
			return spi.LeaseToken{}, newAdmissionRejectedError(
				ReasonHourlyQuotaExceeded,
				req.OwnerID,
				req.SessionID,
				req.Limits.HourlyRuns,
				hourly,
				retryAfter,
				fmt.Sprintf("owner %s exceeded rolling 1h run quota (%d/%d)", req.OwnerID, hourly, req.Limits.HourlyRuns),
			)
		}
	}
	if req.Limits.DailyRuns > 0 && len(hist) >= req.Limits.DailyRuns {
		retryAfter := time.Second
		if len(hist) > 0 {
			if d := hist[0].Add(24 * time.Hour).Sub(now); d > 0 {
				retryAfter = d
			}
		}
		c.metrics.IncLeaseAcquire(DriverMemory, string(ReasonDailyQuotaExceeded))
		return spi.LeaseToken{}, newAdmissionRejectedError(
			ReasonDailyQuotaExceeded,
			req.OwnerID,
			req.SessionID,
			req.Limits.DailyRuns,
			len(hist),
			retryAfter,
			fmt.Sprintf("owner %s exceeded rolling 24h run quota (%d/%d)", req.OwnerID, len(hist), req.Limits.DailyRuns),
		)
	}

	c.nextFence++
	tok := spi.LeaseToken{
		Key:        key,
		RunID:      req.RunID,
		NodeID:     req.NodeID,
		FenceToken: c.nextFence,
		AcquiredAt: now,
		ExpiresAt:  now.Add(ttl),
	}
	c.leases[key] = &LeaseRecord{
		Token:     tok,
		TTL:       ttl,
		Status:    LeaseStatusRunning,
		UpdatedAt: now,
	}
	c.history[req.OwnerID] = append(hist, now)
	c.metrics.IncLeaseAcquire(DriverMemory, "ok")
	return tok, nil
}

// RenewLease extends ExpiresAt if token matches an active unexpired lease.
func (c *MemoryCoordinator) RenewLease(ctx context.Context, token spi.LeaseToken) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock().UTC()
	rec, ok := c.leases[token.Key]
	if !ok || rec.Status != LeaseStatusRunning || !now.Before(rec.Token.ExpiresAt) {
		return spi.ErrLeaseLost
	}
	if rec.Token.FenceToken != token.FenceToken || rec.Token.RunID != token.RunID || rec.Token.NodeID != token.NodeID {
		return spi.ErrLeaseLost
	}
	rec.Token.ExpiresAt = now.Add(rec.TTL)
	rec.UpdatedAt = now
	return nil
}

// VerifyLease verifies that token still holds an unexpired active lease with an exact fence match.
func (c *MemoryCoordinator) VerifyLease(ctx context.Context, token spi.LeaseToken) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock().UTC()
	rec, ok := c.leases[token.Key]
	if !ok || rec.Status != LeaseStatusRunning || !now.Before(rec.Token.ExpiresAt) {
		return spi.ErrLeaseLost
	}
	if rec.Token.FenceToken != token.FenceToken || rec.Token.RunID != token.RunID || rec.Token.NodeID != token.NodeID {
		return spi.ErrLeaseLost
	}
	return nil
}

// ReleaseLease synchronously releases the active lease slot owned by token.
// Releasing a missing, already-released, or already-expired lease is idempotent;
// attempting to release a live lease owned by a different fence token returns spi.ErrLeaseLost.
func (c *MemoryCoordinator) ReleaseLease(ctx context.Context, token spi.LeaseToken) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock().UTC()
	rec, ok := c.leases[token.Key]
	if !ok || rec.Status != LeaseStatusRunning {
		return nil
	}
	if !now.Before(rec.Token.ExpiresAt) {
		// Already expired; remove only if owned by caller so reaper still sees other runs.
		if rec.Token.FenceToken == token.FenceToken && rec.Token.RunID == token.RunID {
			rec.Status = LeaseStatusReleased
			rec.UpdatedAt = now
			delete(c.leases, token.Key)
		}
		return nil
	}
	if rec.Token.FenceToken != token.FenceToken || rec.Token.RunID != token.RunID {
		return spi.ErrLeaseLost
	}
	delete(c.leases, token.Key)
	return nil
}

// ClaimExpiredLeases atomically claims up to limit expired running leases
// (status == running AND lease_expires_at <= now) using CAS transitions.
func (c *MemoryCoordinator) ClaimExpiredLeases(
	ctx context.Context,
	now time.Time,
	limit int,
	policy RecoveryPolicy,
	claimNodeID string,
	resumeTTL time.Duration,
) ([]ReclaimedLease, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !policy.Valid() {
		return nil, fmt.Errorf("%w: invalid recovery policy %q", spi.ErrInvalidArgument, policy)
	}
	if policy == PolicyAutoResume && strings.TrimSpace(claimNodeID) == "" {
		return nil, fmt.Errorf("%w: claimNodeID required for auto_resume", spi.ErrInvalidArgument)
	}
	if limit <= 0 {
		limit = DefaultReaperBatch
	}
	if resumeTTL <= 0 {
		resumeTTL = DefaultLeaseTTL
	}
	if now.IsZero() {
		now = c.clock().UTC()
	} else {
		now = now.UTC()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Collect expired running leases deterministically by expiration time.
	var candidates []*LeaseRecord
	for _, rec := range c.leases {
		if rec.Status == LeaseStatusRunning && !now.Before(rec.Token.ExpiresAt) {
			candidates = append(candidates, rec)
		}
	}
	slices.SortFunc(candidates, func(a, b *LeaseRecord) int {
		if a.Token.ExpiresAt.Before(b.Token.ExpiresAt) {
			return -1
		}
		if a.Token.ExpiresAt.After(b.Token.ExpiresAt) {
			return 1
		}
		return strings.Compare(a.Token.Key.String(), b.Token.Key.String())
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}

	claimed := make([]ReclaimedLease, 0, len(candidates))
	for _, rec := range candidates {
		item := ReclaimedLease{
			OwnerID:        rec.Token.Key.OwnerID,
			SessionID:      rec.Token.Key.SessionID,
			RunID:          rec.Token.RunID,
			PreviousNodeID: rec.Token.NodeID,
			PreviousFence:  rec.Token.FenceToken,
			ExpiredAt:      rec.Token.ExpiresAt,
			Policy:         policy,
		}
		switch policy {
		case PolicyMarkInterrupted:
			rec.Status = LeaseStatusInterruptedRecoverable
			rec.UpdatedAt = now
		case PolicyAutoResume:
			c.nextFence++
			newTok := spi.LeaseToken{
				Key:        rec.Token.Key,
				RunID:      rec.Token.RunID,
				NodeID:     claimNodeID,
				FenceToken: c.nextFence,
				AcquiredAt: now,
				ExpiresAt:  now.Add(resumeTTL),
			}
			rec.Token = newTok
			rec.TTL = resumeTTL
			rec.Status = LeaseStatusRunning
			rec.UpdatedAt = now
			item.NewToken = newTok
		}
		claimed = append(claimed, item)
	}
	return claimed, nil
}

// ActiveLeaseCount returns the number of unexpired running leases for ownerID
// (or across all owners when ownerID is empty).
func (c *MemoryCoordinator) ActiveLeaseCount(ownerID string) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock().UTC()
	n := 0
	for k, rec := range c.leases {
		if rec.Status != LeaseStatusRunning || !now.Before(rec.Token.ExpiresAt) {
			continue
		}
		if ownerID == "" || k.OwnerID == ownerID {
			n++
		}
	}
	return n
}

// GetLeaseRecord returns a snapshot of the stored lease record for key, if present.
func (c *MemoryCoordinator) GetLeaseRecord(key spi.RunKey) (LeaseRecord, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.leases[key]
	if !ok {
		return LeaseRecord{}, false
	}
	return *rec, true
}

// ForceExpireForTest advances a lease's ExpiresAt into the past for deterministic
// crash/split-brain testing without mutating global clocks.
func (c *MemoryCoordinator) ForceExpireForTest(key spi.RunKey, expiredAt time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.leases[key]
	if !ok {
		return false
	}
	rec.Token.ExpiresAt = expiredAt.UTC()
	return true
}

// ForceFenceForTest overwrites the stored fence token to simulate fencing takeover.
func (c *MemoryCoordinator) ForceFenceForTest(key spi.RunKey, newFence uint64, newNodeID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.leases[key]
	if !ok {
		return false
	}
	rec.Token.FenceToken = newFence
	if newNodeID != "" {
		rec.Token.NodeID = newNodeID
	}
	return true
}

func (c *MemoryCoordinator) pruneHistoryLocked(ownerID string, now time.Time) []time.Time {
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
