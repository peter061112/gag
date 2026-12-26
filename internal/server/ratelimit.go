package server

import (
	"context"
	"math"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/governance/quota"
	"github.com/peter061112/gag/pkg/spi"
)

type tokenBucket struct {
	tokens   float64
	lastTime time.Time
}

type userLimiter struct {
	mu           sync.Mutex
	qps          float64
	burst        float64
	maxConcTurns int
	clock        func() time.Time
	buckets      map[string]*tokenBucket
	activeTurns  map[string]int
}

func newUserLimiter(cfg RateLimitConfig, clock func() time.Time) *userLimiter {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	burst := float64(cfg.PerUserBurst)
	if cfg.PerUserQPS > 0 && burst <= 0 {
		burst = math.Max(1, math.Ceil(cfg.PerUserQPS))
	}
	return &userLimiter{
		qps:          cfg.PerUserQPS,
		burst:        burst,
		maxConcTurns: cfg.MaxConcurrentTurnsPerUser,
		clock:        clock,
		buckets:      make(map[string]*tokenBucket),
		activeTurns:  make(map[string]int),
	}
}

// AllowRequest enforces the per-user QPS token bucket. Returns (allowed, retryAfterSec).
func (l *userLimiter) AllowRequest(ownerID string) (bool, int) {
	if l == nil || l.qps <= 0 {
		return true, 0
	}
	if ownerID == "" {
		ownerID = "anonymous"
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.clock()
	b, ok := l.buckets[ownerID]
	if !ok {
		b = &tokenBucket{tokens: l.burst, lastTime: now}
		l.buckets[ownerID] = b
	} else {
		elapsed := now.Sub(b.lastTime).Seconds()
		if elapsed > 0 {
			b.tokens = math.Min(l.burst, b.tokens+elapsed*l.qps)
			b.lastTime = now
		}
	}

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}
	deficit := 1.0 - b.tokens
	waitSec := int(math.Ceil(deficit / l.qps))
	if waitSec < 1 {
		waitSec = 1
	}
	return false, waitSec
}

// AcquireTurn reserves a per-user concurrent turn slot. Returns a release function on success.
func (l *userLimiter) AcquireTurn(ownerID string) (func(), bool) {
	if l == nil || l.maxConcTurns <= 0 {
		return func() {}, true
	}
	if ownerID == "" {
		ownerID = "anonymous"
	}

	l.mu.Lock()
	if l.activeTurns[ownerID] >= l.maxConcTurns {
		l.mu.Unlock()
		return nil, false
	}
	l.activeTurns[ownerID]++
	l.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			if cur := l.activeTurns[ownerID]; cur <= 1 {
				delete(l.activeTurns, ownerID)
			} else {
				l.activeTurns[ownerID] = cur - 1
			}
			l.mu.Unlock()
		})
	}, true
}

func (l *userLimiter) ActiveTurns(ownerID string) int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.activeTurns[ownerID]
}

// reserveQuota validates FUN-133 quota budgets & concurrency slots for a turn start.
func reserveQuota(ctx context.Context, ledger *quota.HierarchicalLedger, p spi.Principal, sessionID, runID string) (spi.QuotaScope, func(), error) {
	if ledger == nil {
		return spi.QuotaScope{}, func() {}, nil
	}
	scope := spi.QuotaScope{
		TenantID:  p.TenantID,
		OwnerID:   p.OwnerID(),
		SessionID: sessionID,
		RunID:     runID,
	}
	_, err := ledger.Reserve(ctx, scope, quota.ReserveOptions{
		EstimatedTokens: 1,
		Slots:           1,
		Turns:           1,
		AcquireSession:  true,
		AcquireRun:      true,
	})
	if err != nil {
		return scope, nil, err
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			_ = ledger.ReleaseSlot(context.Background(), scope, runID)
		})
	}
	return scope, release, nil
}
