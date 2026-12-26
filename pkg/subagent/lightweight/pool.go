package lightweight

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/peter061112/gag/pkg/spi"
)

// PoolCapacityForEffort returns the canonical FUN-113 / FUN-109 subagentPool
// concurrency ceiling for the given effort tier and +ultra concurrency modifier:
// none=1, low=2, medium=3, high=4, xhigh=5, max=6, ultra=8, and high/xhigh/max+ultra=8.
func PoolCapacityForEffort(effort spi.EffortLevel, ultraConcurrent bool) int {
	if !effort.Valid() {
		effort = spi.EffortMedium
	}
	cap := effort.Limits(ultraConcurrent).SubagentPool
	if cap <= 0 {
		return 1
	}
	return cap
}

// ClampConcurrency narrows requested concurrency against poolCap.
// Values <= 0 use poolCap; values > poolCap are strictly clamped to poolCap.
func ClampConcurrency(requested, poolCap int) int {
	if poolCap <= 0 {
		poolCap = 1
	}
	if requested <= 0 || requested > poolCap {
		return poolCap
	}
	return requested
}

// SlotHook observes pool slot yield and reacquire lifecycle transitions for tracing/testing.
type SlotHook interface {
	OnSlotYield(subagentID string, depth int)
	OnSlotReacquire(subagentID string, depth int)
}

// SubagentPool is a turn-level bounded concurrency semaphore shared across all
// single and batched dispatch_subagent invocations. It supports safe slot yielding
// during nested max_depth > 1 waits so parent-waits-for-child cannot deadlock even
// at capacity 1.
type SubagentPool struct {
	capacity int
	sem      chan struct{}
	metrics  *Metrics

	active      atomic.Int64
	peakActive  atomic.Int64
	yieldsCount atomic.Int64

	hookMu sync.RWMutex
	hook   SlotHook
}

// NewSubagentPool creates a SubagentPool sized from effort and ultraConcurrent.
func NewSubagentPool(effort spi.EffortLevel, ultraConcurrent bool, metrics *Metrics) *SubagentPool {
	return NewSubagentPoolWithCapacity(PoolCapacityForEffort(effort, ultraConcurrent), metrics)
}

// NewSubagentPoolWithCapacity creates a SubagentPool with an explicit positive capacity.
func NewSubagentPoolWithCapacity(capacity int, metrics *Metrics) *SubagentPool {
	if capacity <= 0 {
		capacity = 1
	}
	return &SubagentPool{
		capacity: capacity,
		sem:      make(chan struct{}, capacity),
		metrics:  metrics,
	}
}

// SetSlotHook installs an optional SlotHook observer (safe for concurrent reads).
func (p *SubagentPool) SetSlotHook(hook SlotHook) {
	p.hookMu.Lock()
	p.hook = hook
	p.hookMu.Unlock()
}

func (p *SubagentPool) getHook() SlotHook {
	p.hookMu.RLock()
	h := p.hook
	p.hookMu.RUnlock()
	return h
}

// Capacity returns the configured maximum concurrency of the pool.
func (p *SubagentPool) Capacity() int {
	if p == nil {
		return 0
	}
	return p.capacity
}

// Active returns the current number of held pool slots.
func (p *SubagentPool) Active() int {
	if p == nil {
		return 0
	}
	return int(p.active.Load())
}

// PeakActive returns the high-water mark of simultaneously held pool slots.
func (p *SubagentPool) PeakActive() int {
	if p == nil {
		return 0
	}
	return int(p.peakActive.Load())
}

// YieldsCount returns the total number of parent slot yields performed for nested waits.
func (p *SubagentPool) YieldsCount() int64 {
	if p == nil {
		return 0
	}
	return p.yieldsCount.Load()
}

func (p *SubagentPool) acquireRaw(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	// Check cancellation first so already-canceled contexts fail fast even if slot is free.
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case p.sem <- struct{}{}:
		cur := p.active.Add(1)
		for {
			prev := p.peakActive.Load()
			if cur <= prev || p.peakActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *SubagentPool) releaseRaw() {
	p.active.Add(-1)
	<-p.sem
}

// batchLimiter optionally narrows concurrency within a single dispatch batch below pool.Capacity().
type batchLimiter struct {
	sem        chan struct{}
	active     atomic.Int64
	peakActive atomic.Int64
}

func newBatchLimiter(limit int) *batchLimiter {
	if limit <= 0 {
		limit = 1
	}
	return &batchLimiter{
		sem: make(chan struct{}, limit),
	}
}

func (b *batchLimiter) acquire(ctx context.Context) error {
	if b == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case b.sem <- struct{}{}:
		cur := b.active.Add(1)
		for {
			prev := b.peakActive.Load()
			if cur <= prev || b.peakActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *batchLimiter) release() {
	if b == nil {
		return
	}
	b.active.Add(-1)
	<-b.sem
}

// PoolSlot represents one acquired execution slot in SubagentPool (and optional
// batchLimiter). A running parent subagent yields its PoolSlot BEFORE blocking on
// nested children and reacquires it upon wakeup.
type PoolSlot struct {
	pool       *SubagentPool
	batch      *batchLimiter
	subagentID string
	depth      int

	mu   sync.Mutex
	held bool
}

// Acquire acquires a slot from the pool (and optional batch limiter).
func (p *SubagentPool) Acquire(ctx context.Context, subagentID string, depth int) (*PoolSlot, error) {
	return p.acquireWithBatch(ctx, nil, subagentID, depth)
}

func (p *SubagentPool) acquireWithBatch(ctx context.Context, batch *batchLimiter, subagentID string, depth int) (*PoolSlot, error) {
	if batch != nil {
		if err := batch.acquire(ctx); err != nil {
			return nil, err
		}
	}
	if err := p.acquireRaw(ctx); err != nil {
		if batch != nil {
			batch.release()
		}
		return nil, err
	}
	return &PoolSlot{
		pool:       p,
		batch:      batch,
		subagentID: subagentID,
		depth:      depth,
		held:       true,
	}, nil
}

// Held reports whether the slot is currently occupied by its owning goroutine.
func (s *PoolSlot) Held() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.held
}

// Yield releases the currently held pool slot (and batch slot if any) prior to a
// blocking nested wait. Returns true if a held slot was yielded.
func (s *PoolSlot) Yield() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	if !s.held {
		s.mu.Unlock()
		return false
	}
	s.held = false
	s.mu.Unlock()

	s.pool.releaseRaw()
	if s.batch != nil {
		s.batch.release()
	}
	s.pool.yieldsCount.Add(1)
	if s.pool.metrics != nil {
		s.pool.metrics.IncPoolSlotYield()
	}
	if h := s.pool.getHook(); h != nil {
		h.OnSlotYield(s.subagentID, s.depth)
	}
	return true
}

// Reacquire re-acquires a previously yielded pool slot (and batch slot if any)
// after nested child completion. Safe to call even if already held (no-op).
func (s *PoolSlot) Reacquire(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.held {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	if s.batch != nil {
		if err := s.batch.acquire(ctx); err != nil {
			return err
		}
	}
	if err := s.pool.acquireRaw(ctx); err != nil {
		if s.batch != nil {
			s.batch.release()
		}
		return err
	}

	s.mu.Lock()
	s.held = true
	s.mu.Unlock()

	if h := s.pool.getHook(); h != nil {
		h.OnSlotReacquire(s.subagentID, s.depth)
	}
	return nil
}

// Release idempotently frees the slot if currently held (safe in defer after Yield/cancel).
func (s *PoolSlot) Release() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.held {
		s.mu.Unlock()
		return
	}
	s.held = false
	s.mu.Unlock()

	s.pool.releaseRaw()
	if s.batch != nil {
		s.batch.release()
	}
}

type slotContextKey struct{}

// ContextWithSlot attaches slot to ctx so nested Wait/WaitBatch calls automatically
// yield and reacquire the parent's pool slot.
func ContextWithSlot(ctx context.Context, slot *PoolSlot) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, slotContextKey{}, slot)
}

// SlotFromContext extracts the running subagent's PoolSlot from ctx, if any.
func SlotFromContext(ctx context.Context) (*PoolSlot, bool) {
	if ctx == nil {
		return nil, false
	}
	slot, ok := ctx.Value(slotContextKey{}).(*PoolSlot)
	return slot, ok && slot != nil
}
