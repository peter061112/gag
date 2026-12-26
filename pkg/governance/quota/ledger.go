package quota

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

const (
	defaultSoftThresholdRatio = 0.80
	defaultRetryAfter         = 60 * time.Second
	floatEpsilon              = 1e-12
)

// Compile-time assertion that *HierarchicalLedger implements spi.QuotaLedger.
var _ spi.QuotaLedger = (*HierarchicalLedger)(nil)

// Limits defines multi-dimensional hard limits and soft warning threshold for a scope tier.
type Limits struct {
	MaxTokens          int64         `json:"max_tokens,omitempty" toml:"max_tokens"`
	MaxCostUSD         float64       `json:"max_cost_usd,omitempty" toml:"max_cost_usd"`
	MaxToolCalls       int64         `json:"max_tool_calls,omitempty" toml:"max_tool_calls"`
	MaxTurns           int64         `json:"max_turns,omitempty" toml:"max_turns"`
	MaxSlots           int           `json:"max_slots,omitempty" toml:"max_slots"`
	MaxActiveSessions  int           `json:"max_active_sessions,omitempty" toml:"max_active_sessions"`
	MaxConcurrentRuns  int           `json:"max_concurrent_runs,omitempty" toml:"max_concurrent_runs"`
	MaxWallTime        time.Duration `json:"max_wall_time,omitempty" toml:"max_wall_time"`
	SoftThresholdRatio float64       `json:"soft_threshold_ratio,omitempty" toml:"soft_threshold_ratio"`
	RetryAfter         time.Duration `json:"retry_after,omitempty" toml:"retry_after"`
}

func normalizeLimits(l Limits) Limits {
	if l.SoftThresholdRatio <= 0 || l.SoftThresholdRatio >= 1 {
		l.SoftThresholdRatio = defaultSoftThresholdRatio
	}
	if l.RetryAfter <= 0 {
		l.RetryAfter = defaultRetryAfter
	}
	return l
}

// ReserveOptions configures an extended pre-execution admission check.
type ReserveOptions struct {
	EstimatedTokens  int64
	EstimatedCostUSD float64
	Slots            int
	ToolCalls        int64
	Turns            int64
	AcquireSession   bool
	AcquireRun       bool
	LeafEntryID      string
}

// ReservationResult wraps the spi.QuotaReservation with any newly crossed soft warnings.
type ReservationResult struct {
	Reservation  spi.QuotaReservation
	SoftWarnings []SoftWarning
}

// TierSnapshot reports comprehensive consumption and limits for one scope level.
type TierSnapshot struct {
	Level               ScopeLevel        `json:"level"`
	Snapshot            spi.QuotaSnapshot `json:"snapshot"`
	InputTokens         int64             `json:"input_tokens"`
	OutputTokens        int64             `json:"output_tokens"`
	CacheReadTokens     int64             `json:"cache_read_tokens"`
	CacheWriteTokens    int64             `json:"cache_write_tokens"`
	ReasoningTokens     int64             `json:"reasoning_tokens"`
	UsedToolCalls       int64             `json:"used_tool_calls"`
	LimitToolCalls      int64             `json:"limit_tool_calls"`
	UsedTurns           int64             `json:"used_turns"`
	LimitTurns          int64             `json:"limit_turns"`
	ActiveSessions      int               `json:"active_sessions"`
	LimitActiveSessions int               `json:"limit_active_sessions"`
	ConcurrentRuns      int               `json:"concurrent_runs"`
	LimitConcurrentRuns int               `json:"limit_concurrent_runs"`
	WallTimeElapsed     time.Duration     `json:"wall_time_elapsed"`
	LimitWallTime       time.Duration     `json:"limit_wall_time"`
}

// LedgerConfig configures a HierarchicalLedger.
type LedgerConfig struct {
	Catalog       *PricingCatalog
	Metrics       *telemetry.StandardMetrics
	Registry      *telemetry.Registry // optional registry for gag_quota_estimated_cost_total
	AuditSink     audit.Sink
	Clock         func() time.Time
	OnSoftWarning func(SoftWarning)
}

type scopeTier struct {
	level ScopeLevel
	scope spi.QuotaScope
	key   string
}

type tierBucket struct {
	level            ScopeLevel
	scope            spi.QuotaScope
	limits           Limits
	limitsConfigured bool

	inputTokens      int64
	outputTokens     int64
	cacheReadTokens  int64
	cacheWriteTokens int64
	reasoningTokens  int64
	usedTokens       int64
	usedCostUSD      float64
	usedToolCalls    int64
	usedTurns        int64
	activeSlots      int

	activeSessionSet map[string]struct{}
	activeRunSet     map[string]struct{}

	startedAt     time.Time
	hasCostRecord bool
	allCostKnown  bool
	anyEstimated  bool
	softEmitted   map[string]bool // keyed by dimension
	updatedAt     time.Time
}

type activeSlotLease struct {
	tiers      []scopeTier
	slots      int
	sessionID  string
	runID      string
	hasSession bool
	hasRun     bool
}

type cancelRegistration struct {
	id     uint64
	scope  spi.QuotaScope
	cancel context.CancelFunc
}

// HierarchicalLedger is a thread-safe, 4-level atomic budget and concurrency ledger
// (Tenant -> User -> Session -> SingleRun) supporting atomic parent+subagent
// aggregation, real-vs-estimated pricing, soft/hard thresholds, non-weakening
// TightenLimits, cascade cancellation, and Prometheus/Audit observability.
type HierarchicalLedger struct {
	mu             sync.Mutex
	buckets        map[string]*tierBucket
	runSlots       map[string]*activeSlotLease // keyed by runID (or reservationID)
	cancels        map[uint64]cancelRegistration
	seq            atomic.Uint64
	catalog        *PricingCatalog
	metrics        *telemetry.StandardMetrics
	estCostCounter *telemetry.CounterVec
	auditSink      audit.Sink
	clock          func() time.Time
	onSoftWarning  func(SoftWarning)
}

// NewHierarchicalLedger constructs a new 4-level atomic HierarchicalLedger.
func NewHierarchicalLedger(cfg LedgerConfig) (*HierarchicalLedger, error) {
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	var estCounter *telemetry.CounterVec
	if cfg.Registry != nil {
		var err error
		estCounter, err = cfg.Registry.RegisterCounterVec(telemetry.MetricOpts{
			Name: "gag_quota_estimated_cost_total",
			Help: "Total number of usage commits whose USD cost was estimated from the model pricing catalog.",
		})
		if err != nil {
			return nil, err
		}
	}
	return &HierarchicalLedger{
		buckets:        make(map[string]*tierBucket),
		runSlots:       make(map[string]*activeSlotLease),
		cancels:        make(map[uint64]cancelRegistration),
		catalog:        cfg.Catalog,
		metrics:        cfg.Metrics,
		estCostCounter: estCounter,
		auditSink:      cfg.AuditSink,
		clock:          clk,
		onSoftWarning:  cfg.OnSoftWarning,
	}, nil
}

// SetLimits sets or updates the quota limits for the deepest non-empty level of scope.
// Raising limits above current consumption allows seamless --resume recovery.
func (l *HierarchicalLedger) SetLimits(scope spi.QuotaScope, limits Limits) error {
	tiers := decomposeScope(scope)
	if len(tiers) == 0 {
		return ErrInvalidScope
	}
	target := tiers[len(tiers)-1]
	norm := normalizeLimits(limits)

	l.mu.Lock()
	defer l.mu.Unlock()

	b := l.getOrCreateLocked(target)
	b.limits = norm
	b.limitsConfigured = true
	b.updatedAt = l.clock().UTC()

	// Reset one-shot soft warning latches for any dimension that is now back below threshold.
	l.reconcileSoftLatchesLocked(b)
	l.publishLimitMetricsLocked(b)
	return nil
}

// TightenLimits validates and applies candidate limits for scope, enforcing the
// non-weakening security invariant: lower-priority configs (e.g. repo .gag/config.toml)
// can ONLY tighten limits and can NEVER raise an existing or ancestor (Tenant/User/Session)
// hard ceiling or relax the soft warning threshold ratio.
func (l *HierarchicalLedger) TightenLimits(ctx context.Context, scope spi.QuotaScope, candidate Limits) (Limits, error) {
	tiers := decomposeScope(scope)
	if len(tiers) == 0 {
		return Limits{}, ErrInvalidScope
	}
	target := tiers[len(tiers)-1]

	l.mu.Lock()

	// Inspect every ancestor tier AND any existing ceiling on target itself.
	for _, tier := range tiers {
		existing, ok := l.buckets[tier.key]
		if !ok || !existing.limitsConfigured {
			continue
		}
		if reason := detectCeilingViolation(existing.limits, candidate); reason != "" {
			l.recordRejectionLocked(ctx, target.level, scope, "ceiling_violation", reason)
			l.mu.Unlock()
			return Limits{}, fmt.Errorf("%w: %s ceiling (%s)", ErrQuotaCeilingViolation, tier.level, reason)
		}
	}

	b := l.getOrCreateLocked(target)
	merged := mergeTightenedLimits(b.limits, candidate, b.limitsConfigured)
	// Also inherit strictest soft ratio from ancestors if unset.
	for _, tier := range tiers[:len(tiers)-1] {
		if anc, ok := l.buckets[tier.key]; ok && anc.limitsConfigured {
			if anc.limits.SoftThresholdRatio > 0 && anc.limits.SoftThresholdRatio < merged.SoftThresholdRatio {
				merged.SoftThresholdRatio = anc.limits.SoftThresholdRatio
			}
		}
	}
	b.limits = normalizeLimits(merged)
	b.limitsConfigured = true
	b.updatedAt = l.clock().UTC()
	l.reconcileSoftLatchesLocked(b)
	l.publishLimitMetricsLocked(b)
	out := b.limits
	l.mu.Unlock()
	return out, nil
}

func detectCeilingViolation(parent, cand Limits) string {
	if parent.MaxTokens > 0 && cand.MaxTokens > parent.MaxTokens {
		return fmt.Sprintf("max_tokens %d exceeds parent ceiling %d", cand.MaxTokens, parent.MaxTokens)
	}
	if parent.MaxCostUSD > 0 && cand.MaxCostUSD > parent.MaxCostUSD+floatEpsilon {
		return fmt.Sprintf("max_cost_usd %.4f exceeds parent ceiling %.4f", cand.MaxCostUSD, parent.MaxCostUSD)
	}
	if parent.MaxToolCalls > 0 && cand.MaxToolCalls > parent.MaxToolCalls {
		return fmt.Sprintf("max_tool_calls %d exceeds parent ceiling %d", cand.MaxToolCalls, parent.MaxToolCalls)
	}
	if parent.MaxTurns > 0 && cand.MaxTurns > parent.MaxTurns {
		return fmt.Sprintf("max_turns %d exceeds parent ceiling %d", cand.MaxTurns, parent.MaxTurns)
	}
	if parent.MaxSlots > 0 && cand.MaxSlots > parent.MaxSlots {
		return fmt.Sprintf("max_slots %d exceeds parent ceiling %d", cand.MaxSlots, parent.MaxSlots)
	}
	if parent.MaxActiveSessions > 0 && cand.MaxActiveSessions > parent.MaxActiveSessions {
		return fmt.Sprintf("max_active_sessions %d exceeds parent ceiling %d", cand.MaxActiveSessions, parent.MaxActiveSessions)
	}
	if parent.MaxConcurrentRuns > 0 && cand.MaxConcurrentRuns > parent.MaxConcurrentRuns {
		return fmt.Sprintf("max_concurrent_runs %d exceeds parent ceiling %d", cand.MaxConcurrentRuns, parent.MaxConcurrentRuns)
	}
	if parent.MaxWallTime > 0 && cand.MaxWallTime > parent.MaxWallTime {
		return fmt.Sprintf("max_wall_time %s exceeds parent ceiling %s", cand.MaxWallTime, parent.MaxWallTime)
	}
	if parent.SoftThresholdRatio > 0 && cand.SoftThresholdRatio > parent.SoftThresholdRatio+floatEpsilon {
		return fmt.Sprintf("soft_threshold_ratio %.3f exceeds parent ceiling %.3f", cand.SoftThresholdRatio, parent.SoftThresholdRatio)
	}
	return ""
}

func mergeTightenedLimits(existing, cand Limits, hasExisting bool) Limits {
	if !hasExisting {
		return cand
	}
	out := existing
	if cand.MaxTokens > 0 && (out.MaxTokens == 0 || cand.MaxTokens < out.MaxTokens) {
		out.MaxTokens = cand.MaxTokens
	}
	if cand.MaxCostUSD > 0 && (out.MaxCostUSD == 0 || cand.MaxCostUSD < out.MaxCostUSD) {
		out.MaxCostUSD = cand.MaxCostUSD
	}
	if cand.MaxToolCalls > 0 && (out.MaxToolCalls == 0 || cand.MaxToolCalls < out.MaxToolCalls) {
		out.MaxToolCalls = cand.MaxToolCalls
	}
	if cand.MaxTurns > 0 && (out.MaxTurns == 0 || cand.MaxTurns < out.MaxTurns) {
		out.MaxTurns = cand.MaxTurns
	}
	if cand.MaxSlots > 0 && (out.MaxSlots == 0 || cand.MaxSlots < out.MaxSlots) {
		out.MaxSlots = cand.MaxSlots
	}
	if cand.MaxActiveSessions > 0 && (out.MaxActiveSessions == 0 || cand.MaxActiveSessions < out.MaxActiveSessions) {
		out.MaxActiveSessions = cand.MaxActiveSessions
	}
	if cand.MaxConcurrentRuns > 0 && (out.MaxConcurrentRuns == 0 || cand.MaxConcurrentRuns < out.MaxConcurrentRuns) {
		out.MaxConcurrentRuns = cand.MaxConcurrentRuns
	}
	if cand.MaxWallTime > 0 && (out.MaxWallTime == 0 || cand.MaxWallTime < out.MaxWallTime) {
		out.MaxWallTime = cand.MaxWallTime
	}
	if cand.SoftThresholdRatio > 0 && cand.SoftThresholdRatio < 1 && (out.SoftThresholdRatio == 0 || cand.SoftThresholdRatio < out.SoftThresholdRatio) {
		out.SoftThresholdRatio = cand.SoftThresholdRatio
	}
	if cand.RetryAfter > 0 {
		out.RetryAfter = cand.RetryAfter
	}
	return out
}

// RegisterRunCancel registers a cancellation callback for a run (parent or subagent)
// so any hard quota exhaustion across its hierarchy cascades cancellation immediately.
func (l *HierarchicalLedger) RegisterRunCancel(scope spi.QuotaScope, cancel context.CancelFunc) (unregister func()) {
	if cancel == nil {
		return func() {}
	}
	id := l.seq.Add(1)
	l.mu.Lock()
	l.cancels[id] = cancelRegistration{
		id:     id,
		scope:  scope,
		cancel: cancel,
	}
	l.mu.Unlock()
	return func() {
		l.mu.Lock()
		delete(l.cancels, id)
		l.mu.Unlock()
	}
}

// CheckAndReserve implements spi.QuotaLedger, atomically validating all 4 tiers
// (Tenant -> User -> Session -> SingleRun) before reserving any slot.
func (l *HierarchicalLedger) CheckAndReserve(ctx context.Context, scope spi.QuotaScope, req spi.QuotaReserveRequest) (spi.QuotaReservation, error) {
	res, err := l.Reserve(ctx, scope, ReserveOptions{
		EstimatedTokens:  req.EstimatedTokens,
		EstimatedCostUSD: req.EstimatedCostUSD,
		Slots:            req.Slots,
	})
	if err != nil {
		return spi.QuotaReservation{}, err
	}
	return res.Reservation, nil
}

// Reserve performs an extended 4-level atomic admission check covering tokens,
// USD cost, tool calls, turns, slots, active sessions, concurrent runs, and wall time.
func (l *HierarchicalLedger) Reserve(ctx context.Context, scope spi.QuotaScope, opts ReserveOptions) (ReservationResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return ReservationResult{}, ctx.Err()
	}
	tiers := decomposeScope(scope)
	if len(tiers) == 0 {
		return ReservationResult{}, ErrInvalidScope
	}

	l.mu.Lock()
	now := l.clock().UTC()

	// Phase 1: Atomic validation across EVERY hierarchy tier before mutating state.
	for _, tier := range tiers {
		b := l.getOrCreateLocked(tier)
		if err := l.checkHardLimitsLocked(b, scope, opts, now); err != nil {
			l.recordRejectionLocked(ctx, tier.level, scope, err.Dimension, err.Error())
			cancels := l.collectCascadingCancelsLocked(tier)
			l.mu.Unlock()
			invokeCancels(cancels)
			return ReservationResult{}, err
		}
	}

	// Phase 2: All tiers passed; apply slot/session/run reservations atomically.
	resID := fmt.Sprintf("qres-%d", l.seq.Add(1))
	leaseKey := scope.RunID
	if leaseKey == "" {
		leaseKey = resID
	}

	var warnings []SoftWarning
	for _, tier := range tiers {
		b := l.getOrCreateLocked(tier)
		if b.startedAt.IsZero() {
			b.startedAt = now
		}
		if opts.Slots > 0 {
			b.activeSlots += opts.Slots
		}
		if opts.AcquireSession && scope.SessionID != "" {
			b.activeSessionSet[scope.SessionID] = struct{}{}
		}
		if opts.AcquireRun && scope.RunID != "" {
			b.activeRunSet[scope.RunID] = struct{}{}
		}
		b.updatedAt = now

		warnings = append(warnings, l.detectNewSoftWarningsLocked(b, opts.EstimatedTokens, opts.EstimatedCostUSD, opts.ToolCalls, opts.Turns)...)
		l.publishUsedMetricsLocked(b)
	}

	if opts.Slots > 0 || (opts.AcquireSession && scope.SessionID != "") || (opts.AcquireRun && scope.RunID != "") {
		if existing, ok := l.runSlots[leaseKey]; ok {
			existing.slots += opts.Slots
			if opts.AcquireSession && scope.SessionID != "" {
				existing.hasSession = true
				existing.sessionID = scope.SessionID
			}
			if opts.AcquireRun && scope.RunID != "" {
				existing.hasRun = true
				existing.runID = scope.RunID
			}
		} else {
			l.runSlots[leaseKey] = &activeSlotLease{
				tiers:      tiers,
				slots:      opts.Slots,
				sessionID:  scope.SessionID,
				runID:      scope.RunID,
				hasSession: opts.AcquireSession && scope.SessionID != "",
				hasRun:     opts.AcquireRun && scope.RunID != "",
			}
		}
	}

	cb := l.onSoftWarning
	l.mu.Unlock()

	if cb != nil {
		for _, w := range warnings {
			cb(w)
		}
	}

	return ReservationResult{
		Reservation: spi.QuotaReservation{
			ID:              resID,
			Scope:           scope,
			ReservedTokens:  opts.EstimatedTokens,
			ReservedCostUSD: opts.EstimatedCostUSD,
			Slots:           opts.Slots,
			SoftWarning:     len(warnings) > 0,
		},
		SoftWarnings: warnings,
	}, nil
}

// Commit implements spi.QuotaLedger by settling step usage across all 4 hierarchy levels.
func (l *HierarchicalLedger) Commit(ctx context.Context, scope spi.QuotaScope, usage spi.QuotaCommit) error {
	_, err := l.CommitUsage(ctx, scope, UsageDelta{
		ReservationID:    usage.ReservationID,
		RunID:            scope.RunID,
		InputTokens:      usage.InputTokens,
		OutputTokens:     usage.OutputTokens,
		CacheReadTokens:  usage.CacheReadTokens,
		CacheWriteTokens: usage.CacheWriteTokens,
		CostUSD:          usage.CostUSD,
		CostKnown:        usage.CostKnown,
		Estimated:        usage.Estimated,
		ReleaseSlots:     usage.ReleaseSlots,
	})
	return err
}

// CommitUsage atomically settles token, cost, tool-call, and turn usage across all
// non-empty ancestor levels (Tenant, User, Session, SingleRun), resolving real vs
// catalog-estimated pricing, emitting one-shot soft warnings, and cascading cancel
// if any tier crosses >= 100%.
func (l *HierarchicalLedger) CommitUsage(ctx context.Context, scope spi.QuotaScope, delta UsageDelta) ([]SoftWarning, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	tiers := decomposeScope(scope)
	if len(tiers) == 0 {
		return nil, ErrInvalidScope
	}

	costRes := ResolveCost(delta, l.catalog)
	totalTokens := delta.TotalTokens()

	l.mu.Lock()
	now := l.clock().UTC()

	var warnings []SoftWarning
	var cancels []context.CancelFunc

	for _, tier := range tiers {
		b := l.getOrCreateLocked(tier)
		if b.startedAt.IsZero() {
			b.startedAt = now
		}
		b.inputTokens += delta.InputTokens
		b.outputTokens += delta.OutputTokens
		b.cacheReadTokens += delta.CacheReadTokens
		b.cacheWriteTokens += delta.CacheWriteTokens
		b.reasoningTokens += delta.ReasoningTokens
		b.usedTokens += totalTokens
		b.usedToolCalls += delta.ToolCalls
		b.usedTurns += delta.Turns

		if costRes.CostKnown {
			b.usedCostUSD += costRes.CostUSD
		}
		if !b.hasCostRecord {
			b.hasCostRecord = true
			b.allCostKnown = costRes.CostKnown
		} else if !costRes.CostKnown {
			b.allCostKnown = false
		}
		if costRes.Estimated {
			b.anyEstimated = true
		}

		if delta.ReleaseSlots > 0 {
			b.activeSlots -= delta.ReleaseSlots
			if b.activeSlots < 0 {
				b.activeSlots = 0
			}
		}

		b.updatedAt = now
		warnings = append(warnings, l.detectNewSoftWarningsLocked(b, 0, 0, 0, 0)...)
		l.publishUsedMetricsLocked(b)

		// If this commit pushed any tier to >= 100%, cascade cancellation immediately
		// to sibling subagents sharing this budget!
		if l.isHardExhaustedLocked(b, now) {
			cancels = append(cancels, l.collectCascadingCancelsLocked(tier)...)
		}
	}

	if delta.ReleaseSlots > 0 {
		leaseKey := delta.RunID
		if leaseKey == "" {
			leaseKey = scope.RunID
		}
		if leaseKey == "" {
			leaseKey = delta.ReservationID
		}
		if lease, ok := l.runSlots[leaseKey]; ok {
			lease.slots -= delta.ReleaseSlots
			if lease.slots <= 0 {
				lease.slots = 0
			}
		}
	}

	if costRes.Estimated && l.estCostCounter != nil {
		l.estCostCounter.Inc()
	}

	cb := l.onSoftWarning
	l.mu.Unlock()

	if len(cancels) > 0 {
		invokeCancels(cancels)
	}
	if cb != nil {
		for _, w := range warnings {
			cb(w)
		}
	}
	return warnings, nil
}

// ReleaseSlot idempotently releases all active slots, concurrent run markers, and
// active session markers held by runID across all tiers. Safe to call in defer/panic recovery.
func (l *HierarchicalLedger) ReleaseSlot(ctx context.Context, scope spi.QuotaScope, runID string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	key := runID
	if key == "" {
		key = scope.RunID
	}
	if key == "" {
		return nil
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	lease, ok := l.runSlots[key]
	if !ok {
		return nil
	}
	delete(l.runSlots, key)

	now := l.clock().UTC()
	for _, tier := range lease.tiers {
		b, exists := l.buckets[tier.key]
		if !exists {
			continue
		}
		if lease.slots > 0 {
			b.activeSlots -= lease.slots
			if b.activeSlots < 0 {
				b.activeSlots = 0
			}
		}
		if lease.hasRun && lease.runID != "" {
			delete(b.activeRunSet, lease.runID)
		}
		if lease.hasSession && lease.sessionID != "" {
			delete(b.activeSessionSet, lease.sessionID)
		}
		b.updatedAt = now
		l.publishUsedMetricsLocked(b)
	}
	return nil
}

// CheckContinue is the collaborative FUN-109 hook executed before each LLM turn
// and mutating tool call. It returns a one-shot *SoftWarning if any tier crossed
// its soft warning ratio, or *QuotaExceededError (and cascades cancel) if any tier
// reached >= 100% of tokens, cost, tool calls, turns, or MaxWallTime.
func (l *HierarchicalLedger) CheckContinue(ctx context.Context, scope spi.QuotaScope, leafEntryID string) (*SoftWarning, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	tiers := decomposeScope(scope)
	if len(tiers) == 0 {
		return nil, ErrInvalidScope
	}

	l.mu.Lock()
	now := l.clock().UTC()

	var firstWarning *SoftWarning
	for _, tier := range tiers {
		b := l.getOrCreateLocked(tier)
		if err := l.checkHardLimitsLocked(b, scope, ReserveOptions{LeafEntryID: leafEntryID}, now); err != nil {
			l.recordRejectionLocked(ctx, tier.level, scope, err.Dimension, err.Error())
			cancels := l.collectCascadingCancelsLocked(tier)
			l.mu.Unlock()
			invokeCancels(cancels)
			return nil, err
		}
		ws := l.detectNewSoftWarningsLocked(b, 0, 0, 0, 0)
		if firstWarning == nil && len(ws) > 0 {
			w := ws[0]
			firstWarning = &w
		}
	}

	cb := l.onSoftWarning
	l.mu.Unlock()

	if firstWarning != nil && cb != nil {
		cb(*firstWarning)
	}
	return firstWarning, nil
}

// Snapshot implements spi.QuotaLedger for the deepest non-empty tier of scope.
func (l *HierarchicalLedger) Snapshot(ctx context.Context, scope spi.QuotaScope) (spi.QuotaSnapshot, error) {
	ds, err := l.DetailedSnapshot(ctx, scope)
	if err != nil {
		return spi.QuotaSnapshot{}, err
	}
	return ds.Snapshot, nil
}

// DetailedSnapshot returns the full TierSnapshot (including token breakdown, tool calls,
// turns, active sessions, concurrent runs, and wall time) for scope.
func (l *HierarchicalLedger) DetailedSnapshot(ctx context.Context, scope spi.QuotaScope) (TierSnapshot, error) {
	if ctx != nil && ctx.Err() != nil {
		return TierSnapshot{}, ctx.Err()
	}
	tiers := decomposeScope(scope)
	if len(tiers) == 0 {
		return TierSnapshot{}, ErrInvalidScope
	}
	target := tiers[len(tiers)-1]

	l.mu.Lock()
	defer l.mu.Unlock()

	b := l.getOrCreateLocked(target)
	now := l.clock().UTC()
	var elapsed time.Duration
	if !b.startedAt.IsZero() && now.After(b.startedAt) {
		elapsed = now.Sub(b.startedAt)
	}

	return TierSnapshot{
		Level: target.level,
		Snapshot: spi.QuotaSnapshot{
			Scope:            target.scope,
			UsedTokens:       b.usedTokens,
			LimitTokens:      b.limits.MaxTokens,
			UsedCostUSD:      b.usedCostUSD,
			LimitCostUSD:     b.limits.MaxCostUSD,
			ActiveSlots:      b.activeSlots,
			LimitSlots:       b.limits.MaxSlots,
			CostKnown:        b.hasCostRecord && b.allCostKnown,
			Estimated:        b.anyEstimated,
			SoftThresholdHit: len(b.softEmitted) > 0,
			UpdatedAt:        b.updatedAt,
		},
		InputTokens:         b.inputTokens,
		OutputTokens:        b.outputTokens,
		CacheReadTokens:     b.cacheReadTokens,
		CacheWriteTokens:    b.cacheWriteTokens,
		ReasoningTokens:     b.reasoningTokens,
		UsedToolCalls:       b.usedToolCalls,
		LimitToolCalls:      b.limits.MaxToolCalls,
		UsedTurns:           b.usedTurns,
		LimitTurns:          b.limits.MaxTurns,
		ActiveSessions:      len(b.activeSessionSet),
		LimitActiveSessions: b.limits.MaxActiveSessions,
		ConcurrentRuns:      len(b.activeRunSet),
		LimitConcurrentRuns: b.limits.MaxConcurrentRuns,
		WallTimeElapsed:     elapsed,
		LimitWallTime:       b.limits.MaxWallTime,
	}, nil
}

func (l *HierarchicalLedger) checkHardLimitsLocked(b *tierBucket, fullScope spi.QuotaScope, opts ReserveOptions, now time.Time) *QuotaExceededError {
	mkErr := func(dim string, used, limit float64, detail string) *QuotaExceededError {
		return &QuotaExceededError{
			Level:       b.level,
			Scope:       fullScope,
			Dimension:   dim,
			Used:        used,
			Limit:       limit,
			Estimated:   b.anyEstimated,
			CostKnown:   b.hasCostRecord && b.allCostKnown,
			RetryAfter:  b.limits.RetryAfter,
			LeafEntryID: opts.LeafEntryID,
			Resumable:   true,
			CLIExitCode: CLIExitCodeQuotaExceeded,
			HTTPStatus:  HTTPStatusQuotaExceeded,
			Detail:      detail,
		}
	}

	if b.limits.MaxWallTime > 0 && !b.startedAt.IsZero() {
		elapsed := now.Sub(b.startedAt)
		if elapsed >= b.limits.MaxWallTime {
			return mkErr(DimWallTime, elapsed.Seconds(), b.limits.MaxWallTime.Seconds(), "wall time limit reached")
		}
	}

	if b.limits.MaxActiveSessions > 0 && opts.AcquireSession && fullScope.SessionID != "" {
		if _, already := b.activeSessionSet[fullScope.SessionID]; !already && len(b.activeSessionSet)+1 > b.limits.MaxActiveSessions {
			return mkErr(DimActiveSessions, float64(len(b.activeSessionSet)), float64(b.limits.MaxActiveSessions), "max active sessions exceeded")
		}
	}

	if b.limits.MaxConcurrentRuns > 0 && opts.AcquireRun && fullScope.RunID != "" {
		if _, already := b.activeRunSet[fullScope.RunID]; !already && len(b.activeRunSet)+1 > b.limits.MaxConcurrentRuns {
			return mkErr(DimConcurrentRuns, float64(len(b.activeRunSet)), float64(b.limits.MaxConcurrentRuns), "max concurrent runs exceeded")
		}
	}

	if b.limits.MaxSlots > 0 && opts.Slots > 0 && b.activeSlots+opts.Slots > b.limits.MaxSlots {
		return mkErr(DimSlots, float64(b.activeSlots), float64(b.limits.MaxSlots), "concurrency slot limit exceeded")
	}

	if b.limits.MaxTokens > 0 {
		if b.usedTokens >= b.limits.MaxTokens || (opts.EstimatedTokens > 0 && b.usedTokens+opts.EstimatedTokens > b.limits.MaxTokens) {
			return mkErr(DimTokens, float64(b.usedTokens), float64(b.limits.MaxTokens), "token budget exhausted")
		}
	}

	if b.limits.MaxCostUSD > 0 {
		if b.usedCostUSD+floatEpsilon >= b.limits.MaxCostUSD || (opts.EstimatedCostUSD > 0 && b.usedCostUSD+opts.EstimatedCostUSD > b.limits.MaxCostUSD+floatEpsilon) {
			return mkErr(DimCostUSD, b.usedCostUSD, b.limits.MaxCostUSD, "USD cost budget exhausted")
		}
	}

	if b.limits.MaxToolCalls > 0 {
		if b.usedToolCalls >= b.limits.MaxToolCalls || (opts.ToolCalls > 0 && b.usedToolCalls+opts.ToolCalls > b.limits.MaxToolCalls) {
			return mkErr(DimToolCalls, float64(b.usedToolCalls), float64(b.limits.MaxToolCalls), "tool call quota exhausted")
		}
	}

	if b.limits.MaxTurns > 0 {
		if b.usedTurns >= b.limits.MaxTurns || (opts.Turns > 0 && b.usedTurns+opts.Turns > b.limits.MaxTurns) {
			return mkErr(DimTurns, float64(b.usedTurns), float64(b.limits.MaxTurns), "turn quota exhausted")
		}
	}

	return nil
}

func (l *HierarchicalLedger) isHardExhaustedLocked(b *tierBucket, now time.Time) bool {
	if b.limits.MaxTokens > 0 && b.usedTokens >= b.limits.MaxTokens {
		return true
	}
	if b.limits.MaxCostUSD > 0 && b.usedCostUSD+floatEpsilon >= b.limits.MaxCostUSD {
		return true
	}
	if b.limits.MaxToolCalls > 0 && b.usedToolCalls >= b.limits.MaxToolCalls {
		return true
	}
	if b.limits.MaxTurns > 0 && b.usedTurns >= b.limits.MaxTurns {
		return true
	}
	if b.limits.MaxWallTime > 0 && !b.startedAt.IsZero() && now.Sub(b.startedAt) >= b.limits.MaxWallTime {
		return true
	}
	return false
}

func (l *HierarchicalLedger) detectNewSoftWarningsLocked(b *tierBucket, extraTokens int64, extraCost float64, extraTools, extraTurns int64) []SoftWarning {
	ratio := b.limits.SoftThresholdRatio
	if ratio <= 0 || ratio >= 1 {
		ratio = defaultSoftThresholdRatio
	}
	var out []SoftWarning

	check := func(dim string, used, limit float64) {
		if limit <= 0 || b.softEmitted[dim] {
			return
		}
		if used+floatEpsilon >= ratio*limit {
			b.softEmitted[dim] = true
			out = append(out, buildSoftWarning(b.level, b.scope, dim, used, limit, used/limit, b.anyEstimated))
		}
	}

	check(DimTokens, float64(b.usedTokens+extraTokens), float64(b.limits.MaxTokens))
	check(DimCostUSD, b.usedCostUSD+extraCost, b.limits.MaxCostUSD)
	check(DimToolCalls, float64(b.usedToolCalls+extraTools), float64(b.limits.MaxToolCalls))
	check(DimTurns, float64(b.usedTurns+extraTurns), float64(b.limits.MaxTurns))
	return out
}

func (l *HierarchicalLedger) reconcileSoftLatchesLocked(b *tierBucket) {
	ratio := b.limits.SoftThresholdRatio
	if ratio <= 0 || ratio >= 1 {
		ratio = defaultSoftThresholdRatio
	}
	if b.limits.MaxTokens > 0 && float64(b.usedTokens)+floatEpsilon < ratio*float64(b.limits.MaxTokens) {
		delete(b.softEmitted, DimTokens)
	}
	if b.limits.MaxCostUSD > 0 && b.usedCostUSD+floatEpsilon < ratio*b.limits.MaxCostUSD {
		delete(b.softEmitted, DimCostUSD)
	}
	if b.limits.MaxToolCalls > 0 && float64(b.usedToolCalls)+floatEpsilon < ratio*float64(b.limits.MaxToolCalls) {
		delete(b.softEmitted, DimToolCalls)
	}
	if b.limits.MaxTurns > 0 && float64(b.usedTurns)+floatEpsilon < ratio*float64(b.limits.MaxTurns) {
		delete(b.softEmitted, DimTurns)
	}
}

func (l *HierarchicalLedger) publishLimitMetricsLocked(b *tierBucket) {
	if l.metrics == nil || l.metrics.QuotaLimit == nil {
		return
	}
	s := string(b.level)
	if b.limits.MaxTokens > 0 {
		l.metrics.QuotaLimit.Set(float64(b.limits.MaxTokens), s, DimTokens)
	}
	if b.limits.MaxCostUSD > 0 {
		l.metrics.QuotaLimit.Set(b.limits.MaxCostUSD, s, DimCostUSD)
	}
	if b.limits.MaxToolCalls > 0 {
		l.metrics.QuotaLimit.Set(float64(b.limits.MaxToolCalls), s, DimToolCalls)
	}
	if b.limits.MaxTurns > 0 {
		l.metrics.QuotaLimit.Set(float64(b.limits.MaxTurns), s, DimTurns)
	}
	if b.limits.MaxSlots > 0 {
		l.metrics.QuotaLimit.Set(float64(b.limits.MaxSlots), s, DimSlots)
	}
	if b.limits.MaxActiveSessions > 0 {
		l.metrics.QuotaLimit.Set(float64(b.limits.MaxActiveSessions), s, DimActiveSessions)
	}
	if b.limits.MaxConcurrentRuns > 0 {
		l.metrics.QuotaLimit.Set(float64(b.limits.MaxConcurrentRuns), s, DimConcurrentRuns)
	}
	if b.limits.MaxWallTime > 0 {
		l.metrics.QuotaLimit.Set(b.limits.MaxWallTime.Seconds(), s, DimWallTime)
	}
}

func (l *HierarchicalLedger) publishUsedMetricsLocked(b *tierBucket) {
	if l.metrics == nil || l.metrics.QuotaUsed == nil {
		return
	}
	s := string(b.level)
	l.metrics.QuotaUsed.Set(float64(b.usedTokens), s, DimTokens)
	l.metrics.QuotaUsed.Set(b.usedCostUSD, s, DimCostUSD)
	l.metrics.QuotaUsed.Set(float64(b.usedToolCalls), s, DimToolCalls)
	l.metrics.QuotaUsed.Set(float64(b.usedTurns), s, DimTurns)
	l.metrics.QuotaUsed.Set(float64(b.activeSlots), s, DimSlots)
	l.metrics.QuotaUsed.Set(float64(len(b.activeSessionSet)), s, DimActiveSessions)
	l.metrics.QuotaUsed.Set(float64(len(b.activeRunSet)), s, DimConcurrentRuns)
}

func (l *HierarchicalLedger) recordRejectionLocked(ctx context.Context, level ScopeLevel, scope spi.QuotaScope, reason, detail string) {
	if l.metrics != nil && l.metrics.QuotaRejectionsTotal != nil {
		l.metrics.QuotaRejectionsTotal.Inc(string(level), reason)
	}
	if l.auditSink != nil {
		_ = l.auditSink.Record(ctx, audit.Event{
			EventType:           "quota.rejected",
			ActorID:             scope.OwnerID,
			TenantID:            scope.TenantID,
			SessionID:           scope.SessionID,
			RunID:               scope.RunID,
			RedactedArgsSummary: fmt.Sprintf("scope=%s reason=%s detail=%s", level, reason, detail),
			ExitCode:            CLIExitCodeQuotaExceeded,
		}, true)
	}
}

func (l *HierarchicalLedger) collectCascadingCancelsLocked(breached scopeTier) []context.CancelFunc {
	var out []context.CancelFunc
	for id, reg := range l.cancels {
		if scopeMatchesTier(reg.scope, breached) {
			out = append(out, reg.cancel)
			delete(l.cancels, id)
		}
	}
	return out
}

func invokeCancels(cancels []context.CancelFunc) {
	for _, fn := range cancels {
		if fn != nil {
			fn()
		}
	}
}

func scopeMatchesTier(candidate spi.QuotaScope, tier scopeTier) bool {
	switch tier.level {
	case ScopeTenant:
		return candidate.TenantID == tier.scope.TenantID
	case ScopeUser:
		return candidate.TenantID == tier.scope.TenantID && candidate.OwnerID == tier.scope.OwnerID
	case ScopeSession:
		return candidate.TenantID == tier.scope.TenantID && candidate.OwnerID == tier.scope.OwnerID && candidate.SessionID == tier.scope.SessionID
	case ScopeSingleRun:
		return candidate.TenantID == tier.scope.TenantID && candidate.OwnerID == tier.scope.OwnerID && candidate.SessionID == tier.scope.SessionID && candidate.RunID == tier.scope.RunID
	default:
		return false
	}
}

func (l *HierarchicalLedger) getOrCreateLocked(tier scopeTier) *tierBucket {
	b, ok := l.buckets[tier.key]
	if !ok {
		b = &tierBucket{
			level:            tier.level,
			scope:            tier.scope,
			limits:           normalizeLimits(Limits{}),
			activeSessionSet: make(map[string]struct{}),
			activeRunSet:     make(map[string]struct{}),
			softEmitted:      make(map[string]bool),
		}
		l.buckets[tier.key] = b
	}
	return b
}

// decomposeScope expands a QuotaScope into its ordered hierarchy from coarse to fine:
// Tenant -> User -> Session -> SingleRun.
func decomposeScope(s spi.QuotaScope) []scopeTier {
	var out []scopeTier
	if s.TenantID != "" {
		sc := spi.QuotaScope{TenantID: s.TenantID}
		out = append(out, scopeTier{level: ScopeTenant, scope: sc, key: tierKey(ScopeTenant, sc)})
	}
	if s.OwnerID != "" {
		sc := spi.QuotaScope{TenantID: s.TenantID, OwnerID: s.OwnerID}
		out = append(out, scopeTier{level: ScopeUser, scope: sc, key: tierKey(ScopeUser, sc)})
	}
	if s.SessionID != "" {
		sc := spi.QuotaScope{TenantID: s.TenantID, OwnerID: s.OwnerID, SessionID: s.SessionID}
		out = append(out, scopeTier{level: ScopeSession, scope: sc, key: tierKey(ScopeSession, sc)})
	}
	if s.RunID != "" {
		sc := spi.QuotaScope{TenantID: s.TenantID, OwnerID: s.OwnerID, SessionID: s.SessionID, RunID: s.RunID}
		out = append(out, scopeTier{level: ScopeSingleRun, scope: sc, key: tierKey(ScopeSingleRun, sc)})
	}
	return out
}

func tierKey(level ScopeLevel, s spi.QuotaScope) string {
	return string(level) + "|" + s.TenantID + "|" + s.OwnerID + "|" + s.SessionID + "|" + s.RunID
}
