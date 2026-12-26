package tunnel

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/security/redactor"
)

// BrokerAssignmentLease records the Coordinator's authoritative ownership, parent session binding,
// fencing epoch, and token/turn budget for one active remote subagent assignment.
type BrokerAssignmentLease struct {
	AssignmentID     string
	WorkerID         string
	SessionID        string
	TenantID         string
	RunID            string
	AssignmentEpoch  uint64
	LLMMode          LLMMode // default LLMModeBrokered
	AllowWorkerLocal bool
	MaxTokens        int64
	UsedTokens       int64
	MaxTurns         int
	UsedTurns        int
	Cancelled        bool
	ExpiresAt        time.Time
}

// LLMBrokerConfig configures the Coordinator-side zero-trust LLMBrokerProxy.
type LLMBrokerConfig struct {
	// Upstream is the Coordinator-side llm.Provider holding upstream credentials.
	// Credentials NEVER leave the Coordinator process or cross into Worker environments.
	Upstream  llm.Provider
	Redactor  *redactor.Redactor
	AuditSink audit.Sink
	Metrics   *TunnelMetrics
	Clock     func() time.Time
	// OnUsageUpdate optionally receives canonical usage.update payloads accounted on Coordinator.
	OnUsageUpdate func(sessionID, assignmentID string, payload events.UsageUpdatePayload)
}

// LLMBrokerProxy enforces default llm_mode="brokered" zero-credential remote inference (FUN-138 §2.3).
// It validates active assignment ownership against the tunnel-authenticated worker_id, blocks
// cross-session quota borrowing and post-cancel requests with ERR_BROKER_UNAUTHORIZED_SESSION
// (zero upstream calls + high-risk audit event), injects upstream credentials ONLY on Coordinator,
// streams redacted responses back, and accurately accounts usage.update.
type LLMBrokerProxy struct {
	upstream      llm.Provider
	redactor      *redactor.Redactor
	auditSink     audit.Sink
	metrics       *TunnelMetrics
	clock         func() time.Time
	onUsageUpdate func(sessionID, assignmentID string, payload events.UsageUpdatePayload)

	upstreamCalls atomic.Int64

	mu     sync.RWMutex
	leases map[string]*BrokerAssignmentLease
}

// NewLLMBrokerProxy constructs an LLMBrokerProxy.
func NewLLMBrokerProxy(cfg LLMBrokerConfig) *LLMBrokerProxy {
	if cfg.Redactor == nil {
		cfg.Redactor = redactor.New()
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	return &LLMBrokerProxy{
		upstream:      cfg.Upstream,
		redactor:      cfg.Redactor,
		auditSink:     cfg.AuditSink,
		metrics:       cfg.Metrics,
		clock:         cfg.Clock,
		onUsageUpdate: cfg.OnUsageUpdate,
		leases:        make(map[string]*BrokerAssignmentLease),
	}
}

// RegisterLease registers or updates an active remote subagent lease on the Coordinator Broker.
func (b *LLMBrokerProxy) RegisterLease(lease BrokerAssignmentLease) {
	if lease.LLMMode == "" {
		lease.LLMMode = LLMModeBrokered
	}
	cp := lease
	b.mu.Lock()
	b.leases[lease.AssignmentID] = &cp
	b.mu.Unlock()
}

// CancelLease marks assignmentID as cancelled so any subsequent llm.invoke from the Worker is rejected.
func (b *LLMBrokerProxy) CancelLease(assignmentID string) {
	b.mu.Lock()
	if l, ok := b.leases[assignmentID]; ok {
		l.Cancelled = true
	}
	b.mu.Unlock()
}

// GetLease returns a snapshot of the lease for assignmentID.
func (b *LLMBrokerProxy) GetLease(assignmentID string) (BrokerAssignmentLease, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	l, ok := b.leases[assignmentID]
	if !ok {
		return BrokerAssignmentLease{}, false
	}
	return *l, true
}

// UpstreamCallCount returns the exact number of upstream LLM calls dispatched by this broker.
func (b *LLMBrokerProxy) UpstreamCallCount() int64 {
	return b.upstreamCalls.Load()
}

// Authorize validates (authenticatedWorkerID, assignment_id, session_id, assignment_epoch, budget).
// Any ownership mismatch, cross-session tampering, stale epoch, or cancelled lease fails closed
// with ErrBrokerUnauthorizedSession (anti-enumeration) and logs a high-risk security audit event.
func (b *LLMBrokerProxy) Authorize(ctx context.Context, authenticatedWorkerID string, req BrokeredLLMRequest) (BrokerAssignmentLease, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	mode := req.LLMMode
	if mode == "" {
		mode = LLMModeBrokered
	}
	workerID := strings.TrimSpace(authenticatedWorkerID)
	assignID := strings.TrimSpace(req.AssignmentID)
	sessID := strings.TrimSpace(req.SessionID)

	deny := func(reason string) (BrokerAssignmentLease, error) {
		if b.metrics != nil {
			if b.metrics.BrokerUnauthorizedSessionTotal != nil {
				b.metrics.BrokerUnauthorizedSessionTotal.Inc()
			}
			if b.metrics.BrokerLLMRequestsTotal != nil {
				b.metrics.BrokerLLMRequestsTotal.Inc(string(mode), "denied")
			}
		}
		if b.auditSink != nil {
			_ = b.auditSink.Record(ctx, audit.Event{
				EventType:           "tunnel.broker.unauthorized_session",
				ActorID:             workerID,
				SessionID:           sessID,
				RunID:               req.RunID,
				RedactedArgsSummary: fmt.Sprintf("assignment=%s epoch=%d reason=%s", assignID, req.AssignmentEpoch, reason),
			}, true)
		}
		return BrokerAssignmentLease{}, ErrBrokerUnauthorizedSession
	}

	if workerID == "" || assignID == "" || sessID == "" {
		return deny("missing_identity_fields")
	}

	now := b.clock().UTC()

	b.mu.Lock()
	l, ok := b.leases[assignID]
	if !ok {
		b.mu.Unlock()
		return deny("unknown_assignment")
	}
	if l.WorkerID != workerID {
		b.mu.Unlock()
		return deny("worker_ownership_mismatch")
	}
	if l.SessionID != sessID {
		b.mu.Unlock()
		return deny("session_mismatch_quota_borrowing")
	}
	if l.Cancelled {
		b.mu.Unlock()
		return deny("assignment_cancelled")
	}
	if !l.ExpiresAt.IsZero() && !now.Before(l.ExpiresAt) {
		b.mu.Unlock()
		return deny("assignment_lease_expired")
	}
	if l.AssignmentEpoch > 0 && req.AssignmentEpoch != l.AssignmentEpoch {
		b.mu.Unlock()
		return deny("stale_assignment_epoch")
	}
	if l.MaxTurns > 0 && l.UsedTurns >= l.MaxTurns {
		b.mu.Unlock()
		return deny("turn_budget_exhausted")
	}
	if l.MaxTokens > 0 && l.UsedTokens >= l.MaxTokens {
		b.mu.Unlock()
		return deny("token_budget_exhausted")
	}
	if mode == LLMModeWorkerLocal && !l.AllowWorkerLocal {
		b.mu.Unlock()
		if b.metrics != nil && b.metrics.BrokerLLMRequestsTotal != nil {
			b.metrics.BrokerLLMRequestsTotal.Inc(string(mode), "denied")
		}
		return BrokerAssignmentLease{}, ErrWorkerLocalDenied
	}
	l.UsedTurns++
	snap := *l
	b.mu.Unlock()

	if b.metrics != nil && b.metrics.BrokerLLMRequestsTotal != nil {
		b.metrics.BrokerLLMRequestsTotal.Inc(string(mode), "allowed")
	}
	return snap, nil
}

// InvokeStream authorizes req against authenticatedWorkerID, dispatches the request to Coordinator's
// upstream llm.Provider (credentials stay strictly on Coordinator), redacts streamed outputs,
// accounts tokens onto the lease, and emits usage.update frames.
func (b *LLMBrokerProxy) InvokeStream(ctx context.Context, authenticatedWorkerID string, req BrokeredLLMRequest) (<-chan BrokeredLLMStreamFrame, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lease, err := b.Authorize(ctx, authenticatedWorkerID, req)
	if err != nil {
		return nil, err
	}
	if b.upstream == nil {
		return nil, fmt.Errorf("tunnel broker: upstream llm provider is not configured")
	}

	b.upstreamCalls.Add(1)
	upCh, err := b.upstream.Stream(ctx, req.Request)
	if err != nil {
		return nil, err
	}

	outCh := make(chan BrokeredLLMStreamFrame, 32)
	go func() {
		defer close(outCh)

		var totalUsage llm.CanonicalUsage
		var sawUsage bool

		for ev := range upCh {
			cleanEv := b.redactStreamEvent(ev)
			if cleanEv.Kind == llm.EventUsage && cleanEv.Usage != nil {
				totalUsage = *cleanEv.Usage
				sawUsage = true
			}
			frame := BrokeredLLMStreamFrame{
				Event: &cleanEv,
			}
			if cleanEv.Kind == llm.EventError && cleanEv.Err != nil {
				frame.Error = cleanEv.Err.Error()
			}
			select {
			case outCh <- frame:
			case <-ctx.Done():
				return
			}
		}

		// Account usage on Coordinator side and emit canonical events.UsageUpdatePayload.
		usedTokens := totalUsage.InputTokens + totalUsage.OutputTokens
		if totalUsage.TotalTokens > usedTokens {
			usedTokens = totalUsage.TotalTokens
		}
		if sawUsage {
			b.mu.Lock()
			if l, ok := b.leases[lease.AssignmentID]; ok {
				l.UsedTokens += usedTokens
			}
			b.mu.Unlock()
		}

		usagePayload := buildUsageUpdate(req.Request.Model, totalUsage, lease.MaxTokens)
		if b.onUsageUpdate != nil {
			b.onUsageUpdate(lease.SessionID, lease.AssignmentID, usagePayload)
		}

		select {
		case outCh <- BrokeredLLMStreamFrame{
			UsageUpdate: &usagePayload,
			Done:        true,
		}:
		case <-ctx.Done():
		}
	}()

	return outCh, nil
}

// RecordWorkerLocalUsage verifies explicit worker_local opt-in authorization and records usage.update
// reported by a Worker calling its own local inference service (zero cloud API keys pushed to Worker).
func (b *LLMBrokerProxy) RecordWorkerLocalUsage(ctx context.Context, authenticatedWorkerID string, req BrokeredLLMRequest, usage llm.CanonicalUsage) (events.UsageUpdatePayload, error) {
	req.LLMMode = LLMModeWorkerLocal
	lease, err := b.Authorize(ctx, authenticatedWorkerID, req)
	if err != nil {
		return events.UsageUpdatePayload{}, err
	}
	used := usage.InputTokens + usage.OutputTokens
	if usage.TotalTokens > used {
		used = usage.TotalTokens
	}
	b.mu.Lock()
	if l, ok := b.leases[lease.AssignmentID]; ok {
		l.UsedTokens += used
	}
	b.mu.Unlock()

	payload := buildUsageUpdate(req.Request.Model, usage, lease.MaxTokens)
	if b.onUsageUpdate != nil {
		b.onUsageUpdate(lease.SessionID, lease.AssignmentID, payload)
	}
	return payload, nil
}

func (b *LLMBrokerProxy) redactStreamEvent(ev llm.StreamEvent) llm.StreamEvent {
	cp := ev
	if cp.Delta != "" {
		cp.Delta, _ = b.redactor.RedactString(cp.Delta)
	}
	if len(cp.ToolInput) > 0 {
		redacted, _ := b.redactor.RedactBytes(cp.ToolInput)
		cp.ToolInput = redacted
	}
	return cp
}

func buildUsageUpdate(model string, u llm.CanonicalUsage, limit int64) events.UsageUpdatePayload {
	used := u.InputTokens
	if used < 0 {
		used = 0
	}
	if limit <= 0 {
		limit = 128_000
	}
	var hitRatio float64
	if u.CacheKnown && u.InputTokens > 0 {
		hitRatio = float64(u.CacheReadTokens) / float64(u.InputTokens)
	}
	return events.UsageUpdatePayload{
		ContextBreakdown: events.ContextBreakdown{
			ActiveTurnTokens: used,
		},
		Used:             used,
		Limit:            limit,
		HeadroomTokens:   events.ComputeHeadroom(limit, used),
		InputTokens:      u.InputTokens,
		OutputTokens:     u.OutputTokens,
		ReasoningTokens:  u.ReasoningTokens,
		TotalTokens:      u.InputTokens + u.OutputTokens,
		CacheReadTokens:  u.CacheReadTokens,
		CacheWriteTokens: u.CacheWriteTokens,
		CacheHitRatio:    hitRatio,
		CacheKnown:       u.CacheKnown,
		CostUSD:          u.CostUSD,
		CostKnown:        u.CostKnown,
		Estimated:        u.Estimated,
		Model:            model,
	}
}
