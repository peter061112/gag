package lightweight

import (
	"fmt"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
)

const (
	// Default single-subagent hard budgets (FUN-113 §2.4.3).
	DefaultMaxSteps      = 12
	DefaultMaxToolCalls  = 32
	DefaultTimeout       = 90 * time.Second
	DefaultMaxDepth      = 1
	GraceWrapUpThreshold = 0.85

	// GraceWrapUpPrompt is injected once when approaching step/tool/timeout ceilings
	// so the subagent stops issuing new probes and emits a complete structured summary.
	GraceWrapUpPrompt = "Budget nearly exhausted: stop issuing new exploration tool calls and immediately return your structured final summary with all gathered evidence."
)

// UsageSnapshot captures atomic cumulative token and USD spend across a ledger or subtree.
type UsageSnapshot struct {
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	ReasoningTokens  int64   `json:"reasoning_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	CostUSD          float64 `json:"cost_usd"`
	CostKnown        bool    `json:"cost_known"`
	CacheKnown       bool    `json:"cache_known"`
}

// ToUsageUpdatePayload converts UsageSnapshot into a canonical FUN-118 events.UsageUpdatePayload.
func (u UsageSnapshot) ToUsageUpdatePayload(model string, limit int64, durationMS int64) events.UsageUpdatePayload {
	used := u.InputTokens
	if used < 0 {
		used = 0
	}
	var hitRatio float64
	if u.InputTokens > 0 && u.CacheKnown {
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
		TotalTokens:      u.TotalTokens,
		CacheReadTokens:  u.CacheReadTokens,
		CacheWriteTokens: u.CacheWriteTokens,
		CacheHitRatio:    hitRatio,
		CacheKnown:       u.CacheKnown,
		CostUSD:          u.CostUSD,
		CostKnown:        u.CostKnown,
		Model:            model,
		DurationMS:       durationMS,
	}
}

// BudgetLimits defines per-subagent hard ceilings (all optional; <= 0 means inherit/unbounded).
type BudgetLimits struct {
	MaxSteps     int
	MaxToolCalls int
	MaxTokens    int64
	MaxCostUSD   float64
	Timeout      time.Duration
}

// BudgetLedger is a thread-safe hierarchical atomic usage and cost accounting ledger.
// Child ledgers inherit and strictly clamp against their parent's remaining budget,
// and every recorded usage step rolls up atomically to the root parent ledger so
// nested trees can NEVER amplify aggregate spend beyond the parent's remaining cap.
type BudgetLedger struct {
	mu      sync.Mutex
	parent  *BudgetLedger
	metrics *Metrics

	maxTokens  int64
	maxCostUSD float64

	used UsageSnapshot
}

// NewBudgetLedger constructs a root BudgetLedger with optional token and cost ceilings.
func NewBudgetLedger(maxTokens int64, maxCostUSD float64, metrics *Metrics) *BudgetLedger {
	return &BudgetLedger{
		maxTokens:  maxTokens,
		maxCostUSD: maxCostUSD,
		metrics:    metrics,
	}
}

// DeriveChild creates a nested child BudgetLedger whose token and cost caps are
// strictly clamped <= parent's remaining budget (FUN-113 §2.4.3).
func (l *BudgetLedger) DeriveChild(reqMaxTokens int64, reqMaxCostUSD float64) *BudgetLedger {
	if l == nil {
		return NewBudgetLedger(reqMaxTokens, reqMaxCostUSD, nil)
	}
	remTokens, hasTokCap, remCost, hasCostCap := l.Remaining()

	effTokens := reqMaxTokens
	if hasTokCap {
		if effTokens <= 0 || effTokens > remTokens {
			effTokens = remTokens
		}
	}
	effCost := reqMaxCostUSD
	if hasCostCap {
		if effCost <= 0 || effCost > remCost {
			effCost = remCost
		}
	}

	return &BudgetLedger{
		parent:     l,
		metrics:    l.metrics,
		maxTokens:  effTokens,
		maxCostUSD: effCost,
	}
}

// Remaining returns the effective remaining token and USD budgets taking all ancestor
// ledgers into account.
func (l *BudgetLedger) Remaining() (remTokens int64, hasTokenCap bool, remCost float64, hasCostCap bool) {
	if l == nil {
		return 0, false, 0, false
	}
	chain := l.ancestorChainRootFirst()
	for _, node := range chain {
		node.mu.Lock()
	}
	defer func() {
		for i := len(chain) - 1; i >= 0; i-- {
			chain[i].mu.Unlock()
		}
	}()

	for _, node := range chain {
		if node.maxTokens > 0 {
			r := node.maxTokens - node.used.TotalTokens
			if r < 0 {
				r = 0
			}
			if !hasTokenCap || r < remTokens {
				remTokens = r
				hasTokenCap = true
			}
		}
		if node.maxCostUSD > 0 {
			r := node.maxCostUSD - node.used.CostUSD
			if r < 0 {
				r = 0
			}
			if !hasCostCap || r < remCost {
				remCost = r
				hasCostCap = true
			}
		}
	}
	return remTokens, hasTokenCap, remCost, hasCostCap
}

// MaxCostUSD returns the configured (clamped) USD budget ceiling on this ledger.
func (l *BudgetLedger) MaxCostUSD() float64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.maxCostUSD
}

// MaxTokens returns the configured (clamped) token budget ceiling on this ledger.
func (l *BudgetLedger) MaxTokens() int64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.maxTokens
}

// CheckAvailable verifies that neither this ledger nor any ancestor has already
// exhausted its token or cost ceiling before starting a new step.
func (l *BudgetLedger) CheckAvailable() error {
	if l == nil {
		return nil
	}
	chain := l.ancestorChainRootFirst()
	for _, node := range chain {
		node.mu.Lock()
	}
	defer func() {
		for i := len(chain) - 1; i >= 0; i-- {
			chain[i].mu.Unlock()
		}
	}()

	const eps = 1e-9
	for _, node := range chain {
		if node.maxTokens > 0 && node.used.TotalTokens >= node.maxTokens {
			if l.metrics != nil {
				l.metrics.IncBudgetExhausted("tokens")
			}
			return &CodedError{
				Code:    CodeBudgetExhausted,
				Message: fmt.Sprintf("token budget exhausted (%d/%d)", node.used.TotalTokens, node.maxTokens),
				Details: map[string]string{"dimension": "tokens"},
			}
		}
		if node.maxCostUSD > 0 && node.used.CostUSD+eps >= node.maxCostUSD {
			if l.metrics != nil {
				l.metrics.IncBudgetExhausted("cost")
			}
			return &CodedError{
				Code:    CodeBudgetExhausted,
				Message: fmt.Sprintf("cost budget exhausted ($%.6f/$%.6f)", node.used.CostUSD, node.maxCostUSD),
				Details: map[string]string{"dimension": "cost"},
			}
		}
	}
	return nil
}

// CommitUsage atomically checks ceilings across the full ancestor chain (locking root-first
// to guarantee deadlock freedom) and commits u into this ledger and every ancestor.
// If committing u would exceed an ancestor's hard cost/token ceiling, it rejects BEFORE
// allowing overspend and returns ErrBudgetExhausted (BUDGET_EXHAUSTED).
func (l *BudgetLedger) CommitUsage(u llm.CanonicalUsage) error {
	if l == nil {
		return nil
	}
	total := u.TotalTokens
	if total <= 0 {
		total = u.InputTokens + u.OutputTokens
	}

	chain := l.ancestorChainRootFirst()
	for _, node := range chain {
		node.mu.Lock()
	}
	defer func() {
		for i := len(chain) - 1; i >= 0; i-- {
			chain[i].mu.Unlock()
		}
	}()

	const eps = 1e-9
	for _, node := range chain {
		if node.maxTokens > 0 && node.used.TotalTokens+total > node.maxTokens {
			if l.metrics != nil {
				l.metrics.IncBudgetExhausted("tokens")
			}
			return &CodedError{
				Code:    CodeBudgetExhausted,
				Message: fmt.Sprintf("token budget exceeded (%d + %d > %d)", node.used.TotalTokens, total, node.maxTokens),
				Details: map[string]string{"dimension": "tokens"},
			}
		}
		if node.maxCostUSD > 0 && u.CostUSD > 0 && node.used.CostUSD+u.CostUSD > node.maxCostUSD+eps {
			if l.metrics != nil {
				l.metrics.IncBudgetExhausted("cost")
			}
			return &CodedError{
				Code:    CodeBudgetExhausted,
				Message: fmt.Sprintf("cost budget exceeded ($%.6f + $%.6f > $%.6f)", node.used.CostUSD, u.CostUSD, node.maxCostUSD),
				Details: map[string]string{"dimension": "cost"},
			}
		}
	}

	for _, node := range chain {
		node.used.InputTokens += u.InputTokens
		node.used.OutputTokens += u.OutputTokens
		node.used.CacheReadTokens += u.CacheReadTokens
		node.used.CacheWriteTokens += u.CacheWriteTokens
		node.used.ReasoningTokens += u.ReasoningTokens
		node.used.TotalTokens += total
		node.used.CostUSD += u.CostUSD
		if u.CostKnown || u.CostUSD > 0 {
			node.used.CostKnown = true
		}
		if u.CacheKnown || u.CacheReadTokens > 0 || u.CacheWriteTokens > 0 {
			node.used.CacheKnown = true
		}
	}
	return nil
}

// Snapshot returns a thread-safe point-in-time copy of accumulated usage on this ledger.
func (l *BudgetLedger) Snapshot() UsageSnapshot {
	if l == nil {
		return UsageSnapshot{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.used
}

// ancestorChainRootFirst returns [root, ..., parent, l] so multi-lock acquisition
// always follows a strict top-down lock order (zero deadlocks).
func (l *BudgetLedger) ancestorChainRootFirst() []*BudgetLedger {
	var rev []*BudgetLedger
	for cur := l; cur != nil; cur = cur.parent {
		rev = append(rev, cur)
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// ClampDeadline computes child_deadline = min(now + requestedTimeout, parentDeadline).
// When requestedTimeout <= 0, fallbackTimeout is used.
func ClampDeadline(now time.Time, requestedTimeout, fallbackTimeout time.Duration, parentDeadline time.Time, hasParentDeadline bool) (time.Time, time.Duration) {
	dur := requestedTimeout
	if dur <= 0 {
		dur = fallbackTimeout
	}
	if dur <= 0 {
		dur = DefaultTimeout
	}
	childDeadline := now.Add(dur)
	if hasParentDeadline && parentDeadline.Before(childDeadline) {
		childDeadline = parentDeadline
		dur = childDeadline.Sub(now)
		if dur < 0 {
			dur = 0
		}
	}
	return childDeadline, dur
}

// StepBudgetTracker tracks per-subagent steps, tool calls, elapsed deadline, and
// one-shot Grace Wrap-Up injection.
type StepBudgetTracker struct {
	mu               sync.Mutex
	maxSteps         int
	maxToolCalls     int
	startedAt        time.Time
	effectiveTimeout time.Duration
	stepsUsed        int
	toolCallsUsed    int
	wrapUpInjected   bool
	metrics          *Metrics
	clock            func() time.Time
}

// NewStepBudgetTracker creates a StepBudgetTracker with normalized defaults.
func NewStepBudgetTracker(maxSteps, maxToolCalls int, effectiveTimeout time.Duration, metrics *Metrics, clock func() time.Time) *StepBudgetTracker {
	if maxSteps <= 0 {
		maxSteps = DefaultMaxSteps
	}
	if maxToolCalls <= 0 {
		maxToolCalls = DefaultMaxToolCalls
	}
	if clock == nil {
		clock = time.Now
	}
	return &StepBudgetTracker{
		maxSteps:         maxSteps,
		maxToolCalls:     maxToolCalls,
		startedAt:        clock(),
		effectiveTimeout: effectiveTimeout,
		metrics:          metrics,
		clock:            clock,
	}
}

// NextStep increments the step counter or returns ErrBudgetExhausted(steps) if maxSteps is reached.
func (t *StepBudgetTracker) NextStep() (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stepsUsed >= t.maxSteps {
		if t.metrics != nil {
			t.metrics.IncBudgetExhausted("steps")
		}
		return t.stepsUsed, &CodedError{
			Code:    CodeBudgetExhausted,
			Message: fmt.Sprintf("max_steps budget exhausted (%d/%d)", t.stepsUsed, t.maxSteps),
			Details: map[string]string{"dimension": "steps"},
		}
	}
	t.stepsUsed++
	return t.stepsUsed, nil
}

// ConsumeToolCall increments the tool call counter or returns ErrBudgetExhausted(tool_calls).
func (t *StepBudgetTracker) ConsumeToolCall() (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.toolCallsUsed >= t.maxToolCalls {
		if t.metrics != nil {
			t.metrics.IncBudgetExhausted("tool_calls")
		}
		return t.toolCallsUsed, &CodedError{
			Code:    CodeBudgetExhausted,
			Message: fmt.Sprintf("max_tool_calls budget exhausted (%d/%d)", t.toolCallsUsed, t.maxToolCalls),
			Details: map[string]string{"dimension": "tool_calls"},
		}
	}
	t.toolCallsUsed++
	return t.toolCallsUsed, nil
}

// ShouldInjectGraceWrapUp returns (true, GraceWrapUpPrompt) at most once when
// steps reach maxSteps-1 OR tool call usage >= 85% OR elapsed time >= 85% of timeout.
func (t *StepBudgetTracker) ShouldInjectGraceWrapUp() (bool, string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.wrapUpInjected {
		return false, ""
	}
	trigger := false
	if t.maxSteps > 1 && t.stepsUsed >= t.maxSteps-1 {
		trigger = true
	}
	if !trigger && t.maxToolCalls > 0 && float64(t.toolCallsUsed)/float64(t.maxToolCalls) >= GraceWrapUpThreshold {
		trigger = true
	}
	if !trigger && t.effectiveTimeout > 0 {
		elapsed := t.clock().Sub(t.startedAt)
		if float64(elapsed)/float64(t.effectiveTimeout) >= GraceWrapUpThreshold {
			trigger = true
		}
	}
	if trigger {
		t.wrapUpInjected = true
		return true, GraceWrapUpPrompt
	}
	return false, ""
}

// StepsUsed returns the current step count.
func (t *StepBudgetTracker) StepsUsed() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.stepsUsed
}

// ToolCallsUsed returns the current tool call count.
func (t *StepBudgetTracker) ToolCallsUsed() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.toolCallsUsed
}

// WrapUpInjected reports whether Grace Wrap-Up was triggered.
func (t *StepBudgetTracker) WrapUpInjected() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.wrapUpInjected
}
