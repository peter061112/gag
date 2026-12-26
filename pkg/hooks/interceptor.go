package hooks

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"
)

// FailureMode controls how an in-process Go SDK interceptor error or panic affects execution.
type FailureMode string

const (
	FailureModeFailClosed  FailureMode = "fail_closed"
	FailureModeObserveOnly FailureMode = "observe_only"
)

// TurnStartEvent is passed to Phase 1: OnTurnStart.
type TurnStartEvent struct {
	SessionID      string
	RunID          string
	TurnIndex      int
	UserPrompt     string
	Zone4Additions []string
}

// LLMRequestEvent is passed to Phase 2: OnLLMRequest.
// Zones 1-2 are intentionally immutable (read-only hashes/metadata only); interceptors may
// append dynamic context strictly via Zone4Additions.
type LLMRequestEvent struct {
	SessionID      string
	RunID          string
	Model          string
	Zone1Hash      string
	Zone2Hash      string
	Zone4Additions []string
}

// LLMResponseEvent is passed to Phase 3: OnLLMResponse.
type LLMResponseEvent struct {
	SessionID    string
	RunID        string
	Model        string
	FinishReason string
	Text         string
	ToolCalls    int
}

// ToolBeforeEvent is passed to Phase 4: OnToolBefore.
type ToolBeforeEvent struct {
	SessionID string
	RunID     string
	CallID    string
	ToolName  string
	Input     json.RawMessage
}

// ToolHookDecision is the control verdict returned by Phase 4: OnToolBefore.
type ToolHookDecision struct {
	Decision          Decision
	Reason            string
	UpdatedInput      json.RawMessage
	AdditionalContext string
}

// ToolAfterEvent is passed to Phase 5: OnToolAfter.
type ToolAfterEvent struct {
	SessionID      string
	RunID          string
	CallID         string
	ToolName       string
	Output         string
	IsError        bool
	DurationMS     int64
	Zone4Additions []string
}

// CompactionHookEvent is passed to Phase 6: OnCompaction.
type CompactionHookEvent struct {
	SessionID    string
	RunID        string
	Trigger      string // "auto" or "manual"
	TokensBefore int64
}

// CompactionHookDecision is the control verdict returned by Phase 6: OnCompaction.
type CompactionHookDecision struct {
	Cancel        bool
	Instructions  string
	CustomSummary string
}

// TurnEndEvent is passed to Phase 7: OnTurnEnd.
type TurnEndEvent struct {
	SessionID      string
	RunID          string
	TurnIndex      int
	StopReason     string
	GuardExhausted bool
}

// Interceptor defines the Go SDK 7-phase in-process lifecycle interceptor interface (FUN-128 §2.2(3)).
type Interceptor interface {
	OnTurnStart(ctx context.Context, ev *TurnStartEvent) error
	OnLLMRequest(ctx context.Context, ev *LLMRequestEvent) error
	OnLLMResponse(ctx context.Context, ev *LLMResponseEvent) error
	OnToolBefore(ctx context.Context, ev *ToolBeforeEvent) (ToolHookDecision, error)
	OnToolAfter(ctx context.Context, ev *ToolAfterEvent) error
	OnCompaction(ctx context.Context, ev *CompactionHookEvent) (CompactionHookDecision, error)
	OnTurnEnd(ctx context.Context, ev *TurnEndEvent) error
}

// BaseInterceptor provides no-op defaults for all 7 phases so hosts can embed it and override selectively.
type BaseInterceptor struct{}

func (BaseInterceptor) OnTurnStart(context.Context, *TurnStartEvent) error   { return nil }
func (BaseInterceptor) OnLLMRequest(context.Context, *LLMRequestEvent) error { return nil }
func (BaseInterceptor) OnLLMResponse(context.Context, *LLMResponseEvent) error {
	return nil
}
func (BaseInterceptor) OnToolBefore(context.Context, *ToolBeforeEvent) (ToolHookDecision, error) {
	return ToolHookDecision{Decision: DecisionAllow}, nil
}
func (BaseInterceptor) OnToolAfter(context.Context, *ToolAfterEvent) error { return nil }
func (BaseInterceptor) OnCompaction(context.Context, *CompactionHookEvent) (CompactionHookDecision, error) {
	return CompactionHookDecision{}, nil
}
func (BaseInterceptor) OnTurnEnd(context.Context, *TurnEndEvent) error { return nil }

// InterceptorEntry registers a named Interceptor with explicit priority and failure mode.
type InterceptorEntry struct {
	Name        string
	Priority    int // lower value executes first; registration order breaks ties
	FailureMode FailureMode
	Handler     Interceptor
	order       int
}

// InterceptorChain executes registered Go SDK interceptors deterministically in priority order
// with mandatory defer recover() panic isolation and Prometheus metrics.
type InterceptorChain struct {
	mu        sync.RWMutex
	entries   []InterceptorEntry
	seq       int
	metrics   *HookMetrics
	onWarning func(phase, name string, err error)
}

// NewInterceptorChain creates an InterceptorChain with optional metrics and observe-only warning sink.
func NewInterceptorChain(metrics *HookMetrics, onWarning func(phase, name string, err error)) *InterceptorChain {
	return &InterceptorChain{
		metrics:   metrics,
		onWarning: onWarning,
	}
}

// Register adds entry into the chain sorted by Priority ascending, then registration order.
func (c *InterceptorChain) Register(entry InterceptorEntry) {
	if entry.Handler == nil {
		return
	}
	if entry.FailureMode == "" {
		entry.FailureMode = FailureModeFailClosed
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	entry.order = c.seq
	c.entries = append(c.entries, entry)
	sort.SliceStable(c.entries, func(i, j int) bool {
		if c.entries[i].Priority != c.entries[j].Priority {
			return c.entries[i].Priority < c.entries[j].Priority
		}
		return c.entries[i].order < c.entries[j].order
	})
}

func (c *InterceptorChain) snapshot() []InterceptorEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]InterceptorEntry, len(c.entries))
	copy(out, c.entries)
	return out
}

func (c *InterceptorChain) runSafe(phase string, event HookEvent, entry InterceptorEntry, fn func() error) error {
	start := time.Now()
	var runErr error
	panicked := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
				if c.metrics != nil && c.metrics.PanicsRecoveredTotal != nil {
					c.metrics.PanicsRecoveredTotal.Inc()
				}
				lines := strings.Split(strings.TrimSpace(string(debug.Stack())), "\n")
				if len(lines) > 4 {
					lines = lines[:4]
				}
				runErr = fmt.Errorf("%w: interceptor %q phase %s panic(%v) [%s]",
					ErrInterceptorPanicked, entry.Name, phase, r, strings.Join(lines, " ; "))
			}
		}()
		runErr = fn()
	}()

	dec := DecisionAllow
	if runErr != nil {
		if entry.FailureMode == FailureModeFailClosed {
			dec = DecisionDeny
		}
	}
	c.recordMetric(event, dec, time.Since(start))

	if runErr != nil {
		if entry.FailureMode == FailureModeObserveOnly {
			if c.onWarning != nil {
				c.onWarning(phase, entry.Name, runErr)
			}
			return nil
		}
		if panicked {
			return runErr
		}
		return fmt.Errorf("hooks: interceptor %q failed in %s: %w", entry.Name, phase, runErr)
	}
	return nil
}

func (c *InterceptorChain) recordMetric(event HookEvent, dec Decision, dur time.Duration) {
	if c.metrics == nil {
		return
	}
	if c.metrics.ExecutedTotal != nil {
		c.metrics.ExecutedTotal.Inc(string(event), "sdk", string(dec))
	}
	if c.metrics.DurationSeconds != nil {
		c.metrics.DurationSeconds.Observe(dur.Seconds(), string(event), "sdk")
	}
}

// RunTurnStart executes Phase 1 interceptors.
func (c *InterceptorChain) RunTurnStart(ctx context.Context, ev *TurnStartEvent) error {
	for _, entry := range c.snapshot() {
		if err := c.runSafe("OnTurnStart", EventUserPromptSubmit, entry, func() error {
			return entry.Handler.OnTurnStart(ctx, ev)
		}); err != nil {
			return err
		}
	}
	return nil
}

// RunLLMRequest executes Phase 2 interceptors.
func (c *InterceptorChain) RunLLMRequest(ctx context.Context, ev *LLMRequestEvent) error {
	for _, entry := range c.snapshot() {
		if err := c.runSafe("OnLLMRequest", EventBeforeModelCall, entry, func() error {
			return entry.Handler.OnLLMRequest(ctx, ev)
		}); err != nil {
			return err
		}
	}
	return nil
}

// RunLLMResponse executes Phase 3 interceptors.
func (c *InterceptorChain) RunLLMResponse(ctx context.Context, ev *LLMResponseEvent) error {
	for _, entry := range c.snapshot() {
		if err := c.runSafe("OnLLMResponse", EventAfterModelCall, entry, func() error {
			return entry.Handler.OnLLMResponse(ctx, ev)
		}); err != nil {
			return err
		}
	}
	return nil
}

// RunToolBefore executes Phase 4 interceptors, aggregating UpdatedInput, AdditionalContext,
// and short-circuiting on DecisionDeny.
func (c *InterceptorChain) RunToolBefore(ctx context.Context, ev *ToolBeforeEvent) (ToolHookDecision, error) {
	agg := ToolHookDecision{Decision: DecisionAllow}
	var ctxParts []string

	for _, entry := range c.snapshot() {
		var dec ToolHookDecision
		err := c.runSafe("OnToolBefore", EventPreToolUse, entry, func() error {
			var e error
			dec, e = entry.Handler.OnToolBefore(ctx, ev)
			return e
		})
		if err != nil {
			agg.Decision = DecisionDeny
			agg.Reason = err.Error()
			return agg, err
		}
		if dec.AdditionalContext != "" {
			ctxParts = append(ctxParts, dec.AdditionalContext)
		}
		if len(dec.UpdatedInput) > 0 {
			ev.Input = dec.UpdatedInput
			agg.UpdatedInput = dec.UpdatedInput
		}
		if dec.Decision == DecisionDeny {
			agg.Decision = DecisionDeny
			agg.Reason = dec.Reason
			agg.AdditionalContext = strings.Join(ctxParts, "\n")
			return agg, nil
		}
		if dec.Decision == DecisionAsk && agg.Decision == DecisionAllow {
			agg.Decision = DecisionAsk
			agg.Reason = dec.Reason
		}
	}
	agg.AdditionalContext = strings.Join(ctxParts, "\n")
	return agg, nil
}

// RunToolAfter executes Phase 5 interceptors.
func (c *InterceptorChain) RunToolAfter(ctx context.Context, ev *ToolAfterEvent) error {
	for _, entry := range c.snapshot() {
		if err := c.runSafe("OnToolAfter", EventPostToolUse, entry, func() error {
			return entry.Handler.OnToolAfter(ctx, ev)
		}); err != nil {
			return err
		}
	}
	return nil
}

// RunCompaction executes Phase 6 interceptors (unifying PreCompact / session_before_compact semantics).
func (c *InterceptorChain) RunCompaction(ctx context.Context, ev *CompactionHookEvent) (CompactionHookDecision, error) {
	agg := CompactionHookDecision{}
	var instParts []string
	for _, entry := range c.snapshot() {
		var dec CompactionHookDecision
		err := c.runSafe("OnCompaction", EventPreCompact, entry, func() error {
			var e error
			dec, e = entry.Handler.OnCompaction(ctx, ev)
			return e
		})
		if err != nil {
			return agg, err
		}
		if dec.Cancel {
			agg.Cancel = true
			return agg, nil
		}
		if dec.Instructions != "" {
			instParts = append(instParts, dec.Instructions)
		}
		if dec.CustomSummary != "" {
			agg.CustomSummary = dec.CustomSummary
		}
	}
	agg.Instructions = strings.Join(instParts, "\n")
	return agg, nil
}

// RunTurnEnd executes Phase 7 interceptors.
func (c *InterceptorChain) RunTurnEnd(ctx context.Context, ev *TurnEndEvent) error {
	for _, entry := range c.snapshot() {
		if err := c.runSafe("OnTurnEnd", EventStop, entry, func() error {
			return entry.Handler.OnTurnEnd(ctx, ev)
		}); err != nil {
			return err
		}
	}
	return nil
}
