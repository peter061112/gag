package lightweight

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/tools"
)

// EventObserver receives strictly canonical FUN-118 wire events from lightweight subagents:
// ONLY events.EventSubagentUpdate ("subagent.update") and events.EventUsageUpdate ("usage.update").
type EventObserver interface {
	OnEvent(eventType events.EventType, payload any)
}

// EventObserverFunc adapts a plain function into an EventObserver.
type EventObserverFunc func(eventType events.EventType, payload any)

// OnEvent invokes f(eventType, payload).
func (f EventObserverFunc) OnEvent(eventType events.EventType, payload any) {
	f(eventType, payload)
}

// ToolInvokeFunc executes one tool call inside the built-in ReAct subagent loop after
// ToolGuard has verified runtime permission.
type ToolInvokeFunc func(ctx context.Context, call llm.ToolCall) (content string, isError bool, err error)

// TaskRunner is an optional execution hook for custom or deterministic subagent runtimes.
// When nil and Provider is configured, LightweightDispatcher runs its built-in ReAct loop.
type TaskRunner func(ctx context.Context, rt *RunContext) (RunOutput, error)

// RunOutput holds the structured summary returned by a TaskRunner.
type RunOutput struct {
	Summary       string
	Steps         int
	CacheHitRatio float64
}

// SubagentSnapshot exposes live observability data for the Pass 3 query_subagents tool.
type SubagentSnapshot struct {
	ID            string             `json:"id"`
	ParentAgentID string             `json:"parent_agent_id,omitempty"`
	SessionID     string             `json:"session_id"`
	Name          string             `json:"name,omitempty"`
	Role          string             `json:"role,omitempty"`
	Status        spi.SubagentStatus `json:"status"`
	Depth         int                `json:"depth"`
	Steps         int                `json:"steps"`
	ToolCalls     int                `json:"tool_calls"`
	LastActivity  string             `json:"last_activity,omitempty"`
	Summary       string             `json:"summary,omitempty"`
	Usage         UsageSnapshot      `json:"usage"`
	StartedAt     time.Time          `json:"started_at"`
	FinishedAt    time.Time          `json:"finished_at,omitempty"`
}

// BatchOptions controls batched subagent dispatch concurrency narrowing.
type BatchOptions struct {
	// MaxConcurrency optionally narrows concurrency below the shared SubagentPool capacity.
	// Values > pool capacity are strictly clamped to pool capacity.
	MaxConcurrency int
}

// DispatcherConfig configures a LightweightDispatcher instance.
type DispatcherConfig struct {
	Effort                spi.EffortLevel
	UltraConcurrent       bool
	Pool                  *SubagentPool
	PoolCapacityOverride  int // optional override for scale/SLO tests (e.g. >= 32)
	WorkspaceRoot         string
	WriteLeases           *WriteLeaseManager
	ReadIsolation         WriteLeaseReadIsolation
	WaitOnReadConflict    bool
	BaselineReader        BaselineSnapshotReader
	ParentPrefix          *ParentPrefixSnapshot
	InheritPrefixDefault  *bool // defaults to true
	InheritPrefixMaxBytes int   // defaults to 160 KiB
	ContextWindowMaxBytes int   // U_max_bytes for adaptive fork threshold
	DefaultMaxSteps       int   // defaults to 12
	DefaultMaxToolCalls   int   // defaults to 32
	DefaultTimeout        time.Duration
	DefaultMaxTokens      int64
	DefaultMaxCostUSD     float64
	MaxDepth              int // defaults to 1
	ParentLedger          *BudgetLedger
	Provider              llm.Provider
	ToolRegistry          *tools.Registry
	ToolExecutor          *tools.Executor
	ToolInvoker           ToolInvokeFunc
	Runner                TaskRunner
	Observer              EventObserver
	Metrics               *Metrics
	Redactor              *redactor.Redactor
	Clock                 func() time.Time
}

// RunContext is supplied to a running TaskRunner (or used internally by the built-in ReAct loop)
// carrying its forked Turn 1 request, runtime ToolGuard, acquired WriteLeases, clamped
// BudgetLedger, StepBudgetTracker, and parent Dispatcher for nested max_depth dispatch.
type RunContext struct {
	Request         spi.SubagentRequest
	Depth           int
	Forked          *ForkedRequest
	Guard           *ToolGuard
	Leases          *LeaseSet
	Ledger          *BudgetLedger
	Steps           *StepBudgetTracker
	Dispatcher      *LightweightDispatcher
	EffectiveBudget BudgetLimits
	Deadline        time.Time

	entry       *dispatchEntry
	dispatcher  *LightweightDispatcher
	turn1Logged atomic.Bool
}

// RecordActivity records the subagent's most recent activity label and emits subagent.update.
func (rc *RunContext) RecordActivity(activity string) {
	if rc == nil || rc.entry == nil {
		return
	}
	rc.dispatcher.mu.Lock()
	rc.entry.lastActivity = activity
	steps := rc.Steps.StepsUsed()
	rc.entry.handle.Steps = steps
	h := rc.entry.handle
	rc.dispatcher.mu.Unlock()

	rc.dispatcher.emitSubagentUpdate(events.SubagentUpdatePayload{
		SubagentID:       h.ID,
		ParentAgentID:    h.ParentAgentID,
		Name:             h.Name,
		Role:             h.Role,
		Isolation:        string(spi.IsolationLightweight),
		IsolationBackend: BackendGoroutine,
		Status:           string(spi.SubagentStatusRunning),
		StepCount:        steps,
		LastActivity:     activity,
	})
}

// RecordUsage commits token and USD usage atomically into the subagent ledger and
// parent rollup ledger, updates Turn 1 cache counters (on turn 1), and emits canonical usage.update.
func (rc *RunContext) RecordUsage(u llm.CanonicalUsage, isTurn1 bool) error {
	if rc == nil {
		return nil
	}
	if err := rc.Ledger.CommitUsage(u); err != nil {
		return err
	}
	if isTurn1 && rc.turn1Logged.CompareAndSwap(false, true) {
		if rc.dispatcher.cfg.Metrics != nil {
			rc.dispatcher.cfg.Metrics.RecordTurn1Tokens(u.InputTokens, u.CacheReadTokens)
		}
		if u.InputTokens > 0 && u.CacheKnown {
			rc.dispatcher.mu.Lock()
			rc.entry.turn1CacheHitRatio = float64(u.CacheReadTokens) / float64(u.InputTokens)
			rc.dispatcher.mu.Unlock()
		}
	}
	snap := rc.Ledger.Snapshot()
	model := ""
	if rc.Forked != nil {
		model = rc.Forked.Request.Model
	}
	rc.dispatcher.emitUsageUpdate(snap.ToUsageUpdatePayload(model, rc.Ledger.MaxTokens(), 0))
	return nil
}

type runMetaKey struct{}

type nestedRunMeta struct {
	subagentID string
	depth      int
	ledger     *BudgetLedger
}

func contextWithNestedMeta(ctx context.Context, meta nestedRunMeta) context.Context {
	return context.WithValue(ctx, runMetaKey{}, meta)
}

func nestedMetaFromContext(ctx context.Context) (nestedRunMeta, bool) {
	if ctx == nil {
		return nestedRunMeta{}, false
	}
	m, ok := ctx.Value(runMetaKey{}).(nestedRunMeta)
	return m, ok
}

type dispatchEntry struct {
	handle             spi.SubagentHandle
	depth              int
	lastActivity       string
	turn1CacheHitRatio float64
	ledger             *BudgetLedger
	stepTracker        *StepBudgetTracker
	cancel             context.CancelFunc
	done               chan struct{}
	result             spi.SubagentResult
}

// LightweightDispatcher implements spi.SubagentDispatcher for isolation="lightweight"
// (accepting alias "goroutine"), providing a supervised goroutine pool, slot-yield
// anti-deadlock for max_depth > 1, 100% byte-identical parent prefix forking, runtime
// read-only & symlink-normalized WriteLease enforcement, hierarchical budget clamping,
// and atomic usage roll-up.
type LightweightDispatcher struct {
	cfg           DispatcherConfig
	pool          *SubagentPool
	writeLeases   *WriteLeaseManager
	rootLedger    *BudgetLedger
	redactor      *redactor.Redactor
	clock         func() time.Time
	inheritPrefix bool

	mu      sync.RWMutex
	seq     atomic.Uint64
	entries map[string]*dispatchEntry
}

var _ spi.SubagentDispatcher = (*LightweightDispatcher)(nil)

// NewLightweightDispatcher constructs a LightweightDispatcher with validated defaults.
func NewLightweightDispatcher(cfg DispatcherConfig) *LightweightDispatcher {
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Redactor == nil {
		cfg.Redactor = redactor.New()
	}
	if cfg.DefaultMaxSteps <= 0 {
		cfg.DefaultMaxSteps = DefaultMaxSteps
	}
	if cfg.DefaultMaxToolCalls <= 0 {
		cfg.DefaultMaxToolCalls = DefaultMaxToolCalls
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = DefaultTimeout
	}
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = DefaultMaxDepth
	}
	if cfg.InheritPrefixMaxBytes <= 0 {
		cfg.InheritPrefixMaxBytes = DefaultInheritPrefixMaxBytes
	}
	inheritDef := true
	if cfg.InheritPrefixDefault != nil {
		inheritDef = *cfg.InheritPrefixDefault
	}

	pool := cfg.Pool
	if pool == nil {
		if cfg.PoolCapacityOverride > 0 {
			pool = NewSubagentPoolWithCapacity(cfg.PoolCapacityOverride, cfg.Metrics)
		} else {
			effort := cfg.Effort
			if !effort.Valid() {
				effort = spi.EffortMedium
			}
			pool = NewSubagentPool(effort, cfg.UltraConcurrent, cfg.Metrics)
		}
	}

	wl := cfg.WriteLeases
	if wl == nil {
		wl = NewWriteLeaseManager(WriteLeaseConfig{
			WorkspaceRoot:      cfg.WorkspaceRoot,
			ReadIsolation:      cfg.ReadIsolation,
			WaitOnReadConflict: cfg.WaitOnReadConflict,
			BaselineReader:     cfg.BaselineReader,
			Metrics:            cfg.Metrics,
		})
	}

	rootLedger := cfg.ParentLedger
	if rootLedger == nil {
		rootLedger = NewBudgetLedger(cfg.DefaultMaxTokens, cfg.DefaultMaxCostUSD, cfg.Metrics)
	}

	return &LightweightDispatcher{
		cfg:           cfg,
		pool:          pool,
		writeLeases:   wl,
		rootLedger:    rootLedger,
		redactor:      cfg.Redactor,
		clock:         cfg.Clock,
		inheritPrefix: inheritDef,
		entries:       make(map[string]*dispatchEntry),
	}
}

// Pool returns the shared turn-level SubagentPool.
func (d *LightweightDispatcher) Pool() *SubagentPool { return d.pool }

// WriteLeases returns the shared WriteLeaseManager.
func (d *LightweightDispatcher) WriteLeases() *WriteLeaseManager { return d.writeLeases }

// UsageLedger returns the root parent BudgetLedger receiving atomic usage roll-ups.
func (d *LightweightDispatcher) UsageLedger() *BudgetLedger { return d.rootLedger }

// Dispatch launches one supervised lightweight goroutine subagent (spi.SubagentDispatcher).
func (d *LightweightDispatcher) Dispatch(ctx context.Context, req spi.SubagentRequest) (*spi.SubagentHandle, error) {
	return d.dispatchWithBatch(ctx, req, nil)
}

// DispatchBatch dispatches multiple subagent tasks sharing both the turn-level SubagentPool
// and an optional narrowed concurrency cap clamped <= Pool().Capacity().
func (d *LightweightDispatcher) DispatchBatch(ctx context.Context, reqs []spi.SubagentRequest, opts BatchOptions) ([]*spi.SubagentHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var batch *batchLimiter
	if opts.MaxConcurrency > 0 {
		eff := ClampConcurrency(opts.MaxConcurrency, d.pool.Capacity())
		if eff < d.pool.Capacity() {
			batch = newBatchLimiter(eff)
		}
	}
	handles := make([]*spi.SubagentHandle, 0, len(reqs))
	for _, r := range reqs {
		h, err := d.dispatchWithBatch(ctx, r, batch)
		if err != nil {
			return handles, err
		}
		handles = append(handles, h)
	}
	return handles, nil
}

func (d *LightweightDispatcher) dispatchWithBatch(ctx context.Context, req spi.SubagentRequest, batch *batchLimiter) (*spi.SubagentHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	dispatchStart := d.clock()

	// Validate isolation enum (accepts "" -> lightweight, "lightweight", alias "goroutine").
	iso := spi.IsolationLightweight
	if strings.TrimSpace(string(req.Isolation)) != "" {
		parsed, err := spi.ParseSubagentIsolation(string(req.Isolation))
		if err != nil {
			return nil, &CodedError{
				Code:    CodeUnsupportedIsolation,
				Message: fmt.Sprintf("invalid isolation %q", req.Isolation),
				Cause:   err,
			}
		}
		if parsed != spi.IsolationLightweight {
			return nil, &CodedError{
				Code:    CodeUnsupportedIsolation,
				Message: fmt.Sprintf("LightweightDispatcher handles isolation=lightweight (or alias goroutine) only; got %q", parsed),
			}
		}
		iso = parsed
	}
	req.Isolation = iso
	if strings.TrimSpace(req.IsolationBackend) == "" {
		req.IsolationBackend = BackendGoroutine
	}

	// Determine nesting depth and validate against max_depth.
	parentDepth := 0
	parentLedger := d.rootLedger
	if meta, ok := nestedMetaFromContext(ctx); ok {
		parentDepth = meta.depth
		if meta.ledger != nil {
			parentLedger = meta.ledger
		}
		if req.ParentAgentID == "" {
			req.ParentAgentID = meta.subagentID
		}
	}
	childDepth := parentDepth + 1
	maxDepth := d.cfg.MaxDepth
	if req.MaxDepth > 0 && req.MaxDepth < maxDepth {
		maxDepth = req.MaxDepth
	}
	if childDepth > maxDepth {
		if d.cfg.Metrics != nil {
			d.cfg.Metrics.IncSecurityBlock("max_depth_exceeded")
		}
		return nil, &CodedError{
			Code:    CodeMaxDepthExceeded,
			Message: fmt.Sprintf("nested subagent depth %d exceeds max_depth %d", childDepth, maxDepth),
			Details: map[string]string{
				"depth":     fmt.Sprintf("%d", childDepth),
				"max_depth": fmt.Sprintf("%d", maxDepth),
			},
		}
	}

	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("lw-sub-%d", d.seq.Add(1))
		req.ID = id
	}

	// Clone slices/maps for strict isolation from caller mutations.
	reqCopy := req
	reqCopy.AllowedTools = slices.Clone(req.AllowedTools)
	reqCopy.WriteLeasePaths = slices.Clone(req.WriteLeasePaths)
	reqCopy.Metadata = maps.Clone(req.Metadata)

	// Fail-Closed: Acquire disjoint symlink-normalized WriteLeases BEFORE spawning goroutine!
	var leaseSet *LeaseSet
	if len(reqCopy.WriteLeasePaths) > 0 {
		var err error
		leaseSet, err = d.writeLeases.Acquire(id, reqCopy.WriteLeasePaths)
		if err != nil {
			return nil, err
		}
	}

	// Fail-Closed: check parent budget availability before launching.
	var reqMaxTokens int64
	if reqCopy.Metadata != nil && reqCopy.Metadata["max_tokens"] != "" {
		if parsed, perr := strconv.ParseInt(strings.TrimSpace(reqCopy.Metadata["max_tokens"]), 10, 64); perr == nil && parsed > 0 {
			reqMaxTokens = parsed
		}
	}
	childLedger := parentLedger.DeriveChild(reqMaxTokens, reqCopy.MaxCostUSD)
	if err := childLedger.CheckAvailable(); err != nil {
		leaseSet.Release()
		return nil, err
	}

	// Compute clamped deadline: min(now + childTimeout, parentDeadline).
	// When clamped to parentDeadline (equal, not strictly earlier), reuse parent's timer
	// via context.WithCancel so Go's context.WithDeadline (which only short-circuits on
	// cur.Before(d)) does not spawn a duplicate timerCtx that can fire before the parent.
	parentDeadline, hasParentDeadline := ctx.Deadline()
	effectiveDeadline, effectiveTimeout := ClampDeadline(dispatchStart, reqCopy.Timeout, d.cfg.DefaultTimeout, parentDeadline, hasParentDeadline)
	var runCtx context.Context
	var cancel context.CancelFunc
	if hasParentDeadline && !effectiveDeadline.Before(parentDeadline) {
		runCtx, cancel = context.WithCancel(ctx)
	} else {
		runCtx, cancel = context.WithDeadline(ctx, effectiveDeadline)
	}

	// Build Turn 1 forked or degraded request snapshot.
	inherit := reqCopy.InheritPrefix
	if reqCopy.Metadata != nil && strings.EqualFold(strings.TrimSpace(reqCopy.Metadata["inherit_prefix"]), "false") {
		inherit = false
	}
	var currentToolCallID, rolePrompt, coldSummary string
	if reqCopy.Metadata != nil {
		currentToolCallID = reqCopy.Metadata["tool_call_id"]
		rolePrompt = reqCopy.Metadata["role_prompt"]
		coldSummary = reqCopy.Metadata["cold_start_summary"]
	}
	forked, err := BuildForkPrefix(d.cfg.ParentPrefix, ForkOptions{
		InheritPrefix:         inherit,
		InheritPrefixMaxBytes: d.cfg.InheritPrefixMaxBytes,
		ContextWindowMaxBytes: d.cfg.ContextWindowMaxBytes,
		CurrentToolCallID:     currentToolCallID,
		TaskPrompt:            reqCopy.Prompt,
		RolePrompt:            rolePrompt,
		ColdStartSummary:      coldSummary,
	})
	if err != nil {
		cancel()
		leaseSet.Release()
		return nil, err
	}

	maxSteps := reqCopy.MaxSteps
	if maxSteps <= 0 {
		maxSteps = d.cfg.DefaultMaxSteps
	}
	maxToolCalls := reqCopy.MaxToolCalls
	if maxToolCalls <= 0 {
		maxToolCalls = d.cfg.DefaultMaxToolCalls
	}
	stepTracker := NewStepBudgetTracker(maxSteps, maxToolCalls, effectiveTimeout, d.cfg.Metrics, d.clock)

	var deniedTools []string
	if reqCopy.Metadata != nil && reqCopy.Metadata["denied_tools"] != "" {
		for _, dt := range strings.Split(reqCopy.Metadata["denied_tools"], ",") {
			if s := strings.TrimSpace(dt); s != "" {
				deniedTools = append(deniedTools, s)
			}
		}
	}
	readOnly := len(reqCopy.WriteLeasePaths) == 0
	guard := NewToolGuard(ToolGuardConfig{
		SubagentID:    id,
		ReadOnly:      readOnly,
		AllowedTools:  reqCopy.AllowedTools,
		DeniedTools:   deniedTools,
		CurrentDepth:  childDepth,
		MaxDepth:      maxDepth,
		WriteLeases:   d.writeLeases,
		HasWriteLease: len(reqCopy.WriteLeasePaths) > 0,
		Metrics:       d.cfg.Metrics,
	})

	now := dispatchStart.UTC()
	entry := &dispatchEntry{
		handle: spi.SubagentHandle{
			ID:               id,
			ParentAgentID:    reqCopy.ParentAgentID,
			SessionID:        reqCopy.SessionID,
			RunID:            reqCopy.RunID,
			Name:             reqCopy.Name,
			Role:             reqCopy.Role,
			Isolation:        spi.IsolationLightweight,
			IsolationBackend: BackendGoroutine,
			Status:           spi.SubagentStatusPending,
			StartedAt:        now,
		},
		depth:       childDepth,
		ledger:      childLedger,
		stepTracker: stepTracker,
		cancel:      cancel,
		done:        make(chan struct{}),
	}

	d.mu.Lock()
	if _, exists := d.entries[id]; exists {
		d.mu.Unlock()
		cancel()
		leaseSet.Release()
		return nil, fmt.Errorf("%w: subagent %q already exists", spi.ErrConflict, id)
	}
	d.entries[id] = entry
	snap := cloneHandle(entry.handle)
	d.mu.Unlock()

	d.emitSubagentUpdate(events.SubagentUpdatePayload{
		SubagentID:       id,
		ParentAgentID:    reqCopy.ParentAgentID,
		Name:             reqCopy.Name,
		Role:             reqCopy.Role,
		Isolation:        string(spi.IsolationLightweight),
		IsolationBackend: BackendGoroutine,
		Status:           string(spi.SubagentStatusPending),
	})

	go d.runSupervised(runCtx, cancel, entry, reqCopy, batch, leaseSet, forked, guard, childLedger, stepTracker, effectiveDeadline, effectiveTimeout, dispatchStart)

	return &snap, nil
}

func (d *LightweightDispatcher) runSupervised(
	runCtx context.Context,
	cancel context.CancelFunc,
	entry *dispatchEntry,
	req spi.SubagentRequest,
	batch *batchLimiter,
	leaseSet *LeaseSet,
	forked *ForkedRequest,
	guard *ToolGuard,
	childLedger *BudgetLedger,
	stepTracker *StepBudgetTracker,
	deadline time.Time,
	effectiveTimeout time.Duration,
	dispatchStart time.Time,
) {
	defer close(entry.done)
	defer cancel()
	defer leaseSet.Release()

	res := spi.SubagentResult{
		ID:               req.ID,
		Isolation:        spi.IsolationLightweight,
		IsolationBackend: BackendGoroutine,
	}

	// Acquire bounded concurrency pool slot before entering execution loop.
	slot, slotErr := d.pool.acquireWithBatch(runCtx, batch, req.ID, entry.depth)
	if slotErr != nil {
		if errors.Is(slotErr, context.DeadlineExceeded) && d.cfg.Metrics != nil {
			d.cfg.Metrics.IncBudgetExhausted("timeout")
		}
		res.Status = spi.SubagentStatusCancelled
		res.Error = slotErr.Error()
		d.finalizeEntry(entry, req, res, dispatchStart)
		return
	}
	defer slot.Release()

	if d.cfg.Metrics != nil {
		d.cfg.Metrics.IncActive()
		defer d.cfg.Metrics.DecActive()
		d.cfg.Metrics.ObserveSpawnLatency(d.clock().Sub(dispatchStart))
	}

	d.mu.Lock()
	entry.handle.Status = spi.SubagentStatusRunning
	d.mu.Unlock()

	d.emitSubagentUpdate(events.SubagentUpdatePayload{
		SubagentID:       req.ID,
		ParentAgentID:    req.ParentAgentID,
		Name:             req.Name,
		Role:             req.Role,
		Isolation:        string(spi.IsolationLightweight),
		IsolationBackend: BackendGoroutine,
		Status:           string(spi.SubagentStatusRunning),
	})

	// Attach PoolSlot and nested depth/ledger to execution context for deadlock-free nested waits.
	execCtx := ContextWithSlot(runCtx, slot)
	execCtx = contextWithNestedMeta(execCtx, nestedRunMeta{
		subagentID: req.ID,
		depth:      entry.depth,
		ledger:     childLedger,
	})

	rc := &RunContext{
		Request:    req,
		Depth:      entry.depth,
		Forked:     forked,
		Guard:      guard,
		Leases:     leaseSet,
		Ledger:     childLedger,
		Steps:      stepTracker,
		Dispatcher: d,
		EffectiveBudget: BudgetLimits{
			MaxSteps:     stepTracker.maxSteps,
			MaxToolCalls: stepTracker.maxToolCalls,
			MaxTokens:    childLedger.MaxTokens(),
			MaxCostUSD:   childLedger.MaxCostUSD(),
			Timeout:      effectiveTimeout,
		},
		Deadline:   deadline,
		entry:      entry,
		dispatcher: d,
	}

	// Mandatory defer recover() panic isolation shell so a panicking subagent never
	// brings down its parent session or concurrent sibling subagents.
	func() {
		defer func() {
			if r := recover(); r != nil {
				if d.cfg.Metrics != nil {
					d.cfg.Metrics.IncPanicRecovered()
				}
				stackLines := strings.Split(strings.TrimSpace(string(debug.Stack())), "\n")
				if len(stackLines) > 6 {
					stackLines = stackLines[:6]
				}
				rawMsg := fmt.Sprintf("subagent panic: %v | %s", r, strings.Join(stackLines, " ; "))
				cleanMsg, _ := d.redactor.RedactString(rawMsg)
				res.Status = spi.SubagentStatusFailed
				res.Error = cleanMsg
			}
		}()

		var out RunOutput
		var runErr error
		switch {
		case d.cfg.Runner != nil:
			out, runErr = d.cfg.Runner(execCtx, rc)
		case d.cfg.Provider != nil:
			out, runErr = d.runReActLoop(execCtx, rc)
		default:
			_, _ = stepTracker.NextStep()
			out = RunOutput{
				Summary: "completed: " + req.Prompt,
				Steps:   1,
			}
		}

		res.Summary = out.Summary
		if out.Steps > 0 {
			res.Steps = out.Steps
		} else {
			res.Steps = stepTracker.StepsUsed()
		}

		if runErr != nil {
			switch {
			case errors.Is(runErr, context.DeadlineExceeded) || errors.Is(runCtx.Err(), context.DeadlineExceeded):
				if d.cfg.Metrics != nil {
					d.cfg.Metrics.IncBudgetExhausted("timeout")
				}
				res.Status = spi.SubagentStatusFailed
				res.Error = fmt.Sprintf("%s: timeout exceeded: %v", CodeBudgetExhausted, runErr)
			case errors.Is(runErr, context.Canceled) || errors.Is(runCtx.Err(), context.Canceled):
				res.Status = spi.SubagentStatusCancelled
				res.Error = runErr.Error()
			default:
				res.Status = spi.SubagentStatusFailed
				res.Error = runErr.Error()
			}
			return
		}
		if runCtx.Err() != nil {
			if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				if d.cfg.Metrics != nil {
					d.cfg.Metrics.IncBudgetExhausted("timeout")
				}
				res.Status = spi.SubagentStatusFailed
				res.Error = fmt.Sprintf("%s: timeout exceeded: %v", CodeBudgetExhausted, runCtx.Err())
			} else {
				res.Status = spi.SubagentStatusCancelled
				res.Error = runCtx.Err().Error()
			}
			return
		}
		res.Status = spi.SubagentStatusCompleted
	}()

	d.finalizeEntry(entry, req, res, dispatchStart)
}

// runReActLoop executes the built-in multi-step LLM + ToolGuard loop using Turn 1 ForkedRequest,
// enforcing step/tool/cost/deadline ceilings and injecting Grace Wrap-Up at max_steps-1 or 85%.
func (d *LightweightDispatcher) runReActLoop(ctx context.Context, rc *RunContext) (RunOutput, error) {
	req := rc.Forked.Request
	// Preserve top-level Zone 1 tools[] strictly immutable throughout all steps!
	var lastSummary string

	for {
		if err := ctx.Err(); err != nil {
			return RunOutput{Summary: lastSummary, Steps: rc.Steps.StepsUsed()}, err
		}
		if err := rc.Ledger.CheckAvailable(); err != nil {
			return RunOutput{Summary: lastSummary, Steps: rc.Steps.StepsUsed()}, err
		}
		stepNum, err := rc.Steps.NextStep()
		if err != nil {
			return RunOutput{Summary: lastSummary, Steps: rc.Steps.StepsUsed()}, err
		}
		rc.RecordActivity(fmt.Sprintf("llm_step_%d", stepNum))

		// Grace Wrap-Up injection BEFORE executing the penultimate/85% LLM call.
		if inject, prompt := rc.Steps.ShouldInjectGraceWrapUp(); inject {
			req.Messages = append(req.Messages, llm.Message{
				Role:    "user",
				Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: prompt}},
			})
			rc.RecordActivity("grace_wrap_up_injected")
		}

		ch, err := d.cfg.Provider.Stream(ctx, req)
		if err != nil {
			return RunOutput{Summary: lastSummary, Steps: stepNum}, err
		}
		collected, err := llm.CollectStream(ctx, ch)
		if err != nil {
			return RunOutput{Summary: lastSummary, Steps: stepNum}, err
		}
		if collected.Usage != nil {
			if uErr := rc.RecordUsage(*collected.Usage, stepNum == 1); uErr != nil {
				return RunOutput{Summary: lastSummary, Steps: stepNum}, uErr
			}
		}

		if strings.TrimSpace(collected.Text) != "" {
			lastSummary = strings.TrimSpace(collected.Text)
		}

		if len(collected.ToolCalls) == 0 {
			return RunOutput{
				Summary: lastSummary,
				Steps:   stepNum,
			}, nil
		}

		// Record assistant turn containing tool calls.
		assistantParts := make([]llm.ContentPart, 0, len(collected.ToolCalls)+1)
		if collected.Text != "" {
			assistantParts = append(assistantParts, llm.ContentPart{Kind: llm.PartKindText, Text: collected.Text})
		}
		for _, tc := range collected.ToolCalls {
			assistantParts = append(assistantParts, llm.ContentPart{
				Kind:       llm.PartKindToolUse,
				ToolCallID: tc.ID,
				ToolName:   tc.Name,
				ToolInput:  tc.Input,
			})
		}
		req.Messages = append(req.Messages, llm.Message{Role: "assistant", Content: assistantParts})

		// Execute each tool call through ToolGuard (zero-cache-bust runtime enforcement!).
		resultParts := make([]llm.ContentPart, 0, len(collected.ToolCalls))
		for _, tc := range collected.ToolCalls {
			if _, tcErr := rc.Steps.ConsumeToolCall(); tcErr != nil {
				return RunOutput{Summary: lastSummary, Steps: stepNum}, tcErr
			}

			var spec *tools.ToolSpec
			if d.cfg.ToolRegistry != nil {
				if t, ok := d.cfg.ToolRegistry.Snapshot().GetTool(tc.Name); ok {
					sp := t.Spec()
					spec = &sp
				}
			}

			targetPath := extractPathFromArgs(tc.Input)
			if gErr := rc.Guard.CheckToolCall(ctx, tc.Name, spec, targetPath); gErr != nil {
				resultParts = append(resultParts, llm.ContentPart{
					Kind:              llm.PartKindToolResult,
					ToolCallID:        tc.ID,
					ToolName:          tc.Name,
					ToolResultContent: gErr.Error(),
					IsError:           true,
				})
				continue
			}

			// Handle built-in submit_summary cleanly.
			if strings.EqualFold(tc.Name, "submit_summary") {
				summary := extractSummaryArg(tc.Input)
				if summary != "" {
					lastSummary = summary
				}
				return RunOutput{Summary: lastSummary, Steps: stepNum}, nil
			}

			rc.RecordActivity("tool:" + tc.Name)
			content, isErr, invErr := d.invokeTool(ctx, rc, tc)
			if invErr != nil {
				if content == "" {
					content = invErr.Error()
				}
				isErr = true
			}
			resultParts = append(resultParts, llm.ContentPart{
				Kind:              llm.PartKindToolResult,
				ToolCallID:        tc.ID,
				ToolName:          tc.Name,
				ToolResultContent: content,
				IsError:           isErr,
			})
		}
		req.Messages = append(req.Messages, llm.Message{Role: "user", Content: resultParts})
	}
}

func (d *LightweightDispatcher) invokeTool(ctx context.Context, rc *RunContext, tc llm.ToolCall) (string, bool, error) {
	if d.cfg.ToolInvoker != nil {
		return d.cfg.ToolInvoker(ctx, tc)
	}
	if d.cfg.ToolExecutor != nil && d.cfg.ToolRegistry != nil {
		res, err := d.cfg.ToolExecutor.Execute(ctx, d.cfg.ToolRegistry, tools.ToolCallRequest{
			CallID:    tc.ID,
			ToolName:  tc.Name,
			Args:      tc.Input,
			SessionID: rc.Request.SessionID,
			RunID:     rc.Request.RunID,
		})
		return res.Text, res.IsError || err != nil, err
	}
	return fmt.Sprintf("ok:%s", tc.Name), false, nil
}

func extractSummaryArg(raw json.RawMessage) string {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ""
	}
	for _, k := range []string{"summary", "conclusion", "text"} {
		if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (d *LightweightDispatcher) finalizeEntry(entry *dispatchEntry, req spi.SubagentRequest, res spi.SubagentResult, dispatchStart time.Time) {
	finished := d.clock().UTC()
	res.DurationMS = finished.Sub(dispatchStart).Milliseconds()

	usageSnap := entry.ledger.Snapshot()
	var model string
	if d.cfg.ParentPrefix != nil {
		model = d.cfg.ParentPrefix.Model
	}
	usagePayload := usageSnap.ToUsageUpdatePayload(model, entry.ledger.MaxTokens(), res.DurationMS)
	res.Usage = &usagePayload

	d.mu.Lock()
	entry.result = res
	resCopy := res
	entry.handle.Status = res.Status
	entry.handle.Steps = res.Steps
	entry.handle.Summary = res.Summary
	entry.handle.Error = res.Error
	entry.handle.FinishedAt = finished
	entry.handle.Result = &resCopy
	hitRatio := entry.turn1CacheHitRatio
	d.mu.Unlock()

	d.emitUsageUpdate(usagePayload)
	d.emitSubagentUpdate(events.SubagentUpdatePayload{
		SubagentID:       req.ID,
		ParentAgentID:    req.ParentAgentID,
		Name:             req.Name,
		Role:             req.Role,
		Isolation:        string(spi.IsolationLightweight),
		IsolationBackend: BackendGoroutine,
		Status:           string(res.Status),
		StepCount:        res.Steps,
		DurationMS:       res.DurationMS,
		CacheHitRatio:    hitRatio,
		Summary:          res.Summary,
		Error:            res.Error,
	})
}

func (d *LightweightDispatcher) emitSubagentUpdate(payload events.SubagentUpdatePayload) {
	if d.cfg.Observer != nil {
		d.cfg.Observer.OnEvent(events.EventSubagentUpdate, payload)
	}
}

func (d *LightweightDispatcher) emitUsageUpdate(payload events.UsageUpdatePayload) {
	if d.cfg.Observer != nil {
		d.cfg.Observer.OnEvent(events.EventUsageUpdate, payload)
	}
}

// Status returns an immutable snapshot of subagent id (spi.SubagentDispatcher).
func (d *LightweightDispatcher) Status(ctx context.Context, id string) (spi.SubagentHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.SubagentHandle{}, ctx.Err()
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	entry, ok := d.entries[id]
	if !ok {
		return spi.SubagentHandle{}, spi.ErrNotFound
	}
	return cloneHandle(entry.handle), nil
}

// List returns all subagents belonging to sessionID (or all if sessionID is empty).
func (d *LightweightDispatcher) List(ctx context.Context, sessionID string) ([]spi.SubagentHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]spi.SubagentHandle, 0, len(d.entries))
	for _, entry := range d.entries {
		if sessionID == "" || entry.handle.SessionID == sessionID {
			out = append(out, cloneHandle(entry.handle))
		}
	}
	slices.SortFunc(out, func(a, b spi.SubagentHandle) int {
		if a.StartedAt.Before(b.StartedAt) {
			return -1
		}
		if a.StartedAt.After(b.StartedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// QueryActive returns detailed live snapshots for the query_subagents observation tool.
func (d *LightweightDispatcher) QueryActive(sessionID string) []SubagentSnapshot {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]SubagentSnapshot, 0, len(d.entries))
	for _, e := range d.entries {
		if sessionID != "" && e.handle.SessionID != sessionID {
			continue
		}
		out = append(out, SubagentSnapshot{
			ID:            e.handle.ID,
			ParentAgentID: e.handle.ParentAgentID,
			SessionID:     e.handle.SessionID,
			Name:          e.handle.Name,
			Role:          e.handle.Role,
			Status:        e.handle.Status,
			Depth:         e.depth,
			Steps:         e.stepTracker.StepsUsed(),
			ToolCalls:     e.stepTracker.ToolCallsUsed(),
			LastActivity:  e.lastActivity,
			Summary:       e.handle.Summary,
			Usage:         e.ledger.Snapshot(),
			StartedAt:     e.handle.StartedAt,
			FinishedAt:    e.handle.FinishedAt,
		})
	}
	slices.SortFunc(out, func(a, b SubagentSnapshot) int {
		if a.StartedAt.Before(b.StartedAt) {
			return -1
		}
		if a.StartedAt.After(b.StartedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// Wait blocks until subagent id finishes or ctx is canceled.
// CRITICAL ANTI-DEADLOCK (FUN-113 §2.1): if ctx carries a parent subagent's PoolSlot,
// Wait explicitly yields the parent's pool slot BEFORE blocking on child completion and
// reacquires it upon wakeup so max_depth > 1 NEVER deadlocks even at pool capacity 1!
func (d *LightweightDispatcher) Wait(ctx context.Context, id string) (spi.SubagentResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.RLock()
	entry, ok := d.entries[id]
	d.mu.RUnlock()
	if !ok {
		return spi.SubagentResult{}, spi.ErrNotFound
	}

	// Fast path: already completed (no slot yield required).
	select {
	case <-entry.done:
		d.mu.RLock()
		res := entry.result
		d.mu.RUnlock()
		return res, nil
	default:
	}

	// Release parent pool slot before blocking so nested children can make progress!
	slot, hasSlot := SlotFromContext(ctx)
	yielded := false
	if hasSlot {
		yielded = slot.Yield()
	}

	var waitErr error
	var res spi.SubagentResult
	select {
	case <-entry.done:
		d.mu.RLock()
		res = entry.result
		d.mu.RUnlock()
	case <-ctx.Done():
		waitErr = ctx.Err()
	}

	// Reacquire parent pool slot upon wakeup (unless ctx was already canceled).
	if yielded {
		if reqErr := slot.Reacquire(ctx); reqErr != nil && waitErr == nil {
			return spi.SubagentResult{}, reqErr
		}
	}
	if waitErr != nil {
		return spi.SubagentResult{}, waitErr
	}
	return res, nil
}

// WaitBatch waits for all subagents in ids and returns their results strictly in the
// order of ids, yielding any held parent PoolSlot ONCE across the entire wait.
func (d *LightweightDispatcher) WaitBatch(ctx context.Context, ids []string) ([]spi.SubagentResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	entries := make([]*dispatchEntry, len(ids))
	d.mu.RLock()
	for i, id := range ids {
		e, ok := d.entries[id]
		if !ok {
			d.mu.RUnlock()
			return nil, fmt.Errorf("%w: subagent %q", spi.ErrNotFound, id)
		}
		entries[i] = e
	}
	d.mu.RUnlock()

	slot, hasSlot := SlotFromContext(ctx)
	yielded := false
	if hasSlot {
		yielded = slot.Yield()
	}

	results := make([]spi.SubagentResult, len(ids))
	var waitErr error
	for i, e := range entries {
		select {
		case <-e.done:
			d.mu.RLock()
			results[i] = e.result
			d.mu.RUnlock()
		case <-ctx.Done():
			waitErr = ctx.Err()
		}
		if waitErr != nil {
			break
		}
	}

	if yielded {
		if reqErr := slot.Reacquire(ctx); reqErr != nil && waitErr == nil {
			return nil, reqErr
		}
	}
	if waitErr != nil {
		return nil, waitErr
	}
	return results, nil
}

// Cancel cancels subagent id without affecting its siblings (spi.SubagentDispatcher).
func (d *LightweightDispatcher) Cancel(ctx context.Context, id string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	d.mu.RLock()
	entry, ok := d.entries[id]
	d.mu.RUnlock()
	if !ok {
		return spi.ErrNotFound
	}
	entry.cancel()
	return nil
}

func cloneHandle(h spi.SubagentHandle) spi.SubagentHandle {
	cp := h
	if h.Result != nil {
		r := *h.Result
		if h.Result.Usage != nil {
			u := *h.Result.Usage
			r.Usage = &u
		}
		cp.Result = &r
	}
	return cp
}
