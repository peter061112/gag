package react

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/capability"
	"github.com/peter061112/gag/pkg/compaction"
	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/governance/loopguard"
	"github.com/peter061112/gag/pkg/governance/quota"
	"github.com/peter061112/gag/pkg/hooks"
	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/memory/local"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/resilience"
	"github.com/peter061112/gag/pkg/router"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/tools"
)

// Default context window/output bounds when ModelCapabilities leaves them unset.
const (
	defaultContextLimit int64 = 128_000
	defaultMaxOutput    int   = 16_384
)

// EngineConfig wires all Wave 1 subsystems into the ReAct Engine.
// Most subsystems are optional and fall back cleanly to safe defaults.
type EngineConfig struct {
	Provider          llm.Provider
	ProviderName      string
	Protocol          llm.Protocol
	Dialect           router.Dialect
	Model             string
	ModelCapabilities llm.ModelCapabilities

	BaseSystemPrompt string
	AgentsMD         string
	SkillIndex       []kv.SkillIndexEntry
	LocalMemory      *local.Engine

	CapabilityRegistry *capability.Registry
	ToolRegistry       *tools.Registry
	ToolExecutor       *tools.Executor
	PolicyEngine       *policy.Engine
	ApprovalHandler    func(ctx context.Context, req events.ApprovalRequestPayload) (policy.ApprovalResolution, error)
	RuleRegistry       *config.RuleRegistry

	Compactor               *compaction.Compactor
	CompactionPolicy        *compaction.Policy
	CompactionOptions       compaction.PolicyOptions
	CompactorHandlesNotices bool // Set true if CompactorConfig.NoticeEmitter already forwards to the same EventEmitter
	DriftGuard              *kv.DriftGuard

	QuotaLedger    *quota.HierarchicalLedger
	SPIQuotaLedger spi.QuotaLedger
	LoopGuard      *loopguard.Guard

	HooksEngine  *hooks.Engine
	Interceptors *hooks.InterceptorChain

	SteerSource        SteerSource
	FollowUpQueue      *FollowUpQueue
	Coordinator        spi.RunCoordinator
	Store              spi.Store
	SubagentDispatcher spi.SubagentDispatcher
	DAGStore           *DAGStore

	SpillManager      *resilience.SpillManager
	ResilienceMetrics *resilience.Metrics
	Redactor          *redactor.Redactor
	TaintTracker      *taint.Tracker
	AuditSink         audit.Sink
	StandardMetrics   *telemetry.StandardMetrics
	Tracer            telemetry.Tracer
	WireSanitizer     *router.WireSanitizer

	MaxGuardRetries int
	FinishGuards    []NamedFinishGuard
	EarlyStopTools  []string
	CheckContinue   func(ctx context.Context) error
	EventEmitter    func(typ events.EventType, payload any)
	FrameSink       func(frame *events.EncodedFrame)
	Surface         string
	Clock           func() time.Time
}

// RunConfig configures a single execution of Engine.Run.
type RunConfig struct {
	SessionID       string
	RunID           string
	Title           string
	WorkspaceDir    string
	OwnerID         string
	TenantID        string
	NodeID          string
	UserPrompt      string
	ActivePaths     []string
	Effort          spi.EffortLevel
	UltraConcurrent bool

	// Optional budget overrides (when > 0, overrides effort matrix default, e.g. for --resume budget top-up).
	MaxTurns        int
	MaxToolCalls    int
	ToolConcurrency int
	SubagentPool    int

	// Resume / continuation options.
	ResumeFromEntryID string
	AskUserAnswer     string // Injected user answer resuming from a prior StopAskUser suspension
	AutoDrainFollowUp bool   // When true, FIFO-drains FollowUpQueue after clean idle completion
	LeaseToken        *spi.LeaseToken
	AcquireLease      bool
	LeaseTTL          time.Duration
	LeaseLimits       spi.LeaseLimits
}

// RunResult summarizes the complete outcome of an Engine.Run invocation.
type RunResult struct {
	RunID             string                         `json:"run_id"`
	SessionID         string                         `json:"session_id"`
	TraceID           string                         `json:"trace_id,omitempty"`
	StopReason        StopReason                     `json:"stop_reason"`
	FinalText         string                         `json:"final_text"`
	LeafEntryID       string                         `json:"leaf_entry_id,omitempty"`
	TurnsUsed         int                            `json:"turns_used"`
	ToolsUsed         int                            `json:"tools_used"`
	GuardRetries      int                            `json:"guard_retries"`
	GuardExhausted    bool                           `json:"guard_exhausted,omitempty"`
	Resumable         bool                           `json:"resumable"`
	PendingAskUser    *events.AskUserRequestPayload  `json:"pending_ask_user,omitempty"`
	PendingApproval   *events.ApprovalRequestPayload `json:"pending_approval,omitempty"`
	Tasks             []events.TaskItem              `json:"tasks,omitempty"`
	Usage             *events.UsageUpdatePayload     `json:"usage,omitempty"`
	LastDriftReport   kv.DriftReport                 `json:"last_drift_report"`
	PassTraces        []PassTrace                    `json:"pass_traces,omitempty"`
	PeakROConcurrency int                            `json:"peak_ro_concurrency,omitempty"`
	PeakSubagentConc  int                            `json:"peak_subagent_concurrency,omitempty"`
	FollowUpsExecuted int                            `json:"follow_ups_executed,omitempty"`
	DurationMS        int64                          `json:"duration_ms"`
}

// ModelSwitchTarget describes a mid-session cross-vendor /model switch.
type ModelSwitchTarget struct {
	Provider              llm.Provider
	ProviderName          string
	Protocol              llm.Protocol
	Dialect               router.Dialect
	Model                 string
	Capabilities          llm.ModelCapabilities
	OldModelAvailable     bool
	OldSummarizer         compaction.Summarizer
	NewSummarizer         compaction.Summarizer
	MaxToolCallIDLen      int
	ExplicitEmptyThinking bool
	StripCacheControl     bool
}

// ModelSwitchResult reports sanitization, prefix reset, and optional downsize compaction outcomes.
type ModelSwitchResult struct {
	PreviousProvider   string                       `json:"previous_provider"`
	NewProvider        string                       `json:"new_provider"`
	NewModel           string                       `json:"new_model"`
	PrefixVersion      int                          `json:"prefix_version"`
	PrefixResetReason  kv.ResetReason               `json:"prefix_reset_reason"`
	SignaturesStripped int                          `json:"signatures_stripped"`
	ToolCallIDMap      map[string]string            `json:"tool_call_id_map,omitempty"`
	DownsizeResult     *compaction.CompactionResult `json:"downsize_result,omitempty"`
}

// Engine is the core 4-Pass ReAct execution runtime coordinating KV layout, compaction,
// streaming LLM execution, 4-pass tool scheduling, dual steer/follow-up queues, goal guards,
// permissions, quota/loopguard governance, hooks, telemetry/audit, and append-only DAG storage.
type Engine struct {
	cfg            EngineConfig
	toolExecutor   *tools.Executor
	redactor       *redactor.Redactor
	taintTracker   *taint.Tracker
	driftGuard     *kv.DriftGuard
	sanitizer      *router.WireSanitizer
	tracer         telemetry.Tracer
	clock          func() time.Time
	earlyStopTools map[string]struct{}

	mu                   sync.RWMutex
	provider             llm.Provider
	providerName         string
	protocol             llm.Protocol
	dialect              router.Dialect
	model                string
	caps                 llm.ModelCapabilities
	compPolicy           compaction.Policy
	frozenMemorySnap     *local.FrozenSnapshot
	prefixVersion         int
	pendingResetReason    kv.ResetReason
	branchID              string
	history               []llm.Message
	tasks                []events.TaskItem
	finishGuards         []NamedFinishGuard
	lastInjectedRules    []string
	crossProviderSwitched bool
	sourceProviderBefore string
	sourceProtocolBefore llm.Protocol
	seqCounter           atomic.Uint64
	runSeq               atomic.Uint64
}

type runState struct {
	sessionID            string
	runID                string
	title                string
	workspaceDir         string
	ownerID              string
	actorID              string
	tenantID             string
	surface              string
	traceID              string
	effort               spi.EffortLevel
	ultraConcurrent      bool
	limits               spi.EffortLimits
	leafEntryID          string
	contentRev           int64
	turnsUsed            int
	toolsUsed            int
	totalToolCalls       int
	guardRetries         int
	taskRev              uint64
	tasks                []events.TaskItem
	completedToolCallIDs []string
	executedTools        []string
	pendingZone4Notices  []string
	pendingSteerBlocks   []string
	activePathsMu        sync.Mutex
	activePaths          []string
	activePathSet        map[string]struct{}
	localCodeROCalled    atomic.Bool
	lastToolRecoverable  bool
	lastRecoverableName  string
	lastRecoverableErr   string
	subagentSem          chan struct{}
	leaseToken           *spi.LeaseToken
	quotaScope           spi.QuotaScope
	lastUsage            *events.UsageUpdatePayload
	lastDrift            kv.DriftReport
	allTraces            []PassTrace
	peakROConc           int
	peakSubConc          int
}

func (st *runState) recordActivePaths(paths ...string) {
	st.activePathsMu.Lock()
	defer st.activePathsMu.Unlock()
	if st.activePathSet == nil {
		st.activePathSet = make(map[string]struct{})
	}
	for _, p := range paths {
		t := strings.TrimSpace(p)
		if t == "" {
			continue
		}
		if _, ok := st.activePathSet[t]; !ok {
			st.activePathSet[t] = struct{}{}
			st.activePaths = append(st.activePaths, t)
		}
	}
}

func (st *runState) snapshotActivePaths() []string {
	st.activePathsMu.Lock()
	defer st.activePathsMu.Unlock()
	return slices.Clone(st.activePaths)
}

func (st *runState) markLocalCodeROCalled() {
	st.localCodeROCalled.Store(true)
}

// NewEngine constructs a ReAct Engine wired with all provided Wave 1 components.
func NewEngine(cfg EngineConfig) (*Engine, error) {
	if cfg.Provider == nil {
		return nil, fmt.Errorf("%w: Provider is required", ErrInvalidConfig)
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	if cfg.Surface == "" {
		cfg.Surface = "cli"
	}
	if cfg.Redactor == nil {
		cfg.Redactor = redactor.New()
	}
	if cfg.TaintTracker == nil {
		cfg.TaintTracker = taint.NewTracker()
	}
	if cfg.DriftGuard == nil {
		cfg.DriftGuard = kv.NewDriftGuard(cfg.StandardMetrics)
	}
	if cfg.WireSanitizer == nil {
		cfg.WireSanitizer = router.NewWireSanitizer()
	}
	if cfg.Tracer == nil {
		cfg.Tracer = telemetry.NoopTracer()
	}
	if cfg.Model == "" {
		cfg.Model = "default-model"
	}
	if cfg.Protocol == "" {
		cfg.Protocol = llm.ProtocolOpenAIChat
	}
	if cfg.ProviderName == "" {
		if cfg.Protocol == llm.ProtocolAnthropic {
			cfg.ProviderName = "anthropic"
		} else {
			cfg.ProviderName = "openai"
		}
	}

	// Derive wall-proof compaction policy from ModelCapabilities if not explicitly supplied.
	var compPol compaction.Policy
	if cfg.CompactionPolicy != nil {
		compPol = *cfg.CompactionPolicy
	} else {
		ctxLim := cfg.ModelCapabilities.ContextLimit
		if ctxLim <= 0 {
			ctxLim = defaultContextLimit
		}
		maxOut := cfg.ModelCapabilities.MaxOutput
		if maxOut <= 0 {
			maxOut = defaultMaxOutput
		}
		compOpts := cfg.CompactionOptions
		if effCap := cfg.ModelCapabilities.EffectiveMaxOutputCap("", compOpts.MaxOutputCap); effCap > 0 {
			compOpts.MaxOutputCap = effCap
		}
		var err error
		compPol, err = compaction.ComputePolicy(ctxLim, int64(maxOut), compOpts)
		if err != nil {
			return nil, fmt.Errorf("%w: derive compaction policy: %v", ErrInvalidConfig, err)
		}
	}

	// Build default tool executor if ToolRegistry was provided without a custom executor.
	toolExec := cfg.ToolExecutor
	if toolExec == nil && cfg.ToolRegistry != nil {
		toolExec = tools.NewExecutor(tools.ExecutorConfig{
			Redactor:        cfg.Redactor,
			TaintTracker:    cfg.TaintTracker,
			AuditSink:       cfg.AuditSink,
			StandardMetrics: cfg.StandardMetrics,
			SpillManager:    cfg.SpillManager,
		})
	}

	// Freeze local memory index ONCE at session start so mid-session memory writes
	// NEVER mutate Zone 2 (KV-cache prefix stability invariant).
	var frozenMem *local.FrozenSnapshot
	if cfg.LocalMemory != nil {
		snap, err := cfg.LocalMemory.FreezeSessionSnapshot(context.Background())
		if err != nil {
			return nil, fmt.Errorf("react: freeze local memory snapshot: %w", err)
		}
		frozenMem = snap
	}

	earlyStop := map[string]struct{}{
		"submit_summary": {},
	}
	for _, name := range cfg.EarlyStopTools {
		if t := strings.TrimSpace(name); t != "" {
			earlyStop[t] = struct{}{}
		}
	}

	eng := &Engine{
		cfg:              cfg,
		toolExecutor:     toolExec,
		redactor:         cfg.Redactor,
		taintTracker:     cfg.TaintTracker,
		driftGuard:       cfg.DriftGuard,
		sanitizer:        cfg.WireSanitizer,
		tracer:           cfg.Tracer,
		clock:            cfg.Clock,
		earlyStopTools:   earlyStop,
		provider:         cfg.Provider,
		providerName:     cfg.ProviderName,
		protocol:         cfg.Protocol,
		dialect:          cfg.Dialect,
		model:            cfg.Model,
		caps:             cfg.ModelCapabilities,
		compPolicy:       compPol,
		frozenMemorySnap: frozenMem,
		prefixVersion:    1,
		branchID:         "main",
		finishGuards:     slices.Clone(cfg.FinishGuards),
	}

	// If a DAGStore with existing entries was provided, hydrate history & state from its head.
	if cfg.DAGStore != nil && cfg.DAGStore.HeadID() != "" {
		if msgs, err := cfg.DAGStore.ProjectMessages(cfg.DAGStore.HeadID()); err == nil {
			eng.history = msgs
		}
		st, tState, _, _ := cfg.DAGStore.LatestRuntimeState(cfg.DAGStore.HeadID())
		eng.taintTracker.Merge(tState)
		if len(st.Tasks) > 0 {
			eng.tasks = cloneTasks(st.Tasks)
		}
		if st.PrefixVersion > eng.prefixVersion {
			eng.prefixVersion = st.PrefixVersion
		}
	}

	return eng, nil
}

// WithFinishGuard registers a named domain/business finish validator executed by OnBeforeFinish.
func (e *Engine) WithFinishGuard(name string, fn FinishGuardFunc) *Engine {
	if fn == nil {
		return e
	}
	e.mu.Lock()
	e.finishGuards = append(e.finishGuards, NamedFinishGuard{Name: name, Fn: fn})
	e.mu.Unlock()
	return e
}

// DriftGuard returns the Engine's KV prefix DriftGuard.
func (e *Engine) DriftGuard() *kv.DriftGuard {
	return e.driftGuard
}

// PrefixVersion returns the current monotonic KV prefix version.
func (e *Engine) PrefixVersion() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.prefixVersion
}

// Tasks returns a defensive copy of the current in-memory task list.
func (e *Engine) Tasks() []events.TaskItem {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return cloneTasks(e.tasks)
}

func (e *Engine) setTasks(tasks []events.TaskItem) {
	e.mu.Lock()
	e.tasks = cloneTasks(tasks)
	e.mu.Unlock()
}

// History returns a defensive copy of the current projected conversation history.
func (e *Engine) History() []llm.Message {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return slices.Clone(e.history)
}

// NotifySteerQueued emits the canonical steer.event phase="queued" notification for
// external or distributed SteerSource backends when a message enters the queue.
func (e *Engine) NotifySteerQueued(ctx context.Context, sessionID string, msg SteerMessage) {
	e.emitStandaloneEvent(ctx, sessionID, "", events.EventSteerEvent, events.SteerEventPayload{
		Phase:      events.SteerPhaseQueued,
		MessageIDs: []string{msg.ID},
		Summary:    firstLine(msg.Content, 160),
	})
}

// EnqueueSteer enqueues a live steering message onto a MemSteerSource (when backed by one)
// and emits the canonical wire event steer.event with phase="queued".
func (e *Engine) EnqueueSteer(ctx context.Context, sessionID string, msg SteerMessage) (SteerMessage, error) {
	if mem, ok := e.cfg.SteerSource.(*MemSteerSource); ok {
		queued := mem.Enqueue(sessionID, msg)
		e.NotifySteerQueued(ctx, sessionID, queued)
		return queued, nil
	}
	return SteerMessage{}, fmt.Errorf("%w: SteerSource is not *MemSteerSource; enqueue directly on custom backend", ErrInvalidConfig)
}

// ForkFrom creates an O(1) zero-copy branch point at entryID in the session DAG.
func (e *Engine) ForkFrom(ctx context.Context, entryID string) (string, error) {
	if e.cfg.DAGStore == nil {
		return "", fmt.Errorf("%w: DAGStore is not configured", ErrInvalidConfig)
	}
	res, err := e.SwitchBranch(ctx, entryID, "")
	if err != nil {
		return "", err
	}
	return res.NewHeadID, nil
}

// SwitchBranch switches the session DAG to entryID (optionally recording a branch_summary),
// deterministically restores all 5 runtime state categories (Capabilities, Rules, Dynamic Tools,
// Tasks, AnchorTokens + TaintState), projects the target branch's message history, and schedules
// a planned "branch_switch" KV prefix version increment (FUN-109 §2.5 & G-09).
func (e *Engine) SwitchBranch(ctx context.Context, entryID string, branchSummary string) (BranchSwitchResult, error) {
	if e.cfg.DAGStore == nil {
		return BranchSwitchResult{}, fmt.Errorf("%w: DAGStore is not configured", ErrInvalidConfig)
	}

	swRes, err := e.cfg.DAGStore.SwitchBranch(entryID, branchSummary)
	if err != nil {
		return BranchSwitchResult{}, err
	}

	// 1. Restore L1 CapabilityRegistry snapshot (fail-closed deactivation of absent caps).
	if e.cfg.CapabilityRegistry != nil && swRes.RestoredState.Capabilities != nil {
		if err := e.cfg.CapabilityRegistry.Restore(ctx, *swRes.RestoredState.Capabilities); err != nil {
			return BranchSwitchResult{}, fmt.Errorf("react: restore capabilities on branch switch: %w", err)
		}
	}

	// 2. Restore dynamic tools active/tombstone view if ToolRegistry is present.
	if e.cfg.ToolRegistry != nil && swRes.RestoredState.DynamicTools != nil {
		// Restore only tools known to registry (ignore absent ones cleanly).
		snap := e.cfg.ToolRegistry.Snapshot()
		var existing []string
		for _, name := range swRes.RestoredState.DynamicTools {
			if _, ok := snap.GetTool(name); ok || snap.IsTombstoned(name) {
				existing = append(existing, name)
			}
		}
		if len(existing) > 0 {
			_ = e.cfg.ToolRegistry.SetActiveTools(existing)
		}
	}

	// 3. Rebind or invalidate Compactor Estimator anchor strictly for target leaf_entry_id.
	if e.cfg.Compactor != nil && e.cfg.Compactor.Estimator() != nil {
		est := e.cfg.Compactor.Estimator()
		est.InvalidateAnchor()
		if swRes.RestoredState.AnchorTokens > 0 {
			est.SetAnchor(swRes.NewHeadID, swRes.RestoredState.AnchorTokenizer, compaction.CanonicalUsage{
				InputTokens: swRes.RestoredState.AnchorTokens,
			})
		}
	}

	// 4. Rebuild linearized message projection for target branch.
	msgs, err := e.cfg.DAGStore.ProjectMessages(swRes.NewHeadID)
	if err != nil {
		return BranchSwitchResult{}, err
	}

	// 5. Restore Tasks, TaintState, Rule dedup metadata, and schedule planned KV branch_switch reset!
	// Mutate e.taintTracker in-place via ResetFromState so e.toolExecutor never holds a stale pointer.
	e.mu.Lock()
	e.history = msgs
	e.tasks = cloneTasks(swRes.RestoredState.Tasks)
	e.lastInjectedRules = slices.Clone(swRes.RestoredState.InjectedRules)
	e.taintTracker.ResetFromState(swRes.RestoredTaint)
	e.branchID = swRes.NewHeadID
	e.prefixVersion++
	e.pendingResetReason = kv.ResetReasonBranchSwitch
	pv := e.prefixVersion
	e.mu.Unlock()

	e.emitStandaloneEvent(ctx, "", "", events.EventStepUpdate, events.StepUpdatePayload{
		Phase:  "dag.branch_switch",
		Status: "completed",
		TreeUpdate: &events.TreeUpdate{
			HeadEntryID:   swRes.NewHeadID,
			ParentEntryID: swRes.PreviousHeadID,
			EntryID:       swRes.NewHeadID,
		},
		ResultSummary: fmt.Sprintf("switched to %s (prefix_version=%d reason=branch_switch)", swRes.NewHeadID, pv),
	})

	return swRes, nil
}

// SwitchModel performs a mid-session cross-vendor /model switch (FUN-109 §2.5 & G-10):
//   - Sanitizes conversation history through router.WireSanitizer (stripping vendor thinking
//     signatures/encrypted content, mapping tool_call_id to <= 40 chars preserving 1:1 pairing)
//   - Schedules a planned KV prefix reset (model_switch) incrementing prefix_version
//   - Executes compaction.DownsizeCompact when the target model window is smaller than current history.
func (e *Engine) SwitchModel(ctx context.Context, target ModelSwitchTarget) (*ModelSwitchResult, error) {
	if target.Provider == nil {
		return nil, fmt.Errorf("%w: target Provider is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(target.Model) == "" {
		return nil, fmt.Errorf("%w: target Model is required", ErrInvalidConfig)
	}

	e.mu.Lock()
	prevProv := e.providerName
	prevProto := e.protocol
	prevModel := e.model
	prevCaps := e.caps
	prevPol := e.compPolicy
	curHist := slices.Clone(e.history)
	e.mu.Unlock()

	newCtx := target.Capabilities.ContextLimit
	if newCtx <= 0 {
		newCtx = defaultContextLimit
	}
	newMaxOut := target.Capabilities.MaxOutput
	if newMaxOut <= 0 {
		newMaxOut = defaultMaxOutput
	}
	swCompOpts := e.cfg.CompactionOptions
	if effCap := target.Capabilities.EffectiveMaxOutputCap("", swCompOpts.MaxOutputCap); effCap > 0 {
		swCompOpts.MaxOutputCap = effCap
	}
	newPol, err := compaction.ComputePolicy(newCtx, int64(newMaxOut), swCompOpts)
	if err != nil {
		return nil, fmt.Errorf("react: compute target model compaction policy: %w", err)
	}

	// Sanitize current history projection via router.WireSanitizer (without mutating DAG).
	sanRes := e.sanitizer.Sanitize(llm.Request{
		Model:    target.Model,
		Messages: curHist,
	}, router.SanitizeTarget{
		SourceProvider:        prevProv,
		SourceProtocol:        prevProto,
		TargetProvider:        target.ProviderName,
		TargetProtocol:        target.Protocol,
		TargetDialect:         target.Dialect,
		MaxToolCallIDLen:      target.MaxToolCallIDLen,
		StripCacheControl:     target.StripCacheControl,
		ExplicitEmptyThinking: target.ExplicitEmptyThinking,
		ForceStripSignatures:  true,
	})

	nextHist := sanRes.Request.Messages
	var downRes *compaction.CompactionResult

	// Trigger DownsizeCompact if switching to a smaller context window and Compactor is wired.
	if e.cfg.Compactor != nil && len(nextHist) > 0 && newPol.UMax < prevPol.UMax {
		leafID := ""
		if e.cfg.DAGStore != nil {
			leafID = e.cfg.DAGStore.HeadID()
		}
		compMsgs := llmToCompactionMessages(nextHist)
		dr, dErr := e.cfg.Compactor.DownsizeCompact(ctx, compaction.DownsizeRequest{
			OldPolicy:          prevPol,
			NewC:               newCtx,
			NewO:               int64(newMaxOut),
			NewPolicyOpts:      e.cfg.CompactionOptions,
			OldProvider:        prevProv,
			OldModel:           prevModel,
			OldTokenizerFamily: prevCaps.TokenizerFamily,
			NewProvider:        target.ProviderName,
			NewModel:           target.Model,
			NewTokenizerFamily: target.Capabilities.TokenizerFamily,
			OldModelAvailable:  target.OldModelAvailable,
			OldSummarizer:      target.OldSummarizer,
			NewSummarizer:      target.NewSummarizer,
			LeafEntryID:        leafID,
			SystemPrompt:       e.buildZone2BasePrompt(),
			Messages:           compMsgs,
			ActiveCapabilities: e.activeDomainCapabilities(),
			TaskSnapshot:       e.Tasks(),
		})
		if dErr != nil {
			return nil, dErr
		}
		downRes = &dr
		nextHist = compactionToLLMMessages(dr.Messages)
		if e.cfg.DAGStore != nil && dr.DAGNode != nil {
			e.persistCompactionNode(ctx, leafID, "", dr)
		}
	} else if e.cfg.Compactor != nil && e.cfg.Compactor.Estimator() != nil {
		if prevCaps.TokenizerFamily != target.Capabilities.TokenizerFamily {
			e.cfg.Compactor.Estimator().InvalidateAnchor()
		}
	}

	e.mu.Lock()
	e.sourceProviderBefore = prevProv
	e.sourceProtocolBefore = prevProto
	e.crossProviderSwitched = true
	e.provider = target.Provider
	e.providerName = target.ProviderName
	e.protocol = target.Protocol
	e.dialect = target.Dialect
	e.model = target.Model
	e.caps = target.Capabilities
	e.compPolicy = newPol
	e.history = nextHist
	e.prefixVersion++
	e.pendingResetReason = kv.ResetReasonModelSwitch
	pv := e.prefixVersion
	e.mu.Unlock()

	return &ModelSwitchResult{
		PreviousProvider:   prevProv,
		NewProvider:        target.ProviderName,
		NewModel:           target.Model,
		PrefixVersion:      pv,
		PrefixResetReason:  kv.ResetReasonModelSwitch,
		SignaturesStripped: sanRes.SignaturesStripped,
		ToolCallIDMap:      sanRes.ToolCallIDMap,
		DownsizeResult:     downRes,
	}, nil
}

// Run executes a full 4-Pass ReAct user turn (and optional FIFO follow-up turns)
// with streaming telemetry, KV 4-Zone layout, wall-proof compaction, lease & quota
// verification, live steer draining, goal guard retries, and append-only DAG persistence.
func (e *Engine) Run(ctx context.Context, cfg RunConfig) (*RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	startTime := e.clock()

	// Resolve Effort level & +ultra orthogonal concurrency bounds (FUN-109 §2.2).
	effort := cfg.Effort
	if effort == "" {
		effort = spi.EffortMedium
	}
	if !effort.Valid() {
		return nil, fmt.Errorf("%w: invalid effort level %q", ErrInvalidConfig, effort)
	}
	limits := effort.Limits(cfg.UltraConcurrent)
	if cfg.MaxTurns > 0 {
		limits.MaxTurns = cfg.MaxTurns
	}
	if cfg.MaxToolCalls > 0 {
		limits.MaxToolCalls = cfg.MaxToolCalls
	}
	if cfg.ToolConcurrency > 0 {
		limits.ToolConcurrency = cfg.ToolConcurrency
	}
	if cfg.SubagentPool > 0 {
		limits.SubagentPool = cfg.SubagentPool
	}
	if limits.ToolConcurrency <= 0 {
		limits.ToolConcurrency = 1
	}
	if limits.SubagentPool <= 0 {
		limits.SubagentPool = 1
	}

	sessionID := strings.TrimSpace(cfg.SessionID)
	if sessionID == "" {
		sessionID = fmt.Sprintf("sess-%d", startTime.UnixNano())
	}
	runID := strings.TrimSpace(cfg.RunID)
	if runID == "" {
		runID = fmt.Sprintf("run-%d-%d", startTime.UnixNano(), e.runSeq.Add(1))
	}
	ownerID := strings.TrimSpace(cfg.OwnerID)
	if ownerID == "" {
		ownerID = "default-owner"
	}
	nodeID := strings.TrimSpace(cfg.NodeID)
	if nodeID == "" {
		nodeID = "local-node"
	}

	// Start W3C distributed trace span.
	spanCtx, span := e.tracer.Start(ctx, "react.run",
		telemetry.StringAttr("react.effort", string(effort)),
		telemetry.BoolAttr("react.ultra_concurrent", cfg.UltraConcurrent),
		telemetry.StringAttr("react.surface", e.cfg.Surface),
	)
	defer span.End()

	traceID := ""
	if tc, ok := telemetry.TraceFromContext(spanCtx); ok {
		traceID = tc.TraceID
	}

	// Track active runs gauge.
	if e.cfg.StandardMetrics != nil && e.cfg.StandardMetrics.RunsActive != nil {
		e.cfg.StandardMetrics.RunsActive.Inc(e.cfg.Surface)
		defer e.cfg.StandardMetrics.RunsActive.Dec(e.cfg.Surface)
	}

	st := &runState{
		sessionID:       sessionID,
		runID:           runID,
		title:           cfg.Title,
		workspaceDir:    cfg.WorkspaceDir,
		ownerID:         ownerID,
		actorID:         ownerID,
		tenantID:        cfg.TenantID,
		surface:         e.cfg.Surface,
		traceID:         traceID,
		effort:          effort,
		ultraConcurrent: cfg.UltraConcurrent,
		limits:          limits,
		tasks:           e.Tasks(),
		subagentSem:     make(chan struct{}, limits.SubagentPool),
		leaseToken:      cfg.LeaseToken,
		quotaScope: spi.QuotaScope{
			TenantID:  cfg.TenantID,
			OwnerID:   ownerID,
			SessionID: sessionID,
			RunID:     runID,
		},
	}
	st.recordActivePaths(cfg.ActivePaths...)

	// Optionally acquire distributed run lease via spi.RunCoordinator.
	leaseAcquiredByRun := false
	if e.cfg.Coordinator != nil && st.leaseToken == nil && cfg.AcquireLease {
		tok, err := e.cfg.Coordinator.AcquireLease(spanCtx, spi.LeaseRequest{
			OwnerID:   ownerID,
			SessionID: sessionID,
			RunID:     runID,
			NodeID:    nodeID,
			TTL:       cfg.LeaseTTL,
			Limits:    cfg.LeaseLimits,
		})
		if err != nil {
			return nil, err
		}
		st.leaseToken = &tok
		leaseAcquiredByRun = true
	}
	if leaseAcquiredByRun {
		defer func() {
			_ = e.cfg.Coordinator.ReleaseLease(context.Background(), *st.leaseToken)
		}()
	}

	// Sync / ensure session record in spi.Store if configured.
	if e.cfg.Store != nil {
		rec, err := e.cfg.Store.GetSession(spanCtx, ownerID, sessionID)
		if errors.Is(err, spi.ErrNotFound) {
			rec, err = e.cfg.Store.CreateSession(spanCtx, spi.SessionRecord{
				ID:           sessionID,
				OwnerID:      ownerID,
				Title:        cfg.Title,
				WorkspaceDir: cfg.WorkspaceDir,
			})
		}
		if err == nil {
			st.contentRev = rec.ContentRev
			if rec.HeadEntryID != "" {
				st.leafEntryID = rec.HeadEntryID
			}
		}
	}

	// If resuming from a specific DAG entry, switch/project from that leaf!
	if e.cfg.DAGStore != nil {
		if cfg.ResumeFromEntryID != "" {
			if _, err := e.cfg.DAGStore.BranchFrom(cfg.ResumeFromEntryID); err != nil {
				return nil, err
			}
			if msgs, err := e.cfg.DAGStore.ProjectMessages(cfg.ResumeFromEntryID); err == nil {
				e.mu.Lock()
				e.history = msgs
				e.mu.Unlock()
			}
		}
		st.leafEntryID = e.cfg.DAGStore.HeadID()
	}

	// Reset Stop-hook retry counter for this user turn.
	if e.cfg.HooksEngine != nil {
		e.cfg.HooksEngine.ResetStopGuard(runID)
	}

	// Emit canonical run.start early frame!
	e.mu.RLock()
	curModel := e.model
	e.mu.RUnlock()
	e.emitEvent(spanCtx, st, events.EventRunStart, events.RunStartPayload{
		SessionID:       sessionID,
		Title:           cfg.Title,
		WorkspaceDir:    cfg.WorkspaceDir,
		RunID:           runID,
		Model:           curModel,
		Effort:          string(effort),
		UltraConcurrent: cfg.UltraConcurrent,
		PermissionMode:  e.currentPermissionMode(),
		StartedAt:       startTime,
	})

	// Execute initial prompt (or AskUserAnswer resume) plus any queued follow-ups after clean idle.
	currentPrompt := cfg.UserPrompt
	if strings.TrimSpace(cfg.AskUserAnswer) != "" {
		currentPrompt = "<ask_user_answer>\n" + strings.TrimSpace(cfg.AskUserAnswer) + "\n</ask_user_answer>"
	}

	var result *RunResult
	var runErr error
	followUpsExecuted := 0

	for {
		result, runErr = e.runSingleUserTurn(spanCtx, st, currentPrompt, startTime)
		if runErr != nil || result.StopReason != StopCompleted {
			break
		}
		// Only dequeue follow_up AFTER clean natural idle completion!
		if !cfg.AutoDrainFollowUp || e.cfg.FollowUpQueue == nil {
			break
		}
		nextItem, ok := e.cfg.FollowUpQueue.Dequeue()
		if !ok {
			break
		}
		followUpsExecuted++
		currentPrompt = nextItem.Prompt
		st.guardRetries = 0
		if e.cfg.HooksEngine != nil {
			e.cfg.HooksEngine.ResetStopGuard(runID)
		}
	}

	if result != nil {
		result.FollowUpsExecuted = followUpsExecuted
		result.DurationMS = e.clock().Sub(startTime).Milliseconds()
		result.TraceID = traceID
	}

	runStatus := "ok"
	if runErr != nil {
		runStatus = "error"
		span.RecordError(runErr)
	}
	if e.cfg.StandardMetrics != nil && e.cfg.StandardMetrics.RunsTotal != nil {
		e.cfg.StandardMetrics.RunsTotal.Inc(e.cfg.Surface, runStatus)
	}

	return result, runErr
}

func (e *Engine) runSingleUserTurn(
	ctx context.Context,
	st *runState,
	userPrompt string,
	runStart time.Time,
) (*RunResult, error) {
	// UserPromptSubmit hook & OnTurnStart interceptor.
	if strings.TrimSpace(userPrompt) != "" {
		if e.cfg.HooksEngine != nil {
			out, err := e.cfg.HooksEngine.Dispatch(ctx, hooks.HookInput{
				Event:          hooks.EventUserPromptSubmit,
				SessionID:      st.sessionID,
				RunID:          st.runID,
				CWD:            st.workspaceDir,
				PermissionMode: e.currentPermissionMode(),
				UserPrompt:     userPrompt,
			})
			if len(out.Zone4Additions) > 0 {
				st.pendingZone4Notices = append(st.pendingZone4Notices, out.Zone4Additions...)
			}
			if err != nil || out.Decision == hooks.DecisionDeny {
				return e.failRun(ctx, st, StopError, ErrCodeHookDenied, fmt.Errorf("UserPromptSubmit hook denied: %s", out.Reason), false, runStart)
			}
		}
		if e.cfg.Interceptors != nil {
			ev := &hooks.TurnStartEvent{
				SessionID:  st.sessionID,
				RunID:      st.runID,
				TurnIndex:  st.turnsUsed,
				UserPrompt: userPrompt,
			}
			if err := e.cfg.Interceptors.RunTurnStart(ctx, ev); err != nil {
				return e.failRun(ctx, st, StopError, ErrCodeHookDenied, err, false, runStart)
			}
			if len(ev.Zone4Additions) > 0 {
				st.pendingZone4Notices = append(st.pendingZone4Notices, ev.Zone4Additions...)
			}
		}
	}

	guardChain := NewGuardChain(e.cfg.MaxGuardRetries, e.snapshotFinishGuards())
	pendingPrompt := userPrompt
	firstStepOfUserTurn := true

	for {
		turnStart := e.clock()

		// =====================================================================
		// PASS 1 (Loop Prep): Lease check, Turn limit, Quota check, Rules, KV Layout, Compaction, Hooks
		// =====================================================================
		if err := e.checkContinue(ctx, st); err != nil {
			stopReason := StopLeaseLost
			code := ErrCodeLeaseLost
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				stopReason = StopCancelled
				code = ErrCodeRunCancelled
			} else if errors.Is(err, spi.ErrQuotaExceeded) {
				stopReason = StopQuotaExceeded
				code = ErrCodeQuotaExceeded
			}
			return e.failRun(ctx, st, stopReason, code, err, true, runStart)
		}

		// Turn budget gate.
		if st.limits.MaxTurns > 0 && st.turnsUsed >= st.limits.MaxTurns {
			tlErr := &TurnLimitError{
				SessionID:    st.sessionID,
				LeafEntryID:  st.leafEntryID,
				TurnsUsed:    st.turnsUsed,
				MaxTurns:     st.limits.MaxTurns,
				ToolsUsed:    st.toolsUsed,
				MaxToolCalls: st.limits.MaxToolCalls,
				PendingTasks: cloneTasks(st.tasks),
				Resumable:    true,
				Reason:       "max_turns_reached",
			}
			return e.failRun(ctx, st, StopTurnLimit, ErrCodeTurnLimitReached, tlErr, true, runStart)
		}

		// Quota ledger check: >= 80% Zone 4 soft warning / >= 100% hard block (exit 5 / HTTP 429).
		quotaWarnText := ""
		if e.cfg.QuotaLedger != nil {
			sw, qErr := e.cfg.QuotaLedger.CheckContinue(ctx, st.quotaScope, st.leafEntryID)
			if qErr != nil {
				return e.failRun(ctx, st, StopQuotaExceeded, ErrCodeQuotaExceeded, qErr, true, runStart)
			}
			if sw != nil {
				quotaWarnText = sw.Zone4Prompt
				e.emitEvent(ctx, st, events.EventNotice, sw.Notice)
			}
		} else if e.cfg.SPIQuotaLedger != nil {
			qRes, qErr := e.cfg.SPIQuotaLedger.CheckAndReserve(ctx, st.quotaScope, spi.QuotaReserveRequest{})
			if qErr != nil {
				return e.failRun(ctx, st, StopQuotaExceeded, ErrCodeQuotaExceeded, qErr, true, runStart)
			}
			if qRes.SoftWarning {
				quotaWarnText = "[BUDGET NOTICE] Quota soft threshold reached; wrap up cleanly."
			}
		}

		// Run Compactor EvaluateAndCompact BEFORE lazy .agents/rules matching so that
		// if Stage 2 advances CompactionEpoch (0 -> 1), active-path rules immediately
		// re-inject into Zone 4 of the very first post-compaction request (FUN-109 / IG-1.5).
		if e.cfg.Compactor != nil {
			if err := e.maybeCompactHistory(ctx, st, false); err != nil {
				return e.failRun(ctx, st, StopError, ErrCodeContextOverflow, err, true, runStart)
			}
		}

		// Lazy .agents/rules injection per (CompactionEpoch, BranchHeadID) -> Zone 4 only!
		injectedRuleTexts := e.matchAndInjectLazyRules(st)

		// Consume one-shot Zone 4 <tools_changed> notice from dynamic tool registry.
		toolsChangedNotice := ""
		if e.cfg.ToolRegistry != nil {
			toolsChangedNotice = e.cfg.ToolRegistry.ConsumeZone4Notice()
		}

		// Assemble 4-Zone KV layout (Zones 1-3 strictly frozen; volatile data strictly in Zone 4).
		zone4Tail := kv.Zone4Tail{
			UserPrompt:         pendingPrompt,
			PathRules:          injectedRuleTexts,
			ToolsChangedNotice: toolsChangedNotice,
			SteerTexts:         slices.Clone(st.pendingSteerBlocks),
			QuotaWarning:       quotaWarnText,
			DynamicNotices:     slices.Clone(st.pendingZone4Notices),
		}
		layout, err := e.buildFourZoneLayout(zone4Tail)
		if err != nil {
			return e.failRun(ctx, st, StopError, ErrCodeProviderFailed, err, true, runStart)
		}

		// Verify KV prefix stability via DriftGuard!
		e.mu.Lock()
		pv := e.prefixVersion
		resetReason := e.pendingResetReason
		e.pendingResetReason = ""
		e.mu.Unlock()
		st.lastDrift = e.driftGuard.Check(kv.DriftCheckInput{
			PrefixVersion: pv,
			ResetReason:   resetReason,
			Layout:        layout,
		})

		// Dispatch BeforeModelCall hooks + OnLLMRequest interceptors (Zone 4 additions only!).
		extraZ4, hookErr := e.dispatchBeforeModelCall(ctx, st, layout)
		if hookErr != nil {
			return e.failRun(ctx, st, StopError, ErrCodeHookDenied, hookErr, true, runStart)
		}
		if len(extraZ4) > 0 {
			zone4Tail.DynamicNotices = append(zone4Tail.DynamicNotices, extraZ4...)
			layout, err = e.buildFourZoneLayout(zone4Tail)
			if err != nil {
				return e.failRun(ctx, st, StopError, ErrCodeProviderFailed, err, true, runStart)
			}
		}

		// Persist user prompt (if first step of turn) into history & append-only DAG BEFORE calling model.
		if firstStepOfUserTurn && strings.TrimSpace(pendingPrompt) != "" {
			userMsg := llm.Message{
				Role:    "user",
				Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: pendingPrompt}},
			}
			e.appendHistoryMessage(ctx, st, NodeUser, userMsg, nil, nil)
		}
		firstStepOfUserTurn = false
		pendingPrompt = ""
		st.pendingZone4Notices = nil
		st.pendingSteerBlocks = nil

		// =====================================================================
		// PASS 2 (Streaming Model Execution + Stage 3 Single-Shot Overflow Recovery)
		// =====================================================================
		st.turnsUsed++
		collected, streamErr := e.streamModelWithOverflowRecovery(ctx, st, layout, zone4Tail)
		if streamErr != nil {
			code := ErrCodeProviderFailed
			if compaction.IsContextOverflowError(streamErr) || errors.Is(streamErr, compaction.ErrContextOverflowUnrecoverable) {
				code = ErrCodeContextOverflow
			} else if errors.Is(streamErr, context.Canceled) || errors.Is(streamErr, context.DeadlineExceeded) {
				return e.failRun(ctx, st, StopCancelled, ErrCodeRunCancelled, streamErr, true, runStart)
			}
			return e.failRun(ctx, st, StopError, code, streamErr, true, runStart)
		}

		// Record turn metrics & usage accounting.
		e.handleModelUsage(ctx, st, layout, collected.Usage, e.clock().Sub(turnStart))

		// Dispatch AfterModelCall hooks + OnLLMResponse interceptors.
		e.dispatchAfterModelCall(ctx, st, collected)

		if e.cfg.StandardMetrics != nil {
			if e.cfg.StandardMetrics.TurnsTotal != nil {
				e.cfg.StandardMetrics.TurnsTotal.Inc(st.surface, "ok")
			}
			if e.cfg.StandardMetrics.TurnDurationSeconds != nil {
				e.cfg.StandardMetrics.TurnDurationSeconds.Observe(e.clock().Sub(turnStart).Seconds(), st.surface, "ok")
			}
		}

		// =====================================================================
		// PASS 3 (Tool Calls Present -> 4-Pass Tool Execution Scheduler)
		// =====================================================================
		if len(collected.ToolCalls) > 0 {
			batchRes := e.executeToolBatch(ctx, st, collected.ToolCalls, collected.RawStopReason)
			st.allTraces = append(st.allTraces, batchRes.traces...)
			if batchRes.peakROConcurrency > st.peakROConc {
				st.peakROConc = batchRes.peakROConcurrency
			}
			if batchRes.peakSubagentConc > st.peakSubConc {
				st.peakSubConc = batchRes.peakSubagentConc
			}

			// Build assistant message using healed/anti-poisoned tool_use args so Zone 3 never poisons!
			assistantMsg := buildAssistantMessage(collected, batchRes.healedCalls)
			e.appendHistoryMessage(ctx, st, NodeAssistant, assistantMsg, collected.Usage, nil)

			// Persist tool_result message in strict original tool_call ID order.
			if len(batchRes.toolResultParts) > 0 {
				toolMsg := llm.Message{
					Role:    "tool",
					Content: batchRes.toolResultParts,
				}
				e.appendHistoryMessage(ctx, st, NodeToolResult, toolMsg, nil, nil)
			}

			if len(batchRes.zone4Additions) > 0 {
				st.pendingZone4Notices = append(st.pendingZone4Notices, batchRes.zone4Additions...)
			}

			// Check for hard termination signals from tool batch.
			if batchRes.leaseErr != nil {
				stopReason := StopLeaseLost
				code := ErrCodeLeaseLost
				if errors.Is(batchRes.leaseErr, context.Canceled) || errors.Is(batchRes.leaseErr, context.DeadlineExceeded) {
					stopReason = StopCancelled
					code = ErrCodeRunCancelled
				} else if errors.Is(batchRes.leaseErr, spi.ErrQuotaExceeded) {
					stopReason = StopQuotaExceeded
					code = ErrCodeQuotaExceeded
				}
				return e.failRun(ctx, st, stopReason, code, batchRes.leaseErr, true, runStart)
			}
			if batchRes.turnLimitErr != nil {
				return e.failRun(ctx, st, StopTurnLimit, ErrCodeToolLimitReached, batchRes.turnLimitErr, true, runStart)
			}
			if batchRes.loopBreakErr != nil {
				if batchRes.loopBreakPayload != nil {
					e.emitEvent(ctx, st, events.EventRunError, *batchRes.loopBreakPayload)
				} else {
					return e.failRun(ctx, st, StopLoopBreak, ErrCodeLoopCircuitOpen, batchRes.loopBreakErr, true, runStart)
				}
				return &RunResult{
					RunID:             st.runID,
					SessionID:         st.sessionID,
					StopReason:        StopLoopBreak,
					LeafEntryID:       st.leafEntryID,
					TurnsUsed:         st.turnsUsed,
					ToolsUsed:         st.toolsUsed,
					GuardRetries:      st.guardRetries,
					Resumable:         true,
					Tasks:             cloneTasks(st.tasks),
					Usage:             st.lastUsage,
					LastDriftReport:   st.lastDrift,
					PassTraces:        st.allTraces,
					PeakROConcurrency: st.peakROConc,
					PeakSubagentConc:  st.peakSubConc,
				}, batchRes.loopBreakErr
			}

			// Interactive ask_user suspension (FUN-109 §2.1 & G-06).
			if batchRes.pendingAskUser != nil {
				e.saveCheckpoint(ctx, st, "suspended_ask_user", "", batchRes.pendingAskUser.RequestID)
				e.emitEvent(ctx, st, events.EventRunDone, events.RunDonePayload{
					RunID:       st.runID,
					SessionID:   st.sessionID,
					StopReason:  string(StopAskUser),
					LeafEntryID: st.leafEntryID,
					TurnsUsed:   st.turnsUsed,
					ToolsUsed:   st.toolsUsed,
					DurationMS:  e.clock().Sub(runStart).Milliseconds(),
					Usage:       st.lastUsage,
				})
				return &RunResult{
					RunID:             st.runID,
					SessionID:         st.sessionID,
					StopReason:        StopAskUser,
					LeafEntryID:       st.leafEntryID,
					TurnsUsed:         st.turnsUsed,
					ToolsUsed:         st.toolsUsed,
					GuardRetries:      st.guardRetries,
					Resumable:         true,
					PendingAskUser:    batchRes.pendingAskUser,
					Tasks:             cloneTasks(st.tasks),
					Usage:             st.lastUsage,
					LastDriftReport:   st.lastDrift,
					PassTraces:        st.allTraces,
					PeakROConcurrency: st.peakROConc,
					PeakSubagentConc:  st.peakSubConc,
				}, nil
			}

			// Interactive approval suspension when no ApprovalHandler is attached.
			if batchRes.pendingApproval != nil {
				e.saveCheckpoint(ctx, st, "suspended_approval", batchRes.pendingApproval.RequestID, "")
				e.emitEvent(ctx, st, events.EventRunDone, events.RunDonePayload{
					RunID:       st.runID,
					SessionID:   st.sessionID,
					StopReason:  string(StopApprovalRequired),
					LeafEntryID: st.leafEntryID,
					TurnsUsed:   st.turnsUsed,
					ToolsUsed:   st.toolsUsed,
					DurationMS:  e.clock().Sub(runStart).Milliseconds(),
					Usage:       st.lastUsage,
				})
				return &RunResult{
					RunID:             st.runID,
					SessionID:         st.sessionID,
					StopReason:        StopApprovalRequired,
					LeafEntryID:       st.leafEntryID,
					TurnsUsed:         st.turnsUsed,
					ToolsUsed:         st.toolsUsed,
					GuardRetries:      st.guardRetries,
					Resumable:         true,
					PendingApproval:   batchRes.pendingApproval,
					Tasks:             cloneTasks(st.tasks),
					Usage:             st.lastUsage,
					LastDriftReport:   st.lastDrift,
					PassTraces:        st.allTraces,
					PeakROConcurrency: st.peakROConc,
					PeakSubagentConc:  st.peakSubConc,
				}, nil
			}

			// Early-stop terminal tool (e.g. submit_summary): finish immediately without extra LLM call!
			if batchRes.earlyStop {
				reconciled := ReconcileFinalTaskPlan(st.tasks, true)
				if len(reconciled) > 0 {
					st.tasks = reconciled
					st.taskRev++
					e.setTasks(st.tasks)
					e.emitEvent(ctx, st, events.EventTaskSync, events.TaskSyncPayload{
						Tasks:    cloneTasks(st.tasks),
						Revision: st.taskRev,
					})
				}
				e.emitEvent(ctx, st, events.EventRunDone, events.RunDonePayload{
					RunID:       st.runID,
					SessionID:   st.sessionID,
					StopReason:  string(StopEarlyTool),
					LeafEntryID: st.leafEntryID,
					TurnsUsed:   st.turnsUsed,
					ToolsUsed:   st.toolsUsed,
					DurationMS:  e.clock().Sub(runStart).Milliseconds(),
					Usage:       st.lastUsage,
				})
				return &RunResult{
					RunID:             st.runID,
					SessionID:         st.sessionID,
					StopReason:        StopEarlyTool,
					FinalText:         batchRes.earlyStopText,
					LeafEntryID:       st.leafEntryID,
					TurnsUsed:         st.turnsUsed,
					ToolsUsed:         st.toolsUsed,
					GuardRetries:      st.guardRetries,
					Resumable:         true,
					Tasks:             cloneTasks(st.tasks),
					Usage:             st.lastUsage,
					LastDriftReport:   st.lastDrift,
					PassTraces:        st.allTraces,
					PeakROConcurrency: st.peakROConc,
					PeakSubagentConc:  st.peakSubConc,
				}, nil
			}

			// Live Steer Drain Point #2 (post-batch, pure append to Zone 4, zero history rewrite!).
			if merged, ok := e.drainAndMergeSteer(ctx, st); ok {
				st.pendingSteerBlocks = append(st.pendingSteerBlocks, merged.FormattedBlock)
			}

			// Post-Pass 3 Pre-Flight Guard (FUN-108 / FUN-109 §2.1): verify est_input <= U_max before next turn!
			if e.cfg.Compactor != nil {
				if err := e.maybeCompactHistory(ctx, st, true); err != nil {
					return e.failRun(ctx, st, StopError, ErrCodeContextOverflow, err, true, runStart)
				}
			}

			continue
		}

		// =====================================================================
		// PASS 4 (No Tool Calls -> Steer Drain #3, OnBeforeFinish Goal Guard, Stop Hook, Termination)
		// =====================================================================
		assistantMsg := buildAssistantMessage(collected, nil)
		e.appendHistoryMessage(ctx, st, NodeAssistant, assistantMsg, collected.Usage, nil)

		// Live Steer Drain Point #3: before entering idle, consume any buffered steer and continue!
		if merged, ok := e.drainAndMergeSteer(ctx, st); ok {
			st.pendingSteerBlocks = append(st.pendingSteerBlocks, merged.FormattedBlock)
			continue
		}

		// Evaluate OnBeforeFinish Goal Guard chain (max_guard_retries = 3).
		guardIn := FinishGuardInput{
			SessionID:                st.sessionID,
			RunID:                    st.runID,
			TurnIndex:                st.turnsUsed,
			UserPrompt:               userPrompt,
			AssistantText:            collected.Text,
			StopReason:               collected.StopReason,
			RawStopReason:            collected.RawStopReason,
			ActiveDomainCapabilities: e.activeDomainCapabilities(),
			TotalToolCalls:           st.totalToolCalls,
			LocalCodeROCalled:        st.localCodeROCalled.Load(),
			ExecutedTools:            slices.Clone(st.executedTools),
			Tasks:                    cloneTasks(st.tasks),
			LastToolHadRecoverable:   st.lastToolRecoverable,
			LastRecoverableToolName:  st.lastRecoverableName,
			LastRecoverableToolError: st.lastRecoverableErr,
			RetryAttempt:             st.guardRetries,
		}

		guardExhausted := false
		verdict, bypassed := guardChain.Evaluate(ctx, guardIn)
		if !verdict.Allow {
			if st.guardRetries < guardChain.MaxRetries() {
				st.guardRetries++
				e.emitEvent(ctx, st, events.EventStepUpdate, events.StepUpdatePayload{
					Phase:         "pass4.goal_guard",
					Status:        "retry",
					ResultSummary: fmt.Sprintf("guard=%s attempt=%d/%d: %s", verdict.GuardName, st.guardRetries, guardChain.MaxRetries(), verdict.Reason),
				})
				st.pendingZone4Notices = append(st.pendingZone4Notices, verdict.RetryPrompt)
				continue
			}
			guardExhausted = true
		}

		// Evaluate lifecycle Stop hook (respecting L0NeutralOnly & refusal bypass & retry cap).
		if e.cfg.HooksEngine != nil && !guardIn.IsSafetyRefusal() && !guardExhausted {
			stopOut, stopErr := e.cfg.HooksEngine.Dispatch(ctx, hooks.HookInput{
				Event:          hooks.EventStop,
				SessionID:      st.sessionID,
				RunID:          st.runID,
				CWD:            st.workspaceDir,
				PermissionMode: e.currentPermissionMode(),
				StopReason:     string(collected.StopReason),
				L0NeutralOnly:  bypassed && guardIn.IsPureL0NeutralQA(),
			})
			if stopOut.GuardExhausted {
				guardExhausted = true
			} else if stopErr == nil && stopOut.Decision == hooks.DecisionDeny {
				if st.guardRetries < guardChain.MaxRetries() {
					st.guardRetries++
					nudge := stopOut.AdditionalContext
					if nudge == "" {
						nudge = "[STOP HOOK] " + stopOut.Reason
					}
					st.pendingZone4Notices = append(st.pendingZone4Notices, nudge)
					continue
				}
				guardExhausted = true
			}
		}

		// Reconcile final task plan (1..10 items, <= 80 runes UTF-8 safe, converge in_progress) and emit final task.sync!
		reconciledTasks := ReconcileFinalTaskPlan(st.tasks, true)
		if len(reconciledTasks) > 0 {
			st.tasks = reconciledTasks
			st.taskRev++
			e.setTasks(st.tasks)
			e.emitEvent(ctx, st, events.EventTaskSync, events.TaskSyncPayload{
				Tasks:    cloneTasks(st.tasks),
				Revision: st.taskRev,
			})
		}

		finalStop := StopCompleted
		if guardIn.IsSafetyRefusal() {
			finalStop = StopRefusal
		} else if collected.StopReason == llm.StopReasonMaxTokens {
			finalStop = StopMaxTokens
		}

		// Phase 7 OnTurnEnd SDK interceptor.
		if e.cfg.Interceptors != nil {
			_ = e.cfg.Interceptors.RunTurnEnd(ctx, &hooks.TurnEndEvent{
				SessionID:      st.sessionID,
				RunID:          st.runID,
				TurnIndex:      st.turnsUsed,
				StopReason:     string(finalStop),
				GuardExhausted: guardExhausted,
			})
		}

		e.saveCheckpoint(ctx, st, "completed", "", "")
		e.emitEvent(ctx, st, events.EventRunDone, events.RunDonePayload{
			RunID:          st.runID,
			SessionID:      st.sessionID,
			StopReason:     string(finalStop),
			LeafEntryID:    st.leafEntryID,
			TurnsUsed:      st.turnsUsed,
			ToolsUsed:      st.toolsUsed,
			DurationMS:     e.clock().Sub(runStart).Milliseconds(),
			GuardExhausted: guardExhausted,
			Usage:          st.lastUsage,
		})

		return &RunResult{
			RunID:             st.runID,
			SessionID:         st.sessionID,
			StopReason:        finalStop,
			FinalText:         collected.Text,
			LeafEntryID:       st.leafEntryID,
			TurnsUsed:         st.turnsUsed,
			ToolsUsed:         st.toolsUsed,
			GuardRetries:      st.guardRetries,
			GuardExhausted:    guardExhausted,
			Resumable:         true,
			Tasks:             cloneTasks(st.tasks),
			Usage:             st.lastUsage,
			LastDriftReport:   st.lastDrift,
			PassTraces:        st.allTraces,
			PeakROConcurrency: st.peakROConc,
			PeakSubagentConc:  st.peakSubConc,
		}, nil
	}
}

func (e *Engine) failRun(
	ctx context.Context,
	st *runState,
	stop StopReason,
	code string,
	err error,
	resumable bool,
	runStart time.Time,
) (*RunResult, error) {
	// Converge tasks cleanly on failure if present.
	if len(st.tasks) > 0 {
		st.tasks = ReconcileFinalTaskPlan(st.tasks, false)
		st.taskRev++
		e.setTasks(st.tasks)
		e.emitEvent(ctx, st, events.EventTaskSync, events.TaskSyncPayload{
			Tasks:    cloneTasks(st.tasks),
			Revision: st.taskRev,
		})
	}

	details := map[string]any{
		"turns_used": st.turnsUsed,
		"tools_used": st.toolsUsed,
		"stop":       string(stop),
	}
	var qErr *quota.QuotaExceededError
	if errors.As(err, &qErr) {
		details["cli_exit_code"] = qErr.CLIExitCode
		details["http_status"] = qErr.HTTPStatus
		details["dimension"] = qErr.Dimension
	}
	var tlErr *TurnLimitError
	if errors.As(err, &tlErr) {
		details["max_turns"] = tlErr.MaxTurns
		details["max_tool_calls"] = tlErr.MaxToolCalls
		details["pending_tasks"] = len(tlErr.PendingTasks)
	}

	e.saveCheckpoint(ctx, st, "failed", "", "")
	msg, _ := e.redactor.RedactString(err.Error())
	e.emitEvent(ctx, st, events.EventRunError, events.RunErrorPayload{
		Code:         code,
		Message:      msg,
		PartialSaved: st.leafEntryID != "",
		Resumable:    resumable,
		LeafEntryID:  st.leafEntryID,
		Details:      details,
	})

	return &RunResult{
		RunID:             st.runID,
		SessionID:         st.sessionID,
		StopReason:        stop,
		LeafEntryID:       st.leafEntryID,
		TurnsUsed:         st.turnsUsed,
		ToolsUsed:         st.toolsUsed,
		GuardRetries:      st.guardRetries,
		Resumable:         resumable,
		Tasks:             cloneTasks(st.tasks),
		Usage:             st.lastUsage,
		LastDriftReport:   st.lastDrift,
		PassTraces:        st.allTraces,
		PeakROConcurrency: st.peakROConc,
		PeakSubagentConc:  st.peakSubConc,
		DurationMS:        e.clock().Sub(runStart).Milliseconds(),
	}, err
}

func (e *Engine) checkContinue(ctx context.Context, st *runState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.cfg.Coordinator != nil && st.leaseToken != nil {
		if err := e.cfg.Coordinator.VerifyLease(ctx, *st.leaseToken); err != nil {
			return &LeaseLostError{
				SessionID:   st.sessionID,
				RunID:       st.runID,
				LeafEntryID: st.leafEntryID,
				Cause:       err,
			}
		}
	}
	if e.cfg.CheckContinue != nil {
		if err := e.cfg.CheckContinue(ctx); err != nil {
			if errors.Is(err, ErrLeaseLost) {
				return &LeaseLostError{
					SessionID:   st.sessionID,
					RunID:       st.runID,
					LeafEntryID: st.leafEntryID,
					Cause:       err,
				}
			}
			return err
		}
	}
	return nil
}

func (e *Engine) hasPendingSteer(ctx context.Context, sessionID string) bool {
	if e.cfg.SteerSource == nil {
		return false
	}
	pending, err := e.cfg.SteerSource.PeekPending(ctx, sessionID)
	return err == nil && len(pending) > 0
}

func (e *Engine) drainAndMergeSteer(ctx context.Context, st *runState) (MergedSteerIntent, bool) {
	if e.cfg.SteerSource == nil {
		return MergedSteerIntent{}, false
	}
	msgs, err := e.cfg.SteerSource.DrainPending(ctx, st.sessionID)
	if err != nil || len(msgs) == 0 {
		return MergedSteerIntent{}, false
	}

	merged := MergeSteerIntentContract(msgs)
	_ = e.cfg.SteerSource.Ack(ctx, st.sessionID, merged.MessageIDs)

	// Emit canonical steer.event in strict lifecycle order: ack -> injected!
	e.emitEvent(ctx, st, events.EventSteerEvent, events.SteerEventPayload{
		Phase:      events.SteerPhaseAck,
		MessageIDs: merged.MessageIDs,
		Summary:    merged.Summary,
	})
	e.emitEvent(ctx, st, events.EventSteerEvent, events.SteerEventPayload{
		Phase:      events.SteerPhaseInjected,
		MessageIDs: merged.MessageIDs,
		Summary:    merged.Summary,
	})

	// Record steer event node on append-only DAG without altering Zone 1-3 history.
	if e.cfg.DAGStore != nil {
		payloadBytes, _ := json.Marshal(MessagePayload{
			Text:       merged.FormattedBlock,
			MessageIDs: merged.MessageIDs,
		})
		ts := e.taintTracker.Snapshot()
		bs := e.captureBranchRuntimeState(st)
		entry, aErr := e.cfg.DAGStore.Append(DAGEntry{
			ParentID:        st.leafEntryID,
			Type:            NodeSteer,
			SurfaceOp:       SurfaceAppend,
			CompactionEpoch: e.currentCompactionEpoch(),
			TraceID:         st.traceID,
			TaintState:      &ts,
			Payload:         payloadBytes,
			BranchState:     &bs,
		})
		if aErr == nil {
			st.leafEntryID = entry.ID
		}
	}

	return merged, true
}

func (e *Engine) matchAndInjectLazyRules(st *runState) []string {
	if e.cfg.RuleRegistry == nil {
		return nil
	}
	epoch := uint64(0)
	if e.cfg.Compactor != nil {
		epoch = uint64(e.cfg.Compactor.Epoch())
	}
	e.mu.RLock()
	branchScopeID := e.branchID
	e.mu.RUnlock()
	activePaths := st.snapshotActivePaths()
	if len(activePaths) == 0 {
		return nil
	}
	injected, rErr := e.cfg.RuleRegistry.MatchAndInject(config.InjectionScope{
		CompactionEpoch: epoch,
		BranchHeadID:    branchScopeID,
	}, activePaths...)
	if rErr != nil || len(injected) == 0 {
		return nil
	}
	out := make([]string, 0, len(injected))
	e.mu.Lock()
	for _, ir := range injected {
		out = append(out, fmt.Sprintf("[%s]\n%s", ir.Meta.ID, ir.Body))
		if !slices.Contains(e.lastInjectedRules, ir.Meta.ID) {
			e.lastInjectedRules = append(e.lastInjectedRules, ir.Meta.ID)
		}
	}
	e.mu.Unlock()
	return out
}

func (e *Engine) buildZone1Tools() []kv.ToolDefinition {
	byName := make(map[string]kv.ToolDefinition)

	if e.cfg.ToolRegistry != nil {
		for _, spec := range e.cfg.ToolRegistry.ListVisible() {
			var schemaObj any
			if len(spec.Parameters) > 0 {
				_ = json.Unmarshal(spec.Parameters, &schemaObj)
			}
			byName[spec.Name] = kv.ToolDefinition{
				Name:         spec.Name,
				Description:  spec.Description,
				InputSchema:  schemaObj,
				DeferLoading: spec.Deferred,
			}
		}
		if e.cfg.CapabilityRegistry != nil {
			// When ToolRegistry manages dynamic Tier-2 tools, include only static L0 tools from
			// CapabilityRegistry so mid-session dynamic tool hot-swaps never mutate Zone 1!
			for _, spec := range e.cfg.CapabilityRegistry.L0Tools() {
				if _, exists := byName[spec.Name]; !exists {
					byName[spec.Name] = kv.ToolDefinition{
						Name:         spec.Name,
						Description:  spec.Description,
						InputSchema:  spec.InputSchema,
						DeferLoading: spec.DeferLoading,
					}
				}
			}
		}
	} else if e.cfg.CapabilityRegistry != nil {
		for _, spec := range e.cfg.CapabilityRegistry.EffectiveTools() {
			byName[spec.Name] = kv.ToolDefinition{
				Name:         spec.Name,
				Description:  spec.Description,
				InputSchema:  spec.InputSchema,
				DeferLoading: spec.DeferLoading,
			}
		}
	}

	out := make([]kv.ToolDefinition, 0, len(byName))
	for _, td := range byName {
		out = append(out, td)
	}
	slices.SortFunc(out, func(a, b kv.ToolDefinition) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

func (e *Engine) buildZone2BasePrompt() string {
	base := strings.TrimSpace(e.cfg.BaseSystemPrompt)
	if base == "" {
		if e.cfg.CapabilityRegistry != nil {
			base = e.cfg.CapabilityRegistry.Zone2SystemPrompt()
		} else {
			base = capability.DefaultBaseSystemPrompt
		}
	}
	if e.frozenMemorySnap != nil && e.frozenMemorySnap.Zone2() != "" {
		if !strings.Contains(base, e.frozenMemorySnap.Zone2()) {
			base = base + "\n\n" + e.frozenMemorySnap.Zone2()
		}
	}
	return base
}

func (e *Engine) buildFourZoneLayout(tail kv.Zone4Tail) (*kv.FourZoneLayout, error) {
	e.mu.RLock()
	histCopy := slices.Clone(e.history)
	e.mu.RUnlock()

	kvHist := make([]kv.HistoryMessage, 0, len(histCopy))
	for _, m := range histCopy {
		kvHist = append(kvHist, llmMessageToKVHistory(m))
	}

	return kv.BuildFourZoneLayout(kv.FourZoneInput{
		Tools:            e.buildZone1Tools(),
		BaseSystemPrompt: e.buildZone2BasePrompt(),
		AgentsMD:         e.cfg.AgentsMD,
		SkillIndex:       e.cfg.SkillIndex,
		History:          kvHist,
		Tail:             tail,
	})
}

func (e *Engine) dispatchBeforeModelCall(ctx context.Context, st *runState, layout *kv.FourZoneLayout) ([]string, error) {
	var extra []string
	if e.cfg.HooksEngine != nil {
		out, err := e.cfg.HooksEngine.Dispatch(ctx, hooks.HookInput{
			Event:          hooks.EventBeforeModelCall,
			SessionID:      st.sessionID,
			RunID:          st.runID,
			CWD:            st.workspaceDir,
			PermissionMode: e.currentPermissionMode(),
		})
		if len(out.Zone4Additions) > 0 {
			extra = append(extra, out.Zone4Additions...)
		}
		if err != nil || out.Decision == hooks.DecisionDeny {
			if err != nil {
				return extra, err
			}
			return extra, fmt.Errorf("BeforeModelCall hook denied: %s", out.Reason)
		}
	}
	if e.cfg.Interceptors != nil {
		e.mu.RLock()
		m := e.model
		e.mu.RUnlock()
		ev := &hooks.LLMRequestEvent{
			SessionID: st.sessionID,
			RunID:     st.runID,
			Model:     m,
			Zone1Hash: layout.Zone1Hash,
			Zone2Hash: layout.Zone2Hash,
		}
		if err := e.cfg.Interceptors.RunLLMRequest(ctx, ev); err != nil {
			return extra, err
		}
		if len(ev.Zone4Additions) > 0 {
			extra = append(extra, ev.Zone4Additions...)
		}
	}
	return extra, nil
}

func (e *Engine) dispatchAfterModelCall(ctx context.Context, st *runState, collected *llm.CollectedResponse) {
	if e.cfg.HooksEngine != nil {
		_, _ = e.cfg.HooksEngine.Dispatch(ctx, hooks.HookInput{
			Event:          hooks.EventAfterModelCall,
			SessionID:      st.sessionID,
			RunID:          st.runID,
			CWD:            st.workspaceDir,
			PermissionMode: e.currentPermissionMode(),
			StopReason:     string(collected.StopReason),
		})
	}
	if e.cfg.Interceptors != nil {
		e.mu.RLock()
		m := e.model
		e.mu.RUnlock()
		_ = e.cfg.Interceptors.RunLLMResponse(ctx, &hooks.LLMResponseEvent{
			SessionID:    st.sessionID,
			RunID:        st.runID,
			Model:        m,
			FinishReason: string(collected.StopReason),
			Text:         collected.Text,
			ToolCalls:    len(collected.ToolCalls),
		})
	}
}

func (e *Engine) streamModelWithOverflowRecovery(
	ctx context.Context,
	st *runState,
	layout *kv.FourZoneLayout,
	tail kv.Zone4Tail,
) (*llm.CollectedResponse, error) {
	for attempt := 0; ; attempt++ {
		req := e.buildLLMRequest(st, layout)
		collected, err := e.streamModelOnce(ctx, st, req)
		if err == nil {
			return collected, nil
		}

		// Stage 3 single-shot reactive HTTP 400 overflow recovery (FUN-108 §2.4).
		if e.cfg.Compactor != nil && compaction.IsContextOverflowError(err) {
			e.mu.RLock()
			pol := e.compPolicy
			provName := e.providerName
			modelName := e.model
			tokFam := e.caps.TokenizerFamily
			histCopy := slices.Clone(e.history)
			e.mu.RUnlock()

			recRes, recErr := e.cfg.Compactor.RecoverFromOverflow(ctx, compaction.OverflowRecoveryRequest{
				CompactRequest: compaction.CompactRequest{
					Policy:             pol,
					Provider:           provName,
					Model:              modelName,
					LeafEntryID:        st.leafEntryID,
					TokenizerFamily:    tokFam,
					SystemPrompt:       layout.Zone2SystemPrompt,
					ToolsCanonical:     layout.Zone1Bytes,
					ReasoningEffort:    string(st.effort),
					PromptCacheKey:     kv.OpenAIPromptCacheKey(st.sessionID, e.PrefixVersion()),
					Messages:           llmToCompactionMessages(histCopy),
					ActiveCapabilities: e.activeDomainCapabilities(),
					PreservedGuidance:  e.preservedGuidanceMap(),
					TaskSnapshot:       cloneTasks(st.tasks),
				},
				Attempt:       attempt,
				UpstreamError: err,
			})
			if recErr != nil {
				if !e.cfg.CompactorHandlesNotices {
					e.emitEvent(ctx, st, events.EventCompactionNotice, events.CompactionNoticePayload{
						Phase:        events.CompactionPhaseFailed,
						Stage:        compaction.Stage3,
						TokensBefore: recRes.TokensBefore,
						Error:        recErr.Error(),
					})
				}
				return nil, recErr
			}
			if !e.cfg.CompactorHandlesNotices {
				e.emitEvent(ctx, st, events.EventCompactionNotice, events.CompactionNoticePayload{
					Phase:        events.CompactionPhaseStart,
					Stage:        compaction.Stage3,
					TokensBefore: recRes.TokensBefore,
				})
				e.emitEvent(ctx, st, events.EventCompactionNotice, events.CompactionNoticePayload{
					Phase:        events.CompactionPhaseDone,
					Stage:        compaction.Stage3,
					TokensBefore: recRes.TokensBefore,
					TokensAfter:  recRes.TokensAfter,
					TokensSaved:  max(int64(0), recRes.TokensBefore-recRes.TokensAfter),
				})
			}

			e.mu.Lock()
			e.history = compactionToLLMMessages(recRes.Messages)
			e.prefixVersion++
			e.pendingResetReason = kv.ResetReasonCompaction
			e.lastInjectedRules = nil
			e.mu.Unlock()
			if recRes.DAGNode != nil {
				e.persistCompactionNode(ctx, st.leafEntryID, st.traceID, recRes)
			}
			if extraRules := e.matchAndInjectLazyRules(st); len(extraRules) > 0 {
				tail.PathRules = append(tail.PathRules, extraRules...)
			}

			rebuilt, bErr := e.buildFourZoneLayout(tail)
			if bErr != nil {
				return nil, bErr
			}
			layout = rebuilt
			continue
		}

		return nil, err
	}
}

func (e *Engine) streamModelOnce(ctx context.Context, st *runState, req llm.Request) (*llm.CollectedResponse, error) {
	e.mu.RLock()
	prov := e.provider
	e.mu.RUnlock()

	ch, err := prov.Stream(ctx, req)
	if err != nil {
		return nil, err
	}

	collected := &llm.CollectedResponse{}
	for {
		select {
		case <-ctx.Done():
			return collected, ctx.Err()
		case ev, ok := <-ch:
			if !ok {
				return collected, nil
			}
			if ev.GatewayRequestID != "" {
				collected.GatewayRequestID = ev.GatewayRequestID
			}
			if ev.UpstreamRequestID != "" {
				collected.UpstreamRequestID = ev.UpstreamRequestID
			}
			switch ev.Kind {
			case llm.EventThinkDelta:
				collected.Thinking += ev.Delta
				if ev.Signature != "" {
					collected.ThinkingSignature += ev.Signature
				}
				if ev.Delta != "" {
					e.emitEvent(ctx, st, events.EventThinkDelta, events.ThinkDeltaPayload{
						Delta: ev.Delta,
						Index: ev.Index,
					})
				}
			case llm.EventContentDelta:
				collected.Text += ev.Delta
				if ev.Delta != "" {
					e.emitEvent(ctx, st, events.EventContentDelta, events.ContentDeltaPayload{
						Delta: ev.Delta,
						Index: ev.Index,
					})
				}
			case llm.EventToolCallDone:
				collected.ToolCalls = append(collected.ToolCalls, llm.ToolCall{
					ID:    ev.ToolCallID,
					Name:  ev.ToolName,
					Input: llm.NormalizeToolInput(ev.ToolInput),
				})
			case llm.EventUsage:
				if ev.Usage != nil {
					cp := *ev.Usage
					collected.Usage = &cp
				}
			case llm.EventDone:
				collected.StopReason = ev.StopReason
				collected.RawStopReason = ev.RawStopReason
			case llm.EventError:
				return collected, ev.Err
			}
		}
	}
}

func (e *Engine) buildLLMRequest(st *runState, layout *kv.FourZoneLayout) llm.Request {
	e.mu.RLock()
	model := e.model
	caps := e.caps
	pol := e.compPolicy
	proto := e.protocol
	provName := e.providerName
	dialect := e.dialect
	pv := e.prefixVersion
	switched := e.crossProviderSwitched
	srcProv := e.sourceProviderBefore
	srcProto := e.sourceProtocolBefore
	e.mu.RUnlock()

	llmTools := make([]llm.ToolDefinition, len(layout.Zone1Tools))
	for i, td := range layout.Zone1Tools {
		var rawSchema json.RawMessage
		if td.InputSchema != nil {
			if raw, ok := td.InputSchema.(json.RawMessage); ok {
				rawSchema = raw
			} else if cb, err := kv.CanonicalJSON(td.InputSchema); err == nil {
				rawSchema = cb
			}
		}
		llmTools[i] = llm.ToolDefinition{
			Name:        td.Name,
			Description: td.Description,
			Schema:      rawSchema,
			DeferLoad:   td.DeferLoading,
		}
	}

	e.mu.RLock()
	msgs := make([]llm.Message, 0, len(e.history)+1)
	msgs = append(msgs, e.history...)
	e.mu.RUnlock()

	// Append Zone 4 volatile tail blocks if non-empty (excluding duplicate plain UserPrompt
	// that was just appended to Zone 3 on step 1).
	z4Parts := make([]llm.ContentPart, 0, len(layout.Zone4Message.Blocks))
	for _, blk := range layout.Zone4Message.Blocks {
		if blk.Text == "" {
			continue
		}
		// Avoid duplicating the raw user prompt block if it already equals the last Zone 3 user message.
		if len(msgs) > 0 && msgs[len(msgs)-1].Role == "user" && len(msgs[len(msgs)-1].Content) == 1 &&
			msgs[len(msgs)-1].Content[0].Kind == llm.PartKindText && msgs[len(msgs)-1].Content[0].Text == blk.Text {
			continue
		}
		z4Parts = append(z4Parts, llm.ContentPart{Kind: llm.PartKindText, Text: blk.Text})
	}
	if len(z4Parts) > 0 {
		if len(msgs) > 0 && msgs[len(msgs)-1].Role == "user" {
			// Fold volatile Zone 4 annotations into the tail user message to maintain strict role alternation!
			tailMsg := msgs[len(msgs)-1]
			combined := make([]llm.ContentPart, 0, len(z4Parts)+len(tailMsg.Content))
			combined = append(combined, z4Parts...)
			combined = append(combined, tailMsg.Content...)
			tailMsg.Content = combined
			msgs[len(msgs)-1] = tailMsg
		} else {
			msgs = append(msgs, llm.Message{Role: "user", Content: z4Parts})
		}
	}

	capsCopy := caps
	req := llm.Request{
		Model:           model,
		SystemBlocks:    []llm.SystemBlock{{Text: layout.Zone2SystemPrompt}},
		Tools:           llmTools,
		Messages:        msgs,
		Effort:          st.effort,
		UltraConcurrent: st.ultraConcurrent,
		MaxOutputTokens: int(pol.OEff),
		PromptCacheKey:  kv.OpenAIPromptCacheKey(st.sessionID, pv),
		Capabilities:    &capsCopy,
		StartedAt:       e.clock(),
	}

	if switched {
		sanRes := e.sanitizer.Sanitize(req, router.SanitizeTarget{
			SourceProvider:       srcProv,
			SourceProtocol:       srcProto,
			TargetProvider:       provName,
			TargetProtocol:       proto,
			TargetDialect:        dialect,
			ForceStripSignatures: true,
		})
		req = sanRes.Request
	}
	return req
}

func (e *Engine) maybeCompactHistory(ctx context.Context, st *runState, preFlight bool) error {
	e.mu.RLock()
	pol := e.compPolicy
	provName := e.providerName
	modelName := e.model
	tokFam := e.caps.TokenizerFamily
	histCopy := slices.Clone(e.history)
	e.mu.RUnlock()

	if len(histCopy) == 0 {
		return nil
	}

	zone1Tools := e.buildZone1Tools()
	toolsBytes, _ := kv.CanonicalJSON(zone1Tools)

	cReq := compaction.CompactRequest{
		Policy:             pol,
		Provider:           provName,
		Model:              modelName,
		LeafEntryID:        st.leafEntryID,
		TokenizerFamily:    tokFam,
		SystemPrompt:       e.buildZone2BasePrompt(),
		ToolsCanonical:     toolsBytes,
		ReasoningEffort:    string(st.effort),
		PromptCacheKey:     kv.OpenAIPromptCacheKey(st.sessionID, e.PrefixVersion()),
		Messages:           llmToCompactionMessages(histCopy),
		ActiveCapabilities: e.activeDomainCapabilities(),
		PreservedGuidance:  e.preservedGuidanceMap(),
		TaskSnapshot:       cloneTasks(st.tasks),
	}

	// Check PreCompact hook / OnCompaction interceptor when pressure approaches threshold.
	if (e.cfg.HooksEngine != nil || e.cfg.Interceptors != nil) && e.cfg.Compactor.Estimator() != nil {
		pr := e.cfg.Compactor.Estimator().EstimatePressure(ctx, compaction.PressureInput{
			Policy:          pol,
			Provider:        provName,
			Model:           modelName,
			LeafEntryID:     st.leafEntryID,
			TokenizerFamily: tokFam,
			SystemPrompt:    cReq.SystemPrompt,
			ToolsBytes:      toolsBytes,
			AllMessages:     cReq.Messages,
		})
		if pr.EstimatedInput >= pol.TCompact {
			if e.cfg.HooksEngine != nil {
				hOut, hErr := e.cfg.HooksEngine.Dispatch(ctx, hooks.HookInput{
					Event:          hooks.EventPreCompact,
					SessionID:      st.sessionID,
					RunID:          st.runID,
					CWD:            st.workspaceDir,
					CompactTrigger: "auto",
				})
				if hErr != nil {
					return hErr
				}
				if hOut.Cancel {
					return nil
				}
				if hOut.Instructions != "" {
					cReq.Focus = strings.TrimSpace(cReq.Focus + "\n" + hOut.Instructions)
				}
			}
			if e.cfg.Interceptors != nil {
				cDec, cErr := e.cfg.Interceptors.RunCompaction(ctx, &hooks.CompactionHookEvent{
					SessionID:    st.sessionID,
					RunID:        st.runID,
					Trigger:      "auto",
					TokensBefore: pr.EstimatedInput,
				})
				if cErr != nil {
					return cErr
				}
				if cDec.Cancel {
					return nil
				}
				if cDec.Instructions != "" {
					cReq.Focus = strings.TrimSpace(cReq.Focus + "\n" + cDec.Instructions)
				}
			}
		}
	}

	var res compaction.CompactionResult
	var err error
	if preFlight {
		res, err = e.cfg.Compactor.PreFlightGuard(ctx, cReq)
	} else {
		res, err = e.cfg.Compactor.EvaluateAndCompact(ctx, cReq)
	}
	if err != nil {
		if !e.cfg.CompactorHandlesNotices {
			e.emitEvent(ctx, st, events.EventCompactionNotice, events.CompactionNoticePayload{
				Phase: events.CompactionPhaseFailed,
				Stage: compaction.Stage2,
				Error: err.Error(),
			})
		}
		return err
	}
	if res.Action == compaction.ActionZeroTouch || res.Action == compaction.ActionCancelled {
		return nil
	}

	if !e.cfg.CompactorHandlesNotices {
		e.emitEvent(ctx, st, events.EventCompactionNotice, events.CompactionNoticePayload{
			Phase:        events.CompactionPhaseStart,
			Stage:        res.Stage,
			TokensBefore: res.TokensBefore,
			Focus:        cReq.Focus,
		})
		e.emitEvent(ctx, st, events.EventCompactionNotice, events.CompactionNoticePayload{
			Phase:        events.CompactionPhaseDone,
			Stage:        res.Stage,
			TokensBefore: res.TokensBefore,
			TokensAfter:  res.TokensAfter,
			TokensSaved:  max(int64(0), res.TokensBefore-res.TokensAfter),
			Focus:        cReq.Focus,
		})
	}

	// Stage 1 or Stage 2 performed compaction: update active history projection!
	e.mu.Lock()
	e.history = compactionToLLMMessages(res.Messages)
	if res.Stage == compaction.Stage2 || res.PrefixResetReason == "compaction" {
		e.prefixVersion++
		e.pendingResetReason = kv.ResetReasonCompaction
		e.lastInjectedRules = nil
	}
	e.mu.Unlock()

	if res.Stage == compaction.Stage2 {
		// Materialize clean Zone 1 boundary in dynamic ToolRegistry if configured.
		if e.cfg.ToolRegistry != nil {
			e.cfg.ToolRegistry.CompactEpochBoundary()
		}
		if res.DAGNode != nil {
			e.persistCompactionNode(ctx, st.leafEntryID, st.traceID, res)
			if e.cfg.DAGStore != nil {
				st.leafEntryID = e.cfg.DAGStore.HeadID()
			}
		}
		// Dispatch PostCompact hook if wired.
		if e.cfg.HooksEngine != nil {
			_, _ = e.cfg.HooksEngine.Dispatch(ctx, hooks.HookInput{
				Event:          hooks.EventPostCompact,
				SessionID:      st.sessionID,
				RunID:          st.runID,
				CWD:            st.workspaceDir,
				CompactTrigger: "auto",
			})
		}
	}

	return nil
}

func (e *Engine) persistCompactionNode(_ context.Context, parentID, traceID string, res compaction.CompactionResult) {
	if e.cfg.DAGStore == nil || res.DAGNode == nil {
		return
	}
	payloadBytes, _ := json.Marshal(MessagePayload{
		Summary:          res.DAGNode.Summary,
		FirstKeptEntryID: res.DAGNode.FirstKeptEntryID,
		TokensBefore:     res.TokensBefore,
		TokensAfter:      res.TokensAfter,
	})
	ts := e.taintTracker.Snapshot()
	_, _ = e.cfg.DAGStore.Append(DAGEntry{
		ParentID:        parentID,
		Type:            NodeCompaction,
		SurfaceOp:       SurfaceReplace,
		CompactionEpoch: res.CompactionEpoch,
		TraceID:         traceID,
		TaintState:      &ts,
		Payload:         payloadBytes,
	})
}

func (e *Engine) handleModelUsage(
	ctx context.Context,
	st *runState,
	layout *kv.FourZoneLayout,
	usage *llm.CanonicalUsage,
	dur time.Duration,
) {
	e.mu.RLock()
	pol := e.compPolicy
	model := e.model
	tokFam := e.caps.TokenizerFamily
	e.mu.RUnlock()

	sysToks := compaction.EstimateTextTokens(layout.Zone2SystemPrompt)
	toolsToks := compaction.EstimateTextTokens(string(layout.Zone1Bytes))
	var histToks, toolOutToks, activeToks int64
	for _, m := range layout.Zone3History {
		for _, blk := range m.Blocks {
			t := compaction.EstimateTextTokens(blk.Text + blk.Content + blk.Thinking + string(blk.Input))
			if blk.Type == "tool_result" {
				toolOutToks += t
			} else {
				histToks += t
			}
		}
	}
	for _, blk := range layout.Zone4Message.Blocks {
		activeToks += compaction.EstimateTextTokens(blk.Text)
	}

	rawSum := sysToks + toolsToks + histToks + toolOutToks + activeToks
	used := rawSum
	var inToks, outToks, reasonToks, totalToks, cRead, cWrite int64
	var costUSD float64
	var cacheKnown, costKnown, estimated bool
	if usage != nil {
		inToks = usage.InputTokens
		outToks = usage.OutputTokens
		reasonToks = usage.ReasoningTokens
		totalToks = usage.TotalTokens
		cRead = usage.CacheReadTokens
		cWrite = usage.CacheWriteTokens
		costUSD = usage.CostUSD
		cacheKnown = usage.CacheKnown
		costKnown = usage.CostKnown
		estimated = usage.Estimated
		if inToks > 0 {
			used = inToks
		}
	}

	breakdown := reconcileContextBreakdown(used, events.ContextBreakdown{
		SystemPromptTokens: sysToks,
		ToolsSchemaTokens:  toolsToks,
		HistoryTokens:      histToks,
		ToolOutputsTokens:  toolOutToks,
		ActiveTurnTokens:   activeToks,
	})
	hitRatio, _ := kv.ComputePrefixHitRate(inToks, cRead, cacheKnown)

	payload := events.UsageUpdatePayload{
		ContextBreakdown: breakdown,
		Used:             used,
		Limit:            pol.UMax,
		HeadroomTokens:   events.ComputeHeadroom(pol.UMax, used),
		PhysicalLimit:    pol.C,
		CompactThreshold: pol.TCompact,
		InputTokens:      inToks,
		OutputTokens:     outToks,
		ReasoningTokens:  reasonToks,
		TotalTokens:      totalToks,
		CacheReadTokens:  cRead,
		CacheWriteTokens: cWrite,
		CacheHitRatio:    hitRatio,
		CacheKnown:       cacheKnown,
		CostUSD:          costUSD,
		CostKnown:        costKnown,
		Estimated:        estimated,
		Model:            model,
		DurationMS:       dur.Milliseconds(),
	}
	st.lastUsage = &payload
	e.emitEvent(ctx, st, events.EventUsageUpdate, payload)

	// Anchor compaction estimator onto observed canonical usage!
	if e.cfg.Compactor != nil && e.cfg.Compactor.Estimator() != nil && usage != nil && usage.InputTokens > 0 {
		e.cfg.Compactor.Estimator().SetAnchor(st.leafEntryID, tokFam, compaction.CanonicalUsage{
			InputTokens:         usage.InputTokens,
			OutputTokens:        usage.OutputTokens,
			CacheReadTokens:     usage.CacheReadTokens,
			CacheCreationTokens: usage.CacheWriteTokens,
			CacheKnown:          usage.CacheKnown,
		})
	}

	// Settle usage onto QuotaLedger!
	if usage != nil {
		if e.cfg.QuotaLedger != nil {
			var provCost *float64
			if usage.CostKnown && !usage.Estimated {
				c := usage.CostUSD
				provCost = &c
			}
			warnings, _ := e.cfg.QuotaLedger.CommitUsage(ctx, st.quotaScope, quota.UsageDelta{
				RunID:            st.runID,
				Model:            model,
				InputTokens:      usage.InputTokens,
				OutputTokens:     usage.OutputTokens,
				CacheReadTokens:  usage.CacheReadTokens,
				CacheWriteTokens: usage.CacheWriteTokens,
				ReasoningTokens:  usage.ReasoningTokens,
				Turns:            1,
				ProviderCostUSD:  provCost,
				CostUSD:          usage.CostUSD,
				CostKnown:        usage.CostKnown,
				Estimated:        usage.Estimated,
			})
			for _, w := range warnings {
				st.pendingZone4Notices = append(st.pendingZone4Notices, w.Zone4Prompt)
				e.emitEvent(ctx, st, events.EventNotice, w.Notice)
			}
		} else if e.cfg.SPIQuotaLedger != nil {
			_ = e.cfg.SPIQuotaLedger.Commit(ctx, st.quotaScope, spi.QuotaCommit{
				InputTokens:      usage.InputTokens,
				OutputTokens:     usage.OutputTokens,
				CacheReadTokens:  usage.CacheReadTokens,
				CacheWriteTokens: usage.CacheWriteTokens,
				CostUSD:          usage.CostUSD,
				CostKnown:        usage.CostKnown,
				Estimated:        usage.Estimated,
			})
		}
	}
}

func (e *Engine) appendHistoryMessage(
	ctx context.Context,
	st *runState,
	nodeType DAGNodeType,
	msg llm.Message,
	usage *llm.CanonicalUsage,
	extraBranchState *BranchRuntimeState,
) {
	e.mu.Lock()
	e.history = append(e.history, msg)
	e.mu.Unlock()

	var entryID string
	if e.cfg.DAGStore != nil {
		msgCopy := msg
		payloadBytes, _ := json.Marshal(MessagePayload{Message: &msgCopy})
		ts := e.taintTracker.Snapshot()
		bs := e.captureBranchRuntimeState(st)
		if extraBranchState != nil {
			bs = *extraBranchState
		}
		if usage != nil && usage.InputTokens > 0 {
			bs.AnchorTokens = usage.InputTokens + usage.OutputTokens
			e.mu.RLock()
			bs.AnchorTokenizer = e.caps.TokenizerFamily
			e.mu.RUnlock()
		}
		entry, err := e.cfg.DAGStore.Append(DAGEntry{
			ParentID:        st.leafEntryID,
			Type:            nodeType,
			SurfaceOp:       SurfaceAppend,
			CompactionEpoch: e.currentCompactionEpoch(),
			TraceID:         st.traceID,
			TaintState:      &ts,
			Payload:         payloadBytes,
			Usage:           usage,
			BranchState:     &bs,
		})
		if err == nil {
			entryID = entry.ID
			st.leafEntryID = entry.ID
		}
	}

	if e.cfg.Store != nil {
		if entryID == "" {
			entryID = fmt.Sprintf("msg-%d-%d", e.clock().UnixNano(), e.seqCounter.Add(1))
			st.leafEntryID = entryID
		}
		rawPayload, _ := json.Marshal(msg)
		textPreview := extractMessageText(msg)
		redText, _ := e.redactor.RedactString(textPreview)
		rec, err := e.cfg.Store.AppendMessage(ctx, st.ownerID, st.sessionID, st.contentRev, spi.MessageRecord{
			ID:        entryID,
			SessionID: st.sessionID,
			OwnerID:   st.ownerID,
			RunID:     st.runID,
			Role:      msg.Role,
			SurfaceOp: string(SurfaceAppend),
			Content:   redText,
			Payload:   redactJSONRaw(e.redactor, rawPayload),
			TraceID:   st.traceID,
			Tainted:   e.taintTracker.IsTainted(),
		})
		if err == nil {
			st.contentRev = rec.ContentRev
		}
	}
}

func (e *Engine) saveCheckpoint(ctx context.Context, st *runState, status, pendingApprovalID, pendingAskUserID string) {
	if e.cfg.Store == nil {
		return
	}
	_ = e.cfg.Store.SaveCheckpoint(ctx, spi.RunCheckpoint{
		RunID:                st.runID,
		SessionID:            st.sessionID,
		OwnerID:              st.ownerID,
		CheckpointSeq:        e.seqCounter.Load(),
		LeafEntryID:          st.leafEntryID,
		CompletedToolCallIDs: slices.Clone(st.completedToolCallIDs),
		PendingApprovalID:    pendingApprovalID,
		PendingAskUserID:     pendingAskUserID,
		ContentRev:           st.contentRev,
		Status:               status,
		UpdatedAt:            e.clock(),
	})
}

func (e *Engine) captureBranchRuntimeState(st *runState) BranchRuntimeState {
	bs := BranchRuntimeState{
		Tasks:         cloneTasks(st.tasks),
		PrefixVersion: e.PrefixVersion(),
	}
	if e.cfg.CapabilityRegistry != nil {
		snap := e.cfg.CapabilityRegistry.Snapshot()
		bs.Capabilities = &snap
	}
	e.mu.RLock()
	if len(e.lastInjectedRules) > 0 {
		bs.InjectedRules = slices.Clone(e.lastInjectedRules)
	}
	e.mu.RUnlock()
	if e.cfg.ToolRegistry != nil {
		snap := e.cfg.ToolRegistry.Snapshot()
		for _, spec := range snap.VisibleSpecs {
			bs.DynamicTools = append(bs.DynamicTools, spec.Name)
		}
	}
	return bs
}

func (e *Engine) emitEvent(ctx context.Context, st *runState, typ events.EventType, payload any) {
	if e.cfg.EventEmitter != nil {
		e.cfg.EventEmitter(typ, payload)
	}
	if e.cfg.FrameSink != nil {
		var seq uint64
		if e.cfg.Store != nil && st != nil && st.sessionID != "" {
			if next, err := e.cfg.Store.NextEventSeq(ctx, st.ownerID, st.sessionID); err == nil {
				seq = next
			}
		}
		if seq == 0 {
			seq = e.seqCounter.Add(1)
		}
		runID, traceID := "", ""
		if st != nil {
			runID = st.runID
			traceID = st.traceID
		}
		if frame, err := events.EncodeFrame(seq, typ, runID, traceID, payload); err == nil {
			e.cfg.FrameSink(frame)
		}
	}
}

func (e *Engine) emitStandaloneEvent(ctx context.Context, sessionID, runID string, typ events.EventType, payload any) {
	if e.cfg.EventEmitter != nil {
		e.cfg.EventEmitter(typ, payload)
	}
	if e.cfg.FrameSink != nil {
		seq := e.seqCounter.Add(1)
		traceID := ""
		if tc, ok := telemetry.TraceFromContext(ctx); ok {
			traceID = tc.TraceID
		}
		if frame, err := events.EncodeFrame(seq, typ, runID, traceID, payload); err == nil {
			e.cfg.FrameSink(frame)
		}
	}
	_ = sessionID
}

func (e *Engine) currentCompactionEpoch() int {
	if e.cfg.Compactor != nil {
		return e.cfg.Compactor.Epoch()
	}
	return 0
}

func (e *Engine) currentPermissionMode() string {
	if e.cfg.PolicyEngine != nil && e.cfg.PolicyEngine.ModeMachine() != nil {
		return string(e.cfg.PolicyEngine.ModeMachine().CurrentMode())
	}
	return string(spi.PermissionWorkspaceWrite)
}

func (e *Engine) activeDomainCapabilities() []string {
	if e.cfg.CapabilityRegistry == nil {
		return nil
	}
	return e.cfg.CapabilityRegistry.ActiveCapabilities()
}

func (e *Engine) preservedGuidanceMap() map[string]string {
	if e.cfg.CapabilityRegistry == nil {
		return nil
	}
	snap := e.cfg.CapabilityRegistry.PreservedGuidanceSnapshot()
	if len(snap.Entries) == 0 {
		return nil
	}
	out := make(map[string]string, len(snap.Entries))
	for _, ent := range snap.Entries {
		out[ent.CapabilityID] = ent.Guidance
	}
	return out
}

func (e *Engine) snapshotFinishGuards() []NamedFinishGuard {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return slices.Clone(e.finishGuards)
}

func (e *Engine) isEarlyStopTool(name string) bool {
	_, ok := e.earlyStopTools[name]
	return ok
}

func buildAssistantMessage(collected *llm.CollectedResponse, healedCalls []llm.ToolCall) llm.Message {
	parts := make([]llm.ContentPart, 0, len(healedCalls)+2)
	if collected.Thinking != "" {
		parts = append(parts, llm.ContentPart{
			Kind:              llm.PartKindThinking,
			Thinking:          collected.Thinking,
			ThinkingSignature: collected.ThinkingSignature,
		})
	}
	if collected.Text != "" {
		parts = append(parts, llm.ContentPart{
			Kind: llm.PartKindText,
			Text: collected.Text,
		})
	}
	for _, tc := range healedCalls {
		parts = append(parts, llm.ContentPart{
			Kind:       llm.PartKindToolUse,
			ToolCallID: tc.ID,
			ToolName:   tc.Name,
			ToolInput:  llm.NormalizeToolInput(tc.Input),
		})
	}
	return llm.Message{
		Role:              "assistant",
		Content:           parts,
		ThinkingSignature: collected.ThinkingSignature,
		ReasoningContent:  collected.Thinking,
	}
}

func llmMessageToKVHistory(m llm.Message) kv.HistoryMessage {
	blocks := make([]kv.ContentBlock, 0, len(m.Content))
	for _, p := range m.Content {
		switch p.Kind {
		case llm.PartKindText:
			blocks = append(blocks, kv.ContentBlock{Type: "text", Text: p.Text})
		case llm.PartKindThinking:
			blocks = append(blocks, kv.ContentBlock{Type: "thinking", Thinking: p.Thinking, Signature: p.ThinkingSignature})
		case llm.PartKindToolUse:
			blocks = append(blocks, kv.ContentBlock{Type: "tool_use", ToolUseID: p.ToolCallID, ToolName: p.ToolName, Input: p.ToolInput})
		case llm.PartKindToolResult:
			blocks = append(blocks, kv.ContentBlock{Type: "tool_result", ToolUseID: p.ToolCallID, ToolName: p.ToolName, Content: p.ToolResultContent, IsError: p.IsError})
		default:
			blocks = append(blocks, kv.ContentBlock{Type: string(p.Kind), Text: p.Text})
		}
	}
	return kv.HistoryMessage{
		Role:             m.Role,
		Blocks:           blocks,
		ReasoningContent: m.ReasoningContent,
	}
}

func llmToCompactionMessages(msgs []llm.Message) []compaction.Message {
	out := make([]compaction.Message, len(msgs))
	for i, m := range msgs {
		parts := make([]compaction.ContentPart, 0, len(m.Content))
		for _, p := range m.Content {
			switch p.Kind {
			case llm.PartKindThinking:
				parts = append(parts, compaction.ContentPart{Type: "thinking", Thinking: p.Thinking})
			case llm.PartKindToolUse:
				parts = append(parts, compaction.ContentPart{Type: "tool_use", ToolUseID: p.ToolCallID, ToolName: p.ToolName, ToolInput: string(p.ToolInput)})
			case llm.PartKindToolResult:
				parts = append(parts, compaction.ContentPart{Type: "tool_result", ToolUseID: p.ToolCallID, ToolName: p.ToolName, Text: p.ToolResultContent, IsError: p.IsError})
			case llm.PartKindImage:
				parts = append(parts, compaction.ContentPart{Type: "image", MimeType: p.MediaType, RawMedia: p.Data, Base64Data: p.DataURL})
			case llm.PartKindDocument:
				parts = append(parts, compaction.ContentPart{Type: "pdf", MimeType: p.MediaType, RawMedia: p.Data, Base64Data: p.DataURL})
			default:
				parts = append(parts, compaction.ContentPart{Type: "text", Text: p.Text})
			}
		}
		out[i] = compaction.Message{
			Role:  m.Role,
			Parts: parts,
		}
	}
	return out
}

func compactionToLLMMessages(msgs []compaction.Message) []llm.Message {
	out := make([]llm.Message, len(msgs))
	for i, m := range msgs {
		parts := make([]llm.ContentPart, 0, len(m.Parts))
		for _, p := range m.Parts {
			switch p.Type {
			case "thinking":
				parts = append(parts, llm.ContentPart{Kind: llm.PartKindThinking, Thinking: p.Thinking})
			case "tool_use":
				parts = append(parts, llm.ContentPart{Kind: llm.PartKindToolUse, ToolCallID: p.ToolUseID, ToolName: p.ToolName, ToolInput: llm.NormalizeToolInput(json.RawMessage(p.ToolInput))})
			case "tool_result":
				parts = append(parts, llm.ContentPart{Kind: llm.PartKindToolResult, ToolCallID: p.ToolUseID, ToolName: p.ToolName, ToolResultContent: p.Text, IsError: p.IsError})
			default:
				parts = append(parts, llm.ContentPart{Kind: llm.PartKindText, Text: p.Text})
			}
		}
		out[i] = llm.Message{
			Role:    m.Role,
			Content: parts,
		}
	}
	return out
}

func extractMessageText(m llm.Message) string {
	var parts []string
	for _, p := range m.Content {
		if p.Text != "" {
			parts = append(parts, p.Text)
		} else if p.ToolResultContent != "" {
			parts = append(parts, p.ToolResultContent)
		}
	}
	return strings.Join(parts, "\n")
}

func reconcileContextBreakdown(targetUsed int64, raw events.ContextBreakdown) events.ContextBreakdown {
	if targetUsed <= 0 {
		return events.ContextBreakdown{}
	}
	rawSum := raw.Total()
	if rawSum == targetUsed {
		return raw
	}
	if rawSum <= 0 {
		return events.ContextBreakdown{HistoryTokens: targetUsed}
	}
	scale := float64(targetUsed) / float64(rawSum)
	out := events.ContextBreakdown{
		SystemPromptTokens: int64(math.Floor(float64(raw.SystemPromptTokens) * scale)),
		ToolsSchemaTokens:  int64(math.Floor(float64(raw.ToolsSchemaTokens) * scale)),
		HistoryTokens:      int64(math.Floor(float64(raw.HistoryTokens) * scale)),
		ToolOutputsTokens:  int64(math.Floor(float64(raw.ToolOutputsTokens) * scale)),
		ActiveTurnTokens:   int64(math.Floor(float64(raw.ActiveTurnTokens) * scale)),
	}
	if diff := targetUsed - out.Total(); diff > 0 {
		out.HistoryTokens += diff
	}
	return out
}
