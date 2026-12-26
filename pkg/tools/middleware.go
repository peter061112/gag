package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/resilience"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Default execution guard rails aligned with FUN-110 §3.
const (
	DefaultToolTimeout        = 30 * time.Second
	DefaultToolMaxOutputBytes = resilience.DefaultMaxInlineBytes // 24576 B (24 KiB)
)

// MiddlewareLayer identifies each of the 5 fixed-order execution middleware layers (FUN-110 §2.1).
type MiddlewareLayer string

const (
	LayerPermission       MiddlewareLayer = "permission"
	LayerSandbox          MiddlewareLayer = "sandbox"
	LayerSecretRedactor   MiddlewareLayer = "secret_redactor"
	LayerTelemetryAudit   MiddlewareLayer = "telemetry_audit"
	LayerOutputTruncation MiddlewareLayer = "output_truncation"
)

// ToolMetrics holds the FUN-110 Prometheus metric families registered onto a telemetry.Registry.
type ToolMetrics struct {
	RegistryMutationsTotal *telemetry.CounterVec
	TombstoneHitsTotal     *telemetry.CounterVec
	MiddlewareDeniedTotal  *telemetry.CounterVec
	SchemaHashChangesTotal *telemetry.CounterVec
	PanicsRecoveredTotal   *telemetry.CounterVec
}

// RegisterToolMetrics registers the FUN-110 tool observability counters onto reg.
func RegisterToolMetrics(reg *telemetry.Registry) (*ToolMetrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	tm := &ToolMetrics{}
	var err error
	regC := func(opts telemetry.MetricOpts) *telemetry.CounterVec {
		if err != nil {
			return nil
		}
		var cv *telemetry.CounterVec
		cv, err = reg.RegisterCounterVec(opts)
		return cv
	}

	tm.RegistryMutationsTotal = regC(telemetry.MetricOpts{
		Name:   "gag_tool_registry_mutations_total",
		Help:   "Total dynamic tool registry mutations by source, tier, and operation.",
		Labels: []string{"source", "tier", "op"},
	})
	tm.TombstoneHitsTotal = regC(telemetry.MetricOpts{
		Name: "gag_tool_tombstone_hits_total",
		Help: "Total attempts to invoke a tombstoned (removed/disabled) tool.",
	})
	tm.MiddlewareDeniedTotal = regC(telemetry.MetricOpts{
		Name:   "gag_tool_middleware_denied_total",
		Help:   "Total tool calls denied by middleware layer.",
		Labels: []string{"layer"},
	})
	tm.SchemaHashChangesTotal = regC(telemetry.MetricOpts{
		Name: "gag_tools_schema_hash_changes_total",
		Help: "Total Zone 1 top-level tools[] schema hash changes.",
	})
	tm.PanicsRecoveredTotal = regC(telemetry.MetricOpts{
		Name:   "gag_tool_panics_recovered_total",
		Help:   "Total business tool panics recovered by the panic isolation shell by tool_group.",
		Labels: []string{"tool_group"},
	})

	if err != nil {
		return nil, err
	}
	return tm, nil
}

// ToolCallRequest carries invocation inputs and session context for one tool execution.
type ToolCallRequest struct {
	CallID             string
	ToolName           string
	Args               json.RawMessage
	SessionID          string
	RunID              string
	ActorID            string
	TenantID           string
	ExplicitlyApproved bool
	ApprovalID         string
}

// ToolCallOutcome pairs a ToolCallRequest with its resulting ToolResult and error.
type ToolCallOutcome struct {
	Index  int
	CallID string
	Tool   string
	Result ToolResult
	Err    error
}

// CallContext is passed to custom middlewares and permission/sandbox hooks during execution.
type CallContext struct {
	Request      ToolCallRequest
	Spec         ToolSpec
	RedactedArgs string
	ArgsSHA256   string
}

// HandlerFunc represents the next step in a tool execution middleware chain.
type HandlerFunc func(ctx context.Context, call *CallContext) (ToolResult, error)

// MiddlewareFunc wraps a HandlerFunc in the tool execution pipeline.
type MiddlewareFunc func(next HandlerFunc) HandlerFunc

// ExecutorConfig configures the 5-layer tool execution pipeline and panic isolation shell.
type ExecutorConfig struct {
	Redactor              *redactor.Redactor
	TaintTracker          *taint.Tracker
	AuditSink             audit.Sink
	StandardMetrics       *telemetry.StandardMetrics
	ToolMetrics           *ToolMetrics
	SpillManager          *resilience.SpillManager
	DefaultTimeout        time.Duration
	DefaultMaxOutputBytes int
	ReadOnlySession       bool
	Headless              bool
	PermissionCheck       func(ctx context.Context, call *CallContext) error
	SandboxCheck          func(ctx context.Context, call *CallContext) error
	OnMiddlewareEnter     func(layer MiddlewareLayer)
}

// Executor runs tools through the deterministic 5-layer middleware pipeline
// (Permission -> Sandbox -> SecretRedactor -> Telemetry/Audit -> OutputTruncation)
// with a mandatory defer recover() panic isolation shell.
type Executor struct {
	cfg        ExecutorConfig
	redactor   *redactor.Redactor
	mu         sync.RWMutex
	extensions map[MiddlewareLayer][]MiddlewareFunc
}

// NewExecutor constructs an Executor with sane defaults.
func NewExecutor(cfg ExecutorConfig) *Executor {
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = DefaultToolTimeout
	}
	if cfg.DefaultMaxOutputBytes <= 0 {
		cfg.DefaultMaxOutputBytes = DefaultToolMaxOutputBytes
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	return &Executor{
		cfg:        cfg,
		redactor:   red,
		extensions: make(map[MiddlewareLayer][]MiddlewareFunc),
	}
}

// UseMiddleware attaches a custom extension middleware at the specified standard layer anchor.
// All extension middlewares execute inside the defer recover() panic isolation boundary.
func (e *Executor) UseMiddleware(anchor MiddlewareLayer, mw MiddlewareFunc) {
	if mw == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.extensions[anchor] = append(e.extensions[anchor], mw)
}

func (e *Executor) getExtensions(anchor MiddlewareLayer) []MiddlewareFunc {
	e.mu.RLock()
	defer e.mu.RUnlock()
	list := e.extensions[anchor]
	if len(list) == 0 {
		return nil
	}
	out := make([]MiddlewareFunc, len(list))
	copy(out, list)
	return out
}

// Execute resolves req.ToolName against reg (enforcing tombstones and active capabilities)
// and runs the tool through the full 5-layer middleware pipeline.
func (e *Executor) Execute(ctx context.Context, reg *Registry, req ToolCallRequest) (ToolResult, error) {
	if reg == nil {
		return ToolResult{IsError: true, ErrorCode: "tool_not_found", Text: ErrToolNotFound.Error()}, ErrToolNotFound
	}
	snap := reg.Snapshot()
	return e.ExecuteWithSnapshot(ctx, snap, reg, req)
}

// ExecuteWithSnapshot executes a tool against a step-captured immutable RegistrySnapshot
// so concurrent Pass 3 batches observe a consistent tool table.
func (e *Executor) ExecuteWithSnapshot(
	ctx context.Context,
	snap *RegistrySnapshot,
	reg *Registry,
	req ToolCallRequest,
) (ToolResult, error) {
	if snap == nil {
		return ToolResult{IsError: true, ErrorCode: "tool_not_found", Text: ErrToolNotFound.Error()}, ErrToolNotFound
	}
	if snap.IsTombstoned(req.ToolName) {
		if e.cfg.ToolMetrics != nil && e.cfg.ToolMetrics.TombstoneHitsTotal != nil {
			e.cfg.ToolMetrics.TombstoneHitsTotal.Inc()
		}
		if e.cfg.ToolMetrics != nil && e.cfg.ToolMetrics.MiddlewareDeniedTotal != nil {
			e.cfg.ToolMetrics.MiddlewareDeniedTotal.Inc(string(LayerPermission))
		}
		e.recordDeniedAudit(ctx, req, ToolSpec{Name: req.ToolName}, LayerPermission, ErrToolDisabled)
		return ToolResult{
			IsError:   true,
			ErrorCode: "tool_disabled",
			Text:      ErrToolDisabled.Error(),
		}, ErrToolDisabled
	}

	tool, ok := snap.GetTool(req.ToolName)
	if !ok {
		return ToolResult{
			IsError:   true,
			ErrorCode: "unknown_tool",
			Text:      fmt.Sprintf("%v: %s", ErrToolNotFound, req.ToolName),
		}, fmt.Errorf("%w: %s", ErrToolNotFound, req.ToolName)
	}

	// Enforce capability gate in Layer 1 Permission when tool declares Capability.
	spec := tool.Spec()
	if spec.Capability != "" && !snap.IsCapabilityActive(spec.Capability) {
		if e.cfg.ToolMetrics != nil && e.cfg.ToolMetrics.MiddlewareDeniedTotal != nil {
			e.cfg.ToolMetrics.MiddlewareDeniedTotal.Inc(string(LayerPermission))
		}
		err := fmt.Errorf("%w: %s requires capability %q", ErrCapabilityInactive, spec.Name, spec.Capability)
		e.recordDeniedAudit(ctx, req, spec, LayerPermission, err)
		return ToolResult{
			IsError:   true,
			ErrorCode: "capability_not_active",
			Text:      err.Error(),
		}, err
	}

	return e.ExecuteTool(ctx, tool, req)
}

// ExecuteTool executes tool directly through the 5-layer middleware pipeline + panic guard.
func (e *Executor) ExecuteTool(ctx context.Context, tool Tool, req ToolCallRequest) (ToolResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tool == nil {
		return ToolResult{IsError: true, ErrorCode: "tool_not_found", Text: ErrToolNotFound.Error()}, ErrToolNotFound
	}
	spec := tool.Spec()
	if req.ToolName == "" {
		req.ToolName = spec.Name
	}
	if req.CallID == "" {
		req.CallID = fmt.Sprintf("call-%d", time.Now().UnixNano())
	}

	argsSum := sha256.Sum256(req.Args)
	call := &CallContext{
		Request:    req,
		Spec:       spec,
		ArgsSHA256: hex.EncodeToString(argsSum[:]),
	}

	// Build chain from innermost (business tool + panic guard) outward to Layer 1 Permission:
	// Entry order: Permission -> Sandbox -> SecretRedactor -> Telemetry/Audit -> OutputTruncation -> [PanicGuard + Tool].
	core := func(execCtx context.Context, c *CallContext) (ToolResult, error) {
		return e.runWithPanicGuard(execCtx, c, func(innerCtx context.Context, ic *CallContext) (ToolResult, error) {
			return tool.Execute(innerCtx, ic.Request.Args)
		})
	}

	chain := e.wrapLayer(LayerOutputTruncation, e.layerOutputTruncation(core))
	chain = e.wrapLayer(LayerTelemetryAudit, e.layerTelemetryAudit(chain))
	chain = e.wrapLayer(LayerSecretRedactor, e.layerSecretRedactor(chain))
	chain = e.wrapLayer(LayerSandbox, e.layerSandbox(chain))
	chain = e.wrapLayer(LayerPermission, e.layerPermission(chain))

	return chain(ctx, call)
}

func (e *Executor) wrapLayer(layer MiddlewareLayer, base HandlerFunc) HandlerFunc {
	exts := e.getExtensions(layer)
	if len(exts) == 0 {
		return base
	}
	h := base
	for i := len(exts) - 1; i >= 0; i-- {
		ext := exts[i]
		next := h
		h = func(ctx context.Context, call *CallContext) (ToolResult, error) {
			return e.runWithPanicGuard(ctx, call, ext(next))
		}
	}
	return h
}

func (e *Executor) enterLayer(layer MiddlewareLayer) {
	if e.cfg.OnMiddlewareEnter != nil {
		e.cfg.OnMiddlewareEnter(layer)
	}
}

// Layer 1: Permission (read-only/subagent policy, taint escalation gate, custom permission hook).
func (e *Executor) layerPermission(next HandlerFunc) HandlerFunc {
	return func(ctx context.Context, call *CallContext) (ToolResult, error) {
		e.enterLayer(LayerPermission)

		if e.cfg.ReadOnlySession && call.Spec.IsHighRisk() {
			err := fmt.Errorf("%w: tool %q is blocked in read-only mode", ErrPermissionDenied, call.Spec.Name)
			return e.denyAtLayer(ctx, call, LayerPermission, "permission_denied", err)
		}

		// FUN-143 / FUN-110 taint escalation gate for high-risk tools.
		if e.cfg.TaintTracker != nil && call.Spec.IsHighRisk() {
			if err := e.cfg.TaintTracker.CheckActionAllowed(true, e.cfg.Headless, call.Request.ExplicitlyApproved); err != nil {
				code := "approval_required"
				if errors.Is(err, taint.ErrTaintEscalationBlocked) {
					code = taint.ErrCodeTaintEscalationBlocked
				}
				return e.denyAtLayer(ctx, call, LayerPermission, code, err)
			}
		}

		if e.cfg.PermissionCheck != nil {
			if err := e.cfg.PermissionCheck(ctx, call); err != nil {
				return e.denyAtLayer(ctx, call, LayerPermission, "permission_denied", fmt.Errorf("%w: %v", ErrPermissionDenied, err))
			}
		}

		return next(ctx, call)
	}
}

// Layer 2: Sandbox (schema input validation, timeout context, custom sandbox/workspace checks).
func (e *Executor) layerSandbox(next HandlerFunc) HandlerFunc {
	return func(ctx context.Context, call *CallContext) (ToolResult, error) {
		e.enterLayer(LayerSandbox)

		if err := ValidateArgsAgainstSchema(call.Request.Args, call.Spec.Parameters); err != nil {
			return e.denyAtLayer(ctx, call, LayerSandbox, "invalid_arguments", err)
		}

		if e.cfg.SandboxCheck != nil {
			if err := e.cfg.SandboxCheck(ctx, call); err != nil {
				return e.denyAtLayer(ctx, call, LayerSandbox, "sandbox_rejected", fmt.Errorf("%w: %v", ErrSandboxRejected, err))
			}
		}

		timeout := call.Spec.Timeout
		if timeout <= 0 {
			timeout = e.cfg.DefaultTimeout
		}
		if timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}

		return next(ctx, call)
	}
}

// Layer 3: SecretRedactor (bidirectional redaction: args on entry, output/errors/sources on exit).
func (e *Executor) layerSecretRedactor(next HandlerFunc) HandlerFunc {
	return func(ctx context.Context, call *CallContext) (ToolResult, error) {
		e.enterLayer(LayerSecretRedactor)

		// Redact arguments BEFORE they can reach Telemetry/Audit or streaming events.
		redactedArgs, _ := e.redactor.RedactString(string(call.Request.Args))
		call.RedactedArgs = redactedArgs

		res, err := next(ctx, call)

		// Defense-in-depth redaction on returned text, sources, and error message.
		if res.Text != "" {
			res.Text, _ = e.redactor.RedactString(res.Text)
		}
		for i := range res.Sources {
			res.Sources[i].Title, _ = e.redactor.RedactString(res.Sources[i].Title)
			res.Sources[i].Snippet, _ = e.redactor.RedactString(res.Sources[i].Snippet)
		}
		if err != nil {
			redErrMsg, hits := e.redactor.RedactString(err.Error())
			if hits > 0 {
				err = &redactedError{msg: redErrMsg, orig: err}
			}
		}
		return res, err
	}
}

// Layer 4: Telemetry/Audit (Prometheus counters/duration histogram + tamper-proof audit log).
func (e *Executor) layerTelemetryAudit(next HandlerFunc) HandlerFunc {
	return func(ctx context.Context, call *CallContext) (ToolResult, error) {
		e.enterLayer(LayerTelemetryAudit)

		start := time.Now()
		res, err := next(ctx, call)
		elapsed := time.Since(start)

		group := call.Spec.EffectiveGroup()
		status := "ok"
		exitCode := 0
		if res.PanicRecovered {
			status = "panic"
			exitCode = 2
		} else if err != nil || res.IsError {
			status = "error"
			exitCode = 1
		}

		if e.cfg.StandardMetrics != nil {
			if e.cfg.StandardMetrics.ToolCallsTotal != nil {
				e.cfg.StandardMetrics.ToolCallsTotal.Inc(group, status)
			}
			if e.cfg.StandardMetrics.ToolExecutionDurationSeconds != nil {
				e.cfg.StandardMetrics.ToolExecutionDurationSeconds.Observe(elapsed.Seconds(), group)
			}
		}

		if e.cfg.AuditSink != nil {
			traceID := ""
			if tc, ok := telemetry.TraceFromContext(ctx); ok {
				traceID = tc.TraceID
			}
			var taintLabels []string
			if e.cfg.TaintTracker != nil {
				taintLabels = e.cfg.TaintTracker.Snapshot().Labels
			}
			evType := "tool.execute"
			if res.PanicRecovered {
				evType = "tool.panic_recovered"
			}
			ev := audit.Event{
				EventType:           evType,
				ActorID:             call.Request.ActorID,
				TenantID:            call.Request.TenantID,
				SessionID:           call.Request.SessionID,
				RunID:               call.Request.RunID,
				TraceID:             traceID,
				ToolName:            call.Spec.Name,
				RedactedArgsSummary: call.RedactedArgs,
				ArgsSHA256:          call.ArgsSHA256,
				ApprovalID:          call.Request.ApprovalID,
				TaintLabels:         taintLabels,
				DurationMS:          elapsed.Milliseconds(),
				ExitCode:            exitCode,
			}
			_ = e.cfg.AuditSink.Record(ctx, ev, call.Spec.IsHighRisk())
		}

		return res, err
	}
}

// Layer 5: OutputTruncation (Sources XSS whitelist, Redact-before-Spill, Spill-to-Artifact /
// UTF-8 safe truncation, and untrusted output taint fencing).
func (e *Executor) layerOutputTruncation(next HandlerFunc) HandlerFunc {
	return func(ctx context.Context, call *CallContext) (ToolResult, error) {
		e.enterLayer(LayerOutputTruncation)

		res, err := next(ctx, call)

		// 1. Filter Sources[] through strict protocol allowlist (blocks javascript:/data:/file:/vbscript://).
		if len(res.Sources) > 0 {
			res.Sources = FilterSafeSources(res.Sources)
		}

		// 2. Mandatory redaction BEFORE spilling to disk/memory or truncating!
		if res.Text != "" {
			res.Text, _ = e.redactor.RedactString(res.Text)
		}

		// 3. Spill-to-Artifact or UTF-8 safe head+tail truncation when exceeding max bytes.
		maxBytes := call.Spec.MaxOutputBytes
		if maxBytes <= 0 {
			maxBytes = e.cfg.DefaultMaxOutputBytes
		}
		if res.Text != "" {
			if e.cfg.SpillManager != nil {
				spillOut, spillErr := e.cfg.SpillManager.MaybeSpill(ctx, call.Request.CallID, call.Spec.Name, res.Text)
				if spillErr == nil {
					res.Text = spillOut.Text
					if spillOut.Spilled && spillOut.ArtifactRef != nil {
						res.SpillRef = spillOut.ArtifactRef
						if spillOut.ArtifactEvent != nil {
							res.Artifacts = append(res.Artifacts, *spillOut.ArtifactEvent)
						}
					}
				} else if len(res.Text) > maxBytes {
					res.Text = resilience.TruncateUTF8HeadTail(res.Text, maxBytes)
				}
			} else if len(res.Text) > maxBytes {
				res.Text = resilience.TruncateUTF8HeadTail(res.Text, maxBytes)
			}
		}

		// 4. Untrusted output fencing & monotonic session tainting (FUN-143 / FUN-110).
		if call.Spec.IsUntrusted() {
			if e.cfg.TaintTracker != nil {
				e.cfg.TaintTracker.MarkTainted("tool:"+call.Spec.Name, call.Spec.Name)
			}
			fenced, _ := taint.WrapUntrusted("tool:"+call.Spec.Name, res.Text)
			res.Text = fenced
			res.TaintTriggered = true
		}

		return res, err
	}
}

func (e *Executor) runWithPanicGuard(ctx context.Context, call *CallContext, fn HandlerFunc) (res ToolResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			group := call.Spec.EffectiveGroup()
			if e.cfg.ToolMetrics != nil && e.cfg.ToolMetrics.PanicsRecoveredTotal != nil {
				e.cfg.ToolMetrics.PanicsRecoveredTotal.Inc(group)
			}
			summary := compactPanicStack(r, debug.Stack())
			redSummary, _ := e.redactor.RedactString(summary)
			err = fmt.Errorf("%w: %s", ErrToolPanicked, redSummary)
			res = ToolResult{
				IsError:        true,
				ErrorCode:      "ERR_TOOL_PANICKED",
				PanicRecovered: true,
				Text:           err.Error(),
			}
		}
	}()
	return fn(ctx, call)
}

func compactPanicStack(recovered any, stack []byte) string {
	lines := strings.Split(strings.TrimSpace(string(stack)), "\n")
	if len(lines) > 6 {
		lines = lines[:6]
	}
	return fmt.Sprintf("panic(%v) | %s", recovered, strings.Join(lines, " ; "))
}

func (e *Executor) denyAtLayer(
	ctx context.Context,
	call *CallContext,
	layer MiddlewareLayer,
	code string,
	err error,
) (ToolResult, error) {
	if e.cfg.ToolMetrics != nil && e.cfg.ToolMetrics.MiddlewareDeniedTotal != nil {
		e.cfg.ToolMetrics.MiddlewareDeniedTotal.Inc(string(layer))
	}
	if e.cfg.StandardMetrics != nil && e.cfg.StandardMetrics.ToolCallsTotal != nil {
		e.cfg.StandardMetrics.ToolCallsTotal.Inc(call.Spec.EffectiveGroup(), "denied")
	}
	redMsg, _ := e.redactor.RedactString(err.Error())
	e.recordDeniedAudit(ctx, call.Request, call.Spec, layer, errors.New(redMsg))
	return ToolResult{
		IsError:   true,
		ErrorCode: code,
		Text:      redMsg,
	}, err
}

func (e *Executor) recordDeniedAudit(ctx context.Context, req ToolCallRequest, spec ToolSpec, layer MiddlewareLayer, err error) {
	if e.cfg.AuditSink == nil {
		return
	}
	redArgs, _ := e.redactor.RedactString(string(req.Args))
	argsSum := sha256.Sum256(req.Args)
	traceID := ""
	if tc, ok := telemetry.TraceFromContext(ctx); ok {
		traceID = tc.TraceID
	}
	_ = e.cfg.AuditSink.Record(ctx, audit.Event{
		EventType:           "tool.denied." + string(layer),
		ActorID:             req.ActorID,
		TenantID:            req.TenantID,
		SessionID:           req.SessionID,
		RunID:               req.RunID,
		TraceID:             traceID,
		ToolName:            spec.Name,
		RedactedArgsSummary: redArgs,
		ArgsSHA256:          hex.EncodeToString(argsSum[:]),
		ApprovalDecision:    "denied: " + err.Error(),
		ExitCode:            1,
	}, true)
}

type redactedError struct {
	msg  string
	orig error
}

func (r *redactedError) Error() string { return r.msg }
func (r *redactedError) Unwrap() error { return r.orig }

// ExecuteBatch runs a batch of tool calls from one Pass 3 step: read-only tools execute
// concurrently while mutating/unknown tools execute sequentially, and outcomes are returned
// strictly in original call order so Artifacts[] emission is 100% deterministic.
func (e *Executor) ExecuteBatch(ctx context.Context, reg *Registry, calls []ToolCallRequest) []ToolCallOutcome {
	outcomes := make([]ToolCallOutcome, len(calls))
	if len(calls) == 0 {
		return outcomes
	}
	snap := reg.Snapshot()

	var readOnlyIdx []int
	var serialIdx []int
	for i, c := range calls {
		if t, ok := snap.GetTool(c.ToolName); ok && t.Spec().ReadOnly && !snap.IsTombstoned(c.ToolName) {
			readOnlyIdx = append(readOnlyIdx, i)
		} else {
			serialIdx = append(serialIdx, i)
		}
	}

	var wg sync.WaitGroup
	for _, idx := range readOnlyIdx {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := e.ExecuteWithSnapshot(ctx, snap, reg, calls[i])
			outcomes[i] = ToolCallOutcome{
				Index:  i,
				CallID: calls[i].CallID,
				Tool:   calls[i].ToolName,
				Result: res,
				Err:    err,
			}
		}(idx)
	}
	wg.Wait()

	for _, i := range serialIdx {
		res, err := e.ExecuteWithSnapshot(ctx, snap, reg, calls[i])
		outcomes[i] = ToolCallOutcome{
			Index:  i,
			CallID: calls[i].CallID,
			Tool:   calls[i].ToolName,
			Result: res,
			Err:    err,
		}
	}
	return outcomes
}

// CollectDeterministicArtifacts aggregates all Artifacts[] from batch outcomes strictly in
// original tool_call invocation order (eliminating concurrent Pass 3 jitter).
func CollectDeterministicArtifacts(outcomes []ToolCallOutcome) []events.ArtifactUpsertPayload {
	var out []events.ArtifactUpsertPayload
	for _, oc := range outcomes {
		if len(oc.Result.Artifacts) > 0 {
			out = append(out, oc.Result.Artifacts...)
		}
	}
	return out
}
