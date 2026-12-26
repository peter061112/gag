package hooks

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
)

// EngineConfig configures the unified lifecycle hook dispatcher.
type EngineConfig struct {
	ProjectTrusted      bool
	MaxStopGuardRetries int
	MaxOutputBytes      int
	Redactor            *redactor.Redactor
	ShellRunner         *ShellRunner
	WebhookRunner       *WebhookRunner
	Metrics             *HookMetrics
	PolicyVerifier      func(ctx context.Context, toolName string, updatedInput json.RawMessage) error
	DAGRecorder         func(node CustomHookDAGNode)
	EventEmitter        func(typ events.EventType, payload any)
}

// Engine dispatches all canonical lifecycle hooks across Shell and HTTP Webhook backends,
// enforcing project trust gating, PreToolUse updated_input policy re-verification,
// Stop-guard retry capping (default 3), Zone 4 isolation, DAG logging, and Prometheus metrics.
type Engine struct {
	cfg           EngineConfig
	redactor      *redactor.Redactor
	shellRunner   *ShellRunner
	webhookRunner *WebhookRunner

	mu               sync.RWMutex
	rules            map[HookEvent][]HookRule
	stopGuardRetries map[string]int
}

// NewEngine creates a lifecycle Hook Engine.
func NewEngine(cfg EngineConfig) *Engine {
	if cfg.MaxStopGuardRetries <= 0 {
		cfg.MaxStopGuardRetries = DefaultMaxStopGuardRetries
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = DefaultMaxHookOutputBytes
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	sr := cfg.ShellRunner
	if sr == nil {
		sr = NewShellRunner(ShellRunnerConfig{
			Redactor:       red,
			MaxOutputBytes: cfg.MaxOutputBytes,
		})
	}
	wr := cfg.WebhookRunner
	if wr == nil {
		wr = NewWebhookRunner(WebhookRunnerConfig{
			Redactor:       red,
			MaxOutputBytes: cfg.MaxOutputBytes,
		})
	}

	return &Engine{
		cfg:              cfg,
		redactor:         red,
		shellRunner:      sr,
		webhookRunner:    wr,
		rules:            make(map[HookEvent][]HookRule),
		stopGuardRetries: make(map[string]int),
	}
}

// Close shuts down owned async webhook workers cleanly.
func (e *Engine) Close() error {
	if e.webhookRunner != nil {
		return e.webhookRunner.Close()
	}
	return nil
}

// AddRule validates, compiles, and registers a HookRule into the engine.
func (e *Engine) AddRule(rule HookRule) error {
	if err := rule.Compile(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules[rule.Event] = append(e.rules[rule.Event], rule)
	return nil
}

// LoadTOML parses a hooks.toml payload and registers every rule under scope.
func (e *Engine) LoadTOML(data []byte, scope HookScope) error {
	parsed, err := ParseHooksTOML(data, scope)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, rule := range parsed {
		e.rules[rule.Event] = append(e.rules[rule.Event], rule)
	}
	return nil
}

// ResetStopGuard resets the Stop-hook retry counter for runID (called at the start of a new user turn).
func (e *Engine) ResetStopGuard(runID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.stopGuardRetries, runID)
}

// StopGuardRetries returns the current consecutive Stop-hook veto count for runID.
func (e *Engine) StopGuardRetries(runID string) int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.stopGuardRetries[runID]
}

// Dispatch evaluates every matching hook registered for input.Event in deterministic registration order.
func (e *Engine) Dispatch(ctx context.Context, input HookInput) (HookOutcome, error) {
	input.Event = NormalizeHookEvent(string(input.Event))
	if !input.Event.Valid() {
		return HookOutcome{Decision: DecisionDeny}, fmt.Errorf("hooks: invalid event %q", input.Event)
	}

	agg := HookOutcome{Decision: DecisionAllow}

	// L0NeutralOnly bypass for Stop hooks prevents recursive guard loops during neutral fallbacks.
	if input.Event == EventStop && input.L0NeutralOnly {
		return agg, nil
	}

	// Stop-hook retry cap check: after MaxStopGuardRetries (default 3) consecutive blocks,
	// allow clean termination with GuardExhausted=true to prevent infinite stop loops.
	stopKey := input.RunID
	if stopKey == "" {
		stopKey = input.SessionID
	}
	if input.Event == EventStop {
		e.mu.RLock()
		used := e.stopGuardRetries[stopKey]
		e.mu.RUnlock()
		if used >= e.cfg.MaxStopGuardRetries {
			agg.Decision = DecisionAllow
			agg.GuardExhausted = true
			agg.Reason = fmt.Sprintf("stop hook guard exhausted after %d retries", e.cfg.MaxStopGuardRetries)
			return agg, nil
		}
	}

	target := input.Target
	if target == "" {
		switch input.Event {
		case EventPreToolUse, EventPostToolUse, EventPostToolUseFailure, EventPermissionRequest:
			target = input.ToolName
		case EventPreCompact, EventPostCompact:
			target = input.CompactTrigger
		case EventStop:
			target = input.StopReason
		}
	}

	e.mu.RLock()
	candidates := append([]HookRule(nil), e.rules[input.Event]...)
	e.mu.RUnlock()

	var zone4 []string
	var instructions []string
	baselineDeny := false
	if input.Event == EventPermissionRequest && input.Metadata != nil {
		if b, ok := input.Metadata["baseline_decision"].(string); ok && strings.EqualFold(b, "deny") {
			baselineDeny = true
		}
	}

	for _, rule := range candidates {
		// FUN-127 Project Trust Gate: project-level hooks NEVER execute in untrusted workspaces.
		if rule.Scope == ScopeProject && !e.cfg.ProjectTrusted {
			e.emitNotice("untrusted_project_hook_skipped", fmt.Sprintf("skipped project hook for %s in untrusted workspace", input.Event))
			continue
		}
		if !rule.Matches(target) {
			continue
		}

		start := time.Now()
		var out HookOutcome
		var runErr error
		if rule.Carrier == "http" {
			out, runErr = e.webhookRunner.Run(ctx, rule, input)
		} else {
			out, runErr = e.shellRunner.Run(ctx, rule, input)
		}
		dur := time.Since(start)
		if out.DurationMS == 0 {
			out.DurationMS = dur.Milliseconds()
		}

		// PreToolUse updated_input MUST pass secondary PolicyVerifier check before taking effect!
		if input.Event == EventPreToolUse && len(out.UpdatedInput) > 0 {
			if e.cfg.PolicyVerifier != nil {
				if vErr := e.cfg.PolicyVerifier(ctx, input.ToolName, out.UpdatedInput); vErr != nil {
					out.Decision = DecisionDeny
					out.ErrorCode = "SECURITY_BLOCKED"
					out.Reason = fmt.Sprintf("SECURITY_BLOCKED: updated_input failed secondary policy verification: %v", vErr)
					out.UpdatedInput = nil
					runErr = fmt.Errorf("%w: %v", ErrSecurityBlocked, vErr)
				}
			}
			if len(out.UpdatedInput) > 0 {
				input.ToolInput = out.UpdatedInput
				agg.UpdatedInput = out.UpdatedInput
			}
		}

		// PermissionRequest MUST NEVER weaken baseline organization deny.
		if baselineDeny && out.Decision == DecisionAllow {
			out.Decision = DecisionDeny
			if out.Reason == "" {
				out.Reason = "baseline policy deny cannot be weakened by PermissionRequest hook"
			}
		}

		e.recordTelemetryAndDAG(input.Event, rule, out, dur)

		if out.AdditionalContext != "" {
			zone4 = append(zone4, out.AdditionalContext)
		}
		if out.Instructions != "" {
			instructions = append(instructions, out.Instructions)
		}
		if out.CustomSummary != "" {
			agg.CustomSummary = out.CustomSummary
		}
		if out.Cancel {
			agg.Cancel = true
		}

		if runErr != nil {
			agg.Decision = DecisionDeny
			agg.Reason = out.Reason
			agg.ErrorCode = out.ErrorCode
			agg.Zone4Additions = zone4
			agg.AdditionalContext = strings.Join(zone4, "\n")
			return agg, runErr
		}

		if out.Decision == DecisionDeny {
			// Enforce Stop-hook max_guard_retries ceiling.
			if input.Event == EventStop {
				e.mu.Lock()
				e.stopGuardRetries[stopKey]++
				count := e.stopGuardRetries[stopKey]
				e.mu.Unlock()
				if count > e.cfg.MaxStopGuardRetries {
					agg.Decision = DecisionAllow
					agg.GuardExhausted = true
					agg.Reason = fmt.Sprintf("stop hook guard exhausted after %d retries", e.cfg.MaxStopGuardRetries)
					agg.Zone4Additions = zone4
					agg.AdditionalContext = strings.Join(zone4, "\n")
					return agg, nil
				}
			}

			agg.Decision = DecisionDeny
			agg.Reason = out.Reason
			agg.ErrorCode = out.ErrorCode
			agg.Carrier = out.Carrier
			agg.Zone4Additions = zone4
			agg.AdditionalContext = strings.Join(zone4, "\n")
			return agg, nil
		}

		if out.Decision == DecisionAsk && agg.Decision == DecisionAllow {
			agg.Decision = DecisionAsk
			agg.Reason = out.Reason
		}
	}

	if baselineDeny {
		agg.Decision = DecisionDeny
	}
	agg.Zone4Additions = zone4
	agg.AdditionalContext = strings.Join(zone4, "\n")
	agg.Instructions = strings.Join(instructions, "\n")
	return agg, nil
}

func (e *Engine) recordTelemetryAndDAG(event HookEvent, rule HookRule, out HookOutcome, dur time.Duration) {
	if e.cfg.Metrics != nil {
		if e.cfg.Metrics.ExecutedTotal != nil {
			e.cfg.Metrics.ExecutedTotal.Inc(string(event), rule.Carrier, string(out.Decision))
		}
		if e.cfg.Metrics.DurationSeconds != nil {
			e.cfg.Metrics.DurationSeconds.Observe(dur.Seconds(), string(event), rule.Carrier)
		}
	}

	summary := TruncateAndRedactOutput(e.redactor, out.AdditionalContext, 256)
	if summary == "" {
		summary = TruncateAndRedactOutput(e.redactor, out.Reason, 256)
	}

	if e.cfg.DAGRecorder != nil {
		e.cfg.DAGRecorder(CustomHookDAGNode{
			Type:            "custom_hook",
			Event:           event,
			Carrier:         rule.Carrier,
			Matcher:         rule.Matcher,
			Decision:        out.Decision,
			DurationMS:      dur.Milliseconds(),
			Reason:          out.Reason,
			RedactedSummary: summary,
			Timestamp:       time.Now().UTC(),
		})
	}

	if e.cfg.EventEmitter != nil {
		e.cfg.EventEmitter(events.EventStepUpdate, events.StepUpdatePayload{
			Phase:         "custom.hook." + string(event),
			Status:        string(out.Decision),
			ResultSummary: summary,
			DurationMS:    dur.Milliseconds(),
		})
	}
}

func (e *Engine) emitNotice(code, msg string) {
	if e.cfg.EventEmitter == nil {
		return
	}
	e.cfg.EventEmitter(events.EventNotice, events.NoticePayload{
		Level:   "warn",
		Code:    code,
		Message: msg,
	})
}
