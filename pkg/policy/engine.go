package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// RiskClassifier evaluates unmatched mutating/exec actions in "auto" permission mode.
// Any error, timeout, or invalid effect MUST Fail-Closed to ask (or deny in headless mode).
type RiskClassifier interface {
	Classify(ctx context.Context, req ActionRequest) (ClassifierVerdict, error)
}

// ClassifierFunc adapts a plain function to RiskClassifier.
type ClassifierFunc func(ctx context.Context, req ActionRequest) (ClassifierVerdict, error)

// Classify invokes f(ctx, req).
func (f ClassifierFunc) Classify(ctx context.Context, req ActionRequest) (ClassifierVerdict, error) {
	return f(ctx, req)
}

// ClassifierVerdict is the structured evaluation returned by models.roles.classifier.
type ClassifierVerdict struct {
	Effect    Effect `json:"effect"`
	Reason    string `json:"reason,omitempty"`
	RiskLevel string `json:"risk_level,omitempty"`
}

// ActionRequest describes a tool invocation evaluated by the policy Engine.
type ActionRequest struct {
	ToolCallID     string
	ToolName       string
	MCPTool        string
	Path           string
	Command        string
	Host           string
	ReadOnly       bool
	Mutating       bool
	Network        bool
	ProjectMCP     bool // true when invoking a project-declared stdio MCP tool
	Surface        string
	ActorID        string
	TenantID       string
	SessionID      string
	RunID          string
	TraceID        string
}

// IsReadOnly reports whether req is a pure side-effect-free read action.
func (r ActionRequest) IsReadOnly() bool {
	if r.Mutating || r.Network || IsShellExecTool(r.ToolName) || IsFileWriteTool(r.ToolName) || IsNetworkTool(r.ToolName) {
		return false
	}
	if r.ReadOnly {
		return true
	}
	return IsKnownReadOnlyTool(r.ToolName)
}

// IsHighRisk reports whether req performs file mutation, shell execution, outbound network,
// or non-read-only external MCP calls subject to taint revocation.
func (r ActionRequest) IsHighRisk() bool {
	if r.Mutating || r.Network || IsShellExecTool(r.ToolName) || IsFileWriteTool(r.ToolName) || IsNetworkTool(r.ToolName) {
		return true
	}
	if (strings.HasPrefix(r.ToolName, "mcp.") || r.MCPTool != "") && !r.ReadOnly {
		return true
	}
	return false
}

// SubcommandDecision records the policy evaluation of a single extracted POSIX sub-command.
type SubcommandDecision struct {
	Command string     `json:"command"`
	Effect  Effect     `json:"effect"`
	Reason  string     `json:"reason,omitempty"`
	Match   *RuleMatch `json:"match,omitempty"`
}

// Decision is the structured outcome of Engine.Evaluate.
type Decision struct {
	Effect          Effect                         `json:"effect"`
	Mode            spi.PermissionMode             `json:"mode"`
	Reason          string                         `json:"reason"`
	ReasonCode      string                         `json:"reason_code,omitempty"`
	MatchedRule     *RuleMatch                     `json:"matched_rule,omitempty"`
	AllMatches      []RuleMatch                    `json:"all_matches,omitempty"`
	CanonicalPath   string                         `json:"canonical_path,omitempty"`
	WorkspaceRel    string                         `json:"workspace_rel,omitempty"`
	ShellResult     *ShellParseResult              `json:"shell_result,omitempty"`
	Subcommands     []SubcommandDecision           `json:"subcommands,omitempty"`
	ApprovalRequest *events.ApprovalRequestPayload `json:"approval_request,omitempty"`
	ApprovalHit     *ApprovalLookupResult          `json:"approval_hit,omitempty"`
	TaintEscalated  bool                           `json:"taint_escalated,omitempty"`
	TaintSources    []string                       `json:"taint_sources,omitempty"`
	Feedback        string                         `json:"feedback,omitempty"`
	Err             error                          `json:"-"`
}

// PolicyMetrics holds Prometheus metrics registered for pkg/policy (FUN-127 §3).
type PolicyMetrics struct {
	DecisionsTotal          *telemetry.CounterVec // gag_policy_decisions_total{mode,effect,reason}
	ShellParseFailuresTotal *telemetry.CounterVec // gag_policy_shell_parse_failures_total
	TaintEscalationsTotal   *telemetry.CounterVec // gag_policy_taint_escalations_total
	SecurityBlocksTotal     *telemetry.CounterVec // optional StandardMetrics.SecurityBlocksTotal
}

// RegisterPolicyMetrics registers pkg/policy counters onto reg.
func RegisterPolicyMetrics(reg *telemetry.Registry, std *telemetry.StandardMetrics) (*PolicyMetrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	dec, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_policy_decisions_total",
		Help:   "Total policy engine decisions partitioned by mode, effect, and reason.",
		Labels: []string{"mode", "effect", "reason"},
	})
	if err != nil {
		return nil, err
	}
	shellFail, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name: "gag_policy_shell_parse_failures_total",
		Help: "Total shell command parse failures or fail-closed dynamic execution detections.",
	})
	if err != nil {
		return nil, err
	}
	taintEsc, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name: "gag_policy_taint_escalations_total",
		Help: "Total policy escalations caused by untrusted session taint revoking auto-allow.",
	})
	if err != nil {
		return nil, err
	}
	var secBlocks *telemetry.CounterVec
	if std != nil {
		secBlocks = std.SecurityBlocksTotal
	}
	return &PolicyMetrics{
		DecisionsTotal:          dec,
		ShellParseFailuresTotal: shellFail,
		TaintEscalationsTotal:   taintEsc,
		SecurityBlocksTotal:     secBlocks,
	}, nil
}

// EngineConfig configures a policy Engine instance.
type EngineConfig struct {
	InitialMode         string
	WorkspaceRoot       string
	WritableDirs        []string
	HomeDir             string
	Headless            bool
	EnterprisePolicy    PolicyDocument
	UserPolicy          PolicyDocument
	ProjectPolicy       PolicyDocument
	ProjectLocalPolicy  PolicyDocument
	SelfElevationEffect Effect // defaults to EffectDeny (may be set to EffectAsk, never EffectAllow)
	Classifier          RiskClassifier
	ClassifierTimeout   time.Duration
	TaintTracker        *taint.Tracker
	ApprovalStore       *ApprovalStore
	TrustGate           *TrustGate
	AuditSink           audit.Sink
	Metrics             *PolicyMetrics
	OnNotice            func(events.NoticePayload)
	Clock               func() time.Time
}

// Engine is the unified Layer 1 Permission governance middleware combining the
// 5-state mode machine, 3-layer non-weakening policy rules, POSIX compound shell
// parser, cross-surface approval cache, taint revocation, and repository trust gate.
type Engine struct {
	mu                  sync.RWMutex
	mode                *ModeMachine
	compiled            *CompiledPolicy
	enterpriseDoc       PolicyDocument
	userDoc             PolicyDocument
	projectDoc          PolicyDocument
	projectLocalDoc     PolicyDocument
	workspaceRoot       string
	writableDirs        []string
	homeDir             string
	headless            bool
	selfElevationEffect Effect
	classifier          RiskClassifier
	classifierTimeout   time.Duration
	taint               *taint.Tracker
	approvals           *ApprovalStore
	trustGate           *TrustGate
	auditSink           audit.Sink
	metrics             *PolicyMetrics
	onNotice            func(events.NoticePayload)
}

// NewEngine compiles all 3 policy layers and initializes the unified Engine.
func NewEngine(cfg EngineConfig) (*Engine, *events.NoticePayload, error) {
	modeOpts := []ModeMachineOption{
		WithModeAuditSink(cfg.AuditSink),
		WithNoticeCallback(cfg.OnNotice),
		WithModeClock(cfg.Clock),
	}
	mm, notice, err := NewModeMachine(cfg.InitialMode, modeOpts...)
	if err != nil {
		return nil, nil, err
	}

	mergedProject := mergePolicyDocs(cfg.ProjectPolicy, cfg.ProjectLocalPolicy)
	compiled, err := CompileLayeredPolicy(cfg.EnterprisePolicy, cfg.UserPolicy, mergedProject)
	if err != nil {
		return nil, nil, err
	}

	selfEff := cfg.SelfElevationEffect
	if selfEff != EffectAsk && selfEff != EffectDeny {
		selfEff = EffectDeny
	}

	approvals := cfg.ApprovalStore
	if approvals == nil {
		approvals = NewApprovalStore(cfg.AuditSink)
	}

	wsRoot := ""
	if strings.TrimSpace(cfg.WorkspaceRoot) != "" {
		wsRoot = evalPathWithAncestorFallback(cfg.WorkspaceRoot)
	}
	writable := make([]string, 0, len(cfg.WritableDirs))
	for _, d := range cfg.WritableDirs {
		if strings.TrimSpace(d) != "" {
			writable = append(writable, evalPathWithAncestorFallback(d))
		}
	}

	timeout := cfg.ClassifierTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	return &Engine{
		mode:                mm,
		compiled:            compiled,
		enterpriseDoc:       cfg.EnterprisePolicy,
		userDoc:             cfg.UserPolicy,
		projectDoc:          cfg.ProjectPolicy,
		projectLocalDoc:     cfg.ProjectLocalPolicy,
		workspaceRoot:       wsRoot,
		writableDirs:        writable,
		homeDir:             cfg.HomeDir,
		headless:            cfg.Headless,
		selfElevationEffect: selfEff,
		classifier:          cfg.Classifier,
		classifierTimeout:   timeout,
		taint:               cfg.TaintTracker,
		approvals:           approvals,
		trustGate:           cfg.TrustGate,
		auditSink:           cfg.AuditSink,
		metrics:             cfg.Metrics,
		onNotice:            cfg.OnNotice,
	}, notice, nil
}

// ModeMachine returns the Engine's 5-state permission mode state machine.
func (e *Engine) ModeMachine() *ModeMachine { return e.mode }

// ApprovalStore returns the Engine's cross-surface approval cache.
func (e *Engine) ApprovalStore() *ApprovalStore { return e.approvals }

// TrustGate returns the Engine's untrusted repository trust gate (may be nil).
func (e *Engine) TrustGate() *TrustGate { return e.trustGate }

// SetHeadless toggles headless fail-closed enforcement.
func (e *Engine) SetHeadless(headless bool) {
	e.mu.Lock()
	e.headless = headless
	e.mu.Unlock()
}

// ResolveApproval records a cross-surface approval decision.
// When res.Decision == ApprovalAllowProjectRule, it enforces repository trust and
// verifies no Enterprise deny rule is weakened before atomically appending to
// .gag/policy.local.toml and hot-reloading the compiled rule table.
func (e *Engine) ResolveApproval(ctx context.Context, res ApprovalResolution) (string, error) {
	if res.Decision == ApprovalAllowProjectRule {
		if e.trustGate != nil && !e.trustGate.IsTrusted() {
			return "", fmt.Errorf("%w: repository is untrusted", ErrProjectUntrusted)
		}
		rule := Rule{
			Effect: EffectAllow,
			Tool:   res.ToolName,
		}
		if res.ProjectRule != nil {
			rule = *res.ProjectRule
			rule.Effect = EffectAllow
		} else {
			switch {
			case IsShellExecTool(res.ToolName) && res.Target != "":
				rule.Command = res.Target
			case res.Target != "" && (IsFileWriteTool(res.ToolName) || strings.Contains(res.Target, "/")):
				rule.PathGlob = res.Target
			case res.Target != "" && IsNetworkTool(res.ToolName):
				rule.Host = res.Target
			}
		}

		// Ensure this project allow rule does NOT attempt to weaken an Enterprise deny!
		e.mu.RLock()
		compiled := e.compiled
		wsRoot := e.workspaceRoot
		homeDir := e.homeDir
		e.mu.RUnlock()

		probe := matchInput{
			ToolName:    res.ToolName,
			MCPTool:     rule.MCPTool,
			HomeDir:     homeDir,
			Command:     res.Target,
			Host:        res.Target,
			AllowProjOK: true,
		}
		if rule.EffectivePathGlob() != "" {
			canon, rel, _ := ResolveCanonicalPath(rule.EffectivePathGlob(), wsRoot, homeDir)
			probe.CanonPath = canon
			probe.RelPath = rel
			if hit, _ := MatchesSelfElevationPath(canon, rel, homeDir); hit {
				return "", fmt.Errorf("%w: cannot allow self-elevation path %q", ErrProjectRuleRejected, rule.EffectivePathGlob())
			}
		}
		if compiled.HasEnterpriseDeny(probe) {
			return "", fmt.Errorf("%w: enterprise deny cannot be overridden by allow_project_rule", ErrCannotWeakenBaseline)
		}

		localPath, err := appendLocalProjectRule(wsRoot, rule)
		if err != nil {
			return "", err
		}

		// Hot-reload compiled policy with the new local project rule.
		e.mu.Lock()
		e.projectLocalDoc.Rules = append(e.projectLocalDoc.Rules, rule)
		mergedProj := mergePolicyDocs(e.projectDoc, e.projectLocalDoc)
		recompiled, err := CompileLayeredPolicy(e.enterpriseDoc, e.userDoc, mergedProj)
		if err == nil {
			e.compiled = recompiled
		}
		e.mu.Unlock()
		if err != nil {
			return "", err
		}

		if err := e.approvals.Record(ctx, res); err != nil {
			return "", err
		}
		return localPath, nil
	}

	if err := e.approvals.Record(ctx, res); err != nil {
		return "", err
	}
	return "", nil
}

// Evaluate executes full Layer 1 permission governance for req without mutating
// Zone 1 tools[] or Zone 2 system prompt state (KV-Cache prefix invariance).
func (e *Engine) Evaluate(ctx context.Context, req ActionRequest) Decision {
	e.mu.RLock()
	compiled := e.compiled
	wsRoot := e.workspaceRoot
	writableDirs := e.writableDirs
	homeDir := e.homeDir
	headless := e.headless
	selfEff := e.selfElevationEffect
	classifier := e.classifier
	classifierTimeout := e.classifierTimeout
	taintTracker := e.taint
	trustGate := e.trustGate
	e.mu.RUnlock()

	mode := e.mode.CurrentMode()
	dec := Decision{
		Mode: mode,
	}

	canonPath, relPath, inWorkspace := ResolveCanonicalPath(req.Path, wsRoot, homeDir)
	dec.CanonicalPath = canonPath
	dec.WorkspaceRel = relPath

	inWritableDir := inWorkspace || isWithinAnyDir(canonPath, writableDirs)
	allowProjOK := trustGate == nil || trustGate.AllowProjectPolicyAllows()

	tainted := taintTracker != nil && taintTracker.IsTainted()
	var taintSources []string
	var taintLabels []string
	if tainted {
		st := taintTracker.Snapshot()
		taintLabels = st.Labels
		for _, ev := range st.Sources {
			taintSources = append(taintSources, fmt.Sprintf("%s:%s", ev.Label, ev.Source))
		}
		if len(taintSources) == 0 && len(st.Labels) > 0 {
			taintSources = append([]string(nil), st.Labels...)
		}
	}

	finalize := func(d Decision) Decision {
		e.recordTelemetryAndAudit(ctx, req, d, taintLabels)
		return d
	}

	// 1. Host sensitive credential hard redline (enforced across ALL 5 modes, including danger-full-access!).
	if req.Path != "" {
		if hit, pat := compiled.MatchesSensitiveCredentialPath(canonPath, relPath, homeDir); hit {
			dec.Effect = EffectDeny
			dec.ReasonCode = "host_credential_redline"
			dec.Reason = fmt.Sprintf("access to sensitive host credential path (%s) is strictly forbidden", pat)
			dec.Err = fmt.Errorf("%w: %s", ErrPermissionDenied, dec.Reason)
			return finalize(dec)
		}
	}

	// 2. Mode hard blocks: read-only & plan reject mutating/exec/side-effect tools immediately.
	if mode == spi.PermissionReadOnly && !req.IsReadOnly() {
		dec.Effect = EffectDeny
		dec.ReasonCode = "mode_read_only"
		dec.Reason = fmt.Sprintf("tool %q is forbidden in read-only mode", req.ToolName)
		dec.Err = fmt.Errorf("%w: %s", ErrPermissionDenied, dec.Reason)
		return finalize(dec)
	}
	if mode == spi.PermissionPlan && !req.IsReadOnly() && !IsPlanArtifactTool(req.ToolName) {
		dec.Effect = EffectDeny
		dec.ReasonCode = "mode_plan"
		dec.Reason = fmt.Sprintf("tool %q with side effects is forbidden in plan mode until plan is approved", req.ToolName)
		dec.Err = fmt.Errorf("%w: %s", ErrPermissionDenied, dec.Reason)
		return finalize(dec)
	}

	// 3. Untrusted repository enforcement for shell execution and project stdio MCP tools.
	if trustGate != nil && !trustGate.IsTrusted() {
		if IsShellExecTool(req.ToolName) {
			dec.Effect = EffectDeny
			dec.ReasonCode = "untrusted_project_shell"
			dec.Reason = "shell execution is blocked in untrusted repository until explicitly trusted"
			dec.Err = fmt.Errorf("%w: %s", ErrProjectUntrusted, dec.Reason)
			return finalize(dec)
		}
		if req.ProjectMCP {
			dec.Effect = EffectDeny
			dec.ReasonCode = "untrusted_project_mcp"
			dec.Reason = fmt.Sprintf("project stdio MCP tool %q is blocked in untrusted repository", req.ToolName)
			dec.Err = fmt.Errorf("%w: %s", ErrProjectUntrusted, dec.Reason)
			return finalize(dec)
		}
	}

	// 4. Self-elevation write protection and policy-declared protected_paths on file writes.
	isWrite := IsFileWriteTool(req.ToolName) || (req.Mutating && req.Path != "")
	protectedHit := false
	if isWrite && req.Path != "" {
		if hit, pat := MatchesSelfElevationPath(canonPath, relPath, homeDir); hit {
			dec.Effect = selfEff
			dec.ReasonCode = "self_elevation_write_protected"
			dec.Reason = fmt.Sprintf("write targeting self-elevation protected path (%s) is blocked", pat)
			if dec.Effect == EffectDeny {
				dec.Err = fmt.Errorf("%w: %s", ErrPermissionDenied, dec.Reason)
				return finalize(dec)
			}
			protectedHit = true
		} else if hit, pat := compiled.MatchesProtectedPath(canonPath, relPath, homeDir); hit {
			protectedHit = true
			dec.Effect = Strictest(dec.Effect, EffectAsk)
			dec.ReasonCode = "protected_path_write"
			dec.Reason = fmt.Sprintf("write targeting protected path (%s) requires explicit approval", pat)
		}
	}

	// 5. Shell compound command parsing and per-subcommand rule & redirection verification.
	var approvalTarget string
	var shellFailClosed bool
	if IsShellExecTool(req.ToolName) || strings.TrimSpace(req.Command) != "" {
		approvalTarget = strings.TrimSpace(req.Command)
		shellDec, hardDeny, failClosed := e.evaluateShellCommand(compiled, req, wsRoot, writableDirs, homeDir, allowProjOK, selfEff)
		dec.ShellResult = shellDec.ShellResult
		dec.Subcommands = shellDec.Subcommands
		dec.AllMatches = append(dec.AllMatches, shellDec.AllMatches...)
		if shellDec.MatchedRule != nil {
			dec.MatchedRule = shellDec.MatchedRule
		}
		if shellDec.Effect.Severity() > dec.Effect.Severity() || dec.Effect == EffectNone {
			dec.Effect = shellDec.Effect
			dec.Reason = shellDec.Reason
			dec.ReasonCode = shellDec.ReasonCode
		}
		shellFailClosed = failClosed
		if hardDeny {
			dec.Effect = EffectDeny
			dec.Err = fmt.Errorf("%w: %s", ErrPermissionDenied, dec.Reason)
			return finalize(dec)
		}
	} else {
		// Non-shell 4-dimensional rule evaluation.
		approvalTarget = canonPath
		if approvalTarget == "" {
			approvalTarget = ExtractHost(req.Host)
		}
		if approvalTarget == "" {
			approvalTarget = req.MCPTool
		}

		ruleEff, winner, all := compiled.EvaluateRules(matchInput{
			ToolName:    req.ToolName,
			MCPTool:     req.MCPTool,
			CanonPath:   canonPath,
			RelPath:     relPath,
			HomeDir:     homeDir,
			Host:        req.Host,
			AllowProjOK: allowProjOK,
		})
		dec.AllMatches = append(dec.AllMatches, all...)
		if winner != nil {
			dec.MatchedRule = winner
		}
		if ruleEff == EffectDeny {
			dec.Effect = EffectDeny
			dec.ReasonCode = "policy_rule_deny"
			dec.Reason = formatRuleReason(winner, "denied by declarative policy rule")
			dec.Err = fmt.Errorf("%w: %s", ErrPermissionDenied, dec.Reason)
			return finalize(dec)
		}
		if ruleEff.Severity() > dec.Effect.Severity() {
			dec.Effect = ruleEff
			if winner != nil && winner.Reason != "" {
				dec.Reason = winner.Reason
			}
		}
	}

	// 6. Mode default semantics when static rules did not already deny.
	switch mode {
	case spi.PermissionReadOnly, spi.PermissionPlan:
		if dec.Effect == EffectNone {
			dec.Effect = EffectAllow
			dec.ReasonCode = "mode_read_only_allow"
			dec.Reason = "read-only or plan artifact action permitted"
		}

	case spi.PermissionDangerFullAccess:
		// Enterprise deny, host credential redlines, and self-elevation hard denies already returned above!
		// Routine ask confirmations are bypassed in danger-full-access.
		if !protectedHit && dec.Effect != EffectDeny {
			dec.Effect = EffectAllow
			dec.ReasonCode = "mode_danger_full_access"
			dec.Reason = "allowed under danger-full-access mode"
		}

	case spi.PermissionWorkspaceWrite:
		if dec.Effect == EffectNone {
			switch {
			case req.IsReadOnly():
				dec.Effect = EffectAllow
				dec.ReasonCode = "workspace_read_allow"
				dec.Reason = "read-only tool allowed"
			case isWrite && inWritableDir && !protectedHit:
				dec.Effect = EffectAllow
				dec.ReasonCode = "workspace_write_allow"
				dec.Reason = "write inside workspace allowed"
			case isWrite && !inWritableDir:
				dec.Effect = EffectAsk
				dec.ReasonCode = "outside_workspace_write"
				dec.Reason = "write outside workspace requires approval"
			default:
				dec.Effect = EffectAsk
				dec.ReasonCode = "default_ask"
				dec.Reason = fmt.Sprintf("tool %q requires approval in workspace-write mode", req.ToolName)
			}
		} else if isWrite && !inWritableDir && dec.Effect == EffectAllow && (dec.MatchedRule == nil || dec.MatchedRule.Layer == LayerProject) {
			// Project rules cannot silently allow writes outside workspace.
			dec.Effect = EffectAsk
			dec.ReasonCode = "outside_workspace_write"
			dec.Reason = "write outside workspace requires approval"
		}

	case spi.PermissionAuto:
		// Static declarative ask rules, protected paths, and shell parse failures cannot be auto-bypassed.
		staticAskRule := dec.Effect == EffectAsk && dec.MatchedRule != nil && dec.MatchedRule.Effect == EffectAsk
		if dec.Effect == EffectNone || (dec.Effect == EffectAsk && !staticAskRule && !protectedHit && !shellFailClosed) {
			if req.IsReadOnly() {
				dec.Effect = EffectAllow
				dec.ReasonCode = "auto_read_allow"
				dec.Reason = "read-only tool allowed in auto mode"
			} else if tainted && req.IsHighRisk() {
				// Taint revokes auto classifier automatic allow!
				dec.Effect = EffectAsk
				dec.TaintEscalated = true
				dec.TaintSources = taintSources
				dec.ReasonCode = "taint_revoked_auto"
				dec.Reason = "untrusted taint state revoked auto-mode classification; explicit approval required"
				if e.metrics != nil && e.metrics.TaintEscalationsTotal != nil {
					e.metrics.TaintEscalationsTotal.Inc()
				}
			} else {
				verdictEff, verdictReason := e.runClassifier(ctx, classifier, classifierTimeout, req)
				if verdictEff == EffectAllow && !staticAskRule && !protectedHit && !shellFailClosed {
					dec.Effect = EffectAllow
				} else {
					dec.Effect = Strictest(dec.Effect, verdictEff)
				}
				dec.Reason = verdictReason
				if dec.Effect == EffectAllow {
					dec.ReasonCode = "auto_classifier_allow"
				} else if dec.Effect == EffectDeny {
					dec.ReasonCode = "auto_classifier_deny"
					dec.Err = fmt.Errorf("%w: %s", ErrPermissionDenied, dec.Reason)
					return finalize(dec)
				} else {
					dec.ReasonCode = "auto_classifier_ask"
				}
			}
		}
	}

	// 7. Cross-surface ApprovalStore lookup and Taint Revocation for cached/auto allows.
	var lookup ApprovalLookupResult
	var found bool
	if e.approvals != nil {
		lookup, found = e.approvals.Lookup(req.ToolCallID, req.ToolName, approvalTarget, tainted, req.IsHighRisk())
		if found {
			lCopy := lookup
			dec.ApprovalHit = &lCopy
			if lookup.Effect == EffectDeny {
				dec.Effect = EffectDeny
				dec.Feedback = lookup.Feedback
				dec.ReasonCode = "approval_denied"
				if lookup.Feedback != "" {
					dec.Reason = "denied by user with feedback: " + lookup.Feedback
				} else {
					dec.Reason = "denied by user approval decision"
				}
				dec.Err = fmt.Errorf("%w: %s", ErrPermissionDenied, dec.Reason)
				return finalize(dec)
			}
			if lookup.Effect == EffectAllow && dec.Effect == EffectAsk {
				dec.Effect = EffectAllow
				dec.ReasonCode = "approval_cache_allow"
				dec.Reason = fmt.Sprintf("allowed via %s approval cache (%s)", lookup.Scope, lookup.Surface)
			}
		} else if lookup.Revoked {
			lCopy := lookup
			dec.ApprovalHit = &lCopy
			dec.Effect = EffectAsk
			dec.TaintEscalated = true
			dec.TaintSources = taintSources
			dec.ReasonCode = "taint_revoked_cache"
			dec.Reason = lookup.RevokeNote
			if e.metrics != nil && e.metrics.TaintEscalationsTotal != nil {
				e.metrics.TaintEscalationsTotal.Inc()
			}
		}
	}

	// Even without an existing cache hit, if the session is tainted and a high-risk
	// action would otherwise be auto-allowed (and NOT explicitly allow_once approved
	// with taint awareness), revoke auto-allow to interactive ask!
	explicitTaintOnce := found && lookup.Effect == EffectAllow && lookup.Scope == ScopeOnce
	if tainted && req.IsHighRisk() && dec.Effect == EffectAllow && !explicitTaintOnce && mode != spi.PermissionDangerFullAccess {
		dec.Effect = EffectAsk
		if !dec.TaintEscalated {
			dec.TaintEscalated = true
			dec.TaintSources = taintSources
			dec.ReasonCode = "taint_escalation"
			dec.Reason = "tainted session revoked automatic allow for high-risk tool; explicit approval required"
			if e.metrics != nil && e.metrics.TaintEscalationsTotal != nil {
				e.metrics.TaintEscalationsTotal.Inc()
			}
		}
	}

	// 8. Finalize ask decisions: emit canonical ApprovalRequestPayload, and Fail-Closed in headless mode!
	if dec.Effect == EffectAsk {
		riskLevel := "medium"
		if dec.TaintEscalated || IsShellExecTool(req.ToolName) || protectedHit || shellFailClosed {
			riskLevel = "high"
		}
		if e.approvals != nil {
			ap := e.approvals.CreateRequest(req.ToolCallID, req.ToolName, approvalTarget, dec.Reason, riskLevel, dec.TaintSources)
			dec.ApprovalRequest = &ap
		}
		if headless {
			dec.Effect = EffectDeny
			code := "APPROVAL_REQUIRED_HEADLESS"
			if dec.TaintEscalated {
				code = taint.ErrCodeTaintEscalationBlocked
			}
			dec.ReasonCode = strings.ToLower(code)
			dec.Err = &HeadlessApprovalError{
				Code:         code,
				ToolName:     req.ToolName,
				ToolCallID:   req.ToolCallID,
				Reason:       dec.Reason,
				TaintSources: dec.TaintSources,
				TaintBlocked: dec.TaintEscalated,
			}
		}
	}

	return finalize(dec)
}

func (e *Engine) evaluateShellCommand(
	compiled *CompiledPolicy,
	req ActionRequest,
	wsRoot string,
	writableDirs []string,
	homeDir string,
	allowProjOK bool,
	selfEff Effect,
) (dec Decision, hardDeny bool, failClosed bool) {
	parsed, err := ParseShellCommands(req.Command)
	if err != nil {
		if e.metrics != nil && e.metrics.ShellParseFailuresTotal != nil {
			e.metrics.ShellParseFailuresTotal.Inc()
		}
		dec.Effect = EffectAsk
		dec.ReasonCode = "shell_parse_failed"
		dec.Reason = fmt.Sprintf("unparseable shell command (fail-closed): %v", err)
		return dec, false, true
	}
	dec.ShellResult = parsed

	if parsed.DynamicExec {
		if e.metrics != nil && e.metrics.ShellParseFailuresTotal != nil {
			e.metrics.ShellParseFailuresTotal.Inc()
		}
		failClosed = true
		dec.Effect = EffectAsk
		dec.ReasonCode = "shell_dynamic_exec"
		dec.Reason = "dynamic/indirect shell execution (fail-closed): " + strings.Join(parsed.Warnings, "; ")
	}

	allAllowed := len(parsed.Commands) > 0 && !parsed.DynamicExec
	for _, cmd := range parsed.Commands {
		cmdStr := cmd.CanonicalString()

		// Check all command arguments and env assignments for sensitive host credential paths.
		for _, arg := range append(slices.Clone(cmd.Args), cmd.EnvAssignments...) {
			candidate := arg
			if eq := strings.IndexByte(arg, '='); eq > 0 {
				candidate = arg[eq+1:]
			}
			if looksLikePathToken(candidate) {
				cPath, rPath, _ := ResolveCanonicalPath(candidate, wsRoot, homeDir)
				if hit, pat := compiled.MatchesSensitiveCredentialPath(cPath, rPath, homeDir); hit {
					dec.Subcommands = append(dec.Subcommands, SubcommandDecision{
						Command: cmdStr,
						Effect:  EffectDeny,
						Reason:  fmt.Sprintf("references sensitive host credential path (%s)", pat),
					})
					dec.Effect = EffectDeny
					dec.ReasonCode = "host_credential_redline"
					dec.Reason = fmt.Sprintf("shell sub-command %q accesses sensitive credential path (%s)", cmdStr, pat)
					return dec, true, failClosed
				}
			}
		}

		// Check all write redirections attached to this sub-command.
		for _, redir := range cmd.Redirections {
			if !redir.IsWrite {
				continue
			}
			cPath, rPath, inWS := ResolveCanonicalPath(redir.Target, wsRoot, homeDir)
			if hit, pat := compiled.MatchesSensitiveCredentialPath(cPath, rPath, homeDir); hit {
				dec.Effect = EffectDeny
				dec.ReasonCode = "host_credential_redline"
				dec.Reason = fmt.Sprintf("shell write redirection to sensitive credential path (%s)", pat)
				return dec, true, failClosed
			}
			if hit, pat := MatchesSelfElevationPath(cPath, rPath, homeDir); hit {
				dec.Effect = selfEff
				dec.ReasonCode = "self_elevation_write_protected"
				dec.Reason = fmt.Sprintf("shell redirection writes self-elevation protected path (%s)", pat)
				if selfEff == EffectDeny {
					return dec, true, failClosed
				}
				allAllowed = false
				failClosed = true
			} else if hit, pat := compiled.MatchesProtectedPath(cPath, rPath, homeDir); hit {
				allAllowed = false
				failClosed = true
				dec.Effect = Strictest(dec.Effect, EffectAsk)
				dec.ReasonCode = "protected_path_write"
				dec.Reason = fmt.Sprintf("shell redirection targets protected path (%s)", pat)
			}

			// Evaluate path-scoped rules on write redirection target (omit Command so
			// command-only allow rules cannot silently bypass outside-workspace checks).
			rEff, rWin, rAll := compiled.EvaluateRules(matchInput{
				ToolName:    req.ToolName,
				CanonPath:   cPath,
				RelPath:     rPath,
				HomeDir:     homeDir,
				AllowProjOK: allowProjOK,
			})
			dec.AllMatches = append(dec.AllMatches, rAll...)
			if rEff == EffectDeny {
				dec.MatchedRule = rWin
				dec.Effect = EffectDeny
				dec.ReasonCode = "policy_rule_deny"
				dec.Reason = formatRuleReason(rWin, fmt.Sprintf("redirection to %q denied by policy", redir.Target))
				return dec, true, failClosed
			}
			if !inWS && !isWithinAnyDir(cPath, writableDirs) && rEff != EffectAllow {
				allAllowed = false
				dec.Effect = Strictest(dec.Effect, EffectAsk)
				if dec.Reason == "" {
					dec.ReasonCode = "outside_workspace_redirection"
					dec.Reason = fmt.Sprintf("shell redirection writes outside workspace: %q", redir.Target)
				}
			}
		}

		// Evaluate declarative rules on this individual atomic sub-command.
		if cmd.Name == "" {
			continue
		}
		subEff, subWin, subAll := compiled.EvaluateRules(matchInput{
			ToolName:    req.ToolName,
			HomeDir:     homeDir,
			Command:     cmdStr,
			AllowProjOK: allowProjOK,
		})
		dec.AllMatches = append(dec.AllMatches, subAll...)

		sd := SubcommandDecision{
			Command: cmdStr,
			Effect:  subEff,
			Match:   subWin,
		}
		if subWin != nil {
			sd.Reason = subWin.Reason
		}

		if subEff == EffectDeny {
			dec.Subcommands = append(dec.Subcommands, sd)
			dec.MatchedRule = subWin
			dec.Effect = EffectDeny
			dec.ReasonCode = "policy_rule_deny"
			dec.Reason = formatRuleReason(subWin, fmt.Sprintf("shell sub-command %q denied by policy", cmdStr))
			return dec, true, failClosed
		}
		if isDestructiveRootOrHomeRm(cmd) {
			sd.Effect = EffectDeny
			sd.Reason = "destructive rm targeting root or home directory"
			dec.Subcommands = append(dec.Subcommands, sd)
			dec.Effect = EffectDeny
			dec.ReasonCode = "destructive_shell_command"
			dec.Reason = fmt.Sprintf("destructive shell sub-command %q blocked", cmdStr)
			return dec, true, failClosed
		}

		if subEff != EffectAllow {
			allAllowed = false
			if subEff == EffectAsk {
				dec.Effect = Strictest(dec.Effect, EffectAsk)
				if dec.MatchedRule == nil || (subWin != nil && subWin.Layer.Authority() >= dec.MatchedRule.Layer.Authority()) {
					dec.MatchedRule = subWin
				}
				if dec.Reason == "" {
					dec.ReasonCode = "policy_rule_ask"
					dec.Reason = formatRuleReason(subWin, fmt.Sprintf("shell sub-command %q requires approval", cmdStr))
				}
			} else {
				sd.Effect = EffectAsk
				sd.Reason = "unmatched shell sub-command requires approval"
				dec.Effect = Strictest(dec.Effect, EffectAsk)
				if dec.Reason == "" {
					dec.ReasonCode = "shell_subcommand_unmatched"
					dec.Reason = fmt.Sprintf("shell sub-command %q not allowlisted", cmdStr)
				}
			}
		} else if dec.MatchedRule == nil {
			dec.MatchedRule = subWin
		}
		dec.Subcommands = append(dec.Subcommands, sd)
	}

	if allAllowed && dec.Effect == EffectNone {
		dec.Effect = EffectAllow
		dec.ReasonCode = "shell_all_subcommands_allowed"
		dec.Reason = "all parsed shell sub-commands matched allow policy"
	}
	return dec, false, failClosed
}

func (e *Engine) runClassifier(ctx context.Context, classifier RiskClassifier, timeout time.Duration, req ActionRequest) (Effect, string) {
	if classifier == nil {
		return EffectAsk, "auto mode classifier not configured (fail-closed)"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	verdict, err := classifier.Classify(cctx, req)
	if err != nil {
		return EffectAsk, fmt.Sprintf("auto mode classifier failed (fail-closed): %v", err)
	}
	eff := Effect(strings.ToLower(strings.TrimSpace(string(verdict.Effect))))
	if !eff.Valid() {
		return EffectAsk, fmt.Sprintf("auto mode classifier returned invalid effect %q (fail-closed)", verdict.Effect)
	}
	reason := strings.TrimSpace(verdict.Reason)
	if reason == "" {
		reason = fmt.Sprintf("classifier verdict: %s", eff)
	}
	return eff, reason
}

func (e *Engine) recordTelemetryAndAudit(ctx context.Context, req ActionRequest, dec Decision, taintLabels []string) {
	reasonLabel := dec.ReasonCode
	if reasonLabel == "" {
		reasonLabel = string(dec.Effect)
	}
	if e.metrics != nil {
		if e.metrics.DecisionsTotal != nil {
			e.metrics.DecisionsTotal.Inc(string(dec.Mode), string(dec.Effect), reasonLabel)
		}
		if dec.Effect == EffectDeny && e.metrics.SecurityBlocksTotal != nil {
			e.metrics.SecurityBlocksTotal.Inc("policy", reasonLabel)
		}
	}
	if e.auditSink != nil {
		summary := fmt.Sprintf("mode=%s effect=%s reason=%s", dec.Mode, dec.Effect, dec.Reason)
		if dec.CanonicalPath != "" {
			summary += " path=" + dec.CanonicalPath
		} else if req.Command != "" {
			summary += " cmd=" + req.Command
		} else if req.Host != "" {
			summary += " host=" + req.Host
		}
		var argsHash string
		h := sha256.Sum256([]byte(req.ToolName + "|" + req.Path + "|" + req.Command + "|" + req.Host))
		argsHash = hex.EncodeToString(h[:])

		_ = e.auditSink.Record(ctx, audit.Event{
			EventType:           "policy.decision",
			ActorID:             req.ActorID,
			TenantID:            req.TenantID,
			SessionID:           req.SessionID,
			RunID:               req.RunID,
			TraceID:             req.TraceID,
			ToolName:            req.ToolName,
			RedactedArgsSummary: summary,
			ArgsSHA256:          argsHash,
			ApprovalDecision:    string(dec.Effect),
			TaintLabels:         taintLabels,
		}, dec.Effect == EffectDeny || req.IsHighRisk())
	}
}

func mergePolicyDocs(base, extra PolicyDocument) PolicyDocument {
	out := PolicyDocument{
		ProtectedPaths: append(slices.Clone(base.ProtectedPaths), extra.ProtectedPaths...),
		SensitivePaths: append(slices.Clone(base.SensitivePaths), extra.SensitivePaths...),
		Rules:          append(slices.Clone(base.Rules), extra.Rules...),
	}
	return out
}

func formatRuleReason(m *RuleMatch, fallback string) string {
	if m != nil && strings.TrimSpace(m.Reason) != "" {
		return m.Reason
	}
	if m != nil && m.RuleID != "" {
		return fmt.Sprintf("%s (%s/%s)", fallback, m.Layer, m.RuleID)
	}
	return fallback
}

func isWithinAnyDir(canonicalPath string, dirs []string) bool {
	if canonicalPath == "" {
		return false
	}
	for _, dir := range dirs {
		rel, err := filepath.Rel(dir, canonicalPath)
		if err != nil {
			continue
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == "." || (relSlash != ".." && !strings.HasPrefix(relSlash, "../")) {
			return true
		}
	}
	return false
}

func looksLikePathToken(tok string) bool {
	t := strings.TrimSpace(tok)
	if t == "" || strings.HasPrefix(t, "-") {
		return false
	}
	return strings.HasPrefix(t, "~") ||
		strings.HasPrefix(t, "/") ||
		strings.HasPrefix(t, "./") ||
		strings.HasPrefix(t, "../") ||
		strings.Contains(t, "/") ||
		strings.HasPrefix(t, ".")
}

func isDestructiveRootOrHomeRm(cmd ParsedCommand) bool {
	if baseCommandName(cmd.Name) != "rm" {
		return false
	}
	recursive := false
	for _, a := range cmd.Args {
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
			if strings.ContainsAny(a, "rR") {
				recursive = true
			}
		} else if a == "--recursive" {
			recursive = true
		}
	}
	if !recursive {
		return false
	}
	for _, a := range cmd.Args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		t := strings.TrimSpace(a)
		if t == "/" || t == "/*" || t == "~" || t == "~/" || t == "~/*" || t == "$HOME" || t == "$HOME/" {
			return true
		}
	}
	return false
}

// ComputeZonePrefixDigest computes a deterministic SHA-256 hex digest over immutable
// Zone 1 tools[] JSON bytes and Zone 2 system prompt bytes so tests and runtime guards
// can verify 100% KV-Cache prefix invariance across permission mode transitions.
func ComputeZonePrefixDigest(zone1ToolsJSON, zone2SystemPrompt []byte) string {
	h := sha256.New()
	h.Write(zone1ToolsJSON)
	h.Write([]byte{0})
	h.Write(zone2SystemPrompt)
	return hex.EncodeToString(h.Sum(nil))
}
