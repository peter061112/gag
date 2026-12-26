package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// Sentinel errors returned by permission mode state transitions.
var (
	ErrNotInPlanMode   = errors.New("policy: session is not currently in plan mode")
	ErrInvalidPlanMode = errors.New("policy: invalid target permission mode")
)

// PlanArtifact represents a structured plan artifact produced in plan mode
// with a deterministic SHA-256 digest used for auditable plan approval.
type PlanArtifact struct {
	PlanHash  string    `json:"plan_hash"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

// PlanTransitionResult captures the outcome of ExitPlanMode.
type PlanTransitionResult struct {
	Approved     bool               `json:"approved"`
	Transitioned bool               `json:"transitioned"`
	FromMode     spi.PermissionMode `json:"from_mode"`
	ToMode       spi.PermissionMode `json:"to_mode"`
	PlanHash     string             `json:"plan_hash,omitempty"`
	ApprovedBy   string             `json:"approved_by,omitempty"`
	TransitionAt time.Time          `json:"transition_at"`
}

// ModeContext attaches optional identity/session metadata to mode transitions.
type ModeContext struct {
	ActorID   string
	TenantID  string
	SessionID string
	RunID     string
	TraceID   string
}

// ModeMachine is a thread-safe 5-state permission governance state machine
// supporting read-only, plan, workspace-write, auto, and danger-full-access
// with atomic EnterPlanMode / ExitPlanMode transitions.
type ModeMachine struct {
	mu           sync.RWMutex
	current      spi.PermissionMode
	previous     spi.PermissionMode
	pendingPlan  *PlanArtifact
	lastPlanHash string
	auditSink    audit.Sink
	onNotice     func(events.NoticePayload)
	clock        func() time.Time
}

// ModeMachineOption customizes a ModeMachine.
type ModeMachineOption func(*ModeMachine)

// WithModeAuditSink attaches an audit.Sink for mode transition logging.
func WithModeAuditSink(sink audit.Sink) ModeMachineOption {
	return func(m *ModeMachine) {
		m.auditSink = sink
	}
}

// WithNoticeCallback registers a callback invoked when mode transitions emit
// canonical NoticePayload events (e.g. danger-full-access warning banners).
func WithNoticeCallback(fn func(events.NoticePayload)) ModeMachineOption {
	return func(m *ModeMachine) {
		m.onNotice = fn
	}
}

// WithModeClock injects a custom UTC clock for deterministic tests.
func WithModeClock(clock func() time.Time) ModeMachineOption {
	return func(m *ModeMachine) {
		if clock != nil {
			m.clock = clock
		}
	}
}

// NewModeMachine creates a ModeMachine initialized to initialMode (defaulting
// to spi.PermissionWorkspaceWrite when empty). Compatibility aliases such as
// "bypassPermissions" and ACP aliases are normalized via spi.ParsePermissionMode.
func NewModeMachine(initialMode string, opts ...ModeMachineOption) (*ModeMachine, *events.NoticePayload, error) {
	mode := spi.PermissionWorkspaceWrite
	rawTrimmed := strings.TrimSpace(initialMode)
	if rawTrimmed != "" {
		parsed, err := spi.ParsePermissionMode(rawTrimmed)
		if err != nil {
			return nil, nil, err
		}
		mode = parsed
	}

	m := &ModeMachine{
		current:  mode,
		previous: mode,
		clock:    func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}

	var notice *events.NoticePayload
	if mode == spi.PermissionDangerFullAccess {
		n := buildDangerModeNotice(rawTrimmed)
		notice = &n
		if m.onNotice != nil {
			m.onNotice(n)
		}
	}
	return m, notice, nil
}

// CurrentMode returns the active canonical spi.PermissionMode.
func (m *ModeMachine) CurrentMode() spi.PermissionMode {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current
}

// PreviousMode returns the mode recorded before entering plan mode.
func (m *ModeMachine) PreviousMode() spi.PermissionMode {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.previous
}

// PendingPlan returns a copy of the currently staged plan artifact, if any.
func (m *ModeMachine) PendingPlan() (PlanArtifact, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.pendingPlan == nil {
		return PlanArtifact{}, false
	}
	return *m.pendingPlan, true
}

// LastApprovedPlanHash returns the SHA-256 digest of the most recently approved plan.
func (m *ModeMachine) LastApprovedPlanHash() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastPlanHash
}

// SetMode parses and transitions to rawMode (normalizing aliases via spi.ParsePermissionMode),
// emitting a warning NoticePayload whenever entering danger-full-access and recording a
// policy.mode_transition audit event.
func (m *ModeMachine) SetMode(ctx context.Context, rawMode string, mc ModeContext) (spi.PermissionMode, *events.NoticePayload, error) {
	parsed, err := spi.ParsePermissionMode(rawMode)
	if err != nil {
		return "", nil, err
	}

	m.mu.Lock()
	prev := m.current
	if parsed == spi.PermissionPlan && prev != spi.PermissionPlan {
		m.previous = prev
	}
	if prev == spi.PermissionPlan && parsed != spi.PermissionPlan {
		m.pendingPlan = nil
	}
	m.current = parsed
	onNotice := m.onNotice
	sink := m.auditSink
	m.mu.Unlock()

	var notice *events.NoticePayload
	if parsed == spi.PermissionDangerFullAccess {
		n := buildDangerModeNotice(strings.TrimSpace(rawMode))
		notice = &n
		if onNotice != nil {
			onNotice(n)
		}
	}

	if sink != nil {
		summary := fmt.Sprintf("mode_transition:%s->%s", prev, parsed)
		if norm := strings.ToLower(strings.TrimSpace(rawMode)); norm != "" && norm != string(parsed) {
			summary += fmt.Sprintf(" (alias=%s)", norm)
		}
		_ = sink.Record(ctx, audit.Event{
			EventType:           "policy.mode_transition",
			ActorID:             mc.ActorID,
			TenantID:            mc.TenantID,
			SessionID:           mc.SessionID,
			RunID:               mc.RunID,
			TraceID:             mc.TraceID,
			RedactedArgsSummary: summary,
			ApprovalActor:       mc.ActorID,
			ApprovalDecision:    string(parsed),
		}, parsed == spi.PermissionDangerFullAccess)
	}

	return parsed, notice, nil
}

// EnterPlanMode atomically enters spi.PermissionPlan while preserving the current
// non-plan mode so ExitPlanMode(approved=true) can restore it.
func (m *ModeMachine) EnterPlanMode(ctx context.Context, mc ModeContext) error {
	m.mu.Lock()
	prev := m.current
	if prev != spi.PermissionPlan {
		m.previous = prev
	}
	m.current = spi.PermissionPlan
	m.pendingPlan = nil
	sink := m.auditSink
	m.mu.Unlock()

	if sink != nil {
		_ = sink.Record(ctx, audit.Event{
			EventType:           "policy.mode_transition",
			ActorID:             mc.ActorID,
			TenantID:            mc.TenantID,
			SessionID:           mc.SessionID,
			RunID:               mc.RunID,
			TraceID:             mc.TraceID,
			RedactedArgsSummary: fmt.Sprintf("enter_plan_mode:%s->plan", prev),
			ApprovalActor:       mc.ActorID,
			ApprovalDecision:    string(spi.PermissionPlan),
		}, false)
	}
	return nil
}

// SubmitPlan hashes planContent with SHA-256 and stages the PlanArtifact while in plan mode.
func (m *ModeMachine) SubmitPlan(planContent string) (PlanArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.current != spi.PermissionPlan {
		return PlanArtifact{}, ErrNotInPlanMode
	}
	sum := sha256.Sum256([]byte(planContent))
	art := PlanArtifact{
		PlanHash:  hex.EncodeToString(sum[:]),
		Content:   planContent,
		CreatedAt: m.clock().UTC(),
	}
	m.pendingPlan = &art
	return art, nil
}

// ExitPlanMode atomically completes or rejects a staged plan transition.
//
// When approved is true:
//   - If an explicit targetMode is provided, transitions to that mode (validating it is not plan).
//   - Otherwise restores the preserved previous mode when writable, or defaults to workspace-write
//     if the previous mode was read-only.
//   - Records plan_hash and approval actor in the audit trail.
//
// When approved is false:
//   - Remains safely in plan mode with zero execution side effects and records the rejection.
func (m *ModeMachine) ExitPlanMode(ctx context.Context, approved bool, mc ModeContext, targetMode ...spi.PermissionMode) (PlanTransitionResult, error) {
	m.mu.Lock()
	if m.current != spi.PermissionPlan {
		m.mu.Unlock()
		return PlanTransitionResult{}, ErrNotInPlanMode
	}

	now := m.clock().UTC()
	var planHash string
	if m.pendingPlan != nil {
		planHash = m.pendingPlan.PlanHash
	}

	res := PlanTransitionResult{
		Approved:     approved,
		FromMode:     spi.PermissionPlan,
		ToMode:       spi.PermissionPlan,
		PlanHash:     planHash,
		ApprovedBy:   mc.ActorID,
		TransitionAt: now,
	}

	if !approved {
		sink := m.auditSink
		m.mu.Unlock()
		if sink != nil {
			_ = sink.Record(ctx, audit.Event{
				EventType:           "policy.mode_transition",
				ActorID:             mc.ActorID,
				TenantID:            mc.TenantID,
				SessionID:           mc.SessionID,
				RunID:               mc.RunID,
				TraceID:             mc.TraceID,
				RedactedArgsSummary: fmt.Sprintf("exit_plan_rejected:plan_hash=%s", planHash),
				ArgsSHA256:          planHash,
				ApprovalActor:       mc.ActorID,
				ApprovalDecision:    "plan_rejected",
			}, false)
		}
		return res, nil
	}

	dest := m.previous
	if len(targetMode) > 0 && targetMode[0] != "" {
		if !targetMode[0].Valid() || targetMode[0] == spi.PermissionPlan {
			m.mu.Unlock()
			return PlanTransitionResult{}, fmt.Errorf("%w: %q", ErrInvalidPlanMode, targetMode[0])
		}
		dest = targetMode[0]
	} else if !dest.Valid() || dest == spi.PermissionPlan || dest == spi.PermissionReadOnly {
		dest = spi.PermissionWorkspaceWrite
	}

	m.current = dest
	m.lastPlanHash = planHash
	m.pendingPlan = nil
	res.Transitioned = true
	res.ToMode = dest
	onNotice := m.onNotice
	sink := m.auditSink
	m.mu.Unlock()

	if dest == spi.PermissionDangerFullAccess && onNotice != nil {
		onNotice(buildDangerModeNotice(string(dest)))
	}

	if sink != nil {
		_ = sink.Record(ctx, audit.Event{
			EventType:           "policy.mode_transition",
			ActorID:             mc.ActorID,
			TenantID:            mc.TenantID,
			SessionID:           mc.SessionID,
			RunID:               mc.RunID,
			TraceID:             mc.TraceID,
			RedactedArgsSummary: fmt.Sprintf("exit_plan_approved:plan->%s plan_hash=%s", dest, planHash),
			ArgsSHA256:          planHash,
			ApprovalActor:       mc.ActorID,
			ApprovalDecision:    "plan_approved:" + string(dest),
		}, true)
	}
	return res, nil
}

func buildDangerModeNotice(rawInput string) events.NoticePayload {
	details := map[string]any{
		"mode": string(spi.PermissionDangerFullAccess),
	}
	msg := "WARNING: permission mode set to danger-full-access; routine confirmations are bypassed while enterprise deny and host credential redlines remain enforced."
	if norm := strings.ToLower(strings.TrimSpace(rawInput)); norm != "" && norm != string(spi.PermissionDangerFullAccess) {
		details["normalized_from"] = rawInput
		msg = fmt.Sprintf("WARNING: permission mode %q normalized to danger-full-access; routine confirmations are bypassed while enterprise deny and host credential redlines remain enforced.", rawInput)
	}
	return events.NoticePayload{
		Level:   "warning",
		Code:    "DANGER_FULL_ACCESS_ENABLED",
		Message: msg,
		Details: details,
	}
}

// IsKnownReadOnlyTool reports whether toolName is a built-in side-effect-free read tool.
func IsKnownReadOnlyTool(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "read_file", "list_dir", "ls", "glob", "grep", "rg", "find", "search",
		"local_code_ro", "git_status", "git_diff", "git_log", "view_file",
		"stat", "file_info", "read_dir", "tree":
		return true
	default:
		return false
	}
}

// IsPlanArtifactTool reports whether toolName produces a plan artifact permitted in plan mode.
func IsPlanArtifactTool(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "artifact.upsert", "plan_artifact", "submit_plan":
		return true
	default:
		return false
	}
}

// IsShellExecTool reports whether toolName executes shell commands.
func IsShellExecTool(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "exec", "exec_start", "bash", "shell", "sh", "run_command", "terminal":
		return true
	default:
		return false
	}
}

// IsFileWriteTool reports whether toolName performs filesystem mutations.
func IsFileWriteTool(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "write_file", "edit_file", "apply_patch", "delete_file", "remove_file",
		"mkdir", "move_file", "rename_file", "chmod", "patch_file":
		return true
	default:
		return false
	}
}

// IsNetworkTool reports whether toolName performs outbound network requests.
func IsNetworkTool(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "web_fetch", "http_request", "fetch", "curl", "web_post", "network_request":
		return true
	default:
		return false
	}
}
