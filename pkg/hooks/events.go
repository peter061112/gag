package hooks

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Default guard limits aligned with FUN-128 §2.2, §2.3, §3.
const (
	DefaultHookTimeout         = 15 * time.Second
	DefaultMaxHookDepth        = 3
	DefaultMaxHookOutputBytes  = 24 * 1024 // 24 KiB (24576 B)
	DefaultMaxStopGuardRetries = 3
	DefaultKillGrace           = 150 * time.Millisecond
)

// Sentinel errors returned by pkg/hooks.
var (
	ErrHookMaxDepth        = errors.New("ERR_HOOK_MAX_DEPTH: hook recursion depth limit exceeded")
	ErrHookBlocked         = errors.New("hooks: action vetoed by lifecycle hook")
	ErrHookTimeout         = errors.New("hooks: hook execution timed out")
	ErrUntrustedProject    = errors.New("hooks: project-scoped hook blocked in untrusted workspace")
	ErrInterceptorPanicked = errors.New("hooks: in-process interceptor panicked")
	ErrSecurityBlocked     = errors.New("SECURITY_BLOCKED: hook or template security boundary violated")
	ErrBinaryFile          = errors.New("hooks: binary file reference rejected")
	ErrCommandNotFound     = errors.New("hooks: custom command not found")
)

// HookEvent identifies a canonical deterministic lifecycle hook event.
type HookEvent string

// Canonical lifecycle hook events (covering all 12 core loop events + extended FUN-128 events).
const (
	EventSessionStart       HookEvent = "SessionStart"
	EventSessionEnd         HookEvent = "SessionEnd"
	EventUserPromptSubmit   HookEvent = "UserPromptSubmit"
	EventBeforeModelCall    HookEvent = "BeforeModelCall"
	EventAfterModelCall     HookEvent = "AfterModelCall"
	EventPreToolUse         HookEvent = "PreToolUse"
	EventPostToolUse        HookEvent = "PostToolUse"
	EventPostToolUseFailure HookEvent = "PostToolUseFailure"
	EventPreCompact         HookEvent = "PreCompact"
	EventPostCompact        HookEvent = "PostCompact"
	EventSubagentStart      HookEvent = "SubagentStart"
	EventSubagentStop       HookEvent = "SubagentStop"
	EventPermissionRequest  HookEvent = "PermissionRequest"
	EventNotification       HookEvent = "Notification"
	EventStop               HookEvent = "Stop"
)

var canonicalEventList = [...]HookEvent{
	EventSessionStart,
	EventSessionEnd,
	EventUserPromptSubmit,
	EventBeforeModelCall,
	EventAfterModelCall,
	EventPreToolUse,
	EventPostToolUse,
	EventPostToolUseFailure,
	EventPreCompact,
	EventPostCompact,
	EventSubagentStart,
	EventStop,
}

var allEventList = [...]HookEvent{
	EventSessionStart,
	EventSessionEnd,
	EventUserPromptSubmit,
	EventBeforeModelCall,
	EventAfterModelCall,
	EventPreToolUse,
	EventPostToolUse,
	EventPostToolUseFailure,
	EventPreCompact,
	EventPostCompact,
	EventSubagentStart,
	EventSubagentStop,
	EventPermissionRequest,
	EventNotification,
	EventStop,
}

// CanonicalEvents returns the 12 core lifecycle hook events.
func CanonicalEvents() []HookEvent {
	out := make([]HookEvent, len(canonicalEventList))
	copy(out, canonicalEventList[:])
	return out
}

// AllEvents returns all supported lifecycle hook events including extended FUN-128 events.
func AllEvents() []HookEvent {
	out := make([]HookEvent, len(allEventList))
	copy(out, allEventList[:])
	return out
}

// NormalizeHookEvent canonicalizes event names, mapping legacy FUN-108 "session_before_compact"
// to EventPreCompact.
func NormalizeHookEvent(raw string) HookEvent {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "session_before_compact") {
		return EventPreCompact
	}
	return HookEvent(trimmed)
}

// Valid reports whether e is a recognized lifecycle hook event.
func (e HookEvent) Valid() bool {
	for _, known := range allEventList {
		if e == known {
			return true
		}
	}
	return false
}

// Decision represents the structured control verdict returned by a lifecycle hook.
type Decision string

const (
	DecisionAllow Decision = "allow"
	DecisionDeny  Decision = "deny"
	DecisionAsk   Decision = "ask"
)

// ErrorPolicy determines how non-zero (non-2) hook execution errors or timeouts are handled.
type ErrorPolicy string

const (
	ErrorPolicyFailClosed  ErrorPolicy = "fail_closed"
	ErrorPolicyObserveOnly ErrorPolicy = "observe_only"
)

// HookScope distinguishes user-level hooks (~/.config/gag/hooks.toml) from repo-level hooks (.gag/hooks.toml).
type HookScope string

const (
	ScopeUser    HookScope = "user"
	ScopeProject HookScope = "project"
)

// HookInput is the canonical JSON payload passed on stdin (shell) or POST body (webhook).
type HookInput struct {
	Event          HookEvent       `json:"event"`
	SessionID      string          `json:"session_id"`
	RunID          string          `json:"run_id,omitempty"`
	CWD            string          `json:"cwd,omitempty"`
	PermissionMode string          `json:"permission_mode,omitempty"`
	HookDepth      int             `json:"hook_depth"`
	Target         string          `json:"target,omitempty"`
	ToolName       string          `json:"tool_name,omitempty"`
	ToolInput      json.RawMessage `json:"tool_input,omitempty"`
	ToolOutput     string          `json:"tool_output,omitempty"`
	ErrorCode      string          `json:"error_code,omitempty"`
	CompactTrigger string          `json:"compact_trigger,omitempty"`
	StopReason     string          `json:"stop_reason,omitempty"`
	UserPrompt     string          `json:"user_prompt,omitempty"`
	L0NeutralOnly  bool            `json:"l0_neutral_only,omitempty"`
	Metadata       map[string]any  `json:"metadata,omitempty"`
}

// HookOutcome captures the merged deterministic outcome of evaluating one or more lifecycle hooks.
type HookOutcome struct {
	Decision          Decision        `json:"decision"`
	Reason            string          `json:"reason,omitempty"`
	UpdatedInput      json.RawMessage `json:"updated_input,omitempty"`
	AdditionalContext string          `json:"additional_context,omitempty"` // Strictly Zone 4 only
	Zone4Additions    []string        `json:"zone4_additions,omitempty"`    // Ordered Zone 4 injections
	Cancel            bool            `json:"cancel,omitempty"`             // For PreCompact
	Instructions      string          `json:"instructions,omitempty"`       // For PreCompact
	CustomSummary     string          `json:"custom_summary,omitempty"`     // For PreCompact
	GuardExhausted    bool            `json:"guard_exhausted,omitempty"`    // Stop hook retry cap hit
	ErrorCode         string          `json:"error_code,omitempty"`
	Carrier           string          `json:"carrier,omitempty"`
	DurationMS        int64           `json:"duration_ms,omitempty"`
}

// CustomHookDAGNode is the append-only FUN-109 JSONL DAG record written for each hook execution.
type CustomHookDAGNode struct {
	Type            string    `json:"type"` // always "custom_hook"
	Event           HookEvent `json:"event"`
	Carrier         string    `json:"carrier"`
	Matcher         string    `json:"matcher,omitempty"`
	Decision        Decision  `json:"decision"`
	DurationMS      int64     `json:"duration_ms"`
	Reason          string    `json:"reason,omitempty"`
	RedactedSummary string    `json:"redacted_summary,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
}

// HookMetrics registers the canonical FUN-128 Prometheus metric families.
type HookMetrics struct {
	ExecutedTotal        *telemetry.CounterVec
	DurationSeconds      *telemetry.HistogramVec
	PanicsRecoveredTotal *telemetry.CounterVec
}

// RegisterHookMetrics registers gag_hooks_* Prometheus metrics onto reg.
func RegisterHookMetrics(reg *telemetry.Registry) (*HookMetrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	hm := &HookMetrics{}
	var err error
	hm.ExecutedTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_hooks_executed_total",
		Help:   "Total lifecycle hooks executed by event, carrier, and decision.",
		Labels: []string{"event", "carrier", "decision"},
	})
	if err != nil {
		return nil, err
	}
	hm.DurationSeconds, err = reg.RegisterHistogramVec(telemetry.MetricOpts{
		Name:    "gag_hooks_duration_seconds",
		Help:    "Lifecycle hook execution latency in seconds by event and carrier.",
		Labels:  []string{"event", "carrier"},
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	if err != nil {
		return nil, err
	}
	hm.PanicsRecoveredTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name: "gag_hooks_panics_recovered_total",
		Help: "Total in-process hook interceptor panics recovered by panic isolation.",
	})
	if err != nil {
		return nil, err
	}
	return hm, nil
}

// TruncateAndRedactOutput redacts secrets first, then performs UTF-8 rune-safe head+tail
// truncation so output never exceeds maxBytes (default 24 KiB) and never splits multi-byte runes.
func TruncateAndRedactOutput(red *redactor.Redactor, s string, maxBytes int) string {
	if s == "" {
		return ""
	}
	if red == nil {
		red = redactor.New()
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxHookOutputBytes
	}
	redacted, _ := red.RedactString(s)
	if len(redacted) <= maxBytes {
		return redacted
	}
	const marker = "\n... [hook output truncated] ...\n"
	if maxBytes <= len(marker)+8 {
		return sliceUTF8Prefix(redacted, maxBytes)
	}
	rem := maxBytes - len(marker)
	headLen := (rem * 6) / 10
	tailLen := rem - headLen
	return sliceUTF8Prefix(redacted, headLen) + marker + sliceUTF8Suffix(redacted, tailLen)
}

func sliceUTF8Prefix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func sliceUTF8Suffix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}
