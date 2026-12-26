package react

import (
	"errors"
	"fmt"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// Canonical machine-readable error codes emitted in events.RunErrorPayload.Code.
const (
	ErrCodeTurnLimitReached  = "ERR_TURN_LIMIT_REACHED"
	ErrCodeToolLimitReached  = "ERR_TOOL_LIMIT_REACHED"
	ErrCodeLeaseLost         = "ERR_LEASE_LOST"
	ErrCodeQuotaExceeded     = "ERR_QUOTA_EXCEEDED"
	ErrCodeSessionLocked     = "ERR_SESSION_LOCKED"
	ErrCodeContextOverflow   = "ERR_CONTEXT_OVERFLOW"
	ErrCodeLoopCircuitOpen   = "ERR_LOOP_CIRCUIT_OPEN"
	ErrCodeApprovalRequired  = "ERR_APPROVAL_REQUIRED"
	ErrCodeRunCancelled      = "ERR_RUN_CANCELLED"
	ErrCodeProviderFailed    = "ERR_PROVIDER_FAILED"
	ErrCodeInvalidAskUser    = "ERR_INVALID_ASK_USER"
	ErrCodeHookDenied        = "ERR_HOOK_DENIED"
)

// Sentinel errors returned by pkg/react.
var (
	ErrTurnLimitReached = errors.New("react: turn or tool call limit reached")
	ErrLeaseLost        = spi.ErrLeaseLost
	ErrSessionLocked    = errors.New("react: session JSONL file is locked by another writer")
	ErrAskUserBounds    = errors.New("react: ask_user arguments violate question/option bounds")
	ErrApprovalRequired = errors.New("react: interactive approval required")
	ErrDAGNodeNotFound  = spi.ErrDAGNodeNotFound
	ErrDAGCorrupted     = errors.New("react: session DAG file is corrupted")
	ErrInvalidConfig    = errors.New("react: invalid engine or run configuration")
)

// StopReason classifies how a ReAct Run terminated.
type StopReason string

const (
	StopCompleted        StopReason = "completed"
	StopAskUser          StopReason = "ask_user"
	StopEarlyTool        StopReason = "early_stop_tool"
	StopRefusal          StopReason = "refusal"
	StopMaxTokens        StopReason = "max_tokens"
	StopTurnLimit        StopReason = "turn_limit_reached"
	StopLeaseLost        StopReason = "lease_lost"
	StopQuotaExceeded    StopReason = "quota_exceeded"
	StopLoopBreak        StopReason = "loop_circuit_open"
	StopApprovalRequired StopReason = "approval_required"
	StopCancelled        StopReason = "cancelled"
	StopError            StopReason = "error"
)

// TurnLimitError is the structured, resumable error returned when a run hits
// max_turns or max_tool_calls (FUN-109 §2.2).
type TurnLimitError struct {
	SessionID    string            `json:"session_id"`
	LeafEntryID  string            `json:"leaf_entry_id"`
	TurnsUsed    int               `json:"turns_used"`
	MaxTurns     int               `json:"max_turns"`
	ToolsUsed    int               `json:"tools_used"`
	MaxToolCalls int               `json:"max_tool_calls"`
	PendingTasks []events.TaskItem `json:"pending_tasks,omitempty"`
	Resumable    bool              `json:"resumable"`
	Reason       string            `json:"reason"`
}

func (e *TurnLimitError) Error() string {
	return fmt.Sprintf("%s (%s): session=%s leaf=%s turns=%d/%d tools=%d/%d resumable=%v",
		ErrTurnLimitReached.Error(), e.Reason, e.SessionID, e.LeafEntryID,
		e.TurnsUsed, e.MaxTurns, e.ToolsUsed, e.MaxToolCalls, e.Resumable)
}

// Unwrap allows matching via errors.Is(err, ErrTurnLimitReached).
func (e *TurnLimitError) Unwrap() error {
	return ErrTurnLimitReached
}

// LeaseLostError wraps ErrLeaseLost with session and leaf checkpoint context.
type LeaseLostError struct {
	SessionID   string
	RunID       string
	LeafEntryID string
	Cause       error
}

func (e *LeaseLostError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("react: lease lost (session=%s run=%s leaf=%s): %v", e.SessionID, e.RunID, e.LeafEntryID, e.Cause)
	}
	return fmt.Sprintf("react: lease lost (session=%s run=%s leaf=%s)", e.SessionID, e.RunID, e.LeafEntryID)
}

// Unwrap allows matching via errors.Is(err, ErrLeaseLost) and errors.Is(err, spi.ErrLeaseLost).
func (e *LeaseLostError) Unwrap() error {
	if e.Cause != nil && errors.Is(e.Cause, ErrLeaseLost) {
		return e.Cause
	}
	return ErrLeaseLost
}

// AskUserBoundsError describes an invalid ask_user / grill_user payload outside
// the 1..8 questions or 1..12 options-per-question limits.
type AskUserBoundsError struct {
	QuestionCount int
	QuestionIndex int
	OptionCount   int
	Detail        string
}

func (e *AskUserBoundsError) Error() string {
	return fmt.Sprintf("%s: %s", ErrAskUserBounds.Error(), e.Detail)
}

// Unwrap allows matching via errors.Is(err, ErrAskUserBounds).
func (e *AskUserBoundsError) Unwrap() error {
	return ErrAskUserBounds
}
