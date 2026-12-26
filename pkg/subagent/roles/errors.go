package roles

import (
	"errors"
	"fmt"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

// Canonical structured error codes for declarative roles, dormant lifecycle,
// mailbox, handoff, and shared team taskboard (FUN-136).
const (
	CodeRolePrivilegeEscalation = "ERR_ROLE_PRIVILEGE_ESCALATION"
	CodeRoleNotFound            = "ERR_ROLE_NOT_FOUND"
	CodeRoleInvalid             = "ERR_ROLE_INVALID"
	CodeMailboxScopeDenied      = "ERR_MAILBOX_SCOPE_DENIED"
	CodeMailboxFull             = "ERR_MAILBOX_FULL"
	CodeMailboxMessageTooLarge  = "ERR_MAILBOX_MESSAGE_TOO_LARGE"
	CodeHandoffSchemaInvalid    = "ERR_HANDOFF_SCHEMA_INVALID"
	CodeInvalidStateTransition  = "ERR_INVALID_STATE_TRANSITION"
	CodeTaskVersionConflict     = "ERR_TASK_VERSION_CONFLICT"
	CodeSubagentNotDormant      = "ERR_SUBAGENT_NOT_DORMANT"
	CodeSubagentClosed          = "ERR_SUBAGENT_CLOSED"
)

// Sentinel errors exported by pkg/subagent/roles.
var (
	ErrRolePrivilegeEscalation = errors.New(CodeRolePrivilegeEscalation + ": role attempts to escalate beyond parent privileges or budget")
	ErrRoleNotFound            = errors.New(CodeRoleNotFound + ": subagent role not found")
	ErrRoleInvalid             = errors.New(CodeRoleInvalid + ": invalid subagent role definition")
	ErrMailboxScopeDenied      = errors.New(CodeMailboxScopeDenied + ": cross-session or cross-team access denied")
	ErrMailboxFull             = errors.New(CodeMailboxFull + ": target subagent mailbox queue is full")
	ErrMailboxMessageTooLarge  = errors.New(CodeMailboxMessageTooLarge + ": mailbox message payload exceeds size limit")
	ErrHandoffSchemaInvalid    = errors.New(CodeHandoffSchemaInvalid + ": handoff payload failed target role handoff_schema validation")
	ErrInvalidStateTransition  = errors.New(CodeInvalidStateTransition + ": invalid lifecycle or task state transition")
	ErrTaskVersionConflict     = errors.New(CodeTaskVersionConflict + ": optimistic lock version mismatch")
	ErrSubagentNotDormant      = errors.New(CodeSubagentNotDormant + ": subagent is not in dormant state")
	ErrSubagentClosed          = errors.New(CodeSubagentClosed + ": subagent has reached terminal state")
)

// CodedError carries a stable machine-readable error code alongside an optional cause and details.
type CodedError struct {
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Cause   error             `json:"-"`
	Details map[string]string `json:"details,omitempty"`
}

// Error implements the error interface.
func (e *CodedError) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil && !strings.Contains(e.Message, e.Cause.Error()) {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap exposes underlying sentinel and spi errors for errors.Is matching.
func (e *CodedError) Unwrap() []error {
	if e == nil {
		return nil
	}
	var out []error
	if e.Cause != nil {
		out = append(out, e.Cause)
	}
	switch e.Code {
	case CodeRolePrivilegeEscalation:
		out = append(out, ErrRolePrivilegeEscalation)
	case CodeRoleNotFound:
		out = append(out, ErrRoleNotFound, spi.ErrNotFound)
	case CodeRoleInvalid:
		out = append(out, ErrRoleInvalid, spi.ErrInvalidArgument)
	case CodeMailboxScopeDenied:
		out = append(out, ErrMailboxScopeDenied)
	case CodeMailboxFull:
		out = append(out, ErrMailboxFull, spi.ErrQuotaExceeded)
	case CodeMailboxMessageTooLarge:
		out = append(out, ErrMailboxMessageTooLarge, spi.ErrInvalidArgument)
	case CodeHandoffSchemaInvalid:
		out = append(out, ErrHandoffSchemaInvalid, spi.ErrInvalidArgument)
	case CodeInvalidStateTransition:
		out = append(out, ErrInvalidStateTransition, spi.ErrConflict)
	case CodeTaskVersionConflict:
		out = append(out, ErrTaskVersionConflict, spi.ErrConflict)
	case CodeSubagentNotDormant:
		out = append(out, ErrSubagentNotDormant, spi.ErrConflict)
	case CodeSubagentClosed:
		out = append(out, ErrSubagentClosed, spi.ErrConflict)
	}
	return out
}

// ErrorCode extracts the machine-readable error code from err if present.
func ErrorCode(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	switch {
	case errors.Is(err, ErrRolePrivilegeEscalation):
		return CodeRolePrivilegeEscalation
	case errors.Is(err, ErrRoleNotFound):
		return CodeRoleNotFound
	case errors.Is(err, ErrRoleInvalid):
		return CodeRoleInvalid
	case errors.Is(err, ErrMailboxScopeDenied):
		return CodeMailboxScopeDenied
	case errors.Is(err, ErrMailboxFull):
		return CodeMailboxFull
	case errors.Is(err, ErrMailboxMessageTooLarge):
		return CodeMailboxMessageTooLarge
	case errors.Is(err, ErrHandoffSchemaInvalid):
		return CodeHandoffSchemaInvalid
	case errors.Is(err, ErrInvalidStateTransition):
		return CodeInvalidStateTransition
	case errors.Is(err, ErrTaskVersionConflict):
		return CodeTaskVersionConflict
	case errors.Is(err, ErrSubagentNotDormant):
		return CodeSubagentNotDormant
	case errors.Is(err, ErrSubagentClosed):
		return CodeSubagentClosed
	default:
		return ""
	}
}
