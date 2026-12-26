package gag

import (
	"errors"
	"fmt"
	"strings"

	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/spi"
)

// Sentinel errors returned by pkg/gag operations.
var (
	ErrRuntimeClosed         = errors.New("gag: runtime is closed")
	ErrSessionClosed         = errors.New("gag: session is closed")
	ErrSessionNotFound       = fmt.Errorf("gag: session not found: %w", spi.ErrNotFound)
	ErrSessionArchived       = errors.New("gag: session is archived")
	ErrRunActive             = errors.New("gag: run already active for session")
	ErrRunNotFound           = fmt.Errorf("gag: run not found: %w", spi.ErrNotFound)
	ErrApprovalNotFound      = fmt.Errorf("gag: approval request not found: %w", policy.ErrApprovalNotFound)
	ErrAskUserNotFound       = errors.New("gag: ask_user request not found")
	ErrSubagentNotFound      = errors.New("gag: subagent not found")
	ErrDAGNodeNotFound       = fmt.Errorf("gag: dag node not found: %w", spi.ErrDAGNodeNotFound)
	ErrInvalidDAGNode        = errors.New("gag: dag node cannot be edited")
	ErrInvalidTitle          = errors.New("gag: invalid session title")
	ErrInvalidCustomEvent    = errors.New("gag: invalid custom event type")
	ErrInvalidArgument       = fmt.Errorf("gag: invalid argument: %w", spi.ErrInvalidArgument)
	ErrSnapshotPersistFailed = errors.New("gag: failed to persist run snapshot")
	ErrReadOnlyContext       = fmt.Errorf("gag: operation blocked in read-only context: %w", spi.ErrReadOnlyAccount)
	ErrProviderRequired      = errors.New("gag: llm provider is required")
	ErrLeaseLost             = spi.ErrLeaseLost
)

// SchemaViolation describes a single structured validation failure produced by RunTyped[T].
type SchemaViolation struct {
	Path    string `json:"path"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

// ErrSchemaValidationFailed is returned by RunTyped[T] and SessionRunTyped[T] when
// structured output validation fails after exhausting all configured self-repair retries.
type ErrSchemaValidationFailed struct {
	Attempts   int               `json:"attempts"`
	RawOutput  string            `json:"raw_output"`
	Violations []SchemaViolation `json:"violations"`
	Cause      error             `json:"-"`
}

// Error formats a concise diagnostic summary without exposing unredacted secrets.
func (e *ErrSchemaValidationFailed) Error() string {
	if e == nil {
		return "gag: schema validation failed"
	}
	parts := make([]string, 0, len(e.Violations))
	for _, v := range e.Violations {
		if v.Path != "" {
			parts = append(parts, fmt.Sprintf("%s (%s): %s", v.Path, v.Rule, v.Message))
		} else {
			parts = append(parts, fmt.Sprintf("%s: %s", v.Rule, v.Message))
		}
	}
	if len(parts) == 0 && e.Cause != nil {
		return fmt.Sprintf("gag: schema validation failed after %d attempt(s): %v", e.Attempts, e.Cause)
	}
	return fmt.Sprintf("gag: schema validation failed after %d attempt(s): %s", e.Attempts, strings.Join(parts, "; "))
}

// Unwrap returns the underlying cause error if present.
func (e *ErrSchemaValidationFailed) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}
