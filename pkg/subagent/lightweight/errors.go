package lightweight

import (
	"errors"
	"fmt"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

// Canonical structured error codes for lightweight subagent execution (FUN-113).
const (
	CodePermissionDenied       = "PERMISSION_DENIED"
	CodeWriteLeaseConflict     = "WRITE_LEASE_CONFLICT"
	CodeWriteLeaseReadConflict = "WRITE_LEASE_READ_CONFLICT"
	CodeSymlinkEscape          = "SYMLINK_ESCAPE"
	CodeMaxDepthExceeded       = "MAX_DEPTH_EXCEEDED"
	CodeBudgetExhausted        = "BUDGET_EXHAUSTED"
	CodeUnsupportedIsolation   = "UNSUPPORTED_ISOLATION"
)

// Sentinel errors exported by pkg/subagent/lightweight.
var (
	ErrPermissionDenied       = errors.New(CodePermissionDenied + ": tool execution denied for subagent")
	ErrWriteLeaseConflict     = errors.New(CodeWriteLeaseConflict + ": overlapping write lease already held")
	ErrWriteLeaseReadConflict = errors.New(CodeWriteLeaseReadConflict + ": path currently held by an active write lease")
	ErrSymlinkEscape          = errors.New(CodeSymlinkEscape + ": symlink escape or TOCTOU symlink replacement blocked")
	ErrMaxDepthExceeded       = errors.New(CodeMaxDepthExceeded + ": nested subagent max_depth exceeded")
	ErrBudgetExhausted        = errors.New(CodeBudgetExhausted + ": subagent execution budget exhausted")
	ErrUnsupportedIsolation   = errors.New(CodeUnsupportedIsolation + ": dispatcher handles lightweight/goroutine isolation only")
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

// Unwrap exposes underlying sentinel and spi errors for errors.Is / errors.As matching.
func (e *CodedError) Unwrap() []error {
	if e == nil {
		return nil
	}
	var out []error
	if e.Cause != nil {
		out = append(out, e.Cause)
	}
	switch e.Code {
	case CodePermissionDenied:
		out = append(out, ErrPermissionDenied)
	case CodeWriteLeaseConflict:
		out = append(out, ErrWriteLeaseConflict, spi.ErrConflict)
	case CodeWriteLeaseReadConflict:
		out = append(out, ErrWriteLeaseReadConflict, spi.ErrConflict)
	case CodeSymlinkEscape:
		out = append(out, ErrSymlinkEscape, spi.ErrSymlinkEscape)
	case CodeMaxDepthExceeded:
		out = append(out, ErrMaxDepthExceeded)
	case CodeBudgetExhausted:
		out = append(out, ErrBudgetExhausted, spi.ErrQuotaExceeded)
	case CodeUnsupportedIsolation:
		out = append(out, ErrUnsupportedIsolation, spi.ErrInvalidArgument)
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
	case errors.Is(err, ErrPermissionDenied):
		return CodePermissionDenied
	case errors.Is(err, ErrWriteLeaseConflict):
		return CodeWriteLeaseConflict
	case errors.Is(err, ErrWriteLeaseReadConflict):
		return CodeWriteLeaseReadConflict
	case errors.Is(err, ErrSymlinkEscape):
		return CodeSymlinkEscape
	case errors.Is(err, ErrMaxDepthExceeded):
		return CodeMaxDepthExceeded
	case errors.Is(err, ErrBudgetExhausted):
		return CodeBudgetExhausted
	case errors.Is(err, ErrUnsupportedIsolation):
		return CodeUnsupportedIsolation
	default:
		return ""
	}
}
