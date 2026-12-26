package workspace

import (
	"errors"
	"fmt"
)

// Machine-readable error codes returned by workspace tools.
const (
	CodeSecurityBlocked        = "SECURITY_BLOCKED"
	CodeFileModifiedExternally = "FILE_MODIFIED_EXTERNALLY"
	CodeBinaryFileSkipped      = "BINARY_FILE_SKIPPED"
	CodeWorkspaceReadOnly      = "WORKSPACE_READ_ONLY"
	CodeNotFound               = "NOT_FOUND"
	CodeInvalidArgument        = "INVALID_ARGUMENT"
	CodeEditNotUnique          = "EDIT_NOT_UNIQUE"
	CodeEditNotFound           = "EDIT_NOT_FOUND"
	CodePatchConflict          = "PATCH_CONFLICT"
	CodeLSPDisabled            = "LSP_DISABLED"
)

// Sentinel errors for errors.Is checks across callers and middleware.
var (
	ErrSecurityBlocked        = errors.New(CodeSecurityBlocked)
	ErrFileModifiedExternally = errors.New(CodeFileModifiedExternally)
	ErrBinaryFileSkipped      = errors.New(CodeBinaryFileSkipped)
	ErrWorkspaceReadOnly      = errors.New(CodeWorkspaceReadOnly)
	ErrNotFound               = errors.New(CodeNotFound)
	ErrInvalidArgument        = errors.New(CodeInvalidArgument)
	ErrEditNotUnique          = errors.New(CodeEditNotUnique)
	ErrEditNotFound           = errors.New(CodeEditNotFound)
	ErrPatchConflict          = errors.New(CodePatchConflict)
	ErrLSPDisabled            = errors.New(CodeLSPDisabled)
)

// Error is a structured workspace tool error carrying a canonical error code,
// optional security block reason, human-readable message, and wrapped sentinel.
type Error struct {
	Code    string `json:"code"`
	Reason  string `json:"reason,omitempty"`
	Path    string `json:"path,omitempty"`
	Message string `json:"message"`
	Sentinel error `json:"-"`
	Cause    error `json:"-"`
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Path != "" {
		return fmt.Sprintf("%s (%s): %s", e.Code, e.Path, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Unwrap allows errors.Is to match both the sentinel and underlying cause.
func (e *Error) Unwrap() []error {
	if e == nil {
		return nil
	}
	var errs []error
	if e.Sentinel != nil {
		errs = append(errs, e.Sentinel)
	}
	if e.Cause != nil {
		errs = append(errs, e.Cause)
	}
	return errs
}

func securityBlockedErr(reason, path, msg string, cause error) error {
	return &Error{
		Code:     CodeSecurityBlocked,
		Reason:   reason,
		Path:     path,
		Message:  msg,
		Sentinel: ErrSecurityBlocked,
		Cause:    cause,
	}
}

func newCodeErr(code string, sentinel error, path, msg string, cause error) error {
	return &Error{
		Code:     code,
		Path:     path,
		Message:  msg,
		Sentinel: sentinel,
		Cause:    cause,
	}
}
