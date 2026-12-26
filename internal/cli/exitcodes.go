package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/peter061112/gag/internal/upgrade"
	"github.com/peter061112/gag/pkg/auth"
	"github.com/peter061112/gag/pkg/channel"
	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/governance/loopguard"
	"github.com/peter061112/gag/pkg/governance/quota"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/spi"
)

// Deterministic CLI exit codes aligned across CLI, CI, batch, governance, and upgrade flows.
const (
	ExitCodeOK           = 0
	ExitCodeError        = 1
	ExitCodeUsage        = 2
	ExitCodeAuth         = 3
	ExitCodeCancelled    = 4
	ExitCodeLimit        = 5
	ExitCodeBatchPartial = 6
)

// ExitError attaches an explicit deterministic CLI exit code to an error.
type ExitError struct {
	Code   int
	Err    error
	Silent bool
}

// Error implements error.
func (e *ExitError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

// Unwrap returns the underlying cause.
func (e *ExitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ExitStatus returns the explicit exit code (defaulting to ExitCodeError).
func (e *ExitError) ExitStatus() int {
	if e == nil {
		return ExitCodeOK
	}
	if e.Code == 0 && e.Err != nil {
		return ExitCodeError
	}
	return e.Code
}

func usageError(format string, args ...any) error {
	return &ExitError{
		Code: ExitCodeUsage,
		Err:  fmt.Errorf(format, args...),
	}
}

func exitWithCode(code int, err error) error {
	if code == ExitCodeOK && err == nil {
		return nil
	}
	return &ExitError{Code: code, Err: err}
}

func silentExit(code int, err error) error {
	return &ExitError{Code: code, Err: err, Silent: true}
}

// ClassifyExitCode maps any runtime, config, auth, governance, cancellation,
// upgrade, or batch error to its canonical deterministic CLI exit code.
func ClassifyExitCode(err error) int {
	if err == nil {
		return ExitCodeOK
	}

	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitStatus()
	}

	// Code 2: usage, strict-config, plaintext secret rejection, managed upgrade, invalid matrix/options.
	var strictErr *config.StrictConfigError
	if errors.As(err, &strictErr) {
		return strictErr.Code()
	}
	if errors.Is(err, config.ErrPlaintextSecret) ||
		errors.Is(err, config.ErrInvalidSecretRef) ||
		errors.Is(err, config.ErrInsecureFileMode) {
		return ExitCodeUsage
	}
	var managedErr *upgrade.ManagedPathError
	if errors.As(err, &managedErr) {
		return upgrade.ExitCodeForError(err)
	}
	if errors.Is(err, upgrade.ErrInvalidOptions) {
		return ExitCodeUsage
	}
	if errors.Is(err, auth.ErrMissingBaseURL) || errors.Is(err, auth.ErrInvalidTLSConfig) {
		return ExitCodeUsage
	}
	if errors.Is(err, channel.ErrInvalidMatrix) {
		return ExitCodeUsage
	}

	// Code 3: authentication / authorization failures.
	var authErr *auth.AuthError
	if errors.As(err, &authErr) {
		return authErr.ExitStatus()
	}
	if errors.Is(err, auth.ErrUnauthorized) ||
		errors.Is(err, auth.ErrNoCredential) ||
		errors.Is(err, auth.ErrAccessDenied) ||
		errors.Is(err, auth.ErrExpiredToken) ||
		errors.Is(err, auth.ErrRefreshFailed) {
		return ExitCodeAuth
	}
	var upErr *llm.UpstreamError
	if errors.As(err, &upErr) {
		if upErr.StatusCode == http.StatusUnauthorized || upErr.StatusCode == http.StatusForbidden {
			return ExitCodeAuth
		}
		return ExitCodeCancelled
	}

	// Code 5: quota, budget, doom-loop circuit breaker, turn/tool limits, timeout.
	var quotaErr *quota.QuotaExceededError
	if errors.As(err, &quotaErr) {
		if quotaErr.CLIExitCode > 0 {
			return quotaErr.CLIExitCode
		}
		return ExitCodeLimit
	}
	if errors.Is(err, spi.ErrQuotaExceeded) {
		return ExitCodeLimit
	}
	var loopErr *loopguard.CircuitOpenError
	if errors.As(err, &loopErr) {
		if loopErr.CLIExitCode > 0 {
			return loopErr.CLIExitCode
		}
		return ExitCodeLimit
	}
	if errors.Is(err, loopguard.ErrLoopCircuitOpen) {
		return ExitCodeLimit
	}
	var turnErr *react.TurnLimitError
	if errors.As(err, &turnErr) || errors.Is(err, react.ErrTurnLimitReached) {
		return ExitCodeLimit
	}
	if errors.Is(err, channel.ErrBudgetExceeded) {
		return ExitCodeLimit
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ExitCodeLimit
	}

	// Code 4: cancellation / interruption / schema retries exhausted / non-interactive abort.
	if errors.Is(err, context.Canceled) {
		return ExitCodeCancelled
	}
	if _, isSchemaErr := gag.IsSchemaValidationError(err); isSchemaErr {
		return ExitCodeCancelled
	}
	if errors.Is(err, channel.ErrNonInteractiveAbort) || errors.Is(err, channel.ErrApprovalDenied) {
		return ExitCodeCancelled
	}

	return ExitCodeError
}
