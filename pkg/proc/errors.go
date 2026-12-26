package proc

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// CodeMaxProcessesReached is the canonical error code when max_concurrent is exceeded.
	CodeMaxProcessesReached = "ERR_PROC_CONCURRENCY_LIMIT"
)

// Sentinel errors returned by pkg/proc.
var (
	ErrMaxProcessesReached = errors.New(CodeMaxProcessesReached + ": concurrent process limit reached")
	ErrProcessNotFound     = errors.New("proc: process not found")
	ErrProcessNotRunning   = errors.New("proc: process is not running")
	ErrPIDReuseDetected    = errors.New("proc: PID reuse detected (ppid/pgid/starttime mismatch)")
	ErrSecurityBlocked     = errors.New("proc: security blocked")
	ErrInvalidArgument     = errors.New("proc: invalid argument")
)

// ConcurrencyLimitError wraps ErrMaxProcessesReached with a summary of currently
// active proc_ids so callers can cleanly terminate idle processes.
type ConcurrencyLimitError struct {
	Limit         int      `json:"limit"`
	ActiveProcIDs []string `json:"active_proc_ids"`
}

func (e *ConcurrencyLimitError) Error() string {
	return fmt.Sprintf("%s (limit=%d, active=[%s])",
		ErrMaxProcessesReached.Error(), e.Limit, strings.Join(e.ActiveProcIDs, ", "))
}

// Unwrap allows errors.Is(err, ErrMaxProcessesReached).
func (e *ConcurrencyLimitError) Unwrap() error {
	return ErrMaxProcessesReached
}
