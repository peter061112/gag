package ha

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

// Stable error code constants exposed on HTTP / wire error envelopes.
const (
	ErrCodeLeaseLost              = "ERR_LEASE_LOST"
	ErrCodeRunInterrupted         = "ERR_RUN_INTERRUPTED"
	ErrCodeIdempotencyKeyConflict = "ERR_IDEMPOTENCY_KEY_CONFLICT"
	ErrCodeIdempotencyInProgress  = "ERR_IDEMPOTENCY_IN_PROGRESS"
	ErrCodeNotFound               = "ERR_NOT_FOUND"
	ErrCodeAdmissionRejected      = "ERR_ADMISSION_REJECTED"
)

// Sentinel errors returned by pkg/ha components.
var (
	ErrLeaseLost               = spi.ErrLeaseLost
	ErrAdmissionRejected       = errors.New("ha: admission rejected")
	ErrIdempotencyKeyConflict  = errors.New("ha: idempotency key payload conflict")
	ErrIdempotencyInProgress   = errors.New("ha: idempotency key request in progress")
	ErrBridgeClosed            = errors.New("ha: cluster stream bridge closed")
	ErrTransportDisconnected   = errors.New("ha: stream transport disconnected")
	ErrExternalEventInProgress = errors.New("ha: external event execution in progress")
	ErrCoordinatorUnsupported  = errors.New("ha: coordinator does not support lease reclamation")
)

// RejectionReason identifies which of the 4 atomic admission guards rejected AcquireLease.
type RejectionReason string

const (
	ReasonSessionActive       RejectionReason = "session_active"
	ReasonUserConcurrentLimit RejectionReason = "user_concurrent_limit"
	ReasonHourlyQuotaExceeded RejectionReason = "hourly_quota_exceeded"
	ReasonDailyQuotaExceeded  RejectionReason = "daily_quota_exceeded"
)

// AdmissionRejectedError is returned by RunCoordinator.AcquireLease when any of
// the 4 atomic admission checks fails (single-session mutex, user concurrent cap,
// rolling 1h quota, or rolling 24h quota). It maps cleanly to HTTP 429 Too Many Requests.
type AdmissionRejectedError struct {
	Reason     RejectionReason `json:"reason"`
	OwnerID    string          `json:"owner_id,omitempty"`
	SessionID  string          `json:"session_id,omitempty"`
	Limit      int             `json:"limit,omitempty"`
	Current    int             `json:"current,omitempty"`
	RetryAfter time.Duration   `json:"retry_after,omitempty"`
	Message    string          `json:"message"`
}

// Error implements error.
func (e *AdmissionRejectedError) Error() string {
	if e == nil {
		return ErrAdmissionRejected.Error()
	}
	if e.Message != "" {
		return fmt.Sprintf("ha: admission rejected (%s): %s", e.Reason, e.Message)
	}
	return fmt.Sprintf("ha: admission rejected (%s)", e.Reason)
}

// HTTPStatusCode returns HTTP 429 Too Many Requests for all admission/quota rejections.
func (e *AdmissionRejectedError) HTTPStatusCode() int {
	return http.StatusTooManyRequests
}

// Unwrap allows errors.Is matching against ErrAdmissionRejected as well as
// spi.ErrConflict (for ReasonSessionActive) or spi.ErrQuotaExceeded (for quota/concurrency caps).
func (e *AdmissionRejectedError) Unwrap() []error {
	if e == nil {
		return []error{ErrAdmissionRejected}
	}
	if e.Reason == ReasonSessionActive {
		return []error{ErrAdmissionRejected, spi.ErrConflict}
	}
	return []error{ErrAdmissionRejected, spi.ErrQuotaExceeded}
}

func newAdmissionRejectedError(reason RejectionReason, ownerID, sessionID string, limit, current int, retryAfter time.Duration, msg string) *AdmissionRejectedError {
	return &AdmissionRejectedError{
		Reason:     reason,
		OwnerID:    ownerID,
		SessionID:  sessionID,
		Limit:      limit,
		Current:    current,
		RetryAfter: retryAfter,
		Message:    msg,
	}
}
