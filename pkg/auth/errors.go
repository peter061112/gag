package auth

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// ExitCodeUsage is the deterministic exit code for missing --base-url or invalid invocation.
	ExitCodeUsage = 2
	// ExitCodeAuthFailed is the deterministic exit code for denied/expired/failed authentication.
	ExitCodeAuthFailed = 3
)

// Sentinel errors returned by pkg/auth.
var (
	ErrMissingBaseURL         = errors.New("auth: base_url is required (set --base-url, GAG_BASE_URL, or config base_url)")
	ErrInvalidVerificationURI = errors.New("auth: invalid device verification URI")
	ErrAccessDenied           = errors.New("auth: authorization denied by user")
	ErrExpiredToken           = errors.New("auth: device code expired")
	ErrRefreshFailed          = errors.New("auth: session refresh failed")
	ErrUnauthorized           = errors.New("auth: unauthorized")
	ErrInsecureStoreMode      = errors.New("auth: credential store permissions too permissive (must be 0600)")
	ErrSymlinkStore           = errors.New("auth: symlink credential store path is forbidden")
	ErrInvalidTLSConfig       = errors.New("auth: invalid TLS or CA configuration")
	ErrNoCredential           = errors.New("auth: no credential available for target origin")
)

// AuthError wraps an authentication failure with a deterministic CLI exit code
// and optional 4-layer upstream fault attribution.
type AuthError struct {
	ExitCode    int               `json:"exit_code"`
	Code        string            `json:"code"`
	Message     string            `json:"message"`
	Attribution *FaultAttribution `json:"attribution,omitempty"`
	Err         error             `json:"-"`
}

func (e *AuthError) Error() string {
	if e == nil {
		return ""
	}
	msg := e.Message
	if msg == "" && e.Err != nil {
		msg = e.Err.Error()
	}
	if msg == "" {
		msg = fmt.Sprintf("auth error (%s)", e.Code)
	}
	if e.Attribution != nil && e.Attribution.RemediationHint != "" && !strings.Contains(msg, e.Attribution.RemediationHint) {
		return msg + " — " + e.Attribution.RemediationHint
	}
	return msg
}

func (e *AuthError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ExitStatus returns the process exit code associated with this error.
func (e *AuthError) ExitStatus() int {
	if e == nil || e.ExitCode == 0 {
		return ExitCodeAuthFailed
	}
	return e.ExitCode
}
