package sandbox

import (
	"errors"
	"fmt"
	"strings"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// Canonical structured error codes for sandbox provisioning, network policy, and diff-back.
const (
	ErrCodeBackendUnavailable      = "ERR_SANDBOX_BACKEND_UNAVAILABLE"
	ErrCodeNotGitRepo              = "ERR_NOT_GIT_REPO"
	ErrCodeSymlinkEscape           = "ERR_SYMLINK_ESCAPE"
	ErrCodeMergeConflict           = "ERR_MERGE_CONFLICT"
	ErrCodeNetworkApprovalRequired = "ERR_NETWORK_HOST_APPROVAL_REQUIRED"
	ErrCodeProxyQuotaExceeded      = "ERR_PROXY_QUOTA_EXCEEDED"
)

// Sentinel errors returned by pkg/sandbox.
var (
	ErrHostNetworkApprovalRequired    = errors.New("sandbox: host network policy requires explicit configuration and approval")
	ErrInvalidNetworkPolicy           = errors.New("sandbox: invalid network policy")
	ErrBackendAlreadyRegistered       = errors.New("sandbox: backend already registered")
	ErrBinaryHunkSelectionUnsupported = errors.New("sandbox: binary files cannot be merged at hunk granularity")
	ErrProxyClosed                    = errors.New("sandbox: allowlist proxy is closed")
	ErrForbiddenMount                 = errors.New("sandbox: forbidden host mount requested")
	ErrInsecureContainerConfig        = errors.New("sandbox: insecure container configuration")
	ErrInsecurePodSpec                = errors.New("sandbox: insecure kubernetes pod spec")
)

// BackendUnavailableError is returned Fail-Closed when no requested or auto-probed
// isolation backend is available. The runtime must never fall back to bare host exec.
type BackendUnavailableError struct {
	Code        string            `json:"code"`
	Requested   string            `json:"requested"`
	Probes      []spi.ProbeResult `json:"probes,omitempty"`
	Suggestions []string          `json:"suggestions,omitempty"`
}

func (e *BackendUnavailableError) Error() string {
	if e == nil {
		return ErrCodeBackendUnavailable
	}
	code := e.Code
	if code == "" {
		code = ErrCodeBackendUnavailable
	}
	parts := make([]string, 0, len(e.Probes))
	for _, p := range e.Probes {
		reason := p.Reason
		if reason == "" {
			if p.Available {
				reason = "available"
			} else {
				reason = "unavailable"
			}
		}
		parts = append(parts, fmt.Sprintf("%s=%s", p.Backend, reason))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("%s (requested=%q): no isolation backend available", code, e.Requested)
	}
	return fmt.Sprintf("%s (requested=%q): %s", code, e.Requested, strings.Join(parts, ", "))
}

// Unwrap allows errors.Is(err, spi.ErrSandboxBackendUnavailable).
func (e *BackendUnavailableError) Unwrap() error {
	return spi.ErrSandboxBackendUnavailable
}

// MergeConflict describes one file or hunk conflict encountered during MergeSelect.
type MergeConflict struct {
	Path    string   `json:"path"`
	Reason  string   `json:"reason"`
	HunkIDs []string `json:"hunk_ids,omitempty"`
}

// MergeConflictError is returned Fail-Closed when selective merge detects parent drift,
// hunk mismatch, or a mid-write I/O error after rolling back all touched files.
type MergeConflictError struct {
	Code       string          `json:"code"`
	Conflicts  []MergeConflict `json:"conflicts,omitempty"`
	RolledBack bool            `json:"rolled_back"`
	Cause      error           `json:"-"`
}

func (e *MergeConflictError) Error() string {
	if e == nil {
		return ErrCodeMergeConflict
	}
	code := e.Code
	if code == "" {
		code = ErrCodeMergeConflict
	}
	parts := make([]string, 0, len(e.Conflicts))
	for _, c := range e.Conflicts {
		if len(c.HunkIDs) > 0 {
			parts = append(parts, fmt.Sprintf("%s (%s; hunks=%s)", c.Path, c.Reason, strings.Join(c.HunkIDs, ",")))
		} else {
			parts = append(parts, fmt.Sprintf("%s (%s)", c.Path, c.Reason))
		}
	}
	msg := fmt.Sprintf("%s (rolled_back=%v)", code, e.RolledBack)
	if len(parts) > 0 {
		msg += ": " + strings.Join(parts, "; ")
	}
	if e.Cause != nil {
		msg += ": " + e.Cause.Error()
	}
	return msg
}

// Unwrap supports errors.Is against both spi.ErrConflict and any underlying I/O cause.
func (e *MergeConflictError) Unwrap() []error {
	if e == nil {
		return nil
	}
	if e.Cause != nil {
		return []error{spi.ErrConflict, e.Cause}
	}
	return []error{spi.ErrConflict}
}

// HostNetworkApprovalError is returned when network_policy="host" is blocked by
// configuration or approval gate.
type HostNetworkApprovalError struct {
	Code            string                         `json:"code"`
	LeaseID         string                         `json:"lease_id,omitempty"`
	Reason          string                         `json:"reason"`
	ApprovalRequest *events.ApprovalRequestPayload `json:"approval_request,omitempty"`
}

func (e *HostNetworkApprovalError) Error() string {
	if e == nil {
		return ErrHostNetworkApprovalRequired.Error()
	}
	code := e.Code
	if code == "" {
		code = ErrCodeNetworkApprovalRequired
	}
	if e.Reason != "" {
		return fmt.Sprintf("%s: %s", code, e.Reason)
	}
	return code
}

// Unwrap supports errors.Is(err, ErrHostNetworkApprovalRequired).
func (e *HostNetworkApprovalError) Unwrap() error {
	return ErrHostNetworkApprovalRequired
}
