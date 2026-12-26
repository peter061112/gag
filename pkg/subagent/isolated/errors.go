package isolated

import (
	"errors"
	"fmt"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

// Canonical structured error codes for isolated subagent execution (FUN-114).
const (
	CodeIsolationBackendUnavailable = "ERR_ISOLATION_BACKEND_UNAVAILABLE"
	CodeSandboxPrereqUnavailable    = "ERR_SANDBOX_PREREQ_UNAVAILABLE"
	CodeSnapshotLimitReached        = "ERR_SNAPSHOT_LIMIT_REACHED"
	CodeDTFSQuotaExceeded           = "ERR_DTFS_QUOTA_EXCEEDED"
	CodeDTFSBusy                    = "ERR_DTFS_BUSY"
	CodeDTFSClaimDegraded           = "ERR_DTFS_CLAIM_DEGRADED"
	CodeDTFSExclusiveMount          = "ERR_DTFS_EXCLUSIVE_MOUNT"
	CodeDTFSContractInvalid         = "ERR_DTFS_CONTRACT_INVALID"
	CodeMergeConflict               = "ERR_MERGE_CONFLICT"
	CodeSparseCopyLimitExceeded     = "ERR_SPARSE_COPY_LIMIT_EXCEEDED"
	CodePIDReuseDetected            = "ERR_PID_REUSE_DETECTED"
	CodeSecretInEnv                 = "ERR_SECRET_IN_ENV"
	CodeFrameTooLarge               = "ERR_RPC_FRAME_TOO_LARGE"
	CodeWorkDirEscape               = "ERR_WORKDIR_ESCAPE"
)

// Sentinel errors exported by pkg/subagent/isolated.
var (
	ErrIsolationBackendUnavailable = errors.New(CodeIsolationBackendUnavailable + ": requested isolation backend unavailable")
	ErrSandboxPrereqUnavailable    = errors.New(CodeSandboxPrereqUnavailable + ": host lacks required OS isolation prerequisites")
	ErrSnapshotLimitReached        = errors.New(CodeSnapshotLimitReached + ": per-session DTFS snapshot limit reached")
	ErrDTFSQuotaOrSpace            = errors.New(CodeDTFSQuotaExceeded + ": DTFS quota or space exhausted")
	ErrDTFSBusy                    = errors.New(CodeDTFSBusy + ": DTFS service busy")
	ErrDTFSClaimDegraded           = errors.New(CodeDTFSClaimDegraded + ": DTFS claim degraded or epoch drifted")
	ErrDTFSExclusiveMount          = errors.New(CodeDTFSExclusiveMount + ": DTFS mount is exclusive")
	ErrDTFSContractInvalid         = errors.New(CodeDTFSContractInvalid + ": DTFS mount contract invalid")
	ErrSparseCopyLimitExceeded     = errors.New(CodeSparseCopyLimitExceeded + ": bounded sparse copy limit exceeded")
	ErrPIDReuseDetected            = errors.New(CodePIDReuseDetected + ": process identity mismatch indicating PID reuse")
	ErrSecretInEnv                 = errors.New(CodeSecretInEnv + ": forbidden credential or trace variable in worker environment")
	ErrFrameTooLarge               = errors.New(CodeFrameTooLarge + ": UDS JSON-RPC frame exceeds 8 MiB limit")
	ErrWorkDirEscape               = errors.New(CodeWorkDirEscape + ": worker WorkDir escapes isolated workspace")
	ErrInvalidLayout               = errors.New("isolated: sandbox or trash path violates external volume layout")
)

// CodedError carries a stable machine-readable error code alongside an optional cause.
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

// Unwrap exposes both the underlying sentinel/cause and canonical spi sentinel matches.
func (e *CodedError) Unwrap() []error {
	if e == nil {
		return nil
	}
	var out []error
	if e.Cause != nil {
		out = append(out, e.Cause)
	}
	switch e.Code {
	case CodeIsolationBackendUnavailable:
		out = append(out, ErrIsolationBackendUnavailable, spi.ErrSandboxBackendUnavailable)
	case CodeSandboxPrereqUnavailable:
		out = append(out, ErrSandboxPrereqUnavailable, spi.ErrSandboxBackendUnavailable)
	case CodeSnapshotLimitReached:
		out = append(out, ErrSnapshotLimitReached, spi.ErrQuotaExceeded)
	case CodeDTFSQuotaExceeded:
		out = append(out, ErrDTFSQuotaOrSpace, spi.ErrQuotaExceeded)
	case CodeDTFSBusy:
		out = append(out, ErrDTFSBusy)
	case CodeDTFSClaimDegraded:
		out = append(out, ErrDTFSClaimDegraded)
	case CodeDTFSExclusiveMount:
		out = append(out, ErrDTFSExclusiveMount)
	case CodeDTFSContractInvalid:
		out = append(out, ErrDTFSContractInvalid)
	case CodeSparseCopyLimitExceeded:
		out = append(out, ErrSparseCopyLimitExceeded, spi.ErrQuotaExceeded)
	case CodePIDReuseDetected:
		out = append(out, ErrPIDReuseDetected)
	case CodeSecretInEnv:
		out = append(out, ErrSecretInEnv)
	case CodeFrameTooLarge:
		out = append(out, ErrFrameTooLarge)
	case CodeWorkDirEscape:
		out = append(out, ErrWorkDirEscape, spi.ErrSymlinkEscape)
	}
	return out
}

// ErrorCode extracts the structured code from err if present.
func ErrorCode(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	var mce *MergeConflictError
	if errors.As(err, &mce) {
		return CodeMergeConflict
	}
	return ""
}

// MergeConflictError is returned fail-closed when parent workspace files drifted
// concurrently prior to merge_back. The isolated clone directory is preserved intact.
type MergeConflictError struct {
	ClonePath       string   `json:"clone_path"`
	BaseTreeHash    string   `json:"base_tree_hash"`
	CurrentTreeHash string   `json:"current_tree_hash"`
	Conflicts       []string `json:"conflicts"`
	Reason          string   `json:"reason,omitempty"`
}

// Error implements the error interface.
func (e *MergeConflictError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: parent workspace drifted (%d conflict(s): %s); clone preserved at %s",
		CodeMergeConflict, len(e.Conflicts), strings.Join(e.Conflicts, ", "), e.ClonePath)
}

// Unwrap allows callers to match MergeConflictError via spi.ErrConflict.
func (e *MergeConflictError) Unwrap() error {
	return spi.ErrConflict
}
