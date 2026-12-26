package checkpoint

import (
	"errors"
	"fmt"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

const (
	CodeCheckpointFSReadOnly = "CHECKPOINT_FS_READONLY"
	CodeExternalEditDrift    = "EXTERNAL_EDIT_DRIFT"
)

// Sentinel errors for pkg/checkpoint.
var (
	ErrExternalEditDrift  = errors.New(CodeExternalEditDrift + ": external manual edits detected since last checkpoint")
	ErrReadOnlyFS         = errors.New(CodeCheckpointFSReadOnly + ": workspace is read-only or virtual fs.FS")
	ErrCheckpointNotFound = errors.New("checkpoint: not found")
	ErrNothingToUndo      = errors.New("checkpoint: nothing to undo")
	ErrNothingToRedo      = errors.New("checkpoint: nothing to redo")
	ErrWorktreeDirty      = errors.New("checkpoint: worktree has uncommitted changes or unmerged commits")
	ErrWorktreeNotFound   = errors.New("checkpoint: worktree not found")
	ErrInvalidArgument    = errors.New("checkpoint: invalid argument")
	ErrNotGitRepo         = spi.ErrNotGitRepo
	ErrSymlinkEscape      = spi.ErrSymlinkEscape
)

// DriftConflict describes a single file that drifted outside agent control.
type DriftConflict struct {
	Path        string `json:"path"`
	Reason      string `json:"reason"` // "modified", "deleted", "created"
	DiffSummary string `json:"diff_summary,omitempty"`
}

// ExternalEditDriftError wraps ErrExternalEditDrift with the complete list of
// conflicted files and redacted diff summaries.
type ExternalEditDriftError struct {
	Conflicts []DriftConflict `json:"conflicts"`
}

func (e *ExternalEditDriftError) Error() string {
	paths := make([]string, len(e.Conflicts))
	for i, c := range e.Conflicts {
		paths[i] = c.Path + " (" + c.Reason + ")"
	}
	return fmt.Sprintf("%s: [%s]", ErrExternalEditDrift.Error(), strings.Join(paths, ", "))
}

// Unwrap lets errors.Is(err, ErrExternalEditDrift) match.
func (e *ExternalEditDriftError) Unwrap() error {
	return ErrExternalEditDrift
}
