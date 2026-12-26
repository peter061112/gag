package isolated

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

// MergeStrategy governs how isolated subagent filesystem changes flow back to parentDir.
type MergeStrategy string

const (
	MergeStrategyDiscard   MergeStrategy = "discard"
	MergeStrategyPatchOnly MergeStrategy = "patch_only"
	MergeStrategyMergeBack MergeStrategy = "merge_back"
)

// MergeOptions configures atomic merge_back execution and testing hooks.
type MergeOptions struct {
	Strategy   MergeStrategy
	JournalDir string // optional; defaults to sibling temp dir on same volume as parent
	// CommitHook is an optional fault-injection hook called before applying each target path.
	CommitHook func(relPath string) error
	Audit      *AuditLogger
}

// MergeResult summarizes the outcome of ApplyMergeStrategy.
type MergeResult struct {
	Strategy       MergeStrategy      `json:"strategy"`
	Applied        bool               `json:"applied"`
	ClonePreserved bool               `json:"clone_preserved"`
	Diff           *spi.WorkspaceDiff `json:"diff"`
	ParentTreeHash string             `json:"parent_tree_hash"`
}

type rollbackEntry struct {
	RelPath       string `json:"rel_path"`
	Existed       bool   `json:"existed"`
	WasSymlink    bool   `json:"was_symlink,omitempty"`
	SymlinkTarget string `json:"symlink_target,omitempty"`
	Mode          uint32 `json:"mode,omitempty"`
	BackupPath    string `json:"backup_path,omitempty"`
}

type rollbackJournal struct {
	LeaseID      string          `json:"lease_id"`
	ParentDir    string          `json:"parent_dir"`
	BaseTreeHash string          `json:"base_tree_hash"`
	CreatedAt    time.Time       `json:"created_at"`
	Entries      []rollbackEntry `json:"entries"`
}

// ApplyMergeStrategy executes discard, patch_only, or atomic merge_back for ws.
// On merge_back conflict, returns *MergeConflictError fail-closed without mutating
// parentDir and preserves ws.ClonePath intact.
func ApplyMergeStrategy(ctx context.Context, ws *CoWWorkspace, cow *CoWManager, opts MergeOptions) (*MergeResult, error) {
	if ws == nil {
		return nil, fmt.Errorf("isolated: nil workspace")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	diff, err := ComputeWorkspaceDiff(ws.BaseSnapshot, ws.ClonePath, ws.BaseCommitSHA)
	if err != nil {
		return nil, err
	}

	strategy := opts.Strategy
	if strategy == "" {
		strategy = MergeStrategyPatchOnly
	}

	switch strategy {
	case MergeStrategyDiscard:
		if cow != nil {
			if _, terr := cow.Teardown(ctx, ws); terr != nil {
				return nil, terr
			}
		}
		opts.Audit.Record(ctx, "isolated.merge.discard", ws.SessionID, ws.LeaseID,
			fmt.Sprintf("files=%d head=%s", len(diff.Files), diff.HeadTreeHash), false)
		return &MergeResult{
			Strategy:       MergeStrategyDiscard,
			Applied:        false,
			ClonePreserved: false,
			Diff:           diff,
			ParentTreeHash: ws.BaseSnapshot.TreeHash,
		}, nil

	case MergeStrategyPatchOnly:
		opts.Audit.Record(ctx, "isolated.merge.patch_only", ws.SessionID, ws.LeaseID,
			fmt.Sprintf("files=%d head=%s", len(diff.Files), diff.HeadTreeHash), false)
		return &MergeResult{
			Strategy:       MergeStrategyPatchOnly,
			Applied:        false,
			ClonePreserved: true,
			Diff:           diff,
			ParentTreeHash: ws.BaseSnapshot.TreeHash,
		}, nil

	case MergeStrategyMergeBack:
		res, err := atomicMergeBack(ctx, ws, diff, opts)
		if err != nil {
			return nil, err
		}
		opts.Audit.Record(ctx, "isolated.merge.applied", ws.SessionID, ws.LeaseID,
			fmt.Sprintf("files=%d new_parent_hash=%s", len(diff.Files), res.ParentTreeHash), false)
		return res, nil

	default:
		return nil, fmt.Errorf("isolated: unsupported merge strategy %q", strategy)
	}
}

func atomicMergeBack(ctx context.Context, ws *CoWWorkspace, diff *spi.WorkspaceDiff, opts MergeOptions) (*MergeResult, error) {
	currentParent, err := CaptureTreeSnapshot(ws.ParentDir)
	if err != nil {
		return nil, fmt.Errorf("capture current parent snapshot: %w", err)
	}

	// Verify baseline coherence before touching parentDir.
	if currentParent.TreeHash != ws.BaseSnapshot.TreeHash {
		conflicts := detectParentConflicts(ws.BaseSnapshot, currentParent, diff)
		if len(conflicts) > 0 {
			opts.Audit.Record(ctx, "isolated.merge.conflict", ws.SessionID, ws.LeaseID,
				fmt.Sprintf("conflicts=%s clone=%s", strings.Join(conflicts, ","), ws.ClonePath), true)
			return nil, &MergeConflictError{
				ClonePath:       ws.ClonePath,
				BaseTreeHash:    ws.BaseSnapshot.TreeHash,
				CurrentTreeHash: currentParent.TreeHash,
				Conflicts:       conflicts,
				Reason:          "concurrent parent modification detected on affected paths",
			}
		}
	}

	if len(diff.Files) == 0 {
		return &MergeResult{
			Strategy:       MergeStrategyMergeBack,
			Applied:        true,
			ClonePreserved: true,
			Diff:           diff,
			ParentTreeHash: currentParent.TreeHash,
		}, nil
	}

	// Phase 0: Validate every affected relative path, symlink target, and ancestor directory
	// BEFORE staging or touching parentDir (fail closed with zero host modification).
	if err := validateMergeSafety(ws.ParentDir, ws.ClonePath, diff); err != nil {
		opts.Audit.Record(ctx, "isolated.merge.security_rejected", ws.SessionID, ws.LeaseID, err.Error(), true)
		return nil, err
	}

	// Create same-volume staging + rollback journal dir outside parentDir when possible.
	stageBase := opts.JournalDir
	if strings.TrimSpace(stageBase) == "" {
		stageBase = filepath.Join(filepath.Dir(ws.ParentDir), fmt.Sprintf(".gag-merge-%s-%d", sanitizePathToken(ws.LeaseID), time.Now().UnixNano()))
	}
	if err := os.MkdirAll(stageBase, 0o700); err != nil {
		// Fallback to os.TempDir if parent of parentDir isn't writable.
		stageBase = filepath.Join(os.TempDir(), fmt.Sprintf("gag-merge-%s-%d", sanitizePathToken(ws.LeaseID), time.Now().UnixNano()))
		if err := os.MkdirAll(stageBase, 0o700); err != nil {
			return nil, fmt.Errorf("create merge staging dir: %w", err)
		}
	}
	defer os.RemoveAll(stageBase)

	backupDir := filepath.Join(stageBase, "backup")
	stagedDir := filepath.Join(stageBase, "staged")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stagedDir, 0o700); err != nil {
		return nil, err
	}

	// Collect all affected target paths and record pre-commit backups in the rollback journal.
	affectedSet := make(map[string]struct{})
	for _, f := range diff.Files {
		affectedSet[f.Path] = struct{}{}
		if f.OldPath != "" {
			affectedSet[f.OldPath] = struct{}{}
		}
	}
	affectedPaths := make([]string, 0, len(affectedSet))
	for p := range affectedSet {
		affectedPaths = append(affectedPaths, p)
	}
	slices.Sort(affectedPaths)

	journal := rollbackJournal{
		LeaseID:      ws.LeaseID,
		ParentDir:    ws.ParentDir,
		BaseTreeHash: ws.BaseSnapshot.TreeHash,
		CreatedAt:    time.Now().UTC(),
		Entries:      make([]rollbackEntry, 0, len(affectedPaths)),
	}

	for idx, rel := range affectedPaths {
		target := filepath.Join(ws.ParentDir, filepath.FromSlash(rel))
		entry := rollbackEntry{RelPath: rel}
		info, lerr := os.Lstat(target)
		if lerr == nil {
			entry.Existed = true
			if info.Mode()&os.ModeSymlink != 0 {
				entry.WasSymlink = true
				linkTarget, rerr := os.Readlink(target)
				if rerr != nil {
					return nil, fmt.Errorf("readlink backup %s: %w", rel, rerr)
				}
				entry.SymlinkTarget = linkTarget
			} else if info.Mode().IsRegular() {
				entry.Mode = uint32(info.Mode().Perm())
				bPath := filepath.Join(backupDir, fmt.Sprintf("%05d.bak", idx))
				if err := copyRegularFile(target, bPath, info.Mode()); err != nil {
					return nil, fmt.Errorf("backup %s: %w", rel, err)
				}
				entry.BackupPath = bPath
			}
		} else if !os.IsNotExist(lerr) {
			return nil, fmt.Errorf("stat parent %s: %w", rel, lerr)
		}
		journal.Entries = append(journal.Entries, entry)
	}

	// Write & fsync rollback journal BEFORE mutating any parent workspace file.
	journalPath := filepath.Join(stageBase, "journal.json")
	if err := writeJSONAtomicSync(journalPath, journal, 0o600); err != nil {
		return nil, fmt.Errorf("write rollback journal: %w", err)
	}

	// Stage all added/modified/renamed files first.
	type stagedOp struct {
		relPath       string
		deleteOnly    bool
		isSymlink     bool
		symlinkTarget string
		stagedPath    string
	}
	ops := make([]stagedOp, 0, len(diff.Files)+len(diff.Renamed))

	for idx, f := range diff.Files {
		switch f.FileKind {
		case spi.DiffFileDeleted:
			ops = append(ops, stagedOp{relPath: f.Path, deleteOnly: true})
		case spi.DiffFileAdded, spi.DiffFileModified, spi.DiffFileRenamed:
			if f.FileKind == spi.DiffFileRenamed && f.OldPath != "" {
				ops = append(ops, stagedOp{relPath: f.OldPath, deleteOnly: true})
			}
			srcPath := filepath.Join(ws.ClonePath, filepath.FromSlash(f.Path))
			if err := verifyNoSymlinkAncestors(ws.ClonePath, f.Path); err != nil {
				return nil, err
			}
			info, err := os.Lstat(srcPath)
			if err != nil {
				return nil, fmt.Errorf("stat clone %s: %w", f.Path, err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				linkTarget, err := os.Readlink(srcPath)
				if err != nil {
					return nil, err
				}
				if err := validateMergeSymlinkTarget(f.Path, linkTarget); err != nil {
					return nil, err
				}
				ops = append(ops, stagedOp{
					relPath:       f.Path,
					isSymlink:     true,
					symlinkTarget: linkTarget,
				})
				continue
			}
			stPath := filepath.Join(stagedDir, fmt.Sprintf("%05d.stage", idx))
			if err := copyRegularFile(srcPath, stPath, info.Mode()); err != nil {
				return nil, fmt.Errorf("stage %s: %w", f.Path, err)
			}
			if sf, err := os.Open(stPath); err == nil {
				_ = sf.Sync()
				_ = sf.Close()
			}
			ops = append(ops, stagedOp{
				relPath:    f.Path,
				stagedPath: stPath,
			})
		}
	}

	// Execute commit phase; on ANY error, replay rollback journal completely!
	commitErr := func() error {
		for _, op := range ops {
			if err := ctx.Err(); err != nil {
				return err
			}
			if opts.CommitHook != nil {
				if err := opts.CommitHook(op.relPath); err != nil {
					return err
				}
			}
			if err := validateMergeRelPath(op.relPath); err != nil {
				return err
			}
			if err := verifyNoSymlinkAncestors(ws.ParentDir, op.relPath); err != nil {
				return err
			}
			target := filepath.Join(ws.ParentDir, filepath.FromSlash(op.relPath))
			if op.deleteOnly {
				if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
					return fmt.Errorf("delete %s: %w", op.relPath, err)
				}
				continue
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return fmt.Errorf("mkdir for %s: %w", op.relPath, err)
			}
			// Re-verify ancestor chain immediately after MkdirAll to prevent symlink races.
			if err := verifyNoSymlinkAncestors(ws.ParentDir, op.relPath); err != nil {
				return err
			}
			if op.isSymlink {
				if err := validateMergeSymlinkTarget(op.relPath, op.symlinkTarget); err != nil {
					return err
				}
				tmpLink := target + ".gag-link-tmp"
				_ = os.Remove(tmpLink)
				if err := os.Symlink(op.symlinkTarget, tmpLink); err != nil {
					return fmt.Errorf("stage symlink %s: %w", op.relPath, err)
				}
				if err := os.Rename(tmpLink, target); err != nil {
					_ = os.Remove(tmpLink)
					return fmt.Errorf("atomic rename symlink %s: %w", op.relPath, err)
				}
				continue
			}
			// Atomic rename staged file onto target; if cross-device fallback, stage next to target.
			if err := os.Rename(op.stagedPath, target); err != nil {
				localTmp := target + ".gag-stage-tmp"
				info, serr := os.Stat(op.stagedPath)
				if serr != nil {
					return fmt.Errorf("stat staged %s: %w", op.relPath, serr)
				}
				if cerr := copyRegularFile(op.stagedPath, localTmp, info.Mode()); cerr != nil {
					_ = os.Remove(localTmp)
					return fmt.Errorf("fallback stage %s: %w", op.relPath, cerr)
				}
				if rerr := os.Rename(localTmp, target); rerr != nil {
					_ = os.Remove(localTmp)
					return fmt.Errorf("atomic rename %s: %w", op.relPath, rerr)
				}
			}
		}
		return nil
	}()

	if commitErr != nil {
		rbErr := replayRollbackJournal(journal)
		if rbErr != nil {
			return nil, fmt.Errorf("merge commit failed (%v) and rollback failed (%v)", commitErr, rbErr)
		}
		return nil, fmt.Errorf("merge commit failed and rolled back cleanly: %w", commitErr)
	}

	afterSnap, err := CaptureTreeSnapshot(ws.ParentDir)
	if err != nil {
		return nil, fmt.Errorf("capture post-merge parent snapshot: %w", err)
	}
	return &MergeResult{
		Strategy:       MergeStrategyMergeBack,
		Applied:        true,
		ClonePreserved: true,
		Diff:           diff,
		ParentTreeHash: afterSnap.TreeHash,
	}, nil
}

func detectParentConflicts(baseSnap, currentParent *TreeSnapshot, diff *spi.WorkspaceDiff) []string {
	var conflicts []string
	seen := make(map[string]bool)
	checkPath := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		baseE, inBase := baseSnap.Entries[p]
		curE, inCur := currentParent.Entries[p]
		if inBase != inCur || (inBase && !baseE.Equal(curE)) {
			conflicts = append(conflicts, p)
		}
	}
	for _, f := range diff.Files {
		checkPath(f.Path)
		if f.OldPath != "" {
			checkPath(f.OldPath)
		}
	}
	slices.Sort(conflicts)
	return conflicts
}

func replayRollbackJournal(j rollbackJournal) error {
	var firstErr error
	for i := len(j.Entries) - 1; i >= 0; i-- {
		e := j.Entries[i]
		target := filepath.Join(j.ParentDir, filepath.FromSlash(e.RelPath))
		if !e.Existed {
			if err := os.Remove(target); err != nil && !os.IsNotExist(err) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil && firstErr == nil {
			firstErr = err
			continue
		}
		if e.WasSymlink {
			tmpLink := target + ".gag-rb-link"
			_ = os.Remove(tmpLink)
			if err := os.Symlink(e.SymlinkTarget, tmpLink); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if err := os.Rename(tmpLink, target); err != nil && firstErr == nil {
				firstErr = err
			}
			continue
		}
		if e.BackupPath != "" {
			tmpFile := target + ".gag-rb-tmp"
			if err := copyRegularFile(e.BackupPath, tmpFile, os.FileMode(e.Mode)); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if err := os.Rename(tmpFile, target); err != nil && firstErr == nil {
				_ = os.Remove(tmpFile)
				firstErr = err
			}
		}
	}
	return firstErr
}

func writeJSONAtomicSync(path string, v any, perm os.FileMode) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmp)
		}
	}()
	_, werr := f.Write(raw)
	cerr := f.Chmod(perm)
	serr := f.Sync()
	clErr := f.Close()
	if err := firstNonNil(werr, cerr, serr, clErr); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	committed = true
	return nil
}

func firstNonNil(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func sanitizePathToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "lease"
	}
	return b.String()
}

// validateMergeRelPath rejects empty, absolute, NUL-containing, backslash, traversal,
// or .git relative paths before any merge-back operation touches the host workspace.
func validateMergeRelPath(relPath string) error {
	if strings.TrimSpace(relPath) == "" {
		return fmt.Errorf("%w: empty merge path", spi.ErrSymlinkEscape)
	}
	if strings.ContainsRune(relPath, '\x00') || strings.ContainsRune(relPath, '\\') {
		return fmt.Errorf("%w: unsafe merge path %q", spi.ErrSymlinkEscape, relPath)
	}
	if strings.HasPrefix(relPath, "/") || filepath.IsAbs(relPath) {
		return fmt.Errorf("%w: absolute merge path %q forbidden", spi.ErrSymlinkEscape, relPath)
	}
	parts := strings.Split(relPath, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("%w: path traversal component in %q", spi.ErrSymlinkEscape, relPath)
		}
	}
	if parts[0] == ".git" {
		return fmt.Errorf("%w: .git merge path %q forbidden", spi.ErrSymlinkEscape, relPath)
	}
	return nil
}

// validateMergeSymlinkTarget ensures a symlink at relPath pointing to target stays strictly
// inside parentDir (blocking absolute targets, NUL/backslash, escaping .., and .git).
func validateMergeSymlinkTarget(relPath, target string) error {
	if err := validateMergeRelPath(relPath); err != nil {
		return err
	}
	if strings.TrimSpace(target) == "" || strings.ContainsRune(target, '\x00') || strings.ContainsRune(target, '\\') {
		return fmt.Errorf("%w: unsafe symlink target %q for %q", spi.ErrSymlinkEscape, target, relPath)
	}
	if filepath.IsAbs(target) || strings.HasPrefix(target, "/") {
		return fmt.Errorf("%w: absolute symlink target %q for %q forbidden", spi.ErrSymlinkEscape, target, relPath)
	}
	baseDir := filepath.Dir(filepath.FromSlash(relPath))
	resolved := filepath.ToSlash(filepath.Clean(filepath.Join(baseDir, filepath.FromSlash(target))))
	if resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
		return fmt.Errorf("%w: symlink %q -> %q escapes workspace", spi.ErrSymlinkEscape, relPath, target)
	}
	if resolved == ".git" || strings.HasPrefix(resolved, ".git/") {
		return fmt.Errorf("%w: symlink %q -> %q targets .git", spi.ErrSymlinkEscape, relPath, target)
	}
	return nil
}

// verifyNoSymlinkAncestors walks every ancestor directory component of relPath inside rootDir
// using os.Lstat and rejects any symlink component (preventing pre-existing or newly introduced
// directory symlink traversal escapes).
func verifyNoSymlinkAncestors(rootDir, relPath string) error {
	if err := validateMergeRelPath(relPath); err != nil {
		return err
	}
	parts := strings.Split(relPath, "/")
	cur := rootDir
	for i := 0; i < len(parts)-1; i++ {
		cur = filepath.Join(cur, parts[i])
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("lstat merge ancestor %q: %w", strings.Join(parts[:i+1], "/"), err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: ancestor %q in %q is a symlink", spi.ErrSymlinkEscape, strings.Join(parts[:i+1], "/"), rootDir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%w: ancestor %q is not a directory", spi.ErrSymlinkEscape, strings.Join(parts[:i+1], "/"))
		}
	}
	return nil
}

// validateMergeSafety verifies all diff paths, symlink targets, clone symlink reads,
// and parent/clone ancestor chains fail-closed before any host mutation occurs.
func validateMergeSafety(parentDir, clonePath string, diff *spi.WorkspaceDiff) error {
	stagedSymlinks := make(map[string]struct{})
	var allPaths []string

	for _, f := range diff.Files {
		if err := validateMergeRelPath(f.Path); err != nil {
			return err
		}
		allPaths = append(allPaths, f.Path)
		if err := verifyNoSymlinkAncestors(parentDir, f.Path); err != nil {
			return err
		}
		if f.OldPath != "" {
			if err := validateMergeRelPath(f.OldPath); err != nil {
				return err
			}
			allPaths = append(allPaths, f.OldPath)
			if err := verifyNoSymlinkAncestors(parentDir, f.OldPath); err != nil {
				return err
			}
		}
		if f.FileKind == spi.DiffFileDeleted {
			continue
		}
		if f.IsSymlink {
			if err := validateMergeSymlinkTarget(f.Path, f.SymlinkTarget); err != nil {
				return err
			}
			stagedSymlinks[f.Path] = struct{}{}
		}
		if clonePath != "" {
			if err := verifyNoSymlinkAncestors(clonePath, f.Path); err != nil {
				return err
			}
			srcPath := filepath.Join(clonePath, filepath.FromSlash(f.Path))
			info, err := os.Lstat(srcPath)
			if err != nil {
				return fmt.Errorf("stat clone %s: %w", f.Path, err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				linkTarget, rerr := os.Readlink(srcPath)
				if rerr != nil {
					return rerr
				}
				if err := validateMergeSymlinkTarget(f.Path, linkTarget); err != nil {
					return err
				}
				if f.IsSymlink && f.SymlinkTarget != "" && f.SymlinkTarget != linkTarget {
					return fmt.Errorf("%w: symlink target mismatch for %q", spi.ErrSymlinkEscape, f.Path)
				}
				stagedSymlinks[f.Path] = struct{}{}
			}
		}
	}

	// Reject any merge that introduces a symlink at a path that is an ancestor of another op.
	for _, p := range allPaths {
		parts := strings.Split(p, "/")
		for i := 1; i < len(parts); i++ {
			anc := strings.Join(parts[:i], "/")
			if _, isSym := stagedSymlinks[anc]; isSym {
				return fmt.Errorf("%w: merge introduces symlink ancestor %q for %q", spi.ErrSymlinkEscape, anc, p)
			}
		}
	}
	return nil
}
