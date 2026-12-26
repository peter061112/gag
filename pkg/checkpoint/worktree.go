package checkpoint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var safeWorktreeNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// WorktreeInfo stores persisted lease metadata for a managed Git worktree session.
type WorktreeInfo struct {
	Name       string    `json:"name"`
	Branch     string    `json:"branch"`
	BaseRef    string    `json:"base_ref"`
	BaseCommit string    `json:"base_commit,omitempty"`
	Path       string    `json:"path"`
	SessionID  string    `json:"session_id,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// WorktreeStatus augments WorktreeInfo with live dirty/ahead/merged/disk checks.
type WorktreeStatus struct {
	WorktreeInfo
	Dirty      bool  `json:"dirty"`
	AheadCount int   `json:"ahead_count"`
	Merged     bool  `json:"merged"`
	DiskBytes  int64 `json:"disk_bytes"`
}

// WorktreeCreateOptions configures `g --worktree` / `-w <name> --base <ref>`.
type WorktreeCreateOptions struct {
	Name      string
	BaseRef   string
	SessionID string
}

// WorktreeFinishAction selects teardown behavior when a worktree has changes.
type WorktreeFinishAction string

const (
	WorktreeActionAuto                WorktreeFinishAction = "auto"
	WorktreeActionKeep                WorktreeFinishAction = "keep"
	WorktreeActionExportPatchAndClean WorktreeFinishAction = "export_patch_and_clean"
	WorktreeActionKeepBranchRemoveDir WorktreeFinishAction = "keep_branch_remove_dir"
)

// WorktreeFinishOptions configures session exit handling for a worktree.
type WorktreeFinishOptions struct {
	Action    WorktreeFinishAction
	PatchPath string
}

// WorktreeFinishResult summarizes session teardown disposition.
type WorktreeFinishResult struct {
	Name        string `json:"name"`
	Branch      string `json:"branch"`
	Path        string `json:"path"`
	Dirty       bool   `json:"dirty"`
	AheadCount  int    `json:"ahead_count"`
	AutoCleaned bool   `json:"auto_cleaned"`
	Preserved   bool   `json:"preserved"`
	BranchKept  bool   `json:"branch_kept"`
	PatchPath   string `json:"patch_path,omitempty"`
	Guidance    string `json:"guidance,omitempty"`
}

// WorktreeCleanOptions configures `g worktree clean [--merged | --all | <name>] [--force]`.
type WorktreeCleanOptions struct {
	Name       string
	MergedOnly bool
	All        bool
	Force      bool
}

// WorktreeCleanResult summarizes cleaned and skipped worktrees.
type WorktreeCleanResult struct {
	Removed []string `json:"removed,omitempty"`
	Skipped []string `json:"skipped,omitempty"`
}

// WorktreeManager manages top-level isolated Git worktree sessions (`g --worktree`).
type WorktreeManager struct {
	mu       sync.Mutex
	repoDir  string
	baseDir  string
	metaDir  string
	clock    func() time.Time
}

// NewWorktreeManager creates a WorktreeManager anchored to repoDir and storing
// worktree directories and lease metadata beneath worktreeRoot.
func NewWorktreeManager(repoDir, worktreeRoot string) (*WorktreeManager, error) {
	if strings.TrimSpace(repoDir) == "" || strings.TrimSpace(worktreeRoot) == "" {
		return nil, fmt.Errorf("%w: repoDir and worktreeRoot are required", ErrInvalidArgument)
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, err
	}
	topOut, err := runGit(context.Background(), absRepo, nil, "rev-parse", "--show-toplevel")
	if err != nil {
		return nil, ErrNotGitRepo
	}
	repoTop := strings.TrimSpace(string(topOut))
	if resolved, err := filepath.EvalSymlinks(repoTop); err == nil {
		repoTop = resolved
	}

	absRoot, err := filepath.Abs(worktreeRoot)
	if err != nil {
		return nil, err
	}
	fp := sha256.Sum256([]byte(repoTop))
	baseDir := filepath.Join(absRoot, hex.EncodeToString(fp[:6]))
	metaDir := filepath.Join(baseDir, ".meta")
	if err := os.MkdirAll(metaDir, 0o700); err != nil {
		return nil, err
	}
	return &WorktreeManager{
		repoDir: repoTop,
		baseDir: baseDir,
		metaDir: metaDir,
		clock:   func() time.Time { return time.Now().UTC() },
	}, nil
}

// Create provisions an isolated `git worktree add -b gag/<name> <dir> <base>` session.
func (w *WorktreeManager) Create(ctx context.Context, opts WorktreeCreateOptions) (*WorktreeInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = "wt-" + randomHex(4)
	}
	if !safeWorktreeNameRE.MatchString(name) {
		return nil, fmt.Errorf("%w: invalid worktree name %q", ErrInvalidArgument, name)
	}
	baseRef := strings.TrimSpace(opts.BaseRef)
	if baseRef == "" {
		baseRef = "HEAD"
	}
	baseOut, err := runGit(ctx, w.repoDir, nil, "rev-parse", "--verify", baseRef+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("checkpoint: resolve base ref %q: %w", baseRef, err)
	}
	baseCommit := strings.TrimSpace(string(baseOut))
	branch := "gag/" + name
	wtPath := filepath.Join(w.baseDir, name)

	if _, err := runGit(ctx, w.repoDir, nil, "worktree", "add", "-b", branch, wtPath, baseCommit); err != nil {
		return nil, fmt.Errorf("checkpoint: create worktree %s: %w", name, err)
	}

	info := WorktreeInfo{
		Name:       name,
		Branch:     branch,
		BaseRef:    baseRef,
		BaseCommit: baseCommit,
		Path:       wtPath,
		SessionID:  opts.SessionID,
		CreatedAt:  w.clock(),
	}
	if err := w.saveMeta(info); err != nil {
		return nil, err
	}
	return &info, nil
}

// List inspects all managed worktrees for this repository.
func (w *WorktreeManager) List(ctx context.Context) ([]WorktreeStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	infos, err := w.loadAllMeta()
	if err != nil {
		return nil, err
	}
	out := make([]WorktreeStatus, 0, len(infos))
	for _, info := range infos {
		st := w.inspectWorktree(ctx, info)
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b WorktreeStatus) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// ExportPatch writes a standard unified `.patch` file containing all committed and
// uncommitted changes in worktree `name` relative to its BaseRef.
func (w *WorktreeManager) ExportPatch(ctx context.Context, name, destPath string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	info, err := w.loadMeta(name)
	if err != nil {
		return "", err
	}
	return w.exportPatchLocked(ctx, info, destPath)
}

func (w *WorktreeManager) exportPatchLocked(ctx context.Context, info WorktreeInfo, destPath string) (string, error) {
	// Capture committed + staged + unstaged + untracked changes without polluting worktree index.
	tmpIdx := filepath.Join(w.metaDir, "patch-idx-"+randomHex(6))
	defer os.Remove(tmpIdx)
	env := []string{"GIT_INDEX_FILE=" + tmpIdx}
	if _, err := runGit(ctx, info.Path, env, "add", "-A"); err != nil {
		return "", err
	}
	base := info.BaseCommit
	if base == "" {
		base = info.BaseRef
	}
	diffOut, err := runGit(ctx, info.Path, env, "diff", "--cached", base)
	if err != nil {
		return "", err
	}
	if destPath == "" {
		destPath = filepath.Join(w.baseDir, info.Name+".patch")
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return "", err
	}
	if err := atomicWriteOSFile(destPath, diffOut, 0o600); err != nil {
		return "", err
	}
	return destPath, nil
}

// FinishSession executes smart teardown on session exit: clean worktrees with 0 new
// commits are automatically removed; dirty or ahead worktrees are protected unless
// explicitly exported or switched to keep-branch mode.
func (w *WorktreeManager) FinishSession(ctx context.Context, name string, opts WorktreeFinishOptions) (*WorktreeFinishResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	info, err := w.loadMeta(name)
	if err != nil {
		return nil, err
	}
	st := w.inspectWorktree(ctx, info)
	res := &WorktreeFinishResult{
		Name:       info.Name,
		Branch:     info.Branch,
		Path:       info.Path,
		Dirty:      st.Dirty,
		AheadCount: st.AheadCount,
	}

	// Clean and no new commits -> automatic cleanup!
	if !st.Dirty && st.AheadCount == 0 {
		if err := w.removeWorktreeLocked(ctx, info, false, true); err != nil {
			return nil, err
		}
		res.AutoCleaned = true
		return res, nil
	}

	action := opts.Action
	if action == "" {
		action = WorktreeActionAuto
	}
	switch action {
	case WorktreeActionAuto, WorktreeActionKeep:
		res.Preserved = true
		res.BranchKept = true
		res.Guidance = fmt.Sprintf("Worktree %q has uncommitted/unmerged changes; preserved at %s (branch %s).", info.Name, info.Path, info.Branch)
		return res, nil
	case WorktreeActionExportPatchAndClean:
		patchPath, err := w.exportPatchLocked(ctx, info, opts.PatchPath)
		if err != nil {
			return nil, err
		}
		if err := w.removeWorktreeLocked(ctx, info, true, true); err != nil {
			return nil, err
		}
		res.PatchPath = patchPath
		return res, nil
	case WorktreeActionKeepBranchRemoveDir:
		if err := w.removeWorktreeLocked(ctx, info, true, false); err != nil {
			return nil, err
		}
		res.BranchKept = true
		return res, nil
	default:
		return nil, fmt.Errorf("%w: unknown finish action %q", ErrInvalidArgument, action)
	}
}

// Clean implements `g worktree clean [--merged | --all | <name>] [--force]`.
func (w *WorktreeManager) Clean(ctx context.Context, opts WorktreeCleanOptions) (*WorktreeCleanResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	var targets []WorktreeInfo
	if opts.Name != "" {
		info, err := w.loadMeta(opts.Name)
		if err != nil {
			return nil, err
		}
		targets = []WorktreeInfo{info}
	} else {
		all, err := w.loadAllMeta()
		if err != nil {
			return nil, err
		}
		targets = all
	}

	res := &WorktreeCleanResult{}
	for _, info := range targets {
		st := w.inspectWorktree(ctx, info)
		if opts.MergedOnly && (!st.Merged || st.Dirty) {
			res.Skipped = append(res.Skipped, info.Name)
			continue
		}
		if (st.Dirty || (!st.Merged && st.AheadCount > 0)) && !opts.Force {
			if opts.Name != "" {
				return nil, fmt.Errorf("%w: %s (dirty=%v ahead=%d)", ErrWorktreeDirty, info.Name, st.Dirty, st.AheadCount)
			}
			res.Skipped = append(res.Skipped, info.Name)
			continue
		}
		if err := w.removeWorktreeLocked(ctx, info, opts.Force, true); err != nil {
			return nil, err
		}
		res.Removed = append(res.Removed, info.Name)
	}
	return res, nil
}

func (w *WorktreeManager) removeWorktreeLocked(ctx context.Context, info WorktreeInfo, force, deleteBranch bool) error {
	args := []string{"worktree", "remove"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, info.Path)
	if _, err := os.Stat(info.Path); err == nil {
		if _, err := runGit(ctx, w.repoDir, nil, args...); err != nil {
			return err
		}
	}
	_, _ = runGit(ctx, w.repoDir, nil, "worktree", "prune")
	if deleteBranch {
		_, _ = runGit(ctx, w.repoDir, nil, "branch", "-D", info.Branch)
	}
	_ = os.Remove(w.metaPath(info.Name))
	return nil
}

func (w *WorktreeManager) inspectWorktree(ctx context.Context, info WorktreeInfo) WorktreeStatus {
	st := WorktreeStatus{WorktreeInfo: info}
	if _, err := os.Stat(info.Path); err != nil {
		return st
	}
	if out, err := runGit(ctx, info.Path, nil, "status", "--porcelain"); err == nil {
		st.Dirty = len(bytes.TrimSpace(out)) > 0
	}
	base := info.BaseCommit
	if base == "" {
		base = info.BaseRef
	}
	if out, err := runGit(ctx, info.Path, nil, "rev-list", "--count", base+"..HEAD"); err == nil {
		n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
		st.AheadCount = n
	}
	st.Merged = st.AheadCount == 0
	if !st.Merged {
		// Check if branch tip is ancestor of base.
		if _, err := runGit(ctx, w.repoDir, nil, "merge-base", "--is-ancestor", info.Branch, base); err == nil {
			st.Merged = true
		}
	}
	var bytesSum int64
	_ = filepath.WalkDir(info.Path, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if fi, serr := d.Info(); serr == nil {
				bytesSum += fi.Size()
			}
		}
		return nil
	})
	st.DiskBytes = bytesSum
	return st
}

func (w *WorktreeManager) metaPath(name string) string {
	return filepath.Join(w.metaDir, name+".json")
}

func (w *WorktreeManager) saveMeta(info WorktreeInfo) error {
	raw, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteOSFile(w.metaPath(info.Name), raw, 0o600)
}

func (w *WorktreeManager) loadMeta(name string) (WorktreeInfo, error) {
	raw, err := os.ReadFile(w.metaPath(name))
	if err != nil {
		if os.IsNotExist(err) {
			return WorktreeInfo{}, fmt.Errorf("%w: %s", ErrWorktreeNotFound, name)
		}
		return WorktreeInfo{}, err
	}
	var info WorktreeInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return WorktreeInfo{}, err
	}
	return info, nil
}

func (w *WorktreeManager) loadAllMeta() ([]WorktreeInfo, error) {
	entries, err := os.ReadDir(w.metaDir)
	if err != nil {
		return nil, err
	}
	var out []WorktreeInfo
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(w.metaDir, de.Name()))
		if err != nil {
			continue
		}
		var info WorktreeInfo
		if err := json.Unmarshal(raw, &info); err == nil && info.Name != "" {
			out = append(out, info)
		}
	}
	return out, nil
}
