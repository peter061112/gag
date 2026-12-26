package isolated

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Backend identifies a CoW workspace isolation sub-driver.
type Backend string

const (
	BackendAuto      Backend = "auto"
	BackendDTFS      Backend = "dtfs"
	BackendReflink   Backend = "reflink"
	BackendAPFS      Backend = "apfs"
	BackendOverlayFS Backend = "overlayfs"
	BackendWorktree  Backend = "worktree"
	BackendCopy      Backend = "copy"
)

// Default bounded sparse-copy safety ceilings.
const (
	DefaultMaxCopyBytes int64 = 256 * 1024 * 1024 // 256 MiB
	DefaultMaxCopyFiles int   = 50_000
)

// ParseBackend validates and normalizes an isolation_backend selector.
func ParseBackend(raw string) (Backend, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return BackendAuto, nil
	case "dtfs":
		return BackendDTFS, nil
	case "reflink":
		return BackendReflink, nil
	case "apfs":
		return BackendAPFS, nil
	case "overlayfs":
		return BackendOverlayFS, nil
	case "worktree":
		return BackendWorktree, nil
	case "copy":
		return BackendCopy, nil
	default:
		return "", &CodedError{
			Code:    CodeIsolationBackendUnavailable,
			Message: fmt.Sprintf("unknown isolation_backend %q", raw),
		}
	}
}

// FallbackRecord records one fallback hop during `auto` backend resolution.
type FallbackRecord struct {
	From   Backend `json:"from"`
	To     Backend `json:"to"`
	Reason string  `json:"reason"`
}

// CoWWorkspace describes a provisioned isolated workspace copy and its cleanup metadata.
type CoWWorkspace struct {
	LeaseID          string           `json:"lease_id"`
	SessionID        string           `json:"session_id"`
	RequestedBackend Backend          `json:"requested_backend"`
	Backend          Backend          `json:"backend"`
	ParentDir        string           `json:"parent_dir"`
	ClonePath        string           `json:"clone_path"`
	TrashPath        string           `json:"trash_path,omitempty"`
	MountPoint       string           `json:"mount_point,omitempty"`
	SnapshotID       string           `json:"snapshot_id,omitempty"`
	OverlayUpperDir  string           `json:"overlay_upper_dir,omitempty"`
	OverlayWorkDir   string           `json:"overlay_work_dir,omitempty"`
	Volatile         VolatilePaths    `json:"volatile"`
	BaseSnapshot     *TreeSnapshot    `json:"-"`
	BaseCommitSHA    string           `json:"base_commit_sha,omitempty"`
	BOSUploadBytes   int64            `json:"bos_upload_bytes"`
	Degraded         bool             `json:"degraded,omitempty"`
	Warning          string           `json:"warning,omitempty"`
	Fallbacks        []FallbackRecord `json:"fallbacks,omitempty"`
	SpawnDuration    time.Duration    `json:"spawn_duration"`
}

// CoWBackendHooks allows injecting platform-specific CoW probes and clone drivers
// for deterministic cross-platform unit testing without root privileges.
type CoWBackendHooks struct {
	GOOS string // defaults to runtime.GOOS

	// Reflink (Linux Btrfs/XFS FICLONERANGE) probe & clone.
	ProbeReflink func(ctx context.Context, workspaceDir string) error
	CloneReflink func(ctx context.Context, workspaceDir, cloneDir string) error

	// APFS (macOS clonefile(2)) probe & clone.
	ProbeAPFS func(ctx context.Context, workspaceDir string) error
	CloneAPFS func(ctx context.Context, workspaceDir, cloneDir string) error

	// OverlayFS (Linux unprivileged userns overlayfs with userxattr) probe, mount & unmount.
	ProbeOverlayFS   func(ctx context.Context, workspaceDir string) error
	MountOverlayFS   func(ctx context.Context, lowerDir, upperDir, workDir, mergedDir string) error
	UnmountOverlayFS func(ctx context.Context, mergedDir string) error

	// Worktree (git worktree add --detach) override hooks (optional; defaults use real git).
	ProbeWorktree    func(ctx context.Context, workspaceDir string) error
	CreateWorktree   func(ctx context.Context, workspaceDir, cloneDir string) (commitSHA string, err error)
	TeardownWorktree func(ctx context.Context, workspaceDir, cloneDir string) error
}

// CoWManagerConfig configures the 5-level CoW workspace engine.
type CoWManagerConfig struct {
	DTFS         *DTFSManager
	SandboxRoot  string // non-DTFS clone base directory (outside workspace)
	TmpfsRoot    string // volatile TMPDIR/GOCACHE base directory
	MaxCopyBytes int64
	MaxCopyFiles int
	Hooks        CoWBackendHooks
	Metrics      *Metrics
	Audit        *AuditLogger
}

// CoWManager implements the 5-level CoW fallback matrix:
// dtfs -> reflink/apfs -> overlayfs -> worktree -> copy.
type CoWManager struct {
	cfg CoWManagerConfig
}

// NewCoWManager creates a CoWManager with sensible defaults.
func NewCoWManager(cfg CoWManagerConfig) *CoWManager {
	if cfg.MaxCopyBytes <= 0 {
		cfg.MaxCopyBytes = DefaultMaxCopyBytes
	}
	if cfg.MaxCopyFiles <= 0 {
		cfg.MaxCopyFiles = DefaultMaxCopyFiles
	}
	if strings.TrimSpace(cfg.Hooks.GOOS) == "" {
		cfg.Hooks.GOOS = runtime.GOOS
	}
	return &CoWManager{cfg: cfg}
}

// Prepare provisions an isolated workspace copy using requestedBackend (`auto` or explicit).
// When requestedBackend != `auto` and prerequisites are unsatisfied, returns
// ErrIsolationBackendUnavailable fail-closed without silent fallback.
func (m *CoWManager) Prepare(ctx context.Context, sessionID, leaseID, workspaceDir string, requested Backend) (*CoWWorkspace, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if requested == "" {
		requested = BackendAuto
	}
	if err := validateLeaseID(leaseID); err != nil {
		return nil, err
	}
	absWS, err := filepath.Abs(workspaceDir)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(absWS)
	if err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("isolated: workspace dir %q invalid: %v", absWS, err)
	}

	// Map `reflink` -> `apfs` on macOS per FUN-114 §2.
	effectiveReq := requested
	if m.cfg.Hooks.GOOS == "darwin" && requested == BackendReflink {
		effectiveReq = BackendAPFS
	}

	start := time.Now()
	baseSnap, err := CaptureTreeSnapshot(absWS)
	if err != nil {
		return nil, fmt.Errorf("capture baseline tree snapshot: %w", err)
	}

	volatileRoot, err := m.volatileRootForLease(absWS, leaseID)
	if err != nil {
		return nil, err
	}
	volatile := DivertVolatilePaths(volatileRoot)
	for _, dir := range []string{volatile.TmpDir, volatile.HomeDir, volatile.GoCacheDir, volatile.XDGCacheDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create volatile dir %q: %w", dir, err)
		}
	}

	// Explicit backend mode: fail-closed, never silently fall back!
	if effectiveReq != BackendAuto {
		ws, err := m.tryBackend(ctx, effectiveReq, sessionID, leaseID, absWS, baseSnap, volatile)
		if err != nil {
			m.cfg.Metrics.ObserveSpawn(string(effectiveReq), "error", time.Since(start))
			// Preserve specific quota/snapshot/claim errors when explicitly using DTFS or copy limits.
			if errors.Is(err, ErrSnapshotLimitReached) ||
				errors.Is(err, ErrDTFSQuotaOrSpace) ||
				errors.Is(err, ErrSparseCopyLimitExceeded) ||
				errors.Is(err, ErrDTFSClaimDegraded) ||
				errors.Is(err, ErrDTFSExclusiveMount) {
				return nil, err
			}
			return nil, &CodedError{
				Code:    CodeIsolationBackendUnavailable,
				Message: fmt.Sprintf("explicit isolation_backend %q unavailable", effectiveReq),
				Cause:   err,
			}
		}
		ws.RequestedBackend = requested
		ws.SpawnDuration = time.Since(start)
		m.cfg.Metrics.ObserveSpawn(string(ws.Backend), "ok", ws.SpawnDuration)
		return ws, nil
	}

	// Auto fallback matrix: dtfs -> reflink/apfs -> overlayfs -> worktree -> copy
	chain := m.fallbackOrder()
	var fallbacks []FallbackRecord
	var lastErr error

	for idx, candidate := range chain {
		ws, err := m.tryBackend(ctx, candidate, sessionID, leaseID, absWS, baseSnap, volatile)
		if err == nil {
			ws.RequestedBackend = BackendAuto
			ws.Fallbacks = fallbacks
			ws.SpawnDuration = time.Since(start)
			m.cfg.Metrics.ObserveSpawn(string(ws.Backend), "ok", ws.SpawnDuration)
			return ws, nil
		}
		// Hard quota/space errors (EDQUOT/ENOSPC, snapshot cap, copy cap) fail closed immediately!
		if errors.Is(err, ErrSnapshotLimitReached) ||
			errors.Is(err, ErrDTFSQuotaOrSpace) ||
			errors.Is(err, ErrSparseCopyLimitExceeded) {
			m.cfg.Metrics.ObserveSpawn(string(candidate), "quota_rejected", time.Since(start))
			return nil, err
		}
		lastErr = err
		reason := classifyFallbackReason(err)
		if idx+1 < len(chain) {
			next := chain[idx+1]
			fallbacks = append(fallbacks, FallbackRecord{
				From:   candidate,
				To:     next,
				Reason: reason,
			})
			m.cfg.Metrics.IncFallback(string(candidate), string(next), reason)
			m.cfg.Audit.Record(ctx, "isolated.cow.fallback", sessionID, leaseID,
				fmt.Sprintf("from=%s to=%s reason=%s", candidate, next, reason), false)
		}
	}

	m.cfg.Metrics.ObserveSpawn("auto", "error", time.Since(start))
	return nil, &CodedError{
		Code:    CodeIsolationBackendUnavailable,
		Message: "all isolation CoW backends failed",
		Cause:   lastErr,
	}
}

func (m *CoWManager) fallbackOrder() []Backend {
	if m.cfg.Hooks.GOOS == "darwin" {
		return []Backend{BackendAPFS, BackendWorktree, BackendCopy}
	}
	return []Backend{BackendDTFS, BackendReflink, BackendOverlayFS, BackendWorktree, BackendCopy}
}

func classifyFallbackReason(err error) string {
	switch {
	case errors.Is(err, ErrDTFSExclusiveMount):
		return "dtfs_exclusive_mount"
	case errors.Is(err, ErrDTFSClaimDegraded):
		return "dtfs_claim_degraded"
	case errors.Is(err, ErrDTFSBusy):
		return "dtfs_busy"
	case errors.Is(err, ErrDTFSContractInvalid):
		return "dtfs_contract_invalid"
	default:
		return "unavailable"
	}
}

// validateLeaseID enforces ^[a-zA-Z0-9._-]+$ while rejecting empty, ".", or ".." traversal.
func validateLeaseID(leaseID string) error {
	if leaseID == "" || leaseID == "." || leaseID == ".." || strings.Contains(leaseID, "..") {
		return fmt.Errorf("%w: invalid lease id %q", ErrInvalidLayout, leaseID)
	}
	for i := 0; i < len(leaseID); i++ {
		c := leaseID[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return fmt.Errorf("%w: invalid lease id %q", ErrInvalidLayout, leaseID)
		}
	}
	return nil
}

func (m *CoWManager) sandboxDirForLease(absWS, leaseID string) (string, error) {
	if err := validateLeaseID(leaseID); err != nil {
		return "", err
	}
	base := strings.TrimSpace(m.cfg.SandboxRoot)
	if base == "" {
		base = filepath.Join(os.TempDir(), "gag-sandboxes")
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	target := filepath.Join(absBase, leaseID)
	if isWithinDir(target, absWS) {
		return "", fmt.Errorf("%w: sandbox dir %q cannot reside inside workspace %q", ErrInvalidLayout, target, absWS)
	}
	if err := os.MkdirAll(absBase, 0o700); err != nil {
		return "", err
	}
	return target, nil
}

func (m *CoWManager) volatileRootForLease(absWS, leaseID string) (string, error) {
	if err := validateLeaseID(leaseID); err != nil {
		return "", err
	}
	base := strings.TrimSpace(m.cfg.TmpfsRoot)
	if base == "" {
		base = filepath.Join(os.TempDir(), "gag-tmpfs")
	}
	root := filepath.Join(base, leaseID)
	if isWithinDir(root, absWS) {
		root = filepath.Join(os.TempDir(), "gag-tmpfs", leaseID)
	}
	return root, nil
}

func (m *CoWManager) tryBackend(
	ctx context.Context,
	backend Backend,
	sessionID, leaseID, absWS string,
	baseSnap *TreeSnapshot,
	volatile VolatilePaths,
) (*CoWWorkspace, error) {
	switch backend {
	case BackendDTFS:
		if m.cfg.DTFS == nil {
			return nil, ErrIsolationBackendUnavailable
		}
		lease, err := m.cfg.DTFS.CreateClone(ctx, sessionID, leaseID, absWS)
		if err != nil {
			return nil, err
		}
		return &CoWWorkspace{
			LeaseID:        leaseID,
			SessionID:      sessionID,
			Backend:        BackendDTFS,
			ParentDir:      absWS,
			ClonePath:      lease.ClonePath,
			TrashPath:      lease.TrashPath,
			MountPoint:     lease.MountPoint,
			SnapshotID:     lease.SnapshotID,
			Volatile:       volatile,
			BaseSnapshot:   baseSnap,
			BaseCommitSHA:  readGitHeadSHA(ctx, absWS),
			BOSUploadBytes: lease.BOSUploadBytes,
		}, nil

	case BackendReflink:
		if m.cfg.Hooks.GOOS != "linux" {
			return nil, ErrIsolationBackendUnavailable
		}
		if err := m.probeReflink(ctx, absWS); err != nil {
			return nil, err
		}
		cloneDir, err := m.sandboxDirForLease(absWS, leaseID)
		if err != nil {
			return nil, err
		}
		if err := m.cloneReflink(ctx, absWS, cloneDir); err != nil {
			_ = os.RemoveAll(cloneDir)
			return nil, err
		}
		return &CoWWorkspace{
			LeaseID:       leaseID,
			SessionID:     sessionID,
			Backend:       BackendReflink,
			ParentDir:     absWS,
			ClonePath:     cloneDir,
			Volatile:      volatile,
			BaseSnapshot:  baseSnap,
			BaseCommitSHA: readGitHeadSHA(ctx, absWS),
		}, nil

	case BackendAPFS:
		if m.cfg.Hooks.ProbeAPFS == nil {
			return nil, ErrIsolationBackendUnavailable
		}
		if err := m.cfg.Hooks.ProbeAPFS(ctx, absWS); err != nil {
			return nil, err
		}
		cloneDir, err := m.sandboxDirForLease(absWS, leaseID)
		if err != nil {
			return nil, err
		}
		cloneFn := m.cfg.Hooks.CloneAPFS
		if cloneFn == nil {
			cloneFn = func(_ context.Context, src, dst string) error {
				_, _, cerr := boundedSparseCopy(src, dst, m.cfg.MaxCopyBytes, m.cfg.MaxCopyFiles)
				return cerr
			}
		}
		if err := cloneFn(ctx, absWS, cloneDir); err != nil {
			_ = os.RemoveAll(cloneDir)
			return nil, err
		}
		return &CoWWorkspace{
			LeaseID:       leaseID,
			SessionID:     sessionID,
			Backend:       BackendAPFS,
			ParentDir:     absWS,
			ClonePath:     cloneDir,
			Volatile:      volatile,
			BaseSnapshot:  baseSnap,
			BaseCommitSHA: readGitHeadSHA(ctx, absWS),
		}, nil

	case BackendOverlayFS:
		if m.cfg.Hooks.GOOS != "linux" {
			return nil, ErrIsolationBackendUnavailable
		}
		if m.cfg.Hooks.ProbeOverlayFS == nil {
			return nil, ErrIsolationBackendUnavailable
		}
		if err := m.cfg.Hooks.ProbeOverlayFS(ctx, absWS); err != nil {
			return nil, err
		}
		baseDir, err := m.sandboxDirForLease(absWS, leaseID)
		if err != nil {
			return nil, err
		}
		upperDir := filepath.Join(baseDir, "upper")
		workDir := filepath.Join(baseDir, "work")
		mergedDir := filepath.Join(baseDir, "merged")
		for _, d := range []string{upperDir, workDir, mergedDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				_ = os.RemoveAll(baseDir)
				return nil, err
			}
		}
		mountFn := m.cfg.Hooks.MountOverlayFS
		if mountFn == nil {
			_ = os.RemoveAll(baseDir)
			return nil, ErrIsolationBackendUnavailable
		}
		if err := mountFn(ctx, absWS, upperDir, workDir, mergedDir); err != nil {
			_ = os.RemoveAll(baseDir)
			return nil, err
		}
		return &CoWWorkspace{
			LeaseID:         leaseID,
			SessionID:       sessionID,
			Backend:         BackendOverlayFS,
			ParentDir:       absWS,
			ClonePath:       mergedDir,
			OverlayUpperDir: upperDir,
			OverlayWorkDir:  workDir,
			Volatile:        volatile,
			BaseSnapshot:    baseSnap,
			BaseCommitSHA:   readGitHeadSHA(ctx, absWS),
		}, nil

	case BackendWorktree:
		if err := m.probeWorktree(ctx, absWS); err != nil {
			return nil, err
		}
		cloneDir, err := m.sandboxDirForLease(absWS, leaseID)
		if err != nil {
			return nil, err
		}
		commitSHA, err := m.createWorktree(ctx, absWS, cloneDir)
		if err != nil {
			_ = os.RemoveAll(cloneDir)
			return nil, err
		}
		// Replay dirty tracked edits, deletions, untracked non-ignored files, symlinks,
		// and mode bits so worktree starts 100% isomorphic to all other CoW backends.
		if err := syncWorktreeOverlay(absWS, cloneDir, baseSnap); err != nil {
			_ = m.teardownWorktree(ctx, absWS, cloneDir)
			return nil, err
		}
		return &CoWWorkspace{
			LeaseID:       leaseID,
			SessionID:     sessionID,
			Backend:       BackendWorktree,
			ParentDir:     absWS,
			ClonePath:     cloneDir,
			Volatile:      volatile,
			BaseSnapshot:  baseSnap,
			BaseCommitSHA: commitSHA,
			Warning:       "worktree_overlay_applied",
		}, nil

	case BackendCopy:
		cloneDir, err := m.sandboxDirForLease(absWS, leaseID)
		if err != nil {
			return nil, err
		}
		_, _, err = boundedSparseCopy(absWS, cloneDir, m.cfg.MaxCopyBytes, m.cfg.MaxCopyFiles)
		if err != nil {
			_ = os.RemoveAll(cloneDir)
			if errors.Is(err, ErrSparseCopyLimitExceeded) {
				m.cfg.Metrics.IncQuotaRejected("copy_limit")
			}
			return nil, err
		}
		m.cfg.Audit.Record(ctx, "isolated.cow.degraded_copy", sessionID, leaseID, "degraded_backend=copy", false)
		return &CoWWorkspace{
			LeaseID:       leaseID,
			SessionID:     sessionID,
			Backend:       BackendCopy,
			ParentDir:     absWS,
			ClonePath:     cloneDir,
			Volatile:      volatile,
			BaseSnapshot:  baseSnap,
			BaseCommitSHA: readGitHeadSHA(ctx, absWS),
			Degraded:      true,
			Warning:       "degraded_backend=copy",
		}, nil

	default:
		return nil, ErrIsolationBackendUnavailable
	}
}

// Teardown cleans up a provisioned CoWWorkspace. For DTFS it executes instant
// same-volume atomic rename into .gag-trash/<lease_id> + async RPC cleanup.
func (m *CoWManager) Teardown(ctx context.Context, ws *CoWWorkspace) (time.Duration, error) {
	if ws == nil {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	var err error
	switch ws.Backend {
	case BackendDTFS:
		if m.cfg.DTFS != nil {
			var d time.Duration
			d, err = m.cfg.DTFS.FastTeardown(ctx, DTFSCloneLease{
				SessionID:    ws.SessionID,
				LeaseID:      ws.LeaseID,
				MountPoint:   ws.MountPoint,
				WorkspaceDir: ws.ParentDir,
				ClonePath:    ws.ClonePath,
				TrashPath:    ws.TrashPath,
				SnapshotID:   ws.SnapshotID,
			})
			_ = os.RemoveAll(ws.Volatile.Root)
			return d, err
		}
		err = os.RemoveAll(ws.ClonePath)

	case BackendOverlayFS:
		if m.cfg.Hooks.UnmountOverlayFS != nil {
			err = m.cfg.Hooks.UnmountOverlayFS(ctx, ws.ClonePath)
		}
		baseDir := filepath.Dir(ws.ClonePath)
		if rmErr := os.RemoveAll(baseDir); rmErr != nil && err == nil {
			err = rmErr
		}

	case BackendWorktree:
		err = m.teardownWorktree(ctx, ws.ParentDir, ws.ClonePath)

	default:
		if ws.ClonePath != "" {
			err = os.RemoveAll(ws.ClonePath)
		}
	}

	if ws.Volatile.Root != "" {
		_ = os.RemoveAll(ws.Volatile.Root)
	}
	elapsed := time.Since(start)
	m.cfg.Metrics.ObserveTeardown(string(ws.Backend), elapsed)
	return elapsed, err
}

func (m *CoWManager) probeReflink(ctx context.Context, workspaceDir string) error {
	if m.cfg.Hooks.ProbeReflink != nil {
		return m.cfg.Hooks.ProbeReflink(ctx, workspaceDir)
	}
	// Real probe: attempt FICLONERANGE inside a unique os.MkdirTemp dir under SandboxRoot
	// so concurrent probes never race on a shared directory name.
	base := strings.TrimSpace(m.cfg.SandboxRoot)
	if base == "" {
		base = filepath.Join(os.TempDir(), "gag-sandboxes")
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return err
	}
	if isWithinDir(absBase, workspaceDir) {
		return fmt.Errorf("%w: sandbox dir %q cannot reside inside workspace %q", ErrInvalidLayout, absBase, workspaceDir)
	}
	if err := os.MkdirAll(absBase, 0o700); err != nil {
		return err
	}
	probeDir, err := os.MkdirTemp(absBase, ".reflink-probe-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(probeDir)
	src := filepath.Join(probeDir, "src")
	dst := filepath.Join(probeDir, "dst")
	if err := os.WriteFile(src, []byte("probe"), 0o600); err != nil {
		return err
	}
	return sysReflinkFile(src, dst, 0o600)
}

func (m *CoWManager) cloneReflink(ctx context.Context, workspaceDir, cloneDir string) error {
	if m.cfg.Hooks.CloneReflink != nil {
		return m.cfg.Hooks.CloneReflink(ctx, workspaceDir, cloneDir)
	}
	return reflinkTree(workspaceDir, cloneDir, m.cfg.MaxCopyBytes, m.cfg.MaxCopyFiles)
}

func reflinkTree(srcRoot, dstRoot string, maxBytes int64, maxFiles int) error {
	_, _, err := walkAndCloneTree(srcRoot, dstRoot, maxBytes, maxFiles, func(src, dst string, mode os.FileMode) error {
		return sysReflinkFile(src, dst, mode)
	})
	return err
}

func (m *CoWManager) probeWorktree(ctx context.Context, workspaceDir string) error {
	if m.cfg.Hooks.ProbeWorktree != nil {
		return m.cfg.Hooks.ProbeWorktree(ctx, workspaceDir)
	}
	if _, err := os.Stat(filepath.Join(workspaceDir, ".git")); err != nil {
		return fmt.Errorf("not a git repository: %w", err)
	}
	cmd := exec.CommandContext(ctx, "git", "-C", workspaceDir, "rev-parse", "--verify", "HEAD")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git HEAD unavailable: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (m *CoWManager) createWorktree(ctx context.Context, workspaceDir, cloneDir string) (string, error) {
	if m.cfg.Hooks.CreateWorktree != nil {
		return m.cfg.Hooks.CreateWorktree(ctx, workspaceDir, cloneDir)
	}
	cmd := exec.CommandContext(ctx, "git", "-C", workspaceDir, "worktree", "add", "--detach", "--force", cloneDir, "HEAD")
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("git worktree add failed: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return readGitHeadSHA(ctx, workspaceDir), nil
}

func (m *CoWManager) teardownWorktree(ctx context.Context, workspaceDir, cloneDir string) error {
	if m.cfg.Hooks.TeardownWorktree != nil {
		return m.cfg.Hooks.TeardownWorktree(ctx, workspaceDir, cloneDir)
	}
	if workspaceDir != "" && cloneDir != "" {
		cmd := exec.CommandContext(ctx, "git", "-C", workspaceDir, "worktree", "remove", "--force", cloneDir)
		_ = cmd.Run()
	}
	if cloneDir != "" {
		return os.RemoveAll(cloneDir)
	}
	return nil
}

func readGitHeadSHA(ctx context.Context, workspaceDir string) string {
	if _, err := os.Stat(filepath.Join(workspaceDir, ".git")); err != nil {
		return ""
	}
	cmd := exec.CommandContext(ctx, "git", "-C", workspaceDir, "rev-parse", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// syncWorktreeOverlay ensures the git worktree clone matches baseSnap exactly
// (replaying dirty files, untracked non-ignored files, symlinks, modes, and deletions).
func syncWorktreeOverlay(parentDir, cloneDir string, baseSnap *TreeSnapshot) error {
	cloneSnap, err := CaptureTreeSnapshot(cloneDir)
	if err != nil {
		return err
	}
	// Remove files present in HEAD worktree that were deleted in parent working tree.
	for rel := range cloneSnap.Entries {
		if _, exists := baseSnap.Entries[rel]; !exists {
			_ = os.Remove(filepath.Join(cloneDir, filepath.FromSlash(rel)))
		}
	}
	// Overlay added/modified/mode-changed/symlink entries from parent onto worktree.
	for rel, want := range baseSnap.Entries {
		have, exists := cloneSnap.Entries[rel]
		if exists && have.Equal(want) {
			continue
		}
		dst := filepath.Join(cloneDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if exists {
			_ = os.Remove(dst)
		}
		if want.IsSymlink {
			if err := os.Symlink(want.SymlinkTarget, dst); err != nil {
				return err
			}
			continue
		}
		src := filepath.Join(parentDir, filepath.FromSlash(rel))
		if err := copyRegularFile(src, dst, os.FileMode(want.Mode)); err != nil {
			return err
		}
	}
	return nil
}

// boundedSparseCopy copies srcRoot to dstRoot while enforcing hard byte & file caps,
// preserving symlinks (without dereferencing) and POSIX mode bits, and skipping .git.
func boundedSparseCopy(srcRoot, dstRoot string, maxBytes int64, maxFiles int) (int64, int, error) {
	return walkAndCloneTree(srcRoot, dstRoot, maxBytes, maxFiles, func(src, dst string, mode os.FileMode) error {
		return copySparseFile(src, dst, mode.Perm())
	})
}

func walkAndCloneTree(srcRoot, dstRoot string, maxBytes int64, maxFiles int, cloneFile func(src, dst string, mode os.FileMode) error) (int64, int, error) {
	var totalBytes int64
	var totalFiles int
	if err := os.MkdirAll(dstRoot, 0o755); err != nil {
		return 0, 0, err
	}
	err := filepath.WalkDir(srcRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		name := d.Name()
		if name == ".git" || name == DefaultDTFSSandboxDirName || name == DefaultDTFSTrashDirName {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		dstPath := filepath.Join(dstRoot, rel)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		mode := info.Mode()
		if mode.IsDir() {
			return os.MkdirAll(dstPath, mode.Perm())
		}
		totalFiles++
		if maxFiles > 0 && totalFiles > maxFiles {
			return &CodedError{
				Code:    CodeSparseCopyLimitExceeded,
				Message: fmt.Sprintf("sparse-copy exceeded max files (%d)", maxFiles),
			}
		}
		if mode&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(target, dstPath)
		}
		if !mode.IsRegular() {
			return nil
		}
		totalBytes += info.Size()
		if maxBytes > 0 && totalBytes > maxBytes {
			return &CodedError{
				Code:    CodeSparseCopyLimitExceeded,
				Message: fmt.Sprintf("sparse-copy exceeded max bytes (%d > %d)", totalBytes, maxBytes),
			}
		}
		return cloneFile(path, dstPath, mode)
	})
	return totalBytes, totalFiles, err
}

func copySparseFile(srcPath, dstPath string, perm os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	defer dst.Close()

	buf := make([]byte, 32*1024)
	var hole int64
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if isAllZero(chunk) {
				hole += int64(n)
			} else {
				if hole > 0 {
					if _, serr := dst.Seek(hole, io.SeekCurrent); serr != nil {
						return serr
					}
					hole = 0
				}
				if _, werr := dst.Write(chunk); werr != nil {
					return werr
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if hole > 0 {
		if _, serr := dst.Seek(hole-1, io.SeekCurrent); serr != nil {
			return serr
		}
		if _, werr := dst.Write([]byte{0}); werr != nil {
			return werr
		}
	}
	if err := dst.Chmod(perm); err != nil {
		return err
	}
	return nil
}

func copyRegularFile(srcPath, dstPath string, perm os.FileMode) error {
	return copySparseFile(srcPath, dstPath, perm.Perm())
}

var zeroBlock [32 * 1024]byte

func isAllZero(b []byte) bool {
	return bytes.Equal(b, zeroBlock[:len(b)])
}
