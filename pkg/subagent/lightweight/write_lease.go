package lightweight

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// WriteLeaseReadIsolation defines how read-only siblings observe paths currently
// held under an active WriteLease (FUN-113 §2.4.2).
type WriteLeaseReadIsolation string

const (
	// ReadIsolationBlock blocks concurrent read-only siblings from reading dirty
	// uncommitted paths held by an active WriteLease (returns WRITE_LEASE_READ_CONFLICT
	// or waits until lease release if WaitOnReadConflict is enabled).
	ReadIsolationBlock WriteLeaseReadIsolation = "block"
	// ReadIsolationSnapshot serves concurrent read-only siblings from an immutable
	// pre-dispatch baseline snapshot when BaselineReader is configured.
	ReadIsolationSnapshot WriteLeaseReadIsolation = "snapshot"
)

// BaselineSnapshotReader supplies immutable pre-dispatch file contents when
// WriteLeaseReadIsolation is set to ReadIsolationSnapshot.
type BaselineSnapshotReader interface {
	ReadBaseline(canonicalPath string) ([]byte, error)
}

// BaselineSnapshotFunc adapts a plain function into a BaselineSnapshotReader.
type BaselineSnapshotFunc func(canonicalPath string) ([]byte, error)

// ReadBaseline calls f(canonicalPath).
func (f BaselineSnapshotFunc) ReadBaseline(canonicalPath string) ([]byte, error) {
	return f(canonicalPath)
}

// WriteLeaseConfig configures a WriteLeaseManager instance.
type WriteLeaseConfig struct {
	WorkspaceRoot      string
	ReadIsolation      WriteLeaseReadIsolation
	WaitOnReadConflict bool
	BaselineReader     BaselineSnapshotReader
	Metrics            *Metrics
}

// ActiveLease records one canonical leased path currently owned by a subagent.
type ActiveLease struct {
	OwnerID       string    `json:"owner_id"`
	RawPath       string    `json:"raw_path"`
	CanonicalPath string    `json:"canonical_path"`
	AcquiredAt    time.Time `json:"acquired_at"`
	released      chan struct{}
}

// LeaseSet represents an atomically acquired set of disjoint WriteLeases held by one owner.
type LeaseSet struct {
	manager *WriteLeaseManager
	ownerID string
	paths   []string
	once    sync.Once
}

// OwnerID returns the owning subagent identifier.
func (l *LeaseSet) OwnerID() string {
	if l == nil {
		return ""
	}
	return l.ownerID
}

// CanonicalPaths returns a defensive copy of the canonicalized leased paths.
func (l *LeaseSet) CanonicalPaths() []string {
	if l == nil {
		return nil
	}
	return slices.Clone(l.paths)
}

// Release atomically frees all leases in this LeaseSet (idempotent; safe in defer).
func (l *LeaseSet) Release() {
	if l == nil || l.manager == nil {
		return
	}
	l.once.Do(func() {
		l.manager.ReleaseOwner(l.ownerID)
	})
}

// ReadResult describes the outcome of ReadFileIsolated.
type ReadResult struct {
	CanonicalPath string
	Data          []byte
	FromSnapshot  bool
}

// WriteLeaseManager enforces the single-writer invariant across concurrent lightweight
// subagents using EvalSymlinks (with nearest-existing-ancestor fallback) path
// canonicalization, O_NOFOLLOW TOCTOU protection, and read-only sibling isolation.
type WriteLeaseManager struct {
	mu                 sync.RWMutex
	workspaceRoot      string
	canonWorkspaceRoot string
	readIsolation      WriteLeaseReadIsolation
	waitOnReadConflict bool
	baselineReader     BaselineSnapshotReader
	metrics            *Metrics
	byOwner            map[string][]*ActiveLease
}

// NewWriteLeaseManager constructs a WriteLeaseManager with normalized defaults.
func NewWriteLeaseManager(cfg WriteLeaseConfig) *WriteLeaseManager {
	mode := cfg.ReadIsolation
	if mode != ReadIsolationSnapshot {
		mode = ReadIsolationBlock
	}
	var canonWS string
	if strings.TrimSpace(cfg.WorkspaceRoot) != "" {
		if c, _, err := CanonicalizeLeasePath("", cfg.WorkspaceRoot); err == nil {
			canonWS = c
		} else if abs, aerr := filepath.Abs(cfg.WorkspaceRoot); aerr == nil {
			canonWS = filepath.Clean(abs)
		}
	}
	return &WriteLeaseManager{
		workspaceRoot:      strings.TrimSpace(cfg.WorkspaceRoot),
		canonWorkspaceRoot: canonWS,
		readIsolation:      mode,
		waitOnReadConflict: cfg.WaitOnReadConflict,
		baselineReader:     cfg.BaselineReader,
		metrics:            cfg.Metrics,
		byOwner:            make(map[string][]*ActiveLease),
	}
}

// CanonicalizeLeasePath resolves target relative to workspaceRoot using filepath.EvalSymlinks.
// For paths that do not exist yet (new files or nested new subdirectories), it walks upward
// to resolve the nearest existing ancestor via EvalSymlinks and rejoins the relative tail.
// Returns (canonicalPath, symlinkResolved, err).
func CanonicalizeLeasePath(workspaceRoot, target string) (string, bool, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", false, fmt.Errorf("lightweight: empty lease path")
	}
	candidate := trimmed
	if workspaceRoot != "" && !filepath.IsAbs(candidate) {
		candidate = filepath.Join(workspaceRoot, candidate)
	}
	absPath, err := filepath.Abs(candidate)
	if err != nil {
		return "", false, fmt.Errorf("lightweight: abs path %q: %w", target, err)
	}
	absPath = filepath.Clean(absPath)

	// Fast path: path exists directly.
	if resolved, err := filepath.EvalSymlinks(absPath); err == nil {
		resolved = filepath.Clean(resolved)
		return resolved, resolved != absPath, nil
	} else if !os.IsNotExist(err) {
		return "", false, fmt.Errorf("lightweight: eval symlinks %q: %w", target, err)
	}

	// Ancestor fallback: walk upward until finding the nearest existing ancestor.
	cur := absPath
	var tail []string
	for {
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if parent == cur {
			// Reached filesystem root without finding an existing ancestor.
			return absPath, false, nil
		}
		tail = append(tail, base)
		cur = parent

		resolvedAncestor, err := filepath.EvalSymlinks(cur)
		if err == nil {
			resolvedAncestor = filepath.Clean(resolvedAncestor)
			symlinkResolved := resolvedAncestor != filepath.Clean(cur)
			// Re-append tail segments in reverse order (from ancestor down to leaf).
			joined := resolvedAncestor
			for i := len(tail) - 1; i >= 0; i-- {
				joined = filepath.Join(joined, tail[i])
			}
			joined = filepath.Clean(joined)
			return joined, symlinkResolved, nil
		}
		if !os.IsNotExist(err) {
			return "", false, fmt.Errorf("lightweight: eval ancestor symlinks %q: %w", cur, err)
		}
	}
}

// PathsOverlap reports whether canonical paths a and b refer to the same path
// or one is an ancestor directory of the other.
func PathsOverlap(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if ca == cb {
		return true
	}
	return isPathWithin(ca, cb) || isPathWithin(cb, ca)
}

func isPathWithin(base, target string) bool {
	cb := filepath.Clean(base)
	ct := filepath.Clean(target)
	if cb == ct {
		return true
	}
	sep := string(filepath.Separator)
	if cb == sep {
		return strings.HasPrefix(ct, sep)
	}
	return strings.HasPrefix(ct, cb+sep)
}

func (m *WriteLeaseManager) resolveAndBound(rawPath string) (string, bool, error) {
	canon, symlinkResolved, err := CanonicalizeLeasePath(m.workspaceRoot, rawPath)
	if err != nil {
		return "", false, err
	}
	if m.canonWorkspaceRoot != "" && !isPathWithin(m.canonWorkspaceRoot, canon) {
		if m.metrics != nil {
			m.metrics.IncSymlinkLeaseBlocked()
			m.metrics.IncSecurityBlock("write_lease_escape")
		}
		return "", symlinkResolved, &CodedError{
			Code:    CodeSymlinkEscape,
			Message: fmt.Sprintf("path %q resolves to %q outside workspace root %q", rawPath, canon, m.canonWorkspaceRoot),
			Details: map[string]string{
				"raw_path":       rawPath,
				"canonical_path": canon,
			},
		}
	}
	return canon, symlinkResolved, nil
}

// Acquire atomically reserves all paths for ownerID after symlink canonicalization
// and ancestor/descendant overlap verification. On any conflict, zero leases are acquired
// and ErrWriteLeaseConflict (WRITE_LEASE_CONFLICT) is returned fail-closed.
func (m *WriteLeaseManager) Acquire(ownerID string, paths []string) (*LeaseSet, error) {
	if strings.TrimSpace(ownerID) == "" {
		return nil, fmt.Errorf("lightweight: empty lease owner ID")
	}
	if len(paths) == 0 {
		return &LeaseSet{manager: m, ownerID: ownerID}, nil
	}

	type normReq struct {
		raw             string
		canon           string
		symlinkResolved bool
	}
	resolved := make([]normReq, 0, len(paths))
	for _, p := range paths {
		canon, sym, err := m.resolveAndBound(p)
		if err != nil {
			return nil, err
		}
		resolved = append(resolved, normReq{raw: p, canon: canon, symlinkResolved: sym})
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, req := range resolved {
		for otherOwner, otherLeases := range m.byOwner {
			if otherOwner == ownerID {
				continue
			}
			for _, existing := range otherLeases {
				if PathsOverlap(req.canon, existing.CanonicalPath) {
					if m.metrics != nil {
						m.metrics.IncWriteLeaseConflict()
						if req.symlinkResolved {
							m.metrics.IncSymlinkLeaseBlocked()
						}
					}
					return nil, &CodedError{
						Code: CodeWriteLeaseConflict,
						Message: fmt.Sprintf("write lease conflict: %q (canonical %q) overlaps active lease %q held by %q",
							req.raw, req.canon, existing.CanonicalPath, otherOwner),
						Details: map[string]string{
							"requested_path":   req.raw,
							"canonical_path":   req.canon,
							"conflicting_path": existing.CanonicalPath,
							"holder_id":        otherOwner,
						},
					}
				}
			}
		}
	}

	now := time.Now().UTC()
	canonList := make([]string, 0, len(resolved))
	for _, req := range resolved {
		m.byOwner[ownerID] = append(m.byOwner[ownerID], &ActiveLease{
			OwnerID:       ownerID,
			RawPath:       req.raw,
			CanonicalPath: req.canon,
			AcquiredAt:    now,
			released:      make(chan struct{}),
		})
		canonList = append(canonList, req.canon)
	}

	return &LeaseSet{
		manager: m,
		ownerID: ownerID,
		paths:   canonList,
	}, nil
}

// ReleaseOwner atomically releases all active leases owned by ownerID and notifies
// any waiting readers.
func (m *WriteLeaseManager) ReleaseOwner(ownerID string) {
	if m == nil || ownerID == "" {
		return
	}
	m.mu.Lock()
	leases := m.byOwner[ownerID]
	delete(m.byOwner, ownerID)
	m.mu.Unlock()

	for _, l := range leases {
		close(l.released)
	}
}

// Transfer atomically transfers all active write leases from fromOwnerID to toOwnerID
// without releasing the lock window in between (used for structured handoff).
func (m *WriteLeaseManager) Transfer(fromOwnerID, toOwnerID string) ([]string, error) {
	if m == nil {
		return nil, nil
	}
	if strings.TrimSpace(fromOwnerID) == "" || strings.TrimSpace(toOwnerID) == "" {
		return nil, fmt.Errorf("lightweight: fromOwnerID and toOwnerID are required for lease transfer")
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	leases := m.byOwner[fromOwnerID]
	if len(leases) == 0 {
		return nil, nil
	}
	delete(m.byOwner, fromOwnerID)
	paths := make([]string, 0, len(leases))
	for _, l := range leases {
		l.OwnerID = toOwnerID
		m.byOwner[toOwnerID] = append(m.byOwner[toOwnerID], l)
		paths = append(paths, l.CanonicalPath)
	}
	return paths, nil
}

// ActiveLeases returns a snapshot of all currently held WriteLeases.
func (m *WriteLeaseManager) ActiveLeases() []ActiveLease {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ActiveLease, 0)
	for _, list := range m.byOwner {
		for _, l := range list {
			out = append(out, ActiveLease{
				OwnerID:       l.OwnerID,
				RawPath:       l.RawPath,
				CanonicalPath: l.CanonicalPath,
				AcquiredAt:    l.AcquiredAt,
			})
		}
	}
	return out
}

// OwnerHasLease reports whether ownerID holds a write lease covering targetPath.
func (m *WriteLeaseManager) OwnerHasLease(ownerID, targetPath string) (string, bool, error) {
	canon, _, err := m.resolveAndBound(targetPath)
	if err != nil {
		return "", false, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, l := range m.byOwner[ownerID] {
		if isPathWithin(l.CanonicalPath, canon) {
			return canon, true, nil
		}
	}
	return canon, false, nil
}

// OpenFileNoFollow opens targetPath for writing under ownerID's active WriteLease,
// enforcing O_NOFOLLOW and intermediate-component symlink checks to prevent TOCTOU
// symlink swap attacks.
func (m *WriteLeaseManager) OpenFileNoFollow(ownerID, targetPath string, flag int, perm os.FileMode) (*os.File, error) {
	canon, hasLease, err := m.OwnerHasLease(ownerID, targetPath)
	if err != nil {
		return nil, err
	}
	if !hasLease {
		return nil, &CodedError{
			Code:    CodePermissionDenied,
			Message: fmt.Sprintf("subagent %q does not hold a write lease covering %q", ownerID, targetPath),
			Details: map[string]string{"path": targetPath, "canonical_path": canon},
		}
	}

	// Resolve exact raw path for Lstat check so an attacker swapping a path component
	// into a symlink between lease acquisition and open is caught immediately.
	rawAbs := targetPath
	if m.workspaceRoot != "" && !filepath.IsAbs(rawAbs) {
		rawAbs = filepath.Join(m.workspaceRoot, rawAbs)
	}
	rawAbs, err = filepath.Abs(rawAbs)
	if err != nil {
		return nil, err
	}
	rawAbs = filepath.Clean(rawAbs)

	// Reject any symlink component inside the workspace along rawAbs before opening.
	if err := m.verifyNoSymlinkComponents(rawAbs); err != nil {
		return nil, err
	}

	f, err := openFileNoFollow(rawAbs, flag, perm)
	if err != nil {
		if isSymlinkLoopErr(err) {
			if m.metrics != nil {
				m.metrics.IncSymlinkLeaseBlocked()
				m.metrics.IncSecurityBlock("toctou_nofollow")
			}
			return nil, &CodedError{
				Code:    CodeSymlinkEscape,
				Message: fmt.Sprintf("O_NOFOLLOW blocked symlink at %q during write", targetPath),
				Cause:   err,
				Details: map[string]string{"path": targetPath},
			}
		}
		return nil, err
	}
	return f, nil
}

// WriteFileNoFollow safely creates parent directories (verifying no symlinks) and writes
// data to targetPath with O_NOFOLLOW under ownerID's active WriteLease.
func (m *WriteLeaseManager) WriteFileNoFollow(ownerID, targetPath string, data []byte, perm os.FileMode) error {
	canon, hasLease, err := m.OwnerHasLease(ownerID, targetPath)
	if err != nil {
		return err
	}
	if !hasLease {
		return &CodedError{
			Code:    CodePermissionDenied,
			Message: fmt.Sprintf("subagent %q does not hold a write lease covering %q", ownerID, targetPath),
			Details: map[string]string{"path": targetPath, "canonical_path": canon},
		}
	}

	rawAbs := targetPath
	if m.workspaceRoot != "" && !filepath.IsAbs(rawAbs) {
		rawAbs = filepath.Join(m.workspaceRoot, rawAbs)
	}
	rawAbs, err = filepath.Abs(rawAbs)
	if err != nil {
		return err
	}
	rawAbs = filepath.Clean(rawAbs)

	// Verify no symlink exists on existing components before MkdirAll.
	if err := m.verifyNoSymlinkComponents(rawAbs); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(rawAbs), 0o755); err != nil {
		return err
	}

	f, err := m.OpenFileNoFollow(ownerID, targetPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return nil
}

func (m *WriteLeaseManager) verifyNoSymlinkComponents(rawAbs string) error {
	// Check components strictly below workspaceRoot (or the leaf itself if no workspaceRoot).
	if m.workspaceRoot == "" {
		if fi, err := os.Lstat(rawAbs); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			if m.metrics != nil {
				m.metrics.IncSymlinkLeaseBlocked()
				m.metrics.IncSecurityBlock("toctou_symlink_component")
			}
			return &CodedError{
				Code:    CodeSymlinkEscape,
				Message: fmt.Sprintf("TOCTOU symlink component detected at %q", rawAbs),
				Details: map[string]string{"path": rawAbs},
			}
		}
		return nil
	}

	absWS, err := filepath.Abs(m.workspaceRoot)
	if err != nil {
		return err
	}
	absWS = filepath.Clean(absWS)
	rel, err := filepath.Rel(absWS, rawAbs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		// Also try relative to canonical workspace root in case workspaceRoot itself contains a system symlink (e.g. /tmp -> /private/tmp).
		if m.canonWorkspaceRoot != "" {
			rel, err = filepath.Rel(m.canonWorkspaceRoot, rawAbs)
			absWS = m.canonWorkspaceRoot
		}
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if m.metrics != nil {
				m.metrics.IncSymlinkLeaseBlocked()
			}
			return &CodedError{
				Code:    CodeSymlinkEscape,
				Message: fmt.Sprintf("write target %q escapes workspace root", rawAbs),
			}
		}
	}
	if rel == "." {
		return nil
	}
	cur := absWS
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		fi, lerr := os.Lstat(cur)
		if os.IsNotExist(lerr) {
			break
		}
		if lerr != nil {
			return lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if m.metrics != nil {
				m.metrics.IncSymlinkLeaseBlocked()
				m.metrics.IncSecurityBlock("toctou_symlink_component")
			}
			return &CodedError{
				Code:    CodeSymlinkEscape,
				Message: fmt.Sprintf("TOCTOU symlink component detected at %q", cur),
				Details: map[string]string{"symlink_path": cur},
			}
		}
	}
	return nil
}

// CheckReadAccess verifies whether readerOwnerID may read targetPath under current
// write lease isolation semantics (block vs snapshot).
// Returns (canonicalPath, useSnapshot, error).
func (m *WriteLeaseManager) CheckReadAccess(ctx context.Context, readerOwnerID, targetPath string) (string, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	canon, _, err := m.resolveAndBound(targetPath)
	if err != nil {
		return "", false, err
	}

	for {
		var conflict *ActiveLease
		m.mu.RLock()
		for otherOwner, leases := range m.byOwner {
			if otherOwner == readerOwnerID {
				continue
			}
			for _, l := range leases {
				if PathsOverlap(canon, l.CanonicalPath) {
					conflict = l
					break
				}
			}
			if conflict != nil {
				break
			}
		}
		m.mu.RUnlock()

		if conflict == nil {
			return canon, false, nil
		}

		if m.readIsolation == ReadIsolationSnapshot && m.baselineReader != nil {
			return canon, true, nil
		}

		if m.waitOnReadConflict {
			select {
			case <-conflict.released:
				continue
			case <-ctx.Done():
				return canon, false, ctx.Err()
			}
		}

		if m.metrics != nil {
			m.metrics.IncWriteLeaseConflict()
		}
		return canon, false, &CodedError{
			Code: CodeWriteLeaseReadConflict,
			Message: fmt.Sprintf("read-only sibling %q blocked from reading dirty path %q currently leased by %q",
				readerOwnerID, canon, conflict.OwnerID),
			Details: map[string]string{
				"reader_id":      readerOwnerID,
				"canonical_path": canon,
				"holder_id":      conflict.OwnerID,
			},
		}
	}
}

// ReadFileIsolated reads targetPath for readerOwnerID honoring write-lease read isolation:
// under ReadIsolationBlock it returns ErrWriteLeaseReadConflict (or waits when configured);
// under ReadIsolationSnapshot it routes to the pre-dispatch baseline snapshot without reading
// uncommitted dirty writes.
func (m *WriteLeaseManager) ReadFileIsolated(ctx context.Context, readerOwnerID, targetPath string) (ReadResult, error) {
	canon, useSnapshot, err := m.CheckReadAccess(ctx, readerOwnerID, targetPath)
	if err != nil {
		return ReadResult{}, err
	}
	if useSnapshot {
		data, err := m.baselineReader.ReadBaseline(canon)
		if err != nil {
			return ReadResult{}, err
		}
		return ReadResult{
			CanonicalPath: canon,
			Data:          data,
			FromSnapshot:  true,
		}, nil
	}
	data, err := os.ReadFile(canon)
	if err != nil {
		return ReadResult{}, err
	}
	return ReadResult{
		CanonicalPath: canon,
		Data:          data,
		FromSnapshot:  false,
	}, nil
}
