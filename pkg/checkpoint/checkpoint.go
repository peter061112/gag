package checkpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

const (
	// MaxCASFileBytes is the exact 10 MiB threshold (10,485,760 bytes) for CAS snapshots.
	// Files <= MaxCASFileBytes are included; files > MaxCASFileBytes are skipped and recorded.
	MaxCASFileBytes = 10 * 1024 * 1024
	// DefaultMaxTotalBytes is the default 2 GiB checkpoint storage quota.
	DefaultMaxTotalBytes int64 = 2 << 30
)

// BackendType identifies the snapshot storage mechanism.
type BackendType string

const (
	BackendAuto BackendType = ""
	BackendGit  BackendType = "git"
	BackendCAS  BackendType = "cas"
)

// RewindMode selects the 3-granularity rewind scope.
type RewindMode string

const (
	RewindCodeOnly         RewindMode = "code-only"
	RewindConversationOnly RewindMode = "conversation-only"
	RewindBoth             RewindMode = "both"
)

// NormalizeRewindMode normalizes aliases ("code" -> "code-only", "chat" -> "conversation-only", "" -> "both").
func NormalizeRewindMode(m RewindMode) (RewindMode, error) {
	switch strings.ToLower(strings.TrimSpace(string(m))) {
	case "", "both":
		return RewindBoth, nil
	case "code", "code-only":
		return RewindCodeOnly, nil
	case "chat", "conversation", "conversation-only":
		return RewindConversationOnly, nil
	default:
		return "", fmt.Errorf("%w: unsupported rewind mode %q", ErrInvalidArgument, m)
	}
}

// FileEntry captures metadata and content identity for a managed file in a checkpoint.
type FileEntry struct {
	Path            string      `json:"path"`
	Mode            fs.FileMode `json:"mode"`
	Size            int64       `json:"size"`
	ModTimeUnixNano int64       `json:"mtime_unix_nano"`
	SHA256          string      `json:"sha256"`
	GitBlobOID      string      `json:"git_blob_oid,omitempty"`
}

// SkippedFile records a file excluded from a checkpoint (e.g. > 10 MiB binary or escaping symlink).
type SkippedFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Reason string `json:"reason"`
}

// Checkpoint is an immutable snapshot record bound to a workspace state and optional DAG leaf.
type Checkpoint struct {
	ID           string               `json:"id"`
	SessionID    string               `json:"session_id,omitempty"`
	ParentID     string               `json:"parent_id,omitempty"`
	DAGNodeID    string               `json:"dag_node_id,omitempty"`
	Backend      BackendType          `json:"backend"`
	TreeHash     string               `json:"tree_hash,omitempty"`
	Label        string               `json:"label,omitempty"`
	CreatedAt    time.Time            `json:"created_at"`
	Files        map[string]FileEntry `json:"files"`
	SkippedFiles []SkippedFile        `json:"skipped_files,omitempty"`
	TotalBytes   int64                `json:"total_bytes"`
}

// Metrics holds Prometheus counters registered by pkg/checkpoint.
type Metrics struct {
	CreatedTotal        *telemetry.CounterVec
	RewindsTotal        *telemetry.CounterVec
	DriftConflictsTotal *telemetry.CounterVec
}

// RegisterMetrics registers canonical checkpoint metrics onto reg.
func RegisterMetrics(reg *telemetry.Registry) (*Metrics, error) {
	if reg == nil {
		return nil, nil
	}
	m := &Metrics{}
	var err error
	m.CreatedTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_checkpoints_created_total",
		Help:   "Total workspace checkpoints created by backend.",
		Labels: []string{"backend"},
	})
	if err != nil {
		return nil, err
	}
	m.RewindsTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_rewinds_total",
		Help:   "Total rewind operations by scope and result.",
		Labels: []string{"scope", "result"},
	})
	if err != nil {
		return nil, err
	}
	m.DriftConflictsTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name: "gag_rewind_drift_conflicts_total",
		Help: "Total rewind operations halted by external edit drift.",
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// ManagerConfig configures a dual-backend Checkpoint Manager.
type ManagerConfig struct {
	WorkspaceDir    string
	StoreDir        string
	SessionID       string
	Backend         BackendType
	ReadOnly        bool
	VirtualFS       bool
	DAG             DAGStore
	Redactor        *redactor.Redactor
	MaxCASFileBytes int64
	Registry        *telemetry.Registry
	Metrics         *Metrics
	Clock           func() time.Time
}

type statCacheEntry struct {
	mtime  int64
	size   int64
	sha256 string
}

// Manager coordinates dual-backend checkpoint creation, external-edit drift detection,
// 3-granularity rewind, undo/redo navigation, unified diffing, and orphan GC.
type Manager struct {
	mu             sync.Mutex
	workspaceDir   string
	storeDir       string
	casDir         string
	metaDir        string
	tmpDir         string
	sessionID      string
	backend        BackendType
	readOnly       bool
	virtualFS      bool
	dag            DAGStore
	redactor       *redactor.Redactor
	maxCASBytes    int64
	metrics        *Metrics
	clock          func() time.Time
	checkpoints    map[string]*Checkpoint
	lastKnownState map[string]FileEntry
	statCache      map[string]statCacheEntry
	history        []string // chronological undo/redo timeline
	cursor         int      // index into history; -1 when empty
}

// NewManager initializes a Checkpoint Manager, auto-detecting Git vs CAS backend.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if strings.TrimSpace(cfg.StoreDir) == "" {
		return nil, fmt.Errorf("%w: StoreDir is required", ErrInvalidArgument)
	}
	var wsDir string
	if strings.TrimSpace(cfg.WorkspaceDir) != "" {
		abs, err := filepath.Abs(cfg.WorkspaceDir)
		if err != nil {
			return nil, err
		}
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			wsDir = resolved
		} else {
			wsDir = abs
		}
	} else if !cfg.VirtualFS {
		return nil, fmt.Errorf("%w: WorkspaceDir is required for non-virtual workspace", ErrInvalidArgument)
	}

	storeDir, err := filepath.Abs(cfg.StoreDir)
	if err != nil {
		return nil, err
	}
	casDir := filepath.Join(storeDir, "cas")
	metaDir := filepath.Join(storeDir, "checkpoints")
	tmpDir := filepath.Join(storeDir, "tmp")
	for _, d := range []string{casDir, metaDir, tmpDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}

	backend := cfg.Backend
	if backend == BackendAuto {
		if wsDir != "" && isGitRepository(wsDir) {
			backend = BackendGit
		} else {
			backend = BackendCAS
		}
	}
	if backend != BackendGit && backend != BackendCAS {
		return nil, fmt.Errorf("%w: unknown backend %q", ErrInvalidArgument, backend)
	}

	maxCAS := cfg.MaxCASFileBytes
	if maxCAS <= 0 {
		maxCAS = MaxCASFileBytes
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	metrics := cfg.Metrics
	if metrics == nil && cfg.Registry != nil {
		metrics, err = RegisterMetrics(cfg.Registry)
		if err != nil {
			return nil, err
		}
	}

	m := &Manager{
		workspaceDir:   wsDir,
		storeDir:       storeDir,
		casDir:         casDir,
		metaDir:        metaDir,
		tmpDir:         tmpDir,
		sessionID:      cfg.SessionID,
		backend:        backend,
		readOnly:       cfg.ReadOnly,
		virtualFS:      cfg.VirtualFS,
		dag:            cfg.DAG,
		redactor:       red,
		maxCASBytes:    maxCAS,
		metrics:        metrics,
		clock:          clk,
		checkpoints:    make(map[string]*Checkpoint),
		lastKnownState: make(map[string]FileEntry),
		statCache:      make(map[string]statCacheEntry),
		cursor:         -1,
	}
	if err := m.loadExistingMetadata(); err != nil {
		return nil, err
	}
	return m, nil
}

// Backend returns the active checkpoint backend ("git" or "cas").
func (m *Manager) Backend() BackendType {
	return m.backend
}

func (m *Manager) loadExistingMetadata() error {
	entries, err := os.ReadDir(m.metaDir)
	if err != nil {
		return err
	}
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(m.metaDir, de.Name()))
		if err != nil {
			continue
		}
		var cp Checkpoint
		if err := json.Unmarshal(raw, &cp); err == nil && cp.ID != "" {
			if cp.Files == nil {
				cp.Files = make(map[string]FileEntry)
			}
			m.checkpoints[cp.ID] = &cp
		}
	}
	return nil
}

// CreateCheckpoint captures a lightweight workspace snapshot using either the
// shadow-index Git backend (zero .git/index or HEAD pollution) or the CAS blob backend.
func (m *Manager) CreateCheckpoint(ctx context.Context, label string) (*Checkpoint, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp, err := m.createCheckpointLocked(ctx, label, true)
	if err != nil {
		return nil, err
	}
	return cloneCheckpoint(cp), nil
}

func (m *Manager) createCheckpointLocked(ctx context.Context, label string, pushHistory bool) (*Checkpoint, error) {
	var (
		treeHash string
		files    map[string]FileEntry
		skipped  []SkippedFile
		total    int64
		err      error
	)

	if m.virtualFS || m.workspaceDir == "" {
		files = make(map[string]FileEntry)
	} else if m.backend == BackendGit {
		treeHash, files, skipped, total, err = m.snapshotGitShadowIndex(ctx)
	} else {
		treeHash, files, skipped, total, err = m.snapshotCAS(ctx)
	}
	if err != nil {
		return nil, err
	}

	var parentID string
	if m.cursor >= 0 && m.cursor < len(m.history) {
		parentID = m.history[m.cursor]
	}
	var dagNode string
	if m.dag != nil {
		dagNode = m.dag.CurrentLeaf()
	}

	id := makeCheckpointID(treeHash, m.clock())
	cp := &Checkpoint{
		ID:           id,
		SessionID:    m.sessionID,
		ParentID:     parentID,
		DAGNodeID:    dagNode,
		Backend:      m.backend,
		TreeHash:     treeHash,
		Label:        label,
		CreatedAt:    m.clock(),
		Files:        files,
		SkippedFiles: skipped,
		TotalBytes:   total,
	}

	if m.backend == BackendGit && treeHash != "" && m.workspaceDir != "" {
		// Anchor shadow tree under a private ref without touching HEAD or reflog.
		if _, err := runGit(ctx, m.workspaceDir, nil, "update-ref", "--no-deref", "refs/gag/checkpoints/"+id, treeHash); err != nil {
			return nil, fmt.Errorf("checkpoint: anchor git shadow tree: %w", err)
		}
	}

	if err := m.persistCheckpoint(cp); err != nil {
		return nil, err
	}
	m.checkpoints[cp.ID] = cp

	if m.dag != nil && dagNode != "" {
		if err := m.dag.BindCheckpoint(dagNode, cp.ID); err != nil {
			return nil, err
		}
	}

	if pushHistory {
		if m.cursor >= 0 && m.cursor < len(m.history)-1 {
			m.history = m.history[:m.cursor+1]
		}
		m.history = append(m.history, cp.ID)
		m.cursor = len(m.history) - 1
	}

	m.lastKnownState = cloneFileMap(files)
	if m.metrics != nil && m.metrics.CreatedTotal != nil {
		m.metrics.CreatedTotal.Inc(string(m.backend))
	}
	return cp, nil
}

// RecordAgentState refreshes the baseline state after controlled agent edits so
// subsequent external IDE modifications are accurately detected as drift.
func (m *Manager) RecordAgentState(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.virtualFS || m.workspaceDir == "" {
		return nil
	}
	files, _, _, err := m.scanWorkspaceFiles(ctx, false)
	if err != nil {
		return err
	}
	m.lastKnownState = files
	return nil
}

func (m *Manager) snapshotGitShadowIndex(ctx context.Context) (string, map[string]FileEntry, []SkippedFile, int64, error) {
	tmpIndex := filepath.Join(m.tmpDir, "shadow-idx-"+randomHex(8))
	defer os.Remove(tmpIndex)

	env := []string{"GIT_INDEX_FILE=" + tmpIndex}
	if _, err := runGit(ctx, m.workspaceDir, env, "add", "-A"); err != nil {
		return "", nil, nil, 0, fmt.Errorf("checkpoint: git shadow add: %w", err)
	}
	treeOut, err := runGit(ctx, m.workspaceDir, env, "write-tree")
	if err != nil {
		return "", nil, nil, 0, fmt.Errorf("checkpoint: git shadow write-tree: %w", err)
	}
	treeHash := strings.TrimSpace(string(treeOut))

	// Parse blob OIDs from the immutable Git tree.
	lsOut, err := runGit(ctx, m.workspaceDir, nil, "ls-tree", "-r", "-z", treeHash)
	if err != nil {
		return "", nil, nil, 0, fmt.Errorf("checkpoint: git ls-tree: %w", err)
	}
	blobOIDs := parseGitLsTreeZ(lsOut)

	files, skipped, total, err := m.scanWorkspaceFiles(ctx, false)
	if err != nil {
		return "", nil, nil, 0, err
	}
	for rel, entry := range files {
		if oid, ok := blobOIDs[rel]; ok {
			entry.GitBlobOID = oid
			files[rel] = entry
		}
	}
	return treeHash, files, skipped, total, nil
}

func parseGitLsTreeZ(raw []byte) map[string]string {
	out := make(map[string]string)
	for _, rec := range bytes.Split(raw, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			continue
		}
		meta := strings.Fields(string(rec[:tab]))
		rel := string(rec[tab+1:])
		if len(meta) >= 3 && meta[1] == "blob" {
			out[rel] = meta[2]
		}
	}
	return out
}

func (m *Manager) snapshotCAS(ctx context.Context) (string, map[string]FileEntry, []SkippedFile, int64, error) {
	files, skipped, total, err := m.scanWorkspaceFiles(ctx, true)
	if err != nil {
		return "", nil, nil, 0, err
	}
	// Deterministic tree hash over sorted (path, mode, sha256) tuples.
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	h := sha256.New()
	for _, k := range keys {
		fe := files[k]
		fmt.Fprintf(h, "%s\x00%o\x00%s\n", fe.Path, fe.Mode, fe.SHA256)
	}
	return hex.EncodeToString(h.Sum(nil)), files, skipped, total, nil
}

func (m *Manager) scanWorkspaceFiles(ctx context.Context, storeCAS bool) (map[string]FileEntry, []SkippedFile, int64, error) {
	files := make(map[string]FileEntry)
	var skipped []SkippedFile
	var total int64

	rootFilter := loadIgnoreFilter(m.workspaceDir)
	var walk func(relDir string, flt *ignoreFilter) error
	walk = func(relDir string, flt *ignoreFilter) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		absDir := m.workspaceDir
		if relDir != "" {
			absDir = filepath.Join(m.workspaceDir, filepath.FromSlash(relDir))
		}
		entries, err := os.ReadDir(absDir)
		if err != nil {
			return err
		}
		for _, de := range entries {
			name := de.Name()
			if name == ".git" {
				continue
			}
			rel := name
			if relDir != "" {
				rel = relDir + "/" + name
			}
			full := filepath.Join(absDir, name)
			linfo, err := os.Lstat(full)
			if err != nil {
				continue
			}
			// Guard against symlinks escaping workspace root.
			if linfo.Mode()&os.ModeSymlink != 0 {
				target, rerr := filepath.EvalSymlinks(full)
				if rerr != nil || !isWithinDir(m.workspaceDir, target) {
					skipped = append(skipped, SkippedFile{Path: rel, Size: linfo.Size(), Reason: "symlink_escape"})
					continue
				}
				// Skip symlinks to directories to avoid loops.
				if tinfo, serr := os.Stat(target); serr != nil || tinfo.IsDir() {
					continue
				}
			}
			if linfo.IsDir() {
				if flt.match(rel, true) {
					continue
				}
				subFlt := flt.clone()
				subFlt.loadDir(m.workspaceDir, rel)
				if err := walk(rel, subFlt); err != nil {
					return err
				}
				continue
			}
			if !linfo.Mode().IsRegular() {
				continue
			}
			if flt.match(rel, false) {
				continue
			}
			size := linfo.Size()
			if size > m.maxCASBytes {
				skipped = append(skipped, SkippedFile{
					Path:   rel,
					Size:   size,
					Reason: "exceeds_10mib_limit",
				})
				continue
			}

			mtime := linfo.ModTime().UnixNano()
			var sha string
			var data []byte
			// Avoid racy-git stat collisions: only trust stat cache for files whose
			// mtime is older than the filesystem timestamp granularity window (2s).
			statCacheSafe := time.Since(linfo.ModTime()) > 2*time.Second
			if cached, ok := m.statCache[rel]; ok && statCacheSafe && cached.mtime == mtime && cached.size == size {
				sha = cached.sha256
				if storeCAS && !m.casBlobExists(sha) {
					data, err = os.ReadFile(full)
					if err != nil {
						return err
					}
					if err := m.writeCASBlob(sha, data); err != nil {
						return err
					}
				}
			} else {
				data, err = os.ReadFile(full)
				if err != nil {
					return err
				}
				sum := sha256.Sum256(data)
				sha = hex.EncodeToString(sum[:])
				m.statCache[rel] = statCacheEntry{mtime: mtime, size: size, sha256: sha}
				if storeCAS {
					if err := m.writeCASBlob(sha, data); err != nil {
						return err
					}
				}
			}
			files[rel] = FileEntry{
				Path:            rel,
				Mode:            linfo.Mode().Perm(),
				Size:            size,
				ModTimeUnixNano: mtime,
				SHA256:          sha,
			}
			total += size
		}
		return nil
	}

	if err := walk("", rootFilter); err != nil {
		return nil, nil, 0, err
	}
	slices.SortFunc(skipped, func(a, b SkippedFile) int {
		return strings.Compare(a.Path, b.Path)
	})
	return files, skipped, total, nil
}

func (m *Manager) casBlobPath(sha string) string {
	return filepath.Join(m.casDir, sha[:2], sha)
}

func (m *Manager) casBlobExists(sha string) bool {
	if len(sha) < 4 {
		return false
	}
	_, err := os.Stat(m.casBlobPath(sha))
	return err == nil
}

func (m *Manager) writeCASBlob(sha string, data []byte) error {
	dst := m.casBlobPath(sha)
	if _, err := os.Stat(dst); err == nil {
		return nil // Deduplicated: zero redundant copy.
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	return atomicWriteOSFile(dst, data, 0o600)
}

func (m *Manager) readCheckpointFile(ctx context.Context, cp *Checkpoint, fe FileEntry) ([]byte, error) {
	if cp.Backend == BackendGit && fe.GitBlobOID != "" {
		out, err := runGit(ctx, m.workspaceDir, nil, "cat-file", "blob", fe.GitBlobOID)
		if err == nil {
			return out, nil
		}
	}
	if cp.Backend == BackendGit && cp.TreeHash != "" {
		out, err := runGit(ctx, m.workspaceDir, nil, "cat-file", "blob", cp.TreeHash+":"+fe.Path)
		if err == nil {
			return out, nil
		}
	}
	return os.ReadFile(m.casBlobPath(fe.SHA256))
}

func (m *Manager) persistCheckpoint(cp *Checkpoint) error {
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteOSFile(filepath.Join(m.metaDir, cp.ID+".json"), raw, 0o600)
}

// RewindOptions controls 3-granularity rewind and external-edit drift handling.
type RewindOptions struct {
	TargetID        string     `json:"target_id"`
	Mode            RewindMode `json:"mode"`
	Force           bool       `json:"force,omitempty"`
	BackupConflicts bool       `json:"backup_conflicts,omitempty"`
}

// RewindResult reports the outcome of a Rewind / Undo / Redo operation.
type RewindResult struct {
	TargetID              string     `json:"target_id"`
	Mode                  RewindMode `json:"mode"`
	DAGLeafID             string     `json:"dag_leaf_id,omitempty"`
	RestoredFiles         []string   `json:"restored_files,omitempty"`
	DeletedFiles          []string   `json:"deleted_files,omitempty"`
	PreRewindCheckpointID string     `json:"pre_rewind_checkpoint_id,omitempty"`
	BackupCheckpointID    string     `json:"backup_checkpoint_id,omitempty"`
	ConflictBackupDir     string     `json:"conflict_backup_dir,omitempty"`
	Zone4NoticeNodeID     string     `json:"zone4_notice_node_id,omitempty"`
}

// Rewind restores workspace files, conversation DAG leaf, or both atomically with
// external-edit drift conflict protection.
func (m *Manager) Rewind(ctx context.Context, opts RewindOptions) (*RewindResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rewindLocked(ctx, opts, false)
}

func (m *Manager) rewindLocked(ctx context.Context, opts RewindOptions, internalNav bool) (*RewindResult, error) {
	mode, err := NormalizeRewindMode(opts.Mode)
	if err != nil {
		return nil, err
	}
	target, ok := m.checkpoints[opts.TargetID]
	if !ok {
		m.recordRewindMetric(mode, "not_found")
		return nil, fmt.Errorf("%w: %s", ErrCheckpointNotFound, opts.TargetID)
	}

	touchesCode := mode == RewindCodeOnly || mode == RewindBoth
	touchesChat := mode == RewindConversationOnly || mode == RewindBoth

	// Read-only / virtual fs.FS graceful degradation: allow chat-only, block code/both.
	if touchesCode && (m.readOnly || m.virtualFS) {
		m.recordRewindMetric(mode, "readonly")
		return nil, ErrReadOnlyFS
	}

	res := &RewindResult{
		TargetID: target.ID,
		Mode:     mode,
	}

	if touchesCode {
		// 1. Check external manual edit drift against lastKnownState.
		conflicts, cerr := m.detectExternalDrift(ctx)
		if cerr != nil {
			m.recordRewindMetric(mode, "error")
			return nil, cerr
		}
		if len(conflicts) > 0 {
			if !opts.Force {
				if m.metrics != nil && m.metrics.DriftConflictsTotal != nil {
					m.metrics.DriftConflictsTotal.Inc()
				}
				m.recordRewindMetric(mode, "drift_conflict")
				return nil, &ExternalEditDriftError{Conflicts: conflicts}
			}
			// Force override: NEVER silently drop manual edits; create safety backup checkpoint first!
			backupCP, berr := m.createCheckpointLocked(ctx, "force-rewind-backup", false)
			if berr != nil {
				return nil, fmt.Errorf("checkpoint: create force-rewind safety backup: %w", berr)
			}
			res.BackupCheckpointID = backupCP.ID
			if opts.BackupConflicts {
				cdir := filepath.Join(m.storeDir, "conflicts", backupCP.ID)
				if err := m.copyConflicts(cdir, conflicts); err != nil {
					return nil, err
				}
				res.ConflictBackupDir = cdir
			}
		}

		// 2. Save pre-rewind snapshot for lossless /redo when invoked directly (not internal nav).
		if !internalNav && mode == RewindBoth {
			preCP, perr := m.createCheckpointLocked(ctx, "pre-rewind", false)
			if perr != nil {
				return nil, perr
			}
			res.PreRewindCheckpointID = preCP.ID
		}

		// 3. Atomically restore files from target using rollback journal.
		restored, deleted, rerr := m.restoreFilesAtomic(ctx, target)
		if rerr != nil {
			m.recordRewindMetric(mode, "error")
			return nil, rerr
		}
		res.RestoredFiles = restored
		res.DeletedFiles = deleted

		// Refresh lastKnownState to match restored disk state cleanly.
		postFiles, _, _, serr := m.scanWorkspaceFiles(ctx, false)
		if serr == nil {
			m.lastKnownState = postFiles
		}
	}

	if touchesChat && m.dag != nil && target.DAGNodeID != "" {
		if err := m.dag.SwitchLeaf(target.DAGNodeID); err != nil {
			m.recordRewindMetric(mode, "error")
			return nil, err
		}
		res.DAGLeafID = m.dag.CurrentLeaf()
	} else if mode == RewindCodeOnly && m.dag != nil {
		// Code-only rewind keeps conversation leaf lineage and appends a Zone 4 notice.
		note := fmt.Sprintf("Workspace files rewound to checkpoint %s (restored=%d, deleted=%d).",
			target.ID, len(res.RestoredFiles), len(res.DeletedFiles))
		noteID, err := m.dag.AppendNode(m.dag.CurrentLeaf(), "notice", note, map[string]any{
			"zone":          4,
			"checkpoint_id": target.ID,
			"scope":         string(RewindCodeOnly),
		})
		if err != nil {
			return nil, err
		}
		res.Zone4NoticeNodeID = noteID
		res.DAGLeafID = m.dag.CurrentLeaf()
	} else if m.dag != nil {
		res.DAGLeafID = m.dag.CurrentLeaf()
	}

	m.recordRewindMetric(mode, "ok")
	return res, nil
}

func (m *Manager) recordRewindMetric(mode RewindMode, result string) {
	if m.metrics != nil && m.metrics.RewindsTotal != nil {
		m.metrics.RewindsTotal.Inc(string(mode), result)
	}
}

func (m *Manager) detectExternalDrift(ctx context.Context) ([]DriftConflict, error) {
	if len(m.lastKnownState) == 0 {
		return nil, nil
	}
	current, _, _, err := m.scanWorkspaceFiles(ctx, false)
	if err != nil {
		return nil, err
	}
	var conflicts []DriftConflict
	seen := make(map[string]struct{})

	for rel, known := range m.lastKnownState {
		seen[rel] = struct{}{}
		cur, exists := current[rel]
		if !exists {
			conflicts = append(conflicts, DriftConflict{
				Path:   rel,
				Reason: "deleted",
			})
			continue
		}
		if cur.SHA256 != known.SHA256 || cur.Size != known.Size || cur.ModTimeUnixNano != known.ModTimeUnixNano {
			summary := fmt.Sprintf("size %d -> %d, sha256 %s -> %s", known.Size, cur.Size, shortSHA(known.SHA256), shortSHA(cur.SHA256))
			conflicts = append(conflicts, DriftConflict{
				Path:        rel,
				Reason:      "modified",
				DiffSummary: summary,
			})
		}
	}
	for rel := range current {
		if _, ok := seen[rel]; !ok {
			conflicts = append(conflicts, DriftConflict{
				Path:   rel,
				Reason: "created",
			})
		}
	}
	slices.SortFunc(conflicts, func(a, b DriftConflict) int {
		return strings.Compare(a.Path, b.Path)
	})
	return conflicts, nil
}

func (m *Manager) copyConflicts(destDir string, conflicts []DriftConflict) error {
	for _, c := range conflicts {
		if c.Reason == "deleted" {
			continue
		}
		src := filepath.Join(m.workspaceDir, filepath.FromSlash(c.Path))
		data, err := os.ReadFile(src)
		if err != nil {
			continue
		}
		dst := filepath.Join(destDir, filepath.FromSlash(c.Path))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := atomicWriteOSFile(dst, data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

type rollbackEntry struct {
	rel       string
	existed   bool
	origBytes []byte
	origMode  fs.FileMode
}

func (m *Manager) restoreFilesAtomic(ctx context.Context, target *Checkpoint) ([]string, []string, error) {
	current, _, _, err := m.scanWorkspaceFiles(ctx, false)
	if err != nil {
		return nil, nil, err
	}

	// Pre-read all target contents into memory before modifying any file on disk.
	desired := make(map[string][]byte, len(target.Files))
	targetPaths := make([]string, 0, len(target.Files))
	for rel := range target.Files {
		targetPaths = append(targetPaths, rel)
	}
	slices.Sort(targetPaths)

	for _, rel := range targetPaths {
		fe := target.Files[rel]
		full := filepath.Join(m.workspaceDir, filepath.FromSlash(rel))
		if !isWithinDir(m.workspaceDir, full) {
			return nil, nil, fmt.Errorf("%w: %s", ErrSymlinkEscape, rel)
		}
		if cur, exists := current[rel]; exists && cur.SHA256 == fe.SHA256 && cur.Mode == fe.Mode {
			continue // unchanged file: no disk write needed
		}
		raw, err := m.readCheckpointFile(ctx, target, fe)
		if err != nil {
			return nil, nil, fmt.Errorf("checkpoint: read snapshot blob for %s: %w", rel, err)
		}
		desired[rel] = raw
	}

	// Identify managed non-ignored files created after target checkpoint that must be removed.
	var toDelete []string
	for rel := range current {
		if _, inTarget := target.Files[rel]; !inTarget {
			toDelete = append(toDelete, rel)
		}
	}
	slices.Sort(toDelete)

	var journal []rollbackEntry
	rollback := func() {
		rollbackRestoreJournal(m.workspaceDir, journal)
	}

	var restored []string
	for _, rel := range targetPaths {
		data, needsWrite := desired[rel]
		if !needsWrite {
			continue
		}
		fe := target.Files[rel]
		full := filepath.Join(m.workspaceDir, filepath.FromSlash(rel))
		entry := rollbackEntry{rel: rel}
		if info, err := os.Stat(full); err == nil {
			entry.existed = true
			entry.origMode = info.Mode().Perm()
			entry.origBytes, _ = os.ReadFile(full)
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			rollback()
			return nil, nil, err
		}
		mode := fe.Mode
		if mode == 0 {
			mode = 0o644
		}
		if err := atomicWriteOSFile(full, data, mode); err != nil {
			rollback()
			return nil, nil, err
		}
		journal = append(journal, entry)
		restored = append(restored, rel)
	}

	var deleted []string
	for _, rel := range toDelete {
		full := filepath.Join(m.workspaceDir, filepath.FromSlash(rel))
		entry := rollbackEntry{rel: rel}
		if info, err := os.Stat(full); err == nil {
			entry.existed = true
			entry.origMode = info.Mode().Perm()
			entry.origBytes, _ = os.ReadFile(full)
		}
		if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
			rollback()
			return nil, nil, err
		}
		journal = append(journal, entry)
		deleted = append(deleted, rel)
	}

	return restored, deleted, nil
}

func rollbackRestoreJournal(wsDir string, journal []rollbackEntry) {
	for i := len(journal) - 1; i >= 0; i-- {
		j := journal[i]
		full := filepath.Join(wsDir, filepath.FromSlash(j.rel))
		if j.existed {
			_ = os.MkdirAll(filepath.Dir(full), 0o755)
			_ = atomicWriteOSFile(full, j.origBytes, j.origMode)
		} else {
			_ = os.Remove(full)
		}
	}
}

// Undo steps backward N checkpoints (default 1) on the session undo/redo stack.
func (m *Manager) Undo(ctx context.Context, steps int, opts RewindOptions) (*RewindResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if steps <= 0 {
		steps = 1
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cursor-steps < 0 {
		return nil, ErrNothingToUndo
	}
	targetIdx := m.cursor - steps
	opts.TargetID = m.history[targetIdx]
	if opts.Mode == "" {
		opts.Mode = RewindBoth
	}
	res, err := m.rewindLocked(ctx, opts, true)
	if err != nil {
		return nil, err
	}
	m.cursor = targetIdx
	return res, nil
}

// Redo steps forward N checkpoints (default 1) on the session undo/redo stack.
func (m *Manager) Redo(ctx context.Context, steps int, opts RewindOptions) (*RewindResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if steps <= 0 {
		steps = 1
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cursor+steps >= len(m.history) {
		return nil, ErrNothingToRedo
	}
	targetIdx := m.cursor + steps
	opts.TargetID = m.history[targetIdx]
	if opts.Mode == "" {
		opts.Mode = RewindBoth
	}
	res, err := m.rewindLocked(ctx, opts, true)
	if err != nil {
		return nil, err
	}
	m.cursor = targetIdx
	return res, nil
}

// DiffResult contains the redacted unified diff and changed file paths.
type DiffResult struct {
	FromID       string   `json:"from_id"`
	ToID         string   `json:"to_id"` // "workspace" when diffing against live disk
	ChangedFiles []string `json:"changed_files,omitempty"`
	UnifiedDiff  string   `json:"unified_diff"`
}

// Diff computes a redacted unified diff between fromID and toID (or the live
// workspace when toID == "").
func (m *Manager) Diff(ctx context.Context, fromID, toID string) (*DiffResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	fromCP, ok := m.checkpoints[fromID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrCheckpointNotFound, fromID)
	}

	var toCP *Checkpoint
	var toFiles map[string]FileEntry
	targetLabel := toID
	if toID == "" {
		targetLabel = "workspace"
		var err error
		toFiles, _, _, err = m.scanWorkspaceFiles(ctx, false)
		if err != nil {
			return nil, err
		}
	} else {
		var exists bool
		toCP, exists = m.checkpoints[toID]
		if !exists {
			return nil, fmt.Errorf("%w: %s", ErrCheckpointNotFound, toID)
		}
		toFiles = toCP.Files
	}

	pathSet := make(map[string]struct{}, len(fromCP.Files)+len(toFiles))
	for p := range fromCP.Files {
		pathSet[p] = struct{}{}
	}
	for p := range toFiles {
		pathSet[p] = struct{}{}
	}
	allPaths := make([]string, 0, len(pathSet))
	for p := range pathSet {
		allPaths = append(allPaths, p)
	}
	slices.Sort(allPaths)

	var combined strings.Builder
	var changed []string
	for _, rel := range allPaths {
		oldFE, oldOK := fromCP.Files[rel]
		newFE, newOK := toFiles[rel]
		if oldOK && newOK && oldFE.SHA256 == newFE.SHA256 {
			continue
		}
		var oldBytes, newBytes []byte
		if oldOK {
			oldBytes, _ = m.readCheckpointFile(ctx, fromCP, oldFE)
		}
		if newOK {
			if toCP != nil {
				newBytes, _ = m.readCheckpointFile(ctx, toCP, newFE)
			} else {
				newBytes, _ = os.ReadFile(filepath.Join(m.workspaceDir, filepath.FromSlash(rel)))
			}
		}
		fileDiff := buildUnifiedFileDiff(rel, oldBytes, newBytes, oldOK, newOK)
		if fileDiff != "" {
			changed = append(changed, rel)
			combined.WriteString(fileDiff)
		}
	}

	redacted, _ := m.redactor.RedactString(combined.String())
	return &DiffResult{
		FromID:       fromID,
		ToID:         targetLabel,
		ChangedFiles: changed,
		UnifiedDiff:  redacted,
	}, nil
}

// GCOptions controls checkpoint retention, quota enforcement, and orphan sweeping.
type GCOptions struct {
	ActiveCheckpointIDs []string
	MaxAge              time.Duration
	MaxTotalBytes       int64
	Now                 time.Time
}

// GCReport summarizes pruned checkpoints, CAS blobs, and Git shadow refs.
type GCReport struct {
	RemovedCheckpoints []string `json:"removed_checkpoints,omitempty"`
	RemovedCASBlobs    int      `json:"removed_cas_blobs"`
	RemovedGitRefs     int      `json:"removed_git_refs"`
	ReclaimedBytes     int64    `json:"reclaimed_bytes"`
	RetainedCount      int      `json:"retained_count"`
}

// GC removes expired or over-quota unprotected checkpoints and sweeps orphan CAS
// blobs and Git shadow tree refs while always preserving ActiveCheckpointIDs.
func (m *Manager) GC(ctx context.Context, opts GCOptions) (*GCReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := opts.Now
	if now.IsZero() {
		now = m.clock()
	}
	protected := make(map[string]struct{}, len(opts.ActiveCheckpointIDs))
	for _, id := range opts.ActiveCheckpointIDs {
		if id != "" {
			protected[id] = struct{}{}
		}
	}

	all := make([]*Checkpoint, 0, len(m.checkpoints))
	for _, cp := range m.checkpoints {
		all = append(all, cp)
	}
	// Oldest first so quota eviction reclaims oldest unprotected checkpoints deterministically.
	slices.SortFunc(all, func(a, b *Checkpoint) int {
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})

	toRemove := make(map[string]struct{})
	if opts.MaxAge > 0 {
		for _, cp := range all {
			if _, keep := protected[cp.ID]; keep {
				continue
			}
			if now.Sub(cp.CreatedAt) > opts.MaxAge {
				toRemove[cp.ID] = struct{}{}
			}
		}
	}

	// Enforce total storage byte quota across remaining unprotected checkpoints.
	if opts.MaxTotalBytes > 0 {
		var totalBytes int64
		for _, cp := range all {
			if _, dead := toRemove[cp.ID]; !dead {
				totalBytes += cp.TotalBytes
			}
		}
		for _, cp := range all {
			if totalBytes <= opts.MaxTotalBytes {
				break
			}
			if _, dead := toRemove[cp.ID]; dead {
				continue
			}
			if _, keep := protected[cp.ID]; keep {
				continue
			}
			toRemove[cp.ID] = struct{}{}
			totalBytes -= cp.TotalBytes
		}
	}

	report := &GCReport{}
	for id := range toRemove {
		cp := m.checkpoints[id]
		delete(m.checkpoints, id)
		_ = os.Remove(filepath.Join(m.metaDir, id+".json"))
		if cp.Backend == BackendGit && m.workspaceDir != "" {
			if _, err := runGit(ctx, m.workspaceDir, nil, "update-ref", "-d", "refs/gag/checkpoints/"+id); err == nil {
				report.RemovedGitRefs++
			}
		}
		report.RemovedCheckpoints = append(report.RemovedCheckpoints, id)
	}
	slices.Sort(report.RemovedCheckpoints)

	// Sweep unreferenced orphan CAS blobs.
	referencedBlobs := make(map[string]struct{})
	for _, cp := range m.checkpoints {
		for _, fe := range cp.Files {
			if fe.SHA256 != "" {
				referencedBlobs[fe.SHA256] = struct{}{}
			}
		}
	}
	_ = filepath.WalkDir(m.casDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		sha := d.Name()
		if _, ok := referencedBlobs[sha]; !ok {
			if info, serr := d.Info(); serr == nil {
				report.ReclaimedBytes += info.Size()
			}
			if os.Remove(p) == nil {
				report.RemovedCASBlobs++
			}
		}
		return nil
	})
	report.RetainedCount = len(m.checkpoints)
	return report, nil
}

// GetCheckpoint returns a copy of checkpoint metadata by ID.
func (m *Manager) GetCheckpoint(id string) (*Checkpoint, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp, ok := m.checkpoints[id]
	if !ok {
		return nil, false
	}
	return cloneCheckpoint(cp), true
}

// ListCheckpoints returns all checkpoints sorted oldest to newest.
func (m *Manager) ListCheckpoints() []*Checkpoint {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Checkpoint, 0, len(m.checkpoints))
	for _, cp := range m.checkpoints {
		out = append(out, cloneCheckpoint(cp))
	}
	slices.SortFunc(out, func(a, b *Checkpoint) int {
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// CASBlobCount returns the number of unique deduplicated blob files currently stored on disk.
func (m *Manager) CASBlobCount() int {
	count := 0
	_ = filepath.WalkDir(m.casDir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			count++
		}
		return nil
	})
	return count
}

func isGitRepository(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		return true
	}
	out, err := runGit(context.Background(), dir, nil, "rev-parse", "--is-inside-work-tree")
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func runGit(ctx context.Context, dir string, extraEnv []string, args ...string) ([]byte, error) {
	fullArgs := append([]string{"-c", "core.hooksPath=/dev/null", "-c", "core.logAllRefUpdates=false", "-c", "gc.auto=0"}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s failed: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func isWithinDir(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel))
}

func atomicWriteOSFile(dst string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(dst)
	tmp := filepath.Join(dir, ".gag-tmp-"+randomHex(6))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	_ = f.Chmod(perm)
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	committed = true
	return nil
}

func makeCheckpointID(treeHash string, ts time.Time) string {
	prefix := shortSHA(treeHash)
	if prefix == "" {
		prefix = "empty"
	}
	return fmt.Sprintf("ckpt-%s-%s", prefix, randomHex(4))
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func cloneFileMap(in map[string]FileEntry) map[string]FileEntry {
	out := make(map[string]FileEntry, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneCheckpoint(cp *Checkpoint) *Checkpoint {
	if cp == nil {
		return nil
	}
	c := *cp
	c.Files = cloneFileMap(cp.Files)
	if cp.SkippedFiles != nil {
		c.SkippedFiles = append([]SkippedFile(nil), cp.SkippedFiles...)
	}
	return &c
}

var _ = path.Base
