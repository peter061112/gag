package tunnel

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/sandbox"
	"github.com/peter061112/gag/pkg/spi"
)

const (
	DefaultMaxBlobBytes int64 = 16 * 1024 * 1024
	DefaultMaxSyncBytes int64 = 64 * 1024 * 1024
	DefaultMaxSyncFiles int   = 10_000
)

// CASConfig configures the tenant-scoped content-addressed blob store.
type CASConfig struct {
	RootDir      string // optional disk backing dir; uses temp dir if empty
	MaxBlobBytes int64
	MaxSyncBytes int64
	MaxSyncFiles int
	Metrics      *TunnelMetrics
}

// CASStore stores gzip-compressed content-addressed chunks with strict SHA-256 verification,
// hard size quotas (413), zero temp-file leakage, and tenant-scoped anti-enumeration (404).
type CASStore struct {
	rootDir      string
	tempDir      string
	maxBlobBytes int64
	maxSyncBytes int64
	maxSyncFiles int
	metrics      *TunnelMetrics

	mu       sync.RWMutex
	blobs    map[string][]byte              // sha256 -> raw uncompressed bytes (cached/in-mem fallback)
	diskPath map[string]string              // sha256 -> file path on disk when rootDir != ""
	owners   map[string]map[string]struct{} // tenantID -> set of authorized sha256 digests
}

// NewCASStore constructs a CASStore.
func NewCASStore(cfg CASConfig) (*CASStore, error) {
	if cfg.MaxBlobBytes <= 0 {
		cfg.MaxBlobBytes = DefaultMaxBlobBytes
	}
	if cfg.MaxSyncBytes <= 0 {
		cfg.MaxSyncBytes = DefaultMaxSyncBytes
	}
	if cfg.MaxSyncFiles <= 0 {
		cfg.MaxSyncFiles = DefaultMaxSyncFiles
	}
	var tempDir string
	if strings.TrimSpace(cfg.RootDir) != "" {
		if err := os.MkdirAll(filepath.Join(cfg.RootDir, "blobs"), 0o700); err != nil {
			return nil, fmt.Errorf("cas: create blobs dir: %w", err)
		}
		tempDir = filepath.Join(cfg.RootDir, "tmp")
		if err := os.MkdirAll(tempDir, 0o700); err != nil {
			return nil, fmt.Errorf("cas: create tmp dir: %w", err)
		}
	}
	return &CASStore{
		rootDir:      strings.TrimSpace(cfg.RootDir),
		tempDir:      tempDir,
		maxBlobBytes: cfg.MaxBlobBytes,
		maxSyncBytes: cfg.MaxSyncBytes,
		maxSyncFiles: cfg.MaxSyncFiles,
		metrics:      cfg.Metrics,
		blobs:        make(map[string][]byte),
		diskPath:     make(map[string]string),
		owners:       make(map[string]map[string]struct{}),
	}, nil
}

// TempFileCount returns the number of temporary files currently present in the CAS staging dir
// (must always be 0 after operations complete or fail).
func (s *CASStore) TempFileCount() int {
	if s.tempDir == "" {
		return 0
	}
	entries, err := os.ReadDir(s.tempDir)
	if err != nil {
		return 0
	}
	return len(entries)
}

func normalizeTenant(tenantID string) string {
	t := strings.TrimSpace(tenantID)
	if t == "" {
		return "default"
	}
	return t
}

func isValidSHA256Hex(h string) bool {
	if len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// HeadBlob probes whether tenantID owns blob digest (cross-tenant probes strictly return false -> anti-enum 404).
func (s *CASStore) HeadBlob(tenantID, digest string) bool {
	digest = strings.ToLower(strings.TrimSpace(digest))
	if !isValidSHA256Hex(digest) {
		return false
	}
	t := normalizeTenant(tenantID)
	s.mu.RLock()
	defer s.mu.RUnlock()
	owned, ok := s.owners[t]
	if !ok {
		return false
	}
	_, exists := owned[digest]
	return exists
}

// PutBlob decompresses (if gzipped), verifies SHA-256 against expectedDigest, enforces MaxBlobBytes,
// cleans up any temp files on error, and registers ownership for tenantID.
func (s *CASStore) PutBlob(tenantID, expectedDigest string, payload []byte, gzipped bool) (rawSize int64, wireSize int64, err error) {
	expectedDigest = strings.ToLower(strings.TrimSpace(expectedDigest))
	if !isValidSHA256Hex(expectedDigest) {
		return 0, 0, fmt.Errorf("%w: invalid sha256 digest %q", ErrBlobHashMismatch, expectedDigest)
	}
	wireSize = int64(len(payload))
	if wireSize > s.maxBlobBytes*2 {
		return 0, wireSize, fmt.Errorf("%w: wire blob %d exceeds limit", ErrQuotaExceeded, wireSize)
	}

	var reader io.Reader = bytes.NewReader(payload)
	if gzipped {
		gzr, gerr := gzip.NewReader(reader)
		if gerr != nil {
			return 0, wireSize, fmt.Errorf("%w: invalid gzip stream: %v", ErrBlobHashMismatch, gerr)
		}
		defer gzr.Close()
		reader = gzr
	}

	// Stream into optional temp file while hashing + enforcing MaxBlobBytes.
	var (
		tmpFile   *os.File
		tmpPath   string
		committed bool
		memBuf    bytes.Buffer
		dstW      io.Writer
	)
	if s.tempDir != "" {
		f, cerr := os.CreateTemp(s.tempDir, "cas-*.tmp")
		if cerr != nil {
			return 0, wireSize, cerr
		}
		tmpFile = f
		tmpPath = f.Name()
		defer func() {
			if !committed {
				_ = tmpFile.Close()
				_ = os.Remove(tmpPath)
			}
		}()
		dstW = tmpFile
	} else {
		dstW = &memBuf
	}

	hasher := sha256.New()
	limited := io.LimitReader(reader, s.maxBlobBytes+1)
	n, rerr := io.Copy(io.MultiWriter(dstW, hasher), limited)
	if rerr != nil {
		return 0, wireSize, fmt.Errorf("%w: read blob: %v", ErrBlobHashMismatch, rerr)
	}
	if n > s.maxBlobBytes {
		return 0, wireSize, fmt.Errorf("%w: blob size %d exceeds max_blob_bytes %d", ErrQuotaExceeded, n, s.maxBlobBytes)
	}

	actualDigest := hex.EncodeToString(hasher.Sum(nil))
	if actualDigest != expectedDigest {
		return 0, wireSize, fmt.Errorf("%w: expected %s got %s", ErrBlobHashMismatch, expectedDigest, actualDigest)
	}

	var finalPath string
	var rawBytes []byte
	if tmpFile != nil {
		if err := tmpFile.Chmod(0o600); err != nil {
			return 0, wireSize, err
		}
		if err := tmpFile.Close(); err != nil {
			return 0, wireSize, err
		}
		finalPath = filepath.Join(s.rootDir, "blobs", expectedDigest)
		if err := os.Rename(tmpPath, finalPath); err != nil {
			_ = os.Remove(tmpPath)
			return 0, wireSize, err
		}
		committed = true
	} else {
		rawBytes = bytes.Clone(memBuf.Bytes())
	}

	t := normalizeTenant(tenantID)
	s.mu.Lock()
	if finalPath != "" {
		s.diskPath[expectedDigest] = finalPath
	} else {
		s.blobs[expectedDigest] = rawBytes
	}
	if s.owners[t] == nil {
		s.owners[t] = make(map[string]struct{})
	}
	s.owners[t][expectedDigest] = struct{}{}
	s.mu.Unlock()

	return n, wireSize, nil
}

// GetBlob retrieves uncompressed blob bytes strictly scoped to tenantID.
// Missing blobs OR blobs owned only by another tenant return ErrBlobNotFound (anti-enum 404).
func (s *CASStore) GetBlob(tenantID, digest string) ([]byte, error) {
	digest = strings.ToLower(strings.TrimSpace(digest))
	if !isValidSHA256Hex(digest) {
		return nil, ErrBlobNotFound
	}
	t := normalizeTenant(tenantID)
	s.mu.RLock()
	owned := s.owners[t]
	_, ok := owned[digest]
	if !ok {
		s.mu.RUnlock()
		return nil, ErrBlobNotFound
	}
	dpath := s.diskPath[digest]
	raw := s.blobs[digest]
	s.mu.RUnlock()

	if dpath != "" {
		b, err := os.ReadFile(dpath)
		if err != nil {
			return nil, ErrBlobNotFound
		}
		return b, nil
	}
	return bytes.Clone(raw), nil
}

// Handler serves HEAD/PUT/GET /v1/cluster/blobs/{sha256} enforcing tenant anti-enumeration 404,
// SHA-256 integrity 400, and size quota 413.
func (s *CASStore) Handler(extractTenant func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")

		if !strings.HasPrefix(r.URL.Path, "/v1/cluster/blobs/") {
			http.NotFound(w, r)
			return
		}
		digest := strings.TrimPrefix(r.URL.Path, "/v1/cluster/blobs/")
		tenantID := "default"
		if extractTenant != nil {
			tenantID = extractTenant(r)
		} else if hdr := strings.TrimSpace(r.Header.Get("X-Tenant-ID")); hdr != "" {
			tenantID = hdr
		}

		switch r.Method {
		case http.MethodHead:
			if !s.HeadBlob(tenantID, digest) {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)

		case http.MethodGet:
			raw, err := s.GetBlob(tenantID, digest)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("X-Blob-SHA256", digest)
			if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				gzBytes, gerr := gzipBytes(raw)
				if gerr == nil {
					w.Header().Set("Content-Encoding", "gzip")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(gzBytes)
					return
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)

		case http.MethodPut:
			body, err := io.ReadAll(io.LimitReader(r.Body, s.maxBlobBytes*2+1024))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			isGzip := strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip")
			rawSz, wireSz, err := s.PutBlob(tenantID, digest, body, isGzip)
			if err != nil {
				switch {
				case errors.Is(err, ErrQuotaExceeded):
					http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
				case errors.Is(err, ErrBlobHashMismatch):
					http.Error(w, err.Error(), http.StatusBadRequest)
				default:
					http.Error(w, err.Error(), http.StatusInternalServerError)
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha256":     digest,
				"raw_bytes":  rawSz,
				"wire_bytes": wireSz,
			})

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}

// --- Shared-Nothing 3-Mode Workspace CAS Syncer ---

// SyncMode enumerates the 3 workspace sync strategies (FUN-138 §2.2).
type SyncMode string

const (
	SyncModeDTFS SyncMode = "dtfs"
	SyncModeGit  SyncMode = "git"
	SyncModeCAS  SyncMode = "cas"
)

// ManifestEntry describes one deterministic workspace file or symlink entry.
type ManifestEntry struct {
	Path          string `json:"path"`
	Mode          uint32 `json:"mode"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
	IsSymlink     bool   `json:"is_symlink,omitempty"`
	SymlinkTarget string `json:"symlink_target,omitempty"`
}

// WorkspaceManifest is the deterministic non-Git or untracked file manifest.
type WorkspaceManifest struct {
	Entries []ManifestEntry `json:"entries"`
}

// WorkspaceSyncRequest specifies inputs for 3-mode workspace synchronization.
type WorkspaceSyncRequest struct {
	TenantID             string
	SourceDir            string
	CoordDTFSClusterID   string
	WorkerDTFSClusterID  string
	DTFSSnapshotID       string
	DTFSClonePath        string
	WorkerKnownCommits   []string
	ForceMode            SyncMode // optional override for testing
}

// WorkspaceSyncResult captures the negotiated sync mode, wire payload, and dedup statistics.
type WorkspaceSyncResult struct {
	Mode              SyncMode           `json:"mode"`
	DTFSRef           string             `json:"dtfs_ref,omitempty"`
	BaseCommitSHA     string             `json:"base_commit_sha,omitempty"`
	HeadCommitSHA     string             `json:"head_commit_sha,omitempty"`
	GitBundle         []byte             `json:"git_bundle,omitempty"`
	DirtyDiff         string             `json:"dirty_diff,omitempty"`
	UntrackedManifest *WorkspaceManifest `json:"untracked_manifest,omitempty"`
	Manifest          *WorkspaceManifest `json:"manifest,omitempty"`
	BytesTransferred  int64              `json:"bytes_transferred"`
	DedupSkippedBytes int64              `json:"dedup_skipped_bytes"`
	UploadedBlobs     int                `json:"uploaded_blobs"`
	DedupHitBlobs     int                `json:"dedup_hit_blobs"`
}

// DiffBackStrategy enumerates Coordinator-side strategies for applying remote WorkspaceDiff.
type DiffBackStrategy string

const (
	DiffBackPatchOnly   DiffBackStrategy = "patch_only"
	DiffBackPatchExport DiffBackStrategy = "patch_export"
	DiffBackMergeBack   DiffBackStrategy = "merge_back"
	DiffBackMergeSelect DiffBackStrategy = "merge_select"
	DiffBackBranchOut   DiffBackStrategy = "branch_out"
)

// DiffBackApplyOptions configures ApplyDiffBack on the Coordinator.
type DiffBackApplyOptions struct {
	Selection   sandbox.Selection
	BranchName  string
	OutputDir   string
	BaseDir     string
	CommitMsg   string
}

// DiffBackApplyResult summarizes the outcome of ApplyDiffBack.
type DiffBackApplyResult struct {
	Strategy    DiffBackStrategy           `json:"strategy"`
	PatchResult *sandbox.PatchExportResult `json:"patch_result,omitempty"`
	MergeResult *sandbox.MergeResult       `json:"merge_result,omitempty"`
	BranchRes   *sandbox.BranchOutResult   `json:"branch_result,omitempty"`
}

// WorkspaceSyncer implements shared-nothing 3-mode workspace synchronization (dtfs, git, cas)
// and reverse Diff-Back over CASStore.
type WorkspaceSyncer struct {
	cas     *CASStore
	metrics *TunnelMetrics
}

// NewWorkspaceSyncer constructs a WorkspaceSyncer backed by cas.
func NewWorkspaceSyncer(cas *CASStore, metrics *TunnelMetrics) *WorkspaceSyncer {
	return &WorkspaceSyncer{
		cas:     cas,
		metrics: metrics,
	}
}

// NegotiateSyncMode picks the optimal sync path:
//  1. dtfs: Coordinator & Worker share identical non-empty dtfs_cluster_id -> 0 B wire transfer
//  2. git:  SourceDir is a Git repository -> incremental git bundle + dirty diff + untracked CAS blobs
//  3. cas:  Non-Git directory -> deterministic WorkspaceManifest + missing compressed CAS blobs
func NegotiateSyncMode(coordDTFSClusterID, workerDTFSClusterID, srcDir string) SyncMode {
	cID := strings.TrimSpace(coordDTFSClusterID)
	wID := strings.TrimSpace(workerDTFSClusterID)
	if cID != "" && wID != "" && cID == wID {
		return SyncModeDTFS
	}
	if srcDir != "" && isGitRepo(srcDir) {
		return SyncModeGit
	}
	return SyncModeCAS
}

// SyncWorkspace executes the negotiated 3-mode workspace sync and records byte & dedup telemetry.
func (ws *WorkspaceSyncer) SyncWorkspace(ctx context.Context, req WorkspaceSyncRequest) (WorkspaceSyncResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	mode := req.ForceMode
	if mode == "" {
		mode = NegotiateSyncMode(req.CoordDTFSClusterID, req.WorkerDTFSClusterID, req.SourceDir)
	}

	switch mode {
	case SyncModeDTFS:
		snapID := strings.TrimSpace(req.DTFSSnapshotID)
		if snapID == "" {
			snapID = "snap-latest"
		}
		clonePath := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(req.DTFSClonePath)), "/")
		if clonePath == "" {
			clonePath = "workspace"
		}
		ref := fmt.Sprintf("dtfs://%s/%s/%s", strings.TrimSpace(req.CoordDTFSClusterID), snapID, clonePath)
		ws.recordSyncBytes("dtfs", "hit", 0)
		return WorkspaceSyncResult{
			Mode:             SyncModeDTFS,
			DTFSRef:          ref,
			BytesTransferred: 0,
		}, nil

	case SyncModeGit:
		return ws.syncGit(ctx, req)

	case SyncModeCAS:
		return ws.syncCAS(ctx, req)

	default:
		return WorkspaceSyncResult{}, fmt.Errorf("%w: %q", ErrUnsupportedSyncMode, mode)
	}
}

func (ws *WorkspaceSyncer) syncGit(ctx context.Context, req WorkspaceSyncRequest) (WorkspaceSyncResult, error) {
	headOut, err := runGit(ctx, req.SourceDir, "rev-parse", "HEAD")
	if err != nil {
		return WorkspaceSyncResult{}, fmt.Errorf("git sync rev-parse HEAD: %w", err)
	}
	headSHA := strings.TrimSpace(string(headOut))

	// Negotiate common base commit with worker's known commits.
	var baseSHA string
	for _, cand := range req.WorkerKnownCommits {
		cand = strings.TrimSpace(cand)
		if cand == "" || !isValidGitCommitSHA(cand) {
			continue
		}
		if _, err := runGit(ctx, req.SourceDir, "merge-base", "--is-ancestor", cand, headSHA); err == nil {
			baseSHA = cand
			break
		}
	}

	res := WorkspaceSyncResult{
		Mode:          SyncModeGit,
		BaseCommitSHA: baseSHA,
		HeadCommitSHA: headSHA,
	}

	// 1. Compact incremental git bundle ONLY if worker does not already have HEAD.
	if baseSHA != headSHA {
		tmpBundleDir, err := os.MkdirTemp("", "gag-git-bundle-*")
		if err != nil {
			return WorkspaceSyncResult{}, err
		}
		defer os.RemoveAll(tmpBundleDir)
		bundlePath := filepath.Join(tmpBundleDir, "delta.bundle")

		revRange := "HEAD"
		if baseSHA != "" {
			revRange = baseSHA + "..HEAD"
		}
		if _, err := runGit(ctx, req.SourceDir, "bundle", "create", bundlePath, revRange); err != nil {
			return WorkspaceSyncResult{}, fmt.Errorf("git bundle create: %w", err)
		}
		bundleBytes, err := os.ReadFile(bundlePath)
		if err != nil {
			return WorkspaceSyncResult{}, err
		}
		res.GitBundle = bundleBytes
		res.BytesTransferred += int64(len(bundleBytes))
	}

	// 2. Dirty working-tree unified diff for tracked files.
	dirtyOut, err := runGit(ctx, req.SourceDir, "diff", "HEAD")
	if err != nil {
		return WorkspaceSyncResult{}, fmt.Errorf("git diff HEAD: %w", err)
	}
	res.DirtyDiff = string(dirtyOut)
	res.BytesTransferred += int64(len(dirtyOut))

	// 3. Untracked non-ignored files via SHA-256 compressed CAS blobs with HEAD dedup.
	untrackedOut, err := runGit(ctx, req.SourceDir, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return WorkspaceSyncResult{}, fmt.Errorf("git ls-files untracked: %w", err)
	}
	var untrackedPaths []string
	for _, rawP := range bytes.Split(untrackedOut, []byte{0}) {
		p := strings.TrimSpace(string(rawP))
		if p != "" {
			untrackedPaths = append(untrackedPaths, filepath.ToSlash(p))
		}
	}
	slices.Sort(untrackedPaths)

	if len(untrackedPaths) > 0 {
		manifest, uploaded, deduped, upBlobs, hitBlobs, err := ws.uploadPathsToCAS(req.TenantID, req.SourceDir, untrackedPaths)
		if err != nil {
			return WorkspaceSyncResult{}, err
		}
		res.UntrackedManifest = manifest
		res.BytesTransferred += uploaded
		res.DedupSkippedBytes += deduped
		res.UploadedBlobs += upBlobs
		res.DedupHitBlobs += hitBlobs
	}

	if res.BytesTransferred > ws.cas.maxSyncBytes {
		return WorkspaceSyncResult{}, fmt.Errorf("%w: git sync %d bytes exceeds max_sync_bytes %d", ErrQuotaExceeded, res.BytesTransferred, ws.cas.maxSyncBytes)
	}
	ws.recordSyncBytes("git", "miss", res.BytesTransferred)
	ws.recordSyncBytes("git", "hit", res.DedupSkippedBytes)
	return res, nil
}

func (ws *WorkspaceSyncer) syncCAS(_ context.Context, req WorkspaceSyncRequest) (WorkspaceSyncResult, error) {
	absRoot, err := filepath.Abs(req.SourceDir)
	if err != nil {
		return WorkspaceSyncResult{}, err
	}
	var relPaths []string
	err = filepath.WalkDir(absRoot, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relFS, err := filepath.Rel(absRoot, fullPath)
		if err != nil {
			return err
		}
		if relFS == "." {
			return nil
		}
		rel := filepath.ToSlash(relFS)
		if d.Name() == ".git" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		relPaths = append(relPaths, rel)
		return nil
	})
	if err != nil {
		return WorkspaceSyncResult{}, err
	}
	slices.Sort(relPaths)

	manifest, uploaded, deduped, upBlobs, hitBlobs, err := ws.uploadPathsToCAS(req.TenantID, absRoot, relPaths)
	if err != nil {
		return WorkspaceSyncResult{}, err
	}
	ws.recordSyncBytes("cas", "miss", uploaded)
	ws.recordSyncBytes("cas", "hit", deduped)
	return WorkspaceSyncResult{
		Mode:              SyncModeCAS,
		Manifest:          manifest,
		BytesTransferred:  uploaded,
		DedupSkippedBytes: deduped,
		UploadedBlobs:     upBlobs,
		DedupHitBlobs:     hitBlobs,
	}, nil
}

func (ws *WorkspaceSyncer) uploadPathsToCAS(tenantID, rootDir string, relPaths []string) (
	manifest *WorkspaceManifest,
	uploadedBytes int64,
	dedupSkipped int64,
	uploadedBlobs int,
	dedupHitBlobs int,
	err error,
) {
	if len(relPaths) > ws.cas.maxSyncFiles {
		return nil, 0, 0, 0, 0, fmt.Errorf("%w: %d files exceeds max_sync_files %d", ErrQuotaExceeded, len(relPaths), ws.cas.maxSyncFiles)
	}

	entries := make([]ManifestEntry, 0, len(relPaths))
	var totalRawBytes int64

	for _, rel := range relPaths {
		if err := sandbox.ValidateSafeRelPath(rel); err != nil {
			return nil, 0, 0, 0, 0, fmt.Errorf("%w: %v", ErrPathEscape, err)
		}
		full := filepath.Join(rootDir, filepath.FromSlash(rel))
		fi, lerr := os.Lstat(full)
		if lerr != nil {
			return nil, 0, 0, 0, 0, lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, rerr := os.Readlink(full)
			if rerr != nil {
				return nil, 0, 0, 0, 0, rerr
			}
			if err := sandbox.ValidateSafeSymlinkTarget(rel, target); err != nil {
				return nil, 0, 0, 0, 0, fmt.Errorf("%w: %v", ErrPathEscape, err)
			}
			sum := sha256.Sum256([]byte("symlink:" + target))
			entries = append(entries, ManifestEntry{
				Path:          rel,
				Mode:          0o777,
				Size:          int64(len(target)),
				SHA256:        hex.EncodeToString(sum[:]),
				IsSymlink:     true,
				SymlinkTarget: target,
			})
			continue
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		raw, rerr := os.ReadFile(full)
		if rerr != nil {
			return nil, 0, 0, 0, 0, rerr
		}
		totalRawBytes += int64(len(raw))
		if totalRawBytes > ws.cas.maxSyncBytes {
			return nil, 0, 0, 0, 0, fmt.Errorf("%w: workspace size %d exceeds max_sync_bytes %d", ErrQuotaExceeded, totalRawBytes, ws.cas.maxSyncBytes)
		}
		sum := sha256.Sum256(raw)
		digest := hex.EncodeToString(sum[:])

		if ws.cas.HeadBlob(tenantID, digest) {
			dedupSkipped += int64(len(raw))
			dedupHitBlobs++
		} else {
			gz, gerr := gzipBytes(raw)
			if gerr != nil {
				return nil, 0, 0, 0, 0, gerr
			}
			_, wireSz, perr := ws.cas.PutBlob(tenantID, digest, gz, true)
			if perr != nil {
				return nil, 0, 0, 0, 0, perr
			}
			uploadedBytes += wireSz
			uploadedBlobs++
		}

		entries = append(entries, ManifestEntry{
			Path:   rel,
			Mode:   uint32(fi.Mode().Perm()),
			Size:   int64(len(raw)),
			SHA256: digest,
		})
	}

	return &WorkspaceManifest{Entries: entries}, uploadedBytes, dedupSkipped, uploadedBlobs, dedupHitBlobs, nil
}

// ValidateManifest validates every path and symlink target inside manifest before any disk writes.
func ValidateManifest(m *WorkspaceManifest, maxFiles int, maxBytes int64) error {
	if m == nil {
		return nil
	}
	if maxFiles > 0 && len(m.Entries) > maxFiles {
		return fmt.Errorf("%w: manifest file count %d exceeds %d", ErrQuotaExceeded, len(m.Entries), maxFiles)
	}
	var total int64
	for _, e := range m.Entries {
		if err := sandbox.ValidateSafeRelPath(e.Path); err != nil {
			return fmt.Errorf("%w: %v", ErrPathEscape, err)
		}
		if e.IsSymlink {
			if err := sandbox.ValidateSafeSymlinkTarget(e.Path, e.SymlinkTarget); err != nil {
				return fmt.Errorf("%w: %v", ErrPathEscape, err)
			}
		} else {
			total += e.Size
			if maxBytes > 0 && total > maxBytes {
				return fmt.Errorf("%w: manifest total size %d exceeds %d", ErrQuotaExceeded, total, maxBytes)
			}
		}
	}
	return nil
}

// MaterializeWorkspace applies a WorkspaceSyncResult into targetDir on the remote Worker,
// validating all paths and symlink targets BEFORE writing a single byte to disk.
func (ws *WorkspaceSyncer) MaterializeWorkspace(ctx context.Context, tenantID, targetDir string, res WorkspaceSyncResult) error {
	if ctx == nil {
		ctx = context.Background()
	}
	switch res.Mode {
	case SyncModeDTFS:
		// Shared DTFS cluster: zero bytes copied!
		return nil

	case SyncModeCAS:
		if err := ValidateManifest(res.Manifest, ws.cas.maxSyncFiles, ws.cas.maxSyncBytes); err != nil {
			return err
		}
		if err := os.MkdirAll(targetDir, 0o755); err != nil {
			return err
		}
		return ws.materializeManifest(tenantID, targetDir, res.Manifest)

	case SyncModeGit:
		if len(res.GitBundle) > 0 || res.HeadCommitSHA != "" {
			if !isValidGitCommitSHA(res.HeadCommitSHA) {
				return fmt.Errorf("%w: invalid head commit sha %q", ErrInvalidArgument, res.HeadCommitSHA)
			}
		}
		if res.UntrackedManifest != nil {
			if err := ValidateManifest(res.UntrackedManifest, ws.cas.maxSyncFiles, ws.cas.maxSyncBytes); err != nil {
				return err
			}
		}
		if err := os.MkdirAll(targetDir, 0o755); err != nil {
			return err
		}
		if !isGitRepo(targetDir) {
			if _, err := runGit(ctx, targetDir, "init"); err != nil {
				return fmt.Errorf("materialize git init: %w", err)
			}
		}
		if len(res.GitBundle) > 0 {
			tmpDir, err := os.MkdirTemp("", "gag-unbundle-*")
			if err != nil {
				return err
			}
			defer os.RemoveAll(tmpDir)
			bundlePath := filepath.Join(tmpDir, "delta.bundle")
			if err := os.WriteFile(bundlePath, res.GitBundle, 0o600); err != nil {
				return err
			}
			if _, err := runGit(ctx, targetDir, "fetch", bundlePath, "HEAD:refs/heads/sync-head"); err != nil {
				return fmt.Errorf("materialize git fetch bundle: %w", err)
			}
			if _, err := runGit(ctx, targetDir, "checkout", "--detach", "-f", res.HeadCommitSHA); err != nil {
				return fmt.Errorf("materialize git checkout %s: %w", res.HeadCommitSHA, err)
			}
		} else if res.HeadCommitSHA != "" {
			if _, err := runGit(ctx, targetDir, "checkout", "--detach", "-f", res.HeadCommitSHA); err != nil {
				return fmt.Errorf("materialize git checkout %s: %w", res.HeadCommitSHA, err)
			}
		}
		if strings.TrimSpace(res.DirtyDiff) != "" {
			if err := applyGitPatch(ctx, targetDir, res.DirtyDiff); err != nil {
				return fmt.Errorf("materialize dirty diff: %w", err)
			}
			if err := verifyDirectorySymlinksContained(targetDir); err != nil {
				return err
			}
		}
		if res.UntrackedManifest != nil {
			if err := ws.materializeManifest(tenantID, targetDir, res.UntrackedManifest); err != nil {
				return err
			}
		}
		return verifyDirectorySymlinksContained(targetDir)

	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedSyncMode, res.Mode)
	}
}

func isValidGitCommitSHA(sha string) bool {
	if len(sha) < 40 || len(sha) > 64 {
		return false
	}
	for i := 0; i < len(sha); i++ {
		c := sha[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func resolveRealRoot(targetDir string) (string, error) {
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(absTarget)
}

func (ws *WorkspaceSyncer) materializeManifest(tenantID, targetDir string, m *WorkspaceManifest) error {
	if m == nil {
		return nil
	}
	realRoot, err := resolveRealRoot(targetDir)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(realRoot)
	if err != nil {
		return err
	}
	defer root.Close()

	for _, e := range m.Entries {
		if err := sandbox.ValidateSafeRelPath(e.Path); err != nil {
			return fmt.Errorf("%w: %v", ErrPathEscape, err)
		}
		cleanRel := filepath.ToSlash(filepath.Clean(e.Path))
		if err := ensureSafeAncestors(realRoot, cleanRel); err != nil {
			return err
		}
		dest := filepath.Join(realRoot, filepath.FromSlash(cleanRel))
		if e.IsSymlink {
			if err := sandbox.ValidateSafeSymlinkTarget(cleanRel, e.SymlinkTarget); err != nil {
				return fmt.Errorf("%w: %v", ErrPathEscape, err)
			}
			if fi, lerr := os.Lstat(dest); lerr == nil {
				if fi.IsDir() {
					return fmt.Errorf("%w: cannot replace directory %q with symlink", ErrPathEscape, cleanRel)
				}
				_ = os.Remove(dest)
			}
			if err := os.Symlink(e.SymlinkTarget, dest); err != nil {
				return err
			}
			continue
		}
		if fi, lerr := os.Lstat(dest); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: destination %q is an existing symlink", ErrPathEscape, cleanRel)
		}
		raw, err := ws.cas.GetBlob(tenantID, e.SHA256)
		if err != nil {
			return fmt.Errorf("materialize blob %s (%s): %w", e.Path, e.SHA256, err)
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != e.SHA256 {
			return fmt.Errorf("%w: materialize %s", ErrBlobHashMismatch, e.Path)
		}
		perm := os.FileMode(e.Mode & 0o777)
		if perm == 0 {
			perm = 0o644
		}
		if err := writeFileInRoot(root, filepath.FromSlash(cleanRel), dest, raw, perm); err != nil {
			return err
		}
	}
	return verifyAllSymlinksContained(realRoot)
}

func writeFileInRoot(root *os.Root, relPath, dest string, raw []byte, perm os.FileMode) error {
	f, err := root.OpenFile(relPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf("%w: open %s in root: %v", ErrPathEscape, relPath, err)
	}
	_, werr := f.Write(raw)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	if cerr != nil {
		return cerr
	}
	return os.Chmod(dest, perm)
}

func ensureSafeAncestors(realRoot, relSlash string) error {
	parts := strings.Split(relSlash, "/")
	cur := realRoot
	for i := 0; i < len(parts)-1; i++ {
		cur = filepath.Join(cur, parts[i])
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: ancestor %q of %q is a symlink", ErrPathEscape, strings.Join(parts[:i+1], "/"), relSlash)
			}
			if !fi.IsDir() {
				return fmt.Errorf("%w: ancestor %q of %q is not a directory", ErrPathEscape, strings.Join(parts[:i+1], "/"), relSlash)
			}
			continue
		}
		if err := os.Mkdir(cur, 0o755); err != nil {
			return err
		}
	}
	return nil
}

func verifyDirectorySymlinksContained(targetDir string) error {
	realRoot, err := resolveRealRoot(targetDir)
	if err != nil {
		return err
	}
	return verifyAllSymlinksContained(realRoot)
}

func verifyAllSymlinksContained(realRoot string) error {
	return filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == realRoot {
			return nil
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if d.Type()&os.ModeSymlink == 0 {
			return nil
		}
		return verifySymlinkContained(realRoot, path)
	})
}

func verifySymlinkContained(realRoot, linkPath string) error {
	resolved, err := filepath.EvalSymlinks(linkPath)
	if err == nil {
		if !isWithinRoot(realRoot, resolved) {
			return fmt.Errorf("%w: symlink %q resolves outside target dir (%q)", ErrPathEscape, linkPath, resolved)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: symlink %q resolution failed: %v", ErrPathEscape, linkPath, err)
	}
	cur := linkPath
	for hop := 0; hop < 40; hop++ {
		target, rerr := os.Readlink(cur)
		if rerr != nil {
			return fmt.Errorf("%w: readlink %q failed: %v", ErrPathEscape, cur, rerr)
		}
		if filepath.IsAbs(target) {
			return fmt.Errorf("%w: symlink %q points to absolute target %q", ErrPathEscape, linkPath, target)
		}
		next := filepath.Clean(filepath.Join(filepath.Dir(cur), target))
		if !isWithinRoot(realRoot, next) {
			return fmt.Errorf("%w: dangling symlink %q escapes target dir (%q)", ErrPathEscape, linkPath, next)
		}
		if fi, lerr := os.Lstat(next); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			cur = next
			continue
		}
		resolvedAnc, aerr := evalDeepestExistingAncestor(next)
		if aerr != nil || !isWithinRoot(realRoot, resolvedAnc) {
			return fmt.Errorf("%w: dangling symlink %q escapes target dir", ErrPathEscape, linkPath)
		}
		return nil
	}
	return fmt.Errorf("%w: symlink %q exceeded max resolution depth", ErrPathEscape, linkPath)
}

func evalDeepestExistingAncestor(p string) (string, error) {
	clean := filepath.Clean(p)
	var suffix []string
	cur := clean
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", err
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

func isWithinRoot(realRoot, candidate string) bool {
	rel, err := filepath.Rel(realRoot, candidate)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	slash := filepath.ToSlash(rel)
	return slash != ".git" && !strings.HasPrefix(slash, ".git/")
}

// PushDiffBack computes a deterministic spi.WorkspaceDiff between baseDir and workDir on the Worker,
// deduplicates and uploads missing blobs for added/modified files into CASStore, and returns a lightweight DiffBackBundle.
func (ws *WorkspaceSyncer) PushDiffBack(_ context.Context, tenantID, baseDir, workDir, baseCommitSHA string) (*DiffBackBundle, error) {
	diff, err := sandbox.ComputeDiff(baseDir, workDir, sandbox.DiffOptions{
		BaseCommitSHA: baseCommitSHA,
	})
	if err != nil {
		return nil, fmt.Errorf("diff-back compute diff: %w", err)
	}

	blobRefs := make(map[string]string)
	var uploaded, deduped int64

	for _, f := range diff.Files {
		if f.FileKind == spi.DiffFileDeleted || f.IsSymlink {
			continue
		}
		full := filepath.Join(workDir, filepath.FromSlash(f.Path))
		raw, err := os.ReadFile(full)
		if err != nil {
			return nil, fmt.Errorf("diff-back read %s: %w", f.Path, err)
		}
		sum := sha256.Sum256(raw)
		digest := hex.EncodeToString(sum[:])
		blobRefs[f.Path] = digest

		if ws.cas.HeadBlob(tenantID, digest) {
			deduped += int64(len(raw))
		} else {
			gz, gerr := gzipBytes(raw)
			if gerr != nil {
				return nil, gerr
			}
			_, wireSz, perr := ws.cas.PutBlob(tenantID, digest, gz, true)
			if perr != nil {
				return nil, perr
			}
			uploaded += wireSz
		}
	}

	ws.recordSyncBytes("diff_back", "miss", uploaded)
	ws.recordSyncBytes("diff_back", "hit", deduped)
	return &DiffBackBundle{
		Diff:          diff,
		BlobRefs:      blobRefs,
		UploadedBytes: uploaded,
		DedupBytes:    deduped,
		CreatedAt:     time.Now().UTC(),
	}, nil
}

// ApplyDiffBack materializes remote CAS blobs into a temporary staging dir and seamlessly executes
// patch_only, patch_export, merge_back, merge_select, or branch_out on the Coordinator (FUN-137 + FUN-138).
func (ws *WorkspaceSyncer) ApplyDiffBack(
	ctx context.Context,
	tenantID, parentDir string,
	bundle *DiffBackBundle,
	strategy DiffBackStrategy,
	opts DiffBackApplyOptions,
) (*DiffBackApplyResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if bundle == nil || bundle.Diff == nil {
		return nil, fmt.Errorf("%w: nil diff-back bundle", ErrInvalidArgument)
	}

	// Stage any CAS-referenced blobs into a temporary sandbox dir cleaned up before returning.
	stageDir, err := os.MkdirTemp("", "gag-diffback-stage-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stageDir)

	for rel, digest := range bundle.BlobRefs {
		if err := sandbox.ValidateSafeRelPath(rel); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrPathEscape, err)
		}
		raw, err := ws.cas.GetBlob(tenantID, digest)
		if err != nil {
			return nil, fmt.Errorf("apply diff-back get blob %s: %w", rel, err)
		}
		dest := filepath.Join(stageDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dest, raw, 0o644); err != nil {
			return nil, err
		}
	}

	switch strategy {
	case DiffBackPatchOnly, DiffBackPatchExport:
		pr, err := sandbox.PatchExport(bundle.Diff, sandbox.PatchExportOptions{
			OutputDir: opts.OutputDir,
			Context:   ctx,
		})
		if err != nil {
			return nil, err
		}
		return &DiffBackApplyResult{Strategy: strategy, PatchResult: pr}, nil

	case DiffBackMergeBack:
		mr, err := sandbox.MergeSelect(ctx, parentDir, stageDir, bundle.Diff, sandbox.Selection{All: true}, sandbox.MergeOptions{
			BaseDir: opts.BaseDir,
		})
		if err != nil {
			return nil, err
		}
		return &DiffBackApplyResult{Strategy: strategy, MergeResult: mr}, nil

	case DiffBackMergeSelect:
		mr, err := sandbox.MergeSelect(ctx, parentDir, stageDir, bundle.Diff, opts.Selection, sandbox.MergeOptions{
			BaseDir: opts.BaseDir,
		})
		if err != nil {
			return nil, err
		}
		return &DiffBackApplyResult{Strategy: strategy, MergeResult: mr}, nil

	case DiffBackBranchOut:
		sel := opts.Selection
		var selPtr *sandbox.Selection
		if len(sel.Files) > 0 || len(sel.HunkIDs) > 0 || sel.All {
			selPtr = &sel
		}
		br, err := sandbox.BranchOut(ctx, parentDir, bundle.Diff, opts.BranchName, sandbox.BranchOutOptions{
			SandboxDir:    stageDir,
			Selection:     selPtr,
			CommitMessage: opts.CommitMsg,
		})
		if err != nil {
			return nil, err
		}
		return &DiffBackApplyResult{Strategy: strategy, BranchRes: br}, nil

	default:
		return nil, fmt.Errorf("%w: unsupported diff-back strategy %q", ErrInvalidArgument, strategy)
	}
}

func (ws *WorkspaceSyncer) recordSyncBytes(mode, dedup string, n int64) {
	if ws.metrics == nil || ws.metrics.CASSyncBytesTotal == nil || n < 0 {
		return
	}
	ws.metrics.CASSyncBytesTotal.Add(float64(n), mode, dedup)
}

func gzipBytes(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func isGitRepo(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		return true
	}
	_, err := runGit(context.Background(), dir, "rev-parse", "--git-dir")
	return err == nil
}

func runGit(ctx context.Context, dir string, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"GIT_TERMINAL_PROMPT=0",
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("git %s: %s: %w", strings.Join(args, " "), msg, err)
	}
	return stdout.Bytes(), nil
}

func applyGitPatch(ctx context.Context, dir, patch string) error {
	cmd := exec.CommandContext(ctx, "git", "apply", "--whitespace=nowarn", "-")
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"GIT_TERMINAL_PROMPT=0",
	}
	cmd.Stdin = strings.NewReader(patch)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git apply: %s: %w", strings.TrimSpace(stderr.String()), err)
	}
	return nil
}
