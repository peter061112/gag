package isolated

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Default DTFS layout and cap constants (FUN-114 §1).
const (
	DefaultDTFSSandboxDirName = ".gag-sandboxes"
	DefaultDTFSTrashDirName   = ".gag-trash"
	HardMaxSessionSnapshots   = 8
	DefaultServerMaxSnapshots = 64
	DefaultDTFSBusyRetries    = 3
	DefaultDTFSBaseRetryDelay = 5 * time.Millisecond
)

// MountEntry represents one parsed line from Linux /proc/self/mountinfo.
type MountEntry struct {
	MountID        int
	ParentID       int
	MajorMinor     string
	Root           string
	MountPoint     string
	MountOptions   string
	OptionalFields []string
	FSType         string
	MountSource    string
	SuperOptions   string
}

// ParseMountInfo parses Linux /proc/self/mountinfo content according to proc(5),
// unescaping octal sequences (\040, \011, \012, \134) in paths and mount sources.
func ParseMountInfo(r io.Reader) ([]MountEntry, error) {
	if r == nil {
		return nil, errors.New("isolated: nil mountinfo reader")
	}
	var entries []MountEntry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Split(line, " ")
		if len(fields) < 10 {
			return nil, fmt.Errorf("isolated: malformed mountinfo line %d: too few fields", lineNum)
		}
		sepIdx := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				sepIdx = i
				break
			}
		}
		if sepIdx < 0 || sepIdx+3 >= len(fields) {
			return nil, fmt.Errorf("isolated: malformed mountinfo line %d: missing '-' separator", lineNum)
		}
		mountID, err := strconv.Atoi(fields[0])
		if err != nil {
			return nil, fmt.Errorf("isolated: invalid mount id on line %d: %w", lineNum, err)
		}
		parentID, err := strconv.Atoi(fields[1])
		if err != nil {
			return nil, fmt.Errorf("isolated: invalid parent id on line %d: %w", lineNum, err)
		}
		optFields := make([]string, 0, sepIdx-6)
		for _, f := range fields[6:sepIdx] {
			if f != "" {
				optFields = append(optFields, f)
			}
		}
		entries = append(entries, MountEntry{
			MountID:        mountID,
			ParentID:       parentID,
			MajorMinor:     fields[2],
			Root:           unescapeMountInfoField(fields[3]),
			MountPoint:     filepath.Clean(unescapeMountInfoField(fields[4])),
			MountOptions:   fields[5],
			OptionalFields: optFields,
			FSType:         fields[sepIdx+1],
			MountSource:    unescapeMountInfoField(fields[sepIdx+2]),
			SuperOptions:   strings.Join(fields[sepIdx+3:], " "),
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("isolated: scan mountinfo: %w", err)
	}
	return entries, nil
}

func unescapeMountInfoField(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// FindMountForPath finds the MountEntry whose MountPoint is the longest path-boundary
// prefix match for targetPath.
func FindMountForPath(entries []MountEntry, targetPath string) (MountEntry, bool) {
	cleanTarget := filepath.Clean(targetPath)
	bestLen := -1
	var best MountEntry
	for _, e := range entries {
		mp := filepath.Clean(e.MountPoint)
		if mp == "/" {
			if strings.HasPrefix(cleanTarget, "/") && len(mp) > bestLen {
				best = e
				bestLen = len(mp)
			}
			continue
		}
		if cleanTarget == mp || strings.HasPrefix(cleanTarget, mp+string(filepath.Separator)) {
			if len(mp) > bestLen {
				best = e
				bestLen = len(mp)
			}
		}
	}
	return best, bestLen >= 0
}

// IsDTFSFSType reports whether fstype identifies a DTFS mountpoint (fuse.dtfs / dtfs).
func IsDTFSFSType(fsType string) bool {
	norm := strings.ToLower(strings.TrimSpace(fsType))
	switch norm {
	case "fuse.dtfs", "dtfs", "dtfs-fuse", "dtfs-fuse-v2", "dtfs-kernel":
		return true
	default:
		return strings.HasPrefix(norm, "fuse.dtfs") || strings.HasPrefix(norm, "dtfs.")
	}
}

// DTFSContract holds the JSON output of `dtfs contract --mount <mp> --json`.
type DTFSContract struct {
	MountPoint        string `json:"mount_point"`
	Driver            string `json:"driver"`
	CoherenceMode     string `json:"coherence_mode"`
	Exclusive         bool   `json:"exclusive"`
	CoherenceEndpoint string `json:"coherence_endpoint,omitempty"`
	ClaimDegraded     bool   `json:"claim_degraded"`
	ClaimEpoch        uint64 `json:"claim_epoch"`
	MaxSnapshots      int    `json:"max_snapshots"`
	ActiveSnapshots   int    `json:"active_snapshots"`
	SupportsSnapshot  bool   `json:"supports_snapshot"`
	SupportsClone     bool   `json:"supports_clone"`
}

// Validate checks that the DTFS mount satisfies non-exclusive adaptive coherence
// and snapshot/clone requirements.
func (c DTFSContract) Validate() error {
	if c.Exclusive || strings.EqualFold(strings.TrimSpace(c.CoherenceMode), "exclusive") {
		return &CodedError{
			Code:    CodeDTFSExclusiveMount,
			Message: fmt.Sprintf("DTFS mount %q is mounted exclusively; shared adaptive coherence required", c.MountPoint),
		}
	}
	if c.ClaimDegraded {
		return &CodedError{
			Code:    CodeDTFSClaimDegraded,
			Message: fmt.Sprintf("DTFS mount %q reported claim_degraded=true (epoch=%d)", c.MountPoint, c.ClaimEpoch),
		}
	}
	if !c.SupportsSnapshot || !c.SupportsClone {
		return &CodedError{
			Code:    CodeDTFSContractInvalid,
			Message: fmt.Sprintf("DTFS mount %q missing required snapshot/clone capability", c.MountPoint),
		}
	}
	if strings.TrimSpace(c.CoherenceEndpoint) == "" {
		return &CodedError{
			Code:    CodeDTFSContractInvalid,
			Message: fmt.Sprintf("DTFS mount %q missing --coherence-endpoint in contract", c.MountPoint),
		}
	}
	return nil
}

// SnapshotRequest describes a DTFS snapshot RPC call.
type SnapshotRequest struct {
	MountPoint string `json:"mount_point"`
	SourcePath string `json:"source_path"`
	SessionID  string `json:"session_id"`
	LeaseID    string `json:"lease_id"`
	WaitReady  bool   `json:"wait_ready"`
}

// SnapshotResult captures the outcome of a DTFS snapshot creation.
type SnapshotResult struct {
	SnapshotID     string `json:"snapshot_id"`
	Ready          bool   `json:"ready"`
	BOSUploadBytes int64  `json:"bos_upload_bytes"`
	ClaimEpoch     uint64 `json:"claim_epoch"`
}

// CloneRequest describes a single-RPC DTFS CoW clone from a ready snapshot.
type CloneRequest struct {
	MountPoint string `json:"mount_point"`
	SnapshotID string `json:"snapshot_id"`
	DestPath   string `json:"dest_path"`
	LeaseID    string `json:"lease_id"`
}

// CloneResult captures the outcome of a DTFS clone RPC.
type CloneResult struct {
	ClonePath      string `json:"clone_path"`
	BOSUploadBytes int64  `json:"bos_upload_bytes"`
	ClaimEpoch     uint64 `json:"claim_epoch"`
}

// DTFSHTTPStatusError wraps an HTTP error status (e.g. 503) returned by DTFS RPC.
type DTFSHTTPStatusError struct {
	StatusCode int
	Message    string
}

func (e *DTFSHTTPStatusError) Error() string {
	return fmt.Sprintf("dtfs rpc HTTP %d: %s", e.StatusCode, e.Message)
}

// IsDTFSBusy reports whether err represents transient EBUSY or HTTP 503.
func IsDTFSBusy(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EBUSY) || errors.Is(err, ErrDTFSBusy) {
		return true
	}
	var httpErr *DTFSHTTPStatusError
	if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusServiceUnavailable {
		return true
	}
	return false
}

// IsDTFSQuotaOrSpace reports whether err represents EDQUOT or ENOSPC and returns
// the canonical metric reason ("edquot" or "enospc").
func IsDTFSQuotaOrSpace(err error) (bool, string) {
	if err == nil {
		return false, ""
	}
	if isQuotaErr(err) {
		return true, "edquot"
	}
	if errors.Is(err, syscall.ENOSPC) {
		return true, "enospc"
	}
	if errors.Is(err, ErrDTFSQuotaOrSpace) {
		return true, "edquot"
	}
	return false, ""
}

// DTFSClient abstracts host-side DTFS contract inspection, syncfs, snapshot, clone,
// and async trash cleanup RPCs. Credentials stay exclusively on the host mount daemon.
type DTFSClient interface {
	Contract(ctx context.Context, mountPoint string) (DTFSContract, error)
	SyncFS(ctx context.Context, path string) error
	Snapshot(ctx context.Context, req SnapshotRequest) (SnapshotResult, error)
	Clone(ctx context.Context, req CloneRequest) (CloneResult, error)
	RemoveTree(ctx context.Context, mountPoint, targetPath string) error
	SnapshotDelete(ctx context.Context, mountPoint, snapshotID string) error
}

// ExecDTFSClient is the default host-side DTFSClient invoking `dtfs contract --mount <mp> --json`
// and HTTP RPC `POST /api/v1/rpc` (with CLI fallback) plus kernel syncfs(2).
type ExecDTFSClient struct {
	Binary      string
	RPCEndpoint string
	HTTPClient  *http.Client
}

// Contract invokes `dtfs contract --mount <mp> --json` and unmarshals DTFSContract.
func (c *ExecDTFSClient) Contract(ctx context.Context, mountPoint string) (DTFSContract, error) {
	bin := c.Binary
	if strings.TrimSpace(bin) == "" {
		bin = "dtfs"
	}
	cmd := exec.CommandContext(ctx, bin, "contract", "--mount", mountPoint, "--json")
	out, err := cmd.Output()
	if err != nil {
		return DTFSContract{}, fmt.Errorf("dtfs contract --mount %s: %w", mountPoint, err)
	}
	var contract DTFSContract
	if err := json.Unmarshal(out, &contract); err != nil {
		return DTFSContract{}, fmt.Errorf("parse dtfs contract json: %w", err)
	}
	if contract.MountPoint == "" {
		contract.MountPoint = mountPoint
	}
	return contract, nil
}

// SyncFS flushes dirty filesystem pages on path via syncfs(2).
func (c *ExecDTFSClient) SyncFS(_ context.Context, path string) error {
	return sysSyncFS(path)
}

func (c *ExecDTFSClient) doRPC(ctx context.Context, method string, params any, dst any) error {
	if strings.TrimSpace(c.RPCEndpoint) == "" {
		return fmt.Errorf("dtfs rpc endpoint not configured for %s", method)
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	body, err := json.Marshal(map[string]any{
		"method": method,
		"params": params,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.RPCEndpoint, "/")+"/api/v1/rpc", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		return &DTFSHTTPStatusError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &DTFSHTTPStatusError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
	}
	if dst != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("decode dtfs %s response: %w", method, err)
		}
	}
	return nil
}

// Snapshot invokes the DTFS snapshot RPC with wait_ready=true.
func (c *ExecDTFSClient) Snapshot(ctx context.Context, req SnapshotRequest) (SnapshotResult, error) {
	req.WaitReady = true
	var res SnapshotResult
	if err := c.doRPC(ctx, "snapshot", req, &res); err != nil {
		return SnapshotResult{}, err
	}
	return res, nil
}

// Clone invokes the single-RPC DTFS clone operation.
func (c *ExecDTFSClient) Clone(ctx context.Context, req CloneRequest) (CloneResult, error) {
	var res CloneResult
	if err := c.doRPC(ctx, "clone", req, &res); err != nil {
		return CloneResult{}, err
	}
	return res, nil
}

// RemoveTree invokes the async DTFS remove_tree RPC.
func (c *ExecDTFSClient) RemoveTree(ctx context.Context, mountPoint, targetPath string) error {
	return c.doRPC(ctx, "remove_tree", map[string]string{
		"mount_point": mountPoint,
		"path":        targetPath,
	}, nil)
}

// SnapshotDelete invokes the DTFS snapshot_delete RPC.
func (c *ExecDTFSClient) SnapshotDelete(ctx context.Context, mountPoint, snapshotID string) error {
	return c.doRPC(ctx, "snapshot_delete", map[string]string{
		"mount_point": mountPoint,
		"snapshot_id": snapshotID,
	}, nil)
}

// DTFSManagerConfig configures DTFS mount discovery, coherence tracking, layout,
// retry bounds, and snapshot quotas.
type DTFSManagerConfig struct {
	Client              DTFSClient
	MountInfoReader     func() ([]byte, error)
	SandboxDirName      string        // default ".gag-sandboxes"
	TrashDirName        string        // default ".gag-trash"
	MaxSessionSnapshots int           // capped at HardMaxSessionSnapshots (8)
	ServerMaxSnapshots  int           // default 64
	MaxBusyRetries      int           // default 3
	BaseRetryDelay      time.Duration // default 5ms
	SleepFunc           func(ctx context.Context, d time.Duration) error
	Metrics             *Metrics
	Audit               *AuditLogger
}

// DTFSCloneLease tracks a live DTFS CoW clone created outside the workspace repo.
type DTFSCloneLease struct {
	SessionID      string
	LeaseID        string
	MountPoint     string
	WorkspaceDir   string
	ClonePath      string
	TrashPath      string
	SnapshotID     string
	ClaimEpoch     uint64
	BOSUploadBytes int64
}

// DTFSManager manages single host DTFS mount reuse, contract verification,
// claim_degraded / claim_epoch monitoring, <= 8 snapshot caps, external
// .gag-sandboxes/.gag-trash layout, and fast atomic teardown with async RPC cleanup.
type DTFSManager struct {
	cfg DTFSManagerConfig

	mu              sync.Mutex
	sessionSnaps    map[string]map[string]struct{} // sessionID -> set of snapshot/lease tokens
	mountEpochs     map[string]uint64              // mountPoint -> baseline claim_epoch
	degradedMounts  map[string]string              // mountPoint -> reason
	asyncWG         sync.WaitGroup
	asyncCleanErrMu sync.Mutex
	asyncCleanErrs  []error
}

// NewDTFSManager constructs a DTFSManager with validated defaults and hard caps.
func NewDTFSManager(cfg DTFSManagerConfig) *DTFSManager {
	if cfg.MountInfoReader == nil {
		cfg.MountInfoReader = func() ([]byte, error) {
			return os.ReadFile("/proc/self/mountinfo")
		}
	}
	if strings.TrimSpace(cfg.SandboxDirName) == "" {
		cfg.SandboxDirName = DefaultDTFSSandboxDirName
	}
	if strings.TrimSpace(cfg.TrashDirName) == "" {
		cfg.TrashDirName = DefaultDTFSTrashDirName
	}
	if cfg.MaxSessionSnapshots <= 0 || cfg.MaxSessionSnapshots > HardMaxSessionSnapshots {
		cfg.MaxSessionSnapshots = HardMaxSessionSnapshots
	}
	if cfg.ServerMaxSnapshots <= 0 {
		cfg.ServerMaxSnapshots = DefaultServerMaxSnapshots
	}
	if cfg.MaxBusyRetries < 0 {
		cfg.MaxBusyRetries = 0
	}
	if cfg.MaxBusyRetries == 0 {
		cfg.MaxBusyRetries = DefaultDTFSBusyRetries
	}
	if cfg.BaseRetryDelay <= 0 {
		cfg.BaseRetryDelay = DefaultDTFSBaseRetryDelay
	}
	if cfg.SleepFunc == nil {
		cfg.SleepFunc = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	return &DTFSManager{
		cfg:            cfg,
		sessionSnaps:   make(map[string]map[string]struct{}),
		mountEpochs:    make(map[string]uint64),
		degradedMounts: make(map[string]string),
	}
}

// DetectMount parses /proc/self/mountinfo (via MountInfoReader) and locates the
// longest-prefix DTFS mount covering workspaceDir.
func (m *DTFSManager) DetectMount(workspaceDir string) (MountEntry, bool, error) {
	if strings.TrimSpace(workspaceDir) == "" {
		return MountEntry{}, false, errors.New("isolated: empty workspace dir")
	}
	absPath, err := filepath.Abs(workspaceDir)
	if err != nil {
		return MountEntry{}, false, err
	}
	raw, err := m.cfg.MountInfoReader()
	if err != nil {
		return MountEntry{}, false, err
	}
	entries, err := ParseMountInfo(bytes.NewReader(raw))
	if err != nil {
		return MountEntry{}, false, err
	}
	entry, ok := FindMountForPath(entries, absPath)
	if !ok || !IsDTFSFSType(entry.FSType) {
		return MountEntry{}, false, nil
	}
	return entry, true, nil
}

// ReportClaimEvent allows external health watchers or tests to inject
// dtfs_fuse_claim_degraded or claim_epoch drift notifications.
func (m *DTFSManager) ReportClaimEvent(mountPoint string, claimDegraded bool, claimEpoch uint64) {
	mp := filepath.Clean(mountPoint)
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, seen := m.mountEpochs[mp]
	if claimDegraded {
		m.degradedMounts[mp] = fmt.Sprintf("claim_degraded=true (epoch=%d)", claimEpoch)
		m.cfg.Metrics.IncDTFSClaimDegraded()
		return
	}
	if seen && claimEpoch != prev {
		m.degradedMounts[mp] = fmt.Sprintf("claim_epoch drifted from %d to %d", prev, claimEpoch)
		m.cfg.Metrics.IncDTFSClaimDegraded()
		return
	}
	if !seen && claimEpoch > 0 {
		m.mountEpochs[mp] = claimEpoch
	}
}

// ResetMountHealth clears degraded state for mountPoint (for recovery/tests).
func (m *DTFSManager) ResetMountHealth(mountPoint string) {
	mp := filepath.Clean(mountPoint)
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.degradedMounts, mp)
	delete(m.mountEpochs, mp)
}

// IsMountDegraded reports whether mountPoint has experienced claim degradation or epoch drift.
func (m *DTFSManager) IsMountDegraded(mountPoint string) (string, bool) {
	mp := filepath.Clean(mountPoint)
	m.mu.Lock()
	defer m.mu.Unlock()
	reason, ok := m.degradedMounts[mp]
	return reason, ok
}

// ActiveSnapshotCount returns the current number of active snapshots reserved for sessionID.
func (m *DTFSManager) ActiveSnapshotCount(sessionID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessionSnaps[sessionID])
}

// VerifyContract checks DTFS contract validity and enforces claim_degraded / claim_epoch coherence.
func (m *DTFSManager) VerifyContract(ctx context.Context, mountPoint string) (DTFSContract, error) {
	if m.cfg.Client == nil {
		return DTFSContract{}, &CodedError{
			Code:    CodeDTFSContractInvalid,
			Message: "DTFS client is not configured",
		}
	}
	mp := filepath.Clean(mountPoint)
	if reason, degraded := m.IsMountDegraded(mp); degraded {
		return DTFSContract{}, &CodedError{
			Code:    CodeDTFSClaimDegraded,
			Message: fmt.Sprintf("DTFS mount %q marked degraded: %s", mp, reason),
		}
	}
	contract, err := m.cfg.Client.Contract(ctx, mp)
	if err != nil {
		return DTFSContract{}, fmt.Errorf("%w: %v", ErrDTFSContractInvalid, err)
	}
	if contract.MountPoint == "" {
		contract.MountPoint = mp
	}
	if err := contract.Validate(); err != nil {
		if errors.Is(err, ErrDTFSClaimDegraded) {
			m.ReportClaimEvent(mp, true, contract.ClaimEpoch)
		}
		return contract, err
	}

	m.mu.Lock()
	prev, seen := m.mountEpochs[mp]
	if seen && contract.ClaimEpoch != prev {
		m.degradedMounts[mp] = fmt.Sprintf("claim_epoch drifted from %d to %d", prev, contract.ClaimEpoch)
		m.mu.Unlock()
		m.cfg.Metrics.IncDTFSClaimDegraded()
		return contract, &CodedError{
			Code:    CodeDTFSClaimDegraded,
			Message: fmt.Sprintf("DTFS mount %q claim_epoch drifted from %d to %d", mp, prev, contract.ClaimEpoch),
		}
	}
	if !seen && contract.ClaimEpoch > 0 {
		m.mountEpochs[mp] = contract.ClaimEpoch
	}
	m.mu.Unlock()

	maxServer := contract.MaxSnapshots
	if maxServer <= 0 {
		maxServer = m.cfg.ServerMaxSnapshots
	}
	if contract.ActiveSnapshots >= maxServer {
		m.cfg.Metrics.IncQuotaRejected("snapshot_cap")
		return contract, &CodedError{
			Code:    CodeSnapshotLimitReached,
			Message: fmt.Sprintf("DTFS server snapshot cap reached (%d/%d)", contract.ActiveSnapshots, maxServer),
		}
	}
	return contract, nil
}

// ComputeExternalLayout computes <dtfs_mount>/.gag-sandboxes/<lease_id> and
// <dtfs_mount>/.gag-trash/<lease_id>, rejecting any path that would land inside workspaceDir
// or escape mountPoint.
func (m *DTFSManager) ComputeExternalLayout(mountPoint, workspaceDir, leaseID string) (sandboxPath, trashPath string, err error) {
	if strings.TrimSpace(leaseID) == "" || strings.ContainsAny(leaseID, `/\`) || leaseID == "." || leaseID == ".." {
		return "", "", fmt.Errorf("%w: invalid lease id %q", ErrInvalidLayout, leaseID)
	}
	mp := filepath.Clean(mountPoint)
	ws := filepath.Clean(workspaceDir)

	sandboxBase := filepath.Join(mp, m.cfg.SandboxDirName)
	trashBase := filepath.Join(mp, m.cfg.TrashDirName)
	sandboxPath = filepath.Join(sandboxBase, leaseID)
	trashPath = filepath.Join(trashBase, leaseID)

	if !isWithinDir(sandboxPath, mp) || !isWithinDir(trashPath, mp) {
		return "", "", fmt.Errorf("%w: paths must reside on DTFS mount %q", ErrInvalidLayout, mp)
	}
	if isWithinDir(sandboxPath, ws) || isWithinDir(trashPath, ws) {
		return "", "", fmt.Errorf("%w: sandbox/trash paths (%s, %s) must reside strictly outside git workspace %q", ErrInvalidLayout, sandboxPath, trashPath, ws)
	}
	return sandboxPath, trashPath, nil
}

func isWithinDir(target, root string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(target))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func (m *DTFSManager) reserveSnapshotSlot(sessionID, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessionSnaps[sessionID] == nil {
		m.sessionSnaps[sessionID] = make(map[string]struct{})
	}
	if len(m.sessionSnaps[sessionID]) >= m.cfg.MaxSessionSnapshots {
		m.cfg.Metrics.IncQuotaRejected("snapshot_cap")
		return &CodedError{
			Code:    CodeSnapshotLimitReached,
			Message: fmt.Sprintf("session %q reached hard DTFS snapshot cap (%d/%d)", sessionID, len(m.sessionSnaps[sessionID]), m.cfg.MaxSessionSnapshots),
		}
	}
	m.sessionSnaps[sessionID][token] = struct{}{}
	return nil
}

func (m *DTFSManager) releaseSnapshotSlot(sessionID, token string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if set := m.sessionSnaps[sessionID]; set != nil {
		delete(set, token)
		if len(set) == 0 {
			delete(m.sessionSnaps, sessionID)
		}
	}
}

// CreateClone executes the full DTFS provisioning workflow:
// 1. mountinfo detection
// 2. <= 8 per-session snapshot cap admission
// 3. contract + claim_degraded/claim_epoch verification
// 4. external layout validation (<dtfs_mount>/.gag-sandboxes/<lease_id>)
// 5. syncfs + snapshot(wait_ready=true) + single-RPC clone (0 B BOS upload)
// 6. bounded retry on EBUSY/503; atomic fail-closed rollback on EDQUOT/ENOSPC.
func (m *DTFSManager) CreateClone(ctx context.Context, sessionID, leaseID, workspaceDir string) (DTFSCloneLease, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return DTFSCloneLease{}, err
	}
	entry, isDTFS, err := m.DetectMount(workspaceDir)
	if err != nil {
		return DTFSCloneLease{}, err
	}
	if !isDTFS {
		return DTFSCloneLease{}, &CodedError{
			Code:    CodeIsolationBackendUnavailable,
			Message: fmt.Sprintf("workspace %q is not mounted on DTFS", workspaceDir),
		}
	}

	absWS, err := filepath.Abs(workspaceDir)
	if err != nil {
		return DTFSCloneLease{}, err
	}
	sandboxPath, trashPath, err := m.ComputeExternalLayout(entry.MountPoint, absWS, leaseID)
	if err != nil {
		return DTFSCloneLease{}, err
	}

	// Enforce hard per-session snapshot cap <= 8 BEFORE issuing any RPC.
	if err := m.reserveSnapshotSlot(sessionID, leaseID); err != nil {
		m.cfg.Audit.Record(ctx, "isolated.dtfs.snapshot_cap_rejected", sessionID, leaseID, err.Error(), true)
		return DTFSCloneLease{}, err
	}
	committed := false
	var createdSnapID string
	defer func() {
		if !committed {
			if createdSnapID != "" && m.cfg.Client != nil {
				_ = m.cfg.Client.SnapshotDelete(context.Background(), entry.MountPoint, createdSnapID)
			}
			_ = os.RemoveAll(sandboxPath)
			m.releaseSnapshotSlot(sessionID, leaseID)
		}
	}()

	contract, err := m.VerifyContract(ctx, entry.MountPoint)
	if err != nil {
		return DTFSCloneLease{}, err
	}

	if err := os.MkdirAll(filepath.Dir(sandboxPath), 0o700); err != nil {
		return DTFSCloneLease{}, fmt.Errorf("create dtfs sandbox base dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(trashPath), 0o700); err != nil {
		return DTFSCloneLease{}, fmt.Errorf("create dtfs trash base dir: %w", err)
	}

	if err := m.cfg.Client.SyncFS(ctx, absWS); err != nil {
		return DTFSCloneLease{}, fmt.Errorf("dtfs syncfs: %w", err)
	}

	var snapRes SnapshotResult
	err = m.withBusyRetry(ctx, entry.MountPoint, "snapshot", func() error {
		var rerr error
		snapRes, rerr = m.cfg.Client.Snapshot(ctx, SnapshotRequest{
			MountPoint: entry.MountPoint,
			SourcePath: absWS,
			SessionID:  sessionID,
			LeaseID:    leaseID,
			WaitReady:  true,
		})
		return rerr
	})
	if err != nil {
		if isQuota, reason := IsDTFSQuotaOrSpace(err); isQuota {
			m.cfg.Metrics.IncQuotaRejected(reason)
			m.cfg.Audit.Record(ctx, "isolated.dtfs.quota_rejected", sessionID, leaseID, fmt.Sprintf("snapshot failed (%s): %v", reason, err), true)
			return DTFSCloneLease{}, &CodedError{
				Code:    CodeDTFSQuotaExceeded,
				Message: fmt.Sprintf("DTFS snapshot rejected (%s)", reason),
				Cause:   err,
				Details: map[string]string{"reason": reason},
			}
		}
		return DTFSCloneLease{}, err
	}
	if !snapRes.Ready || strings.TrimSpace(snapRes.SnapshotID) == "" {
		return DTFSCloneLease{}, &CodedError{
			Code:    CodeDTFSContractInvalid,
			Message: "DTFS snapshot returned without ready=true or snapshot_id",
		}
	}
	createdSnapID = snapRes.SnapshotID
	if snapRes.ClaimEpoch > 0 && contract.ClaimEpoch > 0 && snapRes.ClaimEpoch != contract.ClaimEpoch {
		m.ReportClaimEvent(entry.MountPoint, false, snapRes.ClaimEpoch)
		return DTFSCloneLease{}, &CodedError{
			Code:    CodeDTFSClaimDegraded,
			Message: fmt.Sprintf("DTFS claim_epoch drifted during snapshot (%d -> %d)", contract.ClaimEpoch, snapRes.ClaimEpoch),
		}
	}

	var cloneRes CloneResult
	err = m.withBusyRetry(ctx, entry.MountPoint, "clone", func() error {
		var rerr error
		cloneRes, rerr = m.cfg.Client.Clone(ctx, CloneRequest{
			MountPoint: entry.MountPoint,
			SnapshotID: snapRes.SnapshotID,
			DestPath:   sandboxPath,
			LeaseID:    leaseID,
		})
		return rerr
	})
	if err != nil {
		if isQuota, reason := IsDTFSQuotaOrSpace(err); isQuota {
			m.cfg.Metrics.IncQuotaRejected(reason)
			m.cfg.Audit.Record(ctx, "isolated.dtfs.quota_rejected", sessionID, leaseID, fmt.Sprintf("clone failed (%s): %v", reason, err), true)
			return DTFSCloneLease{}, &CodedError{
				Code:    CodeDTFSQuotaExceeded,
				Message: fmt.Sprintf("DTFS clone rejected (%s)", reason),
				Cause:   err,
				Details: map[string]string{"reason": reason},
			}
		}
		return DTFSCloneLease{}, err
	}
	if cloneRes.ClonePath == "" {
		cloneRes.ClonePath = sandboxPath
	}

	totalBOS := snapRes.BOSUploadBytes + cloneRes.BOSUploadBytes
	if totalBOS != 0 {
		return DTFSCloneLease{}, &CodedError{
			Code:    CodeDTFSContractInvalid,
			Message: fmt.Sprintf("DTFS CoW clone violated 0 B BOS upload invariant (uploaded=%d B)", totalBOS),
		}
	}

	committed = true
	lease := DTFSCloneLease{
		SessionID:      sessionID,
		LeaseID:        leaseID,
		MountPoint:     entry.MountPoint,
		WorkspaceDir:   absWS,
		ClonePath:      cloneRes.ClonePath,
		TrashPath:      trashPath,
		SnapshotID:     snapRes.SnapshotID,
		ClaimEpoch:     contract.ClaimEpoch,
		BOSUploadBytes: 0,
	}
	m.cfg.Audit.Record(ctx, "isolated.dtfs.clone_created", sessionID, leaseID,
		fmt.Sprintf("mount=%s snapshot=%s bos_upload=0", entry.MountPoint, snapRes.SnapshotID), false)
	return lease, nil
}

func (m *DTFSManager) withBusyRetry(ctx context.Context, mountPoint, op string, fn func() error) error {
	var lastErr error
	for attempt := 0; attempt <= m.cfg.MaxBusyRetries; attempt++ {
		err := fn()
		if err == nil {
			return nil
		}
		lastErr = err
		if !IsDTFSBusy(err) {
			return err
		}
		// Probe contract to distinguish exclusive-mount conflict from transient busy.
		if m.cfg.Client != nil {
			if c, cerr := m.cfg.Client.Contract(ctx, mountPoint); cerr == nil {
				if c.Exclusive || strings.EqualFold(strings.TrimSpace(c.CoherenceMode), "exclusive") {
					return &CodedError{
						Code:    CodeDTFSExclusiveMount,
						Message: fmt.Sprintf("DTFS %s hit EBUSY/503 due to exclusive mount on %q", op, mountPoint),
						Cause:   err,
					}
				}
				if c.ClaimDegraded {
					m.ReportClaimEvent(mountPoint, true, c.ClaimEpoch)
					return &CodedError{
						Code:    CodeDTFSClaimDegraded,
						Message: fmt.Sprintf("DTFS %s hit EBUSY/503 while claim_degraded on %q", op, mountPoint),
						Cause:   err,
					}
				}
			}
		}
		if attempt == m.cfg.MaxBusyRetries {
			break
		}
		// Bounded exponential backoff with deterministic small jitter.
		delay := m.cfg.BaseRetryDelay << attempt
		jitter := time.Duration((attempt+1)%3) * time.Millisecond
		if serr := m.cfg.SleepFunc(ctx, delay+jitter); serr != nil {
			return serr
		}
	}
	return &CodedError{
		Code:    CodeDTFSBusy,
		Message: fmt.Sprintf("DTFS %s remained busy after %d retries", op, m.cfg.MaxBusyRetries),
		Cause:   lastErr,
	}
}

// FastTeardown performs an instant same-volume atomic rename of the clone directory
// into <dtfs_mount>/.gag-trash/<lease_id> (< 20ms foreground) and schedules
// asynchronous server-side remove_tree and snapshot_delete RPCs.
func (m *DTFSManager) FastTeardown(ctx context.Context, lease DTFSCloneLease) (time.Duration, error) {
	start := time.Now()
	trashPath := lease.TrashPath
	if trashPath == "" && lease.MountPoint != "" && lease.LeaseID != "" {
		trashPath = filepath.Join(lease.MountPoint, m.cfg.TrashDirName, lease.LeaseID)
	}
	if trashPath != "" {
		if err := os.MkdirAll(filepath.Dir(trashPath), 0o700); err != nil {
			return time.Since(start), fmt.Errorf("create dtfs trash dir: %w", err)
		}
	}

	renamed := false
	if lease.ClonePath != "" && trashPath != "" {
		if _, statErr := os.Lstat(lease.ClonePath); statErr == nil {
			if err := os.Rename(lease.ClonePath, trashPath); err != nil {
				return time.Since(start), fmt.Errorf("atomic rename clone to trash: %w", err)
			}
			renamed = true
		}
	}
	fgDuration := time.Since(start)
	m.cfg.Metrics.ObserveTeardown(string(BackendDTFS), fgDuration)

	m.asyncWG.Add(1)
	go func() {
		defer m.asyncWG.Done()
		defer m.releaseSnapshotSlot(lease.SessionID, lease.LeaseID)

		bgCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		var errs []error
		if m.cfg.Client != nil {
			if renamed || trashPath != "" {
				if err := m.cfg.Client.RemoveTree(bgCtx, lease.MountPoint, trashPath); err != nil {
					errs = append(errs, err)
				}
			}
			if lease.SnapshotID != "" {
				if err := m.cfg.Client.SnapshotDelete(bgCtx, lease.MountPoint, lease.SnapshotID); err != nil {
					errs = append(errs, err)
				}
			}
		}
		if trashPath != "" {
			_ = os.RemoveAll(trashPath)
		}
		if len(errs) > 0 {
			m.asyncCleanErrMu.Lock()
			m.asyncCleanErrs = append(m.asyncCleanErrs, errs...)
			m.asyncCleanErrMu.Unlock()
		}
	}()

	m.cfg.Audit.Record(ctx, "isolated.dtfs.fast_teardown", lease.SessionID, lease.LeaseID,
		fmt.Sprintf("foreground_ms=%d snapshot=%s", fgDuration.Milliseconds(), lease.SnapshotID), false)
	return fgDuration, nil
}

// WaitAsyncCleanups blocks until all background remove_tree/snapshot_delete tasks
// finish or ctx is canceled.
func (m *DTFSManager) WaitAsyncCleanups(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		m.asyncWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		m.asyncCleanErrMu.Lock()
		defer m.asyncCleanErrMu.Unlock()
		if len(m.asyncCleanErrs) > 0 {
			return errors.Join(slices.Clone(m.asyncCleanErrs)...)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
