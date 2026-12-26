package isolated

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

// SandboxLease is the 0600 crash-recovery lease persisted atomically before
// starting an isolated worker so orphaned resources are cleanly reaped after parent SIGKILL.
type SandboxLease struct {
	SandboxID       string    `json:"sandbox_id"`
	LeaseID         string    `json:"lease_id"`
	SessionID       string    `json:"session_id,omitempty"`
	Backend         Backend   `json:"backend"`
	ParentDir       string    `json:"parent_dir,omitempty"`
	MountPoint      string    `json:"mount_point,omitempty"`
	ClonePath       string    `json:"clone_path"`
	TrashPath       string    `json:"trash_path,omitempty"`
	SnapshotID      string    `json:"snapshot_id,omitempty"`
	CgroupPath      string    `json:"cgroup_path,omitempty"`
	TmpfsPath       string    `json:"tmpfs_path,omitempty"`
	ParentPID       int       `json:"parent_pid"`
	ParentStartTime uint64    `json:"parent_starttime"`
	PID             int       `json:"pid"`
	PPID            int       `json:"ppid,omitempty"`
	PGID            int       `json:"pgid"`
	StartTime       uint64    `json:"starttime"`
	CreatedAt       time.Time `json:"created_at"`
}

// LeaseStore persists 0600 SandboxLease files atomically inside a 0700 directory.
type LeaseStore struct {
	Dir string
}

// NewLeaseStore creates a LeaseStore rooted at dir.
func NewLeaseStore(dir string) *LeaseStore {
	return &LeaseStore{Dir: dir}
}

func (s *LeaseStore) leaseFilePath(leaseID string) (string, error) {
	if strings.TrimSpace(s.Dir) == "" {
		return "", errors.New("isolated: lease dir is required")
	}
	if strings.TrimSpace(leaseID) == "" || strings.ContainsAny(leaseID, `/\`) || leaseID == "." || leaseID == ".." {
		return "", fmt.Errorf("isolated: invalid lease id %q", leaseID)
	}
	return filepath.Join(s.Dir, leaseID+".json"), nil
}

// Write atomically writes lease with 0600 permissions inside a 0700 non-symlink directory.
func (s *LeaseStore) Write(lease SandboxLease) (string, error) {
	path, err := s.leaseFilePath(lease.LeaseID)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return "", fmt.Errorf("create lease dir %q: %w", s.Dir, err)
	}
	if fi, lerr := os.Lstat(s.Dir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("isolated: lease dir %q must not be a symlink", s.Dir)
	}
	if err := writeJSONAtomicSync(path, lease, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// Read loads one SandboxLease by leaseID.
func (s *LeaseStore) Read(leaseID string) (SandboxLease, error) {
	path, err := s.leaseFilePath(leaseID)
	if err != nil {
		return SandboxLease{}, err
	}
	return readSandboxLeaseFile(path)
}

// Delete removes the persisted lease file for leaseID.
func (s *LeaseStore) Delete(leaseID string) error {
	path, err := s.leaseFilePath(leaseID)
	if err != nil {
		return err
	}
	err = os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// List returns all valid SandboxLease records found in Dir.
func (s *LeaseStore) List() ([]SandboxLease, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []SandboxLease
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		l, rerr := readSandboxLeaseFile(filepath.Join(s.Dir, de.Name()))
		if rerr != nil {
			continue
		}
		out = append(out, l)
	}
	slices.SortFunc(out, func(a, b SandboxLease) int {
		return strings.Compare(a.LeaseID, b.LeaseID)
	})
	return out, nil
}

func readSandboxLeaseFile(path string) (SandboxLease, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return SandboxLease{}, err
	}
	var lease SandboxLease
	if err := json.Unmarshal(raw, &lease); err != nil {
		return SandboxLease{}, err
	}
	return lease, nil
}

// LeaseReaperConfig configures orphan sandbox reaping after parent SIGKILL crashes.
type LeaseReaperConfig struct {
	LeaseDir      string
	ProcReader    ProcReader
	Cleaner       *ProcessCleaner
	CgroupManager *CgroupManager
	DTFSClient    DTFSClient
	CoWManager    *CoWManager
	Metrics       *Metrics
	Audit         *AuditLogger
	Clock         func() time.Time
}

// LeaseReaper scans persisted 0600 leases, identifies orphaned sandboxes whose parent
// process has died or whose (parent_pid, parent_starttime) no longer matches, and
// safely cleans cgroups (`cgroup.kill`), verified process groups (zero pkill),
// DTFS clones/snapshots, tmpfs dirs, and stale lease files.
type LeaseReaper struct {
	cfg   LeaseReaperConfig
	store *LeaseStore
}

// NewLeaseReaper creates a LeaseReaper with safe defaults.
func NewLeaseReaper(cfg LeaseReaperConfig) *LeaseReaper {
	if cfg.ProcReader == nil {
		cfg.ProcReader = OSProcReader{}
	}
	if cfg.Cleaner == nil {
		cfg.Cleaner = NewProcessCleaner(cfg.ProcReader)
	}
	if cfg.CgroupManager == nil {
		cfg.CgroupManager = NewCgroupManager("", cfg.Metrics)
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	return &LeaseReaper{
		cfg:   cfg,
		store: NewLeaseStore(cfg.LeaseDir),
	}
}

// ReapOrphans scans LeaseDir and cleans every orphaned sandbox whose parent is dead
// (e.g. parent received SIGKILL). Active parents are never touched; recycled PIDs are never killed.
func (r *LeaseReaper) ReapOrphans(ctx context.Context, policy spi.ReapPolicy) (spi.ReapReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	report := spi.ReapReport{Backend: "isolated"}
	if err := ctx.Err(); err != nil {
		return report, err
	}

	entries, err := os.ReadDir(r.cfg.LeaseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return report, nil
		}
		return report, err
	}

	now := r.cfg.Clock()

	for _, de := range entries {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		leasePath := filepath.Join(r.cfg.LeaseDir, de.Name())
		lease, rerr := readSandboxLeaseFile(leasePath)
		if rerr != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("read %s: %v", de.Name(), rerr))
			continue
		}

		// 1. Check whether owning parent process is still alive with the exact recorded starttime.
		if r.isParentAlive(lease) {
			continue
		}

		// Optional MaxAge filter for orphaned leases.
		if policy.MaxAge > 0 && !lease.CreatedAt.IsZero() && now.Sub(lease.CreatedAt) < policy.MaxAge {
			continue
		}

		if policy.DryRun {
			report.ReapedIDs = append(report.ReapedIDs, lease.LeaseID)
			continue
		}

		var leaseErrs []string

		// 2. Clean process tree: prefer atomic cgroup.kill; fallback to verified (pid, pgid, starttime) PGID kill.
		if lease.CgroupPath != "" {
			if _, cerr := r.cfg.CgroupManager.Destroy(lease.CgroupPath); cerr != nil {
				leaseErrs = append(leaseErrs, fmt.Sprintf("cgroup destroy %s: %v", lease.CgroupPath, cerr))
			}
		} else if lease.PID > 0 || lease.PGID > 0 {
			expected := ProcIdentity{
				PID:            lease.PID,
				PPID:           lease.PPID,
				PGID:           lease.PGID,
				StartTimeTicks: lease.StartTime,
			}
			if _, kerr := r.cfg.Cleaner.TerminateVerifiedGroup(expected, lease.ParentStartTime); kerr != nil && !errors.Is(kerr, ErrPIDReuseDetected) {
				leaseErrs = append(leaseErrs, fmt.Sprintf("terminate pgid %d: %v", lease.PGID, kerr))
			}
		}

		// 3. Clean workspace clone + DTFS snapshot / worktree / tmpfs.
		if err := r.cleanWorkspaceResources(ctx, lease); err != nil {
			leaseErrs = append(leaseErrs, err.Error())
		}

		// 4. Remove stale lease file.
		if rmErr := os.Remove(leasePath); rmErr != nil && !os.IsNotExist(rmErr) {
			leaseErrs = append(leaseErrs, fmt.Sprintf("remove lease %s: %v", leasePath, rmErr))
		}

		if len(leaseErrs) > 0 {
			report.Errors = append(report.Errors, fmt.Sprintf("lease %s: %s", lease.LeaseID, strings.Join(leaseErrs, "; ")))
		}
		report.ReapedIDs = append(report.ReapedIDs, lease.LeaseID)

		backendLabel := string(lease.Backend)
		if backendLabel == "" {
			backendLabel = "unknown"
		}
		r.cfg.Metrics.IncReaperCleaned(backendLabel, "parent_dead")
		r.cfg.Audit.Record(ctx, "isolated.reaper.cleaned", lease.SessionID, lease.LeaseID,
			fmt.Sprintf("sandbox=%s backend=%s cgroup=%s snapshot=%s", lease.SandboxID, backendLabel, lease.CgroupPath, lease.SnapshotID), false)
	}

	slices.Sort(report.ReapedIDs)
	return report, nil
}

func (r *LeaseReaper) isParentAlive(lease SandboxLease) bool {
	if lease.ParentPID <= 0 {
		return false
	}
	id, err := r.cfg.ProcReader.ReadProcStat(lease.ParentPID)
	if err != nil {
		return false
	}
	if id.State == 'Z' {
		return false
	}
	return id.StartTimeTicks == lease.ParentStartTime
}

func (r *LeaseReaper) cleanWorkspaceResources(ctx context.Context, lease SandboxLease) error {
	var errs []error
	if lease.Backend == BackendDTFS {
		targetTree := lease.TrashPath
		if lease.ClonePath != "" {
			if _, statErr := os.Lstat(lease.ClonePath); statErr == nil {
				if targetTree != "" {
					_ = os.MkdirAll(filepath.Dir(targetTree), 0o700)
					if rerr := os.Rename(lease.ClonePath, targetTree); rerr != nil {
						targetTree = lease.ClonePath
					}
				} else {
					targetTree = lease.ClonePath
				}
			}
		}
		if r.cfg.DTFSClient != nil {
			if targetTree != "" {
				if err := r.cfg.DTFSClient.RemoveTree(ctx, lease.MountPoint, targetTree); err != nil {
					errs = append(errs, fmt.Errorf("dtfs remove_tree: %w", err))
				}
			}
			if lease.SnapshotID != "" {
				if err := r.cfg.DTFSClient.SnapshotDelete(ctx, lease.MountPoint, lease.SnapshotID); err != nil {
					errs = append(errs, fmt.Errorf("dtfs snapshot_delete: %w", err))
				}
			}
		}
		if lease.ClonePath != "" {
			_ = os.RemoveAll(lease.ClonePath)
		}
		if lease.TrashPath != "" {
			_ = os.RemoveAll(lease.TrashPath)
		}
	} else if lease.Backend == BackendWorktree && r.cfg.CoWManager != nil {
		if err := r.cfg.CoWManager.teardownWorktree(ctx, lease.ParentDir, lease.ClonePath); err != nil {
			errs = append(errs, err)
		}
	} else if lease.ClonePath != "" {
		if err := os.RemoveAll(lease.ClonePath); err != nil {
			errs = append(errs, err)
		}
	}

	if lease.TmpfsPath != "" {
		if err := os.RemoveAll(lease.TmpfsPath); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
