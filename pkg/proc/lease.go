package proc

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ProcessLease is the crash-safe lease persisted atomically to LeaseDir on process
// launch, capturing parent and child (pid, ppid, pgid, starttime) tuples.
type ProcessLease struct {
	LeaseID              string    `json:"lease_id"`
	ProcID               string    `json:"proc_id"`
	ParentPID            int       `json:"parent_pid"`
	ParentStartTimeTicks uint64    `json:"parent_starttime"`
	ChildPID             int       `json:"child_pid"`
	PPID                 int       `json:"ppid"`
	PGID                 int       `json:"pgid"`
	ChildStartTimeTicks  uint64    `json:"child_starttime"`
	OverflowLogPath      string    `json:"overflow_log_path,omitempty"`
	CommandSummary       string    `json:"command_summary,omitempty"`
	StartedAt            time.Time `json:"started_at"`
}

// ReapReport summarizes orphan process groups cleaned by ReapOrphans.
type ReapReport struct {
	Scanned         int      `json:"scanned"`
	ReapedLeaseIDs  []string `json:"reaped_lease_ids,omitempty"`
	ReapedPGIDs     []int    `json:"reaped_pgids,omitempty"`
	SkippedActive   int      `json:"skipped_active"`
	SkippedPIDReuse int      `json:"skipped_pid_reuse"`
	Errors          []string `json:"errors,omitempty"`
}

func writeLeaseAtomic(path string, lease ProcessLease) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(lease, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	_ = f.Chmod(0o600)
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	committed = true
	return nil
}

func readLeaseFile(path string) (ProcessLease, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ProcessLease{}, err
	}
	var lease ProcessLease
	if err := json.Unmarshal(raw, &lease); err != nil {
		return ProcessLease{}, err
	}
	return lease, nil
}

// ReapOrphans scans leaseDir for leases whose parent process has died (e.g. SIGKILL),
// verifies the (pgid, starttime) identity so recycled unrelated PIDs are NEVER killed,
// terminates surviving orphan process groups via -pgid, and cleans up stale leases.
func ReapOrphans(ctx context.Context, leaseDir string, gracePeriod time.Duration, metrics *Metrics) (*ReapReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if gracePeriod <= 0 {
		gracePeriod = 500 * time.Millisecond
	}
	report := &ReapReport{}
	entries, err := os.ReadDir(leaseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return report, nil
		}
		return nil, err
	}

	for _, de := range entries {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		leasePath := filepath.Join(leaseDir, de.Name())
		lease, err := readLeaseFile(leasePath)
		if err != nil {
			report.Errors = append(report.Errors, fmt.Sprintf("read %s: %v", de.Name(), err))
			continue
		}
		report.Scanned++

		// 1. Check whether owning parent process is still alive with the same starttime.
		if parentID, perr := ReadProcStat(lease.ParentPID); perr == nil &&
			parentID.State != 'Z' && parentID.StartTimeTicks == lease.ParentStartTimeTicks {
			report.SkippedActive++
			continue
		}

		// 2. Parent is dead. Verify child/process-group identity strictly before killing -pgid.
		safeToKillGroup := false
		childID, cerr := ReadProcStat(lease.ChildPID)
		if cerr == nil && childID.State != 'Z' {
			// Live child PID exists: must match BOTH PGID and StartTimeTicks!
			// (Note: after parent SIGKILL, Linux reparents child to PID 1 / subreaper,
			// so child's PPID is legitimately reparented while PGID & StartTimeTicks stay immutable.)
			if childID.PGID != lease.PGID || childID.StartTimeTicks != lease.ChildStartTimeTicks {
				report.SkippedPIDReuse++
				_ = os.Remove(leasePath)
				continue
			}
			safeToKillGroup = true
		} else {
			// Direct child already exited or is zombie; check if any descendant in PGID survived.
			members := ListProcessGroupMembers(lease.PGID)
			for _, m := range members {
				if m.StartTimeTicks >= lease.ParentStartTimeTicks {
					safeToKillGroup = true
					break
				}
			}
		}

		if safeToKillGroup && lease.PGID > 0 {
			terminatePGID(lease.PGID, gracePeriod)
			report.ReapedLeaseIDs = append(report.ReapedLeaseIDs, lease.LeaseID)
			report.ReapedPGIDs = append(report.ReapedPGIDs, lease.PGID)
			if metrics != nil && metrics.ReapedOrphansTotal != nil {
				metrics.ReapedOrphansTotal.Inc()
			}
		}
		_ = os.Remove(leasePath)
	}
	slices.Sort(report.ReapedLeaseIDs)
	return report, nil
}
