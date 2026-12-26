package isolated

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ProcIdentity captures the Linux /proc/<pid>/stat identity tuple (pid, ppid, pgid, starttime)
// used for race-free process verification and preventing PID-reuse mis-kills.
type ProcIdentity struct {
	PID            int    `json:"pid"`
	PPID           int    `json:"ppid"`
	PGID           int    `json:"pgid"`
	StartTimeTicks uint64 `json:"start_time_ticks"`
	State          byte   `json:"state"`
}

// ProcReader abstracts /proc process inspection and signaling for deterministic unit testing.
type ProcReader interface {
	ReadProcStat(pid int) (ProcIdentity, error)
	ListProcessGroup(pgid int) ([]ProcIdentity, error)
}

// OSProcReader is the default Linux /proc implementation of ProcReader.
type OSProcReader struct {
	ProcRoot string // defaults to "/proc"
}

func (r OSProcReader) root() string {
	if strings.TrimSpace(r.ProcRoot) == "" {
		return "/proc"
	}
	return r.ProcRoot
}

// ReadProcStat reads and parses <procRoot>/<pid>/stat.
func (r OSProcReader) ReadProcStat(pid int) (ProcIdentity, error) {
	if pid <= 0 {
		return ProcIdentity{}, fmt.Errorf("isolated: invalid pid %d", pid)
	}
	raw, err := os.ReadFile(fmt.Sprintf("%s/%d/stat", r.root(), pid))
	if err != nil {
		return ProcIdentity{}, err
	}
	return ParseProcStat(pid, raw)
}

// ListProcessGroup scans <procRoot> for non-zombie processes currently belonging to pgid.
func (r OSProcReader) ListProcessGroup(pgid int) ([]ProcIdentity, error) {
	if pgid <= 0 {
		return nil, nil
	}
	entries, err := os.ReadDir(r.root())
	if err != nil {
		return nil, err
	}
	var out []ProcIdentity
	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(de.Name())
		if err != nil || pid <= 0 {
			continue
		}
		id, err := r.ReadProcStat(pid)
		if err != nil || id.State == 'Z' {
			continue
		}
		if id.PGID == pgid {
			out = append(out, id)
		}
	}
	return out, nil
}

// ParseProcStat parses Linux /proc/<pid>/stat per proc(5), handling spaces or ')'
// inside the comm field by anchoring on the LAST ')'.
func ParseProcStat(pid int, raw []byte) (ProcIdentity, error) {
	closeIdx := bytes.LastIndexByte(raw, ')')
	if closeIdx < 0 || closeIdx+2 >= len(raw) {
		return ProcIdentity{}, fmt.Errorf("isolated: malformed /proc/%d/stat", pid)
	}
	fields := strings.Fields(string(raw[closeIdx+2:]))
	// fields[0]=state (3), fields[1]=ppid (4), fields[2]=pgrp (5), fields[19]=starttime (22).
	if len(fields) < 20 {
		return ProcIdentity{}, fmt.Errorf("isolated: truncated /proc/%d/stat (%d fields)", pid, len(fields))
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return ProcIdentity{}, err
	}
	pgid, err := strconv.Atoi(fields[2])
	if err != nil {
		return ProcIdentity{}, err
	}
	startTicks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return ProcIdentity{}, err
	}
	var state byte
	if len(fields[0]) > 0 {
		state = fields[0][0]
	}
	return ProcIdentity{
		PID:            pid,
		PPID:           ppid,
		PGID:           pgid,
		StartTimeTicks: startTicks,
		State:          state,
	}, nil
}

// VerifyProcIdentity verifies that the live process at expected.PID still matches
// the recorded (pgid, starttime[, ppid]) tuple. Returns (false, nil) if already gone
// or zombie; returns (true, ErrPIDReuseDetected) if PID was recycled by another process.
func VerifyProcIdentity(reader ProcReader, expected ProcIdentity, checkPPID bool) (alive bool, err error) {
	if reader == nil {
		reader = OSProcReader{}
	}
	live, rerr := reader.ReadProcStat(expected.PID)
	if rerr != nil {
		if os.IsNotExist(rerr) || errors.Is(rerr, syscall.ESRCH) {
			return false, nil
		}
		return false, rerr
	}
	if live.State == 'Z' {
		return false, nil
	}
	if live.StartTimeTicks != expected.StartTimeTicks ||
		(expected.PGID > 0 && live.PGID != expected.PGID) ||
		(checkPPID && expected.PPID > 0 && live.PPID != expected.PPID) {
		return true, &CodedError{
			Code: CodePIDReuseDetected,
			Message: fmt.Sprintf("pid=%d live=(ppid=%d pgid=%d start=%d) expected=(ppid=%d pgid=%d start=%d)",
				expected.PID, live.PPID, live.PGID, live.StartTimeTicks,
				expected.PPID, expected.PGID, expected.StartTimeTicks),
		}
	}
	return true, nil
}

// ProcessCleaner performs race-free termination and reaping using waitid(WNOWAIT)
// and verified (pid, pgid, starttime) tuples. NEVER uses pkill or killall.
type ProcessCleaner struct {
	Reader       ProcReader
	WaitidNoWait func(pid int, nonBlocking bool) (bool, error)
	ReapChild    func(pid int) error
	SignalPGID   func(pgid int, sig syscall.Signal) error
	GracePeriod  time.Duration
}

// NewProcessCleaner creates a ProcessCleaner with OS defaults.
func NewProcessCleaner(reader ProcReader) *ProcessCleaner {
	if reader == nil {
		reader = OSProcReader{}
	}
	return &ProcessCleaner{
		Reader:       reader,
		WaitidNoWait: sysWaitidNoWait,
		ReapChild:    sysReapChild,
		SignalPGID:   sysSignalProcessGroup,
		GracePeriod:  150 * time.Millisecond,
	}
}

// TerminateAndReapChild uses waitid(WNOWAIT) + (pid, pgid, starttime) identity verification
// to cleanly terminate a tracked child process group without PID reuse races, then reaps
// the child so zero zombies remain.
func (c *ProcessCleaner) TerminateAndReapChild(expected ProcIdentity) error {
	if expected.PID <= 0 {
		return nil
	}
	grace := c.GracePeriod
	if grace <= 0 {
		grace = 150 * time.Millisecond
	}

	// Step 1: Peek child exit via waitid(WNOWAIT|WNOHANG) WITHOUT releasing PID!
	exited, _ := c.WaitidNoWait(expected.PID, true)
	if !exited {
		alive, err := VerifyProcIdentity(c.Reader, expected, false)
		if err != nil {
			// PID reuse detected — abort signaling immediately!
			return err
		}
		if alive && expected.PGID > 0 {
			_ = c.SignalPGID(expected.PGID, syscall.SIGTERM)
			deadline := time.Now().Add(grace)
			for time.Now().Before(deadline) {
				if done, _ := c.WaitidNoWait(expected.PID, true); done {
					exited = true
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if !exited {
				// Re-verify identity right before SIGKILL.
				if stillAlive, verr := VerifyProcIdentity(c.Reader, expected, false); verr == nil && stillAlive {
					_ = c.SignalPGID(expected.PGID, syscall.SIGKILL)
				}
			}
		}
	}

	// Step 2: Ensure any lingering group members born after expected.StartTimeTicks are cleared.
	if expected.PGID > 0 {
		if members, err := c.Reader.ListProcessGroup(expected.PGID); err == nil && len(members) > 0 {
			for _, m := range members {
				if m.StartTimeTicks >= expected.StartTimeTicks {
					_ = c.SignalPGID(expected.PGID, syscall.SIGKILL)
					break
				}
			}
		}
	}

	// Step 3: Reap the direct child so zombie count is guaranteed 0.
	return c.ReapChild(expected.PID)
}

// TerminateVerifiedGroup terminates an orphan process group after strictly verifying
// (pid, pgid, starttime) identity so recycled unrelated PIDs are NEVER signaled.
func (c *ProcessCleaner) TerminateVerifiedGroup(expected ProcIdentity, parentStartTime uint64) (killed bool, err error) {
	if expected.PGID <= 0 {
		return false, nil
	}
	grace := c.GracePeriod
	if grace <= 0 {
		grace = 150 * time.Millisecond
	}

	safeToKill := false
	if expected.PID > 0 {
		alive, verr := VerifyProcIdentity(c.Reader, expected, false)
		if verr != nil {
			return false, verr
		}
		if alive {
			safeToKill = true
		}
	}
	if !safeToKill {
		members, err := c.Reader.ListProcessGroup(expected.PGID)
		if err == nil {
			for _, m := range members {
				if m.StartTimeTicks >= parentStartTime {
					safeToKill = true
					break
				}
			}
		}
	}
	if !safeToKill {
		return false, nil
	}

	if err := c.SignalPGID(expected.PGID, syscall.SIGTERM); errors.Is(err, syscall.ESRCH) {
		return false, nil
	}
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		members, err := c.Reader.ListProcessGroup(expected.PGID)
		if err == nil && len(members) == 0 {
			return true, nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = c.SignalPGID(expected.PGID, syscall.SIGKILL)
	return true, nil
}
