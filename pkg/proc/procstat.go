package proc

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// ProcIdentity captures the Linux /proc/<pid>/stat process identity tuple used to
// prevent killing recycled unrelated PIDs.
type ProcIdentity struct {
	PID            int    `json:"pid"`
	PPID           int    `json:"ppid"`
	PGID           int    `json:"pgid"`
	StartTimeTicks uint64 `json:"start_time_ticks"`
	State          byte   `json:"state"`
}

// ReadProcStat parses /proc/<pid>/stat including field 4 (ppid), field 5 (pgrp/pgid),
// and field 22 (starttime in clock ticks since boot).
func ReadProcStat(pid int) (ProcIdentity, error) {
	if pid <= 0 {
		return ProcIdentity{}, fmt.Errorf("%w: invalid pid %d", ErrInvalidArgument, pid)
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ProcIdentity{}, err
	}
	return parseProcStat(pid, raw)
}

func parseProcStat(pid int, raw []byte) (ProcIdentity, error) {
	// The comm field is enclosed in parentheses and may contain spaces or ')'.
	// Find the LAST ')' so field indices after it are exact per proc(5).
	closeIdx := bytes.LastIndexByte(raw, ')')
	if closeIdx < 0 || closeIdx+2 >= len(raw) {
		return ProcIdentity{}, fmt.Errorf("proc: malformed /proc/%d/stat", pid)
	}
	fields := strings.Fields(string(raw[closeIdx+2:]))
	// After ')', fields[0] is field 3 (state), fields[1] is field 4 (ppid),
	// fields[2] is field 5 (pgrp), and fields[19] is field 22 (starttime).
	if len(fields) < 20 {
		return ProcIdentity{}, fmt.Errorf("proc: truncated /proc/%d/stat (%d fields)", pid, len(fields))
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

// VerifyTriple validates a live process against the recorded (ppid, pgid, starttime)
// tuple. Returns alive=false, nil if the process already exited or is a zombie;
// returns ErrPIDReuseDetected if the PID now belongs to a different process.
func VerifyTriple(pid, expectedPPID, expectedPGID int, expectedStart uint64) (alive bool, err error) {
	id, rerr := ReadProcStat(pid)
	if rerr != nil {
		if os.IsNotExist(rerr) || errors.Is(rerr, syscall.ESRCH) {
			return false, nil
		}
		return false, rerr
	}
	if id.State == 'Z' {
		return false, nil
	}
	if id.StartTimeTicks != expectedStart || id.PGID != expectedPGID || (expectedPPID > 0 && id.PPID != expectedPPID) {
		return true, fmt.Errorf("%w: pid=%d live=(ppid=%d pgid=%d start=%d) expected=(ppid=%d pgid=%d start=%d)",
			ErrPIDReuseDetected, pid, id.PPID, id.PGID, id.StartTimeTicks, expectedPPID, expectedPGID, expectedStart)
	}
	return true, nil
}

// ListProcessGroupMembers scans /proc for non-zombie processes currently in pgid.
func ListProcessGroupMembers(pgid int) []ProcIdentity {
	if pgid <= 0 {
		return nil
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var members []ProcIdentity
	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(de.Name())
		if err != nil || pid <= 0 {
			continue
		}
		id, err := ReadProcStat(pid)
		if err != nil || id.State == 'Z' {
			continue
		}
		if id.PGID == pgid {
			members = append(members, id)
		}
	}
	return members
}
