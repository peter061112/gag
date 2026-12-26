package isolated

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// IOMaxRule configures a cgroup v2 io.max block-device bandwidth & IOPS ceiling.
type IOMaxRule struct {
	MajorMinor string `json:"major_minor"` // e.g. "8:0"
	RBPS       int64  `json:"rbps,omitempty"`
	WBPS       int64  `json:"wbps,omitempty"`
	RIOPS      int64  `json:"riops,omitempty"`
	WIOPS      int64  `json:"wiops,omitempty"`
}

// Format renders a valid cgroup v2 io.max line (e.g. "8:0 rbps=104857600 wbps=104857600 riops=2000 wiops=2000").
func (r IOMaxRule) Format() (string, error) {
	mm := strings.TrimSpace(r.MajorMinor)
	parts := strings.Split(mm, ":")
	if len(parts) != 2 {
		return "", fmt.Errorf("isolated: invalid io.max device %q", r.MajorMinor)
	}
	if _, err := strconv.Atoi(parts[0]); err != nil {
		return "", fmt.Errorf("isolated: invalid io.max major %q: %w", parts[0], err)
	}
	if _, err := strconv.Atoi(parts[1]); err != nil {
		return "", fmt.Errorf("isolated: invalid io.max minor %q: %w", parts[1], err)
	}
	var toks []string
	toks = append(toks, mm)
	if r.RBPS > 0 {
		toks = append(toks, fmt.Sprintf("rbps=%d", r.RBPS))
	}
	if r.WBPS > 0 {
		toks = append(toks, fmt.Sprintf("wbps=%d", r.WBPS))
	}
	if r.RIOPS > 0 {
		toks = append(toks, fmt.Sprintf("riops=%d", r.RIOPS))
	}
	if r.WIOPS > 0 {
		toks = append(toks, fmt.Sprintf("wiops=%d", r.WIOPS))
	}
	if len(toks) == 1 {
		return "", fmt.Errorf("isolated: io.max rule for %q must set at least one limit", mm)
	}
	return strings.Join(toks, " "), nil
}

// CgroupLimits specifies full-dimensional cgroup v2 hard limits for one isolated subagent.
type CgroupLimits struct {
	CPUMax         string      `json:"cpu_max"`          // e.g. "200000 100000"
	MemoryMaxBytes int64       `json:"memory_max_bytes"` // e.g. 2 GiB
	MemorySwapMax  int64       `json:"memory_swap_max"`  // strictly enforced 0 by default
	PIDsMax        int         `json:"pids_max"`         // e.g. 256
	IOMax          []IOMaxRule `json:"io_max,omitempty"` // per-device disk IO throttling
}

// DefaultCgroupLimits returns safe production defaults (2 CPU, 2 GiB RAM, 0 swap, 256 PIDs).
func DefaultCgroupLimits() CgroupLimits {
	return CgroupLimits{
		CPUMax:         "200000 100000",
		MemoryMaxBytes: 2 * 1024 * 1024 * 1024,
		MemorySwapMax:  0,
		PIDsMax:        256,
	}
}

// CgroupEvents captures parsed cgroup v2 accounting counters from memory.events,
// pids.events, and io.stat.
type CgroupEvents struct {
	OOMKills     uint64 `json:"oom_kills"`
	PIDsMaxHits  uint64 `json:"pids_max_hits"`
	IOReadBytes  uint64 `json:"io_read_bytes"`
	IOWriteBytes uint64 `json:"io_write_bytes"`
	IOReadOps    uint64 `json:"io_read_ops"`
	IOWriteOps   uint64 `json:"io_write_ops"`
}

// CgroupManager manages per-sandbox cgroup v2 subtrees, hard resource limits,
// and atomic cgroup.kill process-tree termination (zero pkill/killall).
type CgroupManager struct {
	RootDir    string
	SignalPID  func(pid int, sig syscall.Signal) error
	Metrics    *Metrics
	ProcReader ProcReader
}

// NewCgroupManager creates a CgroupManager rooted at rootDir (defaults to /sys/fs/cgroup/gag-subagents).
func NewCgroupManager(rootDir string, metrics *Metrics) *CgroupManager {
	if strings.TrimSpace(rootDir) == "" {
		rootDir = "/sys/fs/cgroup/gag-subagents"
	}
	return &CgroupManager{
		RootDir: rootDir,
		SignalPID:  sysSignalPID,
		Metrics:    metrics,
		ProcReader: OSProcReader{},
	}
}

// Create provisions <RootDir>/<leaseID> and writes cpu.max, memory.max,
// memory.swap.max=0, pids.max, and io.max rules.
func (m *CgroupManager) Create(leaseID string, limits CgroupLimits) (string, error) {
	if strings.TrimSpace(leaseID) == "" || strings.ContainsAny(leaseID, `/\`) {
		return "", fmt.Errorf("isolated: invalid cgroup lease id %q", leaseID)
	}
	cgPath := filepath.Join(m.RootDir, leaseID)
	if err := os.MkdirAll(cgPath, 0o750); err != nil {
		return "", fmt.Errorf("create cgroup dir %q: %w", cgPath, err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(cgPath)
		}
	}()

	if strings.TrimSpace(limits.CPUMax) != "" {
		if err := os.WriteFile(filepath.Join(cgPath, "cpu.max"), []byte(strings.TrimSpace(limits.CPUMax)+"\n"), 0o644); err != nil {
			return "", fmt.Errorf("write cpu.max: %w", err)
		}
	}
	if limits.MemoryMaxBytes > 0 {
		if err := os.WriteFile(filepath.Join(cgPath, "memory.max"), []byte(strconv.FormatInt(limits.MemoryMaxBytes, 10)+"\n"), 0o644); err != nil {
			return "", fmt.Errorf("write memory.max: %w", err)
		}
	}
	// Always enforce memory.swap.max (default 0 -> swap disabled).
	swapVal := limits.MemorySwapMax
	if swapVal < 0 {
		swapVal = 0
	}
	if err := os.WriteFile(filepath.Join(cgPath, "memory.swap.max"), []byte(strconv.FormatInt(swapVal, 10)+"\n"), 0o644); err != nil {
		return "", fmt.Errorf("write memory.swap.max: %w", err)
	}
	if limits.PIDsMax > 0 {
		if err := os.WriteFile(filepath.Join(cgPath, "pids.max"), []byte(strconv.Itoa(limits.PIDsMax)+"\n"), 0o644); err != nil {
			return "", fmt.Errorf("write pids.max: %w", err)
		}
	}
	if len(limits.IOMax) > 0 {
		var lines []string
		for _, rule := range limits.IOMax {
			line, err := rule.Format()
			if err != nil {
				return "", err
			}
			lines = append(lines, line)
		}
		if err := os.WriteFile(filepath.Join(cgPath, "io.max"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			return "", fmt.Errorf("write io.max: %w", err)
		}
	}

	ok = true
	return cgPath, nil
}

// AttachPID writes pid into <cgPath>/cgroup.procs.
func (m *CgroupManager) AttachPID(cgPath string, pid int) error {
	if pid <= 0 {
		return fmt.Errorf("isolated: invalid pid %d", pid)
	}
	return os.WriteFile(filepath.Join(cgPath, "cgroup.procs"), []byte(strconv.Itoa(pid)+"\n"), 0o644)
}

// ReadEvents parses memory.events, pids.events, and io.stat from cgPath and updates
// quota rejection metrics if OOM kills or PIDs limits occurred.
func (m *CgroupManager) ReadEvents(cgPath string) CgroupEvents {
	var ev CgroupEvents
	if raw, err := os.ReadFile(filepath.Join(cgPath, "memory.events")); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "oom_kill" {
				if v, perr := strconv.ParseUint(fields[1], 10, 64); perr == nil {
					ev.OOMKills = v
				}
			}
		}
	}
	if raw, err := os.ReadFile(filepath.Join(cgPath, "pids.events")); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "max" {
				if v, perr := strconv.ParseUint(fields[1], 10, 64); perr == nil {
					ev.PIDsMaxHits = v
				}
			}
		}
	}
	if raw, err := os.ReadFile(filepath.Join(cgPath, "io.stat")); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			for _, tok := range strings.Fields(line) {
				k, vStr, ok := strings.Cut(tok, "=")
				if !ok {
					continue
				}
				v, perr := strconv.ParseUint(vStr, 10, 64)
				if perr != nil {
					continue
				}
				switch k {
				case "rbytes":
					ev.IOReadBytes += v
				case "wbytes":
					ev.IOWriteBytes += v
				case "rios":
					ev.IOReadOps += v
				case "wios":
					ev.IOWriteOps += v
				}
			}
		}
	}
	if ev.OOMKills > 0 {
		m.Metrics.IncQuotaRejected("cgroup_oom")
	}
	return ev
}

// Kill terminates the entire process tree inside cgPath via atomic `cgroup.kill = 1`.
// If cgroup.kill is absent (older kernel / mock without cgroup.kill), falls back to
// signaling ONLY the explicit PIDs listed inside cgroup.procs — never pkill/killall.
func (m *CgroupManager) Kill(cgPath string) (usedCgroupKill bool, err error) {
	if strings.TrimSpace(cgPath) == "" {
		return false, nil
	}
	if _, statErr := os.Stat(cgPath); os.IsNotExist(statErr) {
		return false, nil
	}

	killFile := filepath.Join(cgPath, "cgroup.kill")
	if _, statErr := os.Stat(killFile); statErr == nil {
		if werr := os.WriteFile(killFile, []byte("1\n"), 0o644); werr == nil {
			return true, nil
		}
	}

	// Fallback: signal ONLY tracked PIDs explicitly recorded in cgroup.procs.
	rawProcs, rerr := os.ReadFile(filepath.Join(cgPath, "cgroup.procs"))
	if rerr != nil {
		if os.IsNotExist(rerr) {
			// Write cgroup.kill directly in case the cgroupfs creates it lazily or in mock tests.
			if werr := os.WriteFile(killFile, []byte("1\n"), 0o644); werr == nil {
				return true, nil
			}
			return false, nil
		}
		return false, rerr
	}

	var firstErr error
	for _, line := range strings.Split(string(rawProcs), "\n") {
		pid, perr := strconv.Atoi(strings.TrimSpace(line))
		if perr != nil || pid <= 0 {
			continue
		}
		if serr := m.SignalPID(pid, syscall.SIGKILL); serr != nil && !errors.Is(serr, syscall.ESRCH) && firstErr == nil {
			firstErr = serr
		}
	}
	return false, firstErr
}

// Destroy kills all processes in cgPath via cgroup.kill and removes the cgroup subtree.
func (m *CgroupManager) Destroy(cgPath string) (usedCgroupKill bool, err error) {
	if strings.TrimSpace(cgPath) == "" {
		return false, nil
	}
	used, kerr := m.Kill(cgPath)
	rmErr := os.RemoveAll(cgPath)
	if kerr != nil {
		return used, kerr
	}
	return used, rmErr
}
