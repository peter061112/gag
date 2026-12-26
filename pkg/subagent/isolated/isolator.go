package isolated

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

// LinuxCapabilities summarizes kernel isolation prerequisites probed before
// launching a local Linux isolated subagent.
type LinuxCapabilities struct {
	GOOS                string   `json:"goos"`
	UserNamespaces      bool     `json:"user_namespaces"`
	PivotRoot           bool     `json:"pivot_root"`
	SeccompTSYNC        bool     `json:"seccomp_tsync"`
	CgroupV2Delegated   bool     `json:"cgroup_v2_delegated"`
	CgroupControllers   []string `json:"cgroup_controllers,omitempty"`
	CgroupKillSupported bool     `json:"cgroup_kill_supported"`
	CgroupRoot          string   `json:"cgroup_root,omitempty"`
	MissingPrereqs      []string `json:"missing_prereqs,omitempty"`
}

// Ready reports whether all mandatory Linux unprivileged isolation prerequisites are satisfied.
func (c LinuxCapabilities) Ready() bool {
	return c.UserNamespaces && c.PivotRoot && c.SeccompTSYNC && c.CgroupV2Delegated && len(c.MissingPrereqs) == 0
}

// LinuxProbeHooks allows injecting deterministic capability probe functions for
// unit testing restricted Pods, missing cgroup delegation, or disabled userns.
type LinuxProbeHooks struct {
	GOOS              string
	CgroupRoot        string
	CheckUserNS       func() error
	CheckPivotRoot    func() error
	CheckSeccompTSYNC func() error
	CheckCgroupV2     func(cgroupRoot string) (controllers []string, killSupported bool, err error)
}

// ProbeLinuxCapabilities probes unprivileged unshare(CLONE_NEWUSER), pivot_root,
// seccomp-BPF (SECCOMP_FILTER_FLAG_TSYNC), and writable cgroup v2 delegation.
func ProbeLinuxCapabilities(hooks LinuxProbeHooks) LinuxCapabilities {
	goos := strings.TrimSpace(hooks.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}
	cgRoot := strings.TrimSpace(hooks.CgroupRoot)
	if cgRoot == "" {
		cgRoot = "/sys/fs/cgroup"
	}

	caps := LinuxCapabilities{
		GOOS:       goos,
		CgroupRoot: cgRoot,
	}

	if goos != "linux" {
		caps.MissingPrereqs = []string{"non_linux_os"}
		return caps
	}

	checkUserNS := hooks.CheckUserNS
	if checkUserNS == nil {
		checkUserNS = defaultCheckUserNS
	}
	checkPivot := hooks.CheckPivotRoot
	if checkPivot == nil {
		checkPivot = defaultCheckPivotRoot
	}
	checkSeccomp := hooks.CheckSeccompTSYNC
	if checkSeccomp == nil {
		checkSeccomp = sysProbeSeccompTSYNC
	}
	checkCgroup := hooks.CheckCgroupV2
	if checkCgroup == nil {
		checkCgroup = defaultCheckCgroupV2
	}

	if err := checkUserNS(); err == nil {
		caps.UserNamespaces = true
	} else {
		caps.MissingPrereqs = append(caps.MissingPrereqs, "unshare(CLONE_NEWUSER): "+err.Error())
	}

	if err := checkPivot(); err == nil {
		caps.PivotRoot = true
	} else {
		caps.MissingPrereqs = append(caps.MissingPrereqs, "pivot_root: "+err.Error())
	}

	if err := checkSeccomp(); err == nil {
		caps.SeccompTSYNC = true
	} else {
		caps.MissingPrereqs = append(caps.MissingPrereqs, "seccomp_tsync: "+err.Error())
	}

	controllers, killSupported, err := checkCgroup(cgRoot)
	if err == nil {
		caps.CgroupV2Delegated = true
		caps.CgroupControllers = controllers
		caps.CgroupKillSupported = killSupported
	} else {
		caps.MissingPrereqs = append(caps.MissingPrereqs, "cgroup_v2: "+err.Error())
	}

	return caps
}

func defaultCheckUserNS() error {
	if raw, err := os.ReadFile("/proc/sys/kernel/unprivileged_userns_clone"); err == nil {
		if strings.TrimSpace(string(raw)) == "0" {
			return fmt.Errorf("kernel.unprivileged_userns_clone=0")
		}
	}
	if raw, err := os.ReadFile("/proc/sys/user/max_user_namespaces"); err == nil {
		if v, perr := strconv.Atoi(strings.TrimSpace(string(raw))); perr == nil && v <= 0 {
			return fmt.Errorf("user.max_user_namespaces=%d", v)
		}
	}
	return nil
}

func defaultCheckPivotRoot() error {
	// pivot_root requires CAP_SYS_ADMIN either directly or via an unprivileged user namespace.
	if err := defaultCheckUserNS(); err == nil {
		return nil
	}
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	return parseCapEffSysAdmin(raw)
}

func parseCapEffSysAdmin(raw []byte) error {
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			val, perr := strconv.ParseUint(hexStr, 16, 64)
			if perr == nil && (val&(1<<21)) != 0 { // CAP_SYS_ADMIN = 21
				return nil
			}
			return fmt.Errorf("missing CAP_SYS_ADMIN (CapEff=%s)", hexStr)
		}
	}
	return fmt.Errorf("CapEff not found in /proc/self/status")
}

func defaultCheckCgroupV2(cgroupRoot string) ([]string, bool, error) {
	ctrlPath := filepath.Join(cgroupRoot, "cgroup.controllers")
	raw, err := os.ReadFile(ctrlPath)
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", ctrlPath, err)
	}
	if !sysWritableDir(cgroupRoot) {
		return nil, false, fmt.Errorf("cgroup v2 root %q is not writable", cgroupRoot)
	}
	controllers := strings.Fields(string(raw))
	required := []string{"cpu", "memory", "pids"}
	have := make(map[string]bool, len(controllers))
	for _, c := range controllers {
		have[c] = true
	}
	for _, req := range required {
		if !have[req] {
			return controllers, false, fmt.Errorf("missing cgroup v2 controller %q", req)
		}
	}
	_, killErr := os.Stat(filepath.Join(cgroupRoot, "cgroup.kill"))
	return controllers, killErr == nil, nil
}

// IsolationPlan is the validated OS-level isolation specification produced by OSIsolator.
type IsolationPlan struct {
	Platform        string              `json:"platform"`
	Delegated       bool                `json:"delegated"`
	DelegateBackend spi.SandboxBackend  `json:"-"`
	LinuxCaps       *LinuxCapabilities  `json:"linux_caps,omitempty"`
	LinuxNS         *LinuxNamespaceSpec `json:"linux_ns,omitempty"`
	Seccomp         *SeccompPolicy      `json:"seccomp,omitempty"`
	CgroupLimits    *CgroupLimits       `json:"cgroup_limits,omitempty"`
	SeatbeltProfile string              `json:"seatbelt_profile,omitempty"`
}

// OSIsolatorConfig configures the cross-platform Linux + macOS OS isolation engine.
type OSIsolatorConfig struct {
	GOOS                  string // defaults to runtime.GOOS
	LinuxProbes           LinuxProbeHooks
	CgroupManager         *CgroupManager
	DelegateBackend       spi.SandboxBackend // optional FUN-137 external SandboxBackend delegation
	DefaultCgroupLimits   CgroupLimits
	DefaultTmpfsMaxBytes  int64
	HostHomeDir           string
	Metrics               *Metrics
	Audit                 *AuditLogger
}

// OSIsolator enforces Linux namespace/seccomp/cgroup v2 hardening (fail-closed or
// delegated to FUN-137 when running inside a restricted Pod) and macOS Seatbelt isolation.
type OSIsolator struct {
	cfg OSIsolatorConfig
}

// NewOSIsolator constructs an OSIsolator with validated defaults.
func NewOSIsolator(cfg OSIsolatorConfig) *OSIsolator {
	if strings.TrimSpace(cfg.GOOS) == "" {
		cfg.GOOS = runtime.GOOS
	}
	if strings.TrimSpace(cfg.LinuxProbes.GOOS) == "" {
		cfg.LinuxProbes.GOOS = cfg.GOOS
	}
	if cfg.DefaultCgroupLimits.MemoryMaxBytes <= 0 && cfg.DefaultCgroupLimits.CPUMax == "" && cfg.DefaultCgroupLimits.PIDsMax <= 0 {
		cfg.DefaultCgroupLimits = DefaultCgroupLimits()
	}
	if cfg.DefaultTmpfsMaxBytes <= 0 {
		cfg.DefaultTmpfsMaxBytes = DefaultTmpfsMaxBytes
	}
	if cfg.CgroupManager == nil && cfg.GOOS == "linux" {
		cfg.CgroupManager = NewCgroupManager(cfg.LinuxProbes.CgroupRoot, cfg.Metrics)
	}
	return &OSIsolator{cfg: cfg}
}

// Probe evaluates host isolation capability without launching a sandbox.
func (o *OSIsolator) Probe(ctx context.Context) spi.ProbeResult {
	if o.cfg.GOOS == "darwin" {
		return spi.ProbeResult{
			Backend:   "macos-seatbelt",
			Available: true,
			Capabilities: map[string]bool{
				"seatbelt": true,
				"setpgid":  true,
				"loopback": true,
			},
		}
	}
	caps := ProbeLinuxCapabilities(o.cfg.LinuxProbes)
	res := spi.ProbeResult{
		Backend:   "linux-isolated",
		Available: caps.Ready(),
		Capabilities: map[string]bool{
			"user_namespaces":       caps.UserNamespaces,
			"pivot_root":            caps.PivotRoot,
			"seccomp_tsync":         caps.SeccompTSYNC,
			"cgroup_v2_delegated":   caps.CgroupV2Delegated,
			"cgroup_kill_supported": caps.CgroupKillSupported,
		},
	}
	if !caps.Ready() {
		res.Reason = strings.Join(caps.MissingPrereqs, "; ")
		if o.cfg.DelegateBackend != nil {
			if dp, err := o.cfg.DelegateBackend.Probe(ctx); err == nil && dp.Available {
				res.Available = true
				res.Backend = dp.Backend
				res.Capabilities["delegated"] = true
			}
		}
	}
	return res
}

// BuildPlan verifies host isolation prerequisites and produces an IsolationPlan.
// On Linux when prerequisites are missing:
//   - If DelegateBackend is configured, returns Delegated=true routing explicitly to FUN-137.
//   - Otherwise fails closed with ErrSandboxPrereqUnavailable (ERR_SANDBOX_PREREQ_UNAVAILABLE).
func (o *OSIsolator) BuildPlan(
	ctx context.Context,
	spec spi.SandboxSpec,
	cloneDir string,
	tmpDir string,
	proxySocket string,
) (*IsolationPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if o.cfg.GOOS == "darwin" {
		home := o.cfg.HostHomeDir
		if strings.TrimSpace(home) == "" {
			home, _ = os.UserHomeDir()
		}
		sbCfg := SeatbeltConfig{
			CloneDir:            cloneDir,
			TmpDir:              tmpDir,
			HomeDir:             home,
			AllowLoopback:       true,
			AllowProxySocket:    proxySocket,
			DenyExternalNetwork: spec.NetworkPolicy != spi.NetworkPolicyHost,
			MaxMemoryBytes:      spec.MemoryMaxBytes,
			MaxOpenFiles:        1024,
			MaxProcs:            uint64(max(spec.PIDsMax, 64)),
		}
		profile, err := GenerateSeatbeltProfile(sbCfg)
		if err != nil {
			return nil, err
		}
		o.cfg.Audit.Record(ctx, "isolated.os.plan_darwin", spec.SessionID, spec.LeaseID, "platform=darwin seatbelt=ready", false)
		return &IsolationPlan{
			Platform:        "darwin",
			SeatbeltProfile: profile,
		}, nil
	}

	caps := ProbeLinuxCapabilities(o.cfg.LinuxProbes)
	if !caps.Ready() {
		if o.cfg.DelegateBackend != nil {
			o.cfg.Audit.Record(ctx, "isolated.os.delegate_external", spec.SessionID, spec.LeaseID,
				fmt.Sprintf("local_missing=%s routed=delegate", strings.Join(caps.MissingPrereqs, ",")), false)
			return &IsolationPlan{
				Platform:        "linux",
				Delegated:       true,
				DelegateBackend: o.cfg.DelegateBackend,
				LinuxCaps:       &caps,
			}, nil
		}
		o.cfg.Metrics.IncQuotaRejected("prereq_unavailable")
		o.cfg.Metrics.IncSecurityBlock("os_isolator", "prereq_unavailable")
		reason := strings.Join(caps.MissingPrereqs, "; ")
		o.cfg.Audit.Record(ctx, "isolated.os.prereq_unavailable", spec.SessionID, spec.LeaseID,
			fmt.Sprintf("fail_closed missing=%s", reason), true)
		return nil, &CodedError{
			Code:    CodeSandboxPrereqUnavailable,
			Message: fmt.Sprintf("Linux isolation prerequisites unsatisfied (refusing unisolated fallback): %s", reason),
			Details: map[string]string{
				"missing_prereqs": reason,
			},
		}
	}

	limits := o.cfg.DefaultCgroupLimits
	if strings.TrimSpace(spec.CPUMax) != "" {
		limits.CPUMax = spec.CPUMax
	}
	if spec.MemoryMaxBytes > 0 {
		limits.MemoryMaxBytes = spec.MemoryMaxBytes
	}
	limits.MemorySwapMax = 0 // always hard-disable swap per FUN-114 §4
	if spec.PIDsMax > 0 {
		limits.PIDsMax = spec.PIDsMax
	}

	nsSpec := BuildLinuxNamespaceSpec(cloneDir, spec.NetworkPolicy, o.cfg.DefaultTmpfsMaxBytes, proxySocket)
	seccomp := DefaultSeccompPolicy()
	o.cfg.Audit.Record(ctx, "isolated.os.plan_linux", spec.SessionID, spec.LeaseID,
		fmt.Sprintf("platform=linux net=%s seccomp_tsync=%t cgroup_kill=%t", nsSpec.NetworkPolicy, seccomp.Flags == SeccompFilterFlagTSYNC, caps.CgroupKillSupported), false)

	return &IsolationPlan{
		Platform:     "linux",
		LinuxCaps:    &caps,
		LinuxNS:      &nsSpec,
		Seccomp:      &seccomp,
		CgroupLimits: &limits,
	}, nil
}

// CgroupManager exposes the configured CgroupManager.
func (o *OSIsolator) CgroupManager() *CgroupManager {
	return o.cfg.CgroupManager
}
