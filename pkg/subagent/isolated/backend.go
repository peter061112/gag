package isolated

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// WorkerExecutor is an optional execution hook for running commands inside an
// isolated sandbox (defaults to launching OS subprocesses with scrubbed zero-secret
// environment, Setpgid=true, cgroup attachment, and race-free waitid(WNOWAIT) reaping).
type WorkerExecutor func(ctx context.Context, rt *SandboxRuntime, req spi.ExecRequest, workerEnv []string) (spi.ExecResult, error)

// SandboxRuntime holds the live control-plane state for one provisioned isolated sandbox.
type SandboxRuntime struct {
	Handle       spi.SandboxHandle
	Spec         spi.SandboxSpec
	Plan         *IsolationPlan
	Workspace    *CoWWorkspace
	CgroupPath   string
	Lease        SandboxLease
	SeatbeltPath string
	Delegated    bool
}

// IsolationMode controls kernel isolation enforcement during Exec.
type IsolationMode string

const (
	// IsolationAuto applies kernel namespace/seatbelt isolation when supported by the host kernel.
	IsolationAuto IsolationMode = "auto"
	// IsolationStrict fails closed if real kernel namespace/seatbelt or cgroup enforcement fails.
	IsolationStrict IsolationMode = "strict"
)

// IsolatedBackendConfig wires all FUN-114 subsystems into a spi.SandboxBackend implementation.
type IsolatedBackendConfig struct {
	CoW                          *CoWManager
	Isolator                     *OSIsolator
	LeaseDir                     string
	ProcReader                   ProcReader
	Cleaner                      *ProcessCleaner
	Redactor                     *redactor.Redactor
	Metrics                      *Metrics
	Audit                        *AuditLogger
	Tracer                       telemetry.Tracer
	Executor                     WorkerExecutor // optional override for fast hermetic tests
	HostEnv                      func() []string
	ParentPID                    int
	IsolationMode                IsolationMode
	RequireStrictKernelIsolation bool
	RequireCgroup                bool
	ProbeLinuxUserNS             func() error // optional override for hermetic tests
}

// IsolatedBackend implements spi.SandboxBackend combining:
//   - 5-level CoW workspace engine (DTFS primary -> reflink/apfs -> overlayfs -> worktree -> copy)
//   - Linux unprivileged namespace/seccomp/cgroup v2 + fail-closed Pod delegation + macOS Seatbelt
//   - Zero-credential worker env + AF_UNIX UDS RPC broker with W3C _trace propagation
//   - Crash-recovery 0600 leases & orphan reaper + Prometheus metrics & sanitized audit logging.
type IsolatedBackend struct {
	cfg        IsolatedBackendConfig
	leaseStore *LeaseStore
	reaper     *LeaseReaper

	mu       sync.RWMutex
	active   map[string]*SandboxRuntime
	leaseSeq atomic.Uint64
}

var _ spi.SandboxBackend = (*IsolatedBackend)(nil)

// NewIsolatedBackend constructs an IsolatedBackend with safe defaults.
func NewIsolatedBackend(cfg IsolatedBackendConfig) *IsolatedBackend {
	if cfg.Redactor == nil {
		cfg.Redactor = redactor.New()
	}
	if cfg.ProcReader == nil {
		cfg.ProcReader = OSProcReader{}
	}
	if cfg.Cleaner == nil {
		cfg.Cleaner = NewProcessCleaner(cfg.ProcReader)
	}
	if cfg.HostEnv == nil {
		cfg.HostEnv = os.Environ
	}
	if cfg.ParentPID <= 0 {
		cfg.ParentPID = os.Getpid()
	}
	if cfg.Tracer == nil {
		cfg.Tracer = telemetry.NoopTracer()
	}
	if cfg.Isolator == nil {
		cfg.Isolator = NewOSIsolator(OSIsolatorConfig{
			Metrics: cfg.Metrics,
			Audit:   cfg.Audit,
		})
	}
	if cfg.CoW == nil {
		cfg.CoW = NewCoWManager(CoWManagerConfig{
			Metrics: cfg.Metrics,
			Audit:   cfg.Audit,
		})
	}
	if strings.TrimSpace(cfg.LeaseDir) == "" {
		cfg.LeaseDir = filepath.Join(os.TempDir(), "gag-isolated-leases")
	}

	var dtfsClient DTFSClient
	if cfg.CoW.cfg.DTFS != nil {
		dtfsClient = cfg.CoW.cfg.DTFS.cfg.Client
	}
	reaper := NewLeaseReaper(LeaseReaperConfig{
		LeaseDir:      cfg.LeaseDir,
		ProcReader:    cfg.ProcReader,
		Cleaner:       cfg.Cleaner,
		CgroupManager: cfg.Isolator.CgroupManager(),
		DTFSClient:    dtfsClient,
		CoWManager:    cfg.CoW,
		Metrics:       cfg.Metrics,
		Audit:         cfg.Audit,
	})

	return &IsolatedBackend{
		cfg:        cfg,
		leaseStore: NewLeaseStore(cfg.LeaseDir),
		reaper:     reaper,
		active:     make(map[string]*SandboxRuntime),
	}
}

// Probe implements spi.SandboxBackend.
func (b *IsolatedBackend) Probe(ctx context.Context) (spi.ProbeResult, error) {
	return b.cfg.Isolator.Probe(ctx), nil
}

// Provision implements spi.SandboxBackend.
func (b *IsolatedBackend) Provision(ctx context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return spi.SandboxHandle{}, err
	}

	ctx, span := b.cfg.Tracer.Start(ctx, "isolated.provision",
		telemetry.StringAttr("isolation_backend", spec.IsolationBackend))
	defer span.End()

	leaseID := strings.TrimSpace(spec.LeaseID)
	if leaseID == "" {
		leaseID = fmt.Sprintf("iso-%d-%d", b.cfg.ParentPID, b.leaseSeq.Add(1))
		spec.LeaseID = leaseID
	} else if err := validateLeaseID(leaseID); err != nil {
		span.RecordError(err)
		return spi.SandboxHandle{}, err
	}

	reqBackend, err := ParseBackend(spec.IsolationBackend)
	if err != nil {
		span.RecordError(err)
		return spi.SandboxHandle{}, err
	}

	// Step 1: Verify OS isolation prerequisites BEFORE allocating workspace (fail-closed or delegate!).
	plan, err := b.cfg.Isolator.BuildPlan(ctx, spec, "/workspace", "/tmp", "")
	if err != nil {
		span.RecordError(err)
		return spi.SandboxHandle{}, err
	}
	if plan.Delegated && plan.DelegateBackend != nil {
		handle, derr := plan.DelegateBackend.Provision(ctx, spec)
		if derr != nil {
			span.RecordError(derr)
			return spi.SandboxHandle{}, derr
		}
		rt := &SandboxRuntime{
			Handle:    handle,
			Spec:      spec,
			Plan:      plan,
			Delegated: true,
		}
		b.mu.Lock()
		b.active[handle.LeaseID] = rt
		b.mu.Unlock()
		b.cfg.Metrics.IncActive()
		return handle, nil
	}

	// Step 2: Provision CoW workspace via 5-level fallback matrix.
	ws, err := b.cfg.CoW.Prepare(ctx, spec.SessionID, leaseID, spec.WorkspaceDir, reqBackend)
	if err != nil {
		span.RecordError(err)
		return spi.SandboxHandle{}, err
	}

	// Step 3: Re-build platform plan with actual clone & tmpfs paths.
	plan, err = b.cfg.Isolator.BuildPlan(ctx, spec, ws.ClonePath, ws.Volatile.TmpDir, "")
	if err != nil {
		_, _ = b.cfg.CoW.Teardown(ctx, ws)
		span.RecordError(err)
		return spi.SandboxHandle{}, err
	}

	// Step 4: Provision cgroup v2 (Linux) or Seatbelt profile (macOS).
	var cgPath string
	var sbPath string
	if plan.Platform == "linux" && plan.CgroupLimits != nil && b.cfg.Isolator.CgroupManager() != nil {
		cgPath, err = b.cfg.Isolator.CgroupManager().Create(leaseID, *plan.CgroupLimits)
		if err != nil {
			_, _ = b.cfg.CoW.Teardown(ctx, ws)
			span.RecordError(err)
			return spi.SandboxHandle{}, err
		}
	}
	if plan.Platform == "darwin" && plan.SeatbeltProfile != "" {
		sbPath = filepath.Join(ws.Volatile.Root, "sandbox.sb")
		if err := os.WriteFile(sbPath, []byte(plan.SeatbeltProfile), 0o600); err != nil {
			_, _ = b.cfg.CoW.Teardown(ctx, ws)
			span.RecordError(err)
			return spi.SandboxHandle{}, err
		}
	}

	// Step 5: Persist 0600 crash-recovery lease BEFORE launching any worker process.
	var parentStart uint64
	if pidStat, serr := b.cfg.ProcReader.ReadProcStat(b.cfg.ParentPID); serr == nil {
		parentStart = pidStat.StartTimeTicks
	}
	lease := SandboxLease{
		SandboxID:       "sbx-" + leaseID,
		LeaseID:         leaseID,
		SessionID:       spec.SessionID,
		Backend:         ws.Backend,
		ParentDir:       ws.ParentDir,
		MountPoint:      ws.MountPoint,
		ClonePath:       ws.ClonePath,
		TrashPath:       ws.TrashPath,
		SnapshotID:      ws.SnapshotID,
		CgroupPath:      cgPath,
		TmpfsPath:       ws.Volatile.Root,
		ParentPID:       b.cfg.ParentPID,
		ParentStartTime: parentStart,
		CreatedAt:       time.Now().UTC(),
	}
	if _, err := b.leaseStore.Write(lease); err != nil {
		if cgPath != "" {
			_, _ = b.cfg.Isolator.CgroupManager().Destroy(cgPath)
		}
		_, _ = b.cfg.CoW.Teardown(ctx, ws)
		span.RecordError(err)
		return spi.SandboxHandle{}, err
	}

	meta := map[string]string{
		"cow_backend": string(ws.Backend),
		"platform":    plan.Platform,
		"tmpfs_root":  ws.Volatile.Root,
	}
	if ws.SnapshotID != "" {
		meta["dtfs_snapshot_id"] = ws.SnapshotID
	}
	if ws.Warning != "" {
		meta["warning"] = ws.Warning
	}
	if cgPath != "" {
		meta["cgroup_path"] = cgPath
	}

	handle := spi.SandboxHandle{
		LeaseID:       leaseID,
		Backend:       string(ws.Backend),
		WorkspacePath: ws.ClonePath,
		CreatedAt:     lease.CreatedAt,
		Metadata:      meta,
	}

	rt := &SandboxRuntime{
		Handle:       handle,
		Spec:         spec,
		Plan:         plan,
		Workspace:    ws,
		CgroupPath:   cgPath,
		Lease:        lease,
		SeatbeltPath: sbPath,
	}
	b.mu.Lock()
	b.active[leaseID] = rt
	b.mu.Unlock()

	b.cfg.Metrics.IncActive()
	span.SetAttr(telemetry.StringAttr("backend", string(ws.Backend)))
	return handle, nil
}

// Runtime returns the live SandboxRuntime for leaseID if active.
func (b *IsolatedBackend) Runtime(leaseID string) (*SandboxRuntime, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	rt, ok := b.active[leaseID]
	return rt, ok
}

// Exec implements spi.SandboxBackend with strict zero-credential env scrubbing
// and race-free process cleanup.
func (b *IsolatedBackend) Exec(ctx context.Context, handle spi.SandboxHandle, req spi.ExecRequest) (spi.ExecResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	b.mu.RLock()
	rt, ok := b.active[handle.LeaseID]
	b.mu.RUnlock()
	if !ok {
		return spi.ExecResult{}, spi.ErrNotFound
	}
	if rt.Delegated {
		return rt.Plan.DelegateBackend.Exec(ctx, rt.Handle, req)
	}
	if len(req.Command) == 0 {
		return spi.ExecResult{}, fmt.Errorf("%w: empty exec command", spi.ErrInvalidArgument)
	}

	// Enforce WorkDir containment inside rt.Workspace.ClonePath via filepath.EvalSymlinks (fail closed).
	workDir, err := resolveContainedWorkDir(rt.Workspace.ClonePath, req.WorkDir)
	if err != nil {
		b.cfg.Metrics.IncSecurityBlock("os_isolator", "workdir_escape")
		b.cfg.Audit.Record(ctx, "isolated.exec.workdir_escape", rt.Spec.SessionID, rt.Lease.LeaseID, err.Error(), true)
		return spi.ExecResult{}, err
	}
	req.WorkDir = workDir

	// Build strictly zero-credential worker environment (zero host secrets, zero TRACEPARENT).
	workerEnv, err := BuildWorkerEnv(b.cfg.HostEnv(), req.EnvAllowlist, rt.Workspace.Volatile.Root, b.cfg.Redactor)
	if err != nil {
		return spi.ExecResult{}, err
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	if b.cfg.Executor != nil {
		return b.cfg.Executor(runCtx, rt, req, workerEnv)
	}

	strict := b.cfg.IsolationMode == IsolationStrict || b.cfg.RequireStrictKernelIsolation
	if b.cfg.RequireCgroup && runtime.GOOS == "linux" && (rt.CgroupPath == "" || b.cfg.Isolator.CgroupManager() == nil) {
		b.cfg.Metrics.IncSecurityBlock("os_isolator", "cgroup_unavailable")
		return spi.ExecResult{}, &CodedError{
			Code:    CodeSandboxPrereqUnavailable,
			Message: "cgroup v2 enforcement required but cgroup path or manager is unavailable",
		}
	}

	start := time.Now()
	var cmd *exec.Cmd
	switch {
	case strings.TrimSpace(rt.SeatbeltPath) != "":
		cmd, err = BuildIsolatedCommand(rt, req, workerEnv, strict)
		if err != nil {
			return spi.ExecResult{}, err
		}
	case runtime.GOOS == "linux":
		userNSErr := b.probeUserNS()
		if userNSErr == nil {
			cmd, err = BuildIsolatedCommand(rt, req, workerEnv, strict)
			if err != nil {
				return spi.ExecResult{}, err
			}
		} else if strict {
			b.cfg.Metrics.IncSecurityBlock("os_isolator", "userns_unavailable")
			b.cfg.Audit.Record(runCtx, "isolated.exec.strict_userns_denied", rt.Spec.SessionID, rt.Lease.LeaseID, userNSErr.Error(), true)
			return spi.ExecResult{}, &CodedError{
				Code:    CodeSandboxPrereqUnavailable,
				Message: "strict Linux kernel namespace isolation unavailable (refusing unisolated fallback)",
				Cause:   userNSErr,
			}
		} else {
			cmd = exec.Command(req.Command[0], req.Command[1:]...)
			cmd.Dir = workDir
			cmd.Env = workerEnv
			setProcessGroup(cmd)
		}
	default:
		cmd, err = BuildIsolatedCommand(rt, req, workerEnv, strict)
		if err != nil {
			return spi.ExecResult{}, err
		}
	}
	if len(req.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(req.Stdin)
	}
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return spi.ExecResult{}, fmt.Errorf("start isolated worker: %w", err)
	}

	pid := cmd.Process.Pid
	var childID ProcIdentity
	if st, serr := b.cfg.ProcReader.ReadProcStat(pid); serr == nil {
		childID = st
	} else {
		childID = ProcIdentity{PID: pid, PGID: pid}
	}

	// Attach child PID to cgroup & update lease atomically; fail closed if cgroup enforcement is required.
	if rt.CgroupPath != "" && b.cfg.Isolator.CgroupManager() != nil {
		if aerr := b.cfg.Isolator.CgroupManager().AttachPID(rt.CgroupPath, pid); aerr != nil {
			if b.cfg.RequireCgroup || strict {
				_, _ = b.cfg.Cleaner.TerminateVerifiedGroup(childID, rt.Lease.ParentStartTime)
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				b.cfg.Metrics.IncSecurityBlock("os_isolator", "cgroup_attach_failed")
				b.cfg.Audit.Record(runCtx, "isolated.cgroup.attach_failed", rt.Spec.SessionID, rt.Lease.LeaseID, aerr.Error(), true)
				return spi.ExecResult{}, &CodedError{
					Code:    CodeSandboxPrereqUnavailable,
					Message: "cgroup v2 PID attachment failed under strict enforcement",
					Cause:   aerr,
				}
			}
		}
	}
	rt.Lease.PID = childID.PID
	rt.Lease.PPID = childID.PPID
	rt.Lease.PGID = childID.PGID
	rt.Lease.StartTime = childID.StartTimeTicks
	_, _ = b.leaseStore.Write(rt.Lease)

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	var waitErr error
	cancelled := false
	select {
	case waitErr = <-waitDone:
	case <-runCtx.Done():
		cancelled = true
		// Cancel cleanly using cgroup.kill or race-free verified PGID cleanup (zero pkill).
		if rt.CgroupPath != "" && b.cfg.Isolator.CgroupManager() != nil {
			_, _ = b.cfg.Isolator.CgroupManager().Kill(rt.CgroupPath)
		}
		_, _ = b.cfg.Cleaner.TerminateVerifiedGroup(childID, rt.Lease.ParentStartTime)
		waitErr = <-waitDone
	}

	// Ensure any lingering process-group members are cleaned after exit.
	if childID.PGID > 0 {
		_, _ = b.cfg.Cleaner.TerminateVerifiedGroup(childID, rt.Lease.ParentStartTime)
	}

	if cancelled || runCtx.Err() != nil {
		return spi.ExecResult{
			ExitCode:   -1,
			Stdout:     stdoutBuf.Bytes(),
			Stderr:     stderrBuf.Bytes(),
			DurationMS: time.Since(start).Milliseconds(),
		}, runCtx.Err()
	}

	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return spi.ExecResult{}, waitErr
		}
	}

	return spi.ExecResult{
		ExitCode:   exitCode,
		Stdout:     stdoutBuf.Bytes(),
		Stderr:     stderrBuf.Bytes(),
		DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

// BuildIsolatedCommand validates req.WorkDir containment inside rt.Workspace.ClonePath
// via filepath.EvalSymlinks and builds an OS-isolated *exec.Cmd:
//   - On macOS (or whenever rt.SeatbeltPath is set): wraps with BuildSeatbeltCommand.
//   - On Linux: configures SysProcAttr namespace Cloneflags (CLONE_NEWUSER|CLONE_NEWUTS|
//     CLONE_NEWIPC|CLONE_NEWNS and CLONE_NEWNET unless NetworkPolicyHost) plus unprivileged
//     UID/GID mappings and Setpgid=true.
func BuildIsolatedCommand(rt *SandboxRuntime, req spi.ExecRequest, workerEnv []string, strict bool) (*exec.Cmd, error) {
	if len(req.Command) == 0 {
		return nil, fmt.Errorf("%w: empty exec command", spi.ErrInvalidArgument)
	}
	if rt == nil || rt.Workspace == nil {
		return nil, fmt.Errorf("%w: sandbox runtime workspace is nil", spi.ErrInvalidArgument)
	}
	workDir, err := resolveContainedWorkDir(rt.Workspace.ClonePath, req.WorkDir)
	if err != nil {
		return nil, err
	}
	return buildPlatformIsolatedCommand(rt, req.Command, workerEnv, workDir, strict)
}

func (b *IsolatedBackend) probeUserNS() error {
	if b.cfg.ProbeLinuxUserNS != nil {
		return b.cfg.ProbeLinuxUserNS()
	}
	return probeLinuxUserNS()
}

// resolveContainedWorkDir resolves clonePath and reqWorkDir via filepath.EvalSymlinks
// and fails closed with ErrWorkDirEscape if the resolved directory escapes clonePath.
func resolveContainedWorkDir(clonePath, reqWorkDir string) (string, error) {
	if strings.TrimSpace(clonePath) == "" {
		return "", &CodedError{
			Code:    CodeWorkDirEscape,
			Message: "isolated clone path is empty",
		}
	}
	absClone, err := filepath.Abs(clonePath)
	if err != nil {
		return "", &CodedError{
			Code:    CodeWorkDirEscape,
			Message: "failed to resolve clone path",
			Cause:   err,
		}
	}
	realClone, err := filepath.EvalSymlinks(absClone)
	if err != nil {
		return "", &CodedError{
			Code:    CodeWorkDirEscape,
			Message: fmt.Sprintf("failed to evaluate clone path symlinks for %q", clonePath),
			Cause:   err,
		}
	}
	realClone = filepath.Clean(realClone)

	trimmedWorkDir := strings.TrimSpace(reqWorkDir)
	if trimmedWorkDir == "" {
		return realClone, nil
	}
	if strings.ContainsRune(trimmedWorkDir, '\x00') {
		return "", &CodedError{
			Code:    CodeWorkDirEscape,
			Message: fmt.Sprintf("WorkDir %q contains NUL byte", reqWorkDir),
		}
	}

	candidate := trimmedWorkDir
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(realClone, candidate)
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", &CodedError{
			Code:    CodeWorkDirEscape,
			Message: fmt.Sprintf("invalid WorkDir %q", reqWorkDir),
			Cause:   err,
		}
	}
	realCand, err := filepath.EvalSymlinks(absCand)
	if err != nil {
		return "", &CodedError{
			Code:    CodeWorkDirEscape,
			Message: fmt.Sprintf("WorkDir %q cannot be resolved inside workspace", reqWorkDir),
			Cause:   err,
		}
	}
	realCand = filepath.Clean(realCand)
	if !isWithinDir(realCand, realClone) {
		return "", &CodedError{
			Code:    CodeWorkDirEscape,
			Message: fmt.Sprintf("WorkDir %q resolves to %q outside isolated workspace %q", reqWorkDir, realCand, realClone),
		}
	}
	fi, err := os.Stat(realCand)
	if err != nil || !fi.IsDir() {
		return "", &CodedError{
			Code:    CodeWorkDirEscape,
			Message: fmt.Sprintf("WorkDir %q is not a directory", reqWorkDir),
			Cause:   err,
		}
	}
	return realCand, nil
}

// SyncIn implements spi.SandboxBackend by refreshing baseline snapshot metadata.
func (b *IsolatedBackend) SyncIn(ctx context.Context, handle spi.SandboxHandle, src spi.WorkspaceSource) error {
	b.mu.RLock()
	rt, ok := b.active[handle.LeaseID]
	b.mu.RUnlock()
	if !ok {
		return spi.ErrNotFound
	}
	if rt.Delegated {
		return rt.Plan.DelegateBackend.SyncIn(ctx, rt.Handle, src)
	}
	if src.RootDir != "" {
		snap, err := CaptureTreeSnapshot(src.RootDir)
		if err != nil {
			return err
		}
		rt.Workspace.BaseSnapshot = snap
		if src.BaseCommitSHA != "" {
			rt.Workspace.BaseCommitSHA = src.BaseCommitSHA
		}
	}
	return nil
}

// DiffOut implements spi.SandboxBackend, producing the 5-backend isomorphic WorkspaceDiff.
func (b *IsolatedBackend) DiffOut(ctx context.Context, handle spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	b.mu.RLock()
	rt, ok := b.active[handle.LeaseID]
	b.mu.RUnlock()
	if !ok {
		return nil, spi.ErrNotFound
	}
	if rt.Delegated {
		return rt.Plan.DelegateBackend.DiffOut(ctx, rt.Handle)
	}
	return ComputeWorkspaceDiff(rt.Workspace.BaseSnapshot, rt.Workspace.ClonePath, rt.Workspace.BaseCommitSHA)
}

// MergeBack executes discard, patch_only, or atomic merge_back for an active sandbox.
func (b *IsolatedBackend) MergeBack(ctx context.Context, handle spi.SandboxHandle, opts MergeOptions) (*MergeResult, error) {
	b.mu.RLock()
	rt, ok := b.active[handle.LeaseID]
	b.mu.RUnlock()
	if !ok {
		return nil, spi.ErrNotFound
	}
	if opts.Audit == nil {
		opts.Audit = b.cfg.Audit
	}
	return ApplyMergeStrategy(ctx, rt.Workspace, b.cfg.CoW, opts)
}

// Teardown implements spi.SandboxBackend with < 20ms foreground DTFS atomic rename teardown.
func (b *IsolatedBackend) Teardown(ctx context.Context, handle spi.SandboxHandle) error {
	if ctx == nil {
		ctx = context.Background()
	}
	b.mu.Lock()
	rt, ok := b.active[handle.LeaseID]
	if ok {
		delete(b.active, handle.LeaseID)
	}
	b.mu.Unlock()
	if !ok {
		return nil
	}

	defer b.cfg.Metrics.DecActive()

	if rt.Delegated {
		return rt.Plan.DelegateBackend.Teardown(ctx, rt.Handle)
	}

	var errs []error
	if rt.CgroupPath != "" && b.cfg.Isolator.CgroupManager() != nil {
		b.cfg.Isolator.CgroupManager().ReadEvents(rt.CgroupPath)
		if _, err := b.cfg.Isolator.CgroupManager().Destroy(rt.CgroupPath); err != nil {
			errs = append(errs, err)
		}
	}
	if rt.Workspace != nil {
		if _, err := b.cfg.CoW.Teardown(ctx, rt.Workspace); err != nil {
			errs = append(errs, err)
		}
	}
	if err := b.leaseStore.Delete(rt.Lease.LeaseID); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// ReapOrphans implements spi.SandboxBackend.
func (b *IsolatedBackend) ReapOrphans(ctx context.Context, policy spi.ReapPolicy) (spi.ReapReport, error) {
	return b.reaper.ReapOrphans(ctx, policy)
}

// IsolatedTaskRunner executes one isolated subagent workload inside a provisioned sandbox.
type IsolatedTaskRunner func(ctx context.Context, handle spi.SandboxHandle, req spi.SubagentRequest) (summary string, steps int, err error)

// EventObserver receives subagent lifecycle updates and degradation notices (e.g. degraded_backend=copy).
type EventObserver interface {
	OnSubagentUpdate(ev events.SubagentUpdatePayload)
	OnNotice(ev events.NoticePayload)
}

type isolatedDispatchEntry struct {
	handle spi.SubagentHandle
	cancel context.CancelFunc
	done   chan struct{}
	result spi.SubagentResult
}

// IsolatedDispatcher implements spi.SubagentDispatcher for isolation="isolated"
// (and compatibility alias "process"), orchestrating provisioning, task execution,
// diff extraction, optional merge/discard, teardown, and >= 16 concurrent subagents.
type IsolatedDispatcher struct {
	backend       *IsolatedBackend
	runner        IsolatedTaskRunner
	mergeStrategy MergeStrategy
	observer      EventObserver

	mu      sync.RWMutex
	seq     atomic.Uint64
	entries map[string]*isolatedDispatchEntry
}

var _ spi.SubagentDispatcher = (*IsolatedDispatcher)(nil)

// NewIsolatedDispatcher creates a spi.SubagentDispatcher backed by IsolatedBackend.
func NewIsolatedDispatcher(backend *IsolatedBackend, runner IsolatedTaskRunner, strategy MergeStrategy, observer EventObserver) *IsolatedDispatcher {
	if strategy == "" {
		strategy = MergeStrategyPatchOnly
	}
	return &IsolatedDispatcher{
		backend:       backend,
		runner:        runner,
		mergeStrategy: strategy,
		observer:      observer,
		entries:       make(map[string]*isolatedDispatchEntry),
	}
}

// Dispatch implements spi.SubagentDispatcher, validating isolation ("isolated" or alias "process").
func (d *IsolatedDispatcher) Dispatch(ctx context.Context, req spi.SubagentRequest) (*spi.SubagentHandle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	iso := spi.IsolationIsolated
	if strings.TrimSpace(string(req.Isolation)) != "" {
		parsed, err := spi.ParseSubagentIsolation(string(req.Isolation))
		if err != nil {
			return nil, err
		}
		if parsed != spi.IsolationIsolated {
			return nil, fmt.Errorf("%w: IsolatedDispatcher only handles isolation=isolated (got %q)", spi.ErrInvalidArgument, parsed)
		}
		iso = parsed
	}
	req.Isolation = iso

	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("iso-sub-%d", d.seq.Add(1))
		req.ID = id
	}

	reqCopy := req
	reqCopy.AllowedTools = slices.Clone(req.AllowedTools)
	reqCopy.WriteLeasePaths = slices.Clone(req.WriteLeasePaths)
	reqCopy.Metadata = maps.Clone(req.Metadata)

	runCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, req.Timeout)
	} else {
		runCtx, cancel = context.WithCancel(ctx)
	}

	now := time.Now().UTC()
	entry := &isolatedDispatchEntry{
		handle: spi.SubagentHandle{
			ID:               id,
			ParentAgentID:    req.ParentAgentID,
			SessionID:        req.SessionID,
			RunID:            req.RunID,
			Name:             req.Name,
			Role:             req.Role,
			Isolation:        spi.IsolationIsolated,
			IsolationBackend: req.IsolationBackend,
			Status:           spi.SubagentStatusRunning,
			StartedAt:        now,
		},
		cancel: cancel,
		done:   make(chan struct{}),
	}

	d.mu.Lock()
	if _, exists := d.entries[id]; exists {
		d.mu.Unlock()
		cancel()
		return nil, fmt.Errorf("%w: subagent %q already exists", spi.ErrConflict, id)
	}
	d.entries[id] = entry
	snap := entry.handle
	d.mu.Unlock()

	if d.observer != nil {
		d.observer.OnSubagentUpdate(events.SubagentUpdatePayload{
			SubagentID:       id,
			ParentAgentID:    req.ParentAgentID,
			Name:             req.Name,
			Role:             req.Role,
			Isolation:        string(spi.IsolationIsolated),
			IsolationBackend: req.IsolationBackend,
			Status:           string(spi.SubagentStatusRunning),
		})
	}

	go func() {
		defer close(entry.done)
		defer cancel()

		var ownerID string
		if p, ok := spi.PrincipalFromContext(runCtx); ok {
			ownerID = p.OwnerID()
		}

		res := spi.SubagentResult{
			ID:               id,
			Isolation:        spi.IsolationIsolated,
			IsolationBackend: reqCopy.IsolationBackend,
		}

		handle, perr := d.backend.Provision(runCtx, spi.SandboxSpec{
			LeaseID:          id,
			SessionID:        reqCopy.SessionID,
			OwnerID:          ownerID,
			WorkspaceDir:     reqCopy.WorkspaceDir,
			IsolationBackend: reqCopy.IsolationBackend,
			NetworkPolicy:    spi.NetworkPolicyNone,
			Timeout:          reqCopy.Timeout,
		})
		if perr != nil {
			if runCtx.Err() != nil {
				res.Status = spi.SubagentStatusCancelled
			} else {
				res.Status = spi.SubagentStatusFailed
			}
			res.Error = perr.Error()
		} else {
			res.IsolationBackend = handle.Backend
			if d.observer != nil && handle.Metadata["warning"] == "degraded_backend=copy" {
				d.observer.OnNotice(events.NoticePayload{
					Level:   "warning",
					Code:    "DEGRADED_BACKEND_COPY",
					Message: "degraded_backend=copy",
					Details: map[string]any{"subagent_id": id, "backend": "copy"},
				})
			}

			var runErr error
			if d.runner != nil {
				res.Summary, res.Steps, runErr = d.runner(runCtx, handle, reqCopy)
			} else {
				res.Summary = "completed"
				res.Steps = 1
			}

			if runErr != nil {
				if runCtx.Err() != nil {
					res.Status = spi.SubagentStatusCancelled
				} else {
					res.Status = spi.SubagentStatusFailed
				}
				res.Error = runErr.Error()
				_ = d.backend.Teardown(context.Background(), handle)
			} else {
				diff, derr := d.backend.DiffOut(context.Background(), handle)
				if derr == nil {
					res.Diff = diff
				}
				preserveClone := false
				if d.mergeStrategy == MergeStrategyMergeBack {
					if _, merr := d.backend.MergeBack(context.Background(), handle, MergeOptions{Strategy: MergeStrategyMergeBack}); merr != nil {
						res.Status = spi.SubagentStatusFailed
						res.Error = merr.Error()
						var mce *MergeConflictError
						if errors.As(merr, &mce) {
							preserveClone = true
						}
					} else {
						res.Status = spi.SubagentStatusCompleted
					}
				} else {
					res.Status = spi.SubagentStatusCompleted
				}
				if !preserveClone {
					_ = d.backend.Teardown(context.Background(), handle)
				}
			}
		}

		finished := time.Now().UTC()
		res.DurationMS = finished.Sub(now).Milliseconds()

		d.mu.Lock()
		entry.result = res
		resCopy := res
		entry.handle.Status = res.Status
		entry.handle.IsolationBackend = res.IsolationBackend
		entry.handle.Steps = res.Steps
		entry.handle.Summary = res.Summary
		entry.handle.Error = res.Error
		entry.handle.FinishedAt = finished
		entry.handle.Result = &resCopy
		d.mu.Unlock()

		if d.observer != nil {
			d.observer.OnSubagentUpdate(events.SubagentUpdatePayload{
				SubagentID:       id,
				ParentAgentID:    reqCopy.ParentAgentID,
				Name:             reqCopy.Name,
				Role:             reqCopy.Role,
				Isolation:        string(spi.IsolationIsolated),
				IsolationBackend: res.IsolationBackend,
				Status:           string(res.Status),
				StepCount:        res.Steps,
				DurationMS:       res.DurationMS,
				Summary:          res.Summary,
				Error:            res.Error,
			})
		}
	}()

	return &snap, nil
}

// Status implements spi.SubagentDispatcher.
func (d *IsolatedDispatcher) Status(ctx context.Context, id string) (spi.SubagentHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return spi.SubagentHandle{}, ctx.Err()
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	e, ok := d.entries[id]
	if !ok {
		return spi.SubagentHandle{}, spi.ErrNotFound
	}
	cp := e.handle
	if e.handle.Result != nil {
		r := *e.handle.Result
		cp.Result = &r
	}
	return cp, nil
}

// List implements spi.SubagentDispatcher.
func (d *IsolatedDispatcher) List(ctx context.Context, sessionID string) ([]spi.SubagentHandle, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]spi.SubagentHandle, 0, len(d.entries))
	for _, e := range d.entries {
		if sessionID == "" || e.handle.SessionID == sessionID {
			cp := e.handle
			if e.handle.Result != nil {
				r := *e.handle.Result
				cp.Result = &r
			}
			out = append(out, cp)
		}
	}
	slices.SortFunc(out, func(a, b spi.SubagentHandle) int {
		if a.StartedAt.Before(b.StartedAt) {
			return -1
		}
		if a.StartedAt.After(b.StartedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// Wait implements spi.SubagentDispatcher.
func (d *IsolatedDispatcher) Wait(ctx context.Context, id string) (spi.SubagentResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	d.mu.RLock()
	e, ok := d.entries[id]
	d.mu.RUnlock()
	if !ok {
		return spi.SubagentResult{}, spi.ErrNotFound
	}
	select {
	case <-e.done:
		d.mu.RLock()
		res := e.result
		d.mu.RUnlock()
		return res, nil
	case <-ctx.Done():
		return spi.SubagentResult{}, ctx.Err()
	}
}

// Cancel implements spi.SubagentDispatcher.
func (d *IsolatedDispatcher) Cancel(ctx context.Context, id string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	d.mu.RLock()
	e, ok := d.entries[id]
	d.mu.RUnlock()
	if !ok {
		return spi.ErrNotFound
	}
	e.cancel()
	return nil
}
