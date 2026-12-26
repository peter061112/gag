package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// --- Shared Test Doubles ---

type stubOSIsolator struct {
	probeRes   spi.ProbeResult
	probeErr   error
	provErr    error
	execCount  atomic.Int32
	reapIDs    []string
	teardowns  atomic.Int32
	diffResult *spi.WorkspaceDiff
}

func (s *stubOSIsolator) Probe(_ context.Context) (spi.ProbeResult, error) {
	return s.probeRes, s.probeErr
}

func (s *stubOSIsolator) Provision(_ context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error) {
	if s.provErr != nil {
		return spi.SandboxHandle{}, s.provErr
	}
	return spi.SandboxHandle{
		LeaseID:       spec.LeaseID,
		Backend:       BackendLocalOS,
		WorkspacePath: spec.WorkspaceDir,
		CreatedAt:     time.Now().UTC(),
	}, nil
}

func (s *stubOSIsolator) Exec(_ context.Context, _ spi.SandboxHandle, req spi.ExecRequest) (spi.ExecResult, error) {
	s.execCount.Add(1)
	return spi.ExecResult{ExitCode: 0, Stdout: []byte(strings.Join(req.Command, " "))}, nil
}

func (s *stubOSIsolator) SyncIn(_ context.Context, _ spi.SandboxHandle, _ spi.WorkspaceSource) error {
	return nil
}

func (s *stubOSIsolator) DiffOut(_ context.Context, _ spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	if s.diffResult != nil {
		return s.diffResult, nil
	}
	return &spi.WorkspaceDiff{BaseTreeHash: "base", HeadTreeHash: "head"}, nil
}

func (s *stubOSIsolator) Teardown(_ context.Context, _ spi.SandboxHandle) error {
	s.teardowns.Add(1)
	return nil
}

func (s *stubOSIsolator) ReapOrphans(_ context.Context, _ spi.ReapPolicy) (spi.ReapReport, error) {
	return spi.ReapReport{Backend: BackendLocalOS, ReapedIDs: slices.Clone(s.reapIDs)}, nil
}

type mockCommandRunner struct {
	mu          sync.Mutex
	calls       [][]string
	infoOut     string
	infoErr     error
	runErr      error
	execOut     string
	psOut       string
	rmErr       error
	removedList []string
}

func (r *mockCommandRunner) Run(_ context.Context, name string, args []string, _ []byte) ([]byte, []byte, int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	call := append([]string{name}, args...)
	r.calls = append(r.calls, call)
	if len(args) == 0 {
		return nil, nil, 0, nil
	}
	switch args[0] {
	case "info":
		if r.infoErr != nil {
			return nil, []byte(r.infoErr.Error()), 1, r.infoErr
		}
		return []byte(r.infoOut), nil, 0, nil
	case "run":
		if r.runErr != nil {
			return nil, []byte(r.runErr.Error()), 1, r.runErr
		}
		return []byte("cid-mock-123\n"), nil, 0, nil
	case "exec":
		return []byte(r.execOut), nil, 0, nil
	case "ps":
		return []byte(r.psOut), nil, 0, nil
	case "rm":
		if r.rmErr != nil {
			return nil, []byte(r.rmErr.Error()), 1, r.rmErr
		}
		if len(args) >= 3 {
			r.removedList = append(r.removedList, args[2])
		}
		return nil, nil, 0, nil
	default:
		return nil, nil, 0, nil
	}
}

func (r *mockCommandRunner) lastRunArgs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.calls) - 1; i >= 0; i-- {
		if len(r.calls[i]) > 1 && r.calls[i][1] == "run" {
			return slices.Clone(r.calls[i][1:])
		}
	}
	return nil
}

type mockWarmPoolClaimer struct {
	mu           sync.Mutex
	probeRes     spi.ProbeResult
	probeErr     error
	lastPodSpec  PodSpec
	claims       map[string]WarmPoolClaim
	orphanClaims []string
	released     []string
}

func newMockWarmPoolClaimer(avail bool) *mockWarmPoolClaimer {
	return &mockWarmPoolClaimer{
		probeRes: spi.ProbeResult{Backend: BackendK8sSandbox, Available: avail},
		claims:   make(map[string]WarmPoolClaim),
	}
}

func (m *mockWarmPoolClaimer) Probe(_ context.Context) (spi.ProbeResult, error) {
	return m.probeRes, m.probeErr
}

func (m *mockWarmPoolClaimer) Claim(_ context.Context, pod PodSpec, spec spi.SandboxSpec) (WarmPoolClaim, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastPodSpec = pod
	c := WarmPoolClaim{
		ClaimID:       "claim-" + spec.LeaseID,
		PodName:       pod.Name,
		Namespace:     pod.Namespace,
		WorkspacePath: spec.WorkspaceDir,
		CreatedAt:     time.Now().UTC(),
		Metadata:      map[string]string{"pool": "generic"},
	}
	m.claims[c.ClaimID] = c
	return c, nil
}

func (m *mockWarmPoolClaimer) Exec(_ context.Context, claim WarmPoolClaim, req spi.ExecRequest) (spi.ExecResult, error) {
	return spi.ExecResult{ExitCode: 0, Stdout: []byte("k8s:" + claim.PodName + ":" + strings.Join(req.Command, " "))}, nil
}

func (m *mockWarmPoolClaimer) SyncIn(_ context.Context, _ WarmPoolClaim, _ spi.WorkspaceSource) error {
	return nil
}

func (m *mockWarmPoolClaimer) DiffOut(_ context.Context, _ WarmPoolClaim) (*spi.WorkspaceDiff, error) {
	return &spi.WorkspaceDiff{BaseTreeHash: "k8s-base", HeadTreeHash: "k8s-head", Added: []string{"k8s.txt"}}, nil
}

func (m *mockWarmPoolClaimer) Release(_ context.Context, claim WarmPoolClaim) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.claims, claim.ClaimID)
	m.released = append(m.released, claim.ClaimID)
	return nil
}

func (m *mockWarmPoolClaimer) Reap(_ context.Context, policy spi.ReapPolicy) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	reaped := slices.Clone(m.orphanClaims)
	if !policy.DryRun {
		m.orphanClaims = nil
	}
	return reaped, nil
}

type mockRemoteClient struct {
	mu        sync.Mutex
	avail     bool
	probeErr  error
	orphans   []string
	diff      *spi.WorkspaceDiff
	lastTrace string
}

func (r *mockRemoteClient) Probe(_ context.Context) (spi.ProbeResult, error) {
	return spi.ProbeResult{Backend: BackendRemote, Available: r.avail, Capabilities: map[string]bool{"remote_worker": true}}, r.probeErr
}

func (r *mockRemoteClient) Provision(_ context.Context, spec spi.SandboxSpec) (spi.SandboxHandle, error) {
	return spi.SandboxHandle{LeaseID: spec.LeaseID, Backend: BackendRemote, WorkspacePath: "/remote/" + spec.LeaseID}, nil
}

func (r *mockRemoteClient) Exec(_ context.Context, _ spi.SandboxHandle, req spi.ExecRequest) (spi.ExecResult, error) {
	r.mu.Lock()
	r.lastTrace = req.TraceParent
	r.mu.Unlock()
	return spi.ExecResult{ExitCode: 0, Stdout: []byte("remote-ok")}, nil
}

func (r *mockRemoteClient) SyncIn(_ context.Context, _ spi.SandboxHandle, _ spi.WorkspaceSource) error {
	return nil
}

func (r *mockRemoteClient) DiffOut(_ context.Context, _ spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	if r.diff != nil {
		return r.diff, nil
	}
	return &spi.WorkspaceDiff{BaseTreeHash: "rem-base", HeadTreeHash: "rem-head", Modified: []string{"remote.go"}}, nil
}

func (r *mockRemoteClient) Teardown(_ context.Context, _ spi.SandboxHandle) error { return nil }

func (r *mockRemoteClient) ReapOrphans(_ context.Context, policy spi.ReapPolicy) (spi.ReapReport, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := slices.Clone(r.orphans)
	if !policy.DryRun {
		r.orphans = nil
	}
	return spi.ReapReport{Backend: BackendRemote, ReapedIDs: ids}, nil
}

type mapResolver struct {
	mu    sync.RWMutex
	hosts map[string][]netip.Addr
}

func (r *mapResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	addrs, ok := r.hosts[strings.ToLower(host)]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return slices.Clone(addrs), nil
}

type recordedEvent struct {
	typ     events.EventType
	payload any
}

type eventCollector struct {
	mu     sync.Mutex
	events []recordedEvent
}

func (c *eventCollector) Emit(_ context.Context, typ events.EventType, payload any) {
	c.mu.Lock()
	c.events = append(c.events, recordedEvent{typ: typ, payload: payload})
	c.mu.Unlock()
}

func (c *eventCollector) All() []recordedEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.events)
}

// =============================================================================
// TC-GAG-SBOX-001 (G-01): Pluggable SandboxBackend SPI, Auto Fallback, Hardened
// Container & Neutral K8s PodSpec, External Plugin Registration & Remote DiffOut
// =============================================================================
func TestSandboxBackendSPIAutoFallbackAndPlugin(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	srcWork := filepath.Join(tmpDir, "parent-ws")
	if err := os.MkdirAll(srcWork, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcWork, "hello.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Simulate unprivileged K8s Pod: local-os Probe returns EPERM -> cleanly caught without crash.
	localIso := &stubOSIsolator{probeErr: syscall.EPERM}
	localBE := NewLocalOSBackend(localIso)
	localProbe, err := localBE.Probe(ctx)
	if err != nil {
		t.Fatalf("local-os Probe returned unexpected error: %v", err)
	}
	if localProbe.Available || localProbe.Reason != "userns_or_cgroup_eperm" {
		t.Fatalf("expected userns_or_cgroup_eperm, got %+v", localProbe)
	}

	// 2. Rootless OCI container backend passes Probe.
	runner := &mockCommandRunner{
		infoOut: `{"host":{"security":{"rootless":true}}}`,
		execOut: "container-exec-ok",
	}
	stateDir := filepath.Join(tmpDir, "state")
	containerBE := NewContainerBackend(ContainerConfig{
		Runtime:         "podman",
		Image:           "alpine:3.20",
		User:            "65532:65532",
		StateDir:        stateDir,
		RequireRootless: true,
		HostHomeDir:     "/home/testuser",
		Runner:          runner,
		LookPath:        func(name string) (string, error) { return "/usr/bin/" + name, nil },
	})

	claimer := newMockWarmPoolClaimer(true)
	k8sBE := NewK8sSandboxBackend(K8sSandboxConfig{
		Namespace: "sandboxes",
		Image:     "alpine:3.20",
		Claimer:   claimer,
	})

	remoteClient := &mockRemoteClient{avail: true}
	remoteBE := NewRemoteBackend(remoteClient)

	reg := NewRegistry()
	if err := reg.RegisterBackend(BackendLocalOS, func() (spi.SandboxBackend, error) { return localBE, nil }); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterBackend(BackendContainer, func() (spi.SandboxBackend, error) { return containerBE, nil }); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterBackend(BackendK8sSandbox, func() (spi.SandboxBackend, error) { return k8sBE, nil }); err != nil {
		t.Fatal(err)
	}
	if err := reg.RegisterBackend(BackendRemote, func() (spi.SandboxBackend, error) { return remoteBE, nil }); err != nil {
		t.Fatal(err)
	}
	// Duplicate registration must fail.
	if err := reg.RegisterBackend(BackendContainer, func() (spi.SandboxBackend, error) { return containerBE, nil }); !errors.Is(err, ErrBackendAlreadyRegistered) {
		t.Fatalf("expected ErrBackendAlreadyRegistered, got %v", err)
	}

	// AutoSelect should skip local-os (EPERM) and choose container.
	tReg := telemetry.NewRegistry()
	metrics, err := NewMetrics(tReg)
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(reg, Config{Backend: BackendAuto, StateDir: stateDir}, WithMetrics(metrics))

	handle, err := mgr.Provision(ctx, spi.SandboxSpec{
		LeaseID:        "lease-c1",
		SessionID:      "sess-1",
		OwnerID:        "user-1",
		WorkspaceDir:   srcWork,
		NetworkPolicy:  spi.NetworkPolicyNone,
		CPUMax:         "2.0",
		MemoryMaxBytes: 256 * 1024 * 1024,
		PIDsMax:        128,
	})
	if err != nil {
		t.Fatalf("Provision failed: %v", err)
	}
	if handle.Backend != BackendContainer {
		t.Fatalf("expected auto fallback to container, got %q", handle.Backend)
	}

	// Verify hardened OCI container args.
	runArgs := runner.lastRunArgs()
	joined := strings.Join(runArgs, " ")
	for _, must := range []string{
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--user 65532:65532",
		"--cpus 2.0",
		"--memory 268435456",
		"--memory-swap 268435456",
		"--pids-limit 128",
		"--tmpfs /tmp:rw,noexec,nosuid,size=64m",
		"--tmpfs /home/agent:rw,nosuid,size=64m",
		"--network=none",
	} {
		if !strings.Contains(joined, must) {
			t.Fatalf("missing required hardened OCI flag %q in args: %s", must, joined)
		}
	}
	for _, forbidden := range []string{"docker.sock", "podman.sock", "/home/testuser", ".ssh"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("forbidden mount token %q found in OCI args: %s", forbidden, joined)
		}
	}

	// Verify forbidden container mounts & root user rejected fail-closed.
	if err := ValidateContainerUser("root"); !errors.Is(err, ErrInsecureContainerConfig) {
		t.Fatalf("expected root user rejection, got %v", err)
	}
	if err := ValidateContainerUser("1000:0"); !errors.Is(err, ErrInsecureContainerConfig) {
		t.Fatalf("expected root group rejection, got %v", err)
	}
	for _, badMount := range []string{"/home/testuser", "/home/testuser/.ssh", "/var/run/docker.sock", "/run/podman/podman.sock", "/"} {
		if err := ValidateContainerMount(badMount, "/home/testuser"); !errors.Is(err, ErrForbiddenMount) {
			t.Fatalf("expected ErrForbiddenMount for %q, got %v", badMount, err)
		}
	}

	// Full SPI lifecycle on container: SyncIn -> modify sandbox work file -> Exec -> DiffOut -> Teardown.
	if err := mgr.SyncIn(ctx, handle, spi.WorkspaceSource{RootDir: srcWork}); err != nil {
		t.Fatalf("SyncIn failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(handle.WorkspacePath, "hello.txt"), []byte("hello container\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	execRes, err := mgr.Exec(ctx, handle, spi.ExecRequest{
		Command:      []string{"echo", "ok"},
		EnvAllowlist: map[string]string{"FOO": "bar"},
	})
	if err != nil || execRes.ExitCode != 0 || string(execRes.Stdout) != "container-exec-ok" {
		t.Fatalf("Exec failed: res=%+v err=%v", execRes, err)
	}
	diff, err := mgr.DiffOut(ctx, handle)
	if err != nil || len(diff.Modified) != 1 || diff.Modified[0] != "hello.txt" {
		t.Fatalf("DiffOut unexpected: diff=%+v err=%v", diff, err)
	}
	if err := mgr.Teardown(ctx, handle); err != nil {
		t.Fatalf("Teardown failed: %v", err)
	}

	// 3. Verify vendor-neutral k8s-sandbox PodSpec hardening + lifecycle.
	k8sHandle, err := mgr.Provision(ctx, spi.SandboxSpec{
		LeaseID:          "lease-k1",
		SessionID:        "sess-1",
		OwnerID:          "user-1",
		WorkspaceDir:     srcWork,
		IsolationBackend: BackendK8sSandbox,
		NetworkPolicy:    spi.NetworkPolicyNone,
	})
	if err != nil {
		t.Fatalf("k8s-sandbox Provision failed: %v", err)
	}
	pod := claimer.lastPodSpec
	if pod.AutomountServiceAccountToken {
		t.Fatal("expected automountServiceAccountToken=false")
	}
	if !pod.SecurityContext.RunAsNonRoot || !pod.ContainerSecurityContext.RunAsNonRoot {
		t.Fatal("expected runAsNonRoot=true")
	}
	if !pod.ContainerSecurityContext.ReadOnlyRootFilesystem {
		t.Fatal("expected readOnlyRootFilesystem=true")
	}
	if pod.ContainerSecurityContext.AllowPrivilegeEscalation {
		t.Fatal("expected allowPrivilegeEscalation=false")
	}
	if pod.SecurityContext.SeccompProfileType != "RuntimeDefault" || pod.ContainerSecurityContext.SeccompProfileType != "RuntimeDefault" {
		t.Fatalf("expected RuntimeDefault seccomp, got %+v / %+v", pod.SecurityContext, pod.ContainerSecurityContext)
	}
	// ValidateHardenedPodSpec catches weakened specs.
	weakPod := pod
	weakPod.AutomountServiceAccountToken = true
	if err := ValidateHardenedPodSpec(weakPod); !errors.Is(err, ErrInsecurePodSpec) {
		t.Fatalf("expected ErrInsecurePodSpec, got %v", err)
	}
	if _, err := mgr.Exec(ctx, k8sHandle, spi.ExecRequest{Command: []string{"true"}}); err != nil {
		t.Fatalf("k8s Exec failed: %v", err)
	}
	if err := mgr.SyncIn(ctx, k8sHandle, spi.WorkspaceSource{RootDir: srcWork}); err != nil {
		t.Fatalf("k8s SyncIn failed: %v", err)
	}
	if kDiff, err := mgr.DiffOut(ctx, k8sHandle); err != nil || len(kDiff.Added) != 1 {
		t.Fatalf("k8s DiffOut failed: %+v err=%v", kDiff, err)
	}
	if err := mgr.Teardown(ctx, k8sHandle); err != nil {
		t.Fatalf("k8s Teardown failed: %v", err)
	}

	// 4. Verify external plugin injection via RegisterBackend (both instance & package-level).
	pluginBE := NewLocalOSBackend(&stubOSIsolator{
		probeRes: spi.ProbeResult{Available: true, Capabilities: map[string]bool{"custom_plugin": true}},
	})
	if err := reg.RegisterBackend("external-plugin", func() (spi.SandboxBackend, error) { return pluginBE, nil }); err != nil {
		t.Fatalf("RegisterBackend external-plugin failed: %v", err)
	}
	pHandle, err := mgr.Provision(ctx, spi.SandboxSpec{
		LeaseID:          "lease-p1",
		SessionID:        "sess-1",
		OwnerID:          "user-1",
		WorkspaceDir:     srcWork,
		IsolationBackend: "external-plugin",
		NetworkPolicy:    spi.NetworkPolicyNone,
	})
	if err != nil || pHandle.Backend != "external-plugin" {
		t.Fatalf("external plugin provision failed: handle=%+v err=%v", pHandle, err)
	}
	_ = mgr.Teardown(ctx, pHandle)

	// Verify package-level RegisterBackend works and cleans up after itself.
	pkgPluginName := "test-pkg-plugin-" + shortRandHex(3)
	if err := RegisterBackend(pkgPluginName, func() (spi.SandboxBackend, error) { return pluginBE, nil }); err != nil {
		t.Fatalf("package-level RegisterBackend failed: %v", err)
	}
	defer DefaultRegistry().UnregisterBackend(pkgPluginName)
	if !slices.Contains(DefaultRegistry().Names(), pkgPluginName) {
		t.Fatalf("expected %q in DefaultRegistry().Names()", pkgPluginName)
	}

	// 5. Verify remote backend routing when all local backends fail Probe.
	remReg := NewRegistry()
	_ = remReg.RegisterBackend(BackendLocalOS, func() (spi.SandboxBackend, error) { return NewLocalOSBackend(nil), nil })
	_ = remReg.RegisterBackend(BackendContainer, func() (spi.SandboxBackend, error) {
		return NewContainerBackend(ContainerConfig{
			LookPath: func(string) (string, error) { return "", errors.New("not found") },
		}), nil
	})
	_ = remReg.RegisterBackend(BackendK8sSandbox, func() (spi.SandboxBackend, error) { return NewK8sSandboxBackend(K8sSandboxConfig{}), nil })
	_ = remReg.RegisterBackend(BackendRemote, func() (spi.SandboxBackend, error) { return remoteBE, nil })

	remMgr := NewManager(remReg, Config{Backend: BackendAuto})
	rHandle, err := remMgr.Provision(ctx, spi.SandboxSpec{
		LeaseID:       "lease-r1",
		SessionID:     "sess-1",
		OwnerID:       "user-1",
		NetworkPolicy: spi.NetworkPolicyNone,
	})
	if err != nil || rHandle.Backend != BackendRemote {
		t.Fatalf("expected remote fallback, got handle=%+v err=%v", rHandle, err)
	}
	if _, err := remMgr.Exec(ctx, rHandle, spi.ExecRequest{Command: []string{"go", "test"}, TraceParent: "00-trace-01"}); err != nil {
		t.Fatalf("remote Exec failed: %v", err)
	}
	if err := remMgr.SyncIn(ctx, rHandle, spi.WorkspaceSource{RootDir: srcWork}); err != nil {
		t.Fatalf("remote SyncIn failed: %v", err)
	}
	rDiff, err := remMgr.DiffOut(ctx, rHandle)
	if err != nil || len(rDiff.Modified) != 1 || rDiff.Modified[0] != "remote.go" {
		t.Fatalf("remote DiffOut failed: %+v err=%v", rDiff, err)
	}
	_ = remMgr.Teardown(ctx, rHandle)
}

// =============================================================================
// TC-GAG-SBOX-002 (G-02): Strict Fail-Closed ERR_SANDBOX_BACKEND_UNAVAILABLE
// (Zero Bare Host Exec Fallback)
// =============================================================================
func TestSandboxBackendUnavailableFailClosedNoBareExec(t *testing.T) {
	ctx := context.Background()
	bareHostExecCount := 0

	reg := NewRegistry()
	_ = reg.RegisterBackend(BackendLocalOS, func() (spi.SandboxBackend, error) {
		return NewLocalOSBackend(&stubOSIsolator{probeErr: syscall.EPERM}), nil
	})
	_ = reg.RegisterBackend(BackendContainer, func() (spi.SandboxBackend, error) {
		return NewContainerBackend(ContainerConfig{
			LookPath: func(string) (string, error) { return "", errors.New("no podman/docker") },
		}), nil
	})
	_ = reg.RegisterBackend(BackendK8sSandbox, func() (spi.SandboxBackend, error) {
		return NewK8sSandboxBackend(K8sSandboxConfig{}), nil
	})
	_ = reg.RegisterBackend(BackendRemote, func() (spi.SandboxBackend, error) {
		return NewRemoteBackend(&mockRemoteClient{avail: false, probeErr: errors.New("worker pool unreachable")}), nil
	})

	collector := &eventCollector{}
	tReg := telemetry.NewRegistry()
	metrics, err := NewMetrics(tReg)
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(reg, Config{Backend: BackendAuto}, WithMetrics(metrics), WithEventSink(collector.Emit))

	// Case 1: Auto mode with zero available backends.
	_, err = mgr.Provision(ctx, spi.SandboxSpec{
		LeaseID:       "lease-fail-1",
		SessionID:     "sess-fail",
		OwnerID:       "user-1",
		NetworkPolicy: spi.NetworkPolicyNone,
	})
	if err == nil {
		bareHostExecCount++
		t.Fatal("expected Fail-Closed error when all backends unavailable")
	}
	if !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected spi.ErrSandboxBackendUnavailable, got %v", err)
	}
	bErr, ok := errors.AsType[*BackendUnavailableError](err)
	if !ok {
		t.Fatalf("expected *BackendUnavailableError, got %T", err)
	}
	if bErr.Code != ErrCodeBackendUnavailable {
		t.Fatalf("expected code %q, got %q", ErrCodeBackendUnavailable, bErr.Code)
	}
	if len(bErr.Probes) != 4 {
		t.Fatalf("expected 4 per-backend probe diagnostics, got %d: %+v", len(bErr.Probes), bErr.Probes)
	}
	if len(bErr.Suggestions) == 0 {
		t.Fatal("expected troubleshooting suggestions in BackendUnavailableError")
	}

	// Verify canonical NoticePayload event was emitted.
	evs := collector.All()
	foundNotice := false
	for _, ev := range evs {
		if ev.typ == events.EventNotice {
			if np, ok := ev.payload.(events.NoticePayload); ok && np.Code == ErrCodeBackendUnavailable {
				foundNotice = true
			}
		}
	}
	if !foundNotice {
		t.Fatalf("expected events.NoticePayload with code %q, got %+v", ErrCodeBackendUnavailable, evs)
	}

	// Case 2: Explicit unavailable backend ("container") must also Fail-Closed.
	_, err = mgr.Provision(ctx, spi.SandboxSpec{
		LeaseID:          "lease-fail-2",
		SessionID:        "sess-fail",
		OwnerID:          "user-1",
		IsolationBackend: BackendContainer,
		NetworkPolicy:    spi.NetworkPolicyNone,
	})
	if !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected Fail-Closed for explicit container backend, got %v", err)
	}

	// Case 3: Unregistered backend name must also Fail-Closed.
	_, err = mgr.Provision(ctx, spi.SandboxSpec{
		LeaseID:          "lease-fail-3",
		SessionID:        "sess-fail",
		OwnerID:          "user-1",
		IsolationBackend: "unregistered-backend",
		NetworkPolicy:    spi.NetworkPolicyNone,
	})
	if !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected Fail-Closed for unregistered backend, got %v", err)
	}

	if bareHostExecCount != 0 {
		t.Fatalf("bare host exec count must be 0, got %d", bareHostExecCount)
	}
	if got := metrics.ProvisionsTotal.Value(BackendAuto, "unavailable"); got < 1 {
		t.Fatalf("expected gag_sandbox_provisions_total unavailable >= 1, got %v", got)
	}
}

// =============================================================================
// TC-GAG-SBOX-003 (G-03): NetworkPolicy "none" Loopback & "allowlist-proxy"
// 0600 AF_UNIX + UDS->TCP Bridge + Exact/Wildcard/IDNA/CIDR + Redacted Audit
// =============================================================================
func TestNetworkPolicyNoneLoopbackAndAllowlistProxy(t *testing.T) {
	// 1. Verify "none" policy invariants + local 127.0.0.1 loopback httptest self-test.
	noneSpec, err := BuildNetworkIsolationSpec(spi.NetworkPolicyNone)
	if err != nil {
		t.Fatal(err)
	}
	if !noneSpec.CloneNewNet || !noneSpec.EnableLoopback || noneSpec.ExternalEgress || noneSpec.HostPortsReachable {
		t.Fatalf("unexpected none network isolation spec: %+v", noneSpec)
	}
	if !strings.Contains(noneSpec.NoProxy, "127.0.0.1") {
		t.Fatalf("expected 127.0.0.1 in NoProxy, got %q", noneSpec.NoProxy)
	}
	if _, err := BuildNetworkIsolationSpec(spi.NetworkPolicy("bogus")); !errors.Is(err, ErrInvalidNetworkPolicy) {
		t.Fatalf("expected ErrInvalidNetworkPolicy, got %v", err)
	}

	// Loopback httptest succeeds inside isolated loopback semantics.
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("loopback-ok"))
	}))
	defer localSrv.Close()
	resp, err := http.Get(localSrv.URL)
	if err != nil {
		t.Fatalf("loopback httptest request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "loopback-ok" {
		t.Fatalf("unexpected loopback response: %q", string(body))
	}

	// 2. Verify allowlist-proxy over 0600 AF_UNIX socket + UDS->TCP bridge.
	var sawProxyAuth atomic.Bool
	httpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			sawProxyAuth.Store(true)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream-http-ok:" + r.Host))
	}))
	defer httpUpstream.Close()

	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream-tls-ok:" + r.Host))
	}))
	defer tlsUpstream.Close()

	// Resolve allowlisted domains to RFC 5737 TEST-NET-3 public IP 203.0.113.10 so netguard validates & approves.
	pubIP := netip.MustParseAddr("203.0.113.10")
	idnaNorm, err := NormalizeHostIDNA("bücher.example")
	if err != nil || !strings.HasPrefix(idnaNorm, "xn--") {
		t.Fatalf("IDNA normalization failed: %q err=%v", idnaNorm, err)
	}
	resolver := &mapResolver{
		hosts: map[string][]netip.Addr{
			"api.example.test":     {pubIP},
			"sub.pkg.example.test": {pubIP},
			idnaNorm:               {pubIP},
		},
	}

	httpUpAddr := strings.TrimPrefix(httpUpstream.URL, "http://")
	tlsUpAddr := strings.TrimPrefix(tlsUpstream.URL, "https://")

	auditSink := audit.NewMemSink()
	tReg := telemetry.NewRegistry()
	metrics, err := NewMetrics(tReg)
	if err != nil {
		t.Fatal(err)
	}

	sockPath := filepath.Join(t.TempDir(), "p-test.sock")
	proxy, err := NewAllowlistProxy(ProxyConfig{
		SandboxID:    "sbox-net-1",
		SessionID:    "sess-net-1",
		SocketPath:   sockPath,
		AllowDomains: []string{"api.example.test", "*.pkg.example.test", "bücher.example"},
		AllowCIDRs:   []string{"203.0.113.0/24"},
		Resolver:     resolver,
		DialValidated: func(ctx context.Context, network, validatedAddr string) (net.Conn, error) {
			// Route port 443 to TLS test server, port 80 to HTTP test server after netguard validation passes.
			_, port, _ := net.SplitHostPort(validatedAddr)
			target := httpUpAddr
			if port == "443" {
				target = tlsUpAddr
			}
			var d net.Dialer
			return d.DialContext(ctx, network, target)
		},
		AuditSink: auditSink,
		Metrics:   metrics,
	})
	if err != nil {
		t.Fatalf("NewAllowlistProxy failed: %v", err)
	}
	defer proxy.Close()

	// Assert AF_UNIX socket strictly has 0600 permissions.
	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat proxy socket: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected proxy socket mode 0600, got %04o", fi.Mode().Perm())
	}

	// Start UDS -> local TCP bridge and verify Env().
	bridge, err := StartUDSTCPBridge(sockPath)
	if err != nil {
		t.Fatalf("StartUDSTCPBridge failed: %v", err)
	}
	defer bridge.Close()
	env := bridge.Env()
	if env["HTTP_PROXY"] != bridge.ProxyURL() || env["HTTPS_PROXY"] != bridge.ProxyURL() || env["NO_PROXY"] != "127.0.0.1,localhost,::1" {
		t.Fatalf("unexpected bridge env: %+v", env)
	}

	proxyURL, _ := url.Parse(bridge.ProxyURL())
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // test-only self-signed httptest TLS server
			},
		},
	}

	// 2a. Plain HTTP request to exact allowlisted domain with sensitive auth/cookie headers.
	req, _ := http.NewRequest(http.MethodGet, "http://api.example.test/v1/ping", nil)
	req.Header.Set("Authorization", "Bearer dummy-test-aaaaaaaaaaaa")
	req.Header.Set("Cookie", "sid=dummy-cookie-aaaaaaaaaa")
	req.Header.Set("Proxy-Authorization", "Basic ZHVtbXk6ZHVtbXk=")
	httpResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("allowlisted HTTP request failed: %v", err)
	}
	hBody, _ := io.ReadAll(httpResp.Body)
	httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK || !strings.Contains(string(hBody), "upstream-http-ok") {
		t.Fatalf("unexpected HTTP response: status=%d body=%q", httpResp.StatusCode, string(hBody))
	}
	if sawProxyAuth.Load() {
		t.Fatal("Proxy-Authorization header must be stripped before forwarding upstream")
	}

	// 2b. HTTPS CONNECT tunnel to single-level wildcard domain.
	tlsResp, err := client.Get("https://sub.pkg.example.test/hello")
	if err != nil {
		t.Fatalf("allowlisted HTTPS CONNECT wildcard failed: %v", err)
	}
	tBody, _ := io.ReadAll(tlsResp.Body)
	tlsResp.Body.Close()
	if tlsResp.StatusCode != http.StatusOK || !strings.Contains(string(tBody), "upstream-tls-ok") {
		t.Fatalf("unexpected TLS response: status=%d body=%q", tlsResp.StatusCode, string(tBody))
	}

	// 2c. HTTPS CONNECT to IDNA Unicode domain (punycode normalized).
	idnaResp, err := client.Get("https://" + idnaNorm + "/idna")
	if err != nil {
		t.Fatalf("IDNA allowlisted request failed: %v", err)
	}
	idnaResp.Body.Close()
	if idnaResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for IDNA domain, got %d", idnaResp.StatusCode)
	}

	// 2d. Direct HTTP request to allowlisted public CIDR 203.0.113.42.
	cidrResp, err := client.Get("http://203.0.113.42/cidr")
	if err != nil {
		t.Fatalf("allowlisted CIDR request failed: %v", err)
	}
	cidrResp.Body.Close()
	if cidrResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for allowlisted public CIDR, got %d", cidrResp.StatusCode)
	}

	// 2e. Multi-level subdomain and bare wildcard base must be denied (403).
	for _, blockedURL := range []string{"http://a.b.pkg.example.test/x", "http://pkg.example.test/x"} {
		dResp, derr := client.Get(blockedURL)
		if derr != nil {
			t.Fatalf("unexpected transport error for %s: %v", blockedURL, derr)
		}
		dResp.Body.Close()
		if dResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for %s, got %d", blockedURL, dResp.StatusCode)
		}
	}

	// 2f. Host header smuggling mismatch must be denied (403 host_mismatch).
	smugRec := httptest.NewRecorder()
	smugReq := httptest.NewRequest(http.MethodGet, "http://api.example.test/smuggle", nil)
	smugReq.Host = "evil.example.test"
	proxy.ServeHTTP(smugRec, smugReq)
	if smugRec.Code != http.StatusForbidden || smugRec.Header().Get("X-Gag-Deny-Reason") != denyReasonHostMismatch {
		t.Fatalf("expected 403 host_mismatch on HTTP ServeHTTP, got status=%d reason=%q", smugRec.Code, smugRec.Header().Get("X-Gag-Deny-Reason"))
	}
	// Also test CONNECT Host mismatch over ServeHTTP.
	connRec := httptest.NewRecorder()
	connReq := httptest.NewRequest(http.MethodConnect, "api.example.test:443", nil)
	connReq.Host = "evil.example.test:443"
	proxy.ServeHTTP(connRec, connReq)
	if connRec.Code != http.StatusForbidden || connRec.Header().Get("X-Gag-Deny-Reason") != denyReasonHostMismatch {
		t.Fatalf("expected 403 host_mismatch on CONNECT, got status=%d reason=%q", connRec.Code, connRec.Header().Get("X-Gag-Deny-Reason"))
	}

	// Verify redacted structured audit log (zero credential leakage!).
	auditEntries := proxy.AuditEntries()
	if len(auditEntries) < 5 {
		t.Fatalf("expected >=5 proxy audit entries, got %d", len(auditEntries))
	}
	auditJSON, _ := json.Marshal(auditEntries)
	sinkJSON, _ := json.Marshal(auditSink.Events())
	combinedAudit := string(auditJSON) + string(sinkJSON)
	for _, secretVal := range []string{"dummy-test-aaaaaaaaaaaa", "dummy-cookie-aaaaaaaaaa", "ZHVtbXk6ZHVtbXk="} {
		if strings.Contains(combinedAudit, secretVal) {
			t.Fatalf("credential %q leaked into proxy audit logs!", secretVal)
		}
	}
}

// =============================================================================
// TC-GAG-SBOX-004 (G-04): Non-Allowlist 403, netguard Dial-Time SSRF Blocking
// (RFC 1918, Loopback, Metadata, ULA, CGNAT), and network_policy="host" Gate
// =============================================================================
func TestAllowlistProxyNetguardSSRFAndHostApprovalGate(t *testing.T) {
	ctx := context.Background()
	var dialAttempts atomic.Int32

	classAPrivate := netip.AddrFrom4([4]byte{10, 1, 2, 3})
	ssrfTargets := map[string]netip.Addr{
		"rfc1918-c.example.test": netip.MustParseAddr("192.168.1.1"),
		"rfc1918-b.example.test": netip.MustParseAddr("172.16.0.1"),
		"rfc1918-a.example.test": classAPrivate,
		"loop4.example.test":     netip.MustParseAddr("127.0.0.1"),
		"loop6.example.test":     netip.MustParseAddr("::1"),
		"meta.example.test":      netip.MustParseAddr("169.254.169.254"),
		"link6.example.test":     netip.MustParseAddr("fe80::1"),
		"ula.example.test":       netip.MustParseAddr("fc00::1"),
		"cgnat.example.test":     netip.MustParseAddr("100.64.0.1"),
	}
	resMap := make(map[string][]netip.Addr, len(ssrfTargets))
	allowDomains := make([]string, 0, len(ssrfTargets))
	for host, ip := range ssrfTargets {
		resMap[host] = []netip.Addr{ip}
		allowDomains = append(allowDomains, host)
	}

	sockPath := filepath.Join(t.TempDir(), "p-ssrf.sock")
	proxy, err := NewAllowlistProxy(ProxyConfig{
		SandboxID:    "sbox-ssrf",
		SessionID:    "sess-ssrf",
		SocketPath:   sockPath,
		AllowDomains: allowDomains,
		Resolver:     &mapResolver{hosts: resMap},
		DialValidated: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialAttempts.Add(1)
			return nil, errors.New("should never be dialed")
		},
	})
	if err != nil {
		t.Fatalf("NewAllowlistProxy failed: %v", err)
	}
	defer proxy.Close()

	bridge, err := StartUDSTCPBridge(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	proxyURL, _ := url.Parse(bridge.ProxyURL())
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}

	// 1. Non-allowlisted domain -> 403 not_in_allowlist.
	resp, err := client.Get("http://unlisted.example.test/")
	if err != nil {
		t.Fatalf("unexpected error on non-allowlisted HTTP: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Gag-Deny-Reason") != denyReasonNotInAllowlist {
		t.Fatalf("expected 403 not_in_allowlist, got status=%d reason=%q", resp.StatusCode, resp.Header.Get("X-Gag-Deny-Reason"))
	}

	// 2. Every SSRF target (even though domain IS allowlisted!) MUST be blocked by netguard.
	for host := range ssrfTargets {
		// Test plain HTTP.
		hResp, hErr := client.Get("http://" + host + "/probe")
		if hErr != nil {
			t.Fatalf("unexpected transport error probing %s: %v", host, hErr)
		}
		hResp.Body.Close()
		if hResp.StatusCode != http.StatusForbidden || hResp.Header.Get("X-Gag-Deny-Reason") != denyReasonSSRFBlocked {
			t.Fatalf("SSRF HTTP target %s expected 403 ssrf_blocked, got status=%d reason=%q", host, hResp.StatusCode, hResp.Header.Get("X-Gag-Deny-Reason"))
		}

		// Test HTTPS CONNECT directly against the TCP bridge.
		conn, cerr := net.DialTimeout("tcp", bridge.Addr(), time.Second)
		if cerr != nil {
			t.Fatalf("dial bridge: %v", cerr)
		}
		_, _ = fmt.Fprintf(conn, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
		buf := make([]byte, 512)
		n, _ := conn.Read(buf)
		conn.Close()
		line := string(buf[:n])
		if !strings.Contains(line, "403 Forbidden") || !strings.Contains(line, denyReasonSSRFBlocked) {
			t.Fatalf("SSRF CONNECT target %s expected 403 ssrf_blocked, got %q", host, line)
		}
	}

	if dialAttempts.Load() != 0 {
		t.Fatalf("SSRF targets must have ZERO outbound dials, got %d", dialAttempts.Load())
	}

	// Verify ssrf_blocked entries recorded in audit log.
	ssrfAudits := 0
	for _, entry := range proxy.AuditEntries() {
		if entry.Decision == "deny" && entry.DenyReason == denyReasonSSRFBlocked {
			ssrfAudits++
		}
	}
	if ssrfAudits != len(ssrfTargets)*2 {
		t.Fatalf("expected %d ssrf_blocked audit entries, got %d", len(ssrfTargets)*2, ssrfAudits)
	}

	// 3. Test network_policy="host" approval gate + high-risk audit.
	reg := NewRegistry()
	iso := &stubOSIsolator{probeRes: spi.ProbeResult{Available: true}}
	_ = reg.RegisterBackend(BackendLocalOS, func() (spi.SandboxBackend, error) { return NewLocalOSBackend(iso), nil })

	// 3a. Default config (AllowHostNetwork=false) blocks network_policy="host".
	sink1 := audit.NewMemSink()
	col1 := &eventCollector{}
	mgrNoHost := NewManager(reg, Config{Backend: BackendLocalOS, AllowHostNetwork: false}, WithAuditSink(sink1), WithEventSink(col1.Emit))
	_, err = mgrNoHost.Provision(ctx, spi.SandboxSpec{
		LeaseID:       "host-deny-cfg",
		SessionID:     "sess-h",
		OwnerID:       "user-1",
		NetworkPolicy: spi.NetworkPolicyHost,
	})
	if !errors.Is(err, ErrHostNetworkApprovalRequired) {
		t.Fatalf("expected ErrHostNetworkApprovalRequired when AllowHostNetwork=false, got %v", err)
	}

	// 3b. AllowHostNetwork=true but ApprovalGate denies -> still blocked.
	denyGate := ApprovalGateFunc(func(_ context.Context, _ events.ApprovalRequestPayload) (ApprovalDecision, error) {
		return ApprovalDecision{Approved: false, ActorID: "reviewer-1", Reason: "policy_denied"}, nil
	})
	mgrDeny := NewManager(reg, Config{Backend: BackendLocalOS, AllowHostNetwork: true}, WithAuditSink(sink1), WithApprovalGate(denyGate))
	_, err = mgrDeny.Provision(ctx, spi.SandboxSpec{
		LeaseID:       "host-deny-gate",
		SessionID:     "sess-h",
		OwnerID:       "user-1",
		NetworkPolicy: spi.NetworkPolicyHost,
	})
	if !errors.Is(err, ErrHostNetworkApprovalRequired) {
		t.Fatalf("expected ErrHostNetworkApprovalRequired when gate denies, got %v", err)
	}

	// 3c. AllowHostNetwork=true AND ApprovalGate approves -> allowed + high-risk audit + notice + approval.request!
	sinkOK := audit.NewMemSink()
	colOK := &eventCollector{}
	allowGate := ApprovalGateFunc(func(_ context.Context, req events.ApprovalRequestPayload) (ApprovalDecision, error) {
		return ApprovalDecision{Approved: true, ApprovalID: req.RequestID, ActorID: "admin-1"}, nil
	})
	mgrAllow := NewManager(reg, Config{Backend: BackendLocalOS, AllowHostNetwork: true},
		WithAuditSink(sinkOK),
		WithEventSink(colOK.Emit),
		WithApprovalGate(allowGate),
	)
	h, err := mgrAllow.Provision(ctx, spi.SandboxSpec{
		LeaseID:       "host-allow-1",
		SessionID:     "sess-h",
		OwnerID:       "user-1",
		NetworkPolicy: spi.NetworkPolicyHost,
	})
	if err != nil || h.LeaseID != "host-allow-1" {
		t.Fatalf("expected approved host network provision to succeed, got h=%+v err=%v", h, err)
	}
	_ = mgrAllow.Teardown(ctx, h)

	var sawApprovalEv, sawNoticeEv bool
	for _, ev := range colOK.All() {
		if ev.typ == events.EventApprovalRequest {
			sawApprovalEv = true
		}
		if ev.typ == events.EventNotice {
			sawNoticeEv = true
		}
	}
	if !sawApprovalEv || !sawNoticeEv {
		t.Fatalf("expected both approval.request and notice events for approved host network, got %+v", colOK.All())
	}
	var sawHighRiskApproved bool
	for _, ae := range sinkOK.Events() {
		if ae.EventType == "sandbox.network_host.approved" && ae.ApprovalDecision == "approved" {
			sawHighRiskApproved = true
		}
	}
	if !sawHighRiskApproved {
		t.Fatalf("expected high-risk approved audit event, got %+v", sinkOK.Events())
	}
}

// =============================================================================
// TC-GAG-SBOX-005 (G-05): 64 KiB Bidirectional Byte Quota Cutoff + Notice Event
// & Multi-Backend + UDS Orphan Reaping
// =============================================================================
func TestProxyByteQuotaEnforcementAndOrphanReaping(t *testing.T) {
	ctx := context.Background()
	const quotaLimit = 64 * 1024
	const payloadSize = 128 * 1024

	// Upstream TLS server sends 128 KiB on GET and reads 128 KiB on POST.
	bigData := bytes.Repeat([]byte("A"), payloadSize)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bigData)
	}))
	defer tlsSrv.Close()
	tlsAddr := strings.TrimPrefix(tlsSrv.URL, "https://")

	pubIP := netip.MustParseAddr("198.51.100.20")
	resolver := &mapResolver{hosts: map[string][]netip.Addr{"quota.example.test": {pubIP}}}

	// 1. Test Ingress 64 KiB cutoff over HTTPS CONNECT tunnel.
	collector := &eventCollector{}
	tReg := telemetry.NewRegistry()
	metrics, err := NewMetrics(tReg)
	if err != nil {
		t.Fatal(err)
	}
	sockIn := filepath.Join(t.TempDir(), "q-in.sock")
	proxyIn, err := NewAllowlistProxy(ProxyConfig{
		SandboxID:       "sbox-q-in",
		SessionID:       "sess-q",
		SocketPath:      sockIn,
		AllowDomains:    []string{"quota.example.test"},
		MaxIngressBytes: quotaLimit,
		MaxEgressBytes:  quotaLimit,
		Resolver:        resolver,
		DialValidated: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, tlsAddr)
		},
		Metrics: metrics,
		OnEvent: collector.Emit,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxyIn.Close()

	bridgeIn, err := StartUDSTCPBridge(sockIn)
	if err != nil {
		t.Fatal(err)
	}
	defer bridgeIn.Close()

	pURL, _ := url.Parse(bridgeIn.ProxyURL())
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	resp, err := client.Get("https://quota.example.test/download")
	if err == nil {
		got, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr == nil && len(got) >= payloadSize {
			t.Fatalf("expected truncated download on 64KiB ingress quota, got full %d bytes", len(got))
		}
	}
	if proxyIn.IngressBytes() > quotaLimit {
		t.Fatalf("ingress bytes %d exceeded 64KiB quota %d", proxyIn.IngressBytes(), quotaLimit)
	}

	// Verify notice event emitted for quota cutoff.
	sawQuotaNotice := false
	for _, ev := range collector.All() {
		if ev.typ == events.EventNotice {
			if np, ok := ev.payload.(events.NoticePayload); ok && np.Code == ErrCodeProxyQuotaExceeded {
				sawQuotaNotice = true
			}
		}
	}
	if !sawQuotaNotice {
		t.Fatalf("expected quota exceeded NoticePayload, got %+v", collector.All())
	}

	// Subsequent request must immediately be rejected with 429 Too Many Requests.
	conn, err := net.DialTimeout("tcp", bridgeIn.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(conn, "CONNECT quota.example.test:443 HTTP/1.1\r\nHost: quota.example.test:443\r\n\r\n")
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	conn.Close()
	if !strings.Contains(string(buf[:n]), "429 Too Many Requests") {
		t.Fatalf("expected 429 Too Many Requests after quota exhaustion, got %q", string(buf[:n]))
	}

	// 2. Test Egress 64 KiB cutoff on plain HTTP POST upload.
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()
	httpAddr := strings.TrimPrefix(httpSrv.URL, "http://")

	sockOut := filepath.Join(t.TempDir(), "q-out.sock")
	proxyOut, err := NewAllowlistProxy(ProxyConfig{
		SandboxID:       "sbox-q-out",
		SessionID:       "sess-q",
		SocketPath:      sockOut,
		AllowDomains:    []string{"quota.example.test"},
		MaxEgressBytes:  quotaLimit,
		MaxIngressBytes: quotaLimit,
		Resolver:        resolver,
		DialValidated: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, httpAddr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxyOut.Close()
	bridgeOut, err := StartUDSTCPBridge(sockOut)
	if err != nil {
		t.Fatal(err)
	}
	defer bridgeOut.Close()
	pOutURL, _ := url.Parse(bridgeOut.ProxyURL())
	outClient := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(pOutURL)},
	}
	postResp, postErr := outClient.Post("http://quota.example.test/upload", "application/octet-stream", bytes.NewReader(bigData))
	if postErr == nil {
		postResp.Body.Close()
		if postResp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on 128KiB upload exceeding 64KiB egress quota, got %d", postResp.StatusCode)
		}
	}
	if proxyOut.EgressBytes() > quotaLimit {
		t.Fatalf("egress bytes %d exceeded 64KiB quota %d", proxyOut.EgressBytes(), quotaLimit)
	}

	// 3. Test Orphan Reaping across Container, K8s WarmPool, Remote, and StateDir UDS/lease files.
	stateDir := t.TempDir()
	now := time.Now().UTC()
	oldTime := now.Add(-2 * time.Hour)

	// Simulate orphaned proxy UDS & stale lease files left behind by crashed parent.
	orphanSock := filepath.Join(stateDir, "p-orphan1.sock")
	if err := os.WriteFile(orphanSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(orphanSock, oldTime, oldTime)
	orphanLease := filepath.Join(stateDir, "stale-lease-1.lease.json")
	if err := os.WriteFile(orphanLease, []byte(`{"lease_id":"stale-lease-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(orphanLease, oldTime, oldTime)

	cRunner := &mockCommandRunner{
		infoOut: `{"host":{"security":{"rootless":true}}}`,
		psOut: fmt.Sprintf("gag-sbox-orphan-c1\torphan-c1\t%d\ngag-sbox-active-c1\tactive-c1\t%d\n",
			oldTime.Unix(), now.Unix()),
	}
	cBE := NewContainerBackend(ContainerConfig{
		Runtime:  "podman",
		StateDir: stateDir,
		Runner:   cRunner,
		LookPath: func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Clock:    func() time.Time { return now },
	})
	// Mark active-c1 as active so it is NOT reaped.
	cBE.leases["active-c1"] = &containerLease{leaseID: "active-c1", containerName: "gag-sbox-active-c1"}

	kClaimer := newMockWarmPoolClaimer(true)
	kClaimer.orphanClaims = []string{"orphan-pod-claim-1", "orphan-pod-claim-2"}
	kBE := NewK8sSandboxBackend(K8sSandboxConfig{Claimer: kClaimer})

	rClient := &mockRemoteClient{avail: true, orphans: []string{"orphan-remote-1"}}
	rBE := NewRemoteBackend(rClient)

	reg := NewRegistry()
	_ = reg.RegisterBackend(BackendContainer, func() (spi.SandboxBackend, error) { return cBE, nil })
	_ = reg.RegisterBackend(BackendK8sSandbox, func() (spi.SandboxBackend, error) { return kBE, nil })
	_ = reg.RegisterBackend(BackendRemote, func() (spi.SandboxBackend, error) { return rBE, nil })

	mgr := NewManager(reg, Config{StateDir: stateDir}, WithMetrics(metrics), WithClock(func() time.Time { return now }))

	// DryRun first -> reports orphans without deleting anything.
	dryReps, err := mgr.ReapOrphans(ctx, spi.ReapPolicy{MaxAge: time.Minute, DryRun: true})
	if err != nil {
		t.Fatalf("DryRun ReapOrphans failed: %v", err)
	}
	if totalReaped(dryReps) < 6 {
		t.Fatalf("expected >=6 orphans in dry run, got %+v", dryReps)
	}
	if _, err := os.Stat(orphanSock); err != nil {
		t.Fatal("DryRun must not delete orphan socket")
	}

	// Real reap -> cleans all orphans, residual count drops to 0.
	reps, err := mgr.ReapOrphans(ctx, spi.ReapPolicy{MaxAge: time.Minute, DryRun: false})
	if err != nil {
		t.Fatalf("ReapOrphans failed: %v", err)
	}
	if totalReaped(reps) < 6 {
		t.Fatalf("expected >=6 reaped orphans, got %+v", reps)
	}
	if _, err := os.Stat(orphanSock); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphan socket should have been reaped")
	}
	if _, err := os.Stat(orphanLease); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphan lease file should have been reaped")
	}
	if len(cRunner.removedList) != 1 || cRunner.removedList[0] != "gag-sbox-orphan-c1" {
		t.Fatalf("expected only orphan-c1 removed, got %+v", cRunner.removedList)
	}
	if len(kClaimer.orphanClaims) != 0 || len(rClient.orphans) != 0 {
		t.Fatal("residual k8s/remote orphan counts must be 0")
	}
	if got := metrics.OrphansReapedTotal.Value(BackendK8sSandbox); got < 2 {
		t.Fatalf("expected k8s orphans reaped metric >= 2, got %v", got)
	}
}

func totalReaped(reps []spi.ReapReport) int {
	n := 0
	for _, r := range reps {
		n += len(r.ReapedIDs)
	}
	return n
}

// =============================================================================
// TC-GAG-SBOX-006 (G-06): Interactive Diff-Back (merge_select, branch_out on
// dirty tree, git-apply patch_export + artifact.upsert, cross-tenant 404)
// =============================================================================
func TestInteractiveDiffBackMergeSelectBranchOutAndPatchExport(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "repo")
	sandboxDir := filepath.Join(tmp, "sandbox")
	baseSnapshotDir := filepath.Join(tmp, "base-snap")
	applyCloneDir := filepath.Join(tmp, "apply-clone")

	// Build initial git repository with multi-hunk file, executable target, rename target, delete target.
	initLines := make([]string, 20)
	for i := range initLines {
		initLines[i] = fmt.Sprintf("line-%02d", i+1)
	}
	multiOrig := strings.Join(initLines, "\n") + "\n"

	mustMkdirAll(t, repoDir)
	mustWriteFile(t, filepath.Join(repoDir, "multi.txt"), []byte(multiOrig), 0o644)
	mustWriteFile(t, filepath.Join(repoDir, "script.sh"), []byte("#!/bin/sh\necho v1\n"), 0o644)
	mustWriteFile(t, filepath.Join(repoDir, "oldname.txt"), []byte("rename me content\n"), 0o644)
	mustWriteFile(t, filepath.Join(repoDir, "remove.txt"), []byte("delete me\n"), 0o644)
	mustWriteFile(t, filepath.Join(repoDir, "dirty.txt"), []byte("clean baseline\n"), 0o644)

	runGitCmd(t, repoDir, "init")
	runGitCmd(t, repoDir, "config", "user.name", "Tester")
	runGitCmd(t, repoDir, "config", "user.email", "tester@example.org")
	runGitCmd(t, repoDir, "add", "-A")
	runGitCmd(t, repoDir, "commit", "-m", "initial commit")
	baseCommit := strings.TrimSpace(runGitCmd(t, repoDir, "rev-parse", "HEAD"))

	// Create clean snapshots for base, sandbox, and git-apply verification clone.
	mustMkdirAll(t, baseSnapshotDir)
	mustMkdirAll(t, sandboxDir)
	mustMkdirAll(t, applyCloneDir)
	if err := copyTreeSafe(repoDir, baseSnapshotDir, nil); err != nil {
		t.Fatal(err)
	}
	if err := copyTreeSafe(repoDir, sandboxDir, nil); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, tmp, "clone", repoDir, applyCloneDir)

	// Mutate sandbox: 2 hunks in multi.txt, mode 0644->0755 on script.sh, binary file, relative symlink, rename, delete.
	modLines := slices.Clone(initLines)
	modLines[1] = "line-02-HUNK1-MODIFIED"
	modLines[17] = "line-18-HUNK2-MODIFIED"
	mustWriteFile(t, filepath.Join(sandboxDir, "multi.txt"), []byte(strings.Join(modLines, "\n")+"\n"), 0o644)
	mustWriteFile(t, filepath.Join(sandboxDir, "script.sh"), []byte("#!/bin/sh\necho v1\n"), 0o755)
	binData := []byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02, 0xfe, 0xff, 0x42, 0x00, 0x7f}
	mustWriteFile(t, filepath.Join(sandboxDir, "asset.bin"), binData, 0o644)
	mustMkdirAll(t, filepath.Join(sandboxDir, "docs"))
	if err := os.Symlink("../multi.txt", filepath.Join(sandboxDir, "docs", "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(sandboxDir, "oldname.txt"), filepath.Join(sandboxDir, "newname.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(sandboxDir, "remove.txt")); err != nil {
		t.Fatal(err)
	}

	// Verify ComputeDiff determinism & rich metadata.
	diff1, err := ComputeDiff(baseSnapshotDir, sandboxDir, DiffOptions{BaseCommitSHA: baseCommit})
	if err != nil {
		t.Fatalf("ComputeDiff failed: %v", err)
	}
	diff2, err := ComputeDiff(baseSnapshotDir, sandboxDir, DiffOptions{BaseCommitSHA: baseCommit})
	if err != nil {
		t.Fatal(err)
	}
	if diff1.BaseTreeHash != diff2.BaseTreeHash || diff1.HeadTreeHash != diff2.HeadTreeHash {
		t.Fatal("ComputeDiff tree hashes are not deterministic")
	}

	var multiFile, binFile, scriptFile, symFile, renFile *spi.DiffFile
	for i := range diff1.Files {
		f := &diff1.Files[i]
		switch f.Path {
		case "multi.txt":
			multiFile = f
		case "asset.bin":
			binFile = f
		case "script.sh":
			scriptFile = f
		case "docs/link.txt":
			symFile = f
		case "newname.txt":
			renFile = f
		}
	}
	if multiFile == nil || len(multiFile.Hunks) != 2 {
		t.Fatalf("expected 2 hunks on multi.txt, got %+v", multiFile)
	}
	if multiFile.Hunks[0].HunkID != diff2.Files[slices.IndexFunc(diff2.Files, func(f spi.DiffFile) bool { return f.Path == "multi.txt" })].Hunks[0].HunkID {
		t.Fatal("HunkID must be deterministic across ComputeDiff calls")
	}
	if binFile == nil || !binFile.IsBinary || len(binFile.Hunks) != 0 || binFile.ContentSHA256 != sha256Hex(binData) {
		t.Fatalf("unexpected binary diff file: %+v", binFile)
	}
	if scriptFile == nil || scriptFile.ModeOld != 0o644 || scriptFile.ModeNew != 0o755 {
		t.Fatalf("unexpected mode diff file: %+v", scriptFile)
	}
	if symFile == nil || !symFile.IsSymlink || symFile.SymlinkTarget != "../multi.txt" {
		t.Fatalf("unexpected symlink diff file: %+v", symFile)
	}
	if renFile == nil || renFile.FileKind != spi.DiffFileRenamed || renFile.OldPath != "oldname.txt" {
		t.Fatalf("unexpected renamed diff file: %+v", renFile)
	}

	// Wire Manager + RESTHandler for FUN-120 / FUN-142 control-plane verification.
	collector := &eventCollector{}
	tReg := telemetry.NewRegistry()
	metrics, _ := NewMetrics(tReg)
	reg := NewRegistry()
	localIso := &stubOSIsolator{
		probeRes:   spi.ProbeResult{Available: true},
		diffResult: diff1,
	}
	_ = reg.RegisterBackend(BackendLocalOS, func() (spi.SandboxBackend, error) { return NewLocalOSBackend(localIso), nil })

	mgr := NewManager(reg, Config{
		Backend:  BackendLocalOS,
		StateDir: filepath.Join(tmp, "mgr-state"),
	}, WithMetrics(metrics), WithEventSink(collector.Emit))

	h, err := mgr.Provision(ctx, spi.SandboxSpec{
		LeaseID:       "lid-1",
		SessionID:     "sess-1",
		OwnerID:       "tenant-alice",
		WorkspaceDir:  repoDir,
		NetworkPolicy: spi.NetworkPolicyNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Point lease handle workspace to sandboxDir where sandbox edits live.
	mgr.mu.Lock()
	mgr.leases[h.LeaseID].handle.WorkspacePath = sandboxDir
	mgr.mu.Unlock()

	handler := mgr.RESTHandler(func(r *http.Request) string { return r.Header.Get("X-Owner-ID") })
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Cross-tenant anti-enumeration check: Bob gets 404 with Cache-Control: private, no-store!
	bobReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/sessions/sess-1/sandboxes/lid-1/diff", nil)
	bobReq.Header.Set("X-Owner-ID", "tenant-bob")
	bobResp, err := http.DefaultClient.Do(bobReq)
	if err != nil {
		t.Fatal(err)
	}
	bobResp.Body.Close()
	if bobResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected anti-enumeration 404 for cross-tenant diff access, got %d", bobResp.StatusCode)
	}
	if cc := bobResp.Header.Get("Cache-Control"); cc != "private, no-store" {
		t.Fatalf("expected Cache-Control: private, no-store, got %q", cc)
	}

	// Owner Alice retrieves structured diff via REST.
	aliceReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/sessions/sess-1/sandboxes/lid-1/diff", nil)
	aliceReq.Header.Set("X-Owner-ID", "tenant-alice")
	aliceResp, err := http.DefaultClient.Do(aliceReq)
	if err != nil {
		t.Fatal(err)
	}
	var fetchedDiff spi.WorkspaceDiff
	if err := json.NewDecoder(aliceResp.Body).Decode(&fetchedDiff); err != nil {
		t.Fatal(err)
	}
	aliceResp.Body.Close()
	if aliceResp.StatusCode != http.StatusOK || len(fetchedDiff.Files) != len(diff1.Files) {
		t.Fatalf("unexpected owner diff response: status=%d files=%d", aliceResp.StatusCode, len(fetchedDiff.Files))
	}

	// 1. patch_export via REST -> verify artifact.upsert + real `git apply` on clean clone!
	patchApplyBody, _ := json.Marshal(ApplyDiffRequest{Mode: DiffModePatchExport})
	pReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/sessions/sess-1/sandboxes/lid-1/apply", bytes.NewReader(patchApplyBody))
	pReq.Header.Set("X-Owner-ID", "tenant-alice")
	pResp, err := http.DefaultClient.Do(pReq)
	if err != nil {
		t.Fatal(err)
	}
	var pRes ApplyDiffResult
	_ = json.NewDecoder(pResp.Body).Decode(&pRes)
	pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK || pRes.Patch == nil {
		t.Fatalf("patch_export REST failed: status=%d res=%+v", pResp.StatusCode, pRes)
	}
	if pRes.Patch.Artifact.Kind != "patch" || pRes.Patch.Artifact.MimeType != "text/x-diff" || pRes.Patch.Artifact.SHA256 == "" {
		t.Fatalf("invalid artifact.upsert payload: %+v", pRes.Patch.Artifact)
	}
	// Verify real `git apply` applies the exported patch cleanly including binary, mode, rename, symlink!
	patchFile := filepath.Join(tmp, "exported.patch")
	mustWriteFile(t, patchFile, []byte(pRes.Patch.Patch), 0o600)
	runGitCmd(t, applyCloneDir, "apply", "--check", patchFile)
	runGitCmd(t, applyCloneDir, "apply", patchFile)
	appliedBin, err := os.ReadFile(filepath.Join(applyCloneDir, "asset.bin"))
	if err != nil || !bytes.Equal(appliedBin, binData) {
		t.Fatalf("git apply binary mismatch: err=%v len=%d", err, len(appliedBin))
	}
	if fi, err := os.Stat(filepath.Join(applyCloneDir, "script.sh")); err != nil || fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("git apply mode mismatch: expected executable bit set, err=%v mode=%04o", err, fi.Mode().Perm())
	}
	if target, err := os.Readlink(filepath.Join(applyCloneDir, "docs", "link.txt")); err != nil || target != "../multi.txt" {
		t.Fatalf("git apply symlink mismatch: target=%q err=%v", target, err)
	}
	if _, err := os.Stat(filepath.Join(applyCloneDir, "newname.txt")); err != nil {
		t.Fatalf("git apply rename missing newname.txt: %v", err)
	}

	// Verify artifact.upsert event was emitted.
	sawArtifactEv := false
	for _, ev := range collector.All() {
		if ev.typ == events.EventArtifactUpsert {
			if ap, ok := ev.payload.(events.ArtifactUpsertPayload); ok && ap.Kind == "patch" && ap.MimeType == "text/x-diff" {
				sawArtifactEv = true
			}
		}
	}
	if !sawArtifactEv {
		t.Fatal("expected events.EventArtifactUpsert to be emitted on patch_export")
	}

	// 2. branch_out on a DIRTY working tree -> prove ZERO mutation of working tree, .git/index, and HEAD!
	mustWriteFile(t, filepath.Join(repoDir, "dirty.txt"), []byte("dirty unstaged edit!\n"), 0o644)
	mustWriteFile(t, filepath.Join(repoDir, "staged.txt"), []byte("user staged file\n"), 0o644)
	runGitCmd(t, repoDir, "add", "staged.txt")
	mustWriteFile(t, filepath.Join(repoDir, "untracked.txt"), []byte("untracked note\n"), 0o644)

	headBefore := strings.TrimSpace(runGitCmd(t, repoDir, "rev-parse", "HEAD"))
	statusBefore := runGitCmd(t, repoDir, "status", "--porcelain")
	indexBefore, err := os.ReadFile(filepath.Join(repoDir, ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	treeHashBefore, err := ComputeTreeHash(repoDir)
	if err != nil {
		t.Fatal(err)
	}

	branchBody, _ := json.Marshal(ApplyDiffRequest{
		Mode:       DiffModeBranchOut,
		BranchName: "sub-006",
	})
	bReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/sessions/sess-1/sandboxes/lid-1/apply", bytes.NewReader(branchBody))
	bReq.Header.Set("X-Owner-ID", "tenant-alice")
	bResp, err := http.DefaultClient.Do(bReq)
	if err != nil {
		t.Fatal(err)
	}
	var bRes ApplyDiffResult
	_ = json.NewDecoder(bResp.Body).Decode(&bRes)
	bResp.Body.Close()
	if bResp.StatusCode != http.StatusOK || bRes.Branch == nil || bRes.Branch.Branch != "gag/subagent/sub-006" {
		t.Fatalf("branch_out REST failed: status=%d res=%+v", bResp.StatusCode, bRes)
	}

	// Assert byte-level zero mutation of dirty working tree, .git/index, and HEAD!
	headAfter := strings.TrimSpace(runGitCmd(t, repoDir, "rev-parse", "HEAD"))
	statusAfter := runGitCmd(t, repoDir, "status", "--porcelain")
	indexAfter, err := os.ReadFile(filepath.Join(repoDir, ".git", "index"))
	if err != nil {
		t.Fatal(err)
	}
	treeHashAfter, err := ComputeTreeHash(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	if headBefore != headAfter || statusBefore != statusAfter || !bytes.Equal(indexBefore, indexAfter) || treeHashBefore != treeHashAfter {
		t.Fatalf("branch_out mutated repo state! head=%s/%s status=%q/%q tree=%s/%s",
			headBefore, headAfter, statusBefore, statusAfter, treeHashBefore, treeHashAfter)
	}

	// Verify exported branch tree has exact mode 100755, symlink 120000, binary blob, and rename.
	lsTree := runGitCmd(t, repoDir, "ls-tree", "-r", bRes.Branch.Branch)
	for _, want := range []string{"100755 blob", "script.sh", "120000 blob", "docs/link.txt", "asset.bin", "newname.txt"} {
		if !strings.Contains(lsTree, want) {
			t.Fatalf("exported branch tree missing %q:\n%s", want, lsTree)
		}
	}
	if strings.Contains(lsTree, "remove.txt") || strings.Contains(lsTree, "oldname.txt") {
		t.Fatalf("exported branch should not contain deleted/old files:\n%s", lsTree)
	}

	// Duplicate branch_out conflict detection & suffix policy.
	if _, err := BranchOut(ctx, repoDir, diff1, "sub-006"); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected conflict on duplicate branch_out, got %v", err)
	}
	bRes2, err := BranchOut(ctx, repoDir, diff1, "sub-006", BranchOutOptions{ConflictPolicy: "suffix"})
	if err != nil || bRes2.Branch != "gag/subagent/sub-006-2" {
		t.Fatalf("expected suffixed branch gag/subagent/sub-006-2, got %+v err=%v", bRes2, err)
	}

	// Non-Git directory must fail closed with spi.ErrNotGitRepo.
	nonGitDir := t.TempDir()
	if _, err := BranchOut(ctx, nonGitDir, diff1, "sub-nogit"); !errors.Is(err, spi.ErrNotGitRepo) {
		t.Fatalf("expected spi.ErrNotGitRepo on non-git dir, got %v", err)
	}

	// 3. merge_select via REST: ONLY Hunk 1 of multi.txt + script.sh (0755) + asset.bin + docs/link.txt!
	mergeBody, _ := json.Marshal(ApplyDiffRequest{
		Mode:    DiffModeMergeSelect,
		Files:   []string{"script.sh", "asset.bin", "docs/link.txt"},
		HunkIDs: map[string][]string{"multi.txt": {multiFile.Hunks[0].HunkID}},
	})
	mReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/sessions/sess-1/sandboxes/lid-1/apply", bytes.NewReader(mergeBody))
	mReq.Header.Set("X-Owner-ID", "tenant-alice")
	mResp, err := http.DefaultClient.Do(mReq)
	if err != nil {
		t.Fatal(err)
	}
	var mRes ApplyDiffResult
	_ = json.NewDecoder(mResp.Body).Decode(&mRes)
	mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK || mRes.Merge == nil {
		t.Fatalf("merge_select REST failed: status=%d res=%+v", mResp.StatusCode, mRes)
	}

	mergedMulti, _ := os.ReadFile(filepath.Join(repoDir, "multi.txt"))
	if !strings.Contains(string(mergedMulti), "line-02-HUNK1-MODIFIED") {
		t.Fatalf("expected Hunk 1 to be applied to multi.txt:\n%s", string(mergedMulti))
	}
	if strings.Contains(string(mergedMulti), "line-18-HUNK2-MODIFIED") || !strings.Contains(string(mergedMulti), "line-18\n") {
		t.Fatalf("expected Hunk 2 NOT to be applied to multi.txt:\n%s", string(mergedMulti))
	}
	if fi, err := os.Stat(filepath.Join(repoDir, "script.sh")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("expected script.sh mode 0755 after merge_select, got err=%v mode=%v", err, fi)
	}
	if gotBin, err := os.ReadFile(filepath.Join(repoDir, "asset.bin")); err != nil || !bytes.Equal(gotBin, binData) {
		t.Fatalf("expected exact binary bytes after merge_select, err=%v", err)
	}
	if gotLink, err := os.Readlink(filepath.Join(repoDir, "docs", "link.txt")); err != nil || gotLink != "../multi.txt" {
		t.Fatalf("expected relative symlink ../multi.txt after merge_select, got %q err=%v", gotLink, err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "remove.txt")); err != nil {
		t.Fatal("unselected remove.txt must remain untouched")
	}

	// 4. discard via REST -> releases lease and subsequent GET returns 404.
	dReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/sessions/sess-1/sandboxes/lid-1/discard", nil)
	dReq.Header.Set("X-Owner-ID", "tenant-alice")
	dResp, err := http.DefaultClient.Do(dReq)
	if err != nil {
		t.Fatal(err)
	}
	dResp.Body.Close()
	if dResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on discard, got %d", dResp.StatusCode)
	}
	afterReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/sessions/sess-1/sandboxes/lid-1/diff", nil)
	afterReq.Header.Set("X-Owner-ID", "tenant-alice")
	afterResp, _ := http.DefaultClient.Do(afterReq)
	afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after discard, got %d", afterResp.StatusCode)
	}
}

// =============================================================================
// TC-GAG-SBOX-007 (G-07): Conflict & Mid-Write I/O Error Atomic Rollback via
// rollback.journal, ErrSymlinkEscape Guard, Binary Hunk Rejection & -race
// =============================================================================
func TestDiffBackConflictAtomicRollbackAndRaceRegression(t *testing.T) {
	ctx := context.Background()

	// Helper to build fresh parent + base + sandbox workspace for rollback tests.
	makeWorkspaces := func(t *testing.T) (parentDir, baseDir, sandboxDir string, diff *spi.WorkspaceDiff) {
		t.Helper()
		root := t.TempDir()
		parentDir = filepath.Join(root, "parent")
		baseDir = filepath.Join(root, "base")
		sandboxDir = filepath.Join(root, "sandbox")
		mustMkdirAll(t, parentDir)
		mustMkdirAll(t, baseDir)
		mustMkdirAll(t, sandboxDir)

		mustWriteFile(t, filepath.Join(parentDir, "alpha.txt"), []byte("a1\na2\na3\na4\na5\n"), 0o644)
		mustWriteFile(t, filepath.Join(parentDir, "beta.txt"), []byte("b1\nb2\nb3\n"), 0o644)
		mustWriteFile(t, filepath.Join(parentDir, "gone.txt"), []byte("to be deleted\n"), 0o644)
		if err := os.Symlink("alpha.txt", filepath.Join(parentDir, "keep.lnk")); err != nil {
			t.Fatal(err)
		}

		if err := copyTreeSafe(parentDir, baseDir, nil); err != nil {
			t.Fatal(err)
		}
		if err := copyTreeSafe(parentDir, sandboxDir, nil); err != nil {
			t.Fatal(err)
		}

		// Sandbox edits: modify alpha & beta, delete gone.txt, add gamma.txt + bin.dat, update keep.lnk.
		mustWriteFile(t, filepath.Join(sandboxDir, "alpha.txt"), []byte("a1\na2-sandbox\na3\na4\na5\n"), 0o755)
		mustWriteFile(t, filepath.Join(sandboxDir, "beta.txt"), []byte("b1\nb2-sandbox\nb3\n"), 0o644)
		_ = os.Remove(filepath.Join(sandboxDir, "gone.txt"))
		mustWriteFile(t, filepath.Join(sandboxDir, "sub", "gamma.txt"), []byte("brand new\n"), 0o644)
		mustWriteFile(t, filepath.Join(sandboxDir, "bin.dat"), []byte{0x00, 0x01, 0x02, 0x03}, 0o644)
		_ = os.Remove(filepath.Join(sandboxDir, "keep.lnk"))
		if err := os.Symlink("beta.txt", filepath.Join(sandboxDir, "keep.lnk")); err != nil {
			t.Fatal(err)
		}

		var err error
		diff, err = ComputeDiff(baseDir, sandboxDir)
		if err != nil {
			t.Fatal(err)
		}
		return
	}

	// Subtest A: Concurrent parent edit causes Hunk conflict -> Fail-Closed, parent tree unchanged, sandbox preserved.
	t.Run("ParentConcurrentDriftConflict", func(t *testing.T) {
		parentDir, _, sandboxDir, diff := makeWorkspaces(t)
		// Concurrently edit alpha.txt in parent workspace!
		mustWriteFile(t, filepath.Join(parentDir, "alpha.txt"), []byte("a1\na2-CONCURRENT-PARENT\na3\na4\na5\n"), 0o644)
		parentHashBefore, _ := ComputeTreeHash(parentDir)
		sandboxHashBefore, _ := ComputeTreeHash(sandboxDir)

		_, err := MergeSelect(ctx, parentDir, sandboxDir, diff, Selection{All: true})
		if err == nil {
			t.Fatal("expected MergeConflictError on concurrent parent edit")
		}
		if !errors.Is(err, spi.ErrConflict) {
			t.Fatalf("expected spi.ErrConflict, got %v", err)
		}
		mcErr, ok := errors.AsType[*MergeConflictError](err)
		if !ok || !mcErr.RolledBack || mcErr.Code != ErrCodeMergeConflict {
			t.Fatalf("unexpected MergeConflictError: %+v", mcErr)
		}

		parentHashAfter, _ := ComputeTreeHash(parentDir)
		sandboxHashAfter, _ := ComputeTreeHash(sandboxDir)
		if parentHashBefore != parentHashAfter {
			t.Fatalf("parent tree mutated on conflict: before=%s after=%s", parentHashBefore, parentHashAfter)
		}
		if sandboxHashBefore != sandboxHashAfter {
			t.Fatalf("sandbox clone must be preserved intact on conflict")
		}
	})

	// Subtest B: Mid-write I/O failure after partial commits -> rollback.journal restores parent byte-for-byte!
	t.Run("MidWriteIOErrorAtomicRollback", func(t *testing.T) {
		parentDir, baseDir, sandboxDir, diff := makeWorkspaces(t)
		parentHashBefore, _ := ComputeTreeHash(parentDir)
		sandboxHashBefore, _ := ComputeTreeHash(sandboxDir)

		injectedErr := errors.New("simulated disk full during rename")
		jDir := filepath.Join(t.TempDir(), "journal")
		_, err := MergeSelect(ctx, parentDir, sandboxDir, diff, Selection{All: true}, MergeOptions{
			BaseDir:            baseDir,
			JournalDir:         jDir,
			KeepJournalOnError: true,
			BeforeRenameHook: func(_ string, stageIndex int) error {
				// Let first 3 operations commit on disk, then fail mid-batch!
				if stageIndex == 3 {
					return injectedErr
				}
				return nil
			},
		})
		if err == nil {
			t.Fatal("expected MergeConflictError on mid-write I/O error")
		}
		if !errors.Is(err, spi.ErrConflict) || !errors.Is(err, injectedErr) {
			t.Fatalf("expected error wrapping spi.ErrConflict and injectedErr, got %v", err)
		}
		mcErr, ok := errors.AsType[*MergeConflictError](err)
		if !ok || !mcErr.RolledBack {
			t.Fatalf("expected RolledBack=true, got %+v", mcErr)
		}
		// Verify rollback.journal file was persisted before commit phase.
		if _, statErr := os.Stat(filepath.Join(jDir, "rollback.journal")); statErr != nil {
			t.Fatalf("expected rollback.journal to exist: %v", statErr)
		}

		// Verify parent workspace restored byte-for-byte (files, modes, symlinks, removed new subdirs).
		parentHashAfter, _ := ComputeTreeHash(parentDir)
		if parentHashBefore != parentHashAfter {
			t.Fatalf("parent workspace NOT restored byte-for-byte after rollback! before=%s after=%s", parentHashBefore, parentHashAfter)
		}
		if _, err := os.Stat(filepath.Join(parentDir, "sub")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("newly created parent subdir should have been removed during rollback")
		}
		if fi, err := os.Lstat(filepath.Join(parentDir, "alpha.txt")); err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("alpha.txt mode should be restored to 0644, got %v err=%v", fi, err)
		}
		if tgt, err := os.Readlink(filepath.Join(parentDir, "keep.lnk")); err != nil || tgt != "alpha.txt" {
			t.Fatalf("symlink keep.lnk should be restored to alpha.txt, got %q err=%v", tgt, err)
		}
		sandboxHashAfter, _ := ComputeTreeHash(sandboxDir)
		if sandboxHashBefore != sandboxHashAfter {
			t.Fatal("sandbox snapshot must stay intact after rollback")
		}
	})

	// Subtest C: Escaping symlinks (../../etc/passwd, /etc/passwd, .git/config) rejected with spi.ErrSymlinkEscape!
	t.Run("EscapingSymlinkRejected", func(t *testing.T) {
		cases := []struct {
			name   string
			target string
		}{
			{"traversal", "../../etc/passwd"},
			{"absolute", "/etc/passwd"},
			{"git_internal", ".git/config"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				pDir := filepath.Join(root, "parent")
				sDir := filepath.Join(root, "sandbox")
				mustMkdirAll(t, pDir)
				mustMkdirAll(t, sDir)
				mustWriteFile(t, filepath.Join(pDir, "ok.txt"), []byte("ok\n"), 0o644)
				mustWriteFile(t, filepath.Join(sDir, "ok.txt"), []byte("ok\n"), 0o644)
				if err := os.Symlink(tc.target, filepath.Join(sDir, "escape.lnk")); err != nil {
					t.Fatal(err)
				}
				diff, err := ComputeDiff(pDir, sDir)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := MergeSelect(ctx, pDir, sDir, diff, Selection{All: true}); !errors.Is(err, spi.ErrSymlinkEscape) {
					t.Fatalf("MergeSelect expected spi.ErrSymlinkEscape for %q, got %v", tc.target, err)
				}
				if _, err := os.Lstat(filepath.Join(pDir, "escape.lnk")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("escaping symlink must never be written to parentDir")
				}
			})
		}
	})

	// Subtest D: Binary file hunk-level selection is explicitly rejected.
	t.Run("BinaryHunkSelectionRejected", func(t *testing.T) {
		parentDir, _, sandboxDir, diff := makeWorkspaces(t)
		_, err := MergeSelect(ctx, parentDir, sandboxDir, diff, Selection{
			HunkIDs: map[string][]string{"bin.dat": {"hunk-fake"}},
		})
		if !errors.Is(err, ErrBinaryHunkSelectionUnsupported) {
			t.Fatalf("expected ErrBinaryHunkSelectionUnsupported, got %v", err)
		}
	})

	// Subtest E: Concurrent multi-sandbox diff-back, AutoSelect & proxy requests under -race.
	t.Run("ConcurrentRaceRegression", func(t *testing.T) {
		reg := NewRegistry()
		_ = reg.RegisterBackend(BackendLocalOS, func() (spi.SandboxBackend, error) {
			return NewLocalOSBackend(&stubOSIsolator{probeRes: spi.ProbeResult{Available: true}}), nil
		})
		_ = reg.RegisterBackend(BackendRemote, func() (spi.SandboxBackend, error) {
			return NewRemoteBackend(&mockRemoteClient{avail: true}), nil
		})

		const workers = 6
		var wg sync.WaitGroup
		errCh := make(chan error, workers)

		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				name, _, _, err := reg.AutoSelect(ctx, nil)
				if err != nil || name != BackendLocalOS {
					errCh <- fmt.Errorf("worker %d AutoSelect: name=%s err=%v", idx, name, err)
					return
				}
				root := t.TempDir()
				pDir := filepath.Join(root, "p")
				sDir := filepath.Join(root, "s")
				_ = os.MkdirAll(pDir, 0o755)
				_ = os.MkdirAll(sDir, 0o755)
				_ = os.WriteFile(filepath.Join(pDir, "f.txt"), []byte("v1\nv2\nv3\n"), 0o644)
				_ = os.WriteFile(filepath.Join(sDir, "f.txt"), []byte(fmt.Sprintf("v1\nv2-w%d\nv3\n", idx)), 0o644)
				d, err := ComputeDiff(pDir, sDir)
				if err != nil {
					errCh <- err
					return
				}
				if _, err := PatchExport(d); err != nil {
					errCh <- err
					return
				}
				if _, err := MergeSelect(ctx, pDir, sDir, d, Selection{All: true}); err != nil {
					errCh <- err
					return
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent worker error: %v", err)
		}
	})
}

// Additional unit tests covering edge paths, error formatting, and pure helpers for >=90% coverage.
func TestSandboxHelpersAndEdgeCases(t *testing.T) {
	ctx := context.Background()

	// Error String() / Unwrap() coverage.
	var nilBErr *BackendUnavailableError
	if nilBErr.Error() != ErrCodeBackendUnavailable {
		t.Fatalf("nil BackendUnavailableError: %q", nilBErr.Error())
	}
	bErr := &BackendUnavailableError{
		Requested: "auto",
		Probes:    []spi.ProbeResult{{Backend: "a", Available: true}, {Backend: "b", Available: false}},
	}
	if !strings.Contains(bErr.Error(), "a=available") || !strings.Contains(bErr.Error(), "b=unavailable") {
		t.Fatalf("unexpected BackendUnavailableError string: %q", bErr.Error())
	}
	var nilMErr *MergeConflictError
	if nilMErr.Error() != ErrCodeMergeConflict || nilMErr.Unwrap() != nil {
		t.Fatal("nil MergeConflictError mismatch")
	}
	mErr := &MergeConflictError{
		Conflicts:  []MergeConflict{{Path: "x.go", Reason: "drift", HunkIDs: []string{"h1"}}},
		RolledBack: true,
	}
	if !strings.Contains(mErr.Error(), "hunks=h1") {
		t.Fatalf("unexpected MergeConflictError string: %q", mErr.Error())
	}
	var nilHErr *HostNetworkApprovalError
	if nilHErr.Error() == "" {
		t.Fatal("nil HostNetworkApprovalError empty")
	}
	hErr := &HostNetworkApprovalError{Reason: "needs approval"}
	if !strings.Contains(hErr.Error(), "needs approval") {
		t.Fatalf("unexpected HostNetworkApprovalError string: %q", hErr.Error())
	}

	// Default LocalOSBackend with nil isolator + custom probeFn returning EPERM.
	defOS := NewLocalOSBackend(nil)
	res, err := defOS.Probe(ctx)
	if err != nil || res.Available || res.Reason != "os_isolator_not_configured" {
		t.Fatalf("unexpected default LocalOSBackend Probe: %+v err=%v", res, err)
	}
	if _, err := defOS.Provision(ctx, spi.SandboxSpec{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected ErrSandboxBackendUnavailable, got %v", err)
	}
	if _, err := defOS.Exec(ctx, spi.SandboxHandle{}, spi.ExecRequest{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected ErrSandboxBackendUnavailable on Exec, got %v", err)
	}
	if err := defOS.SyncIn(ctx, spi.SandboxHandle{}, spi.WorkspaceSource{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected ErrSandboxBackendUnavailable on SyncIn, got %v", err)
	}
	if _, err := defOS.DiffOut(ctx, spi.SandboxHandle{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected ErrSandboxBackendUnavailable on DiffOut, got %v", err)
	}
	if err := defOS.Teardown(ctx, spi.SandboxHandle{}); err != nil {
		t.Fatalf("nil isolator Teardown should be no-op, got %v", err)
	}
	if rep, err := defOS.ReapOrphans(ctx, spi.ReapPolicy{}); err != nil || rep.Backend != BackendLocalOS {
		t.Fatalf("nil isolator ReapOrphans unexpected: %+v err=%v", rep, err)
	}
	customProbeOS := NewLocalOSBackend(nil, WithOSProbeFunc(func(context.Context) (spi.ProbeResult, error) {
		return spi.ProbeResult{}, syscall.EPERM
	}))
	if r, _ := customProbeOS.Probe(ctx); r.Reason != "userns_or_cgroup_eperm" {
		t.Fatalf("expected userns_or_cgroup_eperm from probeFn, got %+v", r)
	}

	// K8s & Remote nil-client checks.
	nilK8s := NewK8sSandboxBackend(K8sSandboxConfig{})
	if r, _ := nilK8s.Probe(ctx); r.Available {
		t.Fatal("nil claimer K8s Probe must be unavailable")
	}
	if _, err := nilK8s.Provision(ctx, spi.SandboxSpec{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected ErrSandboxBackendUnavailable, got %v", err)
	}
	nilRem := NewRemoteBackend(nil)
	if r, _ := nilRem.Probe(ctx); r.Available {
		t.Fatal("nil client Remote Probe must be unavailable")
	}
	if _, err := nilRem.Provision(ctx, spi.SandboxSpec{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected ErrSandboxBackendUnavailable, got %v", err)
	}

	// Manager with AllowlistProxy auto-created during Provision + ProxyFor + Teardown.
	reg := NewRegistry()
	_ = reg.SetBackend(BackendLocalOS, func() (spi.SandboxBackend, error) {
		return NewLocalOSBackend(&stubOSIsolator{probeRes: spi.ProbeResult{Available: true}}), nil
	})
	clonedReg := reg.Clone()
	if len(clonedReg.Names()) != 1 {
		t.Fatalf("expected 1 cloned backend, got %+v", clonedReg.Names())
	}
	stateDir := t.TempDir()
	mgr := NewManager(clonedReg, Config{
		Backend:       BackendLocalOS,
		NetworkPolicy: spi.NetworkPolicyAllowlistProxy,
		StateDir:      stateDir,
	})
	pHandle, err := mgr.Provision(ctx, spi.SandboxSpec{
		LeaseID:       "lease-proxy-auto",
		SessionID:     "sess-p",
		OwnerID:       "owner-p",
		NetworkPolicy: spi.NetworkPolicyAllowlistProxy,
		AllowDomains:  []string{"example.org"},
	})
	if err != nil {
		t.Fatalf("Provision with allowlist-proxy failed: %v", err)
	}
	if pHandle.ProxySocketPath == "" || mgr.ProxyFor(pHandle.LeaseID) == nil {
		t.Fatalf("expected managed AllowlistProxy attached to handle: %+v", pHandle)
	}
	if err := mgr.Teardown(ctx, pHandle); err != nil {
		t.Fatalf("Teardown failed: %v", err)
	}
	if _, err := os.Stat(pHandle.ProxySocketPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("proxy socket should be removed after Teardown")
	}

	// Verify git binary literal round-trip for empty & multi-chunk binary buffers.
	for _, sample := range [][]byte{{}, {0, 1, 2, 3, 255}, bytes.Repeat([]byte{0x00, 0xaa, 0x55, 0xff}, 80)} {
		enc := encodeGitBinaryLiteral(sample)
		lines := strings.Split(strings.TrimSpace(enc), "\n")
		dec, derr := decodeGitBinaryLiteral(len(sample), lines[1:])
		if derr != nil || !bytes.Equal(dec, sample) {
			t.Fatalf("binary literal round-trip failed for len=%d: err=%v", len(sample), derr)
		}
	}

	// Verify IDNA normalization edge cases.
	if norm, err := NormalizeHostIDNA("API.Example.ORG."); err != nil || norm != "api.example.org" {
		t.Fatalf("unexpected ASCII norm: %q err=%v", norm, err)
	}
	if norm, err := NormalizeHostIDNA("[2001:db8::1]"); err != nil || norm != "2001:db8::1" {
		t.Fatalf("unexpected IPv6 norm: %q err=%v", norm, err)
	}
	if _, err := NormalizeHostIDNA("bad..host"); err == nil {
		t.Fatal("expected error for empty DNS label")
	}
	if _, err := normalizeDomainPattern("*.*.example.org"); err == nil {
		t.Fatal("expected error for multi-level wildcard pattern")
	}

	// Verify BuildNetworkIsolationSpec for all 3 levels.
	if spec, err := BuildNetworkIsolationSpec(spi.NetworkPolicyAllowlistProxy); err != nil || !spec.UsesProxyUDS {
		t.Fatalf("unexpected allowlist-proxy spec: %+v err=%v", spec, err)
	}
	if spec, err := BuildNetworkIsolationSpec(spi.NetworkPolicyHost); err != nil || !spec.RequiresApproval || spec.CloneNewNet {
		t.Fatalf("unexpected host spec: %+v err=%v", spec, err)
	}

	// Verify PatchExport works even when diff.UnifiedPatch is empty (reconstructed from Files).
	reDiff := &spi.WorkspaceDiff{
		BaseTreeHash: "b1",
		HeadTreeHash: "h1",
		Files: []spi.DiffFile{
			{
				Path:       "a.txt",
				FileKind:   spi.DiffFileAdded,
				ModeNew:    0o644,
				Insertions: 1,
				Hunks:      []spi.DiffHunk{{HunkID: "h1", OldStart: 0, OldLines: 0, NewStart: 1, NewLines: 1, Lines: []string{"+hi"}}},
			},
			{
				Path:          "l.lnk",
				FileKind:      spi.DiffFileAdded,
				ModeNew:       symlinkGitMode,
				IsSymlink:     true,
				SymlinkTarget: "a.txt",
			},
		},
	}
	pe, err := PatchExport(reDiff)
	if err != nil || !strings.Contains(pe.Patch, "new file mode 120000") || !strings.Contains(pe.Patch, "+hi") {
		t.Fatalf("PatchExport fallback reconstruction failed: %+v err=%v", pe, err)
	}
	sum := sha256.Sum256([]byte(pe.Patch))
	if pe.Artifact.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("PatchExport artifact sha256 mismatch")
	}
}

func mustMkdirAll(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustWriteFile(t *testing.T, path string, data []byte, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
}

func runGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=tester@example.org",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=tester@example.org",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return string(out)
}
