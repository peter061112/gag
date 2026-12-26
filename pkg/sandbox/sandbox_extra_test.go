package sandbox

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

func TestBackendsDetailedCoverage(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	// 1. execCommandRunner real command execution (success, non-zero exit, missing binary, stdin).
	var realRunner execCommandRunner
	out, _, code, err := realRunner.Run(ctx, "cat", nil, []byte("ping-stdin"))
	if err != nil || code != 0 || string(out) != "ping-stdin" {
		t.Fatalf("execCommandRunner cat failed: out=%q code=%d err=%v", string(out), code, err)
	}
	_, _, code, err = realRunner.Run(ctx, "sh", []string{"-c", "exit 7"}, nil)
	if err == nil || code != 7 {
		t.Fatalf("expected exit 7, got code=%d err=%v", code, err)
	}
	_, _, code, err = realRunner.Run(ctx, "/nonexistent-binary-gag-test", nil, nil)
	if err == nil || code != -1 {
		t.Fatalf("expected -1 for missing binary, got code=%d err=%v", code, err)
	}

	// 2. LocalOSBackend full healthy lifecycle + error branches.
	healthyIso := &stubOSIsolator{
		probeRes: spi.ProbeResult{Available: true, Capabilities: map[string]bool{"seccomp": true}},
		reapIDs:  []string{"old-local-1"},
	}
	lbe := NewLocalOSBackend(healthyIso)
	if pr, err := lbe.Probe(ctx); err != nil || !pr.Available {
		t.Fatalf("healthy LocalOS Probe failed: %+v err=%v", pr, err)
	}
	if _, err := lbe.Probe(canceledCtx); err == nil {
		t.Fatal("expected canceled ctx error on Probe")
	}
	if _, err := lbe.Provision(ctx, spi.SandboxSpec{NetworkPolicy: "bad"}); !errors.Is(err, ErrInvalidNetworkPolicy) {
		t.Fatalf("expected ErrInvalidNetworkPolicy, got %v", err)
	}
	lh, err := lbe.Provision(ctx, spi.SandboxSpec{LeaseID: "loc-1", WorkspaceDir: t.TempDir()})
	if err != nil || lh.Backend != BackendLocalOS {
		t.Fatalf("LocalOS Provision failed: %+v err=%v", lh, err)
	}
	if _, err := lbe.Exec(ctx, lh, spi.ExecRequest{Command: []string{"echo"}, EnvAllowlist: map[string]string{"": "skip", "OK": "1"}}); err != nil {
		t.Fatalf("LocalOS Exec failed: %v", err)
	}
	if err := lbe.SyncIn(ctx, lh, spi.WorkspaceSource{RootDir: t.TempDir()}); err != nil {
		t.Fatalf("LocalOS SyncIn failed: %v", err)
	}
	if _, err := lbe.DiffOut(ctx, lh); err != nil {
		t.Fatalf("LocalOS DiffOut failed: %v", err)
	}
	if err := lbe.Teardown(ctx, lh); err != nil {
		t.Fatalf("LocalOS Teardown failed: %v", err)
	}
	if rep, err := lbe.ReapOrphans(ctx, spi.ReapPolicy{}); err != nil || len(rep.ReapedIDs) != 1 {
		t.Fatalf("LocalOS ReapOrphans failed: %+v err=%v", rep, err)
	}
	// Non-EPERM probe error & probeFn non-EPERM error.
	errIso := &stubOSIsolator{probeErr: errors.New("kernel too old")}
	if pr, _ := NewLocalOSBackend(errIso).Probe(ctx); pr.Available || pr.Reason != "kernel too old" {
		t.Fatalf("unexpected non-EPERM probe result: %+v", pr)
	}
	unavailIso := &stubOSIsolator{probeRes: spi.ProbeResult{Available: false}}
	if pr, _ := NewLocalOSBackend(unavailIso).Probe(ctx); pr.Available || pr.Reason != "local_os_unavailable" {
		t.Fatalf("unexpected empty-reason unavailable probe result: %+v", pr)
	}
	if pr, _ := NewLocalOSBackend(nil, WithOSProbeFunc(func(context.Context) (spi.ProbeResult, error) {
		return spi.ProbeResult{}, errors.New("probe boom")
	})).Probe(ctx); pr.Available || pr.Reason != "probe boom" {
		t.Fatalf("unexpected probeFn error result: %+v", pr)
	}
	// Canceled ctx across LocalOS methods.
	if _, err := lbe.Provision(canceledCtx, spi.SandboxSpec{}); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := lbe.Exec(canceledCtx, lh, spi.ExecRequest{}); err == nil {
		t.Fatal("expected canceled error")
	}
	if err := lbe.SyncIn(canceledCtx, lh, spi.WorkspaceSource{}); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := lbe.DiffOut(canceledCtx, lh); err == nil {
		t.Fatal("expected canceled error")
	}
	if err := lbe.Teardown(canceledCtx, lh); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := lbe.ReapOrphans(canceledCtx, spi.ReapPolicy{}); err == nil {
		t.Fatal("expected canceled error")
	}

	// 3. ContainerBackend detailed branches: non-rootless rejection, provision rollback on run error,
	// allowlist-proxy & host args, Exec WorkDir/Timeout/empty command, SyncIn/DiffOut unknown lease,
	// ReapOrphans ps/rm error, copyTreeSafe with filterPaths & symlinks.
	nonRootlessRunner := &mockCommandRunner{infoOut: `{"rootless":false}`}
	cNonRootless := NewContainerBackend(ContainerConfig{
		RequireRootless: true,
		Runner:          nonRootlessRunner,
		LookPath:        func(name string) (string, error) { return "/bin/" + name, nil },
	})
	if pr, _ := cNonRootless.Probe(ctx); pr.Available || !strings.Contains(pr.Reason, "not_rootless") {
		t.Fatalf("expected not_rootless rejection, got %+v", pr)
	}
	infoErrRunner := &mockCommandRunner{infoErr: errors.New("socket refused")}
	cInfoErr := NewContainerBackend(ContainerConfig{
		Runtime:  "docker",
		Runner:   infoErrRunner,
		LookPath: func(name string) (string, error) { return "/bin/" + name, nil },
	})
	if pr, _ := cInfoErr.Probe(ctx); pr.Available || !strings.Contains(pr.Reason, "daemon_unreachable") {
		t.Fatalf("expected daemon_unreachable, got %+v", pr)
	}

	// BuildContainerRunArgs for allowlist-proxy + host + default values + invalid user/netpol.
	workTmp := t.TempDir()
	sockTmp := filepath.Join(t.TempDir(), "s.sock")
	proxyArgs, err := BuildContainerRunArgs(
		spi.SandboxSpec{NetworkPolicy: spi.NetworkPolicyAllowlistProxy},
		spi.SandboxHandle{WorkspacePath: workTmp, ProxySocketPath: sockTmp},
		ContainerConfig{HostHomeDir: "/home/nobody"},
	)
	if err != nil || !strings.Contains(strings.Join(proxyArgs, " "), containerProxySocketPath) {
		t.Fatalf("expected proxy socket mount in container args: %v err=%v", proxyArgs, err)
	}
	hostArgs, err := BuildContainerRunArgs(
		spi.SandboxSpec{NetworkPolicy: spi.NetworkPolicyHost, WorkspaceDir: workTmp},
		spi.SandboxHandle{},
		ContainerConfig{HostHomeDir: "/home/nobody"},
	)
	if err != nil || !strings.Contains(strings.Join(hostArgs, " "), "--network=host") {
		t.Fatalf("expected --network=host in args: %v err=%v", hostArgs, err)
	}
	if _, err := BuildContainerRunArgs(spi.SandboxSpec{NetworkPolicy: "invalid"}, spi.SandboxHandle{WorkspacePath: workTmp}, ContainerConfig{}); !errors.Is(err, ErrInvalidNetworkPolicy) {
		t.Fatalf("expected ErrInvalidNetworkPolicy, got %v", err)
	}
	if _, err := BuildContainerRunArgs(spi.SandboxSpec{NetworkPolicy: spi.NetworkPolicyAllowlistProxy}, spi.SandboxHandle{WorkspacePath: workTmp, ProxySocketPath: "/var/run/docker.sock"}, ContainerConfig{}); !errors.Is(err, ErrForbiddenMount) {
		t.Fatalf("expected ErrForbiddenMount for docker.sock proxy socket, got %v", err)
	}
	if err := ValidateContainerUser(""); !errors.Is(err, ErrInsecureContainerConfig) {
		t.Fatalf("expected empty user rejection, got %v", err)
	}
	if name := containerNameForLease("bad/lease:id!"); !strings.HasPrefix(name, "gag-sbox-bad-lease-id-") {
		t.Fatalf("unexpected sanitized container name: %q", name)
	}

	// Provision rollback when `run` fails.
	failRunDir := t.TempDir()
	srcTree := filepath.Join(failRunDir, "src")
	mustMkdirAll(t, srcTree)
	mustWriteFile(t, filepath.Join(srcTree, "a.txt"), []byte("a\n"), 0o644)
	mustWriteFile(t, filepath.Join(srcTree, "b.txt"), []byte("b\n"), 0o644)
	if err := os.Symlink("a.txt", filepath.Join(srcTree, "link.txt")); err != nil {
		t.Fatal(err)
	}
	mustMkdirAll(t, filepath.Join(srcTree, ".git"))
	mustWriteFile(t, filepath.Join(srcTree, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)

	failRunner := &mockCommandRunner{
		infoOut: `{"rootless":true}`,
		runErr:  errors.New("image pull failed"),
	}
	cFail := NewContainerBackend(ContainerConfig{
		Runtime:  "podman",
		StateDir: filepath.Join(failRunDir, "st"),
		Runner:   failRunner,
		LookPath: func(name string) (string, error) { return "/usr/bin/" + name, nil },
	})
	if _, err := cFail.Provision(ctx, spi.SandboxSpec{LeaseID: "fail-1", WorkspaceDir: srcTree}); err == nil {
		t.Fatal("expected Provision failure on runErr")
	}
	if _, err := os.Stat(filepath.Join(failRunDir, "st", "fail-1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed container Provision should atomically remove lease dir")
	}

	// Healthy ContainerBackend Exec WorkDir/Timeout/empty command & SyncIn/DiffOut errors & ReapOrphans rm error.
	okRunner := &mockCommandRunner{
		infoOut: `{"rootless":true}`,
		execOut: "ok",
		psOut:   "gag-sbox-x\t\t0\n",
		rmErr:   errors.New("rm failed"),
	}
	cOK := NewContainerBackend(ContainerConfig{
		Runtime:  "podman",
		StateDir: filepath.Join(failRunDir, "st2"),
		Runner:   okRunner,
		LookPath: func(name string) (string, error) { return "/usr/bin/" + name, nil },
	})
	ch, err := cOK.Provision(ctx, spi.SandboxSpec{WorkspaceDir: srcTree})
	if err != nil {
		t.Fatalf("cOK Provision failed: %v", err)
	}
	if _, err := cOK.Exec(ctx, ch, spi.ExecRequest{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty command, got %v", err)
	}
	if _, err := cOK.Exec(ctx, ch, spi.ExecRequest{Command: []string{"ls"}, WorkDir: "/workspace", Timeout: time.Second}); err != nil {
		t.Fatalf("cOK Exec with WorkDir/Timeout failed: %v", err)
	}
	if err := cOK.SyncIn(ctx, ch, spi.WorkspaceSource{RootDir: srcTree, Paths: []string{"a.txt"}}); err != nil {
		t.Fatalf("cOK SyncIn with filter paths failed: %v", err)
	}
	if err := cOK.SyncIn(ctx, ch, spi.WorkspaceSource{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for empty RootDir, got %v", err)
	}
	if err := cOK.SyncIn(ctx, spi.SandboxHandle{LeaseID: "missing"}, spi.WorkspaceSource{RootDir: srcTree}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown lease SyncIn, got %v", err)
	}
	if _, err := cOK.DiffOut(ctx, spi.SandboxHandle{LeaseID: "missing"}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown lease DiffOut, got %v", err)
	}
	if rep, err := cOK.ReapOrphans(ctx, spi.ReapPolicy{}); err != nil || len(rep.Errors) == 0 {
		t.Fatalf("expected rm error recorded in ReapReport, got %+v err=%v", rep, err)
	}
	if err := cOK.Teardown(ctx, spi.SandboxHandle{LeaseID: "external-lease", Metadata: map[string]string{"lease_dir": filepath.Join(failRunDir, "noop")}}); err != nil {
		t.Fatalf("idempotent Teardown failed: %v", err)
	}
	_ = cOK.Teardown(ctx, ch)

	// 4. K8sSandboxBackend all PodSpec validation rejections & nil/error paths.
	basePod, err := BuildHardenedPodSpec(spi.SandboxSpec{LeaseID: "k-val"}, K8sSandboxConfig{})
	if err != nil {
		t.Fatal(err)
	}
	badPods := []func(*PodSpec){
		func(p *PodSpec) { p.AutomountServiceAccountToken = true },
		func(p *PodSpec) { p.SecurityContext.RunAsNonRoot = false },
		func(p *PodSpec) { p.SecurityContext.RunAsUser = 0 },
		func(p *PodSpec) { p.ContainerSecurityContext.RunAsNonRoot = false },
		func(p *PodSpec) { p.ContainerSecurityContext.ReadOnlyRootFilesystem = false },
		func(p *PodSpec) { p.ContainerSecurityContext.AllowPrivilegeEscalation = true },
		func(p *PodSpec) { p.ContainerSecurityContext.DropCapabilities = nil },
		func(p *PodSpec) { p.ContainerSecurityContext.SeccompProfileType = "Unconfined" },
	}
	for i, mutate := range badPods {
		p := basePod
		mutate(&p)
		if err := ValidateHardenedPodSpec(p); !errors.Is(err, ErrInsecurePodSpec) {
			t.Fatalf("badPod[%d] expected ErrInsecurePodSpec, got %v", i, err)
		}
	}
	if _, err := BuildHardenedPodSpec(spi.SandboxSpec{NetworkPolicy: "bad"}, K8sSandboxConfig{}); !errors.Is(err, ErrInvalidNetworkPolicy) {
		t.Fatalf("expected ErrInvalidNetworkPolicy, got %v", err)
	}
	errClaimer := newMockWarmPoolClaimer(false)
	errClaimer.probeErr = errors.New("apiserver down")
	kErr := NewK8sSandboxBackend(K8sSandboxConfig{Claimer: errClaimer})
	if pr, _ := kErr.Probe(ctx); pr.Available || pr.Reason != "apiserver down" {
		t.Fatalf("expected apiserver down, got %+v", pr)
	}
	errClaimer.probeErr = nil
	if pr, _ := kErr.Probe(ctx); pr.Available || pr.Reason != "k8s_sandbox_unavailable" {
		t.Fatalf("expected k8s_sandbox_unavailable, got %+v", pr)
	}
	// claimFor metadata fallback and ErrNotFound.
	if _, err := kErr.Exec(ctx, spi.SandboxHandle{LeaseID: "meta-id", Metadata: map[string]string{"claim_id": "c1", "pod_name": "p1", "namespace": "ns"}}, spi.ExecRequest{Command: []string{"true"}}); err != nil {
		t.Fatalf("expected metadata claimFor fallback to work: %v", err)
	}
	if _, err := kErr.Exec(ctx, spi.SandboxHandle{LeaseID: "unknown"}, spi.ExecRequest{Command: []string{"true"}}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown claim, got %v", err)
	}
	if err := kErr.Teardown(ctx, spi.SandboxHandle{LeaseID: "unknown"}); err != nil {
		t.Fatalf("Teardown on unknown claim should be idempotent nil, got %v", err)
	}
	// Nil claimer error paths.
	kNil := NewK8sSandboxBackend(K8sSandboxConfig{})
	if _, err := kNil.Exec(ctx, spi.SandboxHandle{}, spi.ExecRequest{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatal("expected unavailable on nil claimer Exec")
	}
	if err := kNil.SyncIn(ctx, spi.SandboxHandle{}, spi.WorkspaceSource{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatal("expected unavailable on nil claimer SyncIn")
	}
	if _, err := kNil.DiffOut(ctx, spi.SandboxHandle{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatal("expected unavailable on nil claimer DiffOut")
	}
	if err := kNil.Teardown(ctx, spi.SandboxHandle{}); err != nil {
		t.Fatal("expected nil on nil claimer Teardown")
	}
	if rep, err := kNil.ReapOrphans(ctx, spi.ReapPolicy{}); err != nil || rep.Backend != BackendK8sSandbox {
		t.Fatalf("unexpected nil claimer ReapOrphans: %+v err=%v", rep, err)
	}

	// 5. RemoteBackend edge cases.
	rUnavail := NewRemoteBackend(&mockRemoteClient{avail: false})
	if pr, _ := rUnavail.Probe(ctx); pr.Available || pr.Reason != "remote_worker_unavailable" {
		t.Fatalf("expected remote_worker_unavailable, got %+v", pr)
	}
	if _, err := rUnavail.Provision(ctx, spi.SandboxSpec{NetworkPolicy: "bad"}); !errors.Is(err, ErrInvalidNetworkPolicy) {
		t.Fatalf("expected ErrInvalidNetworkPolicy, got %v", err)
	}
	rNil := NewRemoteBackend(nil)
	if _, err := rNil.Exec(ctx, spi.SandboxHandle{}, spi.ExecRequest{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatal("expected unavailable")
	}
	if err := rNil.SyncIn(ctx, spi.SandboxHandle{}, spi.WorkspaceSource{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatal("expected unavailable")
	}
	if _, err := rNil.DiffOut(ctx, spi.SandboxHandle{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatal("expected unavailable")
	}
	if err := rNil.Teardown(ctx, spi.SandboxHandle{}); err != nil {
		t.Fatal("expected nil")
	}
	if rep, err := rNil.ReapOrphans(ctx, spi.ReapPolicy{}); err != nil || rep.Backend != BackendRemote {
		t.Fatal("expected empty report")
	}
}

func TestRegistryManagerAndRESTCoverage(t *testing.T) {
	ctx := context.Background()
	reg := NewRegistry()

	// Validation on RegisterBackend / SetBackend / Get.
	if err := reg.RegisterBackend("", func() (spi.SandboxBackend, error) { return nil, nil }); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected ErrInvalidArgument for empty name")
	}
	if err := reg.RegisterBackend("auto", func() (spi.SandboxBackend, error) { return nil, nil }); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected ErrInvalidArgument for auto name")
	}
	if err := reg.RegisterBackend("x", nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected ErrInvalidArgument for nil factory")
	}
	if err := reg.SetBackend("", nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected ErrInvalidArgument for SetBackend empty name")
	}
	if err := reg.SetBackend("x", nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected ErrInvalidArgument for SetBackend nil factory")
	}
	_ = reg.RegisterBackend("err-fac", func() (spi.SandboxBackend, error) { return nil, errors.New("init err") })
	if _, err := reg.Get("err-fac"); err == nil {
		t.Fatal("expected factory error")
	}
	_ = reg.RegisterBackend("nil-fac", func() (spi.SandboxBackend, error) { return nil, nil })
	if _, err := reg.Get("nil-fac"); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected ErrSandboxBackendUnavailable for nil instance, got %v", err)
	}

	// Panicking Probe is safely recovered by safeProbe.
	panicBE := &panicProbeBackend{}
	_ = reg.RegisterBackend("panicker", func() (spi.SandboxBackend, error) { return panicBE, nil })
	_, _, probes, err := reg.AutoSelect(ctx, []string{"panicker", "missing-be"})
	if !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected ErrSandboxBackendUnavailable, got %v", err)
	}
	if len(probes) != 2 || !strings.Contains(probes[0].Reason, "probe_panic") || probes[1].Reason != "not_registered" {
		t.Fatalf("unexpected probes from panic/missing: %+v", probes)
	}

	// Manager options + atomic rollback of AllowlistProxy when backend Provision fails.
	failIso := &stubOSIsolator{
		probeRes: spi.ProbeResult{Available: true},
		provErr:  errors.New("backend provision boom"),
	}
	_ = reg.SetBackend(BackendLocalOS, func() (spi.SandboxBackend, error) { return NewLocalOSBackend(failIso), nil })
	stateDir := t.TempDir()
	mgr := NewManager(reg, Config{
		Backend:  BackendLocalOS,
		StateDir: stateDir,
	},
		WithRedactor(redactor.New()),
		WithProxyResolver(&mapResolver{}),
		WithProxyDialValidated(func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") }),
		WithAuditSink(audit.NewMemSink()),
	)
	if _, err := mgr.Provision(ctx, spi.SandboxSpec{
		LeaseID:       "fail-prov-proxy",
		SessionID:     "s1",
		OwnerID:       "o1",
		NetworkPolicy: spi.NetworkPolicyAllowlistProxy,
		AllowDomains:  []string{"example.org"},
	}); err == nil {
		t.Fatal("expected Provision error")
	}
	// Verify no orphaned .sock remained after failed Provision rollback.
	entries, _ := os.ReadDir(stateDir)
	for _, de := range entries {
		if strings.HasSuffix(de.Name(), ".sock") {
			t.Fatalf("leaked proxy socket after failed Provision: %s", de.Name())
		}
	}

	// Host network with AllowHostNetwork=true and nil ApprovalGate -> blocked.
	mgrNilGate := NewManager(reg, Config{Backend: BackendLocalOS, AllowHostNetwork: true}, WithAuditSink(audit.NewMemSink()))
	if _, err := mgrNilGate.Provision(ctx, spi.SandboxSpec{NetworkPolicy: spi.NetworkPolicyHost}); !errors.Is(err, ErrHostNetworkApprovalRequired) {
		t.Fatalf("expected ErrHostNetworkApprovalRequired for nil gate, got %v", err)
	}
	// Invalid network policy rejected.
	if _, err := mgr.Provision(ctx, spi.SandboxSpec{NetworkPolicy: "nope"}); !errors.Is(err, ErrInvalidNetworkPolicy) {
		t.Fatalf("expected ErrInvalidNetworkPolicy, got %v", err)
	}
	// Unknown lease errors on Exec/SyncIn/DiffOut/Teardown/ProxyFor.
	if mgr.ProxyFor("nope") != nil {
		t.Fatal("expected nil ProxyFor unknown lease")
	}
	if _, err := mgr.Exec(ctx, spi.SandboxHandle{LeaseID: "nope"}, spi.ExecRequest{}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatal("expected ErrNotFound on unknown Exec")
	}
	if err := mgr.SyncIn(ctx, spi.SandboxHandle{LeaseID: "nope"}, spi.WorkspaceSource{}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatal("expected ErrNotFound on unknown SyncIn")
	}
	if _, err := mgr.DiffOut(ctx, spi.SandboxHandle{LeaseID: "nope"}); !errors.Is(err, spi.ErrNotFound) {
		t.Fatal("expected ErrNotFound on unknown DiffOut")
	}
	if err := mgr.Teardown(ctx, spi.SandboxHandle{LeaseID: "nope"}); err != nil {
		t.Fatal("expected nil on unknown Teardown")
	}

	// RESTHandler status codes (404 bad path, 404 missing owner, 405 wrong method, 400 bad JSON, 400 bad mode, 422 ErrNotGitRepo, 409 conflict, patch_only & merge_back).
	wsDir := t.TempDir()
	sbDir := t.TempDir()
	mustWriteFile(t, filepath.Join(wsDir, "a.txt"), []byte("hello\n"), 0o644)
	mustWriteFile(t, filepath.Join(sbDir, "a.txt"), []byte("hello world\n"), 0o644)
	diff, err := ComputeDiff(wsDir, sbDir)
	if err != nil {
		t.Fatal(err)
	}
	okIso := &stubOSIsolator{probeRes: spi.ProbeResult{Available: true}, diffResult: diff}
	_ = reg.SetBackend(BackendLocalOS, func() (spi.SandboxBackend, error) { return NewLocalOSBackend(okIso), nil })
	tReg := telemetry.NewRegistry()
	metrics, _ := NewMetrics(tReg)
	okMgr := NewManager(reg, Config{Backend: BackendLocalOS}, WithMetrics(metrics))
	h, err := okMgr.Provision(ctx, spi.SandboxSpec{
		LeaseID:       "rest-1",
		SessionID:     "sess-r",
		OwnerID:       "alice",
		WorkspaceDir:  wsDir,
		NetworkPolicy: spi.NetworkPolicyNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	okMgr.mu.Lock()
	okMgr.leases[h.LeaseID].handle.WorkspacePath = sbDir
	okMgr.mu.Unlock()

	handler := okMgr.RESTHandler(func(r *http.Request) string { return r.Header.Get("X-Owner") })
	doReq := func(method, path, owner, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if owner != "" {
			req.Header.Set("X-Owner", owner)
		}
		handler.ServeHTTP(rec, req)
		return rec
	}

	if r := doReq(http.MethodGet, "/v1/invalid/path", "alice", ""); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 bad path, got %d", r.Code)
	}
	if r := doReq(http.MethodGet, "/v1/sessions/sess-r/sandboxes/rest-1/diff", "", ""); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 empty owner, got %d", r.Code)
	}
	if r := doReq(http.MethodDelete, "/v1/sessions/sess-r/sandboxes/rest-1/diff", "alice", ""); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/sessions/sess-r/sandboxes/rest-1/apply", "alice", "{bad-json"); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad json, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/v1/sessions/sess-r/sandboxes/rest-1/apply", "alice", `{"mode":"unknown"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad mode, got %d", r.Code)
	}
	// branch_out on non-git wsDir -> 422 ERR_NOT_GIT_REPO.
	if r := doReq(http.MethodPost, "/v1/sessions/sess-r/sandboxes/rest-1/apply", "alice", `{"mode":"branch_out"}`); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on non-git branch_out, got %d body=%s", r.Code, r.Body.String())
	}
	// patch_only succeeds.
	if r := doReq(http.MethodPost, "/v1/sessions/sess-r/sandboxes/rest-1/apply", "alice", `{"mode":"patch_only"}`); r.Code != http.StatusOK {
		t.Fatalf("expected 200 patch_only, got %d", r.Code)
	}
	// merge_back succeeds once, then second merge_back detects drift conflict -> 409!
	if r := doReq(http.MethodPost, "/v1/sessions/sess-r/sandboxes/rest-1/apply", "alice", `{"mode":"merge_back"}`); r.Code != http.StatusOK {
		t.Fatalf("expected 200 merge_back, got %d body=%s", r.Code, r.Body.String())
	}
	if r := doReq(http.MethodPost, "/v1/sessions/sess-r/sandboxes/rest-1/apply", "alice", `{"mode":"merge_back"}`); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 on re-applying already merged diff, got %d body=%s", r.Code, r.Body.String())
	}
	// Cross-tenant discard returns 404.
	if r := doReq(http.MethodPost, "/v1/sessions/sess-r/sandboxes/rest-1/discard", "bob", ""); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant discard, got %d", r.Code)
	}
}

type panicProbeBackend struct{ stubOSIsolator }

func (*panicProbeBackend) Probe(context.Context) (spi.ProbeResult, error) {
	panic("simulated kernel probe panic")
}

func TestProxyEdgeCasesAndQuotaHTTP(t *testing.T) {
	// Config validation errors on NewAllowlistProxy.
	if _, err := NewAllowlistProxy(ProxyConfig{}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected error on empty SocketPath")
	}
	tmp := t.TempDir()
	symSock := filepath.Join(tmp, "sym.sock")
	_ = os.Symlink("/tmp/other", symSock)
	if _, err := NewAllowlistProxy(ProxyConfig{SocketPath: symSock}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for symlink socket path, got %v", err)
	}
	if _, err := NewAllowlistProxy(ProxyConfig{SocketPath: filepath.Join(tmp, "a.sock"), AllowDomains: []string{""}}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected error for empty domain pattern")
	}
	if _, err := NewAllowlistProxy(ProxyConfig{SocketPath: filepath.Join(tmp, "b.sock"), AllowCIDRs: []string{"not-a-cidr"}}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected error for invalid CIDR")
	}
	if _, err := StartUDSTCPBridge(""); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected error for empty UDS path")
	}

	// Test bare IP in AllowCIDRs, OnAudit callback, DNS failure (502), dial failure (502),
	// invalid scheme, invalid host, and plain HTTP ingress quota abort.
	bigBody := bytes.Repeat([]byte("Z"), 96*1024)
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bigBody)
	}))
	defer upSrv.Close()
	upAddr := strings.TrimPrefix(upSrv.URL, "http://")

	var auditCbCount atomic.Int32
	sock := filepath.Join(tmp, "edge.sock")
	p, err := NewAllowlistProxy(ProxyConfig{
		SandboxID:       "sb-edge",
		SessionID:       "se-edge",
		SocketPath:      sock,
		AllowDomains:    []string{"ok.example.test", "nodns.example.test", "dialfail.example.test"},
		AllowCIDRs:      []string{"203.0.113.99"},
		MaxIngressBytes: 32 * 1024,
		Resolver: &mapResolver{hosts: map[string][]netip.Addr{
			"ok.example.test":       {netip.MustParseAddr("203.0.113.10")},
			"dialfail.example.test": {netip.MustParseAddr("203.0.113.11")},
		}},
		DialValidated: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "203.0.113.11:") {
				return nil, errors.New("connection refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, network, upAddr)
		},
		OnAudit: func(ProxyAuditEntry) { auditCbCount.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = p.Close()
		_ = p.Close() // idempotent double Close
	}()

	// Direct ServeHTTP error paths: bad scheme, missing URL host, invalid CONNECT target, DNS 502, Dial 502.
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "ftp://ok.example.test/file", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for ftp scheme, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/relative-no-host", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing URL host, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	badConn := httptest.NewRequest(http.MethodConnect, "bad:99999", nil)
	badConn.Host = "bad:99999"
	p.ServeHTTP(rec, badConn)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid CONNECT port, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://nodns.example.test/x", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for DNS failure, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://dialfail.example.test/x", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for dial failure, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	cNoDNS := httptest.NewRequest(http.MethodConnect, "nodns.example.test:443", nil)
	cNoDNS.Host = "nodns.example.test:443"
	p.ServeHTTP(rec, cNoDNS)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for CONNECT DNS failure, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	cDialFail := httptest.NewRequest(http.MethodConnect, "dialfail.example.test:443", nil)
	cDialFail.Host = "dialfail.example.test:443"
	p.ServeHTTP(rec, cDialFail)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for CONNECT dial failure, got %d", rec.Code)
	}

	// Plain HTTP ingress 32 KiB quota abort through real UDS bridge.
	br, err := StartUDSTCPBridge(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = br.Close()
		_ = br.Close() // idempotent double Close
	}()
	pURL, _ := url.Parse(br.ProxyURL())
	cli := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pURL)}}
	resp, err := cli.Get("http://ok.example.test/big")
	if err == nil {
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if len(got) >= len(bigBody) {
			t.Fatalf("expected plain HTTP ingress truncated at 32KiB, got %d bytes", len(got))
		}
	}
	if p.IngressBytes() > 32*1024 {
		t.Fatalf("plain HTTP ingress %d exceeded 32KiB quota", p.IngressBytes())
	}
	if auditCbCount.Load() == 0 {
		t.Fatal("expected OnAudit callback invocations")
	}

	// Additional parser & IDNA edge cases.
	if h, port, err := parseHostPortStrict("[::1]", 80); err != nil || h != "::1" || port != 80 {
		t.Fatalf("parseHostPortStrict [::1] failed: %q %d %v", h, port, err)
	}
	if _, _, err := parseHostPortStrict("bad:colon:host", 80); err == nil {
		t.Fatal("expected error for invalid colon host")
	}
	if _, err := NormalizeHostIDNA("host\x01name"); err == nil {
		t.Fatal("expected error for control char in host")
	}
	if _, err := NormalizeHostIDNA("bad$char.example"); err == nil {
		t.Fatal("expected error for invalid ASCII char")
	}
	if norm, err := NormalizeHostIDNA("例え.jp"); err != nil || !strings.HasPrefix(norm, "xn--") {
		t.Fatalf("expected punycode for non-ASCII label, got %q err=%v", norm, err)
	}
}

func TestDiffMergeBranchPatchEdgeCases(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. ComputeDiff edge cases: IgnorePaths, files without trailing newline, symlink modified & deleted,
	// binary modified & deleted, mode-only change, ValidateSafeRelPath errors.
	base := filepath.Join(tmp, "base")
	head := filepath.Join(tmp, "head")
	mustMkdirAll(t, base)
	mustMkdirAll(t, head)
	mustWriteFile(t, filepath.Join(base, "nonl.txt"), []byte("a\nb"), 0o644) // no trailing newline
	mustWriteFile(t, filepath.Join(head, "nonl.txt"), []byte("a\nc"), 0o644) // no trailing newline
	mustWriteFile(t, filepath.Join(base, "ignored.log"), []byte("old"), 0o644)
	mustWriteFile(t, filepath.Join(head, "ignored.log"), []byte("new"), 0o644)
	mustWriteFile(t, filepath.Join(base, "modbin.bin"), []byte{0, 1, 2}, 0o644)
	mustWriteFile(t, filepath.Join(head, "modbin.bin"), []byte{0, 9, 8, 7}, 0o644)
	mustWriteFile(t, filepath.Join(base, "delbin.bin"), []byte{0, 5, 6}, 0o644)
	mustWriteFile(t, filepath.Join(base, "modeonly.sh"), []byte("#!/bin/sh\n"), 0o644)
	mustWriteFile(t, filepath.Join(head, "modeonly.sh"), []byte("#!/bin/sh\n"), 0o755)
	_ = os.Symlink("nonl.txt", filepath.Join(base, "modsym.lnk"))
	_ = os.Symlink("modeonly.sh", filepath.Join(head, "modsym.lnk"))
	_ = os.Symlink("nonl.txt", filepath.Join(base, "delsym.lnk"))

	diff, err := ComputeDiff(base, head, DiffOptions{IgnorePaths: []string{"ignored.log"}})
	if err != nil {
		t.Fatal(err)
	}
	if slicesContains(diff.Modified, "ignored.log") {
		t.Fatal("ignored.log must be excluded by IgnorePaths")
	}
	if !strings.Contains(diff.UnifiedPatch, noNewlineMarker) {
		t.Fatal("expected No newline marker in unified patch")
	}

	// MergeSelect without sandboxDir (reconstructing binary & text from UnifiedPatch) + mode-only + no-newline!
	parent := filepath.Join(tmp, "parent")
	mustMkdirAll(t, parent)
	if err := copyTreeSafe(base, parent, nil); err != nil {
		t.Fatal(err)
	}
	mRes, err := MergeSelect(ctx, parent, "", diff, Selection{All: true})
	if err != nil {
		t.Fatalf("MergeSelect without sandboxDir failed: %v", err)
	}
	if len(mRes.AppliedFiles) != len(diff.Files) {
		t.Fatalf("expected %d applied files, got %d", len(diff.Files), len(mRes.AppliedFiles))
	}
	gotNoNL, _ := os.ReadFile(filepath.Join(parent, "nonl.txt"))
	if string(gotNoNL) != "a\nc" {
		t.Fatalf("no-newline merge mismatch: got %q", string(gotNoNL))
	}
	gotBin, _ := os.ReadFile(filepath.Join(parent, "modbin.bin"))
	if !bytes.Equal(gotBin, []byte{0, 9, 8, 7}) {
		t.Fatalf("binary patch merge without sandboxDir mismatch: %v", gotBin)
	}

	// BaseDir drift detection across existence, type, symlink target, mode, and content.
	driftParent := filepath.Join(tmp, "drift-parent")
	mustMkdirAll(t, driftParent)
	_ = copyTreeSafe(base, driftParent, nil)
	// Change mode of modeonly.sh in driftParent.
	_ = os.Chmod(filepath.Join(driftParent, "modeonly.sh"), 0o600)
	if _, err := MergeSelect(ctx, driftParent, head, diff, Selection{Files: []string{"modeonly.sh"}}, MergeOptions{BaseDir: base}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected mode drift conflict, got %v", err)
	}
	// Change symlink target in driftParent.
	_ = os.Remove(filepath.Join(driftParent, "modsym.lnk"))
	_ = os.Symlink("other.txt", filepath.Join(driftParent, "modsym.lnk"))
	if _, err := MergeSelect(ctx, driftParent, head, diff, Selection{Files: []string{"modsym.lnk"}}, MergeOptions{BaseDir: base}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected symlink drift conflict, got %v", err)
	}
	// Change file type (symlink -> regular file).
	_ = os.Remove(filepath.Join(driftParent, "modsym.lnk"))
	mustWriteFile(t, filepath.Join(driftParent, "modsym.lnk"), []byte("regular"), 0o644)
	if _, err := MergeSelect(ctx, driftParent, head, diff, Selection{Files: []string{"modsym.lnk"}}, MergeOptions{BaseDir: base}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected file type drift conflict, got %v", err)
	}
	// Existence drift (remove file in parent).
	_ = os.Remove(filepath.Join(driftParent, "nonl.txt"))
	if _, err := MergeSelect(ctx, driftParent, head, diff, Selection{Files: []string{"nonl.txt"}}, MergeOptions{BaseDir: base}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected existence drift conflict, got %v", err)
	}
	if _, err := MergeSelect(ctx, driftParent, head, diff, Selection{Files: []string{"nonl.txt"}}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected missing parent file conflict without BaseDir, got %v", err)
	}

	// Selection error branches: empty selection, unknown file, unknown hunk_id, symlink in HunkIDs.
	if r, err := MergeSelect(ctx, parent, head, diff, Selection{}); err != nil || len(r.AppliedFiles) != 0 {
		t.Fatalf("empty selection should be no-op, got %+v err=%v", r, err)
	}
	if _, err := MergeSelect(ctx, parent, head, diff, Selection{Files: []string{"no-such.txt"}}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected conflict for unknown file, got %v", err)
	}
	if _, err := MergeSelect(ctx, parent, head, diff, Selection{HunkIDs: map[string][]string{"nonl.txt": {"hunk-does-not-exist"}}}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected conflict for unknown hunk_id, got %v", err)
	}
	if _, err := MergeSelect(ctx, parent, head, diff, Selection{HunkIDs: map[string][]string{"modsym.lnk": {"h1"}}}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected conflict for symlink in HunkIDs, got %v", err)
	}
	if _, err := MergeSelect(ctx, "", head, diff, Selection{All: true}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected ErrInvalidArgument for empty parentDir")
	}
	if _, err := MergeSelect(ctx, parent, head, nil, Selection{All: true}); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected ErrInvalidArgument for nil diff")
	}

	// Escaping symlink in parent directory component rejected by verifyNoEscapingParentSymlink.
	escParent := filepath.Join(tmp, "esc-parent")
	mustMkdirAll(t, escParent)
	_ = os.Symlink("/tmp", filepath.Join(escParent, "sub"))
	subDiff := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{
			Path:     "sub/evil.txt",
			FileKind: spi.DiffFileAdded,
			ModeNew:  0o644,
			Hunks:    []spi.DiffHunk{{HunkID: "h1", OldStart: 0, OldLines: 0, NewStart: 1, NewLines: 1, Lines: []string{"+x"}}},
		}},
	}
	if _, err := MergeSelect(ctx, escParent, "", subDiff, Selection{All: true}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for escaping parent dir symlink, got %v", err)
	}

	// Path validation errors.
	for _, badPath := range []string{"", "a\x00b", "/abs/path", "../escape", ".git/config"} {
		if err := ValidateSafeRelPath(badPath); err == nil {
			t.Fatalf("expected error for bad rel path %q", badPath)
		}
	}

	// PatchExport nil diff, OutputPath, and reconstructUnifiedPatchFromFiles coverage.
	if _, err := PatchExport(nil); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected ErrInvalidArgument for nil diff")
	}
	outPatch := filepath.Join(tmp, "custom", "out.patch")
	if _, err := PatchExport(diff, PatchExportOptions{OutputPath: outPatch}); err != nil {
		t.Fatalf("PatchExport with OutputPath failed: %v", err)
	}
	if _, err := os.Stat(outPatch); err != nil {
		t.Fatalf("OutputPath file missing: %v", err)
	}
	rebuilt := reconstructUnifiedPatchFromFiles([]spi.DiffFile{
		{Path: "d.txt", FileKind: spi.DiffFileDeleted, ModeOld: 0o644, Hunks: []spi.DiffHunk{{OldStart: 1, OldLines: 1, Lines: []string{"-old"}}}},
		{Path: "r2.txt", OldPath: "r1.txt", FileKind: spi.DiffFileRenamed},
		{Path: "m.sh", FileKind: spi.DiffFileModified, ModeOld: 0o644, ModeNew: 0o755},
		{Path: "b.bin", FileKind: spi.DiffFileModified, IsBinary: true},
		{Path: "ds.lnk", FileKind: spi.DiffFileDeleted, IsSymlink: true, SymlinkTarget: "t"},
	})
	if !strings.Contains(rebuilt, "rename from r1.txt") || !strings.Contains(rebuilt, "Binary files") || !strings.Contains(rebuilt, "old mode 100644") {
		t.Fatalf("unexpected reconstructed patch:\n%s", rebuilt)
	}

	// decodeGitBinaryLiteral error paths.
	if _, err := decodeGitBinaryLiteral(1, []string{"!bad"}); err == nil {
		t.Fatal("expected error for bad base85 prefix")
	}
	if _, err := decodeGitBinaryLiteral(1, []string{"A123"}); err == nil {
		t.Fatal("expected error for base85 length mismatch")
	}
	if _, err := decodeGitBinaryLiteral(1, []string{"A     "}); err == nil {
		t.Fatal("expected error for invalid base85 char")
	}

	// BranchOut edge cases: partial hunk selection, empty SandboxDir binary decode from UnifiedPatch,
	// escaping symlink rejection, invalid branch name, unquoteGitPath.
	gitRepo := filepath.Join(tmp, "git-edge")
	mustMkdirAll(t, gitRepo)
	mustWriteFile(t, filepath.Join(gitRepo, "f.txt"), []byte("1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n"), 0o644)
	runGitCmd(t, gitRepo, "init")
	runGitCmd(t, gitRepo, "add", "-A")
	runGitCmd(t, gitRepo, "commit", "-m", "init")
	sbGit := filepath.Join(tmp, "sb-git")
	mustMkdirAll(t, sbGit)
	_ = copyTreeSafe(gitRepo, sbGit, nil)
	mustWriteFile(t, filepath.Join(sbGit, "f.txt"), []byte("1-mod\n2\n3\n4\n5\n6\n7\n8\n9\n10-mod\n"), 0o644)
	mustWriteFile(t, filepath.Join(sbGit, "bin.dat"), []byte{0, 1, 2, 3, 4}, 0o644)
	gDiff, err := ComputeDiff(gitRepo, sbGit)
	if err != nil {
		t.Fatal(err)
	}
	var fEntry spi.DiffFile
	for _, f := range gDiff.Files {
		if f.Path == "f.txt" {
			fEntry = f
		}
	}
	// BranchOut with empty SandboxDir + partial hunk selection + binary decoded from UnifiedPatch!
	bRes, err := BranchOut(ctx, gitRepo, gDiff, "", BranchOutOptions{
		Selection: &Selection{
			Files:   []string{"bin.dat"},
			HunkIDs: map[string][]string{"f.txt": {fEntry.Hunks[0].HunkID}},
		},
	})
	if err != nil || !strings.HasPrefix(bRes.Branch, "gag/subagent/") {
		t.Fatalf("BranchOut with empty SandboxDir + partial hunk failed: %+v err=%v", bRes, err)
	}
	branchFile := runGitCmd(t, gitRepo, "show", bRes.Branch+":f.txt")
	if !strings.Contains(branchFile, "1-mod") || strings.Contains(branchFile, "10-mod") {
		t.Fatalf("partial hunk BranchOut unexpected content:\n%s", branchFile)
	}
	if _, err := BranchOut(ctx, gitRepo, gDiff, "bad..branch"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for invalid branch name, got %v", err)
	}
	escDiff := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{Path: "x.lnk", FileKind: spi.DiffFileAdded, IsSymlink: true, SymlinkTarget: "../../etc/passwd"}},
	}
	if _, err := BranchOut(ctx, gitRepo, escDiff, "esc-test"); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape on BranchOut, got %v", err)
	}
	if got := unquoteGitPath(`"a\"b\\c"`); got != `a"b\c` {
		t.Fatalf("unexpected unquoteGitPath: %q", got)
	}

	// parseHunkLines error paths.
	if _, _, err := parseHunkLines([]string{""}); err == nil {
		t.Fatal("expected error for empty hunk line")
	}
	if _, _, err := parseHunkLines([]string{"?bad"}); err == nil {
		t.Fatal("expected error for invalid hunk prefix")
	}
	if _, _, err := applySelectedHunks([]byte("x\n"), []spi.DiffHunk{{HunkID: "h", OldStart: 50, OldLines: 1, Lines: []string{"-x"}}}, nil, true); err == nil {
		t.Fatal("expected out-of-range hunk error")
	}
}

func slicesContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestAdditionalBehaviorCoverage(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()

	// 1. HTTPS CONNECT egress 64 KiB cutoff + post-exhaustion plain HTTP 429 + CONNECT non-allowlist 403
	// + CONNECT invalid IDNA/URL.Host/non-hijackable + default netguard dialer Control check.
	const qLim = 32 * 1024
	bigUpload := bytes.Repeat([]byte("U"), 96*1024)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	tlsAddr := strings.TrimPrefix(tlsSrv.URL, "https://")

	tmp := t.TempDir()
	sock := filepath.Join(tmp, "ceg.sock")
	p, err := NewAllowlistProxy(ProxyConfig{
		SandboxID:      "sb-ceg",
		SessionID:      "se-ceg",
		SocketPath:     sock,
		AllowDomains:   []string{"up.example.test"},
		MaxEgressBytes: qLim,
		Resolver:       &mapResolver{hosts: map[string][]netip.Addr{"up.example.test": {netip.MustParseAddr("203.0.113.20")}}},
		DialValidated: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, tlsAddr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	// CONNECT non-allowlisted -> 403 not_in_allowlist.
	rec := httptest.NewRecorder()
	cDeny := httptest.NewRequest(http.MethodConnect, "other.example.test:443", nil)
	cDeny.Host = "other.example.test:443"
	p.ServeHTTP(rec, cDeny)
	if rec.Code != http.StatusForbidden || rec.Header().Get("X-Gag-Deny-Reason") != denyReasonNotInAllowlist {
		t.Fatalf("expected 403 not_in_allowlist on CONNECT, got %d %q", rec.Code, rec.Header().Get("X-Gag-Deny-Reason"))
	}
	// CONNECT invalid IDNA host -> 400.
	rec = httptest.NewRecorder()
	cBadIDNA := httptest.NewRequest(http.MethodConnect, "bad$host:443", nil)
	cBadIDNA.Host = "bad$host:443"
	p.ServeHTTP(rec, cBadIDNA)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid IDNA on CONNECT, got %d", rec.Code)
	}
	// CONNECT invalid URL.Host port -> 403 host_mismatch.
	rec = httptest.NewRecorder()
	cBadUHost := httptest.NewRequest(http.MethodConnect, "up.example.test:99999", nil)
	cBadUHost.Host = "up.example.test:443"
	p.ServeHTTP(rec, cBadUHost)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 host_mismatch for bad URL.Host, got %d", rec.Code)
	}
	// CONNECT against ResponseRecorder (non-Hijacker) -> 500.
	rec = httptest.NewRecorder()
	cNoHijack := httptest.NewRequest(http.MethodConnect, "up.example.test:443", nil)
	cNoHijack.Host = "up.example.test:443"
	p.ServeHTTP(rec, cNoHijack)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for non-hijacker, got %d", rec.Code)
	}
	// Plain HTTP invalid port & invalid IDNA host -> 400.
	rec = httptest.NewRecorder()
	hBadPort := httptest.NewRequest(http.MethodGet, "http://up.example.test:99999/a", nil)
	p.ServeHTTP(rec, hBadPort)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad HTTP port, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	hBadHost := httptest.NewRequest(http.MethodGet, "http://bad..host/a", nil)
	p.ServeHTTP(rec, hBadHost)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad HTTP IDNA host, got %d", rec.Code)
	}
	// Default netguard dialer blocks loopback in Control hook even if called directly.
	pDefaultDial, err := NewAllowlistProxy(ProxyConfig{SocketPath: filepath.Join(tmp, "defd.sock")})
	if err != nil {
		t.Fatal(err)
	}
	defer pDefaultDial.Close()
	if _, _, derr := pDefaultDial.dialValidatedIPs(ctx, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 80); derr == nil {
		t.Fatal("expected netguard Control hook to reject loopback dial")
	}

	// Real HTTPS CONNECT egress quota cutoff through UDS bridge.
	br, err := StartUDSTCPBridge(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer br.Close()
	pURL, _ := url.Parse(br.ProxyURL())
	cli := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := cli.Post("https://up.example.test/upload", "application/octet-stream", bytes.NewReader(bigUpload))
	if err == nil {
		resp.Body.Close()
	}
	if p.EgressBytes() > qLim {
		t.Fatalf("CONNECT egress %d exceeded limit %d", p.EgressBytes(), qLim)
	}
	// Plain HTTP after quota exhaustion -> 429 Too Many Requests.
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://up.example.test/after", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on plain HTTP after quota exhaustion, got %d", rec.Code)
	}

	// 2. MergeSelect with renamed regular file, renamed symlink, rollback of renamed file,
	// hunk context conflict without UnifiedPatch oldBlobSHA1, and sha256 mismatch in sandboxDir!
	pDir := filepath.Join(tmp, "m-parent")
	bDir := filepath.Join(tmp, "m-base")
	sDir := filepath.Join(tmp, "m-sandbox")
	mustMkdirAll(t, pDir)
	mustMkdirAll(t, bDir)
	mustMkdirAll(t, sDir)
	mustWriteFile(t, filepath.Join(pDir, "old.txt"), []byte("rename payload\n"), 0o644)
	mustWriteFile(t, filepath.Join(pDir, "hunk.txt"), []byte("l1\nl2\nl3\n"), 0o644)
	_ = copyTreeSafe(pDir, bDir, nil)
	_ = copyTreeSafe(pDir, sDir, nil)
	_ = os.Rename(filepath.Join(sDir, "old.txt"), filepath.Join(sDir, "new.txt"))
	mustWriteFile(t, filepath.Join(sDir, "hunk.txt"), []byte("l1\nl2-changed\nl3\n"), 0o644)

	renDiff, err := ComputeDiff(bDir, sDir)
	if err != nil {
		t.Fatal(err)
	}
	// Merge renamed file cleanly.
	if _, err := MergeSelect(ctx, pDir, sDir, renDiff, Selection{Files: []string{"new.txt"}}); err != nil {
		t.Fatalf("MergeSelect renamed file failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(pDir, "old.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("old.txt should be removed after rename merge")
	}
	if got, err := os.ReadFile(filepath.Join(pDir, "new.txt")); err != nil || string(got) != "rename payload\n" {
		t.Fatalf("new.txt mismatch: %q err=%v", string(got), err)
	}
	// Hunk context conflict when UnifiedPatch is stripped (exercising direct applySelectedHunks conflict path).
	noPatchDiff := *renDiff
	noPatchDiff.UnifiedPatch = ""
	mustWriteFile(t, filepath.Join(pDir, "hunk.txt"), []byte("l1\nl2-DIFFERENT\nl3\n"), 0o644)
	if _, err := MergeSelect(ctx, pDir, sDir, &noPatchDiff, Selection{Files: []string{"hunk.txt"}}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected direct hunk conflict error, got %v", err)
	}
	// SHA-256 mismatch on added/binary file in sandboxDir.
	badShaDiff := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{
			{Path: "new.txt", FileKind: spi.DiffFileAdded, ModeNew: 0o644, ContentSHA256: "0000bad"},
		},
	}
	emptyParent := filepath.Join(tmp, "m-empty-parent")
	mustMkdirAll(t, emptyParent)
	if _, err := MergeSelect(ctx, emptyParent, sDir, badShaDiff, Selection{All: true}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected conflict on sha256 mismatch, got %v", err)
	}
	// Symlink rename in MergeSelect.
	symParent := filepath.Join(tmp, "m-sym-parent")
	mustMkdirAll(t, symParent)
	mustWriteFile(t, filepath.Join(symParent, "target.txt"), []byte("t"), 0o644)
	_ = os.Symlink("target.txt", filepath.Join(symParent, "old.lnk"))
	symRenDiff := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{
			Path:          "new.lnk",
			OldPath:       "old.lnk",
			FileKind:      spi.DiffFileRenamed,
			IsSymlink:     true,
			SymlinkTarget: "target.txt",
		}},
	}
	if _, err := MergeSelect(ctx, symParent, "", symRenDiff, Selection{All: true}); err != nil {
		t.Fatalf("symlink rename MergeSelect failed: %v", err)
	}
	// Canceled context checks across Registry, Manager, BranchOut, K8s, Remote, Container.
	reg := NewRegistry()
	if _, _, _, err := reg.AutoSelect(canceledCtx, nil); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, _, _, err := reg.Select(canceledCtx, BackendLocalOS, nil); err == nil {
		t.Fatal("expected canceled error")
	}
	mgr := NewManager(reg, Config{})
	if _, err := mgr.Provision(canceledCtx, spi.SandboxSpec{}); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := mgr.ReapOrphans(canceledCtx, spi.ReapPolicy{}); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := mgr.GetDiff(canceledCtx, "o", "s", "l"); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := mgr.ApplyDiff(canceledCtx, "o", "s", "l", ApplyDiffRequest{}); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := BranchOut(canceledCtx, tmp, renDiff, "b"); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := BranchOut(ctx, "", renDiff, "b"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected ErrInvalidArgument")
	}
	if _, err := BranchOut(ctx, tmp, nil, "b"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatal("expected ErrInvalidArgument")
	}
	if _, err := MergeSelect(canceledCtx, pDir, sDir, renDiff, Selection{}); err == nil {
		t.Fatal("expected canceled error")
	}
	// K8s & Remote canceled ctx checks + Reap error.
	kBE := NewK8sSandboxBackend(K8sSandboxConfig{Claimer: newMockWarmPoolClaimer(true)})
	if _, err := kBE.Probe(canceledCtx); err == nil {
		t.Fatal("expected canceled")
	}
	if _, err := kBE.Provision(canceledCtx, spi.SandboxSpec{}); err == nil {
		t.Fatal("expected canceled")
	}
	if _, err := kBE.Exec(canceledCtx, spi.SandboxHandle{}, spi.ExecRequest{}); err == nil {
		t.Fatal("expected canceled")
	}
	if err := kBE.SyncIn(canceledCtx, spi.SandboxHandle{}, spi.WorkspaceSource{}); err == nil {
		t.Fatal("expected canceled")
	}
	if _, err := kBE.DiffOut(canceledCtx, spi.SandboxHandle{}); err == nil {
		t.Fatal("expected canceled")
	}
	if err := kBE.Teardown(canceledCtx, spi.SandboxHandle{}); err == nil {
		t.Fatal("expected canceled")
	}
	if _, err := kBE.ReapOrphans(canceledCtx, spi.ReapPolicy{}); err == nil {
		t.Fatal("expected canceled")
	}
	rBE := NewRemoteBackend(&mockRemoteClient{avail: true})
	if _, err := rBE.Probe(canceledCtx); err == nil {
		t.Fatal("expected canceled")
	}
	if _, err := rBE.Provision(canceledCtx, spi.SandboxSpec{}); err == nil {
		t.Fatal("expected canceled")
	}
	if _, err := rBE.Exec(canceledCtx, spi.SandboxHandle{}, spi.ExecRequest{}); err == nil {
		t.Fatal("expected canceled")
	}
	if err := rBE.SyncIn(canceledCtx, spi.SandboxHandle{}, spi.WorkspaceSource{}); err == nil {
		t.Fatal("expected canceled")
	}
	if _, err := rBE.DiffOut(canceledCtx, spi.SandboxHandle{}); err == nil {
		t.Fatal("expected canceled")
	}
	if err := rBE.Teardown(canceledCtx, spi.SandboxHandle{}); err == nil {
		t.Fatal("expected canceled")
	}
	if _, err := rBE.ReapOrphans(canceledCtx, spi.ReapPolicy{}); err == nil {
		t.Fatal("expected canceled")
	}
	// RESTHandler 422 ErrSymlinkEscape & 400 ErrBinaryHunkSelectionUnsupported.
	recW := httptest.NewRecorder()
	writeSandboxHTTPError(recW, spi.ErrSymlinkEscape)
	if recW.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for ErrSymlinkEscape, got %d", recW.Code)
	}
	recW = httptest.NewRecorder()
	writeSandboxHTTPError(recW, ErrBinaryHunkSelectionUnsupported)
	if recW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for binary hunk selection, got %d", recW.Code)
	}
	recW = httptest.NewRecorder()
	writeSandboxHTTPError(recW, errors.New("unexpected"))
	if recW.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for unknown error, got %d", recW.Code)
	}
	// Metrics nil-safety check.
	var nilM *Metrics
	nilM.recordProbe("x", true)
	nilM.recordProvision("x", "ok")
	nilM.recordProxyRequest("allow", "")
	nilM.recordProxyBytes("egress", 10)
	nilM.recordDiffApply("merge_select", "ok")
	nilM.recordOrphansReaped("x", 1)
}

type failingAuditSink struct{ err error }

func (f failingAuditSink) Record(context.Context, audit.Event, bool) error { return f.err }
func (f failingAuditSink) Close() error                                    { return nil }

type bareErrBackend struct {
	stubOSIsolator
	probeErr error
	reapErr  error
	diffErr  error
}

func (b *bareErrBackend) Probe(context.Context) (spi.ProbeResult, error) {
	return spi.ProbeResult{Available: false}, b.probeErr
}

func (b *bareErrBackend) DiffOut(context.Context, spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	return nil, b.diffErr
}

func (b *bareErrBackend) ReapOrphans(context.Context, spi.ReapPolicy) (spi.ReapReport, error) {
	return spi.ReapReport{}, b.reapErr
}

func TestContainerRegistryMergeBranchEdgeCoverage(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	tmp := t.TempDir()

	// 1. ContainerBackend canceled ctx, ps error, missing binary reap, forbidden mount rollback, escaping symlink in copyTreeSafe.
	cNoBin := NewContainerBackend(ContainerConfig{
		LookPath: func(string) (string, error) { return "", errors.New("not installed") },
	})
	if _, err := cNoBin.Probe(canceledCtx); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := cNoBin.Provision(canceledCtx, spi.SandboxSpec{}); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := cNoBin.Provision(ctx, spi.SandboxSpec{}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatalf("expected unavailable when no container binary, got %v", err)
	}
	if _, err := cNoBin.Exec(canceledCtx, spi.SandboxHandle{}, spi.ExecRequest{Command: []string{"true"}}); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := cNoBin.Exec(ctx, spi.SandboxHandle{}, spi.ExecRequest{Command: []string{"true"}}); !errors.Is(err, spi.ErrSandboxBackendUnavailable) {
		t.Fatal("expected unavailable on Exec without binary")
	}
	if err := cNoBin.SyncIn(canceledCtx, spi.SandboxHandle{}, spi.WorkspaceSource{RootDir: tmp}); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := cNoBin.DiffOut(canceledCtx, spi.SandboxHandle{}); err == nil {
		t.Fatal("expected canceled error")
	}
	if err := cNoBin.Teardown(canceledCtx, spi.SandboxHandle{}); err == nil {
		t.Fatal("expected canceled error")
	}
	if _, err := cNoBin.ReapOrphans(canceledCtx, spi.ReapPolicy{}); err == nil {
		t.Fatal("expected canceled error")
	}
	if rep, err := cNoBin.ReapOrphans(ctx, spi.ReapPolicy{}); err != nil || len(rep.ReapedIDs) != 0 {
		t.Fatalf("expected empty reap report without binary, got %+v err=%v", rep, err)
	}

	// ContainerBackend Provision rollback on forbidden mount & copyTreeSafe escaping symlink.
	badSrc := filepath.Join(tmp, "bad-src")
	mustMkdirAll(t, badSrc)
	_ = os.Symlink("../../etc/passwd", filepath.Join(badSrc, "bad.lnk"))
	cRunner := &mockCommandRunner{infoOut: `{"rootless":true}`}
	cBE := NewContainerBackend(ContainerConfig{
		Runtime:     "podman",
		StateDir:    filepath.Join(tmp, "c-state"),
		HostHomeDir: filepath.Join(tmp, "c-state", "forbid-home", "work"),
		Runner:      cRunner,
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
	})
	if _, err := cBE.Provision(ctx, spi.SandboxSpec{LeaseID: "esc-src", WorkspaceDir: badSrc}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape copying escaping symlink, got %v", err)
	}
	if _, err := cBE.Provision(ctx, spi.SandboxSpec{LeaseID: "forbid-home"}); !errors.Is(err, ErrForbiddenMount) {
		t.Fatalf("expected ErrForbiddenMount rollback, got %v", err)
	}
	// ReapOrphans when ps fails & when container is younger than MaxAge.
	psFailRunner := &mockCommandRunner{
		infoOut: `{"rootless":true}`,
		psOut:   "",
	}
	cPS := NewContainerBackend(ContainerConfig{
		Runtime:  "podman",
		Runner:   &psErrRunner{},
		LookPath: func(name string) (string, error) { return "/usr/bin/" + name, nil },
	})
	if rep, err := cPS.ReapOrphans(ctx, spi.ReapPolicy{}); err != nil || len(rep.Errors) == 0 {
		t.Fatalf("expected ps error recorded in ReapReport, got %+v err=%v", rep, err)
	}
	_ = psFailRunner

	// 2. Registry & Manager edge paths: NewManager(nil, ...), safeProbe bare error & bare unavailable,
	// host gate ApprovalGate error & fail-closed audit sink failure, buildProxyConfig CIDRs/quotas,
	// reapStateDirOrphans active lease skipping + lease-referenced proxy socket removal + missing StateDir.
	defMgr := NewManager(nil, Config{})
	if defMgr.effectiveStateDir() == "" {
		t.Fatal("effectiveStateDir should fall back to temp dir")
	}

	reg := NewRegistry()
	bare1 := &bareErrBackend{probeErr: errors.New("bare probe failure"), reapErr: errors.New("reap boom"), diffErr: errors.New("diff boom")}
	bare2 := &bareErrBackend{}
	_ = reg.RegisterBackend("bare1", func() (spi.SandboxBackend, error) { return bare1, nil })
	_ = reg.RegisterBackend("bare2", func() (spi.SandboxBackend, error) { return bare2, nil })
	_, _, probes, err := reg.AutoSelect(ctx, []string{"", "bare1", "bare2"})
	if !errors.Is(err, spi.ErrSandboxBackendUnavailable) || len(probes) != 2 || probes[0].Reason != "bare probe failure" || probes[1].Reason != "unavailable" {
		t.Fatalf("unexpected bare probe diagnostics: %+v err=%v", probes, err)
	}

	okIso := &stubOSIsolator{probeRes: spi.ProbeResult{Available: true}}
	_ = reg.SetBackend(BackendLocalOS, func() (spi.SandboxBackend, error) { return NewLocalOSBackend(okIso), nil })

	// Host gate: ApprovalGate error -> HostNetworkApprovalError.
	mgrGateErr := NewManager(reg, Config{Backend: BackendLocalOS, AllowHostNetwork: true},
		WithAuditSink(audit.NewMemSink()),
		WithApprovalGate(ApprovalGateFunc(func(context.Context, events.ApprovalRequestPayload) (ApprovalDecision, error) {
			return ApprovalDecision{}, errors.New("approval timeout")
		})),
	)
	if _, err := mgrGateErr.Provision(ctx, spi.SandboxSpec{NetworkPolicy: spi.NetworkPolicyHost}); !errors.Is(err, ErrHostNetworkApprovalRequired) {
		t.Fatalf("expected HostNetworkApprovalError on gate error, got %v", err)
	}

	// Host gate: approved but high-risk audit sink fails -> fail-closed!
	mgrAuditFail := NewManager(reg, Config{Backend: BackendLocalOS, AllowHostNetwork: true},
		WithAuditSink(failingAuditSink{err: errors.New("audit disk full")}),
		WithApprovalGate(ApprovalGateFunc(func(context.Context, events.ApprovalRequestPayload) (ApprovalDecision, error) {
			return ApprovalDecision{Approved: true, ActorID: "admin"}, nil
		})),
	)
	if _, err := mgrAuditFail.Provision(ctx, spi.SandboxSpec{NetworkPolicy: spi.NetworkPolicyHost}); err == nil || !strings.Contains(err.Error(), "audit disk full") {
		t.Fatalf("expected fail-closed high-risk audit error, got %v", err)
	}

	// StateDir orphan reaping: active lease & active sock skipped, young file skipped, stale lease cleans referenced sock!
	stDir := filepath.Join(tmp, "mgr-reap")
	now := time.Now().UTC()
	mgrReap := NewManager(reg, Config{Backend: BackendLocalOS, StateDir: stDir}, WithClock(func() time.Time { return now }))
	activeH, err := mgrReap.Provision(ctx, spi.SandboxSpec{
		LeaseID:         "active-lease",
		SessionID:       "s1",
		OwnerID:         "o1",
		NetworkPolicy:   spi.NetworkPolicyAllowlistProxy,
		AllowDomains:    []string{"example.org"},
		AllowCIDRs:      []string{"203.0.113.0/24"},
		MaxEgressBytes:  1024,
		MaxIngressBytes: 2048,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgrReap.Teardown(ctx, activeH)
	// Add a young orphan sock (should be skipped due to MaxAge) and a stale lease referencing an external sock.
	youngSock := filepath.Join(stDir, "young.sock")
	mustWriteFile(t, youngSock, nil, 0o600)
	refSock := filepath.Join(tmp, "external-ref.sock")
	mustWriteFile(t, refSock, nil, 0o600)
	staleLease := filepath.Join(stDir, "dead-lease.lease.json")
	mustWriteFile(t, staleLease, []byte(`{"lease_id":"dead-lease","proxy_socket_path":"`+refSock+`"}`), 0o600)
	oldT := now.Add(-time.Hour)
	_ = os.Chtimes(staleLease, oldT, oldT)
	_ = os.Chtimes(activeH.ProxySocketPath, oldT, oldT)
	_ = os.Chtimes(filepath.Join(stDir, "active-lease.lease.json"), oldT, oldT)

	reps, err := mgrReap.ReapOrphans(ctx, spi.ReapPolicy{MaxAge: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(activeH.ProxySocketPath); err != nil {
		t.Fatal("active proxy socket must NOT be reaped")
	}
	if _, err := os.Stat(youngSock); err != nil {
		t.Fatal("young socket must NOT be reaped")
	}
	if _, err := os.Stat(refSock); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("socket referenced by stale lease should have been reaped")
	}
	_ = reps

	// Non-existent StateDir cleanly returns empty report.
	mgrNoDir := NewManager(NewRegistry(), Config{StateDir: filepath.Join(tmp, "does-not-exist")})
	if _, err := mgrNoDir.ReapOrphans(ctx, spi.ReapPolicy{}); err != nil {
		t.Fatalf("unexpected error on non-existent StateDir: %v", err)
	}

	// ApplyDiff with DiffModeDiscard directly & error from GetDiff.
	if res, err := mgrReap.ApplyDiff(ctx, "o1", "s1", "active-lease", ApplyDiffRequest{Mode: DiffModeDiscard}); err != nil || !res.Discarded {
		t.Fatalf("ApplyDiff discard failed: %+v err=%v", res, err)
	}
	// DiffOut error propagated through ApplyDiff modes.
	regDiffErr := NewRegistry()
	_ = regDiffErr.RegisterBackend("bad-diff", func() (spi.SandboxBackend, error) {
		return &diffFailBackend{stubOSIsolator: stubOSIsolator{probeRes: spi.ProbeResult{Available: true}}}, nil
	})
	mgrDiffErr := NewManager(regDiffErr, Config{Backend: "bad-diff"})
	dh, err := mgrDiffErr.Provision(ctx, spi.SandboxSpec{LeaseID: "d1", SessionID: "s1", OwnerID: "o1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []DiffApplyMode{DiffModePatchOnly, DiffModeMergeSelect, DiffModeBranchOut} {
		if _, err := mgrDiffErr.ApplyDiff(ctx, "o1", "s1", dh.LeaseID, ApplyDiffRequest{Mode: mode}); err == nil {
			t.Fatalf("expected DiffOut error for mode %s", mode)
		}
	}
	// parseSandboxRESTPath edge cases.
	if _, _, _, ok := parseSandboxRESTPath("/v1/sessions//sandboxes/l/diff"); ok {
		t.Fatal("expected false for empty sessionID")
	}
	if _, _, _, ok := parseSandboxRESTPath("/v1/sessions/s/sandboxes/l/other"); ok {
		t.Fatal("expected false for unknown action")
	}

	// 3. MergeSelect edge cases: added partial hunk, binary mod sha256 error, renamed missing sandbox file,
	// whole-file supersedes hunk_ids, empty hunk_ids slice, parseHunkLines noNewlineMarker on context & add,
	// abortStaging when destination parent path is blocked by regular file!
	pM := filepath.Join(tmp, "ms-parent")
	sM := filepath.Join(tmp, "ms-sandbox")
	mustMkdirAll(t, pM)
	mustMkdirAll(t, sM)
	mustWriteFile(t, filepath.Join(pM, "mod.bin"), []byte{0, 1}, 0o644)
	mustWriteFile(t, filepath.Join(pM, "renold.txt"), []byte("x"), 0o644)
	mustWriteFile(t, filepath.Join(pM, "blocker"), []byte("i am a file"), 0o644)
	mustWriteFile(t, filepath.Join(sM, "mod.bin"), []byte{0, 2}, 0o644)

	// Added partial hunk + whole-file superseding HunkIDs + empty HunkIDs entry.
	addDiff := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{
			{
				Path:     "partial-add.txt",
				FileKind: spi.DiffFileAdded,
				ModeNew:  0o644,
				Hunks:    []spi.DiffHunk{{HunkID: "ha1", OldStart: 0, OldLines: 0, NewStart: 1, NewLines: 1, Lines: []string{"+added-no-nl", noNewlineMarker}}},
			},
			{
				Path:     "whole-and-hunk.txt",
				FileKind: spi.DiffFileAdded,
				ModeNew:  0o644,
				Hunks:    []spi.DiffHunk{{HunkID: "hw1", OldStart: 0, OldLines: 0, NewStart: 1, NewLines: 1, Lines: []string{"+whole"}}},
			},
		},
	}
	if _, err := MergeSelect(ctx, pM, "", addDiff, Selection{
		Files:   []string{"whole-and-hunk.txt"},
		HunkIDs: map[string][]string{"partial-add.txt": {"ha1"}, "whole-and-hunk.txt": {"hw1"}, "ignored.txt": {}},
	}); err != nil {
		t.Fatalf("partial add merge failed: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(pM, "partial-add.txt")); string(b) != "added-no-nl" {
		t.Fatalf("unexpected partial-add.txt content: %q", string(b))
	}
	// Binary mod with bad SHA-256 in sandbox -> conflict.
	badBinMod := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{Path: "mod.bin", FileKind: spi.DiffFileModified, IsBinary: true, ContentSHA256: "wrong-sha"}},
	}
	if _, err := MergeSelect(ctx, pM, sM, badBinMod, Selection{All: true}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected binary mod sha256 conflict, got %v", err)
	}
	// Renamed file missing in sandboxDir -> conflict.
	badRen := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{Path: "missing-new.txt", OldPath: "renold.txt", FileKind: spi.DiffFileRenamed}},
	}
	if _, err := MergeSelect(ctx, pM, sM, badRen, Selection{All: true}); !errors.Is(err, spi.ErrConflict) {
		t.Fatalf("expected missing rename sandbox conflict, got %v", err)
	}
	// Destination inside regular file "blocker/child.txt" fails safely with ENOTDIR without mutating parent.
	blockedDiff := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{
			Path:     "blocker/child.txt",
			FileKind: spi.DiffFileAdded,
			ModeNew:  0o644,
			Hunks:    []spi.DiffHunk{{HunkID: "hb1", OldStart: 0, OldLines: 0, NewStart: 1, NewLines: 1, Lines: []string{"+x"}}},
		}},
	}
	if _, err := MergeSelect(ctx, pM, "", blockedDiff, Selection{All: true}); err == nil {
		t.Fatal("expected error when parent path component is a regular file")
	}
	// Read-only parent subdirectory triggers abortStaging cleanly during Mkdir/staging!
	roDir := filepath.Join(pM, "ro-dir")
	mustMkdirAll(t, roDir)
	_ = os.Chmod(roDir, 0o500)
	defer os.Chmod(roDir, 0o755)
	roDiff := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{
			Path:     "ro-dir/sub/child.txt",
			FileKind: spi.DiffFileAdded,
			ModeNew:  0o644,
			Hunks:    []spi.DiffHunk{{HunkID: "hro1", OldStart: 0, OldLines: 0, NewStart: 1, NewLines: 1, Lines: []string{"+x"}}},
		}},
	}
	if _, err := MergeSelect(ctx, pM, "", roDiff, Selection{All: true}); err == nil {
		t.Fatal("expected staging failure in read-only directory")
	}
	// Bad Path & bad OldPath in MergeSelect.
	if _, err := MergeSelect(ctx, pM, "", &spi.WorkspaceDiff{Files: []spi.DiffFile{{Path: "../evil.txt", FileKind: spi.DiffFileAdded}}}, Selection{All: true}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for bad Path, got %v", err)
	}
	if _, err := MergeSelect(ctx, pM, "", &spi.WorkspaceDiff{Files: []spi.DiffFile{{Path: "ok.txt", OldPath: "../evil.txt", FileKind: spi.DiffFileRenamed}}}, Selection{All: true}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for bad OldPath, got %v", err)
	}
	// parseHunkLines context noNewlineMarker & applySelectedHunks with empty selectedIDs.
	oldSeg, newSeg, err := parseHunkLines([]string{" ctx", noNewlineMarker})
	if err != nil || len(oldSeg) != 1 || oldSeg[0].hasNL || newSeg[0].hasNL {
		t.Fatalf("parseHunkLines context no-newline failed: old=%+v new=%+v err=%v", oldSeg, newSeg, err)
	}
	if out, _, err := applySelectedHunks([]byte("keep\n"), []spi.DiffHunk{{HunkID: "h1"}}, nil, false); err != nil || string(out) != "keep\n" {
		t.Fatalf("applySelectedHunks empty selection failed: %q err=%v", string(out), err)
	}

	// 4. BranchOut edge errors: invalid BaseCommitSHA, binary without SandboxDir/UnifiedPatch, nil ctx.
	gitDir := filepath.Join(tmp, "g-edge2")
	mustMkdirAll(t, gitDir)
	mustWriteFile(t, filepath.Join(gitDir, "init.txt"), []byte("hi\n"), 0o644)
	runGitCmd(t, gitDir, "init")
	runGitCmd(t, gitDir, "add", "-A")
	runGitCmd(t, gitDir, "commit", "-m", "init")
	if _, err := BranchOut(nil, gitDir, &spi.WorkspaceDiff{BaseCommitSHA: "deadbeefdeadbeef"}, "b-bad-base"); err == nil {
		t.Fatal("expected error for invalid BaseCommitSHA")
	}
	if _, err := BranchOut(ctx, gitDir, &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{Path: "no-bytes.bin", FileKind: spi.DiffFileAdded, IsBinary: true}},
	}, "b-nobin"); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for binary without bytes, got %v", err)
	}
	if _, err := BranchOut(ctx, gitDir, &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{Path: "../bad.txt", FileKind: spi.DiffFileAdded}},
	}, "b-badpath"); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for bad path in BranchOut, got %v", err)
	}
}

type psErrRunner struct{}

func (*psErrRunner) Run(_ context.Context, _ string, args []string, _ []byte) ([]byte, []byte, int, error) {
	if len(args) > 0 && args[0] == "info" {
		return []byte(`{"rootless":true}`), nil, 0, nil
	}
	return nil, []byte("ps failed"), 1, errors.New("ps failed")
}

type diffFailBackend struct{ stubOSIsolator }

func (*diffFailBackend) DiffOut(context.Context, spi.SandboxHandle) (*spi.WorkspaceDiff, error) {
	return nil, errors.New("diff failed")
}
