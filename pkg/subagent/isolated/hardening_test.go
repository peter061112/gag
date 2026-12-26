package isolated

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

func TestHardening_C1_WorkDirContainmentAndBuildIsolatedCommand(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	wsDir := filepath.Join(root, "ws")
	outsideDir := filepath.Join(root, "outside")
	writeFileHelper(t, filepath.Join(wsDir, "sub", "hello.txt"), "hi\n", 0o644)
	writeFileHelper(t, filepath.Join(outsideDir, "secret.txt"), "nope\n", 0o644)

	cgRoot := filepath.Join(root, "cg")
	metrics, _ := NewMetrics(telemetry.NewRegistry(), nil)
	cowMgr := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(root, "sbx"),
		TmpfsRoot:   filepath.Join(root, "tmpfs"),
		Hooks: CoWBackendHooks{
			GOOS:           "linux",
			ProbeReflink:   func(_ context.Context, _ string) error { return syscall.ENOTSUP },
			ProbeOverlayFS: func(_ context.Context, _ string) error { return syscall.EPERM },
		},
	})
	iso := NewOSIsolator(OSIsolatorConfig{
		GOOS:        "linux",
		LinuxProbes: healthyLinuxProbes(cgRoot),
		Metrics:     metrics,
	})
	backend := NewIsolatedBackend(IsolatedBackendConfig{
		CoW:      cowMgr,
		Isolator: iso,
		LeaseDir: filepath.Join(root, "leases"),
		Metrics:  metrics,
		Audit:    NewAuditLogger(nil, nil),
	})

	h, err := backend.Provision(ctx, spi.SandboxSpec{
		LeaseID:          "c1-wd-test",
		SessionID:        "sess-c1",
		WorkspaceDir:     wsDir,
		IsolationBackend: "copy",
		NetworkPolicy:    spi.NetworkPolicyNone,
	})
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	defer backend.Teardown(ctx, h)

	rt, ok := backend.Runtime(h.LeaseID)
	if !ok {
		t.Fatalf("missing active runtime")
	}

	// Create a symlink inside ClonePath pointing outside ClonePath.
	escapeLink := filepath.Join(rt.Workspace.ClonePath, "escape-dir")
	if err := os.Symlink(outsideDir, escapeLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	// 1. Valid relative and absolute subdirs inside ClonePath succeed.
	res, err := backend.Exec(ctx, h, spi.ExecRequest{
		Command: []string{"/bin/sh", "-c", "pwd"},
		WorkDir: "sub",
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("valid subdir WorkDir failed: res=%+v err=%v", res, err)
	}
	realSub, _ := filepath.EvalSymlinks(filepath.Join(rt.Workspace.ClonePath, "sub"))
	if strings.TrimSpace(string(res.Stdout)) != realSub {
		t.Fatalf("expected pwd=%q, got %q", realSub, strings.TrimSpace(string(res.Stdout)))
	}

	// 2. Escaping WorkDir attempts MUST fail closed with ErrWorkDirEscape / spi.ErrSymlinkEscape.
	badWorkDirs := []struct {
		name string
		dir  string
	}{
		{"dotdot_traversal", "../../outside"},
		{"abs_outside", outsideDir},
		{"symlink_escape", escapeLink},
		{"rel_symlink_escape", "escape-dir"},
		{"nul_byte", "sub\x00bad"},
		{"nonexistent", "does-not-exist"},
		{"file_not_dir", filepath.Join("sub", "hello.txt")},
	}
	for _, tc := range badWorkDirs {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			_, execErr := backend.Exec(ctx, h, spi.ExecRequest{
				Command: []string{"/bin/true"},
				WorkDir: tc.dir,
			})
			if execErr == nil {
				t.Fatalf("WorkDir %q (%s) must be rejected", tc.dir, tc.name)
			}
			if !errors.Is(execErr, ErrWorkDirEscape) || !errors.Is(execErr, spi.ErrSymlinkEscape) {
				t.Fatalf("expected ErrWorkDirEscape/spi.ErrSymlinkEscape for %q, got %v", tc.dir, execErr)
			}
		})
	}

	// 3. BuildIsolatedCommand Seatbelt wrapping (macOS runtime).
	sbPath := filepath.Join(root, "sandbox.sb")
	writeFileHelper(t, sbPath, "(version 1)\n(deny default)\n", 0o600)
	macRT := &SandboxRuntime{
		Workspace:    rt.Workspace,
		SeatbeltPath: sbPath,
		Plan:         &IsolationPlan{Platform: "darwin", SeatbeltProfile: "(version 1)\n"},
	}
	macCmd, err := BuildIsolatedCommand(macRT, spi.ExecRequest{
		Command: []string{"/bin/echo", "mac-ok"},
		WorkDir: "sub",
	}, []string{"PATH=/usr/bin"}, true)
	if err != nil {
		t.Fatalf("BuildIsolatedCommand darwin seatbelt: %v", err)
	}
	if len(macCmd.Args) < 6 || macCmd.Args[0] != "sandbox-exec" || macCmd.Args[1] != "-f" || macCmd.Args[2] != sbPath || macCmd.Args[3] != "--" || macCmd.Args[4] != "/bin/echo" {
		t.Fatalf("expected sandbox-exec -f <profile> -- <cmd>, got args=%v", macCmd.Args)
	}
	if _, err := BuildSeatbeltCommand("", []string{"/bin/true"}, nil, root); err == nil {
		t.Fatalf("BuildSeatbeltCommand with empty profile must fail")
	}
	if _, err := BuildIsolatedCommand(nil, spi.ExecRequest{Command: []string{"/bin/true"}}, nil, true); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("BuildIsolatedCommand nil runtime expected ErrInvalidArgument, got %v", err)
	}
	if _, err := BuildIsolatedCommand(rt, spi.ExecRequest{}, nil, true); !errors.Is(err, spi.ErrInvalidArgument) {
		t.Fatalf("BuildIsolatedCommand empty command expected ErrInvalidArgument, got %v", err)
	}
	if _, err := BuildIsolatedCommand(rt, spi.ExecRequest{Command: []string{"/bin/true"}, WorkDir: "../../outside"}, nil, true); !errors.Is(err, ErrWorkDirEscape) {
		t.Fatalf("BuildIsolatedCommand escaping WorkDir expected ErrWorkDirEscape, got %v", err)
	}
	if _, err := resolveContainedWorkDir("", ""); !errors.Is(err, ErrWorkDirEscape) {
		t.Fatalf("resolveContainedWorkDir empty clonePath expected ErrWorkDirEscape, got %v", err)
	}
	if _, err := resolveContainedWorkDir(filepath.Join(root, "missing-clone"), ""); !errors.Is(err, ErrWorkDirEscape) {
		t.Fatalf("resolveContainedWorkDir missing clonePath expected ErrWorkDirEscape, got %v", err)
	}

	// 4. Strict kernel isolation fails closed when userns probe fails (no silent downgrade!).
	strictBackend := NewIsolatedBackend(IsolatedBackendConfig{
		CoW:                          cowMgr,
		Isolator:                     iso,
		LeaseDir:                     filepath.Join(root, "leases-strict"),
		IsolationMode:                IsolationStrict,
		RequireStrictKernelIsolation: true,
		ProbeLinuxUserNS:             func() error { return errors.New("apparmor userns denied") },
		Metrics:                      metrics,
		Audit:                        NewAuditLogger(nil, nil),
	})
	sh, err := strictBackend.Provision(ctx, spi.SandboxSpec{
		LeaseID:          "c1-strict-fail",
		SessionID:        "sess-c1",
		WorkspaceDir:     wsDir,
		IsolationBackend: "copy",
		NetworkPolicy:    spi.NetworkPolicyNone,
	})
	if err != nil {
		t.Fatalf("strict Provision: %v", err)
	}
	defer strictBackend.Teardown(ctx, sh)

	if _, err := strictBackend.Exec(ctx, sh, spi.ExecRequest{Command: []string{"/bin/true"}}); !errors.Is(err, ErrSandboxPrereqUnavailable) {
		t.Fatalf("expected ErrSandboxPrereqUnavailable under strict mode when userns probe fails, got %v", err)
	}

	// 4b. Exec with SeatbeltPath set routes through BuildIsolatedCommand -> BuildSeatbeltCommand.
	rt.SeatbeltPath = sbPath
	_, sbExecErr := backend.Exec(ctx, h, spi.ExecRequest{Command: []string{"/bin/true"}})
	rt.SeatbeltPath = ""
	if runtime.GOOS == "linux" && sbExecErr == nil {
		t.Fatalf("expected sandbox-exec launch error on linux when SeatbeltPath is set")
	}

	// 4c. Exec with ProbeLinuxUserNS returning nil routes through BuildIsolatedCommand on Linux.
	if runtime.GOOS == "linux" {
		nsBackend := NewIsolatedBackend(IsolatedBackendConfig{
			CoW:              cowMgr,
			Isolator:         iso,
			LeaseDir:         filepath.Join(root, "leases-ns"),
			ProbeLinuxUserNS: func() error { return nil },
			Metrics:          metrics,
		})
		nh, err := nsBackend.Provision(ctx, spi.SandboxSpec{
			LeaseID:          "c1-ns-route",
			SessionID:        "sess-c1",
			WorkspaceDir:     wsDir,
			IsolationBackend: "copy",
			NetworkPolicy:    spi.NetworkPolicyNone,
		})
		if err != nil {
			t.Fatalf("nsBackend Provision: %v", err)
		}
		defer nsBackend.Teardown(ctx, nh)
		// On hosts with AppArmor userns restrictions, cmd.Start returns EPERM; on open kernels it returns ExitCode 0.
		_, _ = nsBackend.Exec(ctx, nh, spi.ExecRequest{Command: []string{"/bin/true"}})
	}

	// 5. RequireCgroup fail-closed when AttachPID fails (and when CgroupPath is empty on Linux).
	if runtime.GOOS == "linux" {
		cgFailBackend := NewIsolatedBackend(IsolatedBackendConfig{
			CoW:              cowMgr,
			Isolator:         iso,
			LeaseDir:         filepath.Join(root, "leases-cgfail"),
			RequireCgroup:    true,
			ProbeLinuxUserNS: func() error { return errors.New("probe skip for cgroup test") },
			Metrics:          metrics,
			Audit:            NewAuditLogger(nil, nil),
		})
		ch, err := cgFailBackend.Provision(ctx, spi.SandboxSpec{
			LeaseID:          "c1-cg-fail",
			SessionID:        "sess-c1",
			WorkspaceDir:     wsDir,
			IsolationBackend: "copy",
			NetworkPolicy:    spi.NetworkPolicyNone,
		})
		if err != nil {
			t.Fatalf("cgFail Provision: %v", err)
		}
		defer cgFailBackend.Teardown(ctx, ch)

		crt, _ := cgFailBackend.Runtime(ch.LeaseID)
		// Replace cgroup.procs with a directory so AttachPID fails deterministically!
		procsAsDir := filepath.Join(crt.CgroupPath, "cgroup.procs")
		if err := os.MkdirAll(procsAsDir, 0o755); err != nil {
			t.Fatalf("mkdir cgroup.procs: %v", err)
		}
		if _, err := cgFailBackend.Exec(ctx, ch, spi.ExecRequest{Command: []string{"/bin/sleep", "5"}}); !errors.Is(err, ErrSandboxPrereqUnavailable) {
			t.Fatalf("expected ErrSandboxPrereqUnavailable when RequireCgroup AttachPID fails, got %v", err)
		}
		// Empty CgroupPath under RequireCgroup also fails closed immediately.
		crt.CgroupPath = ""
		if _, err := cgFailBackend.Exec(ctx, ch, spi.ExecRequest{Command: []string{"/bin/true"}}); !errors.Is(err, ErrSandboxPrereqUnavailable) {
			t.Fatalf("expected ErrSandboxPrereqUnavailable when RequireCgroup has empty CgroupPath, got %v", err)
		}
	}
}

func TestHardening_H2_MergeBackRejectsSymlinkAndPathEscapes(t *testing.T) {
	ctx := context.Background()

	// 1. Malicious sandbox symlink pointing to /tmp/outside -> rejected with ZERO host file modification!
	root := t.TempDir()
	parentDir := filepath.Join(root, "parent")
	cloneDir := filepath.Join(root, "clone")
	outsideDir := filepath.Join(root, "outside")
	writeFileHelper(t, filepath.Join(parentDir, "keep.txt"), "original-host-content\n", 0o644)
	writeFileHelper(t, filepath.Join(outsideDir, "victim.txt"), "untouched\n", 0o644)

	baseSnap, err := CaptureTreeSnapshot(parentDir)
	if err != nil {
		t.Fatal(err)
	}
	writeFileHelper(t, filepath.Join(cloneDir, "keep.txt"), "modified-by-sandbox\n", 0o644)
	if err := os.Symlink(filepath.Join(outsideDir, "victim.txt"), filepath.Join(cloneDir, "evil-abs.link")); err != nil {
		t.Fatal(err)
	}

	ws := &CoWWorkspace{
		LeaseID:      "h2-abs-sym",
		SessionID:    "sess-h2",
		ParentDir:    parentDir,
		ClonePath:    cloneDir,
		BaseSnapshot: baseSnap,
	}
	if _, err := ApplyMergeStrategy(ctx, ws, nil, MergeOptions{Strategy: MergeStrategyMergeBack}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected spi.ErrSymlinkEscape for absolute symlink, got %v", err)
	}
	// Verify ZERO host file modification!
	gotKeep, _ := os.ReadFile(filepath.Join(parentDir, "keep.txt"))
	if string(gotKeep) != "original-host-content\n" {
		t.Fatalf("host file keep.txt was mutated despite symlink rejection: %q", string(gotKeep))
	}
	if _, err := os.Lstat(filepath.Join(parentDir, "evil-abs.link")); !os.IsNotExist(err) {
		t.Fatalf("evil-abs.link must not exist in parentDir")
	}

	// 2. Escaping relative symlink (../../outside/victim.txt) -> rejected with zero host mutation.
	_ = os.Remove(filepath.Join(cloneDir, "evil-abs.link"))
	if err := os.Symlink("../../outside/victim.txt", filepath.Join(cloneDir, "evil-rel.link")); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyMergeStrategy(ctx, ws, nil, MergeOptions{Strategy: MergeStrategyMergeBack}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected spi.ErrSymlinkEscape for escaping relative symlink, got %v", err)
	}
	gotKeep, _ = os.ReadFile(filepath.Join(parentDir, "keep.txt"))
	if string(gotKeep) != "original-host-content\n" {
		t.Fatalf("host file keep.txt was mutated on relative symlink escape: %q", string(gotKeep))
	}

	// 3. Pre-existing symlink directory in parentDir pointing to outsideDir -> rejected before writing outsideDir/pwned.txt!
	parent2 := filepath.Join(root, "parent2")
	clone2 := filepath.Join(root, "clone2")
	writeFileHelper(t, filepath.Join(parent2, "ok.txt"), "safe\n", 0o644)
	if err := os.Symlink(outsideDir, filepath.Join(parent2, "linked")); err != nil {
		t.Fatal(err)
	}
	snap2, err := CaptureTreeSnapshot(parent2)
	if err != nil {
		t.Fatal(err)
	}
	writeFileHelper(t, filepath.Join(clone2, "ok.txt"), "safe\n", 0o644)
	writeFileHelper(t, filepath.Join(clone2, "linked", "pwned.txt"), "pwned\n", 0o644)
	ws2 := &CoWWorkspace{
		LeaseID:      "h2-ancestor-sym",
		SessionID:    "sess-h2",
		ParentDir:    parent2,
		ClonePath:    clone2,
		BaseSnapshot: snap2,
	}
	if _, err := ApplyMergeStrategy(ctx, ws2, nil, MergeOptions{Strategy: MergeStrategyMergeBack}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected spi.ErrSymlinkEscape for symlink ancestor traversal, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(outsideDir, "pwned.txt")); !os.IsNotExist(err) {
		t.Fatalf("outsideDir/pwned.txt MUST NOT be created via symlink ancestor traversal")
	}

	// 4. Direct unit checks on validateMergeRelPath, validateMergeSymlinkTarget, and validateMergeSafety.
	for _, bad := range []string{"", "   ", "/etc/passwd", "../evil", "a/../b", "a/./b", "a\\b", "a\x00b", ".git/config"} {
		if err := validateMergeRelPath(bad); !errors.Is(err, spi.ErrSymlinkEscape) {
			t.Fatalf("validateMergeRelPath(%q) expected spi.ErrSymlinkEscape, got %v", bad, err)
		}
	}
	for _, badTgt := range []string{"", "/etc/passwd", "../escape", "sub/../../escape", ".git/HEAD", "bad\x00target"} {
		if err := validateMergeSymlinkTarget("link", badTgt); !errors.Is(err, spi.ErrSymlinkEscape) {
			t.Fatalf("validateMergeSymlinkTarget(%q) expected spi.ErrSymlinkEscape, got %v", badTgt, err)
		}
	}
	if err := validateMergeSymlinkTarget("sub/link", "../ok.txt"); err != nil {
		t.Fatalf("valid intra-workspace symlink rejected: %v", err)
	}
	// Symlink introduced at ancestor path of another op in same diff.
	badDiff := &spi.WorkspaceDiff{
		Files: []spi.DiffFile{
			{Path: "dir", FileKind: spi.DiffFileAdded, IsSymlink: true, SymlinkTarget: "other"},
			{Path: "dir/child.txt", FileKind: spi.DiffFileAdded},
		},
	}
	if err := validateMergeSafety(parentDir, "", badDiff); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected spi.ErrSymlinkEscape when diff introduces symlink ancestor, got %v", err)
	}
	// Additional validateMergeSafety & verifyNoSymlinkAncestors branches:
	// bad OldPath, deleted entry, non-dir ancestor, symlink target mismatch vs clone, missing clone file.
	if err := validateMergeSafety(parentDir, "", &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{Path: "ok.txt", OldPath: "../escape", FileKind: spi.DiffFileRenamed}},
	}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for bad OldPath, got %v", err)
	}
	if err := validateMergeSafety(parent2, "", &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{Path: "ok.txt", OldPath: "linked/old.txt", FileKind: spi.DiffFileRenamed}},
	}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for symlink ancestor in OldPath, got %v", err)
	}
	if err := validateMergeSafety(parentDir, "", &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{Path: "keep.txt", FileKind: spi.DiffFileDeleted}},
	}); err != nil {
		t.Fatalf("valid deleted file should pass validateMergeSafety, got %v", err)
	}
	if err := validateMergeSafety(parentDir, "", &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{Path: "bad.link", FileKind: spi.DiffFileAdded, IsSymlink: true, SymlinkTarget: "/etc/passwd"}},
	}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for bad diff SymlinkTarget, got %v", err)
	}
	if err := verifyNoSymlinkAncestors(parentDir, "keep.txt/child.txt"); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape when ancestor is a regular file, got %v", err)
	}
	mismatchClone := filepath.Join(root, "mismatch-clone")
	if err := os.MkdirAll(mismatchClone, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("keep.txt", filepath.Join(mismatchClone, "m.link")); err != nil {
		t.Fatal(err)
	}
	if err := validateMergeSafety(parentDir, mismatchClone, &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{Path: "m.link", FileKind: spi.DiffFileAdded, IsSymlink: true, SymlinkTarget: "other.txt"}},
	}); !errors.Is(err, spi.ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape for symlink target mismatch vs clone, got %v", err)
	}
	if err := validateMergeSafety(parentDir, mismatchClone, &spi.WorkspaceDiff{
		Files: []spi.DiffFile{{Path: "missing.txt", FileKind: spi.DiffFileAdded}},
	}); err == nil {
		t.Fatalf("expected error for missing clone file in validateMergeSafety")
	}
}

func TestHardening_H3_UDSBrokerIgnoresForgedPrincipalAndEnforces0700Dir(t *testing.T) {
	ctx := context.Background()
	parentPrinc := spi.Principal{
		Subject:    "alice",
		TenantID:   "tenant-alice",
		Roles:      []spi.Role{spi.RoleUser},
		AuthType:   spi.AuthTypeOIDCJWT,
		Visibility: spi.VisibilityDefault,
	}

	// Pre-create UDS parent dir with overly permissive 0755 mode (L-4).
	udsDir, err := os.MkdirTemp("", "iso-uds-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(udsDir) })
	if err := os.Chmod(udsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(udsDir, "broker.sock")

	broker, err := NewUDSBroker(sockPath, &parentPrinc)
	if err != nil {
		t.Fatalf("NewUDSBroker: %v", err)
	}
	defer broker.Close()

	// Verify parent dir was tightened to 0700 BEFORE listen and socket is 0600 (L-4).
	dfi, err := os.Stat(udsDir)
	if err != nil || dfi.Mode().Perm() != 0o700 {
		t.Fatalf("expected UDS parent dir tightened to 0700, got %04o err=%v", dfi.Mode().Perm(), err)
	}
	sfi, err := os.Stat(sockPath)
	if err != nil || sfi.Mode().Perm() != 0o600 {
		t.Fatalf("expected UDS socket mode 0600, got %04o err=%v", sfi.Mode().Perm(), err)
	}

	var gotPrinc spi.Principal
	var gotOK bool
	broker.Handle("whoami", func(hctx context.Context, _ json.RawMessage) (any, error) {
		gotPrinc, gotOK = spi.PrincipalFromContext(hctx)
		return map[string]any{
			"subject":   gotPrinc.Subject,
			"tenant_id": gotPrinc.TenantID,
			"roles":     gotPrinc.Roles,
		}, nil
	})

	// Connect with a forged worker Principal claiming RoleGlobalAdmin + foreign TenantID!
	forgedPrinc := spi.Principal{
		Subject:  "evil-attacker",
		TenantID: "victim-tenant",
		Roles:    []spi.Role{spi.RoleGlobalAdmin},
		AuthType: spi.AuthTypeOIDCJWT,
	}
	forgedCtx := spi.ContextWithPrincipal(ctx, forgedPrinc)
	workerPeer, err := DialUDS(sockPath, &forgedPrinc)
	if err != nil {
		t.Fatalf("DialUDS: %v", err)
	}
	defer workerPeer.Close()

	var resp map[string]any
	if err := workerPeer.Call(forgedCtx, "whoami", nil, &resp); err != nil {
		t.Fatalf("workerPeer.Call: %v", err)
	}
	if !gotOK {
		t.Fatalf("handler did not receive principal")
	}
	if gotPrinc.Subject != "alice" || gotPrinc.TenantID != "tenant-alice" {
		t.Fatalf("forged principal leaked! got=%+v want alice/tenant-alice", gotPrinc)
	}
	if len(gotPrinc.Roles) != 1 || gotPrinc.Roles[0] != spi.RoleUser {
		t.Fatalf("forged RoleGlobalAdmin leaked! got roles=%v", gotPrinc.Roles)
	}

	// Verify socket symlink path and non-directory parent path are rejected.
	symSock := filepath.Join(udsDir, "sym.sock")
	if err := os.Symlink(filepath.Join(udsDir, "target"), symSock); err != nil {
		t.Fatal(err)
	}
	if _, err := NewUDSBroker(symSock, &parentPrinc); err == nil {
		t.Fatalf("NewUDSBroker must reject symlink socketPath")
	}
	notADir := filepath.Join(udsDir, "regular-file")
	writeFileHelper(t, notADir, "x", 0o600)
	if _, err := NewUDSBroker(filepath.Join(notADir, "x.sock"), &parentPrinc); err == nil {
		t.Fatalf("NewUDSBroker must reject regular file parent")
	}

	// Verify peerCredCheck rejection closes unauthorized UDS connections immediately.
	denyDir, err := os.MkdirTemp("", "iso-deny-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(denyDir) })
	sockDeny := filepath.Join(denyDir, "deny.sock")
	denyBroker, err := NewUDSBroker(sockDeny, &parentPrinc)
	if err != nil {
		t.Fatal(err)
	}
	defer denyBroker.Close()
	denyBroker.setPeerCredCheck(func(_ net.Conn, _ uint32) error {
		return errors.New("uid mismatch")
	})
	deniedPeer, err := DialUDS(sockDeny, &forgedPrinc)
	if err != nil {
		t.Fatal(err)
	}
	defer deniedPeer.Close()
	callCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := deniedPeer.Call(callCtx, "whoami", nil, &resp); err == nil {
		t.Fatalf("expected peer with failed peerCredCheck to be disconnected")
	}
}

func TestHardening_L5_CoWLeaseIDValidationAndConcurrentProbeReflink(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	wsDir := filepath.Join(root, "ws")
	writeFileHelper(t, filepath.Join(wsDir, "a.txt"), "hello\n", 0o644)

	cowMgr := NewCoWManager(CoWManagerConfig{
		SandboxRoot: filepath.Join(root, "sbx"),
		TmpfsRoot:   filepath.Join(root, "tmpfs"),
	})

	badLeaseIDs := []string{"", ".", "..", "../escape", "a/b", `a\b`, "bad..id", "space id"}
	for _, bad := range badLeaseIDs {
		if _, err := cowMgr.Prepare(ctx, "sess", bad, wsDir, BackendCopy); !errors.Is(err, ErrInvalidLayout) {
			t.Fatalf("Prepare(%q) expected ErrInvalidLayout, got %v", bad, err)
		}
		if _, err := cowMgr.sandboxDirForLease(wsDir, bad); !errors.Is(err, ErrInvalidLayout) {
			t.Fatalf("sandboxDirForLease(%q) expected ErrInvalidLayout, got %v", bad, err)
		}
		if _, err := cowMgr.volatileRootForLease(wsDir, bad); !errors.Is(err, ErrInvalidLayout) {
			t.Fatalf("volatileRootForLease(%q) expected ErrInvalidLayout, got %v", bad, err)
		}
	}

	// Provision also rejects invalid spec.LeaseID fail-closed.
	backend := NewIsolatedBackend(IsolatedBackendConfig{
		CoW:      cowMgr,
		Isolator: NewOSIsolator(OSIsolatorConfig{GOOS: "linux", LinuxProbes: healthyLinuxProbes(filepath.Join(root, "cg"))}),
		LeaseDir: filepath.Join(root, "leases"),
	})
	if _, err := backend.Provision(ctx, spi.SandboxSpec{
		LeaseID:          "../escape",
		SessionID:        "sess",
		WorkspaceDir:     wsDir,
		IsolationBackend: "copy",
	}); !errors.Is(err, ErrInvalidLayout) {
		t.Fatalf("IsolatedBackend.Provision bad leaseID expected ErrInvalidLayout, got %v", err)
	}

	// Concurrent probeReflink calls must never race on a shared ".reflink-probe" dir.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = cowMgr.probeReflink(ctx, wsDir)
		}()
	}
	wg.Wait()

	// probeReflink rejects SandboxRoot inside workspaceDir.
	badProbeCoW := NewCoWManager(CoWManagerConfig{SandboxRoot: filepath.Join(wsDir, "inside")})
	if err := badProbeCoW.probeReflink(ctx, wsDir); !errors.Is(err, ErrInvalidLayout) {
		t.Fatalf("probeReflink inside workspace expected ErrInvalidLayout, got %v", err)
	}
	// probeReflink with empty SandboxRoot uses default os.TempDir safely.
	defProbeCoW := NewCoWManager(CoWManagerConfig{})
	_ = defProbeCoW.probeReflink(ctx, wsDir)
}
