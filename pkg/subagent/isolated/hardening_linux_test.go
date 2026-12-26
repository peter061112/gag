//go:build linux

package isolated

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/peter061112/gag/pkg/spi"
)

func TestHardening_Linux_BuildIsolatedCommandSysProcAttrAndPeerCred(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	cloneDir := filepath.Join(root, "clone")
	if err := os.MkdirAll(cloneDir, 0o755); err != nil {
		t.Fatal(err)
	}

	nsSpec := BuildLinuxNamespaceSpec(cloneDir, spi.NetworkPolicyNone, DefaultTmpfsMaxBytes, "")
	seccomp := DefaultSeccompPolicy()
	if !nsSpec.Enabled || !seccomp.Enabled {
		t.Fatalf("expected LinuxNS.Enabled and Seccomp.Enabled to default true")
	}

	rt := &SandboxRuntime{
		Spec: spi.SandboxSpec{
			LeaseID:       "linux-iso-1",
			NetworkPolicy: spi.NetworkPolicyNone,
		},
		Workspace: &CoWWorkspace{
			ClonePath: cloneDir,
		},
		Plan: &IsolationPlan{
			Platform: "linux",
			LinuxNS:  &nsSpec,
			Seccomp:  &seccomp,
		},
	}

	cmd, err := BuildIsolatedCommand(rt, spi.ExecRequest{
		Command: []string{"/bin/echo", "isolated"},
	}, []string{"PATH=/usr/bin"}, true)
	if err != nil {
		t.Fatalf("BuildIsolatedCommand linux strict: %v", err)
	}
	if cmd.SysProcAttr == nil {
		t.Fatalf("expected non-nil SysProcAttr")
	}
	wantFlags := uintptr(syscall.CLONE_NEWUSER | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWNS | syscall.CLONE_NEWNET)
	if cmd.SysProcAttr.Cloneflags != wantFlags {
		t.Fatalf("Cloneflags = 0x%x, want 0x%x", cmd.SysProcAttr.Cloneflags, wantFlags)
	}
	if !cmd.SysProcAttr.Setpgid {
		t.Fatalf("expected Setpgid=true")
	}
	uid := os.Getuid()
	gid := os.Getgid()
	if len(cmd.SysProcAttr.UidMappings) != 1 || cmd.SysProcAttr.UidMappings[0].ContainerID != uid || cmd.SysProcAttr.UidMappings[0].HostID != uid || cmd.SysProcAttr.UidMappings[0].Size != 1 {
		t.Fatalf("unexpected UidMappings: %+v", cmd.SysProcAttr.UidMappings)
	}
	if len(cmd.SysProcAttr.GidMappings) != 1 || cmd.SysProcAttr.GidMappings[0].ContainerID != gid || cmd.SysProcAttr.GidMappings[0].HostID != gid || cmd.SysProcAttr.GidMappings[0].Size != 1 {
		t.Fatalf("unexpected GidMappings: %+v", cmd.SysProcAttr.GidMappings)
	}

	// Host network policy omits CLONE_NEWNET while preserving user/uts/ipc/mnt namespaces.
	nsHost := BuildLinuxNamespaceSpec(cloneDir, spi.NetworkPolicyHost, DefaultTmpfsMaxBytes, "")
	rtHost := &SandboxRuntime{
		Spec:      spi.SandboxSpec{LeaseID: "linux-iso-host", NetworkPolicy: spi.NetworkPolicyHost},
		Workspace: &CoWWorkspace{ClonePath: cloneDir},
		Plan:      &IsolationPlan{Platform: "linux", LinuxNS: &nsHost},
	}
	cmdHost, err := BuildIsolatedCommand(rtHost, spi.ExecRequest{Command: []string{"/bin/true"}}, nil, true)
	if err != nil {
		t.Fatalf("BuildIsolatedCommand host net: %v", err)
	}
	wantHostFlags := uintptr(syscall.CLONE_NEWUSER | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWNS)
	if cmdHost.SysProcAttr.Cloneflags != wantHostFlags {
		t.Fatalf("host-net Cloneflags = 0x%x, want 0x%x", cmdHost.SysProcAttr.Cloneflags, wantHostFlags)
	}

	// If kernel permits unprivileged userns on this host, verify real isolated execution succeeds!
	if probeErr := probeLinuxUserNS(); probeErr == nil {
		wsDir := filepath.Join(root, "ws-real")
		writeFileHelper(t, filepath.Join(wsDir, "ok.txt"), "ok\n", 0o644)
		backend := NewIsolatedBackend(IsolatedBackendConfig{
			CoW: NewCoWManager(CoWManagerConfig{
				SandboxRoot: filepath.Join(root, "sbx-real"),
				TmpfsRoot:   filepath.Join(root, "tmpfs-real"),
			}),
			Isolator:                     NewOSIsolator(OSIsolatorConfig{GOOS: "linux", LinuxProbes: healthyLinuxProbes(filepath.Join(root, "cg-real"))}),
			LeaseDir:                     filepath.Join(root, "leases-real"),
			IsolationMode:                IsolationStrict,
			RequireStrictKernelIsolation: true,
		})
		h, err := backend.Provision(ctx, spi.SandboxSpec{
			LeaseID:          "real-ns-exec",
			SessionID:        "sess-real",
			WorkspaceDir:     wsDir,
			IsolationBackend: "copy",
			NetworkPolicy:    spi.NetworkPolicyNone,
		})
		if err != nil {
			t.Fatalf("real userns Provision: %v", err)
		}
		defer backend.Teardown(ctx, h)
		res, err := backend.Exec(ctx, h, spi.ExecRequest{Command: []string{"/bin/echo", "ns-ok"}})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("real userns Exec failed: res=%+v err=%v", res, err)
		}
	}

	// Verify Linux SO_PEERCRED UID check on real AF_UNIX connection.
	pcDir, err := os.MkdirTemp("", "iso-pc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pcDir) })
	sockPath := filepath.Join(pcDir, "pc.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr == nil {
			accepted <- c
		}
	}()
	cli, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srvConn := <-accepted
	defer srvConn.Close()

	if err := verifyUDSPeerCred(srvConn, currentEffectiveUID()); err != nil {
		t.Fatalf("verifyUDSPeerCred matching UID failed: %v", err)
	}
	if err := verifyUDSPeerCred(srvConn, currentEffectiveUID()+1); err == nil {
		t.Fatalf("verifyUDSPeerCred mismatched UID must fail")
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if err := verifyUDSPeerCred(c1, currentEffectiveUID()); err == nil {
		t.Fatalf("verifyUDSPeerCred non-UnixConn must fail")
	}
}
