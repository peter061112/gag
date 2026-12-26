//go:build linux

package isolated

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"

	"github.com/peter061112/gag/pkg/spi"
)

var (
	linuxUserNSProbeOnce sync.Once
	linuxUserNSProbeErr  error
)

// probeLinuxUserNS verifies whether the running Linux kernel and security policy
// (e.g., AppArmor / container seccomp) allow unprivileged user+mount+uts+ipc+net
// namespace creation with UID/GID mappings. The result is cached per process.
func probeLinuxUserNS() error {
	linuxUserNSProbeOnce.Do(func() {
		linuxUserNSProbeErr = runLinuxUserNSProbe()
	})
	return linuxUserNSProbeErr
}

func runLinuxUserNSProbe() error {
	if err := defaultCheckUserNS(); err != nil {
		return err
	}
	trueBin, err := exec.LookPath("true")
	if err != nil {
		trueBin = "/bin/true"
	}
	uid := os.Getuid()
	gid := os.Getgid()
	cmd := exec.Command(trueBin)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWNS | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: uid, HostID: uid, Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: gid, HostID: gid, Size: 1},
		},
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("unprivileged Linux namespace exec probe failed: %w", err)
	}
	return nil
}

// buildPlatformIsolatedCommand constructs the OS-isolated *exec.Cmd on Linux.
// When namespace isolation is enabled via rt.Plan (LinuxNS / Seccomp) or strict mode,
// it wires real kernel namespace clone flags (CLONE_NEWUSER|CLONE_NEWUTS|CLONE_NEWIPC|
// CLONE_NEWNS and CLONE_NEWNET unless NetworkPolicyHost) plus unprivileged UID/GID
// mappings and Setpgid=true onto SysProcAttr.
func buildPlatformIsolatedCommand(
	rt *SandboxRuntime,
	command []string,
	workerEnv []string,
	workDir string,
	strict bool,
) (*exec.Cmd, error) {
	if rt != nil && strings.TrimSpace(rt.SeatbeltPath) != "" {
		return BuildSeatbeltCommand(rt.SeatbeltPath, command, workerEnv, workDir)
	}

	cmd := exec.Command(command[0], command[1:]...)
	cmd.Dir = workDir
	cmd.Env = workerEnv

	attr := &syscall.SysProcAttr{
		Setpgid: true,
	}

	wantNS := strict
	netPolicy := spi.NetworkPolicyNone
	if rt != nil && rt.Plan != nil {
		if rt.Plan.LinuxNS != nil {
			if rt.Plan.LinuxNS.Enabled || rt.Plan.LinuxNS.CloneFlags != 0 {
				wantNS = true
			}
			if rt.Plan.LinuxNS.NetworkPolicy != "" {
				netPolicy = rt.Plan.LinuxNS.NetworkPolicy
			}
		}
		if rt.Plan.Seccomp != nil && rt.Plan.Seccomp.Enabled {
			wantNS = true
		}
	}
	if rt != nil && rt.Spec.NetworkPolicy != "" {
		netPolicy = rt.Spec.NetworkPolicy
	}

	if wantNS {
		cloneFlags := uintptr(syscall.CLONE_NEWUSER | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWNS)
		if netPolicy != spi.NetworkPolicyHost {
			cloneFlags |= syscall.CLONE_NEWNET
		}
		uid := os.Getuid()
		gid := os.Getgid()
		attr.Cloneflags = cloneFlags
		attr.UidMappings = []syscall.SysProcIDMap{
			{ContainerID: uid, HostID: uid, Size: 1},
		}
		attr.GidMappings = []syscall.SysProcIDMap{
			{ContainerID: gid, HostID: gid, Size: 1},
		}
	}

	cmd.SysProcAttr = attr
	return cmd, nil
}
