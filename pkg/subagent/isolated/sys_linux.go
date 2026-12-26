//go:build linux

package isolated

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func sysSyncFS(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Syncfs(fd)
}

func sysSocketpair() (int, int, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, -1, err
	}
	return fds[0], fds[1], nil
}

// sysWaitidNoWait checks whether pid has exited WITHOUT reaping it (WNOWAIT),
// preventing PID reuse while the caller inspects /proc/<pid>/stat.
func sysWaitidNoWait(pid int, nonBlocking bool) (exited bool, err error) {
	if pid <= 0 {
		return false, fmt.Errorf("invalid pid %d", pid)
	}
	var info unix.Siginfo
	opts := unix.WEXITED | unix.WNOWAIT
	if nonBlocking {
		opts |= unix.WNOHANG
	}
	for {
		err = unix.Waitid(unix.P_PID, pid, &info, opts, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			if errors.Is(err, unix.ECHILD) {
				return true, nil
			}
			return false, err
		}
		return info.Signo != 0 || info.Code != 0, nil
	}
}

func sysReapChild(pid int) error {
	if pid <= 0 {
		return nil
	}
	var status unix.WaitStatus
	for {
		_, err := unix.Wait4(pid, &status, 0, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.ECHILD) {
			return nil
		}
		return err
	}
}

func sysSignalProcessGroup(pgid int, sig syscall.Signal) error {
	if pgid <= 0 {
		return nil
	}
	err := unix.Kill(-pgid, unix.Signal(sig))
	if errors.Is(err, unix.ESRCH) {
		return syscall.ESRCH
	}
	return err
}

func sysReflinkFile(srcPath, dstPath string, mode os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode.Perm())
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = dst.Close()
		if !ok {
			_ = os.Remove(dstPath)
		}
	}()

	if err := unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())); err != nil {
		return err
	}
	ok = true
	return nil
}

func sysProbeSeccompTSYNC() error {
	// SECCOMP_GET_ACTION_AVAIL (2) checks kernel seccomp syscall availability without mutating process state.
	action := uint32(SeccompRetAllow)
	_, _, errno := unix.Syscall(
		unix.SYS_SECCOMP,
		2, // SECCOMP_GET_ACTION_AVAIL
		0,
		uintptr(unsafe.Pointer(&action)),
	)
	if errno == 0 {
		return nil
	}
	if errno == unix.ENOSYS {
		return fmt.Errorf("seccomp syscall unsupported: %w", errno)
	}
	// EPERM/EINVAL still confirms seccomp kernel interface exists; verify via prctl(PR_GET_SECCOMP).
	_, _, perr := unix.Syscall(unix.SYS_PRCTL, unix.PR_GET_SECCOMP, 0, 0)
	if perr != 0 {
		return fmt.Errorf("prctl(PR_GET_SECCOMP) failed: %w", perr)
	}
	return nil
}

func sysWritableDir(path string) bool {
	return unix.Access(path, unix.W_OK|unix.X_OK) == nil
}

// ToUnixSockFilters converts portable BPFFilter instructions to Linux unix.SockFilter.
func ToUnixSockFilters(in []BPFFilter) []unix.SockFilter {
	out := make([]unix.SockFilter, len(in))
	for i, ins := range in {
		out[i] = unix.SockFilter{
			Code: ins.Code,
			Jt:   ins.JT,
			Jf:   ins.JF,
			K:    ins.K,
		}
	}
	return out
}

func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func sysSignalPID(pid int, sig syscall.Signal) error {
	return syscall.Kill(pid, sig)
}

func isQuotaErr(err error) bool {
	return errors.Is(err, syscall.EDQUOT)
}
