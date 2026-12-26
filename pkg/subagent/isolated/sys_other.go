//go:build unix && !linux

package isolated

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func sysSyncFS(_ string) error {
	return nil
}

func sysSocketpair() (int, int, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1, -1, err
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	return fds[0], fds[1], nil
}

func sysWaitidNoWait(_ int, _ bool) (bool, error) {
	return false, errors.New("waitid(WNOWAIT) unsupported on non-linux")
}

func sysReapChild(pid int) error {
	if pid <= 0 {
		return nil
	}
	var status syscall.WaitStatus
	_, err := syscall.Wait4(pid, &status, 0, nil)
	if errors.Is(err, syscall.ECHILD) {
		return nil
	}
	return err
}

func sysSignalProcessGroup(pgid int, sig syscall.Signal) error {
	if pgid <= 0 {
		return nil
	}
	return syscall.Kill(-pgid, sig)
}

func sysReflinkFile(_, _ string, _ os.FileMode) error {
	return syscall.ENOTSUP
}

func sysProbeSeccompTSYNC() error {
	return errors.New("seccomp unsupported on non-linux")
}

func sysWritableDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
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
