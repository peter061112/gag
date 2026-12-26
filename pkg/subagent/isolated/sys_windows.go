//go:build !unix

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
	return -1, -1, errors.New("socketpair unsupported on non-unix")
}

func sysWaitidNoWait(_ int, _ bool) (bool, error) {
	return false, errors.New("waitid(WNOWAIT) unsupported on non-unix")
}

func sysReapChild(_ int) error {
	return nil
}

func sysSignalProcessGroup(pgid int, sig syscall.Signal) error {
	return sysSignalPID(pgid, sig)
}

func sysSignalPID(pid int, _ syscall.Signal) error {
	if pid <= 0 {
		return nil
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}

func sysReflinkFile(_, _ string, _ os.FileMode) error {
	return errors.New("reflink unsupported on non-unix")
}

func sysProbeSeccompTSYNC() error {
	return errors.New("seccomp unsupported on non-unix")
}

func sysWritableDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

func setProcessGroup(_ *exec.Cmd) {}

func isQuotaErr(_ error) bool {
	return false
}
