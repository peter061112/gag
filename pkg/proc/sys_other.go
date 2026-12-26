//go:build !unix

package proc

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

func ptySysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{}
}

func setProcessGroup(_ *exec.Cmd) {}

func getProcessGroupID(pid int) (int, error) {
	return pid, nil
}

func terminatePGID(pgid int, _ time.Duration) string {
	if pgid <= 0 {
		return "none"
	}
	p, err := os.FindProcess(pgid)
	if err != nil {
		return "none"
	}
	if err := p.Kill(); err != nil {
		return "none"
	}
	return "SIGKILL"
}
