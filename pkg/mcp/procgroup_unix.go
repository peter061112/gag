//go:build unix

package mcp

import (
	"os/exec"
	"syscall"
	"time"
)

func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killProcessGroup(pgid int, sigtermWait time.Duration) {
	if pgid <= 0 {
		return
	}
	if err := syscall.Kill(-pgid, syscall.SIGTERM); err != nil {
		// ESRCH means process group is already completely gone.
		if err == syscall.ESRCH {
			return
		}
	}
	if sigtermWait > 0 {
		deadline := time.Now().Add(sigtermWait)
		for time.Now().Before(deadline) {
			if err := syscall.Kill(-pgid, 0); err == syscall.ESRCH {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
}
