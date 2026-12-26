//go:build unix

package proc

import (
	"errors"
	"os/exec"
	"syscall"
	"time"
)

func ptySysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true, Setctty: true}
}

func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func getProcessGroupID(pid int) (int, error) {
	return syscall.Getpgid(pid)
}

func terminatePGID(pgid int, grace time.Duration) string {
	if pgid <= 0 {
		return "none"
	}
	if err := syscall.Kill(-pgid, syscall.SIGTERM); errors.Is(err, syscall.ESRCH) {
		return "none"
	}
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if len(ListProcessGroupMembers(pgid)) == 0 {
			return "SIGTERM"
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	killDeadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(killDeadline) {
		if len(ListProcessGroupMembers(pgid)) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	return "SIGKILL"
}
