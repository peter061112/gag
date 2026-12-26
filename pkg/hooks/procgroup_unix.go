//go:build unix

package hooks

import (
	"os/exec"
	"syscall"
)

func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func signalProcessGroupTerm(pgid int) {
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
}

func signalProcessGroupKill(pgid int) {
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
}
