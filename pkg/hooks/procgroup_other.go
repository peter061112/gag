//go:build !unix

package hooks

import (
	"os"
	"os/exec"
)

func setProcessGroup(_ *exec.Cmd) {}

func signalProcessGroupTerm(pgid int) {
	if pgid <= 0 {
		return
	}
	if p, err := os.FindProcess(pgid); err == nil {
		_ = p.Kill()
	}
}

func signalProcessGroupKill(pgid int) {
	signalProcessGroupTerm(pgid)
}
