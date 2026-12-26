//go:build !unix

package mcp

import (
	"os"
	"os/exec"
	"time"
)

func setProcessGroup(_ *exec.Cmd) {}

func killProcessGroup(pgid int, _ time.Duration) {
	if pgid <= 0 {
		return
	}
	if p, err := os.FindProcess(pgid); err == nil {
		_ = p.Kill()
	}
}
