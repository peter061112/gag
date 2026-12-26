//go:build !unix

package cluster

import "os"

func killProcessGroup(pgid int) {
	if pgid <= 0 {
		return
	}
	if p, err := os.FindProcess(pgid); err == nil {
		_ = p.Kill()
	}
}
