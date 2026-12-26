//go:build !unix

package workspace

import (
	"io/fs"
	"os"
	"os/exec"
)

func fileDirKey(_ fs.FileInfo) (dirKey, bool) {
	return dirKey{}, false
}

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
