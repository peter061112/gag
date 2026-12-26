//go:build unix

package workspace

import (
	"io/fs"
	"os/exec"
	"syscall"
)

func fileDirKey(info fs.FileInfo) (dirKey, bool) {
	if info == nil {
		return dirKey{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return dirKey{}, false
	}
	return dirKey{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true
}

func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func signalProcessGroupTerm(pgid int) {
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
}

func signalProcessGroupKill(pgid int) {
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
}
