//go:build unix

package config

import (
	"os"
	"syscall"
)

func statDevIno(path string) (devIno, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return devIno{}, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return devIno{}, false
	}
	return devIno{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true
}
