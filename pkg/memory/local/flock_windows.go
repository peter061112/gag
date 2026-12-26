//go:build windows

package local

import (
	"os"

	"golang.org/x/sys/windows"
)

const winLockOffsetHigh = 0x7FFFFFFF

func flockFile(f *os.File, exclusive bool) error {
	var flags uint32
	if exclusive {
		flags = windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	ol := &windows.Overlapped{OffsetHigh: winLockOffsetHigh}
	return windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, ol)
}

func unflockFile(f *os.File) error {
	ol := &windows.Overlapped{OffsetHigh: winLockOffsetHigh}
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}
