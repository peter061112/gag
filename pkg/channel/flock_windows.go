//go:build windows

package channel

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

const winLockOffsetHigh = 0x7FFFFFFF

func tryLockFileExclusive(f *os.File) error {
	ol := &windows.Overlapped{OffsetHigh: winLockOffsetHigh}
	return windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0,
		1,
		0,
		ol,
	)
}

func isFlockBusyErr(err error) bool {
	return errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

func unlockFile(f *os.File) error {
	ol := &windows.Overlapped{OffsetHigh: winLockOffsetHigh}
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}
