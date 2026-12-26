//go:build windows

package react

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

const winDAGLockOffsetHigh = 0x7FFFFFFF

func acquireFlockWithTimeout(f *os.File, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		ol := &windows.Overlapped{OffsetHigh: winDAGLockOffsetHigh}
		err := windows.LockFileEx(
			windows.Handle(f.Fd()),
			windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
			0,
			1,
			0,
			ol,
		)
		if err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return fmt.Errorf("react: flock failed: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: timed out waiting for exclusive lock on %s", ErrSessionLocked, f.Name())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func unlockFlock(f *os.File) error {
	ol := &windows.Overlapped{OffsetHigh: winDAGLockOffsetHigh}
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}
