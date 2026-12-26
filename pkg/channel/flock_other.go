//go:build !unix && !windows

package channel

import "os"

func tryLockFileExclusive(_ *os.File) error { return nil }
func isFlockBusyErr(_ error) bool           { return false }
func unlockFile(_ *os.File) error           { return nil }
