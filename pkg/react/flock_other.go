//go:build !unix && !windows

package react

import (
	"os"
	"time"
)

func acquireFlockWithTimeout(_ *os.File, _ time.Duration) error { return nil }
func unlockFlock(_ *os.File) error                              { return nil }
