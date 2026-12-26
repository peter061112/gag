//go:build windows

package channel

import "golang.org/x/sys/windows"

// IsTerminalFD reports whether fd refers to a Windows console handle.
func IsTerminalFD(fd uintptr) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(fd), &mode) == nil
}
