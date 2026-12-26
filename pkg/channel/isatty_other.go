//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly && !windows

package channel

// IsTerminalFD defaults to false on platforms without termios or Windows console APIs.
func IsTerminalFD(_ uintptr) bool {
	return false
}
