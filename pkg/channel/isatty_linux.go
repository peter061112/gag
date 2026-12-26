//go:build linux

package channel

import "golang.org/x/sys/unix"

// IsTerminalFD reports whether fd refers to a terminal / pseudo-TTY using unix.TCGETS ioctl.
func IsTerminalFD(fd uintptr) bool {
	_, err := unix.IoctlGetTermios(int(fd), unix.TCGETS)
	return err == nil
}
