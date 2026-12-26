//go:build darwin || freebsd || openbsd || netbsd || dragonfly

package channel

import "golang.org/x/sys/unix"

// IsTerminalFD reports whether fd refers to a terminal / pseudo-TTY using unix.TIOCGETA ioctl.
func IsTerminalFD(fd uintptr) bool {
	_, err := unix.IoctlGetTermios(int(fd), unix.TIOCGETA)
	return err == nil
}
