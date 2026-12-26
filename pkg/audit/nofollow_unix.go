//go:build unix

package audit

import "syscall"

func openNoFollowFlag() int {
	return syscall.O_NOFOLLOW
}
