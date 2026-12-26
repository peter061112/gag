//go:build unix

package policy

import "syscall"

func openNoFollowFlag() int {
	return syscall.O_NOFOLLOW
}
