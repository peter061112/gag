//go:build linux

package isolated

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// verifyUDSPeerCred enforces Linux SO_PEERCRED UID verification on an accepted
// AF_UNIX connection, rejecting any peer whose UID does not match expectedUID.
func verifyUDSPeerCred(conn net.Conn, expectedUID uint32) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("isolated: expected *net.UnixConn for SO_PEERCRED, got %T", conn)
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("isolated: get raw unix conn for SO_PEERCRED: %w", err)
	}
	var cred *unix.Ucred
	var sockErr error
	ctrlErr := rawConn.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if ctrlErr != nil {
		return fmt.Errorf("isolated: syscall control SO_PEERCRED: %w", ctrlErr)
	}
	if sockErr != nil {
		return fmt.Errorf("isolated: getsockopt SO_PEERCRED: %w", sockErr)
	}
	if cred == nil {
		return fmt.Errorf("isolated: empty SO_PEERCRED result")
	}
	if cred.Uid != expectedUID {
		return fmt.Errorf("isolated: UDS peer UID %d rejected (expected %d)", cred.Uid, expectedUID)
	}
	return nil
}

func currentEffectiveUID() uint32 {
	return uint32(os.Geteuid())
}
