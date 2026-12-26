//go:build !linux

package isolated

import (
	"net"
	"os"
)

// verifyUDSPeerCred is a no-op on non-Linux platforms where Linux SO_PEERCRED is absent.
func verifyUDSPeerCred(_ net.Conn, _ uint32) error {
	return nil
}

func currentEffectiveUID() uint32 {
	uid := os.Geteuid()
	if uid < 0 {
		return 0
	}
	return uint32(uid)
}
