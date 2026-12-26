//go:build linux

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// PeerCred holds OS-verified Unix Domain Socket peer credentials extracted via SO_PEERCRED.
type PeerCred struct {
	PID int32
	UID uint32
	GID uint32
}

type peerCredContextKey struct{}

// PeerCredFromContext extracts the OS-verified UDS PeerCred attached to a request context.
func PeerCredFromContext(ctx context.Context) (PeerCred, bool) {
	if ctx == nil {
		return PeerCred{}, false
	}
	pc, ok := ctx.Value(peerCredContextKey{}).(PeerCred)
	return pc, ok
}

type udsPeerCredConn struct {
	*net.UnixConn
	cred PeerCred
}

type udsPeerCredListener struct {
	*net.UnixListener
	sockPath    string
	expectedUID uint32
}

func listenUnixSecure(sockPath string, expectedUID *uint32) (net.Listener, error) {
	clean := filepath.Clean(strings.TrimSpace(sockPath))
	if clean == "" || clean == "." || clean == "/" {
		return nil, fmt.Errorf("%w: invalid unix socket path %q", ErrInvalidConfig, sockPath)
	}
	parentDir := filepath.Dir(clean)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return nil, fmt.Errorf("server: create unix socket dir: %w", err)
	}
	// Harden parent directory permissions to 0700 before bind(2) when owned by this process
	// (avoiding shared system roots like /tmp) so other local users cannot race bind->chmod.
	if pInfo, statErr := os.Stat(parentDir); statErr == nil && pInfo.IsDir() {
		if st, ok := pInfo.Sys().(*syscall.Stat_t); ok && st.Uid == uint32(os.Getuid()) && pInfo.Mode().Perm() != 0o700 {
			if filepath.Clean(parentDir) != filepath.Clean(os.TempDir()) && filepath.Clean(parentDir) != "/" {
				if chErr := os.Chmod(parentDir, 0o700); chErr != nil {
					return nil, fmt.Errorf("server: chmod 0700 unix socket dir %q: %w", parentDir, chErr)
				}
			}
		}
	}
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%w: path %q exists and is not a unix socket", ErrInvalidConfig, clean)
		}
		if err := os.Remove(clean); err != nil {
			return nil, fmt.Errorf("server: remove stale unix socket %q: %w", clean, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("server: stat unix socket %q: %w", clean, err)
	}

	addr, err := net.ResolveUnixAddr("unix", clean)
	if err != nil {
		return nil, fmt.Errorf("server: resolve unix addr %q: %w", clean, err)
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("server: listen unix %q: %w", clean, err)
	}
	if err := os.Chmod(clean, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(clean)
		return nil, fmt.Errorf("server: chmod 0600 unix socket %q: %w", clean, err)
	}

	uid := uint32(os.Getuid())
	if expectedUID != nil {
		uid = *expectedUID
	}
	ln.SetUnlinkOnClose(true)
	return &udsPeerCredListener{
		UnixListener: ln,
		sockPath:     clean,
		expectedUID:  uid,
	}, nil
}

func (l *udsPeerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.UnixListener.AcceptUnix()
		if err != nil {
			return nil, err
		}
		cred, credErr := readUnixPeerCred(conn)
		if credErr != nil || cred.UID != l.expectedUID {
			_ = conn.Close()
			continue
		}
		return &udsPeerCredConn{UnixConn: conn, cred: cred}, nil
	}
}

func readUnixPeerCred(conn *net.UnixConn) (PeerCred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}
	var (
		ucred  *unix.Ucred
		sysErr error
	)
	ctrlErr := raw.Control(func(fd uintptr) {
		ucred, sysErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if ctrlErr != nil {
		return PeerCred{}, ctrlErr
	}
	if sysErr != nil {
		return PeerCred{}, sysErr
	}
	if ucred == nil {
		return PeerCred{}, syscall.EINVAL
	}
	return PeerCred{
		PID: ucred.Pid,
		UID: ucred.Uid,
		GID: ucred.Gid,
	}, nil
}

func attachConnPeerCred(ctx context.Context, c net.Conn) context.Context {
	if uc, ok := c.(*udsPeerCredConn); ok {
		return context.WithValue(ctx, peerCredContextKey{}, uc.cred)
	}
	return ctx
}
