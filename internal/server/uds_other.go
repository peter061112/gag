//go:build !linux

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// PeerCred holds OS-verified Unix Domain Socket peer credentials.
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

func listenUnixSecure(sockPath string, _ *uint32) (net.Listener, error) {
	clean := filepath.Clean(strings.TrimSpace(sockPath))
	if clean == "" || clean == "." || clean == "/" {
		return nil, fmt.Errorf("%w: invalid unix socket path %q", ErrInvalidConfig, sockPath)
	}
	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return nil, fmt.Errorf("server: create unix socket dir: %w", err)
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
	ln.SetUnlinkOnClose(true)
	return ln, nil
}

func attachConnPeerCred(ctx context.Context, _ net.Conn) context.Context {
	return ctx
}
