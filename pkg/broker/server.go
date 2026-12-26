package broker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ServerConfig configures the standalone gag-ro-broker Server supporting
// either TCP ("tcp") or owner-only 0600 Unix Domain Socket ("unix") listeners.
type ServerConfig struct {
	Network           string // "tcp" (default) or "unix"
	Addr              string // e.g. "127.0.0.1:0" or "/path/to/broker.sock"
	ReadHeaderTimeout time.Duration
	IdleTimeout       time.Duration
}

// Server runs Broker as a standalone sidecar listener over TCP or 0600 UDS.
type Server struct {
	broker  *Broker
	cfg     ServerConfig
	httpSrv *http.Server

	mu       sync.Mutex
	listener net.Listener
	udsPath  string
	started  bool
	doneCh   chan struct{}
}

// NewServer creates a standalone Server wrapping b.
func NewServer(b *Broker, cfg ServerConfig) (*Server, error) {
	if b == nil {
		return nil, fmt.Errorf("%w: nil broker", ErrInvalidConfig)
	}
	netType := strings.ToLower(strings.TrimSpace(cfg.Network))
	addr := strings.TrimSpace(cfg.Addr)
	if strings.HasPrefix(addr, "unix://") {
		netType = "unix"
		addr = strings.TrimPrefix(addr, "unix://")
	} else if strings.HasPrefix(addr, "tcp://") {
		netType = "tcp"
		addr = strings.TrimPrefix(addr, "tcp://")
	}
	if netType == "" {
		netType = "tcp"
	}
	if netType != "tcp" && netType != "unix" {
		return nil, fmt.Errorf("%w: unsupported listener network %q", ErrInvalidConfig, netType)
	}
	if addr == "" {
		return nil, fmt.Errorf("%w: listener address is required", ErrInvalidConfig)
	}

	readHdrTimeout := cfg.ReadHeaderTimeout
	if readHdrTimeout <= 0 {
		readHdrTimeout = 10 * time.Second
	}
	idleTimeout := cfg.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = 60 * time.Second
	}

	cfg.Network = netType
	cfg.Addr = addr
	return &Server{
		broker: b,
		cfg:    cfg,
		httpSrv: &http.Server{
			Handler:           b,
			ReadHeaderTimeout: readHdrTimeout,
			IdleTimeout:       idleTimeout,
		},
	}, nil
}

// Start binds the configured TCP or 0600 UDS listener and begins serving in a
// background goroutine. Call Shutdown or Close to stop cleanly.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("broker: server already started")
	}

	var (
		ln  net.Listener
		err error
	)
	if s.cfg.Network == "unix" {
		ln, err = listenSecureUDS(s.cfg.Addr)
		if err != nil {
			return err
		}
		s.udsPath = s.cfg.Addr
	} else {
		ln, err = net.Listen("tcp", s.cfg.Addr)
		if err != nil {
			return fmt.Errorf("broker: listen tcp %q: %w", s.cfg.Addr, err)
		}
	}

	s.listener = ln
	s.started = true
	s.doneCh = make(chan struct{})
	go func() {
		defer close(s.doneCh)
		_ = s.httpSrv.Serve(ln)
	}()
	return nil
}

// Addr returns the bound listener address once started.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Shutdown gracefully drains active HTTP requests, closes the listener,
// removes any managed UDS socket file, and closes idle upstream connections.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	started := s.started
	udsPath := s.udsPath
	doneCh := s.doneCh
	s.mu.Unlock()

	if !started {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	err := s.httpSrv.Shutdown(ctx)
	if doneCh != nil {
		<-doneCh
	}
	if udsPath != "" {
		_ = os.Remove(udsPath)
	}
	_ = s.broker.Close()
	return err
}

// Close immediately closes the server listener and cleans up UDS state.
func (s *Server) Close() error {
	s.mu.Lock()
	started := s.started
	udsPath := s.udsPath
	doneCh := s.doneCh
	s.mu.Unlock()

	if !started {
		return nil
	}
	err := s.httpSrv.Close()
	if doneCh != nil {
		<-doneCh
	}
	if udsPath != "" {
		_ = os.Remove(udsPath)
	}
	_ = s.broker.Close()
	return err
}

func listenSecureUDS(sockPath string) (net.Listener, error) {
	parent := filepath.Dir(sockPath)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, fmt.Errorf("broker: create uds dir %q: %w", parent, err)
	}
	pfi, err := os.Lstat(parent)
	if err != nil {
		return nil, fmt.Errorf("broker: lstat uds dir %q: %w", parent, err)
	}
	if pfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: symlink UDS parent dir %q is forbidden", ErrInvalidConfig, parent)
	}
	if !pfi.IsDir() {
		return nil, fmt.Errorf("%w: UDS parent %q is not a directory", ErrInvalidConfig, parent)
	}
	// Enforce 0700 on parent dir BEFORE net.Listen("unix", ...) to eliminate TOCTOU socket exposure (L-4).
	if err := os.Chmod(parent, 0o700); err != nil {
		return nil, fmt.Errorf("broker: chmod 0700 uds dir %q: %w", parent, err)
	}
	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: symlink UDS path %q is forbidden", ErrInvalidConfig, sockPath)
		}
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%w: UDS path %q exists and is not a socket", ErrInvalidConfig, sockPath)
		}
		if rmErr := os.Remove(sockPath); rmErr != nil {
			return nil, fmt.Errorf("broker: remove stale socket %q: %w", sockPath, rmErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("broker: listen unix %q: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("broker: chmod 0600 %q: %w", sockPath, err)
	}
	return ln, nil
}
