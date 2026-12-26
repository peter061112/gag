package isolated

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// MaxRPCFrameBytes is the hard 8 MiB maximum NDJSON line size on the UDS RPC bus.
const MaxRPCFrameBytes = 8 * 1024 * 1024

// TraceMeta carries W3C Trace Context fields inside UDS JSON-RPC frames (_trace)
// so workers NEVER receive TRACEPARENT or TRACESTATE via os.Environ().
type TraceMeta struct {
	TraceParent string `json:"traceparent,omitempty"`
	TraceState  string `json:"tracestate,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error payload.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("rpc error (%d): %s", e.Code, e.Message)
}

// RPCMessage is the NDJSON envelope exchanged bidirectionally between parent
// UDSBroker and isolated worker over AF_UNIX socketpair or 0600 UDS.
type RPCMessage struct {
	JSONRPC   string          `json:"jsonrpc"`
	ID        string          `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *RPCError       `json:"error,omitempty"`
	Principal *spi.Principal  `json:"principal,omitempty"`
	Trace     *TraceMeta      `json:"_trace,omitempty"`
}

// RPCHandler handles one incoming UDS JSON-RPC method invocation.
// ctx is hydrated with W3C TraceContext (from _trace) and read-only Principal.
type RPCHandler func(ctx context.Context, params json.RawMessage) (any, error)

// RPCPeer implements bidirectional 8 MiB-bounded NDJSON JSON-RPC 2.0 over an AF_UNIX net.Conn.
type RPCPeer struct {
	conn         net.Conn
	maxFrame     atomic.Int64
	defaultPrinc *spi.Principal

	handlersMu sync.RWMutex
	handlers   map[string]RPCHandler

	writeMu sync.Mutex
	pendMu  sync.Mutex
	pending map[string]chan RPCMessage
	seq     atomic.Uint64

	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	handlerWG sync.WaitGroup
	closeOnce sync.Once
	lastErrMu sync.Mutex
	lastErr   error
}

// NewRPCPeer creates and starts a bidirectional RPCPeer over an already-connected AF_UNIX conn.
func NewRPCPeer(conn net.Conn, principal *spi.Principal) *RPCPeer {
	ctx, cancel := context.WithCancel(context.Background())
	var pCopy *spi.Principal
	if principal != nil {
		c := principal.Clone()
		pCopy = &c
	}
	p := &RPCPeer{
		conn:         conn,
		defaultPrinc: pCopy,
		handlers:     make(map[string]RPCHandler),
		pending:      make(map[string]chan RPCMessage),
		ctx:          ctx,
		cancel:       cancel,
		done:         make(chan struct{}),
	}
	p.maxFrame.Store(MaxRPCFrameBytes)
	go p.readLoop()
	return p
}

// SetMaxFrameBytes configures the maximum NDJSON line size in bytes (capped at MaxRPCFrameBytes).
func (p *RPCPeer) SetMaxFrameBytes(n int) {
	if n <= 0 || n > MaxRPCFrameBytes {
		n = MaxRPCFrameBytes
	}
	p.maxFrame.Store(int64(n))
}

// Handle registers an RPC method handler.
func (p *RPCPeer) Handle(method string, h RPCHandler) {
	p.handlersMu.Lock()
	defer p.handlersMu.Unlock()
	p.handlers[method] = h
}

// Call invokes method on the remote peer, propagating W3C _trace and read-only Principal
// from ctx inside the RPC frame (never via environment variables).
func (p *RPCPeer) Call(ctx context.Context, method string, params any, resultDst any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("marshal rpc params %q: %w", method, err)
		}
		rawParams = b
	}

	id := strconv.FormatUint(p.seq.Add(1), 10)
	ch := make(chan RPCMessage, 1)

	p.pendMu.Lock()
	select {
	case <-p.done:
		p.pendMu.Unlock()
		return errors.New("isolated: UDS RPC connection closed")
	default:
		p.pending[id] = ch
	}
	p.pendMu.Unlock()

	defer func() {
		p.pendMu.Lock()
		delete(p.pending, id)
		p.pendMu.Unlock()
	}()

	msg := RPCMessage{
		JSONRPC:   "2.0",
		ID:        id,
		Method:    method,
		Params:    rawParams,
		Principal: p.resolvePrincipal(ctx),
		Trace:     traceMetaFromContext(ctx),
	}
	if err := p.writeMessage(msg); err != nil {
		return err
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			if err := p.LastError(); err != nil {
				return err
			}
			return io.ErrUnexpectedEOF
		}
		if resp.Error != nil {
			return resp.Error
		}
		if resultDst != nil && len(resp.Result) > 0 {
			if err := json.Unmarshal(resp.Result, resultDst); err != nil {
				return fmt.Errorf("unmarshal rpc result %q: %w", method, err)
			}
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-p.done:
		if err := p.LastError(); err != nil {
			return err
		}
		return io.ErrUnexpectedEOF
	}
}

// LastError returns the read-loop termination error if any (e.g. ErrFrameTooLarge).
func (p *RPCPeer) LastError() error {
	p.lastErrMu.Lock()
	defer p.lastErrMu.Unlock()
	return p.lastErr
}

// Close shuts down the UDS connection and waits for active handlers to finish.
func (p *RPCPeer) Close() error {
	var cerr error
	p.closeOnce.Do(func() {
		p.cancel()
		if p.conn != nil {
			cerr = p.conn.Close()
		}
		<-p.done
		p.handlerWG.Wait()
	})
	return cerr
}

func (p *RPCPeer) resolvePrincipal(ctx context.Context) *spi.Principal {
	if pr, ok := spi.PrincipalFromContext(ctx); ok {
		cp := pr.Clone()
		return &cp
	}
	if p.defaultPrinc != nil {
		cp := p.defaultPrinc.Clone()
		return &cp
	}
	return nil
}

func (p *RPCPeer) writeMessage(msg RPCMessage) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal rpc message: %w", err)
	}
	maxBytes := int(p.maxFrame.Load())
	if len(raw)+1 > maxBytes {
		return &CodedError{
			Code:    CodeFrameTooLarge,
			Message: fmt.Sprintf("outgoing UDS RPC frame %d bytes exceeds %d bytes", len(raw)+1, maxBytes),
		}
	}
	line := append(raw, '\n')
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_, err = p.conn.Write(line)
	return err
}

func (p *RPCPeer) readLoop() {
	defer func() {
		p.pendMu.Lock()
		for id, ch := range p.pending {
			close(ch)
			delete(p.pending, id)
		}
		p.pendMu.Unlock()
		close(p.done)
	}()

	br := bufio.NewReaderSize(p.conn, 64*1024)
	for {
		line, err := readLineBounded(br, func() int { return int(p.maxFrame.Load()) })
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				p.lastErrMu.Lock()
				p.lastErr = err
				p.lastErrMu.Unlock()
				_ = p.conn.Close()
			}
			return
		}
		if len(line) == 0 {
			continue
		}
		var msg RPCMessage
		if uerr := json.Unmarshal(line, &msg); uerr != nil {
			p.lastErrMu.Lock()
			p.lastErr = fmt.Errorf("decode UDS RPC frame: %w", uerr)
			p.lastErrMu.Unlock()
			_ = p.conn.Close()
			return
		}

		// Incoming request.
		if msg.Method != "" {
			p.handlerWG.Add(1)
			go func(req RPCMessage) {
				defer p.handlerWG.Done()
				p.dispatchRequest(req)
			}(msg)
			continue
		}

		// Incoming response.
		if msg.ID != "" {
			p.pendMu.Lock()
			ch, ok := p.pending[msg.ID]
			if ok {
				delete(p.pending, msg.ID)
			}
			p.pendMu.Unlock()
			if ok {
				ch <- msg
			}
		}
	}
}

func (p *RPCPeer) dispatchRequest(req RPCMessage) {
	reqCtx := p.ctx
	if req.Trace != nil {
		reqCtx = contextWithTraceMeta(reqCtx, *req.Trace)
	}
	// NEVER trust worker/peer-supplied req.Principal!
	// ALWAYS bind the spawning parent session's authenticated p.defaultPrinc.
	if p.defaultPrinc != nil {
		reqCtx = spi.ContextWithPrincipal(reqCtx, p.defaultPrinc.Clone())
	}

	p.handlersMu.RLock()
	h, ok := p.handlers[req.Method]
	p.handlersMu.RUnlock()

	resp := RPCMessage{
		JSONRPC: "2.0",
		ID:      req.ID,
		Trace:   traceMetaFromContext(reqCtx),
	}
	if !ok {
		resp.Error = &RPCError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)}
		if req.ID != "" {
			_ = p.writeMessage(resp)
		}
		return
	}

	out, err := h(reqCtx, req.Params)
	if req.ID == "" {
		return
	}
	if err != nil {
		resp.Error = &RPCError{Code: -32000, Message: err.Error()}
	} else if out != nil {
		raw, merr := json.Marshal(out)
		if merr != nil {
			resp.Error = &RPCError{Code: -32603, Message: merr.Error()}
		} else {
			resp.Result = raw
		}
	}
	_ = p.writeMessage(resp)
}

func readLineBounded(r *bufio.Reader, maxBytesFn func() int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		maxBytes := maxBytesFn()
		if len(buf)+len(frag) > maxBytes {
			return nil, &CodedError{
				Code:    CodeFrameTooLarge,
				Message: fmt.Sprintf("incoming UDS RPC line exceeded %d bytes", maxBytes),
			}
		}
		buf = append(buf, frag...)
		if err == nil {
			// Strip trailing \n / \r\n.
			n := len(buf)
			if n > 0 && buf[n-1] == '\n' {
				n--
			}
			if n > 0 && buf[n-1] == '\r' {
				n--
			}
			return buf[:n], nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(buf) > 0 {
			return buf, nil
		}
		return nil, err
	}
}

func traceMetaFromContext(ctx context.Context) *TraceMeta {
	meta := make(map[string]any, 2)
	telemetry.InjectRPCMeta(ctx, meta)
	tp, _ := meta["traceparent"].(string)
	ts, _ := meta["tracestate"].(string)
	if tp == "" && ts == "" {
		return nil
	}
	return &TraceMeta{
		TraceParent: tp,
		TraceState:  ts,
	}
}

func contextWithTraceMeta(ctx context.Context, tm TraceMeta) context.Context {
	meta := make(map[string]any, 2)
	if tm.TraceParent != "" {
		meta["traceparent"] = tm.TraceParent
	}
	if tm.TraceState != "" {
		meta["tracestate"] = tm.TraceState
	}
	return telemetry.ExtractRPCMeta(ctx, meta)
}

// NewSocketPairPeers creates a connected (parent, worker) pair of RPCPeers over
// an anonymous OS AF_UNIX socketpair — zero filesystem path and zero env secrets.
func NewSocketPairPeers(principal *spi.Principal) (parent *RPCPeer, worker *RPCPeer, err error) {
	fd0, fd1, err := sysSocketpair()
	if err != nil {
		return nil, nil, fmt.Errorf("create AF_UNIX socketpair: %w", err)
	}
	f0 := os.NewFile(uintptr(fd0), "gag-uds-parent")
	f1 := os.NewFile(uintptr(fd1), "gag-uds-worker")
	c0, err0 := net.FileConn(f0)
	_ = f0.Close()
	if err0 != nil {
		_ = f1.Close()
		return nil, nil, fmt.Errorf("wrap parent socketpair conn: %w", err0)
	}
	c1, err1 := net.FileConn(f1)
	_ = f1.Close()
	if err1 != nil {
		_ = c0.Close()
		return nil, nil, fmt.Errorf("wrap worker socketpair conn: %w", err1)
	}
	return NewRPCPeer(c0, principal), NewRPCPeer(c1, principal), nil
}

// UDSBroker hosts the parent-side zero-credential AF_UNIX JSON-RPC broker for
// isolated workers. Host credentials stay strictly inside parent callbacks registered
// on UDSBroker and are never transmitted or placed in worker os.Environ().
type UDSBroker struct {
	socketPath    string
	listener      net.Listener
	principal     *spi.Principal
	expectedUID   uint32
	peerCredCheck func(net.Conn, uint32) error

	mu       sync.Mutex
	handlers map[string]RPCHandler
	peers    []*RPCPeer
	closed   bool
	acceptWG sync.WaitGroup
}

// NewUDSBroker creates a parent-side UDSBroker bound to a 0600 Unix domain socket
// inside a 0700 non-symlink directory, enforcing Linux SO_PEERCRED UID verification.
func NewUDSBroker(socketPath string, principal *spi.Principal) (*UDSBroker, error) {
	if strings.TrimSpace(socketPath) == "" {
		return nil, errors.New("isolated: UDS socket path is required")
	}
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create UDS dir %q: %w", dir, err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("lstat UDS dir %q: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("isolated: UDS parent dir %q must not be a symlink", dir)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("isolated: UDS parent %q is not a directory", dir)
	}
	// Enforce 0700 on parent dir BEFORE net.Listen("unix", ...) to eliminate TOCTOU socket exposure (L-4).
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod 0700 UDS dir %q: %w", dir, err)
	}
	if sfi, serr := os.Lstat(socketPath); serr == nil {
		if sfi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("isolated: UDS socket path %q must not be a symlink", socketPath)
		}
		_ = os.Remove(socketPath)
	}

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %q: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("chmod 0600 %q: %w", socketPath, err)
	}

	var pCopy *spi.Principal
	if principal != nil {
		c := principal.Clone()
		pCopy = &c
	}
	b := &UDSBroker{
		socketPath:    socketPath,
		listener:      ln,
		principal:     pCopy,
		expectedUID:   currentEffectiveUID(),
		peerCredCheck: verifyUDSPeerCred,
		handlers:      make(map[string]RPCHandler),
	}
	b.acceptWG.Add(1)
	go b.acceptLoop()
	return b, nil
}

// SocketPath returns the bound 0600 Unix domain socket path.
func (b *UDSBroker) SocketPath() string {
	return b.socketPath
}

// Handle registers a parent-side callback (e.g. "llm.complete", "tool.exec", "event.emit")
// available to all connected worker peers.
func (b *UDSBroker) Handle(method string, h RPCHandler) {
	b.mu.Lock()
	b.handlers[method] = h
	peers := append([]*RPCPeer(nil), b.peers...)
	b.mu.Unlock()
	for _, peer := range peers {
		peer.Handle(method, h)
	}
}

func (b *UDSBroker) setPeerCredCheck(fn func(net.Conn, uint32) error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.peerCredCheck = fn
}

func (b *UDSBroker) acceptLoop() {
	defer b.acceptWG.Done()
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			return
		}
		b.mu.Lock()
		checkFn := b.peerCredCheck
		expUID := b.expectedUID
		b.mu.Unlock()
		if checkFn != nil {
			if cerr := checkFn(conn, expUID); cerr != nil {
				_ = conn.Close()
				continue
			}
		}
		peer := NewRPCPeer(conn, b.principal)
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			_ = peer.Close()
			return
		}
		for method, h := range b.handlers {
			peer.Handle(method, h)
		}
		b.peers = append(b.peers, peer)
		b.mu.Unlock()
	}
}

// DialUDS connects a worker RPCPeer to a parent UDSBroker at socketPath.
func DialUDS(socketPath string, principal *spi.Principal) (*RPCPeer, error) {
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("dial unix %q: %w", socketPath, err)
	}
	return NewRPCPeer(conn, principal), nil
}

// Close closes the broker listener, disconnects all active worker peers, and removes the socket file.
func (b *UDSBroker) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	peers := append([]*RPCPeer(nil), b.peers...)
	b.peers = nil
	b.mu.Unlock()

	err := b.listener.Close()
	b.acceptWG.Wait()
	for _, p := range peers {
		_ = p.Close()
	}
	_ = os.Remove(b.socketPath)
	return err
}
