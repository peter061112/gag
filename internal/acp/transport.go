package acp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdk "github.com/coder/acp-go-sdk"
	"github.com/coder/websocket"
)

// DefaultDisconnectGrace is the default WebSocket reconnect grace period preserving
// in-flight turns, buffered notifications, and pending permission requests.
const DefaultDisconnectGrace = 30 * time.Second

const defaultStreamBufferCap = 2048

var authClientSeq atomic.Uint64

func nextAuthClientID(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, authClientSeq.Add(1))
}

// wireMessage is the JSON-RPC 2.0 envelope used across stdio NDJSON, HTTP, and WebSocket transports.
type wireMessage struct {
	JSONRPC string           `json:"jsonrpc"`
	ID      *json.RawMessage `json:"id,omitempty"`
	Method  string           `json:"method,omitempty"`
	Params  json.RawMessage  `json:"params,omitempty"`
	Result  json.RawMessage  `json:"result,omitempty"`
	Error   *sdk.RequestError `json:"error,omitempty"`
}

// RPCConn is a bidirectional JSON-RPC 2.0 connection compatible with acp-go-sdk wire framing
// that explicitly responds with -32700 Parse Error on malformed JSON and implements ClientCallbacks.
type RPCConn struct {
	adapter  *Adapter
	writeRaw func([]byte) error
	logger   *slog.Logger

	mu       sync.Mutex
	writeMu  sync.Mutex
	nextID   atomic.Uint64
	pending  map[string]chan wireMessage
	inflight map[string]context.CancelFunc
	closed   bool
	doneCh   chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc

	// callbacksOverride routes outbound session/update & permission RPCs through a
	// reconnect-aware router when set (e.g., WebSocket transport).
	callbacksOverride ClientCallbacks
	// preserveInflightOnClose keeps in-flight inbound handler contexts alive on
	// transport disconnect so WebSocket disconnect_grace can preserve running turns.
	preserveInflightOnClose bool
	// onSessionBound is optionally invoked whenever a request creates/resumes/prompts a sessionId.
	onSessionBound func(sessionID string)
}

// NewRPCConn creates a bidirectional JSON-RPC 2.0 connection over a raw frame writer.
func NewRPCConn(adapter *Adapter, writeRaw func([]byte) error, logger *slog.Logger) *RPCConn {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	ctx, cancel := context.WithCancel(WithAuthClientID(context.Background(), nextAuthClientID("rpc")))
	return &RPCConn{
		adapter:  adapter,
		writeRaw: writeRaw,
		logger:   logger,
		pending:  make(map[string]chan wireMessage),
		inflight: make(map[string]context.CancelFunc),
		doneCh:   make(chan struct{}),
		ctx:      ctx,
		cancel:   cancel,
	}
}

// Done closes when the peer disconnects or Close is called.
func (c *RPCConn) Done() <-chan struct{} { return c.doneCh }

// Close marks the connection closed and wakes all pending outbound RPC waiters.
func (c *RPCConn) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	pending := c.pending
	c.pending = make(map[string]chan wireMessage)
	inflight := c.inflight
	c.inflight = make(map[string]context.CancelFunc)
	preserve := c.preserveInflightOnClose
	close(c.doneCh)
	c.mu.Unlock()

	for _, ch := range pending {
		close(ch)
	}
	if !preserve {
		c.cancel()
		for _, cancelFn := range inflight {
			cancelFn()
		}
	}
}

// HandleFrame processes a single JSON-RPC 2.0 line/frame.
// Malformed JSON always produces a compliant -32700 Parse Error response without crashing.
func (c *RPCConn) HandleFrame(raw []byte) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return
	}

	var msg wireMessage
	if err := json.Unmarshal(trimmed, &msg); err != nil {
		nullID := json.RawMessage("null")
		_ = c.sendMessage(wireMessage{
			JSONRPC: "2.0",
			ID:      &nullID,
			Error:   sdk.NewParseError(map[string]any{"error": err.Error()}),
		})
		return
	}

	// Handle $/cancel_request immediately.
	if msg.ID == nil && msg.Method == sdk.ProtocolMethodCancelRequest {
		var p struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		if json.Unmarshal(msg.Params, &p) == nil && len(bytes.TrimSpace(p.RequestID)) > 0 {
			key := string(bytes.TrimSpace(p.RequestID))
			c.mu.Lock()
			cancelFn := c.inflight[key]
			c.mu.Unlock()
			if cancelFn != nil {
				cancelFn()
			}
		}
		return
	}

	// Response to one of our outbound agent->client requests (must carry result or error).
	if msg.ID != nil && msg.Method == "" && (len(msg.Result) > 0 || msg.Error != nil) {
		key := string(bytes.TrimSpace(*msg.ID))
		c.mu.Lock()
		ch := c.pending[key]
		if ch != nil {
			delete(c.pending, key)
		}
		c.mu.Unlock()
		if ch != nil {
			select {
			case ch <- msg:
			default:
			}
		}
		return
	}

	if msg.Method == "" {
		nullID := json.RawMessage("null")
		if msg.ID != nil {
			nullID = *msg.ID
		}
		_ = c.sendMessage(wireMessage{
			JSONRPC: "2.0",
			ID:      &nullID,
			Error:   sdk.NewInvalidRequest(map[string]any{"error": "missing method"}),
		})
		return
	}

	// Notification (no ID).
	if msg.ID == nil {
		cbSink := ClientCallbacks(c)
		if c.callbacksOverride != nil {
			cbSink = c.callbacksOverride
		}
		reqCtx := withContextCallbacks(c.ctx, cbSink)
		// Handle session/cancel synchronously so cancellation is immediate.
		if msg.Method == sdk.AgentMethodSessionCancel {
			_, _ = c.adapter.DispatchRPC(reqCtx, msg.Method, msg.Params)
			return
		}
		go func(m wireMessage) {
			_, _ = c.adapter.DispatchRPC(reqCtx, m.Method, m.Params)
		}(msg)
		return
	}

	// Inbound Request (with ID) — run concurrently so bidirectional callbacks never deadlock.
	idCopy := append(json.RawMessage(nil), (*msg.ID)...)
	idKey := string(bytes.TrimSpace(idCopy))
	reqCtx, cancel := context.WithCancel(c.ctx)
	cbSink := ClientCallbacks(c)
	if c.callbacksOverride != nil {
		cbSink = c.callbacksOverride
	}
	reqCtx = withContextCallbacks(reqCtx, cbSink)

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		cancel()
		return
	}
	c.inflight[idKey] = cancel
	c.mu.Unlock()

	go func(m wireMessage, idRaw json.RawMessage, key string) {
		defer func() {
			c.mu.Lock()
			delete(c.inflight, key)
			c.mu.Unlock()
			cancel()
		}()
		result, reqErr := c.adapter.DispatchRPC(reqCtx, m.Method, m.Params)
		if reqErr == nil && c.onSessionBound != nil {
			if sid := extractSessionIDFromRPC(m.Method, m.Params, result); sid != "" {
				c.onSessionBound(sid)
			}
		}
		resp := wireMessage{
			JSONRPC: "2.0",
			ID:      &idRaw,
		}
		if reqErr != nil {
			resp.Error = reqErr
		} else {
			b, err := json.Marshal(result)
			if err != nil {
				resp.Error = sdk.NewInternalError(map[string]any{"error": err.Error()})
			} else {
				resp.Result = b
			}
		}
		_ = c.sendMessage(resp)
	}(msg, idCopy, idKey)
}

func (c *RPCConn) sendMessage(msg wireMessage) error {
	msg.JSONRPC = "2.0"
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writeRaw(b)
}

func (c *RPCConn) sendNotification(ctx context.Context, method string, params any) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	if err := c.sendMessage(wireMessage{
		JSONRPC: "2.0",
		Method:  method,
		Params:  raw,
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrPeerDisconnected, err)
	}
	return nil
}

func sendRPCRequest[T any](c *RPCConn, ctx context.Context, method string, params any) (T, error) {
	var zero T
	id := c.nextID.Add(1)
	idRaw := json.RawMessage(strconv.FormatUint(id, 10))
	idKey := string(idRaw)

	rawParams, err := json.Marshal(params)
	if err != nil {
		return zero, sdk.NewInvalidParams(map[string]any{"error": err.Error()})
	}

	ch := make(chan wireMessage, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return zero, ErrPeerDisconnected
	}
	c.pending[idKey] = ch
	c.mu.Unlock()

	if err := c.sendMessage(wireMessage{
		JSONRPC: "2.0",
		ID:      &idRaw,
		Method:  method,
		Params:  rawParams,
	}); err != nil {
		c.mu.Lock()
		delete(c.pending, idKey)
		c.mu.Unlock()
		return zero, fmt.Errorf("%w: %v", ErrPeerDisconnected, err)
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			return zero, ErrPeerDisconnected
		}
		if resp.Error != nil {
			return zero, resp.Error
		}
		if len(resp.Result) > 0 {
			if err := json.Unmarshal(resp.Result, &zero); err != nil {
				return zero, sdk.NewInternalError(map[string]any{"error": err.Error()})
			}
		}
		return zero, nil
	case <-c.doneCh:
		return zero, ErrPeerDisconnected
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, idKey)
		c.mu.Unlock()
		return zero, ctx.Err()
	}
}

// ClientCallbacks implementation on *RPCConn.
func (c *RPCConn) ReadTextFile(ctx context.Context, params sdk.ReadTextFileRequest) (sdk.ReadTextFileResponse, error) {
	return sendRPCRequest[sdk.ReadTextFileResponse](c, ctx, sdk.ClientMethodFsReadTextFile, params)
}

func (c *RPCConn) WriteTextFile(ctx context.Context, params sdk.WriteTextFileRequest) (sdk.WriteTextFileResponse, error) {
	return sendRPCRequest[sdk.WriteTextFileResponse](c, ctx, sdk.ClientMethodFsWriteTextFile, params)
}

func (c *RPCConn) CreateTerminal(ctx context.Context, params sdk.CreateTerminalRequest) (sdk.CreateTerminalResponse, error) {
	return sendRPCRequest[sdk.CreateTerminalResponse](c, ctx, sdk.ClientMethodTerminalCreate, params)
}

func (c *RPCConn) TerminalOutput(ctx context.Context, params sdk.TerminalOutputRequest) (sdk.TerminalOutputResponse, error) {
	return sendRPCRequest[sdk.TerminalOutputResponse](c, ctx, sdk.ClientMethodTerminalOutput, params)
}

func (c *RPCConn) WaitForTerminalExit(ctx context.Context, params sdk.WaitForTerminalExitRequest) (sdk.WaitForTerminalExitResponse, error) {
	return sendRPCRequest[sdk.WaitForTerminalExitResponse](c, ctx, sdk.ClientMethodTerminalWaitForExit, params)
}

func (c *RPCConn) KillTerminal(ctx context.Context, params sdk.KillTerminalRequest) (sdk.KillTerminalResponse, error) {
	return sendRPCRequest[sdk.KillTerminalResponse](c, ctx, sdk.ClientMethodTerminalKill, params)
}

func (c *RPCConn) ReleaseTerminal(ctx context.Context, params sdk.ReleaseTerminalRequest) (sdk.ReleaseTerminalResponse, error) {
	return sendRPCRequest[sdk.ReleaseTerminalResponse](c, ctx, sdk.ClientMethodTerminalRelease, params)
}

func (c *RPCConn) RequestPermission(ctx context.Context, params sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error) {
	return sendRPCRequest[sdk.RequestPermissionResponse](c, ctx, sdk.ClientMethodSessionRequestPermission, params)
}

func (c *RPCConn) SessionUpdate(ctx context.Context, params sdk.SessionNotification) error {
	return c.sendNotification(ctx, sdk.ClientMethodSessionUpdate, params)
}

// bufferedNotification records one sequenced outbound session/update for WS reconnect replay.
type bufferedNotification struct {
	seq   uint64
	param sdk.SessionNotification
}

// SessionStreamRouter manages WebSocket reconnect buffering, disconnect_grace
// timers, and seamless re-delivery of pending session/request_permission RPCs.
type SessionStreamRouter struct {
	sessionID      string
	grace          time.Duration
	onGraceExpired func(sessionID string)

	mu           sync.Mutex
	active       *RPCConn
	seq          uint64
	deliveredSeq uint64
	buf          []bufferedNotification
	bufCap       int
	graceTimer   *time.Timer
	expired      bool
	reconnected  chan struct{}
}

// NewSessionStreamRouter constructs a reconnect-capable callback router for one WS session.
func NewSessionStreamRouter(sessionID string, grace time.Duration, onGraceExpired func(sessionID string)) *SessionStreamRouter {
	if grace <= 0 {
		grace = DefaultDisconnectGrace
	}
	return &SessionStreamRouter{
		sessionID:      sessionID,
		grace:          grace,
		onGraceExpired: onGraceExpired,
		bufCap:         defaultStreamBufferCap,
		reconnected:    make(chan struct{}),
	}
}

// Attach binds a live WebSocket RPCConn, cancels any pending grace timer, replays
// missed session/update notifications, and wakes parked pending permission requests.
func (r *SessionStreamRouter) Attach(ctx context.Context, conn *RPCConn, resumeAfterSeq uint64) {
	r.mu.Lock()
	if r.graceTimer != nil {
		r.graceTimer.Stop()
		r.graceTimer = nil
	}
	r.expired = false
	r.active = conn

	// Determine replay cursor: explicit resumeAfterSeq if > 0, else last deliveredSeq before disconnect.
	after := r.deliveredSeq
	if resumeAfterSeq > 0 {
		after = resumeAfterSeq
	}
	var replay []bufferedNotification
	for _, item := range r.buf {
		if item.seq > after {
			replay = append(replay, item)
		}
	}

	// Broadcast reconnect signal to any goroutine parked in WaitReconnect.
	oldCh := r.reconnected
	r.reconnected = make(chan struct{})
	r.mu.Unlock()

	// Replay missed session/update events in exact order before waking parked RPCs.
	for _, item := range replay {
		if err := conn.SessionUpdate(ctx, item.param); err == nil {
			r.mu.Lock()
			if item.seq > r.deliveredSeq {
				r.deliveredSeq = item.seq
			}
			r.mu.Unlock()
		}
	}

	close(oldCh)
}

// Detach unbinds the dropped WebSocket connection and starts the disconnect_grace timer.
func (r *SessionStreamRouter) Detach(conn *RPCConn) {
	r.mu.Lock()
	if r.active != conn {
		r.mu.Unlock()
		return
	}
	r.active = nil
	if r.graceTimer != nil {
		r.graceTimer.Stop()
	}
	r.graceTimer = time.AfterFunc(r.grace, func() {
		r.mu.Lock()
		if r.active != nil {
			r.mu.Unlock()
			return
		}
		r.expired = true
		oldCh := r.reconnected
		r.reconnected = make(chan struct{})
		r.mu.Unlock()
		close(oldCh)
		if r.onGraceExpired != nil {
			r.onGraceExpired(r.sessionID)
		}
	})
	r.mu.Unlock()
}

// Stop cancels any armed grace timer immediately.
func (r *SessionStreamRouter) Stop() {
	r.mu.Lock()
	if r.graceTimer != nil {
		r.graceTimer.Stop()
		r.graceTimer = nil
	}
	r.expired = true
	oldCh := r.reconnected
	r.reconnected = make(chan struct{})
	r.mu.Unlock()
	close(oldCh)
}

// CanReconnect reports whether the router is still within disconnect_grace.
func (r *SessionStreamRouter) CanReconnect() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.expired
}

// WaitReconnect blocks until a new WS client attaches, grace expires, or ctx cancels.
func (r *SessionStreamRouter) WaitReconnect(ctx context.Context) error {
	for {
		r.mu.Lock()
		if r.active != nil {
			r.mu.Unlock()
			return nil
		}
		if r.expired {
			r.mu.Unlock()
			return context.Canceled
		}
		ch := r.reconnected
		r.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (r *SessionStreamRouter) currentConn() *RPCConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.active
}

// SessionUpdate buffers every notification and delivers it immediately if a WS client is attached.
func (r *SessionStreamRouter) SessionUpdate(ctx context.Context, params sdk.SessionNotification) error {
	r.mu.Lock()
	r.seq++
	seq := r.seq
	_ = params.Meta.Set("seq", seq)
	r.buf = append(r.buf, bufferedNotification{seq: seq, param: params})
	if len(r.buf) > r.bufCap {
		r.buf = r.buf[len(r.buf)-r.bufCap:]
	}
	conn := r.active
	r.mu.Unlock()

	if conn == nil {
		// Buffered for replay on reconnect within disconnect_grace.
		return nil
	}
	if err := conn.SessionUpdate(ctx, params); err != nil {
		// Leave deliveredSeq below seq so reconnect replays this notification.
		return nil
	}
	r.mu.Lock()
	if seq > r.deliveredSeq {
		r.deliveredSeq = seq
	}
	r.mu.Unlock()
	return nil
}

func (r *SessionStreamRouter) ReadTextFile(ctx context.Context, params sdk.ReadTextFileRequest) (sdk.ReadTextFileResponse, error) {
	conn := r.currentConn()
	if conn == nil {
		return sdk.ReadTextFileResponse{}, ErrPeerDisconnected
	}
	return conn.ReadTextFile(ctx, params)
}

func (r *SessionStreamRouter) WriteTextFile(ctx context.Context, params sdk.WriteTextFileRequest) (sdk.WriteTextFileResponse, error) {
	conn := r.currentConn()
	if conn == nil {
		return sdk.WriteTextFileResponse{}, ErrPeerDisconnected
	}
	return conn.WriteTextFile(ctx, params)
}

func (r *SessionStreamRouter) CreateTerminal(ctx context.Context, params sdk.CreateTerminalRequest) (sdk.CreateTerminalResponse, error) {
	conn := r.currentConn()
	if conn == nil {
		return sdk.CreateTerminalResponse{}, ErrPeerDisconnected
	}
	return conn.CreateTerminal(ctx, params)
}

func (r *SessionStreamRouter) TerminalOutput(ctx context.Context, params sdk.TerminalOutputRequest) (sdk.TerminalOutputResponse, error) {
	conn := r.currentConn()
	if conn == nil {
		return sdk.TerminalOutputResponse{}, ErrPeerDisconnected
	}
	return conn.TerminalOutput(ctx, params)
}

func (r *SessionStreamRouter) WaitForTerminalExit(ctx context.Context, params sdk.WaitForTerminalExitRequest) (sdk.WaitForTerminalExitResponse, error) {
	conn := r.currentConn()
	if conn == nil {
		return sdk.WaitForTerminalExitResponse{}, ErrPeerDisconnected
	}
	return conn.WaitForTerminalExit(ctx, params)
}

func (r *SessionStreamRouter) KillTerminal(ctx context.Context, params sdk.KillTerminalRequest) (sdk.KillTerminalResponse, error) {
	conn := r.currentConn()
	if conn == nil {
		return sdk.KillTerminalResponse{}, ErrPeerDisconnected
	}
	return conn.KillTerminal(ctx, params)
}

func (r *SessionStreamRouter) ReleaseTerminal(ctx context.Context, params sdk.ReleaseTerminalRequest) (sdk.ReleaseTerminalResponse, error) {
	conn := r.currentConn()
	if conn == nil {
		return sdk.ReleaseTerminalResponse{}, ErrPeerDisconnected
	}
	return conn.ReleaseTerminal(ctx, params)
}

func (r *SessionStreamRouter) RequestPermission(ctx context.Context, params sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error) {
	conn := r.currentConn()
	if conn == nil {
		return sdk.RequestPermissionResponse{}, ErrPeerDisconnected
	}
	return conn.RequestPermission(ctx, params)
}

// ServerConfig configures an ACP stdio/HTTP/WebSocket Server.
type ServerConfig struct {
	Adapter         *Adapter
	ListenAddr      string
	Authenticator   Authenticator
	AllowedHosts    []string
	AllowedOrigins  []string
	DisconnectGrace time.Duration
	Stderr          io.Writer
	Logger          *slog.Logger
}

// Server hosts ACP over stdio NDJSON, HTTP JSON-RPC, and WebSocket with
// fail-closed bind security, Host/Origin allowlisting, and WS disconnect_grace.
type Server struct {
	cfg ServerConfig

	mu      sync.Mutex
	httpSrv *http.Server
	ln      net.Listener
	routers map[string]*SessionStreamRouter
}

// NewServer constructs an ACP transport Server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Adapter == nil {
		return nil, errors.New("acp: ServerConfig.Adapter is required")
	}
	if cfg.DisconnectGrace <= 0 {
		cfg.DisconnectGrace = DefaultDisconnectGrace
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(cfg.Stderr, nil))
	}
	return &Server{
		cfg:     cfg,
		routers: make(map[string]*SessionStreamRouter),
	}, nil
}

// IsLoopbackHost reports whether host (with or without port) refers to a local loopback interface.
func IsLoopbackHost(hostport string) bool {
	host := extractHostname(hostport)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ValidateBindSecurity enforces fail-closed security: binding to any non-loopback
// address without a real Authenticator (non-nil and non-NoopAuthenticator) is refused.
func ValidateBindSecurity(addr string, auth Authenticator) error {
	if strings.TrimSpace(addr) == "" {
		return nil
	}
	if IsLoopbackHost(addr) {
		return nil
	}
	if auth == nil {
		return ErrAuthRequired
	}
	if _, isNoop := auth.(NoopAuthenticator); isNoop {
		return ErrAuthRequired
	}
	if _, isNoopPtr := auth.(*NoopAuthenticator); isNoopPtr {
		return ErrAuthRequired
	}
	return nil
}

// ValidateHostOrigin enforces Host and Origin allowlists against DNS-Rebinding and CSWSH.
func (s *Server) ValidateHostOrigin(r *http.Request) error {
	reqHost := extractHostname(r.Host)
	if !s.isAllowedHost(reqHost) {
		return fmt.Errorf("%w: disallowed Host %q", ErrForbiddenOrigin, r.Host)
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" && !s.isAllowedOrigin(origin) {
		return fmt.Errorf("%w: disallowed Origin %q", ErrForbiddenOrigin, origin)
	}
	return nil
}

func (s *Server) isAllowedHost(hostname string) bool {
	if hostname == "" {
		return false
	}
	if IsLoopbackHost(hostname) {
		return true
	}
	for _, allowed := range s.cfg.AllowedHosts {
		if strings.EqualFold(extractHostname(allowed), hostname) {
			return true
		}
	}
	return false
}

func (s *Server) isAllowedOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	host := extractHostname(u.Host)
	if (scheme == "http" || scheme == "https") && IsLoopbackHost(host) {
		return true
	}
	for _, allowed := range s.cfg.AllowedOrigins {
		allowed = strings.TrimSpace(allowed)
		if allowed == "" {
			continue
		}
		if strings.EqualFold(allowed, origin) {
			return true
		}
		// Allow explicit IDE custom URI schemes such as "zed://" or "jetbrains://".
		if strings.HasSuffix(allowed, "://") && strings.HasPrefix(strings.ToLower(origin), strings.ToLower(allowed)) {
			return true
		}
	}
	return false
}

// ServeStdio serves line-delimited JSON-RPC 2.0 (NDJSON) over stdin/stdout.
// All diagnostics go strictly to stderr (never stdout).
// EOF on stdin immediately cascades cancel() to all active sessions and releases terminals.
func (s *Server) ServeStdio(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	conn := NewRPCConn(s.cfg.Adapter, func(frame []byte) error {
		line := make([]byte, len(frame)+1)
		copy(line, frame)
		line[len(frame)] = '\n'
		_, err := stdout.Write(line)
		return err
	}, s.cfg.Logger)
	s.cfg.Adapter.BindClientCallbacks(conn)

	ctxDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
			s.cfg.Adapter.CancelAllSessions("stdio_context_done")
		case <-ctxDone:
		}
	}()

	scanner := bufio.NewScanner(stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	for scanner.Scan() {
		if ctx.Err() != nil {
			break
		}
		conn.HandleFrame(scanner.Bytes())
	}
	scanErr := scanner.Err()
	close(ctxDone)

	// Immediate EOF cascade cancel & terminal release preventing any orphan processes.
	conn.Close()
	s.cfg.Adapter.CancelAllSessions("stdio_eof")
	if scanErr != nil && !errors.Is(scanErr, io.EOF) {
		return scanErr
	}
	return nil
}

// Handler returns the HTTP/WebSocket handler with Host/Origin 403 guard and optional auth.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/", s.handleRPCOrWS)
	mux.HandleFunc("/acp", s.handleRPCOrWS)
	mux.HandleFunc("/ws", s.handleWebSocket)
	mux.HandleFunc("/acp/ws", s.handleWebSocket)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := s.ValidateHostOrigin(r); err != nil {
			http.Error(w, "forbidden host or origin", http.StatusForbidden)
			return
		}
		if r.URL.Path != "/healthz" && s.cfg.Authenticator != nil {
			clientID := nextAuthClientID("http")
			r = r.WithContext(WithAuthClientID(r.Context(), clientID))
			if err := s.cfg.Authenticator.VerifyHTTP(r); err != nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			isWS := strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.URL.Path == "/ws" || r.URL.Path == "/acp/ws"
			if !isWS {
				if ta, ok := s.cfg.Authenticator.(*TokenAuthenticator); ok {
					defer ta.forgetSession(clientID)
				}
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// Start validates bind security (fail-closed) and starts the HTTP/WS listener.
func (s *Server) Start(ctx context.Context) (net.Addr, error) {
	addr := s.cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	if err := ValidateBindSecurity(addr, s.cfg.Authenticator); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.mu.Lock()
	s.ln = ln
	s.httpSrv = srv
	s.mu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.cfg.Logger.Error("ACP HTTP/WS server error", "err", err)
		}
	}()
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.Shutdown(shCtx)
		cancel()
	}()
	return ln.Addr(), nil
}

// Shutdown gracefully stops the HTTP/WS server, cancels grace timers, and cancels active sessions.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srv := s.httpSrv
	routers := make([]*SessionStreamRouter, 0, len(s.routers))
	for _, r := range s.routers {
		routers = append(routers, r)
	}
	s.routers = make(map[string]*SessionStreamRouter)
	s.mu.Unlock()

	for _, r := range routers {
		r.Stop()
	}
	s.cfg.Adapter.CancelAllSessions("server_shutdown")
	if srv != nil {
		return srv.Shutdown(ctx)
	}
	return nil
}

// SessionRouter returns or creates the WS SessionStreamRouter for sessionID.
func (s *Server) SessionRouter(sessionID string) *SessionStreamRouter {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.routers[sessionID]; ok {
		return r
	}
	r := NewSessionStreamRouter(sessionID, s.cfg.DisconnectGrace, func(sid string) {
		s.cfg.Adapter.CancelSession(sid, "ws_grace_expired")
		s.mu.Lock()
		delete(s.routers, sid)
		s.mu.Unlock()
	})
	s.routers[sessionID] = r
	s.cfg.Adapter.BindSessionCallbacks(sessionID, r)
	return r
}

func (s *Server) handleRPCOrWS(w http.ResponseWriter, r *http.Request) {
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		s.handleWebSocket(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.handleHTTPJSONRPC(w, r)
}

type httpNotificationCollector struct {
	mu      sync.Mutex
	updates []sdk.SessionNotification
}

func (c *httpNotificationCollector) SessionUpdate(_ context.Context, p sdk.SessionNotification) error {
	c.mu.Lock()
	c.updates = append(c.updates, p)
	c.mu.Unlock()
	return nil
}

func (c *httpNotificationCollector) ReadTextFile(context.Context, sdk.ReadTextFileRequest) (sdk.ReadTextFileResponse, error) {
	return sdk.ReadTextFileResponse{}, sdk.NewMethodNotFound(sdk.ClientMethodFsReadTextFile)
}

func (c *httpNotificationCollector) WriteTextFile(context.Context, sdk.WriteTextFileRequest) (sdk.WriteTextFileResponse, error) {
	return sdk.WriteTextFileResponse{}, sdk.NewMethodNotFound(sdk.ClientMethodFsWriteTextFile)
}

func (c *httpNotificationCollector) CreateTerminal(context.Context, sdk.CreateTerminalRequest) (sdk.CreateTerminalResponse, error) {
	return sdk.CreateTerminalResponse{}, sdk.NewMethodNotFound(sdk.ClientMethodTerminalCreate)
}

func (c *httpNotificationCollector) TerminalOutput(context.Context, sdk.TerminalOutputRequest) (sdk.TerminalOutputResponse, error) {
	return sdk.TerminalOutputResponse{}, sdk.NewMethodNotFound(sdk.ClientMethodTerminalOutput)
}

func (c *httpNotificationCollector) WaitForTerminalExit(context.Context, sdk.WaitForTerminalExitRequest) (sdk.WaitForTerminalExitResponse, error) {
	return sdk.WaitForTerminalExitResponse{}, sdk.NewMethodNotFound(sdk.ClientMethodTerminalWaitForExit)
}

func (c *httpNotificationCollector) KillTerminal(context.Context, sdk.KillTerminalRequest) (sdk.KillTerminalResponse, error) {
	return sdk.KillTerminalResponse{}, sdk.NewMethodNotFound(sdk.ClientMethodTerminalKill)
}

func (c *httpNotificationCollector) ReleaseTerminal(context.Context, sdk.ReleaseTerminalRequest) (sdk.ReleaseTerminalResponse, error) {
	return sdk.ReleaseTerminalResponse{}, sdk.NewMethodNotFound(sdk.ClientMethodTerminalRelease)
}

func (c *httpNotificationCollector) RequestPermission(context.Context, sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error) {
	return sdk.RequestPermissionResponse{}, sdk.NewMethodNotFound(sdk.ClientMethodSessionRequestPermission)
}

func (s *Server) handleHTTPJSONRPC(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")

	var msg wireMessage
	if err := json.Unmarshal(bytes.TrimSpace(body), &msg); err != nil {
		nullID := json.RawMessage("null")
		_ = json.NewEncoder(w).Encode(wireMessage{
			JSONRPC: "2.0",
			ID:      &nullID,
			Error:   sdk.NewParseError(map[string]any{"error": err.Error()}),
		})
		return
	}

	collector := &httpNotificationCollector{}
	reqCtx := withContextCallbacks(r.Context(), collector)
	res, reqErr := s.cfg.Adapter.DispatchRPC(reqCtx, msg.Method, msg.Params)
	resp := wireMessage{
		JSONRPC: "2.0",
		ID:      msg.ID,
	}
	if reqErr != nil {
		resp.Error = reqErr
	} else {
		raw, mErr := json.Marshal(res)
		if mErr != nil {
			resp.Error = sdk.NewInternalError(map[string]any{"error": mErr.Error()})
		} else {
			resp.Result = raw
		}
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	// Host and Origin have already been validated by Server.Handler middleware.
	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	defer func() { _ = wsConn.CloseNow() }()

	// Detach from HTTP request lifecycle; manage WS connection context cleanly while
	// preserving this WebSocket client's isolated authentication session ID.
	wsClientID := authClientIDFromContext(r.Context())
	if wsClientID == "default" {
		wsClientID = nextAuthClientID("ws")
	}
	if ta, ok := s.cfg.Authenticator.(*TokenAuthenticator); ok {
		defer ta.forgetSession(wsClientID)
	}
	connCtx, connCancel := context.WithCancel(WithAuthClientID(context.Background(), wsClientID))
	defer connCancel()

	rpcConn := NewRPCConn(s.cfg.Adapter, func(frame []byte) error {
		wCtx, cancel := context.WithTimeout(connCtx, 5*time.Second)
		defer cancel()
		return wsConn.Write(wCtx, websocket.MessageText, frame)
	}, s.cfg.Logger)
	rpcConn.ctx = WithAuthClientID(rpcConn.ctx, wsClientID)
	rpcConn.preserveInflightOnClose = true

	// Optional sessionId & lastSeq query params support immediate WS reconnect + replay.
	sessionID := strings.TrimSpace(r.URL.Query().Get("sessionId"))
	var lastSeq uint64
	if rawSeq := strings.TrimSpace(r.URL.Query().Get("lastSeq")); rawSeq != "" {
		if parsed, pErr := strconv.ParseUint(rawSeq, 10, 64); pErr == nil {
			lastSeq = parsed
		}
	}

	var attachedRouters []*SessionStreamRouter
	var attachMu sync.Mutex
	attachSession := func(sid string, seq uint64) *SessionStreamRouter {
		router := s.SessionRouter(sid)
		attachMu.Lock()
		already := false
		for _, existing := range attachedRouters {
			if existing == router {
				already = true
				break
			}
		}
		if !already {
			attachedRouters = append(attachedRouters, router)
		}
		attachMu.Unlock()
		if !already || router.currentConn() != rpcConn {
			router.Attach(connCtx, rpcConn, seq)
		}
		return router
	}
	rpcConn.onSessionBound = func(sid string) {
		attachSession(sid, 0)
	}

	if sessionID != "" {
		router := attachSession(sessionID, lastSeq)
		rpcConn.callbacksOverride = router
	} else {
		// Provide a dynamic per-connection callback wrapper that routes notifications to
		// per-session SessionStreamRouters automatically.
		rpcConn.callbacksOverride = &wsConnRouterCallbacks{
			conn:          rpcConn,
			attachSession: func(sid string) *SessionStreamRouter { return attachSession(sid, 0) },
		}
	}

	for {
		_, data, readErr := wsConn.Read(connCtx)
		if readErr != nil {
			break
		}
		rpcConn.HandleFrame(data)
	}

	// Disconnect: close RPCConn so in-flight outbound RPCs return ErrPeerDisconnected,
	// then detach routers so disconnect_grace timers preserve active turns!
	rpcConn.Close()
	attachMu.Lock()
	routers := append([]*SessionStreamRouter(nil), attachedRouters...)
	attachMu.Unlock()
	for _, router := range routers {
		router.Detach(rpcConn)
	}
}

type wsConnRouterCallbacks struct {
	conn          *RPCConn
	attachSession func(sid string) *SessionStreamRouter
}

func (w *wsConnRouterCallbacks) target(sid sdk.SessionId) ClientCallbacks {
	if sid != "" {
		return w.attachSession(string(sid))
	}
	return w.conn
}

func (w *wsConnRouterCallbacks) SessionUpdate(ctx context.Context, params sdk.SessionNotification) error {
	return w.target(params.SessionId).SessionUpdate(ctx, params)
}

func (w *wsConnRouterCallbacks) ReadTextFile(ctx context.Context, params sdk.ReadTextFileRequest) (sdk.ReadTextFileResponse, error) {
	return w.target(params.SessionId).ReadTextFile(ctx, params)
}

func (w *wsConnRouterCallbacks) WriteTextFile(ctx context.Context, params sdk.WriteTextFileRequest) (sdk.WriteTextFileResponse, error) {
	return w.target(params.SessionId).WriteTextFile(ctx, params)
}

func (w *wsConnRouterCallbacks) CreateTerminal(ctx context.Context, params sdk.CreateTerminalRequest) (sdk.CreateTerminalResponse, error) {
	return w.target(params.SessionId).CreateTerminal(ctx, params)
}

func (w *wsConnRouterCallbacks) TerminalOutput(ctx context.Context, params sdk.TerminalOutputRequest) (sdk.TerminalOutputResponse, error) {
	return w.target(params.SessionId).TerminalOutput(ctx, params)
}

func (w *wsConnRouterCallbacks) WaitForTerminalExit(ctx context.Context, params sdk.WaitForTerminalExitRequest) (sdk.WaitForTerminalExitResponse, error) {
	return w.target(params.SessionId).WaitForTerminalExit(ctx, params)
}

func (w *wsConnRouterCallbacks) KillTerminal(ctx context.Context, params sdk.KillTerminalRequest) (sdk.KillTerminalResponse, error) {
	return w.target(params.SessionId).KillTerminal(ctx, params)
}

func (w *wsConnRouterCallbacks) ReleaseTerminal(ctx context.Context, params sdk.ReleaseTerminalRequest) (sdk.ReleaseTerminalResponse, error) {
	return w.target(params.SessionId).ReleaseTerminal(ctx, params)
}

func (w *wsConnRouterCallbacks) RequestPermission(ctx context.Context, params sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error) {
	return w.target(params.SessionId).RequestPermission(ctx, params)
}

func (w *wsConnRouterCallbacks) CanReconnect() bool { return true }

func (w *wsConnRouterCallbacks) WaitReconnect(ctx context.Context) error {
	return ctx.Err()
}

func extractHostname(hostport string) string {
	s := strings.TrimSpace(hostport)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(s, "[]")
}

func extractSessionIDFromRPC(method string, params json.RawMessage, result any) string {
	switch method {
	case sdk.AgentMethodSessionNew:
		if r, ok := result.(sdk.NewSessionResponse); ok {
			return string(r.SessionId)
		}
	case sdk.AgentMethodSessionFork:
		if r, ok := result.(sdk.UnstableForkSessionResponse); ok {
			return string(r.SessionId)
		}
	case sdk.AgentMethodSessionLoad, sdk.AgentMethodSessionResume, sdk.AgentMethodSessionPrompt:
		var p struct {
			SessionId string `json:"sessionId"`
		}
		if json.Unmarshal(params, &p) == nil {
			return p.SessionId
		}
	}
	return ""
}
