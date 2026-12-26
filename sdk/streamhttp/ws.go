package streamhttp

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/stream"
)

// Default WebSocket bridge keepalive and security bounds.
const (
	DefaultWSPingInterval       = 15 * time.Second
	DefaultWSPongWait           = 10 * time.Second
	DefaultMaxInboundFrameBytes = int64(events.MaxFrameBytes) // 64 KiB
)

// WSFrameWriter is the minimal transport abstraction for zero-copy WebSocket
// text-frame streaming, compatible with coder/websocket, gorilla/websocket,
// and custom adapters without intermediate JSON unmarshal/re-marshal.
type WSFrameWriter interface {
	WriteTextFrame(ctx context.Context, rawJSON []byte) error
}

// WSPinger is optionally implemented by WSFrameWriter adapters supporting
// RFC 6455 Ping/Pong liveness probing.
type WSPinger interface {
	Ping(ctx context.Context) error
}

// WSMessageReader is optionally implemented by WSFrameWriter adapters supporting
// concurrent inbound control-frame reads (required for Pong handling and 64 KiB cap).
type WSMessageReader interface {
	ReadMessage(ctx context.Context) (websocket.MessageType, []byte, error)
}

// WSCloser is optionally implemented by WSFrameWriter adapters supporting
// graceful and immediate WebSocket termination.
type WSCloser interface {
	Close(code websocket.StatusCode, reason string) error
	CloseNow() error
}

// CoderWSAdapter wraps a *github.com/coder/websocket.Conn to implement
// WSFrameWriter, WSPinger, WSMessageReader, and WSCloser with zero JSON re-encoding.
type CoderWSAdapter struct {
	Conn *websocket.Conn
}

// NewCoderWSAdapter wraps conn for zero-copy streaming through PipeWebSocket.
func NewCoderWSAdapter(conn *websocket.Conn) *CoderWSAdapter {
	return &CoderWSAdapter{Conn: conn}
}

// WriteTextFrame sends rawJSON directly as a WebSocket text frame without re-marshaling.
func (a *CoderWSAdapter) WriteTextFrame(ctx context.Context, rawJSON []byte) error {
	return a.Conn.Write(ctx, websocket.MessageText, rawJSON)
}

// Ping sends a WebSocket Ping and waits for the peer's Pong until ctx expires.
func (a *CoderWSAdapter) Ping(ctx context.Context) error {
	return a.Conn.Ping(ctx)
}

// ReadMessage reads the next inbound message (and processes Ping/Pong/Close control frames).
func (a *CoderWSAdapter) ReadMessage(ctx context.Context) (websocket.MessageType, []byte, error) {
	return a.Conn.Read(ctx)
}

// Close sends a WebSocket Close frame with status code and reason.
func (a *CoderWSAdapter) Close(code websocket.StatusCode, reason string) error {
	return a.Conn.Close(code, reason)
}

// CloseNow immediately tears down the underlying connection without waiting for a Close handshake.
func (a *CoderWSAdapter) CloseNow() error {
	return a.Conn.CloseNow()
}

// WSOptions configures ServeWS and PipeWebSocket behavior and security guards.
type WSOptions struct {
	// AfterSeq overrides request cursor if > 0; otherwise parsed from ?after_seq= or Last-Event-ID.
	AfterSeq uint64
	// AllowedOrigins defines the strict Origin allowlist checked during HTTP Upgrade (403 on mismatch).
	// When empty, only same-host Origin requests are accepted.
	AllowedOrigins []string
	// RequireOrigin rejects connections that omit the Origin header (default false to allow CLI/TUI).
	RequireOrigin bool
	// PingInterval controls how often the server sends WebSocket Ping frames.
	// Zero uses DefaultWSPingInterval (15s); negative disables server-initiated pings.
	PingInterval time.Duration
	// PongWait is the deadline for receiving a Pong reply to each Ping (default 10s).
	// Exceeding PongWait closes the half-open connection and unsubscribes the client.
	PongWait time.Duration
	// WriteTimeout is the per-frame write deadline (default 10s).
	WriteTimeout time.Duration
	// MaxInboundFrameBytes enforces the client-to-server frame size cap (default 64 KiB).
	// Clients exceeding this limit are closed with WebSocket status 1009 (StatusMessageTooBig).
	MaxInboundFrameBytes int64
	// OnClientMessage is an optional callback invoked for valid inbound frames <= MaxInboundFrameBytes.
	OnClientMessage func(ctx context.Context, msgType websocket.MessageType, payload []byte) error
	// SendInitialSnapshot emits an initial snapshot frame when afterSeq == 0.
	SendInitialSnapshot bool
	// StopOnTerminal stops streaming cleanly after delivering run.done or run.error.
	StopOnTerminal bool
}

// ServeWS enforces Origin allowlist validation (HTTP 403 preventing CSWSH), parses
// ?after_seq= / Last-Event-ID, upgrades the HTTP connection via coder/websocket,
// enforces the 64 KiB inbound control-frame limit (status 1009 on violation),
// and streams immutable frame.RawJSON payloads via PipeWebSocket.
func ServeWS(w http.ResponseWriter, r *http.Request, broker *stream.Broker, opts WSOptions) error {
	if broker == nil {
		if w != nil {
			http.Error(w, ErrNilBroker.Error(), http.StatusServiceUnavailable)
		}
		return ErrNilBroker
	}
	if w == nil || r == nil {
		return ErrNilWriter
	}

	if err := ValidateOrigin(r, opts.AllowedOrigins, opts.RequireOrigin); err != nil {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return err
	}

	afterSeq, err := ParseAfterSeq(r, opts.AfterSeq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return err
	}
	opts.AfterSeq = afterSeq

	// Origin has already been strictly verified above; bypass coder/websocket's
	// built-in origin check so custom AllowedOrigins patterns behave deterministically.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return err
	}

	maxInbound := opts.MaxInboundFrameBytes
	if maxInbound <= 0 {
		maxInbound = DefaultMaxInboundFrameBytes
	}
	conn.SetReadLimit(maxInbound)

	return PipeWebSocket(r.Context(), NewCoderWSAdapter(conn), broker, opts)
}

// PipeWebSocket subscribes atomically to broker and writes immutable frame.RawJSON
// bytes directly to conn with zero JSON unmarshal/re-marshal, concurrent Ping/PongWait
// liveness detection, inbound read limit enforcement, and deterministic cleanup.
func PipeWebSocket(ctx context.Context, conn WSFrameWriter, broker *stream.Broker, opts WSOptions) error {
	if broker == nil {
		return ErrNilBroker
	}
	if conn == nil {
		return ErrNilWriter
	}
	if ctx == nil {
		ctx = context.Background()
	}

	sub, err := broker.SubscribeWithSnapshot(opts.AfterSeq)
	if err != nil {
		if closer, ok := conn.(WSCloser); ok {
			if errors.Is(err, stream.ErrRingOverflow) {
				_ = closer.Close(websocket.StatusPolicyViolation, "ring_overflow")
			} else {
				_ = closer.CloseNow()
			}
		}
		return err
	}
	defer sub.Cancel()

	writeTimeout := opts.WriteTimeout
	if writeTimeout == 0 {
		writeTimeout = DefaultWriteTimeout
	}
	pingInterval := opts.PingInterval
	if pingInterval == 0 {
		pingInterval = DefaultWSPingInterval
	}
	pongWait := opts.PongWait
	if pongWait <= 0 {
		pongWait = DefaultWSPongWait
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		closing    atomic.Bool
		asyncErrMu sync.Mutex
		asyncErr   error
	)
	recordAsyncErr := func(e error) {
		if e == nil || closing.Load() {
			return
		}
		asyncErrMu.Lock()
		if asyncErr == nil {
			asyncErr = e
		}
		asyncErrMu.Unlock()
		cancel()
	}
	getAsyncErr := func() error {
		asyncErrMu.Lock()
		defer asyncErrMu.Unlock()
		return asyncErr
	}

	// Start concurrent reader goroutine when supported so RFC 6455 Pong/Close frames
	// and inbound 64 KiB read limits are continuously enforced.
	var readerDone chan struct{}
	if reader, ok := conn.(WSMessageReader); ok {
		readerDone = make(chan struct{})
		go func() {
			defer close(readerDone)
			for {
				msgType, payload, rerr := reader.ReadMessage(runCtx)
				if rerr != nil {
					recordAsyncErr(rerr)
					return
				}
				if opts.OnClientMessage != nil {
					if cerr := opts.OnClientMessage(runCtx, msgType, payload); cerr != nil {
						recordAsyncErr(cerr)
						return
					}
				}
			}
		}()
	}

	// Start periodic Ping / PongWait watchdog when supported.
	pingCtx, pingCancel := context.WithCancel(runCtx)
	var pingDone chan struct{}
	if pinger, ok := conn.(WSPinger); ok && pingInterval > 0 {
		pingDone = make(chan struct{})
		go func() {
			defer close(pingDone)
			ticker := time.NewTicker(pingInterval)
			defer ticker.Stop()
			for {
				select {
				case <-pingCtx.Done():
					return
				case <-ticker.C:
					pCtx, pCancel := context.WithTimeout(pingCtx, pongWait)
					perr := pinger.Ping(pCtx)
					pCancel()
					if perr != nil {
						if pingCtx.Err() == nil {
							recordAsyncErr(perr)
							if closer, ok := conn.(WSCloser); ok {
								_ = closer.CloseNow()
							}
						}
						return
					}
				}
			}
		}()
	}

	finish := func(streamErr error) error {
		closing.Store(true)
		pingCancel()
		if pingDone != nil {
			<-pingDone
		}

		if closer, ok := conn.(WSCloser); ok {
			if streamErr == nil && getAsyncErr() == nil && ctx.Err() == nil {
				// Graceful RFC 6455 close while reader can still observe the Close ack.
				closeDone := make(chan struct{})
				go func() {
					defer close(closeDone)
					_ = closer.Close(websocket.StatusNormalClosure, "stream complete")
				}()
				select {
				case <-closeDone:
				case <-time.After(250 * time.Millisecond):
					_ = closer.CloseNow()
					<-closeDone
				}
			} else {
				_ = closer.CloseNow()
			}
		}

		cancel()
		if readerDone != nil {
			<-readerDone
		}

		if streamErr != nil {
			if isNormalWSClose(streamErr) {
				return nil
			}
			return streamErr
		}
		if aerr := getAsyncErr(); aerr != nil && ctx.Err() == nil {
			if isNormalWSClose(aerr) {
				return nil
			}
			return aerr
		}
		return ctx.Err()
	}

	writeFrame := func(frame *events.EncodedFrame) error {
		if frame == nil || len(frame.RawJSON) == 0 {
			return nil
		}
		wCtx := runCtx
		var wCancel context.CancelFunc
		if writeTimeout > 0 {
			wCtx, wCancel = context.WithTimeout(runCtx, writeTimeout)
			defer wCancel()
		}
		return conn.WriteTextFrame(wCtx, frame.RawJSON)
	}

	// 1. Emit ring_overflow or optional initial baseline snapshot frame.
	if sub.RingOverflow && sub.SnapshotFrame != nil {
		if err := writeFrame(sub.SnapshotFrame); err != nil {
			return finish(err)
		}
	} else if opts.SendInitialSnapshot && opts.AfterSeq == 0 && sub.SnapshotFrame != nil {
		if err := writeFrame(sub.SnapshotFrame); err != nil {
			return finish(err)
		}
	}

	// 2. Replay missed frames in exact order.
	for _, f := range sub.MissedFrames {
		if err := writeFrame(f); err != nil {
			return finish(err)
		}
		if opts.StopOnTerminal && isTerminalEvent(f.Type) {
			return finish(nil)
		}
	}

	// 3. Stream live immutable frames zero-copy.
	for {
		select {
		case <-runCtx.Done():
			if aerr := getAsyncErr(); aerr != nil {
				return finish(aerr)
			}
			return finish(runCtx.Err())

		case frame, ok := <-sub.LiveChan:
			if !ok {
				if serr := sub.Err(); serr != nil && !errors.Is(serr, stream.ErrBrokerClosed) {
					return finish(serr)
				}
				return finish(nil)
			}
			if err := writeFrame(frame); err != nil {
				return finish(err)
			}
			if opts.StopOnTerminal && isTerminalEvent(frame.Type) {
				return finish(nil)
			}
		}
	}
}

func isNormalWSClose(err error) bool {
	status := websocket.CloseStatus(err)
	return status == websocket.StatusNormalClosure || status == websocket.StatusGoingAway
}
