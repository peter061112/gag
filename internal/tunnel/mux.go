package tunnel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

const (
	defaultStreamQueueDepth = 64
	defaultWSWriteTimeout   = 15 * time.Second
)

// TransportConn abstracts a bidirectional binary MuxFrame transport (Reverse WebSocket or HTTP/2 stream).
type TransportConn interface {
	ReadFrame(ctx context.Context) (MuxFrame, error)
	WriteFrame(ctx context.Context, frame MuxFrame) error
	Close() error
	TransportName() string
}

// WSTransportConn implements TransportConn on top of *github.com/coder/websocket.Conn.
// It isolates per-stream context cancellation from the shared WebSocket connection so
// cancelling one multiplexed logical stream never tears down sibling streams.
type WSTransportConn struct {
	conn    *websocket.Conn
	connCtx context.Context
	cancel  context.CancelFunc
	writeMu sync.Mutex
}

// NewWSTransportConn wraps a coder/websocket connection with generous CAS frame limits.
func NewWSTransportConn(conn *websocket.Conn) *WSTransportConn {
	conn.SetReadLimit(MaxMuxFramePayloadBytes + FrameHeaderSize + 1024)
	ctx, cancel := context.WithCancel(context.Background())
	return &WSTransportConn{
		conn:    conn,
		connCtx: ctx,
		cancel:  cancel,
	}
}

// TransportName identifies this transport as "ws".
func (t *WSTransportConn) TransportName() string { return string(TransportWebSocket) }

// ReadFrame reads and decodes one binary MuxFrame from the WebSocket.
func (t *WSTransportConn) ReadFrame(ctx context.Context) (MuxFrame, error) {
	_, raw, err := t.conn.Read(ctx)
	if err != nil {
		return MuxFrame{}, err
	}
	return DecodeMuxFrame(raw)
}

// WriteFrame encodes and sends one binary MuxFrame on the WebSocket using a connection-scoped
// write context so per-stream cancellation never poisons the shared WebSocket transport.
func (t *WSTransportConn) WriteFrame(ctx context.Context, frame MuxFrame) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	raw, err := EncodeMuxFrame(frame)
	if err != nil {
		return err
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	wCtx, wCancel := context.WithTimeout(t.connCtx, defaultWSWriteTimeout)
	defer wCancel()
	return t.conn.Write(wCtx, websocket.MessageBinary, raw)
}

// Close closes the underlying WebSocket immediately.
func (t *WSTransportConn) Close() error {
	t.cancel()
	return t.conn.CloseNow()
}

// StreamTransportConn implements TransportConn on top of any full-duplex binary stream
// (used for HTTP/2 gRPC-style bidirectional streaming transport).
type StreamTransportConn struct {
	name    string
	r       io.ReadCloser
	w       io.WriteCloser
	flusher http.Flusher
	writeMu sync.Mutex
	closeMu sync.Mutex
	closed  bool
}

// NewStreamTransportConn creates a bidirectional framed stream transport.
func NewStreamTransportConn(name string, r io.ReadCloser, w io.WriteCloser, flusher http.Flusher) *StreamTransportConn {
	if name == "" {
		name = string(TransportGRPC)
	}
	return &StreamTransportConn{
		name:    name,
		r:       r,
		w:       w,
		flusher: flusher,
	}
}

// TransportName returns the transport name ("grpc").
func (s *StreamTransportConn) TransportName() string { return s.name }

// ReadFrame reads one length-prefixed binary MuxFrame from s.r.
func (s *StreamTransportConn) ReadFrame(ctx context.Context) (MuxFrame, error) {
	if ctx != nil && ctx.Err() != nil {
		return MuxFrame{}, ctx.Err()
	}
	type readRes struct {
		frame MuxFrame
		err   error
	}
	if ctx == nil || ctx.Done() == nil {
		return ReadMuxFrame(s.r)
	}
	ch := make(chan readRes, 1)
	go func() {
		f, err := ReadMuxFrame(s.r)
		ch <- readRes{frame: f, err: err}
	}()
	select {
	case res := <-ch:
		return res.frame, res.err
	case <-ctx.Done():
		_ = s.Close()
		<-ch
		return MuxFrame{}, ctx.Err()
	}
}

// WriteFrame writes one binary MuxFrame to s.w and flushes immediately if supported.
func (s *StreamTransportConn) WriteFrame(ctx context.Context, frame MuxFrame) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := WriteMuxFrame(s.w, frame); err != nil {
		return err
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return nil
}

// Close closes both read and write halves idempotently.
func (s *StreamTransportConn) Close() error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	s.closeMu.Unlock()

	var firstErr error
	if s.w != nil {
		if err := s.w.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.r != nil {
		if err := s.r.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// MuxStream is one independent logical bidirectional stream multiplexed over a single MuxSession.
type MuxStream struct {
	id        uint32
	frameType FrameType
	session   *MuxSession
	recvCh    chan MuxFrame
	doneCh    chan struct{}

	mu     sync.Mutex
	closed bool
	seq    uint64
}

// ID returns the unique stream identifier.
func (s *MuxStream) ID() uint32 { return s.id }

// Type returns the stream's logical FrameType.
func (s *MuxStream) Type() FrameType { return s.frameType }

// Send writes a payload frame onto this logical stream.
func (s *MuxStream) Send(ctx context.Context, payload []byte, flags uint8) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrStreamClosed
	}
	s.seq++
	seq := s.seq
	s.mu.Unlock()

	return s.session.writeFrame(ctx, MuxFrame{
		StreamID: s.id,
		Type:     s.frameType,
		Flags:    flags,
		Seq:      seq,
		Payload:  payload,
	})
}

// Recv waits for the next frame on this logical stream, honoring ctx cancellation and stream closure.
func (s *MuxStream) Recv(ctx context.Context) (MuxFrame, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case f, ok := <-s.recvCh:
		if !ok {
			return MuxFrame{}, io.EOF
		}
		return f, nil
	case <-s.doneCh:
		select {
		case f, ok := <-s.recvCh:
			if ok {
				return f, nil
			}
		default:
		}
		return MuxFrame{}, io.EOF
	case <-ctx.Done():
		return MuxFrame{}, ctx.Err()
	}
}

// Close sends a FrameStreamClose frame and unregisters the stream locally.
func (s *MuxStream) Close(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	already := s.closed
	s.closed = true
	s.mu.Unlock()
	if already {
		return nil
	}
	_ = s.session.writeFrame(ctx, MuxFrame{
		StreamID: s.id,
		Type:     FrameStreamClose,
		Flags:    FlagEndStream,
	})
	s.session.removeStream(s.id)
	return nil
}

func (s *MuxStream) closeLocal() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	close(s.doneCh)
	s.mu.Unlock()
}

func (s *MuxStream) deliver(f MuxFrame) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	s.mu.Unlock()

	select {
	case s.recvCh <- f:
		return true
	case <-s.doneCh:
		return false
	case <-s.session.closedCh:
		return false
	}
}

// MuxSession multiplexes independent logical streams (control, heartbeat, CAS, LLM broker, events)
// over one underlying TransportConn.
type MuxSession struct {
	transport  TransportConn
	isClient   bool
	nextID     atomic.Uint32
	onIncoming func(*MuxStream)

	mu         sync.RWMutex
	streams    map[uint32]*MuxStream
	closed     bool
	closedCh   chan struct{}
	readerDone chan struct{}
	cancelRead context.CancelFunc
}

// NewMuxSession starts a MuxSession on transport. Client sessions allocate odd stream IDs (1, 3, 5...);
// server sessions allocate even stream IDs (2, 4, 6...) to prevent stream ID collisions.
func NewMuxSession(transport TransportConn, isClient bool, onIncoming func(*MuxStream)) *MuxSession {
	s, ctx := newMuxSessionDeferred(transport, isClient, onIncoming)
	s.start(ctx)
	return s
}

func newMuxSessionDeferred(transport TransportConn, isClient bool, onIncoming func(*MuxStream)) (*MuxSession, context.Context) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &MuxSession{
		transport:  transport,
		isClient:   isClient,
		onIncoming: onIncoming,
		streams:    make(map[uint32]*MuxStream),
		closedCh:   make(chan struct{}),
		readerDone: make(chan struct{}),
		cancelRead: cancel,
	}
	if isClient {
		s.nextID.Store(1)
	} else {
		s.nextID.Store(2)
	}
	return s, ctx
}

func (m *MuxSession) start(ctx context.Context) {
	go m.readLoop(ctx)
}

// TransportName returns the underlying transport's name ("ws" or "grpc").
func (m *MuxSession) TransportName() string {
	return m.transport.TransportName()
}

// ActiveStreamCount returns the number of currently open logical streams.
func (m *MuxSession) ActiveStreamCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.streams)
}

// Done returns a channel closed when the MuxSession shuts down or the underlying connection drops.
func (m *MuxSession) Done() <-chan struct{} {
	return m.closedCh
}

// OpenStream opens a new outbound logical stream of type ft.
func (m *MuxSession) OpenStream(ft FrameType) (*MuxStream, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, ErrTunnelClosed
	}
	id := m.nextID.Add(2) - 2
	st := &MuxStream{
		id:        id,
		frameType: ft,
		session:   m,
		recvCh:    make(chan MuxFrame, defaultStreamQueueDepth),
		doneCh:    make(chan struct{}),
	}
	m.streams[id] = st
	return st, nil
}

func (m *MuxSession) writeFrame(ctx context.Context, f MuxFrame) error {
	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()
	if closed {
		return ErrTunnelClosed
	}
	return m.transport.WriteFrame(ctx, f)
}

func (m *MuxSession) removeStream(id uint32) {
	m.mu.Lock()
	st, ok := m.streams[id]
	if ok {
		delete(m.streams, id)
	}
	m.mu.Unlock()
	if ok {
		st.closeLocal()
	}
}

func (m *MuxSession) readLoop(ctx context.Context) {
	defer close(m.readerDone)
	defer m.shutdownInternal()

	for {
		frame, err := m.transport.ReadFrame(ctx)
		if err != nil {
			return
		}

		if frame.Type == FrameStreamClose || frame.Type == FrameStreamReset {
			m.removeStream(frame.StreamID)
			continue
		}

		m.mu.Lock()
		st, exists := m.streams[frame.StreamID]
		isNew := false
		if !exists && !m.closed {
			st = &MuxStream{
				id:        frame.StreamID,
				frameType: frame.Type,
				session:   m,
				recvCh:    make(chan MuxFrame, defaultStreamQueueDepth),
				doneCh:    make(chan struct{}),
			}
			m.streams[frame.StreamID] = st
			isNew = true
		}
		m.mu.Unlock()

		if st == nil {
			continue
		}
		st.deliver(frame)
		if isNew && m.onIncoming != nil {
			go m.onIncoming(st)
		}
		if frame.Flags&FlagEndStream != 0 {
			m.removeStream(frame.StreamID)
		}
	}
}

func (m *MuxSession) shutdownInternal() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	streams := make([]*MuxStream, 0, len(m.streams))
	for _, st := range m.streams {
		streams = append(streams, st)
	}
	m.streams = make(map[uint32]*MuxStream)
	close(m.closedCh)
	m.mu.Unlock()

	for _, st := range streams {
		st.closeLocal()
	}
	_ = m.transport.Close()
}

// Close tears down the MuxSession and waits for its reader goroutine to exit cleanly.
func (m *MuxSession) Close() error {
	m.cancelRead()
	m.shutdownInternal()
	<-m.readerDone
	return nil
}

// IsClosed reports whether m has been closed.
func (m *MuxSession) IsClosed() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.closed
}

// SendOneShot opens a logical stream, sends a single frame with FlagEndStream, and closes locally.
func (m *MuxSession) SendOneShot(ctx context.Context, ft FrameType, payload []byte) error {
	st, err := m.OpenStream(ft)
	if err != nil {
		return err
	}
	defer m.removeStream(st.ID())
	return st.Send(ctx, payload, FlagEndStream)
}

// RoundTrip opens a logical stream, sends reqPayload, awaits one response frame, and closes the stream.
func (m *MuxSession) RoundTrip(ctx context.Context, ft FrameType, reqPayload []byte) (MuxFrame, error) {
	st, err := m.OpenStream(ft)
	if err != nil {
		return MuxFrame{}, err
	}
	defer m.removeStream(st.ID())
	if err := st.Send(ctx, reqPayload, 0); err != nil {
		return MuxFrame{}, err
	}
	resp, err := st.Recv(ctx)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return MuxFrame{}, ErrStreamClosed
		}
		return MuxFrame{}, err
	}
	return resp, nil
}
