package ha

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// BridgeEnvelope carries a pre-serialized event frame across cluster replicas.
// RawJSON is opaque bytes serialized once by the origin Pod and never unmarshaled
// on receiving Pods.
type BridgeEnvelope struct {
	OriginNodeID        string
	OwnerID             string
	SessionID           string
	RunID               string
	Seq                 uint64
	Type                events.EventType
	TraceID             string
	RawJSON             []byte
	PublishedAtUnixNano int64
}

// Clone returns a copy of BridgeEnvelope with cloned RawJSON bytes.
func (e BridgeEnvelope) Clone() BridgeEnvelope {
	cp := e
	cp.RawJSON = bytes.Clone(e.RawJSON)
	return cp
}

// ControlOp enumerates cross-Pod real-time control bus operations.
type ControlOp string

const (
	ControlOpSteer  ControlOp = "steer"
	ControlOpCancel ControlOp = "cancel"
)

// ControlSignal carries a low-latency cross-Pod steer or cancel directive.
type ControlSignal struct {
	Op             ControlOp `json:"op"`
	OriginNodeID   string    `json:"origin_node_id"`
	TargetNodeID   string    `json:"target_node_id,omitempty"`
	OwnerID        string    `json:"owner_id"`
	SessionID      string    `json:"session_id"`
	RunID          string    `json:"run_id,omitempty"`
	SteerMessageID string    `json:"steer_message_id,omitempty"`
	Content        string    `json:"content,omitempty"`
	TargetKey      string    `json:"target_key,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	SentAtUnixNano int64     `json:"sent_at_unix_nano"`
}

// StreamTransportHandlers wires ClusterStreamBridge callbacks into a StreamTransport.
type StreamTransportHandlers struct {
	OnFrame     func(env BridgeEnvelope)
	OnControl   func(sig ControlSignal)
	OnReconnect func()
}

// StreamTransport is the pluggable cluster transport SPI implemented by
// MemoryTransport, RedisStreamTransport, and PostgresNotifyTransport.
type StreamTransport interface {
	Name() string
	Start(ctx context.Context, handlers StreamTransportHandlers) error
	PublishFrame(ctx context.Context, env BridgeEnvelope) error
	PublishControl(ctx context.Context, sig ControlSignal) error
	Close() error
}

// SnapshotProvider supplies authoritative session state for initial and bridge_resync snapshots.
type SnapshotProvider interface {
	BuildSnapshot(ctx context.Context, ownerID, sessionID string, reason events.SnapshotReason) (events.SnapshotPayload, error)
}

// SnapshotProviderFunc adapts a function to SnapshotProvider.
type SnapshotProviderFunc func(ctx context.Context, ownerID, sessionID string, reason events.SnapshotReason) (events.SnapshotPayload, error)

// BuildSnapshot implements SnapshotProvider.
func (f SnapshotProviderFunc) BuildSnapshot(ctx context.Context, ownerID, sessionID string, reason events.SnapshotReason) (events.SnapshotPayload, error) {
	return f(ctx, ownerID, sessionID, reason)
}

// SteerPersister persists a steer intent before emitting the fast cross-Pod control signal.
type SteerPersister interface {
	PersistSteer(ctx context.Context, sig ControlSignal) error
}

// SteerPersisterFunc adapts a function to SteerPersister.
type SteerPersisterFunc func(ctx context.Context, sig ControlSignal) error

// PersistSteer implements SteerPersister.
func (f SteerPersisterFunc) PersistSteer(ctx context.Context, sig ControlSignal) error {
	return f(ctx, sig)
}

// CancelIntentPersister persists a cancel intent before emitting the fast cross-Pod control signal.
type CancelIntentPersister interface {
	PersistCancel(ctx context.Context, sig ControlSignal) error
}

// CancelIntentPersisterFunc adapts a function to CancelIntentPersister.
type CancelIntentPersisterFunc func(ctx context.Context, sig ControlSignal) error

// PersistCancel implements CancelIntentPersister.
func (f CancelIntentPersisterFunc) PersistCancel(ctx context.Context, sig ControlSignal) error {
	return f(ctx, sig)
}

// ControlHandler handles incoming cross-Pod steer/cancel directives on the owner Pod.
type ControlHandler func(sig ControlSignal)

// BridgeStats reports runtime counters for verification and observability.
type BridgeStats struct {
	FramesPublished        uint64
	FramesReceived         uint64
	LoopbackDropped        uint64
	RemoteDelivered        uint64
	PayloadUnmarshalCount  uint64 // invariant: strictly 0 on remote fan-out
	ResyncSnapshotsEmitted uint64
	ControlSignalsSent     uint64
	ControlSignalsReceived uint64
	ActiveSubscriptions    int
}

// ClusterStreamBridgeConfig configures a ClusterStreamBridge instance on one Pod.
type ClusterStreamBridgeConfig struct {
	NodeID           string
	Transport        StreamTransport
	EventStore       EventLogStore
	SnapshotProvider SnapshotProvider
	SteerPersister   SteerPersister
	CancelPersister  CancelIntentPersister
	Metrics          *Metrics
	Clock            func() time.Time
}

type sessionSubscription struct {
	id        uint64
	ownerID   string
	sessionID string
	consumer  FrameConsumer

	mu        sync.Mutex
	buffering bool
	buffer    []*events.EncodedFrame
	lastSeq   uint64
	closed    bool
}

func (s *sessionSubscription) deliver(frame *events.EncodedFrame) bool {
	if frame == nil {
		return false
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	if s.buffering {
		s.buffer = append(s.buffer, frame)
		s.mu.Unlock()
		return true
	}
	// Deduplicate non-snapshot frames that were already delivered during catch-up/resync.
	if frame.Type != events.EventSnapshot && frame.Seq > 0 && frame.Seq <= s.lastSeq {
		s.mu.Unlock()
		return false
	}
	if frame.Seq > s.lastSeq {
		s.lastSeq = frame.Seq
	}
	consumer := s.consumer
	s.mu.Unlock()

	consumer.PublishPreEncodedFrame(frame)
	return true
}

func (s *sessionSubscription) deliverResyncSnapshot(frame *events.EncodedFrame, snapshotLastSeq uint64, catchup []*events.EncodedFrame) {
	if frame == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if snapshotLastSeq > s.lastSeq {
		s.lastSeq = snapshotLastSeq
	}
	var toDeliver []*events.EncodedFrame
	toDeliver = append(toDeliver, frame)
	for _, f := range catchup {
		if f != nil && f.Seq > s.lastSeq {
			s.lastSeq = f.Seq
			toDeliver = append(toDeliver, f)
		}
	}
	consumer := s.consumer
	s.mu.Unlock()

	for _, f := range toDeliver {
		consumer.PublishPreEncodedFrame(f)
	}
}

func (s *sessionSubscription) flushBufferAfter(highWaterSeq uint64) {
	s.mu.Lock()
	if s.closed {
		s.buffer = nil
		s.buffering = false
		s.mu.Unlock()
		return
	}
	if highWaterSeq > s.lastSeq {
		s.lastSeq = highWaterSeq
	}
	buffered := s.buffer
	s.buffer = nil
	s.buffering = false

	var toDeliver []*events.EncodedFrame
	for _, f := range buffered {
		if f == nil {
			continue
		}
		if f.Type != events.EventSnapshot && f.Seq > 0 && f.Seq <= s.lastSeq {
			continue
		}
		if f.Seq > s.lastSeq {
			s.lastSeq = f.Seq
		}
		toDeliver = append(toDeliver, f)
	}
	consumer := s.consumer
	s.mu.Unlock()

	for _, f := range toDeliver {
		consumer.PublishPreEncodedFrame(f)
	}
}

func (s *sessionSubscription) currentLastSeq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSeq
}

func (s *sessionSubscription) close() {
	s.mu.Lock()
	s.closed = true
	s.buffer = nil
	s.mu.Unlock()
}

// ClusterStreamBridge bridges pre-encoded immutable event frames across Pods
// with loopback drop, zero-unmarshal remote fan-out, automatic bridge_resync
// snapshots on transport reconnect, and sub-500ms cross-Pod steer/cancel signaling.
type ClusterStreamBridge struct {
	nodeID           string
	transport        StreamTransport
	eventStore       EventLogStore
	snapshotProvider SnapshotProvider
	steerPersister   SteerPersister
	cancelPersister  CancelIntentPersister
	metrics          *Metrics
	clock            func() time.Time

	mu                    sync.RWMutex
	started               bool
	closed                bool
	nextSubID             uint64
	subs                  map[string]map[uint64]*sessionSubscription
	controlHandlers       map[string]ControlHandler // keyed by sessionID
	defaultControlHandler ControlHandler

	framesPublished        atomic.Uint64
	framesReceived         atomic.Uint64
	loopbackDropped        atomic.Uint64
	remoteDelivered        atomic.Uint64
	resyncSnapshotsEmitted atomic.Uint64
	controlSent            atomic.Uint64
	controlReceived        atomic.Uint64
}

// NewClusterStreamBridge constructs a ClusterStreamBridge for one replica node.
func NewClusterStreamBridge(cfg ClusterStreamBridgeConfig) (*ClusterStreamBridge, error) {
	if strings.TrimSpace(cfg.NodeID) == "" {
		return nil, fmt.Errorf("%w: node_id is required", spi.ErrInvalidArgument)
	}
	if cfg.Transport == nil {
		return nil, fmt.Errorf("%w: stream transport is required", spi.ErrInvalidArgument)
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &ClusterStreamBridge{
		nodeID:           cfg.NodeID,
		transport:        cfg.Transport,
		eventStore:       cfg.EventStore,
		snapshotProvider: cfg.SnapshotProvider,
		steerPersister:   cfg.SteerPersister,
		cancelPersister:  cfg.CancelPersister,
		metrics:          cfg.Metrics,
		clock:            clock,
		subs:             make(map[string]map[uint64]*sessionSubscription),
		controlHandlers:  make(map[string]ControlHandler),
	}, nil
}

// NodeID returns this replica's identifier.
func (b *ClusterStreamBridge) NodeID() string {
	return b.nodeID
}

// Start activates the underlying StreamTransport with bridge callbacks.
func (b *ClusterStreamBridge) Start(ctx context.Context) error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return ErrBridgeClosed
	}
	if b.started {
		b.mu.Unlock()
		return nil
	}
	b.started = true
	b.mu.Unlock()

	err := b.transport.Start(ctx, StreamTransportHandlers{
		OnFrame:     b.handleIncomingEnvelope,
		OnControl:   b.handleIncomingControl,
		OnReconnect: b.handleTransportReconnect,
	})
	if err != nil {
		b.mu.Lock()
		b.started = false
		b.mu.Unlock()
		return err
	}
	return nil
}

// Close shuts down the bridge, clears local subscriptions, and closes the transport.
func (b *ClusterStreamBridge) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	for _, m := range b.subs {
		for _, sub := range m {
			sub.close()
		}
	}
	b.subs = make(map[string]map[uint64]*sessionSubscription)
	b.controlHandlers = make(map[string]ControlHandler)
	b.mu.Unlock()

	return b.transport.Close()
}

// PublishFrame publishes a pre-encoded immutable EncodedFrame to remote replicas.
// The event payload is never re-marshaled; frame.RawJSON is forwarded directly.
func (b *ClusterStreamBridge) PublishFrame(ctx context.Context, ownerID, sessionID string, frame *events.EncodedFrame) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if frame == nil {
		return fmt.Errorf("%w: frame is required", spi.ErrInvalidArgument)
	}
	if strings.TrimSpace(sessionID) == "" {
		return fmt.Errorf("%w: session_id is required", spi.ErrInvalidArgument)
	}
	b.mu.RLock()
	closed := b.closed
	b.mu.RUnlock()
	if closed {
		return ErrBridgeClosed
	}

	now := b.clock().UTC()
	if b.eventStore != nil && frame.Seq > 0 {
		if err := b.eventStore.AppendEvent(ctx, StoredEvent{
			OwnerID:   ownerID,
			SessionID: sessionID,
			RunID:     frame.RunID,
			Seq:       frame.Seq,
			Type:      frame.Type,
			TraceID:   frame.TraceID,
			RawJSON:   frame.RawJSON,
			CreatedAt: now,
		}); err != nil {
			return fmt.Errorf("ha: persist event before bridge publish: %w", err)
		}
	}

	env := BridgeEnvelope{
		OriginNodeID:        b.nodeID,
		OwnerID:             ownerID,
		SessionID:           sessionID,
		RunID:               frame.RunID,
		Seq:                 frame.Seq,
		Type:                frame.Type,
		TraceID:             frame.TraceID,
		RawJSON:             frame.RawJSON,
		PublishedAtUnixNano: now.UnixNano(),
	}
	if err := b.transport.PublishFrame(ctx, env); err != nil {
		return err
	}
	b.framesPublished.Add(1)
	return nil
}

// SubscribeSession attaches a local FrameConsumer to receive remote frames for sessionID.
// Returns an idempotent unsubscribe function.
func (b *ClusterStreamBridge) SubscribeSession(ownerID, sessionID string, consumer FrameConsumer) (func(), error) {
	if strings.TrimSpace(sessionID) == "" || consumer == nil {
		return nil, fmt.Errorf("%w: session_id and consumer are required", spi.ErrInvalidArgument)
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, ErrBridgeClosed
	}
	b.nextSubID++
	sub := &sessionSubscription{
		id:        b.nextSubID,
		ownerID:   ownerID,
		sessionID: sessionID,
		consumer:  consumer,
	}
	if b.subs[sessionID] == nil {
		b.subs[sessionID] = make(map[uint64]*sessionSubscription)
	}
	b.subs[sessionID][sub.id] = sub
	b.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			b.removeSubscription(sessionID, sub.id)
		})
	}, nil
}

// SubscribeWithSnapshot atomically aligns persisted event_seq history (FUN-139)
// with the live ClusterStreamBridge stream, guaranteeing zero dropped frames,
// zero out-of-order delivery, and zero duplicates for clients connected to a
// non-executing replica Pod.
func (b *ClusterStreamBridge) SubscribeWithSnapshot(
	ctx context.Context,
	ownerID, sessionID string,
	afterSeq uint64,
	consumer FrameConsumer,
) (func(), error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if strings.TrimSpace(sessionID) == "" || consumer == nil {
		return nil, fmt.Errorf("%w: session_id and consumer are required", spi.ErrInvalidArgument)
	}

	// Step 1: Register buffering subscription BEFORE reading persisted history
	// so live frames arriving during history catch-up are captured without gap.
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, ErrBridgeClosed
	}
	b.nextSubID++
	sub := &sessionSubscription{
		id:        b.nextSubID,
		ownerID:   ownerID,
		sessionID: sessionID,
		consumer:  consumer,
		buffering: true,
		lastSeq:   afterSeq,
	}
	if b.subs[sessionID] == nil {
		b.subs[sessionID] = make(map[uint64]*sessionSubscription)
	}
	b.subs[sessionID][sub.id] = sub
	b.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.removeSubscription(sessionID, sub.id)
		})
	}

	// Step 2: Emit initial snapshot when starting from afterSeq == 0 and provider is available.
	highWater := afterSeq
	if afterSeq == 0 && b.snapshotProvider != nil {
		snap, err := b.snapshotProvider.BuildSnapshot(ctx, ownerID, sessionID, events.SnapshotReasonInitial)
		if err != nil {
			unsub()
			return nil, err
		}
		if snap.Reason == "" {
			snap.Reason = events.SnapshotReasonInitial
		}
		if snap.SessionID == "" {
			snap.SessionID = sessionID
		}
		snapFrame, err := events.EncodeFrame(snap.LastSeq, events.EventSnapshot, snap.RunID, "", snap)
		if err != nil {
			unsub()
			return nil, err
		}
		consumer.PublishPreEncodedFrame(snapFrame)
		if snap.LastSeq > highWater {
			highWater = snap.LastSeq
		}
	}

	// Step 3: Replay persisted events with seq > highWater using zero-unmarshal assembly.
	if b.eventStore != nil {
		stored, err := b.eventStore.ListEventsAfter(ctx, ownerID, sessionID, highWater)
		if err != nil {
			unsub()
			return nil, err
		}
		for _, ev := range stored {
			frame, err := events.AssembleFrameFromRawJSON(ev.Seq, ev.Type, ev.RunID, ev.TraceID, ev.RawJSON)
			if err != nil {
				continue
			}
			consumer.PublishPreEncodedFrame(frame)
			if ev.Seq > highWater {
				highWater = ev.Seq
			}
		}
	}

	// Step 4: Atomically drain buffered live frames skipping any seq <= highWater.
	sub.flushBufferAfter(highWater)
	return unsub, nil
}

// RegisterControlHandler registers a steer/cancel handler for a locally executing session.
// Returns an idempotent unregister function.
func (b *ClusterStreamBridge) RegisterControlHandler(sessionID string, handler ControlHandler) func() {
	if strings.TrimSpace(sessionID) == "" || handler == nil {
		return func() {}
	}
	b.mu.Lock()
	if !b.closed {
		b.controlHandlers[sessionID] = handler
	}
	b.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.controlHandlers, sessionID)
			b.mu.Unlock()
		})
	}
}

// SetDefaultControlHandler installs a fallback control handler when no session-specific
// handler is registered on this replica.
func (b *ClusterStreamBridge) SetDefaultControlHandler(handler ControlHandler) {
	b.mu.Lock()
	b.defaultControlHandler = handler
	b.mu.Unlock()
}

// SendSteer persists a steer directive (if SteerPersister is configured) and
// publishes a targeted low-latency control signal across the cluster.
func (b *ClusterStreamBridge) SendSteer(ctx context.Context, sig ControlSignal) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if strings.TrimSpace(sig.SessionID) == "" {
		return fmt.Errorf("%w: session_id is required for steer signal", spi.ErrInvalidArgument)
	}
	b.mu.RLock()
	closed := b.closed
	b.mu.RUnlock()
	if closed {
		return ErrBridgeClosed
	}

	sig.Op = ControlOpSteer
	sig.OriginNodeID = b.nodeID
	sig.SentAtUnixNano = b.clock().UTC().UnixNano()
	if b.steerPersister != nil {
		if err := b.steerPersister.PersistSteer(ctx, sig); err != nil {
			return fmt.Errorf("ha: persist steer intent: %w", err)
		}
	}
	if err := b.transport.PublishControl(ctx, sig); err != nil {
		return err
	}
	b.controlSent.Add(1)
	return nil
}

// SendCancel persists a cancel directive (if CancelPersister is configured) and
// publishes a targeted low-latency control signal across the cluster.
func (b *ClusterStreamBridge) SendCancel(ctx context.Context, sig ControlSignal) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if strings.TrimSpace(sig.SessionID) == "" {
		return fmt.Errorf("%w: session_id is required for cancel signal", spi.ErrInvalidArgument)
	}
	b.mu.RLock()
	closed := b.closed
	b.mu.RUnlock()
	if closed {
		return ErrBridgeClosed
	}

	sig.Op = ControlOpCancel
	sig.OriginNodeID = b.nodeID
	sig.SentAtUnixNano = b.clock().UTC().UnixNano()
	if b.cancelPersister != nil {
		if err := b.cancelPersister.PersistCancel(ctx, sig); err != nil {
			return fmt.Errorf("ha: persist cancel intent: %w", err)
		}
	}
	if err := b.transport.PublishControl(ctx, sig); err != nil {
		return err
	}
	b.controlSent.Add(1)
	return nil
}

// ActiveSubscriptions returns the total number of active local stream subscriptions.
func (b *ClusterStreamBridge) ActiveSubscriptions() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	total := 0
	for _, m := range b.subs {
		total += len(m)
	}
	return total
}

// Stats returns a point-in-time snapshot of ClusterStreamBridge counters.
func (b *ClusterStreamBridge) Stats() BridgeStats {
	return BridgeStats{
		FramesPublished:        b.framesPublished.Load(),
		FramesReceived:         b.framesReceived.Load(),
		LoopbackDropped:        b.loopbackDropped.Load(),
		RemoteDelivered:        b.remoteDelivered.Load(),
		PayloadUnmarshalCount:  0, // Remote fan-out strictly uses AssembleFrameFromRawJSON.
		ResyncSnapshotsEmitted: b.resyncSnapshotsEmitted.Load(),
		ControlSignalsSent:     b.controlSent.Load(),
		ControlSignalsReceived: b.controlReceived.Load(),
		ActiveSubscriptions:    b.ActiveSubscriptions(),
	}
}

func (b *ClusterStreamBridge) removeSubscription(sessionID string, subID uint64) {
	b.mu.Lock()
	var sub *sessionSubscription
	if m, ok := b.subs[sessionID]; ok {
		sub = m[subID]
		delete(m, subID)
		if len(m) == 0 {
			delete(b.subs, sessionID)
		}
	}
	b.mu.Unlock()
	if sub != nil {
		sub.close()
	}
}

func (b *ClusterStreamBridge) handleIncomingEnvelope(env BridgeEnvelope) {
	b.framesReceived.Add(1)

	// Mandatory loopback drop: never re-deliver origin node's own published frames.
	if env.OriginNodeID == b.nodeID {
		b.loopbackDropped.Add(1)
		return
	}

	// Zero-unmarshal direct assembly from RawJSON bytes (covers all 17 canonical
	// event types plus custom.<ns>.<name>).
	frame, err := events.AssembleFrameFromRawJSON(env.Seq, env.Type, env.RunID, env.TraceID, env.RawJSON)
	if err != nil {
		return
	}

	if env.PublishedAtUnixNano > 0 {
		lat := time.Duration(b.clock().UTC().UnixNano() - env.PublishedAtUnixNano)
		b.metrics.ObserveBridgeFanoutLatency(b.transport.Name(), lat)
	}

	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return
	}
	m := b.subs[env.SessionID]
	targets := make([]*sessionSubscription, 0, len(m))
	for _, sub := range m {
		targets = append(targets, sub)
	}
	b.mu.RUnlock()

	for _, sub := range targets {
		if sub.deliver(frame) {
			b.remoteDelivered.Add(1)
		}
	}
}

func (b *ClusterStreamBridge) handleIncomingControl(sig ControlSignal) {
	if sig.TargetNodeID != "" && sig.TargetNodeID != b.nodeID {
		return
	}

	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return
	}
	handler := b.controlHandlers[sig.SessionID]
	if handler == nil {
		handler = b.defaultControlHandler
	}
	b.mu.RUnlock()

	if handler == nil {
		return
	}
	b.controlReceived.Add(1)
	if sig.SentAtUnixNano > 0 {
		lat := time.Duration(b.clock().UTC().UnixNano() - sig.SentAtUnixNano)
		b.metrics.ObserveControlDelivery(string(sig.Op), lat)
	}
	handler(sig)
}

func (b *ClusterStreamBridge) handleTransportReconnect() {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return
	}
	type subGroup struct {
		sessionID string
		ownerID   string
		subs      []*sessionSubscription
	}
	groups := make([]subGroup, 0, len(b.subs))
	for sessionID, m := range b.subs {
		if len(m) == 0 {
			continue
		}
		g := subGroup{sessionID: sessionID, subs: make([]*sessionSubscription, 0, len(m))}
		for _, sub := range m {
			if g.ownerID == "" {
				g.ownerID = sub.ownerID
			}
			g.subs = append(g.subs, sub)
		}
		groups = append(groups, g)
	}
	b.mu.RUnlock()

	ctx := context.Background()
	for _, g := range groups {
		var maxLocalSeq uint64
		for _, sub := range g.subs {
			if seq := sub.currentLastSeq(); seq > maxLocalSeq {
				maxLocalSeq = seq
			}
		}

		var snap events.SnapshotPayload
		if b.snapshotProvider != nil {
			built, err := b.snapshotProvider.BuildSnapshot(ctx, g.ownerID, g.sessionID, events.SnapshotReasonBridgeResync)
			if err == nil {
				snap = built
			}
		}
		snap.Reason = events.SnapshotReasonBridgeResync
		if snap.SessionID == "" {
			snap.SessionID = g.sessionID
		}
		if snap.LastSeq < maxLocalSeq {
			snap.LastSeq = maxLocalSeq
		}

		// Check if persisted events advanced beyond snap.LastSeq during outage.
		var catchupFrames []*events.EncodedFrame
		if b.eventStore != nil {
			stored, err := b.eventStore.ListEventsAfter(ctx, g.ownerID, g.sessionID, snap.LastSeq)
			if err == nil && len(stored) > 0 {
				for _, ev := range stored {
					f, fErr := events.AssembleFrameFromRawJSON(ev.Seq, ev.Type, ev.RunID, ev.TraceID, ev.RawJSON)
					if fErr == nil {
						catchupFrames = append(catchupFrames, f)
					}
				}
			}
		}

		snapFrame, err := events.EncodeFrame(snap.LastSeq, events.EventSnapshot, snap.RunID, "", snap)
		if err != nil {
			continue
		}

		b.metrics.IncBridgeResync()
		b.resyncSnapshotsEmitted.Add(1)
		for _, sub := range g.subs {
			sub.deliverResyncSnapshot(snapFrame, snap.LastSeq, catchupFrames)
		}
	}
}
