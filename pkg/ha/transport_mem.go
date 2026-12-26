package ha

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/peter061112/gag/pkg/spi"
)

// MemoryClusterBus simulates a shared multi-Pod transport fabric in memory for
// deterministic unit tests, partition/reconnect simulation, and -race chaos tests.
type MemoryClusterBus struct {
	mu    sync.RWMutex
	nodes map[string]*MemoryTransport
}

// NewMemoryClusterBus constructs an empty in-memory cluster transport bus.
func NewMemoryClusterBus() *MemoryClusterBus {
	return &MemoryClusterBus{
		nodes: make(map[string]*MemoryTransport),
	}
}

// NewTransport creates a MemoryTransport endpoint bound to nodeID on this bus.
func (bus *MemoryClusterBus) NewTransport(nodeID string) (*MemoryTransport, error) {
	if strings.TrimSpace(nodeID) == "" {
		return nil, fmt.Errorf("%w: node_id is required", spi.ErrInvalidArgument)
	}
	return &MemoryTransport{
		bus:    bus,
		nodeID: nodeID,
	}, nil
}

func (bus *MemoryClusterBus) register(t *MemoryTransport) {
	bus.mu.Lock()
	bus.nodes[t.nodeID] = t
	bus.mu.Unlock()
}

func (bus *MemoryClusterBus) unregister(nodeID string) {
	bus.mu.Lock()
	delete(bus.nodes, nodeID)
	bus.mu.Unlock()
}

func (bus *MemoryClusterBus) snapshotNodes() []*MemoryTransport {
	bus.mu.RLock()
	out := make([]*MemoryTransport, 0, len(bus.nodes))
	for _, n := range bus.nodes {
		out = append(out, n)
	}
	bus.mu.RUnlock()
	return out
}

// MemoryTransport is a StreamTransport endpoint connected to a MemoryClusterBus.
type MemoryTransport struct {
	bus    *MemoryClusterBus
	nodeID string

	mu           sync.RWMutex
	started      bool
	closed       bool
	disconnected bool
	handlers     StreamTransportHandlers
}

var _ StreamTransport = (*MemoryTransport)(nil)

// Name returns "memory".
func (t *MemoryTransport) Name() string { return TransportMemory }

// Start attaches this transport to the shared MemoryClusterBus.
func (t *MemoryTransport) Start(ctx context.Context, handlers StreamTransportHandlers) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return ErrBridgeClosed
	}
	t.handlers = handlers
	t.started = true
	t.mu.Unlock()

	t.bus.register(t)
	return nil
}

// PublishFrame fans out env (with cloned immutable RawJSON) to all connected peers on the bus,
// including the origin node so ClusterStreamBridge loopback-drop is actively exercised.
func (t *MemoryTransport) PublishFrame(ctx context.Context, env BridgeEnvelope) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	t.mu.RLock()
	if t.closed {
		t.mu.RUnlock()
		return ErrBridgeClosed
	}
	if t.disconnected {
		t.mu.RUnlock()
		return ErrTransportDisconnected
	}
	t.mu.RUnlock()

	cloned := env.Clone()
	for _, peer := range t.bus.snapshotNodes() {
		peer.mu.RLock()
		active := peer.started && !peer.closed && !peer.disconnected
		fn := peer.handlers.OnFrame
		peer.mu.RUnlock()
		if active && fn != nil {
			fn(cloned.Clone())
		}
	}
	return nil
}

// PublishControl delivers sig immediately to connected peers on the bus.
func (t *MemoryTransport) PublishControl(ctx context.Context, sig ControlSignal) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	t.mu.RLock()
	if t.closed {
		t.mu.RUnlock()
		return ErrBridgeClosed
	}
	if t.disconnected {
		t.mu.RUnlock()
		return ErrTransportDisconnected
	}
	t.mu.RUnlock()

	for _, peer := range t.bus.snapshotNodes() {
		peer.mu.RLock()
		active := peer.started && !peer.closed && !peer.disconnected
		fn := peer.handlers.OnControl
		peer.mu.RUnlock()
		if active && fn != nil {
			fn(sig)
		}
	}
	return nil
}

// Disconnect simulates a network partition / transport drop for this Pod.
func (t *MemoryTransport) Disconnect() {
	t.mu.Lock()
	t.disconnected = true
	t.mu.Unlock()
}

// Reconnect restores transport connectivity and fires OnReconnect so
// ClusterStreamBridge automatically emits a bridge_resync snapshot.
func (t *MemoryTransport) Reconnect() {
	t.mu.Lock()
	wasDisconnected := t.disconnected
	t.disconnected = false
	closed := t.closed
	onReconnect := t.handlers.OnReconnect
	t.mu.Unlock()

	if wasDisconnected && !closed && onReconnect != nil {
		onReconnect()
	}
}

// Close detaches this endpoint from MemoryClusterBus.
func (t *MemoryTransport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.mu.Unlock()

	t.bus.unregister(t.nodeID)
	return nil
}
