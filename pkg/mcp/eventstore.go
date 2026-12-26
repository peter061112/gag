package mcp

import (
	"context"
	"fmt"
	"iter"
	"sync"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

type streamKey struct {
	sessionID string
	streamID  string
}

type streamRing struct {
	baseIndex int
	events    [][]byte
}

// RingEventStore is a thread-safe bounded ring-buffer implementation of sdkmcp.EventStore
// supporting Last-Event-ID SSE stream resumption with bounded per-stream event retention
// and Prometheus resume observability.
type RingEventStore struct {
	mu        sync.Mutex
	maxEvents int
	streams   map[streamKey]*streamRing
	metrics   *Metrics
}

// NewRingEventStore creates a RingEventStore retaining up to maxEvents per stream
// (defaulting to DefaultEventStoreMaxEvents when maxEvents <= 0).
func NewRingEventStore(maxEvents int, metrics *Metrics) *RingEventStore {
	if maxEvents <= 0 {
		maxEvents = DefaultEventStoreMaxEvents
	}
	return &RingEventStore{
		maxEvents: maxEvents,
		streams:   make(map[streamKey]*streamRing),
		metrics:   metrics,
	}
}

// Open initializes storage for (sessionID, streamID).
func (s *RingEventStore) Open(_ context.Context, sessionID, streamID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := streamKey{sessionID: sessionID, streamID: streamID}
	if _, exists := s.streams[k]; !exists {
		s.streams[k] = &streamRing{}
	}
	return nil
}

// Append appends an SSE event payload to the bounded stream ring buffer.
func (s *RingEventStore) Append(_ context.Context, sessionID, streamID string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := streamKey{sessionID: sessionID, streamID: streamID}
	ring, exists := s.streams[k]
	if !exists {
		return fmt.Errorf("mcp: event stream (%s, %s) not open", sessionID, streamID)
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	ring.events = append(ring.events, cp)
	if len(ring.events) > s.maxEvents {
		drop := len(ring.events) - s.maxEvents
		ring.events = ring.events[drop:]
		ring.baseIndex += drop
	}
	return nil
}

// After iterates over all retained events strictly after index.
// If any event after index was purged by ring eviction, it yields sdkmcp.ErrEventsPurged immediately.
func (s *RingEventStore) After(_ context.Context, sessionID, streamID string, index int) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		s.mu.Lock()
		k := streamKey{sessionID: sessionID, streamID: streamID}
		ring, exists := s.streams[k]
		if !exists {
			s.mu.Unlock()
			yield(nil, fmt.Errorf("mcp: event stream (%s, %s) not found", sessionID, streamID))
			return
		}
		start := index + 1
		if start < ring.baseIndex {
			s.mu.Unlock()
			yield(nil, sdkmcp.ErrEventsPurged)
			return
		}
		rel := start - ring.baseIndex
		var snapshot [][]byte
		if rel < len(ring.events) {
			snapshot = make([][]byte, len(ring.events)-rel)
			for i := rel; i < len(ring.events); i++ {
				cp := make([]byte, len(ring.events[i]))
				copy(cp, ring.events[i])
				snapshot[i-rel] = cp
			}
		}
		s.mu.Unlock()

		s.metrics.RecordSSEResume()
		for _, item := range snapshot {
			if !yield(item, nil) {
				return
			}
		}
	}
}

// SessionClosed reclaims all retained event streams belonging to sessionID.
func (s *RingEventStore) SessionClosed(_ context.Context, sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.streams {
		if k.sessionID == sessionID {
			delete(s.streams, k)
		}
	}
	return nil
}
