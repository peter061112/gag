package stream

import (
	"sync"

	"github.com/peter061112/gag/pkg/events"
)

type enqueueOutcome struct {
	coalesced uint64
	dropped   uint64
	lagged    bool
}

// subscriber manages a single subscriber's delivery channel and 2-tier QoS overflow queue.
// Fast subscribers run strictly on the zero-allocation, zero-goroutine direct send path.
// Slow subscribers lazily start a single pump goroutine that drains pending frames in
// strict Seq order while coalescing/shedding ONLY the 3 delta types and strictly preserving
// all 14 canonical control events plus custom.<ns>.<name> up to controlMaxBacklog.
type subscriber struct {
	id                uint64
	liveCh            chan *events.EncodedFrame
	done              chan struct{}
	controlMaxBacklog int
	deltaMaxBacklog   int

	mu             sync.Mutex
	pending        []*events.EncodedFrame
	pendingHead    int
	pendingControl int
	pendingDelta   int
	pumpRunning    bool
	closed         bool
	liveClosed     bool
	err            error
}

func newSubscriber(id uint64, bufSize, controlMaxBacklog, deltaMaxBacklog int) *subscriber {
	if bufSize <= 0 {
		bufSize = DefaultSubscriberBuffer
	}
	if controlMaxBacklog <= 0 {
		controlMaxBacklog = DefaultControlBuffer
	}
	if deltaMaxBacklog <= 0 {
		deltaMaxBacklog = DefaultDeltaBacklog
	}
	return &subscriber{
		id:                id,
		liveCh:            make(chan *events.EncodedFrame, bufSize),
		done:              make(chan struct{}),
		controlMaxBacklog: controlMaxBacklog,
		deltaMaxBacklog:   deltaMaxBacklog,
	}
}

func (s *subscriber) pendingLenLocked() int {
	return len(s.pending) - s.pendingHead
}

func (s *subscriber) popPendingLocked() *events.EncodedFrame {
	f := s.pending[s.pendingHead]
	s.pending[s.pendingHead] = nil // release reference for GC
	s.pendingHead++
	if events.IsDelta(f.Type) {
		s.pendingDelta--
	} else {
		s.pendingControl--
	}
	if s.pendingHead == len(s.pending) {
		s.pending = s.pending[:0]
		s.pendingHead = 0
	} else if s.pendingHead >= 64 && s.pendingHead*2 >= len(s.pending) {
		n := copy(s.pending, s.pending[s.pendingHead:])
		for i := n; i < len(s.pending); i++ {
			s.pending[i] = nil
		}
		s.pending = s.pending[:n]
		s.pendingHead = 0
	}
	return f
}

// enqueue delivers frame without blocking.
// Fast path (empty backlog, space in liveCh): 0 allocations, 0 goroutines spawned.
func (s *subscriber) enqueue(frame *events.EncodedFrame) enqueueOutcome {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return enqueueOutcome{}
	}

	// Zero-allocation fast path when no backlog pump is active.
	if !s.pumpRunning && s.pendingLenLocked() == 0 {
		select {
		case s.liveCh <- frame:
			s.mu.Unlock()
			return enqueueOutcome{}
		default:
			// liveCh is full; transition into 2-tier QoS overflow queue.
		}
	}

	var out enqueueOutcome
	if events.IsDelta(frame.Type) {
		// 1. Coalesce consecutive same-type deltas at the tail of the pending queue
		// so we never reorder across control frames and avoid extra allocations.
		if n := s.pendingLenLocked(); n > 0 {
			tailIdx := len(s.pending) - 1
			if s.pending[tailIdx].Type == frame.Type {
				s.pending[tailIdx] = frame
				out.coalesced = 1
				s.mu.Unlock()
				return out
			}
		}

		// 2. If delta backlog reached its cap, shed the incoming delta to protect
		// control-plane headroom and memory bounds.
		if s.pendingDelta >= s.deltaMaxBacklog {
			out.dropped = 1
			s.mu.Unlock()
			return out
		}

		s.pending = append(s.pending, frame)
		s.pendingDelta++
	} else {
		// Guaranteed delivery control-plane or custom.<ns>.<name> event.
		if s.pendingControl >= s.controlMaxBacklog {
			// Hard watermark exceeded: disconnect slow subscriber with ErrSubscriberLagged.
			s.err = events.ErrSubscriberLagged
			s.closed = true
			close(s.done)
			s.clearPendingLocked()
			shouldCloseLive := !s.pumpRunning && !s.liveClosed
			if shouldCloseLive {
				s.liveClosed = true
			}
			s.mu.Unlock()
			if shouldCloseLive {
				close(s.liveCh)
			}
			out.lagged = true
			return out
		}

		// Under heavy control pressure, shed any queued deltas before appending control frames
		// while preserving exact Seq ordering of all control frames.
		if s.pendingDelta > 0 && s.pendingLenLocked() >= s.controlMaxBacklog {
			out.dropped += s.evictPendingDeltasLocked()
		}

		s.pending = append(s.pending, frame)
		s.pendingControl++
	}

	if !s.pumpRunning {
		s.pumpRunning = true
		go s.runPump()
	}
	s.mu.Unlock()
	return out
}

func (s *subscriber) evictPendingDeltasLocked() uint64 {
	var dropped uint64
	dst := 0
	for i := s.pendingHead; i < len(s.pending); i++ {
		f := s.pending[i]
		if events.IsDelta(f.Type) {
			dropped++
			continue
		}
		s.pending[dst] = f
		dst++
	}
	for i := dst; i < len(s.pending); i++ {
		s.pending[i] = nil
	}
	s.pending = s.pending[:dst]
	s.pendingHead = 0
	s.pendingDelta = 0
	return dropped
}

func (s *subscriber) clearPendingLocked() {
	for i := s.pendingHead; i < len(s.pending); i++ {
		s.pending[i] = nil
	}
	s.pending = nil
	s.pendingHead = 0
	s.pendingControl = 0
	s.pendingDelta = 0
}

func (s *subscriber) runPump() {
	released := false
	defer func() {
		if released {
			return
		}
		s.mu.Lock()
		s.pumpRunning = false
		s.clearPendingLocked()
		shouldCloseLive := s.closed && !s.liveClosed
		if shouldCloseLive {
			s.liveClosed = true
		}
		s.mu.Unlock()
		if shouldCloseLive {
			close(s.liveCh)
		}
	}()

	for {
		s.mu.Lock()
		if s.closed || s.pendingLenLocked() == 0 {
			s.pumpRunning = false
			if s.closed {
				s.clearPendingLocked()
			}
			shouldCloseLive := s.closed && !s.liveClosed
			if shouldCloseLive {
				s.liveClosed = true
			}
			released = true
			s.mu.Unlock()
			if shouldCloseLive {
				close(s.liveCh)
			}
			return
		}
		frame := s.popPendingLocked()
		s.mu.Unlock()

		select {
		case s.liveCh <- frame:
		case <-s.done:
			return
		}
	}
}

// close terminates the subscriber with optional reason err (preserved if already set).
// Returns true if this call transitioned the subscriber from open to closed.
func (s *subscriber) close(reason error) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	if s.err == nil && reason != nil {
		s.err = reason
	}
	s.closed = true
	close(s.done)
	s.clearPendingLocked()
	shouldCloseLive := !s.pumpRunning && !s.liveClosed
	if shouldCloseLive {
		s.liveClosed = true
	}
	s.mu.Unlock()
	if shouldCloseLive {
		close(s.liveCh)
	}
	return true
}

func (s *subscriber) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}
