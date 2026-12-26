package stream

import "github.com/peter061112/gag/pkg/events"

// frameRing is a dual-bounded (maxFrames AND maxBytes) circular replay buffer
// holding pointers to immutable *events.EncodedFrame values.
type frameRing struct {
	frames    []*events.EncodedFrame
	head      int
	count     int
	bytes     int
	maxFrames int
	maxBytes  int
}

func newFrameRing(maxFrames, maxBytes int) *frameRing {
	if maxFrames <= 0 {
		maxFrames = DefaultRingMaxFrames
	}
	if maxBytes <= 0 {
		maxBytes = DefaultRingMaxBytes
	}
	return &frameRing{
		frames:    make([]*events.EncodedFrame, maxFrames),
		maxFrames: maxFrames,
		maxBytes:  maxBytes,
	}
}

// push appends frame into the ring buffer, evicting oldest frames whenever
// either the frame count ceiling or total byte ceiling would be exceeded.
// It returns the signed change in resident ring bytes.
func (r *frameRing) push(frame *events.EncodedFrame) int {
	if frame == nil {
		return 0
	}
	oldBytes := r.bytes
	sz := frame.ByteSize()

	// Evict oldest frames until count and byte limits can accommodate frame.
	for r.count > 0 && (r.count >= r.maxFrames || r.bytes+sz > r.maxBytes) {
		oldest := r.frames[r.head]
		r.frames[r.head] = nil // allow GC of evicted immutable frame
		if oldest != nil {
			r.bytes -= oldest.ByteSize()
		}
		r.head = (r.head + 1) % r.maxFrames
		r.count--
	}

	// Guard against pathological configuration where maxBytes < single frame size.
	if sz <= r.maxBytes {
		idx := (r.head + r.count) % r.maxFrames
		r.frames[idx] = frame
		r.count++
		r.bytes += sz
	}

	return r.bytes - oldBytes
}

// replayAfter returns all resident frames with Seq > afterSeq in strictly
// increasing order without copying underlying frame payloads.
// overflow is true when afterSeq > 0, afterSeq < lastSeq, and at least one frame
// after afterSeq was already evicted from the ring window.
func (r *frameRing) replayAfter(afterSeq, lastSeq uint64) (missed []*events.EncodedFrame, overflow bool) {
	if afterSeq == 0 || afterSeq >= lastSeq {
		return nil, false
	}
	if r.count == 0 {
		return nil, true
	}
	oldest := r.frames[r.head].Seq
	if afterSeq+1 < oldest {
		return nil, true
	}

	// Binary search for the first frame with Seq > afterSeq inside the circular ring.
	lo, hi := 0, r.count
	for lo < hi {
		mid := lo + (hi-lo)/2
		f := r.frames[(r.head+mid)%r.maxFrames]
		if f.Seq <= afterSeq {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo >= r.count {
		return nil, false
	}

	n := r.count - lo
	out := make([]*events.EncodedFrame, n)
	for i := 0; i < n; i++ {
		out[i] = r.frames[(r.head+lo+i)%r.maxFrames]
	}
	return out, false
}

// clear drops all resident frame references and returns the signed change in bytes.
func (r *frameRing) clear() int {
	oldBytes := r.bytes
	for i := 0; i < r.count; i++ {
		r.frames[(r.head+i)%r.maxFrames] = nil
	}
	r.head = 0
	r.count = 0
	r.bytes = 0
	return -oldBytes
}
