package proc

import (
	"os"
	"path/filepath"
	"sync"
)

// DefaultRingBufferBytes is the strict 1 MiB in-memory per-process ring buffer cap.
const DefaultRingBufferBytes = 1 << 20 // 1,048,576 bytes

// RingBuffer maintains a bounded thread-safe output window with absolute byte
// cursor addressing and lazy 0600 overflow log persistence.
type RingBuffer struct {
	mu           sync.Mutex
	capBytes     int
	data         []byte
	baseOffset   int64
	totalWritten int64
	spillPath    string
	spillFile    *os.File
	spilled      bool
}

// NewRingBuffer creates a RingBuffer capped at capBytes (default 1 MiB).
// When total bytes exceed capBytes, full already-redacted output spills to spillPath (0600).
func NewRingBuffer(capBytes int, spillPath string) *RingBuffer {
	if capBytes <= 0 {
		capBytes = DefaultRingBufferBytes
	}
	return &RingBuffer{
		capBytes:  capBytes,
		spillPath: spillPath,
	}
}

// Write appends already-redacted bytes to the ring buffer and spills to 0600 log on overflow.
func (r *RingBuffer) Write(p []byte) int {
	if len(p) == 0 {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	willOverflow := len(r.data)+len(p) > r.capBytes
	if willOverflow && !r.spilled && r.spillPath != "" {
		r.openSpillLocked()
		if r.spillFile != nil && len(r.data) > 0 {
			_, _ = r.spillFile.Write(r.data)
		}
		r.spilled = true
	}
	if r.spilled && r.spillFile != nil {
		_, _ = r.spillFile.Write(p)
	}

	r.totalWritten += int64(len(p))

	if len(p) >= r.capBytes {
		tail := p[len(p)-r.capBytes:]
		if cap(r.data) < r.capBytes {
			r.data = make([]byte, r.capBytes)
		} else {
			r.data = r.data[:r.capBytes]
		}
		copy(r.data, tail)
		r.baseOffset = r.totalWritten - int64(len(r.data))
		return len(p)
	}

	if len(r.data)+len(p) <= r.capBytes {
		r.data = append(r.data, p...)
		return len(p)
	}

	excess := len(r.data) + len(p) - r.capBytes
	keep := len(r.data) - excess
	copy(r.data[:keep], r.data[excess:])
	r.data = append(r.data[:keep], p...)
	r.baseOffset += int64(excess)
	return len(p)
}

func (r *RingBuffer) openSpillLocked() {
	if r.spillPath == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(r.spillPath), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(r.spillPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_ = f.Chmod(0o600)
	r.spillFile = f
}

// ReadFrom performs an O(1) cursor slice from absolute byte offset, returning zero
// duplicate bytes on sequential calls with the returned nextOffset.
func (r *RingBuffer) ReadFrom(offset int64, maxBytes int) (chunk []byte, nextOffset int64, droppedBytes int64, overflowPath string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if offset < 0 {
		offset = 0
	}
	if r.spilled {
		overflowPath = r.spillPath
	}
	if offset < r.baseOffset {
		droppedBytes = r.baseOffset - offset
		offset = r.baseOffset
	}
	if offset >= r.totalWritten {
		return nil, r.totalWritten, droppedBytes, overflowPath
	}

	start := int(offset - r.baseOffset)
	avail := len(r.data) - start
	n := avail
	if maxBytes > 0 && n > maxBytes {
		n = maxBytes
	}
	out := make([]byte, n)
	copy(out, r.data[start:start+n])
	return out, offset + int64(n), droppedBytes, overflowPath
}

// SnapshotTail returns up to the last maxBytes currently in the ring buffer.
func (r *RingBuffer) SnapshotTail(maxBytes int) ([]byte, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.data) == 0 {
		return nil, r.totalWritten
	}
	start := 0
	if maxBytes > 0 && len(r.data) > maxBytes {
		start = len(r.data) - maxBytes
	}
	out := make([]byte, len(r.data)-start)
	copy(out, r.data[start:])
	return out, r.totalWritten
}

// Stats returns current buffered bytes, total emitted bytes, and spill path (if overflowed).
func (r *RingBuffer) Stats() (buffered int, total int64, overflowPath string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.spilled {
		overflowPath = r.spillPath
	}
	return len(r.data), r.totalWritten, overflowPath
}

// Close closes any open overflow log handle.
func (r *RingBuffer) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.spillFile != nil {
		err := r.spillFile.Close()
		r.spillFile = nil
		return err
	}
	return nil
}
