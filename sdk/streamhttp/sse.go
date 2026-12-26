package streamhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/stream"
)

// Default SSE bridge timings and batching bounds.
const (
	DefaultSSEKeepalive   = 15 * time.Second
	DefaultWriteTimeout   = 10 * time.Second
	DefaultMaxBatchFrames = 16
)

var sseKeepaliveBytes = []byte(": keepalive\n\n")

// SSEOptions configures WriteSSE behavior.
type SSEOptions struct {
	// AfterSeq overrides request cursor if > 0; otherwise parsed from ?after_seq= or Last-Event-ID.
	AfterSeq uint64
	// KeepaliveInterval emits ": keepalive\n\n" comments during idle periods.
	// Zero uses DefaultSSEKeepalive (15s); negative disables keepalive comments.
	KeepaliveInterval time.Duration
	// WriteTimeout is enforced via http.NewResponseController(w).SetWriteDeadline
	// before every event frame and keepalive write. Zero uses DefaultWriteTimeout (10s).
	WriteTimeout time.Duration
	// SendInitialSnapshot emits an initial "event: snapshot" baseline frame when
	// afterSeq == 0 and no ring overflow occurred.
	SendInitialSnapshot bool
	// StopOnTerminal ends the SSE stream cleanly after writing run.done or run.error.
	StopOnTerminal bool
	// MaxBatchFrames caps how many ready frames are coalesced into a single
	// net.Buffers (writev) write call. Zero uses DefaultMaxBatchFrames (16).
	MaxBatchFrames int
}

// FrameSSEWriter implements io.WriterTo for a single immutable EncodedFrame,
// writing frame.RawSSE directly without copying or re-encoding.
type FrameSSEWriter struct {
	Frame *events.EncodedFrame
}

// WriteTo writes the pre-encoded RawSSE bytes directly via net.Buffers (writev when supported).
func (fw FrameSSEWriter) WriteTo(w io.Writer) (int64, error) {
	if fw.Frame == nil || len(fw.Frame.RawSSE) == 0 {
		return 0, nil
	}
	bufs := net.Buffers{fw.Frame.RawSSE}
	return bufs.WriteTo(w)
}

// SSEFrameBatch implements io.WriterTo for a batch of immutable *events.EncodedFrame
// pointers, writing their RawSSE slices via net.Buffers (kernel writev when supported)
// with zero intermediate payload copies or re-encoding.
type SSEFrameBatch []*events.EncodedFrame

// WriteTo writes all non-empty RawSSE slices in the batch to w via net.Buffers.
func (b SSEFrameBatch) WriteTo(w io.Writer) (int64, error) {
	if len(b) == 0 {
		return 0, nil
	}
	var stackBufs [DefaultMaxBatchFrames][]byte
	var bufs net.Buffers
	if len(b) <= len(stackBufs) {
		bufs = stackBufs[:0]
	} else {
		bufs = make(net.Buffers, 0, len(b))
	}
	for _, f := range b {
		if f != nil && len(f.RawSSE) > 0 {
			bufs = append(bufs, f.RawSSE)
		}
	}
	if len(bufs) == 0 {
		return 0, nil
	}
	return bufs.WriteTo(w)
}

// WriteSSE streams immutable pre-encoded SSE frames from broker directly to w with
// zero re-encoding, standard SSE response headers, automatic ?after_seq= / Last-Event-ID
// replay, per-write deadlines via http.NewResponseController, and immediate Flush.
func WriteSSE(ctx context.Context, w http.ResponseWriter, r *http.Request, broker *stream.Broker, opts SSEOptions) error {
	if broker == nil {
		return ErrNilBroker
	}
	if w == nil {
		return ErrNilWriter
	}

	afterSeq, err := ParseAfterSeq(r, opts.AfterSeq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return err
	}

	sub, err := broker.SubscribeWithSnapshot(afterSeq)
	if err != nil {
		if errors.Is(err, stream.ErrRingOverflow) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"error":"ring_overflow"}`))
			return err
		}
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return err
	}
	defer sub.Cancel()

	runCtx, cancel := mergeRequestContext(ctx, r)
	defer cancel()

	writeTimeout := opts.WriteTimeout
	if writeTimeout == 0 {
		writeTimeout = DefaultWriteTimeout
	}
	keepaliveInterval := opts.KeepaliveInterval
	if keepaliveInterval == 0 {
		keepaliveInterval = DefaultSSEKeepalive
	}
	maxBatch := opts.MaxBatchFrames
	if maxBatch <= 0 {
		maxBatch = DefaultMaxBatchFrames
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	if err := setWriteDeadline(rc, writeTimeout); err != nil {
		return err
	}
	if err := flushResponse(rc); err != nil {
		return err
	}

	// 1. Deliver ring_overflow or optional initial baseline snapshot frame.
	if sub.RingOverflow && sub.SnapshotFrame != nil {
		if err := writeSSEFrame(rc, w, sub.SnapshotFrame, writeTimeout); err != nil {
			return err
		}
	} else if opts.SendInitialSnapshot && afterSeq == 0 && sub.SnapshotFrame != nil {
		if err := writeSSEFrame(rc, w, sub.SnapshotFrame, writeTimeout); err != nil {
			return err
		}
	}

	// 2. Deliver any missed replay frames in zero-copy writev batches.
	if len(sub.MissedFrames) > 0 {
		for start := 0; start < len(sub.MissedFrames); start += maxBatch {
			if runCtx.Err() != nil {
				return runCtx.Err()
			}
			end := start + maxBatch
			if end > len(sub.MissedFrames) {
				end = len(sub.MissedFrames)
			}
			chunk := sub.MissedFrames[start:end]
			if err := writeSSEBatch(rc, w, chunk, writeTimeout); err != nil {
				return err
			}
			if opts.StopOnTerminal && batchHasTerminal(chunk) {
				return nil
			}
		}
	}

	// 3. Stream live immutable frames with periodic keepalive heartbeats.
	var keepaliveTicker *time.Ticker
	var keepaliveCh <-chan time.Time
	if keepaliveInterval > 0 {
		keepaliveTicker = time.NewTicker(keepaliveInterval)
		defer keepaliveTicker.Stop()
		keepaliveCh = keepaliveTicker.C
	}

	batchBuf := make([]*events.EncodedFrame, 0, maxBatch)

	for {
		select {
		case <-runCtx.Done():
			return runCtx.Err()

		case frame, ok := <-sub.LiveChan:
			if !ok {
				if serr := sub.Err(); serr != nil && !errors.Is(serr, stream.ErrBrokerClosed) {
					return serr
				}
				return nil
			}
			batch := append(batchBuf[:0], frame)
			terminal := isTerminalEvent(frame.Type)
			channelClosed := false
			for !terminal && len(batch) < maxBatch {
				select {
				case next, ok2 := <-sub.LiveChan:
					if !ok2 {
						channelClosed = true
						goto flushBatch
					}
					batch = append(batch, next)
					if isTerminalEvent(next.Type) {
						terminal = true
					}
				default:
					goto flushBatch
				}
			}

		flushBatch:
			if err := writeSSEBatch(rc, w, batch, writeTimeout); err != nil {
				return err
			}
			if opts.StopOnTerminal && terminal {
				return nil
			}
			if channelClosed {
				if serr := sub.Err(); serr != nil && !errors.Is(serr, stream.ErrBrokerClosed) {
					return serr
				}
				return nil
			}

		case <-keepaliveCh:
			if err := writeSSEKeepalive(rc, w, writeTimeout); err != nil {
				return err
			}
		}
	}
}

func writeSSEFrame(rc *http.ResponseController, w http.ResponseWriter, frame *events.EncodedFrame, timeout time.Duration) error {
	if err := setWriteDeadline(rc, timeout); err != nil {
		return err
	}
	if _, err := (FrameSSEWriter{Frame: frame}).WriteTo(w); err != nil {
		return err
	}
	return flushResponse(rc)
}

func writeSSEBatch(rc *http.ResponseController, w http.ResponseWriter, batch []*events.EncodedFrame, timeout time.Duration) error {
	if err := setWriteDeadline(rc, timeout); err != nil {
		return err
	}
	if _, err := SSEFrameBatch(batch).WriteTo(w); err != nil {
		return err
	}
	return flushResponse(rc)
}

func writeSSEKeepalive(rc *http.ResponseController, w http.ResponseWriter, timeout time.Duration) error {
	if err := setWriteDeadline(rc, timeout); err != nil {
		return err
	}
	bufs := net.Buffers{sseKeepaliveBytes}
	if _, err := bufs.WriteTo(w); err != nil {
		return err
	}
	return flushResponse(rc)
}

func setWriteDeadline(rc *http.ResponseController, timeout time.Duration) error {
	if timeout <= 0 {
		return nil
	}
	err := rc.SetWriteDeadline(time.Now().Add(timeout))
	if err != nil && errors.Is(err, errors.ErrUnsupported) {
		return nil
	}
	return err
}

func flushResponse(rc *http.ResponseController) error {
	err := rc.Flush()
	if err != nil && errors.Is(err, errors.ErrUnsupported) {
		return nil
	}
	return err
}

func isTerminalEvent(typ events.EventType) bool {
	return typ == events.EventRunDone || typ == events.EventRunError
}

func batchHasTerminal(batch []*events.EncodedFrame) bool {
	for _, f := range batch {
		if f != nil && isTerminalEvent(f.Type) {
			return true
		}
	}
	return false
}
