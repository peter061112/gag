package events

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
)

// MaxFrameBytes is the hard upper bound (64 KiB) on EncodedFrame.RawJSON.
const MaxFrameBytes = 64 * 1024

// EncodedFrame is an immutable, serialize-once event frame shared zero-copy
// across all concurrent subscribers (SSE, WebSocket, gRPC, TUI, Audit).
// Callers must never mutate RawJSON or RawSSE after creation.
type EncodedFrame struct {
	Seq     uint64
	Type    EventType
	RunID   string
	TraceID string
	RawJSON []byte
	RawSSE  []byte
}

// ByteSize returns the total serialized payload size in bytes for ring buffer accounting.
func (f *EncodedFrame) ByteSize() int {
	if f == nil {
		return 0
	}
	return len(f.RawJSON) + len(f.RawSSE)
}

var sseBufPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 512))
	},
}

// EncodeFrame validates typ, marshals payload exactly once into compact JSON,
// enforces the 64 KiB MaxFrameBytes cap, and pre-assembles the immutable RawSSE
// wire representation ("id: <seq>\nevent: <type>\ndata: <json>\n\n").
func EncodeFrame(seq uint64, typ EventType, runID, traceID string, payload any) (*EncodedFrame, error) {
	if err := ValidateEventType(typ); err != nil {
		return nil, err
	}

	var rawJSON []byte
	if payload == nil {
		rawJSON = []byte("{}")
	} else {
		var err error
		rawJSON, err = json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidPayload, err)
		}
	}
	if len(rawJSON) > MaxFrameBytes {
		return nil, fmt.Errorf("%w: %d bytes > %d", ErrFrameTooLarge, len(rawJSON), MaxFrameBytes)
	}

	return &EncodedFrame{
		Seq:     seq,
		Type:    typ,
		RunID:   runID,
		TraceID: traceID,
		RawJSON: rawJSON,
		RawSSE:  buildSSEBytes(seq, typ, rawJSON),
	}, nil
}

// AssembleFrameFromRawJSON constructs an immutable EncodedFrame directly from
// pre-serialized JSON bytes without calling json.Unmarshal or json.Marshal.
// Intended for zero-unmarshal cross-Pod fan-out bridges.
func AssembleFrameFromRawJSON(seq uint64, typ EventType, runID, traceID string, rawJSON []byte) (*EncodedFrame, error) {
	if err := ValidateEventType(typ); err != nil {
		return nil, err
	}
	if len(rawJSON) == 0 {
		return nil, ErrEmptyRawJSON
	}
	if len(rawJSON) > MaxFrameBytes {
		return nil, fmt.Errorf("%w: %d bytes > %d", ErrFrameTooLarge, len(rawJSON), MaxFrameBytes)
	}

	// Clone rawJSON so the resulting frame is strictly immutable even if the
	// caller reuses its transport receive buffer.
	frozen := bytes.Clone(rawJSON)
	return &EncodedFrame{
		Seq:     seq,
		Type:    typ,
		RunID:   runID,
		TraceID: traceID,
		RawJSON: frozen,
		RawSSE:  buildSSEBytes(seq, typ, frozen),
	}, nil
}

func buildSSEBytes(seq uint64, typ EventType, rawJSON []byte) []byte {
	buf := sseBufPool.Get().(*bytes.Buffer)
	buf.Reset()

	// Fast-path pre-size estimate: "id: " + up to 20 digits + "\nevent: " + len(typ) + "\ndata: " + len(rawJSON) + "\n\n".
	buf.Grow(len(rawJSON) + len(typ) + 48)
	buf.WriteString("id: ")
	var numBuf [20]byte
	buf.Write(strconv.AppendUint(numBuf[:0], seq, 10))
	buf.WriteString("\nevent: ")
	buf.WriteString(string(typ))
	buf.WriteByte('\n')

	// Fast path for single-line compact JSON (standard json.Marshal output).
	if bytes.IndexByte(rawJSON, '\n') < 0 && bytes.IndexByte(rawJSON, '\r') < 0 {
		buf.WriteString("data: ")
		buf.Write(rawJSON)
		buf.WriteString("\n\n")
	} else {
		// Defensive SSE framing if caller passed multi-line JSON to AssembleFrameFromRawJSON.
		rest := rawJSON
		for {
			idx := bytes.IndexByte(rest, '\n')
			var line []byte
			if idx < 0 {
				line = rest
			} else {
				line = rest[:idx]
			}
			line = bytes.TrimSuffix(line, []byte{'\r'})
			buf.WriteString("data: ")
			buf.Write(line)
			buf.WriteByte('\n')
			if idx < 0 {
				break
			}
			rest = rest[idx+1:]
		}
		buf.WriteByte('\n')
	}

	out := bytes.Clone(buf.Bytes())
	// Do not return huge buffers to the pool.
	if buf.Cap() <= MaxFrameBytes+1024 {
		sseBufPool.Put(buf)
	}
	return out
}
