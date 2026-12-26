package stream

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Default StreamBroker limits aligned with FUN-118.
const (
	DefaultRingMaxFrames    = 2048
	DefaultRingMaxBytes     = 16 * 1024 * 1024 // 16 MiB
	DefaultSubscriberBuffer = 64
	DefaultControlBuffer    = 256
	DefaultDeltaBacklog     = 16
	MaxFrameBytes           = events.MaxFrameBytes // 64 KiB
	DefaultTextChunkBytes   = 48 * 1024            // 48 KiB target before JSON escaping
	DefaultRedactorWindow   = 256
)

// Sentinel errors returned by StreamBroker operations.
var (
	ErrBrokerClosed         = errors.New("stream: broker closed")
	ErrRingOverflow         = errors.New("stream: cursor fell behind ring buffer window")
	ErrSpillerNotConfigured = errors.New("stream: artifact spiller not configured for oversized payload")
)

// OverflowPolicy determines how SubscribeWithSnapshot handles a cursor (afterSeq > 0)
// that has fallen behind the oldest frame retained in the ring buffer.
type OverflowPolicy int

const (
	// OverflowPolicySnapshot (default) marks Subscription.RingOverflow = true and
	// prepares a full baseline snapshot frame with reason="ring_overflow".
	OverflowPolicySnapshot OverflowPolicy = iota
	// OverflowPolicyError returns ErrRingOverflow directly instead of subscribing.
	OverflowPolicyError
)

// RunSnapshot aliases events.SnapshotPayload for zero-conversion interoperability
// with wire snapshot frames and SDK consumers.
type RunSnapshot = events.SnapshotPayload

// ArtifactSpiller externalizes oversized binary or structured payloads (> 64 KiB)
// to session artifact storage and returns a compact events.ArtifactRef.
type ArtifactSpiller interface {
	Spill(ctx context.Context, name, mimeType string, data []byte) (events.ArtifactRef, error)
}

// ArtifactSpillerFunc adapts a plain function into an ArtifactSpiller.
type ArtifactSpillerFunc func(ctx context.Context, name, mimeType string, data []byte) (events.ArtifactRef, error)

// Spill invokes f.
func (f ArtifactSpillerFunc) Spill(ctx context.Context, name, mimeType string, data []byte) (events.ArtifactRef, error) {
	return f(ctx, name, mimeType, data)
}

// MemoryArtifactSpiller is a thread-safe in-memory ArtifactSpiller suitable for
// ephemeral sessions and tests.
type MemoryArtifactSpiller struct {
	mu      sync.RWMutex
	baseURL string
	blobs   map[string][]byte
	refs    map[string]events.ArtifactRef
}

// NewMemoryArtifactSpiller creates an in-memory ArtifactSpiller using baseURL
// (default "artifact://memory") to construct compact artifact URLs.
func NewMemoryArtifactSpiller(baseURL string) *MemoryArtifactSpiller {
	if baseURL == "" {
		baseURL = "artifact://memory"
	}
	return &MemoryArtifactSpiller{
		baseURL: baseURL,
		blobs:   make(map[string][]byte),
		refs:    make(map[string]events.ArtifactRef),
	}
}

// Spill stores a defensive copy of data keyed by its SHA-256 hex digest and returns
// a compact events.ArtifactRef.
func (m *MemoryArtifactSpiller) Spill(ctx context.Context, name, mimeType string, data []byte) (events.ArtifactRef, error) {
	if ctx != nil && ctx.Err() != nil {
		return events.ArtifactRef{}, ctx.Err()
	}
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	id := digest[:16]
	url := fmt.Sprintf("%s/%s", m.baseURL, id)
	if name != "" {
		url = fmt.Sprintf("%s/%s/%s", m.baseURL, id, name)
	}
	ref := events.ArtifactRef{
		ID:        id,
		URL:       url,
		SHA256:    digest,
		SizeBytes: int64(len(data)),
		MimeType:  mimeType,
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.blobs[id]; !exists {
		cp := make([]byte, len(data))
		copy(cp, data)
		m.blobs[id] = cp
	}
	m.refs[id] = ref
	return ref, nil
}

// Get retrieves a defensive copy of a previously spilled blob by artifact ID.
func (m *MemoryArtifactSpiller) Get(id string) ([]byte, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	b, ok := m.blobs[id]
	if !ok {
		return nil, false
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp, true
}

// ArtifactRecomputeFunc performs background artifact confidence/relevance recomputation
// deduplicated via singleflight when step.update carries artifacts_update.
type ArtifactRecomputeFunc func(ctx context.Context, key string, update *events.ArtifactsUpdate) (*events.ArtifactsUpdate, error)

// SnapshotProvider optionally customizes the RunSnapshot state built inside
// SubscribeWithSnapshot under the Broker critical section.
type SnapshotProvider func(base RunSnapshot) RunSnapshot

// ToolBinaryPayload carries binary or non-inlineable tool output bytes that
// spill through ArtifactSpiller into a compact ToolOutputDeltaPayload with ArtifactRef.
type ToolBinaryPayload struct {
	ToolCallID string
	Stream     string
	Name       string
	MimeType   string
	Data       []byte
	ChunkIndex int
	EOF        bool
}

// SpilledEnvelope is emitted when an oversized (> 64 KiB) structured or custom event
// is externalized via ArtifactSpiller.
type SpilledEnvelope struct {
	Truncated   bool               `json:"truncated"`
	OriginalKey string             `json:"original_type,omitempty"`
	ArtifactRef events.ArtifactRef `json:"artifact_ref"`
}

// Stats is a lock-free runtime snapshot of Broker counters and gauges aligned
// with the 7 canonical gag_stream_* Prometheus metrics.
type Stats struct {
	SubscribersActive    int64
	FramesPublishedTotal uint64
	FramesCoalescedTotal uint64
	FramesDroppedTotal   uint64
	SubscribersLagged    uint64
	RingBytes            int64
	RingFrames           int
	RingOverflowsTotal   uint64
	LastSeq              uint64
	RedactionHitsTotal   uint64
}

// Config configures a StreamBroker instance.
type Config struct {
	SessionID          string
	RunID              string
	TraceID            string
	RingMaxFrames      int
	RingMaxBytes       int
	SubscriberBufSize  int
	ControlMaxBacklog  int
	DeltaMaxBacklog    int
	MaxFrameBytes      int
	TextChunkBytes     int
	Redactor           *redactor.Redactor
	RedactorWindow     int
	DisableRedaction   bool
	Spiller            ArtifactSpiller
	ArtifactRecomputer ArtifactRecomputeFunc
	SnapshotProvider   SnapshotProvider
	Metrics            *telemetry.StandardMetrics
	OverflowPolicy     OverflowPolicy
}

// Subscription represents an active atomic subscription returned by SubscribeWithSnapshot.
type Subscription struct {
	Snapshot      RunSnapshot
	SnapshotFrame *events.EncodedFrame
	MissedFrames  []*events.EncodedFrame
	LiveChan      <-chan *events.EncodedFrame
	Cancel        func()
	RingOverflow  bool

	sub *subscriber
}

// Err returns the terminal reason why LiveChan closed (such as events.ErrSubscriberLagged
// or ErrBrokerClosed), or nil if still active or canceled cleanly by the caller.
func (s *Subscription) Err() error {
	if s == nil || s.sub == nil {
		return nil
	}
	return s.sub.Err()
}

// Done returns a channel closed as soon as the subscription terminates (via Cancel,
// slow-subscriber lag disconnect, or Broker.Close).
func (s *Subscription) Done() <-chan struct{} {
	if s == nil || s.sub == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return s.sub.done
}
