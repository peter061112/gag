package stream

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

// StreamBroker aliases Broker for direct readability with FUN-118 naming.
type StreamBroker = Broker

type toolStreamKey struct {
	toolCallID string
	stream     string
}

// Broker is the zero-copy streaming event bus for an active agent session/run.
// Events are redacted, size-capped (64 KiB), and marshaled ONCE into immutable
// *events.EncodedFrame values whose pointers are fanned out with zero per-subscriber
// payload copies.
type Broker struct {
	sessionID          string
	runID              string
	defaultTraceID     string
	subBufSize         int
	controlMaxBacklog  int
	deltaMaxBacklog    int
	maxFrameBytes      int
	textChunkBytes     int
	overflowPolicy     OverflowPolicy
	redactor           *redactor.Redactor
	redactorWindow     int
	disableRedaction   bool
	spiller            ArtifactSpiller
	artifactRecomputer ArtifactRecomputeFunc
	snapshotProvider   SnapshotProvider
	metrics            *telemetry.StandardMetrics

	// pubMu serializes producer redaction, chunking, and strict Seq ordering.
	pubMu           sync.Mutex
	thinkRedactor   *redactor.StreamRedactor
	contentRedactor *redactor.StreamRedactor
	toolRedactors   map[toolStreamKey]*redactor.StreamRedactor
	toolChunkIdx    map[toolStreamKey]int

	// mu protects the atomic snapshot/subscribe/fan-out critical section.
	mu          sync.Mutex
	closed      bool
	lastSeq     uint64
	nextSubID   uint64
	ring        *frameRing
	subscribers map[uint64]*subscriber
	state       RunSnapshot
	artifacts   map[string]events.ArtifactUpsertPayload
	subagents   map[string]events.SubagentUpdatePayload

	// Lock-free atomic stats mirrored with the 7 canonical gag_stream_* metrics.
	subscribersActive atomic.Int64
	framesPublished   atomic.Uint64
	framesCoalesced   atomic.Uint64
	framesDropped     atomic.Uint64
	subscribersLagged atomic.Uint64
	ringBytes         atomic.Int64
	ringFrames        atomic.Int64
	ringOverflows     atomic.Uint64
	lastSeqAtomic     atomic.Uint64
	redactionHits     atomic.Uint64

	// Singleflight dedup for concurrent artifacts_update background recomputation.
	recomputeSF singleflightGroup
	recomputeWG sync.WaitGroup
}

// NewBroker constructs a StreamBroker with safe defaults for ring bounds,
// pre-frame streaming redaction, 64 KiB frame capping, and 2-tier QoS backpressure.
func NewBroker(cfg Config) *Broker {
	ringMaxFrames := cfg.RingMaxFrames
	if ringMaxFrames <= 0 {
		ringMaxFrames = DefaultRingMaxFrames
	}
	ringMaxBytes := cfg.RingMaxBytes
	if ringMaxBytes <= 0 {
		ringMaxBytes = DefaultRingMaxBytes
	}
	subBuf := cfg.SubscriberBufSize
	if subBuf <= 0 {
		subBuf = DefaultSubscriberBuffer
	}
	ctrlMax := cfg.ControlMaxBacklog
	if ctrlMax <= 0 {
		ctrlMax = DefaultControlBuffer
	}
	deltaMax := cfg.DeltaMaxBacklog
	if deltaMax <= 0 {
		deltaMax = DefaultDeltaBacklog
	}
	maxFrame := cfg.MaxFrameBytes
	if maxFrame <= 0 || maxFrame > MaxFrameBytes {
		maxFrame = MaxFrameBytes
	}
	chunkBytes := cfg.TextChunkBytes
	if chunkBytes <= 0 || chunkBytes >= maxFrame {
		chunkBytes = DefaultTextChunkBytes
		if chunkBytes >= maxFrame {
			chunkBytes = maxFrame * 3 / 4
		}
		if chunkBytes < 64 {
			chunkBytes = 64
		}
	}
	win := cfg.RedactorWindow
	if win <= 0 {
		win = DefaultRedactorWindow
	}
	traceID := strings.TrimSpace(cfg.TraceID)
	if traceID == "" {
		traceID = generateTraceID()
	}

	var red *redactor.Redactor
	if !cfg.DisableRedaction {
		red = cfg.Redactor
		if red == nil {
			red = redactor.New()
		}
	}

	b := &Broker{
		sessionID:          cfg.SessionID,
		runID:              cfg.RunID,
		defaultTraceID:     traceID,
		subBufSize:         subBuf,
		controlMaxBacklog:  ctrlMax,
		deltaMaxBacklog:    deltaMax,
		maxFrameBytes:      maxFrame,
		textChunkBytes:     chunkBytes,
		overflowPolicy:     cfg.OverflowPolicy,
		redactor:           red,
		redactorWindow:     win,
		disableRedaction:   cfg.DisableRedaction,
		spiller:            cfg.Spiller,
		artifactRecomputer: cfg.ArtifactRecomputer,
		snapshotProvider:   cfg.SnapshotProvider,
		metrics:            cfg.Metrics,
		toolRedactors:      make(map[toolStreamKey]*redactor.StreamRedactor),
		toolChunkIdx:       make(map[toolStreamKey]int),
		ring:               newFrameRing(ringMaxFrames, ringMaxBytes),
		subscribers:        make(map[uint64]*subscriber),
		state: RunSnapshot{
			Reason:    events.SnapshotReasonInitial,
			SessionID: cfg.SessionID,
			RunID:     cfg.RunID,
		},
		artifacts: make(map[string]events.ArtifactUpsertPayload),
		subagents: make(map[string]events.SubagentUpdatePayload),
	}
	if red != nil {
		b.thinkRedactor = redactor.NewStreamRedactor(red, win)
		b.contentRedactor = redactor.NewStreamRedactor(red, win)
	}
	return b
}

// Publish validates, redacts (including cross-chunk sliding-window redaction for delta
// streams), enforces the 64 KiB frame cap (auto-chunking large text deltas or spilling
// oversized binary/structured payloads via ArtifactSpiller), serializes ONCE into
// immutable *events.EncodedFrame(s), and fans out zero-copy pointers to all subscribers.
func (b *Broker) Publish(ctx context.Context, typ events.EventType, payload any) ([]*events.EncodedFrame, error) {
	if err := events.ValidateEventType(typ); err != nil {
		return nil, err
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	b.pubMu.Lock()
	defer b.pubMu.Unlock()

	if b.isClosed() {
		return nil, ErrBrokerClosed
	}

	traceID := resolveTraceID(ctx, b.defaultTraceID)

	// Terminal events must flush all pending sliding-window delta redactors FIRST
	// so trailing redacted chunks arrive strictly before run.done / run.error.
	var emitted []*events.EncodedFrame
	if typ == events.EventRunDone || typ == events.EventRunError {
		flushed, err := b.flushRedactorsLocked(ctx, traceID)
		if err != nil {
			return nil, err
		}
		emitted = append(emitted, flushed...)
	}

	switch typ {
	case events.EventThinkDelta:
		frames, err := b.publishThinkDeltaLocked(ctx, traceID, payload)
		if err != nil {
			return nil, err
		}
		return append(emitted, frames...), nil

	case events.EventContentDelta:
		frames, err := b.publishContentDeltaLocked(ctx, traceID, payload)
		if err != nil {
			return nil, err
		}
		return append(emitted, frames...), nil

	case events.EventToolOutputDelta:
		frames, err := b.publishToolOutputDeltaLocked(ctx, traceID, payload)
		if err != nil {
			return nil, err
		}
		return append(emitted, frames...), nil
	}

	normalized, asyncRecomputeKey, asyncRecomputeUpdate, err := b.prepareControlPayloadLocked(typ, payload)
	if err != nil {
		return nil, err
	}

	rawJSON, err := marshalJSONPooled(normalized)
	if err != nil {
		return nil, err
	}

	// Enforce 64 KiB hard cap; spill oversized structured/custom payloads via ArtifactSpiller.
	if len(rawJSON) > b.maxFrameBytes {
		spilledPayload, spillErr := b.spillOversizedPayloadLocked(ctx, typ, normalized, rawJSON, "application/json")
		if spillErr != nil {
			return nil, spillErr
		}
		rawJSON, err = marshalJSONPooled(spilledPayload)
		if err != nil {
			return nil, err
		}
		if len(rawJSON) > b.maxFrameBytes {
			return nil, fmt.Errorf("%w: replacement frame %d bytes > %d", events.ErrFrameTooLarge, len(rawJSON), b.maxFrameBytes)
		}
		normalized = spilledPayload
	}

	frame, err := b.commitFrame(typ, traceID, rawJSON, normalized)
	if err != nil {
		return nil, err
	}
	emitted = append(emitted, frame)

	// Launch non-blocking background singleflight recomputation for step.update artifacts_update.
	if asyncRecomputeUpdate != nil && b.artifactRecomputer != nil {
		b.triggerAsyncRecompute(ctx, asyncRecomputeKey, asyncRecomputeUpdate)
	}
	return emitted, nil
}

// PublishBinaryToolOutput spills binary tool output via ArtifactSpiller and emits
// a compact tool.output.delta frame containing events.ArtifactRef.
func (b *Broker) PublishBinaryToolOutput(ctx context.Context, toolCallID, streamName, name, mimeType string, data []byte) ([]*events.EncodedFrame, error) {
	return b.Publish(ctx, events.EventToolOutputDelta, ToolBinaryPayload{
		ToolCallID: toolCallID,
		Stream:     streamName,
		Name:       name,
		MimeType:   mimeType,
		Data:       data,
		EOF:        true,
	})
}

// PublishPreEncodedFrame broadcasts an already-encoded immutable *events.EncodedFrame
// (such as one bridged across Pods via ClusterStreamBridge in FUN-140) with ZERO
// JSON unmarshal, ZERO JSON marshal, and ZERO payload copies per subscriber.
func (b *Broker) PublishPreEncodedFrame(frame *events.EncodedFrame) (*events.EncodedFrame, error) {
	if frame == nil {
		return nil, events.ErrInvalidPayload
	}
	if err := events.ValidateEventType(frame.Type); err != nil {
		return nil, err
	}
	if len(frame.RawJSON) == 0 {
		return nil, events.ErrEmptyRawJSON
	}
	if len(frame.RawJSON) > b.maxFrameBytes {
		return nil, fmt.Errorf("%w: %d bytes > %d", events.ErrFrameTooLarge, len(frame.RawJSON), b.maxFrameBytes)
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, ErrBrokerClosed
	}

	out := frame
	if frame.Seq == 0 || len(frame.RawSSE) == 0 || frame.TraceID == "" {
		seq := frame.Seq
		if seq == 0 {
			seq = b.lastSeq + 1
		}
		traceID := frame.TraceID
		if traceID == "" {
			traceID = b.defaultTraceID
		}
		runID := frame.RunID
		if runID == "" {
			runID = b.runID
		}
		rawSSE := frame.RawSSE
		if len(rawSSE) == 0 {
			rawSSE = buildSSEBytesPooled(seq, frame.Type, frame.RawJSON)
		}
		out = &events.EncodedFrame{
			Seq:     seq,
			Type:    frame.Type,
			RunID:   runID,
			TraceID: traceID,
			RawJSON: frame.RawJSON,
			RawSSE:  rawSSE,
		}
	}

	if out.Seq > b.lastSeq {
		b.lastSeq = out.Seq
		b.lastSeqAtomic.Store(out.Seq)
	}
	b.pushRingAndFanoutLocked(out)
	b.mu.Unlock()
	return out, nil
}

// FlushRedactors flushes any pending bytes buffered in sliding-window StreamRedactors
// and publishes them as redacted delta frames.
func (b *Broker) FlushRedactors(ctx context.Context) ([]*events.EncodedFrame, error) {
	b.pubMu.Lock()
	defer b.pubMu.Unlock()
	if b.isClosed() {
		return nil, ErrBrokerClosed
	}
	return b.flushRedactorsLocked(ctx, resolveTraceID(ctx, b.defaultTraceID))
}

// Subscribe is a convenience alias for SubscribeWithSnapshot.
func (b *Broker) Subscribe(afterSeq uint64) (*Subscription, error) {
	return b.SubscribeWithSnapshot(afterSeq)
}

// SubscribeWithSnapshot atomically captures {Snapshot, SnapshotFrame, MissedFrames,
// LiveChan, Cancel} under a single Broker critical section, eliminating any race
// window for missed or duplicate events between snapshot/replay and live streaming.
func (b *Broker) SubscribeWithSnapshot(afterSeq uint64) (*Subscription, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, ErrBrokerClosed
	}

	currentSeq := b.lastSeq
	missed, overflow := b.ring.replayAfter(afterSeq, currentSeq)
	if overflow {
		b.ringOverflows.Add(1)
		if b.metrics != nil && b.metrics.StreamRingOverflowsTotal != nil {
			b.metrics.StreamRingOverflowsTotal.Inc()
		}
		if b.overflowPolicy == OverflowPolicyError {
			b.mu.Unlock()
			return nil, ErrRingOverflow
		}
	}

	reason := events.SnapshotReasonInitial
	if overflow {
		reason = events.SnapshotReasonRingOverflow
	}
	snap := b.buildSnapshotLocked(reason)

	var snapFrame *events.EncodedFrame
	if overflow || afterSeq == 0 {
		if rawJSON, err := marshalJSONPooled(snap); err == nil && len(rawJSON) <= b.maxFrameBytes {
			snapFrame = &events.EncodedFrame{
				Seq:     currentSeq,
				Type:    events.EventSnapshot,
				RunID:   b.runID,
				TraceID: b.defaultTraceID,
				RawJSON: rawJSON,
				RawSSE:  buildSSEBytesPooled(currentSeq, events.EventSnapshot, rawJSON),
			}
		}
	}

	b.nextSubID++
	sub := newSubscriber(b.nextSubID, b.subBufSize, b.controlMaxBacklog, b.deltaMaxBacklog)
	b.subscribers[sub.id] = sub
	b.subscribersActive.Add(1)
	if b.metrics != nil && b.metrics.StreamSubscribersActive != nil {
		b.metrics.StreamSubscribersActive.Inc()
	}
	b.mu.Unlock()

	var cancelOnce sync.Once
	cancelFn := func() {
		cancelOnce.Do(func() {
			b.removeSubscriber(sub.id, sub, nil)
		})
	}

	return &Subscription{
		Snapshot:      snap,
		SnapshotFrame: snapFrame,
		MissedFrames:  missed,
		LiveChan:      sub.liveCh,
		Cancel:        cancelFn,
		RingOverflow:  overflow,
		sub:           sub,
	}, nil
}

// RecomputeArtifacts deduplicates concurrent artifact recomputation calls sharing
// the same key using singleflight.
func (b *Broker) RecomputeArtifacts(ctx context.Context, key string, update *events.ArtifactsUpdate) (*events.ArtifactsUpdate, bool, error) {
	if b.artifactRecomputer == nil {
		return update, false, nil
	}
	res, shared, err := b.recomputeSF.Do(ctx, key, func(callCtx context.Context) (any, error) {
		return b.artifactRecomputer(callCtx, key, update)
	})
	if err != nil {
		return nil, shared, err
	}
	if res == nil {
		return nil, shared, nil
	}
	return res.(*events.ArtifactsUpdate), shared, nil
}

// WaitRecompute waits until all background async artifacts_update singleflight tasks finish.
func (b *Broker) WaitRecompute() {
	b.recomputeWG.Wait()
}

// Snapshot returns a point-in-time RunSnapshot with the given reason.
func (b *Broker) Snapshot(reason events.SnapshotReason) RunSnapshot {
	if !reason.Valid() {
		reason = events.SnapshotReasonInitial
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buildSnapshotLocked(reason)
}

// Stats returns a lock-free runtime snapshot of Broker statistics.
func (b *Broker) Stats() Stats {
	return Stats{
		SubscribersActive:    b.subscribersActive.Load(),
		FramesPublishedTotal: b.framesPublished.Load(),
		FramesCoalescedTotal: b.framesCoalesced.Load(),
		FramesDroppedTotal:   b.framesDropped.Load(),
		SubscribersLagged:    b.subscribersLagged.Load(),
		RingBytes:            b.ringBytes.Load(),
		RingFrames:           int(b.ringFrames.Load()),
		RingOverflowsTotal:   b.ringOverflows.Load(),
		LastSeq:              b.lastSeqAtomic.Load(),
		RedactionHitsTotal:   b.redactionHits.Load(),
	}
}

// Close shuts down the Broker, disconnects all active subscribers cleanly,
// releases ring buffer memory, and waits for any background recomputation tasks.
func (b *Broker) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	subs := make([]*subscriber, 0, len(b.subscribers))
	for id, sub := range b.subscribers {
		subs = append(subs, sub)
		delete(b.subscribers, id)
	}
	removedCount := int64(len(subs))
	if removedCount > 0 {
		b.subscribersActive.Add(-removedCount)
		if b.metrics != nil && b.metrics.StreamSubscribersActive != nil {
			b.metrics.StreamSubscribersActive.Add(float64(-removedCount))
		}
	}
	deltaBytes := b.ring.clear()
	if deltaBytes != 0 {
		b.ringBytes.Add(int64(deltaBytes))
		b.ringFrames.Store(0)
		if b.metrics != nil && b.metrics.StreamRingBytes != nil {
			b.metrics.StreamRingBytes.Add(float64(deltaBytes))
		}
	}
	b.mu.Unlock()

	for _, sub := range subs {
		sub.close(ErrBrokerClosed)
	}
	b.recomputeWG.Wait()
	return nil
}

func (b *Broker) isClosed() bool {
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	return closed
}

func (b *Broker) removeSubscriber(id uint64, sub *subscriber, reason error) {
	b.mu.Lock()
	_, existed := b.subscribers[id]
	if existed {
		delete(b.subscribers, id)
		b.subscribersActive.Add(-1)
		if b.metrics != nil && b.metrics.StreamSubscribersActive != nil {
			b.metrics.StreamSubscribersActive.Dec()
		}
	}
	b.mu.Unlock()

	sub.close(reason)
}

func (b *Broker) commitFrame(typ events.EventType, traceID string, rawJSON []byte, statePayload any) (*events.EncodedFrame, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, ErrBrokerClosed
	}

	seq := b.lastSeq + 1
	b.lastSeq = seq
	b.lastSeqAtomic.Store(seq)

	frame := &events.EncodedFrame{
		Seq:     seq,
		Type:    typ,
		RunID:   b.runID,
		TraceID: traceID,
		RawJSON: rawJSON,
		RawSSE:  buildSSEBytesPooled(seq, typ, rawJSON),
	}

	b.applyStateLocked(typ, statePayload)
	b.pushRingAndFanoutLocked(frame)
	b.mu.Unlock()
	return frame, nil
}

func (b *Broker) pushRingAndFanoutLocked(frame *events.EncodedFrame) {
	deltaBytes := b.ring.push(frame)
	if deltaBytes != 0 {
		b.ringBytes.Add(int64(deltaBytes))
		if b.metrics != nil && b.metrics.StreamRingBytes != nil {
			b.metrics.StreamRingBytes.Add(float64(deltaBytes))
		}
	}
	b.ringFrames.Store(int64(b.ring.count))

	b.framesPublished.Add(1)
	if b.metrics != nil && b.metrics.StreamFramesPublishedTotal != nil {
		b.metrics.StreamFramesPublishedTotal.Inc()
	}

	var coalescedTotal, droppedTotal, laggedCount uint64
	for id, sub := range b.subscribers {
		res := sub.enqueue(frame)
		coalescedTotal += res.coalesced
		droppedTotal += res.dropped
		if res.lagged {
			delete(b.subscribers, id)
			laggedCount++
		}
	}

	if coalescedTotal > 0 {
		b.framesCoalesced.Add(coalescedTotal)
		if b.metrics != nil && b.metrics.StreamFramesCoalescedTotal != nil {
			b.metrics.StreamFramesCoalescedTotal.Add(float64(coalescedTotal))
		}
	}
	if droppedTotal > 0 {
		b.framesDropped.Add(droppedTotal)
		if b.metrics != nil && b.metrics.StreamFramesDroppedTotal != nil {
			b.metrics.StreamFramesDroppedTotal.Add(float64(droppedTotal))
		}
	}
	if laggedCount > 0 {
		b.subscribersLagged.Add(laggedCount)
		b.subscribersActive.Add(-int64(laggedCount))
		if b.metrics != nil {
			if b.metrics.StreamSubscribersLagged != nil {
				b.metrics.StreamSubscribersLagged.Add(float64(laggedCount))
			}
			if b.metrics.StreamSubscribersActive != nil {
				b.metrics.StreamSubscribersActive.Add(float64(-int64(laggedCount)))
			}
		}
	}
}

func (b *Broker) publishThinkDeltaLocked(_ context.Context, traceID string, payload any) ([]*events.EncodedFrame, error) {
	var p events.ThinkDeltaPayload
	switch v := payload.(type) {
	case events.ThinkDeltaPayload:
		p = v
	case *events.ThinkDeltaPayload:
		if v == nil {
			return nil, events.ErrInvalidPayload
		}
		p = *v
	default:
		return nil, fmt.Errorf("%w: expected ThinkDeltaPayload for %s", events.ErrInvalidPayload, events.EventThinkDelta)
	}

	text := p.Delta
	if !b.disableRedaction && b.thinkRedactor != nil {
		beforeHits := b.thinkRedactor.Hits()
		out := b.thinkRedactor.Write([]byte(text))
		if dh := b.thinkRedactor.Hits() - beforeHits; dh > 0 {
			b.redactionHits.Add(uint64(dh))
		}
		if len(out) == 0 {
			return nil, nil
		}
		text = string(out)
	}
	return b.emitChunkedThinkLocked(traceID, p.Index, text)
}

func (b *Broker) emitChunkedThinkLocked(traceID string, idx int, text string) ([]*events.EncodedFrame, error) {
	if text == "" {
		raw, err := marshalJSONPooled(events.ThinkDeltaPayload{Delta: "", Index: idx})
		if err != nil {
			return nil, err
		}
		f, err := b.commitFrame(events.EventThinkDelta, traceID, raw, nil)
		if err != nil {
			return nil, err
		}
		return []*events.EncodedFrame{f}, nil
	}

	var frames []*events.EncodedFrame
	rem := text
	for len(rem) > 0 {
		cut := splitUTF8Prefix(rem, b.textChunkBytes)
		for {
			chunk := events.ThinkDeltaPayload{Delta: rem[:cut], Index: idx}
			raw, err := marshalJSONPooled(chunk)
			if err != nil {
				return nil, err
			}
			if len(raw) <= b.maxFrameBytes {
				f, err := b.commitFrame(events.EventThinkDelta, traceID, raw, nil)
				if err != nil {
					return nil, err
				}
				frames = append(frames, f)
				rem = rem[cut:]
				break
			}
			if cut <= 1 {
				return nil, events.ErrFrameTooLarge
			}
			cut = splitUTF8Prefix(rem, cut/2)
		}
	}
	return frames, nil
}

func (b *Broker) publishContentDeltaLocked(_ context.Context, traceID string, payload any) ([]*events.EncodedFrame, error) {
	var p events.ContentDeltaPayload
	switch v := payload.(type) {
	case events.ContentDeltaPayload:
		p = v
	case *events.ContentDeltaPayload:
		if v == nil {
			return nil, events.ErrInvalidPayload
		}
		p = *v
	default:
		return nil, fmt.Errorf("%w: expected ContentDeltaPayload for %s", events.ErrInvalidPayload, events.EventContentDelta)
	}

	text := p.Delta
	if !b.disableRedaction && b.contentRedactor != nil {
		beforeHits := b.contentRedactor.Hits()
		out := b.contentRedactor.Write([]byte(text))
		if dh := b.contentRedactor.Hits() - beforeHits; dh > 0 {
			b.redactionHits.Add(uint64(dh))
		}
		if len(out) == 0 {
			return nil, nil
		}
		text = string(out)
	}
	return b.emitChunkedContentLocked(traceID, p.Index, text)
}

func (b *Broker) emitChunkedContentLocked(traceID string, idx int, text string) ([]*events.EncodedFrame, error) {
	if text == "" {
		raw, err := marshalJSONPooled(events.ContentDeltaPayload{Delta: "", Index: idx})
		if err != nil {
			return nil, err
		}
		f, err := b.commitFrame(events.EventContentDelta, traceID, raw, nil)
		if err != nil {
			return nil, err
		}
		return []*events.EncodedFrame{f}, nil
	}

	var frames []*events.EncodedFrame
	rem := text
	for len(rem) > 0 {
		cut := splitUTF8Prefix(rem, b.textChunkBytes)
		for {
			chunk := events.ContentDeltaPayload{Delta: rem[:cut], Index: idx}
			raw, err := marshalJSONPooled(chunk)
			if err != nil {
				return nil, err
			}
			if len(raw) <= b.maxFrameBytes {
				f, err := b.commitFrame(events.EventContentDelta, traceID, raw, nil)
				if err != nil {
					return nil, err
				}
				frames = append(frames, f)
				rem = rem[cut:]
				break
			}
			if cut <= 1 {
				return nil, events.ErrFrameTooLarge
			}
			cut = splitUTF8Prefix(rem, cut/2)
		}
	}
	return frames, nil
}

func (b *Broker) publishToolOutputDeltaLocked(ctx context.Context, traceID string, payload any) ([]*events.EncodedFrame, error) {
	switch v := payload.(type) {
	case ToolBinaryPayload:
		return b.spillBinaryToolOutputLocked(ctx, traceID, v)
	case *ToolBinaryPayload:
		if v == nil {
			return nil, events.ErrInvalidPayload
		}
		return b.spillBinaryToolOutputLocked(ctx, traceID, *v)
	case events.ToolOutputDeltaPayload:
		return b.processToolOutputDeltaLocked(ctx, traceID, v)
	case *events.ToolOutputDeltaPayload:
		if v == nil {
			return nil, events.ErrInvalidPayload
		}
		return b.processToolOutputDeltaLocked(ctx, traceID, *v)
	default:
		return nil, fmt.Errorf("%w: expected ToolOutputDeltaPayload or ToolBinaryPayload", events.ErrInvalidPayload)
	}
}

func (b *Broker) spillBinaryToolOutputLocked(ctx context.Context, traceID string, bp ToolBinaryPayload) ([]*events.EncodedFrame, error) {
	if b.spiller == nil {
		return nil, fmt.Errorf("%w: %w", events.ErrFrameTooLarge, ErrSpillerNotConfigured)
	}
	mime := bp.MimeType
	if mime == "" {
		mime = "application/octet-stream"
	}
	name := bp.Name
	if name == "" {
		name = bp.ToolCallID
	}
	ref, err := b.spiller.Spill(ctx, name, mime, bp.Data)
	if err != nil {
		return nil, err
	}
	ref = normalizeArtifactRef(ref, bp.Data, mime)

	streamName := bp.Stream
	if streamName == "" {
		streamName = "stdout"
	}
	key := toolStreamKey{toolCallID: bp.ToolCallID, stream: streamName}
	chunkIdx := bp.ChunkIndex
	if next := b.toolChunkIdx[key]; next > chunkIdx {
		chunkIdx = next
	}
	if bp.EOF {
		delete(b.toolChunkIdx, key)
	} else {
		b.toolChunkIdx[key] = chunkIdx + 1
	}

	p := events.ToolOutputDeltaPayload{
		ToolCallID:  bp.ToolCallID,
		Stream:      streamName,
		ChunkIndex:  chunkIdx,
		EOF:         bp.EOF,
		ArtifactRef: &ref,
	}
	raw, err := marshalJSONPooled(p)
	if err != nil {
		return nil, err
	}
	if len(raw) > b.maxFrameBytes {
		return nil, events.ErrFrameTooLarge
	}
	f, err := b.commitFrame(events.EventToolOutputDelta, traceID, raw, nil)
	if err != nil {
		return nil, err
	}
	return []*events.EncodedFrame{f}, nil
}

func (b *Broker) processToolOutputDeltaLocked(ctx context.Context, traceID string, p events.ToolOutputDeltaPayload) ([]*events.EncodedFrame, error) {
	if p.Stream == "" {
		p.Stream = "stdout"
	}
	// If already carrying an ArtifactRef with no text chunk, pass directly (redacting ref URL if needed).
	if p.ArtifactRef != nil && p.Chunk == "" {
		refCopy := *p.ArtifactRef
		var h int
		refCopy.URL, h = redactStr(b.redactor, refCopy.URL)
		if h > 0 {
			b.redactionHits.Add(uint64(h))
		}
		p.ArtifactRef = &refCopy
		raw, err := marshalJSONPooled(p)
		if err != nil {
			return nil, err
		}
		if len(raw) > b.maxFrameBytes {
			return nil, events.ErrFrameTooLarge
		}
		f, err := b.commitFrame(events.EventToolOutputDelta, traceID, raw, nil)
		if err != nil {
			return nil, err
		}
		return []*events.EncodedFrame{f}, nil
	}

	// Oversized binary/non-UTF-8 chunk spills via ArtifactSpiller instead of corrupting binary data.
	if len(p.Chunk) > b.maxFrameBytes && isBinaryString(p.Chunk) {
		return b.spillBinaryToolOutputLocked(ctx, traceID, ToolBinaryPayload{
			ToolCallID: p.ToolCallID,
			Stream:     p.Stream,
			Name:       p.ToolCallID,
			MimeType:   "application/octet-stream",
			Data:       []byte(p.Chunk),
			ChunkIndex: p.ChunkIndex,
			EOF:        true,
		})
	}

	key := toolStreamKey{toolCallID: p.ToolCallID, stream: p.Stream}
	text := p.Chunk
	if !b.disableRedaction && b.redactor != nil {
		sr, ok := b.toolRedactors[key]
		if !ok {
			sr = redactor.NewStreamRedactor(b.redactor, b.redactorWindow)
			b.toolRedactors[key] = sr
		}
		beforeHits := sr.Hits()
		var out []byte
		if text != "" {
			out = sr.Write([]byte(text))
		}
		if p.EOF {
			tail := sr.Flush()
			if len(tail) > 0 {
				out = append(out, tail...)
			}
			delete(b.toolRedactors, key)
		}
		if dh := sr.Hits() - beforeHits; dh > 0 {
			b.redactionHits.Add(uint64(dh))
		}
		if !p.EOF && len(out) == 0 {
			return nil, nil
		}
		text = string(out)
	}

	return b.emitChunkedToolOutputLocked(traceID, key, p.ChunkIndex, p.EOF, text)
}

func (b *Broker) emitChunkedToolOutputLocked(traceID string, key toolStreamKey, startIdx int, eof bool, text string) ([]*events.EncodedFrame, error) {
	nextIdx := startIdx
	if tracked, ok := b.toolChunkIdx[key]; ok && tracked > nextIdx {
		nextIdx = tracked
	}

	if text == "" {
		p := events.ToolOutputDeltaPayload{
			ToolCallID: key.toolCallID,
			Stream:     key.stream,
			Chunk:      "",
			ChunkIndex: nextIdx,
			EOF:        eof,
		}
		raw, err := marshalJSONPooled(p)
		if err != nil {
			return nil, err
		}
		f, err := b.commitFrame(events.EventToolOutputDelta, traceID, raw, nil)
		if err != nil {
			return nil, err
		}
		if eof {
			delete(b.toolChunkIdx, key)
		} else {
			b.toolChunkIdx[key] = nextIdx + 1
		}
		return []*events.EncodedFrame{f}, nil
	}

	var frames []*events.EncodedFrame
	rem := text
	for len(rem) > 0 {
		cut := splitUTF8Prefix(rem, b.textChunkBytes)
		for {
			isLast := cut >= len(rem)
			chunkPayload := events.ToolOutputDeltaPayload{
				ToolCallID: key.toolCallID,
				Stream:     key.stream,
				Chunk:      rem[:cut],
				ChunkIndex: nextIdx,
				EOF:        eof && isLast,
			}
			raw, err := marshalJSONPooled(chunkPayload)
			if err != nil {
				return nil, err
			}
			if len(raw) <= b.maxFrameBytes {
				f, err := b.commitFrame(events.EventToolOutputDelta, traceID, raw, nil)
				if err != nil {
					return nil, err
				}
				frames = append(frames, f)
				nextIdx++
				rem = rem[cut:]
				break
			}
			if cut <= 1 {
				return nil, events.ErrFrameTooLarge
			}
			cut = splitUTF8Prefix(rem, cut/2)
		}
	}

	if eof {
		delete(b.toolChunkIdx, key)
	} else {
		b.toolChunkIdx[key] = nextIdx
	}
	return frames, nil
}

func (b *Broker) flushRedactorsLocked(_ context.Context, traceID string) ([]*events.EncodedFrame, error) {
	if b.disableRedaction || b.redactor == nil {
		return nil, nil
	}
	var frames []*events.EncodedFrame

	if b.thinkRedactor != nil {
		before := b.thinkRedactor.Hits()
		if out := b.thinkRedactor.Flush(); len(out) > 0 {
			if dh := b.thinkRedactor.Hits() - before; dh > 0 {
				b.redactionHits.Add(uint64(dh))
			}
			fs, err := b.emitChunkedThinkLocked(traceID, 0, string(out))
			if err != nil {
				return nil, err
			}
			frames = append(frames, fs...)
		}
	}

	if b.contentRedactor != nil {
		before := b.contentRedactor.Hits()
		if out := b.contentRedactor.Flush(); len(out) > 0 {
			if dh := b.contentRedactor.Hits() - before; dh > 0 {
				b.redactionHits.Add(uint64(dh))
			}
			fs, err := b.emitChunkedContentLocked(traceID, 0, string(out))
			if err != nil {
				return nil, err
			}
			frames = append(frames, fs...)
		}
	}

	if len(b.toolRedactors) > 0 {
		keys := make([]toolStreamKey, 0, len(b.toolRedactors))
		for k := range b.toolRedactors {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].toolCallID != keys[j].toolCallID {
				return keys[i].toolCallID < keys[j].toolCallID
			}
			return keys[i].stream < keys[j].stream
		})
		for _, k := range keys {
			sr := b.toolRedactors[k]
			delete(b.toolRedactors, k)
			before := sr.Hits()
			out := sr.Flush()
			if dh := sr.Hits() - before; dh > 0 {
				b.redactionHits.Add(uint64(dh))
			}
			if len(out) > 0 {
				fs, err := b.emitChunkedToolOutputLocked(traceID, k, 0, true, string(out))
				if err != nil {
					return nil, err
				}
				frames = append(frames, fs...)
			}
		}
	}

	return frames, nil
}

func derefPayload[T any](payload any) (T, bool, error) {
	var zero T
	switch v := payload.(type) {
	case T:
		return v, true, nil
	case *T:
		if v == nil {
			return zero, true, events.ErrInvalidPayload
		}
		return *v, true, nil
	default:
		return zero, false, nil
	}
}

func (b *Broker) prepareControlPayloadLocked(typ events.EventType, payload any) (out any, recomputeKey string, recomputeUpdate *events.ArtifactsUpdate, err error) {
	red := b.redactor
	var hits int

	switch typ {
	case events.EventSnapshot:
		p, matched, derr := derefPayload[events.SnapshotPayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			if p.Reason != "" && !p.Reason.Valid() {
				return nil, "", nil, fmt.Errorf("%w: invalid snapshot reason %q", events.ErrInvalidPayload, p.Reason)
			}
			out, hits = redactSnapshot(red, p)
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventRunStart:
		p, matched, derr := derefPayload[events.RunStartPayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			if p.SessionID == "" {
				p.SessionID = b.sessionID
			}
			if p.RunID == "" {
				p.RunID = b.runID
			}
			var h int
			p.Title, h = redactStr(red, p.Title)
			hits += h
			p.WorkspaceDir, h = redactStr(red, p.WorkspaceDir)
			hits += h
			out = p
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventStepUpdate:
		p, matched, derr := derefPayload[events.StepUpdatePayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			p, hits = redactStepUpdate(red, p)
			out = p
			if p.ArtifactsUpdate != nil {
				recomputeKey = deriveArtifactsRecomputeKey(p)
				recomputeUpdate = p.ArtifactsUpdate
			}
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventSubagentUpdate:
		p, matched, derr := derefPayload[events.SubagentUpdatePayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			out, hits = redactSubagentUpdate(red, p)
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventTaskSync:
		p, matched, derr := derefPayload[events.TaskSyncPayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			p.Tasks, hits = redactTasks(red, p.Tasks)
			out = p
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventArtifactUpsert:
		p, matched, derr := derefPayload[events.ArtifactUpsertPayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			out, hits = redactArtifactUpsert(red, p)
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventUsageUpdate:
		u, matched, derr := derefPayload[events.UsageUpdatePayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			if u.HeadroomTokens == 0 && u.Limit > u.Used {
				u.HeadroomTokens = events.ComputeHeadroom(u.Limit, u.Used)
			}
			if verr := u.Validate(); verr != nil {
				return nil, "", nil, verr
			}
			out = u
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventCompactionNotice:
		p, matched, derr := derefPayload[events.CompactionNoticePayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			if !p.Phase.Valid() {
				return nil, "", nil, fmt.Errorf("%w: invalid compaction phase %q", events.ErrInvalidPayload, p.Phase)
			}
			var h int
			p.Focus, h = redactStr(red, p.Focus)
			hits += h
			p.Error, h = redactStr(red, p.Error)
			hits += h
			p.Stage, h = redactStr(red, p.Stage)
			hits += h
			out = p
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventNotice:
		p, matched, derr := derefPayload[events.NoticePayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			var h int
			p.Message, h = redactStr(red, p.Message)
			hits += h
			p.Details, h = redactMap(red, p.Details)
			hits += h
			out = p
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventAskUserRequest:
		p, matched, derr := derefPayload[events.AskUserRequestPayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			var h int
			p.Title, h = redactStr(red, p.Title)
			hits += h
			if len(p.Questions) > 0 {
				qs := make([]events.AskUserQuestion, len(p.Questions))
				for i, q := range p.Questions {
					q.Prompt, h = redactStr(red, q.Prompt)
					hits += h
					if len(q.Options) > 0 {
						opts := make([]events.AskUserOption, len(q.Options))
						for j, o := range q.Options {
							o.Label, h = redactStr(red, o.Label)
							hits += h
							o.Description, h = redactStr(red, o.Description)
							hits += h
							opts[j] = o
						}
						q.Options = opts
					}
					qs[i] = q
				}
				p.Questions = qs
			}
			out = p
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventApprovalRequest:
		p, matched, derr := derefPayload[events.ApprovalRequestPayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			var h int
			p.Reason, h = redactStr(red, p.Reason)
			hits += h
			p.TaintSources, h = redactStringSlice(red, p.TaintSources)
			hits += h
			if len(p.Items) > 0 {
				items := make([]events.ApprovalItem, len(p.Items))
				for i, it := range p.Items {
					it.Resource, h = redactStr(red, it.Resource)
					hits += h
					it.Action, h = redactStr(red, it.Action)
					hits += h
					it.Scope, h = redactStr(red, it.Scope)
					hits += h
					it.Summary, h = redactStr(red, it.Summary)
					hits += h
					items[i] = it
				}
				p.Items = items
			}
			out = p
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventSteerEvent:
		p, matched, derr := derefPayload[events.SteerEventPayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			if !p.Phase.Valid() {
				return nil, "", nil, fmt.Errorf("%w: invalid steer phase %q", events.ErrInvalidPayload, p.Phase)
			}
			p.Summary, hits = redactStr(red, p.Summary)
			out = p
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventRunDone:
		p, matched, derr := derefPayload[events.RunDonePayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			if p.SessionID == "" {
				p.SessionID = b.sessionID
			}
			if p.RunID == "" {
				p.RunID = b.runID
			}
			if p.Usage != nil {
				u := *p.Usage
				if u.HeadroomTokens == 0 && u.Limit > u.Used {
					u.HeadroomTokens = events.ComputeHeadroom(u.Limit, u.Used)
				}
				if verr := u.Validate(); verr != nil {
					return nil, "", nil, verr
				}
				p.Usage = &u
			}
			out = p
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	case events.EventRunError:
		p, matched, derr := derefPayload[events.RunErrorPayload](payload)
		if derr != nil {
			return nil, "", nil, derr
		}
		if matched {
			var h int
			p.Message, h = redactStr(red, p.Message)
			hits += h
			p.Details, h = redactMap(red, p.Details)
			hits += h
			out = p
		} else {
			out, hits = redactAnyValue(red, payload)
		}

	default:
		// custom.<ns>.<name> extension events receive full recursive redaction.
		out, hits = redactAnyValue(red, payload)
	}

	if hits > 0 {
		b.redactionHits.Add(uint64(hits))
	}
	return out, recomputeKey, recomputeUpdate, nil
}

func (b *Broker) spillOversizedPayloadLocked(ctx context.Context, typ events.EventType, normalized any, rawJSON []byte, mime string) (any, error) {
	if b.spiller == nil {
		return nil, fmt.Errorf("%w: %d bytes > %d (%w)", events.ErrFrameTooLarge, len(rawJSON), b.maxFrameBytes, ErrSpillerNotConfigured)
	}
	ref, err := b.spiller.Spill(ctx, string(typ), mime, rawJSON)
	if err != nil {
		return nil, err
	}
	ref = normalizeArtifactRef(ref, rawJSON, mime)

	if art, ok := normalized.(events.ArtifactUpsertPayload); ok {
		return events.ArtifactUpsertPayload{
			ID:        art.ID,
			Kind:      art.Kind,
			Title:     art.Title,
			MimeType:  ref.MimeType,
			URL:       ref.URL,
			SHA256:    ref.SHA256,
			SizeBytes: ref.SizeBytes,
		}, nil
	}
	return SpilledEnvelope{
		Truncated:   true,
		OriginalKey: string(typ),
		ArtifactRef: ref,
	}, nil
}

func normalizeArtifactRef(ref events.ArtifactRef, data []byte, defaultMime string) events.ArtifactRef {
	if ref.SHA256 == "" {
		ref.SHA256 = computeSHA256Hex(data)
	}
	if ref.SizeBytes <= 0 {
		ref.SizeBytes = int64(len(data))
	}
	if ref.MimeType == "" {
		ref.MimeType = defaultMime
	}
	return ref
}

func deriveArtifactsRecomputeKey(p events.StepUpdatePayload) string {
	var parts []string
	if p.StepID != "" {
		parts = append(parts, "step:"+p.StepID)
	}
	if p.ToolCallID != "" {
		parts = append(parts, "tool:"+p.ToolCallID)
	}
	if p.ArtifactsUpdate != nil {
		var ids []string
		for _, a := range p.ArtifactsUpdate.Added {
			ids = append(ids, "a:"+a.ID)
		}
		for _, a := range p.ArtifactsUpdate.Updated {
			ids = append(ids, "u:"+a.ID)
		}
		for _, id := range p.ArtifactsUpdate.Removed {
			ids = append(ids, "r:"+id)
		}
		sort.Strings(ids)
		parts = append(parts, ids...)
	}
	if len(parts) == 0 {
		return "artifacts_update"
	}
	return strings.Join(parts, "|")
}

func (b *Broker) triggerAsyncRecompute(ctx context.Context, key string, update *events.ArtifactsUpdate) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx := context.WithoutCancel(ctx)
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.recomputeWG.Add(1)
	b.mu.Unlock()
	go func() {
		defer b.recomputeWG.Done()
		updated, _, err := b.RecomputeArtifacts(runCtx, key, update)
		if err != nil || updated == nil {
			return
		}
		b.mu.Lock()
		if !b.closed {
			b.applyArtifactsUpdateLocked(updated)
		}
		b.mu.Unlock()
	}()
}

func (b *Broker) applyStateLocked(typ events.EventType, payload any) {
	if payload == nil {
		return
	}
	switch typ {
	case events.EventRunStart:
		if p, ok := payload.(events.RunStartPayload); ok {
			if p.SessionID != "" {
				b.state.SessionID = p.SessionID
			}
			if p.RunID != "" {
				b.state.RunID = p.RunID
			}
			if p.Title != "" {
				b.state.Title = p.Title
			}
			if p.WorkspaceDir != "" {
				b.state.WorkspaceDir = p.WorkspaceDir
			}
			b.state.Status = "running"
		}
	case events.EventStepUpdate:
		if p, ok := payload.(events.StepUpdatePayload); ok {
			if p.CapabilityChanged != nil && len(p.CapabilityChanged.Active) > 0 {
				b.state.ActiveCapabilities = append([]string(nil), p.CapabilityChanged.Active...)
			}
			if p.TreeUpdate != nil && p.TreeUpdate.HeadEntryID != "" {
				b.state.HeadEntryID = p.TreeUpdate.HeadEntryID
			}
			if p.SessionMetaUpdate != nil && p.SessionMetaUpdate.Title != nil {
				b.state.Title = *p.SessionMetaUpdate.Title
			}
			if p.ArtifactsUpdate != nil {
				b.applyArtifactsUpdateLocked(p.ArtifactsUpdate)
			}
		}
	case events.EventSubagentUpdate:
		if p, ok := payload.(events.SubagentUpdatePayload); ok && p.SubagentID != "" {
			b.subagents[p.SubagentID] = p
		}
	case events.EventTaskSync:
		if p, ok := payload.(events.TaskSyncPayload); ok {
			b.state.Tasks = append([]events.TaskItem(nil), p.Tasks...)
		}
	case events.EventArtifactUpsert:
		if p, ok := payload.(events.ArtifactUpsertPayload); ok && p.ID != "" {
			b.artifacts[p.ID] = p
		}
	case events.EventUsageUpdate:
		if p, ok := payload.(events.UsageUpdatePayload); ok {
			u := p
			b.state.Usage = &u
		}
	case events.EventRunDone:
		b.state.Status = "done"
		if p, ok := payload.(events.RunDonePayload); ok && p.Usage != nil {
			u := *p.Usage
			b.state.Usage = &u
		}
	case events.EventRunError:
		b.state.Status = "error"
	}
}

func (b *Broker) applyArtifactsUpdateLocked(au *events.ArtifactsUpdate) {
	if au == nil {
		return
	}
	for _, a := range au.Added {
		if a.ID != "" {
			b.artifacts[a.ID] = a
		}
	}
	for _, a := range au.Updated {
		if a.ID != "" {
			b.artifacts[a.ID] = a
		}
	}
	for _, id := range au.Removed {
		delete(b.artifacts, id)
	}
}

func (b *Broker) buildSnapshotLocked(reason events.SnapshotReason) RunSnapshot {
	snap := b.state
	snap.Reason = reason
	snap.LastSeq = b.lastSeq
	if len(b.state.Tasks) > 0 {
		snap.Tasks = append([]events.TaskItem(nil), b.state.Tasks...)
	}
	if len(b.state.ActiveCapabilities) > 0 {
		snap.ActiveCapabilities = append([]string(nil), b.state.ActiveCapabilities...)
	}
	if b.state.Usage != nil {
		u := *b.state.Usage
		snap.Usage = &u
	}
	if len(b.subagents) > 0 {
		ids := make([]string, 0, len(b.subagents))
		for id := range b.subagents {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		snap.Subagents = make([]events.SubagentUpdatePayload, 0, len(ids))
		for _, id := range ids {
			snap.Subagents = append(snap.Subagents, b.subagents[id])
		}
	}
	if len(b.artifacts) > 0 {
		ids := make([]string, 0, len(b.artifacts))
		for id := range b.artifacts {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		snap.Artifacts = make([]events.ArtifactUpsertPayload, 0, len(ids))
		for _, id := range ids {
			snap.Artifacts = append(snap.Artifacts, b.artifacts[id])
		}
	}
	if b.snapshotProvider != nil {
		snap = b.snapshotProvider(snap)
		snap.Reason = reason
		snap.LastSeq = b.lastSeq
	}
	return snap
}
