package stream_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/stream"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Assemble synthetic credential fixtures from short pieces so static leak scanners never false-positive.
func synthOpenAIKey() string {
	return "sk-proj-" + "SynthStream" + "Key01234567" + "89AbCdEf"
}

func synthGitHubToken() string {
	return "ghp_" + "SynthStream" + "GH0123456789" + "AbCdEfGh"
}

func synthBearerToken() string {
	return "Bearer " + "SynthTok" + "9xK2mP7qR4" + "vW8nZ3cL5j"
}

type marshalCountingPayload struct {
	ID    int
	Body  string
	calls *atomic.Int64
}

func (p marshalCountingPayload) MarshalJSON() ([]byte, error) {
	if p.calls != nil {
		p.calls.Add(1)
	}
	return json.Marshal(struct {
		ID   int    `json:"id"`
		Body string `json:"body"`
	}{
		ID:   p.ID,
		Body: p.Body,
	})
}

// TC-GAG-STREAM-001: 16 concurrent subscribers, 1,000 large events, single JSON marshal,
// identical *EncodedFrame / RawJSON / RawSSE backing addresses, 0 B/op per-subscriber fan-out.
func TestZeroCopyFanoutPointerIdentityAndSingleMarshal(t *testing.T) {
	const (
		numSubs   = 16
		numEvents = 1000
	)
	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}

	broker := stream.NewBroker(stream.Config{
		SessionID:         "sess-zero-copy",
		RunID:             "run-zero-copy",
		SubscriberBufSize: numEvents + 16,
		Metrics:           metrics,
	})
	defer broker.Close()

	subs := make([]*stream.Subscription, numSubs)
	for i := 0; i < numSubs; i++ {
		sub, serr := broker.SubscribeWithSnapshot(0)
		if serr != nil {
			t.Fatalf("subscribe %d: %v", i, serr)
		}
		subs[i] = sub
		defer sub.Cancel()
	}

	if got := broker.Stats().SubscribersActive; got != numSubs {
		t.Fatalf("SubscribersActive = %d, want %d", got, numSubs)
	}
	if got := metrics.StreamSubscribersActive.Value(); got != numSubs {
		t.Fatalf("gag_stream_subscribers_active = %v, want %d", got, numSubs)
	}

	largeBody := strings.Repeat("payload-segment-", 64) // ~1 KiB per event
	var marshalCount atomic.Int64

	published := make([]*events.EncodedFrame, 0, numEvents)
	for i := 0; i < numEvents; i++ {
		frames, perr := broker.Publish(context.Background(), "custom.bench.large_chunk", marshalCountingPayload{
			ID:    i,
			Body:  largeBody,
			calls: &marshalCount,
		})
		if perr != nil {
			t.Fatalf("Publish %d: %v", i, perr)
		}
		if len(frames) != 1 {
			t.Fatalf("expected 1 frame, got %d", len(frames))
		}
		published = append(published, frames[0])
	}

	// Verify exactly 1 JSON marshal per published event (NOT 16x).
	if got := marshalCount.Load(); got != numEvents {
		t.Fatalf("marshal calls = %d, want exactly %d (1 per event across %d subscribers)", got, numEvents, numSubs)
	}

	// Verify every subscriber received the EXACT same *EncodedFrame pointer and backing byte array addresses.
	for subIdx, sub := range subs {
		for evIdx := 0; evIdx < numEvents; evIdx++ {
			got := <-sub.LiveChan
			want := published[evIdx]
			if got != want {
				t.Fatalf("sub %d event %d: pointer mismatch %p != %p", subIdx, evIdx, got, want)
			}
			if unsafe.SliceData(got.RawJSON) != unsafe.SliceData(want.RawJSON) {
				t.Fatalf("sub %d event %d: RawJSON backing array differs", subIdx, evIdx)
			}
			if unsafe.SliceData(got.RawSSE) != unsafe.SliceData(want.RawSSE) {
				t.Fatalf("sub %d event %d: RawSSE backing array differs", subIdx, evIdx)
			}
			if len(got.TraceID) != 32 {
				t.Fatalf("invalid TraceID %q", got.TraceID)
			}
		}
	}

	// Verify strictly 0 allocs/op when fanning out a pre-encoded frame to all 16 subscribers.
	preFrame, err := events.EncodeFrame(numEvents+1, events.EventNotice, "run-zero-copy", published[0].TraceID, events.NoticePayload{
		Level:   "info",
		Message: largeBody,
	})
	if err != nil {
		t.Fatalf("EncodeFrame: %v", err)
	}
	allocs := testing.AllocsPerRun(50, func() {
		if _, ferr := broker.PublishPreEncodedFrame(preFrame); ferr != nil {
			t.Fatalf("PublishPreEncodedFrame: %v", ferr)
		}
		for _, sub := range subs {
			got := <-sub.LiveChan
			if got != preFrame {
				t.Fatalf("pre-encoded pointer mismatch")
			}
		}
	})
	if allocs != 0 {
		t.Fatalf("PublishPreEncodedFrame fan-out to %d subscribers allocated %.2f allocs/op, want 0", numSubs, allocs)
	}
}

// BenchmarkZeroCopyFanout proves 0 B/op and 0 allocs/op per subscriber payload during fan-out.
func BenchmarkZeroCopyFanout(b *testing.B) {
	const numSubs = 16
	broker := stream.NewBroker(stream.Config{
		SessionID:         "bench-sess",
		RunID:             "bench-run",
		SubscriberBufSize: 32,
	})
	defer broker.Close()

	subs := make([]*stream.Subscription, numSubs)
	for i := 0; i < numSubs; i++ {
		sub, err := broker.SubscribeWithSnapshot(0)
		if err != nil {
			b.Fatalf("subscribe: %v", err)
		}
		subs[i] = sub
		defer sub.Cancel()
	}

	frame, err := events.EncodeFrame(1, events.EventContentDelta, "bench-run", "0123456789abcdef0123456789abcdef", events.ContentDeltaPayload{
		Delta: strings.Repeat("zero-copy-payload-", 64),
	})
	if err != nil {
		b.Fatalf("EncodeFrame: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, perr := broker.PublishPreEncodedFrame(frame); perr != nil {
			b.Fatalf("PublishPreEncodedFrame: %v", perr)
		}
		for _, sub := range subs {
			got := <-sub.LiveChan
			if got != frame {
				b.Fatalf("pointer mismatch")
			}
		}
	}
}

// TC-GAG-STREAM-003: 100 concurrent late-joiners during high-speed publishing observe
// strictly monotonic sequences with zero gaps, zero duplicates, and identical final state.
func TestAtomicSubscribeWithSnapshotNoGapNoDup(t *testing.T) {
	const (
		totalEvents = 600
		numJoiners  = 100
	)
	broker := stream.NewBroker(stream.Config{
		SessionID:         "sess-atomic",
		RunID:             "run-atomic",
		RingMaxFrames:     2048,
		SubscriberBufSize: totalEvents + 64,
		DisableRedaction:  true,
	})
	defer broker.Close()

	var wg sync.WaitGroup
	errs := make(chan error, numJoiners)

	// Start publisher writing high-speed events.
	pubDone := make(chan struct{})
	go func() {
		defer close(pubDone)
		ctx := context.Background()
		_, _ = broker.Publish(ctx, events.EventRunStart, events.RunStartPayload{
			SessionID:    "sess-atomic",
			Title:        "Atomic Test",
			WorkspaceDir: "/workspace/demo",
			RunID:        "run-atomic",
			Model:        "test-model",
		})
		for i := 2; i < totalEvents; i++ {
			_, _ = broker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{
				Delta: fmt.Sprintf("chunk-%d", i),
			})
			if i%25 == 0 {
				time.Sleep(100 * time.Microsecond)
			}
		}
		_, _ = broker.Publish(ctx, events.EventRunDone, events.RunDonePayload{
			RunID:      "run-atomic",
			SessionID:  "sess-atomic",
			StopReason: "end_turn",
		})
	}()

	// Launch 100 concurrent late-joiners randomly during publishing.
	for j := 0; j < numJoiners; j++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(id + 1)))
			time.Sleep(time.Duration(rng.Intn(4000)) * time.Microsecond)

			// Mix afterSeq == 0 (snapshot join) and afterSeq > 0 (cursor replay join).
			var afterSeq uint64
			if id%2 == 1 {
				cur := broker.Stats().LastSeq
				if cur > 2 {
					afterSeq = uint64(rng.Intn(int(cur-1))) + 1
				}
			}

			sub, err := broker.SubscribeWithSnapshot(afterSeq)
			if err != nil {
				errs <- fmt.Errorf("joiner %d subscribe: %w", id, err)
				return
			}
			defer sub.Cancel()

			var last uint64
			if afterSeq == 0 || sub.RingOverflow {
				last = sub.Snapshot.LastSeq
			} else {
				last = afterSeq
				if afterSeq > sub.Snapshot.LastSeq {
					last = sub.Snapshot.LastSeq
				}
			}

			for _, mf := range sub.MissedFrames {
				if mf.Seq != last+1 {
					errs <- fmt.Errorf("joiner %d missed gap/dup: got seq %d after %d", id, mf.Seq, last)
					return
				}
				last = mf.Seq
			}

			// If snapshot/missed already reached terminal seq, verify done.
			if last < totalEvents {
				for frame := range sub.LiveChan {
					if frame.Seq != last+1 {
						errs <- fmt.Errorf("joiner %d live gap/dup: got seq %d after %d", id, frame.Seq, last)
						return
					}
					last = frame.Seq
					if frame.Type == events.EventRunDone {
						break
					}
				}
			}
			if last != totalEvents {
				errs <- fmt.Errorf("joiner %d ended at seq %d, want %d", id, last, totalEvents)
			}
		}(j)
	}

	<-pubDone
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	snap := broker.Snapshot(events.SnapshotReasonInitial)
	if snap.LastSeq != totalEvents || snap.Status != "done" {
		t.Fatalf("unexpected final snapshot: lastSeq=%d status=%q", snap.LastSeq, snap.Status)
	}
	if active := broker.Stats().SubscribersActive; active != 0 {
		t.Fatalf("expected 0 active subscribers after cancels, got %d", active)
	}
}

// TC-GAG-STREAM-004: Dual-bounded ring buffer (2048 frames / 16 MiB), in-window replay
// (2001..2500 + live), out-of-window ring_overflow snapshot & ErrRingOverflow policy,
// and strict RingBytes <= maxBytes enforcement.
func TestRingBufferReplayCursorAndWindowOverflow(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}

	broker := stream.NewBroker(stream.Config{
		SessionID:        "sess-ring",
		RunID:            "run-ring",
		RingMaxFrames:    stream.DefaultRingMaxFrames, // 2048
		RingMaxBytes:     stream.DefaultRingMaxBytes,  // 16 MiB
		DisableRedaction: true,
		Metrics:          metrics,
		OverflowPolicy:   stream.OverflowPolicySnapshot,
	})
	defer broker.Close()

	ctx := context.Background()
	const initialCount = 2500
	for i := 1; i <= initialCount; i++ {
		if _, perr := broker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{
			Delta: fmt.Sprintf("event-%04d", i),
		}); perr != nil {
			t.Fatalf("Publish %d: %v", i, perr)
		}
	}

	st := broker.Stats()
	if st.RingFrames != stream.DefaultRingMaxFrames {
		t.Fatalf("RingFrames = %d, want %d", st.RingFrames, stream.DefaultRingMaxFrames)
	}
	if st.RingBytes <= 0 || st.RingBytes > stream.DefaultRingMaxBytes {
		t.Fatalf("RingBytes = %d out of bounds (0, %d]", st.RingBytes, stream.DefaultRingMaxBytes)
	}
	if got := int64(metrics.StreamRingBytes.Value()); got != st.RingBytes {
		t.Fatalf("gag_stream_ring_bytes = %d, want %d", got, st.RingBytes)
	}

	// 1. In-window cursor: after_seq=2000 must replay exact 2001..2500 (500 frames) + live 2501.
	subIn, err := broker.SubscribeWithSnapshot(2000)
	if err != nil {
		t.Fatalf("SubscribeWithSnapshot(2000): %v", err)
	}
	defer subIn.Cancel()
	if subIn.RingOverflow {
		t.Fatalf("unexpected RingOverflow for in-window cursor 2000")
	}
	if len(subIn.MissedFrames) != 500 {
		t.Fatalf("len(MissedFrames) = %d, want 500", len(subIn.MissedFrames))
	}
	if subIn.MissedFrames[0].Seq != 2001 || subIn.MissedFrames[499].Seq != 2500 {
		t.Fatalf("missed range = [%d..%d], want [2001..2500]", subIn.MissedFrames[0].Seq, subIn.MissedFrames[499].Seq)
	}
	// Publish live event 2501 and confirm seamless continuation.
	if _, err := broker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: "live-2501"}); err != nil {
		t.Fatalf("Publish live: %v", err)
	}
	live := <-subIn.LiveChan
	if live.Seq != 2501 {
		t.Fatalf("first live seq = %d, want 2501", live.Seq)
	}

	// 2. Out-of-window cursor: after_seq=100 (evicted; oldest is 454) triggers ring_overflow snapshot.
	subOut, err := broker.SubscribeWithSnapshot(100)
	if err != nil {
		t.Fatalf("SubscribeWithSnapshot(100): %v", err)
	}
	defer subOut.Cancel()
	if !subOut.RingOverflow {
		t.Fatalf("expected RingOverflow=true for evicted cursor 100")
	}
	if subOut.Snapshot.Reason != events.SnapshotReasonRingOverflow {
		t.Fatalf("Snapshot.Reason = %q, want %q", subOut.Snapshot.Reason, events.SnapshotReasonRingOverflow)
	}
	if subOut.Snapshot.LastSeq != 2501 {
		t.Fatalf("Snapshot.LastSeq = %d, want 2501", subOut.Snapshot.LastSeq)
	}
	if subOut.SnapshotFrame == nil || subOut.SnapshotFrame.Type != events.EventSnapshot {
		t.Fatalf("expected encoded SnapshotFrame on ring_overflow")
	}
	if !strings.Contains(string(subOut.SnapshotFrame.RawJSON), `"reason":"ring_overflow"`) {
		t.Fatalf("SnapshotFrame JSON missing reason=ring_overflow: %s", subOut.SnapshotFrame.RawJSON)
	}
	if metrics.StreamRingOverflowsTotal.Value() != 1 {
		t.Fatalf("gag_stream_ring_overflows_total = %v, want 1", metrics.StreamRingOverflowsTotal.Value())
	}

	// 3. OverflowPolicyError returns ErrRingOverflow directly.
	errBroker := stream.NewBroker(stream.Config{
		RingMaxFrames:    4,
		DisableRedaction: true,
		OverflowPolicy:   stream.OverflowPolicyError,
		Metrics:          metrics,
	})
	defer errBroker.Close()
	for i := 0; i < 10; i++ {
		_, _ = errBroker.Publish(ctx, events.EventNotice, events.NoticePayload{Level: "info", Message: "m"})
	}
	if _, serr := errBroker.SubscribeWithSnapshot(1); !errors.Is(serr, stream.ErrRingOverflow) {
		t.Fatalf("SubscribeWithSnapshot(1) err = %v, want ErrRingOverflow", serr)
	}

	// 4. Byte-bound ring cap evicts frames before frame count cap is hit.
	byteBroker := stream.NewBroker(stream.Config{
		RingMaxFrames:    2048,
		RingMaxBytes:     4096, // 4 KiB strict byte ceiling
		DisableRedaction: true,
	})
	defer byteBroker.Close()
	chunk := strings.Repeat("b", 800)
	for i := 0; i < 20; i++ {
		_, _ = byteBroker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: chunk})
	}
	bst := byteBroker.Stats()
	if bst.RingBytes > 4096 {
		t.Fatalf("RingBytes = %d exceeded 4096 byte limit", bst.RingBytes)
	}
	if bst.RingFrames >= 20 {
		t.Fatalf("expected byte-cap eviction, RingFrames = %d", bst.RingFrames)
	}
	// Cursor 1 must now overflow due to byte eviction.
	subByteOut, err := byteBroker.SubscribeWithSnapshot(1)
	if err != nil {
		t.Fatalf("SubscribeWithSnapshot byte overflow: %v", err)
	}
	defer subByteOut.Cancel()
	if !subByteOut.RingOverflow {
		t.Fatalf("expected RingOverflow due to RingMaxBytes cap")
	}
}

// TC-GAG-STREAM-005: 1 fast + 1 slow subscriber with 5,000 deltas across all 3 delta types
// interleaved with 20 control events covering all 14 canonical control types + custom event.
// Fast subscriber receives all frames with no blocking; slow subscriber coalesces/drops deltas
// while preserving 100% of control frames; exceeding ControlMaxBacklog disconnects with ErrSubscriberLagged.
func TestSlowSubscriberIsolationAndControlFrameGuarantee(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}

	broker := stream.NewBroker(stream.Config{
		SessionID:         "sess-qos",
		RunID:             "run-qos",
		SubscriberBufSize: 32,
		ControlMaxBacklog: 64,
		DeltaMaxBacklog:   8,
		DisableRedaction:  true,
		Metrics:           metrics,
	})
	defer broker.Close()

	fastSub, err := broker.SubscribeWithSnapshot(0)
	if err != nil {
		t.Fatalf("fast subscribe: %v", err)
	}
	defer fastSub.Cancel()

	slowSub, err := broker.SubscribeWithSnapshot(0)
	if err != nil {
		t.Fatalf("slow subscribe: %v", err)
	}
	defer slowSub.Cancel()

	// Build 20 control events covering ALL 14 canonical control types + custom.host.audit_mark.
	controlEvents := []struct {
		typ     events.EventType
		payload any
	}{
		{events.EventSnapshot, events.SnapshotPayload{Reason: events.SnapshotReasonInitial, SessionID: "sess-qos"}},
		{events.EventRunStart, events.RunStartPayload{SessionID: "sess-qos", Title: "QoS", WorkspaceDir: "/work"}},
		{events.EventStepUpdate, events.StepUpdatePayload{StepID: "s1", Status: "running"}},
		{events.EventSubagentUpdate, events.SubagentUpdatePayload{SubagentID: "sub-1", Isolation: "lightweight", Status: "running"}},
		{events.EventTaskSync, events.TaskSyncPayload{Tasks: []events.TaskItem{{ID: "t1", Title: "check", Status: "open"}}}},
		{events.EventArtifactUpsert, events.ArtifactUpsertPayload{ID: "art-1", Kind: "report", Title: "summary"}},
		{events.EventUsageUpdate, events.UsageUpdatePayload{
			ContextBreakdown: events.ContextBreakdown{SystemPromptTokens: 100, ToolsSchemaTokens: 50, HistoryTokens: 100, ToolOutputsTokens: 50, ActiveTurnTokens: 100},
			Used:             400,
			Limit:            1000,
			HeadroomTokens:   600,
		}},
		{events.EventCompactionNotice, events.CompactionNoticePayload{Phase: events.CompactionPhaseStart}},
		{events.EventCompactionNotice, events.CompactionNoticePayload{Phase: events.CompactionPhaseDone}},
		{events.EventNotice, events.NoticePayload{Level: "warn", Message: "degraded mode"}},
		{events.EventAskUserRequest, events.AskUserRequestPayload{RequestID: "ask-1", Questions: []events.AskUserQuestion{{ID: "q1", Prompt: "confirm?"}}}},
		{events.EventApprovalRequest, events.ApprovalRequestPayload{RequestID: "apr-1", ToolName: "shell", Reason: "delete"}},
		{events.EventSteerEvent, events.SteerEventPayload{Phase: events.SteerPhaseAck, Summary: "steered"}},
		{events.EventSteerEvent, events.SteerEventPayload{Phase: events.SteerPhaseInjected, Summary: "injected"}},
		{events.EventStepUpdate, events.StepUpdatePayload{StepID: "s2", Status: "done"}},
		{events.EventNotice, events.NoticePayload{Level: "info", Message: "checkpoint"}},
		{"custom.host.audit_mark", map[string]any{"marker": "qos-check"}},
		{events.EventSubagentUpdate, events.SubagentUpdatePayload{SubagentID: "sub-1", Isolation: "lightweight", Status: "done"}},
		{events.EventRunError, events.RunErrorPayload{Code: "E_WARN", Message: "recoverable", PartialSaved: true, Resumable: true}},
		{events.EventRunDone, events.RunDonePayload{RunID: "run-qos", SessionID: "sess-qos", StopReason: "end_turn"}},
	}

	const numDeltas = 5000
	totalExpected := numDeltas + len(controlEvents)

	// Fast subscriber drains concurrently without blocking.
	var fastCount atomic.Int64
	fastDone := make(chan struct{})
	go func() {
		defer close(fastDone)
		for range fastSub.LiveChan {
			if fastCount.Add(1) == int64(totalExpected) {
				return
			}
		}
	}()

	// Slow subscriber is completely stalled while all 5,020 events are published;
	// yield briefly whenever fastSub's buffer is half full so the scheduler lets the
	// actively draining fast subscriber stay ahead of the small 32-slot channel.
	publishStart := time.Now()
	ctx := context.Background()
	ctrlIdx := 0
	deltaInterval := numDeltas / len(controlEvents)
	var publishedCount int64
	paceFast := func() {
		publishedCount++
		for publishedCount-fastCount.Load() >= 16 {
			runtime.Gosched()
		}
	}

	for i := 0; i < numDeltas; i++ {
		if i > 0 && i%deltaInterval == 0 && ctrlIdx < len(controlEvents)-1 {
			ce := controlEvents[ctrlIdx]
			if _, perr := broker.Publish(ctx, ce.typ, ce.payload); perr != nil {
				t.Fatalf("publish control %s: %v", ce.typ, perr)
			}
			paceFast()
			ctrlIdx++
		}
		// Alternate between consecutive bursts (triggering coalescing) and interleaved delta types (triggering drop cap).
		switch (i / 3) % 3 {
		case 0:
			_, _ = broker.Publish(ctx, events.EventThinkDelta, events.ThinkDeltaPayload{Delta: "t"})
		case 1:
			_, _ = broker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: "c"})
		default:
			_, _ = broker.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{ToolCallID: "tc", Stream: "stdout", Chunk: "o"})
		}
		paceFast()
	}
	for ctrlIdx < len(controlEvents) {
		ce := controlEvents[ctrlIdx]
		if _, perr := broker.Publish(ctx, ce.typ, ce.payload); perr != nil {
			t.Fatalf("publish remaining control %s: %v", ce.typ, perr)
		}
		paceFast()
		ctrlIdx++
	}
	publishElapsed := time.Since(publishStart)

	select {
	case <-fastDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("fast subscriber timed out; received %d/%d", fastCount.Load(), totalExpected)
	}
	if publishElapsed > time.Second {
		t.Fatalf("publisher was slowed down by stalled subscriber: %v", publishElapsed)
	}

	// Now release slow subscriber to drain: must receive ALL 20 control events in exact Seq order,
	// while deltas were coalesced/dropped.
	seenControls := make(map[events.EventType]int)
	var slowTotal, slowControlCount int
	var prevSeq uint64
	for {
		select {
		case f, ok := <-slowSub.LiveChan:
			if !ok {
				goto doneSlowDrain
			}
			if f.Seq <= prevSeq {
				t.Fatalf("slow subscriber non-monotonic seq %d <= %d", f.Seq, prevSeq)
			}
			prevSeq = f.Seq
			slowTotal++
			if events.IsGuaranteedDelivery(f.Type) {
				seenControls[f.Type]++
				slowControlCount++
			}
			if f.Type == events.EventRunDone {
				goto doneSlowDrain
			}
		case <-time.After(time.Second):
			t.Fatalf("slow subscriber drain timed out after %d controls", slowControlCount)
		}
	}

doneSlowDrain:
	if slowControlCount != len(controlEvents) {
		t.Fatalf("slow subscriber received %d control events, want ALL %d", slowControlCount, len(controlEvents))
	}
	for _, ct := range events.ControlEventTypes() {
		if seenControls[ct] == 0 {
			t.Fatalf("slow subscriber missed canonical control event type %q", ct)
		}
	}
	if seenControls["custom.host.audit_mark"] != 1 {
		t.Fatalf("slow subscriber missed custom.host.audit_mark")
	}
	if slowTotal >= totalExpected {
		t.Fatalf("expected slow subscriber to shed/coalesce deltas, got %d/%d", slowTotal, totalExpected)
	}
	st := broker.Stats()
	if st.FramesCoalescedTotal == 0 {
		t.Fatalf("expected FramesCoalescedTotal > 0, got 0")
	}
	if st.FramesDroppedTotal == 0 {
		t.Fatalf("expected FramesDroppedTotal > 0, got 0")
	}
	if metrics.StreamFramesCoalescedTotal.Value() != float64(st.FramesCoalescedTotal) {
		t.Fatalf("metrics coalesced mismatch: %v vs %d", metrics.StreamFramesCoalescedTotal.Value(), st.FramesCoalescedTotal)
	}
	if metrics.StreamFramesDroppedTotal.Value() != float64(st.FramesDroppedTotal) {
		t.Fatalf("metrics dropped mismatch: %v vs %d", metrics.StreamFramesDroppedTotal.Value(), st.FramesDroppedTotal)
	}

	// Part 2: Extreme control watermark breach disconnects ONLY the stuck subscriber with
	// ErrSubscriberLagged while a draining fast subscriber stays connected.
	slowSub.Cancel()
	fastSub.Cancel()

	liveSub, err := broker.SubscribeWithSnapshot(0)
	if err != nil {
		t.Fatalf("live subscribe: %v", err)
	}
	defer liveSub.Cancel()
	liveAck := make(chan struct{}, 110)
	liveDrainDone := make(chan struct{})
	go func() {
		defer close(liveDrainDone)
		for i := 0; i < 110; i++ {
			if _, ok := <-liveSub.LiveChan; !ok {
				return
			}
			liveAck <- struct{}{}
		}
	}()

	stuckSub, err := broker.SubscribeWithSnapshot(0)
	if err != nil {
		t.Fatalf("stuck subscribe: %v", err)
	}
	activeBefore := broker.Stats().SubscribersActive // 2 (liveSub + stuckSub)
	// Overflow liveCh (32) + ControlMaxBacklog (64) + extra control events without reading stuckSub,
	// while waiting for liveSub to consume each frame so liveSub is never starved by scheduler delay.
	for i := 0; i < 110; i++ {
		_, _ = broker.Publish(ctx, events.EventNotice, events.NoticePayload{Level: "info", Message: fmt.Sprintf("ctrl-%d", i)})
		select {
		case <-liveAck:
		case <-time.After(time.Second):
			t.Fatalf("live subscriber stalled at control event %d", i)
		}
	}
	<-liveDrainDone
	select {
	case <-stuckSub.Done():
	case <-time.After(time.Second):
		t.Fatalf("expected stuck subscriber to be disconnected on control watermark breach")
	}
	if !errors.Is(stuckSub.Err(), events.ErrSubscriberLagged) {
		t.Fatalf("stuckSub.Err() = %v, want ErrSubscriberLagged", stuckSub.Err())
	}
	if broker.Stats().SubscribersActive != activeBefore-1 {
		t.Fatalf("active subscribers = %d, want %d after lag disconnect", broker.Stats().SubscribersActive, activeBefore-1)
	}
	if broker.Stats().SubscribersLagged != 1 || metrics.StreamSubscribersLagged.Value() != 1 {
		t.Fatalf("lagged count mismatch: stats=%d metric=%v", broker.Stats().SubscribersLagged, metrics.StreamSubscribersLagged.Value())
	}
	// Drain LiveChan to confirm channel closes cleanly after ErrSubscriberLagged.
	for range stuckSub.LiveChan {
	}
}

// TC-GAG-STREAM-009: >64 KiB text auto-chunking, >64 KiB binary/structured ArtifactSpiller -> artifact_ref,
// early run.start, usage.update 5-segment context_breakdown, step.update (capability_changed, sources[]
// protocol filter, concurrent singleflight artifacts_update, tree_update, session_meta_update),
// run.error (partial_saved/resumable), and custom.<ns>.<name> validation.
func TestStream64KiBChunkingArtifactRefEarlyRunStartAndCustomEvents(t *testing.T) {
	spiller := stream.NewMemoryArtifactSpiller("https://artifacts.example.com/blobs")

	var recomputeCalls atomic.Int64
	recomputeGate := make(chan struct{})
	recomputeStarted := make(chan struct{}, 1)

	broker := stream.NewBroker(stream.Config{
		SessionID: "sess-cap",
		RunID:     "run-cap",
		Spiller:   spiller,
		ArtifactRecomputer: func(ctx context.Context, key string, update *events.ArtifactsUpdate) (*events.ArtifactsUpdate, error) {
			recomputeCalls.Add(1)
			select {
			case recomputeStarted <- struct{}{}:
			default:
			}
			<-recomputeGate
			return update, nil
		},
	})
	defer broker.Close()

	sub, err := broker.SubscribeWithSnapshot(0)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer sub.Cancel()

	ctx := context.Background()

	// 1. Early run.start with session_id / title / workspace_dir.
	startFrames, err := broker.Publish(ctx, events.EventRunStart, events.RunStartPayload{
		SessionID:    "sess-cap",
		Title:        "Feature Verification",
		WorkspaceDir: "/workspace/project",
		RunID:        "run-cap",
		Model:        "model-x",
	})
	if err != nil || len(startFrames) != 1 {
		t.Fatalf("run.start: frames=%d err=%v", len(startFrames), err)
	}
	var gotStart events.RunStartPayload
	if err := json.Unmarshal(startFrames[0].RawJSON, &gotStart); err != nil {
		t.Fatalf("unmarshal run.start: %v", err)
	}
	if gotStart.SessionID != "sess-cap" || gotStart.Title != "Feature Verification" || gotStart.WorkspaceDir != "/workspace/project" {
		t.Fatalf("unexpected run.start payload: %+v", gotStart)
	}

	// 2. Large text (> 140 KiB) tool.output.delta auto-chunks into <= 64 KiB frames with monotonic chunk_index and final eof: true.
	bigText := strings.Repeat("stdout-line-with-utf8-你好世界-0123456789\n", 3200)
	if len(bigText) <= 2*stream.MaxFrameBytes {
		t.Fatalf("expected bigText > 128 KiB, got %d", len(bigText))
	}
	chunkFrames, err := broker.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{
		ToolCallID: "tc-big-text",
		Stream:     "stdout",
		Chunk:      bigText,
		ChunkIndex: 0,
		EOF:        true,
	})
	if err != nil {
		t.Fatalf("large text tool.output.delta: %v", err)
	}
	if len(chunkFrames) < 3 {
		t.Fatalf("expected >= 3 split chunks for %d bytes, got %d", len(bigText), len(chunkFrames))
	}
	var reassembled strings.Builder
	for i, cf := range chunkFrames {
		if len(cf.RawJSON) > stream.MaxFrameBytes {
			t.Fatalf("chunk %d exceeded 64 KiB cap: %d bytes", i, len(cf.RawJSON))
		}
		var tp events.ToolOutputDeltaPayload
		if err := json.Unmarshal(cf.RawJSON, &tp); err != nil {
			t.Fatalf("unmarshal chunk %d: %v", i, err)
		}
		if tp.ToolCallID != "tc-big-text" || tp.ChunkIndex != i {
			t.Fatalf("chunk %d metadata mismatch: %+v", i, tp)
		}
		wantEOF := i == len(chunkFrames)-1
		if tp.EOF != wantEOF {
			t.Fatalf("chunk %d eof=%v, want %v", i, tp.EOF, wantEOF)
		}
		reassembled.WriteString(tp.Chunk)
	}
	if reassembled.String() != bigText {
		t.Fatalf("reassembled text length %d != original %d", reassembled.Len(), len(bigText))
	}

	// 3. Oversized binary payload (> 64 KiB) spills via ArtifactSpiller -> compact artifact_ref.
	binData := make([]byte, 90*1024)
	for i := range binData {
		binData[i] = byte(i % 251)
	}
	binFrames, err := broker.PublishBinaryToolOutput(ctx, "tc-bin", "stdout", "capture.bin", "application/octet-stream", binData)
	if err != nil || len(binFrames) != 1 {
		t.Fatalf("PublishBinaryToolOutput: frames=%d err=%v", len(binFrames), err)
	}
	if len(binFrames[0].RawJSON) > stream.MaxFrameBytes {
		t.Fatalf("binary artifact_ref frame exceeded 64 KiB: %d", len(binFrames[0].RawJSON))
	}
	var gotBin events.ToolOutputDeltaPayload
	if err := json.Unmarshal(binFrames[0].RawJSON, &gotBin); err != nil {
		t.Fatalf("unmarshal binary frame: %v", err)
	}
	if gotBin.ArtifactRef == nil || gotBin.ArtifactRef.URL == "" || len(gotBin.ArtifactRef.SHA256) != 64 ||
		gotBin.ArtifactRef.SizeBytes != int64(len(binData)) || gotBin.ArtifactRef.MimeType != "application/octet-stream" {
		t.Fatalf("unexpected artifact_ref: %+v", gotBin.ArtifactRef)
	}
	stored, ok := spiller.Get(gotBin.ArtifactRef.ID)
	if !ok || len(stored) != len(binData) {
		t.Fatalf("spiller missing binary blob id=%q", gotBin.ArtifactRef.ID)
	}

	// Oversized structured custom event also spills via ArtifactSpiller -> SpilledEnvelope.
	bigCustomFrames, err := broker.Publish(ctx, "custom.host.big_blob", map[string]any{
		"blob": strings.Repeat("Z", 80*1024),
	})
	if err != nil || len(bigCustomFrames) != 1 {
		t.Fatalf("oversized custom event spill failed: frames=%d err=%v", len(bigCustomFrames), err)
	}
	if len(bigCustomFrames[0].RawJSON) > stream.MaxFrameBytes {
		t.Fatalf("spilled custom envelope exceeded 64 KiB: %d", len(bigCustomFrames[0].RawJSON))
	}
	var env stream.SpilledEnvelope
	if err := json.Unmarshal(bigCustomFrames[0].RawJSON, &env); err != nil {
		t.Fatalf("unmarshal SpilledEnvelope: %v", err)
	}
	if !env.Truncated || env.ArtifactRef.SizeBytes <= stream.MaxFrameBytes || env.ArtifactRef.URL == "" {
		t.Fatalf("unexpected SpilledEnvelope: %+v", env)
	}

	// 4. usage.update with strict 5-segment context_breakdown invariant.
	badUsage := events.UsageUpdatePayload{
		ContextBreakdown: events.ContextBreakdown{SystemPromptTokens: 10, ToolsSchemaTokens: 10, HistoryTokens: 10, ToolOutputsTokens: 10, ActiveTurnTokens: 10},
		Used:             999, // mismatch!
		Limit:            4096,
	}
	if _, err := broker.Publish(ctx, events.EventUsageUpdate, badUsage); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload for mismatched context_breakdown, got %v", err)
	}
	goodUsage := events.UsageUpdatePayload{
		ContextBreakdown: events.ContextBreakdown{
			SystemPromptTokens: 500,
			ToolsSchemaTokens:  300,
			HistoryTokens:      1200,
			ToolOutputsTokens:  400,
			ActiveTurnTokens:   600,
		},
		Used:            3000,
		Limit:           10000,
		CacheReadTokens: 1000,
		CacheHitRatio:   0.33,
		CacheKnown:      true,
	}
	usageFrames, err := broker.Publish(ctx, events.EventUsageUpdate, goodUsage)
	if err != nil || len(usageFrames) != 1 {
		t.Fatalf("valid usage.update failed: %v", err)
	}
	var gotUsage events.UsageUpdatePayload
	if err := json.Unmarshal(usageFrames[0].RawJSON, &gotUsage); err != nil {
		t.Fatalf("unmarshal usage: %v", err)
	}
	if gotUsage.HeadroomTokens != 7000 {
		t.Fatalf("HeadroomTokens = %d, want 7000", gotUsage.HeadroomTokens)
	}

	// 5. step.update with capability.changed, mixed safe/dangerous sources[], tree.update,
	// session.meta.update, and concurrent singleflight artifacts_update recomputation.
	newTitle := "Updated Session Title"
	stepPayload := events.StepUpdatePayload{
		StepID:     "step-42",
		ToolCallID: "tc-search",
		ToolName:   "web_search",
		Status:     "completed",
		CapabilityChanged: &events.CapabilityChange{
			Activated: []string{"web_search"},
			Active:    []string{"fs", "web_search"},
		},
		Sources: []events.SourceRef{
			{Title: "Safe Docs", URL: "https://docs.example.com/guide"},
			{Title: "XSS", URL: "javascript:alert(1)"},
			{Title: "Data URI", URL: "data:text/html,<script>alert(1)</script>"},
			{Title: "Local File", URL: "file:///etc/passwd"},
			{Title: "HTTP OK", URL: "http://api.example.com/spec"},
		},
		ArtifactsUpdate: &events.ArtifactsUpdate{
			Added: []events.ArtifactUpsertPayload{{ID: "art-99", Kind: "diff", Title: "patch.diff"}},
		},
		TreeUpdate:        &events.TreeUpdate{SessionID: "sess-cap", HeadEntryID: "entry-head-42", BranchName: "main"},
		SessionMetaUpdate: &events.SessionMetaUpdate{SessionID: "sess-cap", Title: &newTitle},
	}

	// Fire 8 concurrent step.update publishes sharing the same artifacts_update key to prove singleflight dedup.
	var sfWG sync.WaitGroup
	stepFramesCh := make(chan *events.EncodedFrame, 8)
	for i := 0; i < 8; i++ {
		sfWG.Add(1)
		go func() {
			defer sfWG.Done()
			fs, perr := broker.Publish(ctx, events.EventStepUpdate, stepPayload)
			if perr == nil && len(fs) == 1 {
				stepFramesCh <- fs[0]
			}
		}()
	}
	sfWG.Wait()
	close(stepFramesCh)

	// Wait until the single in-flight recompute started, then release the gate.
	select {
	case <-recomputeStarted:
	case <-time.After(time.Second):
		t.Fatalf("expected async singleflight recompute to start")
	}
	// Also exercise synchronous RecomputeArtifacts while in-flight to verify shared == true.
	var sharedHit atomic.Bool
	var syncWG sync.WaitGroup
	for i := 0; i < 4; i++ {
		syncWG.Add(1)
		go func() {
			defer syncWG.Done()
			_, shared, _ := broker.RecomputeArtifacts(ctx, "step:step-42|tool:tc-search|a:art-99", stepPayload.ArtifactsUpdate)
			if shared {
				sharedHit.Store(true)
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	close(recomputeGate)
	syncWG.Wait()
	broker.WaitRecompute()

	if calls := recomputeCalls.Load(); calls != 1 {
		t.Fatalf("expected singleflight to collapse concurrent artifacts_update recomputes to 1, got %d", calls)
	}
	if !sharedHit.Load() {
		t.Fatalf("expected concurrent RecomputeArtifacts caller to observe shared=true")
	}

	firstStep := <-stepFramesCh
	var gotStep events.StepUpdatePayload
	if err := json.Unmarshal(firstStep.RawJSON, &gotStep); err != nil {
		t.Fatalf("unmarshal step.update: %v", err)
	}
	if len(gotStep.Sources) != 2 {
		t.Fatalf("expected exactly 2 safe sources after filtering, got %d: %+v", len(gotStep.Sources), gotStep.Sources)
	}
	for _, src := range gotStep.Sources {
		if !events.IsSafeSourceURL(src.URL) {
			t.Fatalf("unsafe source URL survived filter: %q", src.URL)
		}
	}
	if gotStep.TreeUpdate == nil || gotStep.TreeUpdate.HeadEntryID != "entry-head-42" {
		t.Fatalf("tree_update missing: %+v", gotStep.TreeUpdate)
	}
	if gotStep.SessionMetaUpdate == nil || *gotStep.SessionMetaUpdate.Title != newTitle {
		t.Fatalf("session_meta_update missing: %+v", gotStep.SessionMetaUpdate)
	}

	// 6. run.error with partial_saved and resumable flags.
	errFrames, err := broker.Publish(ctx, events.EventRunError, events.RunErrorPayload{
		Code:         "UPSTREAM_TIMEOUT",
		Message:      "upstream timed out with key " + synthOpenAIKey(),
		PartialSaved: true,
		Resumable:    true,
	})
	if err != nil || len(errFrames) != 1 {
		t.Fatalf("run.error failed: frames=%d err=%v", len(errFrames), err)
	}
	var gotErr events.RunErrorPayload
	if err := json.Unmarshal(errFrames[0].RawJSON, &gotErr); err != nil {
		t.Fatalf("unmarshal run.error: %v", err)
	}
	if !gotErr.PartialSaved || !gotErr.Resumable || gotErr.Code != "UPSTREAM_TIMEOUT" {
		t.Fatalf("unexpected run.error payload: %+v", gotErr)
	}
	if strings.Contains(gotErr.Message, synthOpenAIKey()) || !strings.Contains(gotErr.Message, "[REDACTED:") {
		t.Fatalf("run.error message was not redacted: %q", gotErr.Message)
	}

	// 7. custom.host.audit_mark accepted; invalid custom namespaces rejected.
	customFrames, err := broker.Publish(ctx, "custom.host.audit_mark", map[string]any{
		"note":  "audit ok",
		"token": synthGitHubToken(),
	})
	if err != nil || len(customFrames) != 1 {
		t.Fatalf("custom.host.audit_mark failed: %v", err)
	}
	if strings.Contains(string(customFrames[0].RawJSON), synthGitHubToken()) {
		t.Fatalf("custom event leaked secret: %s", customFrames[0].RawJSON)
	}

	for _, badType := range []events.EventType{"custom.BadUpper.x", "custom.onlyns", "run.bogus", ""} {
		if _, berr := broker.Publish(ctx, badType, map[string]any{}); !errors.Is(berr, events.ErrInvalidEventType) {
			t.Fatalf("Publish(%q) err = %v, want ErrInvalidEventType", badType, berr)
		}
	}

	// Verify ring never overflowed due to any 64 KiB cap violation.
	if broker.Stats().RingOverflowsTotal != 0 {
		t.Fatalf("unexpected ring overflows: %d", broker.Stats().RingOverflowsTotal)
	}
}

func TestCrossChunkStreamingRedactionAcrossThreeChunksAndTerminalFlush(t *testing.T) {
	r := redactor.New()
	customLit := "MY_CUSTOM_" + "LITERAL_SECRET_" + "9876543210"
	r.RegisterLiteral("custom_secret", customLit)

	broker := stream.NewBroker(stream.Config{
		SessionID:      "sess-redact",
		RunID:          "run-redact",
		Redactor:       r,
		RedactorWindow: 128,
	})
	defer broker.Close()

	sub, err := broker.SubscribeWithSnapshot(0)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer sub.Cancel()

	ctx := context.Background()
	openAI := synthOpenAIKey()
	gh := synthGitHubToken()
	bearer := synthBearerToken()

	// Split OpenAI secret across 3 consecutive tool.output.delta chunks (EOF flushes).
	p1 := "prefix " + openAI[:9]
	p2 := openAI[9:20]
	p3 := openAI[20:] + " suffix"
	_, _ = broker.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{ToolCallID: "tc-1", Stream: "stdout", Chunk: p1})
	_, _ = broker.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{ToolCallID: "tc-1", Stream: "stdout", Chunk: p2})
	_, _ = broker.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{ToolCallID: "tc-1", Stream: "stdout", Chunk: p3, EOF: true})

	// Split GitHub token across 3 consecutive content.delta chunks (flushed by run.done).
	_, _ = broker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: "hello " + gh[:8]})
	_, _ = broker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: gh[8:18]})
	_, _ = broker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: gh[18:] + " world"})

	// Split custom literal + bearer across 3 consecutive think.delta chunks (flushed by run.done).
	_, _ = broker.Publish(ctx, events.EventThinkDelta, events.ThinkDeltaPayload{Delta: "using " + customLit[:10]})
	_, _ = broker.Publish(ctx, events.EventThinkDelta, events.ThinkDeltaPayload{Delta: customLit[10:22]})
	_, _ = broker.Publish(ctx, events.EventThinkDelta, events.ThinkDeltaPayload{Delta: customLit[22:] + " and " + bearer[:10]})
	_, _ = broker.Publish(ctx, events.EventThinkDelta, events.ThinkDeltaPayload{Delta: bearer[10:] + " ok"})

	// Terminal run.done must flush all pending delta redactors BEFORE emitting run.done.
	doneFrames, err := broker.Publish(ctx, events.EventRunDone, events.RunDonePayload{
		RunID:      "run-redact",
		SessionID:  "sess-redact",
		StopReason: "end_turn",
	})
	if err != nil {
		t.Fatalf("run.done: %v", err)
	}
	if len(doneFrames) < 3 || doneFrames[len(doneFrames)-1].Type != events.EventRunDone {
		t.Fatalf("expected flushed think/content frames followed by run.done, got %d frames", len(doneFrames))
	}

	var allRaw strings.Builder
	var sawRunDone bool
	for !sawRunDone {
		f := <-sub.LiveChan
		allRaw.Write(f.RawJSON)
		allRaw.WriteByte('\n')
		if f.Type == events.EventRunDone {
			sawRunDone = true
		}
	}

	wire := allRaw.String()
	for _, secret := range []string{openAI, gh, customLit, strings.TrimPrefix(bearer, "Bearer ")} {
		if strings.Contains(wire, secret) {
			t.Fatalf("plaintext secret leaked in EncodedFrame stream: %s", wire)
		}
	}
	if strings.Count(wire, "[REDACTED:") < 4 {
		t.Fatalf("expected >= 4 redaction placeholders in wire output, got: %s", wire)
	}
	if broker.Stats().RedactionHitsTotal < 4 {
		t.Fatalf("RedactionHitsTotal = %d, want >= 4", broker.Stats().RedactionHitsTotal)
	}
}

func TestBrokerEdgeCasesAndValidation(t *testing.T) {
	ctx := context.Background()

	// Test without spiller: oversized payloads must fail with ErrFrameTooLarge + ErrSpillerNotConfigured.
	b := stream.NewBroker(stream.Config{
		SessionID: "sess-edge",
		RunID:     "run-edge",
		SnapshotProvider: func(base stream.RunSnapshot) stream.RunSnapshot {
			base.State = json.RawMessage(`{"provider":"custom"}`)
			return base
		},
	})

	// Redact pointers & structs & custom reflection paths across all control types.
	sec := synthOpenAIKey()
	title := "Secret " + sec
	intent := "Intent " + sec
	_, err := b.Publish(ctx, events.EventRunStart, &events.RunStartPayload{Title: title, WorkspaceDir: "/w"})
	if err != nil {
		t.Fatalf("RunStart ptr: %v", err)
	}
	_, err = b.Publish(ctx, events.EventSnapshot, &events.SnapshotPayload{
		Reason:    events.SnapshotReasonBridgeResync,
		SessionID: "sess-edge",
		Title:     title,
		State:     json.RawMessage(fmt.Sprintf(`{"k":%q}`, sec)),
		Tasks:     []events.TaskItem{{ID: "1", Title: title, Note: sec}},
		Subagents: []events.SubagentUpdatePayload{{SubagentID: "s1", Summary: sec, Isolation: "lightweight", Status: "ok"}},
		Artifacts: []events.ArtifactUpsertPayload{{ID: "a1", Kind: "k", Title: title, Metadata: map[string]any{"x": sec}}},
	})
	if err != nil {
		t.Fatalf("Snapshot ptr: %v", err)
	}
	_, err = b.Publish(ctx, events.EventStepUpdate, &events.StepUpdatePayload{
		StepID:            "s1",
		ArgsSummary:       sec,
		SessionMetaUpdate: &events.SessionMetaUpdate{Title: &title, Intent: &intent, Taxonomy: []string{sec}},
		ArtifactsUpdate: &events.ArtifactsUpdate{
			Added:   []events.ArtifactUpsertPayload{{ID: "a1", Kind: "k", Title: title}},
			Updated: []events.ArtifactUpsertPayload{{ID: "a1", Kind: "k", Title: "updated"}},
			Removed: []string{"a2"},
		},
	})
	if err != nil {
		t.Fatalf("StepUpdate ptr: %v", err)
	}
	_, err = b.Publish(ctx, events.EventSubagentUpdate, &events.SubagentUpdatePayload{SubagentID: "sub-1", Name: sec, Isolation: "lightweight", Status: "running"})
	if err != nil {
		t.Fatalf("SubagentUpdate ptr: %v", err)
	}
	_, err = b.Publish(ctx, events.EventTaskSync, &events.TaskSyncPayload{Tasks: []events.TaskItem{{ID: "t1", Title: sec, Status: "open"}}})
	if err != nil {
		t.Fatalf("TaskSync ptr: %v", err)
	}
	_, err = b.Publish(ctx, events.EventArtifactUpsert, &events.ArtifactUpsertPayload{ID: "art-1", Kind: "k", Title: sec})
	if err != nil {
		t.Fatalf("ArtifactUpsert ptr: %v", err)
	}
	_, err = b.Publish(ctx, events.EventUsageUpdate, &events.UsageUpdatePayload{
		ContextBreakdown: events.ContextBreakdown{ActiveTurnTokens: 10},
		Used:             10,
		Limit:            100,
	})
	if err != nil {
		t.Fatalf("UsageUpdate ptr: %v", err)
	}
	_, err = b.Publish(ctx, events.EventCompactionNotice, &events.CompactionNoticePayload{Phase: events.CompactionPhaseFailed, Focus: sec, Error: sec})
	if err != nil {
		t.Fatalf("CompactionNotice ptr: %v", err)
	}
	_, err = b.Publish(ctx, events.EventNotice, &events.NoticePayload{Level: "info", Message: sec, Details: map[string]any{"k": sec, "list": []any{sec}}})
	if err != nil {
		t.Fatalf("Notice ptr: %v", err)
	}
	_, err = b.Publish(ctx, events.EventAskUserRequest, &events.AskUserRequestPayload{
		RequestID: "r1",
		Title:     sec,
		Questions: []events.AskUserQuestion{{ID: "q1", Prompt: sec, Options: []events.AskUserOption{{ID: "o1", Label: sec, Description: sec}}}},
	})
	if err != nil {
		t.Fatalf("AskUserRequest ptr: %v", err)
	}
	_, err = b.Publish(ctx, events.EventApprovalRequest, &events.ApprovalRequestPayload{
		RequestID:    "r2",
		Reason:       sec,
		TaintSources: []string{sec},
		Items:        []events.ApprovalItem{{ID: "i1", Resource: sec, Action: "rm", Scope: sec, Summary: sec}},
	})
	if err != nil {
		t.Fatalf("ApprovalRequest ptr: %v", err)
	}
	_, err = b.Publish(ctx, events.EventSteerEvent, &events.SteerEventPayload{Phase: events.SteerPhaseQueued, Summary: sec})
	if err != nil {
		t.Fatalf("SteerEvent ptr: %v", err)
	}

	// Custom typed struct with slice, map, and pointer fields (exercises reflect redaction).
	type customAudit struct {
		Label  string
		Ptr    *string
		Items  []string
		Meta   map[string]string
		Now    time.Time
		Binary []byte
	}
	ptrStr := sec
	customFs, err := b.Publish(ctx, "custom.audit.struct", customAudit{
		Label:  sec,
		Ptr:    &ptrStr,
		Items:  []string{"ok", sec},
		Meta:   map[string]string{"s": sec},
		Now:    time.Now().UTC(),
		Binary: []byte(sec),
	})
	if err != nil || len(customFs) != 1 {
		t.Fatalf("custom struct publish: %v", err)
	}
	if strings.Contains(string(customFs[0].RawJSON), sec) {
		t.Fatalf("custom struct leaked secret: %s", customFs[0].RawJSON)
	}

	// ToolOutputDelta with existing ArtifactRef.
	_, err = b.Publish(ctx, events.EventToolOutputDelta, &events.ToolOutputDeltaPayload{
		ToolCallID:  "tc-ref",
		ArtifactRef: &events.ArtifactRef{URL: "https://example.com/a", SHA256: strings.Repeat("a", 64), SizeBytes: 10, MimeType: "text/plain"},
	})
	if err != nil {
		t.Fatalf("tool output ArtifactRef: %v", err)
	}

	// FlushRedactors explicitly after buffered deltas.
	_, _ = b.Publish(ctx, events.EventThinkDelta, &events.ThinkDeltaPayload{Delta: "buffered-think"})
	_, _ = b.Publish(ctx, events.EventContentDelta, &events.ContentDeltaPayload{Delta: "buffered-content"})
	_, _ = b.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{ToolCallID: "tc-unclosed", Stream: "stderr", Chunk: "buffered-err"})
	flushed, err := b.FlushRedactors(ctx)
	if err != nil || len(flushed) != 3 {
		t.Fatalf("FlushRedactors: len=%d err=%v", len(flushed), err)
	}

	// Validation error branches.
	if _, err := b.Publish(ctx, events.EventCompactionNotice, events.CompactionNoticePayload{Phase: "bad"}); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("expected invalid compaction phase error, got %v", err)
	}
	if _, err := b.Publish(ctx, events.EventSteerEvent, events.SteerEventPayload{Phase: "bad"}); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("expected invalid steer phase error, got %v", err)
	}
	if _, err := b.Publish(ctx, events.EventSnapshot, events.SnapshotPayload{Reason: "bad"}); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("expected invalid snapshot reason error, got %v", err)
	}
	if _, err := b.Publish(ctx, events.EventThinkDelta, "wrong-type"); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("expected invalid think delta type error, got %v", err)
	}
	if _, err := b.Publish(ctx, events.EventContentDelta, "wrong-type"); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("expected invalid content delta type error, got %v", err)
	}
	if _, err := b.Publish(ctx, events.EventToolOutputDelta, "wrong-type"); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("expected invalid tool delta type error, got %v", err)
	}
	if _, err := b.PublishBinaryToolOutput(ctx, "tc", "stdout", "bin", "application/octet-stream", []byte("x")); !errors.Is(err, stream.ErrSpillerNotConfigured) {
		t.Fatalf("expected ErrSpillerNotConfigured, got %v", err)
	}
	if _, err := b.Publish(ctx, "custom.host.huge", map[string]any{"x": strings.Repeat("a", 70*1024)}); !errors.Is(err, events.ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge without spiller, got %v", err)
	}

	// PublishPreEncodedFrame auto-fills missing Seq/RawSSE/TraceID.
	rawFrame, err := b.PublishPreEncodedFrame(&events.EncodedFrame{
		Type:    events.EventNotice,
		RawJSON: []byte(`{"level":"info","message":"pre"}`),
	})
	if err != nil || rawFrame.Seq == 0 || len(rawFrame.RawSSE) == 0 || rawFrame.TraceID == "" {
		t.Fatalf("PublishPreEncodedFrame auto-fill failed: frame=%+v err=%v", rawFrame, err)
	}
	if _, err := b.PublishPreEncodedFrame(nil); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload for nil frame, got %v", err)
	}
	if _, err := b.PublishPreEncodedFrame(&events.EncodedFrame{Type: events.EventNotice}); !errors.Is(err, events.ErrEmptyRawJSON) {
		t.Fatalf("expected ErrEmptyRawJSON, got %v", err)
	}

	// Snapshot includes SnapshotProvider customization and tracked entities.
	snap := b.Snapshot("invalid-falls-back")
	if snap.Reason != events.SnapshotReasonInitial || len(snap.Artifacts) == 0 || len(snap.Subagents) == 0 || len(snap.Tasks) == 0 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// Subscribe alias & Close idempotency & post-close error checks.
	sub, err := b.Subscribe(0)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	<-sub.Done()
	if !errors.Is(sub.Err(), stream.ErrBrokerClosed) {
		t.Fatalf("sub.Err() = %v, want ErrBrokerClosed", sub.Err())
	}
	if _, err := b.Publish(ctx, events.EventNotice, events.NoticePayload{Level: "info", Message: "after close"}); !errors.Is(err, stream.ErrBrokerClosed) {
		t.Fatalf("Publish after close = %v, want ErrBrokerClosed", err)
	}
	if _, err := b.SubscribeWithSnapshot(0); !errors.Is(err, stream.ErrBrokerClosed) {
		t.Fatalf("Subscribe after close = %v, want ErrBrokerClosed", err)
	}
	if _, err := b.PublishPreEncodedFrame(rawFrame); !errors.Is(err, stream.ErrBrokerClosed) {
		t.Fatalf("PublishPreEncodedFrame after close = %v, want ErrBrokerClosed", err)
	}
	if _, err := b.FlushRedactors(ctx); !errors.Is(err, stream.ErrBrokerClosed) {
		t.Fatalf("FlushRedactors after close = %v, want ErrBrokerClosed", err)
	}
}

func TestStreamDeepCoverageBranches(t *testing.T) {
	ctx := context.Background()
	traceCtx := telemetry.ContextWithTrace(ctx, telemetry.TraceContext{
		TraceID: "abcdef0123456789abcdef0123456789",
		SpanID:  "0123456789abcdef",
		Flags:   0x01,
	})

	// 1. ArtifactSpillerFunc returning minimal ArtifactRef exercises normalizeArtifactRef & computeSHA256Hex.
	spillerFunc := stream.ArtifactSpillerFunc(func(_ context.Context, name, mimeType string, data []byte) (events.ArtifactRef, error) {
		return events.ArtifactRef{URL: "https://cdn.example.com/" + name}, nil
	})
	memSpiller := stream.NewMemoryArtifactSpiller("")
	if _, ok := memSpiller.Get("missing"); ok {
		t.Fatalf("expected missing blob to return false")
	}
	canceledCtx, cancelFn := context.WithCancel(ctx)
	cancelFn()
	if _, err := memSpiller.Spill(canceledCtx, "x", "", []byte("abc")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from MemoryArtifactSpiller, got %v", err)
	}
	if _, err := memSpiller.Spill(ctx, "", "", []byte("abc")); err != nil {
		t.Fatalf("MemoryArtifactSpiller default mime/name: %v", err)
	}

	// 2. Oversized escaping chunk shrink for think.delta, content.delta, tool.output.delta,
	// plus binary Chunk > maxFrameBytes, plus ArtifactUpsert spill, plus ToolBinaryPayload pointer.
	b := stream.NewBroker(stream.Config{
		SessionID:      "sess-deep",
		RunID:          "run-deep",
		MaxFrameBytes:  512,
		TextChunkBytes: 400, // Quotes expand 2x in JSON forcing dynamic cut-shrink!
		Spiller:        spillerFunc,
		RedactorWindow: 32,
	})
	defer b.Close()

	// Publish with W3C TraceContext.
	quotedBig := strings.Repeat(`"\"`, 260) // >512 bytes when JSON-escaped
	thinkFs, err := b.Publish(traceCtx, events.EventThinkDelta, events.ThinkDeltaPayload{Delta: quotedBig + "\n" + quotedBig})
	if err != nil {
		t.Fatalf("large think.delta: %v", err)
	}
	flushedThink, _ := b.FlushRedactors(traceCtx)
	for _, f := range append(thinkFs, flushedThink...) {
		if len(f.RawJSON) > 512 {
			t.Fatalf("think frame exceeded 512: %d", len(f.RawJSON))
		}
		if f.TraceID != "abcdef0123456789abcdef0123456789" {
			t.Fatalf("expected W3C traceID from ctx, got %q", f.TraceID)
		}
	}

	contentFs, err := b.Publish(traceCtx, events.EventContentDelta, events.ContentDeltaPayload{Delta: quotedBig + "\n" + quotedBig})
	if err != nil {
		t.Fatalf("large content.delta: %v", err)
	}
	flushedContent, _ := b.FlushRedactors(traceCtx)
	for _, f := range append(contentFs, flushedContent...) {
		if len(f.RawJSON) > 512 {
			t.Fatalf("content frame exceeded 512: %d", len(f.RawJSON))
		}
	}

	// Empty deltas with redaction disabled + empty tool output EOF.
	bNoRed := stream.NewBroker(stream.Config{
		MaxFrameBytes:    512,
		TextChunkBytes:   400,
		DisableRedaction: true,
		Spiller:          spillerFunc,
	})
	defer bNoRed.Close()
	if fs, err := bNoRed.Publish(ctx, events.EventThinkDelta, events.ThinkDeltaPayload{Delta: ""}); err != nil || len(fs) != 1 {
		t.Fatalf("empty think delta: len=%d err=%v", len(fs), err)
	}
	if fs, err := bNoRed.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: ""}); err != nil || len(fs) != 1 {
		t.Fatalf("empty content delta: len=%d err=%v", len(fs), err)
	}
	if fs, err := bNoRed.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{ToolCallID: "tc-empty", Chunk: "", EOF: false}); err != nil || len(fs) != 1 {
		t.Fatalf("empty tool delta non-eof: len=%d err=%v", len(fs), err)
	}
	if fs, err := bNoRed.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{ToolCallID: "tc-empty", Chunk: "", EOF: true}); err != nil || len(fs) != 1 {
		t.Fatalf("empty tool delta eof: len=%d err=%v", len(fs), err)
	}
	if fs, err := bNoRed.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{ToolCallID: "tc-quote", Chunk: quotedBig, EOF: true}); err != nil || len(fs) < 2 {
		t.Fatalf("escaped tool chunk split: len=%d err=%v", len(fs), err)
	}

	// Binary non-UTF-8 string > maxFrameBytes in ToolOutputDeltaPayload spills via ArtifactSpiller.
	binStr := string(append([]byte{0x00, 0xff, 0xfe}, bytesRepeat('x', 600)...))
	binFs, err := bNoRed.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{
		ToolCallID: "tc-rawbin",
		Chunk:      binStr,
	})
	if err != nil || len(binFs) != 1 || !strings.Contains(string(binFs[0].RawJSON), `"artifact_ref"`) {
		t.Fatalf("binary string spill failed: fs=%v err=%v", binFs, err)
	}

	// ToolBinaryPayload pointer with EOF=false and empty Name/MimeType/Stream.
	binPtrFs, err := bNoRed.Publish(ctx, events.EventToolOutputDelta, &stream.ToolBinaryPayload{
		ToolCallID: "tc-binptr",
		Data:       []byte("hello-bin"),
		EOF:        false,
	})
	if err != nil || len(binPtrFs) != 1 {
		t.Fatalf("ToolBinaryPayload ptr: err=%v", err)
	}
	if _, err := bNoRed.Publish(ctx, events.EventToolOutputDelta, (*stream.ToolBinaryPayload)(nil)); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("nil ToolBinaryPayload: err=%v", err)
	}
	if _, err := bNoRed.Publish(ctx, events.EventToolOutputDelta, (*events.ToolOutputDeltaPayload)(nil)); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("nil ToolOutputDeltaPayload: err=%v", err)
	}
	if _, err := bNoRed.Publish(ctx, events.EventThinkDelta, (*events.ThinkDeltaPayload)(nil)); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("nil ThinkDeltaPayload: err=%v", err)
	}
	if _, err := bNoRed.Publish(ctx, events.EventContentDelta, (*events.ContentDeltaPayload)(nil)); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("nil ContentDeltaPayload: err=%v", err)
	}

	// Oversized ArtifactUpsertPayload spills into compact ArtifactUpsertPayload with ref metadata.
	artFs, err := bNoRed.Publish(ctx, events.EventArtifactUpsert, events.ArtifactUpsertPayload{
		ID:       "art-big",
		Kind:     "blob",
		Title:    "Huge",
		Metadata: map[string]any{"data": strings.Repeat("M", 800)},
	})
	if err != nil || len(artFs) != 1 || len(artFs[0].RawJSON) > 512 {
		t.Fatalf("oversized ArtifactUpsert spill: err=%v", err)
	}

	// 3. marshalJSONPooled branches: nil payload, valid/empty/invalid json.RawMessage, unmarshalable func, multiline SSE.
	if fs, err := b.Publish(ctx, "custom.host.nil_payload", nil); err != nil || string(fs[0].RawJSON) != "{}" {
		t.Fatalf("nil payload: err=%v", err)
	}
	if fs, err := b.Publish(ctx, "custom.host.raw_empty", json.RawMessage(nil)); err != nil || string(fs[0].RawJSON) != "{}" {
		t.Fatalf("empty RawMessage: err=%v", err)
	}
	if _, err := b.Publish(ctx, "custom.host.raw_valid", json.RawMessage(`{"k":"`+synthOpenAIKey()+`"}`)); err != nil {
		t.Fatalf("valid RawMessage: %v", err)
	}
	if _, err := b.Publish(ctx, "custom.host.raw_bad", json.RawMessage(`{bad`)); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("invalid RawMessage: err=%v", err)
	}
	if _, err := b.Publish(ctx, "custom.host.unmarshalable", func() {}); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("unmarshalable func: err=%v", err)
	}
	if _, err := b.Publish(ctx, "custom.host.str_val", "secret "+synthOpenAIKey()); err != nil {
		t.Fatalf("raw string payload: %v", err)
	}
	if _, err := b.Publish(ctx, "custom.host.bytes_val", []byte("secret "+synthOpenAIKey())); err != nil {
		t.Fatalf("raw bytes payload: %v", err)
	}
	if _, err := b.Publish(ctx, "custom.host.str_slice", []string{"a", synthOpenAIKey()}); err != nil {
		t.Fatalf("string slice payload: %v", err)
	}
	if _, err := b.Publish(ctx, "custom.host.any_slice", []any{"a", synthOpenAIKey()}); err != nil {
		t.Fatalf("any slice payload: %v", err)
	}
	if _, err := b.Publish(canceledCtx, events.EventNotice, events.NoticePayload{Level: "info", Message: "x"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx publish: %v", err)
	}

	// Multiline RawJSON in PublishPreEncodedFrame exercises multiline SSE builder.
	mlFrame, err := b.PublishPreEncodedFrame(&events.EncodedFrame{
		Type:    events.EventNotice,
		RawJSON: []byte("{\r\n\"level\":\"info\",\n\"message\":\"multiline\"\n}"),
	})
	if err != nil || !strings.Contains(string(mlFrame.RawSSE), "data: \"message\":\"multiline\"\n") {
		t.Fatalf("multiline SSE framing failed: err=%v sse=%q", err, mlFrame.RawSSE)
	}
	if _, err := b.PublishPreEncodedFrame(&events.EncodedFrame{Type: "bad.type", RawJSON: []byte("{}")}); !errors.Is(err, events.ErrInvalidEventType) {
		t.Fatalf("pre-encoded invalid type: %v", err)
	}
	if _, err := b.PublishPreEncodedFrame(&events.EncodedFrame{Type: events.EventNotice, RawJSON: bytesRepeat('a', 600)}); !errors.Is(err, events.ErrFrameTooLarge) {
		t.Fatalf("pre-encoded too large: %v", err)
	}

	// 4. Nil pointer payloads for control events + map fallback for control events.
	for _, tc := range []struct {
		typ events.EventType
		nil any
	}{
		{events.EventSnapshot, (*events.SnapshotPayload)(nil)},
		{events.EventRunStart, (*events.RunStartPayload)(nil)},
		{events.EventStepUpdate, (*events.StepUpdatePayload)(nil)},
		{events.EventSubagentUpdate, (*events.SubagentUpdatePayload)(nil)},
		{events.EventTaskSync, (*events.TaskSyncPayload)(nil)},
		{events.EventArtifactUpsert, (*events.ArtifactUpsertPayload)(nil)},
		{events.EventUsageUpdate, (*events.UsageUpdatePayload)(nil)},
		{events.EventCompactionNotice, (*events.CompactionNoticePayload)(nil)},
		{events.EventNotice, (*events.NoticePayload)(nil)},
		{events.EventAskUserRequest, (*events.AskUserRequestPayload)(nil)},
		{events.EventApprovalRequest, (*events.ApprovalRequestPayload)(nil)},
		{events.EventSteerEvent, (*events.SteerEventPayload)(nil)},
		{events.EventRunDone, (*events.RunDonePayload)(nil)},
		{events.EventRunError, (*events.RunErrorPayload)(nil)},
	} {
		if _, err := b.Publish(ctx, tc.typ, tc.nil); !errors.Is(err, events.ErrInvalidPayload) {
			t.Fatalf("Publish(%s, nilPtr) = %v, want ErrInvalidPayload", tc.typ, err)
		}
		if _, err := b.Publish(ctx, tc.typ, map[string]any{"fallback": "ok"}); err != nil {
			t.Fatalf("Publish(%s, map) = %v", tc.typ, err)
		}
	}
	// RunDone with valid & invalid Usage.
	if _, err := b.Publish(ctx, events.EventRunDone, events.RunDonePayload{
		StopReason: "end_turn",
		Usage:      &events.UsageUpdatePayload{Used: 99, Limit: 100}, // sum 0 != 99
	}); !errors.Is(err, events.ErrInvalidPayload) {
		t.Fatalf("RunDone bad usage: %v", err)
	}
	if _, err := b.Publish(ctx, events.EventRunDone, events.RunDonePayload{
		StopReason: "end_turn",
		Usage: &events.UsageUpdatePayload{
			ContextBreakdown: events.ContextBreakdown{ActiveTurnTokens: 50},
			Used:             50,
			Limit:            100,
		},
	}); err != nil {
		t.Fatalf("RunDone good usage: %v", err)
	}

	// 5. RecomputeArtifacts without recomputer & with error & with nil result.
	if res, shared, err := b.RecomputeArtifacts(ctx, "k", &events.ArtifactsUpdate{}); err != nil || shared || res == nil {
		t.Fatalf("RecomputeArtifacts nil recomputer: res=%v shared=%v err=%v", res, shared, err)
	}
	errRecompBroker := stream.NewBroker(stream.Config{
		ArtifactRecomputer: func(_ context.Context, _ string, _ *events.ArtifactsUpdate) (*events.ArtifactsUpdate, error) {
			return nil, errors.New("recompute boom")
		},
	})
	defer errRecompBroker.Close()
	if _, _, err := errRecompBroker.RecomputeArtifacts(ctx, "k", &events.ArtifactsUpdate{}); err == nil {
		t.Fatalf("expected recompute error")
	}
	nilRecompBroker := stream.NewBroker(stream.Config{
		ArtifactRecomputer: func(_ context.Context, _ string, _ *events.ArtifactsUpdate) (*events.ArtifactsUpdate, error) {
			return nil, nil
		},
	})
	defer nilRecompBroker.Close()
	if res, _, err := nilRecompBroker.RecomputeArtifacts(ctx, "k", &events.ArtifactsUpdate{}); err != nil || res != nil {
		t.Fatalf("expected nil recompute result, got %v %v", res, err)
	}

	// 6. Subscriber evictPendingDeltasLocked & popPendingLocked compaction (> 64 pending frames).
	evictBroker := stream.NewBroker(stream.Config{
		SubscriberBufSize: 2,
		ControlMaxBacklog: 100,
		DeltaMaxBacklog:   60,
		DisableRedaction:  true,
	})
	defer evictBroker.Close()
	evictSub, err := evictBroker.SubscribeWithSnapshot(0)
	if err != nil {
		t.Fatalf("evict subscribe: %v", err)
	}
	defer evictSub.Cancel()
	// Fill liveCh (2) + push alternating deltas & controls until pendingLen >= ControlMaxBacklog (100) with pendingDelta > 0!
	for i := 0; i < 65; i++ {
		_, _ = evictBroker.Publish(ctx, events.EventNotice, events.NoticePayload{Level: "info", Message: "c"})
		if i%2 == 0 {
			_, _ = evictBroker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: "d"})
		} else {
			_, _ = evictBroker.Publish(ctx, events.EventThinkDelta, events.ThinkDeltaPayload{Delta: "t"})
		}
	}
	// Drain all pending frames to exercise popPendingLocked slice compaction (pendingHead >= 64).
	evictBroker.Publish(ctx, events.EventRunDone, events.RunDonePayload{StopReason: "end_turn"})
	ctrlSeen := 0
	for {
		f := <-evictSub.LiveChan
		if events.IsGuaranteedDelivery(f.Type) {
			ctrlSeen++
		}
		if f.Type == events.EventRunDone {
			break
		}
	}
	if ctrlSeen < 66 {
		t.Fatalf("expected >= 66 control events preserved after delta eviction, got %d", ctrlSeen)
	}
	if evictBroker.Stats().FramesDroppedTotal == 0 {
		t.Fatalf("expected pending deltas to be evicted under control pressure")
	}

	// 7. Nil Subscription helper safety.
	var nilSub *stream.Subscription
	if nilSub.Err() != nil {
		t.Fatalf("nilSub.Err() != nil")
	}
	select {
	case <-nilSub.Done():
	default:
		t.Fatalf("nilSub.Done() should be closed")
	}
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
