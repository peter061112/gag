package events

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCanonicalEventTypeClassification(t *testing.T) {
	controls := ControlEventTypes()
	if len(controls) != 14 {
		t.Fatalf("expected 14 control events, got %d", len(controls))
	}
	deltas := DeltaEventTypes()
	if len(deltas) != 3 {
		t.Fatalf("expected 3 delta events, got %d", len(deltas))
	}
	all := CanonicalEventTypes()
	if len(all) != 17 {
		t.Fatalf("expected 17 canonical events, got %d", len(all))
	}

	seen := make(map[EventType]bool, len(all))
	for _, et := range controls {
		if !IsControl(et) || !IsCanonical(et) || IsDelta(et) || IsCustom(et) || !IsGuaranteedDelivery(et) {
			t.Fatalf("unexpected classification for control event %q", et)
		}
		if err := ValidateEventType(et); err != nil {
			t.Fatalf("ValidateEventType(%q) failed: %v", et, err)
		}
		seen[et] = true
	}
	for _, et := range deltas {
		if !IsDelta(et) || !IsCanonical(et) || IsControl(et) || IsCustom(et) || IsGuaranteedDelivery(et) {
			t.Fatalf("unexpected classification for delta event %q", et)
		}
		if err := ValidateEventType(et); err != nil {
			t.Fatalf("ValidateEventType(%q) failed: %v", et, err)
		}
		seen[et] = true
	}
	if len(seen) != 17 {
		t.Fatalf("expected 17 distinct canonical event types, got %d", len(seen))
	}

	// Ensure defensive copies do not mutate package-level arrays.
	controls[0] = "mutated"
	if ControlEventTypes()[0] != EventSnapshot {
		t.Fatalf("ControlEventTypes did not return defensive copy")
	}
	deltas[0] = "mutated"
	if DeltaEventTypes()[0] != EventThinkDelta {
		t.Fatalf("DeltaEventTypes did not return defensive copy")
	}
}

func TestCustomEventTypeValidation(t *testing.T) {
	valid := []EventType{
		"custom.host.audit_mark",
		"custom.a.b",
		"custom.policy-1_2.rule.eval_v2",
		EventType("custom." + strings.Repeat("a", 32) + "." + strings.Repeat("b", 64)),
	}
	for _, et := range valid {
		if !IsCustom(et) {
			t.Fatalf("expected IsCustom(%q) == true", et)
		}
		if IsCanonical(et) || IsControl(et) || IsDelta(et) {
			t.Fatalf("custom event %q must not be classified as canonical", et)
		}
		if !IsGuaranteedDelivery(et) {
			t.Fatalf("custom event %q must enjoy guaranteed delivery", et)
		}
		if err := ValidateEventType(et); err != nil {
			t.Fatalf("ValidateEventType(%q) failed: %v", et, err)
		}
	}

	invalid := []EventType{
		"",
		"run.unknown",
		"custom.",
		"custom.ns",
		"custom..name",
		"custom.1bad.name",
		"custom.Upper.name",
		"custom.ns.Upper",
		"custom.ns.1bad",
		"custom.ns.bad space",
		EventType("custom." + strings.Repeat("a", 33) + ".ok"),
		EventType("custom.ok." + strings.Repeat("b", 65)),
		"run.start.extra",
		"step_update",
	}
	for _, et := range invalid {
		if IsCustom(et) || IsCanonical(et) {
			t.Fatalf("expected invalid type %q to fail classification", et)
		}
		err := ValidateEventType(et)
		if !errors.Is(err, ErrInvalidEventType) {
			t.Fatalf("ValidateEventType(%q) = %v, want ErrInvalidEventType", et, err)
		}
	}
}

func TestCanonicalEnums(t *testing.T) {
	for _, r := range []SnapshotReason{SnapshotReasonInitial, SnapshotReasonRingOverflow, SnapshotReasonBridgeResync} {
		if !r.Valid() {
			t.Fatalf("expected SnapshotReason %q to be valid", r)
		}
	}
	if SnapshotReason("bogus").Valid() {
		t.Fatalf("expected bogus SnapshotReason to be invalid")
	}

	for _, p := range []CompactionPhase{CompactionPhaseStart, CompactionPhaseDone, CompactionPhaseFailed} {
		if !p.Valid() {
			t.Fatalf("expected CompactionPhase %q to be valid", p)
		}
	}
	if CompactionPhase("running").Valid() {
		t.Fatalf("expected invalid CompactionPhase")
	}

	for _, p := range []SteerPhase{SteerPhaseAck, SteerPhaseInjected, SteerPhaseQueued} {
		if !p.Valid() {
			t.Fatalf("expected SteerPhase %q to be valid", p)
		}
	}
	if SteerPhase("dropped").Valid() {
		t.Fatalf("expected invalid SteerPhase")
	}
}

func TestContextBreakdownAndUsageValidation(t *testing.T) {
	bd := ContextBreakdown{
		SystemPromptTokens: 1200,
		ToolsSchemaTokens:  800,
		HistoryTokens:      4000,
		ToolOutputsTokens:  1500,
		ActiveTurnTokens:   500,
	}
	if bd.Total() != 8000 {
		t.Fatalf("Total() = %d, want 8000", bd.Total())
	}
	if err := bd.Validate(8000); err != nil {
		t.Fatalf("Validate(8000) failed: %v", err)
	}
	if err := bd.Validate(7999); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected sum mismatch error, got %v", err)
	}
	if err := bd.Validate(-1); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected negative used error, got %v", err)
	}

	badBD := bd
	badBD.ToolOutputsTokens = -5
	if err := badBD.Validate(bd.Total() - 5); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected negative segment error, got %v", err)
	}

	if got := ComputeHeadroom(10000, 8000); got != 2000 {
		t.Fatalf("ComputeHeadroom(10000, 8000) = %d, want 2000", got)
	}
	if got := ComputeHeadroom(8000, 9000); got != 0 {
		t.Fatalf("ComputeHeadroom(8000, 9000) = %d, want 0", got)
	}

	usage := UsageUpdatePayload{
		ContextBreakdown: bd,
		Used:             8000,
		Limit:            384000,
		HeadroomTokens:   ComputeHeadroom(384000, 8000),
		CacheReadTokens:  6000,
		CacheWriteTokens: 500,
		CacheHitRatio:    0.75,
		CacheKnown:       true,
		CostUSD:          0.042,
		CostKnown:        true,
		Estimated:        false,
	}
	if err := usage.Validate(); err != nil {
		t.Fatalf("usage.Validate() failed: %v", err)
	}

	negLimit := usage
	negLimit.Limit = -1
	if err := negLimit.Validate(); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected negative limit error, got %v", err)
	}

	negHeadroom := usage
	negHeadroom.HeadroomTokens = -1
	if err := negHeadroom.Validate(); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected negative headroom error, got %v", err)
	}

	negCache := usage
	negCache.CacheReadTokens = -1
	if err := negCache.Validate(); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected negative cache error, got %v", err)
	}

	badSumUsage := usage
	badSumUsage.Used = 8001
	if err := badSumUsage.Validate(); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected breakdown mismatch error, got %v", err)
	}
}

func TestSourceURLFiltering(t *testing.T) {
	if FilterSafeSources(nil) != nil {
		t.Fatalf("expected nil for empty sources")
	}

	in := []SourceRef{
		{Title: "ok-https", URL: "https://example.org/docs?a=1"},
		{Title: "ok-http", URL: "http://example.com/page"},
		{Title: "xss-js", URL: "javascript:alert(1)"},
		{Title: "xss-data", URL: "data:text/html,<script>alert(1)</script>"},
		{Title: "local-file", URL: "file:///etc/passwd"},
		{Title: "empty", URL: "   "},
		{Title: "no-host", URL: "https:///missing-host"},
		{Title: "bad-url", URL: "://bad"},
	}
	got := FilterSafeSources(in)
	if len(got) != 2 {
		t.Fatalf("expected 2 safe sources, got %d: %+v", len(got), got)
	}
	if got[0].Title != "ok-https" || got[1].Title != "ok-http" {
		t.Fatalf("unexpected filtered sources: %+v", got)
	}
}

func TestEncodeFrameAndAssembleFrameFromRawJSON(t *testing.T) {
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	payload := RunStartPayload{
		SessionID:    "sess-1",
		Title:        "Test Run",
		WorkspaceDir: "/workspace/demo",
		RunID:        "run-1",
		Model:        "model-alpha",
		Effort:       "high",
		StartedAt:    now,
	}

	frame, err := EncodeFrame(42, EventRunStart, "run-1", "0123456789abcdef0123456789abcdef", payload)
	if err != nil {
		t.Fatalf("EncodeFrame failed: %v", err)
	}
	if frame.Seq != 42 || frame.Type != EventRunStart || frame.RunID != "run-1" {
		t.Fatalf("unexpected frame metadata: %+v", frame)
	}
	expectedSSE := "id: 42\nevent: run.start\ndata: " + string(frame.RawJSON) + "\n\n"
	if string(frame.RawSSE) != expectedSSE {
		t.Fatalf("RawSSE mismatch:\ngot:  %q\nwant: %q", string(frame.RawSSE), expectedSSE)
	}
	if frame.ByteSize() != len(frame.RawJSON)+len(frame.RawSSE) {
		t.Fatalf("ByteSize() = %d, want %d", frame.ByteSize(), len(frame.RawJSON)+len(frame.RawSSE))
	}
	var nilFrame *EncodedFrame
	if nilFrame.ByteSize() != 0 {
		t.Fatalf("nil frame ByteSize() = %d, want 0", nilFrame.ByteSize())
	}

	// Verify round-trip JSON of payload.
	var decoded RunStartPayload
	if err := json.Unmarshal(frame.RawJSON, &decoded); err != nil {
		t.Fatalf("unmarshal RawJSON failed: %v", err)
	}
	if decoded.SessionID != "sess-1" || decoded.WorkspaceDir != "/workspace/demo" {
		t.Fatalf("unexpected decoded payload: %+v", decoded)
	}

	// Nil payload produces "{}".
	emptyFrame, err := EncodeFrame(1, EventNotice, "run-1", "", nil)
	if err != nil {
		t.Fatalf("EncodeFrame(nil) failed: %v", err)
	}
	if string(emptyFrame.RawJSON) != "{}" {
		t.Fatalf("EncodeFrame(nil) RawJSON = %q, want {}", string(emptyFrame.RawJSON))
	}

	// Zero-unmarshal AssembleFrameFromRawJSON must clone input bytes and produce identical SSE.
	buf := append([]byte(nil), frame.RawJSON...)
	assembled, err := AssembleFrameFromRawJSON(42, EventRunStart, "run-1", frame.TraceID, buf)
	if err != nil {
		t.Fatalf("AssembleFrameFromRawJSON failed: %v", err)
	}
	// Mutate caller buffer to ensure immutability.
	buf[0] = 'X'
	if !bytes.Equal(assembled.RawJSON, frame.RawJSON) {
		t.Fatalf("AssembleFrameFromRawJSON did not isolate caller buffer")
	}
	if !bytes.Equal(assembled.RawSSE, frame.RawSSE) {
		t.Fatalf("AssembleFrameFromRawJSON RawSSE mismatch")
	}

	// Multi-line raw JSON passed to AssembleFrameFromRawJSON formats valid multi-line SSE.
	multiline := []byte("{\r\n  \"a\": 1\n}")
	mlFrame, err := AssembleFrameFromRawJSON(7, "custom.host.multi", "run-1", "", multiline)
	if err != nil {
		t.Fatalf("multiline AssembleFrameFromRawJSON failed: %v", err)
	}
	wantML := "id: 7\nevent: custom.host.multi\ndata: {\ndata:   \"a\": 1\ndata: }\n\n"
	if string(mlFrame.RawSSE) != wantML {
		t.Fatalf("multiline SSE mismatch:\ngot:  %q\nwant: %q", string(mlFrame.RawSSE), wantML)
	}
}

func TestEncodeAndAssembleErrorCases(t *testing.T) {
	if _, err := EncodeFrame(1, EventType("bad.type"), "r", "", map[string]string{}); !errors.Is(err, ErrInvalidEventType) {
		t.Fatalf("expected ErrInvalidEventType, got %v", err)
	}
	if _, err := EncodeFrame(1, EventContentDelta, "r", "", make(chan int)); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload for unmarshalable payload, got %v", err)
	}

	oversized := ContentDeltaPayload{Delta: strings.Repeat("a", MaxFrameBytes)}
	if _, err := EncodeFrame(1, EventContentDelta, "r", "", oversized); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}

	if _, err := AssembleFrameFromRawJSON(1, EventType("bad"), "r", "", []byte(`{}`)); !errors.Is(err, ErrInvalidEventType) {
		t.Fatalf("expected ErrInvalidEventType, got %v", err)
	}
	if _, err := AssembleFrameFromRawJSON(1, EventNotice, "r", "", nil); !errors.Is(err, ErrEmptyRawJSON) {
		t.Fatalf("expected ErrEmptyRawJSON, got %v", err)
	}
	if _, err := AssembleFrameFromRawJSON(1, EventNotice, "r", "", bytes.Repeat([]byte{'x'}, MaxFrameBytes+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
}

func TestAllCanonicalPayloadJSONRoundTrip(t *testing.T) {
	pinned := true
	title := "Updated Title"
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		typ     EventType
		payload any
	}{
		{EventSnapshot, SnapshotPayload{Reason: SnapshotReasonInitial, SessionID: "s1", LastSeq: 10, State: json.RawMessage(`{"ok":true}`)}},
		{EventRunStart, RunStartPayload{SessionID: "s1", Title: "T", WorkspaceDir: "/w", RunID: "r1", Model: "m1"}},
		{EventStepUpdate, StepUpdatePayload{
			StepID:            "st1",
			CapabilityChanged: &CapabilityChange{Activated: []string{"code"}},
			Sources:           []SourceRef{{URL: "https://example.org"}},
			ArtifactsUpdate:   &ArtifactsUpdate{Removed: []string{"a1"}},
			TreeUpdate:        &TreeUpdate{HeadEntryID: "e2"},
			SessionMetaUpdate: &SessionMetaUpdate{Title: &title, Pinned: &pinned},
		}},
		{EventSubagentUpdate, SubagentUpdatePayload{SubagentID: "sub1", Isolation: "lightweight", Status: "running"}},
		{EventTaskSync, TaskSyncPayload{Tasks: []TaskItem{{ID: "t1", Title: "Do work", Status: "in_progress"}}}},
		{EventArtifactUpsert, ArtifactUpsertPayload{ID: "art1", Kind: "patch", SHA256: "abc"}},
		{EventUsageUpdate, UsageUpdatePayload{
			ContextBreakdown: ContextBreakdown{SystemPromptTokens: 100},
			Used:             100,
			Limit:            1000,
			HeadroomTokens:   900,
		}},
		{EventCompactionNotice, CompactionNoticePayload{Phase: CompactionPhaseDone, TokensSaved: 500}},
		{EventNotice, NoticePayload{Level: "warning", Code: "DEGRADED", Message: "memory unavailable"}},
		{EventAskUserRequest, AskUserRequestPayload{RequestID: "q1", Questions: []AskUserQuestion{{ID: "1", Prompt: "pick?", Options: []AskUserOption{{ID: "a", Label: "A", Recommended: true}}}}, ExpiresAt: &now}},
		{EventApprovalRequest, ApprovalRequestPayload{RequestID: "ap1", ToolName: "exec", Items: []ApprovalItem{{ID: "i1", Action: "delete"}}, TTLSeconds: 30, ExpiresAt: &now}},
		{EventSteerEvent, SteerEventPayload{Phase: SteerPhaseInjected, MessageIDs: []string{"m1"}}},
		{EventRunDone, RunDonePayload{RunID: "r1", SessionID: "s1", StopReason: "end_turn"}},
		{EventRunError, RunErrorPayload{Code: "ERR_LEASE_LOST", Message: "lease lost", PartialSaved: true, Resumable: true}},
		{EventThinkDelta, ThinkDeltaPayload{Delta: "thinking..."}},
		{EventContentDelta, ContentDeltaPayload{Delta: "hello"}},
		{EventToolOutputDelta, ToolOutputDeltaPayload{ToolCallID: "tc1", Stream: "stdout", Chunk: "ok", ChunkIndex: 0, EOF: true, ArtifactRef: &ArtifactRef{URL: "https://example.org/a", SHA256: "deadbeef", SizeBytes: 12, MimeType: "text/plain"}}},
	}

	for i, tc := range cases {
		frame, err := EncodeFrame(uint64(i+1), tc.typ, "r1", "0123456789abcdef0123456789abcdef", tc.payload)
		if err != nil {
			t.Fatalf("EncodeFrame(%s) failed: %v", tc.typ, err)
		}
		if !json.Valid(frame.RawJSON) {
			t.Fatalf("RawJSON for %s is invalid JSON", tc.typ)
		}
	}
}
