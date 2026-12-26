package gagtest_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/sdk/gagtest"
	"github.com/peter061112/gag/sdk/httpapi"
)

func collectRunFrames(t *testing.T, rh *gag.RunHandle, resolve func(s gag.RunSnapshot)) []*events.EncodedFrame {
	t.Helper()
	sub, err := rh.Stream(0)
	if err != nil {
		t.Fatalf("rh.Stream(0): %v", err)
	}
	defer sub.Cancel()

	var frames []*events.EncodedFrame
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, f := range sub.MissedFrames {
			frames = append(frames, f)
			if f.Type == events.EventRunDone || f.Type == events.EventRunError {
				return
			}
		}
		for f := range sub.LiveChan {
			frames = append(frames, f)
			if f.Type == events.EventRunDone || f.Type == events.EventRunError {
				return
			}
		}
	}()

	if resolve != nil {
		go func() {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				snap := rh.Snapshot()
				resolve(snap)
				if snap.Status == gag.RunCompleted || snap.Status == gag.RunFailed || snap.Status == gag.RunCancelled {
					return
				}
				time.Sleep(3 * time.Millisecond)
			}
		}()
	}

	_, _ = rh.Wait(context.Background())
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for terminal frame")
	}
	return frames
}

// TC-GAG-SDKEXT-005: All canonical ModeFake keywords + custom registered keyword + EventAsserter positive & negative checks.
func TestGagtestModeFakeKeywordsAndEventAsserter(t *testing.T) {
	ctx := context.Background()
	mf := gagtest.NewModeFake().WithSlowCancelInterval(3 * time.Millisecond)
	mf.RegisterKeyword("my_custom_kw", func(_ context.Context, tc gag.FakeTurnContext) (react.StopReason, error) {
		_ = tc.Emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "custom keyword triggered"})
		return react.StopCompleted, nil
	})

	rt, _ := gagtest.NewRuntime(t, gagtest.WithModeFake(mf))
	sess, err := rt.CreateSession(ctx, gag.SessionSpec{Title: "ModeFake Suite"})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// 1. "tool" keyword
	rh, err := sess.StartRun(ctx, gag.PromptInput{Text: "run tool check"})
	if err != nil {
		t.Fatalf("StartRun tool: %v", err)
	}
	frames := collectRunFrames(t, rh, nil)
	gagtest.AssertEvents(t, frames).
		HasOrder(events.EventRunStart, events.EventStepUpdate, events.EventToolOutputDelta, events.EventRunDone).
		HasType(events.EventContentDelta).
		HasType(events.EventUsageUpdate).
		HasTerminal(events.EventRunDone)

	// 2. "subagent" / "spawn_subagent" keyword
	rh, err = sess.StartRun(ctx, gag.PromptInput{Text: "spawn_subagent now"})
	if err != nil {
		t.Fatalf("StartRun subagent: %v", err)
	}
	frames = collectRunFrames(t, rh, nil)
	var subPayload events.SubagentUpdatePayload
	a := gagtest.AssertEvents(t, frames).
		HasType(events.EventSubagentUpdate).
		HasType(events.EventTaskSync).
		HasType(events.EventArtifactUpsert).
		HasTerminal(events.EventRunDone).
		PayloadAt(events.EventSubagentUpdate, &subPayload)
	if len(a.Frames()) == 0 || subPayload.Name != "research-worker" {
		t.Fatalf("unexpected subagent payload: %+v", subPayload)
	}

	// 3. "approval" keyword (allow & deny)
	for _, dec := range []policy.ApprovalDecisionKind{policy.ApprovalAllowOnce, policy.ApprovalDenyWithFeedback} {
		rh, err = sess.StartRun(ctx, gag.PromptInput{Text: "needs approval"})
		if err != nil {
			t.Fatalf("StartRun approval: %v", err)
		}
		var resolved bool
		frames = collectRunFrames(t, rh, func(s gag.RunSnapshot) {
			if !resolved && s.PendingApproval != nil {
				_ = rh.ResolveApproval(ctx, s.PendingApproval.RequestID, gag.ApprovalDecision{
					Decision: dec,
					Feedback: "checked",
				})
				resolved = true
			}
		})
		gagtest.AssertEvents(t, frames).
			HasOrder(events.EventRunStart, events.EventApprovalRequest, events.EventStepUpdate, events.EventRunDone).
			HasTerminal(events.EventRunDone)
	}

	// 4. "ask_user" keyword
	rh, err = sess.StartRun(ctx, gag.PromptInput{Text: "please ask_user"})
	if err != nil {
		t.Fatalf("StartRun ask_user: %v", err)
	}
	var askResolved bool
	frames = collectRunFrames(t, rh, func(s gag.RunSnapshot) {
		if !askResolved && s.PendingAskUser != nil {
			_ = rh.ResolveAskUser(ctx, s.PendingAskUser.RequestID, gag.AskUserAnswers{
				Answers: map[string][]string{"q1": {"staging"}},
				Text:    "staging",
			})
			askResolved = true
		}
	})
	gagtest.AssertEvents(t, frames).
		HasOrder(events.EventRunStart, events.EventAskUserRequest, events.EventContentDelta, events.EventRunDone).
		HasTerminal(events.EventRunDone)

	// 5. "compact" keyword
	rh, err = sess.StartRun(ctx, gag.PromptInput{Text: "please compact context"})
	if err != nil {
		t.Fatalf("StartRun compact: %v", err)
	}
	frames = collectRunFrames(t, rh, nil)
	gagtest.AssertEvents(t, frames).
		HasOrder(events.EventRunStart, events.EventCompactionNotice, events.EventUsageUpdate, events.EventRunDone).
		HasTerminal(events.EventRunDone)

	// 6. "error" keyword
	rh, err = sess.StartRun(ctx, gag.PromptInput{Text: "inject error"})
	if err != nil {
		t.Fatalf("StartRun error: %v", err)
	}
	frames = collectRunFrames(t, rh, nil)
	gagtest.AssertEvents(t, frames).
		HasOrder(events.EventRunStart, events.EventRunError).
		HasTerminal(events.EventRunError)

	// 7. "slow-cancel" keyword
	rh, err = sess.StartRun(ctx, gag.PromptInput{Text: "slow-cancel"})
	if err != nil {
		t.Fatalf("StartRun slow-cancel: %v", err)
	}
	var cancelled bool
	frames = collectRunFrames(t, rh, func(s gag.RunSnapshot) {
		if !cancelled && s.LastSeq >= 2 {
			rh.Cancel()
			cancelled = true
		}
	})
	gagtest.AssertEvents(t, frames).HasTerminal(events.EventRunError)

	// 8. "custom_event" keyword
	rh, err = sess.StartRun(ctx, gag.PromptInput{Text: "emit custom_event"})
	if err != nil {
		t.Fatalf("StartRun custom_event: %v", err)
	}
	frames = collectRunFrames(t, rh, nil)
	gagtest.AssertEvents(t, frames).
		HasCustomEvent(events.EventType("custom.gagtest.card")).
		HasTerminal(events.EventRunDone)

	// 9. Custom registered keyword & default prompt
	for _, prompt := range []string{"trigger my_custom_kw", "plain hello prompt"} {
		rh, err = sess.StartRun(ctx, gag.PromptInput{Text: prompt})
		if err != nil {
			t.Fatalf("StartRun %q: %v", prompt, err)
		}
		frames = collectRunFrames(t, rh, nil)
		gagtest.AssertEvents(t, frames).HasTerminal(events.EventRunDone)
	}

	// 10. ValidateEventStream negative cases!
	if err := gagtest.ValidateEventStream(nil); err == nil {
		t.Fatalf("expected error on empty stream")
	}
	if err := gagtest.ValidateEventStream([]*events.EncodedFrame{nil}); err == nil {
		t.Fatalf("expected error on nil frame")
	}
	if err := gagtest.ValidateEventStream([]*events.EncodedFrame{{Seq: 1, Type: "not.valid"}}); err == nil {
		t.Fatalf("expected error on unknown event type")
	}
	// Non-monotonic seq
	rsJSON, _ := json.Marshal(events.RunStartPayload{SessionID: "s1", RunID: "r1", Model: "m1"})
	rdJSON, _ := json.Marshal(events.RunDonePayload{StopReason: "completed"})
	if err := gagtest.ValidateEventStream([]*events.EncodedFrame{
		{Seq: 2, RunID: "r1", Type: events.EventRunStart, RawJSON: rsJSON},
		{Seq: 1, RunID: "r1", Type: events.EventRunDone, RawJSON: rdJSON},
	}); err == nil {
		t.Fatalf("expected error on non-monotonic seq")
	}
	// Missing run.start mandatory fields
	if err := gagtest.ValidateEventStream([]*events.EncodedFrame{
		{Seq: 1, RunID: "r1", Type: events.EventRunStart, RawJSON: []byte(`{"session_id":""}`)},
		{Seq: 2, RunID: "r1", Type: events.EventRunDone, RawJSON: rdJSON},
	}); err == nil {
		t.Fatalf("expected error on incomplete run.start")
	}
	// Invalid 5-segment usage.update (breakdown sum != used)
	badUsage, _ := json.Marshal(events.UsageUpdatePayload{
		ContextBreakdown: events.ContextBreakdown{SystemPromptTokens: 10},
		Used:             999,
		Limit:            1000,
	})
	if err := gagtest.ValidateEventStream([]*events.EncodedFrame{
		{Seq: 1, RunID: "r1", Type: events.EventRunStart, RawJSON: rsJSON},
		{Seq: 2, RunID: "r1", Type: events.EventUsageUpdate, RawJSON: badUsage},
		{Seq: 3, RunID: "r1", Type: events.EventRunDone, RawJSON: rdJSON},
	}); err == nil {
		t.Fatalf("expected error on invalid usage.update")
	}
	// Missing terminal frame
	if err := gagtest.ValidateEventStream([]*events.EncodedFrame{
		{Seq: 1, RunID: "r1", Type: events.EventRunStart, RawJSON: rsJSON},
	}); err == nil {
		t.Fatalf("expected error on missing terminal frame")
	}
	// Frame emitted after terminal
	if err := gagtest.ValidateEventStream([]*events.EncodedFrame{
		{Seq: 1, RunID: "r1", Type: events.EventRunStart, RawJSON: rsJSON},
		{Seq: 2, RunID: "r1", Type: events.EventRunDone, RawJSON: rdJSON},
		{Seq: 3, RunID: "r1", Type: events.EventContentDelta, RawJSON: []byte(`{"delta":"late"}`)},
	}); err == nil {
		t.Fatalf("expected error on post-terminal frame")
	}
	// Leading snapshot at seq 0 is valid!
	if err := gagtest.ValidateEventStream([]*events.EncodedFrame{
		{Seq: 0, RunID: "r1", Type: events.EventSnapshot, RawJSON: []byte(`{}`)},
		{Seq: 1, RunID: "r1", Type: events.EventRunStart, RawJSON: rsJSON},
		{Seq: 2, RunID: "r1", Type: events.EventRunDone, RawJSON: rdJSON},
	}); err != nil {
		t.Fatalf("expected leading snapshot@seq0 to be valid, got %v", err)
	}
}

// Test FakeLLM full feature set + WireCaptureServer (OpenAI & Anthropic).
func TestFakeLLMAndWireCaptureServer(t *testing.T) {
	ctx := context.Background()

	fake := gagtest.NewFakeLLM(
		gagtest.ScriptedTurn{
			ThinkDeltas:   []string{"thinking..."},
			ContentDeltas: []string{"hello ", "world"},
			Latency:       1 * time.Millisecond,
		},
		gagtest.ScriptedTurn{
			ContentDeltas:   []string{"partial"},
			Err:             errors.New("mid-stream boom"),
			FailAfterDeltas: 1,
		},
		gagtest.ScriptedTurn{
			Err: errors.New("immediate boom"),
		},
	).WithProtocol(llm.ProtocolOpenAIChat).WithProviderName("custom-fake")

	if fake.Protocol() != llm.ProtocolOpenAIChat || fake.ProviderName() != "custom-fake" {
		t.Fatalf("unexpected protocol/provider: %s %s", fake.Protocol(), fake.ProviderName())
	}

	// 1. Normal turn
	ch, err := fake.Stream(ctx, llm.Request{Model: "m1"})
	if err != nil {
		t.Fatalf("Stream 1: %v", err)
	}
	col, err := llm.CollectStream(ctx, ch)
	if err != nil || col.Text != "hello world" || col.Thinking != "thinking..." {
		t.Fatalf("CollectStream 1: %+v err=%v", col, err)
	}

	// 2. Mid-stream failure
	ch2, err := fake.Stream(ctx, llm.Request{Model: "m1"})
	if err != nil {
		t.Fatalf("Stream 2 start: %v", err)
	}
	if _, err := llm.CollectStream(ctx, ch2); err == nil {
		t.Fatalf("expected mid-stream error")
	}

	// 3. Immediate failure
	if _, err := fake.Stream(ctx, llm.Request{Model: "m1"}); err == nil {
		t.Fatalf("expected immediate error")
	}

	// 4. AppendTurns + Reset + CountTokens + ListModels + Embed + Handler + StructuredJSON (Anthropic)
	fake.Reset()
	if fake.CallCount() != 0 {
		t.Fatalf("expected CallCount == 0 after Reset, got %d", fake.CallCount())
	}
	fake.AppendTurns(gagtest.ScriptedTurn{ContentDeltas: []string{"appended"}})
	if tok, err := fake.CountTokens(ctx, llm.Request{Model: "m1"}); err != nil || tok < 0 {
		t.Fatalf("CountTokens: %d %v", tok, err)
	}
	if ms, err := fake.ListModels(ctx); err != nil || len(ms) == 0 {
		t.Fatalf("ListModels: %v %v", ms, err)
	}
	if emb, err := fake.Embed(ctx, llm.EmbedRequest{Model: "m1", Input: []string{"a", "b"}}); err != nil || len(emb.Embeddings) != 2 {
		t.Fatalf("Embed: %v %v", emb, err)
	}

	anthFake := gagtest.NewFakeLLM(gagtest.ScriptedTurn{
		Handler: func(_ context.Context, _ llm.Request) gagtest.ScriptedTurn {
			return gagtest.ScriptedTurn{
				StructuredJSON: `{"ok":true}`,
				ToolCalls:      []llm.ToolCall{{Name: "extra_fn", Input: json.RawMessage(`{"a":1}`)}},
			}
		},
	}).WithProtocol(llm.ProtocolAnthropic)

	type flagOut struct {
		OK bool `json:"ok"`
	}
	rt, _ := gagtest.NewRuntime(t, gagtest.WithFakeLLM(anthFake), gagtest.WithRuntimeOptions(gag.WithProtocol(llm.ProtocolAnthropic)))
	res, err := gag.RunTyped[flagOut](ctx, rt, gag.TypedRequest{Prompt: "flag"})
	if err != nil || !res.Value.OK || anthFake.CallCount() != 1 {
		t.Fatalf("FakeLLM Anthropic RunTyped failed: res=%+v calls=%d err=%v", res, anthFake.CallCount(), err)
	}

	// WireCaptureServer for both OpenAI and Anthropic
	oaiCap := gagtest.NewWireCaptureServer(t, llm.ProtocolOpenAIChat, gagtest.ScriptedTurn{
		StructuredJSON: `{"ok":true}`,
	})
	rtOAI, _ := gagtest.NewRuntime(t, gagtest.WithRuntimeOptions(gag.WithProvider(oaiCap.Client), gag.WithProtocol(llm.ProtocolOpenAIChat)))
	if r, err := gag.RunTyped[flagOut](ctx, rtOAI, gag.TypedRequest{Prompt: "oai"}); err != nil || !r.Value.OK || len(oaiCap.CapturedBodies()) != 1 {
		t.Fatalf("WireCapture OpenAI failed: %+v err=%v", r, err)
	}

	anthCap := gagtest.NewWireCaptureServer(t, llm.ProtocolAnthropic, gagtest.ScriptedTurn{
		StructuredJSON: `{"ok":true}`,
	})
	rtAnth, _ := gagtest.NewRuntime(t, gagtest.WithRuntimeOptions(gag.WithProvider(anthCap.Client), gag.WithProtocol(llm.ProtocolAnthropic)))
	if r, err := gag.RunTyped[flagOut](ctx, rtAnth, gag.TypedRequest{Prompt: "anth"}); err != nil || !r.Value.OK || len(anthCap.CapturedBodies()) != 1 {
		t.Fatalf("WireCapture Anthropic failed: %+v err=%v", r, err)
	}
}

// TC-GAG-SDKEXT-007: 10x deterministic zero-network race regression across httpapi + RunTyped + CompleteStreamOnce + ModeFake slow-cancel.
func TestSDKExtHTTPAPIRunTypedAndGagtestRaceRegression(t *testing.T) {
	type Summary struct {
		Iteration int    `json:"iteration"`
		Status    string `json:"status" enum:"pass,fail"`
	}

	for iter := 1; iter <= 10; iter++ {
		iter := iter
		fake := gagtest.NewFakeLLM(
			gagtest.ScriptedTurn{
				Handler: func(_ context.Context, req llm.Request) gagtest.ScriptedTurn {
					if len(req.ResponseSchema) > 0 || len(req.BodyOverrides) > 0 {
						return gagtest.ScriptedTurn{StructuredJSON: `{"iteration":1,"status":"pass"}`}
					}
					return gagtest.ScriptedTurn{ContentDeltas: []string{"stream-ok"}}
				},
			},
		)
		mf := gagtest.NewModeFake().WithSlowCancelInterval(2 * time.Millisecond)
		rt, _ := gagtest.NewRuntime(t,
			gagtest.WithFakeLLM(fake),
			gagtest.WithModeFake(mf),
			gagtest.WithoutGoroutineLeakCheck(),
		)

		h := httpapi.NewHandler(rt, httpapi.WithAuthenticator(func(_ *http.Request) (spi.Principal, error) {
			return spi.Principal{TenantID: "race", Subject: "u1", Roles: []spi.Role{spi.RoleUser}, AuthType: spi.AuthTypeOIDCJWT}, nil
		}))
		srv := httptest.NewServer(h)

		var wg sync.WaitGroup
		wg.Add(3)

		// Goroutine 1: RunTyped[Summary]
		go func() {
			defer wg.Done()
			res, err := gag.RunTyped[Summary](context.Background(), rt, gag.TypedRequest{Prompt: "eval"})
			if err != nil || res.Value.Status != "pass" {
				t.Errorf("iter %d RunTyped failed: %+v err=%v", iter, res, err)
			}
		}()

		// Goroutine 2: CompleteStreamOnce
		go func() {
			defer wg.Done()
			ch, err := rt.CompleteStreamOnce(context.Background(), gag.CompleteRequest{Prompt: "ping"})
			if err != nil {
				t.Errorf("iter %d CompleteStreamOnce failed: %v", iter, err)
				return
			}
			for chunk := range ch {
				if chunk.Err != nil {
					t.Errorf("iter %d stream err: %v", iter, chunk.Err)
				}
			}
		}()

		// Goroutine 3: HTTP session create + slow-cancel + SSE + cancel
		go func() {
			defer wg.Done()
			resp, err := http.Post(srv.URL+"/sessions", "application/json", strings.NewReader(`{"id":"s-race"}`))
			if err != nil {
				t.Errorf("iter %d create session: %v", iter, err)
				return
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			resp2, err := http.Post(srv.URL+"/sessions/s-race/runs", "application/json", strings.NewReader(`{"prompt":"slow-cancel"}`))
			if err != nil {
				t.Errorf("iter %d start slow-cancel: %v", iter, err)
				return
			}
			_, _ = io.ReadAll(resp2.Body)
			_ = resp2.Body.Close()

			time.Sleep(8 * time.Millisecond)
			resp3, err := http.Post(srv.URL+"/sessions/s-race/cancel", "application/json", nil)
			if err != nil {
				t.Errorf("iter %d cancel: %v", iter, err)
				return
			}
			_, _ = io.ReadAll(resp3.Body)
			_ = resp3.Body.Close()
		}()

		wg.Wait()
		srv.Close()
	}
}

type stubTB struct {
	testing.TB
	failed string
}

type stubFatalPanic struct{ msg string }

func (s *stubTB) Helper() {}
func (s *stubTB) Fatalf(format string, args ...any) {
	s.failed = format
	panic(stubFatalPanic{msg: format})
}

func catchStubFatal(fn func()) (panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(stubFatalPanic); ok {
				panicked = true
				return
			}
			panic(r)
		}
	}()
	fn()
	return false
}

func TestGagtestCoverageEdgesAndFailureAsserter(t *testing.T) {
	ctx := context.Background()

	// 1. ValidateEventStream remaining error branches
	rsJSON, _ := json.Marshal(events.RunStartPayload{SessionID: "s1", RunID: "r1", Model: "m1"})
	rdJSON, _ := json.Marshal(events.RunDonePayload{StopReason: "completed"})

	// Zero seq on non-snapshot frame
	if err := gagtest.ValidateEventStream([]*events.EncodedFrame{
		{Seq: 0, RunID: "r1", Type: events.EventRunStart, RawJSON: rsJSON},
	}); err == nil {
		t.Fatalf("expected error for zero seq on run.start")
	}
	// Malformed JSON in run.start
	if err := gagtest.ValidateEventStream([]*events.EncodedFrame{
		{Seq: 1, RunID: "r1", Type: events.EventRunStart, RawJSON: []byte("{bad")},
		{Seq: 2, RunID: "r1", Type: events.EventRunDone, RawJSON: rdJSON},
	}); err == nil {
		t.Fatalf("expected error for malformed run.start JSON")
	}
	// Malformed JSON in usage.update
	if err := gagtest.ValidateEventStream([]*events.EncodedFrame{
		{Seq: 1, RunID: "r1", Type: events.EventRunStart, RawJSON: rsJSON},
		{Seq: 2, RunID: "r1", Type: events.EventUsageUpdate, RawJSON: []byte("{bad")},
		{Seq: 3, RunID: "r1", Type: events.EventRunDone, RawJSON: rdJSON},
	}); err == nil {
		t.Fatalf("expected error for malformed usage.update JSON")
	}
	// Missing run.start
	if err := gagtest.ValidateEventStream([]*events.EncodedFrame{
		{Seq: 1, RunID: "r1", Type: events.EventRunDone, RawJSON: rdJSON},
	}); err == nil {
		t.Fatalf("expected error for missing run.start")
	}

	// 2. EventAsserter failure branches via stubTB
	validFrames := []*events.EncodedFrame{
		{Seq: 1, RunID: "r1", Type: events.EventRunStart, RawJSON: rsJSON},
		{Seq: 2, RunID: "r1", Type: events.EventContentDelta, RawJSON: []byte("{bad-json")},
		{Seq: 3, RunID: "r1", Type: events.EventRunDone, RawJSON: rdJSON},
	}
	stb := &stubTB{TB: t}
	if !catchStubFatal(func() { gagtest.AssertEvents(stb, nil) }) {
		t.Fatalf("expected AssertEvents(nil) to call Fatalf")
	}
	ea := gagtest.AssertEvents(stb, validFrames)
	if !catchStubFatal(func() { ea.HasType(events.EventApprovalRequest) }) {
		t.Fatalf("expected HasType missing to call Fatalf")
	}
	if !catchStubFatal(func() { ea.HasTerminal(events.EventRunError) }) {
		t.Fatalf("expected HasTerminal mismatch to call Fatalf")
	}
	if !catchStubFatal(func() { ea.HasOrder(events.EventRunDone, events.EventRunStart) }) {
		t.Fatalf("expected HasOrder failure to call Fatalf")
	}
	if !catchStubFatal(func() { ea.HasCustomEvent(events.EventType("not.custom")) }) {
		t.Fatalf("expected HasCustomEvent invalid to call Fatalf")
	}
	var dst map[string]any
	if !catchStubFatal(func() { ea.PayloadAt(events.EventContentDelta, &dst) }) {
		t.Fatalf("expected PayloadAt bad JSON to call Fatalf")
	}
	if !catchStubFatal(func() { ea.PayloadAt(events.EventAskUserRequest, &dst) }) {
		t.Fatalf("expected PayloadAt missing type to call Fatalf")
	}

	// 3. FakeLLM edge cases: empty turns default, cancelled ctx, latency cancel, repeated final turn
	emptyFake := gagtest.NewFakeLLM()
	ch, err := emptyFake.Stream(nil, llm.Request{Model: "m"})
	if err != nil {
		t.Fatalf("emptyFake.Stream: %v", err)
	}
	if col, err := llm.CollectStream(ctx, ch); err != nil || col.Text != "ok" {
		t.Fatalf("emptyFake collect: %+v err=%v", col, err)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := emptyFake.Stream(cancelCtx, llm.Request{Model: "m"}); err == nil {
		t.Fatalf("expected error on cancelled ctx")
	}
	slowFake := gagtest.NewFakeLLM(gagtest.ScriptedTurn{
		ContentDeltas: []string{"a", "b"},
		Latency:       50 * time.Millisecond,
	})
	scCtx, scCancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer scCancel()
	if chS, err := slowFake.Stream(scCtx, llm.Request{Model: "m"}); err == nil {
		_, _ = llm.CollectStream(scCtx, chS)
	}

	// 4. WireCaptureServer OpenAI tool calls + plain text & Anthropic plain text + default empty turn
	oaiTools := gagtest.NewWireCaptureServer(t, llm.ProtocolOpenAIChat,
		gagtest.ScriptedTurn{ToolCalls: []llm.ToolCall{{Name: "probe", Input: json.RawMessage(`{"k":"v"}`)}}},
		gagtest.ScriptedTurn{ContentDeltas: []string{"final text"}},
	)
	if ch1, err := oaiTools.Client.Stream(ctx, llm.Request{Model: "m", Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}}}); err == nil {
		col1, cErr := llm.CollectStream(ctx, ch1)
		if cErr != nil || len(col1.ToolCalls) != 1 {
			t.Fatalf("oaiTools turn 1: %+v err=%v", col1, cErr)
		}
	}
	if ch2, err := oaiTools.Client.Stream(ctx, llm.Request{Model: "m", Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi2"}}}}}); err == nil {
		col2, cErr := llm.CollectStream(ctx, ch2)
		if cErr != nil || col2.Text != "final text" {
			t.Fatalf("oaiTools turn 2: %+v err=%v", col2, cErr)
		}
	}
	// Repeat final turn branch
	if ch3, err := oaiTools.Client.Stream(ctx, llm.Request{Model: "m", Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi3"}}}}}); err == nil {
		_, _ = llm.CollectStream(ctx, ch3)
	}

	anthText := gagtest.NewWireCaptureServer(t, llm.ProtocolAnthropic, gagtest.ScriptedTurn{ContentDeltas: []string{"anth plain"}})
	if chA, err := anthText.Client.Stream(ctx, llm.Request{Model: "m", Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}}}); err == nil {
		colA, cErr := llm.CollectStream(ctx, chA)
		if cErr != nil || colA.Text != "anth plain" {
			t.Fatalf("anthText: %+v err=%v", colA, cErr)
		}
	}
	emptyCap := gagtest.NewWireCaptureServer(t, llm.ProtocolOpenAIChat)
	if chE, err := emptyCap.Client.Stream(ctx, llm.Request{Model: "m", Messages: []llm.Message{{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "hi"}}}}}); err == nil {
		_, _ = llm.CollectStream(ctx, chE)
	}

	// 5. ModeFake cancelled ask_user / approval & empty RegisterKeyword guard
	mf := gagtest.NewModeFake()
	mf.RegisterKeyword("", nil)
	rtCancel, _ := gagtest.NewRuntime(t, gagtest.WithModeFake(mf), gagtest.WithoutGoroutineLeakCheck())
	sCancel, _ := rtCancel.CreateSession(ctx, gag.SessionSpec{Title: "Cancel Waiters"})
	for _, kw := range []string{"ask_user", "approval"} {
		rh, err := sCancel.StartRun(ctx, gag.PromptInput{Text: kw})
		if err != nil {
			t.Fatalf("StartRun %s: %v", kw, err)
		}
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			st := rh.Snapshot().Status
			if st == gag.RunWaitingApproval || st == gag.RunWaitingUser {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		rh.Cancel()
		_, _ = rh.Wait(ctx)
	}
}
