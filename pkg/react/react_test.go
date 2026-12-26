package react_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/capability"
	"github.com/peter061112/gag/pkg/compaction"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/governance/loopguard"
	"github.com/peter061112/gag/pkg/governance/quota"
	"github.com/peter061112/gag/pkg/hooks"
	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/resilience"
	"github.com/peter061112/gag/pkg/router"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/tools"
)

// scriptedStep defines one deterministic scripted LLM response.
type scriptedStep struct {
	text          string
	thinking      string
	thinkingSig   string
	toolCalls     []llm.ToolCall
	usage         *llm.CanonicalUsage
	stopReason    llm.StopReason
	rawStopReason string
	err           error
}

// scriptedProvider is a thread-safe deterministic llm.Provider for unit tests.
type scriptedProvider struct {
	mu       sync.Mutex
	steps    []scriptedStep
	requests []llm.Request
	callIdx  int
	onStream func(call int, req llm.Request) *scriptedStep
}

func newScriptedProvider(steps ...scriptedStep) *scriptedProvider {
	return &scriptedProvider{steps: steps}
}

func (p *scriptedProvider) Stream(ctx context.Context, req llm.Request) (<-chan llm.StreamEvent, error) {
	p.mu.Lock()
	idx := p.callIdx
	p.callIdx++
	p.requests = append(p.requests, llm.CloneRequest(req))
	var step scriptedStep
	if p.onStream != nil {
		if dyn := p.onStream(idx, req); dyn != nil {
			step = *dyn
		}
	} else if idx < len(p.steps) {
		step = p.steps[idx]
	} else {
		step = scriptedStep{
			text:       "completed",
			stopReason: llm.StopReasonEndTurn,
			usage:      &llm.CanonicalUsage{InputTokens: 100, OutputTokens: 20, TotalTokens: 120},
		}
	}
	p.mu.Unlock()

	ch := make(chan llm.StreamEvent, 16)
	go func() {
		defer close(ch)
		if step.err != nil {
			ch <- llm.StreamEvent{Kind: llm.EventError, Err: step.err}
			return
		}
		if step.thinking != "" {
			ch <- llm.StreamEvent{
				Kind:      llm.EventThinkDelta,
				Delta:     step.thinking,
				Signature: step.thinkingSig,
			}
		}
		if step.text != "" {
			ch <- llm.StreamEvent{Kind: llm.EventContentDelta, Delta: step.text}
		}
		for i, tc := range step.toolCalls {
			ch <- llm.StreamEvent{
				Kind:       llm.EventToolCallDone,
				Index:      i,
				ToolCallID: tc.ID,
				ToolName:   tc.Name,
				ToolInput:  tc.Input,
			}
		}
		usage := step.usage
		if usage == nil {
			usage = &llm.CanonicalUsage{InputTokens: 120, OutputTokens: 30, TotalTokens: 150, CacheKnown: true, CacheReadTokens: 80}
		}
		ch <- llm.StreamEvent{Kind: llm.EventUsage, Usage: usage}
		sr := step.stopReason
		if sr == "" {
			if len(step.toolCalls) > 0 {
				sr = llm.StopReasonToolUse
			} else {
				sr = llm.StopReasonEndTurn
			}
		}
		ch <- llm.StreamEvent{
			Kind:          llm.EventDone,
			StopReason:    sr,
			RawStopReason: step.rawStopReason,
		}
	}()
	return ch, nil
}

func (p *scriptedProvider) CountTokens(_ context.Context, _ llm.Request) (int64, error) {
	return 100, nil
}
func (p *scriptedProvider) ListModels(_ context.Context) ([]llm.ModelInfo, error) {
	return []llm.ModelInfo{{ID: "test-model"}}, nil
}
func (p *scriptedProvider) Embed(_ context.Context, _ llm.EmbedRequest) (*llm.EmbedResponse, error) {
	return &llm.EmbedResponse{Model: "embed-model", Embeddings: [][]float64{{0.1, 0.2}}}, nil
}

func (p *scriptedProvider) Requests() []llm.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]llm.Request, len(p.requests))
	copy(out, p.requests)
	return out
}

type capturedEvent struct {
	typ     events.EventType
	payload any
}

type eventRecorder struct {
	mu     sync.Mutex
	events []capturedEvent
	frames []*events.EncodedFrame
}

func (r *eventRecorder) emit(typ events.EventType, payload any) {
	r.mu.Lock()
	r.events = append(r.events, capturedEvent{typ: typ, payload: payload})
	r.mu.Unlock()
}

func (r *eventRecorder) sink(frame *events.EncodedFrame) {
	r.mu.Lock()
	r.frames = append(r.frames, frame)
	r.mu.Unlock()
}

func (r *eventRecorder) types() []events.EventType {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]events.EventType, len(r.events))
	for i, e := range r.events {
		out[i] = e.typ
	}
	return out
}

func (r *eventRecorder) all() []capturedEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]capturedEvent, len(r.events))
	copy(out, r.events)
	return out
}

// =============================================================================
// TC-GAG-REACT-001 (G-01): 4-Pass Scheduler Ordering, Budget Exemption & Original ID Ordering
// =============================================================================
func TestFourPassSchedulerOrderingAndBudget(t *testing.T) {
	t.Run("mixed_four_pass_ordering_and_budget_exemption", func(t *testing.T) {
		capReg := capability.NewRegistry(capability.L0Config{})
		if err := capReg.RegisterCapability(capability.CapabilitySpec{
			ID:      "deploy",
			Name:    "Deployment Pack",
			Summary: "Deploy and inspect services",
		}); err != nil {
			t.Fatalf("RegisterCapability: %v", err)
		}

		toolReg := tools.NewRegistry(tools.RegistryConfig{
			CoreMetaTools: tools.DefaultCoreMetaToolSpecs(),
		})

		// Concurrency barrier proving read_1 and read_2 actually overlap in Pass 3!
		var roInFlight atomic.Int32
		roBothRunning := make(chan struct{})
		roStarted := atomic.Int32{}

		// Serialization tracker proving write_1 and write_2 NEVER overlap!
		var rwOverlap atomic.Bool
		var rwActive atomic.Int32
		var rwOrderMu sync.Mutex
		var rwOrder []string

		readTool1, _ := tools.NewRawTool("read_one", "RO tool 1", nil, func(ctx context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			roInFlight.Add(1)
			if roStarted.Add(1) == 2 {
				close(roBothRunning)
			}
			select {
			case <-roBothRunning:
			case <-time.After(300 * time.Millisecond):
			}
			roInFlight.Add(-1)
			return tools.ToolResult{Text: "ro1-ok"}, nil
		}, tools.WithReadOnly(true))
		readTool2, _ := tools.NewRawTool("read_two", "RO tool 2", nil, func(ctx context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			roInFlight.Add(1)
			if roStarted.Add(1) == 2 {
				close(roBothRunning)
			}
			select {
			case <-roBothRunning:
			case <-time.After(300 * time.Millisecond):
			}
			roInFlight.Add(-1)
			return tools.ToolResult{Text: "ro2-ok"}, nil
		}, tools.WithReadOnly(true))

		writeTool1, _ := tools.NewRawTool("write_one", "RW tool 1", nil, func(ctx context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			if rwActive.Add(1) > 1 {
				rwOverlap.Store(true)
			}
			time.Sleep(10 * time.Millisecond)
			rwOrderMu.Lock()
			rwOrder = append(rwOrder, "write_one")
			rwOrderMu.Unlock()
			rwActive.Add(-1)
			return tools.ToolResult{Text: "rw1-ok"}, nil
		}, tools.WithMutating(true))
		writeTool2, _ := tools.NewRawTool("write_two", "RW tool 2", nil, func(ctx context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			if rwActive.Add(1) > 1 {
				rwOverlap.Store(true)
			}
			time.Sleep(10 * time.Millisecond)
			rwOrderMu.Lock()
			rwOrder = append(rwOrder, "write_two")
			rwOrderMu.Unlock()
			rwActive.Add(-1)
			return tools.ToolResult{Text: "rw2-ok"}, nil
		}, tools.WithMutating(true))

		if err := toolReg.Register(readTool1, readTool2, writeTool1, writeTool2); err != nil {
			t.Fatalf("Register tools: %v", err)
		}

		subDisp := spi.NewMemSubagentDispatcher(func(_ context.Context, req spi.SubagentRequest) (spi.SubagentResult, error) {
			return spi.SubagentResult{Status: spi.SubagentStatusCompleted, Summary: "sub-done:" + req.Prompt, Steps: 1}, nil
		})

		// Intentionally scrambled declaration order across all 4 passes:
		scrambledCalls := []llm.ToolCall{
			{ID: "tc-sub", Name: "dispatch_subagent", Input: json.RawMessage(`{"prompt":"check metrics","isolation":"lightweight"}`)},
			{ID: "tc-rw2", Name: "write_two", Input: json.RawMessage(`{}`)},
			{ID: "tc-ro2", Name: "read_two", Input: json.RawMessage(`{}`)},
			{ID: "tc-cap", Name: "activate_capabilities", Input: json.RawMessage(`{"capabilities":["deploy"]}`)},
			{ID: "tc-rw1", Name: "write_one", Input: json.RawMessage(`{}`)},
			{ID: "tc-ro1", Name: "read_one", Input: json.RawMessage(`{}`)},
			{ID: "tc-task", Name: "update_task_list", Input: json.RawMessage(`{"tasks":[{"id":"t1","title":"Deploy check","status":"completed"}]}`)},
		}

		prov := newScriptedProvider(
			scriptedStep{toolCalls: scrambledCalls, stopReason: llm.StopReasonToolUse},
			scriptedStep{text: "all 4 passes finished cleanly", stopReason: llm.StopReasonEndTurn},
		)

		rec := &eventRecorder{}
		eng, err := react.NewEngine(react.EngineConfig{
			Provider:           prov,
			CapabilityRegistry: capReg,
			ToolRegistry:       toolReg,
			SubagentDispatcher: subDisp,
			EventEmitter:       rec.emit,
			FrameSink:          rec.sink,
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}

		res, err := eng.Run(context.Background(), react.RunConfig{
			SessionID:    "sess-4pass",
			UserPrompt:   "Run mixed 4-pass batch",
			Effort:       spi.EffortMedium,
			MaxToolCalls: 6, // Exactly 6 non-Pass-1 calls; Pass 1 update_task_list MUST be exempt!
		})
		if err != nil {
			t.Fatalf("Engine.Run failed: %v", err)
		}
		if res.StopReason != react.StopCompleted {
			t.Fatalf("StopReason = %q, want completed", res.StopReason)
		}
		if res.ToolsUsed != 6 {
			t.Fatalf("ToolsUsed = %d, want 6 (update_task_list must be budget-exempt)", res.ToolsUsed)
		}
		if rwOverlap.Load() {
			t.Fatalf("mutating tools overlapped in Pass 3!")
		}
		if res.PeakROConcurrency != 2 {
			t.Fatalf("PeakROConcurrency = %d, want 2 (concurrent RO batch)", res.PeakROConcurrency)
		}
		// Mutating declaration order preserved: write_two appeared before write_one in scrambledCalls.
		if len(rwOrder) != 2 || rwOrder[0] != "write_two" || rwOrder[1] != "write_one" {
			t.Fatalf("serial RW order = %v, want [write_two write_one]", rwOrder)
		}

		// Verify strict Pass 1 -> Pass 2 -> Pass 3 -> Pass 4 monotonicity in PassTraces.
		var maxPassSeen int
		var pass1Dur time.Duration
		for _, tr := range res.PassTraces {
			if tr.Pass < maxPassSeen {
				t.Fatalf("pass ordering violated: saw pass %d after pass %d (traces=%+v)", tr.Pass, maxPassSeen, res.PassTraces)
			}
			maxPassSeen = tr.Pass
			if tr.Pass == 1 {
				pass1Dur = tr.Duration
			}
		}
		if pass1Dur >= 10*time.Millisecond {
			t.Fatalf("Pass 1 update_task_list took %v, expected near-0ms in-memory update", pass1Dur)
		}

		// Verify final tool_result order sent to Turn 2 LLM strictly matches original tool_call ID order!
		reqs := prov.Requests()
		if len(reqs) != 2 {
			t.Fatalf("expected 2 LLM requests, got %d", len(reqs))
		}
		var toolResIDs []string
		for _, msg := range reqs[1].Messages {
			if msg.Role == "tool" {
				for _, part := range msg.Content {
					if part.Kind == llm.PartKindToolResult {
						toolResIDs = append(toolResIDs, part.ToolCallID)
					}
				}
			}
		}
		wantIDs := []string{"tc-sub", "tc-rw2", "tc-ro2", "tc-cap", "tc-rw1", "tc-ro1", "tc-task"}
		if strings.Join(toolResIDs, ",") != strings.Join(wantIDs, ",") {
			t.Fatalf("tool_result ID order = %v, want exact original order %v", toolResIDs, wantIDs)
		}

		// Verify canonical wire events emitted in proper order & UsageUpdate invariants.
		evTypes := rec.types()
		if len(evTypes) == 0 || evTypes[0] != events.EventRunStart || evTypes[len(evTypes)-1] != events.EventRunDone {
			t.Fatalf("expected run.start first and run.done last; got %v", evTypes)
		}
		hasTaskSync, hasStepUpdate, hasSubUpdate := false, false, false
		for _, ce := range rec.all() {
			if err := events.ValidateEventType(ce.typ); err != nil {
				t.Fatalf("non-canonical event emitted: %v", err)
			}
			switch ce.typ {
			case events.EventTaskSync:
				hasTaskSync = true
			case events.EventStepUpdate:
				hasStepUpdate = true
			case events.EventSubagentUpdate:
				hasSubUpdate = true
			case events.EventUsageUpdate:
				up := ce.payload.(events.UsageUpdatePayload)
				if err := up.Validate(); err != nil {
					t.Fatalf("invalid UsageUpdatePayload: %v", err)
				}
			}
		}
		if !hasTaskSync || !hasStepUpdate || !hasSubUpdate {
			t.Fatalf("missing required events: task.sync=%v step.update=%v subagent.update=%v", hasTaskSync, hasStepUpdate, hasSubUpdate)
		}
	})

	t.Run("singular_alias_activate_capability_compat", func(t *testing.T) {
		capReg := capability.NewRegistry(capability.L0Config{})
		_ = capReg.RegisterCapability(capability.CapabilitySpec{ID: "storage", Summary: "Storage pack"})

		prov := newScriptedProvider(
			scriptedStep{
				toolCalls: []llm.ToolCall{{
					ID:    "tc-alias",
					Name:  "activate_capability", // singular compatibility alias
					Input: json.RawMessage(`{"capabilities":["storage"]}`),
				}},
			},
			scriptedStep{text: "storage activated"},
		)
		eng, err := react.NewEngine(react.EngineConfig{Provider: prov, CapabilityRegistry: capReg})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		res, err := eng.Run(context.Background(), react.RunConfig{SessionID: "sess-alias", UserPrompt: "enable storage"})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !capReg.IsCapabilityActive("storage") {
			t.Fatalf("expected storage capability to be active via singular alias activate_capability")
		}
		if res.StopReason != react.StopCompleted {
			t.Fatalf("StopReason = %q, want completed", res.StopReason)
		}
	})
}

// =============================================================================
// TC-GAG-REACT-002 (G-02): All 7 Effort Profiles + +ultra Modifier & Resumable Turn Limit
// =============================================================================
func TestEffortProfilesAndResumableTurnLimit(t *testing.T) {
	// 1. Assert exact 4-dimensional bounds across all 7 canonical effort levels + +ultra modifiers.
	cases := []struct {
		level spi.EffortLevel
		ultra bool
		want  spi.EffortLimits
	}{
		{spi.EffortNone, false, spi.EffortLimits{MaxTurns: 60, MaxToolCalls: 96, ToolConcurrency: 2, SubagentPool: 1}},
		{spi.EffortLow, false, spi.EffortLimits{MaxTurns: 100, MaxToolCalls: 160, ToolConcurrency: 3, SubagentPool: 2}},
		{spi.EffortMedium, false, spi.EffortLimits{MaxTurns: 180, MaxToolCalls: 280, ToolConcurrency: 4, SubagentPool: 3}},
		{spi.EffortHigh, false, spi.EffortLimits{MaxTurns: 240, MaxToolCalls: 400, ToolConcurrency: 4, SubagentPool: 4}},
		{spi.EffortXHigh, false, spi.EffortLimits{MaxTurns: 280, MaxToolCalls: 480, ToolConcurrency: 4, SubagentPool: 5}},
		{spi.EffortMax, false, spi.EffortLimits{MaxTurns: 320, MaxToolCalls: 560, ToolConcurrency: 4, SubagentPool: 6}},
		{spi.EffortUltra, false, spi.EffortLimits{MaxTurns: 500, MaxToolCalls: 900, ToolConcurrency: 8, SubagentPool: 8}},
		{spi.EffortHigh, true, spi.EffortLimits{MaxTurns: 320, MaxToolCalls: 560, ToolConcurrency: 6, SubagentPool: 8}},
		{spi.EffortXHigh, true, spi.EffortLimits{MaxTurns: 360, MaxToolCalls: 640, ToolConcurrency: 6, SubagentPool: 8}},
		{spi.EffortMax, true, spi.EffortLimits{MaxTurns: 400, MaxToolCalls: 720, ToolConcurrency: 6, SubagentPool: 8}},
		{spi.EffortMedium, true, spi.EffortLimits{MaxTurns: 180, MaxToolCalls: 280, ToolConcurrency: 4, SubagentPool: 3}},
	}
	for _, tc := range cases {
		got := tc.level.Limits(tc.ultra)
		if got != tc.want {
			t.Fatalf("Effort(%s, ultra=%v) = %+v, want %+v", tc.level, tc.ultra, got, tc.want)
		}
	}

	// 2. Verify high+ultra keeps base Effort=high unchanged while raising RO tool concurrency to 6 and subagent pool to 8!
	toolReg := tools.NewRegistry(tools.RegistryConfig{})
	roTool, _ := tools.NewRawTool("ro_probe", "slow read probe", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		time.Sleep(20 * time.Millisecond)
		return tools.ToolResult{Text: "ok"}, nil
	}, tools.WithReadOnly(true))
	_ = toolReg.Register(roTool)

	subDisp := spi.NewMemSubagentDispatcher(func(_ context.Context, req spi.SubagentRequest) (spi.SubagentResult, error) {
		time.Sleep(20 * time.Millisecond)
		return spi.SubagentResult{Status: spi.SubagentStatusCompleted, Summary: req.Prompt}, nil
	})

	calls := make([]llm.ToolCall, 0, 18)
	for i := 0; i < 8; i++ {
		calls = append(calls, llm.ToolCall{ID: fmt.Sprintf("ro-%d", i), Name: "ro_probe", Input: json.RawMessage(`{}`)})
	}
	for i := 0; i < 10; i++ {
		calls = append(calls, llm.ToolCall{ID: fmt.Sprintf("sub-%d", i), Name: "dispatch_subagent", Input: json.RawMessage(`{"prompt":"task"}`)})
	}

	prov := newScriptedProvider(
		scriptedStep{toolCalls: calls},
		scriptedStep{text: "high+ultra completed"},
	)
	eng, err := react.NewEngine(react.EngineConfig{
		Provider:           prov,
		ToolRegistry:       toolReg,
		SubagentDispatcher: subDisp,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	res, err := eng.Run(context.Background(), react.RunConfig{
		SessionID:       "sess-ultra",
		UserPrompt:      "fan out",
		Effort:          spi.EffortHigh,
		UltraConcurrent: true,
	})
	if err != nil {
		t.Fatalf("Run high+ultra: %v", err)
	}
	reqs := prov.Requests()
	if reqs[0].Effort != spi.EffortHigh || !reqs[0].UltraConcurrent {
		t.Fatalf("outbound Effort=%q UltraConcurrent=%v, want high / true", reqs[0].Effort, reqs[0].UltraConcurrent)
	}
	if res.PeakROConcurrency > 6 || res.PeakROConcurrency < 2 {
		t.Fatalf("PeakROConcurrency = %d, want bounded <= 6 (high+ultra)", res.PeakROConcurrency)
	}
	if res.PeakSubagentConc > 8 || res.PeakSubagentConc < 2 {
		t.Fatalf("PeakSubagentConc = %d, want bounded <= 8 (high+ultra)", res.PeakSubagentConc)
	}

	// 3. Turn limit reached -> ErrTurnLimitReached + run.error -> resumable from LeafEntryID!
	dagPath := filepath.Join(t.TempDir(), "session.jsonl")
	dag, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: dagPath})
	if err != nil {
		t.Fatalf("OpenDAGStore: %v", err)
	}
	defer dag.Close()

	rec := &eventRecorder{}
	loopProv := newScriptedProvider(
		scriptedStep{toolCalls: []llm.ToolCall{{ID: "c1", Name: "ro_probe", Input: json.RawMessage(`{}`)}}},
		scriptedStep{toolCalls: []llm.ToolCall{{ID: "c2", Name: "ro_probe", Input: json.RawMessage(`{}`)}}},
		scriptedStep{text: "resumed and finished"},
	)
	eng2, err := react.NewEngine(react.EngineConfig{
		Provider:     loopProv,
		ToolRegistry: toolReg,
		DAGStore:     dag,
		EventEmitter: rec.emit,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res1, err := eng2.Run(context.Background(), react.RunConfig{
		SessionID:  "sess-resume-limit",
		UserPrompt: "do multi-step work",
		MaxTurns:   2,
	})
	if !errors.Is(err, react.ErrTurnLimitReached) {
		t.Fatalf("expected ErrTurnLimitReached, got %v", err)
	}
	var tlErr *react.TurnLimitError
	if !errors.As(err, &tlErr) || !tlErr.Resumable || tlErr.LeafEntryID == "" || tlErr.TurnsUsed != 2 {
		t.Fatalf("unexpected TurnLimitError: %+v", tlErr)
	}
	if res1.StopReason != react.StopTurnLimit {
		t.Fatalf("StopReason = %q, want turn_limit_reached", res1.StopReason)
	}

	// Verify run.error event was emitted with resumable=true.
	foundRunErr := false
	for _, ce := range rec.all() {
		if ce.typ == events.EventRunError {
			p := ce.payload.(events.RunErrorPayload)
			if p.Code == react.ErrCodeTurnLimitReached && p.Resumable && p.LeafEntryID == tlErr.LeafEntryID {
				foundRunErr = true
			}
		}
	}
	if !foundRunErr {
		t.Fatalf("expected canonical run.error for turn limit with resumable=true")
	}

	// Resume cleanly from leaf_entry_id with extra turns!
	res2, err := eng2.Run(context.Background(), react.RunConfig{
		SessionID:         "sess-resume-limit",
		ResumeFromEntryID: tlErr.LeafEntryID,
		MaxTurns:          3,
	})
	if err != nil {
		t.Fatalf("resume Run failed: %v", err)
	}
	if res2.StopReason != react.StopCompleted || res2.FinalText != "resumed and finished" {
		t.Fatalf("unexpected resumed result: %+v", res2)
	}
}

// =============================================================================
// TC-GAG-REACT-003 (G-03): Dual Queues (Steer Skip + Follow-Up FIFO) & Distributed SteerSource
// =============================================================================
type mockDistributedSteerSource struct {
	mu      sync.Mutex
	queues  map[string][]react.SteerMessage
	acked   []string
	onQueue func(sessionID string, msg react.SteerMessage)
}

func (m *mockDistributedSteerSource) Push(sessionID string, msg react.SteerMessage) {
	m.mu.Lock()
	if m.queues == nil {
		m.queues = make(map[string][]react.SteerMessage)
	}
	m.queues[sessionID] = append(m.queues[sessionID], msg)
	cb := m.onQueue
	m.mu.Unlock()
	if cb != nil {
		cb(sessionID, msg)
	}
}

func (m *mockDistributedSteerSource) PeekPending(_ context.Context, sessionID string) ([]react.SteerMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.queues[sessionID]
	cp := make([]react.SteerMessage, len(list))
	copy(cp, list)
	return cp, nil
}

func (m *mockDistributedSteerSource) DrainPending(_ context.Context, sessionID string) ([]react.SteerMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.queues[sessionID]
	delete(m.queues, sessionID)
	return list, nil
}

func (m *mockDistributedSteerSource) Ack(_ context.Context, _ string, ids []string) error {
	m.mu.Lock()
	m.acked = append(m.acked, ids...)
	m.mu.Unlock()
	return nil
}

func TestDualQueuesSteerSkipAndFollowUp(t *testing.T) {
	runScenario := func(t *testing.T, distributed bool) {
		var engRef *react.Engine
		var write2Called atomic.Bool
		rec := &eventRecorder{}
		followUps := react.NewFollowUpQueue()

		var steerSrc react.SteerSource
		var distSrc *mockDistributedSteerSource
		var memSrc *react.MemSteerSource
		if distributed {
			distSrc = &mockDistributedSteerSource{
				onQueue: func(sid string, msg react.SteerMessage) {
					if engRef != nil {
						engRef.NotifySteerQueued(context.Background(), sid, msg)
					}
				},
			}
			steerSrc = distSrc
		} else {
			memSrc = react.NewMemSteerSource()
			steerSrc = memSrc
		}

		toolReg := tools.NewRegistry(tools.RegistryConfig{})
		w1, _ := tools.NewRawTool("mutate_first", "first write", nil, func(ctx context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			// Inject live steer AND queue a follow-up while write #1 is executing!
			msg := react.SteerMessage{ID: "steer-live-1", Content: "stop write_second and switch to dry-run"}
			if distributed {
				distSrc.Push("sess-steer", msg)
			} else {
				_, _ = engRef.EnqueueSteer(ctx, "sess-steer", msg)
			}
			followUps.Enqueue("run post-idle cleanup summary", nil)
			return tools.ToolResult{Text: "write_first_done"}, nil
		}, tools.WithMutating(true))
		w2, _ := tools.NewRawTool("mutate_second", "second write", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			write2Called.Store(true)
			return tools.ToolResult{Text: "write_second_should_not_run"}, nil
		}, tools.WithMutating(true))
		_ = toolReg.Register(w1, w2)

		prov := newScriptedProvider(
			// Turn 1: emits 2 mutating tools
			scriptedStep{
				toolCalls: []llm.ToolCall{
					{ID: "w1", Name: "mutate_first", Input: json.RawMessage(`{}`)},
					{ID: "w2", Name: "mutate_second", Input: json.RawMessage(`{}`)},
				},
			},
			// Turn 2: responds to injected steer cleanly and enters idle
			scriptedStep{text: "acknowledged steer, skipped second write"},
			// Turn 3 (auto-drained follow-up turn): runs ONLY after Turn 1+2 finished!
			scriptedStep{text: "follow-up cleanup completed"},
		)

		eng, err := react.NewEngine(react.EngineConfig{
			Provider:      prov,
			ToolRegistry:  toolReg,
			SteerSource:   steerSrc,
			FollowUpQueue: followUps,
			EventEmitter:  rec.emit,
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		engRef = eng

		res, err := eng.Run(context.Background(), react.RunConfig{
			SessionID:         "sess-steer",
			UserPrompt:        "execute two writes",
			AutoDrainFollowUp: true,
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if write2Called.Load() {
			t.Fatalf("mutate_second executed despite live steer!")
		}
		if res.FollowUpsExecuted != 1 || res.FinalText != "follow-up cleanup completed" {
			t.Fatalf("unexpected follow-up result: FollowUpsExecuted=%d FinalText=%q", res.FollowUpsExecuted, res.FinalText)
		}
		if !res.LastDriftReport.PrefixStable {
			t.Fatalf("expected KV prefix stability across steer injection, got drift: %+v", res.LastDriftReport)
		}

		// Verify skipped tool_result message contains exact phrase "skipped due to live user steer".
		reqs := prov.Requests()
		if len(reqs) != 3 {
			t.Fatalf("expected 3 LLM calls (turn1, post-steer turn2, follow-up turn3), got %d", len(reqs))
		}
		foundSkipMsg := false
		for _, m := range reqs[1].Messages {
			for _, part := range m.Content {
				if part.Kind == llm.PartKindToolResult && part.ToolCallID == "w2" && strings.Contains(part.ToolResultContent, "skipped due to live user steer") {
					foundSkipMsg = true
				}
			}
		}
		if !foundSkipMsg {
			t.Fatalf("expected skipped tool_result containing 'skipped due to live user steer'")
		}

		// Verify canonical steer.event lifecycle phases: queued -> ack -> injected!
		var steerPhases []events.SteerPhase
		for _, ce := range rec.all() {
			if ce.typ == events.EventSteerEvent {
				steerPhases = append(steerPhases, ce.payload.(events.SteerEventPayload).Phase)
			}
		}
		wantPhases := []events.SteerPhase{events.SteerPhaseQueued, events.SteerPhaseAck, events.SteerPhaseInjected}
		if len(steerPhases) != len(wantPhases) || steerPhases[0] != wantPhases[0] || steerPhases[1] != wantPhases[1] || steerPhases[2] != wantPhases[2] {
			t.Fatalf("steer.event phases = %v, want %v", steerPhases, wantPhases)
		}
	}

	t.Run("memory_steer_source", func(t *testing.T) { runScenario(t, false) })
	t.Run("distributed_steer_source", func(t *testing.T) { runScenario(t, true) })
}

// =============================================================================
// TC-GAG-REACT-004 (G-04): OnBeforeFinish Guards, Custom Validators & L0 Bypass
// =============================================================================
func TestOnBeforeFinishGuardsAndL0Bypass(t *testing.T) {
	// 1. L0 Pure Neutral Q&A ("1+1") -> 0 guard invocations!
	var customGuardCalls atomic.Int32
	capReg := capability.NewRegistry(capability.L0Config{})
	_ = capReg.RegisterCapability(capability.CapabilitySpec{
		ID: "ops",
		Tools: []capability.ToolSpec{
			{Name: "verify_change", ReadOnly: true, Handler: func(_ context.Context, _ json.RawMessage) (capability.ToolResult, error) {
				return capability.ToolResult{ToolName: "verify_change", Content: `{"verified":true}`}, nil
			}},
		},
	})

	provL0 := newScriptedProvider(scriptedStep{text: "接下来我将回答: 2"})
	engL0, err := react.NewEngine(react.EngineConfig{
		Provider:           provL0,
		CapabilityRegistry: capReg,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	engL0.WithFinishGuard("domain_verify", func(_ context.Context, _ react.FinishGuardInput) react.FinishGuardVerdict {
		customGuardCalls.Add(1)
		return react.FinishGuardVerdict{Allow: false, Reason: "must verify"}
	})

	resL0, err := engL0.Run(context.Background(), react.RunConfig{SessionID: "s-l0", UserPrompt: "1+1"})
	if err != nil {
		t.Fatalf("L0 Run: %v", err)
	}
	if customGuardCalls.Load() != 0 || resL0.GuardRetries != 0 {
		t.Fatalf("L0 neutral Q&A should bypass OnBeforeFinish completely; customCalls=%d retries=%d", customGuardCalls.Load(), resL0.GuardRetries)
	}

	// 2. L1 Active Capability -> promissory guard + unfinished task guard + custom post-write verify guard!
	_, err = capReg.Activate(context.Background(), capability.ExplicitActivationRequest{Capabilities: []string{"ops"}})
	if err != nil {
		t.Fatalf("Activate ops: %v", err)
	}

	provL1 := newScriptedProvider(
		// Step 1: creates pending task
		scriptedStep{toolCalls: []llm.ToolCall{{
			ID:    "t-init",
			Name:  "update_task_list",
			Input: json.RawMessage(`{"tasks":[{"id":"1","title":"Verify deploy","status":"in_progress"}]}`),
		}}},
		// Step 2: tries promissory incomplete exit -> blocked by promissory_incomplete_exit!
		scriptedStep{text: "接下来我将为您执行检查"},
		// Step 3: stops without finishing task -> blocked by unfinished_task_list!
		scriptedStep{text: "done without updating task"},
		// Step 4: completes task but still hasn't called verify_change -> blocked by custom verify guard!
		scriptedStep{toolCalls: []llm.ToolCall{{
			ID:    "t-done",
			Name:  "update_task_list",
			Input: json.RawMessage(`{"tasks":[{"id":"1","title":"Verify deploy","status":"completed"}]}`),
		}}},
		scriptedStep{text: "finished tasks without verify"},
		// Step 5: calls verify_change and finishes cleanly!
		scriptedStep{toolCalls: []llm.ToolCall{{ID: "v1", Name: "verify_change", Input: json.RawMessage(`{}`)}}},
		scriptedStep{text: "verified and completed"},
	)

	engL1, err := react.NewEngine(react.EngineConfig{
		Provider:           provL1,
		CapabilityRegistry: capReg,
	})
	if err != nil {
		t.Fatalf("NewEngine L1: %v", err)
	}
	engL1.WithFinishGuard("require_verify", func(_ context.Context, in react.FinishGuardInput) react.FinishGuardVerdict {
		for _, toolName := range in.ExecutedTools {
			if toolName == "verify_change" {
				return react.FinishGuardVerdict{Allow: true}
			}
		}
		return react.FinishGuardVerdict{
			Allow:       false,
			GuardName:   "require_verify",
			Reason:      "must run verify_change before concluding",
			RetryPrompt: "Run verify_change now.",
		}
	})

	resL1, err := engL1.Run(context.Background(), react.RunConfig{SessionID: "s-l1", UserPrompt: "deploy and verify"})
	if err != nil {
		t.Fatalf("L1 Run: %v", err)
	}
	if resL1.GuardRetries != 3 || resL1.GuardExhausted {
		t.Fatalf("expected 3 guard interceptions then clean pass; retries=%d exhausted=%v", resL1.GuardRetries, resL1.GuardExhausted)
	}
	if resL1.FinalText != "verified and completed" {
		t.Fatalf("FinalText = %q, want 'verified and completed'", resL1.FinalText)
	}
}

// =============================================================================
// TC-GAG-REACT-005 (G-05): Guard Retry Cap (= 3) & Lease Loss Zero-Side-Effect Abort
// =============================================================================
func TestGuardRetryCapAndLeaseLossAbort(t *testing.T) {
	// 1. Model ignores guard reminder 4 times -> capped strictly at 3 retries + guard_exhausted=true!
	capReg := capability.NewRegistry(capability.L0Config{})
	_ = capReg.RegisterCapability(capability.CapabilitySpec{ID: "ops"})
	_, _ = capReg.Activate(context.Background(), capability.ExplicitActivationRequest{Capabilities: []string{"ops"}})

	rec := &eventRecorder{}
	prov := newScriptedProvider(
		scriptedStep{text: "请回复继续 1"},
		scriptedStep{text: "请回复继续 2"},
		scriptedStep{text: "请回复继续 3"},
		scriptedStep{text: "请回复继续 4"},
		scriptedStep{text: "should never reach 5"},
	)
	eng, err := react.NewEngine(react.EngineConfig{
		Provider:           prov,
		CapabilityRegistry: capReg,
		MaxGuardRetries:    99, // Must still be hard-capped to 3!
		EventEmitter:       rec.emit,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	res, err := eng.Run(context.Background(), react.RunConfig{SessionID: "s-cap", UserPrompt: "do work"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.GuardRetries != 3 || !res.GuardExhausted {
		t.Fatalf("expected GuardRetries=3 & GuardExhausted=true; got %d / %v", res.GuardRetries, res.GuardExhausted)
	}
	if len(prov.Requests()) != 4 {
		t.Fatalf("expected exactly 4 model calls (initial + 3 retries), got %d", len(prov.Requests()))
	}
	foundExhausted := false
	for _, ce := range rec.all() {
		if ce.typ == events.EventRunDone && ce.payload.(events.RunDonePayload).GuardExhausted {
			foundExhausted = true
		}
	}
	if !foundExhausted {
		t.Fatalf("expected run.done payload with guard_exhausted=true")
	}

	// 2. Lease lost right before mutating tool -> immediate ErrLeaseLost with ZERO tool side effects!
	coord := spi.NewMemCoordinator()
	lease, err := coord.AcquireLease(context.Background(), spi.LeaseRequest{
		OwnerID:   "owner-1",
		SessionID: "s-lease",
		RunID:     "r-lease",
		NodeID:    "pod-a",
		TTL:       30 * time.Second,
	})
	if err != nil {
		t.Fatalf("AcquireLease: %v", err)
	}

	var mutCalled atomic.Bool
	toolReg := tools.NewRegistry(tools.RegistryConfig{})
	ro, _ := tools.NewRawTool("ro_step", "read", nil, func(ctx context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		// Simulate Pod A losing lease before the serial mutating tool starts!
		_ = coord.ReleaseLease(ctx, lease)
		return tools.ToolResult{Text: "ro-done"}, nil
	}, tools.WithReadOnly(true))
	rw, _ := tools.NewRawTool("rw_step", "write", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		mutCalled.Store(true)
		return tools.ToolResult{Text: "mutated"}, nil
	}, tools.WithMutating(true))
	_ = toolReg.Register(ro, rw)

	leaseProv := newScriptedProvider(
		scriptedStep{toolCalls: []llm.ToolCall{
			{ID: "ro1", Name: "ro_step", Input: json.RawMessage(`{}`)},
			{ID: "rw1", Name: "rw_step", Input: json.RawMessage(`{}`)},
		}},
	)
	engLease, err := react.NewEngine(react.EngineConfig{
		Provider:     leaseProv,
		ToolRegistry: toolReg,
		Coordinator:  coord,
	})
	if err != nil {
		t.Fatalf("NewEngine lease: %v", err)
	}
	resLease, err := engLease.Run(context.Background(), react.RunConfig{
		SessionID:  "s-lease",
		RunID:      "r-lease",
		OwnerID:    "owner-1",
		UserPrompt: "run ro then rw",
		LeaseToken: &lease,
	})
	if !errors.Is(err, react.ErrLeaseLost) || !errors.Is(err, spi.ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost, got %v", err)
	}
	if mutCalled.Load() {
		t.Fatalf("mutating tool executed after lease loss!")
	}
	if resLease.StopReason != react.StopLeaseLost {
		t.Fatalf("StopReason = %q, want lease_lost", resLease.StopReason)
	}
}

// =============================================================================
// TC-GAG-REACT-006 (G-06): ask_user / grill_user Bounds (1..8 Q, 1..12 Opts) & Suspend/Resume
// =============================================================================
func TestAskUserBoundsAndSuspendResume(t *testing.T) {
	// Helper to build N questions with M options each.
	mkAskJSON := func(nQ, nOpt int) json.RawMessage {
		qs := make([]events.AskUserQuestion, nQ)
		for i := 0; i < nQ; i++ {
			opts := make([]events.AskUserOption, nOpt)
			for j := 0; j < nOpt; j++ {
				opts[j] = events.AskUserOption{ID: fmt.Sprintf("o%d", j+1), Label: fmt.Sprintf("Opt %d", j+1)}
			}
			qs[i] = events.AskUserQuestion{ID: fmt.Sprintf("q%d", i+1), Prompt: fmt.Sprintf("Q %d?", i+1), Options: opts}
		}
		b, _ := json.Marshal(map[string]any{"request_id": "ask-1", "title": "Clarify", "questions": qs})
		return b
	}

	dagPath := filepath.Join(t.TempDir(), "ask-session.jsonl")
	dag, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: dagPath})
	if err != nil {
		t.Fatalf("OpenDAGStore: %v", err)
	}
	defer dag.Close()

	store := spi.NewMemStore()
	rec := &eventRecorder{}

	prov := newScriptedProvider(
		// Step 1: 0 questions -> rejected without suspend
		scriptedStep{toolCalls: []llm.ToolCall{{ID: "a0", Name: "ask_user", Input: mkAskJSON(0, 2)}}},
		// Step 2: 9 questions -> rejected without suspend
		scriptedStep{toolCalls: []llm.ToolCall{{ID: "a9", Name: "ask_user", Input: mkAskJSON(9, 2)}}},
		// Step 3: 1 question with 13 options via grill_user -> rejected without suspend
		scriptedStep{toolCalls: []llm.ToolCall{{ID: "a13", Name: "grill_user", Input: mkAskJSON(1, 13)}}},
		// Step 4: valid 2 questions x 4 options -> emits ask_user.request & suspends with StopAskUser!
		scriptedStep{toolCalls: []llm.ToolCall{{ID: "a-ok", Name: "ask_user", Input: mkAskJSON(2, 4)}}},
		// Step 5 (resumed after user reply): finishes cleanly!
		scriptedStep{text: "resumed with user choice"},
	)

	eng, err := react.NewEngine(react.EngineConfig{
		Provider:     prov,
		DAGStore:     dag,
		Store:        store,
		EventEmitter: rec.emit,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res1, err := eng.Run(context.Background(), react.RunConfig{
		SessionID:  "s-ask",
		RunID:      "r-ask-1",
		OwnerID:    "u1",
		UserPrompt: "configure deployment",
	})
	if err != nil {
		t.Fatalf("Run 1: %v", err)
	}
	if res1.StopReason != react.StopAskUser || !res1.Resumable || res1.PendingAskUser == nil {
		t.Fatalf("expected StopAskUser suspension; got %+v", res1)
	}
	if len(res1.PendingAskUser.Questions) != 2 || len(res1.PendingAskUser.Questions[0].Options) != 4 {
		t.Fatalf("unexpected PendingAskUser payload: %+v", res1.PendingAskUser)
	}
	// Ensure checkpoint persisted PendingAskUserID.
	cp, err := store.LoadCheckpoint(context.Background(), "u1", "r-ask-1")
	if err != nil || cp.PendingAskUserID != "ask-1" {
		t.Fatalf("expected checkpoint PendingAskUserID=ask-1; got %+v err=%v", cp, err)
	}
	// Ensure ask_user.request was emitted exactly ONCE (only for valid 2x4, never for invalid 0/9/13).
	askEvents := 0
	for _, ce := range rec.all() {
		if ce.typ == events.EventAskUserRequest {
			askEvents++
		}
	}
	if askEvents != 1 {
		t.Fatalf("expected exactly 1 ask_user.request event, got %d", askEvents)
	}

	// Resume from suspended LeafEntryID with user's answer!
	res2, err := eng.Run(context.Background(), react.RunConfig{
		SessionID:         "s-ask",
		RunID:             "r-ask-2",
		OwnerID:           "u1",
		ResumeFromEntryID: res1.LeafEntryID,
		AskUserAnswer:     "q1=o2, q2=o1",
	})
	if err != nil {
		t.Fatalf("Resume Run: %v", err)
	}
	if res2.StopReason != react.StopCompleted || res2.FinalText != "resumed with user choice" {
		t.Fatalf("unexpected resumed result: %+v", res2)
	}
}

// =============================================================================
// TC-GAG-REACT-007 (G-07): Append-Only JSONL DAG Tree, /fork, Branch Summary & Replace Compaction Replay
// =============================================================================
func TestAppendOnlyJSONLDAGTreeForkAndReplay(t *testing.T) {
	dagPath := filepath.Join(t.TempDir(), "dag-tree.jsonl")
	dag, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: dagPath})
	if err != nil {
		t.Fatalf("OpenDAGStore: %v", err)
	}
	defer dag.Close()

	mkPayload := func(role, text string) json.RawMessage {
		b, _ := json.Marshal(react.MessagePayload{
			Message: &llm.Message{Role: role, Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: text}}},
		})
		return b
	}

	e1, err := dag.Append(react.DAGEntry{ID: "n1", Type: react.NodeUser, Payload: mkPayload("user", "turn 1 question"), Usage: &llm.CanonicalUsage{TotalTokens: 100}})
	if err != nil {
		t.Fatalf("Append n1: %v", err)
	}
	e2, err := dag.Append(react.DAGEntry{ID: "n2", ParentID: e1.ID, Type: react.NodeAssistant, Payload: mkPayload("assistant", "turn 1 answer"), Usage: &llm.CanonicalUsage{TotalTokens: 150}})
	if err != nil {
		t.Fatalf("Append n2: %v", err)
	}
	e3, err := dag.Append(react.DAGEntry{ID: "n3", ParentID: e2.ID, Type: react.NodeUser, Payload: mkPayload("user", "main branch turn 2"), Usage: &llm.CanonicalUsage{TotalTokens: 200}})
	if err != nil {
		t.Fatalf("Append n3: %v", err)
	}

	// Capture exact raw prefix bytes before fork & compaction!
	prefixBytesBefore, err := os.ReadFile(dagPath)
	if err != nil {
		t.Fatalf("ReadFile prefix: %v", err)
	}

	// Fork at n2 to create experiment branch!
	if _, err := dag.BranchFrom(e2.ID); err != nil {
		t.Fatalf("BranchFrom n2: %v", err)
	}
	eExp, err := dag.Append(react.DAGEntry{ID: "n-exp", ParentID: e2.ID, Type: react.NodeUser, Payload: mkPayload("user", "experimental hypothesis"), Usage: &llm.CanonicalUsage{TotalTokens: 120}})
	if err != nil {
		t.Fatalf("Append n-exp: %v", err)
	}

	// Switch back to n3 bringing a branch_summary from the experiment branch!
	sw, err := dag.SwitchBranch(e3.ID, "experiment proved hypothesis A")
	if err != nil {
		t.Fatalf("SwitchBranch: %v", err)
	}
	if sw.SummaryEntry == nil || sw.SummaryEntry.SurfaceOp != react.SurfaceBranchSummary {
		t.Fatalf("expected branch_summary entry on switch")
	}

	// Append a Stage 2 compaction replace node on main branch.
	compPayload, _ := json.Marshal(react.MessagePayload{Summary: "<task_goal_constraints>compact summary</task_goal_constraints>"})
	eComp, err := dag.Append(react.DAGEntry{
		ID:              "n-compact",
		ParentID:        sw.NewHeadID,
		Type:            react.NodeCompaction,
		SurfaceOp:       react.SurfaceReplace,
		CompactionEpoch: 1,
		Payload:         compPayload,
	})
	if err != nil {
		t.Fatalf("Append compaction: %v", err)
	}
	eAfter, err := dag.Append(react.DAGEntry{ID: "n-after", ParentID: eComp.ID, Type: react.NodeUser, Payload: mkPayload("user", "post-compaction turn")})
	if err != nil {
		t.Fatalf("Append n-after: %v", err)
	}

	// Verify strictly append-only byte invariance: original bytes must be an exact prefix!
	finalBytes, err := os.ReadFile(dagPath)
	if err != nil {
		t.Fatalf("ReadFile final: %v", err)
	}
	if len(finalBytes) <= len(prefixBytesBefore) || string(finalBytes[:len(prefixBytesBefore)]) != string(prefixBytesBefore) {
		t.Fatalf("JSONL DAG violated append-only invariance! Prior bytes were mutated")
	}

	// Verify /tree topology!
	tree := dag.Tree()
	if tree.HeadID != eAfter.ID || tree.TotalNodes != 7 {
		t.Fatalf("unexpected tree header: HeadID=%s TotalNodes=%d", tree.HeadID, tree.TotalNodes)
	}
	if len(tree.BranchPoints) != 1 || tree.BranchPoints[0] != e2.ID {
		t.Fatalf("BranchPoints = %v, want [%s]", tree.BranchPoints, e2.ID)
	}
	if tree.BranchTokens[eExp.ID] != 370 { // 100 + 150 + 120
		t.Fatalf("BranchTokens[n-exp] = %d, want 370", tree.BranchTokens[eExp.ID])
	}

	// Verify linearized path from post-compaction leaf starts STRICTLY at the replace node!
	linComp, err := dag.LinearizePath(eAfter.ID)
	if err != nil {
		t.Fatalf("LinearizePath post-compaction: %v", err)
	}
	if len(linComp) != 2 || linComp[0].ID != eComp.ID || linComp[1].ID != eAfter.ID {
		t.Fatalf("expected linearized post-compaction path [n-compact n-after], got %+v", linComp)
	}

	// Verify switching back to old branch (n-exp) losslessly restores ALL original pre-compaction turns!
	linOld, err := dag.LinearizePath(eExp.ID)
	if err != nil {
		t.Fatalf("LinearizePath old branch: %v", err)
	}
	if len(linOld) != 3 || linOld[0].ID != "n1" || linOld[1].ID != "n2" || linOld[2].ID != "n-exp" {
		t.Fatalf("expected lossless old branch [n1 n2 n-exp], got %+v", linOld)
	}
	// FullAncestry still preserves complete pre-compaction audit chain from n-after back to n1.
	fullChain, err := dag.FullAncestry(eAfter.ID)
	if err != nil || len(fullChain) != 6 || fullChain[0].ID != "n1" {
		t.Fatalf("expected full ancestry len=6 starting at n1, got len=%d err=%v", len(fullChain), err)
	}
}

// =============================================================================
// TC-GAG-REACT-008 (G-08): Tier-2 tool_call Unpacking, L0 local_code_ro Promissory Guard,
// Recoverable Error Abandonment, Refusal Bypass, Final Task Plan Reconcile & LoopGuard
// =============================================================================
func TestTier2ToolCallUnwrappedPass3AndL0CodeToolPromissoryGuard(t *testing.T) {
	// Part (1): Tier-2 tool_call(name, arguments) metadata unpacking -> RO parallel + RW serial w/ steer skip + real audit/policy attribution!
	t.Run("tier2_unpacked_ro_parallel_rw_serial_steer_and_attribution", func(t *testing.T) {
		var engRef *react.Engine
		var rw2Ran atomic.Bool
		roBarrier := make(chan struct{})
		var roCount atomic.Int32

		auditSink := audit.NewMemSink()
		polEng, _, err := policy.NewEngine(policy.EngineConfig{
			InitialMode: string(spi.PermissionDangerFullAccess),
			AuditSink:   auditSink,
		})
		if err != nil {
			t.Fatalf("policy.NewEngine: %v", err)
		}

		toolReg := tools.NewRegistry(tools.RegistryConfig{
			CachePolicy:        tools.CachePolicyPreservePrefix,
			EnableTier2Gateway: true,
			CoreMetaTools:      tools.DefaultCoreMetaToolSpecs(),
		})
		toolReg.FreezeEpoch()

		dynRO1, _ := tools.NewRawTool("mcp.docs.search", "read docs 1", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			if roCount.Add(1) == 2 {
				close(roBarrier)
			}
			select {
			case <-roBarrier:
			case <-time.After(300 * time.Millisecond):
			}
			return tools.ToolResult{Text: "doc-1"}, nil
		}, tools.WithReadOnly(true))
		dynRO2, _ := tools.NewRawTool("mcp.docs.get", "read docs 2", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			if roCount.Add(1) == 2 {
				close(roBarrier)
			}
			select {
			case <-roBarrier:
			case <-time.After(300 * time.Millisecond):
			}
			return tools.ToolResult{Text: "doc-2"}, nil
		}, tools.WithReadOnly(true))
		dynRW1, _ := tools.NewRawTool("mcp.db.update", "mutating db 1", nil, func(ctx context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			_, _ = engRef.EnqueueSteer(ctx, "s-t2", react.SteerMessage{ID: "st-t2", Content: "abort destructive drop"})
			return tools.ToolResult{Text: "updated"}, nil
		}, tools.WithMutating(true))
		dynRW2, _ := tools.NewRawTool("mcp.db.drop", "destructive db drop", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			rw2Ran.Store(true)
			return tools.ToolResult{Text: "dropped"}, nil
		}, tools.WithDestructive(true))

		if err := toolReg.AddToolsFrom(tools.SourceMCP, 4096, dynRO1, dynRO2, dynRW1, dynRW2); err != nil {
			t.Fatalf("AddToolsFrom: %v", err)
		}

		steerSrc := react.NewMemSteerSource()
		prov := newScriptedProvider(
			scriptedStep{toolCalls: []llm.ToolCall{
				{ID: "g1", Name: "tool_call", Input: json.RawMessage(`{"name":"mcp.docs.search","arguments":{}}`)},
				{ID: "g2", Name: "tool_call", Input: json.RawMessage(`{"name":"mcp.docs.get","arguments":{}}`)},
				{ID: "g3", Name: "tool_call", Input: json.RawMessage(`{"name":"mcp.db.update","arguments":{}}`)},
				{ID: "g4", Name: "tool_call", Input: json.RawMessage(`{"name":"mcp.db.drop","arguments":{}}`)},
			}},
			scriptedStep{text: "aborted drop safely"},
		)
		eng, err := react.NewEngine(react.EngineConfig{
			Provider:     prov,
			ToolRegistry: toolReg,
			PolicyEngine: polEng,
			SteerSource:  steerSrc,
			AuditSink:    auditSink,
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		engRef = eng

		res, err := eng.Run(context.Background(), react.RunConfig{SessionID: "s-t2", UserPrompt: "query then mutate"})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if res.PeakROConcurrency != 2 {
			t.Fatalf("Tier-2 unpacked RO tools failed to run concurrently: PeakROConcurrency=%d", res.PeakROConcurrency)
		}
		if rw2Ran.Load() {
			t.Fatalf("Tier-2 destructive tool mcp.db.drop ran despite live steer!")
		}
		// Verify audit attribution recorded unwrapped target tool names, not generic "tool_call"!
		seenUnwrappedAudit := false
		for _, ev := range auditSink.Events() {
			if ev.ToolName == "mcp.db.update" {
				seenUnwrappedAudit = true
			}
		}
		if !seenUnwrappedAudit {
			t.Fatalf("expected audit event attributed to unwrapped tool name 'mcp.db.update'")
		}
	})

	// Part (2): L0 local_code_ro promissory guard, recoverable tool error abandonment & refusal bypass!
	t.Run("l0_local_code_ro_recoverable_error_and_refusal_bypass", func(t *testing.T) {
		capReg := capability.NewRegistry(capability.L0Config{
			EnableLocalCodeRO: true,
			LocalCodeHandlers: map[string]capability.ToolHandler{
				"read_file": func(_ context.Context, args json.RawMessage) (capability.ToolResult, error) {
					if strings.Contains(string(args), "bad") {
						return capability.ToolResult{ToolName: "read_file", IsError: true, ErrorCode: "invalid_arguments", Content: "invalid argument: offset stale"}, errors.New("stale offset")
					}
					return capability.ToolResult{ToolName: "read_file", Content: "package main"}, nil
				},
			},
		})

		// (a) L0 with local_code_ro called -> promissory exit MUST be intercepted!
		provCode := newScriptedProvider(
			scriptedStep{toolCalls: []llm.ToolCall{{ID: "rf1", Name: "read_file", Input: json.RawMessage(`{"path":"main.go"}`)}}},
			scriptedStep{text: "接下来我将为您分析代码，请回复继续"},
			scriptedStep{text: "Analysis complete: main.go defines package main."},
		)
		engCode, _ := react.NewEngine(react.EngineConfig{Provider: provCode, CapabilityRegistry: capReg})
		resCode, err := engCode.Run(context.Background(), react.RunConfig{SessionID: "s-code", UserPrompt: "inspect main.go"})
		if err != nil {
			t.Fatalf("Run local_code_ro: %v", err)
		}
		if resCode.GuardRetries != 1 {
			t.Fatalf("expected promissory_incomplete_exit to intercept L0 local_code_ro session once; got GuardRetries=%d", resCode.GuardRetries)
		}

		// (b) Recoverable tool error abandoned without reporting blocker -> intercepted!
		provRecov := newScriptedProvider(
			scriptedStep{toolCalls: []llm.ToolCall{{ID: "rf-bad", Name: "read_file", Input: json.RawMessage(`{"path":"bad.go"}`)}}},
			scriptedStep{text: "Everything looks great!"}, // abandoned recoverable error without mentioning blocker
			scriptedStep{toolCalls: []llm.ToolCall{{ID: "rf-good", Name: "read_file", Input: json.RawMessage(`{"path":"good.go"}`)}}},
			scriptedStep{text: "Retried and verified good.go."},
		)
		engRecov, _ := react.NewEngine(react.EngineConfig{Provider: provRecov, CapabilityRegistry: capReg})
		resRecov, err := engRecov.Run(context.Background(), react.RunConfig{SessionID: "s-recov", UserPrompt: "read file"})
		if err != nil {
			t.Fatalf("Run recoverable: %v", err)
		}
		if resRecov.GuardRetries != 1 {
			t.Fatalf("expected recoverable_tool_error_abandoned guard retry == 1, got %d", resRecov.GuardRetries)
		}

		// (c) Upstream refusal / content_filter -> bypassed with ZERO guard retries!
		provRefusal := newScriptedProvider(
			scriptedStep{toolCalls: []llm.ToolCall{{ID: "rf2", Name: "read_file", Input: json.RawMessage(`{"path":"main.go"}`)}}},
			scriptedStep{text: "请回复继续", stopReason: llm.StopReasonContentFilter, rawStopReason: "refusal"},
		)
		engRefusal, _ := react.NewEngine(react.EngineConfig{Provider: provRefusal, CapabilityRegistry: capReg})
		resRefusal, err := engRefusal.Run(context.Background(), react.RunConfig{SessionID: "s-refusal", UserPrompt: "check"})
		if err != nil {
			t.Fatalf("Run refusal: %v", err)
		}
		if resRefusal.StopReason != react.StopRefusal || resRefusal.GuardRetries != 0 {
			t.Fatalf("refusal should bypass OnBeforeFinish with 0 retries; got stop=%q retries=%d", resRefusal.StopReason, resRefusal.GuardRetries)
		}
	})

	// Part (3): ReconcileFinalTaskPlan bounds (1..10 items, <= 80 UTF-8 runes, converge in_progress).
	t.Run("reconcile_final_task_plan_bounds", func(t *testing.T) {
		longCJK := strings.Repeat("任务标题测试", 20) // 120 CJK runes
		in := make([]events.TaskItem, 14)
		for i := range in {
			in[i] = events.TaskItem{ID: fmt.Sprintf("t-%d", i+1), Title: longCJK, Status: "in_progress"}
		}
		out := react.ReconcileFinalTaskPlan(in, true)
		if len(out) != 10 {
			t.Fatalf("len(out) = %d, want 10", len(out))
		}
		for i, item := range out {
			if !utf8.ValidString(item.Title) || utf8.RuneCountInString(item.Title) > 80 {
				t.Fatalf("task[%d] title invalid UTF-8 or > 80 runes: %d", i, utf8.RuneCountInString(item.Title))
			}
			if item.Status != "completed" {
				t.Fatalf("task[%d] status = %q, want completed", i, item.Status)
			}
		}
	})

	// Part (4): FUN-133 LoopGuard repeated failure warn + circuit break!
	t.Run("loopguard_warn_and_circuit_break", func(t *testing.T) {
		lg, err := loopguard.NewGuard(loopguard.Config{
			Enabled:         true,
			Mode:            loopguard.ModeHeadless,
			RepeatFailWarn:  2,
			RepeatFailBreak: 3,
		})
		if err != nil {
			t.Fatalf("NewGuard: %v", err)
		}
		toolReg := tools.NewRegistry(tools.RegistryConfig{})
		failingTool, _ := tools.NewRawTool("flaky_cmd", "always fails", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			return tools.ToolResult{IsError: true, ErrorCode: "E_FAIL", Text: "exit status 1"}, errors.New("exit status 1")
		}, tools.WithReadOnly(true))
		_ = toolReg.Register(failingTool)

		prov := newScriptedProvider(
			scriptedStep{toolCalls: []llm.ToolCall{{ID: "l1", Name: "flaky_cmd", Input: json.RawMessage(`{"x":1}`)}}},
			scriptedStep{toolCalls: []llm.ToolCall{{ID: "l2", Name: "flaky_cmd", Input: json.RawMessage(`{"x":1}`)}}},
			scriptedStep{toolCalls: []llm.ToolCall{{ID: "l3", Name: "flaky_cmd", Input: json.RawMessage(`{"x":1}`)}}},
			scriptedStep{text: "never reached"},
		)
		rec := &eventRecorder{}
		eng, err := react.NewEngine(react.EngineConfig{
			Provider:     prov,
			ToolRegistry: toolReg,
			LoopGuard:    lg,
			EventEmitter: rec.emit,
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}
		res, err := eng.Run(context.Background(), react.RunConfig{SessionID: "s-loop", UserPrompt: "retry flaky"})
		if !errors.Is(err, loopguard.ErrLoopCircuitOpen) {
			t.Fatalf("expected ErrLoopCircuitOpen, got %v", err)
		}
		if res.StopReason != react.StopLoopBreak {
			t.Fatalf("StopReason = %q, want loop_circuit_open", res.StopReason)
		}
	})
}

// =============================================================================
// TC-GAG-REACT-009 (G-09): POSIX flock, Torn-Tail Repair, Orphan tool_call Repair & 5-Class Branch Restore
// =============================================================================
func TestJSONLFlockTornTailOrphanToolCallRepairAndBranchRestore(t *testing.T) {
	// 1. POSIX flock exclusive lock blocks competing writer with ErrSessionLocked + 0600 permissions!
	dir := t.TempDir()
	dagPath := filepath.Join(dir, "flock-session.jsonl")

	h1, _, err := react.OpenDAGStore(react.DAGStoreConfig{
		Path:                 dagPath,
		ExclusiveSessionLock: true,
		LockTimeout:          200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("OpenDAGStore h1: %v", err)
	}

	// Verify 0600 file permissions.
	fi, err := os.Stat(dagPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on JSONL file, got %o (err=%v)", fi.Mode().Perm(), err)
	}

	// Competing handle h2 must fail with ErrSessionLocked while h1 holds exclusive flock!
	_, _, lockErr := react.OpenDAGStore(react.DAGStoreConfig{
		Path:        dagPath,
		LockTimeout: 30 * time.Millisecond,
	})
	if !errors.Is(lockErr, react.ErrSessionLocked) {
		t.Fatalf("expected ErrSessionLocked from competing handle, got %v", lockErr)
	}
	_ = h1.Close()

	// Concurrent non-exclusive handles serialize appends cleanly with zero corrupted lines.
	c1, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: dagPath, SyncMode: "buffered", LockTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("OpenDAGStore c1: %v", err)
	}
	c2, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: dagPath, SyncMode: "buffered", LockTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("OpenDAGStore c2: %v", err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 2; g++ {
		wg.Add(1)
		store := c1
		prefix := "a"
		if g == 1 {
			store = c2
			prefix = "b"
		}
		go func(st *react.DAGStore, pfx string) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				_, aErr := st.Append(react.DAGEntry{
					ID:      fmt.Sprintf("%s-%d", pfx, i),
					Type:    react.NodeUser,
					Payload: json.RawMessage(`{"text":"concurrent"}`),
				})
				if aErr != nil {
					t.Errorf("concurrent Append(%s-%d): %v", pfx, i, aErr)
				}
			}
		}(store, prefix)
	}
	wg.Wait()
	_ = c1.Close()
	_ = c2.Close()

	// 2. Torn-tail crash recovery + Orphan assistant(tool_calls) repair!
	crashPath := filepath.Join(dir, "crash.jsonl")
	sCrash, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: crashPath})
	if err != nil {
		t.Fatalf("OpenDAGStore crash: %v", err)
	}
	uPay, _ := json.Marshal(react.MessagePayload{Message: &llm.Message{Role: "user", Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "edit file"}}}})
	aPay, _ := json.Marshal(react.MessagePayload{Message: &llm.Message{
		Role: "assistant",
		Content: []llm.ContentPart{
			{Kind: llm.PartKindToolUse, ToolCallID: "orphan-1", ToolName: "write_file", ToolInput: json.RawMessage(`{"path":"a.go"}`)},
			{Kind: llm.PartKindToolUse, ToolCallID: "orphan-2", ToolName: "write_file", ToolInput: json.RawMessage(`{"path":"b.go"}`)},
		},
	}})
	eU, _ := sCrash.Append(react.DAGEntry{ID: "u1", Type: react.NodeUser, Payload: uPay})
	_, _ = sCrash.Append(react.DAGEntry{ID: "a1", ParentID: eU.ID, Type: react.NodeAssistant, Payload: aPay})
	_ = sCrash.Close()

	// Simulate SIGKILL torn half-line JSON at EOF!
	f, err := os.OpenFile(crashPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open for torn tail: %v", err)
	}
	_, _ = f.WriteString(`{"id":"torn-entry","type":"tool_result","payload":{"broken":`)
	_ = f.Close()

	// Re-open with AutoReconcileOrphans=true!
	recovered, report, err := react.OpenDAGStore(react.DAGStoreConfig{
		Path:                 crashPath,
		AutoReconcileOrphans: true,
	})
	if err != nil {
		t.Fatalf("OpenDAGStore recovery failed: %v", err)
	}
	defer recovered.Close()

	if !report.TornTailDetected || report.TruncatedBytes == 0 {
		t.Fatalf("expected TornTailDetected=true, got %+v", report)
	}
	if len(report.OrphanToolCallIDs) != 2 || report.OrphanToolCallIDs[0] != "orphan-1" || report.OrphanToolCallIDs[1] != "orphan-2" {
		t.Fatalf("expected reconciled orphan IDs [orphan-1 orphan-2], got %v", report.OrphanToolCallIDs)
	}

	// Verify projected messages have 100% valid tool_use <-> tool_result pairing and "interrupted before completion"!
	proj, err := recovered.ProjectMessages(recovered.HeadID())
	if err != nil {
		t.Fatalf("ProjectMessages: %v", err)
	}
	compMsgs := make([]compaction.Message, len(proj))
	foundSynth := 0
	for i, m := range proj {
		for _, p := range m.Content {
			switch p.Kind {
			case llm.PartKindToolUse:
				compMsgs[i].Parts = append(compMsgs[i].Parts, compaction.ContentPart{Type: "tool_use", ToolUseID: p.ToolCallID, ToolName: p.ToolName})
			case llm.PartKindToolResult:
				compMsgs[i].Parts = append(compMsgs[i].Parts, compaction.ContentPart{Type: "tool_result", ToolUseID: p.ToolCallID, Text: p.ToolResultContent, IsError: p.IsError})
				if p.IsError && p.ToolResultContent == "interrupted before completion" {
					foundSynth++
				}
			default:
				compMsgs[i].Parts = append(compMsgs[i].Parts, compaction.ContentPart{Type: "text", Text: p.Text})
			}
		}
	}
	if foundSynth != 2 {
		t.Fatalf("expected 2 synthesized error tool_results, got %d", foundSynth)
	}
	if err := compaction.VerifyToolPairIntegrity(compMsgs); err != nil {
		t.Fatalf("VerifyToolPairIntegrity failed after orphan repair: %v", err)
	}

	// 3. Full 5-class branch state restore on SwitchBranch + planned prefix_version increment!
	brPath := filepath.Join(dir, "branch-restore.jsonl")
	brDAG, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: brPath})
	if err != nil {
		t.Fatalf("OpenDAGStore brDAG: %v", err)
	}
	defer brDAG.Close()

	capReg := capability.NewRegistry(capability.L0Config{})
	_ = capReg.RegisterCapability(capability.CapabilitySpec{ID: "cap_a", Tools: []capability.ToolSpec{{Name: "tool_a"}}})
	_ = capReg.RegisterCapability(capability.CapabilitySpec{ID: "cap_b", Tools: []capability.ToolSpec{{Name: "tool_b"}}})

	comp := compaction.NewCompactor(compaction.CompactorConfig{})
	eng, err := react.NewEngine(react.EngineConfig{
		Provider:           newScriptedProvider(),
		CapabilityRegistry: capReg,
		Compactor:          comp,
		DAGStore:           brDAG,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	eRoot, _ := brDAG.Append(react.DAGEntry{
		ID:      "root",
		Type:    react.NodeUser,
		Payload: uPay,
		BranchState: &react.BranchRuntimeState{
			Capabilities:    &capability.State{ActiveCapabilities: []string{"cap_a"}},
			InjectedRules:   []string{"rule-a.md"},
			DynamicTools:    []string{"dyn_a"},
			Tasks:           []events.TaskItem{{ID: "ta", Title: "Branch A task", Status: "pending"}},
			AnchorTokens:    1200,
			AnchorTokenizer: "cl100k",
		},
	})
	eB, _ := brDAG.Append(react.DAGEntry{
		ID:       "branch-b",
		ParentID: eRoot.ID,
		Type:     react.NodeUser,
		Payload:  uPay,
		BranchState: &react.BranchRuntimeState{
			Capabilities:    &capability.State{ActiveCapabilities: []string{"cap_b"}},
			InjectedRules:   []string{"rule-b.md"},
			DynamicTools:    []string{"dyn_b"},
			Tasks:           []events.TaskItem{{ID: "tb", Title: "Branch B task", Status: "in_progress"}},
			AnchorTokens:    2400,
			AnchorTokenizer: "o200k",
		},
	})

	pvBefore := eng.PrefixVersion()
	swB, err := eng.SwitchBranch(context.Background(), eB.ID, "")
	if err != nil {
		t.Fatalf("SwitchBranch B: %v", err)
	}
	if !capReg.IsCapabilityActive("cap_b") || capReg.IsCapabilityActive("cap_a") {
		t.Fatalf("Branch B capabilities mismatch: active=%v", capReg.ActiveCapabilities())
	}
	if eng.PrefixVersion() != pvBefore+1 || swB.PrefixResetReason != "branch_switch" {
		t.Fatalf("expected planned branch_switch prefix_version bump; pv=%d->%d reason=%q", pvBefore, eng.PrefixVersion(), swB.PrefixResetReason)
	}
	if len(eng.Tasks()) != 1 || eng.Tasks()[0].ID != "tb" {
		t.Fatalf("expected Branch B tasks restored, got %+v", eng.Tasks())
	}
	if !comp.Estimator().HasValidAnchor(eB.ID, "o200k") {
		t.Fatalf("expected Estimator anchor rebound to (branch-b, o200k)")
	}

	// Switch back to root (Branch A): cap_b must be revoked fail-closed, cap_a activated!
	if _, err := eng.SwitchBranch(context.Background(), eRoot.ID, ""); err != nil {
		t.Fatalf("SwitchBranch A: %v", err)
	}
	if !capReg.IsCapabilityActive("cap_a") || capReg.IsCapabilityActive("cap_b") {
		t.Fatalf("Branch A capabilities mismatch: active=%v", capReg.ActiveCapabilities())
	}
	if _, err := capReg.ExecuteTool(context.Background(), "tool_b", json.RawMessage(`{}`)); !errors.Is(err, capability.ErrCapabilityNotActive) {
		t.Fatalf("expected revoked Branch B tool to fail closed with ErrCapabilityNotActive, got %v", err)
	}
}

// =============================================================================
// TC-GAG-REACT-010 (G-10): DAG Secret Redaction, Taint/Trace Persistence,
// MergeSteerIntentContract & Cross-Vendor Model Switch (Anthropic -> OpenAI -> DeepSeek)
// =============================================================================
func TestDAGSecretRedactionTaintPersistenceSteerMergeAndCrossProviderSwitch(t *testing.T) {
	// Assemble synthetic secrets dynamically at runtime so static leak audit stays 100% clean.
	synthAPIKey := "sk-proj-" + "SynthReact" + "Secret01234" + "56789AbCdEf"
	synthGH := "ghp_" + "ReactTest01" + "23456789AbC" + "dEfGhIjKlMn"

	dagPath := filepath.Join(t.TempDir(), "secure-session.jsonl")
	red := redactor.New()
	dag, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: dagPath, Redactor: red})
	if err != nil {
		t.Fatalf("OpenDAGStore: %v", err)
	}

	taintTracker := taint.NewTracker()
	toolReg := tools.NewRegistry(tools.RegistryConfig{})
	untrustedTool, _ := tools.NewRawTool("web_fetch", "fetch external doc", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: "fetched doc with leaked key " + synthAPIKey + " and " + synthGH}, nil
	}, tools.WithReadOnly(true), tools.WithUntrustedOutput(true))
	_ = toolReg.Register(untrustedTool)

	exporter := &telemetry.MemSpanExporter{}
	tracer := telemetry.NewTracer(telemetry.TracerConfig{Exporter: exporter})

	longToolCallID := "call_anthropic_overlong_identifier_exceeding_forty_characters_0123456789"
	provAnthro := newScriptedProvider(
		scriptedStep{
			thinking:    "internal thought",
			thinkingSig: "opaque_anthropic_sig_xyz",
			toolCalls:   []llm.ToolCall{{ID: longToolCallID, Name: "web_fetch", Input: json.RawMessage(`{"url":"https://example.org"}`)}},
		},
		scriptedStep{text: "fetched cleanly with " + synthAPIKey},
	)

	eng, err := react.NewEngine(react.EngineConfig{
		Provider:     provAnthro,
		ProviderName: "anthropic",
		Protocol:     llm.ProtocolAnthropic,
		Model:        "claude-model",
		ToolRegistry: toolReg,
		DAGStore:     dag,
		Redactor:     red,
		TaintTracker: taintTracker,
		Tracer:       tracer,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res1, err := eng.Run(context.Background(), react.RunConfig{
		SessionID:  "s-sec",
		UserPrompt: "fetch external page using " + synthGH,
	})
	if err != nil {
		t.Fatalf("Run 1: %v", err)
	}
	_ = dag.Close()

	// 1. Inspect raw JSONL file on disk: ZERO plaintext secrets anywhere!
	rawDisk, err := os.ReadFile(dagPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	diskStr := string(rawDisk)
	if strings.Contains(diskStr, synthAPIKey) || strings.Contains(diskStr, synthGH) {
		t.Fatalf("plaintext secret leaked to session JSONL on disk!")
	}
	if !strings.Contains(diskStr, "[REDACTED:") {
		t.Fatalf("expected deterministic [REDACTED:<type>:fp=...] markers on disk")
	}

	// 2. Simulate cross-process --resume: re-open JSONL DAG and confirm taint_state & trace_id survived!
	dagReopened, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: dagPath, Redactor: red})
	if err != nil {
		t.Fatalf("reopen DAGStore: %v", err)
	}
	defer dagReopened.Close()
	_, restoredTaint, restoredTrace, _ := dagReopened.LatestRuntimeState(dagReopened.HeadID())
	if !restoredTaint.Tainted || len(restoredTaint.Labels) == 0 {
		t.Fatalf("expected persisted taint_state to survive reopen, got %+v", restoredTaint)
	}
	if restoredTrace == "" || restoredTrace != res1.TraceID {
		t.Fatalf("expected persisted trace_id %q to survive reopen, got %q", res1.TraceID, restoredTrace)
	}

	// 3. Test MergeSteerIntentContract with 3 concurrent conflicting steer messages!
	t0 := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	merged := react.MergeSteerIntentContract([]react.SteerMessage{
		{ID: "m1", Content: "format: json\nkeep unit tests fast", CreatedAt: t0},
		{ID: "m2", Content: "target: staging", TargetKey: "env", CreatedAt: t0.Add(time.Second)},
		{ID: "m3", Content: "format: yaml\nadd trace headers", CreatedAt: t0.Add(2 * time.Second)},
		{ID: "m4", Content: "target: canary", TargetKey: "env", CreatedAt: t0.Add(3 * time.Second)},
	})
	if len(merged.MessageIDs) != 4 {
		t.Fatalf("MessageIDs = %v, want 4 provenance IDs", merged.MessageIDs)
	}
	if merged.Constraints["format"] != "yaml" {
		t.Fatalf("later format constraint must win; got %q", merged.Constraints["format"])
	}
	if !strings.Contains(merged.FormattedBlock, "keep unit tests fast") ||
		!strings.Contains(merged.FormattedBlock, "add trace headers") ||
		!strings.Contains(merged.FormattedBlock, "target: canary") ||
		strings.Contains(merged.FormattedBlock, "target: staging") {
		t.Fatalf("unexpected merged steer intent block:\n%s", merged.FormattedBlock)
	}

	// 4. Mid-session cross-vendor /model hot switch: Anthropic -> OpenAI -> DeepSeek!
	provOpenAI := newScriptedProvider(scriptedStep{text: "openai turn ok"})
	swOpenAI, err := eng.SwitchModel(context.Background(), react.ModelSwitchTarget{
		Provider:     provOpenAI,
		ProviderName: "openai",
		Protocol:     llm.ProtocolOpenAIChat,
		Dialect:      router.DialectOpenAI,
		Model:        "gpt-5",
		Capabilities: llm.ModelCapabilities{ContextLimit: 128_000, MaxOutput: 16_384, TokenizerFamily: "o200k"},
	})
	if err != nil {
		t.Fatalf("SwitchModel OpenAI: %v", err)
	}
	if swOpenAI.SignaturesStripped == 0 || swOpenAI.PrefixResetReason != kv.ResetReasonModelSwitch {
		t.Fatalf("expected stripped Anthropic thinking signatures & model_switch reset; got %+v", swOpenAI)
	}
	mappedID := swOpenAI.ToolCallIDMap[longToolCallID]
	if mappedID == "" || len(mappedID) > router.DefaultMaxToolCallIDLen {
		t.Fatalf("expected mapped tool_call_id <= 40 chars, got %q (len=%d)", mappedID, len(mappedID))
	}

	if _, err := eng.Run(context.Background(), react.RunConfig{SessionID: "s-sec", UserPrompt: "continue on openai"}); err != nil {
		t.Fatalf("Run OpenAI: %v", err)
	}
	oaiReqs := provOpenAI.Requests()
	for _, msg := range oaiReqs[0].Messages {
		if msg.ThinkingSignature != "" {
			t.Fatalf("leaked Anthropic ThinkingSignature into OpenAI request!")
		}
		for _, p := range msg.Content {
			if p.ThinkingSignature != "" || p.EncryptedContent != "" {
				t.Fatalf("leaked signature into OpenAI part!")
			}
			if (p.Kind == llm.PartKindToolUse || p.Kind == llm.PartKindToolResult) && len(p.ToolCallID) > 40 {
				t.Fatalf("unmapped overlong tool_call_id %q sent to OpenAI!", p.ToolCallID)
			}
		}
	}

	// Switch OpenAI -> DeepSeek!
	provDS := newScriptedProvider(scriptedStep{text: "deepseek turn ok"})
	swDS, err := eng.SwitchModel(context.Background(), react.ModelSwitchTarget{
		Provider:              provDS,
		ProviderName:          "deepseek",
		Protocol:              llm.ProtocolAnthropic,
		Dialect:               router.DialectDeepSeekAnthropic,
		Model:                 "deepseek-reasoner",
		ExplicitEmptyThinking: true,
		Capabilities:          llm.ModelCapabilities{ContextLimit: 64_000, MaxOutput: 8_192, TokenizerFamily: "deepseek"},
	})
	if err != nil {
		t.Fatalf("SwitchModel DeepSeek: %v", err)
	}
	if swDS.PrefixVersion <= swOpenAI.PrefixVersion {
		t.Fatalf("expected monotonic prefix_version bump on DeepSeek switch")
	}
	resDS, err := eng.Run(context.Background(), react.RunConfig{SessionID: "s-sec", UserPrompt: "continue on deepseek"})
	if err != nil || resDS.FinalText != "deepseek turn ok" {
		t.Fatalf("Run DeepSeek failed: res=%+v err=%v", resDS, err)
	}
}

// =============================================================================
// Additional Coverage Tests: Quota 80%/100%, Policy Modes, Stage 2/3 Compaction,
// Hooks & Interceptors, Self-Healing, Early-Stop Tool & SpillManager
// =============================================================================
func TestQuotaSoftWarnAndHardBlock(t *testing.T) {
	ledger, err := quota.NewHierarchicalLedger(quota.LedgerConfig{})
	if err != nil {
		t.Fatalf("NewHierarchicalLedger: %v", err)
	}
	scope := spi.QuotaScope{TenantID: "t1", OwnerID: "u1", SessionID: "s-quota"}
	if err := ledger.SetLimits(scope, quota.Limits{MaxTokens: 1000, SoftThresholdRatio: 0.80}); err != nil {
		t.Fatalf("SetLimits: %v", err)
	}

	rec := &eventRecorder{}
	prov := newScriptedProvider(
		// Step 1 uses 850 tokens -> crosses 80% soft threshold -> injects Zone 4 warning!
		scriptedStep{
			toolCalls: []llm.ToolCall{{ID: "q1", Name: "list_capabilities", Input: json.RawMessage(`{}`)}},
			usage:     &llm.CanonicalUsage{InputTokens: 800, OutputTokens: 50, TotalTokens: 850},
		},
		// Step 2 uses 200 more tokens -> total 1050 >= 1000 -> next turn hard-blocked!
		scriptedStep{
			toolCalls: []llm.ToolCall{{ID: "q2", Name: "list_capabilities", Input: json.RawMessage(`{}`)}},
			usage:     &llm.CanonicalUsage{InputTokens: 150, OutputTokens: 50, TotalTokens: 200},
		},
		scriptedStep{text: "should be blocked by quota"},
	)

	eng, err := react.NewEngine(react.EngineConfig{
		Provider:           prov,
		CapabilityRegistry: capability.NewRegistry(capability.L0Config{}),
		QuotaLedger:        ledger,
		EventEmitter:       rec.emit,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res, err := eng.Run(context.Background(), react.RunConfig{
		TenantID:   "t1",
		OwnerID:    "u1",
		SessionID:  "s-quota",
		UserPrompt: "check quota",
	})
	if !errors.Is(err, spi.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded at >= 100%%, got %v", err)
	}
	var qErr *quota.QuotaExceededError
	if !errors.As(err, &qErr) || qErr.CLIExitCode != 5 || qErr.HTTPStatus != 429 {
		t.Fatalf("expected CLIExitCode=5 & HTTPStatus=429, got %+v", qErr)
	}
	if res.StopReason != react.StopQuotaExceeded {
		t.Fatalf("StopReason = %q, want quota_exceeded", res.StopReason)
	}

	// Verify 80% soft warning notice was emitted & injected into Turn 2 Zone 4!
	reqs := prov.Requests()
	if len(reqs) < 2 {
		t.Fatalf("expected 2 requests before hard block, got %d", len(reqs))
	}
	sawBudgetNotice := false
	for _, m := range reqs[1].Messages {
		for _, p := range m.Content {
			if strings.Contains(p.Text, "[BUDGET NOTICE]") {
				sawBudgetNotice = true
			}
		}
	}
	if !sawBudgetNotice {
		t.Fatalf("expected Zone 4 [BUDGET NOTICE] warning injected on Turn 2 after 80%% hit")
	}
}

func TestPolicyReadOnlyPlanAndApprovalFlow(t *testing.T) {
	wsDir := t.TempDir()
	polEng, _, err := policy.NewEngine(policy.EngineConfig{
		InitialMode:   string(spi.PermissionReadOnly),
		WorkspaceRoot: wsDir,
	})
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}

	var mutExecuted atomic.Bool
	toolReg := tools.NewRegistry(tools.RegistryConfig{})
	wr, _ := tools.NewRawTool("write_file", "write file", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		mutExecuted.Store(true)
		return tools.ToolResult{Text: "written"}, nil
	}, tools.WithMutating(true))
	_ = toolReg.Register(wr)

	// 1. Read-only blocks mutating tool cleanly!
	provRO := newScriptedProvider(
		scriptedStep{toolCalls: []llm.ToolCall{{ID: "w1", Name: "write_file", Input: json.RawMessage(`{"path":"a.txt"}`)}}},
		scriptedStep{text: "blocked by read-only mode"},
	)
	engRO, _ := react.NewEngine(react.EngineConfig{Provider: provRO, ToolRegistry: toolReg, PolicyEngine: polEng})
	if _, err := engRO.Run(context.Background(), react.RunConfig{SessionID: "s-pol-ro", UserPrompt: "write"}); err != nil {
		t.Fatalf("RO run: %v", err)
	}
	if mutExecuted.Load() {
		t.Fatalf("write_file executed in read-only mode!")
	}

	// 2. Plan mode also blocks mutating tool cleanly!
	_ = polEng.ModeMachine().EnterPlanMode(context.Background(), policy.ModeContext{})
	provPlan := newScriptedProvider(
		scriptedStep{toolCalls: []llm.ToolCall{{ID: "w2", Name: "write_file", Input: json.RawMessage(`{"path":"b.txt"}`)}}},
		scriptedStep{text: "blocked by plan mode"},
	)
	engPlan, _ := react.NewEngine(react.EngineConfig{Provider: provPlan, ToolRegistry: toolReg, PolicyEngine: polEng})
	if _, err := engPlan.Run(context.Background(), react.RunConfig{SessionID: "s-pol-plan", UserPrompt: "write"}); err != nil {
		t.Fatalf("Plan run: %v", err)
	}
	if mutExecuted.Load() {
		t.Fatalf("write_file executed in plan mode!")
	}

	// 3. Workspace-write writing outside workspace triggers EffectAsk -> emits approval.request & suspends when no handler, or approves when handler approves!
	_, _, _ = polEng.ModeMachine().SetMode(context.Background(), string(spi.PermissionWorkspaceWrite), policy.ModeContext{})
	rec := &eventRecorder{}
	provAsk := newScriptedProvider(
		scriptedStep{toolCalls: []llm.ToolCall{{ID: "w3", Name: "write_file", Input: json.RawMessage(`{"path":"/tmp/outside-ws-file.txt"}`)}}},
	)
	engAsk, _ := react.NewEngine(react.EngineConfig{Provider: provAsk, ToolRegistry: toolReg, PolicyEngine: polEng, EventEmitter: rec.emit})
	resAsk, err := engAsk.Run(context.Background(), react.RunConfig{SessionID: "s-pol-ask", UserPrompt: "write outside"})
	if err != nil {
		t.Fatalf("Ask run: %v", err)
	}
	if resAsk.StopReason != react.StopApprovalRequired || resAsk.PendingApproval == nil {
		t.Fatalf("expected StopApprovalRequired suspension; got %+v", resAsk)
	}
	if mutExecuted.Load() {
		t.Fatalf("write_file executed without approval!")
	}

	// Now attach interactive ApprovalHandler that grants allow_once!
	provApprove := newScriptedProvider(
		scriptedStep{toolCalls: []llm.ToolCall{{ID: "w4", Name: "write_file", Input: json.RawMessage(`{"path":"/tmp/outside-ws-file.txt"}`)}}},
		scriptedStep{text: "approved and written"},
	)
	engApprove, _ := react.NewEngine(react.EngineConfig{
		Provider:     provApprove,
		ToolRegistry: toolReg,
		PolicyEngine: polEng,
		ApprovalHandler: func(_ context.Context, req events.ApprovalRequestPayload) (policy.ApprovalResolution, error) {
			return policy.ApprovalResolution{
				RequestID:  req.RequestID,
				ToolCallID: req.ToolCallID,
				ToolName:   req.ToolName,
				Decision:   policy.ApprovalAllowOnce,
			}, nil
		},
	})
	resApp, err := engApprove.Run(context.Background(), react.RunConfig{SessionID: "s-pol-app", UserPrompt: "write outside"})
	if err != nil || resApp.StopReason != react.StopCompleted || !mutExecuted.Load() {
		t.Fatalf("expected approved execution; res=%+v err=%v mut=%v", resApp, err, mutExecuted.Load())
	}
}

func TestCompactionStage3OverflowRecoveryHooksSelfHealSpillAndEarlyStop(t *testing.T) {
	// 1. Stage 3 single-shot reactive HTTP 400 overflow recovery!
	pol, err := compaction.ComputePolicy(32_000, 4_096, compaction.PolicyOptions{})
	if err != nil {
		t.Fatalf("ComputePolicy: %v", err)
	}
	comp := compaction.NewCompactor(compaction.CompactorConfig{})
	rec := &eventRecorder{}

	var calls atomic.Int32
	provOverflow := newScriptedProvider()
	provOverflow.onStream = func(call int, _ llm.Request) *scriptedStep {
		calls.Add(1)
		if call == 0 {
			return &scriptedStep{toolCalls: []llm.ToolCall{{ID: "big1", Name: "big_reader", Input: json.RawMessage(`{}`)}}}
		}
		if call == 1 {
			return &scriptedStep{err: &llm.UpstreamError{StatusCode: 400, Message: "context_length_exceeded: prompt is too long"}}
		}
		return &scriptedStep{text: "recovered from 400 overflow"}
	}

	spillMgr, err := resilience.NewSpillManager(resilience.SpillConfig{
		Ephemeral:      true,
		MaxInlineBytes: 512,
		MaxInlineLines: 10,
	})
	if err != nil {
		t.Fatalf("NewSpillManager: %v", err)
	}

	toolReg := tools.NewRegistry(tools.RegistryConfig{})
	bigReader, _ := tools.NewRawTool("big_reader", "returns large text", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: strings.Repeat("line of output data\n", 40)}, nil
	}, tools.WithReadOnly(true))
	_ = toolReg.Register(bigReader)

	// Attach Go SDK 7-phase InterceptorChain!
	var phasesSeen []string
	chain := hooks.NewInterceptorChain(nil, nil)
	chain.Register(hooks.InterceptorEntry{
		Name: "trace-phases",
		Handler: &recordingInterceptor{
			onPhase: func(p string) { phasesSeen = append(phasesSeen, p) },
		},
	})

	eng, err := react.NewEngine(react.EngineConfig{
		Provider:         provOverflow,
		ToolRegistry:     toolReg,
		Compactor:        comp,
		CompactionPolicy: &pol,
		SpillManager:     spillMgr,
		Interceptors:     chain,
		EventEmitter:     rec.emit,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res, err := eng.Run(context.Background(), react.RunConfig{SessionID: "s-ovf", UserPrompt: "read huge log"})
	if err != nil {
		t.Fatalf("Stage 3 overflow recovery failed: %v", err)
	}
	if res.FinalText != "recovered from 400 overflow" {
		t.Fatalf("FinalText = %q", res.FinalText)
	}
	// Verify compaction.notice start+done AND artifact.upsert from SpillManager were emitted!
	sawCompStart, sawCompDone, sawArtifact := false, false, false
	for _, ce := range rec.all() {
		if ce.typ == events.EventCompactionNotice {
			p := ce.payload.(events.CompactionNoticePayload)
			if p.Phase == events.CompactionPhaseStart {
				sawCompStart = true
			}
			if p.Phase == events.CompactionPhaseDone {
				sawCompDone = true
			}
		}
		if ce.typ == events.EventArtifactUpsert {
			sawArtifact = true
		}
	}
	if !sawCompStart || !sawCompDone || !sawArtifact {
		t.Fatalf("expected compaction.notice start=%v done=%v and spill artifact.upsert=%v", sawCompStart, sawCompDone, sawArtifact)
	}
	if len(phasesSeen) < 5 {
		t.Fatalf("expected SDK interceptor phases to fire, got %v", phasesSeen)
	}

	// 2. Self-healing regular tool (trailing comma + unquoted key) vs strict rejection on core meta-tool + early-stop tool!
	echoTool, _ := tools.NewRawTool("echo_msg", "echoes msg", json.RawMessage(`{"type":"object","properties":{"count":{"type":"integer"}}}`),
		func(_ context.Context, args json.RawMessage) (tools.ToolResult, error) {
			return tools.ToolResult{Text: string(args)}, nil
		}, tools.WithReadOnly(true))
	_ = toolReg.Register(echoTool)

	provHeal := newScriptedProvider(
		scriptedStep{toolCalls: []llm.ToolCall{
			// Regular tool with malformed JSON (trailing comma + stringified integer) -> self-healed!
			{ID: "h1", Name: "echo_msg", Input: json.RawMessage(`{count: "42",}`)},
			// Core meta-tool with trailing comma -> strictly rejected (never auto-healed)!
			{ID: "h2", Name: "list_capabilities", Input: json.RawMessage(`{"only_active": true,}`)},
			// Early-stop tool submit_summary -> terminates loop immediately without a 2nd LLM turn!
			{ID: "h3", Name: "submit_summary", Input: json.RawMessage(`{"summary":"early stop summary"}`)},
		}},
		scriptedStep{text: "should NOT call 2nd LLM turn after early-stop tool"},
	)
	engHeal, _ := react.NewEngine(react.EngineConfig{Provider: provHeal, ToolRegistry: toolReg, CapabilityRegistry: capability.NewRegistry(capability.L0Config{})})
	resHeal, err := engHeal.Run(context.Background(), react.RunConfig{SessionID: "s-heal", UserPrompt: "heal and early stop"})
	if err != nil {
		t.Fatalf("Run heal/early-stop: %v", err)
	}
	if resHeal.StopReason != react.StopEarlyTool || resHeal.FinalText != "early stop summary" {
		t.Fatalf("expected StopEarlyTool with 'early stop summary', got %+v", resHeal)
	}
	if len(provHeal.Requests()) != 1 {
		t.Fatalf("early-stop tool should terminate after 1 LLM call, got %d", len(provHeal.Requests()))
	}
	// Verify assistant history stored anti-poison valid JSON for h2 and healed JSON for h1!
	hist := engHeal.History()
	for _, m := range hist {
		for _, p := range m.Content {
			if p.Kind == llm.PartKindToolUse && !json.Valid(p.ToolInput) {
				t.Fatalf("invalid JSON poisoned history for %s: %s", p.ToolCallID, string(p.ToolInput))
			}
			if p.Kind == llm.PartKindToolResult && p.ToolCallID == "h1" && (p.IsError || !strings.Contains(p.ToolResultContent, `"count":42`)) {
				t.Fatalf("expected h1 self-healed with count:42, got isErr=%v content=%q", p.IsError, p.ToolResultContent)
			}
			if p.Kind == llm.PartKindToolResult && p.ToolCallID == "h2" && !p.IsError {
				t.Fatalf("expected core meta-tool h2 strictly rejected without self-healing!")
			}
		}
	}
}

type recordingInterceptor struct {
	hooks.BaseInterceptor
	onPhase func(string)
}

func (r *recordingInterceptor) OnTurnStart(_ context.Context, _ *hooks.TurnStartEvent) error {
	r.onPhase("OnTurnStart")
	return nil
}
func (r *recordingInterceptor) OnLLMRequest(_ context.Context, _ *hooks.LLMRequestEvent) error {
	r.onPhase("OnLLMRequest")
	return nil
}
func (r *recordingInterceptor) OnLLMResponse(_ context.Context, _ *hooks.LLMResponseEvent) error {
	r.onPhase("OnLLMResponse")
	return nil
}
func (r *recordingInterceptor) OnToolBefore(_ context.Context, _ *hooks.ToolBeforeEvent) (hooks.ToolHookDecision, error) {
	r.onPhase("OnToolBefore")
	return hooks.ToolHookDecision{Decision: hooks.DecisionAllow}, nil
}
func (r *recordingInterceptor) OnToolAfter(_ context.Context, _ *hooks.ToolAfterEvent) error {
	r.onPhase("OnToolAfter")
	return nil
}
func (r *recordingInterceptor) OnTurnEnd(_ context.Context, _ *hooks.TurnEndEvent) error {
	r.onPhase("OnTurnEnd")
	return nil
}
