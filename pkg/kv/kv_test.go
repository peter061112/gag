package kv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/telemetry"
)

func sampleNestedTools() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        "zeta_query",
			Description: "Query telemetry.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"z_filter": map[string]any{"type": "string", "minLength": 1, "description": "filter"},
					"a_limit":  map[string]any{"type": "integer", "maximum": 100, "minimum": 1},
				},
				"required": []string{"z_filter"},
			},
		},
		{
			Name:        "alpha_read",
			Description: "Read a file.",
			InputSchema: map[string]any{
				"required": []string{"path"},
				"type":     "object",
				"properties": map[string]any{
					"path":   map[string]any{"type": "string"},
					"offset": map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:         "deferred_heavy_tool",
			Description:  "Loaded on demand only.",
			DeferLoading: true,
			InputSchema:  map[string]any{"type": "object"},
		},
	}
}

// TC-GAG-KV-001 (G-01): 100-run deterministic serialization of nested maps & Anthropic BP #1 / BP #2 placement.
func TestFourZoneDeterministicSerializationAndBreakpoints(t *testing.T) {
	var baselineZ1, baselineZ2 []byte
	var baselineHash string

	for i := range 100 {
		layout, err := BuildFourZoneLayout(FourZoneInput{
			Tools:            sampleNestedTools(),
			BaseSystemPrompt: "You are a deterministic engineering assistant.",
			AgentsMD:         "Follow standard Go conventions and test everything.",
			SkillIndex: []SkillIndexEntry{
				{Name: "skill-b", Description: "Second skill"},
				{Name: "skill-a", Description: "First skill"},
			},
			Tail: Zone4Tail{UserPrompt: "1+1"},
		})
		if err != nil {
			t.Fatalf("iteration %d BuildFourZoneLayout failed: %v", i, err)
		}
		if i == 0 {
			baselineZ1 = layout.Zone1Bytes
			baselineZ2 = layout.Zone2Bytes
			baselineHash = layout.BasePrefixHash
			if len(baselineHash) != 16 {
				t.Fatalf("expected 16-char BasePrefixHash, got %q", baselineHash)
			}
			// Verify Anthropic Breakpoint #1 lands on last non-deferred tool (zeta_query, index 2)
			// and Breakpoint #2 lands on Zone 2 end.
			// Sorted tool order: alpha_read (0), deferred_heavy_tool (1, deferred), zeta_query (2, non-deferred).
			req, err := BuildAnthropicRequest(layout, AnthropicOptions{
				ToolsTTL:  AnthropicCacheTTL1h,
				SystemTTL: AnthropicCacheTTL5m,
			})
			if err != nil {
				t.Fatalf("BuildAnthropicRequest failed: %v", err)
			}
			if len(req.Breakpoints) != 2 {
				t.Fatalf("expected 2 breakpoints (BP1+BP2), got %+v", req.Breakpoints)
			}
			if req.Tools[2].Name != "zeta_query" || req.Tools[2].CacheControl == nil {
				t.Fatalf("expected BP #1 on last non-deferred tool zeta_query, got %+v", req.Tools)
			}
			if req.Tools[1].CacheControl != nil {
				t.Fatal("deferred tool must never receive cache_control")
			}
			if req.System[0].CacheControl == nil || req.System[0].CacheControl.TTL != AnthropicCacheTTL5m {
				t.Fatalf("expected BP #2 at Zone 2 end with 5m TTL, got %+v", req.System[0].CacheControl)
			}
		} else {
			if !bytes.Equal(layout.Zone1Bytes, baselineZ1) {
				t.Fatalf("Zone 1 bytes drifted on iteration %d", i)
			}
			if !bytes.Equal(layout.Zone2Bytes, baselineZ2) {
				t.Fatalf("Zone 2 bytes drifted on iteration %d", i)
			}
			if layout.BasePrefixHash != baselineHash {
				t.Fatalf("BasePrefixHash drifted on iteration %d", i)
			}
		}
	}
}

// TC-GAG-KV-002 (G-02): Zone 2 static guard rejects all 5 volatile classes & deferred tool breakpoint guard.
func TestZone2ImmutabilityAndDeferredBreakpointGuard(t *testing.T) {
	volatileCases := []struct {
		name   string
		inject string
	}{
		{"iso_timestamp", "Current state at 2026-12-25T10:20:30Z."},
		{"time_marker", "current_time: noon"},
		{"git_status", "On branch main\nChanges not staged for commit:\n modified: a.go"},
		{"random_uuid", "Session ref 550e8400-e29b-41d4-a716-446655440000."},
		{"request_id", "request_id: req-12345"},
		{"token_counter", "tokens_used: 12345"},
		{"budget_warning", "budget_warning: 90% used"},
	}

	for _, tc := range volatileCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BuildFourZoneLayout(FourZoneInput{
				BaseSystemPrompt: "Static prompt.\n" + tc.inject,
			})
			if !errors.Is(err, ErrZone2VolatileContent) {
				t.Fatalf("expected ErrZone2VolatileContent for %s, got %v", tc.name, err)
			}
		})
	}

	// Deferred tool breakpoint placement guard.
	layout, err := BuildFourZoneLayout(FourZoneInput{
		Tools:            sampleNestedTools(),
		BaseSystemPrompt: "Clean static system prompt.",
	})
	if err != nil {
		t.Fatalf("BuildFourZoneLayout failed: %v", err)
	}
	// Index 1 is deferred_heavy_tool.
	if err := ValidateBreakpointOnTool(layout.Zone1Tools[1]); !errors.Is(err, ErrDeferredToolBreakpoint) {
		t.Fatalf("expected ErrDeferredToolBreakpoint, got %v", err)
	}
	idx1 := 1
	if _, err := BuildAnthropicRequest(layout, AnthropicOptions{ExplicitToolBreakpointIndex: &idx1}); !errors.Is(err, ErrDeferredToolBreakpoint) {
		t.Fatalf("expected BuildAnthropicRequest to reject deferred breakpoint, got %v", err)
	}

	// AGENTS.md 32 KiB UTF-8 safe clamp check.
	oversized := strings.Repeat("中文指令说明", 6000) // > 32 KiB
	clamped := ClampAgentsMD(oversized)
	if len(clamped) > MaxAgentsMDBytes || !utf8.ValidString(clamped) {
		t.Fatalf("ClampAgentsMD invalid: len=%d valid=%v", len(clamped), utf8.ValidString(clamped))
	}
}

// TC-GAG-KV-003 (G-03): 25-turn history preservation, rolling BP #3/#4 step <= 10 & 20-block lookback, OpenAI prompt_cache_key.
func TestZone3HistoryPreservationRollingBreakpointsAndCacheKey(t *testing.T) {
	baseTools := []ToolDefinition{
		{Name: "read_file", Description: "Read file.", InputSchema: map[string]any{"type": "object"}},
	}

	history := make([]HistoryMessage, 0, 25)
	prevAnchors := make([]int, 0, 25)

	for turn := 1; turn <= 25; turn++ {
		rawInput := json.RawMessage(fmt.Sprintf(`{"z_key":"v%d","a_key":%d}`, turn, turn))
		msg := HistoryMessage{
			ID:               fmt.Sprintf("msg-%02d", turn),
			Role:             "assistant",
			ReasoningContent: fmt.Sprintf("raw-reasoning-%d", turn),
			Blocks: []ContentBlock{
				{Type: "thinking", Thinking: fmt.Sprintf("thought-%d", turn), Signature: fmt.Sprintf("sig-%d", turn)},
				{Type: "tool_use", ToolUseID: fmt.Sprintf("tu-%d", turn), ToolName: "read_file", Input: rawInput},
				{Type: "tool_result", ToolUseID: fmt.Sprintf("tu-%d", turn), Content: fmt.Sprintf("result-%d", turn)},
			},
		}
		history = append(history, msg)

		layout, err := BuildFourZoneLayout(FourZoneInput{
			Tools:            baseTools,
			BaseSystemPrompt: "Static prompt for long history test.",
			History:          history,
			Tail:             Zone4Tail{UserPrompt: fmt.Sprintf("continue turn %d", turn)},
		})
		if err != nil {
			t.Fatalf("turn %d layout failed: %v", turn, err)
		}

		aReq, err := BuildAnthropicRequest(layout, AnthropicOptions{
			ToolsTTL:    AnthropicCacheTTL1h,
			SystemTTL:   AnthropicCacheTTL5m,
			HistoryTTL:  AnthropicCacheTTL5m,
			RollingStep: 10,
		})
		if err != nil {
			t.Fatalf("turn %d BuildAnthropicRequest failed: %v", turn, err)
		}
		if len(aReq.Breakpoints) > MaxAnthropicBreakpoints {
			t.Fatalf("turn %d exceeded 4 breakpoints: %d", turn, len(aReq.Breakpoints))
		}

		// Verify verbatim preservation of historical thinking, signature, reasoning_content, and tool_use raw Input.
		for i := 0; i < turn; i++ {
			gotMsg := aReq.Messages[i]
			if gotMsg.ReasoningContent != fmt.Sprintf("raw-reasoning-%d", i+1) {
				t.Fatalf("turn %d msg %d reasoning_content altered", turn, i)
			}
			if gotMsg.Content[0].Thinking != fmt.Sprintf("thought-%d", i+1) || gotMsg.Content[0].Signature != fmt.Sprintf("sig-%d", i+1) {
				t.Fatalf("turn %d msg %d thinking/signature altered", turn, i)
			}
			wantInput := fmt.Sprintf(`{"z_key":"v%d","a_key":%d}`, i+1, i+1)
			if string(gotMsg.Content[1].Input) != wantInput {
				t.Fatalf("turn %d msg %d tool_use input bytes altered: got %s want %s", turn, i, gotMsg.Content[1].Input, wantInput)
			}
		}

		// Verify rolling breakpoints step <= 10 and lookback distance <= 20.
		var histBPs []int
		for _, bp := range aReq.Breakpoints {
			if bp.Zone == "history" {
				histBPs = append(histBPs, bp.Index)
			}
		}
		if len(histBPs) == 0 || len(histBPs) > 2 {
			t.Fatalf("turn %d expected 1..2 rolling history breakpoints, got %v", turn, histBPs)
		}
		latestBP := histBPs[len(histBPs)-1]
		if (turn-1)-latestBP > 20 {
			t.Fatalf("turn %d lookback exceeded 20 blocks: tail=%d latestBP=%d", turn, turn-1, latestBP)
		}
		if len(histBPs) == 2 && histBPs[1]-histBPs[0] > 10 {
			t.Fatalf("turn %d gap between BP3 and BP4 exceeded 10: %v", turn, histBPs)
		}
		if len(prevAnchors) > 0 && histBPs[0]-prevAnchors[len(prevAnchors)-1] > 10 {
			t.Fatalf("turn %d BP3 anchor jump exceeded 10: prev=%d curr=%d", turn, prevAnchors[len(prevAnchors)-1], histBPs[0])
		}
		prevAnchors = append(prevAnchors, histBPs[0])

		// Verify OpenAI prompt_cache_key formula and version upgrade change.
		oReqV1, err := BuildOpenAIRequest(layout, OpenAIOptions{
			SessionID:            "sess-alpha",
			Model:                "gpt-5.4",
			PrefixVersion:        1,
			PromptCacheRetention: "24h",
		})
		if err != nil {
			t.Fatalf("BuildOpenAIRequest failed: %v", err)
		}
		wantKeyV1 := SHA256Hex([]byte("sess-alpha:1"))
		if oReqV1.PromptCacheKey != wantKeyV1 {
			t.Fatalf("OpenAI prompt_cache_key = %s, want %s", oReqV1.PromptCacheKey, wantKeyV1)
		}
		if oReqV1.PromptCacheRetention != "24h" {
			t.Fatalf("expected retention 24h, got %s", oReqV1.PromptCacheRetention)
		}
		oReqV2, _ := BuildOpenAIRequest(layout, OpenAIOptions{
			SessionID:     "sess-alpha",
			Model:         "gpt-5.4",
			PrefixVersion: 2,
		})
		if oReqV2.PromptCacheKey == oReqV1.PromptCacheKey {
			t.Fatal("expected OpenAI prompt_cache_key to change on prefix_version bump")
		}
		// Scoped cache key option deterministic over (session_id, model, zone1_hash, zone2_hash).
		oReqScoped, _ := BuildOpenAIRequest(layout, OpenAIOptions{
			SessionID:         "sess-alpha",
			Model:             "gpt-5.4",
			UseScopedCacheKey: true,
		})
		if oReqScoped.PromptCacheKey != OpenAIScopedPromptCacheKey("sess-alpha", "gpt-5.4", layout.Zone1Hash, layout.Zone2Hash) {
			t.Fatal("scoped prompt_cache_key mismatch")
		}
	}
}

// TC-GAG-KV-004 (G-04): Zone 4 volatile variations leave Zones 1–3 byte-identical & prefix_stable=true.
func TestZone4VolatilityIsolationFromFrozenPrefix(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, _ := telemetry.NewStandardMetrics(reg)
	guard := NewDriftGuard(metrics)

	frozenHistory := []HistoryMessage{
		{ID: "h1", Role: "user", Blocks: []ContentBlock{{Type: "text", Text: "Analyze module A"}}},
		{ID: "h2", Role: "assistant", Blocks: []ContentBlock{{Type: "text", Text: "Checked module A."}}},
	}

	tails := []Zone4Tail{
		{
			CurrentTime: "2026-12-25T03:00:00Z",
			PathRules:   []string{"Rule 1: keep functions concise"},
			UserPrompt:  "Next step 1",
		},
		{
			CurrentTime:        "2026-12-25T03:01:00Z",
			EnvSummary:         "linux/amd64 branch=dev",
			LazySkills:         []string{"go-testing skill body"},
			ToolsChangedNotice: "added: db_query_ro",
			UserPrompt:         "Next step 2",
		},
		{
			CurrentTime:    "2026-12-25T03:02:00Z",
			SteerTexts:     []string{"Focus on race safety first"},
			QuotaWarning:   "80% daily budget used",
			DynamicNotices: []string{"optional provider timed out"},
			UserPrompt:     "Next step 3",
		},
	}

	var prevBaseHash, prevZ1, prevZ2, prevZ3 string
	for i, tail := range tails {
		layout, err := BuildFourZoneLayout(FourZoneInput{
			Tools:            sampleNestedTools(),
			BaseSystemPrompt: "Stable static system prompt.",
			History:          frozenHistory,
			Tail:             tail,
		})
		if err != nil {
			t.Fatalf("turn %d failed: %v", i, err)
		}
		rep := guard.Check(DriftCheckInput{PrefixVersion: 1, Layout: layout})
		if !rep.PrefixStable {
			t.Fatalf("turn %d unexpected drift: %+v", i, rep)
		}
		if i == 0 {
			prevBaseHash = layout.BasePrefixHash
			prevZ1 = layout.Zone1Hash
			prevZ2 = layout.Zone2Hash
			prevZ3 = layout.Zone3Hash
		} else {
			if layout.BasePrefixHash != prevBaseHash || layout.Zone1Hash != prevZ1 || layout.Zone2Hash != prevZ2 || layout.Zone3Hash != prevZ3 {
				t.Fatalf("turn %d Zone 4 leaked into Zones 1-3", i)
			}
		}
	}
	if metrics.PrefixDriftTotal.Value(TierTools) != 0 ||
		metrics.PrefixDriftTotal.Value(TierSystem) != 0 ||
		metrics.PrefixDriftTotal.Value(TierHistory) != 0 {
		t.Fatal("expected 0 unplanned drift metrics across Zone 4 variations")
	}
}

// TC-GAG-KV-005 (G-05): DriftGuard catches 1-byte tamper in Zone 1, Zone 2, and Zone 3 with exact diff_offset.
func TestPrefixDriftGuardDetectionAndReporting(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, _ := telemetry.NewStandardMetrics(reg)
	guard := NewDriftGuard(metrics)

	baseLayout, err := BuildFourZoneLayout(FourZoneInput{
		Tools:            sampleNestedTools(),
		BaseSystemPrompt: "Immutable system prompt line.",
		History: []HistoryMessage{
			{ID: "m1", Role: "user", Blocks: []ContentBlock{{Type: "text", Text: "hello world"}}},
		},
	})
	if err != nil {
		t.Fatalf("BuildFourZoneLayout failed: %v", err)
	}
	if rep := guard.Check(DriftCheckInput{PrefixVersion: 1, Layout: baseLayout}); !rep.PrefixStable {
		t.Fatalf("initial baseline must be stable: %+v", rep)
	}

	// Tamper 1 byte in Zone 2 system prompt.
	tamperedZ2, _ := BuildFourZoneLayout(FourZoneInput{
		Tools:            sampleNestedTools(),
		BaseSystemPrompt: "Immutable system prompt linE.", // byte 27 flipped e -> E
		History:          baseLayout.Zone3History,
	})
	rep2 := guard.Check(DriftCheckInput{PrefixVersion: 1, Layout: tamperedZ2})
	if rep2.PrefixStable || rep2.DriftedTier != TierSystem || rep2.DiffOffset != 27 {
		t.Fatalf("expected system drift at offset 27, got %+v", rep2)
	}

	// Tamper 1 byte in Zone 1 tools.
	tamperedZ1 := *baseLayout
	tamperedZ1.Zone1Bytes = bytes.Clone(baseLayout.Zone1Bytes)
	tamperedZ1.Zone1Bytes[5] ^= 0x01
	tamperedZ1.Zone1Hash = SHA256Hex(tamperedZ1.Zone1Bytes)
	rep1 := guard.Check(DriftCheckInput{PrefixVersion: 1, Layout: &tamperedZ1})
	if rep1.PrefixStable || rep1.DriftedTier != TierTools || rep1.DiffOffset != 5 {
		t.Fatalf("expected tools drift at offset 5, got %+v", rep1)
	}

	// Tamper 1 byte in frozen Zone 3 history.
	tamperedZ3, _ := BuildFourZoneLayout(FourZoneInput{
		Tools:            sampleNestedTools(),
		BaseSystemPrompt: "Immutable system prompt line.",
		History: []HistoryMessage{
			{ID: "m1", Role: "user", Blocks: []ContentBlock{{Type: "text", Text: "hello worlD"}}},
		},
	})
	rep3 := guard.Check(DriftCheckInput{PrefixVersion: 1, Layout: tamperedZ3})
	if rep3.PrefixStable || rep3.DriftedTier != TierHistory {
		t.Fatalf("expected history drift, got %+v", rep3)
	}

	// Shrink frozen history unexpectedly.
	shrunkZ3, _ := BuildFourZoneLayout(FourZoneInput{
		Tools:            sampleNestedTools(),
		BaseSystemPrompt: "Immutable system prompt line.",
		History:          nil,
	})
	repShrink := guard.Check(DriftCheckInput{PrefixVersion: 1, Layout: shrunkZ3})
	if repShrink.PrefixStable || repShrink.DriftedTier != TierHistory {
		t.Fatalf("expected history shrink drift, got %+v", repShrink)
	}

	if metrics.PrefixDriftTotal.Value(TierSystem) != 1 ||
		metrics.PrefixDriftTotal.Value(TierTools) != 1 ||
		metrics.PrefixDriftTotal.Value(TierHistory) != 2 {
		t.Fatalf("unexpected drift metric counts: tools=%v system=%v history=%v",
			metrics.PrefixDriftTotal.Value(TierTools),
			metrics.PrefixDriftTotal.Value(TierSystem),
			metrics.PrefixDriftTotal.Value(TierHistory))
	}
}

type mockWarmupCaller struct {
	mu       sync.Mutex
	calls    atomic.Int32
	lastReq  WarmupRequest
	fn       func(ctx context.Context, req WarmupRequest) error
}

func (m *mockWarmupCaller) Warmup(ctx context.Context, req WarmupRequest) error {
	m.calls.Add(1)
	m.mu.Lock()
	m.lastReq = req
	fn := m.fn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return nil
}

// TC-GAG-KV-006 (G-06): Zero-thinking KV warmup byte parity, singleflight dedup, TTL cache, 503 & timeout non-fatal degrade.
func TestZeroThinkingKVWarmupAndNonFatalDegrade(t *testing.T) {
	layout, err := BuildFourZoneLayout(FourZoneInput{
		Tools:            sampleNestedTools(),
		BaseSystemPrompt: "Neutral static warmup prompt.",
	})
	if err != nil {
		t.Fatalf("BuildFourZoneLayout failed: %v", err)
	}

	reg := telemetry.NewRegistry()
	metrics, _ := telemetry.NewStandardMetrics(reg)

	caller := &mockWarmupCaller{
		fn: func(ctx context.Context, req WarmupRequest) error {
			time.Sleep(15 * time.Millisecond)
			return nil
		},
	}

	mgr := NewWarmupManager(caller, layout, WarmupConfig{
		Enabled:      true,
		TargetModel:  "claude-sonnet",
		Timeout:      200 * time.Millisecond,
		CacheTTL:     1 * time.Minute,
		NextInterval: 3 * time.Minute,
		Metrics:      metrics,
	})

	// 5 concurrent triggers deduplicate to 1 singleflight call.
	var wg sync.WaitGroup
	snaps := make([]WarmupSnapshot, 5)
	for i := range 5 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			snaps[idx] = mgr.Trigger(context.Background(), "", false)
		}(i)
	}
	wg.Wait()

	if caller.calls.Load() != 1 {
		t.Fatalf("singleflight expected 1 upstream call across 5 goroutines, got %d", caller.calls.Load())
	}
	if caller.lastReq.Effort != EffortNone || caller.lastReq.MaxTokens != 1 {
		t.Fatalf("expected effort=none & max_tokens=1, got effort=%q max_tokens=%d", caller.lastReq.Effort, caller.lastReq.MaxTokens)
	}
	if caller.lastReq.BasePrefixHash != layout.BasePrefixHash ||
		!bytes.Equal(caller.lastReq.Zone1Bytes, layout.Zone1Bytes) ||
		!bytes.Equal(caller.lastReq.Zone2Bytes, layout.Zone2Bytes) {
		t.Fatal("warmup prefix bytes diverged from formal turn 1 layout")
	}
	for i, s := range snaps {
		if s.Status != WarmupStatusWarm || s.BasePrefixHash != layout.BasePrefixHash || s.NextScheduledAt == nil {
			t.Fatalf("snap[%d] unexpected: %+v", i, s)
		}
	}

	// Second non-forced trigger within CacheTTL skips upstream call.
	skipSnap := mgr.Trigger(context.Background(), "", false)
	if skipSnap.Status != WarmupStatusWarm || caller.calls.Load() != 1 {
		t.Fatalf("expected TTL cache hit skip, calls=%d snap=%+v", caller.calls.Load(), skipSnap)
	}

	// Simulate upstream 503 -> non-fatal degraded state.
	caller.mu.Lock()
	caller.fn = func(ctx context.Context, req WarmupRequest) error {
		return errors.New("upstream HTTP 503 service unavailable")
	}
	caller.mu.Unlock()
	degSnap := mgr.Trigger(context.Background(), "", true)
	if degSnap.Status != WarmupStatusDegraded || degSnap.ConsecutiveFailures != 1 {
		t.Fatalf("expected degraded status on 503, got %+v", degSnap)
	}

	// Simulate timeout -> classified as timeout and completes within bounded duration.
	caller.mu.Lock()
	caller.fn = func(ctx context.Context, req WarmupRequest) error {
		<-ctx.Done()
		return ctx.Err()
	}
	caller.mu.Unlock()
	mgrSlow := NewWarmupManager(caller, layout, WarmupConfig{
		Enabled:     true,
		TargetModel: "claude-sonnet",
		Timeout:     30 * time.Millisecond,
		Metrics:     metrics,
	})
	t0 := time.Now()
	timeoutSnap := mgrSlow.Trigger(context.Background(), "", true)
	if time.Since(t0) > 500*time.Millisecond {
		t.Fatalf("warmup timeout took too long: %v", time.Since(t0))
	}
	if timeoutSnap.Status != WarmupStatusDegraded {
		t.Fatalf("expected degraded status on timeout, got %+v", timeoutSnap)
	}

	// Simulate 429 rate_limited.
	caller.mu.Lock()
	caller.fn = func(ctx context.Context, req WarmupRequest) error {
		return fmt.Errorf("%w: HTTP 429", ErrRateLimited)
	}
	caller.mu.Unlock()
	_ = mgr.Trigger(context.Background(), "", true)

	if metrics.WarmupRequestsTotal.Value(WarmupResultSuccess) != 1 ||
		metrics.WarmupRequestsTotal.Value(WarmupResultSkipped) != 1 ||
		metrics.WarmupRequestsTotal.Value(WarmupResultError) != 1 ||
		metrics.WarmupRequestsTotal.Value(WarmupResultTimeout) != 1 ||
		metrics.WarmupRequestsTotal.Value(WarmupResultRateLimited) != 1 {
		t.Fatalf("warmup metric breakdown mismatch: %s", reg.GatherText())
	}
}

// TC-GAG-KV-007 (G-07): 8-turn simulated coding session verifying >= 85% steady & >= 90% multi-turn prefix_hit_rate.
func TestMultiTurnPrefixHitRateBenchmarkRegression(t *testing.T) {
	guard := NewDriftGuard(nil)
	staticPrompt := strings.Repeat("Static coding guidelines and repository invariants. ", 80)
	tools := sampleNestedTools()

	var history []HistoryMessage
	var prevPrefixTokens int64
	var totalInputSteady, totalCacheReadSteady int64
	var totalInputMulti, totalCacheReadMulti int64

	for turn := 1; turn <= 8; turn++ {
		layout, err := BuildFourZoneLayout(FourZoneInput{
			Tools:            tools,
			BaseSystemPrompt: staticPrompt,
			History:          history,
			Tail:             Zone4Tail{UserPrompt: fmt.Sprintf("Implement step %d with unit tests.", turn)},
		})
		if err != nil {
			t.Fatalf("turn %d failed: %v", turn, err)
		}
		rep := guard.Check(DriftCheckInput{PrefixVersion: 1, Layout: layout})
		if !rep.PrefixStable {
			t.Fatalf("turn %d prefix drifted: %+v", turn, rep)
		}

		// Simulate prefix-matching gateway: turn 1 populates cache (warmed static prefix hits
		// Zones 1+2), subsequent turns hit entire previous frozen prefix!
		prefixTokens := int64(estimateBytesTokens(len(layout.Zone1Bytes) + len(layout.Zone2Bytes)))
		for _, mb := range layout.Zone3MessageBytes {
			prefixTokens += int64(estimateBytesTokens(len(mb)))
		}
		tailTokens := int64(estimateBytesTokens(len(layout.Zone4Bytes)))
		inputTokens := prefixTokens + tailTokens

		var cacheRead int64
		if turn == 1 {
			// Turn 1 hits pre-warmed Zones 1+2.
			cacheRead = prefixTokens
		} else {
			cacheRead = prevPrefixTokens
		}
		rate, known := ComputePrefixHitRate(inputTokens, cacheRead, true)
		if !known || rate < 0.85 {
			t.Fatalf("turn %d hit rate %.4f below 0.85", turn, rate)
		}

		totalInputSteady += inputTokens
		totalCacheReadSteady += cacheRead
		if turn >= 2 {
			totalInputMulti += inputTokens
			totalCacheReadMulti += cacheRead
		}

		// Append turn exchange to append-only Zone 3.
		history = append(history,
			HistoryMessage{ID: fmt.Sprintf("u-%d", turn), Role: "user", Blocks: []ContentBlock{{Type: "text", Text: fmt.Sprintf("Step %d prompt.", turn)}}},
			HistoryMessage{ID: fmt.Sprintf("a-%d", turn), Role: "assistant", Blocks: []ContentBlock{{Type: "text", Text: fmt.Sprintf("Completed step %d cleanly.", turn)}}},
		)
		prevPrefixTokens = prefixTokens + tailTokens
	}

	steadyRate, _ := ComputePrefixHitRate(totalInputSteady, totalCacheReadSteady, true)
	multiRate, _ := ComputePrefixHitRate(totalInputMulti, totalCacheReadMulti, true)
	if steadyRate < 0.85 {
		t.Fatalf("steady prefix_hit_rate %.4f < 0.85", steadyRate)
	}
	if multiRate < 0.90 {
		t.Fatalf("multi-turn prefix_hit_rate %.4f < 0.90", multiRate)
	}
	// CacheKnown=false must report (_, false).
	if r, ok := ComputePrefixHitRate(1000, 900, false); ok || r != 0 {
		t.Fatalf("expected known=false when CacheKnown=false, got rate=%v ok=%v", r, ok)
	}
}

// TC-GAG-KV-008 (G-08): Anthropic TTL monotonic ordering, 0 non-deferred tool skip,
// 1024/2048/4096 min-cache threshold merging, 4 planned resets (0 drift), GET/POST /v1/warmup & secret redaction.
func TestAnthropicTTLOrderingZeroToolGuardPlannedResetAndWarmupMetrics(t *testing.T) {
	// (1a) Monotonic TTL ordering: 1h -> 5m succeeds; 5m -> 1h rejected in Reject mode & clamped in Clamp mode.
	layout, err := BuildFourZoneLayout(FourZoneInput{
		Tools:            sampleNestedTools(),
		BaseSystemPrompt: strings.Repeat("Static architecture prompt text. ", 20),
		History: []HistoryMessage{
			{ID: "m1", Role: "user", Blocks: []ContentBlock{{Type: "text", Text: "hello"}}},
		},
	})
	if err != nil {
		t.Fatalf("BuildFourZoneLayout failed: %v", err)
	}
	validReq, err := BuildAnthropicRequest(layout, AnthropicOptions{
		ToolsTTL:   AnthropicCacheTTL1h,
		SystemTTL:  AnthropicCacheTTL5m,
		HistoryTTL: AnthropicCacheTTL5m,
	})
	if err != nil {
		t.Fatalf("valid 1h -> 5m -> 5m rejected: %v", err)
	}
	if len(validReq.Breakpoints) != 3 || validReq.Breakpoints[0].TTL != AnthropicCacheTTL1h || validReq.Breakpoints[1].TTL != AnthropicCacheTTL5m {
		t.Fatalf("unexpected valid breakpoints: %+v", validReq.Breakpoints)
	}

	if _, err := BuildAnthropicRequest(layout, AnthropicOptions{
		ToolsTTL:   AnthropicCacheTTL5m,
		SystemTTL:  AnthropicCacheTTL1h,
		HistoryTTL: AnthropicCacheTTL5m,
		TTLPolicy:  TTLPolicyReject,
	}); !errors.Is(err, ErrInvalidTTLOrder) {
		t.Fatalf("expected ErrInvalidTTLOrder on 5m -> 1h, got %v", err)
	}

	clampedReq, err := BuildAnthropicRequest(layout, AnthropicOptions{
		ToolsTTL:   AnthropicCacheTTL5m,
		SystemTTL:  AnthropicCacheTTL1h,
		HistoryTTL: AnthropicCacheTTL1h,
		TTLPolicy:  TTLPolicyClamp,
	})
	if err != nil {
		t.Fatalf("TTLPolicyClamp failed: %v", err)
	}
	for _, bp := range clampedReq.Breakpoints {
		if bp.TTL != AnthropicCacheTTL5m {
			t.Fatalf("expected all downstream TTLs clamped to 5m, got %+v", clampedReq.Breakpoints)
		}
	}

	// Invalid TTL syntax rejected.
	if _, err := BuildAnthropicRequest(layout, AnthropicOptions{ToolsTTL: "2h"}); !errors.Is(err, ErrInvalidTTLValue) {
		t.Fatalf("expected ErrInvalidTTLValue, got %v", err)
	}

	// (1b) 0 non-deferred tools (empty tools AND all-deferred tools) safely skip Breakpoint #1.
	for _, tc := range []struct {
		name  string
		tools []ToolDefinition
	}{
		{"empty_tools", nil},
		{"all_deferred", []ToolDefinition{
			{Name: "d1", DeferLoading: true, InputSchema: map[string]any{"type": "object"}},
			{Name: "d2", DeferLoading: true, InputSchema: map[string]any{"type": "object"}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := BuildFourZoneLayout(FourZoneInput{
				Tools:            tc.tools,
				BaseSystemPrompt: "System prompt with zero core tools.",
			})
			if err != nil {
				t.Fatalf("layout failed: %v", err)
			}
			aReq, err := BuildAnthropicRequest(l, AnthropicOptions{ToolsTTL: AnthropicCacheTTL1h, SystemTTL: AnthropicCacheTTL5m})
			if err != nil {
				t.Fatalf("BuildAnthropicRequest failed: %v", err)
			}
			for _, at := range aReq.Tools {
				if at.CacheControl != nil {
					t.Fatalf("expected BP #1 skipped for %s, found cache_control on %s", tc.name, at.Name)
				}
			}
			if len(aReq.Breakpoints) != 1 || aReq.Breakpoints[0].Zone != "system" {
				t.Fatalf("expected only Zone 2 system breakpoint, got %+v", aReq.Breakpoints)
			}
		})
	}

	// (1c) MinCacheTokens merging across 1024, 2048, 4096 thresholds.
	for _, minTok := range []int{1024, 2048, 4096} {
		// Small Zone 1 (~100 tokens), medium Zone 2 (~400 tokens), large Zone 3 (~5000 tokens).
		smallLayout, err := BuildFourZoneLayout(FourZoneInput{
			Tools:            sampleNestedTools(),
			BaseSystemPrompt: strings.Repeat("Concise static system instructions. ", 30),
			History: []HistoryMessage{
				{ID: "big-1", Role: "user", Blocks: []ContentBlock{{Type: "text", Text: strings.Repeat("code context line\n", 900)}}},
			},
		})
		if err != nil {
			t.Fatalf("smallLayout failed: %v", err)
		}
		req, err := BuildAnthropicRequest(smallLayout, AnthropicOptions{MinCacheTokens: minTok})
		if err != nil {
			t.Fatalf("BuildAnthropicRequest(min=%d) failed: %v", minTok, err)
		}
		for _, bp := range req.Breakpoints {
			if bp.CumTokens < minTok {
				t.Fatalf("min=%d placed sub-threshold breakpoint: %+v", minTok, bp)
			}
		}
		if len(req.Breakpoints) == 0 {
			t.Fatalf("min=%d expected deferred history breakpoint once threshold crossed", minTok)
		}
	}

	// (2) 4 planned resets: compaction, model_switch, failover, branch_switch -> PrefixStable=true & 0 drift metrics!
	reg := telemetry.NewRegistry()
	metrics, _ := telemetry.NewStandardMetrics(reg)
	guard := NewDriftGuard(metrics)
	_ = guard.Check(DriftCheckInput{PrefixVersion: 1, Layout: layout})

	reasons := []ResetReason{
		ResetReasonCompaction,
		ResetReasonModelSwitch,
		ResetReasonFailover,
		ResetReasonBranchSwitch,
	}
	for i, reason := range reasons {
		nextLayout, _ := BuildFourZoneLayout(FourZoneInput{
			Tools:            sampleNestedTools(),
			BaseSystemPrompt: fmt.Sprintf("System prompt revision after %s.", reason),
		})
		rep := guard.Check(DriftCheckInput{
			PrefixVersion: i + 2,
			ResetReason:   reason,
			Layout:        nextLayout,
		})
		if !rep.PrefixStable || !rep.PlannedReset || rep.ResetReason != reason {
			t.Fatalf("planned reset %s unexpected report: %+v", reason, rep)
		}
		if guard.PrefixVersion() != i+2 || guard.BasePrefixHash() != nextLayout.BasePrefixHash {
			t.Fatalf("planned reset %s did not refresh baseline", reason)
		}
	}
	if metrics.PrefixDriftTotal.Value(TierTools) != 0 ||
		metrics.PrefixDriftTotal.Value(TierSystem) != 0 ||
		metrics.PrefixDriftTotal.Value(TierHistory) != 0 {
		t.Fatal("planned resets MUST NOT increment gag_prefix_drift_total")
	}

	// (3) GET/POST /v1/warmup HTTP endpoint + Bearer token redaction + Prometheus metrics.
	syntheticSecret := "demo" + "bearer" + "00001111" // >= 12 chars for redactor Bearer regex, < 20 chars low entropy
	failCaller := &mockWarmupCaller{
		fn: func(ctx context.Context, req WarmupRequest) error {
			return fmt.Errorf("upstream 401 unauthorized: Authorization: Bearer %s rejected", syntheticSecret)
		},
	}
	mgr := NewWarmupManager(failCaller, layout, WarmupConfig{
		Enabled:     true,
		TargetModel: "model-x",
		Metrics:     metrics,
	})
	handler := mgr.Handler()

	// GET before warmup -> idle.
	rrGet := httptest.NewRecorder()
	handler.ServeHTTP(rrGet, httptest.NewRequest(http.MethodGet, "/v1/warmup", nil))
	if rrGet.Code != http.StatusOK {
		t.Fatalf("GET /v1/warmup status %d", rrGet.Code)
	}
	var snapGet WarmupSnapshot
	if err := json.Unmarshal(rrGet.Body.Bytes(), &snapGet); err != nil {
		t.Fatalf("decode GET /v1/warmup: %v", err)
	}
	if snapGet.Status != WarmupStatusIdle || snapGet.BasePrefixHash != layout.BasePrefixHash {
		t.Fatalf("unexpected GET snapshot: %+v", snapGet)
	}

	// POST /v1/warmup -> degrades & redacts Bearer token completely!
	rrPost := httptest.NewRecorder()
	handler.ServeHTTP(rrPost, httptest.NewRequest(http.MethodPost, "/v1/warmup", strings.NewReader(`{"model":"model-y","force":true}`)))
	if rrPost.Code != http.StatusOK {
		t.Fatalf("POST /v1/warmup status %d", rrPost.Code)
	}
	bodyStr := rrPost.Body.String()
	if strings.Contains(bodyStr, syntheticSecret) {
		t.Fatalf("CRITICAL: Bearer token leaked in /v1/warmup response: %s", bodyStr)
	}
	if !strings.Contains(bodyStr, "[REDACTED:bearer_token:") {
		t.Fatalf("expected redacted placeholder in last_error, got: %s", bodyStr)
	}

	// POST invalid JSON -> 400; DELETE -> 405.
	rrBad := httptest.NewRecorder()
	handler.ServeHTTP(rrBad, httptest.NewRequest(http.MethodPost, "/v1/warmup", strings.NewReader(`{"unknown_field":1}`)))
	if rrBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid POST body, got %d", rrBad.Code)
	}
	rrMeth := httptest.NewRecorder()
	handler.ServeHTTP(rrMeth, httptest.NewRequest(http.MethodDelete, "/v1/warmup", nil))
	if rrMeth.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE, got %d", rrMeth.Code)
	}

	// Disabled manager skips safely.
	disabledMgr := NewWarmupManager(failCaller, layout, WarmupConfig{Enabled: false, Metrics: metrics})
	disabledMgr.UpdateLayout(layout)
	_ = disabledMgr.Trigger(context.Background(), "", false)

	// Verify Prometheus scrape contains canonical metrics.
	promText := reg.GatherText()
	for _, metricName := range []string{
		"gag_warmup_requests_total",
		"gag_prefix_warmup_duration_seconds",
	} {
		if !strings.Contains(promText, metricName) {
			t.Fatalf("missing Prometheus metric %s in output:\n%s", metricName, promText)
		}
	}
}

func TestKVEdgeCasesAndCoverage(t *testing.T) {
	// CanonicalJSON primitives: null, bool true/false, numbers, arrays, nested objects, RawBytes.
	v := map[string]any{
		"nilVal":   nil,
		"boolT":    true,
		"boolF":    false,
		"arr":      []any{1, "two", false, nil},
		"num":      42.5,
		"nested":   map[string]any{"b": 1, "a": 2},
	}
	b1, err := CanonicalJSON(v)
	if err != nil {
		t.Fatalf("CanonicalJSON failed: %v", err)
	}
	b2, err := CanonicalizeJSONBytes(b1)
	if err != nil || !bytes.Equal(b1, b2) {
		t.Fatalf("CanonicalizeJSONBytes roundtrip mismatch: %v", err)
	}
	if _, err := CanonicalizeJSONBytes([]byte("{invalid")); err == nil {
		t.Fatal("expected error on invalid JSON")
	}
	if _, err := CanonicalJSON(make(chan int)); err == nil {
		t.Fatal("expected error on unmarshalable value")
	}

	// ResetReason.Valid negative case, DriftGuard nil layout, ComputePrefixHitRate edge clamps.
	if ResetReason("bogus").Valid() {
		t.Fatal("expected bogus reset reason invalid")
	}
	guard := NewDriftGuard(nil)
	if rep := guard.Check(DriftCheckInput{PrefixVersion: 1, Layout: nil}); !rep.PrefixStable {
		t.Fatal("nil layout check should return stable")
	}
	if r, ok := ComputePrefixHitRate(100, -5, true); !ok || r != 0 {
		t.Fatalf("expected negative cacheRead clamped to 0, got %v %v", r, ok)
	}
	if r, ok := ComputePrefixHitRate(100, 150, true); !ok || r != 1.0 {
		t.Fatalf("expected cacheRead > input clamped to 1.0, got %v %v", r, ok)
	}
	if off := firstDiffOffset([]byte("abc"), []byte("abcd")); off != 3 {
		t.Fatalf("expected diff offset 3, got %d", off)
	}

	// Layout RawBytes preservation, BuildAnthropicRequest & BuildOpenAIRequest nil layout guards,
	// ExplicitToolBreakpointIndex valid & out-of-range, ValidateBreakpointOnTool valid, computeRollingIndices(0).
	layout, err := BuildFourZoneLayout(FourZoneInput{
		Tools:            sampleNestedTools(),
		BaseSystemPrompt: "Clean static prompt.",
		History: []HistoryMessage{
			{
				ID:   "raw-1",
				Role: "assistant",
				Blocks: []ContentBlock{
					{Type: "text", RawBytes: json.RawMessage(`{"type":"text","text":"raw-verbatim"}`)},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildFourZoneLayout raw bytes failed: %v", err)
	}
	if !bytes.Contains(layout.Zone3MessageBytes[0], []byte(`"raw-verbatim"`)) {
		t.Fatalf("RawBytes not preserved verbatim: %s", layout.Zone3MessageBytes[0])
	}
	if err := ValidateBreakpointOnTool(layout.Zone1Tools[0]); err != nil {
		t.Fatalf("expected non-deferred tool valid for breakpoint: %v", err)
	}
	idx0 := 0
	if _, err := BuildAnthropicRequest(layout, AnthropicOptions{ExplicitToolBreakpointIndex: &idx0}); err != nil {
		t.Fatalf("valid explicit tool breakpoint failed: %v", err)
	}
	idxBad := 99
	if _, err := BuildAnthropicRequest(layout, AnthropicOptions{ExplicitToolBreakpointIndex: &idxBad}); err == nil {
		t.Fatal("expected out-of-range explicit tool breakpoint error")
	}
	if _, err := BuildAnthropicRequest(nil, AnthropicOptions{}); err == nil {
		t.Fatal("expected nil layout error for Anthropic")
	}
	if _, err := BuildOpenAIRequest(nil, OpenAIOptions{}); err == nil {
		t.Fatal("expected nil layout error for OpenAI")
	}
	if computeRollingIndices(0, 10) != nil {
		t.Fatal("expected nil rolling indices for n=0")
	}
	if estimateBytesTokens(0) != 0 {
		t.Fatal("expected 0 tokens for 0 bytes")
	}

	// WarmupManager with nil metrics & empty POST body.
	mgr := NewWarmupManager(&mockWarmupCaller{}, layout, WarmupConfig{Enabled: true, TargetModel: "m1"})
	rr := httptest.NewRecorder()
	mgr.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/warmup", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on empty POST /v1/warmup, got %d", rr.Code)
	}
}
