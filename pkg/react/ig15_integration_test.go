package react_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/capability"
	"github.com/peter061112/gag/pkg/compaction"
	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/memory/local"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/tools"
)

// =============================================================================
// IG-1.5 Wave 1 Cross-Package Integration Gate 1:
// "1+1" L0 Neutral + MEMORY.md < 4200 tokens -> L1 Capability Activation ->
// Local vs AGMem Remote Stub Search Separation (Zero Silent Upload)
// =============================================================================
type stubRemoteAGMem struct {
	hits []local.RemoteHit
}

func (s *stubRemoteAGMem) SearchRemote(_ context.Context, _ string, _ int) ([]local.RemoteHit, error) {
	return s.hits, nil
}

func TestIG15_L0NeutralPlusMemoryBudgetAndL1Activation(t *testing.T) {
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, "config-home")
	repoRoot := filepath.Join(tmp, "workspace")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	// 1. Seed local persistent auto-memory (user + project scopes) and verify MEMORY.md budget.
	memEng, err := local.NewEngine(local.DefaultConfig(cfgHome, repoRoot))
	if err != nil {
		t.Fatalf("local.NewEngine: %v", err)
	}
	defer memEng.Close()

	if _, err := memEng.Write(context.Background(), local.WriteRequest{
		Scope:    local.ScopeUser,
		Category: local.CategoryUser,
		Name:     "user_style.md",
		Title:    "Concise Engineering Replies",
		Content:  "Prefer concise, verified answers without boilerplate.",
	}); err != nil {
		t.Fatalf("memEng.Write user: %v", err)
	}
	if _, err := memEng.Write(context.Background(), local.WriteRequest{
		Scope:    local.ScopeProject,
		Category: local.CategoryProject,
		Name:     "project_arch.md",
		Title:    "Wave 1 Core Engine",
		Content:  "Core engine uses 4-Zone KV layout and append-only JSONL DAG.",
	}); err != nil {
		t.Fatalf("memEng.Write project: %v", err)
	}

	// Verify CombinedSearch preserves [local-memory] vs [agmem] provenance boundary with zero upload.
	combined, err := memEng.CombinedSearch(context.Background(), local.SearchRequest{Query: "Wave 1 Core", Limit: 5}, &stubRemoteAGMem{
		hits: []local.RemoteHit{{Name: "kb-1", Title: "Remote KB Note", Snippet: "Wave 1 Core overview", Score: 0.9}},
	})
	if err != nil {
		t.Fatalf("CombinedSearch: %v", err)
	}
	sawLocalTag, sawRemoteTag := false, false
	for _, hit := range combined {
		if hit.SourceTag == local.SourceTagLocal {
			sawLocalTag = true
		}
		if hit.SourceTag == local.SourceTagAGMem {
			sawRemoteTag = true
		}
	}
	if !sawLocalTag || !sawRemoteTag {
		t.Fatalf("expected both [local-memory] and [agmem] tags in CombinedSearch, got %+v", combined)
	}

	// 2. Wire L0 CapabilityRegistry (+ tool_search/tool_call + local_code_ro + MEMORY.md) & L1 domain pack.
	frozenSnap, err := memEng.FreezeSessionSnapshot(context.Background())
	if err != nil {
		t.Fatalf("FreezeSessionSnapshot: %v", err)
	}
	capReg := capability.NewRegistry(capability.L0Config{
		EnableDynamicToolGateway: true,
		EnableLocalCodeRO:        true,
		MemoryIndex:              frozenSnap.Zone2(),
	})
	var domainCalled bool
	if err := capReg.RegisterCapability(capability.CapabilitySpec{
		ID:       "cluster_ops",
		Name:     "Cluster Operations",
		Summary:  "Inspect cluster workloads on demand",
		Guidance: "Always verify namespace before inspecting cluster resources.",
		Tools: []capability.ToolSpec{
			{
				Name:        "cluster_status",
				Description: "Read cluster health summary",
				ReadOnly:    true,
				Handler: func(_ context.Context, _ json.RawMessage) (capability.ToolResult, error) {
					domainCalled = true
					return capability.ToolResult{ToolName: "cluster_status", Content: `{"healthy":true}`}, nil
				},
			},
		},
	}); err != nil {
		t.Fatalf("RegisterCapability: %v", err)
	}

	// Verify L0 neutral + MEMORY.md + gateway + local_code_ro stays strictly < 4200 tokens!
	env, err := capReg.AssembleL0Request("1+1")
	if err != nil {
		t.Fatalf("AssembleL0Request: %v", err)
	}
	if env.EstimatedInputTokens >= capability.DefaultL0TokenBudget {
		t.Fatalf("L0+MEMORY.md estimated tokens = %d, must be < %d", env.EstimatedInputTokens, capability.DefaultL0TokenBudget)
	}
	if len(capReg.ActiveCapabilities()) != 0 {
		t.Fatalf("expected 0 pre-activated L1 capabilities for '1+1'")
	}

	// 3. Execute "1+1" L0 neutral turn -> 0 tool calls, 0 guard retries!
	rec := &eventRecorder{}
	prov := newScriptedProvider(
		scriptedStep{text: "2"},
		// Turn 2: Activate L1 capability in Pass 2 & execute its domain tool in Pass 3!
		scriptedStep{toolCalls: []llm.ToolCall{
			{ID: "l1-act", Name: "activate_capabilities", Input: json.RawMessage(`{"capabilities":["cluster_ops"]}`)},
			{ID: "l1-call", Name: "cluster_status", Input: json.RawMessage(`{}`)},
		}},
		scriptedStep{text: "cluster is healthy"},
	)

	eng, err := react.NewEngine(react.EngineConfig{
		Provider:           prov,
		CapabilityRegistry: capReg,
		LocalMemory:        memEng,
		EventEmitter:       rec.emit,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	resQA, err := eng.Run(context.Background(), react.RunConfig{SessionID: "ig15-l0", UserPrompt: "1+1"})
	if err != nil {
		t.Fatalf("Run '1+1': %v", err)
	}
	if resQA.ToolsUsed != 0 || resQA.GuardRetries != 0 || resQA.FinalText != "2" {
		t.Fatalf("unexpected L0 Q&A result: %+v", resQA)
	}

	// 4. Execute L1 activation + unlocked domain tool turn!
	resL1, err := eng.Run(context.Background(), react.RunConfig{SessionID: "ig15-l0", UserPrompt: "check cluster status"})
	if err != nil {
		t.Fatalf("Run L1 activation: %v", err)
	}
	if !domainCalled || !capReg.IsCapabilityActive("cluster_ops") || resL1.FinalText != "cluster is healthy" {
		t.Fatalf("L1 activation flow failed: domainCalled=%v active=%v res=%+v", domainCalled, capReg.ActiveCapabilities(), resL1)
	}
	// Verify step.update emitted CapabilityChanged!
	sawCapChanged := false
	for _, ce := range rec.all() {
		if ce.typ == events.EventStepUpdate {
			su := ce.payload.(events.StepUpdatePayload)
			if su.CapabilityChanged != nil && len(su.CapabilityChanged.Activated) == 1 && su.CapabilityChanged.Activated[0] == "cluster_ops" {
				sawCapChanged = true
			}
		}
	}
	if !sawCapChanged {
		t.Fatalf("expected step.update with CapabilityChanged.Activated=[cluster_ops]")
	}
}

// =============================================================================
// IG-1.5 Wave 1 Cross-Package Integration Gate 2:
// Tier-2 tool_call Metadata Unpacking + KV Prefix Stability (prefix_stable=true) +
// Cross-Compaction .agents/rules Dedup Reset
// =============================================================================
func TestIG15_Tier2UnpackingKVPrefixStabilityAndCrossCompactionRuleDedup(t *testing.T) {
	repoRoot := t.TempDir()
	rulesDir := filepath.Join(repoRoot, ".agents", "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatalf("MkdirAll rules: %v", err)
	}
	ruleFile := filepath.Join(rulesDir, "go-api.md")
	ruleContent := "---\ndescription: API handler rules\npaths:\n  - \"pkg/api/**\"\n---\nALWAYS validate request headers in pkg/api handlers.\n"
	if err := os.WriteFile(ruleFile, []byte(ruleContent), 0o600); err != nil {
		t.Fatalf("WriteFile rule: %v", err)
	}

	ruleReg, err := config.DiscoverRules(config.RuleDiscoveryOptions{RepoRoot: repoRoot})
	if err != nil {
		t.Fatalf("DiscoverRules: %v", err)
	}
	if ruleReg.StartupZone2Bytes() != 0 {
		t.Fatalf("rules must consume 0 startup Zone 2 tokens, got %d", ruleReg.StartupZone2Bytes())
	}

	// Setup Tier-2 dynamic tool registry with frozen Zone 1 prefix!
	toolReg := tools.NewRegistry(tools.RegistryConfig{
		CachePolicy:        tools.CachePolicyPreservePrefix,
		EnableTier2Gateway: true,
		CoreMetaTools:      tools.DefaultCoreMetaToolSpecs(),
	})
	oldTool, _ := tools.NewRawTool("legacy_inspect", "old tool", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: "legacy"}, nil
	}, tools.WithReadOnly(true))
	_ = toolReg.Register(oldTool)
	z1Before := toolReg.FreezeEpoch()

	// Mid-session dynamic add & tombstone removal under high prefix tokens -> Zone 1 SHA-256 MUST NOT CHANGE!
	dynInspector, _ := tools.NewRawTool("mcp.api.inspect", "inspect API handler", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: strings.Repeat("handler analysis details ", 250)}, nil
	}, tools.WithReadOnly(true))
	if err := toolReg.AddToolsFrom(tools.SourceMCP, 4096, dynInspector); err != nil {
		t.Fatalf("AddToolsFrom: %v", err)
	}
	if err := toolReg.RemoveToolsFrom(tools.SourceMCP, 4096, "legacy_inspect"); err != nil {
		t.Fatalf("RemoveToolsFrom: %v", err)
	}
	_, z1After := toolReg.Zone1ToolsJSON()
	if z1Before != z1After {
		t.Fatalf("Tier-2 hot-swap mutated Zone 1 SHA-256! before=%s after=%s", z1Before, z1After)
	}

	// Configure tight compaction policy so Stage 2 compaction fires between Turn 2 and Turn 3!
	// With C=12000, O=1024, ratio=0.50: O_eff=1024, S_buf=4096, U_max=6880, S_turn=4096, T_compact=2784.
	compPol, err := compaction.ComputePolicy(12_000, 1_024, compaction.PolicyOptions{TriggerRatio: 0.50})
	if err != nil {
		t.Fatalf("ComputePolicy: %v", err)
	}
	comp := compaction.NewCompactor(compaction.CompactorConfig{})

	auditSink := audit.NewMemSink()
	polEng, _, err := policy.NewEngine(policy.EngineConfig{
		InitialMode:   string(spi.PermissionWorkspaceWrite),
		WorkspaceRoot: repoRoot,
		AuditSink:     auditSink,
	})
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}

	dagPath := filepath.Join(t.TempDir(), "ig15-dag.jsonl")
	dag, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: dagPath})
	if err != nil {
		t.Fatalf("OpenDAGStore: %v", err)
	}
	defer dag.Close()

	rec := &eventRecorder{}
	prov := newScriptedProvider(
		// Turn 1 (epoch 0): invokes dynamic tool via Tier-2 tool_call targeting pkg/api/handler.go -> rule injected in Zone 4!
		scriptedStep{
			toolCalls: []llm.ToolCall{{
				ID:    "t2-1",
				Name:  "tool_call",
				Input: json.RawMessage(`{"name":"mcp.api.inspect","arguments":{"path":"pkg/api/handler.go"}}`),
			}},
			usage: &llm.CanonicalUsage{InputTokens: 600, OutputTokens: 100, TotalTokens: 700, CacheKnown: true, CacheReadTokens: 400},
		},
		// Turn 2 (still epoch 0): rule MUST be deduplicated (NOT re-injected); returns large response pushing over T_compact!
		scriptedStep{
			text:  strings.Repeat("Detailed design review notes for pkg/api handler validation. ", 220),
			usage: &llm.CanonicalUsage{InputTokens: 2900, OutputTokens: 600, TotalTokens: 3500, CacheKnown: true, CacheReadTokens: 2500},
		},
		// Turn 3 (after Stage 2 compaction advances epoch to 1!): rule MUST be re-injected cleanly in epoch 1!
		scriptedStep{
			text:  "verified in epoch 1",
			usage: &llm.CanonicalUsage{InputTokens: 500, OutputTokens: 50, TotalTokens: 550},
		},
	)

	eng, err := react.NewEngine(react.EngineConfig{
		Provider:         prov,
		ToolRegistry:     toolReg,
		PolicyEngine:     polEng,
		RuleRegistry:     ruleReg,
		Compactor:        comp,
		CompactionPolicy: &compPol,
		DAGStore:         dag,
		AuditSink:        auditSink,
		EventEmitter:     rec.emit,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Run 1 (Turns 1 & 2, epoch 0): verify KV prefix_stable=true!
	res1, err := eng.Run(context.Background(), react.RunConfig{
		SessionID:   "ig15-t2",
		UserPrompt:  "review pkg/api/handler.go",
		ActivePaths: []string{"pkg/api/handler.go"},
	})
	if err != nil {
		t.Fatalf("Run 1: %v", err)
	}
	if !res1.LastDriftReport.PrefixStable {
		t.Fatalf("expected prefix_stable=true across steady-state Tier-2 turns; got %+v", res1.LastDriftReport)
	}

	// Run 2 (Turn 3): triggers Stage 2 compaction (epoch 0 -> 1) and re-injects pkg/api rule in epoch 1!
	res2, err := eng.Run(context.Background(), react.RunConfig{
		SessionID:   "ig15-t2",
		UserPrompt:  "double check pkg/api/handler.go after compaction",
		ActivePaths: []string{"pkg/api/handler.go"},
	})
	if err != nil {
		t.Fatalf("Run 2: %v", err)
	}
	if res2.FinalText != "verified in epoch 1" {
		t.Fatalf("FinalText = %q", res2.FinalText)
	}
	if comp.Epoch() < 1 {
		t.Fatalf("expected compaction epoch >= 1 after Stage 2, got %d", comp.Epoch())
	}
	if !res2.LastDriftReport.PrefixStable {
		t.Fatalf("expected planned compaction reset to keep PrefixStable=true, got %+v", res2.LastDriftReport)
	}

	// Count rule injections across the 3 outbound LLM requests:
	// Req 0 (epoch 0): injected (1)
	// Req 1 (epoch 0): deduplicated (0)
	// Req 2 (epoch 1 after compaction): re-injected (1)!
	reqs := prov.Requests()
	if len(reqs) != 3 {
		t.Fatalf("expected 3 outbound requests, got %d", len(reqs))
	}
	hasRule := func(r llm.Request) bool {
		for _, m := range r.Messages {
			for _, p := range m.Content {
				if strings.Contains(p.Text, "ALWAYS validate request headers in pkg/api handlers.") {
					return true
				}
			}
		}
		return false
	}
	if !hasRule(reqs[0]) || hasRule(reqs[1]) || !hasRule(reqs[2]) {
		t.Fatalf("cross-compaction rule dedup mismatch: req0=%v (want true), req1=%v (want false), req2=%v (want true)",
			hasRule(reqs[0]), hasRule(reqs[1]), hasRule(reqs[2]))
	}
}

// =============================================================================
// IG-1.5 Wave 1 Cross-Package Integration Gate 3:
// http.RoundTripper Offline Record/Replay Cassette Smoke + pkg/telemetry +
// pkg/audit + pkg/events (17 canonical + custom) + spi.MemStore/MemCoordinator/MemSubagentDispatcher
// =============================================================================
type recordedExchange struct {
	Method     string
	Path       string
	StatusCode int
	Headers    http.Header
	Body       []byte
}

type cassetteRoundTripper struct {
	mu       sync.Mutex
	base     http.RoundTripper
	replay   bool
	entries  []recordedExchange
	playIdx  int
}

func (c *cassetteRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	c.mu.Lock()
	isReplay := c.replay
	c.mu.Unlock()

	if isReplay {
		c.mu.Lock()
		if c.playIdx >= len(c.entries) {
			c.mu.Unlock()
			return nil, fmt.Errorf("cassette exhausted at index %d", c.playIdx)
		}
		ex := c.entries[c.playIdx]
		c.playIdx++
		c.mu.Unlock()

		hdr := make(http.Header)
		for k, vals := range ex.Headers {
			hdr[k] = append([]string(nil), vals...)
		}
		return &http.Response{
			StatusCode: ex.StatusCode,
			Header:     hdr,
			Body:       io.NopCloser(bytes.NewReader(ex.Body)),
			Request:    req,
		}, nil
	}

	resp, err := c.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	bodyBytes, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}

	hdrCopy := make(http.Header)
	for k, vals := range resp.Header {
		hdrCopy[k] = append([]string(nil), vals...)
	}
	c.mu.Lock()
	c.entries = append(c.entries, recordedExchange{
		Method:     req.Method,
		Path:       req.URL.Path,
		StatusCode: resp.StatusCode,
		Headers:    hdrCopy,
		Body:       bodyBytes,
	})
	c.mu.Unlock()

	resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	return resp, nil
}

func TestIG15_OfflineRoundTripperRecordReplayTelemetryAuditAndSPIContracts(t *testing.T) {
	// 1. Validate frozen pkg/events contract: 17 canonical types + custom.<ns>.<name>.
	if len(events.CanonicalEventTypes()) != 17 || len(events.ControlEventTypes()) != 14 || len(events.DeltaEventTypes()) != 3 {
		t.Fatalf("canonical event counts drifted: total=%d control=%d delta=%d",
			len(events.CanonicalEventTypes()), len(events.ControlEventTypes()), len(events.DeltaEventTypes()))
	}
	if err := events.ValidateEventType("custom.eval.cassette_replayed"); err != nil {
		t.Fatalf("custom event validation failed: %v", err)
	}
	if err := events.ValidateEventType("nonstandard_snake_event"); err == nil {
		t.Fatalf("expected invalid non-canonical event to be rejected")
	}

	// 2. Start local mock OpenAI SSE server for Phase A (Record).
	var srvCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvCalls++
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Oneapi-Request-Id", fmt.Sprintf("gw-req-%d", srvCalls))
		w.Header().Set("X-Request-Id", fmt.Sprintf("up-req-%d", srvCalls))
		if srvCalls == 1 {
			// Emit one mutating tool call + usage!
			_, _ = io.WriteString(w, "data: {\"id\":\"cmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"tool_calls\":[{\"index\":0,\"id\":\"call_rec_1\",\"type\":\"function\",\"function\":{\"name\":\"apply_note\",\"arguments\":\"{\\\"note\\\":\\\"hello\\\"}\"}}]}}]}\n\n")
			_, _ = io.WriteString(w, "data: {\"id\":\"cmpl-1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":140,\"completion_tokens\":25,\"total_tokens\":165}}\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}
		// Final response after tool execution!
		_, _ = io.WriteString(w, "data: {\"id\":\"cmpl-2\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"cassette replay verified\"}}]}\n\n")
		_, _ = io.WriteString(w, "data: {\"id\":\"cmpl-2\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":200,\"completion_tokens\":15,\"total_tokens\":215,\"prompt_tokens_details\":{\"cached_tokens\":140}}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))

	cassette := &cassetteRoundTripper{}

	runFullStack := func(t *testing.T, runID string, replayMode bool) (*react.RunResult, *telemetry.Registry, *telemetry.MemSpanExporter, *audit.MemSink, *spi.MemStore, *spi.MemCoordinator, *eventRecorder) {
		cassette.mu.Lock()
		cassette.replay = replayMode
		cassette.playIdx = 0
		cassette.mu.Unlock()

		reg := telemetry.NewRegistry()
		stdMetrics, err := telemetry.NewStandardMetrics(reg)
		if err != nil {
			t.Fatalf("NewStandardMetrics: %v", err)
		}
		spanExp := &telemetry.MemSpanExporter{}
		tracer := telemetry.NewTracer(telemetry.TracerConfig{Exporter: spanExp})
		auditSink := audit.NewMemSink()
		memStore := spi.NewMemStore()
		memCoord := spi.NewMemCoordinator()
		subDisp := spi.NewMemSubagentDispatcher(nil)

		// Verify all 3 canonical SubagentIsolation modes on MemSubagentDispatcher!
		for _, iso := range []spi.SubagentIsolation{spi.IsolationLightweight, spi.IsolationIsolated, spi.IsolationRemote} {
			h, dErr := subDisp.Dispatch(context.Background(), spi.SubagentRequest{
				SessionID: "ig15-sess",
				Prompt:    "check-" + string(iso),
				Isolation: iso,
			})
			if dErr != nil {
				t.Fatalf("Dispatch(%s): %v", iso, dErr)
			}
			sRes, wErr := subDisp.Wait(context.Background(), h.ID)
			if wErr != nil || sRes.Isolation != iso || sRes.Status != spi.SubagentStatusCompleted {
				t.Fatalf("Wait(%s) mismatch: res=%+v err=%v", iso, sRes, wErr)
			}
		}

		llmClient, err := llm.NewClient(llm.Config{
			ProviderName: "openai",
			Protocol:     llm.ProtocolOpenAIChat,
			BaseURL:      srv.URL,
			AuthMode:     llm.AuthNone,
			Capabilities: llm.ModelCapabilities{
				ModelFamily:  "gpt-test",
				ContextLimit: 128_000,
				MaxOutput:    8_192,
				Pricing:      llm.ModelPricing{InputPerMillion: 2.0, OutputPerMillion: 8.0, Known: true},
			},
			Metrics: stdMetrics,
			Tracer:  tracer,
		}, llm.WithTransportWrapper(func(base http.RoundTripper) http.RoundTripper {
			cassette.mu.Lock()
			if cassette.base == nil {
				cassette.base = base
			}
			cassette.mu.Unlock()
			return cassette
		}))
		if err != nil {
			t.Fatalf("llm.NewClient: %v", err)
		}

		toolReg := tools.NewRegistry(tools.RegistryConfig{})
		noteTool, _ := tools.NewRawTool("apply_note", "store note", nil, func(_ context.Context, args json.RawMessage) (tools.ToolResult, error) {
			return tools.ToolResult{Text: "saved:" + string(args)}, nil
		}, tools.WithMutating(true))
		_ = toolReg.Register(noteTool)

		rec := &eventRecorder{}
		eng, err := react.NewEngine(react.EngineConfig{
			Provider:           llmClient,
			ProviderName:       "openai",
			Protocol:           llm.ProtocolOpenAIChat,
			Model:              "gpt-test",
			ToolRegistry:       toolReg,
			Store:              memStore,
			Coordinator:        memCoord,
			SubagentDispatcher: subDisp,
			AuditSink:          auditSink,
			StandardMetrics:    stdMetrics,
			Tracer:             tracer,
			TaintTracker:       taint.NewTracker(),
			EventEmitter:       rec.emit,
			FrameSink:          rec.sink,
		})
		if err != nil {
			t.Fatalf("NewEngine: %v", err)
		}

		res, err := eng.Run(context.Background(), react.RunConfig{
			SessionID:    "ig15-sess",
			RunID:        runID,
			OwnerID:      "ig15-owner",
			NodeID:       "ig15-node",
			UserPrompt:   "record a note",
			AcquireLease: true,
			LeaseTTL:     10 * time.Second,
		})
		if err != nil {
			t.Fatalf("Engine.Run(replay=%v) failed: %v", replayMode, err)
		}
		return res, reg, spanExp, auditSink, memStore, memCoord, rec
	}

	// Phase A: Record against live local httptest.Server!
	resRec, _, _, _, _, _, _ := runFullStack(t, "run-record", false)
	if resRec.FinalText != "cassette replay verified" {
		t.Fatalf("Record FinalText = %q", resRec.FinalText)
	}

	// Shut down httptest.Server completely so Phase B is 100% offline!
	srv.Close()

	// Phase B: Replay offline via cassette RoundTripper with zero network!
	resRep, reg, spanExp, auditSink, memStore, memCoord, rec := runFullStack(t, "run-replay", true)
	if resRep.FinalText != "cassette replay verified" || resRep.StopReason != react.StopCompleted {
		t.Fatalf("Offline replay result mismatch: %+v", resRep)
	}

	// Verify Coordinator released the lease cleanly upon Run exit!
	if memCoord.ActiveCount("ig15-owner") != 0 {
		t.Fatalf("expected 0 active leases after Run completion, got %d", memCoord.ActiveCount("ig15-owner"))
	}

	// Verify MemStore persisted session, messages, monotonic EventSeq, and CompletedToolCallIDs checkpoint!
	sessRec, err := memStore.GetSession(context.Background(), "ig15-owner", "ig15-sess")
	if err != nil || sessRec.ContentRev <= 1 || sessRec.EventSeq == 0 {
		t.Fatalf("unexpected MemStore session state: %+v err=%v", sessRec, err)
	}
	cp, err := memStore.LoadCheckpoint(context.Background(), "ig15-owner", "run-replay")
	if err != nil || len(cp.CompletedToolCallIDs) != 1 || cp.CompletedToolCallIDs[0] != "call_rec_1" {
		t.Fatalf("expected CompletedToolCallIDs=[call_rec_1] in checkpoint, got %+v err=%v", cp, err)
	}

	// Verify immutable EncodedFrames have strictly monotonic Seq!
	var prevSeq uint64
	for _, fr := range rec.frames {
		if fr.Seq <= prevSeq {
			t.Fatalf("non-monotonic EncodedFrame.Seq: %d <= %d", fr.Seq, prevSeq)
		}
		prevSeq = fr.Seq
	}

	// Verify pkg/telemetry Prometheus exposition contains canonical metrics & W3C spans recorded!
	promText := reg.GatherText()
	for _, metric := range []string{"gag_runs_total", "gag_turns_total", "gag_llm_tokens_total", "gag_tool_calls_total"} {
		if !strings.Contains(promText, metric) {
			t.Fatalf("Prometheus output missing expected metric %q:\n%s", metric, promText)
		}
	}
	if len(spanExp.Spans()) == 0 {
		t.Fatalf("expected W3C spans exported to MemSpanExporter")
	}

	// Verify pkg/audit MemSink recorded hash-chained tool execution event!
	auditEvents := auditSink.Events()
	if len(auditEvents) == 0 {
		t.Fatalf("expected audit events in MemSink")
	}
	expectedPrev := audit.GenesisHash
	for _, ev := range auditEvents {
		if ev.PrevHash != expectedPrev {
			t.Fatalf("broken audit prev_hash chain at seq %d", ev.Seq)
		}
		h, err := audit.ComputeEntryHash(ev)
		if err != nil || h != ev.EntryHash {
			t.Fatalf("audit entry hash verification failed at seq %d: got %q want %q", ev.Seq, ev.EntryHash, h)
		}
		expectedPrev = ev.EntryHash
	}
}
