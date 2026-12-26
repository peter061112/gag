package tools_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/resilience"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/tools"
)

func synthAPIKey() string {
	return "sk-proj-" + "SynthTool0" + "123456789A" + "bCdEfGhIj"
}

func synthAWSKey() string {
	return "AKIA" + "SYNTH001" + "23456789"
}

// TC-GAG-DYNTOOL-001 (G-01): NewFuncTool reflection JSON Schema generation (nested structs,
// required, enum, minimum/maximum, slices, maps) + strict 5-layer middleware order +
// bidirectional secret redaction and UTF-8 safe truncation.
func TestFuncToolSchemaAndMiddlewareOrder(t *testing.T) {
	type Filter struct {
		Env   string            `json:"env" desc:"target environment" enum:"dev,staging,prod" required:"true"`
		Tags  []string          `json:"tags,omitempty" desc:"label tags"`
		Meta  map[string]string `json:"meta,omitempty" desc:"extra metadata"`
		Limit int               `json:"limit" desc:"max items" minimum:"1" maximum:"100"`
	}
	type QueryInput struct {
		Query  string  `json:"query" desc:"search query" minLength:"2" maxLength:"200" required:"true"`
		Filter Filter  `json:"filter" desc:"structured filter" required:"true"`
		Note   *string `json:"note,omitempty" desc:"optional note"`
		Raw    []byte  `json:"raw,omitempty"`
	}

	secret := synthAPIKey()
	tool, err := tools.NewFuncTool[QueryInput, string](
		"search_items",
		"Search indexed items",
		func(_ context.Context, in QueryInput) (string, error) {
			return fmt.Sprintf("query=%s env=%s token=%s %s",
				in.Query, in.Filter.Env, secret, strings.Repeat("中", 9000)), nil
		},
		tools.WithNamespace("catalog"),
		tools.WithGroup("catalog"),
		tools.WithReadOnly(true),
		tools.WithMaxOutputBytes(2048),
	)
	if err != nil {
		t.Fatalf("NewFuncTool failed: %v", err)
	}
	if tool.Spec().Name != "catalog.search_items" {
		t.Fatalf("expected namespaced name catalog.search_items, got %q", tool.Spec().Name)
	}

	// Verify auto-generated JSON Schema structure matches tags 100%.
	var schema map[string]any
	if err := json.Unmarshal(tool.Spec().Parameters, &schema); err != nil {
		t.Fatalf("unmarshal generated schema: %v", err)
	}
	if schema["type"] != "object" {
		t.Fatalf("expected root type=object, got %v", schema["type"])
	}
	props := schema["properties"].(map[string]any)
	filterProp := props["filter"].(map[string]any)
	filterProps := filterProp["properties"].(map[string]any)
	envProp := filterProps["env"].(map[string]any)
	if !reflect.DeepEqual(envProp["enum"], []any{"dev", "staging", "prod"}) {
		t.Fatalf("unexpected env enum: %#v", envProp["enum"])
	}
	limitProp := filterProps["limit"].(map[string]any)
	if limitProp["minimum"] != float64(1) || limitProp["maximum"] != float64(100) {
		t.Fatalf("unexpected limit bounds: %#v", limitProp)
	}
	if _, ok := filterProps["meta"].(map[string]any)["additionalProperties"]; !ok {
		t.Fatalf("expected additionalProperties on map field: %#v", filterProps["meta"])
	}

	// Track exact 5-layer middleware entry order.
	var order []tools.MiddlewareLayer
	reg := telemetry.NewRegistry()
	stdMetrics, _ := telemetry.NewStandardMetrics(reg)
	toolMetrics, _ := tools.RegisterToolMetrics(reg)
	auditSink := audit.NewMemSink()

	exec := tools.NewExecutor(tools.ExecutorConfig{
		Redactor:        redactor.New(),
		AuditSink:       auditSink,
		StandardMetrics: stdMetrics,
		ToolMetrics:     toolMetrics,
		OnMiddlewareEnter: func(layer tools.MiddlewareLayer) {
			order = append(order, layer)
		},
	})

	args := json.RawMessage(`{"query":"latency","filter":{"env":"prod","limit":10,"tags":["api"],"meta":{"k":"v"}}}`)
	res, err := exec.ExecuteTool(context.Background(), tool, tools.ToolCallRequest{
		CallID: "call-1",
		Args:   args,
	})
	if err != nil {
		t.Fatalf("ExecuteTool failed: %v", err)
	}

	wantOrder := []tools.MiddlewareLayer{
		tools.LayerPermission,
		tools.LayerSandbox,
		tools.LayerSecretRedactor,
		tools.LayerTelemetryAudit,
		tools.LayerOutputTruncation,
	}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("middleware order mismatch:\ngot:  %v\nwant: %v", order, wantOrder)
	}

	if strings.Contains(res.Text, secret) || !strings.Contains(res.Text, "[REDACTED:") {
		t.Fatalf("expected secret redacted from tool output: %q", res.Text[:min(200, len(res.Text))])
	}
	if len(res.Text) > 2048 || !utf8.ValidString(res.Text) {
		t.Fatalf("expected UTF-8 valid truncated output <= 2048 bytes, got len=%d valid=%v", len(res.Text), utf8.ValidString(res.Text))
	}
	if len(auditSink.Events()) != 1 {
		t.Fatalf("expected 1 audit event, got %d", len(auditSink.Events()))
	}
}

// TC-GAG-DYNTOOL-002 (G-02): Tier-2 cache-safe hot-plug & tombstone (Zone 1 SHA-256 byte-identical,
// static tool_search/tool_call frozen at epoch start, one-shot Zone 4 <tools_changed>, canonical events).
func TestTier2CacheSafeHotPlugAndTombstone(t *testing.T) {
	tReg := telemetry.NewRegistry()
	toolMetrics, _ := tools.RegisterToolMetrics(tReg)

	type emittedEv struct {
		typ     events.EventType
		payload any
	}
	var mu sync.Mutex
	var emitted []emittedEv

	reg := tools.NewRegistry(tools.RegistryConfig{
		CachePolicy:        tools.CachePolicyPreservePrefix,
		UpstreamProtocol:   tools.UpstreamOpenAIChat,
		EnableTier2Gateway: true,
		CoreMetaTools:      tools.DefaultCoreMetaToolSpecs(),
		ToolMetrics:        toolMetrics,
		EventEmitter: func(typ events.EventType, payload any) {
			mu.Lock()
			emitted = append(emitted, emittedEv{typ: typ, payload: payload})
			mu.Unlock()
		},
	})

	type EchoIn struct {
		Msg string `json:"msg" required:"true"`
	}
	origTool, _ := tools.NewFuncTool[EchoIn, string]("old_tool", "legacy checker", func(_ context.Context, in EchoIn) (string, error) {
		return "old:" + in.Msg, nil
	}, tools.WithReadOnly(true))
	if err := reg.Register(origTool); err != nil {
		t.Fatalf("Register origTool: %v", err)
	}

	// Freeze epoch with 8 core meta-tools + 2 static Tier-2 gateway tools (tool_search, tool_call) + origTool.
	hashBefore := reg.FreezeEpoch()
	rawBefore, _ := reg.Zone1ToolsJSON()

	visible := reg.ListVisible()
	hasSearch, hasCall := false, false
	for _, s := range visible {
		if s.Name == "tool_search" {
			hasSearch = true
		}
		if s.Name == "tool_call" {
			hasCall = true
		}
	}
	if !hasSearch || !hasCall || len(visible) < 10 {
		t.Fatalf("expected 8 core + tool_search + tool_call in L0 Zone 1, got len=%d search=%v call=%v", len(visible), hasSearch, hasCall)
	}

	// Mid-session (> 10k prefix tokens): add new_tool & remove old_tool.
	newTool, _ := tools.NewFuncTool[EchoIn, string]("hot_diag", "live cluster diagnostics", func(_ context.Context, in EchoIn) (string, error) {
		return "hot:" + in.Msg, nil
	}, tools.WithNamespace("ops"), tools.WithReadOnly(true))

	if err := reg.AddToolsFrom(tools.SourceSDK, 12000, newTool); err != nil {
		t.Fatalf("AddToolsFrom failed: %v", err)
	}
	if err := reg.RemoveToolsFrom(tools.SourceSDK, 12000, "old_tool"); err != nil {
		t.Fatalf("RemoveToolsFrom failed: %v", err)
	}

	rawAfter, hashAfter := reg.Zone1ToolsJSON()
	if hashBefore != hashAfter || string(rawBefore) != string(rawAfter) {
		t.Fatalf("Tier 2 violated Zone 1 immutability! before=%s after=%s", hashBefore, hashAfter)
	}

	// Zone 4 <tools_changed> emitted exactly once.
	notice1 := reg.ConsumeZone4Notice()
	if !strings.Contains(notice1, "ops.hot_diag") || !strings.Contains(notice1, "old_tool") {
		t.Fatalf("unexpected Zone 4 notice: %q", notice1)
	}
	if notice2 := reg.ConsumeZone4Notice(); notice2 != "" {
		t.Fatalf("expected one-shot Zone 4 notice empty on second read, got %q", notice2)
	}

	// Discover new tool via tool_search and invoke via tool_call.
	searchRes, err := reg.ExecuteGatewayToolSearch(context.Background(), json.RawMessage(`{"query":"diagnostics","namespace":"ops","top_k":3}`))
	if err != nil || !strings.Contains(searchRes.Text, "ops.hot_diag") {
		t.Fatalf("tool_search failed: res=%+v err=%v", searchRes, err)
	}

	exec := tools.NewExecutor(tools.ExecutorConfig{ToolMetrics: toolMetrics})
	callRes, err := reg.ExecuteGatewayToolCall(context.Background(), exec, "gw-1", json.RawMessage(`{"name":"ops.hot_diag","arguments":{"msg":"ping"}}`))
	if err != nil || callRes.Text != "hot:ping" {
		t.Fatalf("tool_call on newly added tool failed: res=%+v err=%v", callRes, err)
	}

	// Misdirected call to tombstoned tool returns "tool disabled; do not retry".
	deadRes, deadErr := reg.ExecuteGatewayToolCall(context.Background(), exec, "gw-2", json.RawMessage(`{"name":"old_tool","arguments":{"msg":"x"}}`))
	if !errors.Is(deadErr, tools.ErrToolDisabled) || deadRes.Text != "tool disabled; do not retry" {
		t.Fatalf("expected tombstone error, got res=%+v err=%v", deadRes, deadErr)
	}

	// Verify canonical step.update and notice events were emitted.
	mu.Lock()
	defer mu.Unlock()
	sawStep, sawNotice := false, false
	for _, ev := range emitted {
		if ev.typ == events.EventStepUpdate {
			sawStep = true
		}
		if ev.typ == events.EventNotice {
			sawNotice = true
		}
	}
	if !sawStep || !sawNotice {
		t.Fatalf("expected canonical step.update and notice events, got %+v", emitted)
	}
}

// TC-GAG-DYNTOOL-003 (G-03): Tier-1 native deferred wire contract for Anthropic
// (defer_loading=true, ZERO cache_control on deferred tools, Zone 4 tool_reference)
// and OpenAI Responses (native tool_search + namespace).
func TestTier1NativeDeferredWireContract(t *testing.T) {
	type In struct {
		ID string `json:"id"`
	}
	coreTool, _ := tools.NewFuncTool[In, string]("core_read", "core tool", func(_ context.Context, in In) (string, error) {
		return in.ID, nil
	})
	defTool, _ := tools.NewFuncTool[In, string]("list_issues", "deferred issue tool", func(_ context.Context, in In) (string, error) {
		return in.ID, nil
	}, tools.WithNamespace("mcp.tracker"), tools.WithDeferred(true))

	// Anthropic Tier 1.
	anthReg := tools.NewRegistry(tools.RegistryConfig{
		UpstreamProtocol:      tools.UpstreamAnthropic,
		NativeDeferredEnabled: true,
	})
	_ = anthReg.Register(coreTool, defTool)
	if tier := anthReg.SelectTier(8000); tier != tools.TierNativeDeferred {
		t.Fatalf("expected TierNativeDeferred for Anthropic, got %s", tier)
	}
	anthPayload, err := anthReg.BuildTier1AnthropicPayload()
	if err != nil {
		t.Fatalf("BuildTier1AnthropicPayload: %v", err)
	}
	foundDeferred := false
	for _, entry := range anthPayload {
		if entry["name"] == "mcp.tracker.list_issues" {
			foundDeferred = true
			if entry["defer_loading"] != true {
				t.Fatalf("expected defer_loading=true on deferred tool: %+v", entry)
			}
			if _, hasCC := entry["cache_control"]; hasCC {
				t.Fatalf("FORBIDDEN: deferred Anthropic tool must NOT carry cache_control: %+v", entry)
			}
		}
	}
	if !foundDeferred {
		t.Fatal("deferred tool missing from Anthropic payload")
	}
	ref := tools.BuildTier1ToolReference("mcp.tracker.list_issues")
	if ref["type"] != "tool_reference" || ref["tool_name"] != "mcp.tracker.list_issues" {
		t.Fatalf("unexpected Zone 4 tool_reference: %+v", ref)
	}

	// OpenAI Responses Tier 1.
	respReg := tools.NewRegistry(tools.RegistryConfig{
		UpstreamProtocol:      tools.UpstreamOpenAIResponses,
		NativeDeferredEnabled: true,
	})
	_ = respReg.Register(coreTool, defTool)
	if tier := respReg.SelectTier(8000); tier != tools.TierNativeDeferred {
		t.Fatalf("expected TierNativeDeferred for OpenAI Responses, got %s", tier)
	}
	respPayload, err := respReg.BuildTier1OpenAIResponsesPayload()
	if err != nil {
		t.Fatalf("BuildTier1OpenAIResponsesPayload: %v", err)
	}
	if len(respPayload) < 3 || respPayload[0]["type"] != "tool_search" {
		t.Fatalf("expected leading tool_search entry in Responses payload: %+v", respPayload)
	}
	sawNS := false
	for _, entry := range respPayload {
		if entry["name"] == "mcp.tracker.list_issues" && entry["namespace"] == "mcp.tracker" {
			sawNS = true
		}
	}
	if !sawNS {
		t.Fatalf("expected namespace field on OpenAI Responses tool entry: %+v", respPayload)
	}
}

// TC-GAG-DYNTOOL-004 (G-04): Stage 2 compaction epoch boundary cleans all tombstones,
// drops stale <tools_changed> notices, and materializes active tools lexicographically.
func TestEpochBoundaryCleanMaterialization(t *testing.T) {
	type In struct{}
	mk := func(name string) tools.Tool {
		tl, _ := tools.NewFuncTool[In, string](name, "desc "+name, func(_ context.Context, _ In) (string, error) { return name, nil })
		return tl
	}

	reg := tools.NewRegistry(tools.RegistryConfig{EnableTier2Gateway: true})
	_ = reg.Register(mk("zebra"), mk("beta"))
	reg.FreezeEpoch()

	_ = reg.AddToolsFrom(tools.SourceSDK, 5000, mk("alpha"))
	_ = reg.RemoveToolsFrom(tools.SourceSDK, 5000, "zebra")
	if !reg.IsTombstoned("zebra") {
		t.Fatal("expected zebra tombstoned prior to compaction")
	}

	mat := reg.CompactEpochBoundary()
	if mat.Epoch != 2 || mat.ClearedTombstones != 1 {
		t.Fatalf("unexpected materialization summary: %+v", mat)
	}
	if reg.IsTombstoned("zebra") {
		t.Fatal("tombstone should be purged after epoch compaction")
	}
	if notice := reg.ConsumeZone4Notice(); notice != "" {
		t.Fatalf("expected stale Zone 4 notice cleared at epoch boundary, got %q", notice)
	}

	// Verify active visible tools are strictly sorted lexicographically and exclude tombstoned zebra.
	for i := 1; i < len(mat.VisibleTools); i++ {
		if mat.VisibleTools[i-1] >= mat.VisibleTools[i] {
			t.Fatalf("visible tools not lexicographically sorted: %v", mat.VisibleTools)
		}
	}
	for _, name := range mat.VisibleTools {
		if name == "zebra" {
			t.Fatalf("removed tool zebra should not appear in new epoch: %v", mat.VisibleTools)
		}
	}
}

// TC-GAG-DYNTOOL-005 (G-05): Registration & permission negative paths (invalid names, duplicates,
// permission denial, inactive capability, missing required JSON fields, zero handler invocations).
func TestToolRegistrationAndPermissionNegatives(t *testing.T) {
	type ReqIn struct {
		Target string `json:"target" required:"true"`
		Mode   string `json:"mode" enum:"fast,safe"`
	}

	var handlerCalls atomic.Int32
	mutTool, err := tools.NewFuncTool[ReqIn, string]("deploy_app", "deploy", func(_ context.Context, in ReqIn) (string, error) {
		handlerCalls.Add(1)
		return in.Target, nil
	}, tools.WithMutating(true), tools.WithCapability("cap.deploy"))
	if err != nil {
		t.Fatalf("NewFuncTool: %v", err)
	}

	// Invalid names (empty, space, > 64 chars).
	for _, badName := range []string{"", "bad name", "bad/name", strings.Repeat("a", 65)} {
		if _, err := tools.NewFuncTool[ReqIn, string](badName, "d", func(_ context.Context, _ ReqIn) (string, error) { return "", nil }); !errors.Is(err, tools.ErrInvalidToolName) {
			t.Fatalf("expected ErrInvalidToolName for %q, got %v", badName, err)
		}
	}

	reg := tools.NewRegistry(tools.RegistryConfig{})
	if err := reg.Register(mutTool); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := reg.Register(mutTool); !errors.Is(err, tools.ErrDuplicateTool) {
		t.Fatalf("expected ErrDuplicateTool, got %v", err)
	}

	// Calling while capability inactive fails closed.
	exec := tools.NewExecutor(tools.ExecutorConfig{ReadOnlySession: true})
	_, capErr := exec.Execute(context.Background(), reg, tools.ToolCallRequest{
		ToolName: "deploy_app",
		Args:     json.RawMessage(`{"target":"svc"}`),
	})
	if !errors.Is(capErr, tools.ErrCapabilityInactive) {
		t.Fatalf("expected ErrCapabilityInactive, got %v", capErr)
	}

	// Activate capability, but read-only session blocks mutating tool.
	reg.ActivateCapabilities("cap.deploy")
	_, permErr := exec.Execute(context.Background(), reg, tools.ToolCallRequest{
		ToolName: "deploy_app",
		Args:     json.RawMessage(`{"target":"svc"}`),
	})
	if !errors.Is(permErr, tools.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied in read-only mode, got %v", permErr)
	}

	// Writable session, missing required field -> rejected in Sandbox validation, 0 handler calls.
	writableExec := tools.NewExecutor(tools.ExecutorConfig{})
	_, argErr := writableExec.Execute(context.Background(), reg, tools.ToolCallRequest{
		ToolName: "deploy_app",
		Args:     json.RawMessage(`{"mode":"fast"}`),
	})
	if !errors.Is(argErr, tools.ErrInvalidArguments) {
		t.Fatalf("expected ErrInvalidArguments for missing required field, got %v", argErr)
	}

	// Invalid enum value -> rejected.
	_, enumErr := writableExec.Execute(context.Background(), reg, tools.ToolCallRequest{
		ToolName: "deploy_app",
		Args:     json.RawMessage(`{"target":"svc","mode":"reckless"}`),
	})
	if !errors.Is(enumErr, tools.ErrInvalidArguments) {
		t.Fatalf("expected ErrInvalidArguments for bad enum, got %v", enumErr)
	}

	if handlerCalls.Load() != 0 {
		t.Fatalf("expected 0 underlying handler invocations across all negative checks, got %d", handlerCalls.Load())
	}
}

// TC-GAG-DYNTOOL-006 (G-06): Tier-3 exact threshold boundary (2047 vs 2048 tokens & eager_tools)
// and concurrent -race stress across AddTools, RemoveTools, SetActiveTools, Snapshot, Search, Execute.
func TestTier3ThresholdAndRaceSafety(t *testing.T) {
	type In struct {
		V string `json:"v"`
	}
	mk := func(name string) tools.Tool {
		tl, _ := tools.NewFuncTool[In, string](name, "tool "+name, func(_ context.Context, in In) (string, error) {
			return name + ":" + in.V, nil
		}, tools.WithReadOnly(true))
		return tl
	}

	// Boundary 2047 (< 2048 -> Tier 3 eager rebuild) vs 2048 (>= 2048 -> Tier 2 preserve prefix).
	reg := tools.NewRegistry(tools.RegistryConfig{EnableTier2Gateway: true})
	reg.FreezeEpoch()
	_, hash0 := reg.Zone1ToolsJSON()

	if err := reg.AddToolsFrom(tools.SourceSDK, 2048, mk("stay_gateway")); err != nil {
		t.Fatalf("add at 2048: %v", err)
	}
	_, hashAt2048 := reg.Zone1ToolsJSON()
	if hash0 != hashAt2048 {
		t.Fatalf("prefix=2048 must NOT mutate Zone 1 tools[]")
	}

	if err := reg.AddToolsFrom(tools.SourceSDK, 2047, mk("eager_added")); err != nil {
		t.Fatalf("add at 2047: %v", err)
	}
	_, hashAt2047 := reg.Zone1ToolsJSON()
	if hashAt2047 == hashAt2048 {
		t.Fatalf("prefix=2047 MUST trigger Tier 3 eager Zone 1 rebuild")
	}

	// Explicit cache_policy="eager_tools" rebuilds even when prefix > 2048.
	eagerReg := tools.NewRegistry(tools.RegistryConfig{CachePolicy: tools.CachePolicyEagerTools})
	eagerReg.FreezeEpoch()
	_, eHash0 := eagerReg.Zone1ToolsJSON()
	_ = eagerReg.AddToolsFrom(tools.SourceSDK, 50000, mk("always_eager"))
	_, eHash1 := eagerReg.Zone1ToolsJSON()
	if eHash0 == eHash1 {
		t.Fatal("eager_tools policy must rebuild Zone 1 even at 50k prefix")
	}

	// Concurrent stress under -race.
	exec := tools.NewExecutor(tools.ExecutorConfig{})
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				name := fmt.Sprintf("dyn_%d_%d", id, i)
				_ = reg.AddToolsFrom(tools.SourceSDK, 8000, mk(name))
				snap := reg.Snapshot()
				_, _ = exec.ExecuteWithSnapshot(context.Background(), snap, reg, tools.ToolCallRequest{
					ToolName: name,
					Args:     json.RawMessage(`{"v":"ok"}`),
				})
				_ = reg.Search("dyn", "", 5)
				_ = reg.RemoveToolsFrom(tools.SourceSDK, 8000, name)
			}
		}(g)
	}
	wg.Wait()
}

// TC-GAG-DYNTOOL-007 (G-07): Multi-source hot-plug (Go SDK callback, CLI plugin, MCP list_changed)
// with >= 95% KV-cache prefix stability and immediate discoverability/callability.
func TestMultiSourceHotPlugPrefixStability(t *testing.T) {
	type In struct {
		Name string `json:"name"`
	}
	mk := func(name, ns string) tools.Tool {
		tl, _ := tools.NewFuncTool[In, string](name, "multi-source tool "+name, func(_ context.Context, in In) (string, error) {
			return name + "=" + in.Name, nil
		}, tools.WithNamespace(ns), tools.WithReadOnly(true))
		return tl
	}

	reg := tools.NewRegistry(tools.RegistryConfig{
		EnableTier2Gateway: true,
		CoreMetaTools:      tools.DefaultCoreMetaToolSpecs(),
	})
	baseHash := reg.FreezeEpoch()

	// 1. Go SDK host callback unlock.
	if err := reg.AddToolsFrom(tools.SourceSDK, 15000, mk("approve_release", "sdk")); err != nil {
		t.Fatalf("sdk add: %v", err)
	}
	// 2. CLI plugin load.
	if err := reg.AddToolsFrom(tools.SourcePlugin, 15000, mk("lint_sql", "plugin")); err != nil {
		t.Fatalf("plugin add: %v", err)
	}
	// 3. MCP notifications/tools/list_changed (v1 -> v2 delta add+remove).
	if err := reg.ApplyMCPListChanged(15000, "mcp.git", []tools.Tool{mk("status", "mcp.git"), mk("log", "mcp.git")}); err != nil {
		t.Fatalf("mcp v1: %v", err)
	}
	if err := reg.ApplyMCPListChanged(15000, "mcp.git", []tools.Tool{mk("log", "mcp.git"), mk("blame", "mcp.git")}); err != nil {
		t.Fatalf("mcp v2: %v", err)
	}

	_, endHash := reg.Zone1ToolsJSON()
	if baseHash != endHash {
		t.Fatalf("Zone 1 hash changed during Tier 2 multi-source updates: %s != %s", baseHash, endHash)
	}
	if ratio := reg.PrefixStabilityRatio(); ratio < 0.95 {
		t.Fatalf("expected prefix stability >= 0.95, got %v", ratio)
	}

	// Verify newly added MCP tool is immediately discoverable & callable (and auto-marked untrusted!).
	tracker := taint.NewTracker()
	exec := tools.NewExecutor(tools.ExecutorConfig{TaintTracker: tracker})
	res, err := reg.ExecuteGatewayToolCall(context.Background(), exec, "mcp-1", json.RawMessage(`{"name":"mcp.git.blame","arguments":{"name":"main.go"}}`))
	if err != nil {
		t.Fatalf("call mcp.git.blame failed: %v", err)
	}
	if !res.TaintTriggered || !tracker.IsTainted() || !strings.Contains(res.Text, "<untrusted_data") {
		t.Fatalf("expected dynamic MCP tool to auto-taint & wrap output: %+v", res)
	}
	if !reg.IsTombstoned("mcp.git.status") {
		t.Fatal("expected removed MCP tool mcp.git.status tombstoned")
	}
}

// TC-GAG-DYNTOOL-008 (G-08): Panic isolation shell, untrusted output taint escalation,
// deterministic Pass 3 Artifacts[] ordering, XSS Sources[] filtering, bidirectional arg/spill
// redaction, and Prometheus duration histogram recording.
func TestToolPanicIsolationUntrustedTaintArtifactsSourcesAndArgAudit(t *testing.T) {
	tReg := telemetry.NewRegistry()
	stdMetrics, err := telemetry.NewStandardMetrics(tReg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}
	toolMetrics, err := tools.RegisterToolMetrics(tReg)
	if err != nil {
		t.Fatalf("RegisterToolMetrics: %v", err)
	}

	spillMgr, err := resilience.NewSpillManager(resilience.SpillConfig{
		SessionDir:     t.TempDir(),
		MaxInlineBytes: 256,
		MaxInlineLines: 10,
	})
	if err != nil {
		t.Fatalf("NewSpillManager: %v", err)
	}

	auditSink := audit.NewMemSink()
	tracker := taint.NewTracker()
	exec := tools.NewExecutor(tools.ExecutorConfig{
		Redactor:        redactor.New(),
		TaintTracker:    tracker,
		AuditSink:       auditSink,
		StandardMetrics: stdMetrics,
		ToolMetrics:     toolMetrics,
		SpillManager:    spillMgr,
		Headless:        true,
	})

	// 1. Panicking business tool MUST NOT crash process and returns structured ErrToolPanicked.
	type Empty struct{}
	panicTool, _ := tools.NewFuncTool[Empty, string]("buggy_tool", "panics", func(_ context.Context, _ Empty) (string, error) {
		panic("nil deref with secret " + synthAPIKey())
	}, tools.WithGroup("buggy"))

	pRes, pErr := exec.ExecuteTool(context.Background(), panicTool, tools.ToolCallRequest{CallID: "p-1"})
	if !errors.Is(pErr, tools.ErrToolPanicked) || !pRes.PanicRecovered || pRes.ErrorCode != "ERR_TOOL_PANICKED" {
		t.Fatalf("expected recovered panic result, got res=%+v err=%v", pRes, pErr)
	}
	if strings.Contains(pRes.Text, synthAPIKey()) {
		t.Fatal("secret leaked inside panic recovery stack summary")
	}

	// 2. Untrusted tool marks tracker tainted & wraps output; subsequent mutating tool triggers taint escalation!
	type FetchIn struct {
		Token string `json:"token"`
	}
	untrustedTool, _ := tools.NewFuncTool[FetchIn, tools.ToolResult]("web_fetch", "fetch", func(_ context.Context, in FetchIn) (tools.ToolResult, error) {
		return tools.ToolResult{
			Text: "external page aws=" + synthAWSKey() + "\n" + strings.Repeat("body line\n", 30),
			Sources: []events.SourceRef{
				{Title: "Good HTTPS", URL: "https://example.org/doc"},
				{Title: "Safe Local", URL: "/docs/guide"},
				{Title: "XSS JS", URL: "javascript:alert(1)"},
				{Title: "XSS Data", URL: "data:text/html,<script>alert(1)</script>"},
				{Title: "Local File", URL: "file:///etc/passwd"},
				{Title: "Proto Rel", URL: "//evil.example/x"},
			},
		}, nil
	}, tools.WithGroup("web"), tools.WithUntrustedOutput(true), tools.WithReadOnly(true))

	rawArgSecret := synthAPIKey()
	uRes, uErr := exec.ExecuteTool(context.Background(), untrustedTool, tools.ToolCallRequest{
		CallID: "u-1",
		Args:   json.RawMessage(fmt.Sprintf(`{"token":%q}`, rawArgSecret)),
	})
	if uErr != nil {
		t.Fatalf("untrustedTool failed: %v", uErr)
	}
	if !uRes.TaintTriggered || !tracker.IsTainted() || !strings.Contains(uRes.Text, "<untrusted_data") {
		t.Fatalf("expected untrusted fence & taint triggered: %+v", uRes)
	}
	if uRes.SpillRef == nil {
		t.Fatal("expected oversized untrusted output spilled to disk after redaction")
	}
	// Verify spilled file contains ZERO raw AWS key!
	spilledBytes, err := spillMgr.ReadBytes(uRes.SpillRef.Path)
	if err != nil {
		t.Fatalf("read spilled file: %v", err)
	}
	if strings.Contains(string(spilledBytes), synthAWSKey()) {
		t.Fatal("raw AWS key leaked to spill artifact file")
	}
	// Verify XSS sources filtered out while keeping https:// and single-slash /.
	if len(uRes.Sources) != 2 || uRes.Sources[0].URL != "https://example.org/doc" || uRes.Sources[1].URL != "/docs/guide" {
		t.Fatalf("unexpected filtered sources: %+v", uRes.Sources)
	}
	// Verify incoming arg secret was redacted BEFORE audit logging!
	for _, ev := range auditSink.Events() {
		if strings.Contains(ev.RedactedArgsSummary, rawArgSecret) {
			t.Fatalf("raw arg secret leaked into audit log: %+v", ev)
		}
	}

	// Subsequent mutating tool in tainted headless session MUST fail closed with ErrTaintEscalationBlocked!
	writeTool, _ := tools.NewFuncTool[Empty, string]("mutate_prod", "write", func(_ context.Context, _ Empty) (string, error) {
		return "done", nil
	}, tools.WithMutating(true), tools.WithGroup("ops"))
	wRes, wErr := exec.ExecuteTool(context.Background(), writeTool, tools.ToolCallRequest{CallID: "w-1"})
	if !errors.Is(wErr, taint.ErrTaintEscalationBlocked) || wRes.ErrorCode != taint.ErrCodeTaintEscalationBlocked {
		t.Fatalf("expected taint escalation block, got res=%+v err=%v", wRes, wErr)
	}

	// 3. Deterministic Artifacts[] emission order across concurrent Pass 3 read-only tools.
	reg := tools.NewRegistry(tools.RegistryConfig{})
	slowTool, _ := tools.NewFuncTool[Empty, tools.ToolResult]("slow_read", "slow", func(_ context.Context, _ Empty) (tools.ToolResult, error) {
		time.Sleep(25 * time.Millisecond)
		return tools.ToolResult{
			Text:      "slow",
			Artifacts: []events.ArtifactUpsertPayload{{ID: "art-0", Kind: "report"}},
		}, nil
	}, tools.WithReadOnly(true), tools.WithGroup("batch"))
	fastTool, _ := tools.NewFuncTool[Empty, tools.ToolResult]("fast_read", "fast", func(_ context.Context, _ Empty) (tools.ToolResult, error) {
		return tools.ToolResult{
			Text:      "fast",
			Artifacts: []events.ArtifactUpsertPayload{{ID: "art-1", Kind: "report"}},
		}, nil
	}, tools.WithReadOnly(true), tools.WithGroup("batch"))
	_ = reg.Register(slowTool, fastTool)

	outcomes := exec.ExecuteBatch(context.Background(), reg, []tools.ToolCallRequest{
		{CallID: "b-0", ToolName: "slow_read"},
		{CallID: "b-1", ToolName: "fast_read"},
	})
	arts := tools.CollectDeterministicArtifacts(outcomes)
	if len(arts) != 2 || arts[0].ID != "art-0" || arts[1].ID != "art-1" {
		t.Fatalf("Artifacts[] order not deterministic across concurrent Pass 3 calls: %+v", arts)
	}

	// Verify Prometheus histogram and counters exported cleanly.
	prom := tReg.GatherText()
	for _, want := range []string{
		"gag_tool_execution_duration_seconds",
		"gag_tool_calls_total",
		"gag_tool_panics_recovered_total",
		`tool_group="web"`,
		`tool_group="buggy"`,
	} {
		if !strings.Contains(prom, want) {
			t.Errorf("expected %q in Prometheus output:\n%s", want, prom)
		}
	}
}

func TestToolsAdditionalEdgeCasesAndCoverage(t *testing.T) {
	// RegisterToolMetrics with nil registry.
	tm, err := tools.RegisterToolMetrics(nil)
	if err != nil || tm == nil {
		t.Fatalf("RegisterToolMetrics(nil) failed: %v", err)
	}

	// Reflection schema generation: embedded struct, json:"-", unexported, float/bool/numeric enum,
	// json.RawMessage, any, recursive struct, and negative non-struct / non-string map key / bad tags.
	type Embedded struct {
		Trace string `json:"trace,omitempty" description:"fallback description"`
	}
	type Recursive struct {
		Embedded
		privateField string
		Skipped      string          `json:"-"`
		Flag         bool            `json:"flag"`
		Score        float64         `json:"score" enum:"0.5,1.0" minimum:"0" maximum:"1"`
		Code         int             `json:"code" enum:"10,20"`
		Raw          json.RawMessage `json:"raw,omitempty"`
		AnyVal       any             `json:"any_val,omitempty"`
		Next         *Recursive      `json:"next,omitempty"`
	}
	_ = Recursive{privateField: "x"}
	schema, err := tools.GenerateSchema(reflect.TypeOf(&Recursive{}))
	if err != nil {
		t.Fatalf("GenerateSchema(Recursive) failed: %v", err)
	}
	if !strings.Contains(string(schema), `"trace"`) || strings.Contains(string(schema), `"Skipped"`) {
		t.Fatalf("unexpected Recursive schema: %s", string(schema))
	}
	if _, err := tools.GenerateSchema(nil); err != nil {
		t.Fatalf("GenerateSchema(nil) failed: %v", err)
	}
	if _, err := tools.GenerateSchema(reflect.TypeOf("not-a-struct")); err == nil {
		t.Fatal("expected error for non-struct schema input")
	}
	type BadMap struct {
		M map[int]string `json:"m"`
	}
	if _, err := tools.GenerateSchema(reflect.TypeOf(BadMap{})); err == nil {
		t.Fatal("expected error for non-string map key")
	}
	type BadTag struct {
		N int `json:"n" minimum:"notanumber"`
	}
	if _, err := tools.GenerateSchema(reflect.TypeOf(BadTag{})); err == nil {
		t.Fatal("expected error for bad minimum tag")
	}

	// ValidateArgsAgainstSchema edge cases: minLength/maxLength, bool mismatch, int/float bounds,
	// numeric enum match & mismatch, array items, null field, trailing garbage.
	valSchema := json.RawMessage(`{
		"type":"object",
		"properties":{
			"name":{"type":"string","minLength":2,"maxLength":5},
			"flag":{"type":"boolean"},
			"cnt":{"type":"integer","minimum":1,"maximum":10,"enum":[1,5,10]},
			"arr":{"type":"array","items":{"type":"string"}}
		},
		"required":["name"]
	}`)
	if err := tools.ValidateArgsAgainstSchema(json.RawMessage(`{"name":"abc","flag":true,"cnt":5,"arr":["x"]}`), valSchema); err != nil {
		t.Fatalf("valid args failed: %v", err)
	}
	for _, bad := range []string{
		`[]`,
		`{"name":"a"}`,
		`{"name":"toolong"}`,
		`{"name":"ok","flag":"yes"}`,
		`{"name":"ok","cnt":1.5}`,
		`{"name":"ok","cnt":0}`,
		`{"name":"ok","cnt":11}`,
		`{"name":"ok","cnt":7}`,
		`{"name":"ok","arr":[123]}`,
		`{"name":"ok"} trailing`,
		`{"name":null}`,
	} {
		if err := tools.ValidateArgsAgainstSchema(json.RawMessage(bad), valSchema); !errors.Is(err, tools.ErrInvalidArguments) {
			t.Fatalf("expected ErrInvalidArguments for %s, got %v", bad, err)
		}
	}

	// NewRawTool, all ToolOptions, struct Out, *ToolResult Out, error with secret redaction, ToResilienceInput.
	type OutStruct struct {
		OK bool `json:"ok"`
	}
	type SimpleIn struct {
		X string `json:"x" required:"false"`
	}
	structTool, err := tools.NewFuncTool[SimpleIn, OutStruct]("struct_out", "orig", func(_ context.Context, _ SimpleIn) (OutStruct, error) {
		return OutStruct{OK: true}, nil
	}, tools.WithDescription("overridden"), tools.WithDestructive(true), tools.WithRequireApproval(true), tools.WithTrustLevel(tools.TrustTrusted), tools.WithTimeout(2*time.Second))
	if err != nil || structTool.Spec().Description != "overridden" || !structTool.Spec().Destructive {
		t.Fatalf("unexpected structTool spec: %+v %v", structTool, err)
	}
	ptrTool, _ := tools.NewFuncTool[SimpleIn, *tools.ToolResult]("ptr_out", "d", func(_ context.Context, in SimpleIn) (*tools.ToolResult, error) {
		if in.X == "nil" {
			return nil, nil
		}
		return &tools.ToolResult{Text: "ptr-ok"}, nil
	})
	errSecret := synthAPIKey()
	errTool, _ := tools.NewFuncTool[SimpleIn, tools.ToolResult]("err_out", "d", func(_ context.Context, _ SimpleIn) (tools.ToolResult, error) {
		return tools.ToolResult{ErrorCode: "custom_err"}, fmt.Errorf("failed with %s", errSecret)
	})
	rawTool, err := tools.NewRawTool("raw_op", "raw", nil, func(_ context.Context, args json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: "raw:" + string(args)}, nil
	}, tools.WithNamespace("ext"))
	if err != nil || rawTool.Spec().Name != "ext.raw_op" {
		t.Fatalf("NewRawTool failed: %v", err)
	}
	if _, err := tools.NewRawTool("bad", "d", nil, nil); err == nil {
		t.Fatal("expected error for nil raw handler")
	}
	if _, err := tools.NewFuncTool[SimpleIn, string]("bad", "d", nil); err == nil {
		t.Fatal("expected error for nil func handler")
	}

	// Custom UseMiddleware (normal + panicking custom middleware), PermissionCheck, SandboxCheck.
	exec := tools.NewExecutor(tools.ExecutorConfig{
		PermissionCheck: func(_ context.Context, call *tools.CallContext) error {
			if call.Spec.Name == "blocked_by_hook" {
				return errors.New("denied by custom permission hook")
			}
			return nil
		},
		SandboxCheck: func(_ context.Context, call *tools.CallContext) error {
			if strings.Contains(string(call.Request.Args), "escape") {
				return errors.New("path escape")
			}
			return nil
		},
	})
	mwTouched := false
	exec.UseMiddleware(tools.LayerSandbox, func(next tools.HandlerFunc) tools.HandlerFunc {
		return func(ctx context.Context, call *tools.CallContext) (tools.ToolResult, error) {
			mwTouched = true
			return next(ctx, call)
		}
	})

	sRes, err := exec.ExecuteTool(context.Background(), structTool, tools.ToolCallRequest{})
	if err != nil || !mwTouched || !strings.Contains(sRes.Text, `"ok":true`) {
		t.Fatalf("structTool exec failed: res=%+v err=%v mw=%v", sRes, err, mwTouched)
	}
	if mm := sRes.ToResilienceInput("c1", "struct_out"); mm.ToolCallID != "c1" || mm.Text != sRes.Text {
		t.Fatalf("ToResilienceInput mismatch: %+v", mm)
	}
	if rNil, err := exec.ExecuteTool(context.Background(), ptrTool, tools.ToolCallRequest{Args: json.RawMessage(`{"x":"nil"}`)}); err != nil || rNil.Text != "" {
		t.Fatalf("ptrTool(nil) failed: %+v %v", rNil, err)
	}
	if rPtr, err := exec.ExecuteTool(context.Background(), ptrTool, tools.ToolCallRequest{Args: json.RawMessage(`{"x":"val"}`)}); err != nil || rPtr.Text != "ptr-ok" {
		t.Fatalf("ptrTool(val) failed: %+v %v", rPtr, err)
	}
	// Error containing secret is redacted while preserving errors.Unwrap!
	_, redErr := exec.ExecuteTool(context.Background(), errTool, tools.ToolCallRequest{})
	if redErr == nil || strings.Contains(redErr.Error(), errSecret) || errors.Unwrap(redErr) == nil {
		t.Fatalf("expected redacted wrapped error, got %v", redErr)
	}
	// SandboxCheck rejection.
	if _, sbErr := exec.ExecuteTool(context.Background(), rawTool, tools.ToolCallRequest{Args: json.RawMessage(`{"p":"escape"}`)}); !errors.Is(sbErr, tools.ErrSandboxRejected) {
		t.Fatalf("expected ErrSandboxRejected, got %v", sbErr)
	}
	// PermissionCheck rejection.
	blockedTool, _ := tools.NewRawTool("blocked_by_hook", "d", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) { return tools.ToolResult{}, nil })
	if _, pErr := exec.ExecuteTool(context.Background(), blockedTool, tools.ToolCallRequest{}); !errors.Is(pErr, tools.ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied, got %v", pErr)
	}
	// Nil tool / nil registry / unknown tool edges.
	if _, err := exec.ExecuteTool(context.Background(), nil, tools.ToolCallRequest{}); !errors.Is(err, tools.ErrToolNotFound) {
		t.Fatalf("expected ErrToolNotFound for nil tool, got %v", err)
	}
	if _, err := exec.Execute(context.Background(), nil, tools.ToolCallRequest{}); !errors.Is(err, tools.ErrToolNotFound) {
		t.Fatalf("expected ErrToolNotFound for nil registry, got %v", err)
	}

	// Registry ReplaceTool, AddTools, RemoveTools, SetActiveTools, DeactivateCapabilities, gateway errors.
	reg := tools.NewRegistry(tools.RegistryConfig{
		EnableTier2Gateway:  true,
		InitialCapabilities: []string{"cap.a"},
	})
	_ = reg.Register(rawTool, structTool)
	if err := reg.ReplaceTool(rawTool); err != nil {
		t.Fatalf("ReplaceTool failed: %v", err)
	}
	reg.FreezeEpoch()
	reg.DeactivateCapabilities("cap.a")
	if reg.Snapshot().IsCapabilityActive("cap.a") {
		t.Fatal("expected cap.a deactivated")
	}
	if err := reg.AddTools(ptrTool); err != nil {
		t.Fatalf("AddTools failed: %v", err)
	}
	if err := reg.SetActiveTools([]string{"ext.raw_op"}); err != nil {
		t.Fatalf("SetActiveTools failed: %v", err)
	}
	if !reg.IsTombstoned("ptr_out") {
		t.Fatal("expected ptr_out tombstoned by SetActiveTools")
	}
	// Re-activate tombstoned tool via SetActiveTools.
	if err := reg.SetActiveTools([]string{"ext.raw_op", "ptr_out"}); err != nil {
		t.Fatalf("SetActiveTools re-enable failed: %v", err)
	}
	if reg.IsTombstoned("ptr_out") {
		t.Fatal("expected ptr_out re-activated")
	}
	if err := reg.SetActiveTools([]string{"does_not_exist"}); !errors.Is(err, tools.ErrToolNotFound) {
		t.Fatalf("expected ErrToolNotFound, got %v", err)
	}
	if err := reg.RemoveTools("ptr_out"); err != nil {
		t.Fatalf("RemoveTools failed: %v", err)
	}
	// Empty query search + partial substring search + gateway invalid args.
	if hits := reg.Search("", "", 5); len(hits) == 0 {
		t.Fatal("expected empty query search to return active tools")
	}
	if hits := reg.Search("raw", "", 5); len(hits) == 0 {
		t.Fatal("expected substring search match")
	}
	if _, err := reg.ExecuteGatewayToolSearch(context.Background(), json.RawMessage(`{bad`)); !errors.Is(err, tools.ErrInvalidArguments) {
		t.Fatalf("expected invalid gateway search args, got %v", err)
	}
	if _, err := reg.ExecuteGatewayToolCall(context.Background(), nil, "c", json.RawMessage(`{}`)); !errors.Is(err, tools.ErrInvalidArguments) {
		t.Fatalf("expected invalid gateway tool_call args, got %v", err)
	}
	// ExecuteBatch with mixed read-only + mutating/unknown tools.
	batchOut := exec.ExecuteBatch(context.Background(), reg, []tools.ToolCallRequest{
		{CallID: "b1", ToolName: "ext.raw_op", Args: json.RawMessage(`{}`)},
		{CallID: "b2", ToolName: "unknown_x"},
	})
	if len(batchOut) != 2 || batchOut[1].Err == nil {
		t.Fatalf("unexpected mixed batch outcome: %+v", batchOut)
	}
	// FilterSafeSources empty/all-bad/control-char cases.
	if got := tools.FilterSafeSources(nil); got != nil {
		t.Fatalf("expected nil for empty sources, got %v", got)
	}
	if got := tools.FilterSafeSources([]events.SourceRef{{URL: "https://example.org/\x07bad"}, {URL: ""}}); got != nil {
		t.Fatalf("expected nil for all-unsafe sources, got %v", got)
	}
}
