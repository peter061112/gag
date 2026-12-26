package capability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func registerSampleHeavyCapabilities(t *testing.T, r *Registry, deployCalls *atomic.Int32) {
	t.Helper()
	err := r.RegisterCapability(CapabilitySpec{
		ID:      "deploy_ops",
		Name:    "Deployment Operations",
		Summary: "Manage cluster rollouts and deployment health checks.",
		Aliases: []string{"deploy", "rollout_ops"},
		Guidance: "Always verify canary health before promoting rollouts. " +
			strings.Repeat("Detailed operational runbook step. ", 40),
		URLBindings: map[string]string{
			"deploy_docs": "https://docs.example.com/deploy",
			"status_api":  "https://api.example.com/status",
		},
		Tools: []ToolSpec{
			{
				Name:        "cluster_rollout",
				Description: "Inspect or trigger a controlled rollout.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"service": map[string]any{"type": "string"},
						"env":     map[string]any{"type": "string"},
					},
				},
				Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
					if deployCalls != nil {
						deployCalls.Add(1)
					}
					return ToolResult{ToolName: "cluster_rollout", Content: `{"ok":true}`}, nil
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("RegisterCapability(deploy_ops) failed: %v", err)
	}

	err = r.RegisterCapability(CapabilitySpec{
		ID:       "db_inspect",
		Name:     "Database Inspector",
		Summary:  "Read-only schema and slow query inspection.",
		Aliases:  []string{"database"},
		Guidance: "Only run EXPLAIN or read-only inspection queries.",
		URLBindings: map[string]string{
			"db_guide": "https://docs.example.com/db",
		},
		Tools: []ToolSpec{
			{
				Name:        "db_query_ro",
				Description: "Execute a read-only database inspection query.",
				ReadOnly:    true,
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"sql": map[string]any{"type": "string"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("RegisterCapability(db_inspect) failed: %v", err)
	}
}

// TC-GAG-CAP-001 (G-01): Pure 8 meta-tools, +gateway, +local_code_ro L0 baseline & turn reset.
func TestL0NeutralCoreBaselineAndTurnReset(t *testing.T) {
	configs := []struct {
		name              string
		cfg               L0Config
		expectedToolCount int
	}{
		{
			name:              "pure_8_core_meta_tools",
			cfg:               L0Config{},
			expectedToolCount: 8,
		},
		{
			name: "with_dynamic_tool_gateway",
			cfg: L0Config{
				EnableDynamicToolGateway: true,
			},
			expectedToolCount: 10,
		},
		{
			name: "with_gateway_and_local_code_ro",
			cfg: L0Config{
				EnableDynamicToolGateway: true,
				EnableLocalCodeRO:        true,
			},
			expectedToolCount: 14,
		},
	}

	for _, tc := range configs {
		t.Run(tc.name, func(t *testing.T) {
			var deployCalls atomic.Int32
			reg := NewRegistry(tc.cfg)
			registerSampleHeavyCapabilities(t, reg, &deployCalls)

			env, err := reg.AssembleL0Request("1+1")
			if err != nil {
				t.Fatalf("AssembleL0Request failed: %v", err)
			}
			if len(env.Zone1Tools) != tc.expectedToolCount {
				t.Fatalf("expected %d L0 tools, got %d", tc.expectedToolCount, len(env.Zone1Tools))
			}
			// Verify strict lexicographical sorting of Zone 1 tools.
			names := make([]string, len(env.Zone1Tools))
			for i, ts := range env.Zone1Tools {
				names[i] = ts.Name
			}
			if !slices.IsSorted(names) {
				t.Fatalf("Zone 1 tools not sorted: %v", names)
			}
			if env.EstimatedInputTokens >= DefaultL0TokenBudget {
				t.Fatalf("expected L0 input tokens < %d, got %d", DefaultL0TokenBudget, env.EstimatedInputTokens)
			}
			// Zone 2 must contain zero domain manuals or service URLs.
			if strings.Contains(env.Zone2SystemPrompt, "canary health") ||
				strings.Contains(env.Zone2SystemPrompt, "https://docs.example.com") {
				t.Fatalf("Zone 2 leaked domain manual or URL: %s", env.Zone2SystemPrompt)
			}
			if len(reg.ActiveCapabilities()) != 0 {
				t.Fatalf("expected 0 active capabilities at L0 start, got %v", reg.ActiveCapabilities())
			}
			if deployCalls.Load() != 0 {
				t.Fatalf("expected 0 tool calls for '1+1', got %d", deployCalls.Load())
			}

			// Activate a heavy capability during turn 1, then begin a fresh unrelated turn ("2+2").
			z2Before := reg.Zone2Hash()
			if _, err := reg.Activate(context.Background(), ExplicitActivationRequest{
				Capabilities: []string{"deploy_ops"},
			}); err != nil {
				t.Fatalf("Activate failed: %v", err)
			}
			if !reg.IsCapabilityActive("deploy_ops") {
				t.Fatal("expected deploy_ops active")
			}

			if err := reg.BeginFreeTurn(context.Background()); err != nil {
				t.Fatalf("BeginFreeTurn failed: %v", err)
			}
			if len(reg.ActiveCapabilities()) != 0 {
				t.Fatalf("expected clean L0 reset on new free turn, still active: %v", reg.ActiveCapabilities())
			}
			if reg.Zone2Hash() != z2Before {
				t.Fatal("Zone 2 hash mutated across turn reset")
			}

			env2, err := reg.AssembleL0Request("2+2")
			if err != nil {
				t.Fatalf("AssembleL0Request(2+2) failed: %v", err)
			}
			if env2.Zone2Hash != env.Zone2Hash || env2.Zone1Hash != env.Zone1Hash {
				t.Fatal("Zone 1 / Zone 2 static prefix changed between clean L0 turns")
			}
		})
	}
}

// TC-GAG-CAP-002 (G-02): list_capabilities, activate_capabilities (lazy provision + Guidance + ContextProvider),
// deactivate_capabilities (idempotent cleanup), and singular compatibility aliases.
func TestCapabilityActivateLazyProvisionAndDeactivate(t *testing.T) {
	var provisionCount atomic.Int32
	var cleanupCount atomic.Int32

	reg := NewRegistry(L0Config{})
	err := reg.RegisterCapability(CapabilitySpec{
		ID:       "metrics_ops",
		Name:     "Metrics Operations",
		Summary:  "Inspect service latency and error metrics.",
		Guidance: "Query P99 latency before adjusting replicas.",
		URLBindings: map[string]string{
			"dashboards": "https://metrics.example.com/dashboards",
		},
		Provision: func(ctx context.Context) error {
			provisionCount.Add(1)
			return nil
		},
		Cleanup: func(ctx context.Context) error {
			cleanupCount.Add(1)
			return nil
		},
		ContextProviders: []ContextProvider{
			{
				Name: "cluster_env",
				Provide: func(ctx context.Context, req ContextRequest) (map[string]any, error) {
					return map[string]any{"region": "us-east", "cap": req.CapabilityID}, nil
				},
			},
		},
		Tools: []ToolSpec{
			{Name: "query_metrics", Description: "Run a read-only metric query.", ReadOnly: true},
		},
	})
	if err != nil {
		t.Fatalf("RegisterCapability failed: %v", err)
	}

	z2HashBefore := reg.Zone2Hash()

	// list_capabilities
	listRes, err := reg.ExecuteTool(context.Background(), MetaListCapabilities, json.RawMessage(`{}`))
	if err != nil || listRes.IsError {
		t.Fatalf("list_capabilities failed: res=%+v err=%v", listRes, err)
	}
	if !strings.Contains(listRes.Content, `"metrics_ops"`) {
		t.Fatalf("list_capabilities output missing metrics_ops: %s", listRes.Content)
	}

	// activate_capabilities
	actRes, err := reg.ExecuteTool(context.Background(), MetaActivateCapabilities, json.RawMessage(`{"capabilities":["metrics_ops"]}`))
	if err != nil || actRes.IsError {
		t.Fatalf("activate_capabilities failed: res=%+v err=%v", actRes, err)
	}
	if reg.Zone2Hash() != z2HashBefore {
		t.Fatal("Zone 2 hash changed after activate_capabilities")
	}
	if provisionCount.Load() != 1 {
		t.Fatalf("expected Provision count 1, got %d", provisionCount.Load())
	}
	var parsed ActivateResult
	if err := json.Unmarshal([]byte(actRes.Content), &parsed); err != nil {
		t.Fatalf("unmarshal ActivateResult: %v", err)
	}
	if parsed.Guidance["metrics_ops"] != "Query P99 latency before adjusting replicas." {
		t.Fatalf("missing guidance in tool_result: %+v", parsed.Guidance)
	}
	if parsed.RuntimeContext["region"] != "us-east" {
		t.Fatalf("missing context provider output: %+v", parsed.RuntimeContext)
	}
	if parsed.URLBindings["dashboards"] != "https://metrics.example.com/dashboards" {
		t.Fatalf("missing url_bindings: %+v", parsed.URLBindings)
	}

	// Second activation via singular alias must NOT re-run Provision.
	aliasActRes, err := reg.ExecuteTool(context.Background(), AliasActivateCapability, json.RawMessage(`{"capabilities":["metrics_ops"]}`))
	if err != nil || aliasActRes.IsError {
		t.Fatalf("activate_capability alias failed: res=%+v err=%v", aliasActRes, err)
	}
	if provisionCount.Load() != 1 {
		t.Fatalf("expected Provision count still 1 after re-activation via alias, got %d", provisionCount.Load())
	}

	// Deactivate via plural name, then repeat via singular alias (idempotent, no error, no extra cleanup).
	deactRes, err := reg.ExecuteTool(context.Background(), MetaDeactivateCapabilities, json.RawMessage(`{"capabilities":["metrics_ops"]}`))
	if err != nil || deactRes.IsError {
		t.Fatalf("deactivate_capabilities failed: res=%+v err=%v", deactRes, err)
	}
	if cleanupCount.Load() != 1 {
		t.Fatalf("expected Cleanup count 1, got %d", cleanupCount.Load())
	}

	deactAliasRes, err := reg.ExecuteTool(context.Background(), AliasDeactivateCapability, json.RawMessage(`{"capabilities":["metrics_ops"]}`))
	if err != nil || deactAliasRes.IsError {
		t.Fatalf("idempotent deactivate_capability alias failed: res=%+v err=%v", deactAliasRes, err)
	}
	if cleanupCount.Load() != 1 {
		t.Fatalf("expected idempotent Cleanup count still 1, got %d", cleanupCount.Load())
	}

	// Also verify enable_capabilities / disable_capabilities compatibility aliases.
	if _, err := reg.ExecuteTool(context.Background(), AliasEnableCapabilities, json.RawMessage(`{"capabilities":["metrics_ops"]}`)); err != nil {
		t.Fatalf("enable_capabilities alias failed: %v", err)
	}
	if !reg.IsCapabilityActive("metrics_ops") {
		t.Fatal("expected metrics_ops active via enable_capabilities alias")
	}
	if _, err := reg.ExecuteTool(context.Background(), AliasDisableCapabilities, json.RawMessage(`{"capabilities":["metrics_ops"]}`)); err != nil {
		t.Fatalf("disable_capabilities alias failed: %v", err)
	}
	if reg.IsCapabilityActive("metrics_ops") {
		t.Fatal("expected metrics_ops inactive after disable_capabilities alias")
	}
}

// TC-GAG-CAP-003 (G-03): Fail-closed unactivated domain tool & unknown tool handling.
func TestFailClosedInactiveAndUnknownToolExecution(t *testing.T) {
	var deployCalls atomic.Int32
	reg := NewRegistry(L0Config{})
	registerSampleHeavyCapabilities(t, reg, &deployCalls)

	// Calling domain tool while inactive must fail closed with capability_not_active and 0 handler calls.
	res, err := reg.ExecuteTool(context.Background(), "cluster_rollout", json.RawMessage(`{"service":"web"}`))
	if !errors.Is(err, ErrCapabilityNotActive) {
		t.Fatalf("expected ErrCapabilityNotActive, got %v", err)
	}
	if !res.IsError || res.ErrorCode != ErrCodeCapabilityNotActive {
		t.Fatalf("expected is_error=true & code=%s, got %+v", ErrCodeCapabilityNotActive, res)
	}
	if deployCalls.Load() != 0 {
		t.Fatalf("handler MUST NOT run when capability is inactive, calls=%d", deployCalls.Load())
	}

	// Calling unknown tool returns unknown_tool.
	res2, err := reg.ExecuteTool(context.Background(), "completely_nonexistent_tool", json.RawMessage(`{}`))
	if !errors.Is(err, ErrUnknownTool) {
		t.Fatalf("expected ErrUnknownTool, got %v", err)
	}
	if !res2.IsError || res2.ErrorCode != ErrCodeUnknownTool {
		t.Fatalf("expected unknown_tool error result, got %+v", res2)
	}

	// Activate -> handler runs.
	if _, err := reg.Activate(context.Background(), ExplicitActivationRequest{Capabilities: []string{"deploy_ops"}}); err != nil {
		t.Fatalf("Activate failed: %v", err)
	}
	okRes, err := reg.ExecuteTool(context.Background(), "cluster_rollout", json.RawMessage(`{"service":"web"}`))
	if err != nil || okRes.IsError {
		t.Fatalf("expected active domain tool to succeed, res=%+v err=%v", okRes, err)
	}
	if deployCalls.Load() != 1 {
		t.Fatalf("expected 1 handler invocation, got %d", deployCalls.Load())
	}

	// Deactivate -> immediately Fail-Closed again.
	if _, err := reg.Deactivate(context.Background(), []string{"deploy_ops"}); err != nil {
		t.Fatalf("Deactivate failed: %v", err)
	}
	res3, err := reg.ExecuteTool(context.Background(), "cluster_rollout", json.RawMessage(`{"service":"web"}`))
	if !errors.Is(err, ErrCapabilityNotActive) || !res3.IsError || deployCalls.Load() != 1 {
		t.Fatalf("expected Fail-Closed after deactivate, res=%+v err=%v calls=%d", res3, err, deployCalls.Load())
	}
}

// TC-GAG-CAP-004 (G-04): Strict JSON validation on core meta-tools (unknown field, trailing junk, null, double-encoded).
func TestCoreMetaToolStrictArgumentValidation(t *testing.T) {
	var handlerCalls atomic.Int32
	intercept := func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
		handlerCalls.Add(1)
		return ToolResult{Content: "ok"}, nil
	}

	reg := NewRegistry(L0Config{
		EnableDynamicToolGateway: true,
		MetaHandlers: map[string]ToolHandler{
			MetaActivateCapabilities:   intercept,
			MetaDeactivateCapabilities: intercept,
			MetaDiscoverEnv:            intercept,
			MetaAskUser:                intercept,
			MetaDispatchSubagent:       intercept,
			MetaQuerySubagents:         intercept,
			MetaUpdateTaskList:         intercept,
			MetaListCapabilities:       intercept,
			GatewayToolSearch:          intercept,
			GatewayToolCall:            intercept,
		},
	})

	malformedCases := []struct {
		name string
		tool string
		args string
	}{
		{"activate_unknown_field", MetaActivateCapabilities, `{"capabilities":["a"],"extra_field":true}`},
		{"activate_trailing_garbage", MetaActivateCapabilities, `{"capabilities":["a"]} garbage`},
		{"activate_null_field", MetaActivateCapabilities, `{"capabilities":null}`},
		{"activate_double_encoded", MetaActivateCapabilities, `"{\"capabilities\":[\"a\"]}"`},
		{"activate_empty_both", MetaActivateCapabilities, `{}`},
		{"activate_blank_cap", MetaActivateCapabilities, `{"capabilities":["  "]}`},
		{"activate_conflicting_refs", MetaActivateCapabilities, `{"capabilities":["a"],"ref":"v1","code_ref":"v2"}`},
		{"alias_unknown_field", AliasActivateCapability, `{"capabilities":["a"],"bogus":1}`},
		{"alias_trailing_json", AliasActivateCapability, `{"capabilities":["a"]}{"second":1}`},
		{"alias_null_skills", AliasActivateCapability, `{"capabilities":["a"],"skills":null}`},
		{"deactivate_missing_required", MetaDeactivateCapabilities, `{}`},
		{"deactivate_null_required", MetaDeactivateCapabilities, `{"capabilities":null}`},
		{"deactivate_empty_array", MetaDeactivateCapabilities, `{"capabilities":[]}`},
		{"discover_env_unknown_field", MetaDiscoverEnv, `{"unknown_flag":true}`},
		{"discover_env_trailing_chars", MetaDiscoverEnv, `{"scope":"git"} trailing`},
		{"discover_env_null_field", MetaDiscoverEnv, `{"scope":null}`},
		{"ask_user_null_questions", MetaAskUser, `{"questions":null}`},
		{"ask_user_empty_questions", MetaAskUser, `{"questions":[]}`},
		{"dispatch_subagent_null_prompt", MetaDispatchSubagent, `{"prompt":null}`},
		{"dispatch_subagent_blank_prompt", MetaDispatchSubagent, `{"prompt":"   "}`},
		{"query_subagents_unknown_field", MetaQuerySubagents, `{"foo":"bar"}`},
		{"update_task_list_null_tasks", MetaUpdateTaskList, `{"tasks":null}`},
		{"list_capabilities_null_only_active", MetaListCapabilities, `{"only_active":null}`},
		{"tool_search_null_query", GatewayToolSearch, `{"query":null}`},
		{"tool_search_blank_query", GatewayToolSearch, `{"query":" "}`},
		{"tool_call_null_name", GatewayToolCall, `{"name":null}`},
		{"tool_call_blank_name", GatewayToolCall, `{"name":""}`},
	}

	for _, tc := range malformedCases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := reg.ExecuteTool(context.Background(), tc.tool, json.RawMessage(tc.args))
			if !errors.Is(err, ErrInvalidArguments) {
				t.Fatalf("expected ErrInvalidArguments for %s, got err=%v res=%+v", tc.name, err, res)
			}
			if !res.IsError || res.ErrorCode != ErrCodeInvalidArguments {
				t.Fatalf("expected invalid_arguments result, got %+v", res)
			}
		})
	}

	if handlerCalls.Load() != 0 {
		t.Fatalf("strict validation failed: %d malformed calls leaked to handlers", handlerCalls.Load())
	}

	// Sanity check: valid invocations pass validation and reach handlers.
	validCalls := []struct {
		tool string
		args string
	}{
		{MetaDiscoverEnv, `{"scope":"git"}`},
		{MetaAskUser, `{"questions":[{"id":"q1","prompt":"Choose?","options":[{"id":"o1","label":"Yes"}]}]}`},
		{MetaDispatchSubagent, `{"prompt":"check build"}`},
		{MetaQuerySubagents, `{}`},
		{MetaUpdateTaskList, `{"tasks":[{"id":"t1","title":"Step 1","status":"in_progress"}]}`},
		{GatewayToolSearch, `{"query":"sql"}`},
		{GatewayToolCall, `{"name":"sql_query","arguments":{"limit":5}}`},
	}
	for _, vc := range validCalls {
		res, err := reg.ExecuteTool(context.Background(), vc.tool, json.RawMessage(vc.args))
		if err != nil || res.IsError {
			t.Fatalf("valid call %s failed: res=%+v err=%v", vc.tool, res, err)
		}
	}
	if int(handlerCalls.Load()) != len(validCalls) {
		t.Fatalf("expected %d valid handler invocations, got %d", len(validCalls), handlerCalls.Load())
	}
}

// TC-GAG-CAP-005 (G-05): Order-independent canonical tools & 10-goroutine concurrent lazy provisioning.
func TestOrderIndependentActivationAndConcurrentProvision(t *testing.T) {
	buildReg := func(provCounter *atomic.Int32) *Registry {
		r := NewRegistry(L0Config{})
		_ = r.RegisterCapability(CapabilitySpec{
			ID:      "cap_b",
			Summary: "Capability B",
			Provision: func(ctx context.Context) error {
				time.Sleep(15 * time.Millisecond)
				provCounter.Add(1)
				return nil
			},
			Tools: []ToolSpec{
				{
					Name:        "zeta_tool",
					Description: "Zeta",
					InputSchema: map[string]any{"z": 1, "a": map[string]any{"y": 2, "x": 3}},
				},
			},
		})
		_ = r.RegisterCapability(CapabilitySpec{
			ID:      "cap_a",
			Summary: "Capability A",
			Tools: []ToolSpec{
				{
					Name:        "alpha_tool",
					Description: "Alpha",
					InputSchema: map[string]any{"b": true, "a": "v"},
				},
			},
		})
		return r
	}

	var p1, p2 atomic.Int32
	r1 := buildReg(&p1)
	r2 := buildReg(&p2)

	res1, err := r1.Activate(context.Background(), ExplicitActivationRequest{Capabilities: []string{"cap_b", "cap_a"}})
	if err != nil {
		t.Fatalf("r1 Activate failed: %v", err)
	}
	res2, err := r2.Activate(context.Background(), ExplicitActivationRequest{Capabilities: []string{"cap_a", "cap_b"}})
	if err != nil {
		t.Fatalf("r2 Activate failed: %v", err)
	}

	j1, err := r1.EffectiveToolsJSON()
	if err != nil {
		t.Fatalf("r1 EffectiveToolsJSON: %v", err)
	}
	j2, err := r2.EffectiveToolsJSON()
	if err != nil {
		t.Fatalf("r2 EffectiveToolsJSON: %v", err)
	}
	if !bytes.Equal(j1, j2) {
		t.Fatalf("effective tools JSON differs by activation order:\n%s\nvs\n%s", j1, j2)
	}
	if res1.EffectiveToolsHash != res2.EffectiveToolsHash || r1.EffectiveToolsHash() != r2.EffectiveToolsHash() {
		t.Fatalf("EffectiveToolsHash mismatch: %s vs %s", res1.EffectiveToolsHash, res2.EffectiveToolsHash)
	}

	// 10 concurrent goroutines activating the same uninitialized capability -> exactly 1 Provision call.
	var concurrentProv atomic.Int32
	rConc := buildReg(&concurrentProv)
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	hashes := make(chan string, 10)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, actErr := rConc.Activate(context.Background(), ExplicitActivationRequest{Capabilities: []string{"cap_b"}})
			if actErr != nil {
				errs <- actErr
				return
			}
			hashes <- res.EffectiveToolsHash
		}()
	}
	wg.Wait()
	close(errs)
	close(hashes)

	for err := range errs {
		t.Fatalf("concurrent activate failed: %v", err)
	}
	if concurrentProv.Load() != 1 {
		t.Fatalf("expected Provision executed exactly once across 10 goroutines, got %d", concurrentProv.Load())
	}
	var firstHash string
	for h := range hashes {
		if firstHash == "" {
			firstHash = h
		} else if h != firstHash {
			t.Fatalf("concurrent activation hash divergence: %s vs %s", firstHash, h)
		}
	}
}

// TC-GAG-CAP-006 (G-06): Explicit protocol (/skill) and ask_user card override activation.
func TestExplicitProtocolUIOverrideActivation(t *testing.T) {
	reg := NewRegistry(L0Config{})
	registerSampleHeavyCapabilities(t, reg, nil)
	if err := reg.RegisterSkill(SkillSpec{
		Name:                 "release-audit",
		Description:          "Verify deployment readiness.",
		Summary:              "Check rollout state and DB schema compatibility.",
		RequiredCapabilities: []string{"deploy_ops"},
	}); err != nil {
		t.Fatalf("RegisterSkill failed: %v", err)
	}

	// 1. Explicit /skill command.
	res, err := reg.HandleSlashSkillCommand(context.Background(), "/skill release-audit ref=v2.4.0")
	if err != nil {
		t.Fatalf("HandleSlashSkillCommand failed: %v", err)
	}
	if !reg.IsCapabilityActive("deploy_ops") {
		t.Fatal("expected deploy_ops activated by /skill command")
	}
	if res.RuntimeContext["ref"] != "v2.4.0" {
		t.Fatalf("expected ref=v2.4.0 in runtime_context, got %+v", res.RuntimeContext)
	}
	if len(res.LoadedSkills) != 1 || res.LoadedSkills[0].Name != "release-audit" {
		t.Fatalf("expected loaded skill release-audit, got %+v", res.LoadedSkills)
	}

	// Invalid /skill syntax fails cleanly.
	if _, err := reg.HandleSlashSkillCommand(context.Background(), "not a slash command"); !errors.Is(err, ErrInvalidArguments) {
		t.Fatalf("expected ErrInvalidArguments for non-/skill command, got %v", err)
	}

	// 2. Explicit ask_user reply binding.
	replyRes, err := reg.HandleAskUserReply(context.Background(), AskUserReply{
		RequestID:          "ask-01",
		Capabilities:       []string{"db_inspect"},
		PersistAcrossTurns: true,
	})
	if err != nil {
		t.Fatalf("HandleAskUserReply failed: %v", err)
	}
	if !reg.IsCapabilityActive("db_inspect") || !slices.Contains(replyRes.UnlockedTools, "db_query_ro") {
		t.Fatalf("expected db_inspect unlocked via ask_user reply, got %+v", replyRes)
	}

	// Persistent capability survives BeginFreeTurn, ephemeral does not.
	if err := reg.BeginFreeTurn(context.Background()); err != nil {
		t.Fatalf("BeginFreeTurn failed: %v", err)
	}
	if reg.IsCapabilityActive("deploy_ops") {
		t.Fatal("expected non-persistent deploy_ops deactivated on free turn")
	}
	if !reg.IsCapabilityActive("db_inspect") {
		t.Fatal("expected persistent db_inspect to survive free turn")
	}
}

// TC-GAG-CAP-007 (G-07): Zero hardcoded keyword routing invariant.
func TestZeroHardcodedKeywordRoutingInvariant(t *testing.T) {
	reg := NewRegistry(L0Config{})
	registerSampleHeavyCapabilities(t, reg, nil)

	adversarialPrompts := []string{
		"What does the word deploy mean in software engineering?",
		"Explain kubectl rollouts and Kubernetes pods conceptually.",
		"How do teams structure a Jira ticket template?",
		"Explain relational database normalization in 3 sentences.",
		"Compare deploy, kubectl, ticket, and database concepts.",
	}

	for _, prompt := range adversarialPrompts {
		env, err := reg.AssembleL0Request(prompt)
		if err != nil {
			t.Fatalf("AssembleL0Request(%q) failed: %v", prompt, err)
		}
		if len(reg.ActiveCapabilities()) != 0 {
			t.Fatalf("keyword routing violated for prompt %q: active=%v", prompt, reg.ActiveCapabilities())
		}
		if len(env.Zone1Tools) != 8 {
			t.Fatalf("expected clean 8-tool L0 surface, got %d", len(env.Zone1Tools))
		}
	}
}

// TC-GAG-CAP-008 (G-08): skills[], aliases, ref/code_ref, partial ContextProvider timeout notices,
// ask_user auto-handoff, MEMORY.md L0 budget (< 4200 tokens), Stage 2 Guidance preservation, & DAG /fork branch sync.
func TestActivateSkillsRefBindingsPartialNoticesL0MemoryBudgetAndBranchSync(t *testing.T) {
	var deployCalls atomic.Int32
	memorySummary := "# MEMORY.md\n- Project uses Go 1.27 pure stdlib.\n- Keep tests deterministic and fast.\n"

	reg := NewRegistry(L0Config{
		EnableDynamicToolGateway: true,
		EnableLocalCodeRO:        true,
		MemoryIndex:              memorySummary,
	})

	err := reg.RegisterCapability(CapabilitySpec{
		ID:       "code_ops",
		Name:     "Code Operations",
		Summary:  "Repository branch and review tooling.",
		Aliases:  []string{"code"},
		Guidance: "Always run go test -race before merging changes.",
		URLBindings: map[string]string{
			"repo_wiki": "https://wiki.example.com/code-ops",
		},
		ContextProviders: []ContextProvider{
			{
				Name: "branch_info",
				Provide: func(ctx context.Context, req ContextRequest) (map[string]any, error) {
					return map[string]any{"checked_out_ref": req.Ref}, nil
				},
			},
			{
				Name:     "slow_optional_provider",
				Optional: true,
				Timeout:  20 * time.Millisecond,
				Provide: func(ctx context.Context, req ContextRequest) (map[string]any, error) {
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(200 * time.Millisecond):
						return map[string]any{"never": true}, nil
					}
				},
			},
		},
		Tools: []ToolSpec{
			{
				Name:        "code_review_diff",
				Description: "Analyze diff against ref.",
				Handler: func(ctx context.Context, args json.RawMessage) (ToolResult, error) {
					deployCalls.Add(1)
					return ToolResult{ToolName: "code_review_diff", Content: `{"diff":"clean"}`}, nil
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("RegisterCapability(code_ops) failed: %v", err)
	}
	if err := reg.RegisterSkill(SkillSpec{
		Name:                 "go-review",
		Summary:              "Checklist for Go concurrency and coverage review.",
		RequiredCapabilities: []string{"code_ops"},
	}); err != nil {
		t.Fatalf("RegisterSkill failed: %v", err)
	}

	// 1. L0 + gateway + local_code_ro + MEMORY.md budget for "1+1" must stay < 4200 tokens & 0 tool calls.
	env, err := reg.AssembleL0Request("1+1")
	if err != nil {
		t.Fatalf("AssembleL0Request failed: %v", err)
	}
	if env.EstimatedInputTokens >= DefaultL0TokenBudget {
		t.Fatalf("expected < %d tokens with MEMORY.md, got %d", DefaultL0TokenBudget, env.EstimatedInputTokens)
	}
	if !strings.Contains(env.Zone2SystemPrompt, "MEMORY.md") {
		t.Fatal("expected MEMORY.md index in Zone 2")
	}
	if strings.Contains(env.Zone2SystemPrompt, "https://wiki.example.com/code-ops") {
		t.Fatal("Zone 2 must contain 0 domain URL bindings")
	}

	// Capture clean inactive branch snapshot (Branch A) BEFORE activation.
	branchASnap := reg.Snapshot()
	z2HashBefore := reg.Zone2Hash()

	// 2. Activate via alias + skills[] (1 valid + 1 missing) + code_ref + slow optional ContextProvider.
	rawArgs := json.RawMessage(`{"capabilities":["code"],"skills":["go-review","missing-aux-skill"],"code_ref":"release/2026.12"}`)
	res, err := reg.ExecuteTool(context.Background(), MetaActivateCapabilities, rawArgs)
	if err != nil || res.IsError {
		t.Fatalf("activate_capabilities failed: res=%+v err=%v", res, err)
	}
	if reg.Zone2Hash() != z2HashBefore {
		t.Fatal("Zone 2 hash mutated after L1 activation")
	}
	var act ActivateResult
	if err := json.Unmarshal([]byte(res.Content), &act); err != nil {
		t.Fatalf("unmarshal ActivateResult: %v", err)
	}
	if act.URLBindings["repo_wiki"] != "https://wiki.example.com/code-ops" {
		t.Fatalf("expected url_bindings in tool_result, got %+v", act.URLBindings)
	}
	if !slices.Contains(act.UnlockedTools, "code_review_diff") {
		t.Fatalf("expected code_review_diff unlocked, got %+v", act.UnlockedTools)
	}
	if len(act.LoadedSkills) != 1 || act.LoadedSkills[0].Name != "go-review" {
		t.Fatalf("expected go-review loaded skill, got %+v", act.LoadedSkills)
	}
	if act.RuntimeContext["ref"] != "release/2026.12" || act.RuntimeContext["checked_out_ref"] != "release/2026.12" {
		t.Fatalf("expected effective ref in runtime_context, got %+v", act.RuntimeContext)
	}
	// Verify all 3 non-fatal notice codes present: alias_normalized, skill_not_found, context_provider_degraded.
	noticeCodes := make(map[string]bool)
	for _, n := range act.Notices {
		noticeCodes[n.Code] = true
	}
	for _, expected := range []string{"alias_normalized", "skill_not_found", "context_provider_degraded"} {
		if !noticeCodes[expected] {
			t.Fatalf("missing expected non-fatal notice %q in %+v", expected, act.Notices)
		}
	}

	// Alias-normalized EffectiveToolsHash must match canonical activation hash.
	regCanonical := NewRegistry(L0Config{
		EnableDynamicToolGateway: true,
		EnableLocalCodeRO:        true,
		MemoryIndex:              memorySummary,
	})
	_ = regCanonical.RegisterCapability(CapabilitySpec{
		ID:    "code_ops",
		Name:  "Code Operations",
		Tools: []ToolSpec{{Name: "code_review_diff", Description: "Analyze diff against ref."}},
	})
	canonAct, err := regCanonical.Activate(context.Background(), ExplicitActivationRequest{Capabilities: []string{"code_ops"}})
	if err != nil {
		t.Fatalf("canonical Activate failed: %v", err)
	}
	if act.EffectiveToolsHash != canonAct.EffectiveToolsHash {
		t.Fatalf("alias-normalized hash %s != canonical hash %s", act.EffectiveToolsHash, canonAct.EffectiveToolsHash)
	}

	// 3. Stage 2 compaction Guidance & url_bindings preservation (without modifying Zone 2).
	preserved := reg.PreservedGuidanceSnapshot()
	if len(preserved.Entries) != 1 ||
		preserved.Entries[0].CapabilityID != "code_ops" ||
		!strings.Contains(preserved.Entries[0].Guidance, "go test -race") ||
		preserved.Entries[0].URLBindings["repo_wiki"] != "https://wiki.example.com/code-ops" {
		t.Fatalf("Stage 2 preserved guidance snapshot incomplete: %+v", preserved)
	}

	// Capture active branch snapshot (Branch B).
	branchBSnap := reg.Snapshot()
	if len(branchBSnap.ActiveCapabilities) != 1 || branchBSnap.ActiveCapabilities[0] != "code_ops" {
		t.Fatalf("expected Branch B active=[code_ops], got %+v", branchBSnap)
	}

	// 4. DAG /fork branch switch back to Branch A (inactive) -> tool IMMEDIATELY reverts to Fail-Closed!
	if err := reg.Restore(context.Background(), branchASnap); err != nil {
		t.Fatalf("Restore(branchA) failed: %v", err)
	}
	failRes, err := reg.ExecuteTool(context.Background(), "code_review_diff", json.RawMessage(`{}`))
	if !errors.Is(err, ErrCapabilityNotActive) || !failRes.IsError || deployCalls.Load() != 0 {
		t.Fatalf("expected Fail-Closed after switching to inactive branch, res=%+v err=%v calls=%d", failRes, err, deployCalls.Load())
	}

	// Switch forward to Branch B -> tool unlocked and Guidance restored!
	if err := reg.Restore(context.Background(), branchBSnap); err != nil {
		t.Fatalf("Restore(branchB) failed: %v", err)
	}
	okRes, err := reg.ExecuteTool(context.Background(), "code_review_diff", json.RawMessage(`{}`))
	if err != nil || okRes.IsError || deployCalls.Load() != 1 {
		t.Fatalf("expected unlocked tool on Branch B, res=%+v err=%v calls=%d", okRes, err, deployCalls.Load())
	}

	// 5. Previous turn ask_user reply auto-handoff activates capabilities seamlessly.
	_ = reg.Restore(context.Background(), branchASnap)
	handoffRes, err := reg.HandleAskUserReply(context.Background(), AskUserReply{
		RequestID: "ask-handoff",
		Skills:    []string{"go-review"},
		Ref:       "main",
	})
	if err != nil {
		t.Fatalf("HandleAskUserReply auto-handoff failed: %v", err)
	}
	if !reg.IsCapabilityActive("code_ops") || handoffRes.RuntimeContext["ref"] != "main" {
		t.Fatalf("expected auto-handoff activation, got %+v", handoffRes)
	}
}

// Covers remaining error paths, default meta-tool execution, duplicate registrations, and Restore errors.
func TestRegistryEdgeCasesAndDefaultHandlers(t *testing.T) {
	reg := NewRegistry(L0Config{
		EnableDynamicToolGateway: true,
		EnableLocalCodeRO:        true,
	})

	// Registration validations.
	if err := reg.RegisterCapability(CapabilitySpec{}); !errors.Is(err, ErrInvalidArguments) {
		t.Fatalf("expected ErrInvalidArguments for empty ID, got %v", err)
	}
	if err := reg.RegisterCapability(CapabilitySpec{ID: "c1", Tools: []ToolSpec{{Name: ""}}}); !errors.Is(err, ErrInvalidArguments) {
		t.Fatalf("expected ErrInvalidArguments for unnamed tool, got %v", err)
	}
	if err := reg.RegisterCapability(CapabilitySpec{ID: "c1", Tools: []ToolSpec{{Name: MetaListCapabilities}}}); !errors.Is(err, ErrDuplicateTool) {
		t.Fatalf("expected ErrDuplicateTool conflicting with L0 tool, got %v", err)
	}
	if err := reg.RegisterCapability(CapabilitySpec{ID: "c1", Tools: []ToolSpec{{Name: AliasActivateCapability}}}); !errors.Is(err, ErrDuplicateTool) {
		t.Fatalf("expected ErrDuplicateTool conflicting with alias, got %v", err)
	}
	if err := reg.RegisterCapability(CapabilitySpec{ID: "c1", Tools: []ToolSpec{{Name: "dup_t"}, {Name: "dup_t"}}}); !errors.Is(err, ErrDuplicateTool) {
		t.Fatalf("expected ErrDuplicateTool for duplicate within spec, got %v", err)
	}
	if err := reg.RegisterCapability(CapabilitySpec{ID: "c1", Aliases: []string{"c1_alias"}, Tools: []ToolSpec{{Name: "t1"}}}); err != nil {
		t.Fatalf("register c1 failed: %v", err)
	}
	if err := reg.RegisterCapability(CapabilitySpec{ID: "c1"}); !errors.Is(err, ErrDuplicateCapability) {
		t.Fatalf("expected ErrDuplicateCapability, got %v", err)
	}
	if err := reg.RegisterCapability(CapabilitySpec{ID: "c1_alias"}); !errors.Is(err, ErrDuplicateCapability) {
		t.Fatalf("expected ErrDuplicateCapability for alias collision, got %v", err)
	}
	if err := reg.RegisterCapability(CapabilitySpec{ID: "c2", Tools: []ToolSpec{{Name: "t1"}}}); !errors.Is(err, ErrDuplicateTool) {
		t.Fatalf("expected ErrDuplicateTool across capabilities, got %v", err)
	}
	if err := reg.RegisterSkill(SkillSpec{}); !errors.Is(err, ErrInvalidArguments) {
		t.Fatalf("expected ErrInvalidArguments for empty skill name, got %v", err)
	}

	// Non-optional ContextProvider failure & Provision failure & Cleanup failure.
	_ = reg.RegisterCapability(CapabilitySpec{
		ID: "fail_prov",
		Provision: func(ctx context.Context) error {
			return errors.New("boom provision")
		},
	})
	if _, err := reg.Activate(context.Background(), ExplicitActivationRequest{Capabilities: []string{"fail_prov"}}); err == nil {
		t.Fatal("expected provision failure")
	}

	_ = reg.RegisterCapability(CapabilitySpec{
		ID: "fail_ctx",
		ContextProviders: []ContextProvider{
			{
				Name:     "required_ctx",
				Optional: false,
				Provide: func(ctx context.Context, req ContextRequest) (map[string]any, error) {
					return nil, errors.New("required failed")
				},
			},
		},
	})
	if _, err := reg.Activate(context.Background(), ExplicitActivationRequest{Capabilities: []string{"fail_ctx"}}); err == nil {
		t.Fatal("expected required context provider failure")
	}

	_ = reg.RegisterCapability(CapabilitySpec{
		ID: "fail_clean",
		Cleanup: func(ctx context.Context) error {
			return errors.New("cleanup boom")
		},
	})
	_, _ = reg.Activate(context.Background(), ExplicitActivationRequest{Capabilities: []string{"fail_clean"}})
	if _, err := reg.Deactivate(context.Background(), []string{"fail_clean"}); err == nil {
		t.Fatal("expected cleanup failure")
	}

	// Unknown capability errors on Activate / Deactivate / Restore / ExecuteTool.
	if _, err := reg.ExecuteTool(context.Background(), MetaActivateCapabilities, json.RawMessage(`{"capabilities":["no_such_cap"]}`)); !errors.Is(err, ErrUnknownCapability) {
		t.Fatalf("expected ErrUnknownCapability on activate, got %v", err)
	}
	if _, err := reg.ExecuteTool(context.Background(), MetaDeactivateCapabilities, json.RawMessage(`{"capabilities":["no_such_cap"]}`)); !errors.Is(err, ErrUnknownCapability) {
		t.Fatalf("expected ErrUnknownCapability on deactivate, got %v", err)
	}
	if err := reg.Restore(context.Background(), State{ActiveCapabilities: []string{"no_such_cap"}}); !errors.Is(err, ErrUnknownCapability) {
		t.Fatalf("expected ErrUnknownCapability on Restore, got %v", err)
	}

	// Built-in default meta-tool & static L0 tool executions without custom handlers.
	defaults := []struct {
		tool string
		args string
	}{
		{MetaDiscoverEnv, `{"scope":"workspace"}`},
		{MetaAskUser, `{"questions":[{"id":"q1","prompt":"OK?","options":[{"id":"a","label":"A"}]}]}`},
		{MetaDispatchSubagent, `{"prompt":"summarize"}`},
		{MetaQuerySubagents, `{}`},
		{MetaUpdateTaskList, `{"tasks":[{"id":"1","title":"work","status":"pending"}]}`},
		{GatewayToolSearch, `{"query":"find"}`},
		{GatewayToolCall, `{"name":"demo"}`},
		{LocalCodeToolRG, `{"pattern":"func"}`},
	}
	for _, tc := range defaults {
		res, err := reg.ExecuteTool(context.Background(), tc.tool, json.RawMessage(tc.args))
		if err != nil || res.IsError {
			t.Fatalf("default execution of %s failed: res=%+v err=%v", tc.tool, res, err)
		}
	}

	// Exercise ListCapabilities(onlyActive=true), L0Tools(), Zone2SystemPrompt(), and empty ask_user reply.
	if len(reg.L0Tools()) != 14 {
		t.Fatalf("expected 14 L0Tools, got %d", len(reg.L0Tools()))
	}
	if reg.Zone2SystemPrompt() == "" {
		t.Fatal("expected non-empty Zone2SystemPrompt")
	}
	_ = reg.ListCapabilities(true)
	if _, err := reg.HandleAskUserReply(context.Background(), AskUserReply{}); !errors.Is(err, ErrInvalidArguments) {
		t.Fatalf("expected ErrInvalidArguments for empty ask_user reply, got %v", err)
	}
}
