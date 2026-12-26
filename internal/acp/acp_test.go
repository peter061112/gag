package acp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/coder/acp-go-sdk"

	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/proc"
	"github.com/peter061112/gag/pkg/spi"
)

// TC-GAG-ACP-001: stdio NDJSON handshake, authenticate, session/new with 2 MCP servers &
// InitialSessionConfigOption, session/load, and strict stdout purity (zero log noise).
func TestACPStdioHandshakeNewAndLoadSession(t *testing.T) {
	backend := newMockBackend()
	auth := NewTokenAuthenticator("demo-token-1")
	var stderrBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&stderrBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	adapter, err := NewAdapter(AdapterConfig{
		Backend:       backend,
		Authenticator: auth,
		DefaultModel:  "gpt-5",
		Logger:        logger,
	})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	srv, err := NewServer(ServerConfig{
		Adapter: adapter,
		Stderr:  &stderrBuf,
		Logger:  logger,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	h := startStdioHarness(t, srv)
	cwd := t.TempDir()

	// 1. initialize (ACP v2 Preview)
	initResp := h.call(sdk.AgentMethodInitialize, sdk.InitializeRequest{
		ProtocolVersion: ProtocolVersionV2Preview,
		ClientCapabilities: sdk.ClientCapabilities{
			Fs:       sdk.FileSystemCapabilities{ReadTextFile: true, WriteTextFile: true},
			Terminal: true,
		},
		ClientInfo: &sdk.Implementation{Name: "test-ide", Version: "1.0.0"},
	})
	if initResp.Error != nil {
		t.Fatalf("initialize error: %v", initResp.Error)
	}
	var ir sdk.InitializeResponse
	if err := json.Unmarshal(initResp.Result, &ir); err != nil {
		t.Fatalf("unmarshal InitializeResponse: %v", err)
	}
	if ir.ProtocolVersion != ProtocolVersionV2Preview {
		t.Fatalf("expected protocolVersion=2, got %d", ir.ProtocolVersion)
	}
	if !ir.AgentCapabilities.LoadSession || !ir.AgentCapabilities.PromptCapabilities.Image || !ir.AgentCapabilities.PromptCapabilities.EmbeddedContext {
		t.Fatalf("unexpected agent capabilities: %+v", ir.AgentCapabilities)
	}
	if len(ir.AuthMethods) != 1 {
		t.Fatalf("expected 1 auth method, got %d", len(ir.AuthMethods))
	}

	// 2. authenticate
	authMeta, _ := sdk.NewMeta(map[string]any{"token": "demo-token-1"})
	authResp := h.call(sdk.AgentMethodAuthenticate, sdk.AuthenticateRequest{
		MethodId: "bearer_token",
		Meta:     authMeta,
	})
	if authResp.Error != nil {
		t.Fatalf("authenticate failed: %v", authResp.Error)
	}

	// 3. session/new with 2 MCP servers + InitialSessionConfigOption
	newResp := h.call(sdk.AgentMethodSessionNew, sdk.NewSessionRequest{
		Cwd: cwd,
		McpServers: []sdk.McpServer{
			{
				Stdio: &sdk.McpServerStdio{
					Name:    "docs-mcp",
					Command: "/usr/bin/env",
					Args:    []string{"echo", "docs"},
					Env:     []sdk.EnvVariable{{Name: "MODE", Value: "test"}},
				},
			},
			{
				Http: &sdk.McpServerHttpInline{
					Name:    "repo-mcp",
					Type:    "http",
					Url:     "http://127.0.0.1:9001/mcp",
					Headers: []sdk.HttpHeader{{Name: "X-Client", Value: "ide"}},
				},
			},
		},
		ConfigOptions: []sdk.InitialSessionConfigOption{
			{ValueId: &sdk.InitialSessionConfigOptionValueId{ConfigId: ConfigIDMode, Value: "architect"}},
			{ValueId: &sdk.InitialSessionConfigOptionValueId{ConfigId: ConfigIDThoughtLevel, Value: "xhigh"}},
			{ValueId: &sdk.InitialSessionConfigOptionValueId{ConfigId: ConfigIDSpeed, Value: "fast"}},
		},
	})
	if newResp.Error != nil {
		t.Fatalf("session/new error: %v", newResp.Error)
	}
	var nr sdk.NewSessionResponse
	if err := json.Unmarshal(newResp.Result, &nr); err != nil {
		t.Fatalf("unmarshal NewSessionResponse: %v", err)
	}
	if nr.SessionId == "" {
		t.Fatal("empty sessionId")
	}
	if nr.Modes == nil || nr.Modes.CurrentModeId != sdk.SessionModeId(spi.PermissionPlan) {
		t.Fatalf("expected architect->plan mode, got %+v", nr.Modes)
	}
	snap, ok := adapter.SessionSnapshot(string(nr.SessionId))
	if !ok {
		t.Fatal("session snapshot missing")
	}
	if len(snap.MCPServers) != 2 || snap.MCPServers[0].Name != "docs-mcp" || snap.MCPServers[1].Name != "repo-mcp" {
		t.Fatalf("expected 2 mounted MCP servers, got %+v", snap.MCPServers)
	}
	if snap.ThoughtLevel != spi.EffortXHigh || snap.Speed != SpeedFast {
		t.Fatalf("initial config options not applied: thought=%s speed=%s", snap.ThoughtLevel, snap.Speed)
	}

	// Seed saved history and test session/load.
	backend.mu.Lock()
	backend.history[string(nr.SessionId)] = []HistoryReplayEvent{
		{Kind: "user_message", Text: "hello"},
		{Kind: "agent_message", Text: "hi there"},
	}
	backend.mu.Unlock()

	loadResp := h.call(sdk.AgentMethodSessionLoad, sdk.LoadSessionRequest{
		SessionId:  nr.SessionId,
		Cwd:        cwd,
		McpServers: []sdk.McpServer{},
	})
	if loadResp.Error != nil {
		t.Fatalf("session/load error: %v", loadResp.Error)
	}
	var lr sdk.LoadSessionResponse
	if err := json.Unmarshal(loadResp.Result, &lr); err != nil {
		t.Fatalf("unmarshal LoadSessionResponse: %v", err)
	}
	if len(lr.ConfigOptions) != 5 {
		t.Fatalf("expected 5 config options on load, got %d", len(lr.ConfigOptions))
	}

	// Verify stdout purity: every line captured on stdout was valid JSON-RPC 2.0.
	h.mu.Lock()
	lineCount := len(h.rawLines)
	for i, line := range h.rawLines {
		var check map[string]any
		if err := json.Unmarshal([]byte(line), &check); err != nil {
			t.Fatalf("stdout line %d invalid JSON: %q", i, line)
		}
		if check["jsonrpc"] != "2.0" {
			t.Fatalf("stdout line %d not JSON-RPC 2.0: %q", i, line)
		}
	}
	h.mu.Unlock()
	if lineCount < 4 {
		t.Fatalf("expected >=4 NDJSON frames on stdout, got %d", lineCount)
	}
}

// TC-GAG-ACP-002: All 9+ standard session/update notifications faithfully mapped from pkg/events.
func TestACPPromptStreamingAllSessionUpdates(t *testing.T) {
	backend := newMockBackend()
	client := newMockIDEClient()
	adapter, err := NewAdapter(AdapterConfig{
		Backend: backend,
		MCPPrompts: []MCPPromptDescriptor{
			{Server: "git", Prompt: "review", Description: "Review current diff"},
		},
	})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	adapter.BindClientCallbacks(client)

	ctx := context.Background()
	_, _ = adapter.Initialize(ctx, sdk.InitializeRequest{ProtocolVersion: ProtocolVersionV2Preview})
	nr, err := adapter.NewSession(ctx, sdk.NewSessionRequest{Cwd: t.TempDir(), McpServers: []sdk.McpServer{}})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	client.clearUpdates()

	backend.runPromptFn = func(ctx context.Context, session *SessionRecord, input PromptInput, cb RunCallbacks) (PromptOutcome, error) {
		emitFrame := func(seq uint64, typ events.EventType, payload any) {
			f, fErr := events.EncodeFrame(seq, typ, "run-1", "trace-1", payload)
			if fErr != nil {
				t.Fatalf("EncodeFrame(%s): %v", typ, fErr)
			}
			if eErr := cb.Emit(ctx, f); eErr != nil {
				t.Fatalf("Emit(%s): %v", typ, eErr)
			}
		}

		// 1. session_info_update & current_mode_update via run.start
		emitFrame(1, events.EventRunStart, events.RunStartPayload{
			SessionID:      session.SessionID,
			Title:          "Refactor parser",
			WorkspaceDir:   session.Cwd,
			RunID:          "run-1",
			Model:          session.Model,
			PermissionMode: "code",
			StartedAt:      time.Now().UTC(),
		})
		// 2. agent_thought_chunk
		emitFrame(2, events.EventThinkDelta, events.ThinkDeltaPayload{Delta: "Analyzing AST..."})
		// 3. tool_call
		emitFrame(3, events.EventStepUpdate, events.StepUpdatePayload{
			ToolCallID:  "tc-1",
			ToolName:    "read_file",
			Phase:       "start",
			Status:      "pending",
			ArgsSummary: "main.go",
		})
		// 4. tool_call_update (output delta + completion + capability change -> available_commands_update + session_info_update)
		emitFrame(4, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{
			ToolCallID: "tc-1",
			Stream:     "stdout",
			Chunk:      "package main\n",
			ChunkIndex: 0,
		})
		newTitle := "Refactor parser complete"
		emitFrame(5, events.EventStepUpdate, events.StepUpdatePayload{
			ToolCallID:        "tc-1",
			ToolName:          "read_file",
			Phase:             "done",
			Status:            "completed",
			ResultSummary:     "read 42 lines",
			CapabilityChanged: &events.CapabilityChange{Activated: []string{"refactor"}},
			SessionMetaUpdate: &events.SessionMetaUpdate{SessionID: session.SessionID, Title: &newTitle},
			TreeUpdate:        &events.TreeUpdate{BranchName: "feature-ast", HeadEntryID: "e-42"},
		})
		// 5. plan
		emitFrame(6, events.EventTaskSync, events.TaskSyncPayload{
			Tasks: []events.TaskItem{
				{ID: "t1", Title: "Inspect AST", Status: "completed"},
				{ID: "t2", Title: "Apply refactor", Status: "in_progress", Note: "editing"},
				{ID: "t3", Title: "Run tests", Status: "pending"},
			},
		})
		// 6. agent_message_chunk
		emitFrame(7, events.EventContentDelta, events.ContentDeltaPayload{Delta: "Done refactoring!"})
		// 7. usage_update
		usage := events.UsageUpdatePayload{
			ContextBreakdown: events.ContextBreakdown{
				SystemPromptTokens: 200,
				ToolsSchemaTokens:  100,
				HistoryTokens:      300,
				ToolOutputsTokens:  250,
				ActiveTurnTokens:   150,
			},
			Used:             1000,
			Limit:            128000,
			HeadroomTokens:   127000,
			InputTokens:      800,
			OutputTokens:     200,
			TotalTokens:      1000,
			CacheReadTokens:  500,
			CacheWriteTokens: 100,
			CacheHitRatio:    0.625,
			CacheKnown:       true,
			CostUSD:          0.012,
			CostKnown:        true,
			Currency:         "USD",
		}
		emitFrame(8, events.EventUsageUpdate, usage)
		// 8. config_option_update
		_ = cb.EmitUpdate(ctx, sdk.SessionUpdate{
			ConfigOptionUpdate: &sdk.SessionConfigOptionUpdate{
				ConfigOptions: BuildConfigOptions(session, adapter.cfg.Catalog, adapter.cfg.ModelConfigs),
			},
		})

		return PromptOutcome{StopReason: sdk.StopReasonEndTurn, Usage: &usage}, nil
	}

	resp, err := adapter.Prompt(ctx, sdk.PromptRequest{
		SessionId: nr.SessionId,
		Prompt:    []sdk.ContentBlock{sdk.TextBlock("refactor main.go")},
	})
	if err != nil {
		t.Fatalf("Prompt: %v", err)
	}
	if resp.StopReason != sdk.StopReasonEndTurn {
		t.Fatalf("expected end_turn, got %s", resp.StopReason)
	}
	if resp.Usage == nil || resp.Usage.TotalTokens != 1000 {
		t.Fatalf("expected usage in PromptResponse, got %+v", resp.Usage)
	}

	seenTypes := map[string]int{}
	for _, n := range client.snapshotUpdates() {
		raw, err := json.Marshal(n.Update)
		if err != nil {
			t.Fatalf("marshal SessionUpdate: %v", err)
		}
		var env map[string]any
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatalf("unmarshal SessionUpdate: %v", err)
		}
		disc, _ := env["sessionUpdate"].(string)
		seenTypes[disc]++
	}

	required := []string{
		"agent_message_chunk",
		"agent_thought_chunk",
		"tool_call",
		"tool_call_update",
		"plan",
		"available_commands_update",
		"current_mode_update",
		"config_option_update",
		"session_info_update",
		"usage_update",
	}
	for _, want := range required {
		if seenTypes[want] == 0 {
			t.Errorf("missing required session/update type %q; seen=%v", want, seenTypes)
		}
	}
}

// TC-GAG-ACP-003: All 5 config categories, 5 canonical modes + IDE aliases, all 7 thought_levels
// + v1 aliases, and ACP v1 legacy session/set_mode + session/set_model.
func TestACPConfigOptionsAndV1Aliases(t *testing.T) {
	backend := newMockBackend()
	client := newMockIDEClient()
	adapter, err := NewAdapter(AdapterConfig{Backend: backend})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	adapter.BindClientCallbacks(client)

	ctx := context.Background()
	_, _ = adapter.Initialize(ctx, sdk.InitializeRequest{ProtocolVersion: ProtocolVersionV2Preview})
	nr, err := adapter.NewSession(ctx, sdk.NewSessionRequest{Cwd: t.TempDir(), McpServers: []sdk.McpServer{}})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	sid := nr.SessionId

	// Test all 5 canonical modes + IDE aliases.
	modeCases := map[string]spi.PermissionMode{
		"read-only":          spi.PermissionReadOnly,
		"plan":               spi.PermissionPlan,
		"workspace-write":    spi.PermissionWorkspaceWrite,
		"auto":               spi.PermissionAuto,
		"danger-full-access": spi.PermissionDangerFullAccess,
		"ask":                spi.PermissionReadOnly,
		"architect":          spi.PermissionPlan,
		"code":               spi.PermissionWorkspaceWrite,
		"bypassPermissions":  spi.PermissionDangerFullAccess,
	}
	for input, want := range modeCases {
		client.clearUpdates()
		resp, err := adapter.SetSessionConfigOption(ctx, sdk.SetSessionConfigOptionRequest{
			ValueId: &sdk.SetSessionConfigOptionValueId{
				SessionId: sid,
				ConfigId:  ConfigIDMode,
				Value:     sdk.SessionConfigValueId(input),
			},
		})
		if err != nil {
			t.Fatalf("set mode %q failed: %v", input, err)
		}
		snap, _ := adapter.SessionSnapshot(string(sid))
		if snap.Mode != want {
			t.Fatalf("mode %q -> got %q, want %q", input, snap.Mode, want)
		}
		if len(resp.ConfigOptions) != 5 {
			t.Fatalf("expected 5 config options, got %d", len(resp.ConfigOptions))
		}
		hasCfg, hasMode := false, false
		for _, u := range client.snapshotUpdates() {
			if u.Update.ConfigOptionUpdate != nil {
				hasCfg = true
			}
			if u.Update.CurrentModeUpdate != nil && u.Update.CurrentModeUpdate.CurrentModeId == sdk.SessionModeId(want) {
				hasMode = true
			}
		}
		if !hasCfg || !hasMode {
			t.Fatalf("mode %q missing update notifications: cfg=%v mode=%v", input, hasCfg, hasMode)
		}
	}

	// Test all 7 canonical thought_levels + v1 aliases + +ultra modifier & 1:1 llm.ResolveEffortSpec.
	thoughtCases := map[string]spi.EffortLevel{
		"none":       spi.EffortNone,
		"low":        spi.EffortLow,
		"medium":     spi.EffortMedium,
		"high":       spi.EffortHigh,
		"xhigh":      spi.EffortXHigh,
		"max":        spi.EffortMax,
		"ultra":      spi.EffortUltra,
		"off":        spi.EffortNone,
		"minimal":    spi.EffortLow,
		"normal":     spi.EffortMedium,
		"extra_high": spi.EffortXHigh,
		"maximum":    spi.EffortMax,
		"ultrathink": spi.EffortUltra,
		"high+ultra": spi.EffortHigh,
	}
	for input, want := range thoughtCases {
		_, err := adapter.SetSessionConfigOption(ctx, sdk.SetSessionConfigOptionRequest{
			ValueId: &sdk.SetSessionConfigOptionValueId{
				SessionId: sid,
				ConfigId:  ConfigIDThoughtLevel,
				Value:     sdk.SessionConfigValueId(input),
			},
		})
		if err != nil {
			t.Fatalf("set thought_level %q failed: %v", input, err)
		}
		snap, _ := adapter.SessionSnapshot(string(sid))
		if snap.ThoughtLevel != want {
			t.Fatalf("thought_level %q -> got %q, want %q", input, snap.ThoughtLevel, want)
		}
		if _, ok := llm.ResolveEffortSpec(snap.ThoughtLevel, llm.ModelCapabilities{}); !ok {
			t.Fatalf("ResolveEffortSpec failed for %q", snap.ThoughtLevel)
		}
		if input == "high+ultra" && !snap.UltraConcurrent {
			t.Fatalf("expected UltraConcurrent=true for high+ultra")
		}
	}

	// Test model, model_config, speed.
	for _, tc := range []struct {
		cid sdk.SessionConfigId
		val string
	}{
		{ConfigIDModel, "claude-sonnet-4-5"},
		{ConfigIDModelConfig, "reasoning"},
		{ConfigIDSpeed, "fast"},
	} {
		if _, err := adapter.SetSessionConfigOption(ctx, sdk.SetSessionConfigOptionRequest{
			ValueId: &sdk.SetSessionConfigOptionValueId{
				SessionId: sid,
				ConfigId:  tc.cid,
				Value:     sdk.SessionConfigValueId(tc.val),
			},
		}); err != nil {
			t.Fatalf("set %s=%s failed: %v", tc.cid, tc.val, err)
		}
	}
	snap, _ := adapter.SessionSnapshot(string(sid))
	if snap.Model != "claude-sonnet-4-5" || snap.ModelConfig != "reasoning" || snap.Speed != SpeedFast {
		t.Fatalf("unexpected snapshot after model/config/speed updates: %+v", snap)
	}

	// Test ACP v1 legacy session/set_mode and session/set_model via DispatchRPC.
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodSessionSetMode, marshalRawJSON(sdk.SetSessionModeRequest{
		SessionId: sid,
		ModeId:    "ask",
	})); reqErr != nil {
		t.Fatalf("v1 session/set_mode failed: %v", reqErr)
	}
	if _, reqErr := adapter.DispatchRPC(ctx, AgentMethodSessionSetModel, marshalRawJSON(SetSessionModelRequest{
		SessionId: sid,
		ModelId:   "deepseek-reasoner",
	})); reqErr != nil {
		t.Fatalf("v1 session/set_model failed: %v", reqErr)
	}
	snap, _ = adapter.SessionSnapshot(string(sid))
	if snap.Mode != spi.PermissionReadOnly || snap.Model != "deepseek-reasoner" {
		t.Fatalf("v1 legacy setters mismatch: mode=%s model=%s", snap.Mode, snap.Model)
	}
}

// TC-GAG-ACP-004: Capability-gated client fs/* + terminal/* + session/request_permission
// with ApprovalStore memory, and silent local fallback when client lacks capabilities.
func TestACPClientCallbacksPermissionAndFallback(t *testing.T) {
	ctx := context.Background()
	cwd := t.TempDir()
	diskPath := filepath.Join(cwd, "note.txt")
	if err := os.WriteFile(diskPath, []byte("disk-version\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Part A: Capable IDE client (unsaved dirty buffer + client write + client terminal + permission cache).
	ideClient := newMockIDEClient()
	ideClient.dirtyFiles[diskPath] = "unsaved-dirty-buffer-content\n"
	permCallCount := 0
	ideClient.permHandler = func(_ context.Context, req sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error) {
		permCallCount++
		return sdk.RequestPermissionResponse{
			Outcome: sdk.NewRequestPermissionOutcomeSelected("allow_always"),
		}, nil
	}

	backend1 := newMockBackend()
	approvalStore := policy.NewApprovalStore(nil)
	adapter1, err := NewAdapter(AdapterConfig{
		Backend:       backend1,
		ApprovalStore: approvalStore,
	})
	if err != nil {
		t.Fatal(err)
	}
	adapter1.BindClientCallbacks(ideClient)
	_, _ = adapter1.Initialize(ctx, sdk.InitializeRequest{
		ProtocolVersion: ProtocolVersionV2Preview,
		ClientCapabilities: sdk.ClientCapabilities{
			Fs:       sdk.FileSystemCapabilities{ReadTextFile: true, WriteTextFile: true},
			Terminal: true,
		},
	})
	nr1, err := adapter1.NewSession(ctx, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	if err != nil {
		t.Fatal(err)
	}
	bridge1, _ := adapter1.SessionBridge(string(nr1.SessionId))

	content, usedClient, err := bridge1.ReadTextFile(ctx, "note.txt", 1, 50)
	if err != nil || !usedClient || content != "unsaved-dirty-buffer-content\n" {
		t.Fatalf("expected dirty buffer via client fs/read_text_file: usedClient=%v content=%q err=%v", usedClient, content, err)
	}
	usedClient, err = bridge1.WriteTextFile(ctx, "note.txt", "edited-in-ide\n")
	if err != nil || !usedClient || ideClient.writtenFiles[diskPath] != "edited-in-ide\n" {
		t.Fatalf("expected client fs/write_text_file: usedClient=%v err=%v", usedClient, err)
	}
	tRes, err := bridge1.RunTerminal(ctx, TerminalRunRequest{
		ToolCallID: "tc-term-1",
		Command:    "go",
		Args:       []string{"version"},
	})
	if err != nil || !tRes.UsedClient || !tRes.Released || !strings.Contains(tRes.Output, "ran go version") {
		t.Fatalf("expected client terminal run & release: %+v err=%v", tRes, err)
	}
	if len(ideClient.releasedTerms) != 1 {
		t.Fatalf("expected 1 terminal/release call, got %d", len(ideClient.releasedTerms))
	}

	// First permission call asks IDE client -> allow_always cached in ApprovalStore.
	dec1, err := bridge1.RequestPermission(ctx, PermissionRequestInput{
		ToolCallID: "tc-perm-1",
		ToolName:   "write_file",
		Target:     diskPath,
		Reason:     "modify note.txt",
	})
	if err != nil || !dec1.Allowed || dec1.Cached || permCallCount != 1 {
		t.Fatalf("unexpected first permission decision: %+v calls=%d err=%v", dec1, permCallCount, err)
	}
	// Second permission call hits ApprovalStore session cache without re-prompting IDE!
	dec2, err := bridge1.RequestPermission(ctx, PermissionRequestInput{
		ToolCallID: "tc-perm-2",
		ToolName:   "write_file",
		Target:     diskPath,
		Reason:     "modify note.txt again",
	})
	if err != nil || !dec2.Allowed || !dec2.Cached || permCallCount != 1 {
		t.Fatalf("expected cached session approval without re-prompt: %+v calls=%d err=%v", dec2, permCallCount, err)
	}

	// Part B: Minimal headless ACP client (zero fs / terminal capabilities -> silent local fallback).
	minClient := newMockIDEClient()
	backend2 := newMockBackend()
	adapter2, err := NewAdapter(AdapterConfig{Backend: backend2})
	if err != nil {
		t.Fatal(err)
	}
	adapter2.BindClientCallbacks(minClient)
	_, _ = adapter2.Initialize(ctx, sdk.InitializeRequest{
		ProtocolVersion:    ProtocolVersionV2Preview,
		ClientCapabilities: sdk.ClientCapabilities{}, // zero fs/terminal caps
	})
	nr2, err := adapter2.NewSession(ctx, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	if err != nil {
		t.Fatal(err)
	}
	bridge2, _ := adapter2.SessionBridge(string(nr2.SessionId))

	fbContent, usedClient, err := bridge2.ReadTextFile(ctx, "note.txt", 1, 50)
	if err != nil || usedClient || !strings.Contains(fbContent, "disk-version") {
		t.Fatalf("expected local workspace fallback read: usedClient=%v content=%q err=%v", usedClient, fbContent, err)
	}
	usedClient, err = bridge2.WriteTextFile(ctx, "fallback.txt", "written-locally\n")
	if err != nil || usedClient {
		t.Fatalf("expected local fallback write: usedClient=%v err=%v", usedClient, err)
	}
	rawDisk, err := os.ReadFile(filepath.Join(cwd, "fallback.txt"))
	if err != nil || string(rawDisk) != "written-locally\n" {
		t.Fatalf("fallback write did not persist to disk: %q err=%v", string(rawDisk), err)
	}
	fbTerm, err := bridge2.RunTerminal(ctx, TerminalRunRequest{
		Command: "echo",
		Args:    []string{"fallback-ok"},
	})
	if err != nil || fbTerm.UsedClient || fbTerm.ExitCode != 0 || !strings.Contains(fbTerm.Output, "fallback-ok") {
		t.Fatalf("expected local fallback terminal exec: %+v err=%v", fbTerm, err)
	}
	if minClient.readCalls != 0 || minClient.writeCalls != 0 || minClient.createCalls != 0 {
		t.Fatalf("minimal client should never receive unsupported fs/terminal RPCs")
	}

	// Also test proc.Supervisor fallback path directly.
	sup, err := proc.NewSupervisor(proc.Config{WorkspaceDir: cwd})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sup.Shutdown(context.Background()) }()
	procBridge := NewClientBridge("s-proc", cwd, sdk.ClientCapabilities{}, nil, nil, nil, sup)
	pRes, err := procBridge.RunTerminal(ctx, TerminalRunRequest{
		Command: "echo",
		Args:    []string{"proc-sup-ok"},
		Timeout: 2 * time.Second,
	})
	if err != nil || pRes.FallbackBackend != "proc" || !strings.Contains(pRes.Output, "proc-sup-ok") {
		t.Fatalf("expected proc.Supervisor fallback: %+v err=%v", pRes, err)
	}
}

// TC-GAG-ACP-005: Malformed JSON (-32700), unknown method (-32601), unauthenticated prompt (-32000),
// invalid thought_level & unsupported model (-32602), plus continued healthy service afterward.
func TestACPNegativeInvalidRPCAndAuthErrors(t *testing.T) {
	backend := newMockBackend()
	auth := NewTokenAuthenticator("demo-token-5")
	adapter, err := NewAdapter(AdapterConfig{
		Backend:       backend,
		Authenticator: auth,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{Adapter: adapter})
	if err != nil {
		t.Fatal(err)
	}
	h := startStdioHarness(t, srv)

	// 1. Malformed JSON -> -32700 Parse Error
	h.sendRaw(`{"jsonrpc":"2.0", invalid json`)
	select {
	case msg := <-h.notifCh:
		if msg.Error == nil || msg.Error.Code != CodeParseError {
			t.Fatalf("expected -32700 Parse Error, got %+v", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for -32700 response")
	}

	// 2. Unknown RPC method -> -32601 Method Not Found
	unknownResp := h.call("session/nonexistent_method", map[string]any{})
	if unknownResp.Error == nil || unknownResp.Error.Code != CodeMethodNotFound {
		t.Fatalf("expected -32601, got %+v", unknownResp.Error)
	}

	// 3. Unauthenticated session/prompt -> -32000 Auth Required
	unauthResp := h.call(sdk.AgentMethodSessionPrompt, sdk.PromptRequest{
		SessionId: "sess-1",
		Prompt:    []sdk.ContentBlock{sdk.TextBlock("hi")},
	})
	if unauthResp.Error == nil || unauthResp.Error.Code != CodeAuthRequired {
		t.Fatalf("expected -32000 auth_required, got %+v", unauthResp.Error)
	}

	// Authenticate cleanly and create a session to prove server stayed healthy.
	authMeta, _ := sdk.NewMeta(map[string]any{"token": "demo-token-5"})
	if r := h.call(sdk.AgentMethodAuthenticate, sdk.AuthenticateRequest{MethodId: "bearer_token", Meta: authMeta}); r.Error != nil {
		t.Fatalf("authenticate failed: %v", r.Error)
	}
	nrRaw := h.call(sdk.AgentMethodSessionNew, sdk.NewSessionRequest{Cwd: t.TempDir(), McpServers: []sdk.McpServer{}})
	if nrRaw.Error != nil {
		t.Fatalf("session/new failed: %v", nrRaw.Error)
	}
	var nr sdk.NewSessionResponse
	_ = json.Unmarshal(nrRaw.Result, &nr)

	// 4. Invalid thought_level -> -32602 Invalid Params
	badThought := h.call(sdk.AgentMethodSessionSetConfigOption, sdk.SetSessionConfigOptionRequest{
		ValueId: &sdk.SetSessionConfigOptionValueId{
			SessionId: nr.SessionId,
			ConfigId:  ConfigIDThoughtLevel,
			Value:     "super-duper-invalid",
		},
	})
	if badThought.Error == nil || badThought.Error.Code != CodeInvalidParams {
		t.Fatalf("expected -32602 for bad thought_level, got %+v", badThought.Error)
	}

	// 5. Unsupported model -> -32602 Invalid Params
	badModel := h.call(sdk.AgentMethodSessionSetConfigOption, sdk.SetSessionConfigOptionRequest{
		ValueId: &sdk.SetSessionConfigOptionValueId{
			SessionId: nr.SessionId,
			ConfigId:  ConfigIDModel,
			Value:     "nonexistent-model-xyz",
		},
	})
	if badModel.Error == nil || badModel.Error.Code != CodeInvalidParams {
		t.Fatalf("expected -32602 for unsupported model, got %+v", badModel.Error)
	}

	// 6. Subsequent valid request still succeeds cleanly!
	okPrompt := h.call(sdk.AgentMethodSessionPrompt, sdk.PromptRequest{
		SessionId: nr.SessionId,
		Prompt:    []sdk.ContentBlock{sdk.TextBlock("still alive")},
	})
	if okPrompt.Error != nil {
		t.Fatalf("subsequent valid prompt failed: %v", okPrompt.Error)
	}
}

// TC-GAG-ACP-006: Fast (<200ms) session/cancel killing subprocesses + concurrent multi-session
// isolation over optional WebSocket and HTTP transports (-race clean).
func TestACPCancelAndOptionalWSHttpTransport(t *testing.T) {
	backend := newMockBackend()
	startedCh := make(chan struct{}, 2)
	backend.runPromptFn = func(ctx context.Context, session *SessionRecord, input PromptInput, cb RunCallbacks) (PromptOutcome, error) {
		if input.Text == "long-running-cmd" {
			startedCh <- struct{}{}
			// Spawn real child process via fallback workspace Exec so cancel kills it cleanly.
			_, err := cb.Bridge.RunTerminal(ctx, TerminalRunRequest{
				Command: "sleep",
				Args:    []string{"5"},
			})
			if err != nil {
				return PromptOutcome{}, err
			}
			return PromptOutcome{StopReason: sdk.StopReasonEndTurn}, nil
		}
		// Echo session-scoped output for concurrent multi-session isolation check.
		for i := 0; i < 3; i++ {
			_ = cb.EmitUpdate(ctx, sdk.UpdateAgentMessageText(fmt.Sprintf("[%s:%d]%s", session.SessionID, i, input.Text)))
		}
		return PromptOutcome{StopReason: sdk.StopReasonEndTurn}, nil
	}

	adapter, err := NewAdapter(AdapterConfig{Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{
		Adapter:         adapter,
		ListenAddr:      "127.0.0.1:0",
		DisconnectGrace: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Part A: session/cancel < 200ms via stdio.
	h := startStdioHarness(t, srv)
	cwd := t.TempDir()
	nrRaw := h.call(sdk.AgentMethodSessionNew, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	var nr sdk.NewSessionResponse
	_ = json.Unmarshal(nrRaw.Result, &nr)

	promptDone := make(chan wireMessage, 1)
	go func() {
		promptDone <- h.call(sdk.AgentMethodSessionPrompt, sdk.PromptRequest{
			SessionId: nr.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("long-running-cmd")},
		})
	}()
	<-startedCh
	time.Sleep(25 * time.Millisecond)

	t0 := time.Now()
	h.notify(sdk.AgentMethodSessionCancel, sdk.CancelNotification{SessionId: nr.SessionId})
	resp := <-promptDone
	elapsed := time.Since(t0)
	if resp.Error != nil {
		t.Fatalf("cancelled prompt returned error: %v", resp.Error)
	}
	var pr sdk.PromptResponse
	_ = json.Unmarshal(resp.Result, &pr)
	if pr.StopReason != sdk.StopReasonCancelled {
		t.Fatalf("expected stopReason=cancelled, got %q", pr.StopReason)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("session/cancel took %v (> 200ms)", elapsed)
	}

	// Part B: Concurrent multi-session isolation over WS & HTTP transports.
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	addr, err := srv.Start(srvCtx)
	if err != nil {
		t.Fatalf("Server.Start: %v", err)
	}
	baseHTTP := "http://" + addr.String()
	baseWS := "ws://" + addr.String() + "/acp/ws"

	// HTTP /healthz & HTTP JSON-RPC initialize + malformed JSON
	hResp, err := http.Get(baseHTTP + "/healthz")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("healthz failed: %v", err)
	}
	_ = hResp.Body.Close()

	badHTTP, err := http.Post(baseHTTP+"/acp", "application/json", strings.NewReader("{bad"))
	if err != nil {
		t.Fatalf("http post bad json: %v", err)
	}
	var badWire wireMessage
	_ = json.NewDecoder(badHTTP.Body).Decode(&badWire)
	_ = badHTTP.Body.Close()
	if badWire.Error == nil || badWire.Error.Code != CodeParseError {
		t.Fatalf("expected HTTP -32700, got %+v", badWire.Error)
	}

	// Two concurrent WebSocket clients running isolated sessions in parallel.
	ws1, err := dialWSTestClient(t, baseWS, nil)
	if err != nil {
		t.Fatalf("dial ws1: %v", err)
	}
	defer ws1.close()
	ws2, err := dialWSTestClient(t, baseWS, nil)
	if err != nil {
		t.Fatalf("dial ws2: %v", err)
	}
	defer ws2.close()

	r1, err := ws1.call(sdk.AgentMethodSessionNew, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	if err != nil || r1.Error != nil {
		t.Fatalf("ws1 session/new: %v %v", err, r1.Error)
	}
	r2, err := ws2.call(sdk.AgentMethodSessionNew, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	if err != nil || r2.Error != nil {
		t.Fatalf("ws2 session/new: %v %v", err, r2.Error)
	}
	var s1, s2 sdk.NewSessionResponse
	_ = json.Unmarshal(r1.Result, &s1)
	_ = json.Unmarshal(r2.Result, &s2)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		res, err := ws1.call(sdk.AgentMethodSessionPrompt, sdk.PromptRequest{
			SessionId: s1.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("alpha-payload")},
		})
		if err != nil || res.Error != nil {
			t.Errorf("ws1 prompt: %v %v", err, res.Error)
		}
	}()
	go func() {
		defer wg.Done()
		res, err := ws2.call(sdk.AgentMethodSessionPrompt, sdk.PromptRequest{
			SessionId: s2.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("beta-payload")},
		})
		if err != nil || res.Error != nil {
			t.Errorf("ws2 prompt: %v %v", err, res.Error)
		}
	}()
	wg.Wait()

	// Assert zero cross-talk between ws1 and ws2 notifications.
	ws1.mu.Lock()
	for _, n := range ws1.notifs {
		if strings.Contains(string(n.Params), "beta-payload") {
			t.Fatalf("cross-talk: ws1 received ws2 payload: %s", string(n.Params))
		}
	}
	ws1.mu.Unlock()
	ws2.mu.Lock()
	for _, n := range ws2.notifs {
		if strings.Contains(string(n.Params), "alpha-payload") {
			t.Fatalf("cross-talk: ws2 received ws1 payload: %s", string(n.Params))
		}
	}
	ws2.mu.Unlock()
}

// TC-GAG-ACP-007: End-to-end ACP v1 & ACP v2 Preview protocol conformance regression
// using official github.com/coder/acp-go-sdk ClientSideConnection & AgentSideConnection.
func TestACPV1AndV2PreviewConformanceRegression(t *testing.T) {
	ctx := context.Background()
	cwd := t.TempDir()

	// Helper wires sdk.NewAgentSideConnection <-> sdk.NewClientSideConnection over pipes.
	runConformance := func(protoVer sdk.ProtocolVersion) {
		backend := newMockBackend()
		ideClient := newMockIDEClient()
		ideClient.permHandler = func(_ context.Context, req sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error) {
			return sdk.RequestPermissionResponse{
				Outcome: sdk.NewRequestPermissionOutcomeSelected("allow_always"),
			}, nil
		}
		backend.runPromptFn = func(ctx context.Context, session *SessionRecord, input PromptInput, cb RunCallbacks) (PromptOutcome, error) {
			dec, err := cb.Bridge.RequestPermission(ctx, PermissionRequestInput{
				ToolCallID: "tc-edit-1",
				ToolName:   "edit_file",
				Target:     filepath.Join(cwd, "app.go"),
				Reason:     "apply edit",
			})
			if err != nil || !dec.Allowed {
				return PromptOutcome{StopReason: sdk.StopReasonRefusal}, nil
			}
			_ = cb.EmitUpdate(ctx, sdk.UpdateAgentMessageText("approved-turn:"+input.Text))
			return PromptOutcome{StopReason: sdk.StopReasonEndTurn}, nil
		}

		adapter, err := NewAdapter(AdapterConfig{Backend: backend})
		if err != nil {
			t.Fatal(err)
		}

		c2aR, c2aW := io.Pipe()
		a2cR, a2cW := io.Pipe()
		agentConn := sdk.NewAgentSideConnection(adapter, a2cW, c2aR)
		adapter.AttachAgentSideConnection(agentConn)
		clientConn := sdk.NewClientSideConnection(ideClient, c2aW, a2cR)
		defer func() {
			_ = c2aW.Close()
			_ = a2cW.Close()
			<-agentConn.Done()
			<-clientConn.Done()
		}()

		initResp, err := clientConn.Initialize(ctx, sdk.InitializeRequest{
			ProtocolVersion: protoVer,
			ClientCapabilities: sdk.ClientCapabilities{
				Fs:       sdk.FileSystemCapabilities{ReadTextFile: true, WriteTextFile: true},
				Terminal: true,
			},
		})
		if err != nil {
			t.Fatalf("v%d Initialize: %v", protoVer, err)
		}
		if initResp.ProtocolVersion != protoVer {
			t.Fatalf("v%d negotiated=%d", protoVer, initResp.ProtocolVersion)
		}

		nr, err := clientConn.NewSession(ctx, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
		if err != nil {
			t.Fatalf("v%d NewSession: %v", protoVer, err)
		}

		if protoVer == ProtocolVersionV1 {
			if _, err := clientConn.SetSessionMode(ctx, sdk.SetSessionModeRequest{
				SessionId: nr.SessionId,
				ModeId:    "code",
			}); err != nil {
				t.Fatalf("v1 SetSessionMode: %v", err)
			}
		} else {
			if _, err := clientConn.SetSessionConfigOption(ctx, sdk.SetSessionConfigOptionRequest{
				ValueId: &sdk.SetSessionConfigOptionValueId{
					SessionId: nr.SessionId,
					ConfigId:  ConfigIDThoughtLevel,
					Value:     "max",
				},
			}); err != nil {
				t.Fatalf("v2 SetSessionConfigOption: %v", err)
			}
		}

		// Turn 1 triggers approval (allow_always); Turn 2 reuses cached session approval!
		p1, err := clientConn.Prompt(ctx, sdk.PromptRequest{
			SessionId: nr.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("turn-1")},
		})
		if err != nil || p1.StopReason != sdk.StopReasonEndTurn {
			t.Fatalf("v%d turn 1 failed: %+v err=%v", protoVer, p1, err)
		}
		p2, err := clientConn.Prompt(ctx, sdk.PromptRequest{
			SessionId: nr.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("turn-2")},
		})
		if err != nil || p2.StopReason != sdk.StopReasonEndTurn {
			t.Fatalf("v%d turn 2 failed: %+v err=%v", protoVer, p2, err)
		}
		ideClient.mu.Lock()
		pCount := len(ideClient.permRequests)
		ideClient.mu.Unlock()
		if pCount != 1 {
			t.Fatalf("v%d expected cached approval (1 prompt total), got %d", protoVer, pCount)
		}

		// Reload session and verify config & approval persistence.
		if _, err := clientConn.LoadSession(ctx, sdk.LoadSessionRequest{
			SessionId:  nr.SessionId,
			Cwd:        cwd,
			McpServers: []sdk.McpServer{},
		}); err != nil {
			t.Fatalf("v%d LoadSession: %v", protoVer, err)
		}

		// Fork, Resume, Close on v2 Preview.
		if protoVer == ProtocolVersionV2Preview {
			forked, err := clientConn.UnstableForkSession(ctx, sdk.UnstableForkSessionRequest{
				SessionId: nr.SessionId,
				Cwd:       cwd,
			})
			if err != nil || forked.SessionId == "" || forked.SessionId == nr.SessionId {
				t.Fatalf("v2 ForkSession failed: %+v err=%v", forked, err)
			}
			if _, err := clientConn.ResumeSession(ctx, sdk.ResumeSessionRequest{
				SessionId: forked.SessionId,
				Cwd:       cwd,
			}); err != nil {
				t.Fatalf("v2 ResumeSession failed: %v", err)
			}
			if _, err := clientConn.CloseSession(ctx, sdk.CloseSessionRequest{SessionId: forked.SessionId}); err != nil {
				t.Fatalf("v2 CloseSession failed: %v", err)
			}
		}
	}

	runConformance(ProtocolVersionV1)
	runConformance(ProtocolVersionV2Preview)
}

// TC-GAG-ACP-008: session/list (cwd filter + cursor pagination), session/fork (KV prefix reuse),
// session/resume (zero full-history replay), session/close (isolated lease cleanup while sibling
// stays running), and compaction-safe session/load with ZERO LLM/tool/FS/permission side effects.
func TestACPSessionListForkResumeCloseAndCompactedLoad(t *testing.T) {
	ctx := context.Background()
	backend := newMockBackend()
	client := newMockIDEClient()
	adapter, err := NewAdapter(AdapterConfig{
		Backend:      backend,
		ListPageSize: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	adapter.BindClientCallbacks(client)

	cwdA := t.TempDir()
	cwdB := t.TempDir()

	// Create 3 sessions in cwdA and 1 in cwdB.
	var idsA []sdk.SessionId
	for i := 0; i < 3; i++ {
		nr, err := adapter.NewSession(ctx, sdk.NewSessionRequest{Cwd: cwdA, McpServers: []sdk.McpServer{}})
		if err != nil {
			t.Fatal(err)
		}
		idsA = append(idsA, nr.SessionId)
	}
	_, err = adapter.NewSession(ctx, sdk.NewSessionRequest{Cwd: cwdB, McpServers: []sdk.McpServer{}})
	if err != nil {
		t.Fatal(err)
	}

	// 1. session/list with cwd filter & cursor pagination (zero duplicates, zero missing).
	page1, err := adapter.ListSessions(ctx, sdk.ListSessionsRequest{Cwd: sdk.Ptr(cwdA)})
	if err != nil {
		t.Fatalf("ListSessions page1: %v", err)
	}
	if len(page1.Sessions) != 2 || page1.NextCursor == nil {
		t.Fatalf("expected 2 sessions + nextCursor on page1, got len=%d cursor=%v", len(page1.Sessions), page1.NextCursor)
	}
	page2, err := adapter.ListSessions(ctx, sdk.ListSessionsRequest{Cwd: sdk.Ptr(cwdA), Cursor: page1.NextCursor})
	if err != nil {
		t.Fatalf("ListSessions page2: %v", err)
	}
	if len(page2.Sessions) != 1 || page2.NextCursor != nil {
		t.Fatalf("expected 1 session + nil nextCursor on page2, got len=%d cursor=%v", len(page2.Sessions), page2.NextCursor)
	}
	seenIDs := map[sdk.SessionId]bool{}
	for _, s := range append(page1.Sessions, page2.Sessions...) {
		if s.Cwd != cwdA {
			t.Fatalf("cwd filter leaked %q", s.Cwd)
		}
		seenIDs[s.SessionId] = true
	}
	if len(seenIDs) != 3 {
		t.Fatalf("pagination duplicate/missing: got %d unique sessions", len(seenIDs))
	}

	// 2. session/fork creates independent DAG branch preserving BasePrefixHash.
	srcSnap, _ := adapter.SessionSnapshot(string(idsA[0]))
	forkResp, err := adapter.UnstableForkSession(ctx, sdk.UnstableForkSessionRequest{
		SessionId: idsA[0],
		Cwd:       cwdA,
		Meta:      makeMeta(map[string]any{"entryId": "entry-7"}),
	})
	if err != nil {
		t.Fatalf("ForkSession: %v", err)
	}
	if forkResp.SessionId == idsA[0] || len(forkResp.ConfigOptions) != 5 {
		t.Fatalf("unexpected fork response: %+v", forkResp)
	}
	if gotHash := metaGetString(forkResp.Meta, "basePrefixHash"); gotHash != srcSnap.BasePrefixHash {
		t.Fatalf("fork did not preserve KV BasePrefixHash: got=%q want=%q", gotHash, srcSnap.BasePrefixHash)
	}

	// 3. Compaction-safe session/load with ZERO LLM/tool/FS/permission side effects!
	backend.mu.Lock()
	backend.history[string(idsA[0])] = []HistoryReplayEvent{
		{Kind: "compaction_summary", Text: "Compacted turns 1-20: implemented auth middleware."},
		{Kind: "user_message", Text: "Now add rate limiter"},
		{Kind: "agent_thought", Text: "Checking token bucket design"},
		{
			Kind:       "tool_call",
			ToolCallID: "tc-hist-1",
			ToolName:   "edit_file",
			Title:      "edit limiter.go",
			RawInput:   json.RawMessage(`{"path":"limiter.go"}`),
			Locations:  []ReplayLocation{{Path: filepath.Join(cwdA, "limiter.go"), Line: 12}},
		},
		{
			Kind:       "tool_call_update",
			ToolCallID: "tc-hist-1",
			Status:     sdk.ToolCallStatusCompleted,
			Text:       "updated limiter.go",
			Diffs:      []ReplayDiff{{Path: filepath.Join(cwdA, "limiter.go"), OldText: "old", NewText: "new"}},
			Locations:  []ReplayLocation{{Path: filepath.Join(cwdA, "limiter.go"), Line: 12}},
		},
		{Kind: "agent_message", Text: "Rate limiter added."},
	}
	backend.mu.Unlock()

	sideEffectsBefore := backend.sideEffectCount.Load()
	client.clearUpdates()
	if _, err := adapter.LoadSession(ctx, sdk.LoadSessionRequest{
		SessionId:  idsA[0],
		Cwd:        cwdA,
		McpServers: []sdk.McpServer{},
	}); err != nil {
		t.Fatalf("LoadSession across compaction: %v", err)
	}
	if backend.sideEffectCount.Load() != sideEffectsBefore {
		t.Fatalf("session/load triggered %d backend side effects (must be 0)", backend.sideEffectCount.Load()-sideEffectsBefore)
	}
	if client.readCalls != 0 || client.writeCalls != 0 || client.createCalls != 0 || len(client.permRequests) != 0 {
		t.Fatalf("session/load triggered client side effects: read=%d write=%d term=%d perm=%d",
			client.readCalls, client.writeCalls, client.createCalls, len(client.permRequests))
	}
	replayed := client.snapshotUpdates()
	foundCompactionSummary := false
	for _, n := range replayed {
		if n.Update.AgentMessageChunk != nil && n.Update.AgentMessageChunk.Content.Text != nil &&
			strings.Contains(n.Update.AgentMessageChunk.Content.Text.Text, "[Compacted Context Summary]") {
			foundCompactionSummary = true
		}
	}
	if !foundCompactionSummary {
		t.Fatal("compacted summary baseline was not replayed on session/load")
	}

	// 4. session/resume skips full history replay.
	client.clearUpdates()
	if _, err := adapter.ResumeSession(ctx, sdk.ResumeSessionRequest{
		SessionId: idsA[0],
		Cwd:       cwdA,
	}); err != nil {
		t.Fatalf("ResumeSession: %v", err)
	}
	for _, n := range client.snapshotUpdates() {
		if n.Update.UserMessageChunk != nil || n.Update.AgentMessageChunk != nil || n.Update.ToolCall != nil {
			t.Fatalf("session/resume must NOT replay full message history, got %+v", n.Update)
		}
	}

	// 5. session/close tears down ONLY target session without disrupting a running sibling session!
	siblingStarted := make(chan struct{})
	siblingRelease := make(chan struct{})
	siblingDone := make(chan sdk.PromptResponse, 1)
	backend.runPromptFn = func(ctx context.Context, session *SessionRecord, input PromptInput, cb RunCallbacks) (PromptOutcome, error) {
		if session.SessionID == string(idsA[1]) {
			close(siblingStarted)
			select {
			case <-siblingRelease:
				return PromptOutcome{StopReason: sdk.StopReasonEndTurn}, nil
			case <-ctx.Done():
				return PromptOutcome{}, ctx.Err()
			}
		}
		return PromptOutcome{StopReason: sdk.StopReasonEndTurn}, nil
	}

	go func() {
		r, _ := adapter.Prompt(ctx, sdk.PromptRequest{
			SessionId: idsA[1],
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("keep running")},
		})
		siblingDone <- r
	}()
	<-siblingStarted

	// Close idsA[0] while sibling idsA[1] is actively running.
	if _, err := adapter.CloseSession(ctx, sdk.CloseSessionRequest{SessionId: idsA[0]}); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	if _, ok := adapter.SessionSnapshot(string(idsA[0])); ok {
		t.Fatal("closed session still present in active map")
	}
	if _, ok := adapter.SessionSnapshot(string(idsA[1])); !ok {
		t.Fatal("sibling session unexpectedly removed by CloseSession")
	}
	close(siblingRelease)
	sibResp := <-siblingDone
	if sibResp.StopReason != sdk.StopReasonEndTurn {
		t.Fatalf("sibling session was disrupted by CloseSession: stopReason=%s", sibResp.StopReason)
	}
}

// TC-GAG-ACP-009: Dynamic promptCapabilities (vision vs non-vision), Zone 4 rich content
// isolation (Zones 1-3 KV prefix hash strictly unchanged), isolated WorkspaceDiff preview
// approval/rejection (zero host modification on reject, atomic commit on approve),
// locations, and 100% defer terminal/release guarantee across normal/cancel/panic paths.
func TestACPRichPromptBlocksDiffPreviewLocationsAndTerminalRelease(t *testing.T) {
	ctx := context.Background()
	cwd := t.TempDir()
	backend := newMockBackend()
	client := newMockIDEClient()

	// 1. Dynamic promptCapabilities: vision model vs non-vision model.
	adapter, err := NewAdapter(AdapterConfig{
		Backend:      backend,
		Catalog:      config.NewModelCatalog(),
		DefaultModel: "gpt-5",
	})
	if err != nil {
		t.Fatal(err)
	}
	adapter.BindClientCallbacks(client)

	initVision, err := adapter.Initialize(ctx, sdk.InitializeRequest{
		ProtocolVersion: ProtocolVersionV2Preview,
		ClientCapabilities: sdk.ClientCapabilities{
			Fs:       sdk.FileSystemCapabilities{ReadTextFile: true, WriteTextFile: true},
			Terminal: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !initVision.AgentCapabilities.PromptCapabilities.Image || !initVision.AgentCapabilities.PromptCapabilities.EmbeddedContext {
		t.Fatalf("vision model gpt-5 should advertise image=true, embeddedContext=true: %+v", initVision.AgentCapabilities.PromptCapabilities)
	}

	adapter.SetActiveModel("deepseek-reasoner")
	initNoVision, err := adapter.Initialize(ctx, sdk.InitializeRequest{
		ProtocolVersion: ProtocolVersionV2Preview,
		ClientCapabilities: sdk.ClientCapabilities{
			Fs:       sdk.FileSystemCapabilities{ReadTextFile: true, WriteTextFile: true},
			Terminal: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if initNoVision.AgentCapabilities.PromptCapabilities.Image {
		t.Fatalf("non-vision model deepseek-reasoner must advertise image=false")
	}

	// 2. Rich content blocks -> Zone 4 isolation (Zones 1-3 KV prefix hash unchanged!).
	basePrefix := kv.FourZoneInput{
		Tools: []kv.ToolDefinition{
			{Name: "read_file", Description: "Read file", InputSchema: map[string]any{"type": "object"}},
		},
		BaseSystemPrompt: "You are a helpful coding assistant.",
		History: []kv.HistoryMessage{
			{Role: "user", Blocks: []kv.ContentBlock{{Type: "text", Text: "hi"}}},
			{Role: "assistant", Blocks: []kv.ContentBlock{{Type: "text", Text: "hello"}}},
		},
	}
	layoutPlain, err := kv.BuildFourZoneLayout(basePrefix)
	if err != nil {
		t.Fatal(err)
	}

	pngBytes := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}
	pngB64 := base64.StdEncoding.EncodeToString(pngBytes)
	richBlocks := []sdk.ContentBlock{
		sdk.TextBlock("Fix the warning in this dirty buffer"),
		sdk.ResourceBlock(sdk.EmbeddedResourceResource{
			TextResourceContents: &sdk.TextResourceContents{
				Uri:      "file:///workspace/main.go#L10-L20",
				MimeType: sdk.Ptr("text/x-go"),
				Text:     "func broken() { unused := 1 }",
			},
		}),
		sdk.ResourceLinkBlock("diagnostics", "lsp://diagnostics/main.go"),
		sdk.ImageBlock(pngB64, "image/png"),
	}

	// Vision model consumes image cleanly into Zone 4 without mutating Zones 1-3!
	visionInput, reqErr := ParsePromptContent("s1", richBlocks, adapter.cfg.Catalog, "gpt-5", DegradePolicyNotice)
	if reqErr != nil {
		t.Fatalf("ParsePromptContent vision: %v", reqErr)
	}
	if len(visionInput.Images) != 1 || len(visionInput.Zone4Tail.DynamicNotices) < 3 {
		t.Fatalf("expected 1 image and >=3 Zone 4 notices, got imgs=%d notices=%d", len(visionInput.Images), len(visionInput.Zone4Tail.DynamicNotices))
	}
	layoutRich, err := BuildZone4Layout(basePrefix, visionInput)
	if err != nil {
		t.Fatalf("BuildZone4Layout: %v", err)
	}
	if layoutRich.BasePrefixHash != layoutPlain.BasePrefixHash || layoutRich.Zone3Hash != layoutPlain.Zone3Hash {
		t.Fatalf("Zone 4 rich content mutated Zone 1-3 KV prefix hash! base=%s/%s z3=%s/%s",
			layoutRich.BasePrefixHash, layoutPlain.BasePrefixHash, layoutRich.Zone3Hash, layoutPlain.Zone3Hash)
	}

	// Non-vision model deterministically degrades image (never forwarding raw image upstream).
	degradedInput, reqErr := ParsePromptContent("s1", richBlocks, adapter.cfg.Catalog, "deepseek-reasoner", DegradePolicyNotice)
	if reqErr != nil {
		t.Fatalf("ParsePromptContent degrade notice: %v", reqErr)
	}
	if len(degradedInput.Images) != 0 {
		t.Fatalf("non-vision model must NOT receive raw image parts")
	}
	joinedNotices := strings.Join(degradedInput.Zone4Tail.DynamicNotices, "\n")
	if !strings.Contains(joinedNotices, "<image_degraded>") {
		t.Fatalf("expected deterministic <image_degraded> notice in Zone 4, got %q", joinedNotices)
	}
	// Reject policy returns -32602 guiding switch to a vision model.
	if _, rejErr := ParsePromptContent("s1", richBlocks, adapter.cfg.Catalog, "deepseek-reasoner", DegradePolicyReject); rejErr == nil || rejErr.Code != CodeInvalidParams {
		t.Fatalf("expected -32602 for DegradePolicyReject, got %v", rejErr)
	}

	// 3. Isolated WorkspaceDiff preview + locations + reject (zero host mutation) vs approve (atomic commit).
	targetFile := filepath.Join(cwd, "service.go")
	origText := "package svc\nfunc Value() int { return 1 }\n"
	newText := "package svc\nfunc Value() int { return 2 }\n"
	if err := os.WriteFile(targetFile, []byte(origText), 0o644); err != nil {
		t.Fatal(err)
	}
	hashFile := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}
	origHash := hashFile(targetFile)

	nr, err := adapter.NewSession(ctx, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	if err != nil {
		t.Fatal(err)
	}
	// Use a bridge with local fallback write so we can verify real host file hash directly.
	diffBridge := NewClientBridge(
		string(nr.SessionId),
		cwd,
		sdk.ClientCapabilities{Terminal: true}, // no fs.writeTextFile -> commits to host disk
		client,
		policy.NewApprovalStore(nil),
		nil,
		nil,
	)

	wsDiff := &spi.WorkspaceDiff{
		BaseTreeHash: "tree-base",
		HeadTreeHash: "tree-head-1",
		Modified:     []string{"service.go"},
		Files: []spi.DiffFile{
			{
				Path:     "service.go",
				FileKind: spi.DiffFileModified,
				Hunks: []spi.DiffHunk{
					{HunkID: "h1", OldStart: 2, OldLines: 1, NewStart: 2, NewLines: 1},
				},
			},
		},
	}

	// Case 3a: User rejects isolated diff -> host file hash MUST remain unchanged!
	client.permHandler = func(_ context.Context, req sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error) {
		return sdk.RequestPermissionResponse{
			Outcome: sdk.NewRequestPermissionOutcomeSelected("reject_once"),
		}, nil
	}
	client.clearUpdates()
	rejRes, err := diffBridge.PreviewAndApplyDiff(
		ctx,
		"tc-diff-reject",
		"Isolated refactor preview",
		wsDiff,
		func(string) (string, error) { return origText, nil },
		func(string) (string, error) { return newText, nil },
		nil,
	)
	if err != nil || rejRes.Approved || rejRes.Applied {
		t.Fatalf("expected rejected diff: %+v err=%v", rejRes, err)
	}
	if hashFile(targetFile) != origHash {
		t.Fatal("host file was modified despite diff rejection!")
	}
	// Verify tool_call_update carried canonical diff & locations!
	foundDiff, foundLoc := false, false
	for _, n := range client.snapshotUpdates() {
		if tcu := n.Update.ToolCallUpdate; tcu != nil && tcu.ToolCallId == "tc-diff-reject" {
			if contents, ok := tcu.Content.Value(); ok {
				for _, c := range contents {
					if c.Diff != nil && c.Diff.Path == targetFile && c.Diff.NewText == newText && c.Diff.OldText != nil && *c.Diff.OldText == origText {
						foundDiff = true
					}
				}
			}
			if locs, ok := tcu.Locations.Value(); ok {
				for _, l := range locs {
					if l.Path == targetFile && l.Line != nil && *l.Line == 2 {
						foundLoc = true
					}
				}
			}
		}
	}
	if !foundDiff || !foundLoc {
		t.Fatalf("missing diff (%v) or locations (%v) in tool_call_update", foundDiff, foundLoc)
	}

	// Case 3b: User approves isolated diff -> host file updated atomically!
	wsDiff.HeadTreeHash = "tree-head-2"
	client.permHandler = func(_ context.Context, req sdk.RequestPermissionRequest) (sdk.RequestPermissionResponse, error) {
		return sdk.RequestPermissionResponse{
			Outcome: sdk.NewRequestPermissionOutcomeSelected("allow_once"),
		}, nil
	}
	appRes, err := diffBridge.PreviewAndApplyDiff(
		ctx,
		"tc-diff-approve",
		"Isolated refactor apply",
		wsDiff,
		func(string) (string, error) { return origText, nil },
		func(string) (string, error) { return newText, nil },
		nil,
	)
	if err != nil || !appRes.Approved || !appRes.Applied {
		t.Fatalf("expected approved diff to apply: %+v err=%v", appRes, err)
	}
	gotDisk, _ := os.ReadFile(targetFile)
	if string(gotDisk) != newText {
		t.Fatalf("host file not updated after approval: got %q", string(gotDisk))
	}

	// 4. 100% defer terminal/release guarantee across normal completion, mid-run cancel, AND panic!
	// 4a. Normal completion.
	if _, err := diffBridge.RunTerminal(ctx, TerminalRunRequest{ToolCallID: "tc-t-norm", Command: "true"}); err != nil {
		t.Fatalf("normal terminal run: %v", err)
	}
	// 4b. Mid-run cancel.
	cancelCtx, cancelFn := context.WithCancel(ctx)
	client.termWaitFn = func(wCtx context.Context, _ sdk.TerminalId) (sdk.WaitForTerminalExitResponse, error) {
		cancelFn()
		<-wCtx.Done()
		return sdk.WaitForTerminalExitResponse{}, wCtx.Err()
	}
	_, _ = diffBridge.RunTerminal(cancelCtx, TerminalRunRequest{ToolCallID: "tc-t-cancel", Command: "sleep", Args: []string{"10"}})
	client.termWaitFn = nil
	// 4c. Panic after terminal/create still executes defer terminal/release!
	panicked := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
			}
		}()
		_, _ = diffBridge.RunTerminal(ctx, TerminalRunRequest{
			ToolCallID: "tc-t-panic",
			Command:    "boom",
			TestHookAfterCreate: func(string) {
				panic("simulated panic after terminal/create")
			},
		})
	}()
	if !panicked {
		t.Fatal("expected simulated panic")
	}
	if len(client.releasedTerms) != 3 || diffBridge.TerminalReleaseCount() != 3 || len(diffBridge.ActiveTerminalIDs()) != 0 {
		t.Fatalf("terminal leak detected: released=%d bridgeCount=%d active=%v",
			len(client.releasedTerms), diffBridge.TerminalReleaseCount(), diffBridge.ActiveTerminalIDs())
	}
}

// TC-GAG-ACP-010: WS/HTTP Host & Origin 403 security gate (DNS-Rebinding / CSWSH),
// fail-closed non-loopback bind without auth (ErrAuthRequired), -32000 & -32002 error codes,
// all 5 Slash commands, concurrent session/prompt (steer / follow_up / exclusive),
// stdio EOF immediate cascade cancel, and WS disconnect_grace reconnect replay + pending
// permission re-delivery + grace expiry auto-cancel.
func TestACPWSSecurityGateSlashCommandsSteerErrorCodesAndReconnect(t *testing.T) {
	ctx := context.Background()
	cwd := t.TempDir()

	// 1. Fail-closed non-loopback bind without authenticator -> ErrAuthRequired.
	for _, addr := range []string{"0.0.0.0:8080", "192.0.2.10:8080", "[::]:8080"} {
		if err := ValidateBindSecurity(addr, nil); !errors.Is(err, ErrAuthRequired) {
			t.Fatalf("expected ErrAuthRequired for %s without auth, got %v", addr, err)
		}
		if err := ValidateBindSecurity(addr, NoopAuthenticator{}); !errors.Is(err, ErrAuthRequired) {
			t.Fatalf("expected ErrAuthRequired for %s with NoopAuthenticator, got %v", addr, err)
		}
		if err := ValidateBindSecurity(addr, NewTokenAuthenticator("demo-token-10")); err != nil {
			t.Fatalf("expected valid auth to permit %s, got %v", addr, err)
		}
	}
	if err := ValidateBindSecurity("127.0.0.1:0", nil); err != nil {
		t.Fatalf("loopback bind should be permitted without auth: %v", err)
	}

	// Start fails closed when ListenAddr is non-loopback without auth.
	backend := newMockBackend()
	adapter, err := NewAdapter(AdapterConfig{
		Backend: backend,
		MCPPrompts: []MCPPromptDescriptor{
			{Server: "docs", Prompt: "summarize", Description: "Summarize doc"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	badSrv, err := NewServer(ServerConfig{
		Adapter:    adapter,
		ListenAddr: "0.0.0.0:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badSrv.Start(ctx); !errors.Is(err, ErrAuthRequired) {
		t.Fatalf("Server.Start on 0.0.0.0 without auth must fail-closed with ErrAuthRequired, got %v", err)
	}

	// 2. Host & Origin 403 guard (DNS-Rebinding / CSWSH).
	srv, err := NewServer(ServerConfig{
		Adapter:         adapter,
		ListenAddr:      "127.0.0.1:0",
		AllowedOrigins:  []string{"zed://local"},
		DisconnectGrace: 250 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()

	// Forged Host (DNS-Rebinding) -> 403.
	reqDNS := httptest.NewRequest(http.MethodPost, "http://evil.example/acp", strings.NewReader(`{}`))
	reqDNS.Host = "evil.example"
	recDNS := httptest.NewRecorder()
	handler.ServeHTTP(recDNS, reqDNS)
	if recDNS.Code != http.StatusForbidden {
		t.Fatalf("DNS-Rebinding Host should be 403, got %d", recDNS.Code)
	}

	// Forged Origin (CSWSH) -> 403.
	reqCSWSH := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/acp/ws", nil)
	reqCSWSH.Host = "127.0.0.1:8080"
	reqCSWSH.Header.Set("Origin", "https://attacker.example")
	recCSWSH := httptest.NewRecorder()
	handler.ServeHTTP(recCSWSH, reqCSWSH)
	if recCSWSH.Code != http.StatusForbidden {
		t.Fatalf("CSWSH Origin should be 403, got %d", recCSWSH.Code)
	}

	// Explicitly allowlisted IDE origin passes guard.
	reqAllowed := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/healthz", nil)
	reqAllowed.Host = "127.0.0.1:8080"
	reqAllowed.Header.Set("Origin", "zed://local")
	recAllowed := httptest.NewRecorder()
	handler.ServeHTTP(recAllowed, reqAllowed)
	if recAllowed.Code != http.StatusOK {
		t.Fatalf("allowlisted Origin zed://local should pass, got %d", recAllowed.Code)
	}

	// 3. Standard ACP error codes -32000 (auth_required) & -32002 (resource_not_found).
	if _, reqErr := adapter.DispatchRPC(ctx, sdk.AgentMethodSessionLoad, marshalRawJSON(sdk.LoadSessionRequest{
		SessionId:  "missing-session-id",
		Cwd:        cwd,
		McpServers: []sdk.McpServer{},
	})); reqErr == nil || reqErr.Code != CodeResourceNotFound {
		t.Fatalf("expected -32002 resource_not_found, got %v", reqErr)
	}

	// 4. All 5 Slash commands: /compact, /fork, /model, /effort, /mcp:<srv>:<prompt>.
	client := newMockIDEClient()
	adapter.BindClientCallbacks(client)
	nr, err := adapter.NewSession(ctx, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		"/compact focus on tests",
		"/fork",
		"/model claude-sonnet-4-5",
		"/effort ultra",
		"/mcp:docs:summarize README.md",
	} {
		pr, err := adapter.Prompt(ctx, sdk.PromptRequest{
			SessionId: nr.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock(cmd)},
		})
		if err != nil || pr.StopReason != sdk.StopReasonEndTurn {
			t.Fatalf("slash command %q failed: resp=%+v err=%v", cmd, pr, err)
		}
	}
	snap, _ := adapter.SessionSnapshot(string(nr.SessionId))
	if snap.Model != "claude-sonnet-4-5" || snap.ThoughtLevel != spi.EffortUltra {
		t.Fatalf("slash /model or /effort did not apply: %+v", snap)
	}
	if backend.compactions[string(nr.SessionId)] != 1 || len(backend.mcpPromptCalls) != 1 {
		t.Fatalf("slash /compact or /mcp did not execute: compactions=%d mcpCalls=%v",
			backend.compactions[string(nr.SessionId)], backend.mcpPromptCalls)
	}

	// 5. Concurrent overlapping session/prompt modes: steer, follow_up, exclusive.
	turnStarted := make(chan struct{}, 4)
	turnRelease := make(chan struct{})
	var executedOrder []string
	var orderMu sync.Mutex
	backend.runPromptFn = func(ctx context.Context, session *SessionRecord, input PromptInput, cb RunCallbacks) (PromptOutcome, error) {
		orderMu.Lock()
		executedOrder = append(executedOrder, input.Text)
		orderMu.Unlock()
		if strings.HasPrefix(input.Text, "hold:") {
			turnStarted <- struct{}{}
			select {
			case <-turnRelease:
				return PromptOutcome{StopReason: sdk.StopReasonEndTurn}, nil
			case <-ctx.Done():
				return PromptOutcome{}, ctx.Err()
			}
		}
		return PromptOutcome{StopReason: sdk.StopReasonEndTurn}, nil
	}

	// 5a. Steer mode (default): second prompt routes to backend.Steer without cancelling turn 1.
	t1Done := make(chan error, 1)
	go func() {
		_, e := adapter.Prompt(ctx, sdk.PromptRequest{
			SessionId: nr.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("hold:steer-test")},
		})
		t1Done <- e
	}()
	<-turnStarted
	steerResp, err := adapter.Prompt(ctx, sdk.PromptRequest{
		SessionId: nr.SessionId,
		Prompt:    []sdk.ContentBlock{sdk.TextBlock("please also check edge cases")},
	})
	if err != nil || metaGetString(steerResp.Meta, "routed") != "steer" {
		t.Fatalf("expected steer routing: %+v err=%v", steerResp, err)
	}
	// 5b. Switch to exclusive mode while running -> second prompt gets -32009 without disrupting turn 1.
	excl := ConcurrencyExclusive
	updatedExcl, _ := backend.UpdateSessionConfig(ctx, string(nr.SessionId), SessionConfigPatch{ConcurrencyMode: &excl})
	adapter.sessions[string(nr.SessionId)].setRecord(updatedExcl)
	if _, err := adapter.Prompt(ctx, sdk.PromptRequest{
		SessionId: nr.SessionId,
		Prompt:    []sdk.ContentBlock{sdk.TextBlock("blocked")},
	}); err == nil || ToRequestError(err).Code != CodeSessionBusy {
		t.Fatalf("expected -32009 SessionBusy in exclusive mode, got %v", err)
	}
	close(turnRelease)
	if err := <-t1Done; err != nil {
		t.Fatalf("turn 1 disrupted: %v", err)
	}

	// 5c. Follow-up mode: second prompt queues and executes cleanly right after turn 1 finishes.
	fu := ConcurrencyFollowUp
	updatedFU, _ := backend.UpdateSessionConfig(ctx, string(nr.SessionId), SessionConfigPatch{ConcurrencyMode: &fu})
	adapter.sessions[string(nr.SessionId)].setRecord(updatedFU)
	turnRelease = make(chan struct{})
	orderMu.Lock()
	executedOrder = nil
	orderMu.Unlock()

	fu1Done := make(chan error, 1)
	go func() {
		_, e := adapter.Prompt(ctx, sdk.PromptRequest{
			SessionId: nr.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("hold:first")},
		})
		fu1Done <- e
	}()
	<-turnStarted
	fu2Done := make(chan error, 1)
	go func() {
		_, e := adapter.Prompt(ctx, sdk.PromptRequest{
			SessionId: nr.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("second-followup")},
		})
		fu2Done <- e
	}()
	time.Sleep(25 * time.Millisecond)
	close(turnRelease)
	if err := <-fu1Done; err != nil {
		t.Fatalf("follow_up turn 1 err: %v", err)
	}
	if err := <-fu2Done; err != nil {
		t.Fatalf("follow_up turn 2 err: %v", err)
	}
	orderMu.Lock()
	gotOrder := append([]string(nil), executedOrder...)
	orderMu.Unlock()
	if len(gotOrder) != 2 || gotOrder[0] != "hold:first" || gotOrder[1] != "second-followup" {
		t.Fatalf("expected sequential follow_up execution, got %v", gotOrder)
	}

	// 6. stdio EOF immediately cascades cancel() to active runs & releases terminals!
	eofCancelled := make(chan struct{})
	eofBackend := newMockBackend()
	eofStarted := make(chan struct{})
	eofBackend.runPromptFn = func(ctx context.Context, session *SessionRecord, input PromptInput, cb RunCallbacks) (PromptOutcome, error) {
		close(eofStarted)
		<-ctx.Done()
		close(eofCancelled)
		return PromptOutcome{}, ctx.Err()
	}
	eofAdapter, _ := NewAdapter(AdapterConfig{Backend: eofBackend})
	eofSrv, _ := NewServer(ServerConfig{Adapter: eofAdapter})
	eofH := startStdioHarness(t, eofSrv)
	eofNewRaw := eofH.call(sdk.AgentMethodSessionNew, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	var eofNew sdk.NewSessionResponse
	_ = json.Unmarshal(eofNewRaw.Result, &eofNew)
	go func() {
		// Fire prompt; stdin will close before response arrives.
		idRaw := json.RawMessage("999")
		pBytes, _ := json.Marshal(sdk.PromptRequest{
			SessionId: eofNew.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("wait-for-eof")},
		})
		reqBytes, _ := json.Marshal(wireMessage{JSONRPC: "2.0", ID: &idRaw, Method: sdk.AgentMethodSessionPrompt, Params: pBytes})
		eofH.sendRaw(string(reqBytes))
	}()
	<-eofStarted
	eofH.closeStdin()
	select {
	case <-eofCancelled:
	case <-time.After(1 * time.Second):
		t.Fatal("stdio EOF did not cascade cancel() to active run")
	}

	// 7. WS disconnect_grace (30s default; 400ms in test): reconnect replays missed session/update
	// AND re-sends pending session/request_permission; exceeding grace auto-cancels!
	wsBackend := newMockBackend()
	permSentFirst := make(chan struct{})
	disconnectDone := make(chan struct{})
	turnCompleted := make(chan PromptOutcome, 1)
	var permPromptAttempts atomic.Int32

	wsBackend.runPromptFn = func(ctx context.Context, session *SessionRecord, input PromptInput, cb RunCallbacks) (PromptOutcome, error) {
		if input.Text == "grace-expire" {
			<-ctx.Done()
			return PromptOutcome{}, ctx.Err()
		}
		_ = cb.EmitUpdate(ctx, sdk.UpdateAgentMessageText("chunk-before-disconnect"))

		// Trigger pending permission request in parallel with emitting a missed update during disconnect!
		go func() {
			<-disconnectDone
			_ = cb.EmitUpdate(ctx, sdk.UpdateAgentMessageText("chunk-missed-while-disconnected"))
		}()

		dec, err := cb.Bridge.RequestPermission(ctx, PermissionRequestInput{
			ToolCallID: "tc-ws-perm",
			ToolName:   "write_file",
			Target:     filepath.Join(cwd, "reconnect.go"),
			Reason:     "write after reconnect",
		})
		if err != nil || !dec.Allowed {
			return PromptOutcome{StopReason: sdk.StopReasonCancelled}, err
		}
		_ = cb.EmitUpdate(ctx, sdk.UpdateAgentMessageText("chunk-after-reconnect-approved"))
		out := PromptOutcome{StopReason: sdk.StopReasonEndTurn}
		turnCompleted <- out
		return out, nil
	}

	wsAdapter, _ := NewAdapter(AdapterConfig{Backend: wsBackend})
	wsSrv, _ := NewServer(ServerConfig{
		Adapter:         wsAdapter,
		ListenAddr:      "127.0.0.1:0",
		DisconnectGrace: 350 * time.Millisecond,
	})
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	wsAddr, err := wsSrv.Start(srvCtx)
	if err != nil {
		t.Fatal(err)
	}
	wsURL := "ws://" + wsAddr.String() + "/acp/ws"

	// Client 1 connects, creates session, starts prompt, receives first permission request, then DROPS without replying!
	c1, err := dialWSTestClient(t, wsURL, nil)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	c1.reqHandler = func(msg wireMessage) (any, *sdk.RequestError) {
		if msg.Method == sdk.ClientMethodSessionRequestPermission {
			if permPromptAttempts.Add(1) == 1 {
				close(permSentFirst)
			}
			// Simulate dropped connection before user clicks Allow.
			select {}
		}
		return nil, sdk.NewMethodNotFound(msg.Method)
	}

	newRes, err := c1.call(sdk.AgentMethodSessionNew, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	if err != nil || newRes.Error != nil {
		t.Fatalf("ws session/new: %v %v", err, newRes.Error)
	}
	var wsSess sdk.NewSessionResponse
	_ = json.Unmarshal(newRes.Result, &wsSess)

	// Start prompt asynchronously (c1 will disconnect before it completes).
	go func() {
		_, _ = c1.call(sdk.AgentMethodSessionPrompt, sdk.PromptRequest{
			SessionId: wsSess.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("reconnect-flow")},
		})
	}()

	select {
	case <-permSentFirst:
	case <-time.After(2 * time.Second):
		t.Fatal("c1 never received initial permission request")
	}

	// Abruptly disconnect c1!
	c1.close()
	time.Sleep(30 * time.Millisecond)
	close(disconnectDone)
	time.Sleep(30 * time.Millisecond)

	// Client 2 reconnects within disconnect_grace carrying sessionId!
	c2, err := dialWSTestClient(t, wsURL+"?sessionId="+string(wsSess.SessionId), nil)
	if err != nil {
		t.Fatalf("dial c2 reconnect: %v", err)
	}
	defer c2.close()

	// Expect re-delivered pending session/request_permission on c2 and approve it!
	select {
	case permMsg := <-c2.permCh:
		if err := c2.reply(permMsg.ID, sdk.RequestPermissionResponse{
			Outcome: sdk.NewRequestPermissionOutcomeSelected("allow_once"),
		}); err != nil {
			t.Fatalf("c2 reply permission: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("c2 did not receive re-sent pending session/request_permission after reconnect")
	}

	select {
	case out := <-turnCompleted:
		if out.StopReason != sdk.StopReasonEndTurn {
			t.Fatalf("expected end_turn after reconnect approval, got %s", out.StopReason)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("turn did not complete after reconnect approval")
	}

	// Verify c2 received BOTH the missed chunk buffered during disconnect AND the post-approval chunk!
	sawMissed, sawAfter := false, false
	deadline := time.After(1 * time.Second)
	for !(sawMissed && sawAfter) {
		select {
		case n := <-c2.notifCh:
			raw := string(n.Params)
			if strings.Contains(raw, "chunk-missed-while-disconnected") {
				sawMissed = true
			}
			if strings.Contains(raw, "chunk-after-reconnect-approved") {
				sawAfter = true
			}
		case <-deadline:
			t.Fatalf("missing replayed/post-reconnect updates: sawMissed=%v sawAfter=%v", sawMissed, sawAfter)
		}
	}

	// 8. Verify disconnect exceeding disconnect_grace automatically cancels the in-flight run!
	graceExpiredCancel := make(chan struct{})
	wsBackend.runPromptFn = func(ctx context.Context, session *SessionRecord, input PromptInput, cb RunCallbacks) (PromptOutcome, error) {
		<-ctx.Done()
		close(graceExpiredCancel)
		return PromptOutcome{}, ctx.Err()
	}
	c3, err := dialWSTestClient(t, wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	nr3, err := c3.call(sdk.AgentMethodSessionNew, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	if err != nil {
		t.Fatal(err)
	}
	var s3 sdk.NewSessionResponse
	_ = json.Unmarshal(nr3.Result, &s3)
	go func() {
		_, _ = c3.call(sdk.AgentMethodSessionPrompt, sdk.PromptRequest{
			SessionId: s3.SessionId,
			Prompt:    []sdk.ContentBlock{sdk.TextBlock("grace-expire")},
		})
	}()
	time.Sleep(40 * time.Millisecond)
	c3.close()
	select {
	case <-graceExpiredCancel:
	case <-time.After(2 * time.Second):
		t.Fatal("exceeding disconnect_grace did not auto-cancel active run")
	}
}

// TestACPExtraCoverage exercises additional branches: auth HTTP 401/200, Logout, DeleteSession,
// ExtensionMethodHandler, ConvertACPServerConfigs (SSE/ACP), audio/blob blocks, EventMapper
// notices/artifacts/snapshots/subagents, and error normalizers.
func TestACPExtraCoverage(t *testing.T) {
	ctx := context.Background()
	cwd := t.TempDir()

	// ConvertACPServerConfigs covers stdio, http, sse, acp.
	cfgs := ConvertACPServerConfigs([]sdk.McpServer{
		{Stdio: &sdk.McpServerStdio{Name: "s1", Command: "echo", Args: []string{"hi"}, Env: []sdk.EnvVariable{{Name: "K", Value: "V"}}}},
		{Http: &sdk.McpServerHttpInline{Name: "s2", Type: "http", Url: "http://127.0.0.1:8081", Headers: []sdk.HttpHeader{{Name: "H", Value: "1"}}}},
		{Sse: &sdk.McpServerSseInline{Name: "s3", Type: "sse", Url: "http://127.0.0.1:8082", Headers: []sdk.HttpHeader{{Name: "H", Value: "2"}}}},
		{Acp: &sdk.McpServerAcpInline{Name: "s4", Type: "acp", ServerId: "acp-srv-1"}},
	})
	if len(cfgs) != 4 || cfgs[2].Transport != "sse" || cfgs[3].Transport != "acp" {
		t.Fatalf("unexpected converted MCP configs: %+v", cfgs)
	}

	// TokenAuthenticator HTTP 401/200 + Logout + Authenticate bad cases.
	auth := NewTokenAuthenticator("demo-token-extra")
	reqBad := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/acp", nil)
	if err := auth.VerifyHTTP(reqBad); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}
	reqGood := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/acp", nil)
	reqGood.Header.Set("Authorization", "Bearer demo-token-extra")
	if err := auth.VerifyHTTP(reqGood); err != nil {
		t.Fatalf("expected valid bearer token, got %v", err)
	}
	if err := auth.Logout(ctx); err != nil || auth.IsAuthenticated(ctx) {
		t.Fatalf("Logout did not clear auth state")
	}
	if _, err := auth.Authenticate(ctx, sdk.AuthenticateRequest{MethodId: "wrong"}); err == nil {
		t.Fatal("expected error for unknown auth method")
	}
	if _, err := auth.Authenticate(ctx, sdk.AuthenticateRequest{MethodId: "bearer_token"}); err == nil {
		t.Fatal("expected error for missing token in _meta")
	}

	// ToRequestError coverage.
	for _, tc := range []struct {
		err  error
		code int
	}{
		{ErrUnauthorized, CodeAuthRequired},
		{ErrSessionNotFound, CodeResourceNotFound},
		{ErrSessionBusy, CodeSessionBusy},
		{ErrInvalidOption, CodeInvalidParams},
		{context.Canceled, CodeRequestCancelled},
		{errors.New("boom"), CodeInternalError},
	} {
		re := ToRequestError(tc.err)
		if re == nil || re.Code != tc.code {
			t.Fatalf("ToRequestError(%v) = %+v, want code %d", tc.err, re, tc.code)
		}
	}

	// Rich content: audio degradation/pass-through, blob resource, invalid base64.
	cat := config.NewModelCatalog()
	_ = cat.MergeOverlay("audio-model", config.ModelOverlay{InputModalities: []string{"text", "audio"}})
	b64 := base64.StdEncoding.EncodeToString([]byte("abc"))
	inAud, reqErr := ParsePromptContent("s", []sdk.ContentBlock{
		sdk.AudioBlock(b64, "audio/wav"),
		sdk.ResourceBlock(sdk.EmbeddedResourceResource{
			BlobResourceContents: &sdk.BlobResourceContents{Uri: "file:///a.bin", Blob: b64, MimeType: sdk.Ptr("application/octet-stream")},
		}),
	}, cat, "audio-model", DegradePolicyNotice)
	if reqErr != nil || len(inAud.Audio) != 1 {
		t.Fatalf("audio-capable model parse failed: %+v err=%v", inAud, reqErr)
	}
	inAudDeg, reqErr := ParsePromptContent("s", []sdk.ContentBlock{sdk.AudioBlock(b64, "audio/wav")}, cat, "gpt-5", DegradePolicyNotice)
	if reqErr != nil || len(inAudDeg.Audio) != 0 {
		t.Fatalf("audio degradation failed: %+v err=%v", inAudDeg, reqErr)
	}
	if _, reqErr := ParsePromptContent("s", []sdk.ContentBlock{sdk.ImageBlock("%%%not-b64%%%", "image/png")}, cat, "gpt-5", DegradePolicyNotice); reqErr == nil || reqErr.Code != CodeInvalidParams {
		t.Fatalf("expected -32602 for invalid base64 image, got %v", reqErr)
	}

	// EventMapper: notices, artifacts, snapshots, subagents, ClassifyToolKind variants.
	mapper := NewEventMapper(
		sdk.ClientCapabilities{Session: &sdk.ClientSessionCapabilities{Notices: &sdk.NoticeCapabilities{}}},
		func() []sdk.AvailableCommand { return DefaultAvailableCommands(nil, []string{"debug"}) },
		nil,
	)
	for i, ev := range []struct {
		typ events.EventType
		pay any
	}{
		{events.EventArtifactUpsert, events.ArtifactUpsertPayload{ID: "a1", Title: "Report", URL: "https://example.com/r.txt"}},
		{events.EventSnapshot, events.SnapshotPayload{Reason: events.SnapshotReasonInitial, SessionID: "s", Title: "Snap", HeadEntryID: "h1", Tasks: []events.TaskItem{{ID: "1", Title: "T", Status: "pending"}}, Usage: &events.UsageUpdatePayload{Used: 10, Limit: 100, CostKnown: true, CostUSD: 0.01}}},
		{events.EventCompactionNotice, events.CompactionNoticePayload{Phase: events.CompactionPhaseDone, TokensBefore: 100, TokensAfter: 20, TokensSaved: 80}},
		{events.EventNotice, events.NoticePayload{Level: "info", Code: "N1", Message: "heads up"}},
		{events.EventSubagentUpdate, events.SubagentUpdatePayload{SubagentID: "sub1", Name: "researcher", Isolation: "lightweight", Status: "running"}},
		{events.EventSubagentUpdate, events.SubagentUpdatePayload{SubagentID: "sub1", Name: "researcher", Isolation: "lightweight", Status: "completed", Summary: "found 3 files"}},
	} {
		f, err := events.EncodeFrame(uint64(i+1), ev.typ, "r1", "t1", ev.pay)
		if err != nil {
			t.Fatalf("EncodeFrame %s: %v", ev.typ, err)
		}
		ups, err := mapper.MapFrame(f)
		if err != nil || len(ups) == 0 {
			t.Fatalf("MapFrame %s: ups=%d err=%v", ev.typ, len(ups), err)
		}
	}
	for _, pair := range [][2]string{
		{"grep_search", string(sdk.ToolKindSearch)},
		{"delete_file", string(sdk.ToolKindDelete)},
		{"move_file", string(sdk.ToolKindMove)},
		{"think_step", string(sdk.ToolKindThink)},
		{"web_fetch", string(sdk.ToolKindFetch)},
		{"switch_mode", string(sdk.ToolKindSwitchMode)},
		{"custom_tool", string(sdk.ToolKindOther)},
	} {
		if got := string(ClassifyToolKind(pair[0])); got != pair[1] {
			t.Fatalf("ClassifyToolKind(%q) = %q, want %q", pair[0], got, pair[1])
		}
	}

	// Extension method, Logout, DeleteSession, InitialSessionConfigOption duplicate check.
	backend := newMockBackend()
	adapter, err := NewAdapter(AdapterConfig{Backend: backend})
	if err != nil {
		t.Fatal(err)
	}
	if _, reqErr := adapter.DispatchRPC(ctx, "_custom/ping", json.RawMessage(`{}`)); reqErr == nil || reqErr.Code != CodeMethodNotFound {
		t.Fatalf("expected -32601 for unregistered extension, got %v", reqErr)
	}
	adapter.SetExtensionHandler(extFunc(func(_ context.Context, method string, _ json.RawMessage) (any, error) {
		return map[string]any{"pong": method}, nil
	}))
	if res, reqErr := adapter.DispatchRPC(ctx, "_custom/ping", json.RawMessage(`{}`)); reqErr != nil || res == nil {
		t.Fatalf("registered extension failed: %+v %v", res, reqErr)
	}

	// Duplicate InitialSessionConfigOption -> -32602.
	if _, err := adapter.NewSession(ctx, sdk.NewSessionRequest{
		Cwd:        cwd,
		McpServers: []sdk.McpServer{},
		ConfigOptions: []sdk.InitialSessionConfigOption{
			{ValueId: &sdk.InitialSessionConfigOptionValueId{ConfigId: ConfigIDSpeed, Value: "fast"}},
			{ValueId: &sdk.InitialSessionConfigOptionValueId{ConfigId: ConfigIDSpeed, Value: "standard"}},
		},
	}); err == nil || ToRequestError(err).Code != CodeInvalidParams {
		t.Fatalf("expected -32602 for duplicate initial config option, got %v", err)
	}

	nr, err := adapter.NewSession(ctx, sdk.NewSessionRequest{Cwd: cwd, McpServers: []sdk.McpServer{}})
	if err != nil {
		t.Fatal(err)
	}
	if snap, ok := adapter.SessionSnapshot(string(nr.SessionId)); !ok || !strings.Contains(FormatSessionSummary(snap), string(nr.SessionId)) {
		t.Fatalf("FormatSessionSummary mismatch")
	}
	if _, err := adapter.DeleteSession(ctx, sdk.DeleteSessionRequest{SessionId: nr.SessionId}); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if _, err := adapter.Logout(ctx, sdk.LogoutRequest{}); err != nil {
		t.Fatalf("Logout: %v", err)
	}
}

type extFunc func(ctx context.Context, method string, params json.RawMessage) (any, error)

func (f extFunc) HandleExtensionMethod(ctx context.Context, method string, params json.RawMessage) (any, error) {
	return f(ctx, method, params)
}
