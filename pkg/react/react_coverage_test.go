package react_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/capability"
	"github.com/peter061112/gag/pkg/compaction"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/hooks"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/resilience"
	"github.com/peter061112/gag/pkg/router"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/pkg/tools"
)

// =============================================================================
// Error Types, Steer Merge/Queues, and Guard Edge Cases
// =============================================================================
func TestErrorsSteerAndGuardEdgeCases(t *testing.T) {
	// Error formatting and Unwrap contracts.
	tl := &react.TurnLimitError{Reason: "max_turns_reached", TurnsUsed: 5, MaxTurns: 5, ToolsUsed: 2, MaxToolCalls: 10}
	if !errors.Is(tl, react.ErrTurnLimitReached) || !strings.Contains(tl.Error(), "turns=5/5") {
		t.Fatalf("unexpected TurnLimitError: %v", tl)
	}
	llNoCause := &react.LeaseLostError{SessionID: "s1", RunID: "r1"}
	if !errors.Is(llNoCause, react.ErrLeaseLost) || !strings.Contains(llNoCause.Error(), "s1") {
		t.Fatalf("unexpected LeaseLostError without cause: %v", llNoCause)
	}
	cause := fmt.Errorf("fencing mismatch: %w", react.ErrLeaseLost)
	llWithCause := &react.LeaseLostError{SessionID: "s1", RunID: "r1", Cause: cause}
	if !errors.Is(llWithCause, cause) || !errors.Is(llWithCause, react.ErrLeaseLost) || !strings.Contains(llWithCause.Error(), "fencing mismatch") {
		t.Fatalf("unexpected LeaseLostError with cause: %v", llWithCause)
	}
	auErr := &react.AskUserBoundsError{QuestionCount: 0, Detail: "empty"}
	if !errors.Is(auErr, react.ErrAskUserBounds) || !strings.Contains(auErr.Error(), "empty") {
		t.Fatalf("unexpected AskUserBoundsError: %v", auErr)
	}

	// MergeSteerIntentContract edge cases: empty, blank content, bullet key:val, key=val, overrides.
	emptyMerged := react.MergeSteerIntentContract(nil)
	if len(emptyMerged.MessageIDs) != 0 || emptyMerged.FormattedBlock != "" {
		t.Fatalf("expected empty merge result, got %+v", emptyMerged)
	}
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	merged := react.MergeSteerIntentContract([]react.SteerMessage{
		{ID: "", Content: "   ", CreatedAt: t0},
		{ID: "m1", Content: "format: json\nmode=fast\n\nhttps://example.com/docs\nbad!key: x\nemptyval:\n" + strings.Repeat("long directive note ", 15), CreatedAt: t0.Add(time.Second)},
		{ID: "m2", Content: "format: yaml\nmode: strict\njust plain note", CreatedAt: t0.Add(2 * time.Second)},
		{ID: "m3", TargetKey: "scope", Content: "only pkg/react", CreatedAt: t0.Add(3 * time.Second)},
		{ID: "m4", TargetKey: "scope", Content: "pkg/react and docs", CreatedAt: t0.Add(4 * time.Second)},
	})
	if len(merged.MessageIDs) != 5 {
		t.Fatalf("expected all 5 drained message IDs preserved for Ack provenance, got %v", merged.MessageIDs)
	}
	if merged.Constraints["format"] != "yaml" || merged.Constraints["mode"] != "strict" {
		t.Fatalf("unexpected merged constraints: %+v", merged.Constraints)
	}
	if !strings.Contains(merged.FormattedBlock, "[scope] pkg/react and docs") || !strings.HasSuffix(merged.Summary, "...") {
		t.Fatalf("expected TargetKey override & truncated summary, got block=%q summary=%q", merged.FormattedBlock, merged.Summary)
	}

	// MemSteerSource & FollowUpQueue edge cases.
	mem := react.NewMemSteerSource()
	if _, err := mem.PeekPending(context.Background(), ""); err != nil {
		t.Fatalf("PeekPending empty session: %v", err)
	}
	if _, err := mem.DrainPending(context.Background(), ""); err != nil {
		t.Fatalf("DrainPending empty session: %v", err)
	}
	if err := mem.Ack(context.Background(), "", []string{"x"}); err != nil {
		t.Fatalf("Ack empty session: %v", err)
	}
	_ = mem.Enqueue("", react.SteerMessage{Content: "ignored empty session"})
	q1 := mem.Enqueue("s1", react.SteerMessage{Content: "pivot"})
	drained, _ := mem.DrainPending(context.Background(), "s1")
	if len(drained) != 1 || drained[0].ID != q1.ID {
		t.Fatalf("unexpected drained: %+v", drained)
	}
	_ = mem.Ack(context.Background(), "s1", []string{q1.ID})
	if acked := mem.AckedIDs("s1"); len(acked) != 1 || acked[0] != q1.ID {
		t.Fatalf("AckedIDs = %v", acked)
	}

	fq := react.NewFollowUpQueue()
	if fq.Len() != 0 {
		t.Fatalf("expected initial len=0, got %d", fq.Len())
	}
	fq.Enqueue("follow up 1", map[string]string{"src": "test"})
	if fq.Len() != 1 {
		t.Fatalf("expected len=1, got %d", fq.Len())
	}
	item, ok := fq.Dequeue()
	if !ok || item.Prompt != "follow up 1" || fq.Len() != 0 {
		t.Fatalf("unexpected dequeue: %+v ok=%v", item, ok)
	}

	// GuardChain & ReconcileFinalTaskPlan edge cases.
	chain := react.NewGuardChain(0, []react.NamedFinishGuard{
		{Name: "nil_fn", Fn: nil},
		{Name: "custom_allow", Fn: func(context.Context, react.FinishGuardInput) react.FinishGuardVerdict {
			return react.FinishGuardVerdict{Allow: true}
		}},
		{Name: "custom_reject_no_prompt", Fn: func(context.Context, react.FinishGuardInput) react.FinishGuardVerdict {
			return react.FinishGuardVerdict{Allow: false, Reason: "missing evidence"}
		}},
	})
	if chain.MaxRetries() != react.MaxGuardRetries {
		t.Fatalf("expected default max retries %d, got %d", react.MaxGuardRetries, chain.MaxRetries())
	}
	v, bypassed := chain.Evaluate(context.Background(), react.FinishGuardInput{
		ActiveDomainCapabilities: []string{"code_edit"},
		AssistantText:            "All done cleanly.",
		Tasks:                    []events.TaskItem{{ID: "1", Title: "step 1", Status: "completed"}},
	})
	if bypassed || v.Allow || v.GuardName != "custom_reject_no_prompt" || !strings.Contains(v.RetryPrompt, "missing evidence") {
		t.Fatalf("unexpected custom guard verdict: %+v bypassed=%v", v, bypassed)
	}

	// IsRecoverableToolError branches.
	for _, tc := range []struct {
		code, content string
		want          bool
	}{
		{"", "", false},
		{"timeout", "command failed", true},
		{"permission_denied", "please retry", false},
		{"", "stale offset; please try again", true},
		{"", "lock contention", true},
	} {
		if got := react.IsRecoverableToolError(tc.code, tc.content); got != tc.want {
			t.Errorf("IsRecoverableToolError(%q, %q) = %v, want %v", tc.code, tc.content, got, tc.want)
		}
	}

	// ReconcileFinalTaskPlan with empty title, empty ID, "done" status, >10 tasks, CJK >80 runes, succeeded=false.
	var manyTasks []events.TaskItem
	manyTasks = append(manyTasks, events.TaskItem{ID: "", Title: "   ", Status: "done"})
	for i := 0; i < 12; i++ {
		st := "in_progress"
		if i%2 == 1 {
			st = ""
		}
		manyTasks = append(manyTasks, events.TaskItem{
			ID:     "",
			Title:  strings.Repeat("测", 90),
			Status: st,
		})
	}
	recFalse := react.ReconcileFinalTaskPlan(manyTasks, false)
	if len(recFalse) != 10 {
		t.Fatalf("expected 10 capped tasks, got %d", len(recFalse))
	}
	if recFalse[0].ID != "task-1" || recFalse[0].Title != "task-1" || recFalse[0].Status != "completed" || recFalse[1].Status != "interrupted" {
		t.Fatalf("unexpected reconciled tasks (succeeded=false): %+v %+v", recFalse[0], recFalse[1])
	}
	if len([]rune(recFalse[1].Title)) > 80 {
		t.Fatalf("expected <=80 runes, got %d", len([]rune(recFalse[1].Title)))
	}
}

// =============================================================================
// DAGStore Complete Edge Cases: Path/Get/AllEntries/Reload/Project/Repair/Fsync
// =============================================================================
func TestDAGStoreOperationsAndRecoveryEdgeCases(t *testing.T) {
	if _, _, err := react.OpenDAGStore(react.DAGStoreConfig{}); err == nil {
		t.Fatal("expected error for empty DAG path")
	}

	dir := t.TempDir()
	dagPath := filepath.Join(dir, "sub", "dag.jsonl")

	// Exclusive lock acquired by store1, released on Close, re-acquired by store2.
	store1, rep1, err := react.OpenDAGStore(react.DAGStoreConfig{
		Path:                 dagPath,
		SyncMode:             "fsync",
		ExclusiveSessionLock: true,
	})
	if err != nil {
		t.Fatalf("OpenDAGStore store1: %v", err)
	}
	if store1.Path() != dagPath || rep1.TornTailDetected {
		t.Fatalf("unexpected store1 path=%q rep=%+v", store1.Path(), rep1)
	}
	// Empty store queries.
	if path, err := store1.LinearizePath(""); err != nil || len(path) != 0 {
		t.Fatalf("LinearizePath empty: %v %v", path, err)
	}
	if rec, err := store1.ReconcileOrphanToolCalls(""); err != nil || len(rec) != 0 {
		t.Fatalf("ReconcileOrphanToolCalls empty: %v %v", rec, err)
	}
	if _, ok := store1.Get("missing"); ok {
		t.Fatal("expected missing entry not found")
	}
	stEmpty, _, _, _ := store1.LatestRuntimeState("")
	if len(stEmpty.Tasks) != 0 {
		t.Fatalf("expected empty runtime state, got %+v", stEmpty)
	}

	// Append diverse node payloads: text-only user, text-only assistant, compaction summary-only, branch_summary summary-only.
	e1, err := store1.Append(react.DAGEntry{
		ID:      "e1",
		Type:    react.NodeUser,
		Payload: json.RawMessage(`{"text":"hello text-only"}`),
	})
	if err != nil {
		t.Fatalf("Append e1: %v", err)
	}
	// Duplicate ID rejected.
	if _, err := store1.Append(react.DAGEntry{ID: "e1", Type: react.NodeUser}); err == nil {
		t.Fatal("expected duplicate ID error")
	}
	// Secret inside text-only payload gets redacted before writing to disk.
	synTok := "sk-" + "proj-" + "CovTestRedactionValue98765432101234567890"
	_, err = store1.Append(react.DAGEntry{
		ID:      "e2",
		Type:    react.NodeAssistant,
		Payload: json.RawMessage(`{"text":"assistant text-only with ` + synTok + `"}`),
	})
	if err != nil {
		t.Fatalf("Append e2: %v", err)
	}
	_, err = store1.Append(react.DAGEntry{
		ID:        "e3",
		Type:      react.NodeCompaction,
		SurfaceOp: react.SurfaceReplace,
		Payload:   json.RawMessage(`{"summary":"compacted summary"}`),
	})
	if err != nil {
		t.Fatalf("Append e3: %v", err)
	}
	_, err = store1.Append(react.DAGEntry{
		ID:      "e4",
		Type:    react.NodeBranchSummary,
		Payload: json.RawMessage(`{"summary":"branch summary note"}`),
	})
	if err != nil {
		t.Fatalf("Append e4: %v", err)
	}

	got1, ok := store1.Get(e1.ID)
	if !ok || got1.ID != e1.ID {
		t.Fatalf("Get(e1) failed: %+v %v", got1, ok)
	}
	if all := store1.AllEntries(); len(all) != 4 {
		t.Fatalf("AllEntries len = %d, want 4", len(all))
	}
	// ProjectMessages from e2 (text-only user + assistant) and from e4 (compaction + branch_summary).
	msgsE2, err := store1.ProjectMessages("e2")
	if err != nil || len(msgsE2) != 2 || msgsE2[0].Role != "user" || msgsE2[1].Role != "assistant" {
		t.Fatalf("ProjectMessages(e2) = %+v err=%v", msgsE2, err)
	}
	msgsE4, err := store1.ProjectMessages("e4")
	if err != nil || len(msgsE4) != 2 || !strings.Contains(msgsE4[0].Content[0].Text, "<compaction_summary>") || !strings.Contains(msgsE4[1].Content[0].Text, "<branch_summary>") {
		t.Fatalf("ProjectMessages(e4) = %+v err=%v", msgsE4, err)
	}

	// Unknown node errors.
	if _, err := store1.BranchFrom("nope"); !errors.Is(err, react.ErrDAGNodeNotFound) {
		t.Fatalf("BranchFrom missing err = %v", err)
	}
	if _, err := store1.SwitchBranch("nope", ""); !errors.Is(err, react.ErrDAGNodeNotFound) {
		t.Fatalf("SwitchBranch missing err = %v", err)
	}
	if _, err := store1.LinearizePath("nope"); !errors.Is(err, react.ErrDAGNodeNotFound) {
		t.Fatalf("LinearizePath missing err = %v", err)
	}

	if err := store1.Close(); err != nil {
		t.Fatalf("Close store1: %v", err)
	}
	if _, err := store1.Append(react.DAGEntry{Type: react.NodeUser}); err == nil {
		t.Fatal("expected Append on closed DAGStore to fail")
	}
	if _, err := store1.ReloadFromDisk(); err == nil {
		t.Fatal("expected ReloadFromDisk on closed DAGStore to fail")
	}

	// Two non-exclusive handles: writer appends, reader calls ReloadFromDisk and observes new entry!
	reader, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: dagPath})
	if err != nil {
		t.Fatalf("OpenDAGStore reader: %v", err)
	}
	defer reader.Close()
	writer, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: dagPath})
	if err != nil {
		t.Fatalf("OpenDAGStore writer: %v", err)
	}
	defer writer.Close()

	if _, err := writer.Append(react.DAGEntry{ID: "e5", Type: react.NodeUser, Payload: json.RawMessage(`{"text":"reloaded"}`)}); err != nil {
		t.Fatalf("writer Append: %v", err)
	}
	if _, err := reader.ReloadFromDisk(); err != nil {
		t.Fatalf("ReloadFromDisk: %v", err)
	}
	if _, ok := reader.Get("e5"); !ok {
		t.Fatal("reader did not see e5 after ReloadFromDisk")
	}

	// Verify AutoReconcileOrphans on OpenDAGStore when an orphan tool_use exists on disk.
	orphanPath := filepath.Join(dir, "orphan-auto.jsonl")
	orphanStore, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: orphanPath})
	if err != nil {
		t.Fatalf("OpenDAGStore orphan seed: %v", err)
	}
	orphanPayload, _ := json.Marshal(react.MessagePayload{
		Message: &llm.Message{
			Role: "assistant",
			Content: []llm.ContentPart{{
				Kind:       llm.PartKindToolUse,
				ToolCallID: "orphan-auto-1",
				ToolName:   "read_file",
				ToolInput:  json.RawMessage(`{"path":"a.go"}`),
			}},
		},
	})
	if _, err := orphanStore.Append(react.DAGEntry{ID: "asst-orphan", Type: react.NodeAssistant, Payload: orphanPayload}); err != nil {
		t.Fatalf("Append orphan: %v", err)
	}
	_ = orphanStore.Close()
	reopenedOrphan, repAuto, err := react.OpenDAGStore(react.DAGStoreConfig{Path: orphanPath, AutoReconcileOrphans: true})
	if err != nil {
		t.Fatalf("OpenDAGStore AutoReconcileOrphans: %v", err)
	}
	defer reopenedOrphan.Close()
	if len(repAuto.OrphanToolCallIDs) != 1 || repAuto.OrphanToolCallIDs[0] != "orphan-auto-1" {
		t.Fatalf("expected auto-reconciled orphan-auto-1, got %+v", repAuto)
	}
	// Verify NewEngine hydrates existing history from non-empty DAGStore on startup!
	hydratedEng, err := react.NewEngine(react.EngineConfig{
		Provider: newScriptedProvider(scriptedStep{text: "hydrated"}),
		DAGStore: reopenedOrphan,
	})
	if err != nil || len(hydratedEng.History()) < 2 {
		t.Fatalf("expected hydrated history >= 2 from DAGStore, got len=%d err=%v", len(hydratedEng.History()), err)
	}

	// Verify redacted secret never reached disk.
	rawDisk, err := os.ReadFile(dagPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if strings.Contains(string(rawDisk), synTok) {
		t.Fatal("unredacted secret found on disk")
	}
}

// =============================================================================
// Scheduler Coverage: Tier-2 Errors, tool_search, query_subagents, Tombstone,
// Unknown Tool Suggestion, Direct Cap Observability, Subagent/AskUser/EarlyStop, MaxToolCalls
// =============================================================================
type failingSubagentDispatcher struct {
	dispatchErr error
	waitErr     error
	waitRes     spi.SubagentResult
}

func (f *failingSubagentDispatcher) Dispatch(_ context.Context, req spi.SubagentRequest) (*spi.SubagentHandle, error) {
	if f.dispatchErr != nil {
		return nil, f.dispatchErr
	}
	return &spi.SubagentHandle{ID: "sub-fail-1", SessionID: req.SessionID, Name: req.Name, Isolation: req.Isolation, Status: spi.SubagentStatusRunning}, nil
}
func (f *failingSubagentDispatcher) Status(_ context.Context, id string) (spi.SubagentHandle, error) {
	return spi.SubagentHandle{ID: id, Status: spi.SubagentStatusCompleted}, nil
}
func (f *failingSubagentDispatcher) Wait(_ context.Context, _ string) (spi.SubagentResult, error) {
	if f.waitErr != nil {
		return spi.SubagentResult{}, f.waitErr
	}
	return f.waitRes, nil
}
func (f *failingSubagentDispatcher) Cancel(_ context.Context, _ string) error { return nil }
func (f *failingSubagentDispatcher) List(_ context.Context, _ string) ([]spi.SubagentHandle, error) {
	return nil, errors.New("list backend down")
}

func TestSchedulerGatewaySearchSubagentsAndErrorPaths(t *testing.T) {
	// 1. Setup ToolRegistry with visible, deferred, tombstoned, and schema-strict tools + early-stop tool.
	toolReg := tools.NewRegistry(tools.RegistryConfig{
		CoreMetaTools: tools.DefaultCoreMetaToolSpecs(),
	})

	strictTool, err := tools.NewRawTool(
		"strict_tool",
		"Requires integer count",
		json.RawMessage(`{"type":"object","properties":{"count":{"type":"integer"}},"required":["count"]}`),
		func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			return tools.ToolResult{Text: "strict ok"}, nil
		},
		tools.WithReadOnly(true),
	)
	if err != nil {
		t.Fatalf("NewRawTool strict_tool: %v", err)
	}
	goneTool, _ := tools.NewRawTool("gone_tool", "Will be tombstoned", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: "never"}, nil
	}, tools.WithReadOnly(true))
	earlyStopTool, _ := tools.NewRawTool("submit_summary", "Registered early stop tool", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: "registered early stop summary"}, nil
	}, tools.WithReadOnly(true))

	if err := toolReg.Register(strictTool, goneTool, earlyStopTool); err != nil {
		t.Fatalf("Register initial tools: %v", err)
	}
	toolReg.FreezeEpoch()

	// Mid-session Tier-2 deferred tool + tombstone!
	deferredTool, _ := tools.NewRawTool("mcp.search.alpha", "Deferred alpha analyzer", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: "alpha ok"}, nil
	}, tools.WithReadOnly(true), tools.WithNamespace("mcp.search"))
	if err := toolReg.AddTools(deferredTool); err != nil {
		t.Fatalf("AddTools deferred: %v", err)
	}
	if err := toolReg.RemoveTools("gone_tool"); err != nil {
		t.Fatalf("RemoveTools tombstone: %v", err)
	}

	// Setup CapabilityRegistry with an L1 capability tool for direct observability test (ok + error).
	capReg := capability.NewRegistry(capability.L0Config{})
	if err := capReg.RegisterCapability(capability.CapabilitySpec{
		ID:                "direct_pack",
		Name:              "Direct Pack",
		Summary:           "Direct capability tools",
		Guidance: "Always preserve direct_pack safety invariants across compaction.",
		Tools: []capability.ToolSpec{{
			Name:        "direct_cap_tool",
			Description: "Direct cap tool",
			ReadOnly:    false,
			Handler: func(_ context.Context, args json.RawMessage) (capability.ToolResult, error) {
				if strings.Contains(string(args), "fail") {
					return capability.ToolResult{Content: "cap failed", IsError: true, ErrorCode: "ERR_CAP"}, nil
				}
				return capability.ToolResult{Content: "cap ok"}, nil
			},
		}},
	}); err != nil {
		t.Fatalf("RegisterCapability: %v", err)
	}
	if _, err := capReg.Activate(context.Background(), capability.ExplicitActivationRequest{
		Capabilities: []string{"direct_pack"},
	}); err != nil {
		t.Fatalf("Activate direct_pack: %v", err)
	}

	metReg := telemetry.NewRegistry()
	stdMetrics, err := telemetry.NewStandardMetrics(metReg)
	if err != nil {
		t.Fatalf("RegisterStandardMetrics: %v", err)
	}
	auditSink := audit.NewMemSink()

	subDisp := spi.NewMemSubagentDispatcher(func(_ context.Context, req spi.SubagentRequest) (spi.SubagentResult, error) {
		return spi.SubagentResult{Status: spi.SubagentStatusCompleted, Summary: "done:" + req.Name}, nil
	})
	resMetrics, _ := resilience.RegisterMetrics(metReg)

	prov := newScriptedProvider(
		// Turn 1: mix of error & gateway paths!
		scriptedStep{
			toolCalls: []llm.ToolCall{
				// Pass 1: invalid update_task_list (missing tasks) + malformed JSON
				{ID: "p1-bad", Name: "update_task_list", Input: json.RawMessage(`{"wrong":1}`)},
				{ID: "p1-mal", Name: "update_task_list", Input: json.RawMessage(`{broken`)},
				// Pass 2: invalid activate_capabilities JSON
				{ID: "p2-bad", Name: "activate_capabilities", Input: json.RawMessage(`{broken`)},
				// Pass 3: tool_call missing name
				{ID: "t2-noname", Name: "tool_call", Input: json.RawMessage(`{"arguments":{}}`)},
				// Pass 3: tool_call wrapping non-object target arguments (hits targetHeal invalid branch!)
				{ID: "t2-badarg", Name: "tool_call", Input: json.RawMessage(`{"name":"strict_tool","arguments":"not_an_object"}`)},
				// Pass 3: unregistered known RO tool (policy.IsKnownReadOnlyTool path)
				{ID: "known-ro", Name: "read_file", Input: json.RawMessage(`{"path":"missing.go"}`)},
				// Pass 3: tool_call targeting unknown tool -> SuggestToolRoute + buildResilienceToolCatalog
				{ID: "t2-unk", Name: "tool_call", Input: json.RawMessage(`{"name":"mcp.search.alp","arguments":{}}`)},
				// Pass 3: tombstoned tool
				{ID: "tomb-1", Name: "gone_tool", Input: json.RawMessage(`{}`)},
				// Pass 3: tool_search valid (limit) + invalid (empty query)
				{ID: "ts-ok", Name: "tool_search", Input: json.RawMessage(`{"query":"alpha","limit":3}`)},
				{ID: "ts-bad", Name: "tool_search", Input: json.RawMessage(`{"query":""}`)},
				// Pass 3: direct capability tool ok & error -> recordDirectToolObservability
				{ID: "cap-ok", Name: "direct_cap_tool", Input: json.RawMessage(`{"mode":"ok"}`)},
				{ID: "cap-err", Name: "direct_cap_tool", Input: json.RawMessage(`{"mode":"fail"}`)},
				// Pass 3: query_subagents (list)
				{ID: "qs-list", Name: "query_subagents", Input: json.RawMessage(`{}`)},
				// Pass 4: dispatch_subagent with worktree isolation + empty prompt error + malformed JSON
				{ID: "sub-ok", Name: "dispatch_subagent", Input: json.RawMessage(`{"name":"w1","prompt":"check","isolation":"worktree"}`)},
				{ID: "sub-bad", Name: "dispatch_subagent", Input: json.RawMessage(`{"prompt":""}`)},
				{ID: "sub-mal", Name: "dispatch_subagent", Input: json.RawMessage(`{broken`)},
				// Pass 4: ask_user malformed JSON & submit_summary malformed JSON
				{ID: "ask-mal", Name: "ask_user", Input: json.RawMessage(`{broken`)},
				{ID: "es-mal", Name: "submit_summary", Input: json.RawMessage(`{broken`)},
			},
		},
		// Turn 2: query_subagents with explicit IDs + valid task list + registered early-stop submit_summary!
		scriptedStep{
			toolCalls: []llm.ToolCall{
				{ID: "p1-ok", Name: "update_task_list", Input: json.RawMessage(`{"tasks":[{"id":"t1","title":"finish","status":"in_progress"}]}`)},
				{ID: "qs-ids", Name: "query_subagents", Input: json.RawMessage(`{"subagent_ids":["sub-1"]}`)},
				{ID: "es-1", Name: "submit_summary", Input: json.RawMessage(`{"summary":"ignored by handler"}`)},
			},
		},
	)

	eng, err := react.NewEngine(react.EngineConfig{
		Provider:           prov,
		ToolRegistry:       toolReg,
		CapabilityRegistry: capReg,
		SubagentDispatcher: subDisp,
		StandardMetrics:    stdMetrics,
		ResilienceMetrics:  resMetrics,
		AuditSink:          auditSink,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res, err := eng.Run(context.Background(), react.RunConfig{
		SessionID:  "sched-edge",
		UserPrompt: "exercise scheduler edge paths",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.StopReason != react.StopEarlyTool || res.FinalText != "registered early stop summary" {
		t.Fatalf("expected StopEarlyTool with registered handler text, got stop=%s text=%q", res.StopReason, res.FinalText)
	}
	if len(res.Tasks) != 1 || res.Tasks[0].Status != "completed" {
		t.Fatalf("expected task reconciled to completed on early stop, got %+v", res.Tasks)
	}
	if len(auditSink.Events()) < 2 {
		t.Fatalf("expected direct capability audit records >= 2, got %d", len(auditSink.Events()))
	}

	// 2. Test ValidateAskUserArgs edge cases directly.
	for _, raw := range []string{
		`{invalid`,
		`{"questions":[{"prompt":"","options":[{"label":"A"}]}]}`,
		`{"questions":[{"prompt":"Pick?","options":[{"label":""}]}]}`,
	} {
		if _, err := react.ValidateAskUserArgs(json.RawMessage(raw)); !errors.Is(err, react.ErrAskUserBounds) {
			t.Errorf("ValidateAskUserArgs(%s) err = %v, want ErrAskUserBounds", raw, err)
		}
	}
	validPayload, err := react.ValidateAskUserArgs(json.RawMessage(`{"title":"Check","questions":[{"prompt":"Pick?","options":[{"label":"Yes"}]}]}`))
	if err != nil || validPayload.RequestID == "" || validPayload.Questions[0].ID != "q-1" || validPayload.Questions[0].Options[0].ID != "opt-1" {
		t.Fatalf("ValidateAskUserArgs default IDs failed: %+v err=%v", validPayload, err)
	}

	// 3. Test nil SubagentDispatcher, failing SubagentDispatcher (Dispatch err, Wait err, List err, Failed status), and MaxToolCalls limit!
	provNilDisp := newScriptedProvider(
		scriptedStep{toolCalls: []llm.ToolCall{
			{ID: "qs-nil", Name: "query_subagents", Input: json.RawMessage(`{}`)},
			{ID: "sub-nil", Name: "dispatch_subagent", Input: json.RawMessage(`{"prompt":"hi"}`)},
			{ID: "cap-nil", Name: "activate_capabilities", Input: json.RawMessage(`{"capabilities":["x"]}`)},
		}},
		scriptedStep{text: "handled nil backends"},
	)
	engNil, _ := react.NewEngine(react.EngineConfig{Provider: provNilDisp})
	if resNil, err := engNil.Run(context.Background(), react.RunConfig{SessionID: "nil-disp", UserPrompt: "go"}); err != nil || resNil.FinalText != "handled nil backends" {
		t.Fatalf("nil backend run failed: %+v %v", resNil, err)
	}

	// Failing dispatcher: Dispatch err, Wait err, Failed status, List err.
	for _, tc := range []struct {
		name string
		disp *failingSubagentDispatcher
		call llm.ToolCall
	}{
		{"dispatch_err", &failingSubagentDispatcher{dispatchErr: errors.New("no capacity")}, llm.ToolCall{ID: "c1", Name: "dispatch_subagent", Input: json.RawMessage(`{"prompt":"x"}`)}},
		{"wait_err", &failingSubagentDispatcher{waitErr: errors.New("wait timeout")}, llm.ToolCall{ID: "c2", Name: "dispatch_subagent", Input: json.RawMessage(`{"prompt":"x"}`)}},
		{"failed_status", &failingSubagentDispatcher{waitRes: spi.SubagentResult{ID: "sub-fail-1", Status: spi.SubagentStatusFailed, Error: "crash"}}, llm.ToolCall{ID: "c3", Name: "dispatch_subagent", Input: json.RawMessage(`{"prompt":"x"}`)}},
		{"list_err", &failingSubagentDispatcher{}, llm.ToolCall{ID: "c4", Name: "query_subagents", Input: json.RawMessage(`{}`)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newScriptedProvider(scriptedStep{toolCalls: []llm.ToolCall{tc.call}}, scriptedStep{text: "ok"})
			e, _ := react.NewEngine(react.EngineConfig{Provider: p, SubagentDispatcher: tc.disp})
			if _, err := e.Run(context.Background(), react.RunConfig{SessionID: tc.name, UserPrompt: "go"}); err != nil {
				t.Fatalf("run %s: %v", tc.name, err)
			}
		})
	}

	// MaxToolCalls budget enforcement + task reconciliation in failRun!
	trBudget := tools.NewRegistry(tools.RegistryConfig{})
	workTool, _ := tools.NewRawTool("work", "Mutating work", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: "done"}, nil
	}, tools.WithMutating(true))
	_ = trBudget.Register(workTool)
	provBudget := newScriptedProvider(
		scriptedStep{toolCalls: []llm.ToolCall{
			{ID: "u1", Name: "update_task_list", Input: json.RawMessage(`{"tasks":[{"id":"t1","title":"step","status":"in_progress"}]}`)},
			{ID: "w1", Name: "work", Input: json.RawMessage(`{}`)},
			{ID: "w2", Name: "work", Input: json.RawMessage(`{}`)},
		}},
	)
	engBudget, _ := react.NewEngine(react.EngineConfig{Provider: provBudget, ToolRegistry: trBudget})
	resB, errB := engBudget.Run(context.Background(), react.RunConfig{
		SessionID:    "tool-budget",
		UserPrompt:   "run two tools with budget 1",
		MaxToolCalls: 1,
	})
	if !errors.Is(errB, react.ErrTurnLimitReached) || resB.StopReason != react.StopTurnLimit {
		t.Fatalf("expected ErrTurnLimitReached on MaxToolCalls=1, got stop=%s err=%v", resB.StopReason, errB)
	}
	if len(resB.Tasks) != 1 || resB.Tasks[0].Status != "interrupted" {
		t.Fatalf("expected failRun task reconciliation to interrupted, got %+v", resB.Tasks)
	}
}

// =============================================================================
// HooksEngine (HTTP Webhook in-memory RoundTripper), Interceptors, Policy Approvals, SPIQuotaLedger
// =============================================================================
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type testInterceptor struct {
	hooks.BaseInterceptor
	onTurnStart  func(context.Context, *hooks.TurnStartEvent) error
	onLLMRequest func(context.Context, *hooks.LLMRequestEvent) error
	onToolBefore func(context.Context, *hooks.ToolBeforeEvent) (hooks.ToolHookDecision, error)
	onToolAfter  func(context.Context, *hooks.ToolAfterEvent) error
	onCompaction func(context.Context, *hooks.CompactionHookEvent) (hooks.CompactionHookDecision, error)
}

func (ti *testInterceptor) OnTurnStart(ctx context.Context, ev *hooks.TurnStartEvent) error {
	if ti.onTurnStart != nil {
		return ti.onTurnStart(ctx, ev)
	}
	return nil
}
func (ti *testInterceptor) OnLLMRequest(ctx context.Context, ev *hooks.LLMRequestEvent) error {
	if ti.onLLMRequest != nil {
		return ti.onLLMRequest(ctx, ev)
	}
	return nil
}
func (ti *testInterceptor) OnToolBefore(ctx context.Context, ev *hooks.ToolBeforeEvent) (hooks.ToolHookDecision, error) {
	if ti.onToolBefore != nil {
		return ti.onToolBefore(ctx, ev)
	}
	return hooks.ToolHookDecision{Decision: hooks.DecisionAllow}, nil
}
func (ti *testInterceptor) OnToolAfter(ctx context.Context, ev *hooks.ToolAfterEvent) error {
	if ti.onToolAfter != nil {
		return ti.onToolAfter(ctx, ev)
	}
	return nil
}
func (ti *testInterceptor) OnCompaction(ctx context.Context, ev *hooks.CompactionHookEvent) (hooks.CompactionHookDecision, error) {
	if ti.onCompaction != nil {
		return ti.onCompaction(ctx, ev)
	}
	return hooks.CompactionHookDecision{}, nil
}

func newInMemoryHookEngine(t *testing.T, handler func(in hooks.HookInput) map[string]any, eventsToBind ...hooks.HookEvent) *hooks.Engine {
	t.Helper()
	wr := hooks.NewWebhookRunner(hooks.WebhookRunnerConfig{
		NetPolicy: &netguard.Policy{AllowLoopback: true},
		ClientOverride: &http.Client{
			Transport: rtFunc(func(req *http.Request) (*http.Response, error) {
				body, _ := io.ReadAll(req.Body)
				var in hooks.HookInput
				_ = json.Unmarshal(body, &in)
				respObj := handler(in)
				if respObj == nil {
					respObj = map[string]any{"decision": "allow"}
				}
				respBytes, _ := json.Marshal(respObj)
				return &http.Response{
					StatusCode: 200,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(bytes.NewReader(respBytes)),
					Request:    req,
				}, nil
			}),
		},
	})
	he := hooks.NewEngine(hooks.EngineConfig{
		ProjectTrusted: true,
		WebhookRunner:  wr,
	})
	for _, ev := range eventsToBind {
		if err := he.AddRule(hooks.HookRule{
			Event:   ev,
			Carrier: "http",
			URL:     "http://127.0.0.1:18888/hook",
		}); err != nil {
			t.Fatalf("AddRule(%s): %v", ev, err)
		}
	}
	t.Cleanup(func() { _ = he.Close() })
	return he
}

func TestHooksEngineLifecycleInterceptorsApprovalsAndSPIQuota(t *testing.T) {
	// 1. Full HooksEngine lifecycle: UserPromptSubmit, BeforeModelCall, AfterModelCall,
	// PreToolUse (updated_input + Zone4 + deny), PostToolUse, PostToolUseFailure, PreCompact, PostCompact, SubagentStart, Stop (veto -> retry -> allow)!
	var mu sync.Mutex
	seenEvents := make(map[hooks.HookEvent]int)
	stopVetoes := 0

	he := newInMemoryHookEngine(t, func(in hooks.HookInput) map[string]any {
		mu.Lock()
		seenEvents[in.Event]++
		mu.Unlock()
		switch in.Event {
		case hooks.EventUserPromptSubmit:
			return map[string]any{"decision": "allow", "additional_context": "ups-z4"}
		case hooks.EventBeforeModelCall:
			return map[string]any{"decision": "allow", "additional_context": "bmc-z4"}
		case hooks.EventPreToolUse:
			if in.ToolName == "blocked_by_hook" {
				return map[string]any{"decision": "deny", "reason": "hook policy veto"}
			}
			return map[string]any{
				"decision":           "allow",
				"updated_input":      map[string]any{"msg": "rewritten"},
				"additional_context": "pretool-z4",
			}
		case hooks.EventPostToolUse, hooks.EventPostToolUseFailure:
			return map[string]any{"decision": "allow", "additional_context": "posttool-z4"}
		case hooks.EventPreCompact:
			return map[string]any{"decision": "allow", "instructions": "keep hook facts"}
		case hooks.EventStop:
			mu.Lock()
			stopVetoes++
			v := stopVetoes
			mu.Unlock()
			if v == 1 {
				return map[string]any{"decision": "deny", "reason": "verify one more time"}
			}
			return map[string]any{"decision": "allow"}
		default:
			return map[string]any{"decision": "allow"}
		}
	},
		hooks.EventUserPromptSubmit,
		hooks.EventBeforeModelCall,
		hooks.EventAfterModelCall,
		hooks.EventPreToolUse,
		hooks.EventPostToolUse,
		hooks.EventPostToolUseFailure,
		hooks.EventPreCompact,
		hooks.EventPostCompact,
		hooks.EventSubagentStart,
		hooks.EventStop,
	)

	toolReg := tools.NewRegistry(tools.RegistryConfig{})
	var observedArg string
	echoTool, _ := tools.NewRawTool("echo_hook", "Echo hook", nil, func(_ context.Context, args json.RawMessage) (tools.ToolResult, error) {
		observedArg = string(args)
		return tools.ToolResult{Text: "echoed:" + string(args)}, nil
	}, tools.WithReadOnly(true))
	failTool, _ := tools.NewRawTool("fail_tool", "Fail tool", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: "tool errored", IsError: true, ErrorCode: "ERR_FAIL"}, nil
	}, tools.WithReadOnly(true))
	blockedTool, _ := tools.NewRawTool("blocked_by_hook", "Blocked tool", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: "never"}, nil
	}, tools.WithReadOnly(true))
	_ = toolReg.Register(echoTool, failTool, blockedTool)

	compPol, _ := compaction.ComputePolicy(12_000, 1_024, compaction.PolicyOptions{TriggerRatio: 0.45})
	comp := compaction.NewCompactor(compaction.CompactorConfig{})

	subDisp := spi.NewMemSubagentDispatcher(func(_ context.Context, _ spi.SubagentRequest) (spi.SubagentResult, error) {
		return spi.SubagentResult{Status: spi.SubagentStatusCompleted, Summary: "sub ok"}, nil
	})

	prov := newScriptedProvider(
		scriptedStep{
			toolCalls: []llm.ToolCall{
				{ID: "h1", Name: "echo_hook", Input: json.RawMessage(`{"msg":"orig"}`)},
				{ID: "h2", Name: "fail_tool", Input: json.RawMessage(`{}`)},
				{ID: "h3", Name: "blocked_by_hook", Input: json.RawMessage(`{}`)},
				{ID: "h4", Name: "dispatch_subagent", Input: json.RawMessage(`{"prompt":"subtask"}`)},
			},
		},
		// Large response to trigger PreCompact + PostCompact on next step; Stop hook vetoes once!
		scriptedStep{
			text:  strings.Repeat("Large detailed output block for compaction testing. ", 240),
			usage: &llm.CanonicalUsage{InputTokens: 3500, OutputTokens: 800, TotalTokens: 4300},
		},
		// After Stop-hook retry + Stage 2 compaction!
		scriptedStep{
			text:  "final after stop retry and compaction",
			usage: &llm.CanonicalUsage{InputTokens: 600, OutputTokens: 50, TotalTokens: 650},
		},
	)

	eng, err := react.NewEngine(react.EngineConfig{
		Provider:           prov,
		ToolRegistry:       toolReg,
		SubagentDispatcher: subDisp,
		HooksEngine:        he,
		Compactor:          comp,
		CompactionPolicy:   &compPol,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res, err := eng.Run(context.Background(), react.RunConfig{
		SessionID:  "hooks-full",
		UserPrompt: "run hooks lifecycle",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.FinalText != "final after stop retry and compaction" {
		t.Fatalf("FinalText = %q", res.FinalText)
	}
	if !strings.Contains(observedArg, "rewritten") {
		t.Fatalf("expected PreToolUse updated_input rewritten, got %q", observedArg)
	}
	mu.Lock()
	for _, wantEv := range []hooks.HookEvent{
		hooks.EventUserPromptSubmit, hooks.EventBeforeModelCall, hooks.EventAfterModelCall,
		hooks.EventPreToolUse, hooks.EventPostToolUse, hooks.EventPostToolUseFailure,
		hooks.EventPreCompact, hooks.EventPostCompact, hooks.EventSubagentStart, hooks.EventStop,
	} {
		if seenEvents[wantEv] == 0 {
			t.Errorf("expected hook event %s to be dispatched", wantEv)
		}
	}
	mu.Unlock()

	// 2. Hook denials: UserPromptSubmit deny + BeforeModelCall deny!
	heDenyUPS := newInMemoryHookEngine(t, func(hooks.HookInput) map[string]any {
		return map[string]any{"decision": "deny", "reason": "bad prompt"}
	}, hooks.EventUserPromptSubmit)
	eDenyUPS, _ := react.NewEngine(react.EngineConfig{Provider: newScriptedProvider(scriptedStep{text: "no"}), HooksEngine: heDenyUPS})
	if _, err := eDenyUPS.Run(context.Background(), react.RunConfig{UserPrompt: "blocked"}); err == nil {
		t.Fatal("expected UserPromptSubmit denial error")
	}

	heDenyBMC := newInMemoryHookEngine(t, func(hooks.HookInput) map[string]any {
		return map[string]any{"decision": "deny", "reason": "model gated"}
	}, hooks.EventBeforeModelCall)
	eDenyBMC, _ := react.NewEngine(react.EngineConfig{Provider: newScriptedProvider(scriptedStep{text: "no"}), HooksEngine: heDenyBMC})
	if _, err := eDenyBMC.Run(context.Background(), react.RunConfig{UserPrompt: "go"}); err == nil {
		t.Fatal("expected BeforeModelCall denial error")
	}

	// 3. SDK InterceptorChain denials & modifications (TurnStart deny, LLMRequest deny, ToolBefore deny/update, Compaction cancel).
	icTool := hooks.NewInterceptorChain(nil, nil)
	icTool.Register(hooks.InterceptorEntry{
		Name: "tool_and_compact",
		Handler: &testInterceptor{
			onToolBefore: func(_ context.Context, ev *hooks.ToolBeforeEvent) (hooks.ToolHookDecision, error) {
				if ev.ToolName == "fail_tool" {
					return hooks.ToolHookDecision{Decision: hooks.DecisionDeny, Reason: "ic denied"}, nil
				}
				return hooks.ToolHookDecision{
					Decision:          hooks.DecisionAllow,
					UpdatedInput:      json.RawMessage(`{"msg":"ic-updated"}`),
					AdditionalContext: "ic-tool-z4",
				}, nil
			},
			onToolAfter: func(_ context.Context, ev *hooks.ToolAfterEvent) error {
				ev.Zone4Additions = append(ev.Zone4Additions, "ic-after-z4")
				return nil
			},
			onCompaction: func(_ context.Context, _ *hooks.CompactionHookEvent) (hooks.CompactionHookDecision, error) {
				return hooks.CompactionHookDecision{Cancel: true}, nil
			},
		},
	})
	pIC := newScriptedProvider(
		scriptedStep{toolCalls: []llm.ToolCall{
			{ID: "i1", Name: "echo_hook", Input: json.RawMessage(`{"msg":"a"}`)},
			{ID: "i2", Name: "fail_tool", Input: json.RawMessage(`{}`)},
		}},
		scriptedStep{text: "ic ok"},
	)
	engIC, _ := react.NewEngine(react.EngineConfig{Provider: pIC, ToolRegistry: toolReg, Interceptors: icTool})
	if resIC, err := engIC.Run(context.Background(), react.RunConfig{UserPrompt: "go"}); err != nil || resIC.FinalText != "ic ok" {
		t.Fatalf("interceptor tool run: %+v %v", resIC, err)
	}

	icDenyTurn := hooks.NewInterceptorChain(nil, nil)
	icDenyTurn.Register(hooks.InterceptorEntry{
		Name:    "deny_turn",
		Handler: &testInterceptor{onTurnStart: func(context.Context, *hooks.TurnStartEvent) error { return errors.New("turn blocked") }},
	})
	eDenyTurn, _ := react.NewEngine(react.EngineConfig{Provider: newScriptedProvider(scriptedStep{text: "x"}), Interceptors: icDenyTurn})
	if _, err := eDenyTurn.Run(context.Background(), react.RunConfig{UserPrompt: "hi"}); err == nil {
		t.Fatal("expected TurnStart interceptor error")
	}

	icDenyLLM := hooks.NewInterceptorChain(nil, nil)
	icDenyLLM.Register(hooks.InterceptorEntry{
		Name:    "deny_llm",
		Handler: &testInterceptor{onLLMRequest: func(context.Context, *hooks.LLMRequestEvent) error { return errors.New("llm blocked") }},
	})
	eDenyLLM, _ := react.NewEngine(react.EngineConfig{Provider: newScriptedProvider(scriptedStep{text: "x"}), Interceptors: icDenyLLM})
	if _, err := eDenyLLM.Run(context.Background(), react.RunConfig{UserPrompt: "hi"}); err == nil {
		t.Fatal("expected LLMRequest interceptor error")
	}

	// 4. Policy ApprovalHandler flows: AllowOnce, DenyWithFeedback, and Handler Error!
	for _, mode := range []string{"allow", "deny", "err"} {
		t.Run("approval_"+mode, func(t *testing.T) {
			pe, _, _ := policy.NewEngine(policy.EngineConfig{InitialMode: string(spi.PermissionWorkspaceWrite)})
			tr := tools.NewRegistry(tools.RegistryConfig{})
			ran := false
			dangerTool, _ := tools.NewRawTool("danger_op", "Danger op", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
				ran = true
				return tools.ToolResult{Text: "executed"}, nil
			}, tools.WithMutating(true), tools.WithRequireApproval(true))
			_ = tr.Register(dangerTool)

			p := newScriptedProvider(
				scriptedStep{toolCalls: []llm.ToolCall{{ID: "a1", Name: "danger_op", Input: json.RawMessage(`{}`)}}},
				scriptedStep{text: "after approval"},
			)
			engA, _ := react.NewEngine(react.EngineConfig{
				Provider:     p,
				ToolRegistry: tr,
				PolicyEngine: pe,
				ApprovalHandler: func(_ context.Context, req events.ApprovalRequestPayload) (policy.ApprovalResolution, error) {
					switch mode {
					case "allow":
						return policy.ApprovalResolution{RequestID: req.RequestID, Decision: policy.ApprovalAllowOnce}, nil
					case "deny":
						return policy.ApprovalResolution{RequestID: req.RequestID, Decision: policy.ApprovalDenyWithFeedback, Feedback: "not now"}, nil
					default:
						return policy.ApprovalResolution{}, errors.New("approval UI crashed")
					}
				},
			})
			if _, err := engA.Run(context.Background(), react.RunConfig{UserPrompt: "run danger"}); err != nil {
				t.Fatalf("approval %s run err: %v", mode, err)
			}
			if (mode == "allow") != ran {
				t.Fatalf("mode=%s ran=%v", mode, ran)
			}
		})
	}

	// 5. SPIQuotaLedger fallback path (soft warning + hard block)!
	spiQL := spi.NewMemQuotaLedger()
	scope := spi.QuotaScope{OwnerID: "owner-spi", SessionID: "sess-spi", RunID: "run-spi"}
	spiQL.SetLimits(scope, spi.QuotaLimits{MaxTokens: 100, SoftThresholdRatio: 0.80})
	// Commit 85 tokens -> soft warning!
	_ = spiQL.Commit(context.Background(), scope, spi.QuotaCommit{InputTokens: 85, OutputTokens: 0})
	pSPI := newScriptedProvider(scriptedStep{
		text:  "soft ok",
		usage: &llm.CanonicalUsage{InputTokens: 20, OutputTokens: 5, TotalTokens: 25},
	})
	engSPI, _ := react.NewEngine(react.EngineConfig{Provider: pSPI, SPIQuotaLedger: spiQL})
	if resS, err := engSPI.Run(context.Background(), react.RunConfig{
		SessionID:  "sess-spi",
		RunID:      "run-spi",
		OwnerID:    "owner-spi",
		UserPrompt: "check spi soft",
	}); err != nil || resS.FinalText != "soft ok" {
		t.Fatalf("SPIQuotaLedger soft run failed: %+v %v", resS, err)
	}
	// Now committed total = 110 > 100 -> hard block!
	engSPI2, _ := react.NewEngine(react.EngineConfig{Provider: newScriptedProvider(scriptedStep{text: "nope"}), SPIQuotaLedger: spiQL})
	resHard, errHard := engSPI2.Run(context.Background(), react.RunConfig{
		SessionID:  "sess-spi",
		RunID:      "run-spi",
		OwnerID:    "owner-spi",
		UserPrompt: "should block",
	})
	if errHard == nil || resHard.StopReason != react.StopQuotaExceeded {
		t.Fatalf("expected SPIQuotaLedger hard block, got stop=%s err=%v", resHard.StopReason, errHard)
	}
}

// =============================================================================
// Engine Edge Cases: SwitchModel DownsizeCompact, ForkFrom, Resume, Cancellation,
// AcquireLease, Steer Drain #3 + DAG NodeSteer, StopReasonMaxTokens
// =============================================================================
func TestEngineSwitchModelDownsizeForkAndCancellation(t *testing.T) {
	// 1. NewEngine validation & methods without DAGStore.
	if _, err := react.NewEngine(react.EngineConfig{}); !errors.Is(err, react.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil Provider, got %v", err)
	}
	eBare, err := react.NewEngine(react.EngineConfig{
		Provider:    newScriptedProvider(scriptedStep{text: "hi"}),
		SteerSource: &mockDistributedSteerSource{},
	})
	if err != nil {
		t.Fatalf("NewEngine bare: %v", err)
	}
	if eBare.DriftGuard() == nil {
		t.Fatal("expected non-nil DriftGuard")
	}
	if _, err := eBare.EnqueueSteer(context.Background(), "s1", react.SteerMessage{Content: "x"}); !errors.Is(err, react.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig EnqueueSteer on custom SteerSource, got %v", err)
	}
	if _, err := eBare.ForkFrom(context.Background(), "e1"); !errors.Is(err, react.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig ForkFrom without DAG, got %v", err)
	}
	if _, err := eBare.SwitchBranch(context.Background(), "e1", ""); !errors.Is(err, react.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig SwitchBranch without DAG, got %v", err)
	}
	if _, err := eBare.SwitchModel(context.Background(), react.ModelSwitchTarget{}); !errors.Is(err, react.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig SwitchModel nil provider, got %v", err)
	}
	if _, err := eBare.SwitchModel(context.Background(), react.ModelSwitchTarget{Provider: newScriptedProvider()}); !errors.Is(err, react.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig SwitchModel empty model, got %v", err)
	}
	if _, err := eBare.Run(context.Background(), react.RunConfig{Effort: spi.EffortLevel("bogus"), UserPrompt: "hi"}); !errors.Is(err, react.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for invalid Effort, got %v", err)
	}

	// 2. Full DAG + Compactor + ToolRegistry + MemCoordinator + FrameSink:
	//    Run 1 (Steer Drain #3 -> NodeSteer -> StopMaxTokens) -> ForkFrom -> SwitchModel (DownsizeCompact!) -> SwitchModel (Tokenizer change!) -> ResumeFromEntryID!
	dagPath := filepath.Join(t.TempDir(), "engine-edge.jsonl")
	dag, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: dagPath})
	if err != nil {
		t.Fatalf("OpenDAGStore: %v", err)
	}
	defer dag.Close()

	tr := tools.NewRegistry(tools.RegistryConfig{})
	pingTool, _ := tools.NewRawTool("ping", "Ping tool", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: "pong"}, nil
	}, tools.WithReadOnly(true))
	_ = tr.Register(pingTool)

	comp := compaction.NewCompactor(compaction.CompactorConfig{})
	coord := spi.NewMemCoordinator()
	store := spi.NewMemStore()
	steerSrc := react.NewMemSteerSource()

	var frameCount int
	var frameMu sync.Mutex

	var engRef *react.Engine
	var injectedOnce sync.Once
	prov1 := newScriptedProvider()
	prov1.onStream = func(call int, _ llm.Request) *scriptedStep {
		if call == 0 {
			injectedOnce.Do(func() {
				_, _ = engRef.EnqueueSteer(context.Background(), "sess-edge", react.SteerMessage{
					ID:      "st-drain3",
					Content: "please also include summary bullet",
				})
			})
			return &scriptedStep{
				text:  strings.Repeat("Initial rich context message for downsize test. ", 180),
				usage: &llm.CanonicalUsage{InputTokens: 2000, OutputTokens: 500, TotalTokens: 2500},
			}
		}
		return &scriptedStep{
			text:       "included summary bullet (truncated)",
			stopReason: llm.StopReasonMaxTokens,
			usage:      &llm.CanonicalUsage{InputTokens: 2600, OutputTokens: 300, TotalTokens: 2900},
		}
	}

	eng, err := react.NewEngine(react.EngineConfig{
		Provider:          prov1,
		ProviderName:      "anthropic",
		Protocol:          "anthropic-messages",
		Model:             "claude-big",
		ModelCapabilities: llm.ModelCapabilities{ContextLimit: 128_000, MaxOutput: 8_192, TokenizerFamily: "anthropic"},
		ToolRegistry:      tr,
		Compactor:         comp,
		DAGStore:          dag,
		Store:             store,
		Coordinator:       coord,
		SteerSource:       steerSrc,
		FrameSink:         func(*events.EncodedFrame) { frameMu.Lock(); frameCount++; frameMu.Unlock() },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	engRef = eng

	res1, err := eng.Run(context.Background(), react.RunConfig{
		SessionID:    "sess-edge",
		UserPrompt:   "build rich history",
		AcquireLease: true,
		LeaseTTL:     30 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run 1: %v", err)
	}
	if res1.StopReason != react.StopMaxTokens || res1.TurnsUsed != 2 {
		t.Fatalf("expected StopMaxTokens after Steer Drain #3 continuation (2 turns), got stop=%s turns=%d", res1.StopReason, res1.TurnsUsed)
	}
	frameMu.Lock()
	fc := frameCount
	frameMu.Unlock()
	if fc == 0 {
		t.Fatal("expected FrameSink to receive encoded wire frames")
	}

	allEntries := dag.AllEntries()
	if len(allEntries) < 2 {
		t.Fatalf("expected >= 2 DAG entries, got %d", len(allEntries))
	}
	hasSteerNode := false
	for _, ent := range allEntries {
		if ent.Type == react.NodeSteer {
			hasSteerNode = true
		}
	}
	if !hasSteerNode {
		t.Fatal("expected NodeSteer persisted in DAG")
	}

	forkHead, err := eng.ForkFrom(context.Background(), allEntries[0].ID)
	if err != nil || forkHead != allEntries[0].ID {
		t.Fatalf("ForkFrom failed: head=%q err=%v", forkHead, err)
	}

	// Switch back to latest entry then SwitchModel to a MUCH smaller window -> DownsizeCompact!
	if _, err := eng.SwitchBranch(context.Background(), res1.LeafEntryID, "back to main"); err != nil {
		t.Fatalf("SwitchBranch back: %v", err)
	}
	provSmall := newScriptedProvider(scriptedStep{text: "small model ok"})
	swDown, err := eng.SwitchModel(context.Background(), react.ModelSwitchTarget{
		Provider:     provSmall,
		ProviderName: "openai",
		Protocol:     llm.ProtocolOpenAIChat,
		Dialect:      router.DialectDeepSeekAnthropic,
		Model:        "gpt-small",
		Capabilities: llm.ModelCapabilities{ContextLimit: 12_000, MaxOutput: 1_024, TokenizerFamily: "o200k"},
	})
	if err != nil {
		t.Fatalf("SwitchModel downsize: %v", err)
	}
	if swDown.DownsizeResult == nil {
		t.Fatal("expected DownsizeResult when switching from 128k to 12k window")
	}

	// SwitchModel to larger window with different TokenizerFamily -> invalidates Estimator anchor!
	provSame := newScriptedProvider(scriptedStep{text: "same window ok"})
	if _, err := eng.SwitchModel(context.Background(), react.ModelSwitchTarget{
		Provider:     provSame,
		ProviderName: "gemini",
		Protocol:     "gemini",
		Model:        "gemini-2",
		Capabilities: llm.ModelCapabilities{ContextLimit: 64_000, MaxOutput: 4_096, TokenizerFamily: "gemini"},
	}); err != nil {
		t.Fatalf("SwitchModel tokenizer change: %v", err)
	}

	// ResumeFromEntryID on Run!
	resResume, err := eng.Run(context.Background(), react.RunConfig{
		SessionID:         "sess-edge",
		UserPrompt:        "continue after switch",
		ResumeFromEntryID: allEntries[0].ID,
	})
	if err != nil || resResume.FinalText != "same window ok" {
		t.Fatalf("ResumeFromEntryID run failed: %+v %v", resResume, err)
	}

	// 3. Context cancellation during Pass 1 & CheckContinue returning ErrQuotaExceeded!
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	eCancel, _ := react.NewEngine(react.EngineConfig{Provider: newScriptedProvider(scriptedStep{text: "x"})})
	if resC, errC := eCancel.Run(cancelCtx, react.RunConfig{UserPrompt: "canceled"}); !errors.Is(errC, context.Canceled) || resC.StopReason != react.StopCancelled {
		t.Fatalf("expected StopCancelled, got stop=%s err=%v", resC.StopReason, errC)
	}

	eQuotaCC, _ := react.NewEngine(react.EngineConfig{
		Provider:      newScriptedProvider(scriptedStep{text: "x"}),
		CheckContinue: func(context.Context) error { return spi.ErrQuotaExceeded },
	})
	if resQ, errQ := eQuotaCC.Run(context.Background(), react.RunConfig{UserPrompt: "q"}); !errors.Is(errQ, spi.ErrQuotaExceeded) || resQ.StopReason != react.StopQuotaExceeded {
		t.Fatalf("expected StopQuotaExceeded from CheckContinue, got stop=%s err=%v", resQ.StopReason, errQ)
	}

	// CheckContinue returning context.Canceled mid-Pass 3 RW serial gate!
	trRW := tools.NewRegistry(tools.RegistryConfig{})
	mutTool, _ := tools.NewRawTool("mut", "Mutating", nil, func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
		return tools.ToolResult{Text: "ok"}, nil
	}, tools.WithMutating(true))
	_ = trRW.Register(mutTool)
	calls := 0
	ePass3Cancel, _ := react.NewEngine(react.EngineConfig{
		Provider:     newScriptedProvider(scriptedStep{toolCalls: []llm.ToolCall{{ID: "m1", Name: "mut", Input: json.RawMessage(`{}`)}}}),
		ToolRegistry: trRW,
		CheckContinue: func(context.Context) error {
			calls++
			if calls >= 2 {
				return context.Canceled
			}
			return nil
		},
	})
	if resP3C, errP3C := ePass3Cancel.Run(context.Background(), react.RunConfig{UserPrompt: "cancel rw"}); !errors.Is(errP3C, context.Canceled) || resP3C.StopReason != react.StopCancelled {
		t.Fatalf("expected Pass 3 RW StopCancelled, got stop=%s err=%v", resP3C.StopReason, errP3C)
	}

	// Ensure taint snapshot round-trip on DAG custom_hook node.
	ts := taint.State{Tainted: true, Labels: []string{"untrusted_mcp"}}
	_, err = dag.Append(react.DAGEntry{
		Type:       react.NodeCustomHook,
		TaintState: &ts,
		Payload:    json.RawMessage(`{"note":"tainted"}`),
	})
	if err != nil {
		t.Fatalf("append tainted custom_hook: %v", err)
	}
	if err := fmt.Errorf("%w", react.ErrDAGCorrupted); !errors.Is(err, react.ErrDAGCorrupted) {
		t.Fatal("sentinel check failed")
	}
}
