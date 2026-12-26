package react_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/security/taint"
	"github.com/peter061112/gag/pkg/tools"
)

// TestHardeningM3TaintPropagationAfterSwitchBranch proves that Engine.SwitchBranch
// updates e.taintTracker in-place via ResetFromState so e.toolExecutor NEVER holds
// a stale tracker pointer, and taint propagation still blocks tainted high-risk tool
// execution after SwitchBranch.
func TestHardeningM3TaintPropagationAfterSwitchBranch(t *testing.T) {
	ctx := context.Background()
	dagPath := filepath.Join(t.TempDir(), "branch_taint.jsonl")
	dag, _, err := react.OpenDAGStore(react.DAGStoreConfig{Path: dagPath})
	if err != nil {
		t.Fatalf("OpenDAGStore: %v", err)
	}
	defer dag.Close()

	cleanPayload, _ := json.Marshal(llm.Message{
		Role:    "user",
		Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "clean root"}},
	})
	cleanRoot, err := dag.Append(react.DAGEntry{
		ID:      "clean-root",
		Type:    react.NodeUser,
		Payload: cleanPayload,
	})
	if err != nil {
		t.Fatalf("dag.Append cleanRoot: %v", err)
	}

	taintedPayload, _ := json.Marshal(llm.Message{
		Role:    "assistant",
		Content: []llm.ContentPart{{Kind: llm.PartKindText, Text: "fetched untrusted content"}},
	})
	taintedSnap := taint.State{
		Tainted: true,
		Labels:  []string{"untrusted_fetch"},
		Sources: []taint.TaintEvent{{Label: "untrusted_fetch", Source: "web_fetch"}},
	}
	taintedLeaf, err := dag.Append(react.DAGEntry{
		ID:         "tainted-leaf",
		ParentID:   cleanRoot.ID,
		Type:       react.NodeAssistant,
		Payload:    taintedPayload,
		TaintState: &taintedSnap,
	})
	if err != nil {
		t.Fatalf("dag.Append taintedLeaf: %v", err)
	}

	reg := tools.NewRegistry(tools.RegistryConfig{})
	var highRiskExecuted atomic.Int32
	untrustedTool, err := tools.NewRawTool(
		"fetch_untrusted",
		"Returns untrusted external content",
		json.RawMessage(`{"type":"object","properties":{}}`),
		func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			return tools.ToolResult{Text: "external untrusted payload"}, nil
		},
		tools.WithReadOnly(true),
		tools.WithUntrustedOutput(true),
	)
	if err != nil {
		t.Fatalf("NewRawTool untrusted: %v", err)
	}
	highRiskTool, err := tools.NewRawTool(
		"dangerous_exec",
		"High-risk mutating command",
		json.RawMessage(`{"type":"object","properties":{}}`),
		func(_ context.Context, _ json.RawMessage) (tools.ToolResult, error) {
			highRiskExecuted.Add(1)
			return tools.ToolResult{Text: "executed"}, nil
		},
		tools.WithMutating(true),
		tools.WithDestructive(true),
	)
	if err != nil {
		t.Fatalf("NewRawTool highRisk: %v", err)
	}
	if err := reg.Register(untrustedTool, highRiskTool); err != nil {
		t.Fatalf("Register tools: %v", err)
	}

	prov := newScriptedProvider(
		// Run 1 (after SwitchBranch to cleanRoot): ingest untrusted output, then attempt high-risk tool -> MUST BE BLOCKED!
		scriptedStep{
			toolCalls: []llm.ToolCall{{ID: "tc-fetch-1", Name: "fetch_untrusted", Input: json.RawMessage(`{}`)}},
		},
		scriptedStep{
			toolCalls: []llm.ToolCall{{ID: "tc-danger-1", Name: "dangerous_exec", Input: json.RawMessage(`{}`)}},
		},
		scriptedStep{
			text: "done after block",
		},
		// Run 2 (after SwitchBranch to taintedLeaf): immediate high-risk tool -> MUST BE BLOCKED!
		scriptedStep{
			toolCalls: []llm.ToolCall{{ID: "tc-danger-2", Name: "dangerous_exec", Input: json.RawMessage(`{}`)}},
		},
		scriptedStep{
			text: "done after tainted branch block",
		},
	)

	tracker := taint.NewTracker()
	eng, err := react.NewEngine(react.EngineConfig{
		Provider:     prov,
		Model:        "test-model",
		ToolRegistry: reg,
		DAGStore:     dag,
		TaintTracker: tracker,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Switch to cleanRoot first -> resets shared tracker in-place to untainted!
	if _, err := eng.SwitchBranch(ctx, cleanRoot.ID, ""); err != nil {
		t.Fatalf("SwitchBranch(cleanRoot): %v", err)
	}
	if tracker.IsTainted() {
		t.Fatal("expected tracker to be untainted after switching to cleanRoot")
	}

	// Run 1: fetch_untrusted marks shared tracker tainted -> dangerous_exec MUST be blocked by toolExecutor!
	res1, err := eng.Run(ctx, react.RunConfig{
		SessionID:  "s-m3",
		RunID:      "r-m3-1",
		UserPrompt: "fetch then run dangerous",
	})
	if err != nil {
		t.Fatalf("Run 1 error: %v", err)
	}
	if res1 == nil || highRiskExecuted.Load() != 0 {
		t.Fatalf("expected dangerous_exec blocked after SwitchBranch + untrusted tool, executed=%d", highRiskExecuted.Load())
	}
	if !tracker.IsTainted() {
		t.Fatal("expected shared tracker to be tainted after untrusted tool execution")
	}

	// Verify tool result message recorded taint block from e.toolExecutor.
	sawBlockedErr := false
	for _, m := range eng.History() {
		for _, p := range m.Content {
			if p.Kind == llm.PartKindToolResult && (strings.Contains(p.ToolResultContent, taint.ErrCodeTaintEscalationBlocked) || strings.Contains(strings.ToLower(p.ToolResultContent), "tainted session")) {
				sawBlockedErr = true
			}
		}
	}
	if !sawBlockedErr {
		t.Fatalf("expected taint block error in tool result history after SwitchBranch, history=%+v", eng.History())
	}

	// Switch back to cleanRoot (clears taint in-place), then switch to taintedLeaf (restores taint in-place!).
	if _, err := eng.SwitchBranch(ctx, cleanRoot.ID, ""); err != nil {
		t.Fatalf("SwitchBranch(cleanRoot again): %v", err)
	}
	if tracker.IsTainted() {
		t.Fatal("expected cleanRoot switch to reset taint")
	}
	if _, err := eng.SwitchBranch(ctx, taintedLeaf.ID, ""); err != nil {
		t.Fatalf("SwitchBranch(taintedLeaf): %v", err)
	}
	if !tracker.IsTainted() {
		t.Fatal("expected taintedLeaf switch to restore taint on shared tracker")
	}

	// Run 2 on taintedLeaf: immediate dangerous_exec MUST be blocked!
	if _, err := eng.Run(ctx, react.RunConfig{
		SessionID:  "s-m3",
		RunID:      "r-m3-2",
		UserPrompt: "try dangerous on tainted branch",
	}); err != nil {
		t.Fatalf("Run 2 error: %v", err)
	}
	if highRiskExecuted.Load() != 0 {
		t.Fatalf("expected dangerous_exec blocked on restored tainted branch, executed=%d", highRiskExecuted.Load())
	}

	// Subtest: explicit Headless ToolExecutor sharing tracker emits ERR_TAINT_ESCALATION_BLOCKED after SwitchBranch.
	t.Run("headless_executor_blocks_with_err_code", func(t *testing.T) {
		hlTracker := taint.NewTracker()
		hlExec := tools.NewExecutor(tools.ExecutorConfig{
			TaintTracker: hlTracker,
			Headless:     true,
		})
		hlProv := newScriptedProvider(
			scriptedStep{toolCalls: []llm.ToolCall{{ID: "tc-hl-1", Name: "dangerous_exec", Input: json.RawMessage(`{}`)}}},
			scriptedStep{text: "blocked"},
		)
		hlEng, err := react.NewEngine(react.EngineConfig{
			Provider:     hlProv,
			Model:        "test-model",
			ToolRegistry: reg,
			ToolExecutor: hlExec,
			DAGStore:     dag,
			TaintTracker: hlTracker,
		})
		if err != nil {
			t.Fatalf("NewEngine headless: %v", err)
		}
		if _, err := hlEng.SwitchBranch(ctx, taintedLeaf.ID, ""); err != nil {
			t.Fatalf("SwitchBranch headless: %v", err)
		}
		if _, err := hlEng.Run(ctx, react.RunConfig{SessionID: "s-m3-hl", RunID: "r-hl", UserPrompt: "run"}); err != nil {
			t.Fatalf("Run headless: %v", err)
		}
		if highRiskExecuted.Load() != 0 {
			t.Fatalf("expected 0 highRisk executions in headless mode, got %d", highRiskExecuted.Load())
		}
		foundCode := false
		for _, m := range hlEng.History() {
			for _, p := range m.Content {
				if p.Kind == llm.PartKindToolResult && strings.Contains(p.ToolResultContent, taint.ErrCodeTaintEscalationBlocked) {
					foundCode = true
				}
			}
		}
		if !foundCode {
			t.Fatalf("expected %s in headless tool result after SwitchBranch", taint.ErrCodeTaintEscalationBlocked)
		}
	})
}
