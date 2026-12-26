package gagtest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/spi"
)

// ErrFakeInjected is returned deterministically when ModeFake encounters the "error" keyword.
var ErrFakeInjected = errors.New("gagtest: deterministic injected fake error")

// KeywordHandler executes a deterministic fake turn workflow for a registered keyword.
type KeywordHandler func(ctx context.Context, tc gag.FakeTurnContext) (react.StopReason, error)

// ModeFake is a zero-network deterministic keyword-driven fake engine supporting all
// canonical interactive E2E workflows (ask_user, approval, spawn_subagent/subagent,
// tool, compact, error, slow-cancel, custom_event) plus custom host keyword rules (FUN-141 §2.3).
type ModeFake struct {
	mu           sync.RWMutex
	slowInterval time.Duration
	customRules  map[string]KeywordHandler
}

// NewModeFake constructs a ModeFake engine with fast deterministic timings suitable for CI.
func NewModeFake() *ModeFake {
	return &ModeFake{
		slowInterval: 5 * time.Millisecond,
		customRules:  make(map[string]KeywordHandler),
	}
}

// WithSlowCancelInterval configures the tick interval emitted during "slow-cancel" runs.
func (m *ModeFake) WithSlowCancelInterval(d time.Duration) *ModeFake {
	if d > 0 {
		m.mu.Lock()
		m.slowInterval = d
		m.mu.Unlock()
	}
	return m
}

// RegisterKeyword registers a host-specific deterministic keyword trigger.
func (m *ModeFake) RegisterKeyword(keyword string, handler KeywordHandler) {
	kw := strings.ToLower(strings.TrimSpace(keyword))
	if kw == "" || handler == nil {
		return
	}
	m.mu.Lock()
	m.customRules[kw] = handler
	m.mu.Unlock()
}

// Handle implements gag.FakeTurnHandler for injection via gag.WithModeFake(mf.Handle).
func (m *ModeFake) Handle(ctx context.Context, tc gag.FakeTurnContext) (react.StopReason, error) {
	lower := strings.ToLower(strings.TrimSpace(tc.Prompt))

	// Emit mandatory canonical run.start frame first.
	if err := tc.Emit(events.EventRunStart, events.RunStartPayload{
		SessionID:      tc.SessionID,
		Title:          tc.Title,
		WorkspaceDir:   tc.WorkspaceDir,
		RunID:          tc.RunID,
		Model:          tc.Model,
		Effort:         string(spi.EffortMedium),
		PermissionMode: string(spi.PermissionWorkspaceWrite),
		StartedAt:      time.Now().UTC(),
	}); err != nil {
		return react.StopError, err
	}

	// Check custom host-registered keywords first.
	m.mu.RLock()
	for kw, fn := range m.customRules {
		if strings.Contains(lower, kw) {
			m.mu.RUnlock()
			return fn(ctx, tc)
		}
	}
	slowTick := m.slowInterval
	m.mu.RUnlock()

	switch {
	case strings.Contains(lower, "slow-cancel"):
		return m.runSlowCancel(ctx, tc, slowTick)
	case strings.Contains(lower, "ask_user"):
		return m.runAskUser(ctx, tc)
	case strings.Contains(lower, "approval"):
		return m.runApproval(ctx, tc)
	case strings.Contains(lower, "spawn_subagent"), strings.Contains(lower, "subagent"):
		return m.runSubagent(ctx, tc)
	case strings.Contains(lower, "compact"):
		return m.runCompact(ctx, tc)
	case strings.Contains(lower, "tool"):
		return m.runTool(ctx, tc)
	case strings.Contains(lower, "custom_event"):
		return m.runCustomEvent(ctx, tc)
	case strings.Contains(lower, "error"):
		return react.StopError, ErrFakeInjected
	default:
		return m.runDefault(ctx, tc)
	}
}

func (m *ModeFake) runAskUser(ctx context.Context, tc gag.FakeTurnContext) (react.StopReason, error) {
	req := events.AskUserRequestPayload{
		RequestID: "ask-" + tc.RunID,
		Title:     "Clarification Required",
		Questions: []events.AskUserQuestion{{
			ID:     "q1",
			Prompt: "Which environment should be targeted?",
			Options: []events.AskUserOption{
				{ID: "staging", Label: "Staging", Recommended: true},
				{ID: "prod", Label: "Production"},
			},
		}},
	}
	ans, err := tc.WaitAskUser(ctx, req)
	if err != nil {
		return react.StopCancelled, err
	}

	reply := fmt.Sprintf("Proceeding with user answer: text=%q answers=%v", ans.Text, ans.Answers)
	_ = tc.Emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: reply})
	tc.RecordUsage(canonicalUsagePayload(tc.Model, 120, 30))
	return react.StopCompleted, nil
}

func (m *ModeFake) runApproval(ctx context.Context, tc gag.FakeTurnContext) (react.StopReason, error) {
	req := events.ApprovalRequestPayload{
		RequestID:  "appr-" + tc.RunID,
		ToolCallID: "call-approval-1",
		ToolName:   "workspace.exec",
		Reason:     "High-risk shell operation requires explicit approval",
		RiskLevel:  "high",
		Items: []events.ApprovalItem{{
			ID:        "item-1",
			Resource:  "workspace",
			Action:    "execute_command",
			RiskLevel: "high",
			Summary:   "Run verification command",
		}},
	}
	dec, err := tc.WaitApproval(ctx, req)
	if err != nil {
		return react.StopCancelled, err
	}

	status := "completed"
	msg := "Approved action executed cleanly."
	if dec.Decision == policy.ApprovalDeny || dec.Decision == policy.ApprovalDenyWithFeedback {
		status = "denied"
		msg = "Action skipped because approval was denied."
		if dec.Feedback != "" {
			msg += " Feedback: " + dec.Feedback
		}
	}
	_ = tc.Emit(events.EventStepUpdate, events.StepUpdatePayload{
		ToolCallID:    req.ToolCallID,
		ToolName:      req.ToolName,
		Phase:         "pass3.tool",
		Status:        status,
		ResultSummary: msg,
	})
	_ = tc.Emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: msg})
	tc.RecordUsage(canonicalUsagePayload(tc.Model, 140, 25))
	return react.StopCompleted, nil
}

func (m *ModeFake) runSubagent(_ context.Context, tc gag.FakeTurnContext) (react.StopReason, error) {
	subID := "sub-" + tc.RunID
	now := time.Now().UTC()
	tc.UpdateSubagent(gag.SubagentView{
		ID:               subID,
		ParentID:         tc.RunID,
		SessionID:        tc.SessionID,
		RunID:            tc.RunID,
		Name:             "research-worker",
		Role:             "explorer",
		Isolation:        spi.IsolationLightweight,
		IsolationBackend: "goroutine",
		Status:           spi.SubagentStatusRunning,
		StartedAt:        now,
	})
	_ = tc.Emit(events.EventSubagentUpdate, events.SubagentUpdatePayload{
		SubagentID:       subID,
		ParentAgentID:    tc.RunID,
		Name:             "research-worker",
		Role:             "explorer",
		Isolation:        string(spi.IsolationLightweight),
		IsolationBackend: "goroutine",
		Status:           string(spi.SubagentStatusRunning),
	})

	tc.UpdateTasks([]events.TaskItem{
		{ID: "t1", Title: "Inspect repository files", Status: "completed"},
		{ID: "t2", Title: "Summarize findings", Status: "completed"},
	})
	tc.AddArtifact(events.ArtifactUpsertPayload{
		ID:       "art-" + tc.RunID,
		Kind:     "report",
		Title:    "Subagent Diagnostic Summary",
		MimeType: "text/markdown",
	})

	doneAt := time.Now().UTC()
	tc.UpdateSubagent(gag.SubagentView{
		ID:               subID,
		ParentID:         tc.RunID,
		SessionID:        tc.SessionID,
		RunID:            tc.RunID,
		Name:             "research-worker",
		Role:             "explorer",
		Isolation:        spi.IsolationLightweight,
		IsolationBackend: "goroutine",
		Status:           spi.SubagentStatusCompleted,
		Steps:            2,
		DurationMS:       12,
		CacheHitRatio:    0.75,
		Summary:          "Subagent completed deterministic analysis",
		StartedAt:        now,
		FinishedAt:       &doneAt,
	})
	_ = tc.Emit(events.EventSubagentUpdate, events.SubagentUpdatePayload{
		SubagentID:       subID,
		ParentAgentID:    tc.RunID,
		Name:             "research-worker",
		Role:             "explorer",
		Isolation:        string(spi.IsolationLightweight),
		IsolationBackend: "goroutine",
		Status:           string(spi.SubagentStatusCompleted),
		StepCount:        2,
		DurationMS:       12,
		CacheHitRatio:    0.75,
		Summary:          "Subagent completed deterministic analysis",
	})

	_ = tc.Emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "Subagent report ready."})
	tc.RecordUsage(canonicalUsagePayload(tc.Model, 200, 40))
	return react.StopCompleted, nil
}

func (m *ModeFake) runTool(_ context.Context, tc gag.FakeTurnContext) (react.StopReason, error) {
	callID := "call-fake-1"
	_ = tc.Emit(events.EventStepUpdate, events.StepUpdatePayload{
		ToolCallID: callID,
		ToolName:   "fake_inspect",
		Phase:      "pass3.tool",
		Status:     "running",
	})
	_ = tc.Emit(events.EventToolOutputDelta, events.ToolOutputDeltaPayload{
		ToolCallID: callID,
		Stream:     "stdout",
		Chunk:      "inspected 3 items cleanly\n",
		ChunkIndex: 0,
		EOF:        true,
	})
	_ = tc.Emit(events.EventStepUpdate, events.StepUpdatePayload{
		ToolCallID:    callID,
		ToolName:      "fake_inspect",
		Phase:         "pass3.tool",
		Status:        "completed",
		ResultSummary: "inspected 3 items cleanly",
		DurationMS:    4,
	})
	_ = tc.Emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "Tool completed cleanly."})
	tc.RecordUsage(canonicalUsagePayload(tc.Model, 150, 20))
	return react.StopCompleted, nil
}

func (m *ModeFake) runCompact(_ context.Context, tc gag.FakeTurnContext) (react.StopReason, error) {
	_ = tc.Emit(events.EventCompactionNotice, events.CompactionNoticePayload{
		Phase:        events.CompactionPhaseStart,
		Stage:        "stage2",
		TokensBefore: 12000,
		Focus:        "deterministic-compact",
	})
	sum := sha256.Sum256([]byte("compact-" + tc.RunID))
	tc.RecordCompaction(12000, 3200, "stage2", hex.EncodeToString(sum[:8]))
	_ = tc.Emit(events.EventCompactionNotice, events.CompactionNoticePayload{
		Phase:        events.CompactionPhaseDone,
		Stage:        "stage2",
		TokensBefore: 12000,
		TokensAfter:  3200,
		TokensSaved:  8800,
		Focus:        "deterministic-compact",
	})
	_ = tc.Emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "Context compacted cleanly."})
	tc.RecordUsage(canonicalUsagePayload(tc.Model, 3200, 18))
	return react.StopCompleted, nil
}

func (m *ModeFake) runCustomEvent(_ context.Context, tc gag.FakeTurnContext) (react.StopReason, error) {
	_ = tc.Emit(events.EventType("custom.gagtest.card"), map[string]any{
		"card_id": "card-" + tc.RunID,
		"kind":    "diagnostic",
		"status":  "ready",
	})
	_ = tc.Emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "Custom event emitted."})
	tc.RecordUsage(canonicalUsagePayload(tc.Model, 90, 15))
	return react.StopCompleted, nil
}

func (m *ModeFake) runSlowCancel(ctx context.Context, tc gag.FakeTurnContext, interval time.Duration) (react.StopReason, error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	idx := 0
	for {
		select {
		case <-ctx.Done():
			return react.StopCancelled, ctx.Err()
		case <-ticker.C:
			idx++
			_ = tc.Emit(events.EventContentDelta, events.ContentDeltaPayload{
				Delta: fmt.Sprintf("chunk-%d ", idx),
				Index: idx,
			})
		}
	}
}

func (m *ModeFake) runDefault(_ context.Context, tc gag.FakeTurnContext) (react.StopReason, error) {
	_ = tc.Emit(events.EventThinkDelta, events.ThinkDeltaPayload{Delta: "analyzing prompt"})
	_ = tc.Emit(events.EventContentDelta, events.ContentDeltaPayload{Delta: "Fake response: " + tc.Prompt})
	tc.RecordUsage(canonicalUsagePayload(tc.Model, 100, 20))
	return react.StopCompleted, nil
}

func canonicalUsagePayload(model string, used, out int64) events.UsageUpdatePayload {
	limit := gag.DefaultContextWindowLimit
	sys := used / 5
	toolsTok := used / 10
	hist := used / 2
	toolOut := used / 10
	active := used - sys - toolsTok - hist - toolOut
	return events.UsageUpdatePayload{
		ContextBreakdown: events.ContextBreakdown{
			SystemPromptTokens: sys,
			ToolsSchemaTokens:  toolsTok,
			HistoryTokens:      hist,
			ToolOutputsTokens:  toolOut,
			ActiveTurnTokens:   active,
		},
		Used:             used,
		Limit:            limit,
		HeadroomTokens:   events.ComputeHeadroom(limit, used),
		InputTokens:      used,
		OutputTokens:     out,
		TotalTokens:      used + out,
		CacheReadTokens:  used / 2,
		CacheWriteTokens: 0,
		CacheHitRatio:    0.5,
		CacheKnown:       true,
		CostUSD:          0.0004,
		CostKnown:        true,
		Model:            model,
	}
}
