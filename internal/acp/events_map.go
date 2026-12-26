package acp

import (
	"encoding/json"
	"strings"
	"sync"
	"time"

	sdk "github.com/coder/acp-go-sdk"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// EventMapper translates pkg/events.EncodedFrame streams into ACP SessionUpdate
// notifications while tracking started tool calls per session.
type EventMapper struct {
	mu          sync.Mutex
	seenTools   map[string]bool
	clientCaps  sdk.ClientCapabilities
	commandFn   func() []sdk.AvailableCommand
	configOptFn func() []sdk.SessionConfigOption
}

// NewEventMapper constructs a stateful per-session mapper from pkg/events to ACP updates.
func NewEventMapper(
	clientCaps sdk.ClientCapabilities,
	commandFn func() []sdk.AvailableCommand,
	configOptFn func() []sdk.SessionConfigOption,
) *EventMapper {
	return &EventMapper{
		seenTools:   make(map[string]bool),
		clientCaps:  clientCaps,
		commandFn:   commandFn,
		configOptFn: configOptFn,
	}
}

// ClassifyToolKind maps a tool name into the closest ACP ToolKind enum.
func ClassifyToolKind(toolName string) sdk.ToolKind {
	name := strings.ToLower(strings.TrimSpace(toolName))
	switch {
	case strings.Contains(name, "read"), strings.Contains(name, "list"), strings.Contains(name, "find"), strings.Contains(name, "stat"), strings.Contains(name, "lsp"):
		return sdk.ToolKindRead
	case strings.Contains(name, "grep"), strings.Contains(name, "search"):
		return sdk.ToolKindSearch
	case strings.Contains(name, "write"), strings.Contains(name, "edit"), strings.Contains(name, "patch"):
		return sdk.ToolKindEdit
	case strings.Contains(name, "delete"), strings.Contains(name, "remove"), strings.Contains(name, "rm"):
		return sdk.ToolKindDelete
	case strings.Contains(name, "move"), strings.Contains(name, "rename"):
		return sdk.ToolKindMove
	case strings.Contains(name, "exec"), strings.Contains(name, "bash"), strings.Contains(name, "shell"), strings.Contains(name, "terminal"), strings.Contains(name, "run"):
		return sdk.ToolKindExecute
	case strings.Contains(name, "think"), strings.Contains(name, "plan"), strings.Contains(name, "task"):
		return sdk.ToolKindThink
	case strings.Contains(name, "fetch"), strings.Contains(name, "http"), strings.Contains(name, "web"):
		return sdk.ToolKindFetch
	case strings.Contains(name, "mode"):
		return sdk.ToolKindSwitchMode
	default:
		return sdk.ToolKindOther
	}
}

// MapToolStatus normalizes internal step status strings into ACP ToolCallStatus.
func MapToolStatus(status string) sdk.ToolCallStatus {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pending", "queued", "awaiting_approval":
		return sdk.ToolCallStatusPending
	case "running", "in_progress", "started", "active":
		return sdk.ToolCallStatusInProgress
	case "completed", "done", "ok", "succeeded", "success":
		return sdk.ToolCallStatusCompleted
	case "failed", "error", "denied", "cancelled", "canceled":
		return sdk.ToolCallStatusFailed
	default:
		return sdk.ToolCallStatusInProgress
	}
}

// MapPlanStatus normalizes internal task status into ACP PlanEntryStatus.
func MapPlanStatus(status string) sdk.PlanEntryStatus {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "done", "finished":
		return sdk.PlanEntryStatusCompleted
	case "in_progress", "running", "active":
		return sdk.PlanEntryStatusInProgress
	default:
		return sdk.PlanEntryStatusPending
	}
}

// MapFrame translates one pkg/events.EncodedFrame into zero or more ACP SessionUpdate notifications.
func (m *EventMapper) MapFrame(frame *events.EncodedFrame) ([]sdk.SessionUpdate, error) {
	if frame == nil {
		return nil, nil
	}
	switch frame.Type {
	case events.EventContentDelta:
		var p events.ContentDeltaPayload
		if err := json.Unmarshal(frame.RawJSON, &p); err != nil {
			return nil, err
		}
		return []sdk.SessionUpdate{sdk.UpdateAgentMessageText(p.Delta)}, nil

	case events.EventThinkDelta:
		var p events.ThinkDeltaPayload
		if err := json.Unmarshal(frame.RawJSON, &p); err != nil {
			return nil, err
		}
		return []sdk.SessionUpdate{sdk.UpdateAgentThoughtText(p.Delta)}, nil

	case events.EventStepUpdate:
		var p events.StepUpdatePayload
		if err := json.Unmarshal(frame.RawJSON, &p); err != nil {
			return nil, err
		}
		return m.mapStepUpdate(p), nil

	case events.EventToolOutputDelta:
		var p events.ToolOutputDeltaPayload
		if err := json.Unmarshal(frame.RawJSON, &p); err != nil {
			return nil, err
		}
		if p.ToolCallID == "" {
			return nil, nil
		}
		var content []sdk.ToolCallContent
		if p.Chunk != "" {
			content = append(content, sdk.ToolContent(sdk.TextBlock(p.Chunk)))
		}
		if p.ArtifactRef != nil && p.ArtifactRef.URL != "" {
			content = append(content, sdk.ToolContent(sdk.ResourceLinkBlock(p.ArtifactRef.ID, p.ArtifactRef.URL)))
		}
		opts := []sdk.ToolCallUpdateOpt{sdk.WithUpdateStatus(sdk.ToolCallStatusInProgress)}
		if len(content) > 0 {
			opts = append(opts, sdk.WithUpdateContent(content))
		}
		return []sdk.SessionUpdate{sdk.UpdateToolCall(sdk.ToolCallId(p.ToolCallID), opts...)}, nil

	case events.EventTaskSync:
		var p events.TaskSyncPayload
		if err := json.Unmarshal(frame.RawJSON, &p); err != nil {
			return nil, err
		}
		entries := make([]sdk.PlanEntry, 0, len(p.Tasks))
		for _, t := range p.Tasks {
			desc := t.Title
			if t.Note != "" {
				desc = desc + " (" + t.Note + ")"
			}
			entries = append(entries, sdk.PlanEntry{
				Content:  desc,
				Priority: sdk.PlanEntryPriorityMedium,
				Status:   MapPlanStatus(t.Status),
			})
		}
		return []sdk.SessionUpdate{sdk.UpdatePlan(entries...)}, nil

	case events.EventUsageUpdate:
		var p events.UsageUpdatePayload
		if err := json.Unmarshal(frame.RawJSON, &p); err != nil {
			return nil, err
		}
		u := &sdk.SessionUsageUpdate{
			Used: p.Used,
			Size: p.Limit,
		}
		if p.CostKnown {
			currency := p.Currency
			if currency == "" {
				currency = "USD"
			}
			u.Cost = &sdk.Cost{
				Amount:   p.CostUSD,
				Currency: currency,
			}
		}
		if p.CacheKnown {
			u.Meta = makeMeta(map[string]any{
				"cacheReadTokens":  p.CacheReadTokens,
				"cacheWriteTokens": p.CacheWriteTokens,
				"cacheHitRatio":    p.CacheHitRatio,
			})
		}
		return []sdk.SessionUpdate{{UsageUpdate: u}}, nil

	case events.EventRunStart:
		var p events.RunStartPayload
		if err := json.Unmarshal(frame.RawJSON, &p); err != nil {
			return nil, err
		}
		var out []sdk.SessionUpdate
		info := &sdk.SessionSessionInfoUpdate{}
		hasInfo := false
		if p.Title != "" {
			info.Title = sdk.PatchSet(p.Title)
			hasInfo = true
		}
		if !p.StartedAt.IsZero() {
			info.UpdatedAt = sdk.PatchSet(p.StartedAt.UTC().Format(time.RFC3339))
			hasInfo = true
		}
		if p.WorkspaceDir != "" || p.RunID != "" {
			info.Meta = sdk.PatchSet(makeMeta(map[string]any{
				"workspaceDir": p.WorkspaceDir,
				"runId":        p.RunID,
			}))
			hasInfo = true
		}
		if hasInfo {
			out = append(out, sdk.SessionUpdate{SessionInfoUpdate: info})
		}
		if p.PermissionMode != "" {
			if parsed, err := spi.ParsePermissionMode(p.PermissionMode); err == nil {
				out = append(out, sdk.SessionUpdate{
					CurrentModeUpdate: &sdk.SessionCurrentModeUpdate{
						CurrentModeId: sdk.SessionModeId(parsed),
					},
				})
			}
		}
		return out, nil

	case events.EventArtifactUpsert:
		var p events.ArtifactUpsertPayload
		if err := json.Unmarshal(frame.RawJSON, &p); err != nil {
			return nil, err
		}
		title := p.Title
		if title == "" {
			title = p.ID
		}
		if p.URL != "" {
			return []sdk.SessionUpdate{
				sdk.UpdateToolCall(
					sdk.ToolCallId("artifact-"+p.ID),
					sdk.WithUpdateTitle(title),
					sdk.WithUpdateStatus(sdk.ToolCallStatusCompleted),
					sdk.WithUpdateContent([]sdk.ToolCallContent{
						sdk.ToolContent(sdk.ResourceLinkBlock(title, p.URL)),
					}),
				),
			}, nil
		}
		return nil, nil

	case events.EventSnapshot:
		var p events.SnapshotPayload
		if err := json.Unmarshal(frame.RawJSON, &p); err != nil {
			return nil, err
		}
		var out []sdk.SessionUpdate
		if p.Title != "" || p.HeadEntryID != "" {
			metaMap := map[string]any{}
			if p.WorkspaceDir != "" {
				metaMap["workspaceDir"] = p.WorkspaceDir
			}
			if p.HeadEntryID != "" {
				metaMap["headEntryId"] = p.HeadEntryID
			}
			info := &sdk.SessionSessionInfoUpdate{Meta: sdk.PatchSet(makeMeta(metaMap))}
			if p.Title != "" {
				info.Title = sdk.PatchSet(p.Title)
			}
			out = append(out, sdk.SessionUpdate{SessionInfoUpdate: info})
		}
		if len(p.Tasks) > 0 {
			entries := make([]sdk.PlanEntry, 0, len(p.Tasks))
			for _, t := range p.Tasks {
				entries = append(entries, sdk.PlanEntry{
					Content:  t.Title,
					Priority: sdk.PlanEntryPriorityMedium,
					Status:   MapPlanStatus(t.Status),
				})
			}
			out = append(out, sdk.UpdatePlan(entries...))
		}
		if p.Usage != nil {
			u := &sdk.SessionUsageUpdate{Used: p.Usage.Used, Size: p.Usage.Limit}
			if p.Usage.CostKnown {
				cur := p.Usage.Currency
				if cur == "" {
					cur = "USD"
				}
				u.Cost = &sdk.Cost{Amount: p.Usage.CostUSD, Currency: cur}
			}
			out = append(out, sdk.SessionUpdate{UsageUpdate: u})
		}
		return out, nil

	case events.EventCompactionNotice:
		var p events.CompactionNoticePayload
		if err := json.Unmarshal(frame.RawJSON, &p); err != nil {
			return nil, err
		}
		if m.clientCaps.Session != nil && m.clientCaps.Session.Notices != nil {
			return []sdk.SessionUpdate{{
				Notice: &sdk.SessionUpdateNotice{
					Title:    "context compaction " + string(p.Phase),
					Severity: sdk.NoticeSeverityInfo,
					Meta: makeMeta(map[string]any{
						"phase":        string(p.Phase),
						"tokensBefore": p.TokensBefore,
						"tokensAfter":  p.TokensAfter,
						"tokensSaved":  p.TokensSaved,
					}),
				},
			}}, nil
		}
		return nil, nil

	case events.EventNotice:
		var p events.NoticePayload
		if err := json.Unmarshal(frame.RawJSON, &p); err != nil {
			return nil, err
		}
		if m.clientCaps.Session != nil && m.clientCaps.Session.Notices != nil {
			return []sdk.SessionUpdate{{
				Notice: &sdk.SessionUpdateNotice{
					Title:    p.Message,
					Severity: sdk.NoticeSeverityInfo,
					Meta: makeMeta(map[string]any{
						"level": p.Level,
						"code":  p.Code,
					}),
				},
			}}, nil
		}
		return nil, nil

	case events.EventSubagentUpdate:
		var p events.SubagentUpdatePayload
		if err := json.Unmarshal(frame.RawJSON, &p); err != nil {
			return nil, err
		}
		tcID := sdk.ToolCallId("subagent-" + p.SubagentID)
		title := p.Name
		if title == "" {
			title = "subagent " + p.SubagentID
		}
		m.mu.Lock()
		seen := m.seenTools[string(tcID)]
		if !seen {
			m.seenTools[string(tcID)] = true
		}
		m.mu.Unlock()
		if !seen {
			return []sdk.SessionUpdate{
				sdk.StartToolCall(
					tcID,
					title,
					sdk.WithStartName("subagent"),
					sdk.WithStartKind(sdk.ToolKindOther),
					sdk.WithStartStatus(MapToolStatus(p.Status)),
				),
			}, nil
		}
		opts := []sdk.ToolCallUpdateOpt{sdk.WithUpdateStatus(MapToolStatus(p.Status))}
		if p.Summary != "" {
			opts = append(opts, sdk.WithUpdateContent([]sdk.ToolCallContent{
				sdk.ToolContent(sdk.TextBlock(p.Summary)),
			}))
		}
		return []sdk.SessionUpdate{sdk.UpdateToolCall(tcID, opts...)}, nil

	default:
		return nil, nil
	}
}

func (m *EventMapper) mapStepUpdate(p events.StepUpdatePayload) []sdk.SessionUpdate {
	var out []sdk.SessionUpdate

	if p.ToolCallID != "" {
		tcID := sdk.ToolCallId(p.ToolCallID)
		kind := ClassifyToolKind(p.ToolName)
		status := MapToolStatus(p.Status)
		title := p.ToolName
		if title == "" {
			title = p.StepID
		}
		if p.ArgsSummary != "" {
			title = title + ": " + p.ArgsSummary
		}

		m.mu.Lock()
		seen := m.seenTools[p.ToolCallID]
		isStart := !seen && (strings.EqualFold(p.Phase, "start") || status == sdk.ToolCallStatusPending || status == sdk.ToolCallStatusInProgress)
		if isStart || !seen {
			m.seenTools[p.ToolCallID] = true
		}
		m.mu.Unlock()

		if isStart {
			opts := []sdk.ToolCallStartOpt{
				sdk.WithStartKind(kind),
				sdk.WithStartStatus(status),
			}
			if p.ToolName != "" {
				opts = append(opts, sdk.WithStartName(p.ToolName))
			}
			if p.ArgsSummary != "" {
				opts = append(opts, sdk.WithStartRawInput(map[string]any{"summary": p.ArgsSummary}))
			}
			out = append(out, sdk.StartToolCall(tcID, title, opts...))
		} else {
			opts := []sdk.ToolCallUpdateOpt{
				sdk.WithUpdateStatus(status),
			}
			if p.ToolName != "" {
				opts = append(opts, sdk.WithUpdateName(p.ToolName), sdk.WithUpdateKind(kind))
			}
			var content []sdk.ToolCallContent
			if p.ResultSummary != "" {
				content = append(content, sdk.ToolContent(sdk.TextBlock(p.ResultSummary)))
			}
			if p.Error != "" {
				content = append(content, sdk.ToolContent(sdk.TextBlock("error: "+p.Error)))
			}
			if p.ArtifactsUpdate != nil {
				for _, art := range p.ArtifactsUpdate.Added {
					if art.URL != "" {
						content = append(content, sdk.ToolContent(sdk.ResourceLinkBlock(art.Title, art.URL)))
					}
				}
			}
			if len(content) > 0 {
				opts = append(opts, sdk.WithUpdateContent(content))
			}
			out = append(out, sdk.UpdateToolCall(tcID, opts...))
		}
	}

	if p.CapabilityChanged != nil && m.commandFn != nil {
		out = append(out, sdk.SessionUpdate{
			AvailableCommandsUpdate: &sdk.SessionAvailableCommandsUpdate{
				AvailableCommands: m.commandFn(),
			},
		})
	}

	if p.SessionMetaUpdate != nil || p.TreeUpdate != nil {
		info := &sdk.SessionSessionInfoUpdate{}
		metaMap := map[string]any{}
		if p.SessionMetaUpdate != nil && p.SessionMetaUpdate.Title != nil {
			info.Title = sdk.PatchSet(*p.SessionMetaUpdate.Title)
		}
		if p.TreeUpdate != nil {
			if p.TreeUpdate.BranchName != "" {
				metaMap["branch"] = p.TreeUpdate.BranchName
			}
			if p.TreeUpdate.HeadEntryID != "" {
				metaMap["headEntryId"] = p.TreeUpdate.HeadEntryID
			}
		}
		if len(metaMap) > 0 {
			info.Meta = sdk.PatchSet(makeMeta(metaMap))
		}
		info.UpdatedAt = sdk.PatchSet(time.Now().UTC().Format(time.RFC3339))
		out = append(out, sdk.SessionUpdate{SessionInfoUpdate: info})
	}

	return out
}

// MapHistoryReplayEvent converts a persisted read-only history event (including
// post-compaction baselines) into a pure display SessionUpdate with zero side effects.
func MapHistoryReplayEvent(ev HistoryReplayEvent) (sdk.SessionUpdate, bool) {
	switch ev.Kind {
	case "compaction_summary":
		text := ev.Text
		if text == "" {
			return sdk.SessionUpdate{}, false
		}
		return sdk.UpdateAgentMessageText("[Compacted Context Summary]\n" + text), true
	case "user_message":
		return sdk.UpdateUserMessageText(ev.Text), true
	case "agent_message":
		return sdk.UpdateAgentMessageText(ev.Text), true
	case "agent_thought":
		return sdk.UpdateAgentThoughtText(ev.Text), true
	case "tool_call":
		kind := ev.ToolKind
		if kind == "" {
			kind = ClassifyToolKind(ev.ToolName)
		}
		status := ev.Status
		if status == "" {
			status = sdk.ToolCallStatusCompleted
		}
		title := ev.Title
		if title == "" {
			title = ev.ToolName
		}
		opts := []sdk.ToolCallStartOpt{
			sdk.WithStartKind(kind),
			sdk.WithStartStatus(status),
		}
		if ev.ToolName != "" {
			opts = append(opts, sdk.WithStartName(ev.ToolName))
		}
		if len(ev.RawInput) > 0 {
			opts = append(opts, sdk.WithStartRawInput(ev.RawInput))
		}
		if len(ev.Locations) > 0 {
			locs := make([]sdk.ToolCallLocation, 0, len(ev.Locations))
			for _, l := range ev.Locations {
				loc := sdk.ToolCallLocation{Path: l.Path}
				if l.Line > 0 {
					line := l.Line
					loc.Line = &line
				}
				locs = append(locs, loc)
			}
			opts = append(opts, sdk.WithStartLocations(locs))
		}
		return sdk.StartToolCall(sdk.ToolCallId(ev.ToolCallID), title, opts...), true
	case "tool_call_update":
		status := ev.Status
		if status == "" {
			status = sdk.ToolCallStatusCompleted
		}
		opts := []sdk.ToolCallUpdateOpt{sdk.WithUpdateStatus(status)}
		var content []sdk.ToolCallContent
		if ev.Text != "" {
			content = append(content, sdk.ToolContent(sdk.TextBlock(ev.Text)))
		}
		for _, d := range ev.Diffs {
			content = append(content, sdk.ToolDiffContent(d.Path, d.NewText, d.OldText))
		}
		if len(content) > 0 {
			opts = append(opts, sdk.WithUpdateContent(content))
		}
		if len(ev.Locations) > 0 {
			locs := make([]sdk.ToolCallLocation, 0, len(ev.Locations))
			for _, l := range ev.Locations {
				loc := sdk.ToolCallLocation{Path: l.Path}
				if l.Line > 0 {
					line := l.Line
					loc.Line = &line
				}
				locs = append(locs, loc)
			}
			opts = append(opts, sdk.WithUpdateLocations(locs))
		}
		if len(ev.RawOutput) > 0 {
			opts = append(opts, sdk.WithUpdateRawOutput(ev.RawOutput))
		}
		return sdk.UpdateToolCall(sdk.ToolCallId(ev.ToolCallID), opts...), true
	case "plan":
		return sdk.UpdatePlan(ev.PlanEntries...), true
	case "session_info":
		info := &sdk.SessionSessionInfoUpdate{}
		if ev.Title != "" {
			info.Title = sdk.PatchSet(ev.Title)
		}
		if !ev.UpdatedAt.IsZero() {
			info.UpdatedAt = sdk.PatchSet(ev.UpdatedAt.UTC().Format(time.RFC3339))
		}
		return sdk.SessionUpdate{SessionInfoUpdate: info}, true
	default:
		return sdk.SessionUpdate{}, false
	}
}
