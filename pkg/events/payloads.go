package events

import (
	"encoding/json"
	"fmt"
	"time"
)

// RunStartPayload is the early first-frame payload emitted when a run starts.
type RunStartPayload struct {
	SessionID       string    `json:"session_id"`
	Title           string    `json:"title"`
	WorkspaceDir    string    `json:"workspace_dir"`
	RunID           string    `json:"run_id"`
	Model           string    `json:"model"`
	Effort          string    `json:"effort,omitempty"`
	UltraConcurrent bool      `json:"ultra_concurrent,omitempty"`
	PermissionMode  string    `json:"permission_mode,omitempty"`
	StartedAt       time.Time `json:"started_at,omitempty"`
}

// ContextBreakdown holds the 5 mutually exclusive non-negative token segments
// whose sum must strictly equal UsageUpdatePayload.Used.
type ContextBreakdown struct {
	SystemPromptTokens int64 `json:"system_prompt_tokens"`
	ToolsSchemaTokens  int64 `json:"tools_schema_tokens"`
	HistoryTokens      int64 `json:"history_tokens"`
	ToolOutputsTokens  int64 `json:"tool_outputs_tokens"`
	ActiveTurnTokens   int64 `json:"active_turn_tokens"`
}

// Total returns the sum of the 5 mutually exclusive segments.
func (b ContextBreakdown) Total() int64 {
	return b.SystemPromptTokens +
		b.ToolsSchemaTokens +
		b.HistoryTokens +
		b.ToolOutputsTokens +
		b.ActiveTurnTokens
}

// Validate enforces that all 5 segments and used are non-negative and that their
// sum equals used exactly (preventing double-counting cache subsets).
func (b ContextBreakdown) Validate(used int64) error {
	if used < 0 {
		return fmt.Errorf("%w: used tokens %d must be non-negative", ErrInvalidPayload, used)
	}
	if b.SystemPromptTokens < 0 ||
		b.ToolsSchemaTokens < 0 ||
		b.HistoryTokens < 0 ||
		b.ToolOutputsTokens < 0 ||
		b.ActiveTurnTokens < 0 {
		return fmt.Errorf("%w: context_breakdown segments must be non-negative", ErrInvalidPayload)
	}
	if sum := b.Total(); sum != used {
		return fmt.Errorf("%w: context_breakdown sum %d != used %d", ErrInvalidPayload, sum, used)
	}
	return nil
}

// ComputeHeadroom returns max(0, limit - used).
func ComputeHeadroom(limit, used int64) int64 {
	if limit <= used {
		return 0
	}
	return limit - used
}

// UsageUpdatePayload carries context window occupancy, cache telemetry, and server-reported cost.
// Limit strictly represents the safe input limit U_max (not the physical window C).
type UsageUpdatePayload struct {
	ContextBreakdown ContextBreakdown `json:"context_breakdown"`
	Used             int64            `json:"used"`
	Limit            int64            `json:"limit"`
	HeadroomTokens   int64            `json:"headroom_tokens"`
	PhysicalLimit    int64            `json:"physical_limit,omitempty"`
	CompactThreshold int64            `json:"compact_threshold,omitempty"`
	InputTokens      int64            `json:"input_tokens,omitempty"`
	OutputTokens     int64            `json:"output_tokens,omitempty"`
	ReasoningTokens  int64            `json:"reasoning_tokens,omitempty"`
	TotalTokens      int64            `json:"total_tokens,omitempty"`
	CacheReadTokens  int64            `json:"cache_read_tokens"`
	CacheWriteTokens int64            `json:"cache_write_tokens"`
	CacheHitRatio    float64          `json:"cache_hit_ratio"`
	CacheKnown       bool             `json:"cache_known"`
	CostUSD          float64          `json:"cost_usd"`
	CostKnown        bool             `json:"cost_known"`
	Estimated        bool             `json:"estimated"`
	Currency         string           `json:"currency,omitempty"`
	Model            string           `json:"model,omitempty"`
	DurationMS       int64            `json:"duration_ms,omitempty"`
	PartialHistory   bool             `json:"partial_history,omitempty"`
}

// Validate checks UsageUpdatePayload mathematical invariants.
func (u UsageUpdatePayload) Validate() error {
	if err := u.ContextBreakdown.Validate(u.Used); err != nil {
		return err
	}
	if u.Limit < 0 {
		return fmt.Errorf("%w: limit %d must be non-negative", ErrInvalidPayload, u.Limit)
	}
	if u.HeadroomTokens < 0 {
		return fmt.Errorf("%w: headroom_tokens %d must be non-negative", ErrInvalidPayload, u.HeadroomTokens)
	}
	if u.CacheReadTokens < 0 || u.CacheWriteTokens < 0 {
		return fmt.Errorf("%w: cache token counts must be non-negative", ErrInvalidPayload)
	}
	return nil
}

// SourceRef describes a citation/reference source attached to a step update.
// URLs must pass IsSafeSourceURL (http:// or https:// only).
type SourceRef struct {
	Title    string `json:"title,omitempty"`
	URL      string `json:"url"`
	Snippet  string `json:"snippet,omitempty"`
	MimeType string `json:"mime_type,omitempty"`
}

// CapabilityChange captures on-demand capability activation/deactivation changes.
type CapabilityChange struct {
	Activated   []string `json:"activated,omitempty"`
	Deactivated []string `json:"deactivated,omitempty"`
	Active      []string `json:"active,omitempty"`
}

// ArtifactsUpdate carries incremental artifact additions/updates/removals within step.update.
type ArtifactsUpdate struct {
	Added   []ArtifactUpsertPayload `json:"added,omitempty"`
	Updated []ArtifactUpsertPayload `json:"updated,omitempty"`
	Removed []string                `json:"removed,omitempty"`
}

// TreeUpdate notifies clients of DAG branch or HEAD changes without polling.
type TreeUpdate struct {
	SessionID     string `json:"session_id,omitempty"`
	HeadEntryID   string `json:"head_entry_id,omitempty"`
	BranchName    string `json:"branch_name,omitempty"`
	ParentEntryID string `json:"parent_entry_id,omitempty"`
	EntryID       string `json:"entry_id,omitempty"`
}

// SessionMetaUpdate notifies clients of session metadata changes via step.update.
type SessionMetaUpdate struct {
	SessionID  string   `json:"session_id,omitempty"`
	Title      *string  `json:"title,omitempty"`
	Pinned     *bool    `json:"pinned,omitempty"`
	Archived   *bool    `json:"archived,omitempty"`
	SortOrder  *int64   `json:"sort_order,omitempty"`
	IsPublic   *bool    `json:"is_public,omitempty"`
	Taxonomy   []string `json:"taxonomy,omitempty"`
	Intent     *string  `json:"intent,omitempty"`
	Visibility *string  `json:"visibility,omitempty"`
}

// StepUpdatePayload reports tool call lifecycle, execution phase progress, and
// structured incremental updates (capabilities, sources, artifacts, DAG tree, session metadata).
type StepUpdatePayload struct {
	StepID            string             `json:"step_id,omitempty"`
	ToolCallID        string             `json:"tool_call_id,omitempty"`
	ToolName          string             `json:"tool_name,omitempty"`
	Phase             string             `json:"phase,omitempty"`
	Status            string             `json:"status,omitempty"`
	ArgsSummary       string             `json:"args_summary,omitempty"`
	ResultSummary     string             `json:"result_summary,omitempty"`
	DurationMS        int64              `json:"duration_ms,omitempty"`
	Error             string             `json:"error,omitempty"`
	CapabilityChanged *CapabilityChange  `json:"capability_changed,omitempty"`
	Sources           []SourceRef        `json:"sources,omitempty"`
	ArtifactsUpdate   *ArtifactsUpdate   `json:"artifacts_update,omitempty"`
	TreeUpdate        *TreeUpdate        `json:"tree_update,omitempty"`
	SessionMetaUpdate *SessionMetaUpdate `json:"session_meta_update,omitempty"`
}

// ArtifactRef is a compact externalized reference replacing oversized payloads (> 64 KiB).
type ArtifactRef struct {
	ID        string `json:"id,omitempty"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
	MimeType  string `json:"mime_type"`
}

// ToolOutputDeltaPayload carries a chunk of streaming tool stdout/stderr or an externalized ArtifactRef.
type ToolOutputDeltaPayload struct {
	ToolCallID  string       `json:"tool_call_id"`
	Stream      string       `json:"stream"`
	Chunk       string       `json:"chunk,omitempty"`
	ChunkIndex  int          `json:"chunk_index"`
	EOF         bool         `json:"eof"`
	ArtifactRef *ArtifactRef `json:"artifact_ref,omitempty"`
}

// ThinkDeltaPayload carries an incremental reasoning text chunk.
type ThinkDeltaPayload struct {
	Delta string `json:"delta"`
	Index int    `json:"index,omitempty"`
}

// ContentDeltaPayload carries an incremental assistant message text chunk.
type ContentDeltaPayload struct {
	Delta string `json:"delta"`
	Index int    `json:"index,omitempty"`
}

// SubagentUpdatePayload reports lightweight/isolated/remote subagent lifecycle and trace progress.
type SubagentUpdatePayload struct {
	SubagentID       string  `json:"subagent_id"`
	ParentAgentID    string  `json:"parent_agent_id,omitempty"`
	Name             string  `json:"name,omitempty"`
	Role             string  `json:"role,omitempty"`
	Isolation        string  `json:"isolation"`
	IsolationBackend string  `json:"isolation_backend,omitempty"`
	Status           string  `json:"status"`
	StepCount        int     `json:"step_count,omitempty"`
	LastActivity     string  `json:"last_activity,omitempty"`
	DurationMS       int64   `json:"duration_ms,omitempty"`
	CacheHitRatio    float64 `json:"cache_hit_ratio,omitempty"`
	Summary          string  `json:"summary,omitempty"`
	Error            string  `json:"error,omitempty"`
}

// TaskItem represents one task in the active run task list.
type TaskItem struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"`
	Note   string `json:"note,omitempty"`
}

// TaskSyncPayload synchronizes the full current task list.
type TaskSyncPayload struct {
	Tasks    []TaskItem `json:"tasks"`
	Revision uint64     `json:"revision,omitempty"`
}

// ArtifactUpsertPayload creates or updates an artifact card or reference.
type ArtifactUpsertPayload struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	Title     string         `json:"title,omitempty"`
	MimeType  string         `json:"mime_type,omitempty"`
	URL       string         `json:"url,omitempty"`
	SHA256    string         `json:"sha256,omitempty"`
	SizeBytes int64          `json:"size_bytes,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

// CompactionNoticePayload notifies clients of automatic or manual context compaction state.
type CompactionNoticePayload struct {
	Phase        CompactionPhase `json:"phase"`
	Stage        string          `json:"stage,omitempty"`
	TokensBefore int64           `json:"tokens_before,omitempty"`
	TokensAfter  int64           `json:"tokens_after,omitempty"`
	TokensSaved  int64           `json:"tokens_saved,omitempty"`
	Focus        string          `json:"focus,omitempty"`
	Error        string          `json:"error,omitempty"`
}

// NoticePayload conveys non-fatal runtime notices or graceful degradation alerts.
type NoticePayload struct {
	Level   string         `json:"level"`
	Code    string         `json:"code,omitempty"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

// AskUserOption represents a selectable answer option within a clarification question.
type AskUserOption struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
	Recommended bool   `json:"recommended,omitempty"`
}

// AskUserQuestion represents one structured question in an ask_user.request payload.
type AskUserQuestion struct {
	ID          string          `json:"id"`
	Prompt      string          `json:"prompt"`
	MultiSelect bool            `json:"multi_select,omitempty"`
	AllowOther  bool            `json:"allow_other,omitempty"`
	Options     []AskUserOption `json:"options"`
}

// AskUserRequestPayload pauses a run for structured user clarification (1..8 questions).
type AskUserRequestPayload struct {
	RequestID string            `json:"request_id"`
	Title     string            `json:"title,omitempty"`
	Questions []AskUserQuestion `json:"questions"`
	ExpiresAt *time.Time        `json:"expires_at,omitempty"`
}

// ApprovalItem describes one pending action or resource requiring approval.
type ApprovalItem struct {
	ID        string `json:"id"`
	Resource  string `json:"resource,omitempty"`
	Action    string `json:"action"`
	Scope     string `json:"scope,omitempty"`
	RiskLevel string `json:"risk_level,omitempty"`
	Summary   string `json:"summary,omitempty"`
}

// ApprovalRequestPayload pauses execution for high-risk operation approval.
type ApprovalRequestPayload struct {
	RequestID    string         `json:"request_id"`
	ToolCallID   string         `json:"tool_call_id,omitempty"`
	ToolName     string         `json:"tool_name,omitempty"`
	Reason       string         `json:"reason,omitempty"`
	RiskLevel    string         `json:"risk_level,omitempty"`
	TaintSources []string       `json:"taint_sources,omitempty"`
	Items        []ApprovalItem `json:"items,omitempty"`
	TTLSeconds   int            `json:"ttl_seconds,omitempty"`
	ExpiresAt    *time.Time     `json:"expires_at,omitempty"`
}

// SteerEventPayload notifies subscribers about live steering lifecycle transitions.
type SteerEventPayload struct {
	Phase      SteerPhase `json:"phase"`
	MessageIDs []string   `json:"message_ids,omitempty"`
	Summary    string     `json:"summary,omitempty"`
}

// RunDonePayload is the terminal event payload for a successfully completed run.
type RunDonePayload struct {
	RunID          string              `json:"run_id"`
	SessionID      string              `json:"session_id"`
	StopReason     string              `json:"stop_reason"`
	LeafEntryID    string              `json:"leaf_entry_id,omitempty"`
	TurnsUsed      int                 `json:"turns_used,omitempty"`
	ToolsUsed      int                 `json:"tools_used,omitempty"`
	DurationMS     int64               `json:"duration_ms,omitempty"`
	GuardExhausted bool                `json:"guard_exhausted,omitempty"`
	Usage          *UsageUpdatePayload `json:"usage,omitempty"`
}

// RunErrorPayload is the terminal event payload for a failed or interrupted run.
type RunErrorPayload struct {
	Code         string         `json:"code"`
	Message      string         `json:"message"`
	PartialSaved bool           `json:"partial_saved"`
	Resumable    bool           `json:"resumable"`
	LeafEntryID  string         `json:"leaf_entry_id,omitempty"`
	Details      map[string]any `json:"details,omitempty"`
}

// SnapshotPayload delivers a full baseline or catch-up state snapshot.
type SnapshotPayload struct {
	Reason             SnapshotReason          `json:"reason"`
	SessionID          string                  `json:"session_id"`
	RunID              string                  `json:"run_id,omitempty"`
	LastSeq            uint64                  `json:"last_seq"`
	Status             string                  `json:"status,omitempty"`
	Title              string                  `json:"title,omitempty"`
	WorkspaceDir       string                  `json:"workspace_dir,omitempty"`
	HeadEntryID        string                  `json:"head_entry_id,omitempty"`
	ContentRev         int64                   `json:"content_rev,omitempty"`
	Tasks              []TaskItem              `json:"tasks,omitempty"`
	Subagents          []SubagentUpdatePayload `json:"subagents,omitempty"`
	Artifacts          []ArtifactUpsertPayload `json:"artifacts,omitempty"`
	ActiveCapabilities []string                `json:"active_capabilities,omitempty"`
	Usage              *UsageUpdatePayload     `json:"usage,omitempty"`
	State              json.RawMessage         `json:"state,omitempty"`
}
