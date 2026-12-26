package gag

import (
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/peter061112/gag/pkg/compaction"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/policy"
	"github.com/peter061112/gag/pkg/react"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Constants for session metadata, title validation, and typed execution caps.
const (
	MaxSessionTitleRunes      = 128
	DefaultMaxTypedRetries    = 2
	HardMaxTypedRetries       = 5
	TypedOutputToolName       = "__gag_typed_output"
	DefaultModelName          = "default-model"
	DefaultOwnerID            = "default:local"
	DefaultNodeID             = "inproc-node"
	DefaultContextWindowLimit = int64(128_000)
)

// RunStatus represents the canonical lifecycle status of a run in RunSnapshot.
type RunStatus string

const (
	RunStatusRunning         RunStatus = "running"
	RunStatusWaitingApproval RunStatus = "waiting_approval"
	RunStatusWaitingUser     RunStatus = "waiting_user"
	RunStatusCompleted       RunStatus = "completed"
	RunStatusCancelled       RunStatus = "cancelled"
	RunStatusFailed          RunStatus = "failed"
)

// Compatibility aliases aligned with FUN-117 terminology.
const (
	RunRunning         = RunStatusRunning
	RunWaitingApproval = RunStatusWaitingApproval
	RunWaitingUser     = RunStatusWaitingUser
	RunCompleted       = RunStatusCompleted
	RunCancelled       = RunStatusCancelled
	RunFailed          = RunStatusFailed
)

// SessionVisibility enumerates governance sharing visibility states for a session.
type SessionVisibility string

const (
	SessionVisibilityPrivate    SessionVisibility = "private"
	SessionVisibilityShared     SessionVisibility = "shared"
	SessionVisibilityPublic     SessionVisibility = "public"
	SessionVisibilityRestricted SessionVisibility = "restricted"
)

// Valid reports whether v is a recognized SessionVisibility value.
func (v SessionVisibility) Valid() bool {
	switch v {
	case SessionVisibilityPrivate, SessionVisibilityShared, SessionVisibilityPublic, SessionVisibilityRestricted:
		return true
	default:
		return false
	}
}

// ExportFormat selects the serialization format for Session.Export.
type ExportFormat string

const (
	ExportFormatJSONL    ExportFormat = "jsonl"
	ExportFormatMarkdown ExportFormat = "markdown"
	ExportFormatJSON     ExportFormat = "json"
)

// Config specifies baseline runtime configuration for Start / NewRuntime.
type Config struct {
	Model                 string
	ProviderName          string
	Protocol              llm.Protocol
	ModelCapabilities     llm.ModelCapabilities
	CompactionOptions     compaction.PolicyOptions
	BaseSystemPrompt      string
	WorkspaceDir          string
	Surface               string
	NodeID                string
	DefaultEffort         spi.EffortLevel
	DefaultMaxTurns       int
	DefaultPermissionMode spi.PermissionMode
	LeaseTTL              time.Duration
	LeaseLimits           spi.LeaseLimits
	DataDir               string
}

// SessionSpec describes parameters for creating a new session.
type SessionSpec struct {
	ID           string            `json:"id,omitempty"`
	Title        string            `json:"title,omitempty"`
	WorkspaceDir string            `json:"workspace_dir,omitempty"`
	Model        string            `json:"model,omitempty"`
	Tags         []string          `json:"tags,omitempty"`
	Visibility   SessionVisibility `json:"visibility,omitempty"`
	Intent       string            `json:"intent,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

// SessionMeta holds persistent governance and sidebar metadata for a session.
type SessionMeta struct {
	ID           string            `json:"id"`
	OwnerID      string            `json:"owner_id"`
	Title        string            `json:"title"`
	TitleManual  bool              `json:"title_manual,omitempty"`
	WorkspaceDir string            `json:"workspace_dir,omitempty"`
	Model        string            `json:"model,omitempty"`
	ContentRev   int64             `json:"content_rev"`
	Pinned       bool              `json:"pinned"`
	Archived     bool              `json:"archived"`
	SortOrder    int64             `json:"sort_order"`
	IsPublic     bool              `json:"is_public"`
	Tags         []string          `json:"tags"`
	Intent       string            `json:"intent,omitempty"`
	Visibility   SessionVisibility `json:"visibility"`
	HeadEntryID  string            `json:"head_entry_id,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
	LastActiveAt time.Time         `json:"last_active_at"`
}

func (m *SessionMeta) normalize() {
	if m.Tags == nil {
		m.Tags = make([]string, 0)
	}
	if m.Visibility == "" {
		m.Visibility = SessionVisibilityPrivate
	}
	m.CreatedAt = m.CreatedAt.UTC()
	m.UpdatedAt = m.UpdatedAt.UTC()
	m.LastActiveAt = m.LastActiveAt.UTC()
}

// Clone returns a deep copy of SessionMeta.
func (m SessionMeta) Clone() SessionMeta {
	cp := m
	cp.Tags = nonNilStrings(m.Tags)
	if m.Metadata != nil {
		cp.Metadata = maps.Clone(m.Metadata)
	}
	cp.normalize()
	return cp
}

// MetaPatch specifies explicit partial updates to SessionMeta.
type MetaPatch struct {
	Title      *string            `json:"title,omitempty"`
	Pinned     *bool              `json:"pinned,omitempty"`
	Archived   *bool              `json:"archived,omitempty"`
	SortOrder  *int64             `json:"sort_order,omitempty"`
	IsPublic   *bool              `json:"is_public,omitempty"`
	Tags       *[]string          `json:"tags,omitempty"`
	Intent     *string            `json:"intent,omitempty"`
	Visibility *SessionVisibility `json:"visibility,omitempty"`
}

// SessionFilter controls session listing and filtering.
type SessionFilter struct {
	Pinned   *bool  `json:"pinned,omitempty"`
	Archived *bool  `json:"archived,omitempty"`
	IsPublic *bool  `json:"is_public,omitempty"`
	Tag      string `json:"tag,omitempty"`
	Intent   string `json:"intent,omitempty"`
	Query    string `json:"query,omitempty"`
	Limit    int    `json:"limit,omitempty"`
	Offset   int    `json:"offset,omitempty"`
}

// PromptInput carries input parameters for starting a new turn/run on a Session.
type PromptInput struct {
	RunID           string            `json:"run_id,omitempty"`
	Text            string            `json:"text"`
	Model           string            `json:"model,omitempty"`
	Effort          spi.EffortLevel   `json:"effort,omitempty"`
	UltraConcurrent bool              `json:"ultra_concurrent,omitempty"`
	MaxTurns        int               `json:"max_turns,omitempty"`
	MaxToolCalls    int               `json:"max_tool_calls,omitempty"`
	ActivePaths     []string          `json:"active_paths,omitempty"`
	Metadata        map[string]string `json:"metadata,omitempty"`
}

// ContextUsage reports token consumption, cache metrics, and context occupancy.
type ContextUsage struct {
	ContextBreakdown events.ContextBreakdown `json:"context_breakdown"`
	Used             int64                   `json:"used"`
	Limit            int64                   `json:"limit"`
	HeadroomTokens   int64                   `json:"headroom_tokens"`
	WindowRatio      float64                 `json:"window_ratio"`
	InputTokens      int64                   `json:"input_tokens"`
	OutputTokens     int64                   `json:"output_tokens"`
	ReasoningTokens  int64                   `json:"reasoning_tokens"`
	TotalTokens      int64                   `json:"total_tokens"`
	CacheReadTokens  int64                   `json:"cache_read_tokens"`
	CacheWriteTokens int64                   `json:"cache_write_tokens"`
	CacheHitRatio    float64                 `json:"cache_hit_ratio"`
	CacheKnown       bool                    `json:"cache_known"`
	CostUSD          float64                 `json:"cost_usd"`
	CostKnown        bool                    `json:"cost_known"`
}

// CompactionStats summarizes context compaction history and reclaimed tokens.
type CompactionStats struct {
	TriggerCount    int        `json:"trigger_count"`
	TokensReclaimed int64      `json:"tokens_reclaimed"`
	LastSummaryHash string     `json:"last_summary_hash,omitempty"`
	CompactionEpoch int        `json:"compaction_epoch"`
	LastStage       string     `json:"last_stage,omitempty"`
	LastCompactedAt *time.Time `json:"last_compacted_at,omitempty"`
}

// ExecutionSummary summarizes high-level execution metrics for a run.
type ExecutionSummary struct {
	Status     RunStatus        `json:"status"`
	StopReason react.StopReason `json:"stop_reason,omitempty"`
	TurnsUsed  int              `json:"turns_used"`
	ToolsUsed  int              `json:"tools_used"`
	DurationMS int64            `json:"duration_ms"`
	FinalText  string           `json:"final_text,omitempty"`
}

// SubagentStep captures one step trace entry executed inside a subagent.
type SubagentStep struct {
	Index      int       `json:"index"`
	Action     string    `json:"action"`
	Status     string    `json:"status"`
	Summary    string    `json:"summary,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
}

// SubagentView is the canonical isomorphic view of a subagent node shared by
// Session.Subagents(), Session.Subagent(id), and RunSnapshot.SubagentTree.
type SubagentView struct {
	ID               string                `json:"id"`
	ParentID         string                `json:"parent_id,omitempty"`
	SessionID        string                `json:"session_id"`
	RunID            string                `json:"run_id,omitempty"`
	Name             string                `json:"name,omitempty"`
	Role             string                `json:"role,omitempty"`
	Isolation        spi.SubagentIsolation `json:"isolation"`
	IsolationBackend string                `json:"isolation_backend,omitempty"`
	Status           spi.SubagentStatus    `json:"status"`
	NodeID           string                `json:"node_id,omitempty"`
	PID              int                   `json:"pid,omitempty"`
	Steps            int                   `json:"steps"`
	StepTrace        []SubagentStep        `json:"step_trace"`
	DurationMS       int64                 `json:"duration_ms"`
	CacheHitRatio    float64               `json:"cache_hit_ratio"`
	Summary          string                `json:"summary,omitempty"`
	Error            string                `json:"error,omitempty"`
	StartedAt        time.Time             `json:"started_at"`
	FinishedAt       *time.Time            `json:"finished_at,omitempty"`
	Children         []SubagentView        `json:"children"`
}

func (v *SubagentView) normalize() {
	if v.Isolation == "" {
		v.Isolation = spi.IsolationLightweight
	} else if norm, err := spi.ParseSubagentIsolation(string(v.Isolation)); err == nil {
		v.Isolation = norm
	}
	if v.Isolation == spi.IsolationIsolated && v.IsolationBackend == "" {
		v.IsolationBackend = "process"
	}
	if v.StepTrace == nil {
		v.StepTrace = make([]SubagentStep, 0)
	}
	if v.Children == nil {
		v.Children = make([]SubagentView, 0)
	}
	v.StartedAt = v.StartedAt.UTC()
	if v.FinishedAt != nil {
		t := v.FinishedAt.UTC()
		v.FinishedAt = &t
	}
	for i := range v.StepTrace {
		v.StepTrace[i].Timestamp = v.StepTrace[i].Timestamp.UTC()
	}
	for i := range v.Children {
		v.Children[i].normalize()
	}
}

// Clone returns a deep copy of SubagentView.
func (v SubagentView) Clone() SubagentView {
	cp := v
	cp.StepTrace = make([]SubagentStep, len(v.StepTrace))
	copy(cp.StepTrace, v.StepTrace)
	if v.FinishedAt != nil {
		t := v.FinishedAt.UTC()
		cp.FinishedAt = &t
	}
	cp.Children = make([]SubagentView, len(v.Children))
	for i := range v.Children {
		cp.Children[i] = v.Children[i].Clone()
	}
	cp.normalize()
	return cp
}

// RunSnapshot is the immutable, JSON-isomorphic state snapshot returned both
// live via RunHandle.Snapshot() and after restart via Runtime.GetRunSnapshot().
type RunSnapshot struct {
	RunID              string                         `json:"run_id"`
	SessionID          string                         `json:"session_id"`
	OwnerID            string                         `json:"owner_id"`
	Status             RunStatus                      `json:"status"`
	StopReason         react.StopReason               `json:"stop_reason,omitempty"`
	Phase              string                         `json:"phase"`
	Turn               int                            `json:"turn"`
	MaxTurns           int                            `json:"max_turns"`
	Model              string                         `json:"model,omitempty"`
	Title              string                         `json:"title,omitempty"`
	WorkspaceDir       string                         `json:"workspace_dir,omitempty"`
	LeafEntryID        string                         `json:"leaf_entry_id,omitempty"`
	FinalText          string                         `json:"final_text,omitempty"`
	Error              string                         `json:"error,omitempty"`
	PartialSaved       bool                           `json:"partial_saved"`
	LastSeq            uint64                         `json:"last_seq"`
	TaskList           []events.TaskItem              `json:"task_list"`
	SubagentTree       []SubagentView                 `json:"subagent_tree"`
	ArtifactCards      []events.ArtifactUpsertPayload `json:"artifact_cards"`
	ExecutionSummary   ExecutionSummary               `json:"execution_summary"`
	ActiveCapabilities []string                       `json:"active_capabilities"`
	ContextUsage       ContextUsage                   `json:"context_usage"`
	PrefixHash         string                         `json:"prefix_hash,omitempty"`
	PrefixHitRate      float64                        `json:"prefix_hit_rate"`
	CompactionStats    CompactionStats                `json:"compaction_stats"`
	PendingApproval    *events.ApprovalRequestPayload `json:"pending_approval,omitempty"`
	PendingAskUser     *events.AskUserRequestPayload  `json:"pending_ask_user,omitempty"`
	CreatedAt          time.Time                      `json:"created_at"`
	StartedAt          time.Time                      `json:"started_at"`
	UpdatedAt          time.Time                      `json:"updated_at"`
	FinishedAt         *time.Time                     `json:"finished_at,omitempty"`
}

// Normalize guarantees non-nil slice invariants and UTC timestamps so live snapshots
// and post-restart JSON-reloaded snapshots are strictly identical.
func (s *RunSnapshot) Normalize() {
	if s.TaskList == nil {
		s.TaskList = make([]events.TaskItem, 0)
	}
	if s.SubagentTree == nil {
		s.SubagentTree = make([]SubagentView, 0)
	}
	for i := range s.SubagentTree {
		s.SubagentTree[i].normalize()
	}
	if s.ArtifactCards == nil {
		s.ArtifactCards = make([]events.ArtifactUpsertPayload, 0)
	}
	if s.ActiveCapabilities == nil {
		s.ActiveCapabilities = make([]string, 0)
	}
	s.CreatedAt = s.CreatedAt.UTC()
	s.StartedAt = s.StartedAt.UTC()
	s.UpdatedAt = s.UpdatedAt.UTC()
	if s.FinishedAt != nil {
		t := s.FinishedAt.UTC()
		s.FinishedAt = &t
	}
	if s.CompactionStats.LastCompactedAt != nil {
		t := s.CompactionStats.LastCompactedAt.UTC()
		s.CompactionStats.LastCompactedAt = &t
	}
}

// Clone returns a defensive deep copy of RunSnapshot so callers cannot mutate internal state.
func (s RunSnapshot) Clone() RunSnapshot {
	cp := s
	cp.TaskList = make([]events.TaskItem, len(s.TaskList))
	copy(cp.TaskList, s.TaskList)

	cp.SubagentTree = make([]SubagentView, len(s.SubagentTree))
	for i := range s.SubagentTree {
		cp.SubagentTree[i] = s.SubagentTree[i].Clone()
	}

	cp.ArtifactCards = make([]events.ArtifactUpsertPayload, len(s.ArtifactCards))
	for i, art := range s.ArtifactCards {
		aCopy := art
		if art.Metadata != nil {
			aCopy.Metadata = maps.Clone(art.Metadata)
		}
		cp.ArtifactCards[i] = aCopy
	}

	cp.ActiveCapabilities = nonNilStrings(s.ActiveCapabilities)

	if s.PendingApproval != nil {
		ap := *s.PendingApproval
		ap.TaintSources = slices.Clone(ap.TaintSources)
		ap.Items = slices.Clone(ap.Items)
		if ap.ExpiresAt != nil {
			t := ap.ExpiresAt.UTC()
			ap.ExpiresAt = &t
		}
		cp.PendingApproval = &ap
	}
	if s.PendingAskUser != nil {
		au := *s.PendingAskUser
		au.Questions = make([]events.AskUserQuestion, len(s.PendingAskUser.Questions))
		for i, q := range s.PendingAskUser.Questions {
			qc := q
			qc.Options = slices.Clone(q.Options)
			au.Questions[i] = qc
		}
		if au.ExpiresAt != nil {
			t := au.ExpiresAt.UTC()
			au.ExpiresAt = &t
		}
		cp.PendingAskUser = &au
	}
	if s.FinishedAt != nil {
		t := s.FinishedAt.UTC()
		cp.FinishedAt = &t
	}
	if s.CompactionStats.LastCompactedAt != nil {
		t := s.CompactionStats.LastCompactedAt.UTC()
		cp.CompactionStats.LastCompactedAt = &t
	}
	cp.Normalize()
	return cp
}

// MountedToolInfo describes a tool currently mounted in a session.
type MountedToolInfo struct {
	Name       string `json:"name"`
	Source     string `json:"source"`
	Version    string `json:"version,omitempty"`
	Namespace  string `json:"namespace,omitempty"`
	ReadOnly   bool   `json:"read_only,omitempty"`
	Mutating   bool   `json:"mutating,omitempty"`
	Tombstoned bool   `json:"tombstoned,omitempty"`
}

// MCPServerStatus describes a connected MCP server mounted on a session.
type MCPServerStatus struct {
	Name            string `json:"name"`
	Transport       string `json:"transport,omitempty"`
	Status          string `json:"status"`
	ProtocolVersion string `json:"protocol_version,omitempty"`
	ToolCount       int    `json:"tool_count"`
}

// SandboxLeaseView describes a workspace or sandbox lease bound to a session.
type SandboxLeaseView struct {
	LeaseID       string    `json:"lease_id"`
	Backend       string    `json:"backend"`
	WorkspacePath string    `json:"workspace_path,omitempty"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
}

// AttachmentRef describes an attachment/blob registered on a session.
type AttachmentRef struct {
	BlobID      string    `json:"blob_id"`
	Filename    string    `json:"filename"`
	ContentType string    `json:"content_type"`
	SizeBytes   int64     `json:"size_bytes"`
	SHA256      string    `json:"sha256,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// UsageBreakdown holds aggregated token and cost metrics for a model or subagent bucket.
type UsageBreakdown struct {
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	CostUSD          float64 `json:"cost_usd"`
	Calls            int     `json:"calls"`
}

// SessionResources is the complete real-time resource ledger for a session.
type SessionResources struct {
	SessionID            string                         `json:"session_id"`
	WorkspaceDir         string                         `json:"workspace_dir,omitempty"`
	Artifacts            []events.ArtifactUpsertPayload `json:"artifacts"`
	Attachments          []AttachmentRef                `json:"attachments"`
	MountedTools         []MountedToolInfo              `json:"mounted_tools"`
	MCPServers           []MCPServerStatus              `json:"mcp_servers"`
	SandboxLeases        []SandboxLeaseView             `json:"sandbox_leases"`
	TokenUsageByModel    map[string]UsageBreakdown      `json:"token_usage_by_model"`
	TokenUsageBySubagent map[string]UsageBreakdown      `json:"token_usage_by_subagent"`
	TotalUsage           UsageBreakdown                 `json:"total_usage"`
	UpdatedAt            time.Time                      `json:"updated_at"`
}

// Normalize guarantees non-nil slices and maps on SessionResources.
func (r *SessionResources) Normalize() {
	if r.Artifacts == nil {
		r.Artifacts = make([]events.ArtifactUpsertPayload, 0)
	}
	if r.Attachments == nil {
		r.Attachments = make([]AttachmentRef, 0)
	}
	if r.MountedTools == nil {
		r.MountedTools = make([]MountedToolInfo, 0)
	}
	if r.MCPServers == nil {
		r.MCPServers = make([]MCPServerStatus, 0)
	}
	if r.SandboxLeases == nil {
		r.SandboxLeases = make([]SandboxLeaseView, 0)
	}
	if r.TokenUsageByModel == nil {
		r.TokenUsageByModel = make(map[string]UsageBreakdown)
	}
	if r.TokenUsageBySubagent == nil {
		r.TokenUsageBySubagent = make(map[string]UsageBreakdown)
	}
	r.UpdatedAt = r.UpdatedAt.UTC()
}

// Clone returns a defensive deep copy of SessionResources.
func (r SessionResources) Clone() SessionResources {
	cp := r
	cp.Artifacts = make([]events.ArtifactUpsertPayload, len(r.Artifacts))
	for i, art := range r.Artifacts {
		ac := art
		if art.Metadata != nil {
			ac.Metadata = maps.Clone(art.Metadata)
		}
		cp.Artifacts[i] = ac
	}
	cp.Attachments = make([]AttachmentRef, len(r.Attachments))
	copy(cp.Attachments, r.Attachments)
	cp.MountedTools = make([]MountedToolInfo, len(r.MountedTools))
	copy(cp.MountedTools, r.MountedTools)
	cp.MCPServers = make([]MCPServerStatus, len(r.MCPServers))
	copy(cp.MCPServers, r.MCPServers)
	cp.SandboxLeases = make([]SandboxLeaseView, len(r.SandboxLeases))
	copy(cp.SandboxLeases, r.SandboxLeases)
	cp.TokenUsageByModel = make(map[string]UsageBreakdown, len(r.TokenUsageByModel))
	maps.Copy(cp.TokenUsageByModel, r.TokenUsageByModel)
	cp.TokenUsageBySubagent = make(map[string]UsageBreakdown, len(r.TokenUsageBySubagent))
	maps.Copy(cp.TokenUsageBySubagent, r.TokenUsageBySubagent)
	cp.Normalize()
	return cp
}

// DAGNode represents one immutable node in a session's branchable DAG tree.
type DAGNode struct {
	ID              string          `json:"id"`
	ParentID        string          `json:"parent_id,omitempty"`
	BranchLabel     string          `json:"branch_label,omitempty"`
	Role            string          `json:"role"`
	Type            string          `json:"type"`
	SurfaceOp       string          `json:"surface_op,omitempty"`
	Content         string          `json:"content,omitempty"`
	Summary         string          `json:"summary,omitempty"`
	RunID           string          `json:"run_id,omitempty"`
	CompactionEpoch int             `json:"compaction_epoch,omitempty"`
	Editable        bool            `json:"editable"`
	Payload         json.RawMessage `json:"payload,omitempty"`
	Children        []string        `json:"children"`
	CreatedAt       time.Time       `json:"created_at"`
}

// Clone returns a defensive deep copy of DAGNode.
func (n DAGNode) Clone() DAGNode {
	cp := n
	cp.Children = nonNilStrings(n.Children)
	if n.Payload != nil {
		cp.Payload = append(json.RawMessage(nil), n.Payload...)
	}
	cp.CreatedAt = cp.CreatedAt.UTC()
	return cp
}

// DAGBranch summarizes one named or leaf branch in a SessionDAG.
type DAGBranch struct {
	Label      string    `json:"label"`
	LeafID     string    `json:"leaf_id"`
	NodeCount  int       `json:"node_count"`
	UpdatedAt  time.Time `json:"updated_at"`
	IsActive   bool      `json:"is_active"`
}

// SessionDAG is the complete real-time branchable DAG tree returned by Session.DAGTree().
type SessionDAG struct {
	SessionID  string      `json:"session_id"`
	HeadID     string      `json:"head_id"`
	TotalNodes int         `json:"total_nodes"`
	Nodes      []DAGNode   `json:"nodes"`
	Branches   []DAGBranch `json:"branches"`
}

// Normalize guarantees non-nil slices and UTC timestamps on SessionDAG.
func (d *SessionDAG) Normalize() {
	if d.Nodes == nil {
		d.Nodes = make([]DAGNode, 0)
	}
	for i := range d.Nodes {
		if d.Nodes[i].Children == nil {
			d.Nodes[i].Children = make([]string, 0)
		}
		d.Nodes[i].CreatedAt = d.Nodes[i].CreatedAt.UTC()
	}
	if d.Branches == nil {
		d.Branches = make([]DAGBranch, 0)
	}
	for i := range d.Branches {
		d.Branches[i].UpdatedAt = d.Branches[i].UpdatedAt.UTC()
	}
	d.TotalNodes = len(d.Nodes)
}

// Clone returns a defensive deep copy of SessionDAG.
func (d SessionDAG) Clone() SessionDAG {
	cp := d
	cp.Nodes = make([]DAGNode, len(d.Nodes))
	for i := range d.Nodes {
		cp.Nodes[i] = d.Nodes[i].Clone()
	}
	cp.Branches = make([]DAGBranch, len(d.Branches))
	copy(cp.Branches, d.Branches)
	cp.Normalize()
	return cp
}

// ForkResult reports the outcome of Session.Fork.
type ForkResult struct {
	SessionID      string   `json:"session_id"`
	BranchLabel    string   `json:"branch_label,omitempty"`
	HeadEntryID    string   `json:"head_entry_id"`
	DerivedSession *Session `json:"-"`
}

// ApprovalDecision carries a caller's decision for RunHandle.ResolveApproval.
type ApprovalDecision struct {
	Decision   policy.ApprovalDecisionKind `json:"decision"`
	Scope      policy.CacheScope           `json:"scope,omitempty"`
	Feedback   string                      `json:"feedback,omitempty"`
	ActorID    string                      `json:"actor_id,omitempty"`
	Surface    string                      `json:"surface,omitempty"`
	TaintAware bool                        `json:"taint_aware,omitempty"`
}

// AskUserAnswers carries structured user answers keyed by question ID for ResolveAskUser.
type AskUserAnswers struct {
	Answers map[string][]string `json:"answers,omitempty"`
	Text    string              `json:"text,omitempty"`
}

// CompleteRequest configures a lightweight single-shot CompleteOnce / CompleteStreamOnce call.
type CompleteRequest struct {
	Model           string            `json:"model,omitempty"`
	SystemPrompt    string            `json:"system_prompt,omitempty"`
	Prompt          string            `json:"prompt,omitempty"`
	Messages        []llm.Message     `json:"messages,omitempty"`
	Effort          spi.EffortLevel   `json:"effort,omitempty"`
	MaxOutputTokens int               `json:"max_output_tokens,omitempty"`
	Temperature     *float64          `json:"temperature,omitempty"`
	ExtraHeaders    map[string]string `json:"extra_headers,omitempty"`
}

// CompleteResponse holds the completed output of Runtime.CompleteOnce.
type CompleteResponse struct {
	Text              string              `json:"text"`
	Thinking          string              `json:"thinking,omitempty"`
	Model             string              `json:"model"`
	StopReason        llm.StopReason      `json:"stop_reason,omitempty"`
	Usage             *llm.CanonicalUsage `json:"usage,omitempty"`
	DurationMS        int64               `json:"duration_ms"`
	GatewayRequestID  string              `json:"gateway_request_id,omitempty"`
	UpstreamRequestID string              `json:"upstream_request_id,omitempty"`
}

// CompleteChunk is a single incremental chunk emitted by Runtime.CompleteStreamOnce.
type CompleteChunk struct {
	Delta      string              `json:"delta,omitempty"`
	ThinkDelta string              `json:"think_delta,omitempty"`
	Done       bool                `json:"done,omitempty"`
	StopReason llm.StopReason      `json:"stop_reason,omitempty"`
	Usage      *llm.CanonicalUsage `json:"usage,omitempty"`
	Err        error               `json:"-"`
}

// TypedRequest configures a strongly-typed structured output call via RunTyped[T] or SessionRunTyped[T].
type TypedRequest struct {
	Model                string            `json:"model,omitempty"`
	SystemPrompt         string            `json:"system_prompt,omitempty"`
	Prompt               string            `json:"prompt"`
	Messages             []llm.Message     `json:"messages,omitempty"`
	SchemaName           string            `json:"schema_name,omitempty"`
	Protocol             llm.Protocol      `json:"protocol,omitempty"`
	Effort               spi.EffortLevel   `json:"effort,omitempty"`
	MaxOutputTokens      int               `json:"max_output_tokens,omitempty"`
	Temperature          *float64          `json:"temperature,omitempty"`
	MaxValidationRetries *int              `json:"max_validation_retries,omitempty"`
	MaxSchemaRetries     *int              `json:"max_schema_retries,omitempty"`
	ExtraHeaders         map[string]string `json:"extra_headers,omitempty"`
}

// TypedResult holds the validated Go value T alongside metadata from RunTyped[T].
type TypedResult[T any] struct {
	Value      T                   `json:"value"`
	RawJSON    json.RawMessage     `json:"raw_json"`
	Attempts   int                 `json:"attempts"`
	Model      string              `json:"model"`
	Protocol   llm.Protocol        `json:"protocol"`
	Usage      *llm.CanonicalUsage `json:"usage,omitempty"`
	DurationMS int64               `json:"duration_ms"`
}

// IntPtr returns a pointer to v (helper for TypedRequest retry configuration).
func IntPtr(v int) *int { return &v }

// SDKMetrics holds FUN-141 SDK Prometheus metrics registered onto a telemetry.Registry.
type SDKMetrics struct {
	RunTypedCallsTotal         *telemetry.CounterVec
	RunTypedRepairRetriesTotal *telemetry.CounterVec
	CompleteOnceDuration       *telemetry.HistogramVec
}

// RegisterSDKMetrics registers canonical SDK extension metrics onto reg.
func RegisterSDKMetrics(reg *telemetry.Registry) (*SDKMetrics, error) {
	if reg == nil {
		return nil, nil
	}
	m := &SDKMetrics{}
	var err error
	m.RunTypedCallsTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_runtyped_calls_total",
		Help:   "Total RunTyped[T] calls partitioned by mode, provider, and outcome.",
		Labels: []string{"mode", "provider", "outcome"},
	})
	if err != nil {
		return nil, err
	}
	m.RunTypedRepairRetriesTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_runtyped_repair_retries_total",
		Help:   "Total RunTyped[T] self-repair validation retries partitioned by mode.",
		Labels: []string{"mode"},
	})
	if err != nil {
		return nil, err
	}
	m.CompleteOnceDuration, err = reg.RegisterHistogramVec(telemetry.MetricOpts{
		Name:    "gag_complete_once_duration_seconds",
		Help:    "Duration of CompleteOnce and CompleteStreamOnce calls in seconds.",
		Labels:  []string{"stream"},
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return make([]string, 0)
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}
