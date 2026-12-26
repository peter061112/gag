package capability

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/peter061112/gag/pkg/events"
)

// Canonical error codes returned in ToolResult.ErrorCode.
const (
	ErrCodeCapabilityNotActive = "capability_not_active"
	ErrCodeUnknownTool         = "unknown_tool"
	ErrCodeInvalidArguments    = "invalid_arguments"
	ErrCodeUnknownCapability   = "unknown_capability"
)

// Sentinel errors returned by pkg/capability.
var (
	ErrCapabilityNotActive = errors.New("capability: capability is not active")
	ErrUnknownTool         = errors.New("capability: unknown tool")
	ErrInvalidArguments    = errors.New("capability: invalid tool arguments")
	ErrUnknownCapability   = errors.New("capability: unknown capability")
	ErrDuplicateCapability = errors.New("capability: duplicate capability id")
	ErrDuplicateTool       = errors.New("capability: duplicate tool name")
)

// Canonical names of the 8 immutable L0 core meta-tools (FUN-106 §2.2).
const (
	MetaActivateCapabilities   = "activate_capabilities"
	MetaAskUser                = "ask_user"
	MetaDeactivateCapabilities = "deactivate_capabilities"
	MetaDiscoverEnv            = "discover_env"
	MetaDispatchSubagent       = "dispatch_subagent"
	MetaListCapabilities       = "list_capabilities"
	MetaQuerySubagents         = "query_subagents"
	MetaUpdateTaskList         = "update_task_list"
)

// Compatibility aliases accepted by the meta-tool dispatcher.
const (
	AliasActivateCapability   = "activate_capability"
	AliasDeactivateCapability = "deactivate_capability"
	AliasEnableCapabilities   = "enable_capabilities"
	AliasEnableCapability     = "enable_capability"
	AliasDisableCapabilities  = "disable_capabilities"
	AliasDisableCapability    = "disable_capability"
)

// Static optional Tier-2 dynamic tool gateway meta-tools (FUN-110).
const (
	GatewayToolSearch = "tool_search"
	GatewayToolCall   = "tool_call"
)

// Static optional neutral read-only code pack tools (local_code_ro).
const (
	LocalCodeToolFind     = "find"
	LocalCodeToolReadFile = "read_file"
	LocalCodeToolRG       = "rg"
	LocalCodeToolSyncRepo = "sync_repo"
)

// DefaultBaseSystemPrompt is the strictly neutral L0 core prompt containing
// zero domain manuals, zero service URLs, and zero hardcoded keyword rules.
const DefaultBaseSystemPrompt = "You are a helpful, concise engineering assistant. " +
	"Answer direct questions directly without calling unnecessary tools. " +
	"When specialized capabilities are required, inspect available capabilities with list_capabilities " +
	"and explicitly activate only what is needed using activate_capabilities."

// DefaultL0TokenBudget is the acceptance ceiling for neutral L0 prompts ("1+1").
const DefaultL0TokenBudget = 4200

// ToolHandler executes a registered tool with raw JSON arguments.
type ToolHandler func(ctx context.Context, args json.RawMessage) (ToolResult, error)

// ToolSpec defines a tool's schema, metadata, and execution handler.
type ToolSpec struct {
	Name         string         `json:"name"`
	Description  string         `json:"description"`
	InputSchema  map[string]any `json:"input_schema"`
	ReadOnly     bool           `json:"read_only,omitempty"`
	DeferLoading bool           `json:"defer_loading,omitempty"`
	CapabilityID string         `json:"-"`
	Handler      ToolHandler    `json:"-"`
}

// ToolResult is the structured result returned from ExecuteTool.
type ToolResult struct {
	ToolName  string `json:"tool_name"`
	Content   string `json:"content"`
	IsError   bool   `json:"is_error,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
	Data      any    `json:"data,omitempty"`
}

// ContextRequest supplies parameters to a capability ContextProvider during activation.
type ContextRequest struct {
	CapabilityID string
	Ref          string
	Skills       []string
}

// ContextProvider dynamically supplies runtime context during L1 activation
// (returned in tool_result / Zone 4, never written into Zone 2).
type ContextProvider struct {
	Name     string
	Optional bool
	Timeout  time.Duration
	Provide  func(ctx context.Context, req ContextRequest) (map[string]any, error)
}

// SkillSpec describes a skill that can be loaded on-demand via activate_capabilities.
type SkillSpec struct {
	Name                 string
	Description          string
	Summary              string
	RequiredCapabilities []string
	ContextProviders     []ContextProvider
}

// LoadedSkill is the Zone 4 summary entry emitted when a skill is loaded.
type LoadedSkill struct {
	Name    string `json:"name"`
	Summary string `json:"summary"`
}

// CapabilitySpec registers a domain L1 capability pack with lazy initialization,
// idempotent cleanup, guidance, runtime URL bindings, and domain tools.
type CapabilitySpec struct {
	ID               string
	Name             string
	Summary          string
	Aliases          []string
	Guidance         string
	URLBindings      map[string]string
	Tools            []ToolSpec
	ContextProviders []ContextProvider
	Provision        func(ctx context.Context) error
	Cleanup          func(ctx context.Context) error
}

// CapabilitySummary is the deterministic summary returned by list_capabilities.
type CapabilitySummary struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Summary   string `json:"summary"`
	Active    bool   `json:"active"`
	ToolCount int    `json:"tool_count"`
}

// Notice records non-fatal partial degradation or normalization hints returned
// alongside capability activation.
type Notice struct {
	Level   string `json:"level"`
	Code    string `json:"code"`
	Source  string `json:"source,omitempty"`
	Message string `json:"message"`
}

// ActivateResult is the standardized JSON payload returned by activate_capabilities
// and explicit protocol/UI activation channels.
type ActivateResult struct {
	Activated          []string          `json:"activated"`
	Active             []string          `json:"active"`
	URLBindings        map[string]string `json:"url_bindings"`
	UnlockedTools      []string          `json:"unlocked_tools"`
	LoadedSkills       []LoadedSkill     `json:"loaded_skills"`
	Guidance           map[string]string `json:"guidance,omitempty"`
	RuntimeContext     map[string]any    `json:"runtime_context"`
	Notices            []Notice          `json:"notices"`
	EffectiveToolsHash string            `json:"effective_tools_hash"`
}

// DeactivateResult is the standardized JSON payload returned by deactivate_capabilities.
type DeactivateResult struct {
	Deactivated        []string `json:"deactivated"`
	Active             []string `json:"active"`
	RevokedTools       []string `json:"revoked_tools"`
	Notices            []Notice `json:"notices"`
	EffectiveToolsHash string   `json:"effective_tools_hash"`
}

// L0Config configures the neutral L0 core assembled at session start.
type L0Config struct {
	BaseSystemPrompt         string
	EnableDynamicToolGateway bool
	EnableLocalCodeRO        bool
	MemoryIndex              string
	MetaHandlers             map[string]ToolHandler
	LocalCodeHandlers        map[string]ToolHandler
}

// L0Envelope captures the frozen L0 request prefix assembled for a turn.
type L0Envelope struct {
	Zone1Tools           []ToolSpec `json:"zone1_tools"`
	Zone1JSON            []byte     `json:"-"`
	Zone1Hash            string     `json:"zone1_hash"`
	Zone2SystemPrompt    string     `json:"zone2_system_prompt"`
	Zone2Hash            string     `json:"zone2_hash"`
	EffectiveToolsHash   string     `json:"effective_tools_hash"`
	EstimatedInputTokens int        `json:"estimated_input_tokens"`
}

// ExplicitActivationRequest represents a non-heuristic protocol or UI override
// activation (e.g. /skill command or frontend button binding).
type ExplicitActivationRequest struct {
	Source             string
	Capabilities       []string
	Skills             []string
	Ref                string
	PersistAcrossTurns bool
}

// AskUserReply captures a structured user response to a previous turn's ask_user
// card whose selected options declare capability/skill/ref bindings.
type AskUserReply struct {
	RequestID          string   `json:"request_id"`
	SelectedOptions    []string `json:"selected_options,omitempty"`
	Capabilities       []string `json:"capabilities,omitempty"`
	Skills             []string `json:"skills,omitempty"`
	Ref                string   `json:"ref,omitempty"`
	PersistAcrossTurns bool     `json:"persist_across_turns,omitempty"`
}

// GuidanceEntry preserves an active capability's operational guidance and runtime
// URL bindings across Stage 2 compaction epochs without modifying Zone 1 or Zone 2.
type GuidanceEntry struct {
	CapabilityID string            `json:"capability_id"`
	Guidance     string            `json:"guidance,omitempty"`
	URLBindings  map[string]string `json:"url_bindings,omitempty"`
}

// GuidanceSnapshot is the deterministic list of preserved L1 guidance entries.
type GuidanceSnapshot struct {
	Entries []GuidanceEntry `json:"entries"`
}

// State is the serializable capability activation snapshot stored on DAG nodes
// to guarantee exact branch sync on /fork and /tree switches (FUN-109).
type State struct {
	ActiveCapabilities     []string          `json:"active_capabilities"`
	PersistentCapabilities []string          `json:"persistent_capabilities,omitempty"`
	LoadedSkills           []string          `json:"loaded_skills,omitempty"`
	ActiveRef              string            `json:"active_ref,omitempty"`
	URLBindings            map[string]string `json:"url_bindings,omitempty"`
	Guidance               map[string]string `json:"guidance,omitempty"`
}

// Strict argument structures for core meta-tools.

type activateCapabilitiesArgs struct {
	Capabilities []string `json:"capabilities,omitempty"`
	Skills       []string `json:"skills,omitempty"`
	Ref          string   `json:"ref,omitempty"`
	CodeRef      string   `json:"code_ref,omitempty"`
}

type deactivateCapabilitiesArgs struct {
	Capabilities []string `json:"capabilities"`
}

type listCapabilitiesArgs struct {
	OnlyActive *bool `json:"only_active,omitempty"`
}

type discoverEnvArgs struct {
	Scope        string `json:"scope,omitempty"`
	IncludeGit   *bool  `json:"include_git,omitempty"`
	IncludeTools *bool  `json:"include_tools,omitempty"`
	IncludeMount *bool  `json:"include_mount,omitempty"`
}

type askUserArgs struct {
	RequestID string                   `json:"request_id,omitempty"`
	Title     string                   `json:"title,omitempty"`
	Questions []events.AskUserQuestion `json:"questions"`
}

type dispatchSubagentArgs struct {
	Prompt    string `json:"prompt"`
	Role      string `json:"role,omitempty"`
	Isolation string `json:"isolation,omitempty"`
	MaxSteps  *int   `json:"max_steps,omitempty"`
}

type querySubagentsArgs struct {
	SubagentIDs []string `json:"subagent_ids,omitempty"`
}

type updateTaskListArgs struct {
	Tasks []events.TaskItem `json:"tasks"`
}

type toolSearchArgs struct {
	Query string `json:"query"`
	Limit *int   `json:"limit,omitempty"`
}

type toolCallArgs struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}
