package cassette

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/peter061112/gag/pkg/kv"
	"github.com/peter061112/gag/pkg/llm"
)

// SchemaVersion identifies the on-disk cassette metadata and interaction schema.
const SchemaVersion = "gag.cassette.v1"

// File names written inside a cassette directory.
const (
	MetaFileName         = "cassette.meta.json"
	InteractionsFileName = "interactions.jsonl"
)

// RecordMode controls which execution planes are captured during recording.
type RecordMode string

const (
	// ModeLLMOnly records only the LLM HTTP plane; local tools run normally on replay.
	ModeLLMOnly RecordMode = "llm-only"
	// ModeFull records both the LLM HTTP plane and all Tool/MCP/AGMem interactions
	// for 100% hermetically sealed offline replay.
	ModeFull RecordMode = "full"
)

// Valid reports whether m is a supported RecordMode.
func (m RecordMode) Valid() bool {
	return m == ModeLLMOnly || m == ModeFull
}

// ReplayMode controls how Replayer matches incoming requests against recorded interactions.
type ReplayMode string

const (
	// ReplayStrict verifies canonical byte/JSON identity across all 4 zones;
	// even a 1-byte drift or missing empty "thinking":"" key fails immediately with *DriftError.
	ReplayStrict ReplayMode = "strict"
	// ReplayPrefixAware evaluates each turn through the built-in deterministic
	// KV-Cache prefix simulator (4-Zone blocks, Anthropic breakpoints & 20-block lookback,
	// OpenAI prompt_cache_key) and computes offline cache hit rates and stability.
	ReplayPrefixAware ReplayMode = "prefix-aware"
	// ReplaySemanticLoose ignores declared volatile fields and matches order-independently
	// by normalized (plane, method, path, prompt_fingerprint, tool_names) so concurrent
	// multi-subagent fan-out replays deterministically regardless of goroutine order.
	ReplaySemanticLoose ReplayMode = "semantic-loose"
)

// Valid reports whether m is a supported ReplayMode.
func (m ReplayMode) Valid() bool {
	return m == ReplayStrict || m == ReplayPrefixAware || m == ReplaySemanticLoose
}

// Plane identifies which interception plane produced an Interaction.
type Plane string

const (
	PlaneLLM   Plane = "llm"
	PlaneTool  Plane = "tool"
	PlaneMCP   Plane = "mcp"
	PlaneAGMem Plane = "agmem"
)

// Sentinel errors returned by cassette loading and replay.
var (
	ErrCassetteMiss = errors.New("cassette: no matching recorded interaction (offline zero-network guard)")
	ErrStrictDrift  = errors.New("cassette: strict replay request drift detected")
	ErrToolMiss     = errors.New("cassette: no matching recorded tool interaction")
	ErrInvalidMeta  = errors.New("cassette: invalid cassette metadata")
)

// DriftError reports an exact byte-level or wire-contract drift detected during ReplayStrict.
type DriftError struct {
	Seq                int    `json:"seq"`
	Zone               string `json:"zone"`
	DiffOffset         int    `json:"diff_offset"`
	Expected           string `json:"expected"`
	Actual             string `json:"actual"`
	ExpectedHash       string `json:"expected_hash,omitempty"`
	ActualHash         string `json:"actual_hash,omitempty"`
	MissingThinkingKey bool   `json:"missing_thinking_key,omitempty"`
	Reason             string `json:"reason,omitempty"`
}

func (e *DriftError) Error() string {
	if e == nil {
		return ErrStrictDrift.Error()
	}
	extra := ""
	if e.MissingThinkingKey {
		extra = " (missing required assistant \"thinking\":\"\" wire key)"
	}
	if e.Reason != "" {
		extra += ": " + e.Reason
	}
	return fmt.Sprintf("%s: seq=%d zone=%s diff_offset=%d expected=%q actual=%q%s",
		ErrStrictDrift.Error(), e.Seq, e.Zone, e.DiffOffset, e.Expected, e.Actual, extra)
}

func (e *DriftError) Unwrap() error {
	return ErrStrictDrift
}

// ZoneHashes stores 4-Zone hierarchical hashes aligned with pkg/kv (FUN-107).
type ZoneHashes struct {
	BasePrefixHash string `json:"base_prefix_hash,omitempty"`
	TierTools      string `json:"tier_tools,omitempty"`
	TierSystem     string `json:"tier_system,omitempty"`
	TierHistory    string `json:"tier_history,omitempty"`
	Zone4Hash      string `json:"zone4_hash,omitempty"`
}

// ModelSpec captures the recorded model's (C, O) context/output limits.
type ModelSpec struct {
	Model        string `json:"model,omitempty"`
	ContextLimit int64  `json:"context_limit,omitempty"`
	MaxOutput    int    `json:"max_output,omitempty"`
}

// RedactionAudit records pre-persistence zero-secret scrubbing statistics.
type RedactionAudit struct {
	RedactorVersion string `json:"redactor_version"`
	TotalRedactions int    `json:"total_redactions"`
	HeaderScrubs    int    `json:"header_scrubs"`
	QueryScrubs     int    `json:"query_scrubs"`
	BodyScrubs      int    `json:"body_scrubs"`
	ResponseScrubs  int    `json:"response_scrubs"`
	ToolScrubs      int    `json:"tool_scrubs"`
	Idempotent      bool   `json:"idempotent"`
	VerifiedZeroRaw bool   `json:"verified_zero_raw"`
}

// Meta is persisted as cassette.meta.json in a git-diffable format.
type Meta struct {
	SchemaVersion    string         `json:"schema_version"`
	CassetteID       string         `json:"cassette_id,omitempty"`
	RecordMode       RecordMode     `json:"record_mode"`
	Protocol         llm.Protocol   `json:"protocol,omitempty"`
	Protocols        []llm.Protocol `json:"protocols,omitempty"`
	ModelSpec        ModelSpec      `json:"model_spec,omitempty"`
	BaselineZones    ZoneHashes     `json:"baseline_zones,omitempty"`
	VolatileFields   []string       `json:"volatile_fields,omitempty"`
	InteractionCount int            `json:"interaction_count"`
	RecordedAt       time.Time      `json:"recorded_at,omitempty"`
	Redaction        RedactionAudit `json:"redaction"`
}

// ResponseChunk represents one captured raw streaming chunk with inter-chunk delay.
type ResponseChunk struct {
	Data    string `json:"data"`
	DeltaMS int64  `json:"delta_ms"`
}

// LLMRequestRecord captures a redacted, canonicalized outbound LLM HTTP request.
type LLMRequestRecord struct {
	Method            string              `json:"method"`
	Path              string              `json:"path"`
	Query             string              `json:"query,omitempty"`
	Headers           map[string][]string `json:"headers,omitempty"`
	Body              string              `json:"body,omitempty"`
	BodySHA256        string              `json:"body_sha256,omitempty"`
	Model             string              `json:"model,omitempty"`
	PromptCacheKey    string              `json:"prompt_cache_key,omitempty"`
	ToolNames         []string            `json:"tool_names,omitempty"`
	Role              string              `json:"role,omitempty"`
	PromptFingerprint string              `json:"prompt_fingerprint,omitempty"`
	CanonicalKey      string              `json:"canonical_key,omitempty"`
}

// LLMResponseRecord captures a redacted inbound LLM HTTP response (SSE or non-SSE).
type LLMResponseRecord struct {
	StatusCode int                 `json:"status_code"`
	Headers    map[string][]string `json:"headers,omitempty"`
	Body       string              `json:"body,omitempty"`
	Chunks     []ResponseChunk     `json:"response_chunks,omitempty"`
	IsSSE      bool                `json:"is_sse,omitempty"`
}

// ToolRecord captures a redacted tool, MCP JSON-RPC, or AGMem call.
type ToolRecord struct {
	ToolName     string          `json:"tool_name"`
	Method       string          `json:"method,omitempty"`
	CallID       string          `json:"call_id,omitempty"`
	Input        json.RawMessage `json:"input,omitempty"`
	Output       string          `json:"output,omitempty"`
	Stderr       string          `json:"stderr,omitempty"`
	Error        string          `json:"error,omitempty"`
	IsError      bool            `json:"is_error,omitempty"`
	DurationMS   int64           `json:"duration_ms,omitempty"`
	CanonicalKey string          `json:"canonical_key,omitempty"`
}

// Interaction is one JSONL line in interactions.jsonl representing either an LLM HTTP
// exchange or a Tool/MCP/AGMem call.
type Interaction struct {
	Seq            int                 `json:"seq"`
	Plane          Plane               `json:"plane"`
	Protocol       llm.Protocol        `json:"protocol,omitempty"`
	Stage          string              `json:"stage,omitempty"`
	RecordedAt     time.Time           `json:"recorded_at,omitempty"`
	ZoneHashes     ZoneHashes          `json:"zone_hashes,omitempty"`
	VolatileFields []string            `json:"volatile_fields,omitempty"`
	LLMRequest     *LLMRequestRecord   `json:"llm_request,omitempty"`
	LLMResponse    *LLMResponseRecord  `json:"llm_response,omitempty"`
	Tool           *ToolRecord         `json:"tool,omitempty"`
	Usage          *llm.CanonicalUsage `json:"usage,omitempty"`
	PlannedReset   bool                `json:"planned_reset,omitempty"`
	ResetReason    kv.ResetReason      `json:"reset_reason,omitempty"`
}

// Cassette holds an in-memory cassette loaded from or ready to be written to disk.
type Cassette struct {
	Meta         Meta          `json:"meta"`
	Interactions []Interaction `json:"interactions"`
}
