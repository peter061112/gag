package llm

import (
	"context"
	"encoding/json"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

// Protocol identifies the upstream wire protocol implemented by a Provider driver.
type Protocol string

const (
	ProtocolOpenAIChat      Protocol = "openai_chat"
	ProtocolOpenAIResponses Protocol = "openai_responses"
	ProtocolAnthropic       Protocol = "anthropic"
)

// AuthMode selects how credentials are attached to outbound HTTP requests.
type AuthMode string

const (
	AuthBearer       AuthMode = "bearer"
	AuthXAPIKey      AuthMode = "x-api-key"
	AuthAPIKeyHeader AuthMode = "api-key"
	AuthNone         AuthMode = "none"
)

// Provider is the unified streaming LLM, token counting, discovery, and embeddings interface.
type Provider interface {
	Stream(ctx context.Context, req Request) (<-chan StreamEvent, error)
	CountTokens(ctx context.Context, req Request) (int64, error)
	ListModels(ctx context.Context) ([]ModelInfo, error)
	Embed(ctx context.Context, req EmbedRequest) (*EmbedResponse, error)
}

// Compacter is an optional interface implemented by providers supporting server-side
// context compaction (OpenAI Responses POST /v1/responses/compact).
type Compacter interface {
	Compact(ctx context.Context, req CompactRequest) (*CompactResponse, error)
}

// ContentPartKind enumerates canonical multimodal and tool content block kinds.
type ContentPartKind string

const (
	PartKindText          ContentPartKind = "text"
	PartKindThinking      ContentPartKind = "thinking"
	PartKindImage         ContentPartKind = "image"
	PartKindDocument      ContentPartKind = "document"
	PartKindToolUse       ContentPartKind = "tool_use"
	PartKindToolResult    ContentPartKind = "tool_result"
	PartKindToolReference ContentPartKind = "tool_reference"
)

// CacheControl specifies a prompt KV-cache breakpoint (e.g., Anthropic ephemeral 5m/1h).
type CacheControl struct {
	Type string `json:"type"`
	TTL  string `json:"ttl,omitempty"`
}

// ContentPart represents one typed content block within a Message.
type ContentPart struct {
	Kind ContentPartKind `json:"kind"`

	// Text content (PartKindText).
	Text string `json:"text,omitempty"`

	// Reasoning / thinking content (PartKindThinking).
	Thinking          string `json:"thinking,omitempty"`
	ThinkingSignature string `json:"thinking_signature,omitempty"`
	EncryptedContent  string `json:"encrypted_content,omitempty"`

	// Binary or data-URL attachment (PartKindImage, PartKindDocument).
	MediaType string `json:"media_type,omitempty"`
	Data      []byte `json:"data,omitempty"`
	DataURL   string `json:"data_url,omitempty"`
	Filename  string `json:"filename,omitempty"`

	// Tool invocation (PartKindToolUse) and tool output (PartKindToolResult).
	ToolCallID        string          `json:"tool_call_id,omitempty"`
	ToolName          string          `json:"tool_name,omitempty"`
	ToolInput         json.RawMessage `json:"tool_input,omitempty"`
	ToolResultContent string          `json:"tool_result_content,omitempty"`
	ToolResultParts   []ContentPart   `json:"tool_result_parts,omitempty"`
	IsError           bool            `json:"is_error,omitempty"`

	// Deferred tool reference block (PartKindToolReference, Anthropic tool_reference).
	ToolRefName string `json:"tool_ref_name,omitempty"`

	// Optional prompt cache breakpoint attached to this block.
	CacheControl *CacheControl `json:"cache_control,omitempty"`
}

// SystemBlock represents one system instruction block with optional KV-cache breakpoint.
type SystemBlock struct {
	Text         string        `json:"text"`
	CacheControl *CacheControl `json:"cache_control,omitempty"`
}

// Message represents a single conversation turn in canonical protocol-neutral form.
type Message struct {
	Role              string        `json:"role"`
	Content           []ContentPart `json:"content"`
	ThinkingSignature string        `json:"thinking_signature,omitempty"`
	ReasoningContent  string        `json:"reasoning_content,omitempty"`
	CacheControl      *CacheControl `json:"cache_control,omitempty"`
}

// ToolDefinition describes a callable tool schema with optional deferred loading.
type ToolDefinition struct {
	Name         string          `json:"name"`
	Description  string          `json:"description,omitempty"`
	Schema       json.RawMessage `json:"schema,omitempty"`
	DeferLoad    bool            `json:"defer_load,omitempty"`
	Namespace    string          `json:"namespace,omitempty"`
	CacheControl *CacheControl   `json:"cache_control,omitempty"`
}

// ModelPricing captures per-million-token pricing frozen at request StartedAt.
type ModelPricing struct {
	InputPerMillion      float64 `json:"input_per_million"`
	OutputPerMillion     float64 `json:"output_per_million"`
	CacheReadPerMillion  float64 `json:"cache_read_per_million"`
	CacheWritePerMillion float64 `json:"cache_write_per_million"`
	Currency             string  `json:"currency,omitempty"`
	Known                bool    `json:"known"`
}

// PricingSnapshotFunc resolves a model's pricing snapshot frozen at startedAt.
type PricingSnapshotFunc func(model string, startedAt time.Time) ModelPricing

// EffortWireSpec maps one canonical spi.EffortLevel onto wire fields for both protocols.
type EffortWireSpec struct {
	ReasoningEffort string `json:"reasoning_effort,omitempty"` // OpenAI reasoning_effort / reasoning.effort
	AnthropicEffort string `json:"anthropic_effort,omitempty"` // Anthropic output_config.effort
	ThinkingType    string `json:"thinking_type,omitempty"`    // Anthropic thinking.type: disabled|enabled|adaptive
	BudgetTokens    int    `json:"budget_tokens,omitempty"`    // Anthropic thinking.budget_tokens when enabled
}

// WireQuirks holds model- or dialect-specific wire compatibility toggles.
type WireQuirks struct {
	OmitStreamOptions        bool `json:"omit_stream_options,omitempty"`
	OmitPromptCacheKey       bool `json:"omit_prompt_cache_key,omitempty"`
	OmitPromptCacheRetention bool `json:"omit_prompt_cache_retention,omitempty"`
	ExtractInlineThinkTags   bool `json:"extract_inline_think_tags,omitempty"`
	MaxToolCallIDLen         int  `json:"max_tool_call_id_len,omitempty"`
}

// ModelCapabilities declares wire behavior, modality bounds, and pricing for a model.
type ModelCapabilities struct {
	ModelFamily                        string                             `json:"model_family,omitempty"`
	TokenizerFamily                    string                             `json:"tokenizer_family,omitempty"`
	ContextLimit                       int64                              `json:"context_limit,omitempty"`
	MaxOutput                          int                                `json:"max_output,omitempty"`
	DefaultMaxOutput                   int                                `json:"default_max_output,omitempty"`
	EffortMaxOutput                    map[spi.EffortLevel]int            `json:"effort_max_output,omitempty"`
	MaxImageBytes                      int                                `json:"max_image_bytes,omitempty"`
	MaxPDFBytes                        int                                `json:"max_pdf_bytes,omitempty"`
	InputModalities                    []string                           `json:"input_modalities,omitempty"`
	RequireReasoningRoundtripWithTools bool                               `json:"require_reasoning_roundtrip_with_tools,omitempty"`
	IgnoreSamplingParamsWhenThinking   bool                               `json:"ignore_sampling_params_when_thinking,omitempty"`
	EffortWireMap                      map[spi.EffortLevel]EffortWireSpec `json:"effort_wire_map,omitempty"`
	Pricing                            ModelPricing                       `json:"pricing,omitempty"`
	WireQuirks                         WireQuirks                         `json:"wire_quirks,omitempty"`
}

// EffectiveMaxOutputCap resolves the effective per-turn output budget cap O_cfg:
//  1. Explicit positive override (e.g. max_output_tokens config/flag), clamped to MaxOutput when MaxOutput > 0.
//  2. Effort-specific default cap in EffortMaxOutput (e.g. none=8K, high=64K, max=128K).
//  3. Model DefaultMaxOutput (if configured).
//  4. 0 (caller falls back to MaxOutput).
func (c ModelCapabilities) EffectiveMaxOutputCap(effort spi.EffortLevel, override int64) int64 {
	clamp := func(v int64) int64 {
		if c.MaxOutput > 0 && v > int64(c.MaxOutput) {
			return int64(c.MaxOutput)
		}
		return v
	}
	if override > 0 {
		return clamp(override)
	}
	if len(c.EffortMaxOutput) > 0 && effort != "" {
		if capTok, ok := c.EffortMaxOutput[effort]; ok && capTok > 0 {
			return clamp(int64(capTok))
		}
	}
	if c.DefaultMaxOutput > 0 {
		return clamp(int64(c.DefaultMaxOutput))
	}
	return 0
}

// Request is the canonical outbound LLM request accepted by all Provider implementations.
type Request struct {
	Model                string            `json:"model"`
	SystemBlocks         []SystemBlock     `json:"system_blocks,omitempty"`
	Tools                []ToolDefinition  `json:"tools,omitempty"`
	ToolSearch           bool              `json:"tool_search,omitempty"`
	Messages             []Message         `json:"messages"`
	Effort               spi.EffortLevel   `json:"effort,omitempty"`
	UltraConcurrent      bool              `json:"ultra_concurrent,omitempty"`
	MaxOutputTokens      int               `json:"max_output_tokens,omitempty"`
	Temperature          *float64          `json:"temperature,omitempty"`
	TopP                 *float64          `json:"top_p,omitempty"`
	TopK                 *int              `json:"top_k,omitempty"`
	PromptCacheKey       string            `json:"prompt_cache_key,omitempty"`
	PromptCacheRetention string            `json:"prompt_cache_retention,omitempty"`
	ResponseSchema       json.RawMessage   `json:"response_schema,omitempty"`
	Metadata             map[string]string `json:"metadata,omitempty"`
	ExtraHeaders         map[string]string `json:"extra_headers,omitempty"`
	BodyOverrides        map[string]any    `json:"body_overrides,omitempty"`
	Capabilities         *ModelCapabilities `json:"capabilities,omitempty"`
	StartedAt            time.Time         `json:"started_at,omitempty"`
}

// StopReason is the normalized termination reason across OpenAI and Anthropic protocols.
type StopReason string

const (
	StopReasonEndTurn       StopReason = "end_turn"
	StopReasonToolUse       StopReason = "tool_use"
	StopReasonMaxTokens     StopReason = "max_tokens"
	StopReasonContentFilter StopReason = "content_filter"
	StopReasonPauseTurn     StopReason = "pause_turn"
	StopReasonStopSequence  StopReason = "stop_sequence"
)

// NormalizeStopReason maps provider-specific finish_reason / stop_reason values
// into the canonical StopReason enum.
func NormalizeStopReason(raw string) StopReason {
	switch raw {
	case "", "stop", "end_turn", "completed":
		return StopReasonEndTurn
	case "tool_calls", "function_call", "tool_use":
		return StopReasonToolUse
	case "length", "max_tokens", "max_output_tokens":
		return StopReasonMaxTokens
	case "content_filter", "refusal":
		return StopReasonContentFilter
	case "pause_turn":
		return StopReasonPauseTurn
	case "stop_sequence":
		return StopReasonStopSequence
	default:
		return StopReason(raw)
	}
}

// StreamEventKind identifies the kind of incremental event emitted by Provider.Stream.
type StreamEventKind string

const (
	EventThinkDelta    StreamEventKind = "think_delta"
	EventContentDelta  StreamEventKind = "content_delta"
	EventToolCallStart StreamEventKind = "tool_call_start"
	EventToolCallDelta StreamEventKind = "tool_call_delta"
	EventToolCallDone  StreamEventKind = "tool_call_done"
	EventUsage         StreamEventKind = "usage"
	EventDone          StreamEventKind = "done"
	EventError         StreamEventKind = "error"
)

// StreamEvent carries one normalized streaming event from an upstream LLM provider.
type StreamEvent struct {
	Kind              StreamEventKind `json:"kind"`
	Index             int             `json:"index,omitempty"`
	Delta             string          `json:"delta,omitempty"`
	Signature         string          `json:"signature,omitempty"`
	EncryptedContent  string          `json:"encrypted_content,omitempty"`
	ToolCallID        string          `json:"tool_call_id,omitempty"`
	ToolName          string          `json:"tool_name,omitempty"`
	ToolInput         json.RawMessage `json:"tool_input,omitempty"`
	Usage             *CanonicalUsage `json:"usage,omitempty"`
	StopReason        StopReason      `json:"stop_reason,omitempty"`
	RawStopReason     string          `json:"raw_stop_reason,omitempty"`
	Err               error           `json:"-"`
	GatewayRequestID  string          `json:"gateway_request_id,omitempty"`
	UpstreamRequestID string          `json:"upstream_request_id,omitempty"`
}

// ModelInfo describes a model returned by GET /v1/models.
type ModelInfo struct {
	ID      string `json:"id"`
	Object  string `json:"object,omitempty"`
	OwnedBy string `json:"owned_by,omitempty"`
	Created int64  `json:"created,omitempty"`
}

// EmbedRequest requests vector embeddings via POST /v1/embeddings.
type EmbedRequest struct {
	Model          string            `json:"model"`
	Input          []string          `json:"input"`
	Dimensions     int               `json:"dimensions,omitempty"`
	EncodingFormat string            `json:"encoding_format,omitempty"`
	ExtraHeaders   map[string]string `json:"extra_headers,omitempty"`
	StartedAt      time.Time         `json:"started_at,omitempty"`
}

// EmbedResponse returns normalized vector embeddings and usage.
type EmbedResponse struct {
	Model             string         `json:"model"`
	Embeddings        [][]float64    `json:"embeddings"`
	Usage             CanonicalUsage `json:"usage"`
	GatewayRequestID  string         `json:"gateway_request_id,omitempty"`
	UpstreamRequestID string         `json:"upstream_request_id,omitempty"`
}

// CompactRequest invokes OpenAI Responses server-side compaction (POST /v1/responses/compact).
type CompactRequest struct {
	Model              string            `json:"model"`
	PreviousResponseID string            `json:"previous_response_id,omitempty"`
	Instructions       string            `json:"instructions,omitempty"`
	Messages           []Message         `json:"messages,omitempty"`
	ExtraHeaders       map[string]string `json:"extra_headers,omitempty"`
	StartedAt          time.Time         `json:"started_at,omitempty"`
}

// CompactResponse holds the result of POST /v1/responses/compact.
type CompactResponse struct {
	ID                string          `json:"id"`
	Output            json.RawMessage `json:"output"`
	Usage             CanonicalUsage  `json:"usage"`
	GatewayRequestID  string          `json:"gateway_request_id,omitempty"`
	UpstreamRequestID string          `json:"upstream_request_id,omitempty"`
}

// ToolCall is a reassembled tool call collected from streaming events.
type ToolCall struct {
	ID    string          `json:"id"`
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

// CollectedResponse aggregates all events from a completed Provider.Stream call.
type CollectedResponse struct {
	Text              string          `json:"text"`
	Thinking          string          `json:"thinking"`
	ThinkingSignature string          `json:"thinking_signature,omitempty"`
	ToolCalls         []ToolCall      `json:"tool_calls,omitempty"`
	Usage             *CanonicalUsage `json:"usage,omitempty"`
	StopReason        StopReason      `json:"stop_reason,omitempty"`
	RawStopReason     string          `json:"raw_stop_reason,omitempty"`
	GatewayRequestID  string          `json:"gateway_request_id,omitempty"`
	UpstreamRequestID string          `json:"upstream_request_id,omitempty"`
}

// CollectStream drains ch until completion or error and returns the assembled response.
func CollectStream(ctx context.Context, ch <-chan StreamEvent) (*CollectedResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	res := &CollectedResponse{}
	for {
		select {
		case <-ctx.Done():
			return res, ctx.Err()
		case ev, ok := <-ch:
			if !ok {
				return res, nil
			}
			if ev.GatewayRequestID != "" {
				res.GatewayRequestID = ev.GatewayRequestID
			}
			if ev.UpstreamRequestID != "" {
				res.UpstreamRequestID = ev.UpstreamRequestID
			}
			switch ev.Kind {
			case EventThinkDelta:
				res.Thinking += ev.Delta
				if ev.Signature != "" {
					res.ThinkingSignature += ev.Signature
				}
			case EventContentDelta:
				res.Text += ev.Delta
			case EventToolCallDone:
				res.ToolCalls = append(res.ToolCalls, ToolCall{
					ID:    ev.ToolCallID,
					Name:  ev.ToolName,
					Input: NormalizeToolInput(ev.ToolInput),
				})
			case EventUsage:
				if ev.Usage != nil {
					cp := *ev.Usage
					res.Usage = &cp
				}
			case EventDone:
				res.StopReason = ev.StopReason
				res.RawStopReason = ev.RawStopReason
			case EventError:
				return res, ev.Err
			}
		}
	}
}

// NormalizeToolInput ensures tool_use / function arguments are always a valid JSON object
// ("{}" when empty, whitespace-only, or JSON null).
func NormalizeToolInput(raw json.RawMessage) json.RawMessage {
	trimmed := trimSpaceBytes(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" || string(trimmed) == `""` {
		return json.RawMessage(`{}`)
	}
	out := make(json.RawMessage, len(trimmed))
	copy(out, trimmed)
	return out
}

func trimSpaceBytes(b []byte) []byte {
	start := 0
	for start < len(b) && (b[start] == ' ' || b[start] == '\t' || b[start] == '\r' || b[start] == '\n') {
		start++
	}
	end := len(b)
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\r' || b[end-1] == '\n') {
		end--
	}
	return b[start:end]
}
