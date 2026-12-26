package config

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/peter061112/gag/pkg/spi"
)

// ModelPricing defines per-million-token pricing for cost estimation and billing freeze.
type ModelPricing struct {
	Currency        string  `json:"currency,omitempty" toml:"currency"`
	InputPer1M      float64 `json:"input_per_1m,omitempty" toml:"input_per_1m"`
	OutputPer1M     float64 `json:"output_per_1m,omitempty" toml:"output_per_1m"`
	CacheReadPer1M  float64 `json:"cache_read_per_1m,omitempty" toml:"cache_read_per_1m"`
	CacheWritePer1M float64 `json:"cache_write_per_1m,omitempty" toml:"cache_write_per_1m"`
}

// ModelPricingOverlay carries optional pointer fields for field-level overlay merge.
type ModelPricingOverlay struct {
	Currency        *string  `json:"currency,omitempty" toml:"currency"`
	InputPer1M      *float64 `json:"input_per_1m,omitempty" toml:"input_per_1m"`
	OutputPer1M     *float64 `json:"output_per_1m,omitempty" toml:"output_per_1m"`
	CacheReadPer1M  *float64 `json:"cache_read_per_1m,omitempty" toml:"cache_read_per_1m"`
	CacheWritePer1M *float64 `json:"cache_write_per_1m,omitempty" toml:"cache_write_per_1m"`
}

// WireQuirks captures model- or dialect-specific wire protocol quirks.
type WireQuirks struct {
	OmitStreamOptions       bool `json:"omit_stream_options,omitempty" toml:"omit_stream_options"`
	OmitPromptCacheKey      bool `json:"omit_prompt_cache_key,omitempty" toml:"omit_prompt_cache_key"`
	ExtractInlineThinkTags  bool `json:"extract_inline_think_tags,omitempty" toml:"extract_inline_think_tags"`
	MaxToolCallIDLen        int  `json:"max_tool_call_id_len,omitempty" toml:"max_tool_call_id_len"`
	DeepSeekEmptyThinking   bool `json:"deepseek_empty_thinking,omitempty" toml:"deepseek_empty_thinking"`
	AnthropicThinkingBudget int  `json:"anthropic_thinking_budget,omitempty" toml:"anthropic_thinking_budget"`
}

// WireQuirksOverlay carries pointer fields for partial field-level overlay merging.
type WireQuirksOverlay struct {
	OmitStreamOptions       *bool `json:"omit_stream_options,omitempty" toml:"omit_stream_options"`
	OmitPromptCacheKey      *bool `json:"omit_prompt_cache_key,omitempty" toml:"omit_prompt_cache_key"`
	ExtractInlineThinkTags  *bool `json:"extract_inline_think_tags,omitempty" toml:"extract_inline_think_tags"`
	MaxToolCallIDLen        *int  `json:"max_tool_call_id_len,omitempty" toml:"max_tool_call_id_len"`
	DeepSeekEmptyThinking   *bool `json:"deepseek_empty_thinking,omitempty" toml:"deepseek_empty_thinking"`
	AnthropicThinkingBudget *int  `json:"anthropic_thinking_budget,omitempty" toml:"anthropic_thinking_budget"`
}

// WireEffort represents the upstream wire payload mapped from a canonical client effort level.
type WireEffort struct {
	ReasoningEffort string         `json:"reasoning_effort,omitempty" toml:"reasoning_effort"`
	OutputEffort    string         `json:"output_effort,omitempty" toml:"output_effort"`
	ThinkingBudget  int            `json:"thinking_budget,omitempty" toml:"thinking_budget"`
	ThinkingType    string         `json:"thinking_type,omitempty" toml:"thinking_type"`
	Extra           map[string]any `json:"extra,omitempty" toml:"extra"`
}

// ModelSpec holds the merged canonical metadata for a single model.
type ModelSpec struct {
	ID                             string                         `json:"model_id" toml:"model_id"`
	WireAPI                        string                         `json:"wire_api,omitempty" toml:"wire_api"`
	Dialect                        string                         `json:"dialect,omitempty" toml:"dialect"`
	Aliases                        []string                       `json:"aliases,omitempty" toml:"aliases"`
	InputModalities                []string                       `json:"input_modalities,omitempty" toml:"input_modalities"`
	ContextWindow                  int                            `json:"max_context,omitempty" toml:"max_context"`
	MaxOutput                      int                            `json:"max_output,omitempty" toml:"max_output"`
	DefaultMaxOutput               int                            `json:"default_max_output,omitempty" toml:"default_max_output"`
	EffortMaxOutput                map[spi.EffortLevel]int        `json:"effort_max_output,omitempty" toml:"effort_max_output"`
	SupportsVision                 bool                           `json:"supports_vision,omitempty" toml:"supports_vision"`
	SupportsTools                  bool                           `json:"supports_tools,omitempty" toml:"supports_tools"`
	SupportsStructuredOutput       bool                           `json:"supports_structured_output,omitempty" toml:"supports_structured_output"`
	SupportsThinking               bool                           `json:"supports_thinking,omitempty" toml:"supports_thinking"`
	Supports1M                     bool                           `json:"supports_1m,omitempty" toml:"supports_1m"`
	Prefer1M                       bool                           `json:"prefer_1m,omitempty" toml:"prefer_1m"`
	MaxImageBytes                  int64                          `json:"max_image_bytes,omitempty" toml:"max_image_bytes"`
	TokenizerFamily                string                         `json:"tokenizer_family,omitempty" toml:"tokenizer_family"`
	InterleavedReasoningField      string                         `json:"interleaved_reasoning_field,omitempty" toml:"interleaved_reasoning_field"`
	RequireReasoningRoundtripTools bool                           `json:"require_reasoning_roundtrip_with_tools,omitempty" toml:"require_reasoning_roundtrip_with_tools"`
	IgnoreSamplingParamsWhenThink  bool                           `json:"ignore_sampling_params_when_thinking,omitempty" toml:"ignore_sampling_params_when_thinking"`
	EffortLevels                   []spi.EffortLevel              `json:"effort_levels,omitempty" toml:"effort_levels"`
	DefaultEffort                  spi.EffortLevel                `json:"default_effort,omitempty" toml:"default_effort"`
	EffortWireMap                  map[spi.EffortLevel]WireEffort `json:"effort_wire_map,omitempty" toml:"effort_wire_map"`
	UltraMode                      bool                           `json:"ultra_mode,omitempty" toml:"ultra_mode"`
	ForceInherit                   bool                           `json:"force_inherit,omitempty" toml:"force_inherit"`
	Pricing                        *ModelPricing                  `json:"pricing,omitempty" toml:"pricing"`
	WireQuirks                     *WireQuirks                    `json:"wire_quirks,omitempty" toml:"wire_quirks"`
	Options                        map[string]any                 `json:"options,omitempty" toml:"options"`
}

// MaxContext returns the model's context window C (aligned with FUN-108 compaction formulas).
func (m ModelSpec) MaxContext() int {
	return m.ContextWindow
}

// EffectiveMaxOutputCap resolves the effective per-turn output cap O_cfg for this model
// given an active reasoning effort and an optional user override (<=0 means use model default).
func (m ModelSpec) EffectiveMaxOutputCap(effort spi.EffortLevel, override int64) int64 {
	clamp := func(v int64) int64 {
		if m.MaxOutput > 0 && v > int64(m.MaxOutput) {
			return int64(m.MaxOutput)
		}
		return v
	}
	if override > 0 {
		return clamp(override)
	}
	if len(m.EffortMaxOutput) > 0 && effort != "" {
		if capTok, ok := m.EffortMaxOutput[effort]; ok && capTok > 0 {
			return clamp(int64(capTok))
		}
	}
	if m.DefaultMaxOutput > 0 {
		return clamp(int64(m.DefaultMaxOutput))
	}
	return 0
}

// SupportsModality reports whether the model accepts the given input modality (e.g. "text", "image", "pdf").
func (m ModelSpec) SupportsModality(modality string) bool {
	want := strings.ToLower(strings.TrimSpace(modality))
	if want == "image" && m.SupportsVision {
		return true
	}
	for _, mod := range m.InputModalities {
		if strings.ToLower(strings.TrimSpace(mod)) == want {
			return true
		}
	}
	return false
}

// Clone returns a deep copy of m.
func (m ModelSpec) Clone() ModelSpec {
	cp := m
	cp.Aliases = slices.Clone(m.Aliases)
	cp.InputModalities = slices.Clone(m.InputModalities)
	cp.EffortLevels = slices.Clone(m.EffortLevels)
	if m.EffortMaxOutput != nil {
		cp.EffortMaxOutput = maps.Clone(m.EffortMaxOutput)
	}
	if m.EffortWireMap != nil {
		cp.EffortWireMap = make(map[spi.EffortLevel]WireEffort, len(m.EffortWireMap))
		for k, v := range m.EffortWireMap {
			vCopy := v
			if v.Extra != nil {
				vCopy.Extra = deepCloneMap(v.Extra)
			}
			cp.EffortWireMap[k] = vCopy
		}
	}
	if m.Pricing != nil {
		p := *m.Pricing
		cp.Pricing = &p
	}
	if m.WireQuirks != nil {
		q := *m.WireQuirks
		cp.WireQuirks = &q
	}
	if m.Options != nil {
		cp.Options = deepCloneMap(m.Options)
	}
	return cp
}

// ModelOverlay specifies partial field-level updates to merge onto a ModelSpec by model_id.
type ModelOverlay struct {
	ID                             string                         `json:"model_id,omitempty" toml:"model_id"`
	WireAPI                        *string                        `json:"wire_api,omitempty" toml:"wire_api"`
	Dialect                        *string                        `json:"dialect,omitempty" toml:"dialect"`
	Aliases                        []string                       `json:"aliases,omitempty" toml:"aliases"`
	InputModalities                []string                       `json:"input_modalities,omitempty" toml:"input_modalities"`
	ContextWindow                  *int                           `json:"context_window,omitempty" toml:"context_window"`
	MaxContext                     *int                           `json:"max_context,omitempty" toml:"max_context"`
	MaxOutput                      *int                           `json:"max_output,omitempty" toml:"max_output"`
	DefaultMaxOutput               *int                           `json:"default_max_output,omitempty" toml:"default_max_output"`
	EffortMaxOutput                map[spi.EffortLevel]int        `json:"effort_max_output,omitempty" toml:"effort_max_output"`
	SupportsVision                 *bool                          `json:"supports_vision,omitempty" toml:"supports_vision"`
	SupportsTools                  *bool                          `json:"supports_tools,omitempty" toml:"supports_tools"`
	SupportsStructuredOutput       *bool                          `json:"supports_structured_output,omitempty" toml:"supports_structured_output"`
	SupportsThinking               *bool                          `json:"supports_thinking,omitempty" toml:"supports_thinking"`
	Supports1M                     *bool                          `json:"supports_1m,omitempty" toml:"supports_1m"`
	Prefer1M                       *bool                          `json:"prefer_1m,omitempty" toml:"prefer_1m"`
	MaxImageBytes                  *int64                         `json:"max_image_bytes,omitempty" toml:"max_image_bytes"`
	TokenizerFamily                *string                        `json:"tokenizer_family,omitempty" toml:"tokenizer_family"`
	InterleavedReasoningField      *string                        `json:"interleaved_reasoning_field,omitempty" toml:"interleaved_reasoning_field"`
	RequireReasoningRoundtripTools *bool                          `json:"require_reasoning_roundtrip_with_tools,omitempty" toml:"require_reasoning_roundtrip_with_tools"`
	IgnoreSamplingParamsWhenThink  *bool                          `json:"ignore_sampling_params_when_thinking,omitempty" toml:"ignore_sampling_params_when_thinking"`
	EffortLevels                   []spi.EffortLevel              `json:"effort_levels,omitempty" toml:"effort_levels"`
	DefaultEffort                  *spi.EffortLevel               `json:"default_effort,omitempty" toml:"default_effort"`
	EffortWireMap                  map[spi.EffortLevel]WireEffort `json:"effort_wire_map,omitempty" toml:"effort_wire_map"`
	UltraMode                      *bool                          `json:"ultra_mode,omitempty" toml:"ultra_mode"`
	ForceInherit                   *bool                          `json:"force_inherit,omitempty" toml:"force_inherit"`
	Pricing                        *ModelPricingOverlay           `json:"pricing,omitempty" toml:"pricing"`
	WireQuirks                     *WireQuirksOverlay             `json:"wire_quirks,omitempty" toml:"wire_quirks"`
	Options                        map[string]any                 `json:"options,omitempty" toml:"options"`
}

// ResolvedEffort pairs the canonical EffortLevel, orthogonal UltraMode flag, and upstream WireEffort payload.
type ResolvedEffort struct {
	Level     spi.EffortLevel
	UltraMode bool
	Wire      WireEffort
}

// ModelCatalog stores built-in and overlaid model metadata merged by canonical model_id
// (never replacing the full catalog on overlay).
type ModelCatalog struct {
	models  map[string]ModelSpec
	aliases map[string]string // lowercased alias -> canonical model_id
}

// NewModelCatalog constructs a ModelCatalog seeded with generic open-source built-in models.
func NewModelCatalog() *ModelCatalog {
	c := &ModelCatalog{
		models:  make(map[string]ModelSpec),
		aliases: make(map[string]string),
	}
	for _, m := range builtinModels() {
		c.models[m.ID] = m.Clone()
	}
	c.rebuildAliases()
	return c
}

func builtinModels() []ModelSpec {
	allEfforts := []spi.EffortLevel{
		spi.EffortNone, spi.EffortLow, spi.EffortMedium,
		spi.EffortHigh, spi.EffortXHigh, spi.EffortMax, spi.EffortUltra,
	}
	openaiWireMap := map[spi.EffortLevel]WireEffort{
		spi.EffortNone:   {ReasoningEffort: "none"},
		spi.EffortLow:    {ReasoningEffort: "low"},
		spi.EffortMedium: {ReasoningEffort: "medium"},
		spi.EffortHigh:   {ReasoningEffort: "high"},
		spi.EffortXHigh:  {ReasoningEffort: "xhigh"},
		spi.EffortMax:    {ReasoningEffort: "high"},
		spi.EffortUltra:  {ReasoningEffort: "xhigh"},
	}
	anthropicWireMap := map[spi.EffortLevel]WireEffort{
		spi.EffortNone:   {OutputEffort: "low", ThinkingType: "disabled", ThinkingBudget: 0},
		spi.EffortLow:    {OutputEffort: "low", ThinkingType: "enabled", ThinkingBudget: 2048},
		spi.EffortMedium: {OutputEffort: "medium", ThinkingType: "enabled", ThinkingBudget: 8192},
		spi.EffortHigh:   {OutputEffort: "high", ThinkingType: "enabled", ThinkingBudget: 16384},
		spi.EffortXHigh:  {OutputEffort: "high", ThinkingType: "enabled", ThinkingBudget: 32768},
		spi.EffortMax:    {OutputEffort: "max", ThinkingType: "enabled", ThinkingBudget: 65536},
		spi.EffortUltra:  {OutputEffort: "max", ThinkingType: "adaptive", ThinkingBudget: 65536},
	}

	return []ModelSpec{
		{
			ID:                       "gpt-5",
			WireAPI:                  "openai_responses",
			Dialect:                  "openai",
			Aliases:                  []string{"gpt5", "openai/gpt-5"},
			InputModalities:          []string{"text", "image", "pdf"},
			ContextWindow:            400000,
			MaxOutput:                128000,
			SupportsVision:           true,
			SupportsTools:            true,
			SupportsStructuredOutput: true,
			SupportsThinking:         true,
			MaxImageBytes:            20 * 1024 * 1024,
			TokenizerFamily:          "o200k",
			EffortLevels:             allEfforts,
			DefaultEffort:            spi.EffortMedium,
			EffortWireMap:            openaiWireMap,
			Pricing: &ModelPricing{
				Currency:        "USD",
				InputPer1M:      1.25,
				OutputPer1M:     10.0,
				CacheReadPer1M:  0.125,
				CacheWritePer1M: 1.25,
			},
			WireQuirks: &WireQuirks{
				MaxToolCallIDLen: 40,
			},
		},
		{
			ID:                       "gpt-4.1",
			WireAPI:                  "openai_chat",
			Dialect:                  "openai",
			Aliases:                  []string{"gpt4.1", "gpt-4.1-latest"},
			InputModalities:          []string{"text", "image"},
			ContextWindow:            1047576,
			MaxOutput:                32768,
			SupportsVision:           true,
			SupportsTools:            true,
			SupportsStructuredOutput: true,
			SupportsThinking:         false,
			Supports1M:               true,
			Prefer1M:                 true,
			MaxImageBytes:            20 * 1024 * 1024,
			TokenizerFamily:          "o200k",
			EffortLevels:             []spi.EffortLevel{spi.EffortNone},
			DefaultEffort:            spi.EffortNone,
			EffortWireMap: map[spi.EffortLevel]WireEffort{
				spi.EffortNone: {ReasoningEffort: "none"},
			},
			Pricing: &ModelPricing{
				Currency:       "USD",
				InputPer1M:     2.0,
				OutputPer1M:    8.0,
				CacheReadPer1M: 0.5,
			},
		},
		{
			ID:                             "claude-sonnet-4-5",
			WireAPI:                        "anthropic_messages",
			Dialect:                        "anthropic",
			Aliases:                        []string{"sonnet", "claude-sonnet"},
			InputModalities:                []string{"text", "image", "pdf"},
			ContextWindow:                  200000,
			MaxOutput:                      64000,
			SupportsVision:                 true,
			SupportsTools:                  true,
			SupportsStructuredOutput:       true,
			SupportsThinking:               true,
			Supports1M:                     true,
			Prefer1M:                       false,
			MaxImageBytes:                  5 * 1024 * 1024,
			TokenizerFamily:                "claude",
			InterleavedReasoningField:      "thinking",
			RequireReasoningRoundtripTools: true,
			IgnoreSamplingParamsWhenThink:  true,
			EffortLevels:                   allEfforts,
			DefaultEffort:                  spi.EffortMedium,
			EffortWireMap:                  anthropicWireMap,
			Pricing: &ModelPricing{
				Currency:        "USD",
				InputPer1M:      3.0,
				OutputPer1M:     15.0,
				CacheReadPer1M:  0.30,
				CacheWritePer1M: 3.75,
			},
			WireQuirks: &WireQuirks{
				MaxToolCallIDLen:        40,
				AnthropicThinkingBudget: 8192,
			},
		},
		{
			ID:                             "claude-opus-4-5",
			WireAPI:                        "anthropic_messages",
			Dialect:                        "anthropic",
			Aliases:                        []string{"opus", "claude-opus"},
			InputModalities:                []string{"text", "image", "pdf"},
			ContextWindow:                  200000,
			MaxOutput:                      64000,
			SupportsVision:                 true,
			SupportsTools:                  true,
			SupportsStructuredOutput:       true,
			SupportsThinking:               true,
			Supports1M:                     true,
			Prefer1M:                       false,
			MaxImageBytes:                  5 * 1024 * 1024,
			TokenizerFamily:                "claude",
			InterleavedReasoningField:      "thinking",
			RequireReasoningRoundtripTools: true,
			IgnoreSamplingParamsWhenThink:  true,
			EffortLevels:                   allEfforts,
			DefaultEffort:                  spi.EffortHigh,
			EffortWireMap:                  anthropicWireMap,
			Pricing: &ModelPricing{
				Currency:        "USD",
				InputPer1M:      15.0,
				OutputPer1M:     75.0,
				CacheReadPer1M:  1.50,
				CacheWritePer1M: 18.75,
			},
			WireQuirks: &WireQuirks{
				MaxToolCallIDLen:        40,
				AnthropicThinkingBudget: 16384,
			},
		},
		{
			ID:                             "deepseek-flash",
			WireAPI:                        "openai_chat",
			Dialect:                        "deepseek",
			Aliases:                        []string{"deepseek-v4-flash", "deepseek-v4-flash-vision-exp"},
			InputModalities:                []string{"text", "image"},
			ContextWindow:                  1000000,
			MaxOutput:                      393216, // Official DeepSeek 384K = 384 * 1024 hard API ceiling.
			DefaultMaxOutput:               65536,  // Official DeepSeek thinking-mode default 64K.
			EffortMaxOutput: map[spi.EffortLevel]int{
				spi.EffortNone:   8192,   // Official non-thinking default 8K.
				spi.EffortLow:    65536,  // Official thinking default 64K.
				spi.EffortMedium: 65536,  // Maps to high (64K).
				spi.EffortHigh:   65536,  // Official thinking default 64K.
				spi.EffortXHigh:  65536,  // Maps to high (64K).
				spi.EffortMax:    131072, // Official max-effort default 128K.
				spi.EffortUltra:  131072, // Maps to max (128K).
			},
			SupportsVision:                 true,
			SupportsTools:                  true,
			SupportsStructuredOutput:       true,
			SupportsThinking:               true,
			Supports1M:                     true,
			Prefer1M:                       true,
			MaxImageBytes:                  20 * 1024 * 1024,
			TokenizerFamily:                "deepseek",
			InterleavedReasoningField:      "reasoning_content",
			RequireReasoningRoundtripTools: true,
			IgnoreSamplingParamsWhenThink:  true,
			EffortLevels:                   allEfforts,
			DefaultEffort:                  spi.EffortHigh,
			EffortWireMap: map[spi.EffortLevel]WireEffort{
				spi.EffortNone:   {ReasoningEffort: "none", ThinkingType: "disabled"},
				spi.EffortLow:    {ReasoningEffort: "low", ThinkingType: "enabled"},
				spi.EffortMedium: {ReasoningEffort: "high", ThinkingType: "enabled"},
				spi.EffortHigh:   {ReasoningEffort: "high", ThinkingType: "enabled"},
				spi.EffortXHigh:  {ReasoningEffort: "high", ThinkingType: "enabled"},
				spi.EffortMax:    {ReasoningEffort: "max", ThinkingType: "enabled"},
				spi.EffortUltra:  {ReasoningEffort: "max", ThinkingType: "enabled"},
			},
			Pricing: &ModelPricing{
				Currency:       "USD",
				InputPer1M:     0.30,
				OutputPer1M:    1.20,
				CacheReadPer1M: 0.006,
			},
			WireQuirks: &WireQuirks{
				DeepSeekEmptyThinking:  true,
				ExtractInlineThinkTags: true,
				OmitPromptCacheKey:     true,
				MaxToolCallIDLen:       40,
			},
		},
		{
			ID:                             "deepseek-v4-pro",
			WireAPI:                        "openai_chat",
			Dialect:                        "deepseek",
			InputModalities:                []string{"text"},
			ContextWindow:                  1000000,
			MaxOutput:                      393216, // Official DeepSeek 384K = 384 * 1024 hard API ceiling.
			DefaultMaxOutput:               65536,  // Official DeepSeek thinking-mode default 64K.
			EffortMaxOutput: map[spi.EffortLevel]int{
				spi.EffortNone:   8192,
				spi.EffortLow:    65536,
				spi.EffortMedium: 65536,
				spi.EffortHigh:   65536,
				spi.EffortXHigh:  65536,
				spi.EffortMax:    131072,
				spi.EffortUltra:  131072,
			},
			SupportsVision:                 false,
			SupportsTools:                  true,
			SupportsStructuredOutput:       true,
			SupportsThinking:               true,
			Supports1M:                     true,
			Prefer1M:                       true,
			TokenizerFamily:                "deepseek",
			InterleavedReasoningField:      "reasoning_content",
			RequireReasoningRoundtripTools: true,
			IgnoreSamplingParamsWhenThink:  true,
			EffortLevels:                   allEfforts,
			DefaultEffort:                  spi.EffortHigh,
			EffortWireMap: map[spi.EffortLevel]WireEffort{
				spi.EffortNone:   {ReasoningEffort: "none", ThinkingType: "disabled"},
				spi.EffortLow:    {ReasoningEffort: "low", ThinkingType: "enabled"},
				spi.EffortMedium: {ReasoningEffort: "high", ThinkingType: "enabled"},
				spi.EffortHigh:   {ReasoningEffort: "high", ThinkingType: "enabled"},
				spi.EffortXHigh:  {ReasoningEffort: "high", ThinkingType: "enabled"},
				spi.EffortMax:    {ReasoningEffort: "max", ThinkingType: "enabled"},
				spi.EffortUltra:  {ReasoningEffort: "max", ThinkingType: "enabled"},
			},
			Pricing: &ModelPricing{
				Currency:       "USD",
				InputPer1M:     1.32,
				OutputPer1M:    3.96,
				CacheReadPer1M: 0.044,
			},
			WireQuirks: &WireQuirks{
				DeepSeekEmptyThinking:  true,
				ExtractInlineThinkTags: true,
				OmitPromptCacheKey:     true,
				MaxToolCallIDLen:       40,
			},
		},
		{
			ID:                             "deepseek-reasoner",
			WireAPI:                        "openai_chat",
			Dialect:                        "deepseek",
			Aliases:                        []string{"deepseek-r1", "r1"},
			InputModalities:                []string{"text"},
			ContextWindow:                  128000,
			MaxOutput:                      64000,
			SupportsVision:                 false,
			SupportsTools:                  true,
			SupportsStructuredOutput:       true,
			SupportsThinking:               true,
			TokenizerFamily:                "deepseek",
			InterleavedReasoningField:      "reasoning_content",
			RequireReasoningRoundtripTools: true,
			IgnoreSamplingParamsWhenThink:  true,
			EffortLevels:                   []spi.EffortLevel{spi.EffortLow, spi.EffortMedium, spi.EffortHigh, spi.EffortMax},
			DefaultEffort:                  spi.EffortMedium,
			EffortWireMap: map[spi.EffortLevel]WireEffort{
				spi.EffortLow:    {ReasoningEffort: "low"},
				spi.EffortMedium: {ReasoningEffort: "medium"},
				spi.EffortHigh:   {ReasoningEffort: "high"},
				spi.EffortMax:    {ReasoningEffort: "high"},
			},
			Pricing: &ModelPricing{
				Currency:       "USD",
				InputPer1M:     0.55,
				OutputPer1M:    2.19,
				CacheReadPer1M: 0.14,
			},
			WireQuirks: &WireQuirks{
				DeepSeekEmptyThinking:  true,
				ExtractInlineThinkTags: true,
				OmitPromptCacheKey:     true,
				MaxToolCallIDLen:       40,
			},
		},
		{
			ID:                       "gemini-2.5-pro",
			WireAPI:                  "openai_chat",
			Dialect:                  "gemini",
			Aliases:                  []string{"gemini-pro"},
			InputModalities:          []string{"text", "image", "pdf"},
			ContextWindow:            1048576,
			MaxOutput:                65536,
			SupportsVision:           true,
			SupportsTools:            true,
			SupportsStructuredOutput: true,
			SupportsThinking:         true,
			Supports1M:               true,
			Prefer1M:                 true,
			MaxImageBytes:            20 * 1024 * 1024,
			TokenizerFamily:          "gemini",
			EffortLevels:             allEfforts,
			DefaultEffort:            spi.EffortMedium,
			EffortWireMap:            openaiWireMap,
			Pricing: &ModelPricing{
				Currency:       "USD",
				InputPer1M:     1.25,
				OutputPer1M:    10.0,
				CacheReadPer1M: 0.3125,
			},
		},
	}
}

func (c *ModelCatalog) rebuildAliases() {
	c.aliases = make(map[string]string)
	// Sort canonical IDs so alias resolution is deterministic if two entries ever collide.
	ids := c.ListIDs()
	for _, id := range ids {
		m := c.models[id]
		for _, alias := range m.Aliases {
			norm := strings.ToLower(strings.TrimSpace(alias))
			if norm != "" && norm != strings.ToLower(id) {
				c.aliases[norm] = id
			}
		}
	}
}

// Count returns the total number of models in the catalog.
func (c *ModelCatalog) Count() int {
	return len(c.models)
}

// ListIDs returns all canonical model_ids sorted lexicographically.
func (c *ModelCatalog) ListIDs() []string {
	ids := make([]string, 0, len(c.models))
	for id := range c.models {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// List returns deep copies of all ModelSpecs sorted lexicographically by ID.
func (c *ModelCatalog) List() []ModelSpec {
	ids := c.ListIDs()
	out := make([]ModelSpec, 0, len(ids))
	for _, id := range ids {
		out = append(out, c.models[id].Clone())
	}
	return out
}

// ResolveCanonicalID normalizes a model name or alias to its canonical model_id.
func (c *ModelCatalog) ResolveCanonicalID(nameOrAlias string) (string, bool) {
	trimmed := strings.TrimSpace(nameOrAlias)
	if trimmed == "" {
		return "", false
	}
	if _, ok := c.models[trimmed]; ok {
		return trimmed, true
	}
	lower := strings.ToLower(trimmed)
	for id := range c.models {
		if strings.ToLower(id) == lower {
			return id, true
		}
	}
	if canonical, ok := c.aliases[lower]; ok {
		return canonical, true
	}
	return "", false
}

// Get retrieves a deep copy of the ModelSpec matching model_id or any registered alias.
func (c *ModelCatalog) Get(nameOrAlias string) (ModelSpec, bool) {
	id, ok := c.ResolveCanonicalID(nameOrAlias)
	if !ok {
		return ModelSpec{}, false
	}
	return c.models[id].Clone(), true
}

// MergeOverlay performs field-level deep merge of ov into the model identified by modelID
// (or ov.ID), creating a new entry if absent while leaving all other models untouched.
func (c *ModelCatalog) MergeOverlay(modelID string, ov ModelOverlay) error {
	id := strings.TrimSpace(modelID)
	if id == "" {
		id = strings.TrimSpace(ov.ID)
	}
	if id == "" {
		return fmt.Errorf("%w: overlay missing model_id", ErrModelNotFound)
	}
	// If modelID is an alias of an existing canonical model, merge into canonical entry.
	if canonical, ok := c.ResolveCanonicalID(id); ok {
		id = canonical
	}

	cur, exists := c.models[id]
	if !exists {
		cur = ModelSpec{ID: id}
	} else {
		cur = cur.Clone()
	}

	if ov.WireAPI != nil {
		cur.WireAPI = *ov.WireAPI
	}
	if ov.Dialect != nil {
		cur.Dialect = *ov.Dialect
	}
	if ov.Aliases != nil {
		cur.Aliases = slices.Clone(ov.Aliases)
	}
	if ov.InputModalities != nil {
		cur.InputModalities = slices.Clone(ov.InputModalities)
		if ov.SupportsVision == nil {
			for _, mod := range cur.InputModalities {
				if strings.EqualFold(mod, "image") {
					cur.SupportsVision = true
					break
				}
			}
		}
	}
	if ov.MaxContext != nil {
		cur.ContextWindow = *ov.MaxContext
	} else if ov.ContextWindow != nil {
		cur.ContextWindow = *ov.ContextWindow
	}
	if ov.MaxOutput != nil {
		cur.MaxOutput = *ov.MaxOutput
	}
	if ov.DefaultMaxOutput != nil {
		cur.DefaultMaxOutput = *ov.DefaultMaxOutput
	}
	if len(ov.EffortMaxOutput) > 0 {
		if cur.EffortMaxOutput == nil {
			cur.EffortMaxOutput = make(map[spi.EffortLevel]int, len(ov.EffortMaxOutput))
		}
		for lvl, capTok := range ov.EffortMaxOutput {
			if !lvl.Valid() {
				return fmt.Errorf("%w: effort_max_output key %q on model %q", ErrUnsupportedEffort, lvl, id)
			}
			cur.EffortMaxOutput[lvl] = capTok
		}
	}
	if ov.SupportsVision != nil {
		cur.SupportsVision = *ov.SupportsVision
	}
	if ov.SupportsTools != nil {
		cur.SupportsTools = *ov.SupportsTools
	}
	if ov.SupportsStructuredOutput != nil {
		cur.SupportsStructuredOutput = *ov.SupportsStructuredOutput
	}
	if ov.SupportsThinking != nil {
		cur.SupportsThinking = *ov.SupportsThinking
	}
	if ov.Supports1M != nil {
		cur.Supports1M = *ov.Supports1M
	}
	if ov.Prefer1M != nil {
		cur.Prefer1M = *ov.Prefer1M
	}
	if ov.MaxImageBytes != nil {
		cur.MaxImageBytes = *ov.MaxImageBytes
	}
	if ov.TokenizerFamily != nil {
		cur.TokenizerFamily = *ov.TokenizerFamily
	}
	if ov.InterleavedReasoningField != nil {
		cur.InterleavedReasoningField = *ov.InterleavedReasoningField
	}
	if ov.RequireReasoningRoundtripTools != nil {
		cur.RequireReasoningRoundtripTools = *ov.RequireReasoningRoundtripTools
	}
	if ov.IgnoreSamplingParamsWhenThink != nil {
		cur.IgnoreSamplingParamsWhenThink = *ov.IgnoreSamplingParamsWhenThink
	}
	if ov.EffortLevels != nil {
		for _, lvl := range ov.EffortLevels {
			if !lvl.Valid() {
				return fmt.Errorf("%w: %q on model %q", ErrUnsupportedEffort, lvl, id)
			}
		}
		cur.EffortLevels = slices.Clone(ov.EffortLevels)
	}
	if ov.DefaultEffort != nil {
		if !ov.DefaultEffort.Valid() {
			return fmt.Errorf("%w: default_effort %q on model %q", ErrUnsupportedEffort, *ov.DefaultEffort, id)
		}
		cur.DefaultEffort = *ov.DefaultEffort
	}
	if len(ov.EffortWireMap) > 0 {
		if cur.EffortWireMap == nil {
			cur.EffortWireMap = make(map[spi.EffortLevel]WireEffort, len(ov.EffortWireMap))
		}
		for lvl, we := range ov.EffortWireMap {
			if !lvl.Valid() {
				return fmt.Errorf("%w: effort_wire_map key %q on model %q", ErrUnsupportedEffort, lvl, id)
			}
			weCopy := we
			if we.Extra != nil {
				weCopy.Extra = deepCloneMap(we.Extra)
			}
			cur.EffortWireMap[lvl] = weCopy
		}
	}
	if ov.UltraMode != nil {
		cur.UltraMode = *ov.UltraMode
	}
	if ov.ForceInherit != nil {
		cur.ForceInherit = *ov.ForceInherit
	}
	if ov.Pricing != nil {
		if cur.Pricing == nil {
			cur.Pricing = &ModelPricing{}
		}
		if ov.Pricing.Currency != nil {
			cur.Pricing.Currency = *ov.Pricing.Currency
		}
		if ov.Pricing.InputPer1M != nil {
			cur.Pricing.InputPer1M = *ov.Pricing.InputPer1M
		}
		if ov.Pricing.OutputPer1M != nil {
			cur.Pricing.OutputPer1M = *ov.Pricing.OutputPer1M
		}
		if ov.Pricing.CacheReadPer1M != nil {
			cur.Pricing.CacheReadPer1M = *ov.Pricing.CacheReadPer1M
		}
		if ov.Pricing.CacheWritePer1M != nil {
			cur.Pricing.CacheWritePer1M = *ov.Pricing.CacheWritePer1M
		}
	}
	if ov.WireQuirks != nil {
		if cur.WireQuirks == nil {
			cur.WireQuirks = &WireQuirks{}
		}
		if ov.WireQuirks.OmitStreamOptions != nil {
			cur.WireQuirks.OmitStreamOptions = *ov.WireQuirks.OmitStreamOptions
		}
		if ov.WireQuirks.OmitPromptCacheKey != nil {
			cur.WireQuirks.OmitPromptCacheKey = *ov.WireQuirks.OmitPromptCacheKey
		}
		if ov.WireQuirks.ExtractInlineThinkTags != nil {
			cur.WireQuirks.ExtractInlineThinkTags = *ov.WireQuirks.ExtractInlineThinkTags
		}
		if ov.WireQuirks.MaxToolCallIDLen != nil {
			cur.WireQuirks.MaxToolCallIDLen = *ov.WireQuirks.MaxToolCallIDLen
		}
		if ov.WireQuirks.DeepSeekEmptyThinking != nil {
			cur.WireQuirks.DeepSeekEmptyThinking = *ov.WireQuirks.DeepSeekEmptyThinking
		}
		if ov.WireQuirks.AnthropicThinkingBudget != nil {
			cur.WireQuirks.AnthropicThinkingBudget = *ov.WireQuirks.AnthropicThinkingBudget
		}
	}
	if len(ov.Options) > 0 {
		cur.Options = MergeModelOptions(cur.Options, ov.Options)
	}

	c.models[id] = cur
	c.rebuildAliases()
	return nil
}

// MergeOverlayMap merges a map of model_id -> ModelOverlay into the catalog.
func (c *ModelCatalog) MergeOverlayMap(overlays map[string]ModelOverlay) error {
	keys := make([]string, 0, len(overlays))
	for k := range overlays {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if err := c.MergeOverlay(k, overlays[k]); err != nil {
			return err
		}
	}
	return nil
}

type modelOverlayEnvelope struct {
	Models map[string]ModelOverlay `json:"models" toml:"models"`
}

// MergeOverlayFile loads a TOML or JSON overlay file and merges entries by model_id.
// Supports both {"models": {"<id>": {...}}} and direct {"<id>": {...}} formats.
func (c *ModelCatalog) MergeOverlayFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read model overlay %q: %w", path, err)
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".json":
		return c.MergeOverlayJSON(raw)
	case ".toml":
		return c.MergeOverlayTOML(raw)
	default:
		trimmed := strings.TrimSpace(string(raw))
		if strings.HasPrefix(trimmed, "{") {
			return c.MergeOverlayJSON(raw)
		}
		return c.MergeOverlayTOML(raw)
	}
}

// MergeOverlayJSON parses JSON overlay bytes and merges them into the catalog.
func (c *ModelCatalog) MergeOverlayJSON(data []byte) error {
	var env modelOverlayEnvelope
	if err := json.Unmarshal(data, &env); err == nil && len(env.Models) > 0 {
		return c.MergeOverlayMap(env.Models)
	}
	var direct map[string]ModelOverlay
	if err := json.Unmarshal(data, &direct); err != nil {
		return fmt.Errorf("parse model overlay json: %w", err)
	}
	return c.MergeOverlayMap(direct)
}

// MergeOverlayTOML parses TOML overlay bytes and merges them into the catalog.
func (c *ModelCatalog) MergeOverlayTOML(data []byte) error {
	var env modelOverlayEnvelope
	if _, err := toml.Decode(string(data), &env); err == nil && len(env.Models) > 0 {
		return c.MergeOverlayMap(env.Models)
	}
	var direct map[string]ModelOverlay
	if _, err := toml.Decode(string(data), &direct); err != nil {
		return fmt.Errorf("parse model overlay toml: %w", err)
	}
	return c.MergeOverlayMap(direct)
}

type remoteModelsResponse struct {
	Data []remoteModelEntry `json:"data"`
}

type remoteModelEntry struct {
	ID              string   `json:"id"`
	ContextWindow   *int     `json:"context_window,omitempty"`
	MaxContext      *int     `json:"max_context,omitempty"`
	MaxOutput       *int     `json:"max_output,omitempty"`
	SupportsVision  *bool    `json:"supports_vision,omitempty"`
	SupportsTools   *bool    `json:"supports_tools,omitempty"`
	SupportsThink   *bool    `json:"supports_thinking,omitempty"`
	Supports1M      *bool    `json:"supports_1m,omitempty"`
	Prefer1M        *bool    `json:"prefer_1m,omitempty"`
	InputModalities []string `json:"input_modalities,omitempty"`
}

// MergeRemoteModels merges an OpenAI/Gateway /v1/models JSON response as an overlay,
// preserving existing built-in and user metadata for all untouched fields.
func (c *ModelCatalog) MergeRemoteModels(data []byte) error {
	var resp remoteModelsResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return fmt.Errorf("parse remote /v1/models response: %w", err)
	}
	for _, item := range resp.Data {
		id := strings.TrimSpace(item.ID)
		if id == "" {
			continue
		}
		ov := ModelOverlay{
			ID:               id,
			ContextWindow:    item.ContextWindow,
			MaxContext:       item.MaxContext,
			MaxOutput:        item.MaxOutput,
			SupportsVision:   item.SupportsVision,
			SupportsTools:    item.SupportsTools,
			SupportsThinking: item.SupportsThink,
			Supports1M:       item.Supports1M,
			Prefer1M:         item.Prefer1M,
			InputModalities:  item.InputModalities,
		}
		if err := c.MergeOverlay(id, ov); err != nil {
			return err
		}
	}
	return nil
}

// ResolveWireEffort resolves a client effort string (including optional "+ultra" modifier)
// against the model's supported effort_levels and effort_wire_map.
// The orthogonal ultra_mode flag never alters the wire payload mapped for the base effort level.
func (c *ModelCatalog) ResolveWireEffort(nameOrAlias, rawEffort string, ultraOverride *bool) (ResolvedEffort, error) {
	spec, ok := c.Get(nameOrAlias)
	if !ok {
		return ResolvedEffort{}, fmt.Errorf("%w: %q", ErrModelNotFound, nameOrAlias)
	}

	ultra := spec.UltraMode
	var lvl spi.EffortLevel

	if strings.TrimSpace(rawEffort) == "" {
		lvl = spec.DefaultEffort
		if lvl == "" {
			lvl = spi.EffortMedium
		}
	} else {
		parsed, hasUltra, err := spi.ParseEffort(rawEffort)
		if err != nil {
			return ResolvedEffort{}, err
		}
		lvl = parsed
		if hasUltra {
			ultra = true
		}
	}

	if ultraOverride != nil {
		ultra = *ultraOverride
	}

	if len(spec.EffortLevels) > 0 && !slices.Contains(spec.EffortLevels, lvl) {
		return ResolvedEffort{}, fmt.Errorf("%w: effort %q not supported by model %q", ErrUnsupportedEffort, lvl, spec.ID)
	}

	wire := spec.EffortWireMap[lvl]
	if wire.Extra != nil {
		wire.Extra = deepCloneMap(wire.Extra)
	}

	return ResolvedEffort{
		Level:     lvl,
		UltraMode: ultra,
		Wire:      wire,
	}, nil
}

// ModelOptionsLayers groups the ordered layers for 5-level deep merging of model options.
// Precedence (lowest -> highest): Builtin -> Global -> Provider -> Model -> Profile -> Session -> CLI.
type ModelOptionsLayers struct {
	Builtin  map[string]any
	Global   map[string]any
	Provider map[string]any
	Model    map[string]any
	Profile  map[string]any
	Session  map[string]any
	CLI      map[string]any
}

// ResolveModelOptions performs ordered deep merge across all option layers.
func ResolveModelOptions(layers ModelOptionsLayers) map[string]any {
	return MergeModelOptions(
		layers.Builtin,
		layers.Global,
		layers.Provider,
		layers.Model,
		layers.Profile,
		layers.Session,
		layers.CLI,
	)
}

// MergeModelOptions deep-merges maps in ascending precedence order (later layers win).
// Nested map[string]any values are merged recursively; scalars and slices override cleanly.
func MergeModelOptions(layers ...map[string]any) map[string]any {
	result := make(map[string]any)
	for _, layer := range layers {
		if len(layer) == 0 {
			continue
		}
		deepMergeInto(result, layer)
	}
	return result
}

func deepMergeInto(dst, src map[string]any) {
	for k, v := range src {
		if srcMap, ok := v.(map[string]any); ok {
			if dstMap, exists := dst[k].(map[string]any); exists {
				deepMergeInto(dstMap, srcMap)
				continue
			}
			dst[k] = deepCloneMap(srcMap)
			continue
		}
		dst[k] = deepCloneValue(v)
	}
}

func deepCloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	cp := make(map[string]any, len(m))
	for k, v := range m {
		cp[k] = deepCloneValue(v)
	}
	return cp
}

func deepCloneValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return deepCloneMap(val)
	case []any:
		cp := make([]any, len(val))
		for i, elem := range val {
			cp[i] = deepCloneValue(elem)
		}
		return cp
	case []string:
		return slices.Clone(val)
	case map[string]string:
		return maps.Clone(val)
	default:
		return val
	}
}
