package llm

import "github.com/peter061112/gag/pkg/spi"

// DefaultEffortWireMap provides canonical default mappings from all 7 spi.EffortLevel
// values to OpenAI and Anthropic wire representations. Models can override any level
// via ModelCapabilities.EffortWireMap.
func DefaultEffortWireMap() map[spi.EffortLevel]EffortWireSpec {
	return map[spi.EffortLevel]EffortWireSpec{
		spi.EffortNone: {
			ReasoningEffort: "none",
			ThinkingType:    "disabled",
		},
		spi.EffortLow: {
			ReasoningEffort: "low",
			AnthropicEffort: "low",
			ThinkingType:    "enabled",
			BudgetTokens:    2048,
		},
		spi.EffortMedium: {
			ReasoningEffort: "medium",
			AnthropicEffort: "medium",
			ThinkingType:    "enabled",
			BudgetTokens:    8192,
		},
		spi.EffortHigh: {
			ReasoningEffort: "high",
			AnthropicEffort: "high",
			ThinkingType:    "enabled",
			BudgetTokens:    16384,
		},
		spi.EffortXHigh: {
			ReasoningEffort: "xhigh",
			AnthropicEffort: "max",
			ThinkingType:    "enabled",
			BudgetTokens:    24576,
		},
		spi.EffortMax: {
			ReasoningEffort: "xhigh",
			AnthropicEffort: "max",
			ThinkingType:    "enabled",
			BudgetTokens:    32768,
		},
		spi.EffortUltra: {
			ReasoningEffort: "xhigh",
			AnthropicEffort: "max",
			ThinkingType:    "adaptive",
		},
	}
}

// ResolveEffortSpec resolves the wire mapping for effort using model overrides
// when configured, falling back to DefaultEffortWireMap.
func ResolveEffortSpec(effort spi.EffortLevel, caps ModelCapabilities) (EffortWireSpec, bool) {
	if effort == "" {
		return EffortWireSpec{}, false
	}
	if caps.EffortWireMap != nil {
		if spec, ok := caps.EffortWireMap[effort]; ok {
			return spec, true
		}
	}
	defaults := DefaultEffortWireMap()
	spec, ok := defaults[effort]
	return spec, ok
}

// IsThinkingActive reports whether effort enables upstream thinking/reasoning.
func IsThinkingActive(effort spi.EffortLevel, caps ModelCapabilities) bool {
	if effort == "" || effort == spi.EffortNone {
		return false
	}
	spec, ok := ResolveEffortSpec(effort, caps)
	if !ok {
		return false
	}
	if spec.ThinkingType == "disabled" && (spec.ReasoningEffort == "" || spec.ReasoningEffort == "none") {
		return false
	}
	return true
}

// ShouldStripSamplingParams reports whether temperature, top_p, and top_k must be
// omitted from outbound wire JSON because thinking is active on a model that forbids them.
func ShouldStripSamplingParams(effort spi.EffortLevel, caps ModelCapabilities) bool {
	return caps.IgnoreSamplingParamsWhenThinking && IsThinkingActive(effort, caps)
}
