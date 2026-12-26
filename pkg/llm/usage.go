package llm

import "time"

// Hard sanity bounds enforced by Usage Bounds Guard (FUN-105 §2.3.1).
const (
	MaxValidInputTokens  int64 = 32_000_000 // 32M
	MaxValidOutputTokens int64 = 4_000_000  // 4M
)

// Usage anomaly identifiers recorded in CanonicalUsage.Anomalies.
const (
	AnomalyNegativeTokens         = "negative_tokens"
	AnomalyInputExceedsMax        = "input_exceeds_32m"
	AnomalyOutputExceedsMax       = "output_exceeds_4m"
	AnomalyCachedExceedsInput     = "cached_exceeds_input"
	AnomalyContextUsedExceedsMax  = "context_used_exceeds_limit"
)

// CanonicalUsage is the cross-protocol normalized token and cost accounting record.
// InputTokens ALWAYS represents total input tokens inclusive of cache hits and cache writes.
type CanonicalUsage struct {
	InputTokens      int64        `json:"input_tokens"`
	OutputTokens     int64        `json:"output_tokens"`
	CacheReadTokens  int64        `json:"cache_read_tokens"`
	CacheWriteTokens int64        `json:"cache_write_tokens"`
	ReasoningTokens  int64        `json:"reasoning_tokens,omitempty"`
	TotalTokens      int64        `json:"total_tokens"`
	CacheKnown       bool         `json:"cache_known"`
	CostUSD          float64      `json:"cost_usd"`
	CostKnown        bool         `json:"cost_known"`
	Estimated        bool         `json:"estimated"`
	StartedAt        time.Time    `json:"started_at,omitempty"`
	PricingSnapshot  ModelPricing `json:"pricing_snapshot,omitempty"`
	Anomalies        []string     `json:"anomalies,omitempty"`
	Clamped          bool         `json:"clamped,omitempty"`
}

// NormalizeOpenAIUsage constructs a guarded CanonicalUsage from OpenAI-family usage counters.
// OpenAI prompt_tokens already includes cached tokens.
// Nil cache pointers yield CacheKnown=false; explicit zero pointers yield CacheKnown=true.
func NormalizeOpenAIUsage(
	promptTokens, completionTokens, totalTokens int64,
	cacheRead, cacheWrite, reasoning *int64,
	startedAt time.Time,
	pricing ModelPricing,
	contextLimit int64,
) CanonicalUsage {
	u := CanonicalUsage{
		InputTokens:     promptTokens,
		OutputTokens:    completionTokens,
		TotalTokens:     totalTokens,
		StartedAt:       startedAt,
		PricingSnapshot: pricing,
	}
	if cacheRead != nil {
		u.CacheReadTokens = *cacheRead
		u.CacheKnown = true
	}
	if cacheWrite != nil {
		u.CacheWriteTokens = *cacheWrite
		u.CacheKnown = true
	}
	if reasoning != nil {
		u.ReasoningTokens = *reasoning
	}
	GuardUsage(&u, contextLimit)
	return u
}

// NormalizeAnthropicUsage constructs a guarded CanonicalUsage from Anthropic-family usage counters.
// Anthropic input_tokens EXCLUDES cache_read_input_tokens and cache_creation_input_tokens,
// so CanonicalUsage.InputTokens sums all three to match OpenAI's inclusive semantics.
func NormalizeAnthropicUsage(
	rawInputTokens, outputTokens int64,
	cacheRead, cacheCreation *int64,
	startedAt time.Time,
	pricing ModelPricing,
	contextLimit int64,
) CanonicalUsage {
	u := CanonicalUsage{
		OutputTokens:    outputTokens,
		StartedAt:       startedAt,
		PricingSnapshot: pricing,
	}
	var cRead, cWrite int64
	if cacheRead != nil {
		cRead = *cacheRead
		u.CacheReadTokens = cRead
		u.CacheKnown = true
	}
	if cacheCreation != nil {
		cWrite = *cacheCreation
		u.CacheWriteTokens = cWrite
		u.CacheKnown = true
	}
	// Preserve negative detection before summation so corrupt negative values are caught.
	if rawInputTokens < 0 || cRead < 0 || cWrite < 0 {
		u.Anomalies = appendUniqueAnomaly(u.Anomalies, AnomalyNegativeTokens)
		u.Clamped = true
		if rawInputTokens < 0 {
			rawInputTokens = 0
		}
		if cRead < 0 {
			cRead = 0
			u.CacheReadTokens = 0
		}
		if cWrite < 0 {
			cWrite = 0
			u.CacheWriteTokens = 0
		}
	}
	u.InputTokens = rawInputTokens + cRead + cWrite
	u.TotalTokens = u.InputTokens + u.OutputTokens
	GuardUsage(&u, contextLimit)
	return u
}

// GuardUsage enforces non-negativity, hard token ceilings (Input <= 32M, Output <= 4M),
// cache-subset consistency (CacheRead + CacheWrite <= Input), and optional ContextLimit
// ceiling, then computes CostUSD strictly from the frozen PricingSnapshot.
func GuardUsage(u *CanonicalUsage, contextLimit int64) []string {
	if u == nil {
		return nil
	}

	// 1. Clamp negative values.
	if u.InputTokens < 0 || u.OutputTokens < 0 || u.CacheReadTokens < 0 || u.CacheWriteTokens < 0 || u.ReasoningTokens < 0 || u.TotalTokens < 0 {
		u.Anomalies = appendUniqueAnomaly(u.Anomalies, AnomalyNegativeTokens)
		u.Clamped = true
		if u.InputTokens < 0 {
			u.InputTokens = 0
		}
		if u.OutputTokens < 0 {
			u.OutputTokens = 0
		}
		if u.CacheReadTokens < 0 {
			u.CacheReadTokens = 0
		}
		if u.CacheWriteTokens < 0 {
			u.CacheWriteTokens = 0
		}
		if u.ReasoningTokens < 0 {
			u.ReasoningTokens = 0
		}
		if u.TotalTokens < 0 {
			u.TotalTokens = 0
		}
	}

	// 2. Hard upper bounds: Input <= 32M, Output <= 4M.
	if u.InputTokens > MaxValidInputTokens {
		u.Anomalies = appendUniqueAnomaly(u.Anomalies, AnomalyInputExceedsMax)
		u.InputTokens = MaxValidInputTokens
		u.Clamped = true
	}
	if u.OutputTokens > MaxValidOutputTokens {
		u.Anomalies = appendUniqueAnomaly(u.Anomalies, AnomalyOutputExceedsMax)
		u.OutputTokens = MaxValidOutputTokens
		u.Clamped = true
	}

	// 3. ContextLimit ceiling guard.
	if contextLimit > 0 && u.InputTokens > contextLimit {
		u.Anomalies = appendUniqueAnomaly(u.Anomalies, AnomalyContextUsedExceedsMax)
		u.InputTokens = contextLimit
		u.Clamped = true
	}

	// 4. Cached subset consistency: CacheRead + CacheWrite <= Input.
	if u.CacheReadTokens > u.InputTokens || u.CacheWriteTokens > u.InputTokens || u.CacheReadTokens+u.CacheWriteTokens > u.InputTokens {
		u.Anomalies = appendUniqueAnomaly(u.Anomalies, AnomalyCachedExceedsInput)
		u.Clamped = true
		if u.CacheReadTokens > u.InputTokens {
			u.CacheReadTokens = u.InputTokens
		}
		rem := u.InputTokens - u.CacheReadTokens
		if u.CacheWriteTokens > rem {
			u.CacheWriteTokens = rem
		}
	}

	// 5. Reasoning tokens cannot exceed OutputTokens if both are reported.
	if u.ReasoningTokens > u.OutputTokens && u.OutputTokens > 0 {
		u.ReasoningTokens = u.OutputTokens
	}

	// 6. TotalTokens reconciliation.
	sum := u.InputTokens + u.OutputTokens
	if u.Clamped || u.TotalTokens < sum {
		u.TotalTokens = sum
	}

	// 7. Compute cost strictly from frozen PricingSnapshot.
	if u.PricingSnapshot.Known {
		nonCachedInput := u.InputTokens - u.CacheReadTokens - u.CacheWriteTokens
		if nonCachedInput < 0 {
			nonCachedInput = 0
		}
		u.CostUSD = (float64(nonCachedInput)*u.PricingSnapshot.InputPerMillion +
			float64(u.CacheReadTokens)*u.PricingSnapshot.CacheReadPerMillion +
			float64(u.CacheWriteTokens)*u.PricingSnapshot.CacheWritePerMillion +
			float64(u.OutputTokens)*u.PricingSnapshot.OutputPerMillion) / 1_000_000.0
		u.CostKnown = true
	} else {
		u.CostUSD = 0
		u.CostKnown = false
	}

	return u.Anomalies
}

func appendUniqueAnomaly(list []string, code string) []string {
	for _, existing := range list {
		if existing == code {
			return list
		}
	}
	return append(list, code)
}
