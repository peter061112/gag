package quota

import (
	"strings"
	"sync"
)

// ModelPricing defines per-1M-token USD pricing metadata from the merged model catalog.
type ModelPricing struct {
	InputPer1M         float64 `json:"input_per_1m" toml:"input_per_1m"`
	CacheReadPer1M     float64 `json:"cache_read_per_1m" toml:"cache_read_per_1m"`
	CacheCreationPer1M float64 `json:"cache_creation_per_1m" toml:"cache_creation_per_1m"`
	OutputPer1M        float64 `json:"output_per_1m" toml:"output_per_1m"`
	ReasoningPer1M     float64 `json:"reasoning_per_1m,omitempty" toml:"reasoning_per_1m"`
}

// HasPricing reports whether at least one positive price rate is configured.
func (p ModelPricing) HasPricing() bool {
	return p.InputPer1M > 0 || p.CacheReadPer1M > 0 || p.CacheCreationPer1M > 0 || p.OutputPer1M > 0 || p.ReasoningPer1M > 0
}

// EstimateUSD calculates estimated USD cost for the given token breakdown.
func (p ModelPricing) EstimateUSD(inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens, reasoningTokens int64) float64 {
	const perMillion = 1_000_000.0
	reasoningRate := p.ReasoningPer1M
	if reasoningRate <= 0 {
		reasoningRate = p.OutputPer1M
	}
	cost := (float64(inputTokens) * p.InputPer1M) +
		(float64(cacheReadTokens) * p.CacheReadPer1M) +
		(float64(cacheWriteTokens) * p.CacheCreationPer1M) +
		(float64(outputTokens) * p.OutputPer1M) +
		(float64(reasoningTokens) * reasoningRate)
	return cost / perMillion
}

// PricingCatalog is a thread-safe model pricing directory used as fallback
// when an upstream provider or gateway omits authoritative cost_usd.
type PricingCatalog struct {
	mu     sync.RWMutex
	models map[string]ModelPricing
}

// NewPricingCatalog creates a PricingCatalog optionally seeded with entries.
func NewPricingCatalog(initial map[string]ModelPricing) *PricingCatalog {
	c := &PricingCatalog{
		models: make(map[string]ModelPricing, len(initial)),
	}
	for k, v := range initial {
		c.Register(k, v)
	}
	return c
}

// Register stores or updates pricing metadata for modelName.
func (c *PricingCatalog) Register(modelName string, pricing ModelPricing) {
	key := strings.ToLower(strings.TrimSpace(modelName))
	if key == "" {
		return
	}
	c.mu.Lock()
	c.models[key] = pricing
	c.mu.Unlock()
}

// Lookup returns pricing metadata for modelName if registered and positive.
func (c *PricingCatalog) Lookup(modelName string) (ModelPricing, bool) {
	if c == nil {
		return ModelPricing{}, false
	}
	key := strings.ToLower(strings.TrimSpace(modelName))
	if key == "" {
		return ModelPricing{}, false
	}
	c.mu.RLock()
	p, ok := c.models[key]
	c.mu.RUnlock()
	if !ok || !p.HasPricing() {
		return ModelPricing{}, false
	}
	return p, true
}

// UsageDelta carries authoritative or raw step usage settled against the ledger.
type UsageDelta struct {
	ReservationID    string
	RunID            string
	Model            string
	InputTokens      int64
	OutputTokens     int64
	CacheReadTokens  int64
	CacheWriteTokens int64
	ReasoningTokens  int64
	ToolCalls        int64
	Turns            int64
	// ProviderCostUSD, when non-nil, is authoritative real cost from the upstream provider/gateway.
	ProviderCostUSD *float64
	// Legacy/SPI cost fields (honored when ProviderCostUSD is nil and CostKnown is true).
	CostUSD      float64
	CostKnown    bool
	Estimated    bool
	ReleaseSlots int
	LeafEntryID  string
}

// TotalTokens returns the sum of all tracked token categories in delta.
func (u UsageDelta) TotalTokens() int64 {
	return u.InputTokens + u.OutputTokens + u.CacheReadTokens + u.CacheWriteTokens + u.ReasoningTokens
}

// CostResolution holds the resolved USD cost alongside authoritative provenance flags.
type CostResolution struct {
	CostUSD   float64
	CostKnown bool
	Estimated bool
}

// ResolveCost prioritizes authoritative provider-reported cost, falls back to
// catalog estimation (setting Estimated=true), and explicitly marks CostKnown=false
// when no pricing exists (never silently forging a known $0 cost).
func ResolveCost(delta UsageDelta, catalog *PricingCatalog) CostResolution {
	// 1. Authoritative provider-reported cost takes absolute precedence.
	if delta.ProviderCostUSD != nil && *delta.ProviderCostUSD >= 0 {
		return CostResolution{
			CostUSD:   *delta.ProviderCostUSD,
			CostKnown: true,
			Estimated: false,
		}
	}
	if delta.CostKnown && !delta.Estimated && delta.CostUSD >= 0 {
		return CostResolution{
			CostUSD:   delta.CostUSD,
			CostKnown: true,
			Estimated: false,
		}
	}

	// 2. Model catalog fallback pricing (always marks Estimated = true).
	if p, ok := catalog.Lookup(delta.Model); ok {
		est := p.EstimateUSD(
			delta.InputTokens,
			delta.OutputTokens,
			delta.CacheReadTokens,
			delta.CacheWriteTokens,
			delta.ReasoningTokens,
		)
		return CostResolution{
			CostUSD:   est,
			CostKnown: true,
			Estimated: true,
		}
	}

	// 3. Explicit caller-provided estimate (when catalog not configured).
	if delta.CostKnown && delta.Estimated && delta.CostUSD >= 0 {
		return CostResolution{
			CostUSD:   delta.CostUSD,
			CostKnown: true,
			Estimated: true,
		}
	}

	// 4. Unknown pricing: never claim a known $0 cost!
	return CostResolution{
		CostUSD:   0,
		CostKnown: false,
		Estimated: false,
	}
}
