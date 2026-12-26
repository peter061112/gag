package lightweight

import (
	"time"

	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// BackendGoroutine is the canonical backend label for lightweight goroutine subagents.
const BackendGoroutine = "goroutine"

// Metrics wires FUN-113 lightweight subagent observability into pkg/telemetry.
// Zero bare *_ratio gauges are ever registered; Turn 1 KV-cache hit ratio is derived
// from the aggregatable CounterVec gag_subagent_turn1_tokens_total{kind="input|cache_read"}.
type Metrics struct {
	Standard *telemetry.StandardMetrics

	// Canonical StandardMetrics families (either shared from Standard or registered directly).
	SubagentsActive             *telemetry.GaugeVec
	SubagentSpawnLatencySeconds *telemetry.HistogramVec
	SubagentTurn1TokensTotal    *telemetry.CounterVec

	// FUN-113 lightweight-specific counters.
	PoolSlotYieldsTotal       *telemetry.CounterVec
	WriteLeaseConflictsTotal  *telemetry.CounterVec
	SymlinkLeaseBlockedTotal  *telemetry.CounterVec
	BudgetExhaustedTotal      *telemetry.CounterVec
	PanicsRecoveredTotal      *telemetry.CounterVec
}

// NewMetrics registers FUN-113 lightweight subagent metrics onto reg and connects
// canonical subagent metrics to std when provided.
func NewMetrics(reg *telemetry.Registry, std *telemetry.StandardMetrics) (*Metrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	m := &Metrics{Standard: std}
	var err error

	regCounter := func(opts telemetry.MetricOpts) *telemetry.CounterVec {
		if err != nil {
			return nil
		}
		var cv *telemetry.CounterVec
		cv, err = reg.RegisterCounterVec(opts)
		return cv
	}
	regGauge := func(opts telemetry.MetricOpts) *telemetry.GaugeVec {
		if err != nil {
			return nil
		}
		var gv *telemetry.GaugeVec
		gv, err = reg.RegisterGaugeVec(opts)
		return gv
	}
	regHist := func(opts telemetry.MetricOpts) *telemetry.HistogramVec {
		if err != nil {
			return nil
		}
		var hv *telemetry.HistogramVec
		hv, err = reg.RegisterHistogramVec(opts)
		return hv
	}

	if std != nil {
		m.SubagentsActive = std.SubagentsActive
		m.SubagentSpawnLatencySeconds = std.SubagentSpawnLatencySeconds
		m.SubagentTurn1TokensTotal = std.SubagentTurn1TokensTotal
	} else {
		m.SubagentsActive = regGauge(telemetry.MetricOpts{
			Name: "gag_subagents_active",
			Help: "Current number of active subagents across all isolation modes.",
		})
		m.SubagentSpawnLatencySeconds = regHist(telemetry.MetricOpts{
			Name:    "gag_subagent_spawn_latency_seconds",
			Help:    "Subagent spawn-to-loop-start latency in seconds by isolation and backend.",
			Labels:  []string{"isolation", "backend"},
			Buckets: telemetry.DefaultLatencyBuckets,
		})
		m.SubagentTurn1TokensTotal = regCounter(telemetry.MetricOpts{
			Name:   "gag_subagent_turn1_tokens_total",
			Help:   "Subagent Turn 1 tokens partitioned by kind (input|cache_read) for aggregatable hit rate.",
			Labels: []string{"kind"},
		})
	}

	m.PoolSlotYieldsTotal = regCounter(telemetry.MetricOpts{
		Name: "gag_subagent_pool_slot_yields_total",
		Help: "Total parent subagent pool slot yields during nested max_depth waits.",
	})
	m.WriteLeaseConflictsTotal = regCounter(telemetry.MetricOpts{
		Name: "gag_subagent_write_lease_conflicts_total",
		Help: "Total fail-closed write lease overlap conflicts.",
	})
	m.SymlinkLeaseBlockedTotal = regCounter(telemetry.MetricOpts{
		Name: "gag_subagent_symlink_lease_blocked_total",
		Help: "Total write lease symlink alias conflicts or O_NOFOLLOW TOCTOU blocks.",
	})
	m.BudgetExhaustedTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_subagent_budget_exhausted_total",
		Help:   "Total subagent terminations caused by hard budget exhaustion by dimension.",
		Labels: []string{"dimension"},
	})
	m.PanicsRecoveredTotal = regCounter(telemetry.MetricOpts{
		Name: "gag_subagent_panics_recovered_total",
		Help: "Total lightweight subagent goroutine panics isolated by defer recover().",
	})

	if err != nil {
		return nil, err
	}
	return m, nil
}

// IncActive increments gag_subagents_active.
func (m *Metrics) IncActive() {
	if m != nil && m.SubagentsActive != nil {
		m.SubagentsActive.Inc()
	}
}

// DecActive decrements gag_subagents_active.
func (m *Metrics) DecActive() {
	if m != nil && m.SubagentsActive != nil {
		m.SubagentsActive.Dec()
	}
}

// ObserveSpawnLatency records spawn-to-loop-start latency with isolation="lightweight", backend="goroutine".
func (m *Metrics) ObserveSpawnLatency(d time.Duration) {
	if m != nil && m.SubagentSpawnLatencySeconds != nil {
		m.SubagentSpawnLatencySeconds.Observe(d.Seconds(), string(spi.IsolationLightweight), BackendGoroutine)
	}
}

// RecordTurn1Tokens adds Turn 1 input (denominator) and cache_read (numerator) tokens
// to the cross-replica aggregatable gag_subagent_turn1_tokens_total counter family.
func (m *Metrics) RecordTurn1Tokens(inputTokens, cacheReadTokens int64) {
	if m == nil || m.SubagentTurn1TokensTotal == nil {
		return
	}
	if inputTokens > 0 {
		m.SubagentTurn1TokensTotal.Add(float64(inputTokens), "input")
	}
	if cacheReadTokens > 0 {
		m.SubagentTurn1TokensTotal.Add(float64(cacheReadTokens), "cache_read")
	}
}

// IncPoolSlotYield increments gag_subagent_pool_slot_yields_total.
func (m *Metrics) IncPoolSlotYield() {
	if m != nil && m.PoolSlotYieldsTotal != nil {
		m.PoolSlotYieldsTotal.Inc()
	}
}

// IncWriteLeaseConflict increments gag_subagent_write_lease_conflicts_total.
func (m *Metrics) IncWriteLeaseConflict() {
	if m != nil && m.WriteLeaseConflictsTotal != nil {
		m.WriteLeaseConflictsTotal.Inc()
	}
}

// IncSymlinkLeaseBlocked increments gag_subagent_symlink_lease_blocked_total.
func (m *Metrics) IncSymlinkLeaseBlocked() {
	if m != nil && m.SymlinkLeaseBlockedTotal != nil {
		m.SymlinkLeaseBlockedTotal.Inc()
	}
}

// IncBudgetExhausted increments gag_subagent_budget_exhausted_total{dimension}.
func (m *Metrics) IncBudgetExhausted(dimension string) {
	if m == nil {
		return
	}
	if m.BudgetExhaustedTotal != nil {
		m.BudgetExhaustedTotal.Inc(dimension)
	}
	if m.Standard != nil && m.Standard.QuotaRejectionsTotal != nil {
		m.Standard.QuotaRejectionsTotal.Inc("lightweight_subagent", dimension)
	}
}

// IncPanicRecovered increments gag_subagent_panics_recovered_total.
func (m *Metrics) IncPanicRecovered() {
	if m != nil && m.PanicsRecoveredTotal != nil {
		m.PanicsRecoveredTotal.Inc()
	}
}

// IncSecurityBlock increments StandardMetrics.SecurityBlocksTotal when wired.
func (m *Metrics) IncSecurityBlock(reason string) {
	if m != nil && m.Standard != nil && m.Standard.SecurityBlocksTotal != nil {
		m.Standard.SecurityBlocksTotal.Inc("lightweight_subagent", reason)
	}
}
