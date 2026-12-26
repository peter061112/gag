package resilience

import (
	"errors"

	"github.com/peter061112/gag/pkg/telemetry"
)

// Sentinel errors returned by pkg/resilience.
var (
	ErrSecurityBlocked    = errors.New("SECURITY_BLOCKED: operation violates spill isolation boundary")
	ErrSpillEvicted       = errors.New("SPILL_EVICTED: spill artifact was evicted by session LRU quota")
	ErrInvalidMedia       = errors.New("resilience: invalid or mismatched media magic bytes")
	ErrAttachmentTooLarge = errors.New("resilience: multimodal attachment exceeds size limit")
)

// Metrics holds the canonical FUN-132 observability counters registered onto a telemetry.Registry.
type Metrics struct {
	SpillTotal            *telemetry.CounterVec
	SpillBytesTotal       *telemetry.CounterVec
	SpillEvictionsTotal   *telemetry.CounterVec
	SelfHealTotal         *telemetry.CounterVec
	HallucinationHints    *telemetry.CounterVec
	MultimodalBridgeTotal *telemetry.CounterVec
}

// RegisterMetrics registers the 6 canonical FUN-132 metric families onto reg.
func RegisterMetrics(reg *telemetry.Registry) (*Metrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	m := &Metrics{}
	var err error

	regCounter := func(opts telemetry.MetricOpts) *telemetry.CounterVec {
		if err != nil {
			return nil
		}
		var cv *telemetry.CounterVec
		cv, err = reg.RegisterCounterVec(opts)
		return cv
	}

	m.SpillTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_tool_spill_total",
		Help:   "Total tool outputs spilled to disk or memory by backend and tool.",
		Labels: []string{"backend", "tool"},
	})
	m.SpillBytesTotal = regCounter(telemetry.MetricOpts{
		Name: "gag_tool_spill_bytes_total",
		Help: "Total redacted bytes persisted across spill artifacts.",
	})
	m.SpillEvictionsTotal = regCounter(telemetry.MetricOpts{
		Name: "gag_tool_spill_evictions_total",
		Help: "Total spill artifacts evicted by session LRU quota enforcement.",
	})
	m.SelfHealTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_tool_selfheal_total",
		Help:   "Total malformed tool call self-heal evaluations by kind.",
		Labels: []string{"kind"},
	})
	m.HallucinationHints = regCounter(telemetry.MetricOpts{
		Name:   "gag_tool_hallucination_hints_total",
		Help:   "Total unknown or wrong-route tool hints emitted by hint_type.",
		Labels: []string{"hint_type"},
	})
	m.MultimodalBridgeTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_tool_multimodal_bridge_total",
		Help:   "Total multimodal tool results bridged by upstream protocol and delivery mode.",
		Labels: []string{"protocol", "mode"},
	})

	if err != nil {
		return nil, err
	}
	return m, nil
}
