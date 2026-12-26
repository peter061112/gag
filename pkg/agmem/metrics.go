package agmem

import (
	"time"

	"github.com/peter061112/gag/pkg/telemetry"
)

// Metrics holds low-cardinality Prometheus metrics for pkg/agmem.
type Metrics struct {
	RequestsTotal          *telemetry.CounterVec
	RequestDurationSeconds *telemetry.HistogramVec
	CacheEventsTotal       *telemetry.CounterVec
	DistillTotal           *telemetry.CounterVec
	BlockedWritesTotal     *telemetry.CounterVec
}

// RegisterMetrics registers all canonical AGMem Prometheus metric families onto reg.
func RegisterMetrics(reg *telemetry.Registry) (*Metrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}

	reqTotal, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_agmem_requests_total",
		Help:   "Total AGMem HTTP operations by op, backend, and status.",
		Labels: []string{"op", "backend", "status"},
	})
	if err != nil {
		return nil, err
	}

	reqDur, err := reg.RegisterHistogramVec(telemetry.MetricOpts{
		Name:    "gag_agmem_request_duration_seconds",
		Help:    "Latency distribution of AGMem HTTP operations in seconds by op and backend.",
		Labels:  []string{"op", "backend"},
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	if err != nil {
		return nil, err
	}

	cacheEvents, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_agmem_cache_events_total",
		Help:   "Total AGMem in-process query cache events by result (hit, miss, evict, expired, skip_negative).",
		Labels: []string{"result"},
	})
	if err != nil {
		return nil, err
	}

	distillTotal, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_agmem_distill_total",
		Help:   "Total AGMem distillation and sync hook executions by mode and status.",
		Labels: []string{"mode", "status"},
	})
	if err != nil {
		return nil, err
	}

	blockedWrites, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_agmem_blocked_writes_total",
		Help:   "Total AGMem write operations blocked by security or governance reason.",
		Labels: []string{"reason"},
	})
	if err != nil {
		return nil, err
	}

	return &Metrics{
		RequestsTotal:          reqTotal,
		RequestDurationSeconds: reqDur,
		CacheEventsTotal:       cacheEvents,
		DistillTotal:           distillTotal,
		BlockedWritesTotal:     blockedWrites,
	}, nil
}

func (m *Metrics) recordRequest(op, backend, status string, dur time.Duration) {
	if m == nil {
		return
	}
	if m.RequestsTotal != nil {
		m.RequestsTotal.Inc(op, backend, status)
	}
	if m.RequestDurationSeconds != nil {
		m.RequestDurationSeconds.Observe(dur.Seconds(), op, backend)
	}
}

func (m *Metrics) recordCache(result string) {
	if m == nil || m.CacheEventsTotal == nil {
		return
	}
	m.CacheEventsTotal.Inc(result)
}

func (m *Metrics) recordDistill(mode, status string) {
	if m == nil || m.DistillTotal == nil {
		return
	}
	m.DistillTotal.Inc(mode, status)
}

func (m *Metrics) recordBlockedWrite(reason string) {
	if m == nil || m.BlockedWritesTotal == nil {
		return
	}
	m.BlockedWritesTotal.Inc(reason)
}
