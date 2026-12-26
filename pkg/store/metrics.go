package store

import (
	"time"

	"github.com/peter061112/gag/pkg/telemetry"
)

// Metrics holds Prometheus observability series emitted by pkg/store.
type Metrics struct {
	QueryDurationSeconds    *telemetry.HistogramVec
	AEADDecryptTotal        *telemetry.CounterVec
	OptimisticConflictTotal *telemetry.CounterVec
	GCReclaimedTotal        *telemetry.CounterVec
}

// RegisterMetrics registers canonical storage metrics onto reg.
// When reg is nil, returns (nil, nil) so instrumentation is optional.
func RegisterMetrics(reg *telemetry.Registry) (*Metrics, error) {
	if reg == nil {
		return nil, nil
	}
	m := &Metrics{}
	var err error

	m.QueryDurationSeconds, err = reg.RegisterHistogramVec(telemetry.MetricOpts{
		Name:    "gag_store_query_duration_seconds",
		Help:    "Storage operation latency distribution in seconds by driver and operation.",
		Labels:  []string{"driver", "op"},
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	if err != nil {
		return nil, err
	}

	m.AEADDecryptTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_store_aead_decrypt_total",
		Help:   "Total field-level AEAD decryption operations by field and result.",
		Labels: []string{"field", "result"},
	})
	if err != nil {
		return nil, err
	}

	m.OptimisticConflictTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_store_optimistic_conflict_total",
		Help:   "Total optimistic concurrency conflicts by reason.",
		Labels: []string{"reason"},
	})
	if err != nil {
		return nil, err
	}

	m.GCReclaimedTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_store_gc_reclaimed_total",
		Help:   "Total items reclaimed by storage lifecycle governance (auto_archive, session_purge, blob_cascade, blob_ttl, blob_lru).",
		Labels: []string{"kind"},
	})
	if err != nil {
		return nil, err
	}

	return m, nil
}

// ObserveQuery records operation duration if metrics are enabled.
func (m *Metrics) ObserveQuery(driver, op string, start time.Time) {
	if m == nil || m.QueryDurationSeconds == nil {
		return
	}
	m.QueryDurationSeconds.Observe(time.Since(start).Seconds(), driver, op)
}

// IncAEADDecrypt increments the AEAD decrypt counter for field and result ("ok" | "error").
func (m *Metrics) IncAEADDecrypt(field, result string) {
	if m == nil || m.AEADDecryptTotal == nil {
		return
	}
	m.AEADDecryptTotal.Inc(field, result)
}

// IncOptimisticConflict increments the optimistic lock conflict counter by reason.
func (m *Metrics) IncOptimisticConflict(reason string) {
	if m == nil || m.OptimisticConflictTotal == nil {
		return
	}
	m.OptimisticConflictTotal.Inc(reason)
}

// AddGCReclaimed adds n reclaimed items under kind.
func (m *Metrics) AddGCReclaimed(kind string, n int) {
	if m == nil || m.GCReclaimedTotal == nil || n <= 0 {
		return
	}
	m.GCReclaimedTotal.Add(float64(n), kind)
}
