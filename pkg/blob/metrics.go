package blob

import (
	"errors"

	"github.com/peter061112/gag/pkg/telemetry"
)

// Metrics holds Prometheus counters emitted by pkg/blob.
type Metrics struct {
	RejectedTotal    *telemetry.CounterVec
	GCReclaimedTotal *telemetry.CounterVec
}

// RegisterMetrics registers gag_blob_rejected_total and optionally
// gag_store_gc_reclaimed_total onto reg. If gag_store_gc_reclaimed_total is
// already registered (e.g. by pkg/store), pass storeGC via NewMetrics.
func RegisterMetrics(reg *telemetry.Registry, sharedGC ...*telemetry.CounterVec) (*Metrics, error) {
	if reg == nil {
		return nil, nil
	}
	m := &Metrics{}
	var err error
	m.RejectedTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_blob_rejected_total",
		Help:   "Total blob uploads rejected or sanitized by security gates, labeled by reason.",
		Labels: []string{"reason"},
	})
	if err != nil {
		return nil, err
	}

	if len(sharedGC) > 0 && sharedGC[0] != nil {
		m.GCReclaimedTotal = sharedGC[0]
	} else {
		gc, gerr := reg.RegisterCounterVec(telemetry.MetricOpts{
			Name:   "gag_store_gc_reclaimed_total",
			Help:   "Total items reclaimed by storage lifecycle governance.",
			Labels: []string{"kind"},
		})
		if gerr != nil && !errors.Is(gerr, telemetry.ErrDuplicateMetric) {
			return nil, gerr
		}
		m.GCReclaimedTotal = gc
	}
	return m, nil
}

// IncRejected increments gag_blob_rejected_total{reason}.
func (m *Metrics) IncRejected(reason string) {
	if m == nil || m.RejectedTotal == nil {
		return
	}
	m.RejectedTotal.Inc(reason)
}

// AddGCReclaimed adds n to gag_store_gc_reclaimed_total{kind}.
func (m *Metrics) AddGCReclaimed(kind string, n int) {
	if m == nil || m.GCReclaimedTotal == nil || n <= 0 {
		return
	}
	m.GCReclaimedTotal.Add(float64(n), kind)
}
