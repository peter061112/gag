package ha

import (
	"time"

	"github.com/peter061112/gag/pkg/telemetry"
)

// Metrics registers all 8 canonical FUN-140 Prometheus metrics via pkg/telemetry.
type Metrics struct {
	LeaseAcquireTotal              *telemetry.CounterVec
	LeaseLostTotal                 *telemetry.CounterVec
	ClusterBridgeFanoutLatencySecs *telemetry.HistogramVec
	ClusterBridgeResyncTotal       *telemetry.CounterVec
	ClusterControlDeliverySecs     *telemetry.HistogramVec
	LeaseReaperReclaimedTotal      *telemetry.CounterVec
	IdempotencyRequestsTotal       *telemetry.CounterVec
	ExternalEventDedupHitsTotal    *telemetry.CounterVec
}

// NewMetrics registers all 8 FUN-140 metric families onto reg.
// If reg is nil, a fresh telemetry.Registry is created.
func NewMetrics(reg *telemetry.Registry) (*Metrics, error) {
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
	regHist := func(opts telemetry.MetricOpts) *telemetry.HistogramVec {
		if err != nil {
			return nil
		}
		var hv *telemetry.HistogramVec
		hv, err = reg.RegisterHistogramVec(opts)
		return hv
	}

	m.LeaseAcquireTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_lease_acquire_total",
		Help:   "Total distributed run lease acquisition attempts by driver and result.",
		Labels: []string{"driver", "result"},
	})
	m.LeaseLostTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_lease_lost_total",
		Help:   "Total run lease loss detections by execution stage.",
		Labels: []string{"stage"},
	})
	m.ClusterBridgeFanoutLatencySecs = regHist(telemetry.MetricOpts{
		Name:    "gag_cluster_bridge_fanout_latency_seconds",
		Help:    "Cross-replica stream frame fan-out latency in seconds by transport.",
		Labels:  []string{"transport"},
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	m.ClusterBridgeResyncTotal = regCounter(telemetry.MetricOpts{
		Name: "gag_cluster_bridge_resync_total",
		Help: "Total bridge_resync snapshot frames emitted after transport reconnect.",
	})
	m.ClusterControlDeliverySecs = regHist(telemetry.MetricOpts{
		Name:    "gag_cluster_control_delivery_seconds",
		Help:    "Cross-replica control signal (steer/cancel) delivery latency in seconds by op.",
		Labels:  []string{"op"},
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	m.LeaseReaperReclaimedTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_lease_reaper_reclaimed_total",
		Help:   "Total expired zombie runs reclaimed by LeaseReaper by recovery policy.",
		Labels: []string{"policy"},
	})
	m.IdempotencyRequestsTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_idempotency_requests_total",
		Help:   "Total control-plane HTTP requests processed by Idempotency-Key middleware by outcome.",
		Labels: []string{"outcome"},
	})
	m.ExternalEventDedupHitsTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_external_event_dedup_hits_total",
		Help:   "Total duplicate external channel events suppressed by transaction-level dedup.",
		Labels: []string{"channel"},
	})

	if err != nil {
		return nil, err
	}
	return m, nil
}

// IncLeaseAcquire increments gag_lease_acquire_total{driver,result}.
func (m *Metrics) IncLeaseAcquire(driver, result string) {
	if m == nil || m.LeaseAcquireTotal == nil {
		return
	}
	m.LeaseAcquireTotal.Inc(driver, result)
}

// IncLeaseLost increments gag_lease_lost_total{stage}.
func (m *Metrics) IncLeaseLost(stage string) {
	if m == nil || m.LeaseLostTotal == nil {
		return
	}
	m.LeaseLostTotal.Inc(stage)
}

// ObserveBridgeFanoutLatency records gag_cluster_bridge_fanout_latency_seconds{transport}.
func (m *Metrics) ObserveBridgeFanoutLatency(transport string, d time.Duration) {
	if m == nil || m.ClusterBridgeFanoutLatencySecs == nil {
		return
	}
	if d < 0 {
		d = 0
	}
	m.ClusterBridgeFanoutLatencySecs.Observe(d.Seconds(), transport)
}

// IncBridgeResync increments gag_cluster_bridge_resync_total.
func (m *Metrics) IncBridgeResync() {
	if m == nil || m.ClusterBridgeResyncTotal == nil {
		return
	}
	m.ClusterBridgeResyncTotal.Inc()
}

// ObserveControlDelivery records gag_cluster_control_delivery_seconds{op}.
func (m *Metrics) ObserveControlDelivery(op string, d time.Duration) {
	if m == nil || m.ClusterControlDeliverySecs == nil {
		return
	}
	if d < 0 {
		d = 0
	}
	m.ClusterControlDeliverySecs.Observe(d.Seconds(), op)
}

// IncReaperReclaimed increments gag_lease_reaper_reclaimed_total{policy}.
func (m *Metrics) IncReaperReclaimed(policy string) {
	if m == nil || m.LeaseReaperReclaimedTotal == nil {
		return
	}
	m.LeaseReaperReclaimedTotal.Inc(policy)
}

// IncIdempotencyRequest increments gag_idempotency_requests_total{outcome}.
func (m *Metrics) IncIdempotencyRequest(outcome string) {
	if m == nil || m.IdempotencyRequestsTotal == nil {
		return
	}
	m.IdempotencyRequestsTotal.Inc(outcome)
}

// IncExternalEventDedupHit increments gag_external_event_dedup_hits_total{channel}.
func (m *Metrics) IncExternalEventDedupHit(channel string) {
	if m == nil || m.ExternalEventDedupHitsTotal == nil {
		return
	}
	m.ExternalEventDedupHitsTotal.Inc(channel)
}
