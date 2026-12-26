package cluster

import (
	"github.com/peter061112/gag/pkg/telemetry"
)

// Metrics bundles canonical cluster Prometheus metrics registered onto pkg/telemetry.Registry,
// including gag_cluster_slots_used and gag_cluster_slots_capacity from telemetry.StandardMetrics.
type Metrics struct {
	Registry                  *telemetry.Registry
	Standard                  *telemetry.StandardMetrics
	WorkersByStatus           *telemetry.GaugeVec
	QueueDepth                *telemetry.GaugeVec
	QueueWaitSeconds          *telemetry.HistogramVec
	DispatchTotal             *telemetry.CounterVec
	StaleEpochRejectionsTotal *telemetry.CounterVec
	HeartbeatRTTSeconds       *telemetry.HistogramVec
}

// NewMetrics registers cluster capacity and control-plane metrics onto reg.
// If std is nil, telemetry.NewStandardMetrics(reg) is initialized automatically.
func NewMetrics(reg *telemetry.Registry, std *telemetry.StandardMetrics) (*Metrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	if std == nil {
		var err error
		std, err = telemetry.NewStandardMetrics(reg)
		if err != nil {
			return nil, err
		}
	}

	workersByStatus, err := reg.RegisterGaugeVec(telemetry.MetricOpts{
		Name:   "gag_cluster_workers_total",
		Help:   "Current number of registered cluster workers partitioned by status.",
		Labels: []string{"status"},
	})
	if err != nil {
		return nil, err
	}
	queueDepth, err := reg.RegisterGaugeVec(telemetry.MetricOpts{
		Name:   "gag_cluster_queue_depth",
		Help:   "Current number of remote subagent requests waiting in the priority queue.",
		Labels: []string{"priority"},
	})
	if err != nil {
		return nil, err
	}
	queueWait, err := reg.RegisterHistogramVec(telemetry.MetricOpts{
		Name:    "gag_cluster_queue_wait_seconds",
		Help:    "Time spent by remote subagent requests in the priority queue in seconds.",
		Labels:  []string{"priority"},
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	if err != nil {
		return nil, err
	}
	dispatchTotal, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_cluster_dispatch_total",
		Help:   "Total remote subagent dispatch attempts partitioned by outcome.",
		Labels: []string{"result"},
	})
	if err != nil {
		return nil, err
	}
	staleRejects, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name: "gag_cluster_stale_epoch_rejections_total",
		Help: "Total stale assignment_epoch worker reports rejected with HTTP 409.",
	})
	if err != nil {
		return nil, err
	}
	hbRTT, err := reg.RegisterHistogramVec(telemetry.MetricOpts{
		Name:    "gag_cluster_heartbeat_rtt_seconds",
		Help:    "Observed worker heartbeat round-trip latency in seconds.",
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	if err != nil {
		return nil, err
	}

	return &Metrics{
		Registry:                  reg,
		Standard:                  std,
		WorkersByStatus:           workersByStatus,
		QueueDepth:                queueDepth,
		QueueWaitSeconds:          queueWait,
		DispatchTotal:             dispatchTotal,
		StaleEpochRejectionsTotal: staleRejects,
		HeartbeatRTTSeconds:       hbRTT,
	}, nil
}

// SyncSlots updates canonical gag_cluster_slots_used and gag_cluster_slots_capacity gauges.
func (m *Metrics) SyncSlots(used, capacity int) {
	if m == nil || m.Standard == nil {
		return
	}
	if m.Standard.ClusterSlotsUsed != nil {
		m.Standard.ClusterSlotsUsed.Set(float64(used))
	}
	if m.Standard.ClusterSlotsCapacity != nil {
		m.Standard.ClusterSlotsCapacity.Set(float64(capacity))
	}
}

// SyncWorkerCounts updates gag_cluster_workers_total across all canonical worker statuses.
func (m *Metrics) SyncWorkerCounts(counts map[WorkerStatus]int) {
	if m == nil || m.WorkersByStatus == nil {
		return
	}
	for _, st := range []WorkerStatus{
		WorkerStatusOnline,
		WorkerStatusDraining,
		WorkerStatusReconnecting,
		WorkerStatusOffline,
		WorkerStatusRevoked,
	} {
		m.WorkersByStatus.Set(float64(counts[st]), string(st))
	}
}

// SyncQueueDepths updates gag_cluster_queue_depth across all priority tiers.
func (m *Metrics) SyncQueueDepths(counts map[Priority]int) {
	if m == nil || m.QueueDepth == nil {
		return
	}
	for _, p := range []Priority{PriorityUrgent, PriorityNormal, PriorityBackground} {
		m.QueueDepth.Set(float64(counts[p]), string(p))
	}
}

// RecordSecurityBlock increments gag_security_blocks_total under layer="cluster".
func (m *Metrics) RecordSecurityBlock(reason string) {
	if m == nil || m.Standard == nil || m.Standard.SecurityBlocksTotal == nil {
		return
	}
	m.Standard.SecurityBlocksTotal.Inc("cluster", reason)
}
