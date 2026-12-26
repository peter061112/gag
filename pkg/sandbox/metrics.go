package sandbox

import "github.com/peter061112/gag/pkg/telemetry"

// Metrics holds the 6 canonical Prometheus metric families for pkg/sandbox.
type Metrics struct {
	ProvisionsTotal    *telemetry.CounterVec
	ProbeStatus        *telemetry.GaugeVec
	ProxyRequestsTotal *telemetry.CounterVec
	ProxyBytesTotal    *telemetry.CounterVec
	DiffApplyTotal     *telemetry.CounterVec
	OrphansReapedTotal *telemetry.CounterVec
}

// NewMetrics registers all canonical sandbox metric families onto reg.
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
	regGauge := func(opts telemetry.MetricOpts) *telemetry.GaugeVec {
		if err != nil {
			return nil
		}
		var gv *telemetry.GaugeVec
		gv, err = reg.RegisterGaugeVec(opts)
		return gv
	}

	m.ProvisionsTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_sandbox_provisions_total",
		Help:   "Total sandbox provision attempts by backend and result.",
		Labels: []string{"backend", "result"},
	})
	m.ProbeStatus = regGauge(telemetry.MetricOpts{
		Name:   "gag_sandbox_probe_status",
		Help:   "Last observed capability probe status by backend and availability flag.",
		Labels: []string{"backend", "available"},
	})
	m.ProxyRequestsTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_sandbox_proxy_requests_total",
		Help:   "Total allowlist proxy requests by decision and reason.",
		Labels: []string{"decision", "reason"},
	})
	m.ProxyBytesTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_sandbox_proxy_bytes_total",
		Help:   "Total bytes relayed through sandbox allowlist proxies by direction.",
		Labels: []string{"direction"},
	})
	m.DiffApplyTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_sandbox_diff_apply_total",
		Help:   "Total sandbox diff-back apply operations by mode and result.",
		Labels: []string{"mode", "result"},
	})
	m.OrphansReapedTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_sandbox_orphans_reaped_total",
		Help:   "Total orphaned sandbox resources reaped by backend.",
		Labels: []string{"backend"},
	})

	if err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Metrics) recordProbe(backend string, available bool) {
	if m == nil || m.ProbeStatus == nil {
		return
	}
	if available {
		m.ProbeStatus.Set(1, backend, "true")
		m.ProbeStatus.Set(0, backend, "false")
		return
	}
	m.ProbeStatus.Set(0, backend, "true")
	m.ProbeStatus.Set(1, backend, "false")
}

func (m *Metrics) recordProvision(backend, result string) {
	if m == nil || m.ProvisionsTotal == nil {
		return
	}
	m.ProvisionsTotal.Inc(backend, result)
}

func (m *Metrics) recordProxyRequest(decision, reason string) {
	if m == nil || m.ProxyRequestsTotal == nil {
		return
	}
	if reason == "" {
		reason = "ok"
	}
	m.ProxyRequestsTotal.Inc(decision, reason)
}

func (m *Metrics) recordProxyBytes(direction string, n int64) {
	if m == nil || m.ProxyBytesTotal == nil || n <= 0 {
		return
	}
	m.ProxyBytesTotal.Add(float64(n), direction)
}

func (m *Metrics) recordDiffApply(mode, result string) {
	if m == nil || m.DiffApplyTotal == nil {
		return
	}
	m.DiffApplyTotal.Inc(mode, result)
}

func (m *Metrics) recordOrphansReaped(backend string, count int) {
	if m == nil || m.OrphansReapedTotal == nil || count <= 0 {
		return
	}
	m.OrphansReapedTotal.Add(float64(count), backend)
}
