package mcp

import (
	"github.com/peter061112/gag/pkg/telemetry"
)

// Metrics registers all canonical FUN-112 Prometheus metric families onto a pkg/telemetry Registry,
// enforcing low-cardinality folding (overflow dynamic server/tool labels fold into "other").
type Metrics struct {
	ClientCallsTotal         *telemetry.CounterVec
	ListChangedTotal         *telemetry.CounterVec
	SamplingRequestsTotal    *telemetry.CounterVec
	AnnotationsRejectedTotal *telemetry.CounterVec
	ServerRequestsTotal      *telemetry.CounterVec
	ServerTasksTotal         *telemetry.CounterVec
	SSEResumesTotal          *telemetry.CounterVec

	cardinalityCap int
}

// RegisterMetrics registers all MCP client and server Prometheus metrics onto reg.
// When cardinalityCap <= 0, DefaultMetricsLabelCardinalityCap (64) is used.
func RegisterMetrics(reg *telemetry.Registry, cardinalityCap int) (*Metrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	if cardinalityCap <= 0 {
		cardinalityCap = DefaultMetricsLabelCardinalityCap
	}

	m := &Metrics{cardinalityCap: cardinalityCap}
	var err error
	regCounter := func(opts telemetry.MetricOpts) *telemetry.CounterVec {
		if err != nil {
			return nil
		}
		if opts.MaxCardinality <= 0 {
			opts.MaxCardinality = cardinalityCap
		}
		var cv *telemetry.CounterVec
		cv, err = reg.RegisterCounterVec(opts)
		return cv
	}

	m.ClientCallsTotal = regCounter(telemetry.MetricOpts{
		Name:           "gag_mcp_client_calls_total",
		Help:           "Total outbound MCP client tool calls by server, tool, and status (overflow labels fold to other).",
		Labels:         []string{"server", "tool", "status"},
		MaxCardinality: cardinalityCap,
	})
	m.ListChangedTotal = regCounter(telemetry.MetricOpts{
		Name:           "gag_mcp_list_changed_total",
		Help:           "Total notifications/tools/list_changed updates processed by server.",
		Labels:         []string{"server"},
		MaxCardinality: cardinalityCap,
	})
	m.SamplingRequestsTotal = regCounter(telemetry.MetricOpts{
		Name:           "gag_mcp_sampling_requests_total",
		Help:           "Total inbound MCP sampling/createMessage requests by server and decision.",
		Labels:         []string{"server", "decision"},
		MaxCardinality: cardinalityCap,
	})
	m.AnnotationsRejectedTotal = regCounter(telemetry.MetricOpts{
		Name:           "gag_mcp_annotations_rejected_total",
		Help:           "Total untrusted remote ToolAnnotations rejected fail-closed by server.",
		Labels:         []string{"server"},
		MaxCardinality: cardinalityCap,
	})
	m.ServerRequestsTotal = regCounter(telemetry.MetricOpts{
		Name:           "gag_mcp_server_requests_total",
		Help:           "Total inbound MCP server requests by protocol_version, method, and status.",
		Labels:         []string{"protocol_version", "method", "status"},
		MaxCardinality: cardinalityCap,
	})
	m.ServerTasksTotal = regCounter(telemetry.MetricOpts{
		Name:           "gag_mcp_server_tasks_total",
		Help:           "Total MCP server async tasks transitions by status.",
		Labels:         []string{"status"},
		MaxCardinality: cardinalityCap,
	})
	m.SSEResumesTotal = regCounter(telemetry.MetricOpts{
		Name: "gag_mcp_sse_resumes_total",
		Help: "Total Streamable HTTP SSE stream resumptions replayed via Last-Event-ID.",
	})

	if err != nil {
		return nil, err
	}
	return m, nil
}

// CardinalityCap returns the configured per-label cardinality ceiling.
func (m *Metrics) CardinalityCap() int {
	if m == nil {
		return 0
	}
	return m.cardinalityCap
}

// RecordClientCall increments gag_mcp_client_calls_total{server, tool, status}.
func (m *Metrics) RecordClientCall(server, tool, status string) {
	if m == nil || m.ClientCallsTotal == nil {
		return
	}
	m.ClientCallsTotal.Inc(server, tool, status)
}

// RecordListChanged increments gag_mcp_list_changed_total{server}.
func (m *Metrics) RecordListChanged(server string) {
	if m == nil || m.ListChangedTotal == nil {
		return
	}
	m.ListChangedTotal.Inc(server)
}

// RecordSamplingDecision increments gag_mcp_sampling_requests_total{server, decision}.
func (m *Metrics) RecordSamplingDecision(server, decision string) {
	if m == nil || m.SamplingRequestsTotal == nil {
		return
	}
	m.SamplingRequestsTotal.Inc(server, decision)
}

// RecordAnnotationRejected increments gag_mcp_annotations_rejected_total{server}.
func (m *Metrics) RecordAnnotationRejected(server string) {
	if m == nil || m.AnnotationsRejectedTotal == nil {
		return
	}
	m.AnnotationsRejectedTotal.Inc(server)
}

// RecordServerRequest increments gag_mcp_server_requests_total{protocol_version, method, status}.
func (m *Metrics) RecordServerRequest(protocolVersion, method, status string) {
	if m == nil || m.ServerRequestsTotal == nil {
		return
	}
	if protocolVersion == "" {
		protocolVersion = "unknown"
	}
	m.ServerRequestsTotal.Inc(protocolVersion, method, status)
}

// RecordServerTask increments gag_mcp_server_tasks_total{status}.
func (m *Metrics) RecordServerTask(status string) {
	if m == nil || m.ServerTasksTotal == nil {
		return
	}
	m.ServerTasksTotal.Inc(status)
}

// RecordSSEResume increments gag_mcp_sse_resumes_total.
func (m *Metrics) RecordSSEResume() {
	if m == nil || m.SSEResumesTotal == nil {
		return
	}
	m.SSEResumesTotal.Inc()
}
