package router

import (
	"github.com/peter061112/gag/pkg/telemetry"
)

// RouterMetrics registers canonical router, circuit breaker, and auxiliary role
// Prometheus metrics (FUN-131 §3).
type RouterMetrics struct {
	RouteFailoversTotal *telemetry.CounterVec
	CircuitBreakerState *telemetry.GaugeVec
	AuxRoleCallsTotal   *telemetry.CounterVec
	AuxRoleTokensTotal  *telemetry.CounterVec
}

// NewRouterMetrics registers all router metric families onto reg.
func NewRouterMetrics(reg *telemetry.Registry) (*RouterMetrics, error) {
	if reg == nil {
		return nil, nil
	}
	m := &RouterMetrics{}
	var err error
	if m.RouteFailoversTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_route_failovers_total",
		Help:   "Total pre-first-token route failover transitions by source, target, and reason.",
		Labels: []string{"from", "to", "reason"},
	}); err != nil {
		return nil, err
	}
	if m.CircuitBreakerState, err = reg.RegisterGaugeVec(telemetry.MetricOpts{
		Name:   "gag_circuit_breaker_state",
		Help:   "Endpoint circuit breaker state (0=closed, 1=open, 2=half-open).",
		Labels: []string{"endpoint"},
	}); err != nil {
		return nil, err
	}
	if m.AuxRoleCallsTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_aux_role_calls_total",
		Help:   "Total auxiliary lightweight model invocations by role and status.",
		Labels: []string{"role", "status"},
	}); err != nil {
		return nil, err
	}
	if m.AuxRoleTokensTotal, err = reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_aux_role_tokens_total",
		Help:   "Total auxiliary lightweight model tokens by role and direction type.",
		Labels: []string{"role", "type"},
	}); err != nil {
		return nil, err
	}
	return m, nil
}
