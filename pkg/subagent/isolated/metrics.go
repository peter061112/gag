package isolated

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Metrics holds Prometheus metrics for isolated subagent lifecycle and CoW backends,
// wiring both FUN-144 StandardMetrics and FUN-114 isolated-specific families.
type Metrics struct {
	Standard *telemetry.StandardMetrics

	SpawnDurationSeconds    *telemetry.HistogramVec
	TeardownDurationSeconds *telemetry.HistogramVec
	BackendFallbackTotal    *telemetry.CounterVec
	DTFSClaimDegradedTotal  *telemetry.CounterVec
	QuotaRejectedTotal      *telemetry.CounterVec
	ReaperCleanedTotal      *telemetry.CounterVec
}

// NewMetrics registers all FUN-114 isolated subagent metric families onto reg and
// optionally connects to StandardMetrics (gag_subagents_active,
// gag_subagent_spawn_latency_seconds, gag_quota_rejections_total, gag_security_blocks_total).
func NewMetrics(reg *telemetry.Registry, std *telemetry.StandardMetrics) (*Metrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	m := &Metrics{Standard: std}
	var err error

	regHist := func(opts telemetry.MetricOpts) *telemetry.HistogramVec {
		if err != nil {
			return nil
		}
		var hv *telemetry.HistogramVec
		hv, err = reg.RegisterHistogramVec(opts)
		return hv
	}
	regCounter := func(opts telemetry.MetricOpts) *telemetry.CounterVec {
		if err != nil {
			return nil
		}
		var cv *telemetry.CounterVec
		cv, err = reg.RegisterCounterVec(opts)
		return cv
	}

	m.SpawnDurationSeconds = regHist(telemetry.MetricOpts{
		Name:    "gag_isolated_spawn_duration_seconds",
		Help:    "Duration of isolated subagent workspace and sandbox provisioning in seconds.",
		Labels:  []string{"backend", "status"},
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	m.TeardownDurationSeconds = regHist(telemetry.MetricOpts{
		Name:    "gag_isolated_teardown_duration_seconds",
		Help:    "Foreground teardown latency of isolated subagents in seconds.",
		Labels:  []string{"backend"},
		Buckets: telemetry.DefaultLatencyBuckets,
	})
	m.BackendFallbackTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_isolated_backend_fallback_total",
		Help:   "Total CoW backend fallback transitions by source, target, and reason.",
		Labels: []string{"from", "to", "reason"},
	})
	m.DTFSClaimDegradedTotal = regCounter(telemetry.MetricOpts{
		Name: "gag_isolated_dtfs_claim_degraded_total",
		Help: "Total DTFS claim degradation or unexpected claim_epoch drift detections.",
	})
	m.QuotaRejectedTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_isolated_quota_rejected_total",
		Help:   "Total isolated subagent admission or runtime rejections by reason.",
		Labels: []string{"reason"},
	})
	m.ReaperCleanedTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_isolated_reaper_cleaned_total",
		Help:   "Total orphan isolated subagent leases cleaned by backend and reason.",
		Labels: []string{"backend", "reason"},
	})

	if err != nil {
		return nil, err
	}
	return m, nil
}

// ObserveSpawn records isolated spawn duration on both FUN-114 and StandardMetrics.
func (m *Metrics) ObserveSpawn(backend string, status string, d time.Duration) {
	if m == nil {
		return
	}
	secs := d.Seconds()
	if m.SpawnDurationSeconds != nil {
		m.SpawnDurationSeconds.Observe(secs, backend, status)
	}
	if m.Standard != nil && m.Standard.SubagentSpawnLatencySeconds != nil {
		m.Standard.SubagentSpawnLatencySeconds.Observe(secs, string(spi.IsolationIsolated), backend)
	}
}

// IncActive increments gag_subagents_active when StandardMetrics is wired.
func (m *Metrics) IncActive() {
	if m != nil && m.Standard != nil && m.Standard.SubagentsActive != nil {
		m.Standard.SubagentsActive.Inc()
	}
}

// DecActive decrements gag_subagents_active when StandardMetrics is wired.
func (m *Metrics) DecActive() {
	if m != nil && m.Standard != nil && m.Standard.SubagentsActive != nil {
		m.Standard.SubagentsActive.Dec()
	}
}

// ObserveTeardown records foreground teardown duration.
func (m *Metrics) ObserveTeardown(backend string, d time.Duration) {
	if m != nil && m.TeardownDurationSeconds != nil {
		m.TeardownDurationSeconds.Observe(d.Seconds(), backend)
	}
}

// IncFallback records a CoW backend fallback hop.
func (m *Metrics) IncFallback(from, to, reason string) {
	if m != nil && m.BackendFallbackTotal != nil {
		m.BackendFallbackTotal.Inc(from, to, reason)
	}
}

// IncDTFSClaimDegraded records a DTFS claim degradation or epoch drift event.
func (m *Metrics) IncDTFSClaimDegraded() {
	if m != nil && m.DTFSClaimDegradedTotal != nil {
		m.DTFSClaimDegradedTotal.Inc()
	}
}

// IncQuotaRejected records a quota, space, cgroup, or prereq rejection.
func (m *Metrics) IncQuotaRejected(reason string) {
	if m == nil {
		return
	}
	if m.QuotaRejectedTotal != nil {
		m.QuotaRejectedTotal.Inc(reason)
	}
	if m.Standard != nil && m.Standard.QuotaRejectionsTotal != nil {
		m.Standard.QuotaRejectionsTotal.Inc("isolated_subagent", reason)
	}
}

// IncSecurityBlock records a sandbox security block on StandardMetrics.
func (m *Metrics) IncSecurityBlock(layer, reason string) {
	if m != nil && m.Standard != nil && m.Standard.SecurityBlocksTotal != nil {
		m.Standard.SecurityBlocksTotal.Inc(layer, reason)
	}
}

// IncReaperCleaned records a cleaned orphan lease.
func (m *Metrics) IncReaperCleaned(backend, reason string) {
	if m != nil && m.ReaperCleanedTotal != nil {
		m.ReaperCleanedTotal.Inc(backend, reason)
	}
}

// AuditLogger writes redacted, W3C-trace-correlated structured audit events.
type AuditLogger struct {
	sink     audit.Sink
	redactor *redactor.Redactor
}

// NewAuditLogger creates an AuditLogger backed by sink and red.
func NewAuditLogger(sink audit.Sink, red *redactor.Redactor) *AuditLogger {
	if red == nil {
		red = redactor.New()
	}
	return &AuditLogger{
		sink:     sink,
		redactor: red,
	}
}

// Record emits a sanitized audit event without ever echoing raw credentials.
func (a *AuditLogger) Record(ctx context.Context, eventType, sessionID, runID, summary string, highRisk bool) {
	if a == nil || a.sink == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cleanSummary := summary
	if a.redactor != nil {
		cleanSummary, _ = a.redactor.RedactString(cleanSummary)
	}
	cleanSummary = audit.SanitizeText(cleanSummary, audit.DefaultMaxSummaryRunes)

	var actorID, tenantID string
	if p, ok := spi.PrincipalFromContext(ctx); ok {
		actorID = p.Subject
		tenantID = p.TenantID
	}
	var traceID string
	if tc, ok := telemetry.TraceFromContext(ctx); ok {
		traceID = tc.TraceID
	}

	sum := sha256.Sum256([]byte(strings.TrimSpace(cleanSummary)))
	ev := audit.Event{
		EventType:           eventType,
		ActorID:             actorID,
		TenantID:            tenantID,
		SessionID:           sessionID,
		RunID:               runID,
		TraceID:             traceID,
		ToolName:            "isolated_subagent",
		RedactedArgsSummary: cleanSummary,
		ArgsSHA256:          hex.EncodeToString(sum[:]),
	}
	_ = a.sink.Record(ctx, ev, highRisk)
}
