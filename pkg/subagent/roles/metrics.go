package roles

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Metrics holds FUN-136 Prometheus metric families registered onto pkg/telemetry.
type Metrics struct {
	Standard *telemetry.StandardMetrics

	RoleRejectionsTotal   *telemetry.CounterVec // gag_subagent_role_rejections_total{reason}
	DormantCount          *telemetry.GaugeVec   // gag_subagent_dormant_count
	DormantEvictionsTotal *telemetry.CounterVec // gag_subagent_dormant_evictions_total{reason}
	MailboxMessagesTotal  *telemetry.CounterVec // gag_mailbox_messages_total{transport,kind,status}
	HandoffTotal          *telemetry.CounterVec // gag_handoff_total{status}
}

// NewMetrics registers all FUN-136 metrics onto reg and optionally connects to std.
func NewMetrics(reg *telemetry.Registry, std *telemetry.StandardMetrics) (*Metrics, error) {
	if reg == nil {
		reg = telemetry.NewRegistry()
	}
	m := &Metrics{Standard: std}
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

	m.RoleRejectionsTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_subagent_role_rejections_total",
		Help:   "Total subagent role rejections caused by invalid schema, escalation, or force_inherit violations.",
		Labels: []string{"reason"},
	})
	m.DormantCount = regGauge(telemetry.MetricOpts{
		Name: "gag_subagent_dormant_count",
		Help: "Current number of dormant persistent subagents retained across sessions.",
	})
	m.DormantEvictionsTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_subagent_dormant_evictions_total",
		Help:   "Total dormant subagents evicted by reason (lru|ttl|session_close).",
		Labels: []string{"reason"},
	})
	m.MailboxMessagesTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_mailbox_messages_total",
		Help:   "Total mailbox messages processed by transport, kind, and delivery status.",
		Labels: []string{"transport", "kind", "status"},
	})
	m.HandoffTotal = regCounter(telemetry.MetricOpts{
		Name:   "gag_handoff_total",
		Help:   "Total structured subagent handoffs by outcome status.",
		Labels: []string{"status"},
	})

	if err != nil {
		return nil, err
	}
	return m, nil
}

// IncRoleRejection increments gag_subagent_role_rejections_total{reason} and security blocks.
func (m *Metrics) IncRoleRejection(reason string) {
	if m == nil {
		return
	}
	if m.RoleRejectionsTotal != nil {
		m.RoleRejectionsTotal.Inc(reason)
	}
	if m.Standard != nil && m.Standard.SecurityBlocksTotal != nil {
		m.Standard.SecurityBlocksTotal.Inc("subagent_role", reason)
	}
}

// SetDormantCount updates gag_subagent_dormant_count.
func (m *Metrics) SetDormantCount(n int) {
	if m != nil && m.DormantCount != nil {
		m.DormantCount.Set(float64(n))
	}
}

// IncDormantEviction increments gag_subagent_dormant_evictions_total{reason}.
func (m *Metrics) IncDormantEviction(reason string) {
	if m != nil && m.DormantEvictionsTotal != nil {
		m.DormantEvictionsTotal.Inc(reason)
	}
}

// IncMailboxMessage increments gag_mailbox_messages_total{transport,kind,status}.
func (m *Metrics) IncMailboxMessage(transport, kind, status string) {
	if m != nil && m.MailboxMessagesTotal != nil {
		m.MailboxMessagesTotal.Inc(transport, kind, status)
	}
}

// IncHandoff increments gag_handoff_total{status}.
func (m *Metrics) IncHandoff(status string) {
	if m != nil && m.HandoffTotal != nil {
		m.HandoffTotal.Inc(status)
	}
}

// AuditLogger writes redacted structured audit entries for role rejections,
// cross-scope denials, dormant evictions, and structured handoffs.
type AuditLogger struct {
	sink     audit.Sink
	redactor *redactor.Redactor
}

// NewAuditLogger constructs an AuditLogger backed by sink and red.
func NewAuditLogger(sink audit.Sink, red *redactor.Redactor) *AuditLogger {
	if red == nil {
		red = redactor.New()
	}
	return &AuditLogger{
		sink:     sink,
		redactor: red,
	}
}

// Record emits one sanitized audit event without ever echoing plaintext credentials.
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
	_ = a.sink.Record(ctx, audit.Event{
		EventType:           eventType,
		ActorID:             actorID,
		TenantID:            tenantID,
		SessionID:           sessionID,
		RunID:               runID,
		TraceID:             traceID,
		ToolName:            "subagent_roles",
		RedactedArgsSummary: cleanSummary,
		ArgsSHA256:          hex.EncodeToString(sum[:]),
	}, highRisk)
}
