package tenant

import (
	"context"
	"fmt"
	"strings"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// RestrictedNotificationPlaceholder is the safe default placeholder emitted to
// external IM/Webhook channels whenever a session or principal is marked
// VisibilityRestricted so raw body snippets never leak externally.
const RestrictedNotificationPlaceholder = "[restricted session: content redacted]"

// VisibilityGuardConfig configures a VisibilityGuard enforcing the 3-channel
// leak blocker for VisibilityRestricted sessions and principals.
type VisibilityGuardConfig struct {
	Placeholder string
	AuditSink   audit.Sink
	Metrics     *telemetry.StandardMetrics
}

// VisibilityGuard enforces the 3 hard egress blockers for VisibilityRestricted
// contexts: (1) AGMem sync/distill writes, (2) public event broadcast and
// cross-user stats aggregation, and (3) external IM/Webhook raw body summaries.
type VisibilityGuard struct {
	placeholder string
	auditSink   audit.Sink
	metrics     *telemetry.StandardMetrics
}

// NewVisibilityGuard constructs a VisibilityGuard with safe defaults.
func NewVisibilityGuard(cfg VisibilityGuardConfig) *VisibilityGuard {
	ph := strings.TrimSpace(cfg.Placeholder)
	if ph == "" {
		ph = RestrictedNotificationPlaceholder
	}
	return &VisibilityGuard{
		placeholder: ph,
		auditSink:   cfg.AuditSink,
		metrics:     cfg.Metrics,
	}
}

// IsRestricted reports whether either the Principal on ctx OR sessionVis carries
// the monotonic VisibilityRestricted marker.
func (g *VisibilityGuard) IsRestricted(ctx context.Context, sessionVis spi.Visibility) bool {
	if sessionVis == spi.VisibilityRestricted {
		return true
	}
	if p, ok := spi.PrincipalFromContext(ctx); ok && p.IsRestricted() {
		return true
	}
	return false
}

// AllowAGMemSync blocks Channel 1 (AGMem memory sync / fact writes) whenever
// the context principal or session is marked VisibilityRestricted.
func (g *VisibilityGuard) AllowAGMemSync(ctx context.Context, sessionVis spi.Visibility) error {
	if !g.IsRestricted(ctx, sessionVis) {
		return nil
	}
	g.recordBlock(ctx, "agmem_sync_blocked")
	return fmt.Errorf("%w: agmem sync blocked", ErrVisibilityRestricted)
}

// AllowAGMemDistill blocks Channel 1 (AGMem background knowledge distillation)
// whenever the context principal or session is marked VisibilityRestricted.
func (g *VisibilityGuard) AllowAGMemDistill(ctx context.Context, sessionVis spi.Visibility) error {
	if !g.IsRestricted(ctx, sessionVis) {
		return nil
	}
	g.recordBlock(ctx, "agmem_distill_blocked")
	return fmt.Errorf("%w: agmem distillation blocked", ErrVisibilityRestricted)
}

// AllowPublicBroadcast blocks Channel 2 (public event bus broadcast / global
// activity feed) whenever the context principal or session is VisibilityRestricted.
func (g *VisibilityGuard) AllowPublicBroadcast(ctx context.Context, sessionVis spi.Visibility) error {
	if !g.IsRestricted(ctx, sessionVis) {
		return nil
	}
	g.recordBlock(ctx, "public_broadcast_blocked")
	return fmt.Errorf("%w: public event broadcast blocked", ErrVisibilityRestricted)
}

// AllowStatsAggregation blocks Channel 2 (cross-user telemetry/stats aggregation)
// whenever the context principal or session is VisibilityRestricted.
func (g *VisibilityGuard) AllowStatsAggregation(ctx context.Context, sessionVis spi.Visibility) error {
	if !g.IsRestricted(ctx, sessionVis) {
		return nil
	}
	g.recordBlock(ctx, "stats_aggregation_blocked")
	return fmt.Errorf("%w: cross-user stats aggregation blocked", ErrVisibilityRestricted)
}

// SanitizeExternalSummary enforces Channel 3 (external IM/Webhook notification):
// when VisibilityRestricted is active, rawSummary is unconditionally replaced
// with a safe restricted placeholder containing zero raw content fragments.
func (g *VisibilityGuard) SanitizeExternalSummary(ctx context.Context, sessionVis spi.Visibility, rawSummary string) (summary string, restricted bool) {
	if !g.IsRestricted(ctx, sessionVis) {
		return rawSummary, false
	}
	g.recordBlock(ctx, "external_summary_redacted")
	if g == nil || g.placeholder == "" {
		return RestrictedNotificationPlaceholder, true
	}
	return g.placeholder, true
}

func (g *VisibilityGuard) recordBlock(ctx context.Context, reason string) {
	if g == nil {
		return
	}
	if g.metrics != nil && g.metrics.SecurityBlocksTotal != nil {
		g.metrics.SecurityBlocksTotal.Inc("tenant_visibility", reason)
	}
	if g.auditSink != nil {
		ev := audit.Event{
			EventType:           "tenant.visibility.blocked",
			RedactedArgsSummary: "reason=" + reason,
		}
		if p, ok := spi.PrincipalFromContext(ctx); ok {
			ev.ActorID = p.OwnerID()
			ev.TenantID = p.TenantID
		}
		if tc, ok := telemetry.TraceFromContext(ctx); ok {
			ev.TraceID = tc.TraceID
		}
		_ = g.auditSink.Record(ctx, ev, false)
	}
}
