package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/llm"
	"github.com/peter061112/gag/pkg/security/redactor"
)

// ErrAllRoutesFailed is returned when every route in a FailoverRouter is open or fails before first token.
var ErrAllRoutesFailed = errors.New("router: all failover routes failed or circuit-open")

// Route defines one candidate endpoint in an ordered failover chain.
type Route struct {
	Name                  string
	ProviderName          string
	Protocol              llm.Protocol
	Dialect               Dialect
	Model                 string // optional model override when this route is selected
	Provider              llm.Provider
	Breaker               *CircuitBreaker
	ExplicitEmptyThinking bool
	StripCacheControl     bool
	MaxToolCallIDLen      int
}

// FailoverConfig configures a FailoverRouter.
type FailoverConfig struct {
	Routes          []Route
	DefaultCooldown time.Duration
	Clock           func() time.Time
	Sanitizer       *WireSanitizer
	Redactor        *redactor.Redactor
	Metrics         *RouterMetrics
	OnNotice        func(events.NoticePayload)
}

// FailoverRouter implements llm.Provider over an ordered failover chain with per-endpoint
// circuit breakers, strict pre-first-token failover (zero post-first-token retry),
// cross-vendor WireSanitizer, monotonic prefix_version bumping, and redacted notice events.
type FailoverRouter struct {
	routes    []Route
	sanitizer *WireSanitizer
	redactor  *redactor.Redactor
	metrics   *RouterMetrics
	onNotice  func(events.NoticePayload)

	prefixVersion atomic.Int64

	mu                sync.RWMutex
	lastActiveRoute   string
	lastActiveProv    string
	lastActiveProto   llm.Protocol
	lastResetReason   string
	mixedHistory      bool
}

// NewFailoverRouter constructs a FailoverRouter from an ordered list of routes.
func NewFailoverRouter(cfg FailoverConfig) (*FailoverRouter, error) {
	if len(cfg.Routes) == 0 {
		return nil, fmt.Errorf("%w: at least one failover route is required", llm.ErrInvalidRequest)
	}
	routes := make([]Route, len(cfg.Routes))
	for i, rt := range cfg.Routes {
		if rt.Provider == nil {
			return nil, fmt.Errorf("%w: route %d (%q) has nil Provider", llm.ErrInvalidRequest, i, rt.Name)
		}
		if rt.Name == "" {
			rt.Name = fmt.Sprintf("route-%d", i)
		}
		if rt.Breaker == nil {
			rt.Breaker = NewCircuitBreaker(BreakerConfig{
				Endpoint:         rt.Name,
				FailureThreshold: 1,
				DefaultCooldown:  cfg.DefaultCooldown,
				Clock:            cfg.Clock,
				Metrics:          cfg.Metrics,
			})
		}
		routes[i] = rt
	}
	san := cfg.Sanitizer
	if san == nil {
		san = NewWireSanitizer()
	}
	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}

	r := &FailoverRouter{
		routes:    routes,
		sanitizer: san,
		redactor:  red,
		metrics:   cfg.Metrics,
		onNotice:  cfg.OnNotice,
	}
	r.prefixVersion.Store(1)
	return r, nil
}

// PrefixVersion returns the current monotonic KV prefix version (incremented on route switch/failover).
func (r *FailoverRouter) PrefixVersion() int64 {
	return r.prefixVersion.Load()
}

// LastPrefixResetReason returns the most recent prefix reset reason (e.g. "failover" or "recovery").
func (r *FailoverRouter) LastPrefixResetReason() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastResetReason
}

// ActiveRoute returns the name of the most recently succeeded route.
func (r *FailoverRouter) ActiveRoute() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastActiveRoute
}

// Stream executes req across the ordered failover chain.
// Pre-first-token failures trip the failing route's circuit breaker and transparently
// fail over to the next healthy route with WireSanitizer projection.
// Once ANY visible delta has been emitted, failover is strictly prohibited.
func (r *FailoverRouter) Stream(ctx context.Context, req llm.Request) (<-chan llm.StreamEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	out := make(chan llm.StreamEvent, 32)
	go r.runFailoverStream(ctx, req, out)
	return out, nil
}

func (r *FailoverRouter) runFailoverStream(ctx context.Context, origReq llm.Request, out chan<- llm.StreamEvent) {
	defer close(out)

	r.mu.RLock()
	prevRoute := r.lastActiveRoute
	prevProv := r.lastActiveProv
	prevProto := r.lastActiveProto
	hasMixedHistory := r.mixedHistory
	r.mu.RUnlock()

	if prevRoute == "" {
		prevRoute = r.routes[0].Name
		prevProv = r.routes[0].ProviderName
		prevProto = r.routes[0].Protocol
	}

	var (
		lastErr          error
		failedRouteName  string
		failedReason     string
		attemptedCount   int
		firstTokenSent   bool
	)

	emit := func(ev llm.StreamEvent) bool {
		switch ev.Kind {
		case llm.EventThinkDelta, llm.EventContentDelta, llm.EventToolCallStart, llm.EventToolCallDelta, llm.EventToolCallDone:
			firstTokenSent = true
		}
		select {
		case out <- ev:
			return true
		case <-ctx.Done():
			return false
		}
	}

	for i := range r.routes {
		if ctx.Err() != nil {
			emit(llm.StreamEvent{Kind: llm.EventError, Err: ctx.Err()})
			return
		}

		rt := r.routes[i]
		allowed, isProbe := rt.Breaker.Allow()
		if !allowed {
			if failedRouteName == "" {
				failedRouteName = rt.Name
				failedReason = "circuit_open"
			}
			continue
		}
		attemptedCount++

		// Detect whether we are switching from a different route/provider/protocol, or
		// projecting an append-only DAG that already contains heterogeneous turns.
		switchingFromFailover := failedRouteName != ""
		switchingFromHistory := prevRoute != "" && prevRoute != rt.Name
		routeReq := llm.CloneRequest(origReq)

		if switchingFromFailover || switchingFromHistory || hasMixedHistory {
			sanRes := r.sanitizer.Sanitize(routeReq, SanitizeTarget{
				SourceProvider:        prevProv,
				SourceProtocol:        prevProto,
				TargetProvider:        rt.ProviderName,
				TargetProtocol:        rt.Protocol,
				TargetDialect:         rt.Dialect,
				MaxToolCallIDLen:      rt.MaxToolCallIDLen,
				StripCacheControl:     rt.StripCacheControl,
				ExplicitEmptyThinking: rt.ExplicitEmptyThinking,
				ForceStripSignatures:  true,
			})
			routeReq = sanRes.Request
		}

		if rt.Model != "" {
			routeReq.Model = rt.Model
		}

		var pendingNotice *events.NoticePayload
		var pendingFrom, pendingReason string
		if switchingFromFailover {
			pv := r.prefixVersion.Add(1)
			r.setResetReason("failover")
			applyPrefixVersion(&routeReq, pv, "failover")
			pendingFrom = failedRouteName
			pendingReason = failedReason
			if pendingReason == "" {
				pendingReason = "failover"
			}
			n := r.buildRouteNotice(pendingFrom, rt.Name, pendingReason, pv)
			pendingNotice = &n
		} else if isProbe && switchingFromHistory {
			pv := r.prefixVersion.Add(1)
			r.setResetReason("recovery")
			applyPrefixVersion(&routeReq, pv, "recovery")
			pendingFrom = prevRoute
			pendingReason = "half_open_recovery"
			n := r.buildRouteNotice(pendingFrom, rt.Name, pendingReason, pv)
			pendingNotice = &n
		}

		ch, err := rt.Provider.Stream(ctx, routeReq)
		if err != nil {
			lastErr = err
			if isFailoverEligible(err) && ctx.Err() == nil {
				rt.Breaker.RecordFailure(llm.ExtractRetryAfter(err))
				failedRouteName = rt.Name
				failedReason = classifyFailoverReason(err)
				continue
			}
			emit(llm.StreamEvent{Kind: llm.EventError, Err: err})
			return
		}

		routeSucceeded := false
		routeFailedPreToken := false
		var routeErr error

		for ev := range ch {
			if ev.Kind == llm.EventError {
				routeErr = ev.Err
				if !firstTokenSent && isFailoverEligible(ev.Err) && ctx.Err() == nil {
					routeFailedPreToken = true
					break
				}
				// HARD RED LINE: post-first-token error MUST NOT fail over or retry!
				if firstTokenSent {
					routeErr = wrapPostFirstToken(ev.Err)
				}
				emit(llm.StreamEvent{
					Kind:              llm.EventError,
					Err:               routeErr,
					GatewayRequestID:  ev.GatewayRequestID,
					UpstreamRequestID: ev.UpstreamRequestID,
				})
				return
			}

			// Emit transition notice once the fallback/recovered route produces its first healthy event.
			if pendingNotice != nil {
				r.emitNotice(*pendingNotice)
				if r.metrics != nil && r.metrics.RouteFailoversTotal != nil {
					r.metrics.RouteFailoversTotal.Inc(pendingFrom, rt.Name, pendingReason)
				}
				pendingNotice = nil
			}

			if ev.Kind == llm.EventDone {
				routeSucceeded = true
			}
			if !emit(ev) {
				return
			}
		}

		if routeSucceeded {
			rt.Breaker.RecordSuccess()
			r.mu.Lock()
			if r.lastActiveRoute != "" && r.lastActiveRoute != rt.Name {
				r.mixedHistory = true
			}
			if switchingFromFailover {
				r.mixedHistory = true
			}
			r.lastActiveRoute = rt.Name
			r.lastActiveProv = rt.ProviderName
			r.lastActiveProto = rt.Protocol
			r.mu.Unlock()
			return
		}

		if routeFailedPreToken {
			lastErr = routeErr
			rt.Breaker.RecordFailure(llm.ExtractRetryAfter(routeErr))
			failedRouteName = rt.Name
			failedReason = classifyFailoverReason(routeErr)
			continue
		}

		// Channel closed without EventDone or EventError.
		if !firstTokenSent && ctx.Err() == nil {
			lastErr = io.ErrUnexpectedEOF
			rt.Breaker.RecordFailure(0)
			failedRouteName = rt.Name
			failedReason = "unexpected_eof"
			continue
		}
		emit(llm.StreamEvent{
			Kind: llm.EventError,
			Err:  wrapPostFirstToken(io.ErrUnexpectedEOF),
		})
		return
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("%w (attempted=%d)", ErrAllRoutesFailed, attemptedCount)
	} else {
		lastErr = fmt.Errorf("%w: %w", ErrAllRoutesFailed, lastErr)
	}
	emit(llm.StreamEvent{Kind: llm.EventError, Err: lastErr})
}

// CountTokens delegates to the first healthy route in the failover chain.
func (r *FailoverRouter) CountTokens(ctx context.Context, req llm.Request) (int64, error) {
	var lastErr error
	for _, rt := range r.routes {
		allowed, _ := rt.Breaker.Allow()
		if !allowed {
			continue
		}
		routeReq := llm.CloneRequest(req)
		if rt.Model != "" {
			routeReq.Model = rt.Model
		}
		n, err := rt.Provider.CountTokens(ctx, routeReq)
		if err == nil {
			rt.Breaker.RecordSuccess()
			return n, nil
		}
		lastErr = err
		if isFailoverEligible(err) {
			rt.Breaker.RecordFailure(llm.ExtractRetryAfter(err))
			continue
		}
		return 0, err
	}
	if lastErr == nil {
		return 0, ErrAllRoutesFailed
	}
	return 0, fmt.Errorf("%w: %w", ErrAllRoutesFailed, lastErr)
}

// ListModels queries the first healthy route in the failover chain.
func (r *FailoverRouter) ListModels(ctx context.Context) ([]llm.ModelInfo, error) {
	var lastErr error
	for _, rt := range r.routes {
		allowed, _ := rt.Breaker.Allow()
		if !allowed {
			continue
		}
		models, err := rt.Provider.ListModels(ctx)
		if err == nil {
			rt.Breaker.RecordSuccess()
			return models, nil
		}
		lastErr = err
		if isFailoverEligible(err) {
			rt.Breaker.RecordFailure(llm.ExtractRetryAfter(err))
			continue
		}
		return nil, err
	}
	if lastErr == nil {
		return nil, ErrAllRoutesFailed
	}
	return nil, fmt.Errorf("%w: %w", ErrAllRoutesFailed, lastErr)
}

// Embed delegates to the first healthy route in the failover chain.
func (r *FailoverRouter) Embed(ctx context.Context, req llm.EmbedRequest) (*llm.EmbedResponse, error) {
	var lastErr error
	for _, rt := range r.routes {
		allowed, _ := rt.Breaker.Allow()
		if !allowed {
			continue
		}
		routeReq := req
		if rt.Model != "" {
			routeReq.Model = rt.Model
		}
		resp, err := rt.Provider.Embed(ctx, routeReq)
		if err == nil {
			rt.Breaker.RecordSuccess()
			return resp, nil
		}
		lastErr = err
		if isFailoverEligible(err) {
			rt.Breaker.RecordFailure(llm.ExtractRetryAfter(err))
			continue
		}
		return nil, err
	}
	if lastErr == nil {
		return nil, ErrAllRoutesFailed
	}
	return nil, fmt.Errorf("%w: %w", ErrAllRoutesFailed, lastErr)
}

func (r *FailoverRouter) setResetReason(reason string) {
	r.mu.Lock()
	r.lastResetReason = reason
	r.mu.Unlock()
}

func (r *FailoverRouter) buildRouteNotice(fromRoute, toRoute, reason string, prefixVersion int64) events.NoticePayload {
	cleanReason := reason
	if r.redactor != nil {
		cleanReason, _ = r.redactor.RedactString(cleanReason)
	}
	msg := fmt.Sprintf("routed from %s to %s (%s, prefix_version=%d)", fromRoute, toRoute, cleanReason, prefixVersion)
	return events.NoticePayload{
		Level:   "warn",
		Code:    "route.failover",
		Message: msg,
		Details: map[string]any{
			"from_route":          fromRoute,
			"to_route":            toRoute,
			"reason":              cleanReason,
			"prefix_version":      prefixVersion,
			"prefix_reset_reason": r.LastPrefixResetReason(),
		},
	}
}

func (r *FailoverRouter) emitNotice(n events.NoticePayload) {
	if r.onNotice != nil {
		r.onNotice(n)
	}
}

func applyPrefixVersion(req *llm.Request, pv int64, resetReason string) {
	if req.Metadata == nil {
		req.Metadata = make(map[string]string)
	}
	req.Metadata["prefix_version"] = strconv.FormatInt(pv, 10)
	req.Metadata["prefix_reset_reason"] = resetReason
	if req.PromptCacheKey != "" {
		base, _, _ := strings.Cut(req.PromptCacheKey, ":pv=")
		req.PromptCacheKey = base + ":pv=" + strconv.FormatInt(pv, 10)
	}
}

func isFailoverEligible(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if llm.IsPostFirstTokenError(err) {
		return false
	}
	if errors.Is(err, llm.ErrInvalidMedia) || errors.Is(err, llm.ErrMediaTooLarge) || errors.Is(err, llm.ErrInvalidRequest) {
		return false
	}
	if errors.Is(err, llm.ErrStreamIdleTimeout) {
		return true
	}
	var uerr *llm.UpstreamError
	if errors.As(err, &uerr) {
		if uerr.AfterFirstToken {
			return false
		}
		if uerr.IsRetryable() {
			return true
		}
		if uerr.InBandSSE && llm.IsRetryableInBandErrorType(uerr.ErrorType) {
			return true
		}
		if llm.IsRetryableStatus(uerr.StatusCode) {
			return true
		}
		if uerr.StatusCode == http.StatusBadRequest || uerr.StatusCode == http.StatusUnauthorized || uerr.StatusCode == http.StatusForbidden {
			return false
		}
	}
	return true
}

func classifyFailoverReason(err error) string {
	var uerr *llm.UpstreamError
	if errors.As(err, &uerr) {
		if uerr.InBandSSE && uerr.ErrorType != "" {
			return "sse_" + uerr.ErrorType
		}
		if uerr.StatusCode > 0 {
			return "http_" + strconv.Itoa(uerr.StatusCode)
		}
		if uerr.ErrorType != "" {
			return uerr.ErrorType
		}
	}
	if errors.Is(err, llm.ErrStreamIdleTimeout) {
		return "timeout"
	}
	return "transport_error"
}

func wrapPostFirstToken(err error) error {
	if err == nil {
		return llm.ErrPostFirstTokenFail
	}
	if llm.IsPostFirstTokenError(err) {
		return err
	}
	return &llm.UpstreamError{
		ErrorType:       "post_first_token_stream_error",
		Message:         err.Error(),
		AfterFirstToken: true,
		Retryable:       false,
		Cause:           err,
	}
}
