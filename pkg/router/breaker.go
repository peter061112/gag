package router

import (
	"sync"
	"time"
)

// BreakerState enumerates the 3 circuit breaker states.
type BreakerState string

const (
	StateClosed   BreakerState = "closed"
	StateOpen     BreakerState = "open"
	StateHalfOpen BreakerState = "half-open"
)

func (s BreakerState) gaugeValue() float64 {
	switch s {
	case StateOpen:
		return 1
	case StateHalfOpen:
		return 2
	default:
		return 0
	}
}

// BreakerConfig configures a per-endpoint CircuitBreaker.
type BreakerConfig struct {
	Endpoint         string
	FailureThreshold int           // consecutive exhausted failures before opening (default 1)
	DefaultCooldown  time.Duration // cooldown when upstream omits Retry-After (default 30s)
	Clock            func() time.Time
	Metrics          *RouterMetrics
	OnStateChange    func(endpoint string, from, to BreakerState)
}

// BreakerSnapshot is a point-in-time read-only view of circuit breaker state.
type BreakerSnapshot struct {
	Endpoint            string       `json:"endpoint"`
	State               BreakerState `json:"state"`
	ConsecutiveFailures int          `json:"consecutive_failures"`
	OpenUntil           time.Time    `json:"open_until,omitempty"`
	ProbeInFlight       bool         `json:"probe_in_flight"`
}

// CircuitBreaker tracks per-endpoint health (Closed -> Open -> Half-Open -> Closed),
// honoring upstream Retry-After headers as the open cooldown period.
type CircuitBreaker struct {
	mu               sync.Mutex
	endpoint         string
	failureThreshold int
	defaultCooldown  time.Duration
	clock            func() time.Time
	metrics          *RouterMetrics
	onStateChange    func(endpoint string, from, to BreakerState)

	state               BreakerState
	consecutiveFailures int
	openUntil           time.Time
	probeInFlight       bool
}

// NewCircuitBreaker constructs a CircuitBreaker initialized in StateClosed.
func NewCircuitBreaker(cfg BreakerConfig) *CircuitBreaker {
	threshold := cfg.FailureThreshold
	if threshold <= 0 {
		threshold = 1
	}
	cooldown := cfg.DefaultCooldown
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	cb := &CircuitBreaker{
		endpoint:         cfg.Endpoint,
		failureThreshold: threshold,
		defaultCooldown:  cooldown,
		clock:            clock,
		metrics:          cfg.Metrics,
		onStateChange:    cfg.OnStateChange,
		state:            StateClosed,
	}
	cb.reportMetricLocked()
	return cb
}

// Allow reports whether a request may attempt this endpoint right now, and whether
// it is the single half-open health probe.
func (cb *CircuitBreaker) Allow() (allowed bool, isProbe bool) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := cb.clock()
	switch cb.state {
	case StateClosed:
		return true, false
	case StateOpen:
		if now.Before(cb.openUntil) {
			return false, false
		}
		cb.transitionLocked(StateHalfOpen)
		cb.probeInFlight = true
		return true, true
	case StateHalfOpen:
		if cb.probeInFlight {
			return false, false
		}
		cb.probeInFlight = true
		return true, true
	default:
		return true, false
	}
}

// RecordSuccess resets the breaker back to StateClosed.
func (cb *CircuitBreaker) RecordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.consecutiveFailures = 0
	cb.probeInFlight = false
	cb.openUntil = time.Time{}
	if cb.state != StateClosed {
		cb.transitionLocked(StateClosed)
	}
}

// RecordFailure records a pre-first-token endpoint failure. When retryAfter > 0,
// it is respected as the open cooldown duration; otherwise DefaultCooldown is used.
func (cb *CircuitBreaker) RecordFailure(retryAfter time.Duration) {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	now := cb.clock()
	cooldown := cb.defaultCooldown
	if retryAfter > 0 {
		cooldown = retryAfter
	}

	if cb.state == StateHalfOpen {
		cb.probeInFlight = false
		cb.openUntil = now.Add(cooldown)
		cb.transitionLocked(StateOpen)
		return
	}

	cb.consecutiveFailures++
	if cb.consecutiveFailures >= cb.failureThreshold {
		cb.probeInFlight = false
		cb.openUntil = now.Add(cooldown)
		cb.transitionLocked(StateOpen)
	}
}

// State returns the current breaker state (evaluating cooldown expiry without starting a probe).
func (cb *CircuitBreaker) State() BreakerState {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.state
}

// Snapshot returns a thread-safe snapshot of breaker internals.
func (cb *CircuitBreaker) Snapshot() BreakerSnapshot {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return BreakerSnapshot{
		Endpoint:            cb.endpoint,
		State:               cb.state,
		ConsecutiveFailures: cb.consecutiveFailures,
		OpenUntil:           cb.openUntil,
		ProbeInFlight:       cb.probeInFlight,
	}
}

func (cb *CircuitBreaker) transitionLocked(next BreakerState) {
	prev := cb.state
	cb.state = next
	cb.reportMetricLocked()
	if prev != next && cb.onStateChange != nil {
		cb.onStateChange(cb.endpoint, prev, next)
	}
}

func (cb *CircuitBreaker) reportMetricLocked() {
	if cb.metrics != nil && cb.metrics.CircuitBreakerState != nil && cb.endpoint != "" {
		cb.metrics.CircuitBreakerState.Set(cb.state.gaugeValue(), cb.endpoint)
	}
}
