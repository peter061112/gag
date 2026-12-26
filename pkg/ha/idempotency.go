package ha

import (
	"net/http"
	"time"

	"github.com/peter061112/gag/pkg/ha/idempotency"
)

// IdempotencyKeyHeader is the canonical HTTP header carrying the caller's idempotency token.
const IdempotencyKeyHeader = idempotency.KeyHeader

// IdempotencyReplayedHeader marks responses served directly from the idempotency store.
const IdempotencyReplayedHeader = idempotency.ReplayedHeader

// DefaultMaxIdempotencyBodyBytes caps request body buffering for fingerprinting (1 MiB).
const DefaultMaxIdempotencyBodyBytes = idempotency.DefaultMaxBodyBytes

// IdempotencyScope uniquely scopes an Idempotency-Key per owner, HTTP method, and route pattern.
type IdempotencyScope = idempotency.Scope

// IdempotencyAction indicates the atomic store decision returned by IdempotencyStore.Begin.
type IdempotencyAction = idempotency.Action

const (
	IdempotencyActionExecute    = idempotency.ActionExecute
	IdempotencyActionReplay     = idempotency.ActionReplay
	IdempotencyActionConflict   = idempotency.ActionConflict
	IdempotencyActionInProgress = idempotency.ActionInProgress
)

// StoredHTTPResponse captures the persisted HTTP status, headers, and body for replay.
type StoredHTTPResponse = idempotency.StoredHTTPResponse

// IdempotencyStore is the pluggable 24h TTL control-plane idempotency persistence SPI.
type IdempotencyStore = idempotency.Store

// MemIdempotencyStore is a thread-safe TTL-aware in-memory IdempotencyStore.
type MemIdempotencyStore = idempotency.MemStore

// NewMemIdempotencyStore constructs a MemIdempotencyStore with an optional UTC clock.
func NewMemIdempotencyStore(clock func() time.Time) *MemIdempotencyStore {
	return idempotency.NewMemStore(clock)
}

// IdempotencyMiddlewareConfig configures the control-plane Idempotency-Key HTTP middleware.
type IdempotencyMiddlewareConfig struct {
	Store                IdempotencyStore
	TTL                  time.Duration // default 24h
	MaxBodyBytes         int64         // default 1 MiB
	InProgressStatusCode int           // default 409 (can be set to 425 Too Early)
	Cache5xx             bool          // default false: do not cache transient 5xx responses
	RequireKey           bool          // default false: mutating requests without key pass through
	OwnerExtractor       func(r *http.Request) string
	RoutePattern         func(r *http.Request) string
	// ResourceAuthorizer optionally validates resource ownership before idempotency
	// recording; returning spi.ErrNotFound emits an anti-enumeration HTTP 404.
	ResourceAuthorizer func(r *http.Request, ownerID string) error
	Metrics            *Metrics
}

// NewIdempotencyMiddleware wraps next with FUN-140 §2.4 Idempotency-Key enforcement.
func NewIdempotencyMiddleware(cfg IdempotencyMiddlewareConfig) func(http.Handler) http.Handler {
	var metrics idempotency.MetricsRecorder
	if cfg.Metrics != nil {
		metrics = cfg.Metrics
	}
	return idempotency.NewMiddleware(idempotency.MiddlewareConfig{
		Store:                cfg.Store,
		TTL:                  cfg.TTL,
		MaxBodyBytes:         cfg.MaxBodyBytes,
		InProgressStatusCode: cfg.InProgressStatusCode,
		Cache5xx:             cfg.Cache5xx,
		RequireKey:           cfg.RequireKey,
		OwnerExtractor:       cfg.OwnerExtractor,
		RoutePattern:         cfg.RoutePattern,
		ResourceAuthorizer:   cfg.ResourceAuthorizer,
		Metrics:              metrics,
	})
}

// CanonicalizeAndHashBody computes the SHA-256 hex request_fingerprint over a
// canonicalized JSON payload (when valid JSON) or raw bytes otherwise.
func CanonicalizeAndHashBody(contentType string, body []byte) string {
	return idempotency.CanonicalizeAndHashBody(contentType, body)
}
