// Package idempotency provides pure-stdlib HTTP Idempotency-Key storage and middleware
// decoupled from Redis/PostgreSQL HA transport drivers so lightweight servers and
// minimal binaries do not pull in database drivers transitively.
package idempotency

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

// DefaultTTL is the default 24-hour idempotency retention window (FUN-140 §2.4).
const DefaultTTL = 24 * time.Hour

// KeyHeader is the canonical HTTP header carrying the caller's idempotency token.
const KeyHeader = "Idempotency-Key"

// ReplayedHeader marks responses served directly from the idempotency store.
const ReplayedHeader = "Idempotency-Replayed"

// DefaultMaxBodyBytes caps request body buffering for fingerprinting (1 MiB).
const DefaultMaxBodyBytes int64 = 1 << 20

// Machine-readable error codes emitted by the idempotency middleware.
const (
	ErrCodeKeyConflict = "ERR_IDEMPOTENCY_KEY_CONFLICT"
	ErrCodeInProgress  = "ERR_IDEMPOTENCY_IN_PROGRESS"
	ErrCodeNotFound    = "ERR_NOT_FOUND"
)

// MetricsRecorder receives idempotency middleware outcome increments.
type MetricsRecorder interface {
	IncIdempotencyRequest(outcome string)
}

// Scope uniquely scopes an Idempotency-Key per owner, HTTP method, and route pattern.
type Scope struct {
	OwnerID      string
	Method       string
	RoutePattern string
	Key          string
}

func (s Scope) compositeKey() string {
	return s.OwnerID + "\x00" + strings.ToUpper(s.Method) + "\x00" + s.RoutePattern + "\x00" + s.Key
}

// Action indicates the atomic store decision returned by Store.Begin.
type Action int

const (
	ActionExecute Action = iota
	ActionReplay
	ActionConflict
	ActionInProgress
)

// StoredHTTPResponse captures the persisted HTTP status, headers, and body for replay.
type StoredHTTPResponse struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// Clone returns a deep copy of StoredHTTPResponse.
func (r StoredHTTPResponse) Clone() StoredHTTPResponse {
	cp := StoredHTTPResponse{
		StatusCode: r.StatusCode,
		Body:       bytes.Clone(r.Body),
	}
	if r.Header != nil {
		cp.Header = r.Header.Clone()
	}
	return cp
}

// Store is the pluggable 24h TTL control-plane idempotency persistence SPI.
type Store interface {
	Begin(ctx context.Context, scope Scope, fingerprint string, ttl time.Duration) (Action, *StoredHTTPResponse, error)
	Complete(ctx context.Context, scope Scope, resp StoredHTTPResponse) error
	Abort(ctx context.Context, scope Scope) error
}

type record struct {
	fingerprint string
	inProgress  bool
	response    StoredHTTPResponse
	expiresAt   time.Time
}

// MemStore is a thread-safe TTL-aware in-memory Store.
type MemStore struct {
	mu      sync.Mutex
	records map[string]*record
	clock   func() time.Time
}

var _ Store = (*MemStore)(nil)

// NewMemStore constructs a MemStore with an optional UTC clock.
func NewMemStore(clock func() time.Time) *MemStore {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &MemStore{
		records: make(map[string]*record),
		clock:   clock,
	}
}

// Begin atomically transitions scope into in-progress or returns Replay/Conflict/InProgress.
func (s *MemStore) Begin(ctx context.Context, scope Scope, fingerprint string, ttl time.Duration) (Action, *StoredHTTPResponse, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, nil, ctx.Err()
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock().UTC()
	k := scope.compositeKey()
	if rec, exists := s.records[k]; exists {
		if now.Before(rec.expiresAt) {
			if rec.fingerprint != fingerprint {
				return ActionConflict, nil, nil
			}
			if rec.inProgress {
				return ActionInProgress, nil, nil
			}
			cp := rec.response.Clone()
			return ActionReplay, &cp, nil
		}
		delete(s.records, k)
	}

	s.records[k] = &record{
		fingerprint: fingerprint,
		inProgress:  true,
		expiresAt:   now.Add(ttl),
	}
	return ActionExecute, nil, nil
}

// Complete persists the completed HTTP response for replay until TTL expiry.
func (s *MemStore) Complete(ctx context.Context, scope Scope, resp StoredHTTPResponse) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, exists := s.records[scope.compositeKey()]
	if !exists {
		return nil
	}
	rec.inProgress = false
	rec.response = resp.Clone()
	return nil
}

// Abort releases an in-progress idempotency lock so callers may safely retry transient failures.
func (s *MemStore) Abort(ctx context.Context, scope Scope) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	k := scope.compositeKey()
	if rec, exists := s.records[k]; exists && rec.inProgress {
		delete(s.records, k)
	}
	return nil
}

// MiddlewareConfig configures the control-plane Idempotency-Key HTTP middleware.
type MiddlewareConfig struct {
	Store                Store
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
	Metrics            MetricsRecorder
}

func recordOutcome(m MetricsRecorder, outcome string) {
	if m != nil {
		m.IncIdempotencyRequest(outcome)
	}
}

// NewMiddleware wraps next with FUN-140 §2.4 Idempotency-Key enforcement:
//   - 24h TTL scoped by (owner_id, method, route_pattern, idempotency_key)
//   - Canonicalized JSON SHA-256 request_fingerprint
//   - Same key + same payload -> exact stored status & body replay (0 duplicate execution)
//   - Same key + different payload -> 409 Conflict (ERR_IDEMPOTENCY_KEY_CONFLICT)
//   - Same key + in-flight -> 409/425 conflict (ERR_IDEMPOTENCY_IN_PROGRESS)
//   - Cross-owner private resource -> anti-enumeration 404 Not Found
func NewMiddleware(cfg MiddlewareConfig) func(http.Handler) http.Handler {
	if cfg.Store == nil {
		cfg.Store = NewMemStore(nil)
	}
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.InProgressStatusCode != http.StatusConflict && cfg.InProgressStatusCode != http.StatusTooEarly {
		cfg.InProgressStatusCode = http.StatusConflict
	}
	if cfg.OwnerExtractor == nil {
		cfg.OwnerExtractor = defaultOwnerExtractor
	}
	if cfg.RoutePattern == nil {
		cfg.RoutePattern = defaultRoutePattern
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isMutatingHTTPMethod(r.Method) {
				next.ServeHTTP(w, r)
				return
			}

			ownerID := strings.TrimSpace(cfg.OwnerExtractor(r))

			if cfg.ResourceAuthorizer != nil {
				if err := cfg.ResourceAuthorizer(r, ownerID); err != nil {
					if errors.Is(err, spi.ErrNotFound) {
						recordOutcome(cfg.Metrics, "not_found")
						writeJSONError(w, http.StatusNotFound, ErrCodeNotFound, "resource not found")
						return
					}
					recordOutcome(cfg.Metrics, "error")
					writeJSONError(w, http.StatusForbidden, "ERR_FORBIDDEN", err.Error())
					return
				}
			}

			idemKey := strings.TrimSpace(r.Header.Get(KeyHeader))
			if idemKey == "" {
				if cfg.RequireKey {
					recordOutcome(cfg.Metrics, "missing_key")
					writeJSONError(w, http.StatusBadRequest, "ERR_IDEMPOTENCY_KEY_REQUIRED", "Idempotency-Key header is required")
					return
				}
				recordOutcome(cfg.Metrics, "bypass")
				next.ServeHTTP(w, r)
				return
			}

			body, err := readAndRestoreBody(r, cfg.MaxBodyBytes)
			if err != nil {
				recordOutcome(cfg.Metrics, "error")
				writeJSONError(w, http.StatusRequestEntityTooLarge, "ERR_PAYLOAD_TOO_LARGE", err.Error())
				return
			}

			scope := Scope{
				OwnerID:      ownerID,
				Method:       r.Method,
				RoutePattern: cfg.RoutePattern(r),
				Key:          idemKey,
			}
			fingerprint := CanonicalizeAndHashBody(r.Header.Get("Content-Type"), body)

			action, stored, err := cfg.Store.Begin(r.Context(), scope, fingerprint, cfg.TTL)
			if err != nil {
				recordOutcome(cfg.Metrics, "error")
				writeJSONError(w, http.StatusInternalServerError, "ERR_IDEMPOTENCY_STORE", err.Error())
				return
			}

			switch action {
			case ActionReplay:
				recordOutcome(cfg.Metrics, "replay")
				writeStoredResponse(w, stored)
				return
			case ActionConflict:
				recordOutcome(cfg.Metrics, "conflict")
				writeJSONError(w, http.StatusConflict, ErrCodeKeyConflict, "idempotency key reused with a different request payload")
				return
			case ActionInProgress:
				recordOutcome(cfg.Metrics, "in_progress")
				writeJSONError(w, cfg.InProgressStatusCode, ErrCodeInProgress, "a request with this idempotency key is already in progress")
				return
			}

			rec := &responseCaptureWriter{
				header: make(http.Header),
				status: http.StatusOK,
			}
			completed := false
			defer func() {
				if !completed {
					_ = cfg.Store.Abort(context.Background(), scope)
				}
			}()

			next.ServeHTTP(rec, r)

			resp := StoredHTTPResponse{
				StatusCode: rec.status,
				Header:     rec.header.Clone(),
				Body:       bytes.Clone(rec.body.Bytes()),
			}
			if rec.status >= http.StatusInternalServerError && !cfg.Cache5xx {
				_ = cfg.Store.Abort(context.Background(), scope)
			} else {
				_ = cfg.Store.Complete(context.Background(), scope, resp)
			}
			completed = true

			recordOutcome(cfg.Metrics, "executed")
			copyHeaders(w.Header(), resp.Header)
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(resp.Body)
		})
	}
}

// CanonicalizeAndHashBody computes the SHA-256 hex request_fingerprint over a
// canonicalized JSON payload (when valid JSON) or raw bytes otherwise.
func CanonicalizeAndHashBody(contentType string, body []byte) string {
	trimmed := bytes.TrimSpace(body)
	data := body
	if len(trimmed) > 0 && (strings.Contains(strings.ToLower(contentType), "json") || trimmed[0] == '{' || trimmed[0] == '[') {
		var parsed any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err == nil {
			if canonical, mErr := json.Marshal(parsed); mErr == nil {
				data = canonical
			}
		}
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isMutatingHTTPMethod(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func defaultOwnerExtractor(r *http.Request) string {
	if p, ok := spi.PrincipalFromContext(r.Context()); ok {
		return p.OwnerID()
	}
	return ""
}

func defaultRoutePattern(r *http.Request) string {
	if r.Pattern != "" {
		return r.Pattern
	}
	if r.URL != nil {
		return r.URL.Path
	}
	return ""
}

func readAndRestoreBody(r *http.Request, maxBytes int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	limited := io.LimitReader(r.Body, maxBytes+1)
	data, err := io.ReadAll(limited)
	_ = r.Body.Close()
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("request body exceeds %d bytes limit", maxBytes)
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	return data, nil
}

func writeStoredResponse(w http.ResponseWriter, resp *StoredHTTPResponse) {
	if resp == nil {
		w.WriteHeader(http.StatusOK)
		return
	}
	copyHeaders(w.Header(), resp.Header)
	w.Header().Set(ReplayedHeader, "true")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(resp.Body)
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		dst.Del(k)
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{
			"code":    code,
			"message": msg,
		},
	})
}

type responseCaptureWriter struct {
	header      http.Header
	body        bytes.Buffer
	status      int
	wroteHeader bool
}

func (w *responseCaptureWriter) Header() http.Header {
	return w.header
}

func (w *responseCaptureWriter) WriteHeader(statusCode int) {
	if w.wroteHeader {
		return
	}
	w.status = statusCode
	w.wroteHeader = true
}

func (w *responseCaptureWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.body.Write(p)
}
