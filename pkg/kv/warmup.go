package kv

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Warmup status values returned by GET/POST /v1/warmup.
const (
	WarmupStatusIdle     = "idle"
	WarmupStatusWarming  = "warming"
	WarmupStatusWarm     = "warm"
	WarmupStatusDegraded = "degraded"
)

// Warmup result labels recorded in gag_warmup_requests_total{result}.
const (
	WarmupResultSuccess     = "success"
	WarmupResultTimeout     = "timeout"
	WarmupResultRateLimited = "rate_limited"
	WarmupResultError       = "error"
	WarmupResultSkipped     = "skipped"
)

// EffortNone is the zero-thinking effort level mandated for lossless warmup probes.
const EffortNone = "none"

// ErrRateLimited can be wrapped by WarmupCaller implementations to classify 429s.
var ErrRateLimited = errors.New("kv: warmup rate limited")

// WarmupRequest is the minimal-cost probe sent by WarmupManager using exact
// byte-identical Zone 1 & Zone 2 prefix bytes (effort="none", max_tokens=1).
type WarmupRequest struct {
	Model            string
	Effort           string
	MaxTokens        int
	BaseSystemPrompt string
	Zone2Bytes       []byte
	CoreTools        []ToolDefinition
	Zone1Bytes       []byte
	BasePrefixHash   string
}

// WarmupCaller is a local interface injected by callers (e.g. pkg/react / pkg/llm)
// so pkg/kv stays completely decoupled from pkg/llm.
type WarmupCaller interface {
	Warmup(ctx context.Context, req WarmupRequest) error
}

// WarmupConfig configures WarmupManager behavior.
type WarmupConfig struct {
	Enabled      bool
	TargetModel  string
	Timeout      time.Duration // default 5s
	CacheTTL     time.Duration // default 4m
	NextInterval time.Duration // optional next_scheduled_at interval
	Redactor     *redactor.Redactor
	Metrics      *telemetry.StandardMetrics
	Clock        func() time.Time
}

// WarmupSnapshot is the JSON payload returned by GET /v1/warmup and POST /v1/warmup.
// LastError is guaranteed to be scrubbed through pkg/security/redactor.
type WarmupSnapshot struct {
	Enabled             bool       `json:"enabled"`
	Status              string     `json:"status"`
	BasePrefixHash      string     `json:"base_prefix_hash"`
	TargetModel         string     `json:"target_model"`
	LastWarmedAt        *time.Time `json:"last_warmed_at,omitempty"`
	NextScheduledAt     *time.Time `json:"next_scheduled_at,omitempty"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	LastError           string     `json:"last_error,omitempty"`
}

type flightCall struct {
	done chan struct{}
	snap WarmupSnapshot
}

// WarmupManager orchestrates zero-thinking KV-cache prefix warmups with
// singleflight deduplication, TTL caching, non-fatal degradation, credential
// redaction on last_error, and GET/POST /v1/warmup HTTP endpoint support.
type WarmupManager struct {
	caller       WarmupCaller
	enabled      bool
	timeout      time.Duration
	cacheTTL     time.Duration
	nextInterval time.Duration
	redactor     *redactor.Redactor
	metrics      *telemetry.StandardMetrics
	clock        func() time.Time

	mu          sync.RWMutex
	targetModel string
	layout      *FourZoneLayout
	status      string
	lastWarmed  *time.Time
	nextSched   *time.Time
	warmKey     string
	consecFails int
	lastError   string

	flightMu sync.Mutex
	flights  map[string]*flightCall
}

// NewWarmupManager creates a WarmupManager bound to caller and default layout.
func NewWarmupManager(caller WarmupCaller, layout *FourZoneLayout, cfg WarmupConfig) *WarmupManager {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 4 * time.Minute
	}
	if cfg.Redactor == nil {
		cfg.Redactor = redactor.New()
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	return &WarmupManager{
		caller:       caller,
		enabled:      cfg.Enabled,
		timeout:      cfg.Timeout,
		cacheTTL:     cfg.CacheTTL,
		nextInterval: cfg.NextInterval,
		redactor:     cfg.Redactor,
		metrics:      cfg.Metrics,
		clock:        cfg.Clock,
		targetModel:  cfg.TargetModel,
		layout:       layout,
		status:       WarmupStatusIdle,
		flights:      make(map[string]*flightCall),
	}
}

// UpdateLayout refreshes the static prefix layout used for future warmups.
func (m *WarmupManager) UpdateLayout(layout *FourZoneLayout) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.layout = layout
}

// Snapshot returns the current read-only warmup status snapshot.
func (m *WarmupManager) Snapshot() WarmupSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.snapshotRLocked()
}

func (m *WarmupManager) snapshotRLocked() WarmupSnapshot {
	var hash string
	if m.layout != nil {
		hash = m.layout.BasePrefixHash
	}
	snap := WarmupSnapshot{
		Enabled:             m.enabled,
		Status:              m.status,
		BasePrefixHash:      hash,
		TargetModel:         m.targetModel,
		ConsecutiveFailures: m.consecFails,
		LastError:           m.lastError,
	}
	if m.lastWarmed != nil {
		t := *m.lastWarmed
		snap.LastWarmedAt = &t
	}
	if m.nextSched != nil {
		t := *m.nextSched
		snap.NextScheduledAt = &t
	}
	return snap
}

// Trigger performs a lossless zero-thinking warmup (effort="none", max_tokens=1).
// Concurrent callers for the same (model, base_prefix_hash) deduplicate via
// singleflight. Failures degrade non-fatally and scrub credentials from last_error.
func (m *WarmupManager) Trigger(ctx context.Context, model string, force bool) WarmupSnapshot {
	if ctx == nil {
		ctx = context.Background()
	}
	start := m.clock()

	m.mu.RLock()
	enabled := m.enabled
	layout := m.layout
	targetModel := strings.TrimSpace(model)
	if targetModel == "" {
		targetModel = m.targetModel
	}
	now := m.clock()
	var prefixHash string
	if layout != nil {
		prefixHash = layout.BasePrefixHash
	}
	key := targetModel + "|" + prefixHash
	freshWarm := !force && m.status == WarmupStatusWarm && m.warmKey == key &&
		m.lastWarmed != nil && now.Sub(*m.lastWarmed) < m.cacheTTL
	snapNow := m.snapshotRLocked()
	m.mu.RUnlock()

	if !enabled || layout == nil || m.caller == nil {
		m.recordMetrics(WarmupResultSkipped, m.clock().Sub(start))
		return snapNow
	}
	if freshWarm {
		m.recordMetrics(WarmupResultSkipped, m.clock().Sub(start))
		return snapNow
	}

	// Singleflight deduplication per (model, base_prefix_hash).
	m.flightMu.Lock()
	if existing, ok := m.flights[key]; ok {
		m.flightMu.Unlock()
		<-existing.done
		return existing.snap
	}
	fc := &flightCall{done: make(chan struct{})}
	m.flights[key] = fc
	m.flightMu.Unlock()

	defer func() {
		close(fc.done)
		m.flightMu.Lock()
		delete(m.flights, key)
		m.flightMu.Unlock()
	}()

	m.mu.Lock()
	m.targetModel = targetModel
	m.status = WarmupStatusWarming
	m.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()

	req := WarmupRequest{
		Model:            targetModel,
		Effort:           EffortNone,
		MaxTokens:        1,
		BaseSystemPrompt: layout.Zone2SystemPrompt,
		Zone2Bytes:       append([]byte(nil), layout.Zone2Bytes...),
		CoreTools:        append([]ToolDefinition(nil), layout.Zone1Tools...),
		Zone1Bytes:       append([]byte(nil), layout.Zone1Bytes...),
		BasePrefixHash:   layout.BasePrefixHash,
	}

	err := m.caller.Warmup(probeCtx, req)
	elapsed := m.clock().Sub(start)
	if elapsed < 0 {
		elapsed = 0
	}

	result := WarmupResultSuccess
	m.mu.Lock()
	if err == nil {
		doneAt := m.clock()
		m.status = WarmupStatusWarm
		m.lastWarmed = &doneAt
		m.warmKey = key
		m.consecFails = 0
		m.lastError = ""
		if m.nextInterval > 0 {
			next := doneAt.Add(m.nextInterval)
			m.nextSched = &next
		}
	} else {
		result = classifyWarmupError(err, probeCtx)
		m.status = WarmupStatusDegraded
		m.consecFails++
		redacted, _ := m.redactor.RedactString(err.Error())
		m.lastError = redacted
	}
	fc.snap = m.snapshotRLocked()
	m.mu.Unlock()

	m.recordMetrics(result, elapsed)
	return fc.snap
}

func classifyWarmupError(err error, probeCtx context.Context) string {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(probeCtx.Err(), context.DeadlineExceeded) {
		return WarmupResultTimeout
	}
	if errors.Is(err, ErrRateLimited) || strings.Contains(strings.ToLower(err.Error()), "429") ||
		strings.Contains(strings.ToLower(err.Error()), "rate limit") {
		return WarmupResultRateLimited
	}
	return WarmupResultError
}

func (m *WarmupManager) recordMetrics(result string, elapsed time.Duration) {
	if m.metrics == nil {
		return
	}
	if m.metrics.WarmupRequestsTotal != nil {
		m.metrics.WarmupRequestsTotal.Inc(result)
	}
	if m.metrics.PrefixWarmupDurationSeconds != nil {
		m.metrics.PrefixWarmupDurationSeconds.Observe(elapsed.Seconds(), result)
	}
}

type warmupPostBody struct {
	Model string `json:"model,omitempty"`
	Force bool   `json:"force,omitempty"`
}

// Handler returns an http.Handler serving GET /v1/warmup and POST /v1/warmup
// (FUN-107 §2.3 & FUN-146 control-plane contract).
func (m *WarmupManager) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")

		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(m.Snapshot())
		case http.MethodPost:
			var body warmupPostBody
			if r.Body != nil {
				raw, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "failed to read request body"})
					return
				}
				if len(strings.TrimSpace(string(raw))) > 0 {
					dec := json.NewDecoder(strings.NewReader(string(raw)))
					dec.DisallowUnknownFields()
					if err := dec.Decode(&body); err != nil {
						w.WriteHeader(http.StatusBadRequest)
						_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid json body"})
						return
					}
				}
			}
			snap := m.Trigger(r.Context(), body.Model, body.Force)
			_ = json.NewEncoder(w).Encode(snap)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
		}
	})
}
