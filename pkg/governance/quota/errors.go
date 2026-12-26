package quota

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
)

// Canonical exit code and HTTP status for hard quota exhaustion (FUN-133 §2.1).
const (
	CLIExitCodeQuotaExceeded = 5
	HTTPStatusQuotaExceeded  = http.StatusTooManyRequests
)

// Sentinel errors for quota enforcement and hierarchy security.
var (
	ErrQuotaExceeded         = spi.ErrQuotaExceeded
	ErrQuotaCeilingViolation = errors.New("quota: lower-priority configuration cannot raise parent/tenant ceiling")
	ErrInvalidScope          = errors.New("quota: invalid empty quota scope")
)

// ScopeLevel identifies one of the 4 hierarchical budget tiers.
type ScopeLevel string

const (
	ScopeTenant    ScopeLevel = "tenant"
	ScopeUser      ScopeLevel = "user"
	ScopeSession   ScopeLevel = "session"
	ScopeSingleRun ScopeLevel = "run"
)

// Dimension identifiers used for metrics, warnings, and structured error payloads.
const (
	DimTokens         = "tokens"
	DimCostUSD        = "cost_usd"
	DimToolCalls      = "tool_calls"
	DimTurns          = "turns"
	DimSlots          = "slots"
	DimActiveSessions = "active_sessions"
	DimConcurrentRuns = "concurrent_runs"
	DimWallTime       = "wall_time"
)

// QuotaExceededError is returned fail-closed whenever any tier hits >= 100% of
// its configured token, USD cost, tool-call, turn, concurrency, or wall-time ceiling.
type QuotaExceededError struct {
	Level       ScopeLevel     `json:"level"`
	Scope       spi.QuotaScope `json:"scope"`
	Dimension   string         `json:"dimension"`
	Used        float64        `json:"used"`
	Limit       float64        `json:"limit"`
	Estimated   bool           `json:"estimated"`
	CostKnown   bool           `json:"cost_known"`
	RetryAfter  time.Duration  `json:"retry_after_ns,omitempty"`
	LeafEntryID string         `json:"leaf_entry_id,omitempty"`
	Resumable   bool           `json:"resumable"`
	CLIExitCode int            `json:"cli_exit_code"`
	HTTPStatus  int            `json:"http_status"`
	Detail      string         `json:"detail,omitempty"`
}

func (e *QuotaExceededError) Error() string {
	msg := fmt.Sprintf("quota exceeded [%s/%s]: used=%.4g limit=%.4g (exit=%d http=%d resumable=%v)",
		e.Level, e.Dimension, e.Used, e.Limit, e.CLIExitCode, e.HTTPStatus, e.Resumable)
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

// Unwrap returns spi.ErrQuotaExceeded so callers can match via errors.Is.
func (e *QuotaExceededError) Unwrap() error {
	return spi.ErrQuotaExceeded
}

// RetryAfterHeader formats RetryAfter as a positive integer seconds string
// suitable for the HTTP Retry-After response header.
func (e *QuotaExceededError) RetryAfterHeader() string {
	secs := int(math.Ceil(e.RetryAfter.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return strconv.Itoa(secs)
}

// WriteHTTPResponse writes a standard HTTP 429 Too Many Requests response with
// Retry-After header and structured JSON payload.
func (e *QuotaExceededError) WriteHTTPResponse(w http.ResponseWriter) {
	status := e.HTTPStatus
	if status == 0 {
		status = HTTPStatusQuotaExceeded
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", e.RetryAfterHeader())
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":                "QUOTA_EXCEEDED",
		"level":               e.Level,
		"scope":               e.Scope,
		"dimension":           e.Dimension,
		"used":                e.Used,
		"limit":               e.Limit,
		"estimated":           e.Estimated,
		"cost_known":          e.CostKnown,
		"retry_after_seconds": e.RetryAfterHeader(),
		"leaf_entry_id":       e.LeafEntryID,
		"resumable":           e.Resumable,
		"detail":              e.Detail,
	})
}

// SoftWarning is emitted once per (scope, dimension) when usage crosses the
// configured soft warning threshold (default 80%). Zone4Prompt is strictly
// isolated to Zone 4 so Zones 1-3 remain byte-identical for KV-cache stability.
type SoftWarning struct {
	Level       ScopeLevel           `json:"level"`
	Scope       spi.QuotaScope       `json:"scope"`
	Dimension   string               `json:"dimension"`
	Used        float64              `json:"used"`
	Limit       float64              `json:"limit"`
	Ratio       float64              `json:"ratio"`
	Estimated   bool                 `json:"estimated"`
	Zone4Prompt string               `json:"zone4_prompt"`
	Notice      events.NoticePayload `json:"notice"`
}

func buildSoftWarning(level ScopeLevel, scope spi.QuotaScope, dim string, used, limit, ratio float64, estimated bool) SoftWarning {
	pct := ratio * 100
	estNote := ""
	if estimated {
		estNote = " (estimated from model pricing catalog)"
	}
	zone4 := fmt.Sprintf("[BUDGET NOTICE] %s %s usage has reached %.1f%% (%.4g / %.4g)%s. Please wrap up remaining work cleanly and produce a concise final summary before the hard ceiling is reached.",
		level, dim, pct, used, limit, estNote)

	return SoftWarning{
		Level:       level,
		Scope:       scope,
		Dimension:   dim,
		Used:        used,
		Limit:       limit,
		Ratio:       ratio,
		Estimated:   estimated,
		Zone4Prompt: zone4,
		Notice: events.NoticePayload{
			Level:   "warning",
			Code:    "QUOTA_SOFT_THRESHOLD",
			Message: fmt.Sprintf("%s %s budget reached %.1f%% (%.4g/%.4g)%s", level, dim, pct, used, limit, estNote),
			Details: map[string]any{
				"level":     string(level),
				"dimension": dim,
				"used":      used,
				"limit":     limit,
				"ratio":     ratio,
				"estimated": estimated,
			},
		},
	}
}
