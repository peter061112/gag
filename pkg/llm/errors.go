package llm

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/telemetry"
)

// Sentinel errors returned by pkg/llm drivers.
var (
	ErrEmptyResponse      = errors.New("llm: empty_response: upstream completed with zero text, thinking, and tool calls")
	ErrInvalidMedia       = errors.New("llm: invalid multimodal payload")
	ErrMediaTooLarge      = errors.New("llm: multimodal payload exceeds size limit")
	ErrStreamIdleTimeout  = errors.New("llm: stream idle watchdog timeout")
	ErrInvalidRequest     = errors.New("llm: invalid request")
	ErrPostFirstTokenFail = errors.New("llm: stream failed after first token emitted")
)

// UpstreamError captures structured HTTP, transport, or in-band SSE upstream errors.
type UpstreamError struct {
	StatusCode        int
	Provider          string
	ErrorType         string
	Message           string
	RetryAfter        time.Duration
	InBandSSE         bool
	AfterFirstToken   bool
	Retryable         bool
	FaultLayer        string
	GatewayRequestID  string
	UpstreamRequestID string
	Cause             error
}

func (e *UpstreamError) Error() string {
	var b strings.Builder
	b.WriteString("llm upstream error")
	if e.Provider != "" {
		b.WriteString(" (provider=")
		b.WriteString(e.Provider)
		if e.StatusCode > 0 {
			b.WriteString(", status=")
			b.WriteString(strconv.Itoa(e.StatusCode))
		}
		if e.ErrorType != "" {
			b.WriteString(", type=")
			b.WriteString(e.ErrorType)
		}
		if e.InBandSSE {
			b.WriteString(", in_band_sse=true")
		}
		if e.AfterFirstToken {
			b.WriteString(", after_first_token=true")
		}
		if e.GatewayRequestID != "" {
			b.WriteString(", gw_req=")
			b.WriteString(e.GatewayRequestID)
		}
		if e.UpstreamRequestID != "" {
			b.WriteString(", up_req=")
			b.WriteString(e.UpstreamRequestID)
		}
		b.WriteByte(')')
	}
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	} else if e.Cause != nil {
		b.WriteString(": ")
		b.WriteString(e.Cause.Error())
	}
	return b.String()
}

// Unwrap allows errors.Is/errors.As matching on Cause and ErrPostFirstTokenFail.
func (e *UpstreamError) Unwrap() error {
	if e.Cause != nil {
		return e.Cause
	}
	if e.AfterFirstToken {
		return ErrPostFirstTokenFail
	}
	return nil
}

// IsRetryable reports whether this upstream error is eligible for pre-first-token retry or failover.
func (e *UpstreamError) IsRetryable() bool {
	if e == nil || e.AfterFirstToken {
		return false
	}
	return e.Retryable
}

// IsRetryableStatus reports whether an HTTP status code is transient and eligible
// for bounded pre-first-token backoff retry (408, 429, 500, 502, 503, 504, 529).
func IsRetryableStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout, // 408
		http.StatusTooManyRequests,     // 429
		http.StatusInternalServerError, // 500
		http.StatusBadGateway,          // 502
		http.StatusServiceUnavailable,  // 503
		http.StatusGatewayTimeout,      // 504
		529:                            // Anthropic overloaded
		return true
	default:
		return false
	}
}

// IsRetryableInBandErrorType reports whether an SSE in-band error type is transient.
func IsRetryableInBandErrorType(errType string) bool {
	switch strings.ToLower(strings.TrimSpace(errType)) {
	case "overloaded_error",
		"rate_limit_error",
		"rate_limit_exceeded",
		"server_error",
		"service_unavailable",
		"api_error",
		"timeout",
		"temporarily_unavailable":
		return true
	default:
		return false
	}
}

// ParseRetryAfter parses an HTTP Retry-After header value (either delta-seconds
// or an HTTP-date such as RFC1123) relative to now.
func ParseRetryAfter(raw string, now time.Time) (time.Duration, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if secs, err := strconv.ParseFloat(s, 64); err == nil {
		if secs <= 0 {
			return 0, false
		}
		return time.Duration(secs * float64(time.Second)), true
	}
	t, err := http.ParseTime(s)
	if err != nil {
		return 0, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	d := t.Sub(now)
	if d <= 0 {
		return 0, false
	}
	return d, true
}

// ClassifyFaultLayer attributes an upstream error to one of the 4 canonical
// telemetry fault layers (local-proxy, egress-proxy, gateway, upstream).
func ClassifyFaultLayer(status int, headers http.Header, err error) string {
	if headers != nil {
		gwID := strings.TrimSpace(headers.Get("X-Oneapi-Request-Id"))
		upID := strings.TrimSpace(headers.Get("X-Request-Id"))
		if gwID != "" && upID == "" && (status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout) {
			return telemetry.UpstreamLayerGateway
		}
		if status == http.StatusProxyAuthRequired {
			return telemetry.UpstreamLayerEgressProxy
		}
	}
	if err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "proxyconnect") || strings.Contains(msg, "proxy") {
			return telemetry.UpstreamLayerEgressProxy
		}
		if strings.Contains(msg, "127.0.0.1") || strings.Contains(msg, "localhost") {
			return telemetry.UpstreamLayerLocalProxy
		}
	}
	return telemetry.UpstreamLayerUpstream
}

// ExtractRetryAfter extracts a Retry-After duration from err if it wraps *UpstreamError.
func ExtractRetryAfter(err error) time.Duration {
	var uerr *UpstreamError
	if errors.As(err, &uerr) && uerr.RetryAfter > 0 {
		return uerr.RetryAfter
	}
	return 0
}

// IsPostFirstTokenError reports whether err represents a failure occurring after
// the first visible stream output was emitted.
func IsPostFirstTokenError(err error) bool {
	if errors.Is(err, ErrPostFirstTokenFail) {
		return true
	}
	var uerr *UpstreamError
	if errors.As(err, &uerr) {
		return uerr.AfterFirstToken
	}
	return false
}

func wrapValidationError(sentinel error, format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{sentinel}, args...)...)
}
