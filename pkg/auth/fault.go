package auth

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

// FaultLayer is one of the 4 canonical open-source upstream fault attribution layers (FUN-144).
type FaultLayer = string

const (
	LayerLocalProxy  FaultLayer = telemetry.UpstreamLayerLocalProxy  // "local-proxy"
	LayerEgressProxy FaultLayer = telemetry.UpstreamLayerEgressProxy // "egress-proxy"
	LayerGateway     FaultLayer = telemetry.UpstreamLayerGateway     // "gateway"
	LayerUpstream    FaultLayer = telemetry.UpstreamLayerUpstream    // "upstream"
)

var reLocalProxyReqID = regexp.MustCompile(`\breq_[A-Za-z0-9_-]{4,}\b`)

// UpstreamErrorInput provides network, TLS, HTTP status, header, and body context
// for 4-layer fault attribution.
type UpstreamErrorInput struct {
	Err           error
	StatusCode    int
	Headers       http.Header
	Body          []byte
	TargetURL     string
	ProxyURL      string
	GatewayHeader string // optional custom gateway version header name
}

// FaultAttribution captures the open-source generic fault layer, traceable request IDs,
// TLS CA remediation guidance, and redacted diagnostic summary.
type FaultAttribution struct {
	Layer           FaultLayer `json:"layer"`
	RequestID       string     `json:"request_id,omitempty"`
	GatewayReqID    string     `json:"gateway_request_id,omitempty"`
	UpstreamReqID   string     `json:"upstream_request_id,omitempty"`
	StatusCode      int        `json:"status_code,omitempty"`
	IsCertError     bool       `json:"is_cert_error,omitempty"`
	Summary         string     `json:"summary"`
	RemediationHint string     `json:"remediation_hint,omitempty"`
}

// ClassifyUpstreamError attributes a network, TLS, HTTP, or JSON API error strictly
// to one of the 4 canonical open-source layers (local-proxy, egress-proxy, gateway, upstream),
// detects enterprise CA x509 verification errors with actionable remediation hints,
// redacts sensitive values via red, and increments gag_upstream_errors_total{layer} when metrics is non-nil.
func ClassifyUpstreamError(in UpstreamErrorInput, metrics *telemetry.StandardMetrics, red *redactor.Redactor) FaultAttribution {
	if red == nil {
		red = redactor.New()
	}

	attr := FaultAttribution{
		StatusCode: in.StatusCode,
	}

	bodyText := strings.TrimSpace(string(in.Body))
	bodyLower := strings.ToLower(bodyText)

	// Extract structured headers and request IDs.
	var (
		oneAPIReqID     string
		gatewayVerHdr   string
		localProxyReqID string
		upstreamReqID   string
		genericReqID    string
		hasUpstreamHdr  bool
		hasProxyHdr     bool
	)
	if in.Headers != nil {
		oneAPIReqID = strings.TrimSpace(in.Headers.Get("X-Oneapi-Request-Id"))
		if oneAPIReqID == "" {
			oneAPIReqID = strings.TrimSpace(in.Headers.Get("X-Gateway-Request-Id"))
		}
		if in.GatewayHeader != "" {
			gatewayVerHdr = strings.TrimSpace(in.Headers.Get(in.GatewayHeader))
		}
		if gatewayVerHdr == "" {
			gatewayVerHdr = strings.TrimSpace(in.Headers.Get("X-Gateway-Version"))
		}
		if gatewayVerHdr == "" {
			gatewayVerHdr = strings.TrimSpace(in.Headers.Get("X-Relay-Version"))
		}
		localProxyReqID = strings.TrimSpace(in.Headers.Get("X-Local-Proxy-Request-Id"))
		upstreamReqID = strings.TrimSpace(in.Headers.Get("X-Upstream-Request-Id"))
		if upstreamReqID == "" {
			upstreamReqID = strings.TrimSpace(in.Headers.Get("Request-Id"))
		}
		genericReqID = strings.TrimSpace(in.Headers.Get("X-Request-Id"))

		if in.Headers.Get("X-Upstream-Provider") != "" ||
			in.Headers.Get("X-Upstream-Error") != "" ||
			in.Headers.Get("Anthropic-Version") != "" ||
			in.Headers.Get("Openai-Organization") != "" ||
			in.Headers.Get("Openai-Version") != "" {
			hasUpstreamHdr = true
		}
		if in.Headers.Get("X-Egress-Proxy") != "" ||
			in.Headers.Get("X-Proxy-Error") != "" ||
			in.Headers.Get("Proxy-Agent") != "" ||
			in.Headers.Get("Via") != "" ||
			strings.Contains(strings.ToLower(in.Headers.Get("Server")), "proxy") {
			hasProxyHdr = true
		}
	}

	// Parse optional JSON error envelope.
	envErr := parseErrorEnvelope(in.Body)
	if envErr.RequestID != "" {
		if strings.HasPrefix(envErr.RequestID, "req_") && localProxyReqID == "" && oneAPIReqID == "" && !hasUpstreamHdr {
			localProxyReqID = envErr.RequestID
		} else if upstreamReqID == "" {
			upstreamReqID = envErr.RequestID
		}
	}
	if localProxyReqID == "" && oneAPIReqID == "" && !hasUpstreamHdr {
		if strings.HasPrefix(genericReqID, "req_") {
			localProxyReqID = genericReqID
		} else if m := reLocalProxyReqID.FindString(bodyText); m != "" {
			localProxyReqID = m
		}
	}

	attr.GatewayReqID = oneAPIReqID
	if upstreamReqID != "" {
		attr.UpstreamReqID = upstreamReqID
	} else if genericReqID != "" && genericReqID != oneAPIReqID && genericReqID != localProxyReqID {
		attr.UpstreamReqID = genericReqID
	}

	// 1. Enterprise CA / TLS x509 verification failure takes dedicated diagnosis.
	if in.Err != nil && isX509CertError(in.Err) {
		attr.IsCertError = true
		attr.Layer = LayerGateway
		if isLoopbackProxyError(in.Err, in.ProxyURL, in.TargetURL) {
			attr.Layer = LayerLocalProxy
		} else if isRemoteProxyError(in.Err, in.ProxyURL) {
			attr.Layer = LayerEgressProxy
		}
		attr.Summary = fmt.Sprintf("TLS certificate verification failed: %s", redactErrText(red, in.Err.Error()))
		attr.RemediationHint = "Enterprise CA trust failure detected; configure your root CA bundle via SSL_CERT_FILE or network.ca_bundle (do not disable TLS verification)"
		recordUpstreamMetric(metrics, attr.Layer)
		return attr
	}

	// 2. Network transport errors (without HTTP status code).
	if in.Err != nil && in.StatusCode == 0 {
		switch {
		case isLoopbackProxyError(in.Err, in.ProxyURL, in.TargetURL):
			attr.Layer = LayerLocalProxy
			attr.RequestID = localProxyReqID
			attr.Summary = fmt.Sprintf("local proxy connection failed: %s", redactErrText(red, in.Err.Error()))
			attr.RemediationHint = "Verify your local proxy service is running and reachable on loopback"
		case isRemoteProxyError(in.Err, in.ProxyURL):
			attr.Layer = LayerEgressProxy
			attr.Summary = fmt.Sprintf("egress proxy connection failed: %s", redactErrText(red, in.Err.Error()))
			attr.RemediationHint = "Check HTTP_PROXY/HTTPS_PROXY connectivity and egress proxy ACLs"
		default:
			attr.Layer = LayerGateway
			attr.Summary = fmt.Sprintf("gateway transport error: %s", redactErrText(red, in.Err.Error()))
			attr.RemediationHint = "Verify base_url reachability, DNS resolution, and network proxy configuration"
		}
		recordUpstreamMetric(metrics, attr.Layer)
		return attr
	}

	// 3. HTTP response classification across the 4 canonical layers.
	hasGatewayMarker := oneAPIReqID != "" || gatewayVerHdr != "" || isGatewayErrorType(envErr.Type, envErr.Code)

	switch {
	// Local proxy: explicit local proxy header or req_... local proxy pattern without gateway/upstream markers.
	case localProxyReqID != "" && !hasGatewayMarker && !hasUpstreamHdr:
		attr.Layer = LayerLocalProxy
		attr.RequestID = localProxyReqID
		attr.Summary = formatHTTPFaultSummary("local proxy error", in.StatusCode, envErr.Message, bodyText, red)
		attr.RemediationHint = "Inspect local proxy logs using request_id " + localProxyReqID

	// Egress proxy: HTTP 407 or 429/403 with proxy/egress/ACL/daily-quota signals (without gateway headers).
	case in.StatusCode == http.StatusProxyAuthRequired ||
		(!hasGatewayMarker && !hasUpstreamHdr && isEgressProxyHTTPResponse(in.StatusCode, hasProxyHdr, bodyLower)):
		attr.Layer = LayerEgressProxy
		attr.RequestID = firstNonEmpty(genericReqID, envErr.RequestID)
		if in.StatusCode == http.StatusTooManyRequests {
			attr.Summary = formatHTTPFaultSummary("egress proxy daily traffic quota exceeded (HTTP 429)", in.StatusCode, envErr.Message, bodyText, red)
			attr.RemediationHint = "Host daily egress proxy quota exhausted; wait for quota reset or request higher egress quota"
		} else {
			attr.Summary = formatHTTPFaultSummary("egress proxy ACL denied request", in.StatusCode, envErr.Message, bodyText, red)
			attr.RemediationHint = "Target domain blocked by egress proxy ACL; request egress allowlist approval"
		}

	// Upstream provider error passed through gateway (or direct upstream provider error).
	case isUpstreamProviderError(hasGatewayMarker, hasUpstreamHdr, envErr, bodyLower):
		attr.Layer = LayerUpstream
		attr.RequestID = firstNonEmpty(attr.UpstreamReqID, oneAPIReqID, genericReqID)
		attr.Summary = formatHTTPFaultSummary("upstream model provider error", in.StatusCode, envErr.Message, bodyText, red)
		if attr.RequestID != "" {
			attr.RemediationHint = "Trace upstream provider failure using request_id " + attr.RequestID
		}

	// Relay gateway error (auth, quota, routing, or gateway 5xx).
	case hasGatewayMarker:
		attr.Layer = LayerGateway
		attr.RequestID = firstNonEmpty(oneAPIReqID, genericReqID, envErr.RequestID)
		attr.Summary = formatHTTPFaultSummary("relay gateway error", in.StatusCode, envErr.Message, bodyText, red)
		if attr.RequestID != "" {
			attr.RemediationHint = "Search gateway logs using request_id " + attr.RequestID
		}

	// Fallback: direct upstream HTTP 4xx/5xx with standard provider error body vs generic gateway error.
	case envErr.Type != "" || envErr.Message != "":
		attr.Layer = LayerUpstream
		attr.RequestID = firstNonEmpty(attr.UpstreamReqID, genericReqID, envErr.RequestID)
		attr.Summary = formatHTTPFaultSummary("upstream API error", in.StatusCode, envErr.Message, bodyText, red)

	default:
		attr.Layer = LayerGateway
		attr.RequestID = firstNonEmpty(genericReqID, envErr.RequestID)
		attr.Summary = formatHTTPFaultSummary("gateway HTTP error", in.StatusCode, envErr.Message, bodyText, red)
	}

	recordUpstreamMetric(metrics, attr.Layer)
	return attr
}

// ClassifyAndRecord classifies the upstream failure, increments gag_upstream_errors_total{layer},
// and writes a redacted structured FUN-144 audit event when auditSink is non-nil.
func ClassifyAndRecord(ctx context.Context, in UpstreamErrorInput, metrics *telemetry.StandardMetrics, auditSink audit.Sink, red *redactor.Redactor) FaultAttribution {
	attr := ClassifyUpstreamError(in, metrics, red)
	if auditSink != nil {
		traceID := ""
		if tc, ok := telemetry.TraceFromContext(ctx); ok {
			traceID = tc.TraceID
		}
		summary := fmt.Sprintf("layer=%s status=%d request_id=%s cert_err=%t summary=%s",
			attr.Layer, attr.StatusCode, attr.RequestID, attr.IsCertError, attr.Summary)
		if red != nil {
			summary, _ = red.RedactString(summary)
		}
		_ = auditSink.Record(ctx, audit.Event{
			EventType:           "auth.upstream_error",
			TraceID:             traceID,
			RedactedArgsSummary: summary,
			ExitCode:            ExitCodeAuthFailed,
		}, false)
	}
	return attr
}

func recordUpstreamMetric(metrics *telemetry.StandardMetrics, layer FaultLayer) {
	if metrics != nil && metrics.UpstreamErrorsTotal != nil && layer != "" {
		metrics.UpstreamErrorsTotal.Inc(layer)
	}
}

type parsedErrorEnvelope struct {
	Type      string
	Code      string
	Message   string
	Source    string
	Provider  string
	RequestID string
}

func parseErrorEnvelope(body []byte) parsedErrorEnvelope {
	if len(body) == 0 {
		return parsedErrorEnvelope{}
	}
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return parsedErrorEnvelope{}
	}
	var out parsedErrorEnvelope
	if s, ok := root["request_id"].(string); ok {
		out.RequestID = strings.TrimSpace(s)
	}
	if s, ok := root["message"].(string); ok {
		out.Message = strings.TrimSpace(s)
	}
	if s, ok := root["error"].(string); ok {
		out.Code = strings.TrimSpace(s)
	}
	if s, ok := root["error_description"].(string); ok && out.Message == "" {
		out.Message = strings.TrimSpace(s)
	}
	if errObj, ok := root["error"].(map[string]any); ok {
		if s, ok := errObj["type"].(string); ok {
			out.Type = strings.TrimSpace(s)
		}
		if s, ok := errObj["code"].(string); ok {
			out.Code = strings.TrimSpace(s)
		}
		if s, ok := errObj["message"].(string); ok {
			out.Message = strings.TrimSpace(s)
		}
		if s, ok := errObj["source"].(string); ok {
			out.Source = strings.TrimSpace(s)
		}
		if s, ok := errObj["provider"].(string); ok {
			out.Provider = strings.TrimSpace(s)
		}
		if s, ok := errObj["request_id"].(string); ok && out.RequestID == "" {
			out.RequestID = strings.TrimSpace(s)
		}
	}
	return out
}

func isX509CertError(err error) bool {
	if err == nil {
		return false
	}
	var unknownAuth x509.UnknownAuthorityError
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	if errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) || errors.As(err, &hostErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "x509:") ||
		strings.Contains(msg, "unknown authority") ||
		strings.Contains(msg, "certificate signed by unknown authority") ||
		strings.Contains(msg, "failed to verify certificate")
}

func isLoopbackProxyError(err error, proxyURL, targetURL string) bool {
	if proxyURL != "" {
		if u, parseErr := url.Parse(proxyURL); parseErr == nil && isLoopbackHostname(u.Hostname()) {
			return true
		}
	}
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "proxyconnect") && (strings.Contains(msg, "127.0.0.1") || strings.Contains(msg, "[::1]") || strings.Contains(msg, "localhost")) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Addr != nil {
		addrStr := opErr.Addr.String()
		host, _, splitErr := net.SplitHostPort(addrStr)
		if splitErr == nil && isLoopbackHostname(host) {
			// If target itself is non-loopback (or unspecified), dialing loopback indicates a local proxy.
			if targetURL == "" {
				return true
			}
			if tu, parseErr := url.Parse(targetURL); parseErr == nil && !isLoopbackHostname(tu.Hostname()) {
				return true
			}
		}
	}
	if strings.Contains(msg, "127.0.0.1") || strings.Contains(msg, "[::1]") {
		if targetURL == "" {
			return true
		}
		if tu, parseErr := url.Parse(targetURL); parseErr == nil && !isLoopbackHostname(tu.Hostname()) {
			return true
		}
	}
	return false
}

func isRemoteProxyError(err error, proxyURL string) bool {
	if proxyURL != "" {
		if u, parseErr := url.Parse(proxyURL); parseErr == nil && !isLoopbackHostname(u.Hostname()) {
			return true
		}
	}
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "proxyconnect")
}

func isEgressProxyHTTPResponse(status int, hasProxyHdr bool, bodyLower string) bool {
	if status != http.StatusTooManyRequests && status != http.StatusForbidden {
		return false
	}
	if hasProxyHdr {
		return true
	}
	for _, kw := range []string{"egress", "acl", "proxy", "daily quota", "traffic quota", "domain blocked", "access denied by proxy", "not in allowlist"} {
		if strings.Contains(bodyLower, kw) {
			return true
		}
	}
	return false
}

func isGatewayErrorType(errType, errCode string) bool {
	t := strings.ToLower(errType)
	c := strings.ToLower(errCode)
	for _, s := range []string{t, c} {
		switch s {
		case "gateway_error", "relay_error", "new_api_error", "one_api_error",
			"insufficient_user_quota", "invalid_api_key", "channel_not_found":
			return true
		}
	}
	return false
}

func isUpstreamProviderError(hasGatewayMarker, hasUpstreamHdr bool, env parsedErrorEnvelope, bodyLower string) bool {
	if hasUpstreamHdr {
		return true
	}
	if strings.EqualFold(env.Source, "upstream") || env.Provider != "" {
		return true
	}
	t := strings.ToLower(env.Type)
	switch t {
	case "overloaded_error", "upstream_error", "provider_error", "rate_limit_error", "anthropic_error", "openai_error":
		return true
	}
	if hasGatewayMarker && (strings.Contains(bodyLower, "upstream") || strings.Contains(bodyLower, "overloaded_error")) && !isGatewayErrorType(env.Type, env.Code) {
		return true
	}
	return false
}

func formatHTTPFaultSummary(prefix string, status int, envMsg, bodyText string, red *redactor.Redactor) string {
	detail := strings.TrimSpace(envMsg)
	if detail == "" && bodyText != "" {
		detail = bodyText
	}
	if len(detail) > 200 {
		detail = detail[:200] + "..."
	}
	detail = redactErrText(red, detail)
	if detail != "" {
		return fmt.Sprintf("%s (HTTP %d): %s", prefix, status, detail)
	}
	return fmt.Sprintf("%s (HTTP %d)", prefix, status)
}

func redactErrText(red *redactor.Redactor, s string) string {
	if s == "" || red == nil {
		return s
	}
	out, _ := red.RedactString(s)
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
