package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/telemetry"
)

const (
	defaultPollInterval   = 5 * time.Second
	defaultDeviceExpires  = 600 * time.Second
	slowDownBackoffStep   = 5 * time.Second
	defaultRefreshBuffer  = 30 * time.Second
	maxAuthResponseBytes  = 1 * 1024 * 1024
)

// Endpoints configures AI Gateway authentication and user management API paths.
// Defaults align with FUN-104; RFC8628Endpoints() provides /api/device/code compatibility.
type Endpoints struct {
	DeviceStart     string
	DeviceToken     string
	DefaultToken    string
	Refresh         string
	Logout          string
	UserSelf        string
	AvailableModels string
}

// DefaultEndpoints returns the canonical FUN-104 AI Gateway endpoint paths.
func DefaultEndpoints() Endpoints {
	return Endpoints{
		DeviceStart:     "/api/user/login/device/start",
		DeviceToken:     "/api/user/login/device/token",
		DefaultToken:    "/api/token/default",
		Refresh:         "/api/user/auth/refresh",
		Logout:          "/api/user/auth/logout",
		UserSelf:        "/api/user/self",
		AvailableModels: "/api/user/self/available-models",
	}
}

// RFC8628Endpoints returns alternate device endpoints using /api/device/code and /api/device/token.
func RFC8628Endpoints() Endpoints {
	ep := DefaultEndpoints()
	ep.DeviceStart = "/api/device/code"
	ep.DeviceToken = "/api/device/token"
	return ep
}

func (e Endpoints) withDefaults() Endpoints {
	d := DefaultEndpoints()
	if e.DeviceStart == "" {
		e.DeviceStart = d.DeviceStart
	}
	if e.DeviceToken == "" {
		e.DeviceToken = d.DeviceToken
	}
	if e.DefaultToken == "" {
		e.DefaultToken = d.DefaultToken
	}
	if e.Refresh == "" {
		e.Refresh = d.Refresh
	}
	if e.Logout == "" {
		e.Logout = d.Logout
	}
	if e.UserSelf == "" {
		e.UserSelf = d.UserSelf
	}
	if e.AvailableModels == "" {
		e.AvailableModels = d.AvailableModels
	}
	return e
}

// ClientInfo is sent during Phase 1 device login start.
type ClientInfo struct {
	App        string `json:"app"`
	Version    string `json:"version"`
	AppVersion string `json:"app_version,omitempty"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
}

func defaultClientInfo() ClientInfo {
	return ClientInfo{
		App:        "gag",
		Version:    "dev",
		AppVersion: "dev",
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
	}
}

// DevicePrompt contains the validated verification URI and user code safe to display to the user.
// It intentionally excludes device_code so callers cannot accidentally log or persist it.
type DevicePrompt struct {
	UserCode                string
	VerificationURIComplete string
	ExpiresIn               time.Duration
	Interval                time.Duration
}

// DeviceLoginClient orchestrates 4-phase device login, token refresh, whoami, logout,
// SSRF/CA enforcement, W3C traceparent propagation, unified FUN-143 redaction, and FUN-144 audit/metrics.
type DeviceLoginClient struct {
	Store         CredentialStore
	BaseURLPolicy BaseURLPolicyOptions
	Endpoints     Endpoints
	ClientInfo    ClientInfo
	HTTPClient    *http.Client // optional override; when nil built with NewGuardedHTTPClient
	Redactor      *redactor.Redactor
	Metrics       *telemetry.StandardMetrics
	AuditSink     audit.Sink
	Tracer        telemetry.Tracer
	DebugLog      io.Writer
	RefreshBuffer time.Duration
	Clock         func() time.Time
	Sleep         func(ctx context.Context, d time.Duration) error

	refreshMu      sync.Mutex
	refreshFlights map[string]*refreshFlight
}

type refreshFlight struct {
	done chan struct{}
	cred *OriginCredential
	err  error
}

// NewDeviceLoginClient initializes a DeviceLoginClient with safe defaults.
func NewDeviceLoginClient(store CredentialStore) *DeviceLoginClient {
	return &DeviceLoginClient{
		Store:          store,
		Endpoints:      DefaultEndpoints(),
		ClientInfo:     defaultClientInfo(),
		Redactor:       redactor.New(),
		RefreshBuffer:  defaultRefreshBuffer,
		refreshFlights: make(map[string]*refreshFlight),
	}
}

func (c *DeviceLoginClient) redactor() *redactor.Redactor {
	if c.Redactor == nil {
		c.Redactor = redactor.New()
	}
	return c.Redactor
}

func (c *DeviceLoginClient) now() time.Time {
	if c.Clock != nil {
		return c.Clock().UTC()
	}
	return time.Now().UTC()
}

func (c *DeviceLoginClient) sleep(ctx context.Context, d time.Duration) error {
	if c.Sleep != nil {
		return c.Sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *DeviceLoginClient) debugf(format string, args ...any) {
	if c.DebugLog == nil {
		return
	}
	line := fmt.Sprintf(format, args...)
	sanitized, _ := c.redactor().RedactString(line)
	if !strings.HasSuffix(sanitized, "\n") {
		sanitized += "\n"
	}
	_, _ = io.WriteString(c.DebugLog, sanitized)
}

func (c *DeviceLoginClient) recordAudit(ctx context.Context, eventType, summary string, exitCode int, highRisk bool) {
	if c.AuditSink == nil {
		return
	}
	traceID := ""
	if tc, ok := telemetry.TraceFromContext(ctx); ok {
		traceID = tc.TraceID
	}
	redSummary, _ := c.redactor().RedactString(summary)
	_ = c.AuditSink.Record(ctx, audit.Event{
		EventType:           eventType,
		TraceID:             traceID,
		RedactedArgsSummary: redSummary,
		ExitCode:            exitCode,
	}, highRisk)
}

func (c *DeviceLoginClient) startTrace(ctx context.Context, name string) (context.Context, telemetry.Span) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.Tracer != nil {
		return c.Tracer.Start(ctx, name)
	}
	if _, ok := telemetry.TraceFromContext(ctx); ok {
		return telemetry.NoopTracer().Start(ctx, name)
	}
	// Generate a fresh valid W3C TraceContext so every outbound auth request carries traceparent.
	tc := telemetry.TraceContext{
		TraceID: randomNonZeroHex(16),
		SpanID:  randomNonZeroHex(8),
		Flags:   0x01,
	}
	ctx = telemetry.ContextWithTrace(ctx, tc)
	return telemetry.NoopTracer().Start(ctx, name)
}

func randomNonZeroHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	allZero := true
	for _, v := range b {
		if v != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		b[len(b)-1] = 1
	}
	return hex.EncodeToString(b)
}

func (c *DeviceLoginClient) prepareClient(baseURL string) (string, *http.Client, error) {
	origin, pol, err := ValidateBaseURL(baseURL, c.BaseURLPolicy)
	if err != nil {
		return "", nil, err
	}
	if c.HTTPClient != nil {
		return origin, c.HTTPClient, nil
	}
	tlsCfg, err := NewTLSConfig(
		c.BaseURLPolicy.CABundlePath,
		c.BaseURLPolicy.TLSCertFile,
		c.BaseURLPolicy.TLSKeyFile,
		c.BaseURLPolicy.EnvLookup,
	)
	if err != nil {
		return "", nil, &AuthError{
			ExitCode: ExitCodeUsage,
			Code:     "invalid_tls_config",
			Message:  err.Error(),
			Err:      err,
		}
	}
	return origin, NewGuardedHTTPClient(pol, tlsCfg, c.BaseURLPolicy.Timeout), nil
}

// ValidateVerificationURI enforces FUN-104 §2.1(1) strict security checks on
// verification_uri_complete before it is ever printed to the user:
//  1. Scheme must be https (or http only when allowInsecureLocalhost=true and loopback).
//  2. No userinfo credentials, no control characters, no URL fragment.
//  3. Canonical origin must match baseURL character-for-character (anti-phishing).
//  4. Path must equal "/device" exactly.
//  5. Query must contain ONLY the single parameter "user_code" with a safe non-empty value.
func ValidateVerificationURI(baseURL, verificationURIComplete, expectedUserCode string, allowInsecureLocalhost bool) error {
	raw := strings.TrimSpace(verificationURIComplete)
	if raw == "" {
		return fmt.Errorf("%w: empty verification_uri_complete", ErrInvalidVerificationURI)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return fmt.Errorf("%w: contains control character", ErrInvalidVerificationURI)
		}
	}
	if err := redactor.ValidateSafeWebURL(raw); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidVerificationURI, err)
	}

	baseOrigin, err := CanonicalOrigin(baseURL)
	if err != nil {
		return fmt.Errorf("%w: invalid base_url: %v", ErrInvalidVerificationURI, err)
	}
	baseParsed, _ := url.Parse(baseOrigin)

	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: malformed URL: %v", ErrInvalidVerificationURI, err)
	}
	if u.User != nil {
		return fmt.Errorf("%w: userinfo credentials forbidden", ErrInvalidVerificationURI)
	}
	if u.Fragment != "" || u.RawFragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("%w: URL fragment forbidden", ErrInvalidVerificationURI)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" {
		if !(allowInsecureLocalhost && scheme == "http" && baseParsed.Scheme == "http" && isLoopbackHostname(u.Hostname())) {
			return fmt.Errorf("%w: scheme must be https, got %q", ErrInvalidVerificationURI, scheme)
		}
	}

	uriOrigin, err := CanonicalOrigin(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidVerificationURI, err)
	}
	if uriOrigin != baseOrigin {
		return fmt.Errorf("%w: origin mismatch (got %q, expected %q)", ErrInvalidVerificationURI, uriOrigin, baseOrigin)
	}

	if u.Path != "/device" || u.EscapedPath() != "/device" {
		return fmt.Errorf("%w: path must be exactly /device, got %q", ErrInvalidVerificationURI, u.Path)
	}

	if strings.Contains(u.RawQuery, ";") {
		return fmt.Errorf("%w: semicolon not permitted in query string", ErrInvalidVerificationURI)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return fmt.Errorf("%w: malformed query: %v", ErrInvalidVerificationURI, err)
	}
	if len(q) != 1 {
		return fmt.Errorf("%w: query must contain only user_code parameter (got %d params)", ErrInvalidVerificationURI, len(q))
	}
	codes, ok := q["user_code"]
	if !ok || len(codes) != 1 || strings.TrimSpace(codes[0]) == "" {
		return fmt.Errorf("%w: missing or duplicate user_code query parameter", ErrInvalidVerificationURI)
	}
	uc := codes[0]
	if strings.ContainsAny(uc, "<>\"' \t\r\n") {
		return fmt.Errorf("%w: unsafe characters in user_code", ErrInvalidVerificationURI)
	}
	if expectedUserCode != "" && uc != expectedUserCode {
		return fmt.Errorf("%w: user_code query mismatch", ErrInvalidVerificationURI)
	}
	return nil
}

type deviceStartRequest struct {
	ClientInfo ClientInfo `json:"client_info"`
}

type gatewayEnvelope struct {
	Success *bool           `json:"success,omitempty"`
	Code    flexString      `json:"code,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
	Message string          `json:"message,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type deviceStartResponse struct {
	DeviceCode              string  `json:"device_code"`
	UserCode                string  `json:"user_code"`
	VerificationURI         string  `json:"verification_uri,omitempty"`
	VerificationURIComplete string  `json:"verification_uri_complete"`
	ExpiresIn               flexInt `json:"expires_in"`
	Interval                flexInt `json:"interval"`
}

type deviceTokenResponse struct {
	Success          *bool     `json:"success,omitempty"`
	Status           string    `json:"status,omitempty"`
	AccessToken      string    `json:"access_token"`
	AccessExpiresAt  string    `json:"access_expires_at,omitempty"`
	ExpiresIn        int       `json:"expires_in,omitempty"`
	User             *UserInfo `json:"user,omitempty"`
	Error            string    `json:"error,omitempty"`
	ErrorCode        string    `json:"code,omitempty"`
	ErrorDescription string    `json:"error_description,omitempty"`
	Message          string    `json:"message,omitempty"`
}

type rawDeviceTokenPayload struct {
	Status           string          `json:"status,omitempty"`
	AccessToken      string          `json:"access_token"`
	AccessExpiresAt  flexString      `json:"access_expires_at,omitempty"`
	ExpiresIn        flexInt         `json:"expires_in,omitempty"`
	User             *UserInfo       `json:"user,omitempty"`
	Error            json.RawMessage `json:"error,omitempty"`
	ErrorCode        flexString      `json:"code,omitempty"`
	ErrorDescription string          `json:"error_description,omitempty"`
	Message          string          `json:"message,omitempty"`
}

func isJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func extractEnvelopeError(raw json.RawMessage) (code, msg string) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", ""
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return strings.TrimSpace(s), ""
	}
	var obj struct {
		Code    flexString `json:"code"`
		Type    string     `json:"type"`
		Message string     `json:"message"`
	}
	if err := json.Unmarshal(trimmed, &obj); err == nil {
		return firstNonEmpty(string(obj.Code), obj.Type), strings.TrimSpace(obj.Message)
	}
	return "", ""
}

// decodeDeviceStartResponse supports both flat JSON responses and standard
// {"success":true|false,"message":"...","data":{...}} gateway envelopes.
func decodeDeviceStartResponse(body []byte) (deviceStartResponse, error) {
	var env gatewayEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return deviceStartResponse{}, err
	}
	if env.Success != nil && !*env.Success {
		envErrCode, envErrMsg := extractEnvelopeError(env.Error)
		code := firstNonEmpty(string(env.Code), envErrCode, "device_start_failed")
		msg := firstNonEmpty(env.Message, envErrMsg, envErrCode, string(env.Code), "gateway rejected device login start")
		return deviceStartResponse{}, &AuthError{
			ExitCode: ExitCodeAuthFailed,
			Code:     code,
			Message:  msg,
		}
	}
	var sr deviceStartResponse
	target := body
	if isJSONObject(env.Data) {
		target = env.Data
	}
	if err := json.Unmarshal(target, &sr); err != nil {
		return deviceStartResponse{}, err
	}
	return sr, nil
}

// decodeDeviceTokenResponse supports both flat JSON and standard
// {"success":true|false,"code":"...","message":"...","data":{...}} envelopes
// for both device token polling and session refresh responses.
func decodeDeviceTokenResponse(body []byte) (deviceTokenResponse, error) {
	var env gatewayEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return deviceTokenResponse{}, err
	}
	var raw rawDeviceTokenPayload
	target := body
	if isJSONObject(env.Data) {
		target = env.Data
	}
	if err := json.Unmarshal(target, &raw); err != nil {
		return deviceTokenResponse{}, err
	}
	dataErrCode, dataErrMsg := extractEnvelopeError(raw.Error)
	envErrCode, envErrMsg := extractEnvelopeError(env.Error)

	return deviceTokenResponse{
		Success:          env.Success,
		Status:           strings.TrimSpace(raw.Status),
		AccessToken:      raw.AccessToken,
		AccessExpiresAt:  string(raw.AccessExpiresAt),
		ExpiresIn:        int(raw.ExpiresIn),
		User:             raw.User,
		Error:            firstNonEmpty(dataErrCode, envErrCode),
		ErrorCode:        firstNonEmpty(string(raw.ErrorCode), string(env.Code)),
		ErrorDescription: raw.ErrorDescription,
		Message:          firstNonEmpty(raw.Message, dataErrMsg, env.Message, envErrMsg),
	}, nil
}

func (r deviceTokenResponse) effectiveErrorCode() string {
	for _, candidate := range []string{r.Error, r.ErrorCode, r.Status} {
		c := strings.ToLower(strings.TrimSpace(candidate))
		switch c {
		case "authorization_pending", "slow_down", "access_denied", "expired_token":
			return c
		}
	}
	return strings.ToLower(strings.TrimSpace(firstNonEmpty(r.Error, r.ErrorCode, r.Status)))
}

func (c *DeviceLoginClient) handleTerminalPollError(ctx context.Context, origin, errCode, msg string) error {
	switch errCode {
	case "access_denied":
		c.recordAudit(ctx, "auth.login.denied", fmt.Sprintf("origin=%s code=access_denied", origin), ExitCodeAuthFailed, false)
		return &AuthError{
			ExitCode: ExitCodeAuthFailed,
			Code:     "access_denied",
			Message:  firstNonEmpty(msg, "device authorization denied by user"),
			Err:      ErrAccessDenied,
		}
	case "expired_token":
		c.recordAudit(ctx, "auth.login.expired", fmt.Sprintf("origin=%s code=expired_token", origin), ExitCodeAuthFailed, false)
		return &AuthError{
			ExitCode: ExitCodeAuthFailed,
			Code:     "expired_token",
			Message:  firstNonEmpty(msg, "device code expired or already consumed; please re-run login"),
			Err:      ErrExpiredToken,
		}
	default:
		return nil
	}
}

// LoginDevice executes the complete 4-phase AI Gateway device pairing login:
//  1. Start device session & strictly validate verification_uri_complete (zero device_code persistence).
//  2. Poll device token handling authorization_pending, slow_down (+5s backoff), access_denied, expired_token, and local timeout.
//  3. Idempotently exchange session access_token for personal default relay API key (POST /api/token/default).
//  4. Atomically persist credentials into multi-origin isolated 0600 auth store.
func (c *DeviceLoginClient) LoginDevice(ctx context.Context, baseURL string, onPrompt func(DevicePrompt)) (*OriginCredential, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	origin, httpClient, err := c.prepareClient(baseURL)
	if err != nil {
		return nil, err
	}
	ep := c.Endpoints.withDefaults()
	ci := c.ClientInfo
	if ci.App == "" {
		ci = defaultClientInfo()
	}

	ctx, span := c.startTrace(ctx, "auth.device_login")
	defer span.End()

	// Phase 1: Start device session.
	startURL := origin + ep.DeviceStart
	c.debugf("device login start: POST %s", startURL)
	startPayload, err := json.Marshal(deviceStartRequest{ClientInfo: ci})
	if err != nil {
		return nil, err
	}
	startRespBody, startResp, err := c.doRequest(ctx, span, httpClient, http.MethodPost, startURL, startPayload, nil)
	if err != nil {
		attr := ClassifyAndRecord(ctx, UpstreamErrorInput{Err: err, TargetURL: startURL}, c.Metrics, c.AuditSink, c.redactor())
		return nil, &AuthError{
			ExitCode:    ExitCodeAuthFailed,
			Code:        "device_start_failed",
			Message:     attr.Summary,
			Attribution: &attr,
			Err:         err,
		}
	}
	if startResp.StatusCode < 200 || startResp.StatusCode >= 300 {
		attr := ClassifyAndRecord(ctx, UpstreamErrorInput{
			StatusCode: startResp.StatusCode,
			Headers:    startResp.Header,
			Body:       startRespBody,
			TargetURL:  startURL,
		}, c.Metrics, c.AuditSink, c.redactor())
		return nil, &AuthError{
			ExitCode:    ExitCodeAuthFailed,
			Code:        "device_start_failed",
			Message:     attr.Summary,
			Attribution: &attr,
		}
	}

	sr, err := decodeDeviceStartResponse(startRespBody)
	if err != nil {
		var ae *AuthError
		if errors.As(err, &ae) {
			return nil, ae
		}
		return nil, &AuthError{
			ExitCode: ExitCodeAuthFailed,
			Code:     "invalid_device_start_response",
			Message:  fmt.Sprintf("invalid device start JSON: %v", err),
			Err:      err,
		}
	}

	// Copy device_code into mutable byte slice and wipe it on return; register on redactor.
	deviceCodeBuf := []byte(sr.DeviceCode)
	sr.DeviceCode = ""
	defer clear(deviceCodeBuf)
	if len(deviceCodeBuf) == 0 {
		return nil, &AuthError{
			ExitCode: ExitCodeAuthFailed,
			Code:     "missing_device_code",
			Message:  "gateway returned empty device_code",
		}
	}
	c.redactor().RegisterLiteral("device_code", string(deviceCodeBuf))

	if err := ValidateVerificationURI(origin, sr.VerificationURIComplete, sr.UserCode, c.BaseURLPolicy.AllowInsecureLocalhost); err != nil {
		c.recordAudit(ctx, "auth.login.invalid_uri", fmt.Sprintf("origin=%s reason=%v", origin, err), ExitCodeAuthFailed, true)
		return nil, &AuthError{
			ExitCode: ExitCodeAuthFailed,
			Code:     "invalid_verification_uri",
			Message:  err.Error(),
			Err:      err,
		}
	}

	interval := defaultPollInterval
	if sr.Interval > 0 {
		interval = time.Duration(sr.Interval) * time.Second
	}
	expiresIn := defaultDeviceExpires
	if sr.ExpiresIn > 0 {
		expiresIn = time.Duration(sr.ExpiresIn) * time.Second
	}
	deadline := c.now().Add(expiresIn)

	c.recordAudit(ctx, "auth.login.start", fmt.Sprintf("origin=%s user_code=%s", origin, sr.UserCode), 0, false)
	c.debugf("device login validated URI=%s interval=%s expires_in=%s", sr.VerificationURIComplete, interval, expiresIn)

	if onPrompt != nil {
		onPrompt(DevicePrompt{
			UserCode:                sr.UserCode,
			VerificationURIComplete: sr.VerificationURIComplete,
			ExpiresIn:               expiresIn,
			Interval:                interval,
		})
	}

	// Phase 2: Controlled polling for access_token + HttpOnly refresh cookie.
	tokenURL := origin + ep.DeviceToken
	var (
		tokResp       deviceTokenResponse
		refreshCookie string
	)
	for {
		if !c.now().Before(deadline) {
			c.recordAudit(ctx, "auth.login.expired", fmt.Sprintf("origin=%s reason=local_timeout", origin), ExitCodeAuthFailed, false)
			return nil, &AuthError{
				ExitCode: ExitCodeAuthFailed,
				Code:     "expired_token",
				Message:  "device authorization timed out; please re-run login",
				Err:      ErrExpiredToken,
			}
		}

		pollBody, err := json.Marshal(map[string]string{"device_code": string(deviceCodeBuf)})
		if err != nil {
			return nil, err
		}
		respBody, resp, err := c.doRequest(ctx, span, httpClient, http.MethodPost, tokenURL, pollBody, nil)
		clear(pollBody)
		if err != nil {
			attr := ClassifyAndRecord(ctx, UpstreamErrorInput{Err: err, TargetURL: tokenURL}, c.Metrics, c.AuditSink, c.redactor())
			return nil, &AuthError{
				ExitCode:    ExitCodeAuthFailed,
				Code:        "device_poll_failed",
				Message:     attr.Summary,
				Attribution: &attr,
				Err:         err,
			}
		}

		pr, decErr := decodeDeviceTokenResponse(respBody)
		errCode := pr.effectiveErrorCode()

		switch resp.StatusCode {
		case http.StatusOK:
			if decErr != nil {
				return nil, &AuthError{
					ExitCode: ExitCodeAuthFailed,
					Code:     "invalid_device_token_response",
					Message:  fmt.Sprintf("invalid device token JSON: %v", decErr),
					Err:      decErr,
				}
			}
			if pr.Success != nil && !*pr.Success {
				if termErr := c.handleTerminalPollError(ctx, origin, errCode, pr.Message); termErr != nil {
					return nil, termErr
				}
				if errCode == "slow_down" {
					interval += slowDownBackoffStep
					c.debugf("device poll slow_down (200): interval=%s", interval)
					break
				}
				if errCode == "authorization_pending" {
					c.debugf("device poll authorization_pending (200): interval=%s", interval)
					break
				}
				return nil, &AuthError{
					ExitCode: ExitCodeAuthFailed,
					Code:     firstNonEmpty(errCode, "device_poll_failed"),
					Message:  firstNonEmpty(pr.Message, pr.ErrorDescription, "gateway rejected device token request"),
				}
			}
			if strings.TrimSpace(pr.AccessToken) == "" {
				if errCode == "slow_down" {
					interval += slowDownBackoffStep
					c.debugf("device poll slow_down (200): interval=%s", interval)
					break
				}
				if errCode == "authorization_pending" {
					c.debugf("device poll authorization_pending (200): interval=%s", interval)
					break
				}
			}
			tokResp = pr
			refreshCookie = extractRefreshCookie(resp.Header)
			if tokResp.AccessToken != "" {
				c.redactor().RegisterLiteral("access_token", tokResp.AccessToken)
			}
			if refreshCookie != "" {
				c.redactor().RegisterLiteral("refresh_cookie", refreshCookie)
			}
			c.debugf("device login token acquired for origin=%s cookie_present=%t", origin, refreshCookie != "")
			goto acquired

		case http.StatusAccepted:
			if errCode == "slow_down" {
				interval += slowDownBackoffStep
				c.debugf("device poll slow_down (202): interval=%s", interval)
			} else {
				c.debugf("device poll authorization_pending (202): interval=%s", interval)
			}

		case http.StatusBadRequest:
			switch errCode {
			case "authorization_pending":
				c.debugf("device poll authorization_pending (400): interval=%s", interval)
			case "slow_down":
				interval += slowDownBackoffStep
				c.debugf("device poll slow_down (400): interval=%s", interval)
			case "access_denied", "expired_token":
				return nil, c.handleTerminalPollError(ctx, origin, errCode, pr.Message)
			default:
				attr := ClassifyAndRecord(ctx, UpstreamErrorInput{
					StatusCode: resp.StatusCode,
					Headers:    resp.Header,
					Body:       respBody,
					TargetURL:  tokenURL,
				}, c.Metrics, c.AuditSink, c.redactor())
				return nil, &AuthError{
					ExitCode:    ExitCodeAuthFailed,
					Code:        firstNonEmpty(errCode, "device_poll_failed"),
					Message:     attr.Summary,
					Attribution: &attr,
				}
			}

		case http.StatusTooManyRequests:
			if errCode == "slow_down" {
				interval += slowDownBackoffStep
				c.debugf("device poll slow_down (429): interval=%s", interval)
			} else {
				attr := ClassifyAndRecord(ctx, UpstreamErrorInput{
					StatusCode: resp.StatusCode,
					Headers:    resp.Header,
					Body:       respBody,
					TargetURL:  tokenURL,
				}, c.Metrics, c.AuditSink, c.redactor())
				return nil, &AuthError{
					ExitCode:    ExitCodeAuthFailed,
					Code:        "rate_limited",
					Message:     attr.Summary,
					Attribution: &attr,
				}
			}

		default:
			if termErr := c.handleTerminalPollError(ctx, origin, errCode, pr.Message); termErr != nil {
				return nil, termErr
			}
			attr := ClassifyAndRecord(ctx, UpstreamErrorInput{
				StatusCode: resp.StatusCode,
				Headers:    resp.Header,
				Body:       respBody,
				TargetURL:  tokenURL,
			}, c.Metrics, c.AuditSink, c.redactor())
			return nil, &AuthError{
				ExitCode:    ExitCodeAuthFailed,
				Code:        "device_poll_failed",
				Message:     attr.Summary,
				Attribution: &attr,
			}
		}

		// Stop immediately if sleeping interval would push past deadline.
		if !c.now().Add(interval).Before(deadline) {
			c.recordAudit(ctx, "auth.login.expired", fmt.Sprintf("origin=%s reason=deadline_exceeded", origin), ExitCodeAuthFailed, false)
			return nil, &AuthError{
				ExitCode: ExitCodeAuthFailed,
				Code:     "expired_token",
				Message:  "device authorization timed out; please re-run login",
				Err:      ErrExpiredToken,
			}
		}
		if err := c.sleep(ctx, interval); err != nil {
			return nil, err
		}
	}

acquired:
	if strings.TrimSpace(tokResp.AccessToken) == "" {
		return nil, &AuthError{
			ExitCode: ExitCodeAuthFailed,
			Code:     "missing_access_token",
			Message:  "gateway returned empty access_token",
		}
	}
	expiresAt := parseAccessExpiresAt(tokResp.AccessExpiresAt, tokResp.ExpiresIn, c.now())

	// Phase 3: Idempotent exchange for personal default relay API key (POST /api/token/default).
	defaultTokURL := origin + ep.DefaultToken
	c.debugf("device login exchanging default relay token: POST %s", defaultTokURL)
	defHeaders := http.Header{
		"Authorization": []string{"Bearer " + tokResp.AccessToken},
	}
	defBody, defResp, err := c.doRequest(ctx, span, httpClient, http.MethodPost, defaultTokURL, []byte("{}"), defHeaders)
	if err != nil {
		attr := ClassifyAndRecord(ctx, UpstreamErrorInput{Err: err, TargetURL: defaultTokURL}, c.Metrics, c.AuditSink, c.redactor())
		return nil, &AuthError{
			ExitCode:    ExitCodeAuthFailed,
			Code:        "default_token_failed",
			Message:     attr.Summary,
			Attribution: &attr,
			Err:         err,
		}
	}
	if defResp.StatusCode < 200 || defResp.StatusCode >= 300 {
		attr := ClassifyAndRecord(ctx, UpstreamErrorInput{
			StatusCode: defResp.StatusCode,
			Headers:    defResp.Header,
			Body:       defBody,
			TargetURL:  defaultTokURL,
		}, c.Metrics, c.AuditSink, c.redactor())
		return nil, &AuthError{
			ExitCode:    ExitCodeAuthFailed,
			Code:        "default_token_failed",
			Message:     attr.Summary,
			Attribution: &attr,
		}
	}
	relayKey := extractRelayAPIKey(defBody)
	if relayKey == "" {
		return nil, &AuthError{
			ExitCode: ExitCodeAuthFailed,
			Code:     "missing_relay_key",
			Message:  "gateway /api/token/default returned empty API key",
		}
	}
	c.redactor().RegisterLiteral("relay_api_key", relayKey)

	// Phase 4: Persist multi-origin isolated 0600 credential (device_code NEVER stored).
	cred := &OriginCredential{
		Origin:          origin,
		User:            tokResp.User,
		AccessToken:     tokResp.AccessToken,
		AccessExpiresAt: expiresAt,
		RefreshCookie:   refreshCookie,
		RelayAPIKey:     relayKey,
		UpdatedAt:       c.now(),
	}
	if c.Store != nil {
		if err := c.Store.Set(origin, cred); err != nil {
			return nil, fmt.Errorf("persist auth credentials: %w", err)
		}
	}
	username := ""
	if cred.User != nil {
		username = cred.User.Username
	}
	c.recordAudit(ctx, "auth.login.success", fmt.Sprintf("origin=%s user=%s", origin, username), 0, true)
	c.debugf("device login complete: origin=%s user=%s key=%s", origin, username, relayKey)
	return cred.Clone(), nil
}

func (c *DeviceLoginClient) doRequest(
	ctx context.Context,
	span telemetry.Span,
	client *http.Client,
	method string,
	rawURL string,
	body []byte,
	extraHeaders http.Header,
) ([]byte, *http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	for k, vals := range extraHeaders {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	// Propagate W3C traceparent on every outbound auth/management request.
	telemetry.InjectHTTP(ctx, req.Header)

	c.debugf("http request: %s %s Authorization: %s Cookie: %s", method, redactor.SanitizeURL(rawURL), req.Header.Get("Authorization"), req.Header.Get("Cookie"))

	resp, err := client.Do(req)
	if err != nil {
		c.debugf("http error: %s %s err=%v", method, redactor.SanitizeURL(rawURL), err)
		return nil, nil, err
	}
	defer resp.Body.Close()

	telemetry.BackfillGatewayRequestIDs(span, resp.Header)

	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAuthResponseBytes))
	if readErr != nil {
		return nil, resp, readErr
	}
	c.registerResponseSecrets(resp.Header, respBody)
	c.debugf("http response: %s %s status=%d Set-Cookie: %s body=%s",
		method, redactor.SanitizeURL(rawURL), resp.StatusCode, resp.Header.Get("Set-Cookie"), string(respBody))
	return respBody, resp, nil
}

// registerResponseSecrets eagerly registers any credential fields in HTTP response headers
// or JSON payloads onto the unified FUN-143 redactor BEFORE any debug trace or error is emitted.
func (c *DeviceLoginClient) registerResponseSecrets(hdr http.Header, body []byte) {
	red := c.redactor()
	if hdr != nil {
		if cookiePair := extractRefreshCookie(hdr); cookiePair != "" {
			red.RegisterLiteral("refresh_cookie", cookiePair)
			for _, seg := range strings.Split(cookiePair, ";") {
				if eq := strings.IndexByte(seg, '='); eq >= 0 {
					val := strings.TrimSpace(seg[eq+1:])
					if val != "" {
						red.RegisterLiteral("refresh_cookie", val)
					}
				}
			}
		}
	}
	if len(body) == 0 {
		return
	}
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return
	}
	registerMap := func(m map[string]any) {
		for _, spec := range []struct {
			field string
			kind  string
		}{
			{"device_code", "device_code"},
			{"access_token", "access_token"},
			{"refresh_token", "refresh_token"},
			{"key", "relay_api_key"},
			{"api_key", "relay_api_key"},
			{"relay_api_key", "relay_api_key"},
			{"token", "access_token"},
		} {
			if s, ok := m[spec.field].(string); ok && strings.TrimSpace(s) != "" {
				red.RegisterLiteral(spec.kind, strings.TrimSpace(s))
			}
		}
	}
	registerMap(root)
	if data, ok := root["data"].(map[string]any); ok {
		registerMap(data)
	}
}

func extractRefreshCookie(h http.Header) string {
	if h == nil {
		return ""
	}
	setCookies := h.Values("Set-Cookie")
	if len(setCookies) == 0 {
		return ""
	}
	var pairs []string
	for _, sc := range setCookies {
		// Extract "name=value" before first ';' attribute separator.
		pair := sc
		if idx := strings.IndexByte(sc, ';'); idx >= 0 {
			pair = sc[:idx]
		}
		pair = strings.TrimSpace(pair)
		if pair != "" && strings.Contains(pair, "=") {
			pairs = append(pairs, pair)
		}
	}
	return strings.Join(pairs, "; ")
}

func parseAccessExpiresAt(raw string, expiresIn int, now time.Time) time.Time {
	s := strings.TrimSpace(raw)
	if s != "" {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t.UTC()
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.UTC()
		}
		// Accept Unix timestamps (seconds, milliseconds, microseconds, nanoseconds)
		// whether serialized by the gateway as JSON numbers or numeric strings.
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil && iv > 0 {
			switch {
			case iv >= 1e18:
				return time.Unix(0, iv).UTC()
			case iv >= 1e15:
				return time.UnixMicro(iv).UTC()
			case iv >= 1e12:
				return time.UnixMilli(iv).UTC()
			default:
				return time.Unix(iv, 0).UTC()
			}
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil && fv > 0 && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			if fv >= 1e12 {
				return time.UnixMilli(int64(fv)).UTC()
			}
			sec, frac := math.Modf(fv)
			return time.Unix(int64(sec), int64(frac*1e9)).UTC()
		}
	}
	if expiresIn > 0 {
		return now.Add(time.Duration(expiresIn) * time.Second).UTC()
	}
	return time.Time{}
}

func extractRelayAPIKey(body []byte) string {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return ""
	}
	for _, k := range []string{"key", "api_key", "relay_api_key", "token"} {
		if s, ok := root[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	if data, ok := root["data"].(map[string]any); ok {
		for _, k := range []string{"key", "api_key", "relay_api_key", "token"} {
			if s, ok := data[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}
