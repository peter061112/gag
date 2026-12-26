package tenant

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// DefaultCSRFHeader is the standard request header carrying the session-bound CSRF token.
const DefaultCSRFHeader = "X-CSRF-Token"

// PrincipalResolver extracts the caller Principal from an incoming HTTP request.
type PrincipalResolver func(r *http.Request) (spi.Principal, error)

// CSRFTokenProvider returns the expected session-bound CSRF token for a Cookie-authenticated request.
type CSRFTokenProvider func(r *http.Request, p spi.Principal) (string, error)

// ResourceResolver extracts the target Resource descriptor from an HTTP request for RBAC checks.
type ResourceResolver func(r *http.Request) Resource

// RoutePolicy declares security requirements for an individual HTTP endpoint.
type RoutePolicy struct {
	Action           Action
	Mutating         bool
	RequiredScope    string
	RequiredScopes   []string
	CookieOnly       bool
	ResourceResolver ResourceResolver
}

// MiddlewareConfig configures the multi-tenant auth, CSRF, PAT scope, cookieOnly,
// and RBAC HTTP middleware.
type MiddlewareConfig struct {
	ResolvePrincipal PrincipalResolver
	ResolveCSRFToken CSRFTokenProvider
	AllowedOrigins   []string
	ExpectedAppScope string
	Evaluator        *Evaluator
	AuditSink        audit.Sink
	Metrics          *telemetry.StandardMetrics
	CSRFHeaderName   string
}

// Middleware enforces fail-closed Principal extraction, AppScope isolation,
// cookieOnly endpoint protection, constant-time Cookie CSRF + Origin/Referer checks,
// hard read-only account blocking, PAT scope subset checks, and RBAC evaluation.
type Middleware struct {
	cfg            MiddlewareConfig
	evaluator      *Evaluator
	allowedOrigins map[string]struct{}
	csrfHeader     string
}

// NewMiddleware constructs a Middleware with normalized origin allowlists.
func NewMiddleware(cfg MiddlewareConfig) *Middleware {
	ev := cfg.Evaluator
	if ev == nil {
		ev = NewEvaluator(EvaluatorConfig{ExpectedAppScope: cfg.ExpectedAppScope})
	}
	csrfHeader := strings.TrimSpace(cfg.CSRFHeaderName)
	if csrfHeader == "" {
		csrfHeader = DefaultCSRFHeader
	}
	origins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, raw := range cfg.AllowedOrigins {
		if norm, ok := NormalizeOrigin(raw); ok {
			origins[norm] = struct{}{}
		}
	}
	return &Middleware{
		cfg:            cfg,
		evaluator:      ev,
		allowedOrigins: origins,
		csrfHeader:     csrfHeader,
	}
}

// Protect wraps next with all security guards declared by policy.
func (m *Middleware) Protect(policy RoutePolicy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		// 1. Fail-closed Principal resolution.
		var (
			p   spi.Principal
			err error
		)
		if m.cfg.ResolvePrincipal != nil {
			p, err = m.cfg.ResolvePrincipal(r)
		} else {
			p, err = RequirePrincipal(ctx)
		}
		if err != nil {
			m.recordBlock(ctx, spi.Principal{}, "unauthorized", r.Method, r.URL.Path)
			WriteUnauthorized(w)
			return
		}
		p = NormalizePrincipal(p)
		if err := ValidatePrincipal(p); err != nil {
			m.recordBlock(ctx, p, "invalid_principal", r.Method, r.URL.Path)
			WriteUnauthorized(w)
			return
		}
		ctx = spi.ContextWithPrincipal(ctx, p)
		r = r.WithContext(ctx)

		// 2. AppScope guard (prevents cross-application token reuse).
		if m.cfg.ExpectedAppScope != "" && p.AppScope != m.cfg.ExpectedAppScope {
			m.recordBlock(ctx, p, "app_scope_mismatch", r.Method, r.URL.Path)
			WriteForbidden(w, "app_scope_mismatch")
			return
		}

		// 3. cookieOnly=true guard (token issue/list/rotate/revoke strictly reject PAT/SharedToken/etc.).
		if policy.CookieOnly {
			if err := VerifyCookieOnly(p); err != nil {
				m.recordBlock(ctx, p, "cookie_only", r.Method, r.URL.Path)
				WriteForbidden(w, "cookie_only")
				return
			}
		}

		// 4. Cookie CSRF + Origin/Referer guard on every non-safe HTTP method.
		if p.AuthType == spi.AuthTypeCookie && !IsSafeHTTPMethod(r.Method) {
			if m.cfg.ResolveCSRFToken == nil {
				m.recordBlock(ctx, p, "csrf_invalid", r.Method, r.URL.Path)
				WriteForbidden(w, "csrf_invalid")
				return
			}
			expected, tokErr := m.cfg.ResolveCSRFToken(r, p)
			if tokErr != nil || !ConstantTimeTokenEqual(r.Header.Get(m.csrfHeader), expected) {
				m.recordBlock(ctx, p, "csrf_invalid", r.Method, r.URL.Path)
				WriteForbidden(w, "csrf_invalid")
				return
			}
			if err := m.verifyRequestOrigin(r); err != nil {
				m.recordBlock(ctx, p, "origin_not_allowed", r.Method, r.URL.Path)
				WriteForbidden(w, "origin_not_allowed")
				return
			}
		}

		// 5. Hard read-only block on EVERY mutating route (global_readonly & shared_token -> 403 ErrReadOnlyAccount).
		isMutating := policy.Mutating || policy.Action.IsMutating() || !IsSafeHTTPMethod(r.Method)
		if isMutating && p.IsReadOnly() {
			m.recordBlock(ctx, p, "read_only_account", r.Method, r.URL.Path)
			WriteForbidden(w, "read_only_account")
			return
		}

		// 6. PAT / SharedToken scope subset verification.
		reqScopes := collectRequiredScopes(policy.RequiredScope, policy.RequiredScopes)
		if len(reqScopes) > 0 && (p.AuthType == spi.AuthTypePAT || p.AuthType == spi.AuthTypeSharedToken) {
			if err := VerifyPATScopes(p, reqScopes...); err != nil {
				m.recordBlock(ctx, p, "insufficient_scope", r.Method, r.URL.Path)
				WriteForbidden(w, "insufficient_scope")
				return
			}
		}

		// 7. RBAC policy evaluation.
		if policy.Action != "" {
			var res Resource
			if policy.ResourceResolver != nil {
				res = policy.ResourceResolver(r)
			}
			dec := m.evaluator.Evaluate(p, policy.Action, res)
			if !dec.Allowed {
				reason := dec.ErrorCode
				if reason == "" {
					reason = "forbidden"
				}
				m.recordBlock(ctx, p, reason, r.Method, r.URL.Path)
				WriteDecisionError(w, dec)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (m *Middleware) verifyRequestOrigin(r *http.Request) error {
	if len(m.allowedOrigins) == 0 {
		return ErrOriginNotAllowed
	}
	origin, err := ExtractRequestOrigin(r)
	if err != nil {
		return err
	}
	if _, ok := m.allowedOrigins[origin]; !ok {
		return fmt.Errorf("%w: %s", ErrOriginNotAllowed, origin)
	}
	return nil
}

func (m *Middleware) recordBlock(ctx context.Context, p spi.Principal, reason, method, path string) {
	if m.cfg.Metrics != nil && m.cfg.Metrics.SecurityBlocksTotal != nil {
		m.cfg.Metrics.SecurityBlocksTotal.Inc("tenant_auth", reason)
	}
	if m.cfg.AuditSink != nil {
		ev := audit.Event{
			EventType:           "tenant.auth.denied",
			ActorID:             p.OwnerID(),
			TenantID:            p.TenantID,
			RedactedArgsSummary: fmt.Sprintf("reason=%s method=%s path=%s", reason, method, path),
		}
		if tc, ok := telemetry.TraceFromContext(ctx); ok {
			ev.TraceID = tc.TraceID
		}
		_ = m.cfg.AuditSink.Record(ctx, ev, false)
	}
}

// IsSafeHTTPMethod reports whether method is an RFC 9110 safe (read-only) method.
func IsSafeHTTPMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return false
	}
}

// ConstantTimeTokenEqual compares got and expected CSRF tokens in constant time,
// rejecting empty tokens to prevent empty-string bypasses.
func ConstantTimeTokenEqual(got, expected string) bool {
	if got == "" || expected == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

// NormalizeOrigin canonicalizes an HTTP(S) origin string to "scheme://host[:port]"
// with lowercase scheme/host and default ports (:80 / :443) stripped.
func NormalizeOrigin(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "null") {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if u.User != nil {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port, true
	}
	return scheme + "://" + host, true
}

// ExtractRequestOrigin extracts the canonical origin from the Origin header,
// falling back to the Referer URL's origin ONLY when Origin is absent.
func ExtractRequestOrigin(r *http.Request) (string, error) {
	if originHeader := strings.TrimSpace(r.Header.Get("Origin")); originHeader != "" {
		norm, ok := NormalizeOrigin(originHeader)
		if !ok {
			return "", fmt.Errorf("%w: malformed Origin header", ErrOriginNotAllowed)
		}
		return norm, nil
	}
	if refHeader := strings.TrimSpace(r.Header.Get("Referer")); refHeader != "" {
		norm, ok := NormalizeOrigin(refHeader)
		if !ok {
			return "", fmt.Errorf("%w: malformed Referer header", ErrOriginNotAllowed)
		}
		return norm, nil
	}
	return "", fmt.Errorf("%w: missing Origin and Referer headers", ErrOriginNotAllowed)
}

// VerifyCookieCSRF validates both constant-time X-CSRF-Token equality and
// Origin/Referer allowlist membership for Cookie-authenticated unsafe requests.
func VerifyCookieCSRF(r *http.Request, expectedToken string, allowedOrigins []string) error {
	if IsSafeHTTPMethod(r.Method) {
		return nil
	}
	if !ConstantTimeTokenEqual(r.Header.Get(DefaultCSRFHeader), expectedToken) {
		return ErrCSRFInvalid
	}
	return VerifyOrigin(r, allowedOrigins)
}

// VerifyOrigin verifies that r's Origin (or fallback Referer origin) matches an
// entry in allowedOrigins.
func VerifyOrigin(r *http.Request, allowedOrigins []string) error {
	if len(allowedOrigins) == 0 {
		return ErrOriginNotAllowed
	}
	got, err := ExtractRequestOrigin(r)
	if err != nil {
		return err
	}
	for _, allowed := range allowedOrigins {
		if norm, ok := NormalizeOrigin(allowed); ok && norm == got {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrOriginNotAllowed, got)
}

// VerifyPATScopes verifies that every scope in required is granted on p.Scopes.
func VerifyPATScopes(p spi.Principal, required ...string) error {
	for _, req := range required {
		trimmed := strings.TrimSpace(req)
		if trimmed == "" {
			continue
		}
		if !p.HasScope(trimmed) {
			return fmt.Errorf("%w: missing scope %q", ErrInsufficientScope, trimmed)
		}
	}
	return nil
}

// VerifyCookieOnly enforces that high-risk credential management endpoints
// (token issue/list/rotate/revoke) are invoked ONLY via interactive Cookie auth,
// strictly rejecting PAT, SharedToken, and non-cookie credentials.
func VerifyCookieOnly(p spi.Principal) error {
	if p.AuthType != spi.AuthTypeCookie {
		return fmt.Errorf("%w: auth_type=%s", ErrCookieOnlyEndpoint, p.AuthType)
	}
	return nil
}

func collectRequiredScopes(single string, multi []string) []string {
	var out []string
	if s := strings.TrimSpace(single); s != "" {
		out = append(out, s)
	}
	for _, m := range multi {
		if s := strings.TrimSpace(m); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ErrorHTTPStatus maps a tenant or SPI sentinel error to its canonical HTTP status code.
func ErrorHTTPStatus(err error) int {
	switch {
	case err == nil:
		return http.StatusOK
	case errors.Is(err, ErrMissingPrincipal), errors.Is(err, ErrInvalidPrincipal):
		return http.StatusUnauthorized
	case errors.Is(err, spi.ErrNotFound), errors.Is(err, ErrRunNotFound):
		return http.StatusNotFound
	case errors.Is(err, spi.ErrConflict), errors.Is(err, ErrRunAlreadyExists):
		return http.StatusConflict
	case errors.Is(err, spi.ErrReadOnlyAccount),
		errors.Is(err, ErrForbidden),
		errors.Is(err, ErrCSRFInvalid),
		errors.Is(err, ErrOriginNotAllowed),
		errors.Is(err, ErrInsufficientScope),
		errors.Is(err, ErrCookieOnlyEndpoint),
		errors.Is(err, ErrAppScopeMismatch),
		errors.Is(err, ErrVisibilityRestricted):
		return http.StatusForbidden
	default:
		return http.StatusInternalServerError
	}
}
