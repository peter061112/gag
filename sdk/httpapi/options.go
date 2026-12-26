package httpapi

import (
	"context"
	"net/http"

	"github.com/peter061112/gag/pkg/auth/tenant"
	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

// Permission identifies one of the 5 canonical RBAC permission scopes enforced by sdk/httpapi (FUN-141 §2.1.2).
type Permission string

const (
	PermSessionRead    Permission = "session:read"
	PermSessionWrite   Permission = "session:write"
	PermApprovalDecide Permission = "approval:decide"
	PermToolMutate     Permission = "tool:mutate"
	PermShareManage    Permission = "share:manage"
)

// Authenticator maps an incoming HTTP request to a canonical spi.Principal.
// Returning a non-nil error or an invalid Principal short-circuits with HTTP 401 JSON.
type Authenticator func(r *http.Request) (spi.Principal, error)

// AuthzResource carries contextual route target details for Authorizer evaluation.
type AuthzResource struct {
	SessionID string
	RunID     string
	RequestID string
	BlobID    string
	ToolName  string
	Route     string
	Method    string
}

// Authorizer enforces declarative RBAC permission checks for each endpoint action.
// Returning a non-nil error short-circuits with HTTP 403 JSON and increments gag_httpapi_authz_denied_total.
type Authorizer func(ctx context.Context, p spi.Principal, perm Permission, res AuthzResource) error

// CSRFVerifier validates CSRF tokens and Origin/Referer headers on Cookie-authenticated
// state-changing requests (POST/PUT/PATCH/DELETE).
// Pure Bearer / OIDC JWT / PAT / mTLS / Service requests bypass CSRF verification automatically.
type CSRFVerifier func(r *http.Request, p spi.Principal) error

// CustomEventValidator optionally enforces host-specific payload/namespace rules on top of
// the mandatory ^custom\.[a-z][a-z0-9_-]{0,31}\.[a-z][a-z0-9_.-]{0,63}$ wire pattern.
type CustomEventValidator func(eventType events.EventType, payload any) error

// Metrics holds canonical FUN-141 HTTP API Prometheus counters.
type Metrics struct {
	RequestsTotal    *telemetry.CounterVec // gag_httpapi_requests_total{route,status}
	AuthzDeniedTotal *telemetry.CounterVec // gag_httpapi_authz_denied_total{scope}
}

// RegisterMetrics registers HTTP API counters onto reg.
func RegisterMetrics(reg *telemetry.Registry) (*Metrics, error) {
	if reg == nil {
		return nil, nil
	}
	reqTotal, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_httpapi_requests_total",
		Help:   "Total embedded HTTP API control-plane requests partitioned by route and status code.",
		Labels: []string{"route", "status"},
	})
	if err != nil {
		return nil, err
	}
	authzDenied, err := reg.RegisterCounterVec(telemetry.MetricOpts{
		Name:   "gag_httpapi_authz_denied_total",
		Help:   "Total embedded HTTP API authorization denials partitioned by permission scope.",
		Labels: []string{"scope"},
	})
	if err != nil {
		return nil, err
	}
	return &Metrics{
		RequestsTotal:    reqTotal,
		AuthzDeniedTotal: authzDenied,
	}, nil
}

type handlerOptions struct {
	authenticator        Authenticator
	authorizer           Authorizer
	csrfVerifier         CSRFVerifier
	mountPrefix          string
	customEventValidator CustomEventValidator
	allowedOrigins       []string
	requireWSOrigin      bool
	metricsRegistry      *telemetry.Registry
}

// Option customizes a Handler constructed by NewHandler.
type Option func(*handlerOptions)

// WithAuthenticator configures caller identity extraction (401 on missing/invalid auth).
func WithAuthenticator(fn Authenticator) Option {
	return func(o *handlerOptions) { o.authenticator = fn }
}

// WithAuthorizer configures RBAC permission enforcement (403 on insufficient permission).
func WithAuthorizer(fn Authorizer) Option {
	return func(o *handlerOptions) { o.authorizer = fn }
}

// WithCSRFVerifier configures CSRF verification for Cookie-authenticated state-changing requests.
func WithCSRFVerifier(fn CSRFVerifier) Option {
	return func(o *handlerOptions) { o.csrfVerifier = fn }
}

// WithMountPrefix configures an explicit mount prefix stripped prior to route dispatch.
func WithMountPrefix(prefix string) Option {
	return func(o *handlerOptions) { o.mountPrefix = prefix }
}

// WithCustomEventValidator installs an additional host validator for custom.<ns>.<name> events.
func WithCustomEventValidator(fn CustomEventValidator) Option {
	return func(o *handlerOptions) { o.customEventValidator = fn }
}

// WithAllowedOrigins configures the WebSocket Origin allowlist passed to streamhttp.ServeWS.
func WithAllowedOrigins(origins ...string) Option {
	return func(o *handlerOptions) { o.allowedOrigins = append(o.allowedOrigins, origins...) }
}

// WithRequireWSOrigin rejects WebSocket upgrades lacking an Origin header when true.
func WithRequireWSOrigin(v bool) Option {
	return func(o *handlerOptions) { o.requireWSOrigin = v }
}

// WithMetricsRegistry configures the telemetry.Registry for gag_httpapi_* metrics.
func WithMetricsRegistry(reg *telemetry.Registry) Option {
	return func(o *handlerOptions) { o.metricsRegistry = reg }
}

// DefaultRBACAuthorizer returns a fail-closed default RBAC Authorizer aligned with FUN-141 & FUN-142:
//   - Hard-blocks read-only accounts (global_readonly, shared_token) on all non-read permissions.
//   - Allows global_admin on all 5 permissions.
//   - When explicit permission scopes are carried on p.Scopes, verifies scope membership.
//   - Grants standard users session:read / session:write / approval:decide / tool:mutate / share:manage
//     (and domain_approver read/write/approval) when no narrower scope list restricts them.
func DefaultRBACAuthorizer() Authorizer {
	return func(_ context.Context, p spi.Principal, perm Permission, _ AuthzResource) error {
		norm := tenant.NormalizePrincipal(p)
		if err := tenant.ValidatePrincipal(norm); err != nil {
			return tenant.ErrForbidden
		}
		if norm.IsReadOnly() && perm != PermSessionRead {
			return spi.ErrReadOnlyAccount
		}
		if norm.HasRole(spi.RoleGlobalAdmin) {
			return nil
		}
		if norm.AuthType == spi.AuthTypeSharedToken || norm.HasRole(spi.RoleSharedToken) {
			if perm == PermSessionRead && (len(norm.Scopes) == 0 || norm.HasScope(string(PermSessionRead))) {
				return nil
			}
			return tenant.ErrForbidden
		}
		if norm.HasRole(spi.RoleGlobalReadOnly) {
			if perm == PermSessionRead {
				return nil
			}
			return spi.ErrReadOnlyAccount
		}
		// If the principal carries explicit permission scopes, enforce exact scope membership.
		if len(norm.Scopes) > 0 {
			if norm.HasScope(string(perm)) || norm.HasScope("*") {
				return nil
			}
			return tenant.ErrInsufficientScope
		}
		if norm.HasRole(spi.RoleUser) || norm.HasRole(spi.RoleDomainApprover) {
			return nil
		}
		return tenant.ErrForbidden
	}
}
