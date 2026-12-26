package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
	"github.com/peter061112/gag/pkg/telemetry"
)

type compiledRoute struct {
	rule            RouteRule
	upstream        *url.URL
	matchHost       string // normalized host or host:port (empty = host-agnostic)
	matchHostBare   string // normalized hostname without port
	matchHasPort    bool
	pathPrefix      string
	deniedPaths     []string
	allowedQueries  map[string]struct{}
	actionParams    []string
	allowedMethods  map[string]struct{}
	maxBodyBytes    int64
	maxJSONDepth    int
	pathPrefixes    []string
	bodyFields      []string
	targetPrefixes  []string
	canonicalRepo   string
	allowedPushRefs []string
}

// Broker implements the gag-ro-broker zero-credential L7 read-only / scoped-write
// proxy gateway as an embeddable http.Handler.
type Broker struct {
	routes            []*compiledRoute
	managedL7Hosts    map[string]struct{}
	connectAllowHosts map[string]struct{}

	netguardPolicy netguard.Policy
	transport      *http.Transport
	httpClient     *http.Client
	redactor       *redactor.Redactor
	auditSink      audit.Sink
	metrics        *telemetry.StandardMetrics

	// connectDialHook is an unexported test seam invoked only AFTER netguard IP/host
	// validation passes, enabling deterministic port-443 CONNECT tunnel unit tests.
	connectDialHook func(ctx context.Context, network, addr string) (net.Conn, error)

	activeConns atomic.Int64
}

// New validates cfg (Fail-Closed) and constructs a Broker wired to netguard.NewTransport.
func New(cfg Config) (*Broker, error) {
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}

	red := cfg.Redactor
	if red == nil {
		red = redactor.New()
	}

	ngPolicy := cfg.NetGuardPolicy
	if ngPolicy.Consumer == "" {
		ngPolicy.Consumer = "gag_ro_broker"
	}

	transport := netguard.NewTransport(ngPolicy)
	timeout := cfg.UpstreamTimeout
	if timeout <= 0 {
		timeout = defaultUpstreamTimeout
	}

	maxRedir := ngPolicy.MaxRedirects
	if maxRedir == 0 {
		maxRedir = 5
	} else if maxRedir < 0 {
		maxRedir = 0
	}

	b := &Broker{
		managedL7Hosts:    make(map[string]struct{}),
		connectAllowHosts: make(map[string]struct{}),
		netguardPolicy:    ngPolicy,
		transport:         transport,
		redactor:          red,
		auditSink:         cfg.AuditSink,
		metrics:           cfg.Metrics,
	}

	b.httpClient = &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedir {
				return &netguard.BlockedError{
					Host:     req.URL.Hostname(),
					Consumer: ngPolicy.Consumer,
					Reason:   netguard.ReasonRedirectLimit,
					Detail:   fmt.Sprintf("exceeded max redirects (%d)", maxRedir),
				}
			}
			// Re-validate every redirect hop under netguard (blocks metadata/RFC1918/loopback).
			if err := ngPolicy.ValidateURL(req.URL.String()); err != nil {
				return err
			}
			// Never bounce broker-injected credentials or requests across origins during redirects.
			if len(via) > 0 && !sameOriginHost(via[0].URL, req.URL) {
				req.Header.Del("Authorization")
				return &netguard.BlockedError{
					Host:     req.URL.Hostname(),
					Consumer: ngPolicy.Consumer,
					Reason:   netguard.ReasonHostNotAllowed,
					Detail:   "cross-origin redirect blocked by broker",
				}
			}
			return nil
		},
	}

	for _, rawHost := range cfg.AllowedConnectHosts {
		if h, err := validateConnectHost(rawHost); err == nil {
			b.connectAllowHosts[h] = struct{}{}
		}
	}

	for _, rule := range cfg.Routes {
		if rule.Plane == PlaneConnectTunnel {
			for _, rawHost := range rule.AllowedConnectHosts {
				if h, err := validateConnectHost(rawHost); err == nil {
					b.connectAllowHosts[h] = struct{}{}
				}
			}
			continue
		}

		cr := compileRoute(rule)
		for _, v := range cr.rule.AuthHeaders {
			red.RegisterLiteral("broker_auth_header", v)
		}
		if cr.matchHostBare != "" {
			b.managedL7Hosts[cr.matchHostBare] = struct{}{}
		}
		b.managedL7Hosts[normalizeHostname(cr.upstream.Hostname())] = struct{}{}
		b.routes = append(b.routes, cr)
	}

	// Deterministic specificity order: host-matched routes first, then longest pathPrefix.
	slices.SortFunc(b.routes, func(a, c *compiledRoute) int {
		aHost := a.matchHost != ""
		cHost := c.matchHost != ""
		if aHost != cHost {
			if aHost {
				return -1
			}
			return 1
		}
		if len(a.pathPrefix) != len(c.pathPrefix) {
			if len(a.pathPrefix) > len(c.pathPrefix) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.rule.Name, c.rule.Name)
	})

	return b, nil
}

func compileRoute(rule RouteRule) *compiledRoute {
	u, _ := parseAndValidateUpstreamURL(rule.UpstreamURL)
	prefix, _ := normalizePathPrefix(rule.PathPrefix)
	cr := &compiledRoute{
		rule:       rule,
		upstream:   u,
		pathPrefix: prefix,
	}
	if rule.AuthHeaders != nil {
		cr.rule.AuthHeaders = maps.Clone(rule.AuthHeaders)
	}
	if strings.TrimSpace(rule.MatchHost) != "" {
		mh, _ := validateHostMatch(rule.MatchHost)
		cr.matchHost = mh
		if h, _, err := net.SplitHostPort(mh); err == nil {
			cr.matchHostBare = h
			cr.matchHasPort = true
		} else {
			cr.matchHostBare = mh
		}
	}

	switch rule.Plane {
	case PlaneReadOnlyHTTP:
		cr.deniedPaths = make([]string, 0, len(DefaultDeniedCredentialPaths)+len(rule.ExtraDeniedPaths))
		for _, p := range DefaultDeniedCredentialPaths {
			cr.deniedPaths = append(cr.deniedPaths, strings.ToLower(p))
		}
		for _, p := range rule.ExtraDeniedPaths {
			cr.deniedPaths = append(cr.deniedPaths, strings.ToLower(strings.TrimSpace(p)))
		}
		if len(rule.AllowedQueryParams) > 0 {
			cr.allowedQueries = make(map[string]struct{}, len(rule.AllowedQueryParams))
			for _, qp := range rule.AllowedQueryParams {
				cr.allowedQueries[strings.TrimSpace(qp)] = struct{}{}
			}
		}
		if len(rule.ActionParamNames) > 0 {
			cr.actionParams = slices.Clone(rule.ActionParamNames)
		} else {
			cr.actionParams = slices.Clone(DefaultActionParamNames)
		}

	case PlaneScopedJSONWrite:
		cr.allowedMethods = make(map[string]struct{})
		if len(rule.AllowedMethods) == 0 {
			cr.allowedMethods[http.MethodPost] = struct{}{}
			cr.allowedMethods[http.MethodPut] = struct{}{}
			cr.allowedMethods[http.MethodPatch] = struct{}{}
		} else {
			for _, m := range rule.AllowedMethods {
				cr.allowedMethods[strings.ToUpper(strings.TrimSpace(m))] = struct{}{}
			}
		}
		cr.maxBodyBytes = rule.MaxBodyBytes
		if cr.maxBodyBytes <= 0 {
			cr.maxBodyBytes = MaxScopedWriteBodyBytes
		}
		cr.maxJSONDepth = rule.MaxJSONDepth
		if cr.maxJSONDepth <= 0 {
			cr.maxJSONDepth = DefaultMaxJSONDepth
		}
		cr.pathPrefixes = make([]string, 0, len(rule.AllowedPathPrefixes))
		for _, p := range rule.AllowedPathPrefixes {
			np, _ := normalizePathPrefix(p)
			cr.pathPrefixes = append(cr.pathPrefixes, np)
		}
		if len(rule.BodyTargetFields) > 0 {
			cr.bodyFields = slices.Clone(rule.BodyTargetFields)
		} else {
			cr.bodyFields = slices.Clone(DefaultBodyTargetFields)
		}
		cr.targetPrefixes = make([]string, 0, len(rule.AllowedBodyTargetPrefixes))
		for _, p := range rule.AllowedBodyTargetPrefixes {
			cr.targetPrefixes = append(cr.targetPrefixes, strings.TrimSpace(p))
		}

	case PlaneGitSmartHTTP:
		cr.canonicalRepo = strings.TrimRight(strings.TrimSpace(rule.AllowedRepoPath), "/")
		cr.maxBodyBytes = rule.MaxBodyBytes
		if cr.maxBodyBytes <= 0 {
			cr.maxBodyBytes = MaxGitBodyBytes
		}
		cr.allowedPushRefs = slices.Clone(rule.AllowedPushRefs)
	}

	return cr
}

// ServeHTTP dispatches incoming requests across the 4 broker policy planes.
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.activeConns.Add(1)
	defer b.activeConns.Add(-1)

	if r.Method == http.MethodConnect {
		b.handleConnect(w, r)
		return
	}

	// Reject non-web schemes on forward-proxy absolute-URI requests.
	if r.URL != nil && r.URL.Scheme != "" {
		scheme := strings.ToLower(r.URL.Scheme)
		if scheme != "http" && scheme != "https" {
			b.recordDeny(r.Context(), "scheme_denied", "", r.Method, r.URL.String())
			writeBrokerError(w, http.StatusForbidden, "scheme_denied")
			return
		}
	}

	route := b.matchRoute(r)
	if route == nil {
		b.recordDeny(r.Context(), "route_not_allowed", "", r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "route_not_allowed")
		return
	}

	switch route.rule.Plane {
	case PlaneReadOnlyHTTP:
		b.handleReadOnly(w, r, route)
	case PlaneScopedJSONWrite:
		b.handleScopedJSONWrite(w, r, route)
	case PlaneGitSmartHTTP:
		b.handleGitSmartHTTP(w, r, route)
	default:
		b.recordDeny(r.Context(), "unknown_plane", route.rule.Name, r.Method, sanitizeReqTarget(r))
		writeBrokerError(w, http.StatusForbidden, "route_not_allowed")
	}
}

// ActiveConnections returns the number of currently in-flight HTTP requests and
// active CONNECT tunnels handled by this broker.
func (b *Broker) ActiveConnections() int64 {
	return b.activeConns.Load()
}

// Close releases idle upstream connections held by the broker transport.
func (b *Broker) Close() error {
	if b.transport != nil {
		b.transport.CloseIdleConnections()
	}
	return nil
}

func (b *Broker) matchRoute(r *http.Request) *compiledRoute {
	reqHost := r.Host
	if r.URL != nil && r.URL.Host != "" {
		reqHost = r.URL.Host
	}
	reqHostNorm := normalizeHostPort(reqHost)
	reqHostBare := stripPortLower(reqHost)
	reqPath := "/"
	if r.URL != nil && r.URL.Path != "" {
		reqPath = r.URL.Path
	}

	for _, cr := range b.routes {
		if cr.matchHost != "" {
			if cr.matchHasPort {
				if reqHostNorm != cr.matchHost {
					continue
				}
			} else if reqHostBare != cr.matchHostBare {
				continue
			}
		}
		if pathHasPrefixBoundary(reqPath, cr.pathPrefix) {
			return cr
		}
	}
	return nil
}

func (b *Broker) forwardUpstream(w http.ResponseWriter, r *http.Request, cr *compiledRoute, forwardPath string, body io.Reader, contentLength int64) {
	targetURL := buildUpstreamURL(cr.upstream, forwardPath, r.URL.RawQuery)
	if err := b.netguardPolicy.ValidateURL(targetURL.String()); err != nil {
		b.recordDeny(r.Context(), "ssrf_blocked", cr.rule.Name, r.Method, targetURL.String())
		writeBrokerError(w, http.StatusForbidden, "ssrf_blocked")
		return
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), body)
	if err != nil {
		b.recordDeny(r.Context(), "invalid_upstream_request", cr.rule.Name, r.Method, targetURL.String())
		writeBrokerError(w, http.StatusBadGateway, "upstream_request_failed")
		return
	}
	if contentLength >= 0 {
		outReq.ContentLength = contentLength
	}
	outReq.Host = cr.upstream.Host

	// Strip all hop-by-hop headers, cookies, proxy headers, and untrusted client Authorization.
	stripAuth := len(cr.rule.AuthHeaders) > 0 || cr.rule.Signer != nil
	SanitizeIngressHeaders(outReq.Header, r.Header, stripAuth)

	// Inject broker-managed credentials server-side (agent container stays zero-credential).
	for k, v := range cr.rule.AuthHeaders {
		outReq.Header.Set(k, v)
	}
	if cr.rule.Signer != nil {
		if err := cr.rule.Signer.Sign(outReq); err != nil {
			b.recordDeny(r.Context(), "signer_failed", cr.rule.Name, r.Method, targetURL.String())
			writeBrokerError(w, http.StatusBadGateway, "signer_failed")
			return
		}
	}

	resp, err := b.httpClient.Do(outReq)
	if err != nil {
		if errors.Is(err, netguard.ErrSSRFBlocked) {
			b.recordDeny(r.Context(), "ssrf_blocked", cr.rule.Name, r.Method, targetURL.String())
			writeBrokerError(w, http.StatusForbidden, "ssrf_blocked")
			return
		}
		b.recordDeny(r.Context(), "upstream_error", cr.rule.Name, r.Method, targetURL.String())
		writeBrokerError(w, http.StatusBadGateway, "upstream_unavailable")
		return
	}
	defer resp.Body.Close()

	// Strip Set-Cookie, Proxy-*, and all RFC hop-by-hop headers before returning to agent.
	SanitizeEgressHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)

	b.recordAllow(r.Context(), cr, r.Method, targetURL.String(), resp.StatusCode)
}

func (b *Broker) recordAllow(ctx context.Context, cr *compiledRoute, method, targetURL string, status int) {
	if b.auditSink == nil {
		return
	}
	safeURL := redactor.SanitizeURL(targetURL)
	summary := fmt.Sprintf("plane=%s route=%s method=%s status=%d target=%s signed=%t",
		cr.rule.Plane, cr.rule.Name, method, status, safeURL, cr.rule.Signer != nil || len(cr.rule.AuthHeaders) > 0)
	redacted, _ := b.redactor.RedactString(summary)
	ev := audit.Event{
		EventType:           "broker.request.allowed",
		RedactedArgsSummary: redacted,
	}
	attachAuditContext(ctx, &ev)
	_ = b.auditSink.Record(ctx, ev, false)
}

func (b *Broker) recordDeny(ctx context.Context, reason, routeName, method, rawTarget string) {
	if b.metrics != nil && b.metrics.SecurityBlocksTotal != nil {
		b.metrics.SecurityBlocksTotal.Inc("l7_broker", reason)
	}
	if b.auditSink == nil {
		return
	}
	safeTarget := redactor.SanitizeURL(rawTarget)
	summary := fmt.Sprintf("reason=%s route=%s method=%s target=%s", reason, routeName, method, safeTarget)
	redacted, _ := b.redactor.RedactString(summary)
	ev := audit.Event{
		EventType:           "broker.request.denied",
		RedactedArgsSummary: redacted,
	}
	attachAuditContext(ctx, &ev)
	_ = b.auditSink.Record(ctx, ev, true)
}

func attachAuditContext(ctx context.Context, ev *audit.Event) {
	if p, ok := spi.PrincipalFromContext(ctx); ok {
		ev.ActorID = p.OwnerID()
		ev.TenantID = p.TenantID
	}
	if tc, ok := telemetry.TraceFromContext(ctx); ok {
		ev.TraceID = tc.TraceID
	}
}

func buildUpstreamURL(base *url.URL, forwardPath, rawQuery string) *url.URL {
	out := *base
	basePath := strings.TrimRight(base.Path, "/")
	if !strings.HasPrefix(forwardPath, "/") {
		forwardPath = "/" + forwardPath
	}
	if basePath == "" || basePath == "/" {
		out.Path = forwardPath
	} else {
		out.Path = basePath + forwardPath
	}
	out.RawPath = ""
	out.RawQuery = rawQuery
	out.Fragment = ""
	return &out
}

func computeForwardPath(reqPath string, cr *compiledRoute) string {
	p := reqPath
	if cr.rule.StripPrefix && cr.pathPrefix != "/" && pathHasPrefixBoundary(p, cr.pathPrefix) {
		p = strings.TrimPrefix(p, cr.pathPrefix)
		if p == "" {
			p = "/"
		}
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func pathHasPrefixBoundary(path, prefix string) bool {
	if prefix == "/" || prefix == "" {
		return strings.HasPrefix(path, "/")
	}
	if path == prefix {
		return true
	}
	return strings.HasPrefix(path, prefix+"/")
}

func rawRequestPath(r *http.Request) string {
	if r.RequestURI != "" {
		raw := r.RequestURI
		// Handle absolute-URI form: http://host/path?query
		if idx := strings.Index(raw, "://"); idx >= 0 {
			rest := raw[idx+3:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				raw = rest[slash:]
			} else {
				raw = "/"
			}
		}
		if q := strings.IndexByte(raw, '?'); q >= 0 {
			raw = raw[:q]
		}
		return raw
	}
	if r.URL != nil {
		if r.URL.RawPath != "" {
			return r.URL.RawPath
		}
		return r.URL.Path
	}
	return "/"
}

func sanitizeReqTarget(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	if r.URL.Scheme != "" {
		return redactor.SanitizeURL(r.URL.String())
	}
	return r.Host + r.URL.Path
}

func normalizeHostPort(hostport string) string {
	trimmed := strings.TrimSpace(hostport)
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		return net.JoinHostPort(normalizeHostname(h), p)
	}
	return normalizeHostname(trimmed)
}

func sameOriginHost(a, c *url.URL) bool {
	if a == nil || c == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, c.Scheme) && strings.EqualFold(a.Host, c.Host)
}
