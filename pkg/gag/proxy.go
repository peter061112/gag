package gag

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/peter061112/gag/pkg/auth/tenant"
	"github.com/peter061112/gag/pkg/broker"
	"github.com/peter061112/gag/pkg/security/netguard"
)

// Loopback proxy environment variable names exposed to subprocesses (ZERO real upstream secrets).
const (
	EnvGatewayURL   = "GAG_GATEWAY_URL"
	EnvGatewayNonce = "GAG_GATEWAY_NONCE"
	HeaderProxyNonce = "X-GAG-Proxy-Nonce"
)

// forgedHeadersToStrip are unconditionally removed before forwarding requests from
// subprocesses so child scripts cannot spoof IP identity or internal authentication headers.
var forgedHeadersToStrip = map[string]struct{}{
	"Authorization":       {},
	"X-Api-Key":           {},
	"Api-Key":             {},
	"Cookie":              {},
	"Set-Cookie":          {},
	"Proxy-Authorization": {},
	"Proxy-Authenticate":  {},
	"X-Real-Ip":           {},
	"X-Forwarded-For":     {},
	"X-Forwarded-Host":    {},
	"X-Forwarded-Proto":   {},
	"Forwarded":           {},
	"True-Client-Ip":      {},
	"Cf-Connecting-Ip":    {},
	"Via":                 {},
	"X-Internal-Auth":     {},
	"X-Internal-Token":    {},
	"X-Auth-User":         {},
	"X-Auth-Role":         {},
	"X-Auth-Subject":      {},
	"X-Auth-Tenant":       {},
	"X-Gag-Proxy-Nonce":   {},
}

// SubprocessGatewayProxyConfig configures an ephemeral 127.0.0.1:0 loopback gateway proxy.
type SubprocessGatewayProxyConfig struct {
	// UpstreamBaseURL is the target host base URL (e.g. internal API or LLM gateway).
	UpstreamBaseURL string
	// AuthProvider dynamically injects legitimate upstream auth headers AFTER stripping forged headers.
	AuthProvider ToolAuthProvider
	// IsReadOnly is checked live on every request; when true, mutating methods return HTTP 403.
	IsReadOnly func() bool
	// RequireNonce requires child requests to present the per-run ephemeral nonce
	// via X-GAG-Proxy-Nonce or Authorization: Bearer <nonce>.
	RequireNonce bool
	// HTTPClient optionally overrides the outbound client used to call upstream.
	HTTPClient *http.Client
	// AllowLoopback explicitly permits forwarding to loopback upstream hosts (primarily for tests).
	// Defaults to false so netguard blocks loopback/private/metadata SSRF targets fail-closed.
	AllowLoopback bool
	// OnRequest is an optional inspection hook invoked right before forwarding to upstream.
	OnRequest func(outReq *http.Request)
}

// SubprocessGatewayProxy runs an ephemeral 127.0.0.1:0 loopback HTTP proxy so tool
// subprocesses and sandboxed scripts NEVER receive real upstream credentials in env/disk.
// It strips all forged forwarding/auth headers, enforces live IsReadOnly() downgrading (403 on
// mutating methods), injects legitimate auth headers via ToolAuthProvider, and closes its
// loopback listener immediately on Close().
type SubprocessGatewayProxy struct {
	upstream     *url.URL
	authProvider ToolAuthProvider
	isReadOnly   func() bool
	requireNonce bool
	client       *http.Client
	onRequest    func(*http.Request)
	nonce        string

	listener net.Listener
	server   *http.Server
	closed   atomic.Bool
	wg       sync.WaitGroup
}

// StartSubprocessGatewayProxy binds exclusively to 127.0.0.1:0 with a cryptographically
// random per-run ephemeral nonce and starts serving loopback proxy requests.
func StartSubprocessGatewayProxy(cfg SubprocessGatewayProxyConfig) (*SubprocessGatewayProxy, error) {
	rawBase := strings.TrimSpace(cfg.UpstreamBaseURL)
	if rawBase == "" {
		return nil, fmt.Errorf("%w: upstream base URL is required", ErrInvalidArgument)
	}
	u, err := url.Parse(rawBase)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%w: invalid upstream base URL %q", ErrInvalidArgument, rawBase)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("gag: listen loopback gateway proxy: %w", err)
	}

	var nonceBytes [24]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("gag: generate proxy nonce: %w", err)
	}

	var client *http.Client
	if cfg.HTTPClient != nil {
		cloned := *cfg.HTTPClient
		client = &cloned
	} else {
		client = netguard.NewHTTPClient(netguard.Policy{
			Consumer:      "subprocess_gateway_proxy",
			AllowLoopback: cfg.AllowLoopback,
			MaxRedirects:  5,
		}, 30*time.Second)
	}
	baseCheckRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !sameURLOrigin(u, req.URL) {
			return fmt.Errorf("%w: cross-origin redirect to %s blocked", netguard.ErrSSRFBlocked, req.URL.Host)
		}
		if len(via) >= 5 {
			return fmt.Errorf("%w: exceeded redirect limit", netguard.ErrSSRFBlocked)
		}
		if baseCheckRedirect != nil {
			return baseCheckRedirect(req, via)
		}
		return nil
	}

	p := &SubprocessGatewayProxy{
		upstream:     u,
		authProvider: cfg.AuthProvider,
		isReadOnly:   cfg.IsReadOnly,
		requireNonce: cfg.RequireNonce,
		client:       client,
		onRequest:    cfg.OnRequest,
		nonce:        hex.EncodeToString(nonceBytes[:]),
		listener:     ln,
	}

	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
	}

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		_ = p.server.Serve(ln)
	}()

	return p, nil
}

// Addr returns the bound loopback host:port (127.0.0.1:<port>).
func (p *SubprocessGatewayProxy) Addr() string {
	if p == nil || p.listener == nil {
		return ""
	}
	return p.listener.Addr().String()
}

// URL returns the loopback base URL ("http://127.0.0.1:<port>").
func (p *SubprocessGatewayProxy) URL() string {
	addr := p.Addr()
	if addr == "" {
		return ""
	}
	return "http://" + addr
}

// Nonce returns the per-run ephemeral proxy nonce (NOT an upstream credential).
func (p *SubprocessGatewayProxy) Nonce() string {
	if p == nil {
		return ""
	}
	return p.nonce
}

// SubprocessEnv sanitizes baseEnv (stripping ALL real API keys, tokens, secrets, cookies)
// and appends ONLY the ephemeral loopback URL (and nonce when RequireNonce is enabled).
func (p *SubprocessGatewayProxy) SubprocessEnv(baseEnv []string) []string {
	clean := tenant.SanitizeSubagentEnv(baseEnv)
	clean = append(clean, EnvGatewayURL+"="+p.URL())
	if p.requireNonce {
		clean = append(clean, EnvGatewayNonce+"="+p.nonce)
	}
	return clean
}

// Close immediately closes the loopback listener and active connections, then waits for handlers to exit.
func (p *SubprocessGatewayProxy) Close() error {
	if p == nil || !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	p.server.SetKeepAlivesEnabled(false)
	err := p.server.Close()
	_ = p.listener.Close()
	p.wg.Wait()
	if errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ServeHTTP enforces nonce auth (when enabled), live read-only method downgrade (403),
// strict forged header stripping, dynamic ToolAuthProvider header injection, and
// egress response sanitization.
func (p *SubprocessGatewayProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if p.requireNonce && !p.verifyNonce(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_proxy_nonce"}`))
		return
	}

	// Real-time read-only check on EVERY request (FUN-117 §6 & G-09).
	if p.isReadOnly != nil && p.isReadOnly() && !isSafeProxyMethod(r.Method) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"read_only_context"}`))
		return
	}

	joinedPath, pathErr := joinURLPathsSafe(p.upstream.Path, r.URL.Path, r.URL.EscapedPath())
	if pathErr != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_proxy_path"}`))
		return
	}
	target := *p.upstream
	target.Path = joinedPath
	target.RawPath = ""
	target.RawQuery = r.URL.RawQuery

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
	if err != nil {
		http.Error(w, "bad proxy target", http.StatusBadGateway)
		return
	}

	// 1. Copy only safe ingress headers via broker sanitizer, then strip ALL forged identity/auth headers!
	broker.SanitizeIngressHeaders(outReq.Header, r.Header, true)
	stripForgedProxyHeaders(outReq.Header)

	// 2. Inject ONLY legitimate auth headers from host ToolAuthProvider.
	if p.authProvider != nil {
		authHdrs, err := p.authProvider.AuthHeaders(r.Context(), outReq)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"tool_auth_failed"}`))
			return
		}
		for k, vals := range authHdrs {
			outReq.Header.Del(k)
			for _, v := range vals {
				outReq.Header.Add(k, v)
			}
		}
	}

	if p.onRequest != nil {
		p.onRequest(outReq)
	}

	resp, err := p.client.Do(outReq)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"upstream_unreachable"}`))
		return
	}
	defer resp.Body.Close()

	// 3. Sanitize egress response headers (strip Set-Cookie & hop-by-hop headers).
	broker.SanitizeEgressHeaders(w.Header(), resp.Header)
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *SubprocessGatewayProxy) verifyNonce(r *http.Request) bool {
	if cand := strings.TrimSpace(r.Header.Get(HeaderProxyNonce)); cand != "" {
		return subtle.ConstantTimeCompare([]byte(cand), []byte(p.nonce)) == 1
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		cand := strings.TrimSpace(auth[7:])
		return subtle.ConstantTimeCompare([]byte(cand), []byte(p.nonce)) == 1
	}
	return false
}

func stripForgedProxyHeaders(h http.Header) {
	for k := range h {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if _, banned := forgedHeadersToStrip[canon]; banned {
			h.Del(k)
			continue
		}
		lower := strings.ToLower(canon)
		if strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-internal-") {
			h.Del(k)
		}
	}
}

func isSafeProxyMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func sameURLOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectiveURLPort(a) == effectiveURLPort(b)
}

func effectiveURLPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func joinURLPaths(basePath, reqPath string) string {
	joined, err := joinURLPathsSafe(basePath, reqPath, reqPath)
	if err != nil {
		return ""
	}
	return joined
}

func joinURLPathsSafe(basePath, reqPath, rawEscaped string) (string, error) {
	if hasPathTraversalOrEscape(reqPath) || hasPathTraversalOrEscape(rawEscaped) {
		return "", fmt.Errorf("%w: path traversal rejected", ErrInvalidArgument)
	}

	b := strings.TrimRight(basePath, "/")
	if b != "" {
		b = path.Clean("/" + b)
		if b == "/" {
			b = ""
		}
	}
	if reqPath == "" {
		if b == "" {
			return "/", nil
		}
		return b, nil
	}
	if !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + reqPath
	}
	trailingSlash := len(reqPath) > 1 && strings.HasSuffix(reqPath, "/")
	cleanReq := path.Clean(reqPath)
	if trailingSlash && !strings.HasSuffix(cleanReq, "/") {
		cleanReq += "/"
	}

	full := cleanReq
	if b != "" {
		if cleanReq == "/" {
			full = b + "/"
		} else {
			full = b + cleanReq
		}
		cleanFull := path.Clean(full)
		if cleanFull != b && !strings.HasPrefix(cleanFull, b+"/") {
			return "", fmt.Errorf("%w: path escapes upstream prefix", ErrInvalidArgument)
		}
	}
	return full, nil
}

func hasPathTraversalOrEscape(p string) bool {
	if p == "" {
		return false
	}
	lower := strings.ToLower(p)
	if strings.ContainsRune(p, 0) || strings.Contains(lower, "%00") || strings.ContainsRune(p, '\\') || strings.Contains(lower, "%5c") {
		return true
	}
	for _, seg := range strings.Split(lower, "/") {
		if seg == ".." || seg == "%2e%2e" || seg == ".%2e" || seg == "%2e." {
			return true
		}
	}
	return false
}
