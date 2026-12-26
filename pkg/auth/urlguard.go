package auth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
)

const defaultHTTPTimeout = 30 * time.Second

// BaseURLPolicyOptions configures HTTPS enforcement, FUN-143 netguard SSRF rules,
// FUN-131 local auth_mode="none" loopback allowance, and custom enterprise CA/mTLS.
type BaseURLPolicyOptions struct {
	// AuthMode supports "none" for local unauthenticated loopback services (FUN-131).
	AuthMode string
	// AllowInsecureLocalhost permits http:// loopback targets in explicit local tests.
	AllowInsecureLocalhost bool
	// NetguardPolicy overrides the derived netguard policy when non-nil.
	NetguardPolicy *netguard.Policy
	// CABundlePath appends PEM certificates from this file to the cloned system cert pool.
	CABundlePath string
	// TLSCertFile and TLSKeyFile optionally enable mTLS client authentication.
	TLSCertFile string
	TLSKeyFile  string
	// Timeout overrides the HTTP client timeout (default 30s).
	Timeout time.Duration
	// EnvLookup overrides environment variable lookup (used for SSL_CERT_FILE in tests).
	EnvLookup func(string) (string, bool)
}

// CanonicalOrigin validates basic URL structure and normalizes rawURL to its canonical
// origin ("scheme://host" or "scheme://host:non-default-port") with no path, query,
// fragment, or userinfo.
func CanonicalOrigin(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", &AuthError{
			ExitCode: ExitCodeUsage,
			Code:     "missing_base_url",
			Message:  ErrMissingBaseURL.Error(),
			Err:      ErrMissingBaseURL,
		}
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", &AuthError{
				ExitCode: ExitCodeUsage,
				Code:     "invalid_base_url",
				Message:  "base_url contains control character",
			}
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", &AuthError{
			ExitCode: ExitCodeUsage,
			Code:     "invalid_base_url",
			Message:  fmt.Sprintf("invalid base_url: %v", err),
			Err:      err,
		}
	}
	if u.User != nil {
		return "", &AuthError{
			ExitCode: ExitCodeUsage,
			Code:     "invalid_base_url",
			Message:  "base_url must not contain embedded userinfo credentials",
		}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", &AuthError{
			ExitCode: ExitCodeUsage,
			Code:     "invalid_base_url",
			Message:  fmt.Sprintf("unsupported base_url scheme %q", scheme),
		}
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", &AuthError{
			ExitCode: ExitCodeUsage,
			Code:     "invalid_base_url",
			Message:  "base_url missing host",
		}
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if strings.Contains(host, ":") {
		// IPv6 literal must remain bracketed in canonical origin.
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port, nil
	}
	return scheme + "://" + host, nil
}

func isLoopbackHostname(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// ValidateBaseURL enforces non-empty base_url, HTTPS requirement, and FUN-143 netguard
// SSRF validation BEFORE any network connection is attempted.
// Plaintext http:// is permitted ONLY for loopback endpoints when auth_mode="none"
// (FUN-131) or AllowInsecureLocalhost is explicitly enabled; cloud metadata and
// non-loopback private ranges are always blocked by netguard.
func ValidateBaseURL(rawURL string, opts BaseURLPolicyOptions) (string, netguard.Policy, error) {
	origin, err := CanonicalOrigin(rawURL)
	if err != nil {
		return "", netguard.Policy{}, err
	}
	u, _ := url.Parse(origin)
	host := u.Hostname()

	var pol netguard.Policy
	if opts.NetguardPolicy != nil {
		pol = *opts.NetguardPolicy
		if pol.Consumer == "" {
			pol.Consumer = "auth"
		}
	} else {
		pol = netguard.Policy{
			Consumer:     "auth",
			RequireHTTPS: true,
		}
		allowLocal := opts.AllowInsecureLocalhost || strings.EqualFold(strings.TrimSpace(opts.AuthMode), "none")
		if allowLocal && isLoopbackHostname(host) {
			pol.AllowLoopback = true
			pol.RequireHTTPS = false
		} else if u.Scheme == "https" && !isLoopbackHostname(host) {
			// User-configured HTTPS enterprise/VPC gateways frequently resolve via
			// split-horizon DNS to RFC 1918 addresses. Permit private RFC 1918
			// resolution strictly for the exact pinned DNS hostname (not raw IP
			// literals) while keeping loopback, link-local, cloud metadata, and
			// cross-host redirects strictly blocked.
			bareHost := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
			if _, parseErr := netip.ParseAddr(bareHost); parseErr != nil {
				pol.AllowedHosts = []string{host}
				pol.AllowedCIDRs = []netip.Prefix{
					netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), 8),
					netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, 0, 0}), 12),
					netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, 0, 0}), 16),
				}
			}
		}
	}

	if err := pol.ValidateURL(origin); err != nil {
		return "", pol, &AuthError{
			ExitCode: ExitCodeUsage,
			Code:     "ssrf_blocked",
			Message:  fmt.Sprintf("base_url rejected by network guard: %v", err),
			Err:      err,
		}
	}

	// Explicitly guard literal "localhost" hostname when loopback is not permitted so
	// callers fail fast before DNS resolution.
	if !pol.AllowLoopback && len(pol.AllowedLoopbackPorts) == 0 && strings.EqualFold(host, "localhost") {
		bErr := &netguard.BlockedError{
			Host:     host,
			Consumer: pol.Consumer,
			Reason:   netguard.ReasonLoopback,
			Detail:   "loopback host blocked by policy",
		}
		return "", pol, &AuthError{
			ExitCode: ExitCodeUsage,
			Code:     "ssrf_blocked",
			Message:  fmt.Sprintf("base_url rejected by network guard: %v", bErr),
			Err:      bErr,
		}
	}

	return origin, pol, nil
}

// NewTLSConfig constructs a hardened *tls.Config (TLS 1.2+, NEVER InsecureSkipVerify)
// that appends an optional enterprise CA bundle (from caBundlePath or SSL_CERT_FILE)
// onto the cloned system root certificate pool, plus optional 0600-verified mTLS keypair.
func NewTLSConfig(caBundlePath, certFile, keyFile string, envLookup func(string) (string, bool)) (*tls.Config, error) {
	if envLookup == nil {
		envLookup = os.LookupEnv
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}

	bundle := strings.TrimSpace(caBundlePath)
	explicit := bundle != ""
	if !explicit {
		if envCA, ok := envLookup("SSL_CERT_FILE"); ok && strings.TrimSpace(envCA) != "" {
			bundle = strings.TrimSpace(envCA)
			explicit = true
		}
	}
	if explicit {
		pemBytes, readErr := os.ReadFile(bundle)
		if readErr != nil {
			return nil, fmt.Errorf("%w: failed to read CA bundle %q: %v", ErrInvalidTLSConfig, bundle, readErr)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("%w: CA bundle %q contains no valid PEM certificates", ErrInvalidTLSConfig, bundle)
		}
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		// Security invariant: NEVER set InsecureSkipVerify: true.
		InsecureSkipVerify: false,
	}

	certPath := strings.TrimSpace(certFile)
	keyPath := strings.TrimSpace(keyFile)
	if certPath != "" || keyPath != "" {
		if certPath == "" || keyPath == "" {
			return nil, fmt.Errorf("%w: both tls cert_file and key_file are required for mTLS", ErrInvalidTLSConfig)
		}
		fi, statErr := os.Stat(keyPath)
		if statErr != nil {
			return nil, fmt.Errorf("%w: cannot stat mTLS private key %q: %v", ErrInvalidTLSConfig, keyPath, statErr)
		}
		if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			return nil, fmt.Errorf("%w: mTLS private key %q has permissive mode %04o (require 0600)", ErrInvalidTLSConfig, keyPath, perm)
		}
		cert, loadErr := tls.LoadX509KeyPair(certPath, keyPath)
		if loadErr != nil {
			return nil, fmt.Errorf("%w: failed to load mTLS keypair: %v", ErrInvalidTLSConfig, loadErr)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	return tlsCfg, nil
}

type authGuardedRoundTripper struct {
	transport *http.Transport
	policy    netguard.Policy
}

func (g *authGuardedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("auth: nil HTTP request or URL")
	}
	if err := g.policy.ValidateURL(req.URL.String()); err != nil {
		return nil, err
	}
	return g.transport.RoundTrip(req)
}

// NewGuardedHTTPClient builds an *http.Client combining FUN-143 netguard dial-time
// SSRF protection, redirect validation, and custom enterprise CA/mTLS configuration.
func NewGuardedHTTPClient(policy netguard.Policy, tlsCfg *tls.Config, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	tr := netguard.NewTransport(policy)
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg
	}
	maxRedir := policy.MaxRedirects
	if maxRedir == 0 {
		maxRedir = 5
	} else if maxRedir < 0 {
		maxRedir = 0
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &authGuardedRoundTripper{
			transport: tr,
			policy:    policy,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedir {
				return &netguard.BlockedError{
					Host:     req.URL.Hostname(),
					Consumer: policy.Consumer,
					Reason:   netguard.ReasonRedirectLimit,
					Detail:   fmt.Sprintf("exceeded max redirects (%d)", maxRedir),
				}
			}
			return policy.ValidateURL(req.URL.String())
		},
	}
}
